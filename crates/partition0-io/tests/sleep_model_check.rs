//! IO41 verification suite for the two-worker Partition 0 sleep protocol and the
//! symmetric agent-side `used_event` mirror (design §7.1, §9).
//!
//! Standalone `#![forbid(unsafe_code)]`, zero external dependencies (zero
//! `Cargo.toml` / `Cargo.lock` / production-code edits). Combines **three**
//! complementary layers:
//!
//! 1. **Direct production-code bounded injection-point enumeration** (driving real
//!    `WorkerPoller::transition_to_sleep_with_ops`, `SplitRing::push_avail_and_should_notify`,
//!    `SplitRing::recheck_used_event_before_halt`, `DeviceSplitRing::complete_used_and_notify`
//!    (over the raw backing arena), `DeviceSplitRing::arm_avail_event` /
//!    `write_avail_event` (wrapped by `EnumWorkerOps::arm_avail_event`), and
//!    `notify_worker_if_sleeping` under store-buffered `UntypedSliceOps` /
//!    `PollSleepOps` wrappers with adversary injection at each callback/DMA
//!    boundary, plus exact op-order conformance checks against the model).
//!    - *Honest limits (tracked follow-up):* `notify_worker_if_sleeping`'s
//!      internal `SeqCst` fence and `poll_active`-before-`fetch_or` ordering
//!      cannot be intercepted/mutated from outside `partition0-io` (though on
//!      x86 `fetch_or` is a `LOCK`'d RMW, already a full barrier). The fence in
//!      `DeviceSplitRing::should_notify_used` is covered by `partition0-io` lib
//!      unit tests rather than the raw-backing injection test here.
//! 2. **Exhaustive explicit-state BFS models** (canonical deduplication + cycle
//!    handling + negative mutants asserting exact violation kinds):
//!    - Two-worker × four-agent sleep protocol (`W0`: `A0, A1`; `W1`: `A2, A3`)
//!      with per-worker `pending_events` and an explicit shared static routing
//!      table lookup (`routing_table: [u8; 4]`). Run under SC in default CI
//!      (`[1, 0, 1, 0]`, 48,816 states); store-buffered (`PSO`-sound
//!      over-approximation of x86-TSO) runs on `1W × 2A` (`[1, 1]` and `[2, 0]`).
//!    - Two-queue agent-side `used_event` mirror matching production
//!      `SplitRing::recheck_used_event_before_halt` (per-queue `arm_used_event` ->
//!      `fence_seq_cst` -> `load used.idx`, no `take_pending` inside the helper).
//!    - Pure `DmaNotify` ↔ `PollOrHalt` store-buffered model (for non-ring events
//!      such as `EV_SNAP_DOORBELL` / `wake_pending()`).
//!    - Bidirectional coupled request + completion handshake (1W store-buffered,
//!      2W SC with symmetry reduction, plus one mutant per direction).
//! 3. **Non-vacuous live production-type stress & saturation checks**:
//!    - Workers and agents step **strictly when `!halted`** (waking only via IPI
//!      or injected event), default `wake_pending() == false` (matching
//!      `FramePollBackend`), per-step halted invariants, protocol-driven drain
//!      (no masking unconditional drain; halted workers with already-popped
//!      `in_flight_heads` wake as on an upstream completion IRQ), and
//!      deterministic injection counters (requests injected inside
//!      `set_poll_active(false)` before the fence, completions injected inside
//!      `fence_seq_cst`) asserted `> 0`.
//!    - Full `65,536`-wrap saturation boundary test on both `VG02` and `IO02`.

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};

use frame_api::{FrameError, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    ArenaRegion, EV_VIRTIO_BLK, EV_VIRTIO_NET, P0_EV_AGENT_DOORBELL, STATIC_DMA_ARENA_SIZE,
    VIRTIO_BLK_DATA, VIRTIO_BLK_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
    VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_USED_AVAIL_EVENT_OFFSET,
    VRING_USED_IDX_OFFSET,
};
use partition0_io::{
    need_event as p0_need_event, notify_worker_if_sleeping, should_wake_worker, DeviceSplitRing,
    P0FrameEventInjector, PollSleepError, PollSleepOps, PollStepOutcome, WorkerContext,
    WorkerPoller, HOT_WINDOW_NS,
};
use virtio_guest::{need_event as guest_need_event, Desc, HaltCheck, SplitRing};

// ============================================================================
// Common helpers & constants
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckReport {
    states_explored: usize,
    transitions_explored: usize,
    deadlocks_found: usize,
    terminal_states: usize,
    max_queue_depth: usize,
    violation: Option<String>,
}

/// Exact wrapping threshold helper matching `IO02` and `VG02` (exhaustively
/// cross-checked against both production functions below).
#[inline]
const fn need_event_model(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

const START_IDX: u16 = 0xFFFF;
const STALE_EVENT_IDX: u16 = 0x0004;

// ============================================================================
// Layer 1: Direct Production-Code Schedule Enumeration (IO03 + IO02 + VG02)
// ============================================================================

/// Store-buffered `UntypedSliceOps` wrapper over `MockArenaView`.
///
/// Any `u16` store to a tracked `buffered_offsets` address (e.g., `avail.idx`,
/// `used.avail_event`, `avail.used_event`, `used.idx`) is held privately until
/// `fence_seq_cst()` is called (or the schedule flushes it explicitly). Thus, if
/// production code omits or misorders `fence_seq_cst()`, peer reads observe the
/// stale backing value in `MockArenaView` and trigger an invariant failure!
type DmaOpHook<'a> = Box<dyn FnMut(DmaLogOp, &BufferedArena<'a>) + 'a>;

struct BufferedArena<'a> {
    backing: &'a MockArenaView,
    pending_u16: RefCell<Vec<(usize, u16)>>,
    ops: RefCell<Vec<DmaLogOp>>,
    on_before_op: RefCell<Option<DmaOpHook<'a>>>,
    buffered_offsets: Vec<usize>,
    flush_on_fence: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DmaLogOp {
    StoreU16Release(usize, u16),
    LoadU16Acquire(usize),
    FenceSeqCst,
}

impl<'a> BufferedArena<'a> {
    fn new(backing: &'a MockArenaView, buffered_offsets: Vec<usize>, flush_on_fence: bool) -> Self {
        Self {
            backing,
            pending_u16: RefCell::new(Vec::new()),
            ops: RefCell::new(Vec::new()),
            on_before_op: RefCell::new(None),
            buffered_offsets,
            flush_on_fence,
        }
    }

    fn flush_all(&self) {
        let pending = core::mem::take(&mut *self.pending_u16.borrow_mut());
        for (off, val) in pending {
            self.backing.store_u16_release(off, val).unwrap();
        }
    }

    fn take_ops(&self) -> Vec<DmaLogOp> {
        core::mem::take(&mut *self.ops.borrow_mut())
    }

    fn set_hook(&self, hook: impl FnMut(DmaLogOp, &BufferedArena<'a>) + 'a) {
        *self.on_before_op.borrow_mut() = Some(Box::new(hook));
    }

    fn run_hook(&self, op: DmaLogOp) {
        let hook_opt = self.on_before_op.borrow_mut().take();
        if let Some(mut hook) = hook_opt {
            hook(op, self);
            *self.on_before_op.borrow_mut() = Some(hook);
        }
    }

    fn read_backing_u16(&self, off: usize) -> u16 {
        self.backing.load_u16_acquire(off).unwrap()
    }
}

impl UntypedSliceOps for BufferedArena<'_> {
    fn len(&self) -> usize {
        self.backing.len()
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.backing.read_bytes(off, dst)
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.backing.write_bytes(off, src)
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        let op = DmaLogOp::LoadU16Acquire(off);
        self.run_hook(op);
        self.ops.borrow_mut().push(op);
        // Reads from the same CPU see its own latest buffered store (store forwarding);
        // peer CPUs read `backing` directly and cannot see un-flushed stores.
        for &(poff, val) in self.pending_u16.borrow().iter().rev() {
            if poff == off {
                return Ok(val);
            }
        }
        self.backing.load_u16_acquire(off)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        let op = DmaLogOp::StoreU16Release(off, val);
        self.run_hook(op);
        self.ops.borrow_mut().push(op);
        if self.buffered_offsets.contains(&off) {
            self.pending_u16.borrow_mut().push((off, val));
            Ok(())
        } else {
            self.backing.store_u16_release(off, val)
        }
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        self.backing.load_u32_acquire(off)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.backing.store_u32_release(off, val)
    }

    fn fence_seq_cst(&self) {
        let op = DmaLogOp::FenceSeqCst;
        self.run_hook(op);
        self.ops.borrow_mut().push(op);
        if self.flush_on_fence {
            self.flush_all();
        }
        self.backing.fence_seq_cst();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerLogOp {
    TakePendingEvents,
    ArmAvailEvent(usize),
    SetPollActive(bool),
    FenceSeqCst,
    HasPendingAvail(usize),
    Sleep,
}

/// Schedule-enumerating `PollSleepOps` driving the real
/// `WorkerPoller::transition_to_sleep_with_ops` against real
/// `SplitRing::push_avail_and_should_notify` + `notify_worker_if_sleeping`.
///
/// Uses the default `PollSleepOps::wake_pending() == false` (matching
/// production `FramePollBackend`), and buffers `used.avail_event` and
/// `poll_active` until `fence_seq_cst()` executes so missing/misordered fences
/// are immediately exposed!
struct EnumWorkerOps<'a> {
    arenas: [&'a MockArenaView; 2],
    dev_rings: [&'a DeviceSplitRing; 2],
    guest_rings: RefCell<[&'a mut SplitRing; 2]>,
    pending_events: AtomicU32,
    poll_active_mem: AtomicU32,
    poll_active_buf: Cell<Option<bool>>,
    avail_event_buf: Cell<[Option<u16>; 2]>,
    ipi_pending: Cell<bool>,
    halted: Cell<bool>,
    /// Index of callback where each agent (0, 1) injects (`None` = never inject).
    inject_at: [Option<usize>; 2],
    callback_idx: Cell<usize>,
    log: RefCell<Vec<WorkerLogOp>>,
    take_events_count: Cell<usize>,
    sleep_called: Cell<bool>,
}

impl<'a> EnumWorkerOps<'a> {
    fn new(
        arenas: [&'a MockArenaView; 2],
        dev_rings: [&'a DeviceSplitRing; 2],
        guest_rings: [&'a mut SplitRing; 2],
        inject_at: [Option<usize>; 2],
    ) -> Self {
        Self {
            arenas,
            dev_rings,
            guest_rings: RefCell::new(guest_rings),
            pending_events: AtomicU32::new(0),
            poll_active_mem: AtomicU32::new(1),
            poll_active_buf: Cell::new(None),
            avail_event_buf: Cell::new([None, None]),
            ipi_pending: Cell::new(false),
            halted: Cell::new(false),
            inject_at,
            callback_idx: Cell::new(0),
            log: RefCell::new(Vec::new()),
            take_events_count: Cell::new(0),
            sleep_called: Cell::new(false),
        }
    }

    fn flush_worker_buffers(&self) {
        if let Some(active) = self.poll_active_buf.take() {
            self.poll_active_mem
                .store(u32::from(active), Ordering::Release);
        }
        let mut evs = self.avail_event_buf.get();
        for (i, ev_opt) in evs.iter_mut().enumerate() {
            if let Some(ev) = ev_opt.take() {
                self.dev_rings[i]
                    .write_avail_event(self.arenas[i], ev)
                    .unwrap();
            }
        }
        self.avail_event_buf.set(evs);
    }

    fn maybe_inject(&self) {
        let cb = self.callback_idx.get();
        self.callback_idx.set(cb + 1);
        for (slot, &when) in self.inject_at.iter().enumerate() {
            if when == Some(cb) {
                let mut rings = self.guest_rings.borrow_mut();
                let gr = &mut rings[slot];
                let head = gr.alloc_desc().unwrap();
                gr.write_desc(
                    self.arenas[slot],
                    head,
                    Desc {
                        addr: self.dev_rings[slot].data_region().offset as u64,
                        len: 512,
                        flags: 0,
                        next: 0,
                    },
                )
                .unwrap();
                // Real guest publish + real `notify_worker_if_sleeping` reading
                // the memory-visible `poll_active_mem` (stale if worker omitted
                // or delayed `fence_seq_cst`!).
                let should_notify = gr
                    .push_avail_and_should_notify(self.arenas[slot], head)
                    .unwrap();
                if should_notify
                    && notify_worker_if_sleeping(
                        &self.pending_events,
                        P0_EV_AGENT_DOORBELL,
                        &self.poll_active_mem,
                    )
                {
                    self.ipi_pending.set(true);
                }
            }
        }
    }
}

impl PollSleepOps for EnumWorkerOps<'_> {
    fn ring_count(&self) -> usize {
        2
    }

    fn take_pending_events(&mut self) -> u32 {
        self.maybe_inject();
        self.log.borrow_mut().push(WorkerLogOp::TakePendingEvents);
        self.take_events_count.set(self.take_events_count.get() + 1);
        self.pending_events.swap(0, Ordering::AcqRel)
    }

    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
        self.maybe_inject();
        self.log
            .borrow_mut()
            .push(WorkerLogOp::ArmAvailEvent(ring_index));
        let mut evs = self.avail_event_buf.get();
        evs[ring_index] = Some(self.dev_rings[ring_index].last_avail_idx());
        self.avail_event_buf.set(evs);
        Ok(())
    }

    fn set_poll_active(&mut self, active: bool) {
        self.maybe_inject();
        self.log
            .borrow_mut()
            .push(WorkerLogOp::SetPollActive(active));
        if active {
            self.poll_active_mem.store(1, Ordering::Release);
            self.poll_active_buf.set(None);
        } else {
            // Buffer clear until `fence_seq_cst()` runs.
            self.poll_active_buf.set(Some(false));
        }
    }

    fn fence_seq_cst(&mut self) {
        self.maybe_inject();
        self.log.borrow_mut().push(WorkerLogOp::FenceSeqCst);
        self.flush_worker_buffers();
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
        self.maybe_inject();
        self.log
            .borrow_mut()
            .push(WorkerLogOp::HasPendingAvail(ring_index));
        self.dev_rings[ring_index]
            .has_pending_avail(self.arenas[ring_index])
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    // Intentionally inherits default `wake_pending(&mut self) -> false`
    // matching production `FramePollBackend`.

    fn sleep(&mut self) {
        self.maybe_inject();
        self.log.borrow_mut().push(WorkerLogOp::Sleep);
        self.sleep_called.set(true);
        // Host model of `cvm-hv` `PollOrHalt` (`CLI; check pending_events; STI; HLT`):
        // halts only if no event bit is pending and no IPI has already arrived.
        let pending = self.pending_events.load(Ordering::Acquire);
        if pending == 0 && !self.ipi_pending.get() {
            self.halted.set(true);
        }
    }

    fn monotonic_ns(&self) -> u64 {
        HOT_WINDOW_NS
    }
}

#[test]
fn production_poll_to_sleep_schedule_enumeration_and_op_conformance() {
    let mut schedules = 0usize;
    let mut halted_count = 0usize;
    let mut aborted_count = 0usize;
    let mut event_aborts = 0usize;
    let mut saw_clean_log = false;

    // 9 callback positions (0..=8 covering before each of the 8 ops + after Sleep).
    // Enumerate every combination of (inject_a0, inject_a1) across all 100 pairs
    // (None or callback 0..=8 for each of the two agents!).
    let choices: &[Option<usize>] = &[
        None,
        Some(0),
        Some(1),
        Some(2),
        Some(3),
        Some(4),
        Some(5),
        Some(6),
        Some(7),
        Some(8),
    ];

    let frame = MockP0Frame::with_partition_ids(0, &[1, 2], STATIC_DMA_ARENA_SIZE).unwrap();
    let a0 = frame.clone_agent_arena(1).unwrap();
    let a1 = frame.clone_agent_arena(2).unwrap();
    let mut g0 = SplitRing::init_from_region(VIRTIO_BLK_RING, &a0).unwrap();
    let mut g1 = SplitRing::init_from_region(VIRTIO_NET_TX_RING, &a1).unwrap();
    let mut d0 =
        DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA).unwrap();
    let mut d1 =
        DeviceSplitRing::from_regions(2, EV_VIRTIO_NET, VIRTIO_NET_TX_RING, VIRTIO_NET_TX_DATA)
            .unwrap();

    for &inj0 in choices {
        for &inj1 in choices {
            g0.reset(&a0).unwrap();
            g1.reset(&a1).unwrap();
            d0.reset();
            d1.reset();

            // Prime stale `used.avail_event = 0x0004` on both rings (hot-poll suppression).
            a0.store_u16_release(
                VIRTIO_BLK_RING.offset + VRING_USED_AVAIL_EVENT_OFFSET,
                STALE_EVENT_IDX,
            )
            .unwrap();
            a1.store_u16_release(
                VIRTIO_NET_TX_RING.offset + VRING_USED_AVAIL_EVENT_OFFSET,
                STALE_EVENT_IDX,
            )
            .unwrap();

            let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
            ctx.set_poll_active(true);
            let mut poller = WorkerPoller::new(0);
            let mut ops =
                EnumWorkerOps::new([&a0, &a1], [&d0, &d1], [&mut g0, &mut g1], [inj0, inj1]);

            let outcome = poller
                .transition_to_sleep_with_ops(&mut ctx, &mut ops, HOT_WINDOW_NS)
                .unwrap();
            schedules += 1;

            // Strict Step 1 invariant: `take_pending_events` is called strictly ONCE.
            assert_eq!(
                ops.take_events_count.get(),
                1,
                "take_pending_events called {} times on schedule ({inj0:?}, {inj1:?})",
                ops.take_events_count.get()
            );

            // Op-order conformance when neither agent injected (clean sleep path).
            if inj0.is_none() && inj1.is_none() {
                saw_clean_log = true;
                assert_eq!(
                    *ops.log.borrow(),
                    vec![
                        WorkerLogOp::TakePendingEvents,
                        WorkerLogOp::ArmAvailEvent(0),
                        WorkerLogOp::ArmAvailEvent(1),
                        WorkerLogOp::SetPollActive(false),
                        WorkerLogOp::FenceSeqCst,
                        WorkerLogOp::HasPendingAvail(0),
                        WorkerLogOp::HasPendingAvail(1),
                        WorkerLogOp::Sleep,
                        WorkerLogOp::SetPollActive(true),
                    ]
                );
            }

            // Core no-lost-doorbell safety property:
            // If `WorkerPoller` entered `Halted` inside `sleep()` with no pending IPI
            // (ignoring injections that occurred *after* `sleep()` in callback 8,
            // which wake the halted worker via IPI on real x86), neither ring may
            // carry unconsumed available descriptors.
            if ops.halted.get() && !ops.ipi_pending.get() {
                halted_count += 1;
                let pending0 = d0.has_pending_avail(&a0).unwrap();
                let pending1 = d1.has_pending_avail(&a1).unwrap();
                assert!(
                    !pending0 && !pending1,
                    "LOST DOORBELL in production WorkerPoller on schedule ({inj0:?}, {inj1:?}): \
                     pending0={pending0} pending1={pending1} log={:?}",
                    *ops.log.borrow()
                );
            }

            match outcome {
                PollStepOutcome::EventsPending { .. } => event_aborts += 1,
                PollStepOutcome::SleepAborted { .. } => aborted_count += 1,
                PollStepOutcome::SleptAndWoke { .. } => {}
                other => panic!("unexpected outcome: {other:?}"),
            }
            // On return from transition_to_sleep_with_ops, `poll_active` MUST be restored.
            assert!(ctx.poll_active());
            assert_eq!(ops.poll_active_mem.load(Ordering::Acquire), 1);
        }
    }

    // Also test Step 1 (`EventsPending`) directly with pre-armed `pending_events`.
    {
        g0.reset(&a0).unwrap();
        g1.reset(&a1).unwrap();
        d0.reset();
        d1.reset();
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        ctx.set_poll_active(true);
        let mut poller = WorkerPoller::new(0);
        let mut ops = EnumWorkerOps::new([&a0, &a1], [&d0, &d1], [&mut g0, &mut g1], [None, None]);
        ops.pending_events
            .store(P0_EV_AGENT_DOORBELL, Ordering::Release);
        let outcome = poller
            .transition_to_sleep_with_ops(&mut ctx, &mut ops, HOT_WINDOW_NS)
            .unwrap();
        assert!(matches!(outcome, PollStepOutcome::EventsPending { .. }));
        assert_eq!(ops.take_events_count.get(), 1);
        assert_eq!(*ops.log.borrow(), vec![WorkerLogOp::TakePendingEvents]);
        event_aborts += 1;
    }

    assert!(saw_clean_log);
    assert_eq!(schedules, 100);
    assert!(halted_count > 0 && aborted_count > 0 && event_aborts > 0);
}

#[test]
fn production_used_event_recheck_schedule_enumeration_and_op_conformance() {
    let base = VIRTIO_BLK_RING.offset;
    let used_event_off = base + VRING_AVAIL_USED_EVENT_OFFSET;
    let used_idx_off = base + VRING_USED_IDX_OFFSET;

    let mut halted_ok = 0usize;
    let mut work_pending = 0usize;
    let mut event_woke = 0usize;

    // Enumerate device completion (`complete_used_and_notify`) arriving at every
    // single DMA operation boundary of `SplitRing::recheck_used_event_before_halt`,
    // with `avail.used_event` buffered until `fence_seq_cst()`!
    for inject_at in 0..=4usize {
        let mut frame = MockP0Frame::with_partition_ids(0, &[1], STATIC_DMA_ARENA_SIZE).unwrap();
        let backing = frame.clone_agent_arena(1).unwrap();
        let mut guest = SplitRing::init_from_region(VIRTIO_BLK_RING, &backing).unwrap();
        let mut dev =
            DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
                .unwrap();

        // Prime stale `avail.used_event = 0x0004` (hot-polling suppresses completion event).
        backing
            .store_u16_release(used_event_off, STALE_EVENT_IDX)
            .unwrap();

        // Submit 1 request so device has an in-flight descriptor to complete.
        let head = guest.alloc_desc().unwrap();
        guest
            .write_desc(
                &backing,
                head,
                Desc {
                    addr: VIRTIO_BLK_DATA.offset as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
        guest.push_avail(&backing, head).unwrap();
        let popped = dev.pop_avail(&backing).unwrap().unwrap();
        assert_eq!(popped.head(), head);

        let op_idx = Cell::new(0usize);
        let did_inject = Cell::new(false);
        let injected_event = Cell::new(false);
        let dev_cell = RefCell::new(dev);
        let frame_cell = RefCell::new(&mut frame);
        let buf_arena = BufferedArena::new(&backing, vec![used_event_off], true);

        buf_arena.set_hook(|_op, _ba| {
            let idx = op_idx.get();
            op_idx.set(idx + 1);
            if idx == inject_at && !did_inject.get() {
                did_inject.set(true);
                let mut f = frame_cell.borrow_mut();
                let mut injector = P0FrameEventInjector(*f);
                // Device reads `backing` directly — so if guest has not fenced
                // `avail.used_event` yet, device sees stale `0x0004`!
                let notified = dev_cell
                    .borrow_mut()
                    .complete_used_and_notify(&backing, head, 512, &mut injector)
                    .unwrap();
                injected_event.set(notified);
            }
        });

        let check = guest.recheck_used_event_before_halt(&buf_arena).unwrap();
        // Inject after load (index 3) if not yet triggered.
        if !did_inject.get() && inject_at >= 3 {
            did_inject.set(true);
            let mut f = frame_cell.borrow_mut();
            let mut injector = P0FrameEventInjector(*f);
            let notified = dev_cell
                .borrow_mut()
                .complete_used_and_notify(&backing, head, 512, &mut injector)
                .unwrap();
            injected_event.set(notified);
        }

        // Exact op-order conformance with production `recheck_used_event_before_halt`.
        assert_eq!(
            buf_arena.take_ops(),
            vec![
                DmaLogOp::StoreU16Release(used_event_off, 0),
                DmaLogOp::FenceSeqCst,
                DmaLogOp::LoadU16Acquire(used_idx_off),
            ]
        );

        let dev_used = dev_cell.borrow().used_idx();
        let guest_used = guest.last_used_idx();
        match check {
            HaltCheck::SafeToHalt => {
                if injected_event.get() {
                    event_woke += 1;
                } else {
                    halted_ok += 1;
                    // No-lost-completion invariant: halted without injected event
                    // implies no unconsumed completion exists.
                    assert_eq!(
                        dev_used, guest_used,
                        "LOST COMPLETION in production recheck_used_event_before_halt at inject_at={inject_at}: \
                         dev_used={dev_used} guest_used={guest_used}"
                    );
                }
            }
            HaltCheck::WorkPending { .. } => {
                work_pending += 1;
            }
        }
    }

    assert!(work_pending > 0 && event_woke > 0 && halted_ok == 0);
}

#[test]
fn production_guest_publish_schedule_enumeration_and_op_conformance() {
    let base = VIRTIO_BLK_RING.offset;
    let avail_idx_off = base + VRING_AVAIL_IDX_OFFSET;
    let avail_event_off = base + VRING_USED_AVAIL_EVENT_OFFSET;

    let mut notified_count = 0usize;
    let mut aborted_by_recheck = 0usize;

    // Enumerate the worker executing arm_avail_event -> set_poll_active(false) ->
    // fence -> recheck avail.idx at every DMA operation boundary of
    // `SplitRing::push_avail_and_should_notify`, with `avail.idx` buffered until
    // `fence_seq_cst()`!
    for inject_at in 0..=4usize {
        let frame = MockP0Frame::with_partition_ids(0, &[1], STATIC_DMA_ARENA_SIZE).unwrap();
        let backing = frame.clone_agent_arena(1).unwrap();
        let mut guest = SplitRing::init_from_region(VIRTIO_BLK_RING, &backing).unwrap();
        let dev = DeviceSplitRing::from_regions(1, EV_VIRTIO_BLK, VIRTIO_BLK_RING, VIRTIO_BLK_DATA)
            .unwrap();

        // Prime stale `used.avail_event = 0x0004`.
        backing
            .store_u16_release(avail_event_off, STALE_EVENT_IDX)
            .unwrap();

        let head = guest.alloc_desc().unwrap();
        guest
            .write_desc(
                &backing,
                head,
                Desc {
                    addr: VIRTIO_BLK_DATA.offset as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();

        let op_idx = Cell::new(0usize);
        let worker_halted = Cell::new(false);
        let worker_ran = Cell::new(false);
        let buf_arena = BufferedArena::new(&backing, vec![avail_idx_off], true);

        buf_arena.set_hook(|_op, _ba| {
            let idx = op_idx.get();
            op_idx.set(idx + 1);
            if idx == inject_at && !worker_ran.get() {
                worker_ran.set(true);
                // Worker arms `used.avail_event = 0`, fences, and rechecks `backing`
                // (cannot see guest's un-flushed `avail.idx`!).
                dev.arm_avail_event(&backing).unwrap();
                core::sync::atomic::fence(Ordering::SeqCst);
                if !dev.has_pending_avail(&backing).unwrap() {
                    worker_halted.set(true);
                }
            }
        });

        let should_notify = guest
            .push_avail_and_should_notify(&buf_arena, head)
            .unwrap();
        if !worker_ran.get() {
            worker_ran.set(true);
            dev.arm_avail_event(&backing).unwrap();
            core::sync::atomic::fence(Ordering::SeqCst);
            if !dev.has_pending_avail(&backing).unwrap() {
                worker_halted.set(true);
            }
        }

        // No-lost-doorbell invariant checked first so a missing fence reports
        // `LOST DOORBELL` directly before the op-order conformance check.
        if worker_halted.get() {
            assert!(
                should_notify,
                "LOST DOORBELL in production push_avail_and_should_notify at inject_at={inject_at}: \
                 worker halted while guest suppressed notify"
            );
            notified_count += 1;
        } else {
            aborted_by_recheck += 1;
        }

        // Confirm `avail_idx_off` store, `FenceSeqCst`, and `avail_event_off` load order.
        let ops = buf_arena.take_ops();
        let store_pos = ops
            .iter()
            .position(|&o| o == DmaLogOp::StoreU16Release(avail_idx_off, 1))
            .expect("avail.idx stored");
        let fence_pos = ops[store_pos + 1..]
            .iter()
            .position(|&o| o == DmaLogOp::FenceSeqCst)
            .map(|p| store_pos + 1 + p)
            .expect("fence after avail.idx store");
        let load_pos = ops[fence_pos + 1..]
            .iter()
            .position(|&o| o == DmaLogOp::LoadU16Acquire(avail_event_off))
            .map(|p| fence_pos + 1 + p)
            .expect("avail_event load after fence");
        assert!(store_pos < fence_pos && fence_pos < load_pos);
        assert_eq!(buf_arena.read_backing_u16(avail_idx_off), 1);
    }

    assert!(notified_count > 0 && aborted_by_recheck > 0);
}

// ============================================================================
// Layer 2A: Exhaustive Two-Worker × Four-Agent Sleep Model (IO03 + VG02)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SleepMutants {
    shared_poll_active: bool,
    misroute_agent3_to_worker0: bool,
    missing_worker_fence: bool,
    missing_guest_publish_fence: bool,
    missing_dma_notify_fence: bool,
    late_pending_events_clear: bool,
    skip_arm_avail_event: bool,
    skip_recheck_ring1: bool,
    skip_entire_step4_recheck: bool,
    fence_before_clear_poll_active: bool,
    clear_poll_active_before_arming: bool,
    drop_ipi: bool,
}

impl SleepMutants {
    const SOUND: Self = Self {
        shared_poll_active: false,
        misroute_agent3_to_worker0: false,
        missing_worker_fence: false,
        missing_guest_publish_fence: false,
        missing_dma_notify_fence: false,
        late_pending_events_clear: false,
        skip_arm_avail_event: false,
        skip_recheck_ring1: false,
        skip_entire_step4_recheck: false,
        fence_before_clear_poll_active: false,
        clear_poll_active_before_arming: false,
        drop_ipi: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WorkerPc {
    Polling,
    TakePending,
    ArmAvailEvent(u8),
    ClearPollActive,
    Fence,
    RecheckAvail(u8),
    PollOrHalt,
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AgentPc {
    Idle,
    AvailFence,
    CheckAvailEvent,
    NotifySetPending,
    NotifyFence,
    NotifyReadPollActive,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WorkerState {
    pc: WorkerPc,
    poll_active_local: bool,
    poll_active_mem: bool,
    poll_active_buf: Option<bool>,
    /// Coalesced `P0_EV_AGENT_DOORBELL` bit in the shared `pending_events` word.
    pending_events_mem: bool,
    /// Notifier CPU's un-flushed store to `pending_events` (only populated when
    /// `missing_dma_notify_fence` is active; note production `fetch_or` is a
    /// full barrier on x86). Flushed only by the notifier CPU, NEVER by the
    /// worker's own `Fence`!
    pending_events_buf: bool,
    /// Latched hardware IPI (`HLT` wakes iff true). Model latches across cycles
    /// until `PollOrHalt` consumes it; real x86 delivers immediately when IF=1.
    ipi_pending: bool,
    last_avail_idx: [u16; 2],
    avail_event_buf: [Option<u16>; 2],
    abort_sleep: bool,
}

impl WorkerState {
    const fn new() -> Self {
        Self {
            pc: WorkerPc::Polling,
            poll_active_local: true,
            poll_active_mem: true,
            poll_active_buf: None,
            pending_events_mem: false,
            pending_events_buf: false,
            ipi_pending: false,
            last_avail_idx: [START_IDX; 2],
            avail_event_buf: [None; 2],
            abort_sleep: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AgentState {
    pc: AgentPc,
    avail_idx_local: u16,
    avail_idx_mem: u16,
    avail_idx_buf: Option<u16>,
    last_avail_notified: u16,
    avail_event_mem: u16,
    published: u8,
    /// Whether the most recent publish has finished its notify decision
    /// (allowing intermediate loss detection even when `published < budget`).
    notify_finished: bool,
    notified_worker: u8,
}

impl AgentState {
    const fn new(idle: bool) -> Self {
        Self {
            pc: if idle { AgentPc::Done } else { AgentPc::Idle },
            avail_idx_local: START_IDX,
            avail_idx_mem: START_IDX,
            avail_idx_buf: None,
            last_avail_notified: START_IDX,
            avail_event_mem: STALE_EVENT_IDX,
            published: 0,
            notify_finished: true,
            notified_worker: 0,
        }
    }
}

/// Two-worker system state with per-worker `VcpuSharedState.pending_events` and
/// a shared static `cvm-hv` agent-to-worker routing table looked up by every
/// `DmaNotify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TwoWorkerState<const W: usize, const A: usize> {
    workers: [WorkerState; W],
    agents: [AgentState; A],
    /// Static routing table mapping each agent index to its serving worker ID.
    routing_table: [u8; A],
    shared_poll_active_mem: bool,
    shared_poll_active_buf: Option<bool>,
}

#[inline]
const fn static_route<const W: usize>(agent_idx: usize) -> (usize, usize) {
    if W == 1 {
        (0, agent_idx)
    } else {
        (agent_idx / 2, agent_idx % 2)
    }
}

#[inline]
const fn ring_agent_idx<const W: usize>(worker_idx: usize, ring_slot: usize) -> usize {
    if W == 1 {
        ring_slot
    } else {
        worker_idx * 2 + ring_slot
    }
}

fn check_sleep_invariant<const W: usize, const A: usize>(
    state: &TwoWorkerState<W, A>,
) -> Option<String> {
    for (w_idx, w) in state.workers.iter().enumerate() {
        if w.pc != WorkerPc::Halted || w.ipi_pending {
            continue;
        }
        // Check BOTH `AgentPc::Done` and `AgentPc::Idle` with `notify_finished`,
        // catching intermediate lost doorbells on multi-publish budgets immediately.
        for (a_idx, a) in state.agents.iter().enumerate() {
            let (owner, slot) = static_route::<W>(a_idx);
            if owner != w_idx {
                continue;
            }
            if matches!(a.pc, AgentPc::Done | AgentPc::Idle)
                && a.notify_finished
                && a.avail_idx_local != w.last_avail_idx[slot]
            {
                return Some(format!(
                    "LOST DOORBELL: worker W{w_idx} halted with no IPI while routed agent A{a_idx} \
                     is {:?} (published={}) with avail_idx_local={:#06x} (mem={:#06x}) != \
                     last_avail_idx={:#06x} (avail_event_mem={:#06x}, pending_events_mem={}, pending_events_buf={})",
                    a.pc,
                    a.published,
                    a.avail_idx_local,
                    a.avail_idx_mem,
                    w.last_avail_idx[slot],
                    a.avail_event_mem,
                    w.pending_events_mem,
                    w.pending_events_buf,
                ));
            }
        }
    }
    None
}

fn is_sleep_terminal<const W: usize, const A: usize>(state: &TwoWorkerState<W, A>) -> bool {
    let workers_quiescent = state.workers.iter().all(|w| {
        w.pc == WorkerPc::Halted
            && !w.ipi_pending
            && w.poll_active_buf.is_none()
            && !w.pending_events_buf
            && w.avail_event_buf.iter().all(Option::is_none)
    });
    let agents_quiescent = state
        .agents
        .iter()
        .all(|a| a.pc == AgentPc::Done && a.avail_idx_buf.is_none());
    workers_quiescent && agents_quiescent && state.shared_poll_active_buf.is_none()
}

/// Flushes strictly the **worker** CPU's own store buffers (`poll_active`,
/// `used.avail_event`). Never flushes the notifier CPU's `pending_events_buf`!
fn flush_worker_buffers<const W: usize, const A: usize>(
    state: &mut TwoWorkerState<W, A>,
    w_idx: usize,
    mutants: SleepMutants,
) {
    if mutants.shared_poll_active {
        if let Some(val) = state.shared_poll_active_buf.take() {
            state.shared_poll_active_mem = val;
        }
    } else if let Some(val) = state.workers[w_idx].poll_active_buf.take() {
        state.workers[w_idx].poll_active_mem = val;
    }
    for slot in 0..2 {
        let a_idx = ring_agent_idx::<W>(w_idx, slot);
        if a_idx < A {
            if let Some(ev) = state.workers[w_idx].avail_event_buf[slot].take() {
                state.agents[a_idx].avail_event_mem = ev;
            }
        }
    }
}

fn set_poll_active_buffered<const W: usize, const A: usize>(
    state: &mut TwoWorkerState<W, A>,
    w_idx: usize,
    val: bool,
    mutants: SleepMutants,
) {
    state.workers[w_idx].poll_active_local = val;
    if mutants.shared_poll_active {
        if val {
            state.shared_poll_active_mem = true;
            state.shared_poll_active_buf = None;
        } else {
            state.shared_poll_active_buf = Some(false);
        }
    } else if val {
        state.workers[w_idx].poll_active_mem = true;
        state.workers[w_idx].poll_active_buf = None;
    } else {
        state.workers[w_idx].poll_active_buf = Some(false);
    }
}

fn read_poll_active_mem<const W: usize, const A: usize>(
    state: &TwoWorkerState<W, A>,
    w_idx: usize,
    mutants: SleepMutants,
) -> bool {
    if mutants.shared_poll_active {
        state.shared_poll_active_mem
    } else {
        state.workers[w_idx].poll_active_mem
    }
}

fn sleep_successors<const W: usize, const A: usize>(
    state: &TwoWorkerState<W, A>,
    agent_budgets: [u8; A],
    mutants: SleepMutants,
    model_store_buffers: bool,
    out: &mut Vec<TwoWorkerState<W, A>>,
) {
    // 1. Nondeterministic store-buffer flushes (PSO-sound over-approximation of x86-TSO).
    if model_store_buffers {
        for a_idx in 0..A {
            if let Some(val) = state.agents[a_idx].avail_idx_buf {
                let mut next = *state;
                next.agents[a_idx].avail_idx_mem = val;
                next.agents[a_idx].avail_idx_buf = None;
                out.push(next);
            }
        }
        if mutants.shared_poll_active {
            if let Some(val) = state.shared_poll_active_buf {
                let mut next = *state;
                next.shared_poll_active_mem = val;
                next.shared_poll_active_buf = None;
                out.push(next);
            }
        }
        for w_idx in 0..W {
            if let Some(val) = state.workers[w_idx].poll_active_buf {
                let mut next = *state;
                next.workers[w_idx].poll_active_mem = val;
                next.workers[w_idx].poll_active_buf = None;
                out.push(next);
            }
            for slot in 0..2 {
                if let Some(ev) = state.workers[w_idx].avail_event_buf[slot] {
                    let a_idx = ring_agent_idx::<W>(w_idx, slot);
                    let mut next = *state;
                    next.agents[a_idx].avail_event_mem = ev;
                    next.workers[w_idx].avail_event_buf[slot] = None;
                    out.push(next);
                }
            }
            if state.workers[w_idx].pending_events_buf {
                let mut next = *state;
                next.workers[w_idx].pending_events_mem = true;
                next.workers[w_idx].pending_events_buf = false;
                out.push(next);
            }
        }
    }

    // 2. Worker transitions.
    for w_idx in 0..W {
        let w = state.workers[w_idx];
        match w.pc {
            WorkerPc::Polling => {
                let mut found = false;
                let mut next_drain = *state;
                for slot in 0..2 {
                    let a_idx = ring_agent_idx::<W>(w_idx, slot);
                    if next_drain.agents[a_idx].avail_idx_mem
                        != next_drain.workers[w_idx].last_avail_idx[slot]
                    {
                        next_drain.workers[w_idx].last_avail_idx[slot] =
                            next_drain.agents[a_idx].avail_idx_mem;
                        found = true;
                    }
                }
                if found {
                    out.push(next_drain);
                } else {
                    let mut next = *state;
                    next.workers[w_idx].pc = WorkerPc::TakePending;
                    out.push(next);
                }
            }
            WorkerPc::TakePending => {
                let mut next = *state;
                let had_events = next.workers[w_idx].pending_events_mem;
                next.workers[w_idx].pending_events_mem = false;
                if had_events {
                    next.workers[w_idx].pc = WorkerPc::Polling;
                } else {
                    next.workers[w_idx].abort_sleep = false;
                    next.workers[w_idx].pc = if mutants.clear_poll_active_before_arming {
                        WorkerPc::ClearPollActive
                    } else {
                        WorkerPc::ArmAvailEvent(0)
                    };
                }
                out.push(next);
            }
            WorkerPc::ArmAvailEvent(slot) => {
                let slot_usize = slot as usize;
                let a_idx = ring_agent_idx::<W>(w_idx, slot_usize);
                let mut next = *state;
                if !mutants.skip_arm_avail_event {
                    let armed = next.workers[w_idx].last_avail_idx[slot_usize];
                    if model_store_buffers {
                        next.workers[w_idx].avail_event_buf[slot_usize] = Some(armed);
                    } else {
                        next.agents[a_idx].avail_event_mem = armed;
                    }
                }
                next.workers[w_idx].pc = if slot == 0 {
                    WorkerPc::ArmAvailEvent(1)
                } else if mutants.clear_poll_active_before_arming
                    || mutants.fence_before_clear_poll_active
                {
                    WorkerPc::Fence
                } else {
                    WorkerPc::ClearPollActive
                };
                out.push(next);
            }
            WorkerPc::ClearPollActive => {
                let mut next = *state;
                if model_store_buffers {
                    set_poll_active_buffered(&mut next, w_idx, false, mutants);
                } else {
                    next.workers[w_idx].poll_active_local = false;
                    if mutants.shared_poll_active {
                        next.shared_poll_active_mem = false;
                    } else {
                        next.workers[w_idx].poll_active_mem = false;
                    }
                }
                next.workers[w_idx].pc = if mutants.clear_poll_active_before_arming {
                    WorkerPc::ArmAvailEvent(0)
                } else if mutants.fence_before_clear_poll_active {
                    if mutants.skip_entire_step4_recheck {
                        WorkerPc::PollOrHalt
                    } else {
                        WorkerPc::RecheckAvail(0)
                    }
                } else {
                    WorkerPc::Fence
                };
                out.push(next);
            }
            WorkerPc::Fence => {
                let mut next = *state;
                if !mutants.missing_worker_fence {
                    flush_worker_buffers(&mut next, w_idx, mutants);
                }
                next.workers[w_idx].pc = if mutants.fence_before_clear_poll_active {
                    WorkerPc::ClearPollActive
                } else if mutants.skip_entire_step4_recheck {
                    WorkerPc::PollOrHalt
                } else {
                    WorkerPc::RecheckAvail(0)
                };
                out.push(next);
            }
            WorkerPc::RecheckAvail(slot) => {
                let mut next = *state;
                let slot_usize = slot as usize;
                let a_idx = ring_agent_idx::<W>(w_idx, slot_usize);
                let check_this_ring = !(mutants.skip_recheck_ring1 && slot == 1);
                if check_this_ring
                    && next.agents[a_idx].avail_idx_mem
                        != next.workers[w_idx].last_avail_idx[slot_usize]
                {
                    next.workers[w_idx].abort_sleep = true;
                }
                if slot == 0 {
                    next.workers[w_idx].pc = WorkerPc::RecheckAvail(1);
                } else if next.workers[w_idx].abort_sleep {
                    next.workers[w_idx].abort_sleep = false;
                    set_poll_active_buffered(&mut next, w_idx, true, mutants);
                    next.workers[w_idx].pc = WorkerPc::Polling;
                } else {
                    next.workers[w_idx].pc = WorkerPc::PollOrHalt;
                }
                out.push(next);
            }
            WorkerPc::PollOrHalt => {
                let mut next = *state;
                if mutants.late_pending_events_clear {
                    next.workers[w_idx].pending_events_mem = false;
                }
                if next.workers[w_idx].pending_events_mem || next.workers[w_idx].ipi_pending {
                    next.workers[w_idx].ipi_pending = false;
                    set_poll_active_buffered(&mut next, w_idx, true, mutants);
                    next.workers[w_idx].pc = WorkerPc::Polling;
                } else {
                    if mutants.missing_worker_fence {
                        flush_worker_buffers(&mut next, w_idx, mutants);
                    }
                    next.workers[w_idx].pc = WorkerPc::Halted;
                }
                out.push(next);
            }
            WorkerPc::Halted => {
                if w.ipi_pending {
                    let mut next = *state;
                    next.workers[w_idx].ipi_pending = false;
                    set_poll_active_buffered(&mut next, w_idx, true, mutants);
                    next.workers[w_idx].pc = WorkerPc::Polling;
                    out.push(next);
                }
            }
        }
    }

    // 3. Agent transitions.
    for a_idx in 0..A {
        let a = state.agents[a_idx];
        match a.pc {
            AgentPc::Idle => {
                if a.published < agent_budgets[a_idx] {
                    let mut next = *state;
                    let new_idx = a.avail_idx_local.wrapping_add(1);
                    next.agents[a_idx].avail_idx_local = new_idx;
                    next.agents[a_idx].published += 1;
                    next.agents[a_idx].notify_finished = false;
                    if model_store_buffers {
                        next.agents[a_idx].avail_idx_buf = Some(new_idx);
                    } else {
                        next.agents[a_idx].avail_idx_mem = new_idx;
                    }
                    next.agents[a_idx].pc = AgentPc::AvailFence;
                    out.push(next);
                } else {
                    let mut next = *state;
                    next.agents[a_idx].pc = AgentPc::Done;
                    out.push(next);
                }
            }
            AgentPc::AvailFence => {
                let mut next = *state;
                if !mutants.missing_guest_publish_fence {
                    if let Some(val) = next.agents[a_idx].avail_idx_buf.take() {
                        next.agents[a_idx].avail_idx_mem = val;
                    }
                }
                next.agents[a_idx].pc = AgentPc::CheckAvailEvent;
                out.push(next);
            }
            AgentPc::CheckAvailEvent => {
                let mut next = *state;
                let old_idx = next.agents[a_idx].last_avail_notified;
                let new_idx = next.agents[a_idx].avail_idx_local;
                let avail_event = next.agents[a_idx].avail_event_mem;
                next.agents[a_idx].last_avail_notified = new_idx;
                if need_event_model(avail_event, new_idx, old_idx) {
                    // Look up serving worker in the shared static routing table.
                    next.agents[a_idx].notified_worker = next.routing_table[a_idx];
                    next.agents[a_idx].pc = AgentPc::NotifySetPending;
                } else {
                    next.agents[a_idx].notify_finished = true;
                    next.agents[a_idx].pc = if next.agents[a_idx].published < agent_budgets[a_idx] {
                        AgentPc::Idle
                    } else {
                        AgentPc::Done
                    };
                }
                out.push(next);
            }
            AgentPc::NotifySetPending => {
                let mut next = *state;
                let target = next.agents[a_idx].notified_worker as usize;
                if mutants.missing_dma_notify_fence && model_store_buffers {
                    next.workers[target].pending_events_buf = true;
                } else {
                    next.workers[target].pending_events_mem = true;
                }
                next.agents[a_idx].pc = AgentPc::NotifyFence;
                out.push(next);
            }
            AgentPc::NotifyFence => {
                let mut next = *state;
                let target = next.agents[a_idx].notified_worker as usize;
                if !mutants.missing_dma_notify_fence && next.workers[target].pending_events_buf {
                    next.workers[target].pending_events_mem = true;
                    next.workers[target].pending_events_buf = false;
                }
                next.agents[a_idx].pc = AgentPc::NotifyReadPollActive;
                out.push(next);
            }
            AgentPc::NotifyReadPollActive => {
                let mut next = *state;
                let target = next.agents[a_idx].notified_worker as usize;
                let active = read_poll_active_mem(&next, target, mutants);
                if should_wake_worker(active) && !mutants.drop_ipi {
                    next.workers[target].ipi_pending = true;
                }
                next.agents[a_idx].notify_finished = true;
                next.agents[a_idx].pc = if next.agents[a_idx].published < agent_budgets[a_idx] {
                    AgentPc::Idle
                } else {
                    AgentPc::Done
                };
                out.push(next);
            }
            AgentPc::Done => {}
        }
    }
}

fn explore_sleep_model<const W: usize, const A: usize>(
    agent_budgets: [u8; A],
    mutants: SleepMutants,
    model_store_buffers: bool,
) -> CheckReport {
    let workers = [WorkerState::new(); W];
    let mut agents = [AgentState::new(true); A];
    let mut routing_table = [0u8; A];
    for (i, agent) in agents.iter_mut().enumerate() {
        *agent = AgentState::new(agent_budgets[i] == 0);
        routing_table[i] = static_route::<W>(i).0 as u8;
    }
    if W == 2 && mutants.misroute_agent3_to_worker0 && A > 3 {
        routing_table[3] = 0;
    }
    let init = TwoWorkerState {
        workers,
        agents,
        routing_table,
        shared_poll_active_mem: true,
        shared_poll_active_buf: None,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut deadlocks = 0usize;
    let mut terminals = 0usize;
    let mut max_q = 1usize;
    let mut succ = Vec::with_capacity(24);

    while let Some(state) = queue.pop_front() {
        if let Some(msg) = check_sleep_invariant(&state) {
            return CheckReport {
                states_explored: visited.len(),
                transitions_explored: transitions,
                deadlocks_found: deadlocks,
                terminal_states: terminals,
                max_queue_depth: max_q,
                violation: Some(msg),
            };
        }

        succ.clear();
        sleep_successors(
            &state,
            agent_budgets,
            mutants,
            model_store_buffers,
            &mut succ,
        );
        if succ.is_empty() {
            terminals += 1;
            let unconsumed = (0..A).any(|a_idx| {
                let (w_idx, slot) = static_route::<W>(a_idx);
                state.agents[a_idx].avail_idx_local != state.workers[w_idx].last_avail_idx[slot]
            });
            if !is_sleep_terminal(&state) || unconsumed {
                deadlocks += 1;
                return CheckReport {
                    states_explored: visited.len(),
                    transitions_explored: transitions,
                    deadlocks_found: deadlocks,
                    terminal_states: terminals,
                    max_queue_depth: max_q,
                    violation: Some(format!(
                        "DEADLOCK: unconsumed={unconsumed}, state={state:?}"
                    )),
                };
            }
            continue;
        }

        for next in succ.drain(..) {
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
                if queue.len() > max_q {
                    max_q = queue.len();
                }
            }
        }
    }

    CheckReport {
        states_explored: visited.len(),
        transitions_explored: transitions,
        deadlocks_found: deadlocks,
        terminal_states: terminals,
        max_queue_depth: max_q,
        violation: None,
    }
}

// ============================================================================
// Layer 2B: Agent-Side `used_event` Mirror (Per-Queue `recheck_used_event_before_halt`)
// ============================================================================
//
// Models the **exact shipped per-queue sequence** of `SplitRing::recheck_used_event_before_halt`
// (`split_ring.rs:814-835`): for each queue `q` in order, `arm_used_event(q)` ->
// `fence_seq_cst` -> `load used.idx(q)` (no `take_pending` inside the per-queue
// helper; the caller contract in `ostd-hv` checks `pending_events` atomically
// inside `PollOrHalt` (`CLI; check pending_events; STI; HLT`)).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CompletionMutants {
    missing_agent_fence: bool,
    missing_worker_used_fence: bool,
    skip_arm_used_event: bool,
    skip_recheck_second_queue: bool,
    late_agent_pending_clear: bool,
}

impl CompletionMutants {
    const SOUND: Self = Self {
        missing_agent_fence: false,
        missing_worker_used_fence: false,
        skip_arm_used_event: false,
        skip_recheck_second_queue: false,
        late_agent_pending_clear: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CompletionWorkerPc {
    Idle,
    Fence,
    ReadUsedEvent,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CompletionAgentPc {
    Running,
    ArmUsedEvent(u8),
    Fence(u8),
    RecheckUsed(u8),
    PollOrHalt,
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CompletionWorkerState {
    pc: CompletionWorkerPc,
    used_idx_local: u16,
    used_idx_mem: u16,
    used_idx_buf: Option<u16>,
    last_used_notified: u16,
    published: u8,
}

impl CompletionWorkerState {
    const fn new(budget: u8) -> Self {
        Self {
            pc: if budget == 0 {
                CompletionWorkerPc::Done
            } else {
                CompletionWorkerPc::Idle
            },
            used_idx_local: START_IDX,
            used_idx_mem: START_IDX,
            used_idx_buf: None,
            last_used_notified: START_IDX,
            published: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CompletionState {
    queues: [CompletionWorkerState; 2],
    agent_pc: CompletionAgentPc,
    last_used_idx: [u16; 2],
    used_event_mem: [u16; 2],
    used_event_buf: [Option<u16>; 2],
    pending_events: bool,
    irq_pending: bool,
}

fn check_completion_invariant(state: &CompletionState) -> Option<String> {
    if state.agent_pc == CompletionAgentPc::Halted && !state.irq_pending {
        for (q, qw) in state.queues.iter().enumerate() {
            if qw.pc == CompletionWorkerPc::Done && qw.used_idx_local != state.last_used_idx[q] {
                return Some(format!(
                    "LOST COMPLETION: agent halted with no IRQ while queue Q{q} is Done \
                     with used_idx_local={:#06x} (mem={:#06x}) != last_used_idx={:#06x} \
                     (used_event_mem={:#06x}, pending_events={})",
                    qw.used_idx_local,
                    qw.used_idx_mem,
                    state.last_used_idx[q],
                    state.used_event_mem[q],
                    state.pending_events,
                ));
            }
        }
    }
    None
}

fn completion_successors(
    state: &CompletionState,
    budgets: [u8; 2],
    mutants: CompletionMutants,
    out: &mut Vec<CompletionState>,
) {
    // 1. Nondeterministic store-buffer flushes.
    for q in 0..2 {
        if let Some(val) = state.queues[q].used_idx_buf {
            let mut next = *state;
            next.queues[q].used_idx_mem = val;
            next.queues[q].used_idx_buf = None;
            out.push(next);
        }
        if let Some(ev) = state.used_event_buf[q] {
            let mut next = *state;
            next.used_event_mem[q] = ev;
            next.used_event_buf[q] = None;
            out.push(next);
        }
    }

    // 2. Worker completion publishing for both queues.
    for q in 0..2 {
        let qw = state.queues[q];
        match qw.pc {
            CompletionWorkerPc::Idle => {
                if qw.published < budgets[q] {
                    let mut next = *state;
                    let new_idx = qw.used_idx_local.wrapping_add(1);
                    next.queues[q].used_idx_local = new_idx;
                    next.queues[q].used_idx_buf = Some(new_idx);
                    next.queues[q].published += 1;
                    next.queues[q].pc = CompletionWorkerPc::Fence;
                    out.push(next);
                } else {
                    let mut next = *state;
                    next.queues[q].pc = CompletionWorkerPc::Done;
                    out.push(next);
                }
            }
            CompletionWorkerPc::Fence => {
                let mut next = *state;
                if !mutants.missing_worker_used_fence {
                    if let Some(val) = next.queues[q].used_idx_buf.take() {
                        next.queues[q].used_idx_mem = val;
                    }
                }
                next.queues[q].pc = CompletionWorkerPc::ReadUsedEvent;
                out.push(next);
            }
            CompletionWorkerPc::ReadUsedEvent => {
                let mut next = *state;
                let old_idx = next.queues[q].last_used_notified;
                let new_idx = next.queues[q].used_idx_local;
                let used_event = next.used_event_mem[q];
                next.queues[q].last_used_notified = new_idx;
                if need_event_model(used_event, new_idx, old_idx) {
                    next.pending_events = true;
                    next.irq_pending = true;
                }
                next.queues[q].pc = if next.queues[q].published < budgets[q] {
                    CompletionWorkerPc::Idle
                } else {
                    CompletionWorkerPc::Done
                };
                out.push(next);
            }
            CompletionWorkerPc::Done => {}
        }
    }

    // 3. Agent per-queue `recheck_used_event_before_halt` sequence.
    match state.agent_pc {
        CompletionAgentPc::Running => {
            let mut found = false;
            let mut next_drain = *state;
            for q in 0..2 {
                if next_drain.queues[q].used_idx_mem != next_drain.last_used_idx[q] {
                    next_drain.last_used_idx[q] = next_drain.queues[q].used_idx_mem;
                    found = true;
                }
            }
            if found {
                out.push(next_drain);
            } else {
                let mut next = *state;
                next.agent_pc = CompletionAgentPc::ArmUsedEvent(0);
                out.push(next);
            }
        }
        CompletionAgentPc::ArmUsedEvent(q) => {
            let mut next = *state;
            if !mutants.skip_arm_used_event {
                let armed = next.last_used_idx[q as usize];
                next.used_event_buf[q as usize] = Some(armed);
            }
            next.agent_pc = CompletionAgentPc::Fence(q);
            out.push(next);
        }
        CompletionAgentPc::Fence(q) => {
            let mut next = *state;
            if !mutants.missing_agent_fence {
                if let Some(ev) = next.used_event_buf[q as usize].take() {
                    next.used_event_mem[q as usize] = ev;
                }
            }
            next.agent_pc = CompletionAgentPc::RecheckUsed(q);
            out.push(next);
        }
        CompletionAgentPc::RecheckUsed(q) => {
            let mut next = *state;
            let check_this = !(mutants.skip_recheck_second_queue && q == 1);
            if check_this && next.queues[q as usize].used_idx_mem != next.last_used_idx[q as usize]
            {
                next.agent_pc = CompletionAgentPc::Running;
            } else if q == 0 {
                next.agent_pc = CompletionAgentPc::ArmUsedEvent(1);
            } else {
                next.agent_pc = CompletionAgentPc::PollOrHalt;
            }
            out.push(next);
        }
        CompletionAgentPc::PollOrHalt => {
            let mut next = *state;
            if mutants.late_agent_pending_clear {
                next.pending_events = false;
                next.irq_pending = false;
            }
            if next.pending_events || next.irq_pending {
                // Caller clears pending_events only when NOT halting.
                next.pending_events = false;
                next.irq_pending = false;
                next.agent_pc = CompletionAgentPc::Running;
            } else {
                next.agent_pc = CompletionAgentPc::Halted;
            }
            out.push(next);
        }
        CompletionAgentPc::Halted => {
            if state.irq_pending {
                let mut next = *state;
                next.pending_events = false;
                next.irq_pending = false;
                next.agent_pc = CompletionAgentPc::Running;
                out.push(next);
            }
        }
    }
}

fn explore_completion_model(budgets: [u8; 2], mutants: CompletionMutants) -> CheckReport {
    let init = CompletionState {
        queues: [
            CompletionWorkerState::new(budgets[0]),
            CompletionWorkerState::new(budgets[1]),
        ],
        agent_pc: CompletionAgentPc::Running,
        last_used_idx: [START_IDX; 2],
        used_event_mem: [STALE_EVENT_IDX; 2],
        used_event_buf: [None; 2],
        pending_events: false,
        irq_pending: false,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut deadlocks = 0usize;
    let mut terminals = 0usize;
    let mut max_q = 1usize;
    let mut succ = Vec::with_capacity(16);

    while let Some(state) = queue.pop_front() {
        if let Some(msg) = check_completion_invariant(&state) {
            return CheckReport {
                states_explored: visited.len(),
                transitions_explored: transitions,
                deadlocks_found: deadlocks,
                terminal_states: terminals,
                max_queue_depth: max_q,
                violation: Some(msg),
            };
        }

        succ.clear();
        completion_successors(&state, budgets, mutants, &mut succ);
        if succ.is_empty() {
            terminals += 1;
            let unconsumed =
                (0..2).any(|q| state.queues[q].used_idx_local != state.last_used_idx[q]);
            if unconsumed || state.agent_pc != CompletionAgentPc::Halted || state.irq_pending {
                deadlocks += 1;
                return CheckReport {
                    states_explored: visited.len(),
                    transitions_explored: transitions,
                    deadlocks_found: deadlocks,
                    terminal_states: terminals,
                    max_queue_depth: max_q,
                    violation: Some(format!(
                        "COMPLETION DEADLOCK: unconsumed={unconsumed}, state={state:?}"
                    )),
                };
            }
            continue;
        }

        for next in succ.drain(..) {
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
                if queue.len() > max_q {
                    max_q = queue.len();
                }
            }
        }
    }

    CheckReport {
        states_explored: visited.len(),
        transitions_explored: transitions,
        deadlocks_found: deadlocks,
        terminal_states: terminals,
        max_queue_depth: max_q,
        violation: None,
    }
}

// ============================================================================
// Layer 2C: Pure `DmaNotify` <-> `PollOrHalt` Store-Buffered Model (HV16+IO03)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PureNotifyMutants {
    missing_worker_fence: bool,
    missing_dma_notify_fence: bool,
    late_pending_clear: bool,
}

impl PureNotifyMutants {
    const SOUND: Self = Self {
        missing_worker_fence: false,
        missing_dma_notify_fence: false,
        late_pending_clear: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PureWorkerPc {
    ClearPollActive,
    Fence,
    PollOrHalt,
    Halted,
    Awake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PureNotifyPc {
    SetPending,
    Fence,
    ReadPollActive,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PureNotifyState {
    worker_pc: PureWorkerPc,
    poll_active_mem: bool,
    poll_active_buf: Option<bool>,
    pending_events_mem: bool,
    pending_events_buf: bool,
    ipi_pending: bool,
    notify_pc: PureNotifyPc,
}

fn explore_pure_dma_notify(mutants: PureNotifyMutants) -> CheckReport {
    let init = PureNotifyState {
        worker_pc: PureWorkerPc::ClearPollActive,
        poll_active_mem: true,
        poll_active_buf: None,
        pending_events_mem: false,
        pending_events_buf: false,
        ipi_pending: false,
        notify_pc: PureNotifyPc::SetPending,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut terminals = 0usize;
    let mut max_q = 1usize;
    let mut succ = Vec::with_capacity(8);

    while let Some(state) = queue.pop_front() {
        if state.worker_pc == PureWorkerPc::Halted
            && !state.ipi_pending
            && state.notify_pc == PureNotifyPc::Done
        {
            return CheckReport {
                states_explored: visited.len(),
                transitions_explored: transitions,
                deadlocks_found: 0,
                terminal_states: terminals,
                max_queue_depth: max_q,
                violation: Some(format!("LOST PURE DOORBELL: {state:?}")),
            };
        }

        succ.clear();
        if let Some(val) = state.poll_active_buf {
            let mut next = state;
            next.poll_active_mem = val;
            next.poll_active_buf = None;
            succ.push(next);
        }
        if state.pending_events_buf {
            let mut next = state;
            next.pending_events_mem = true;
            next.pending_events_buf = false;
            succ.push(next);
        }
        match state.worker_pc {
            PureWorkerPc::ClearPollActive => {
                let mut next = state;
                next.poll_active_buf = Some(false);
                next.worker_pc = PureWorkerPc::Fence;
                succ.push(next);
            }
            PureWorkerPc::Fence => {
                let mut next = state;
                if !mutants.missing_worker_fence {
                    if let Some(val) = next.poll_active_buf.take() {
                        next.poll_active_mem = val;
                    }
                }
                next.worker_pc = PureWorkerPc::PollOrHalt;
                succ.push(next);
            }
            PureWorkerPc::PollOrHalt => {
                let mut next = state;
                if mutants.late_pending_clear {
                    next.pending_events_mem = false;
                }
                if next.pending_events_mem || next.ipi_pending {
                    next.ipi_pending = false;
                    next.worker_pc = PureWorkerPc::Awake;
                } else {
                    next.worker_pc = PureWorkerPc::Halted;
                }
                succ.push(next);
            }
            PureWorkerPc::Halted => {
                if state.ipi_pending {
                    let mut next = state;
                    next.ipi_pending = false;
                    next.worker_pc = PureWorkerPc::Awake;
                    succ.push(next);
                }
            }
            PureWorkerPc::Awake => {}
        }
        match state.notify_pc {
            PureNotifyPc::SetPending => {
                let mut next = state;
                next.pending_events_buf = true;
                next.notify_pc = PureNotifyPc::Fence;
                succ.push(next);
            }
            PureNotifyPc::Fence => {
                let mut next = state;
                if !mutants.missing_dma_notify_fence && next.pending_events_buf {
                    next.pending_events_mem = true;
                    next.pending_events_buf = false;
                }
                next.notify_pc = PureNotifyPc::ReadPollActive;
                succ.push(next);
            }
            PureNotifyPc::ReadPollActive => {
                let mut next = state;
                if should_wake_worker(next.poll_active_mem) {
                    next.ipi_pending = true;
                }
                next.notify_pc = PureNotifyPc::Done;
                succ.push(next);
            }
            PureNotifyPc::Done => {}
        }

        if succ.is_empty() {
            terminals += 1;
            continue;
        }
        for next in succ.drain(..) {
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
                if queue.len() > max_q {
                    max_q = queue.len();
                }
            }
        }
    }

    CheckReport {
        states_explored: visited.len(),
        transitions_explored: transitions,
        deadlocks_found: 0,
        terminal_states: terminals,
        max_queue_depth: max_q,
        violation: None,
    }
}

// ============================================================================
// Layer 2D: Coupled Bidirectional Handshake (with Per-Direction Mutants)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BidirMutants {
    skip_arm_avail_event: bool,
    skip_arm_used_event: bool,
}

impl BidirMutants {
    const SOUND: Self = Self {
        skip_arm_avail_event: false,
        skip_arm_used_event: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BidirAgentPc {
    PublishAvail,
    AvailFence,
    ReadAvailEvent,
    NotifySetPending,
    NotifyFence,
    NotifyReadPollActive,
    DrainOrWait,
    ArmUsedEvent,
    UsedFence,
    RecheckUsed,
    PollOrHalt,
    Halted,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BidirWorkerPc {
    Polling,
    PublishUsed,
    UsedFence,
    ReadUsedEvent,
    TakePending,
    ArmAvailEvent,
    ClearPollActive,
    SleepFence,
    RecheckAvail,
    PollOrHalt,
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BidirPairState {
    worker_pc: BidirWorkerPc,
    poll_active_mem: bool,
    poll_active_buf: Option<bool>,
    worker_pending: bool,
    worker_ipi: bool,
    last_avail_idx: u16,
    avail_event_mem: u16,
    avail_event_buf: Option<u16>,
    used_idx_mem: u16,
    used_idx_buf: Option<u16>,
    last_used_notified: u16,

    agent_pc: BidirAgentPc,
    avail_idx_local: u16,
    avail_idx_mem: u16,
    avail_idx_buf: Option<u16>,
    used_idx_local: u16,
    last_avail_notified: u16,
    last_used_idx: u16,
    used_event_mem: u16,
    used_event_buf: Option<u16>,
    agent_pending: bool,
    agent_irq: bool,
    req_in_flight: bool,
    completed: bool,
}

impl BidirPairState {
    const fn new() -> Self {
        Self {
            worker_pc: BidirWorkerPc::Polling,
            poll_active_mem: true,
            poll_active_buf: None,
            worker_pending: false,
            worker_ipi: false,
            last_avail_idx: START_IDX,
            avail_event_mem: STALE_EVENT_IDX,
            avail_event_buf: None,
            used_idx_mem: START_IDX,
            used_idx_buf: None,
            last_used_notified: START_IDX,

            agent_pc: BidirAgentPc::PublishAvail,
            avail_idx_local: START_IDX,
            avail_idx_mem: START_IDX,
            avail_idx_buf: None,
            used_idx_local: START_IDX,
            last_avail_notified: START_IDX,
            last_used_idx: START_IDX,
            used_event_mem: STALE_EVENT_IDX,
            used_event_buf: None,
            agent_pending: false,
            agent_irq: false,
            req_in_flight: false,
            completed: false,
        }
    }
}

fn bidir_pair_successors(
    p: BidirPairState,
    model_store_buffers: bool,
    mutants: BidirMutants,
    out: &mut Vec<BidirPairState>,
) {
    if model_store_buffers {
        if let Some(val) = p.poll_active_buf {
            let mut next = p;
            next.poll_active_mem = val;
            next.poll_active_buf = None;
            out.push(next);
        }
        if let Some(ev) = p.avail_event_buf {
            let mut next = p;
            next.avail_event_mem = ev;
            next.avail_event_buf = None;
            out.push(next);
        }
        if let Some(val) = p.used_idx_buf {
            let mut next = p;
            next.used_idx_mem = val;
            next.used_idx_buf = None;
            out.push(next);
        }
        if let Some(val) = p.avail_idx_buf {
            let mut next = p;
            next.avail_idx_mem = val;
            next.avail_idx_buf = None;
            out.push(next);
        }
        if let Some(ev) = p.used_event_buf {
            let mut next = p;
            next.used_event_mem = ev;
            next.used_event_buf = None;
            out.push(next);
        }
    }

    match p.worker_pc {
        BidirWorkerPc::Polling => {
            if p.avail_idx_mem != p.last_avail_idx {
                let mut next = p;
                next.last_avail_idx = p.avail_idx_mem;
                next.worker_pc = BidirWorkerPc::PublishUsed;
                out.push(next);
            } else {
                let mut next = p;
                next.worker_pc = BidirWorkerPc::TakePending;
                out.push(next);
            }
        }
        BidirWorkerPc::PublishUsed => {
            let mut next = p;
            let new_idx = p.used_idx_local.wrapping_add(1);
            next.used_idx_local = new_idx;
            if model_store_buffers {
                next.used_idx_buf = Some(new_idx);
                next.worker_pc = BidirWorkerPc::UsedFence;
            } else {
                next.used_idx_mem = new_idx;
                next.worker_pc = BidirWorkerPc::ReadUsedEvent;
            }
            out.push(next);
        }
        BidirWorkerPc::UsedFence => {
            let mut next = p;
            if let Some(val) = next.used_idx_buf.take() {
                next.used_idx_mem = val;
            }
            next.worker_pc = BidirWorkerPc::ReadUsedEvent;
            out.push(next);
        }
        BidirWorkerPc::ReadUsedEvent => {
            let mut next = p;
            let old = p.last_used_notified;
            let new = p.used_idx_local;
            next.last_used_notified = new;
            if need_event_model(p.used_event_mem, new, old) {
                next.agent_pending = true;
                next.agent_irq = true;
            }
            next.worker_pc = BidirWorkerPc::Polling;
            out.push(next);
        }
        BidirWorkerPc::TakePending => {
            let mut next = p;
            let had = p.worker_pending;
            next.worker_pending = false;
            next.worker_pc = if had {
                BidirWorkerPc::Polling
            } else {
                BidirWorkerPc::ArmAvailEvent
            };
            out.push(next);
        }
        BidirWorkerPc::ArmAvailEvent => {
            let mut next = p;
            if !mutants.skip_arm_avail_event {
                if model_store_buffers {
                    next.avail_event_buf = Some(p.last_avail_idx);
                } else {
                    next.avail_event_mem = p.last_avail_idx;
                }
            }
            next.worker_pc = BidirWorkerPc::ClearPollActive;
            out.push(next);
        }
        BidirWorkerPc::ClearPollActive => {
            let mut next = p;
            if model_store_buffers {
                next.poll_active_buf = Some(false);
                next.worker_pc = BidirWorkerPc::SleepFence;
            } else {
                next.poll_active_mem = false;
                next.worker_pc = BidirWorkerPc::RecheckAvail;
            }
            out.push(next);
        }
        BidirWorkerPc::SleepFence => {
            let mut next = p;
            if let Some(ev) = next.avail_event_buf.take() {
                next.avail_event_mem = ev;
            }
            if let Some(val) = next.poll_active_buf.take() {
                next.poll_active_mem = val;
            }
            next.worker_pc = BidirWorkerPc::RecheckAvail;
            out.push(next);
        }
        BidirWorkerPc::RecheckAvail => {
            let mut next = p;
            if p.avail_idx_mem != p.last_avail_idx {
                next.poll_active_mem = true;
                next.poll_active_buf = None;
                next.worker_pc = BidirWorkerPc::Polling;
            } else {
                next.worker_pc = BidirWorkerPc::PollOrHalt;
            }
            out.push(next);
        }
        BidirWorkerPc::PollOrHalt => {
            let mut next = p;
            if p.worker_pending || p.worker_ipi {
                next.worker_ipi = false;
                next.poll_active_mem = true;
                next.poll_active_buf = None;
                next.worker_pc = BidirWorkerPc::Polling;
            } else {
                next.worker_pc = BidirWorkerPc::Halted;
            }
            out.push(next);
        }
        BidirWorkerPc::Halted => {
            if p.worker_ipi {
                let mut next = p;
                next.worker_ipi = false;
                next.poll_active_mem = true;
                next.poll_active_buf = None;
                next.worker_pc = BidirWorkerPc::Polling;
                out.push(next);
            }
        }
    }

    match p.agent_pc {
        BidirAgentPc::PublishAvail => {
            let mut next = p;
            let new_idx = p.avail_idx_local.wrapping_add(1);
            next.avail_idx_local = new_idx;
            next.req_in_flight = true;
            if model_store_buffers {
                next.avail_idx_buf = Some(new_idx);
                next.agent_pc = BidirAgentPc::AvailFence;
            } else {
                next.avail_idx_mem = new_idx;
                next.agent_pc = BidirAgentPc::ReadAvailEvent;
            }
            out.push(next);
        }
        BidirAgentPc::AvailFence => {
            let mut next = p;
            if let Some(val) = next.avail_idx_buf.take() {
                next.avail_idx_mem = val;
            }
            next.agent_pc = BidirAgentPc::ReadAvailEvent;
            out.push(next);
        }
        BidirAgentPc::ReadAvailEvent => {
            let mut next = p;
            let old = p.last_avail_notified;
            let new = p.avail_idx_local;
            next.last_avail_notified = new;
            next.agent_pc = if need_event_model(p.avail_event_mem, new, old) {
                BidirAgentPc::NotifySetPending
            } else {
                BidirAgentPc::DrainOrWait
            };
            out.push(next);
        }
        BidirAgentPc::NotifySetPending => {
            let mut next = p;
            next.worker_pending = true;
            if model_store_buffers {
                next.agent_pc = BidirAgentPc::NotifyFence;
            } else {
                if !next.poll_active_mem {
                    next.worker_ipi = true;
                }
                next.agent_pc = BidirAgentPc::DrainOrWait;
            }
            out.push(next);
        }
        BidirAgentPc::NotifyFence => {
            let mut next = p;
            next.agent_pc = BidirAgentPc::NotifyReadPollActive;
            out.push(next);
        }
        BidirAgentPc::NotifyReadPollActive => {
            let mut next = p;
            if !p.poll_active_mem {
                next.worker_ipi = true;
            }
            next.agent_pc = BidirAgentPc::DrainOrWait;
            out.push(next);
        }
        BidirAgentPc::DrainOrWait => {
            let mut next = p;
            if p.used_idx_mem != p.last_used_idx {
                next.last_used_idx = p.used_idx_mem;
                next.req_in_flight = false;
                next.completed = true;
                next.agent_pc = BidirAgentPc::Done;
            } else {
                next.agent_pc = BidirAgentPc::ArmUsedEvent;
            }
            out.push(next);
        }
        BidirAgentPc::ArmUsedEvent => {
            let mut next = p;
            if !mutants.skip_arm_used_event {
                if model_store_buffers {
                    next.used_event_buf = Some(p.last_used_idx);
                    next.agent_pc = BidirAgentPc::UsedFence;
                } else {
                    next.used_event_mem = p.last_used_idx;
                    next.agent_pc = BidirAgentPc::RecheckUsed;
                }
            } else {
                next.agent_pc = BidirAgentPc::RecheckUsed;
            }
            out.push(next);
        }
        BidirAgentPc::UsedFence => {
            let mut next = p;
            if let Some(ev) = next.used_event_buf.take() {
                next.used_event_mem = ev;
            }
            next.agent_pc = BidirAgentPc::RecheckUsed;
            out.push(next);
        }
        BidirAgentPc::RecheckUsed => {
            let mut next = p;
            if p.used_idx_mem != p.last_used_idx {
                next.agent_pc = BidirAgentPc::DrainOrWait;
            } else {
                next.agent_pc = BidirAgentPc::PollOrHalt;
            }
            out.push(next);
        }
        BidirAgentPc::PollOrHalt => {
            let mut next = p;
            if p.agent_pending || p.agent_irq {
                next.agent_pending = false;
                next.agent_irq = false;
                next.agent_pc = BidirAgentPc::DrainOrWait;
            } else {
                next.agent_pc = BidirAgentPc::Halted;
            }
            out.push(next);
        }
        BidirAgentPc::Halted => {
            if p.agent_irq {
                let mut next = p;
                next.agent_pending = false;
                next.agent_irq = false;
                next.agent_pc = BidirAgentPc::DrainOrWait;
                out.push(next);
            }
        }
        BidirAgentPc::Done => {}
    }
}

fn check_bidir_pair(i: usize, p: &BidirPairState) -> Option<String> {
    let agent_past_notify = matches!(
        p.agent_pc,
        BidirAgentPc::DrainOrWait
            | BidirAgentPc::ArmUsedEvent
            | BidirAgentPc::UsedFence
            | BidirAgentPc::RecheckUsed
            | BidirAgentPc::PollOrHalt
            | BidirAgentPc::Halted
    );
    if p.worker_pc == BidirWorkerPc::Halted
        && !p.worker_ipi
        && agent_past_notify
        && p.avail_idx_local != p.last_avail_idx
    {
        return Some(format!("BIDIR LOST DOORBELL on pair {i}: {p:?}"));
    }
    let worker_past_notify = !matches!(
        p.worker_pc,
        BidirWorkerPc::PublishUsed | BidirWorkerPc::UsedFence | BidirWorkerPc::ReadUsedEvent
    );
    if p.agent_pc == BidirAgentPc::Halted
        && !p.agent_irq
        && worker_past_notify
        && p.used_idx_local != p.last_used_idx
    {
        return Some(format!("BIDIR LOST COMPLETION on pair {i}: {p:?}"));
    }
    None
}

fn explore_bidirectional_pair(model_store_buffers: bool, mutants: BidirMutants) -> CheckReport {
    let init = BidirPairState::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut deadlocks = 0usize;
    let mut terminals = 0usize;
    let mut max_q = 1usize;
    let mut succ = Vec::with_capacity(12);

    while let Some(p) = queue.pop_front() {
        if let Some(msg) = check_bidir_pair(0, &p) {
            return CheckReport {
                states_explored: visited.len(),
                transitions_explored: transitions,
                deadlocks_found: deadlocks,
                terminal_states: terminals,
                max_queue_depth: max_q,
                violation: Some(msg),
            };
        }

        succ.clear();
        bidir_pair_successors(p, model_store_buffers, mutants, &mut succ);
        if succ.is_empty() {
            terminals += 1;
            let done = p.completed
                && !p.req_in_flight
                && p.worker_pc == BidirWorkerPc::Halted
                && !p.worker_ipi
                && p.agent_pc == BidirAgentPc::Done;
            if !done {
                deadlocks += 1;
                return CheckReport {
                    states_explored: visited.len(),
                    transitions_explored: transitions,
                    deadlocks_found: deadlocks,
                    terminal_states: terminals,
                    max_queue_depth: max_q,
                    violation: Some(format!("BIDIR DEADLOCK: {p:?}")),
                };
            }
            continue;
        }
        for next in succ.drain(..) {
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
                if queue.len() > max_q {
                    max_q = queue.len();
                }
            }
        }
    }

    CheckReport {
        states_explored: visited.len(),
        transitions_explored: transitions,
        deadlocks_found: deadlocks,
        terminal_states: terminals,
        max_queue_depth: max_q,
        violation: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BidirSystemState {
    pairs: [BidirPairState; 2],
}

fn explore_bidirectional_two_worker(mutants: BidirMutants) -> CheckReport {
    let init = BidirSystemState {
        pairs: [BidirPairState::new(), BidirPairState::new()],
    };
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions = 0usize;
    let mut deadlocks = 0usize;
    let mut terminals = 0usize;
    let mut max_q = 1usize;
    let mut pair_succ = Vec::with_capacity(8);

    while let Some(state) = queue.pop_front() {
        for (i, p) in state.pairs.iter().enumerate() {
            if let Some(msg) = check_bidir_pair(i, p) {
                return CheckReport {
                    states_explored: visited.len(),
                    transitions_explored: transitions,
                    deadlocks_found: deadlocks,
                    terminal_states: terminals,
                    max_queue_depth: max_q,
                    violation: Some(msg),
                };
            }
        }

        let mut expanded = false;
        for i in 0..2 {
            pair_succ.clear();
            bidir_pair_successors(state.pairs[i], false, mutants, &mut pair_succ);
            for np in pair_succ.drain(..) {
                expanded = true;
                transitions += 1;
                let mut next = state;
                next.pairs[i] = np;
                if next.pairs[0] > next.pairs[1] {
                    next.pairs.swap(0, 1);
                }
                if visited.insert(next) {
                    queue.push_back(next);
                    if queue.len() > max_q {
                        max_q = queue.len();
                    }
                }
            }
        }
        if !expanded {
            terminals += 1;
            let all_done = state.pairs.iter().all(|p| {
                p.completed
                    && !p.req_in_flight
                    && p.worker_pc == BidirWorkerPc::Halted
                    && !p.worker_ipi
                    && p.agent_pc == BidirAgentPc::Done
            });
            if !all_done {
                deadlocks += 1;
                return CheckReport {
                    states_explored: visited.len(),
                    transitions_explored: transitions,
                    deadlocks_found: deadlocks,
                    terminal_states: terminals,
                    max_queue_depth: max_q,
                    violation: Some(format!("BIDIR DEADLOCK: {state:?}")),
                };
            }
        }
    }

    CheckReport {
        states_explored: visited.len(),
        transitions_explored: transitions,
        deadlocks_found: deadlocks,
        terminal_states: terminals,
        max_queue_depth: max_q,
        violation: None,
    }
}

// ============================================================================
// Layer 3: Non-Vacuous Live Production-Type Stress & 65,536-Wrap Saturation
// ============================================================================

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct RefCellFenceArena<'a> {
    inner: &'a MockArenaView,
    on_fence: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl<'a> RefCellFenceArena<'a> {
    fn new(inner: &'a MockArenaView, hook: impl FnOnce() + 'a) -> Self {
        Self {
            inner,
            on_fence: RefCell::new(Some(Box::new(hook))),
        }
    }
}

impl UntypedSliceOps for RefCellFenceArena<'_> {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_bytes(off, dst)
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_bytes(off, src)
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        self.inner.load_u16_acquire(off)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        self.inner.store_u16_release(off, val)
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        self.inner.load_u32_acquire(off)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.inner.store_u32_release(off, val)
    }

    fn fence_seq_cst(&self) {
        self.inner.fence_seq_cst();
        if let Some(hook) = self.on_fence.borrow_mut().take() {
            hook();
        }
    }
}

struct AgentNode {
    id: u16,
    worker_idx: usize,
    arena: MockArenaView,
    guest_ring: SplitRing,
    dev_ring: DeviceSplitRing,
    in_flight_heads: VecDeque<u16>,
    pending_events: u32,
    halted: bool,
    submitted: u64,
    popped_by_dev: u64,
    completed_by_dev: u64,
    reclaimed_by_guest: u64,
    doorbells_sent: u64,
    doorbells_suppressed: u64,
    completions_notified: u64,
    completions_suppressed: u64,
}

impl AgentNode {
    fn new(
        id: u16,
        worker_idx: usize,
        frame: &MockP0Frame,
        event_mask: u32,
        ring_region: ArenaRegion,
        data_region: ArenaRegion,
    ) -> Self {
        let arena = frame.clone_agent_arena(id).expect("agent arena exists");
        assert_eq!(arena.len(), STATIC_DMA_ARENA_SIZE);
        let guest_ring = SplitRing::init_from_region(ring_region, &arena).unwrap();
        let dev_ring =
            DeviceSplitRing::from_regions(id, event_mask, ring_region, data_region).unwrap();
        Self {
            id,
            worker_idx,
            arena,
            guest_ring,
            dev_ring,
            in_flight_heads: VecDeque::new(),
            pending_events: 0,
            halted: false,
            submitted: 0,
            popped_by_dev: 0,
            completed_by_dev: 0,
            reclaimed_by_guest: 0,
            doorbells_sent: 0,
            doorbells_suppressed: 0,
            completions_notified: 0,
            completions_suppressed: 0,
        }
    }

    fn alloc_and_push_req(&mut self, data_offset: usize, notify: bool) -> (u16, bool) {
        let head = self
            .guest_ring
            .alloc_desc()
            .expect("free descriptor available");
        self.guest_ring
            .write_desc(
                &self.arena,
                head,
                Desc {
                    addr: data_offset as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
        let should_notify = if notify {
            self.guest_ring
                .push_avail_and_should_notify(&self.arena, head)
                .unwrap()
        } else {
            self.guest_ring.push_avail(&self.arena, head).unwrap();
            false
        };
        self.submitted += 1;
        if should_notify {
            self.doorbells_sent += 1;
        } else if notify {
            self.doorbells_suppressed += 1;
        }
        (head, should_notify)
    }

    fn flush_avail_notify(&mut self) -> bool {
        let should_notify = self
            .guest_ring
            .publish_avail_and_should_notify(&self.arena)
            .unwrap();
        if should_notify {
            self.doorbells_sent += 1;
        } else {
            self.doorbells_suppressed += 1;
        }
        should_notify
    }
}

struct WorkerNode {
    ctx: WorkerContext,
    poller: WorkerPoller,
    pending_events: AtomicU32,
    poll_active: AtomicU32,
    ipi_pending: bool,
    halted: bool,
    now_ns: u64,
    sleep_entries: u64,
    sleep_aborts: u64,
}

impl WorkerNode {
    fn new(worker_id: u16, assigned: Vec<u16>) -> Self {
        let mut ctx = WorkerContext::new(worker_id, assigned).unwrap();
        ctx.set_poll_active(true);
        let poller = WorkerPoller::new(0);
        Self {
            ctx,
            poller,
            pending_events: AtomicU32::new(0),
            poll_active: AtomicU32::new(1),
            ipi_pending: false,
            halted: false,
            now_ns: 0,
            sleep_entries: 0,
            sleep_aborts: 0,
        }
    }

    fn deliver_doorbell(&mut self) {
        if notify_worker_if_sleeping(
            &self.pending_events,
            P0_EV_AGENT_DOORBELL,
            &self.poll_active,
        ) {
            self.ipi_pending = true;
            if self.halted {
                self.halted = false;
                self.ipi_pending = false;
                self.poll_active.store(1, Ordering::Release);
                self.ctx.set_poll_active(true);
            }
        }
    }
}

/// Real `PollSleepOps` matching production `FramePollBackend` (`wake_pending()`
/// inherited as `false`, `sleep()` executes exact `CLI; check pending_events || ipi; STI; HLT`).
struct LiveWorkerOps<'a> {
    agents: &'a mut [AgentNode],
    agent_indices: [usize; 2],
    pending_events: &'a AtomicU32,
    poll_active: &'a AtomicU32,
    ipi_pending: &'a mut bool,
    halted: &'a mut bool,
    now_ns: u64,
    inject_on_clear: Option<(usize, usize)>,
    did_inject: bool,
}

impl PollSleepOps for LiveWorkerOps<'_> {
    fn ring_count(&self) -> usize {
        self.agent_indices.len()
    }

    fn take_pending_events(&mut self) -> u32 {
        self.pending_events.swap(0, Ordering::AcqRel)
    }

    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
        let a = &self.agents[self.agent_indices[ring_index]];
        a.dev_ring
            .arm_avail_event(&a.arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn set_poll_active(&mut self, active: bool) {
        if active && *self.halted {
            // Real `PollOrHalt` blocks inside `sleep()` until woken; keep
            // `poll_active == 0` until `deliver_doorbell()` wakes this worker.
            return;
        }
        self.poll_active.store(u32::from(active), Ordering::Release);
        if !active {
            if let Some((slot, data_off)) = self.inject_on_clear.take() {
                let a = &mut self.agents[self.agent_indices[slot]];
                if a.guest_ring.free_count() > 0 {
                    let (_head, should_notify) = a.alloc_and_push_req(data_off, true);
                    self.did_inject = true;
                    if should_notify
                        && notify_worker_if_sleeping(
                            self.pending_events,
                            P0_EV_AGENT_DOORBELL,
                            self.poll_active,
                        )
                    {
                        *self.ipi_pending = true;
                    }
                }
            }
        }
    }

    fn fence_seq_cst(&mut self) {
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
        let a = &self.agents[self.agent_indices[ring_index]];
        a.dev_ring
            .has_pending_avail(&a.arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn sleep(&mut self) {
        if *self.ipi_pending || self.pending_events.load(Ordering::Acquire) != 0 {
            *self.ipi_pending = false;
            *self.halted = false;
        } else {
            *self.halted = true;
        }
    }

    fn monotonic_ns(&self) -> u64 {
        self.now_ns
    }
}

fn assert_halted_invariants(workers: &[WorkerNode; 2], agents: &[AgentNode; 4]) {
    for (w_idx, w) in workers.iter().enumerate() {
        if w.halted && !w.ipi_pending {
            for a in agents.iter().filter(|a| a.worker_idx == w_idx) {
                let behind = a
                    .guest_ring
                    .last_avail_notified()
                    .wrapping_sub(a.dev_ring.last_avail_idx());
                // Worker may legitimately be *ahead* of `last_avail_notified`
                // (wrapping delta > 256) when it drained unnotified batched pushes.
                assert!(
                    behind == 0 || usize::from(behind) > 256,
                    "worker {w_idx} halted with no IPI while agent {} has {} notified unconsumed avail",
                    a.id,
                    behind
                );
            }
        }
    }
    for a in agents {
        if a.halted && a.pending_events == 0 {
            assert_eq!(
                a.dev_ring.used_idx(),
                a.guest_ring.last_used_idx(),
                "agent {} halted with zero pending_events while unconsumed completion exists",
                a.id
            );
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn need_event_exhaustive_over_all_u16_event_idx() {
    // Full 2^16 `event_idx` sweep against representative (old, new) pairs
    // including single-step, batch, empty, and wrap-around across 0xFFFF -> 0.
    let pairs: &[(u16, u16)] = &[
        (0, 0),
        (0, 1),
        (0, 17),
        (255, 256),
        (0x7FFF, 0x8000),
        (0xFFFE, 0x0002),
        (0xFFFF, 0x0000),
        (0xFFFF, 0xFFFF),
        (0, 0xFFFF),
    ];
    for &(old_idx, new_idx) in pairs {
        for event_idx in 0..=u16::MAX {
            let m = need_event_model(event_idx, new_idx, old_idx);
            assert_eq!(m, guest_need_event(event_idx, new_idx, old_idx));
            assert_eq!(m, p0_need_event(new_idx, old_idx, event_idx));
        }
    }
}

#[test]
fn exhaustive_two_worker_four_agent_sleep_protocol_is_lossless() {
    // 2 workers (W0: A0, A1; W1: A2, A3) with shared routing table under SC.
    // A0 and A2 publish across 0xFFFF -> 0x0000 with stale avail_event = 0x0004;
    // A1 and A3 stay attached to the arm/recheck loops.
    let report = explore_sleep_model::<2, 4>([1, 0, 1, 0], SleepMutants::SOUND, false);
    eprintln!(
        "[IO41] 2W×4A sleep (SC, wrap 0xFFFF->0): states={} transitions={} terminals={} max_q={}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
    );
    assert!(report.violation.is_none(), "{:?}", report.violation);
    assert_eq!(report.deadlocks_found, 0);
    assert_eq!(report.states_explored, 48_816);
}

#[test]
fn exhaustive_single_worker_two_agent_store_buffered_repeated_cycles() {
    // Budgets `[1, 1]`: both co-tenant agents publish across 0xFFFF -> 0x0000.
    let both_active = explore_sleep_model::<1, 2>([1, 1], SleepMutants::SOUND, true);
    eprintln!(
        "[IO41] 1W×2A sleep (store-buffered, [1,1]): states={} transitions={} terminals={} max_q={}",
        both_active.states_explored,
        both_active.transitions_explored,
        both_active.terminal_states,
        both_active.max_queue_depth,
    );
    assert!(
        both_active.violation.is_none(),
        "{:?}",
        both_active.violation
    );
    assert_eq!(both_active.deadlocks_found, 0);
    assert_eq!(both_active.states_explored, 9_492);

    // Budgets `[2, 0]`: A0 publishes two sequential requests across wrap
    // (0xFFFF -> 0x0000 -> 0x0001) while A1 stays attached to arm/recheck.
    let repeat_wrap = explore_sleep_model::<1, 2>([2, 0], SleepMutants::SOUND, true);
    eprintln!(
        "[IO41] 1W×2A sleep (store-buffered, [2,0]): states={} transitions={} terminals={} max_q={}",
        repeat_wrap.states_explored,
        repeat_wrap.transitions_explored,
        repeat_wrap.terminal_states,
        repeat_wrap.max_queue_depth,
    );
    assert!(
        repeat_wrap.violation.is_none(),
        "{:?}",
        repeat_wrap.violation
    );
    assert_eq!(repeat_wrap.deadlocks_found, 0);
    assert_eq!(repeat_wrap.states_explored, 1_771);
}

#[test]
fn exhaustive_agent_used_event_mirror_two_queues_store_buffered() {
    let report = explore_completion_model([1, 1], CompletionMutants::SOUND);
    eprintln!(
        "[IO41] 2Q used_event mirror (per-queue, store-buffered): states={} transitions={} terminals={} max_q={}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
    );
    assert!(report.violation.is_none(), "{:?}", report.violation);
    assert_eq!(report.deadlocks_found, 0);
    assert_eq!(report.states_explored, 1_386);
}

#[test]
fn exhaustive_pure_dma_notify_store_buffered_and_mutants() {
    let sound = explore_pure_dma_notify(PureNotifyMutants::SOUND);
    assert!(sound.violation.is_none(), "{:?}", sound.violation);

    for (name, mutants) in [
        (
            "MissingDmaNotifyFence",
            PureNotifyMutants {
                missing_dma_notify_fence: true,
                ..PureNotifyMutants::SOUND
            },
        ),
        (
            "MissingWorkerFence",
            PureNotifyMutants {
                missing_worker_fence: true,
                ..PureNotifyMutants::SOUND
            },
        ),
        (
            "LatePendingClear",
            PureNotifyMutants {
                late_pending_clear: true,
                ..PureNotifyMutants::SOUND
            },
        ),
    ] {
        let r = explore_pure_dma_notify(mutants);
        let msg = r
            .violation
            .unwrap_or_else(|| panic!("pure mutant {name} must fail"));
        assert!(
            msg.starts_with("LOST PURE DOORBELL:"),
            "pure mutant {name} gave unexpected violation: {msg}"
        );
    }
}

#[test]
fn exhaustive_bidirectional_handshakes_and_per_direction_mutants() {
    let sb = explore_bidirectional_pair(true, BidirMutants::SOUND);
    eprintln!(
        "[IO41] 1W bidir (store-buffered): states={} transitions={} terminals={}",
        sb.states_explored, sb.transitions_explored, sb.terminal_states
    );
    assert!(sb.violation.is_none(), "{:?}", sb.violation);

    let two_w = explore_bidirectional_two_worker(BidirMutants::SOUND);
    eprintln!(
        "[IO41] 2W bidir (SC, sym-reduced): states={} transitions={} terminals={}",
        two_w.states_explored, two_w.transitions_explored, two_w.terminal_states
    );
    assert!(two_w.violation.is_none(), "{:?}", two_w.violation);

    // Vacuity check: one mutant per direction on the bidirectional model.
    let db_mut = explore_bidirectional_pair(
        false,
        BidirMutants {
            skip_arm_avail_event: true,
            ..BidirMutants::SOUND
        },
    );
    let db_msg = db_mut.violation.expect("bidir SkipArmAvailEvent must fail");
    assert!(
        db_msg.starts_with("BIDIR LOST DOORBELL"),
        "unexpected violation: {db_msg}"
    );

    let cmp_mut = explore_bidirectional_pair(
        false,
        BidirMutants {
            skip_arm_used_event: true,
            ..BidirMutants::SOUND
        },
    );
    let cmp_msg = cmp_mut.violation.expect("bidir SkipArmUsedEvent must fail");
    assert!(
        cmp_msg.starts_with("BIDIR LOST COMPLETION"),
        "unexpected violation: {cmp_msg}"
    );
}

#[test]
fn negative_mutants_catch_every_lost_doorbell_and_routing_bug() {
    let cases_2w: &[(&str, [u8; 4], SleepMutants, bool)] = &[
        (
            "SharedPollActive",
            [1, 0, 1, 0],
            SleepMutants {
                shared_poll_active: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
        (
            "MisroutedDoorbell",
            [0, 0, 0, 1],
            SleepMutants {
                misroute_agent3_to_worker0: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
    ];
    for &(name, budgets, mutants, sb) in cases_2w {
        let r = explore_sleep_model::<2, 4>(budgets, mutants, sb);
        let msg = r
            .violation
            .unwrap_or_else(|| panic!("mutant {name} passed"));
        assert!(
            msg.starts_with("LOST DOORBELL:"),
            "mutant {name} gave unexpected violation: {msg}"
        );
    }

    let cases_1w: &[(&str, [u8; 2], SleepMutants, bool)] = &[
        (
            "MissingWorkerFence",
            [1, 0],
            SleepMutants {
                missing_worker_fence: true,
                ..SleepMutants::SOUND
            },
            true,
        ),
        (
            "MissingGuestPublishFence",
            [1, 0],
            SleepMutants {
                missing_guest_publish_fence: true,
                ..SleepMutants::SOUND
            },
            true,
        ),
        (
            "SkipArmAvailEvent",
            [1, 0],
            SleepMutants {
                skip_arm_avail_event: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
        (
            "SkipRecheckRing1",
            [0, 1],
            SleepMutants {
                skip_recheck_ring1: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
        (
            "SkipEntireStep4Recheck",
            [1, 0],
            SleepMutants {
                skip_entire_step4_recheck: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
        (
            "FenceBeforeClearPollActive",
            [1, 0],
            SleepMutants {
                fence_before_clear_poll_active: true,
                ..SleepMutants::SOUND
            },
            true,
        ),
        (
            "DropIpi",
            [1, 0],
            SleepMutants {
                drop_ipi: true,
                ..SleepMutants::SOUND
            },
            false,
        ),
    ];
    for &(name, budgets, mutants, sb) in cases_1w {
        let r = explore_sleep_model::<1, 2>(budgets, mutants, sb);
        let msg = r
            .violation
            .unwrap_or_else(|| panic!("mutant {name} passed"));
        assert!(
            msg.starts_with("LOST DOORBELL:"),
            "mutant {name} gave unexpected violation: {msg}"
        );
    }

    // Reordering `clear poll_active` *before* arming `avail_event` (still before
    // `MFENCE` and Step 4) is conservatively safe: it only stops eliding IPIs earlier.
    let early_clear = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            clear_poll_active_before_arming: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    assert!(early_clear.violation.is_none());

    // Honest masking check: on the `avail.idx`-protected ring path, a single
    // `MissingDmaNotifyFence` or `LatePendingEventsClear` fault is masked by
    // Step 4's `avail.idx` recheck (both fail immediately on the pure
    // `pending_events` path tested above).
    let masked_nf = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            missing_dma_notify_fence: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    assert!(masked_nf.violation.is_none());

    let masked_lc = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            late_pending_events_clear: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    assert!(masked_lc.violation.is_none());
}

#[test]
fn negative_mutants_catch_every_lost_completion_bug() {
    let cases: &[(&str, CompletionMutants, [u8; 2])] = &[
        (
            "MissingAgentUsedFence",
            CompletionMutants {
                missing_agent_fence: true,
                ..CompletionMutants::SOUND
            },
            [1, 0],
        ),
        (
            "MissingWorkerUsedFence",
            CompletionMutants {
                missing_worker_used_fence: true,
                ..CompletionMutants::SOUND
            },
            [1, 0],
        ),
        (
            "SkipArmUsedEvent",
            CompletionMutants {
                skip_arm_used_event: true,
                ..CompletionMutants::SOUND
            },
            [1, 0],
        ),
        (
            "SkipRecheckSecondQueue",
            CompletionMutants {
                skip_recheck_second_queue: true,
                ..CompletionMutants::SOUND
            },
            [0, 1],
        ),
        (
            "LateAgentPendingClear",
            CompletionMutants {
                late_agent_pending_clear: true,
                ..CompletionMutants::SOUND
            },
            [1, 0],
        ),
    ];

    for &(name, mutants, budgets) in cases {
        let report = explore_completion_model(budgets, mutants);
        let msg = report
            .violation
            .unwrap_or_else(|| panic!("mutant {name} must fail"));
        assert!(
            msg.starts_with("LOST COMPLETION:"),
            "mutant {name} gave unexpected violation: {msg}"
        );
    }
}

#[test]
fn production_two_worker_four_agent_stress_and_cross_worker_rejection() {
    let mut frame =
        MockP0Frame::with_partition_ids(0, &[1, 2, 3, 4], STATIC_DMA_ARENA_SIZE).unwrap();
    let mut workers = [
        WorkerNode::new(0, vec![1, 2]),
        WorkerNode::new(1, vec![3, 4]),
    ];
    let mut agents = [
        AgentNode::new(
            1,
            0,
            &frame,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
        ),
        AgentNode::new(
            2,
            0,
            &frame,
            EV_VIRTIO_NET,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
        ),
        AgentNode::new(
            3,
            1,
            &frame,
            EV_VIRTIO_BLK,
            VIRTIO_BLK_RING,
            VIRTIO_BLK_DATA,
        ),
        AgentNode::new(
            4,
            1,
            &frame,
            EV_VIRTIO_NET,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
        ),
    ];

    // Cross-worker routing enforcement: W0 must reject agent 3's ring.
    let err = workers[0].poller.step_with_frame(
        &mut workers[0].ctx,
        &mut frame,
        core::slice::from_ref(&agents[2].dev_ring),
        0,
    );
    assert_eq!(
        err,
        Err(PollSleepError::UnassignedPartition {
            ring_index: 0,
            partition_id: 3,
        })
    );

    let mut rng = XorShift64(0x4149_4F34_3153_4C45);
    let mut mid_fence_req_injections = 0usize;
    let mut mid_fence_cmp_injections = 0usize;

    for step in 0..4_000usize {
        // Assert no lost doorbell or completion BEFORE every step.
        assert_halted_invariants(&workers, &agents);

        // Deterministically force mid-fence completion injection once an agent has
        // an in-flight request (instead of a dead `step % 41 == 0` check).
        if mid_fence_cmp_injections < 16 {
            if let Some(a_idx) = agents.iter().position(|a| !a.in_flight_heads.is_empty()) {
                let a = &mut agents[a_idx];
                a.halted = false;
                let head = a.in_flight_heads.pop_front().unwrap();
                let arena_clone = a.arena.clone();
                let dev_ring_ref = &mut a.dev_ring;
                let mut injected_notify = false;
                let res = {
                    let hook_arena = RefCellFenceArena::new(&a.arena, || {
                        let mut injector = P0FrameEventInjector(&mut frame);
                        injected_notify = dev_ring_ref
                            .complete_used_and_notify(&arena_clone, head, 512, &mut injector)
                            .unwrap();
                    });
                    a.guest_ring
                        .recheck_used_event_before_halt(&hook_arena)
                        .unwrap()
                };
                a.completed_by_dev += 1;
                mid_fence_cmp_injections += 1;
                if injected_notify {
                    a.completions_notified += 1;
                    a.pending_events |= a.dev_ring.event_mask();
                } else {
                    a.completions_suppressed += 1;
                }
                assert!(
                    res.is_work_pending(),
                    "recheck_used_event_before_halt must observe completion injected during fence"
                );
                while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
                    a.guest_ring.free_desc(used.id).unwrap();
                    a.reclaimed_by_guest += 1;
                }
                continue;
            }
        }

        match rng.next_usize(9) {
            // Agent submits a request (always wakes agent on submission; delivers
            // doorbell via real `notify_worker_if_sleeping` if `should_notify`).
            0..=2 => {
                let a_idx = rng.next_usize(4);
                let a = &mut agents[a_idx];
                if a.guest_ring.free_count() >= 1 && a.in_flight_heads.len() < 16 {
                    let data_off = a.dev_ring.data_region().offset + (rng.next_usize(4) * 512);
                    let notify_now = rng.next_usize(2) == 0;
                    let (_head, should_notify) = a.alloc_and_push_req(data_off, notify_now);
                    a.halted = false;
                    if should_notify {
                        workers[a.worker_idx].deliver_doorbell();
                    }
                }
            }
            // Agent flushes a coalesced batch of avail pushes.
            3 => {
                let a_idx = rng.next_usize(4);
                if agents[a_idx].flush_avail_notify() {
                    let w_idx = agents[a_idx].worker_idx;
                    workers[w_idx].deliver_doorbell();
                }
            }
            // Worker steps STRICTLY when `!halted` (never runs while halted!).
            4..=6 => {
                let w_idx = rng.next_usize(2);
                if workers[w_idx].halted {
                    continue;
                }
                let pair = if w_idx == 0 { [0usize, 1] } else { [2, 3] };
                let mut work = 0usize;
                for &a_idx in &pair {
                    let a = &mut agents[a_idx];
                    if let Some(chain) = a.dev_ring.pop_avail(&a.arena).unwrap() {
                        a.popped_by_dev += 1;
                        a.in_flight_heads.push_back(chain.head());
                        work += 1;
                    }
                    if rng.next_usize(2) == 0 {
                        if let Some(head) = a.in_flight_heads.pop_front() {
                            let notify = if rng.next_usize(2) == 0 {
                                let mut injector = P0FrameEventInjector(&mut frame);
                                a.dev_ring
                                    .complete_used_and_notify(&a.arena, head, 512, &mut injector)
                                    .unwrap()
                            } else {
                                a.dev_ring
                                    .complete_used_deferred(&a.arena, head, 512)
                                    .unwrap();
                                let mut injector = P0FrameEventInjector(&mut frame);
                                a.dev_ring
                                    .flush_used_notifications(&a.arena, &mut injector)
                                    .unwrap()
                            };
                            a.completed_by_dev += 1;
                            if notify {
                                a.completions_notified += 1;
                                a.pending_events |= a.dev_ring.event_mask();
                                a.halted = false;
                            } else {
                                a.completions_suppressed += 1;
                            }
                            work += 1;
                        }
                    }
                }

                workers[w_idx].now_ns += if work == 0 { HOT_WINDOW_NS } else { 5_000 };
                // Inject a guest request strictly inside `set_poll_active(false)`,
                // before the Step 3 `SeqCst` fence.
                let inject = if work == 0 && (step % 5 == 0 || mid_fence_req_injections < 8) {
                    let slot = rng.next_usize(2);
                    let a_idx = pair[slot];
                    if agents[a_idx].guest_ring.free_count() > 0 {
                        Some((slot, agents[a_idx].dev_ring.data_region().offset))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let w = &mut workers[w_idx];
                let mut ops = LiveWorkerOps {
                    agents: &mut agents,
                    agent_indices: pair,
                    pending_events: &w.pending_events,
                    poll_active: &w.poll_active,
                    ipi_pending: &mut w.ipi_pending,
                    halted: &mut w.halted,
                    now_ns: w.now_ns,
                    inject_on_clear: inject,
                    did_inject: false,
                };
                let outcome = w.poller.step_with_ops(&mut w.ctx, &mut ops, work).unwrap();
                if ops.did_inject {
                    mid_fence_req_injections += 1;
                }
                match outcome {
                    PollStepOutcome::SleepAborted { .. } => w.sleep_aborts += 1,
                    PollStepOutcome::SleptAndWoke { .. } => w.sleep_entries += 1,
                    _ => {}
                }
            }
            // Agent steps STRICTLY when `!halted` (wakes only via injected completion event).
            _ => {
                let a_idx = rng.next_usize(4);
                let a = &mut agents[a_idx];
                if a.halted {
                    continue;
                }
                if a.pending_events != 0 {
                    a.pending_events = 0;
                    while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
                        a.guest_ring.free_desc(used.id).unwrap();
                        a.reclaimed_by_guest += 1;
                    }
                }
                let check = a
                    .guest_ring
                    .recheck_used_event_before_halt(&a.arena)
                    .unwrap();
                if matches!(check, HaltCheck::SafeToHalt) {
                    if a.pending_events == 0 {
                        a.halted = true;
                    }
                } else {
                    while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
                        a.guest_ring.free_desc(used.id).unwrap();
                        a.reclaimed_by_guest += 1;
                    }
                }
            }
        }
    }

    // Protocol-driven drain (NO unconditional pop_avail/pop_used on halted actors!):
    // First flush any unnotified batched pushes (which deliver real doorbells).
    for a in &mut agents {
        if a.flush_avail_notify() {
            workers[a.worker_idx].deliver_doorbell();
        }
    }
    let mut progress_iters = 0usize;
    loop {
        assert_halted_invariants(&workers, &agents);
        let all_quiescent = agents.iter().all(|a| {
            a.submitted == a.reclaimed_by_guest
                && a.guest_ring.free_count() == 256
                && a.in_flight_heads.is_empty()
        });
        if all_quiescent {
            break;
        }
        progress_iters += 1;
        assert!(
            progress_iters <= 500,
            "PROTOCOL STALLED: w0_halted={} w1_halted={} agents={:?}",
            workers[0].halted,
            workers[1].halted,
            agents
                .iter()
                .map(|a| (
                    a.id,
                    a.halted,
                    a.pending_events,
                    a.in_flight_heads.len(),
                    a.guest_ring.avail_idx(),
                    a.dev_ring.last_avail_idx(),
                    a.dev_ring.used_idx(),
                    a.guest_ring.last_used_idx(),
                ))
                .collect::<Vec<_>>()
        );

        for (w_idx, worker) in workers.iter_mut().enumerate() {
            let pair = if w_idx == 0 { [0usize, 1] } else { [2, 3] };
            // If all avail requests are already popped and the worker only waits on
            // already-popped upstream I/O (`in_flight_heads`), an upstream completion
            // IRQ wakes the worker (never wakes for unpopped guest `avail`!).
            let has_in_flight = pair
                .iter()
                .any(|&idx| !agents[idx].in_flight_heads.is_empty());
            if worker.halted {
                if has_in_flight {
                    worker.halted = false;
                    worker.poll_active.store(1, Ordering::Release);
                    worker.ctx.set_poll_active(true);
                } else {
                    continue;
                }
            }
            for &a_idx in &pair {
                let a = &mut agents[a_idx];
                while let Some(chain) = a.dev_ring.pop_avail(&a.arena).unwrap() {
                    a.popped_by_dev += 1;
                    a.in_flight_heads.push_back(chain.head());
                }
                while let Some(head) = a.in_flight_heads.pop_front() {
                    let mut injector = P0FrameEventInjector(&mut frame);
                    let notify = a
                        .dev_ring
                        .complete_used_and_notify(&a.arena, head, 512, &mut injector)
                        .unwrap();
                    a.completed_by_dev += 1;
                    if notify {
                        a.completions_notified += 1;
                        a.pending_events |= a.dev_ring.event_mask();
                        a.halted = false;
                    } else {
                        a.completions_suppressed += 1;
                    }
                }
            }
        }
        // Agents still drain STRICTLY when `!halted` (woken only by `EV_VIRTIO_*`).
        for a in &mut agents {
            if a.halted {
                continue;
            }
            a.pending_events = 0;
            while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
                a.guest_ring.free_desc(used.id).unwrap();
                a.reclaimed_by_guest += 1;
            }
        }
    }

    assert!(
        mid_fence_req_injections > 0,
        "mid-fence request injection branch never executed"
    );
    assert!(
        mid_fence_cmp_injections > 0,
        "mid-fence completion injection branch never executed"
    );
    assert!(workers[0].sleep_aborts + workers[1].sleep_aborts > 0);
    assert!(workers[0].sleep_entries + workers[1].sleep_entries > 0);
    for a in &agents {
        assert!(a.submitted > 0);
        assert_eq!(a.submitted, a.popped_by_dev);
        assert_eq!(a.popped_by_dev, a.completed_by_dev);
        assert_eq!(a.completed_by_dev, a.reclaimed_by_guest);
        assert_eq!(a.guest_ring.free_count(), 256);
    }
    eprintln!(
        "[IO41] non-vacuous stress: reqs={} mid_req_inj={mid_fence_req_injections} mid_cmp_inj={mid_fence_cmp_injections} drain_iters={progress_iters}",
        agents.iter().map(|a| a.submitted).sum::<u64>()
    );
}

#[test]
fn production_wrap_around_saturation_65536_never_drops_wakeup() {
    let frame = MockP0Frame::with_partition_ids(0, &[1], STATIC_DMA_ARENA_SIZE).unwrap();
    let mut agent = AgentNode::new(
        1,
        0,
        &frame,
        EV_VIRTIO_BLK,
        VIRTIO_BLK_RING,
        VIRTIO_BLK_DATA,
    );

    agent
        .arena
        .store_u16_release(
            VIRTIO_BLK_RING.offset + VRING_USED_AVAIL_EVENT_OFFSET,
            u16::MAX,
        )
        .unwrap();
    for i in 0..usize::from(u16::MAX) + 1 {
        let head = agent.guest_ring.alloc_desc().unwrap();
        agent
            .guest_ring
            .write_desc(
                &agent.arena,
                head,
                Desc {
                    addr: VIRTIO_BLK_DATA.offset as u64,
                    len: 512,
                    flags: 0,
                    next: 0,
                },
            )
            .unwrap();
        agent.guest_ring.push_avail(&agent.arena, head).unwrap();
        let chain = agent.dev_ring.pop_avail(&agent.arena).unwrap().unwrap();
        assert_eq!(chain.head(), head);
        agent
            .dev_ring
            .complete_used_deferred(&agent.arena, head, 512)
            .unwrap();
        let used = agent.guest_ring.pop_used(&agent.arena).unwrap().unwrap();
        assert_eq!(used.id, head);
        agent.guest_ring.free_desc(head).unwrap();

        if i == usize::from(u16::MAX) {
            assert_eq!(agent.guest_ring.avail_idx(), 0);
            assert_eq!(agent.dev_ring.used_idx(), 0);
        }
    }

    assert!(agent
        .guest_ring
        .publish_avail_and_should_notify(&agent.arena)
        .unwrap());
    assert!(agent
        .dev_ring
        .should_notify_pending_used(&agent.arena)
        .unwrap());
    assert!(!agent
        .guest_ring
        .publish_avail_and_should_notify(&agent.arena)
        .unwrap());
    assert!(!agent
        .dev_ring
        .should_notify_pending_used(&agent.arena)
        .unwrap());
    assert_eq!(
        agent
            .arena
            .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_AVAIL_IDX_OFFSET)
            .unwrap(),
        0
    );
    assert_eq!(
        agent
            .arena
            .load_u16_acquire(VIRTIO_BLK_RING.offset + VRING_USED_IDX_OFFSET)
            .unwrap(),
        0
    );
}
