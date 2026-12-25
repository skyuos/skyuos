//! Adaptive worker polling and the five-step poll-to-sleep transition (design §7.1).
//!
//! Each Partition 0 worker serves a statically assigned set of agent partitions
//! with its own `VcpuSharedState.pending_events` and `poll_active` flag:
//!
//! 1. **Hot polling window ([`HOT_WINDOW_NS`] = 50 µs):** While descriptor
//!    activity occurred within the last 50 µs, the worker keeps `poll_active = true`
//!    and spins without arming `used.avail_event` or halting.
//! 2. **Five-step poll-to-sleep transition:** Once idle for at least
//!    `hot_window_ns`, the worker executes:
//!    - Step 1: Atomically take `pending_events` once and return immediately if
//!      nonzero (never clearing `pending_events` after this step).
//!    - Step 2: Arm `used.avail_event = last_avail_idx` (`Release`) on **every**
//!      attached [`DeviceSplitRing`], then clear `poll_active = false`.
//!    - Step 3: Issue a full `SeqCst` store-load barrier (`MFENCE`).
//!    - Step 4: Re-read `avail.idx` on **every** attached ring (and optional
//!      non-destructive wake flag). If any ring advanced or an error occurred,
//!      immediately restore `poll_active = true`, return to
//!      [`WorkerPollState::Polling`], and **do not sleep**.
//!    - Step 5: Only when every ring is still empty, enter
//!      [`WorkerPollState::Sleeping`] and halt via `PollOrHalt`; on wakeup,
//!      restore `poll_active = true` and refresh `last_work_ns`.

use core::fmt;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use frame_api::FrameError;
use frame_api::P0Frame;
use hv_abi::P0_EV_AGENT_DOORBELL;

use crate::device_ring::DeviceSplitRing;
use crate::runtime::WorkerContext;

/// Default adaptive hot-polling window in nanoseconds (50 µs, design §7.1).
pub const HOT_WINDOW_NS: u64 = 50_000;

/// Adaptive polling state machine for a single Partition 0 worker (design §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkerPollState {
    /// Actively polling rings with `poll_active = true` (doorbell IPIs elided).
    Polling,
    /// `used.avail_event` has been armed on every attached ring and `poll_active`
    /// has been cleared to `false` ahead of the `SeqCst` fence and re-check.
    SleepArmed,
    /// Passed the step-4 re-check with all rings empty and is halted inside
    /// `PollOrHalt` waiting for a doorbell IPI or timer expiration.
    Sleeping,
}

impl WorkerPollState {
    /// Returns `true` when in [`Self::Polling`].
    #[inline]
    pub const fn is_polling(self) -> bool {
        matches!(self, Self::Polling)
    }

    /// Returns `true` when in [`Self::SleepArmed`].
    #[inline]
    pub const fn is_sleep_armed(self) -> bool {
        matches!(self, Self::SleepArmed)
    }

    /// Returns `true` when in [`Self::Sleeping`].
    #[inline]
    pub const fn is_sleeping(self) -> bool {
        matches!(self, Self::Sleeping)
    }
}

/// Outcome of a single adaptive poll-loop step or sleep transition attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollStepOutcome {
    /// At least one unit of work was processed; `last_work_ns` was refreshed and
    /// the worker stayed in [`WorkerPollState::Polling`].
    WorkProcessed {
        /// Number of processed work units reported by the caller.
        work_count: usize,
    },
    /// No work was processed, but elapsed idle time is strictly below
    /// `hot_window_ns`; continue spinning with `poll_active = true`.
    HotSpin {
        /// Elapsed nanoseconds since `last_work_ns`.
        idle_ns: u64,
    },
    /// Step 1 (`take_pending_events`) returned a non-zero bitmask before any
    /// ring was armed or `poll_active` was cleared.
    EventsPending {
        /// Non-zero `P0_EV_*` bitmask to handle before attempting sleep again.
        events: u32,
    },
    /// Step 4 detected new available descriptors on at least one ring (or a
    /// non-destructive wake flag); sleep was aborted and `poll_active` was
    /// restored to `true`.
    SleepAborted {
        /// Number of attached rings observed with `avail.idx != last_avail_idx`.
        ready_rings: usize,
        /// `true` if the backend reported a non-destructive pending wake flag.
        wake_pending: bool,
    },
    /// All attached rings remained empty across step 4, so the worker halted in
    /// step 5 and has now woken with `poll_active` restored to `true`.
    SleptAndWoke {
        /// Monotonic timestamp observed immediately after wakeup.
        wake_ns: u64,
    },
}

/// Error returned while validating attached rings or executing the poll-to-sleep
/// transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollSleepError {
    /// Attached ring belongs to a partition ID not statically routed to this
    /// worker's [`WorkerContext`] (design §7.1).
    UnassignedPartition {
        /// Zero-based index into the worker's attached ring slice.
        ring_index: usize,
        /// Partition ID carried by that ring.
        partition_id: u16,
    },
    /// `P0Frame::agent_arena` returned `None` for an attached ring's partition.
    MissingArena {
        /// Zero-based index into the worker's attached ring slice.
        ring_index: usize,
        /// Partition ID carried by that ring.
        partition_id: u16,
    },
    /// Underlying arena load/store failed while arming or re-checking a ring.
    Arena {
        /// Zero-based index into the worker's attached ring slice.
        ring_index: usize,
        /// Underlying arena error.
        error: FrameError,
    },
}

impl fmt::Display for PollSleepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnassignedPartition {
                ring_index,
                partition_id,
            } => write!(
                f,
                "ring {ring_index} belongs to unassigned partition {partition_id}"
            ),
            Self::MissingArena {
                ring_index,
                partition_id,
            } => write!(
                f,
                "ring {ring_index} has no arena view for partition {partition_id}"
            ),
            Self::Arena { ring_index, error } => {
                write!(f, "ring {ring_index} arena error: {error}")
            }
        }
    }
}

impl core::error::Error for PollSleepError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena { error, .. } => Some(error),
            Self::UnassignedPartition { .. } | Self::MissingArena { .. } => None,
        }
    }
}

/// Returns `true` when the worker has been idle for at least `hot_window_ns`.
///
/// Uses saturating subtraction so wrapped or non-monotonic timestamps never
/// panic or underflow.
#[inline]
pub const fn hot_window_expired(last_work_ns: u64, now_ns: u64, hot_window_ns: u64) -> bool {
    now_ns.saturating_sub(last_work_ns) >= hot_window_ns
}

/// Returns `true` if a guest doorbell must deliver a wakeup IPI after reading
/// `poll_active` following a `SeqCst` fence (design §7.1).
///
/// When `poll_active` is `true`, the worker is either hot-polling or will
/// re-check every attached ring before halting, so the IPI may be elided.
#[inline]
pub const fn should_wake_worker(poll_active: bool) -> bool {
    !poll_active
}

/// Guest/`cvm-hv`-side doorbell notification protocol matching design §7.1:
///
/// 1. Atomically sets `event_bit` in the worker's `pending_events`.
/// 2. Issues a full `SeqCst` store-load barrier (`MFENCE`).
/// 3. Reads that worker's `poll_active` flag with `Acquire` ordering.
/// 4. Returns `true` iff `poll_active == 0` (the caller must send an IPI).
#[inline]
pub fn notify_worker_if_sleeping(
    pending_events: &AtomicU32,
    event_bit: u32,
    poll_active: &AtomicU32,
) -> bool {
    pending_events.fetch_or(event_bit, Ordering::Release);
    fence(Ordering::SeqCst);
    let active = poll_active.load(Ordering::Acquire);
    should_wake_worker(active != 0)
}

/// Verifies that every ring in `rings` belongs to an agent statically assigned
/// to `ctx` so `poll_active` doorbell elision cannot drop an IPI across cores.
pub fn validate_assigned_rings(
    ctx: &WorkerContext,
    rings: &[DeviceSplitRing],
) -> Result<(), PollSleepError> {
    for (ring_index, ring) in rings.iter().enumerate() {
        let partition_id = ring.partition_id();
        if !ctx.is_assigned(partition_id) {
            return Err(PollSleepError::UnassignedPartition {
                ring_index,
                partition_id,
            });
        }
    }
    Ok(())
}

/// Backend hooks executed by [`WorkerPoller`] during adaptive polling and the
/// five-step poll-to-sleep transition.
///
/// Production workers use [`FramePollBackend`]; tests can implement this trait
/// directly to record operation ordering or inject concurrent guest pushes
/// strictly between step 2 (`set_poll_active(false)`) and step 4
/// (`has_pending_avail`).
pub trait PollSleepOps {
    /// Returns the number of rings attached to this worker.
    fn ring_count(&self) -> usize;

    /// Step 1: atomically swaps the worker's `pending_events` to `0` and
    /// returns the cleared bitmask.
    ///
    /// [`WorkerPoller`] guarantees this method is **never** called after step 1
    /// within a single transition attempt.
    fn take_pending_events(&mut self) -> u32;

    /// Step 2a: writes `used.avail_event = last_avail_idx` with `Release`
    /// ordering on ring `ring_index`.
    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError>;

    /// Step 2b / abort / wakeup: publishes the worker's `poll_active` flag in
    /// shared state (`VcpuSharedState.poll_active`).
    fn set_poll_active(&mut self, active: bool);

    /// Step 3: issues a full `SeqCst` store-load barrier (`MFENCE`).
    fn fence_seq_cst(&mut self);

    /// Step 4: re-reads `avail.idx` on ring `ring_index` and returns `true` if
    /// `avail.idx != last_avail_idx` (wrapping `u16` comparison).
    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError>;

    /// Optional non-destructive wake-flag check evaluated during step 4.
    ///
    /// Must **never** clear `pending_events`. Defaults to `false`.
    fn wake_pending(&mut self) -> bool {
        false
    }

    /// Step 5: halts the worker until woken by a doorbell IPI or timer
    /// (`P0Frame::poll_or_halt`).
    fn sleep(&mut self);

    /// Returns the current monotonic timestamp in nanoseconds.
    fn monotonic_ns(&self) -> u64;
}

/// [`PollSleepOps`] adapter over a [`P0Frame`] and its worker's attached
/// [`DeviceSplitRing`] slice.
///
/// Looks up each ring's arena on demand per operation so no long-lived immutable
/// arena borrow conflicts with `&mut F` hypercalls (`set_poll_active`,
/// `poll_or_halt`).
pub struct FramePollBackend<'a, F: P0Frame> {
    frame: &'a mut F,
    rings: &'a [DeviceSplitRing],
}

impl<'a, F: P0Frame> FramePollBackend<'a, F> {
    /// Wraps `frame` and the worker's attached `rings`.
    pub fn new(frame: &'a mut F, rings: &'a [DeviceSplitRing]) -> Self {
        Self { frame, rings }
    }
}

impl<F: P0Frame> PollSleepOps for FramePollBackend<'_, F> {
    fn ring_count(&self) -> usize {
        self.rings.len()
    }

    fn take_pending_events(&mut self) -> u32 {
        self.frame.take_pending_events()
    }

    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
        let ring = &self.rings[ring_index];
        let partition_id = ring.partition_id();
        let arena = self
            .frame
            .agent_arena(partition_id)
            .ok_or(PollSleepError::MissingArena {
                ring_index,
                partition_id,
            })?;
        ring.arm_avail_event(arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn set_poll_active(&mut self, active: bool) {
        self.frame.set_poll_active(active);
    }

    fn fence_seq_cst(&mut self) {
        fence(Ordering::SeqCst);
    }

    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
        let ring = &self.rings[ring_index];
        let partition_id = ring.partition_id();
        let arena = self
            .frame
            .agent_arena(partition_id)
            .ok_or(PollSleepError::MissingArena {
                ring_index,
                partition_id,
            })?;
        ring.has_pending_avail(arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn sleep(&mut self) {
        self.frame.poll_or_halt();
    }

    fn monotonic_ns(&self) -> u64 {
        self.frame.monotonic_ns()
    }
}

/// Per-worker adaptive polling controller implementing the 50 µs hot window and
/// the five-step poll-to-sleep transition over [`WorkerContext`] (design §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerPoller {
    state: WorkerPollState,
    last_work_ns: u64,
    hot_window_ns: u64,
    armed_rings: usize,
    sleep_entries: u64,
    sleep_aborts: u64,
    hot_spins: u64,
    pending_event_aborts: u64,
}

impl WorkerPoller {
    /// Creates a new [`WorkerPoller`] initialized in [`WorkerPollState::Polling`]
    /// with the default [`HOT_WINDOW_NS`] (50 µs) hot window.
    pub const fn new(now_ns: u64) -> Self {
        Self::with_hot_window(now_ns, HOT_WINDOW_NS)
    }

    /// Creates a new [`WorkerPoller`] initialized in [`WorkerPollState::Polling`]
    /// with an explicit hot-window duration in nanoseconds.
    pub const fn with_hot_window(now_ns: u64, hot_window_ns: u64) -> Self {
        Self {
            state: WorkerPollState::Polling,
            last_work_ns: now_ns,
            hot_window_ns,
            armed_rings: 0,
            sleep_entries: 0,
            sleep_aborts: 0,
            hot_spins: 0,
            pending_event_aborts: 0,
        }
    }

    /// Returns the current [`WorkerPollState`].
    #[inline]
    pub const fn state(&self) -> WorkerPollState {
        self.state
    }

    /// Returns the timestamp of the most recent work or wakeup event.
    #[inline]
    pub const fn last_work_ns(&self) -> u64 {
        self.last_work_ns
    }

    /// Returns the configured hot-polling window in nanoseconds.
    #[inline]
    pub const fn hot_window_ns(&self) -> u64 {
        self.hot_window_ns
    }

    /// Returns the number of rings currently armed with `used.avail_event`.
    #[inline]
    pub const fn armed_rings(&self) -> usize {
        self.armed_rings
    }

    /// Returns how many times this worker entered step 5 (`PollOrHalt`).
    #[inline]
    pub const fn sleep_entries(&self) -> u64 {
        self.sleep_entries
    }

    /// Returns how many times step 4 (or a step-4 error) aborted sleep.
    #[inline]
    pub const fn sleep_aborts(&self) -> u64 {
        self.sleep_aborts
    }

    /// Returns how many idle iterations stayed inside the hot polling window.
    #[inline]
    pub const fn hot_spins(&self) -> u64 {
        self.hot_spins
    }

    /// Returns how many sleep attempts aborted in step 1 due to pending events.
    #[inline]
    pub const fn pending_event_aborts(&self) -> u64 {
        self.pending_event_aborts
    }

    /// Places the worker into [`WorkerPollState::Polling`] with `poll_active = true`
    /// and resets `last_work_ns = now_ns`.
    pub fn activate(&mut self, ctx: &mut WorkerContext, frame: &mut impl P0Frame, now_ns: u64) {
        frame.set_poll_active(true);
        ctx.set_poll_active(true);
        self.state = WorkerPollState::Polling;
        self.last_work_ns = now_ns;
        self.armed_rings = 0;
    }

    /// Places the worker into [`WorkerPollState::Polling`] via `ops`.
    pub fn activate_with_ops(
        &mut self,
        ctx: &mut WorkerContext,
        ops: &mut impl PollSleepOps,
        now_ns: u64,
    ) {
        ops.set_poll_active(true);
        ctx.set_poll_active(true);
        self.state = WorkerPollState::Polling;
        self.last_work_ns = now_ns;
        self.armed_rings = 0;
    }

    /// Executes one adaptive poll-loop step over a [`P0Frame`] and its attached
    /// `rings`, validating that every ring belongs to a partition assigned to
    /// `ctx` before polling or arming.
    pub fn step_with_frame(
        &mut self,
        ctx: &mut WorkerContext,
        frame: &mut impl P0Frame,
        rings: &[DeviceSplitRing],
        work_count: usize,
    ) -> Result<PollStepOutcome, PollSleepError> {
        validate_assigned_rings(ctx, rings)?;
        let mut backend = FramePollBackend::new(frame, rings);
        self.step_with_ops(ctx, &mut backend, work_count)
    }

    /// Executes one adaptive poll-loop step using abstract [`PollSleepOps`].
    ///
    /// - When `work_count > 0`, refreshes `last_work_ns = now_ns` and keeps
    ///   `poll_active = true`.
    /// - When idle with `idle_ns < hot_window_ns`, stays in
    ///   [`WorkerPollState::Polling`] (`HotSpin`) without arming events or
    ///   sleeping.
    /// - When idle with `idle_ns >= hot_window_ns`, runs
    ///   [`Self::transition_to_sleep_with_ops`].
    ///
    /// Non-monotonic or wrapped clock readings (`now_ns < last_work_ns`) are
    /// handled safely without panicking by re-anchoring `last_work_ns = now_ns`
    /// and spinning for the fresh window.
    pub fn step_with_ops(
        &mut self,
        ctx: &mut WorkerContext,
        ops: &mut impl PollSleepOps,
        work_count: usize,
    ) -> Result<PollStepOutcome, PollSleepError> {
        ctx.record_sweep();
        let now_ns = ops.monotonic_ns();

        if work_count > 0 {
            self.ensure_polling(ctx, ops);
            self.last_work_ns = now_ns;
            return Ok(PollStepOutcome::WorkProcessed { work_count });
        }

        // Handle backwards or wrapped timestamps without underflow or livelock.
        if now_ns < self.last_work_ns {
            self.ensure_polling(ctx, ops);
            self.last_work_ns = now_ns;
            self.hot_spins = self.hot_spins.saturating_add(1);
            return Ok(PollStepOutcome::HotSpin { idle_ns: 0 });
        }

        let idle_ns = now_ns.saturating_sub(self.last_work_ns);
        if idle_ns < self.hot_window_ns {
            self.ensure_polling(ctx, ops);
            self.hot_spins = self.hot_spins.saturating_add(1);
            return Ok(PollStepOutcome::HotSpin { idle_ns });
        }

        self.transition_to_sleep_with_ops(ctx, ops, now_ns)
    }

    /// Runs the exact design §7.1 five-step poll-to-sleep transition:
    ///
    /// 1. Atomically take `pending_events` once; abort without arming if nonzero.
    /// 2. Arm `used.avail_event = last_avail_idx` on every attached ring, then
    ///    clear `poll_active = false`.
    /// 3. Issue a full `SeqCst` store-load barrier (`MFENCE`).
    /// 4. Re-check `avail.idx != last_avail_idx` on every attached ring (and
    ///    `ops.wake_pending()`). On any new work or error, immediately restore
    ///    `poll_active = true`, return to [`WorkerPollState::Polling`], and do
    ///    not sleep.
    /// 5. Otherwise call `ops.sleep()` (`PollOrHalt`), then restore
    ///    `poll_active = true` and refresh `last_work_ns` on wakeup.
    pub fn transition_to_sleep_with_ops(
        &mut self,
        ctx: &mut WorkerContext,
        ops: &mut impl PollSleepOps,
        now_ns: u64,
    ) -> Result<PollStepOutcome, PollSleepError> {
        // Step 1: Take pending_events once. Never clear pending_events after this point.
        let events = ops.take_pending_events();
        if events != 0 {
            self.ensure_polling(ctx, ops);
            self.last_work_ns = now_ns;
            self.pending_event_aborts = self.pending_event_aborts.saturating_add(1);
            if (events & P0_EV_AGENT_DOORBELL) != 0 {
                ctx.record_doorbell();
            }
            return Ok(PollStepOutcome::EventsPending { events });
        }

        let ring_count = ops.ring_count();

        // Step 2a: Arm avail_event = last_avail_idx on every attached ring.
        for ring_index in 0..ring_count {
            if let Err(err) = ops.arm_avail_event(ring_index) {
                self.armed_rings = ring_index;
                self.ensure_polling(ctx, ops);
                return Err(err);
            }
        }
        self.armed_rings = ring_count;

        // Step 2b: Clear poll_active so cvm-hv stops eliding doorbell IPIs.
        self.state = WorkerPollState::SleepArmed;
        ctx.set_poll_active(false);
        ops.set_poll_active(false);

        // Step 3: Full SeqCst store-load barrier (MFENCE).
        ops.fence_seq_cst();

        // Step 4: Re-check every attached ring's avail.idx and wake flag.
        let mut ready_rings = 0usize;
        for ring_index in 0..ring_count {
            match ops.has_pending_avail(ring_index) {
                Ok(true) => {
                    ready_rings += 1;
                }
                Ok(false) => {}
                Err(err) => {
                    // Fail safe: never sleep after an arena read error post-clear.
                    self.abort_sleep(ctx, ops, now_ns);
                    return Err(err);
                }
            }
        }
        let wake_pending = ops.wake_pending();
        if ready_rings > 0 || wake_pending {
            self.abort_sleep(ctx, ops, now_ns);
            return Ok(PollStepOutcome::SleepAborted {
                ready_rings,
                wake_pending,
            });
        }

        // Step 5: All rings remained empty; sleep until woken, then re-activate.
        self.state = WorkerPollState::Sleeping;
        self.sleep_entries = self.sleep_entries.saturating_add(1);
        ops.sleep();

        let wake_ns = ops.monotonic_ns();
        ops.set_poll_active(true);
        ctx.set_poll_active(true);
        self.state = WorkerPollState::Polling;
        self.armed_rings = 0;
        self.last_work_ns = wake_ns;
        Ok(PollStepOutcome::SleptAndWoke { wake_ns })
    }

    fn ensure_polling(&mut self, ctx: &mut WorkerContext, ops: &mut impl PollSleepOps) {
        if !ctx.poll_active() {
            ops.set_poll_active(true);
            ctx.set_poll_active(true);
        }
        self.state = WorkerPollState::Polling;
        self.armed_rings = 0;
    }

    fn abort_sleep(&mut self, ctx: &mut WorkerContext, ops: &mut impl PollSleepOps, now_ns: u64) {
        ops.set_poll_active(true);
        ctx.set_poll_active(true);
        self.state = WorkerPollState::Polling;
        self.armed_rings = 0;
        self.last_work_ns = now_ns;
        self.sleep_aborts = self.sleep_aborts.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::AtomicU32;

    use frame_api::UntypedSliceOps;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        ArenaRegion, EV_VIRTIO_BLK, EV_VIRTIO_NET, P0_EV_AGENT_DOORBELL, P0_EV_TIMER,
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
        VRING_RING_MASK, VRING_USED_AVAIL_EVENT_OFFSET,
    };

    use super::*;
    use crate::device_ring::DeviceSplitRing;

    const RING0_BASE: usize = 0x0000;
    const RING1_BASE: usize = 0x4000;
    const RING2_BASE: usize = 0x8000;
    const DATA_BASE: usize = 0xC000;
    const DATA_LEN: usize = 0x4000;
    const ARENA_LEN: usize = 0x1_0000;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LogOp {
        TakePendingEvents,
        ArmAvailEvent(usize),
        SetPollActive(bool),
        FenceSeqCst,
        RecheckAvail(usize),
        WakePending,
        Sleep,
    }

    struct AttachedMockRing {
        ring: DeviceSplitRing,
        arena: MockArenaView,
    }

    impl AttachedMockRing {
        fn new(partition_id: u16, event_mask: u32, base_offset: usize) -> Self {
            let arena = MockArenaView::with_len(ARENA_LEN).unwrap();
            let ring = DeviceSplitRing::new(
                partition_id,
                event_mask,
                base_offset,
                ArenaRegion::new(DATA_BASE, DATA_LEN),
            )
            .unwrap();
            Self { ring, arena }
        }

        fn push_guest_desc(&self, desc_idx: u16, avail_idx: u16, data_off: usize, len: u32) {
            let desc_off = self.ring.base_offset()
                + VRING_DESC_OFFSET
                + usize::from(desc_idx) * VRING_DESC_SIZE;
            let mut raw = [0u8; VRING_DESC_SIZE];
            raw[0..8].copy_from_slice(&(data_off as u64).to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&0u16.to_le_bytes());
            raw[14..16].copy_from_slice(&0u16.to_le_bytes());
            self.arena.write_bytes(desc_off, &raw).unwrap();

            let slot = usize::from(avail_idx & VRING_RING_MASK);
            let ring_off = self.ring.base_offset() + VRING_AVAIL_RING_OFFSET + slot * 2;
            self.arena.store_u16_release(ring_off, desc_idx).unwrap();
            self.arena
                .store_u16_release(
                    self.ring.base_offset() + VRING_AVAIL_IDX_OFFSET,
                    avail_idx.wrapping_add(1),
                )
                .unwrap();
        }

        fn read_avail_event(&self) -> u16 {
            self.arena
                .load_u16_acquire(self.ring.base_offset() + VRING_USED_AVAIL_EVENT_OFFSET)
                .unwrap()
        }
    }

    struct RecordingOps {
        rings: Vec<AttachedMockRing>,
        pending_events: u32,
        poll_active: bool,
        wake_pending: bool,
        now_ns: u64,
        wake_ns: u64,
        log: Vec<LogOp>,
        on_clear_poll_active: Option<fn(&mut [AttachedMockRing])>,
        fail_arm_ring: Option<usize>,
        fail_recheck_ring: Option<usize>,
        take_events_calls: usize,
        sleep_calls: usize,
    }

    impl RecordingOps {
        fn new(rings: Vec<AttachedMockRing>, now_ns: u64) -> Self {
            Self {
                rings,
                pending_events: 0,
                poll_active: true,
                wake_pending: false,
                now_ns,
                wake_ns: now_ns.wrapping_add(1_000),
                log: Vec::new(),
                on_clear_poll_active: None,
                fail_arm_ring: None,
                fail_recheck_ring: None,
                take_events_calls: 0,
                sleep_calls: 0,
            }
        }
    }

    impl PollSleepOps for RecordingOps {
        fn ring_count(&self) -> usize {
            self.rings.len()
        }

        fn take_pending_events(&mut self) -> u32 {
            self.take_events_calls += 1;
            self.log.push(LogOp::TakePendingEvents);
            let prev = self.pending_events;
            self.pending_events = 0;
            prev
        }

        fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
            self.log.push(LogOp::ArmAvailEvent(ring_index));
            if self.fail_arm_ring == Some(ring_index) {
                return Err(PollSleepError::Arena {
                    ring_index,
                    error: FrameError::OutOfBounds,
                });
            }
            let entry = &self.rings[ring_index];
            entry
                .ring
                .arm_avail_event(&entry.arena)
                .map_err(|error| PollSleepError::Arena { ring_index, error })
        }

        fn set_poll_active(&mut self, active: bool) {
            self.poll_active = active;
            self.log.push(LogOp::SetPollActive(active));
            if !active {
                if let Some(hook) = self.on_clear_poll_active.take() {
                    hook(&mut self.rings);
                }
            }
        }

        fn fence_seq_cst(&mut self) {
            fence(Ordering::SeqCst);
            self.log.push(LogOp::FenceSeqCst);
        }

        fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
            self.log.push(LogOp::RecheckAvail(ring_index));
            if self.fail_recheck_ring == Some(ring_index) {
                return Err(PollSleepError::Arena {
                    ring_index,
                    error: FrameError::OutOfBounds,
                });
            }
            let entry = &self.rings[ring_index];
            entry
                .ring
                .has_pending_avail(&entry.arena)
                .map_err(|error| PollSleepError::Arena { ring_index, error })
        }

        fn wake_pending(&mut self) -> bool {
            self.log.push(LogOp::WakePending);
            self.wake_pending
        }

        fn sleep(&mut self) {
            self.sleep_calls += 1;
            self.log.push(LogOp::Sleep);
            self.now_ns = self.wake_ns;
        }

        fn monotonic_ns(&self) -> u64 {
            self.now_ns
        }
    }

    #[test]
    fn hot_window_stays_polling_until_exact_50us_boundary() {
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut poller = WorkerPoller::new(10_000);
        let mut ops = RecordingOps::new(
            vec![
                AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE),
                AttachedMockRing::new(2, EV_VIRTIO_NET, RING1_BASE),
            ],
            10_000,
        );
        poller.activate_with_ops(&mut ctx, &mut ops, 10_000);
        ops.log.clear();

        assert_eq!(HOT_WINDOW_NS, 50_000);
        assert!(poller.state().is_polling());
        assert!(ctx.poll_active());

        // 49,999 ns idle: must remain in Polling without arming or sleeping.
        ops.now_ns = 10_000 + 49_999;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 49_999 }
        );
        assert!(poller.state().is_polling());
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert!(ops.log.is_empty());
        assert_eq!(ops.sleep_calls, 0);
        assert_eq!(poller.hot_spins(), 1);
        assert!(!hot_window_expired(10_000, 59_999, HOT_WINDOW_NS));
        assert!(hot_window_expired(10_000, 60_000, HOT_WINDOW_NS));

        // 50,000 ns idle: must execute the full five-step transition and sleep.
        ops.now_ns = 10_000 + 50_000;
        ops.wake_ns = 90_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::SleptAndWoke { wake_ns: 90_000 }
        );
        assert_eq!(ops.sleep_calls, 1);
        assert_eq!(poller.sleep_entries(), 1);
        assert!(poller.state().is_polling());
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert_eq!(poller.last_work_ns(), 90_000);
        assert_eq!(poller.armed_rings(), 0);
    }

    #[test]
    fn exact_five_step_operation_order_log() {
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut poller = WorkerPoller::new(0);
        let mut r0 = AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE);
        let mut r1 = AttachedMockRing::new(2, EV_VIRTIO_NET, RING1_BASE);
        r0.ring.set_cursors_for_test(7, 0);
        r0.arena
            .store_u16_release(RING0_BASE + VRING_AVAIL_IDX_OFFSET, 7)
            .unwrap();
        r1.ring.set_cursors_for_test(19, 0);
        r1.arena
            .store_u16_release(RING1_BASE + VRING_AVAIL_IDX_OFFSET, 19)
            .unwrap();

        let mut ops = RecordingOps::new(vec![r0, r1], 0);
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.log.clear();

        ops.now_ns = HOT_WINDOW_NS;
        ops.wake_ns = HOT_WINDOW_NS + 25_000;
        let outcome = poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap();
        assert_eq!(
            outcome,
            PollStepOutcome::SleptAndWoke {
                wake_ns: HOT_WINDOW_NS + 25_000
            }
        );

        assert_eq!(
            ops.log,
            vec![
                LogOp::TakePendingEvents,
                LogOp::ArmAvailEvent(0),
                LogOp::ArmAvailEvent(1),
                LogOp::SetPollActive(false),
                LogOp::FenceSeqCst,
                LogOp::RecheckAvail(0),
                LogOp::RecheckAvail(1),
                LogOp::WakePending,
                LogOp::Sleep,
                LogOp::SetPollActive(true),
            ]
        );
        // Step 1 never clears pending_events again after taking it once.
        assert_eq!(ops.take_events_calls, 1);
        // Verify avail_event was armed to each ring's exact last_avail_idx.
        assert_eq!(ops.rings[0].read_avail_event(), 7);
        assert_eq!(ops.rings[1].read_avail_event(), 19);
    }

    #[test]
    fn lost_wakeup_race_between_clear_and_recheck_aborts_sleep_and_processes_request() {
        fn inject_between_clear_and_recheck(rings: &mut [AttachedMockRing]) {
            rings[0].push_guest_desc(0, 0, DATA_BASE, 512);
        }

        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(0);
        let mut ops =
            RecordingOps::new(vec![AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE)], 0);
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.log.clear();
        ops.on_clear_poll_active = Some(inject_between_clear_and_recheck);

        ops.now_ns = HOT_WINDOW_NS;
        let outcome = poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap();
        assert_eq!(
            outcome,
            PollStepOutcome::SleepAborted {
                ready_rings: 1,
                wake_pending: false,
            }
        );
        assert_eq!(ops.sleep_calls, 0);
        assert_eq!(poller.sleep_entries(), 0);
        assert_eq!(poller.sleep_aborts(), 1);
        assert!(poller.state().is_polling());
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert_eq!(poller.last_work_ns(), HOT_WINDOW_NS);
        assert_eq!(poller.armed_rings(), 0);

        assert_eq!(
            ops.log,
            vec![
                LogOp::TakePendingEvents,
                LogOp::ArmAvailEvent(0),
                LogOp::SetPollActive(false),
                LogOp::FenceSeqCst,
                LogOp::RecheckAvail(0),
                LogOp::WakePending,
                LogOp::SetPollActive(true),
            ]
        );

        // Worker immediately pops and processes the injected descriptor.
        let entry = &mut ops.rings[0];
        let chain = entry.ring.pop_avail(&entry.arena).unwrap().unwrap();
        assert_eq!(chain.head(), 0);
        assert_eq!(chain.total_bytes(), 512);
        assert!(!entry.ring.has_pending_avail(&entry.arena).unwrap());
    }

    #[test]
    fn multi_ring_recheck_aborts_sleep_when_last_ring_has_work() {
        fn inject_on_ring_2(rings: &mut [AttachedMockRing]) {
            rings[2].push_guest_desc(3, 0, DATA_BASE, 1024);
        }

        let mut ctx = WorkerContext::new(0, vec![1, 2, 3]).unwrap();
        let mut poller = WorkerPoller::new(0);
        let mut ops = RecordingOps::new(
            vec![
                AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE),
                AttachedMockRing::new(2, EV_VIRTIO_NET, RING1_BASE),
                AttachedMockRing::new(3, EV_VIRTIO_NET, RING2_BASE),
            ],
            0,
        );
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.log.clear();
        ops.on_clear_poll_active = Some(inject_on_ring_2);

        ops.now_ns = HOT_WINDOW_NS;
        let outcome = poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap();
        assert_eq!(
            outcome,
            PollStepOutcome::SleepAborted {
                ready_rings: 1,
                wake_pending: false,
            }
        );
        assert_eq!(ops.sleep_calls, 0);
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert!(poller.state().is_polling());
        assert_eq!(
            ops.log,
            vec![
                LogOp::TakePendingEvents,
                LogOp::ArmAvailEvent(0),
                LogOp::ArmAvailEvent(1),
                LogOp::ArmAvailEvent(2),
                LogOp::SetPollActive(false),
                LogOp::FenceSeqCst,
                LogOp::RecheckAvail(0),
                LogOp::RecheckAvail(1),
                LogOp::RecheckAvail(2),
                LogOp::WakePending,
                LogOp::SetPollActive(true),
            ]
        );

        let entry = &mut ops.rings[2];
        let chain = entry.ring.pop_avail(&entry.arena).unwrap().unwrap();
        assert_eq!(chain.head(), 3);
        assert_eq!(chain.total_bytes(), 1024);
    }

    #[test]
    fn activity_during_hot_window_resets_50us_timer() {
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(0);
        let mut ops =
            RecordingOps::new(vec![AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE)], 0);
        poller.activate_with_ops(&mut ctx, &mut ops, 0);

        // Idle at 30 us.
        ops.now_ns = 30_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 30_000 }
        );

        // Work arrives at 35 us -> resets last_work_ns to 35_000.
        ops.now_ns = 35_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 2).unwrap(),
            PollStepOutcome::WorkProcessed { work_count: 2 }
        );
        assert_eq!(poller.last_work_ns(), 35_000);
        assert!(poller.state().is_polling());
        assert!(ctx.poll_active());

        // At 84,999 ns (49,999 ns since work): still hot spinning.
        ops.now_ns = 84_999;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 49_999 }
        );
        assert_eq!(ops.sleep_calls, 0);

        // At 85,000 ns (50,000 ns since work): sleeps.
        ops.now_ns = 85_000;
        ops.wake_ns = 100_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::SleptAndWoke { wake_ns: 100_000 }
        );
        assert_eq!(ops.sleep_calls, 1);
    }

    #[test]
    fn guest_kick_suppressed_while_polling_and_delivered_when_sleeping() {
        assert!(!should_wake_worker(true));
        assert!(should_wake_worker(false));

        let pending_events = AtomicU32::new(0);
        let poll_active = AtomicU32::new(1);

        // While poll_active == 1: event bit is still set, but IPI is suppressed.
        assert!(!notify_worker_if_sleeping(
            &pending_events,
            P0_EV_AGENT_DOORBELL,
            &poll_active
        ));
        assert_eq!(pending_events.load(Ordering::Acquire), P0_EV_AGENT_DOORBELL);

        // Once worker clears poll_active == 0: wakeup IPI must be delivered.
        pending_events.store(0, Ordering::Release);
        poll_active.store(0, Ordering::Release);
        assert!(notify_worker_if_sleeping(
            &pending_events,
            P0_EV_AGENT_DOORBELL,
            &poll_active
        ));
        assert_eq!(pending_events.load(Ordering::Acquire), P0_EV_AGENT_DOORBELL);
    }

    #[test]
    fn wrapping_u16_avail_idx_at_65535_to_0_aborts_sleep_and_sleeps_when_equal() {
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(0);

        // Case 1: equal at u16::MAX -> sleeps cleanly.
        let mut r_eq = AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE);
        r_eq.ring.set_cursors_for_test(u16::MAX, 0);
        r_eq.arena
            .store_u16_release(RING0_BASE + VRING_AVAIL_IDX_OFFSET, u16::MAX)
            .unwrap();
        let mut ops = RecordingOps::new(vec![r_eq], 0);
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.now_ns = HOT_WINDOW_NS;
        ops.wake_ns = HOT_WINDOW_NS + 5_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::SleptAndWoke {
                wake_ns: HOT_WINDOW_NS + 5_000
            }
        );
        assert_eq!(ops.rings[0].read_avail_event(), u16::MAX);

        // Case 2: guest wraps avail.idx from 65535 -> 0 between step 2 and step 4.
        fn wrap_push(rings: &mut [AttachedMockRing]) {
            rings[0].push_guest_desc(5, u16::MAX, DATA_BASE, 256);
        }
        let mut r_wrap = AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE);
        r_wrap.ring.set_cursors_for_test(u16::MAX, 0);
        r_wrap
            .arena
            .store_u16_release(RING0_BASE + VRING_AVAIL_IDX_OFFSET, u16::MAX)
            .unwrap();
        let mut ops_wrap = RecordingOps::new(vec![r_wrap], 0);
        poller.activate_with_ops(&mut ctx, &mut ops_wrap, 0);
        ops_wrap.on_clear_poll_active = Some(wrap_push);
        ops_wrap.now_ns = HOT_WINDOW_NS;

        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops_wrap, 0).unwrap(),
            PollStepOutcome::SleepAborted {
                ready_rings: 1,
                wake_pending: false,
            }
        );
        assert_eq!(ops_wrap.sleep_calls, 0);
        assert_eq!(ops_wrap.rings[0].read_avail_event(), u16::MAX);
        assert_eq!(
            ops_wrap.rings[0]
                .ring
                .read_avail_idx(&ops_wrap.rings[0].arena)
                .unwrap(),
            0
        );
        let entry = &mut ops_wrap.rings[0];
        let chain = entry.ring.pop_avail(&entry.arena).unwrap().unwrap();
        assert_eq!(chain.head(), 5);
        assert_eq!(entry.ring.last_avail_idx(), 0);
    }

    #[test]
    fn non_monotonic_and_wrapping_clock_never_panics_and_recovers() {
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(u64::MAX - 10);
        let mut ops = RecordingOps::new(
            vec![AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE)],
            u64::MAX - 10,
        );
        poller.activate_with_ops(&mut ctx, &mut ops, u64::MAX - 10);

        // Clock wraps past u64::MAX -> 20: no panic, re-anchors safely.
        ops.now_ns = 20;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 0 }
        );
        assert_eq!(poller.last_work_ns(), 20);

        // Clock regresses backwards from 20 -> 5: no panic, re-anchors to 5.
        ops.now_ns = 5;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 0 }
        );
        assert_eq!(poller.last_work_ns(), 5);

        // Forward progress of 50 us from 5 -> sleeps at 50_005.
        ops.now_ns = 5 + HOT_WINDOW_NS;
        ops.wake_ns = 60_000;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::SleptAndWoke { wake_ns: 60_000 }
        );
    }

    #[test]
    fn pending_events_abort_step1_and_wake_flag_aborts_step4_without_clearing() {
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(0);
        let mut ops =
            RecordingOps::new(vec![AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE)], 0);
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.log.clear();

        // Step 1: non-zero pending_events returns before arming or clearing poll_active.
        ops.pending_events = P0_EV_AGENT_DOORBELL | P0_EV_TIMER;
        ops.now_ns = HOT_WINDOW_NS;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::EventsPending {
                events: P0_EV_AGENT_DOORBELL | P0_EV_TIMER
            }
        );
        assert_eq!(ops.log, vec![LogOp::TakePendingEvents]);
        assert_eq!(ctx.doorbells_handled(), 1);
        assert_eq!(poller.pending_event_aborts(), 1);
        assert!(ctx.poll_active());
        assert_eq!(ops.sleep_calls, 0);

        // Step 4: non-destructive wake_pending aborts sleep without calling take_pending_events again.
        ops.log.clear();
        ops.take_events_calls = 0;
        ops.wake_pending = true;
        ops.now_ns = HOT_WINDOW_NS * 2;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0).unwrap(),
            PollStepOutcome::SleepAborted {
                ready_rings: 0,
                wake_pending: true,
            }
        );
        assert_eq!(ops.take_events_calls, 1);
        assert_eq!(ops.sleep_calls, 0);
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
    }

    #[test]
    fn arena_errors_never_leave_worker_sleeping_with_poll_active_false() {
        let mut ctx = WorkerContext::new(0, vec![1, 2]).unwrap();
        let mut poller = WorkerPoller::new(0);

        // Error in step 2a (before clearing poll_active).
        let mut ops = RecordingOps::new(
            vec![
                AttachedMockRing::new(1, EV_VIRTIO_BLK, RING0_BASE),
                AttachedMockRing::new(2, EV_VIRTIO_NET, RING1_BASE),
            ],
            0,
        );
        poller.activate_with_ops(&mut ctx, &mut ops, 0);
        ops.fail_arm_ring = Some(1);
        ops.now_ns = HOT_WINDOW_NS;
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0),
            Err(PollSleepError::Arena {
                ring_index: 1,
                error: FrameError::OutOfBounds,
            })
        );
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert!(poller.state().is_polling());
        assert_eq!(ops.sleep_calls, 0);

        // Error in step 4 (after clearing poll_active): must restore poll_active = true!
        ops.fail_arm_ring = None;
        ops.fail_recheck_ring = Some(0);
        assert_eq!(
            poller.step_with_ops(&mut ctx, &mut ops, 0),
            Err(PollSleepError::Arena {
                ring_index: 0,
                error: FrameError::OutOfBounds,
            })
        );
        assert!(ctx.poll_active());
        assert!(ops.poll_active);
        assert!(poller.state().is_polling());
        assert_eq!(poller.armed_rings(), 0);
        assert_eq!(ops.sleep_calls, 0);
        assert_eq!(poller.sleep_aborts(), 1);
    }

    #[test]
    fn frame_poll_backend_integrates_with_mock_p0_frame_and_validates_routing() {
        let mut frame = MockP0Frame::with_arena_size(0, 2, ARENA_LEN).unwrap();
        let mut ctx = WorkerContext::new(0, vec![1]).unwrap();
        let mut poller = WorkerPoller::new(0);

        let r1 = DeviceSplitRing::new(
            1,
            EV_VIRTIO_BLK,
            RING0_BASE,
            ArenaRegion::new(DATA_BASE, DATA_LEN),
        )
        .unwrap();
        let r2_unassigned = DeviceSplitRing::new(
            2,
            EV_VIRTIO_NET,
            RING0_BASE,
            ArenaRegion::new(DATA_BASE, DATA_LEN),
        )
        .unwrap();

        // Rejects rings belonging to an unassigned partition.
        assert_eq!(
            poller.step_with_frame(&mut ctx, &mut frame, &[r2_unassigned], 0),
            Err(PollSleepError::UnassignedPartition {
                ring_index: 0,
                partition_id: 2,
            })
        );

        // Valid ring assigned to this worker transitions cleanly through MockP0Frame.
        poller.activate(&mut ctx, &mut frame, 0);
        assert!(frame.poll_active);
        frame.monotonic_ns = 49_999;
        assert_eq!(
            poller
                .step_with_frame(&mut ctx, &mut frame, core::slice::from_ref(&r1), 0)
                .unwrap(),
            PollStepOutcome::HotSpin { idle_ns: 49_999 }
        );
        assert_eq!(frame.poll_or_halt_calls, 0);

        frame.monotonic_ns = 50_000;
        assert_eq!(
            poller
                .step_with_frame(&mut ctx, &mut frame, core::slice::from_ref(&r1), 0)
                .unwrap(),
            PollStepOutcome::SleptAndWoke { wake_ns: 50_000 }
        );
        assert_eq!(frame.poll_or_halt_calls, 1);
        assert!(frame.poll_active);
        assert!(ctx.poll_active());

        // MissingArena when WorkerContext assigns a partition absent from P0Frame.
        let mut sparse_frame = MockP0Frame::with_partition_ids(0, &[1], ARENA_LEN).unwrap();
        let mut sparse_ctx = WorkerContext::new(0, vec![1, 3]).unwrap();
        let r3_missing = DeviceSplitRing::new(
            3,
            EV_VIRTIO_BLK,
            RING0_BASE,
            ArenaRegion::new(DATA_BASE, DATA_LEN),
        )
        .unwrap();
        poller.activate(&mut sparse_ctx, &mut sparse_frame, 0);
        sparse_frame.monotonic_ns = HOT_WINDOW_NS;
        assert_eq!(
            poller.step_with_frame(&mut sparse_ctx, &mut sparse_frame, &[r3_missing], 0),
            Err(PollSleepError::MissingArena {
                ring_index: 0,
                partition_id: 3,
            })
        );
        assert!(sparse_frame.poll_active);
        assert!(sparse_ctx.poll_active());
        assert_eq!(sparse_frame.poll_or_halt_calls, 0);
    }
}
