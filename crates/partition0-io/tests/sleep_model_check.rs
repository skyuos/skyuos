//! IO41 exhaustive explicit-state model checker for the two-worker Partition 0
//! sleep protocol and the symmetric agent-side `used_event` mirror (design §7.1, §9).
//!
//! Zero external model-checking dependencies (`#![forbid(unsafe_code)]`, zero
//! `Cargo.toml` / `Cargo.lock` changes). Explores every reachable interleaving
//! via canonical BFS with state deduplication across:
//!
//! 1. **Two-worker × four-agent doorbell & poll-to-sleep model** (`W0` serving
//!    `A0`, `A1`; `W1` serving `A2`, `A3`), matching `IO03` (`poll_sleep.rs`,
//!    `runtime.rs`) and `VG02` (`split_ring.rs`, `event_idx.rs`), including:
//!    - per-worker `VcpuSharedState` (`pending_events`, `poll_active`, IPI flag)
//!    - static agent-to-worker routing
//!    - wrapping `u16` ring indices (`0xFFFF -> 0x0000`) and stale `avail_event`
//!    - store-buffered visibility for `avail.idx`, `used.avail_event`,
//!      `poll_active`, and `pending_events` (flushed by `SeqCst` / `MFENCE` or
//!      nondeterministically)
//!    - worker re-looping across multiple sleep/wake cycles
//! 2. **One-worker × two-agent full-store-buffer repeated-cycle model**, verifying
//!    two sequential publishes per agent across wrap-around with arbitrary
//!    nondeterministic store-buffer flushes and full liveness (no terminal deadlock
//!    with unconsumed work).
//! 3. **Symmetric agent-side `used_event` mirror model** (`IO02` + `VG02`),
//!    covering a multi-queue agent (`EV_VIRTIO_BLK` + `EV_VIRTIO_NET`) arming
//!    `avail.used_event` on both queues before `PollOrHalt` while Partition 0
//!    publishes `used.idx`, fences, reads `used_event`, and injects events, with
//!    store-buffered visibility and wrap-around (`0xFFFF -> 0x0000`).
//! 4. **Bidirectional coupled two-worker end-to-end model** joining request
//!    (`avail.idx` / `avail_event` / `DmaNotify`) and completion (`used.idx` /
//!    `used_event` / `EV_VIRTIO_*`) handshakes across two workers and two agents
//!    routed one per worker.
//! 5. **Negative mutation checks** confirming the model checker catches every
//!    class of lost-wakeup bug:
//!    - `SharedPollActive` (two workers sharing one `poll_active`, §7.1)
//!    - `MisroutedDoorbell` (agent routed to `W1` ringing `W0`)
//!    - `MissingWorkerFence` (worker skips `MFENCE` before `avail.idx` recheck)
//!    - `MissingGuestPublishFence` (agent skips `MFENCE` before reading `avail_event`)
//!    - `MissingDmaNotifyFence` (`DmaNotify` skips `MFENCE` before reading `poll_active`)
//!    - `LatePendingEventsClear` (worker clears `pending_events` after Step 1)
//!    - `SkipArmAvailEvent` (worker skips arming `used.avail_event`)
//!    - `SkipRecheckSecondRing` (worker forgets to recheck its second agent's ring)
//!    - `MissingAgentUsedFence` (agent skips `MFENCE` before `used.idx` recheck)
//!    - `MissingWorkerUsedFence` (worker skips `MFENCE` before reading `used_event`)
//!    - `SkipArmUsedEvent` (agent skips arming `avail.used_event`)
//!    - `SkipRecheckSecondQueue` (agent forgets to recheck its second queue's `used.idx`)
//!    - `LateAgentPendingClear` (agent clears `pending_events` after recheck)
//! 6. **Production-type multi-step stress/model-check tests** driving real
//!    `WorkerContext`, `WorkerPoller`, `DeviceSplitRing`, `SplitRing`,
//!    `MockP0Frame`, `MockArenaView`, and `notify_worker_if_sleeping` across
//!    two workers, four agents (plus multi-queue), wrap-around, coalesced
//!    notifications, spurious wakeups, cross-worker rejection, and the full
//!    65,536-wrap saturation boundary.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::AtomicU32;
use std::time::Instant;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{
    ArenaRegion, EV_VIRTIO_BLK, EV_VIRTIO_NET, P0_EV_AGENT_DOORBELL, STATIC_DMA_ARENA_SIZE,
    VIRTIO_BLK_DATA, VIRTIO_BLK_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
    VRING_AVAIL_IDX_OFFSET, VRING_USED_AVAIL_EVENT_OFFSET, VRING_USED_IDX_OFFSET,
};
use p0_frame::mock::{MockArenaView, MockP0Frame};
use partition0_io::{
    need_event as p0_need_event, notify_worker_if_sleeping, should_wake_worker, DeviceSplitRing,
    P0FrameEventInjector, PollSleepError, PollSleepOps, PollStepOutcome, WorkerContext,
    WorkerPoller, HOT_WINDOW_NS,
};
use virtio_guest::{need_event as guest_need_event, Desc, HaltCheck, SplitRing};

// ============================================================================
// Common model-checking helpers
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

/// Exact wrapping threshold helper matching `IO02` and `VG02`.
/// Also double-checked against both production functions in a dedicated test.
#[inline]
const fn need_event_model(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

/// Bounded wrapping `u16` sequence counter relative to `START_IDX`.
const START_IDX: u16 = 0xFFFF;
/// Stale `avail_event` / `used_event` placed ahead of `START_IDX` to model hot
/// polling suppressing notifications until the peer explicitly arms the threshold.
const STALE_EVENT_IDX: u16 = 0x0004;

// ============================================================================
// Model 1: Two-Worker × Four-Agent Doorbell & Poll-to-Sleep Protocol (IO03+VG02)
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
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum WorkerPc {
    /// Actively polling attached rings (drains any visible `avail.idx`).
    Polling,
    /// Step 1: atomically take `pending_events`; if nonzero return to `Polling`.
    TakePending,
    /// Step 2a: arm `used.avail_event = last_avail_idx` on ring `idx` (`0` or `1`).
    ArmAvailEvent(u8),
    /// Step 2b: write `poll_active = false`.
    ClearPollActive,
    /// Step 3: full `SeqCst` store-load barrier (`MFENCE`).
    Fence,
    /// Step 4: re-read `avail.idx` on ring `idx` (`0` or `1`).
    RecheckAvail(u8),
    /// Step 5: `PollOrHalt` (`CLI; check pending_events || ipi_pending; STI; HLT`).
    PollOrHalt,
    /// Halted inside `HLT`; wakes only on `ipi_pending`.
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AgentPc {
    /// Ready to publish next descriptor (if `published < budget`).
    Idle,
    /// Published `avail.idx` (`Release`); waiting to execute `MFENCE` before reading `avail_event`.
    AvailFence,
    /// Read `used.avail_event` (`Acquire`) and evaluate `need_event`.
    CheckAvailEvent,
    /// Inside `DmaNotify`: atomically set target worker's `pending_events |= bit`.
    NotifySetPending,
    /// Inside `DmaNotify`: `MFENCE` between `pending_events` store and `poll_active` load.
    NotifyFence,
    /// Inside `DmaNotify`: load target worker's `poll_active`; send IPI iff `0`.
    NotifyReadPollActive,
    /// Finished publishing its request(s).
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WorkerState {
    pc: WorkerPc,
    /// Local value of `poll_active` (mirrors `WorkerContext::poll_active`).
    poll_active_local: bool,
    /// Memory-visible value of `poll_active` (when not `shared_poll_active`).
    poll_active_mem: bool,
    /// Pending un-flushed store to `poll_active` (models store-load reordering).
    poll_active_buf: Option<bool>,
    /// Memory-visible `pending_events` bit (`P0_EV_AGENT_DOORBELL` coalesced).
    pending_events_mem: bool,
    /// Un-flushed `DmaNotify` write to `pending_events` (only used when `missing_dma_notify_fence`).
    pending_events_buf: bool,
    /// Pending hardware IPI latched for this worker's core (`HLT` wakes iff true).
    ipi_pending: bool,
    /// Worker's consumed cursor for each of its 2 attached rings (`0`, `1`).
    last_avail_idx: [u16; 2],
    /// Local pending `used.avail_event` stores awaiting flush to memory.
    avail_event_buf: [Option<u16>; 2],
    /// Whether Step 4 already observed new work on an earlier ring.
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
    /// Agent's local cached `avail.idx`.
    avail_idx_local: u16,
    /// Memory-visible `avail.idx`.
    avail_idx_mem: u16,
    /// Un-flushed store to `avail.idx`.
    avail_idx_buf: Option<u16>,
    /// `last_avail_notified` watermark (`VG02`).
    last_avail_notified: u16,
    /// Memory-visible `used.avail_event` for this agent's ring.
    avail_event_mem: u16,
    /// How many publishes this agent has completed (<= budget).
    published: u8,
    /// Whether `DmaNotify` target worker was entered during `NotifySetPending`.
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
            notified_worker: 0,
        }
    }
}

/// Compact canonical state for the 2-worker × 4-agent model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TwoWorkerState<const W: usize, const A: usize> {
    workers: [WorkerState; W],
    agents: [AgentState; A],
    /// Used strictly by the `shared_poll_active` negative mutant (design §7.1).
    shared_poll_active_mem: bool,
    shared_poll_active_buf: Option<bool>,
}

/// Maps agent index `a` to `(worker_idx, ring_slot)` under static routing:
/// - `A0 -> (W0, 0)`, `A1 -> (W0, 1)`
/// - `A2 -> (W1, 0)`, `A3 -> (W1, 1)`
///
/// When `W == 1`, all agents map to `(0, a)`.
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

#[inline]
const fn notify_target_worker<const W: usize>(agent_idx: usize, mutants: SleepMutants) -> usize {
    if W == 2 && mutants.misroute_agent3_to_worker0 && agent_idx == 3 {
        0
    } else {
        static_route::<W>(agent_idx).0
    }
}

fn check_sleep_invariant<const W: usize, const A: usize>(
    state: &TwoWorkerState<W, A>,
) -> Option<String> {
    for (w_idx, w) in state.workers.iter().enumerate() {
        if w.pc != WorkerPc::Halted || w.ipi_pending {
            continue;
        }
        // Any routed agent that has finished its publish path (either sent
        // DmaNotify or suppressed it) while its request remains unconsumed
        // while the serving worker is halted with no pending IPI is a lost doorbell!
        for (a_idx, a) in state.agents.iter().enumerate() {
            let (owner, slot) = static_route::<W>(a_idx);
            if owner != w_idx {
                continue;
            }
            if a.pc == AgentPc::Done && a.avail_idx_local != w.last_avail_idx[slot] {
                return Some(format!(
                    "LOST DOORBELL: worker W{w_idx} halted with no IPI while routed agent A{a_idx} \
                     is Done with avail_idx_local={:#06x} (mem={:#06x}) != last_avail_idx={:#06x} \
                     (avail_event_mem={:#06x}, pending_events_mem={}, pending_events_buf={})",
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
    if state.workers[w_idx].pending_events_buf {
        state.workers[w_idx].pending_events_mem = true;
        state.workers[w_idx].pending_events_buf = false;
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
            // Setting poll_active = true on wakeup/abort becomes visible immediately
            // (conservative: matching x86 waking core advertising hot polling).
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
                // Check visible work on all assigned rings.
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
                    // Hot window expired: start the five-step poll-to-sleep transition.
                    let mut next = *state;
                    next.workers[w_idx].pc = WorkerPc::TakePending;
                    out.push(next);
                }
            }
            WorkerPc::TakePending => {
                let mut next = *state;
                let had_events = next.workers[w_idx].pending_events_mem;
                // Atomic swap to 0 (Step 1).
                next.workers[w_idx].pending_events_mem = false;
                if had_events {
                    next.workers[w_idx].pc = WorkerPc::Polling;
                } else {
                    next.workers[w_idx].abort_sleep = false;
                    next.workers[w_idx].pc = WorkerPc::ArmAvailEvent(0);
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
                next.workers[w_idx].pc = WorkerPc::Fence;
                out.push(next);
            }
            WorkerPc::Fence => {
                let mut next = *state;
                if !mutants.missing_worker_fence {
                    flush_worker_buffers(&mut next, w_idx, mutants);
                }
                next.workers[w_idx].pc = WorkerPc::RecheckAvail(0);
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
                // A late pending_events clear after Step 1 reproduces the classic bug
                // where a doorbell between Step 4 and PollOrHalt is wiped before HLT.
                if mutants.late_pending_events_clear {
                    next.workers[w_idx].pending_events_mem = false;
                }
                // Real x86 PollOrHalt executes CLI; check pending_events || ipi_pending; STI; HLT.
                // Flushing store buffers here models the serializing effect of returning/halting
                // once a decision is made; for missing_worker_fence we allow reading stale state
                // BEFORE PollOrHalt flushes, catching the exact lost wakeup window.
                if next.workers[w_idx].pending_events_mem || next.workers[w_idx].ipi_pending {
                    next.workers[w_idx].ipi_pending = false;
                    set_poll_active_buffered(&mut next, w_idx, true, mutants);
                    next.workers[w_idx].pc = WorkerPc::Polling;
                } else {
                    if mutants.missing_worker_fence {
                        // Store-buffered clear of poll_active drains eventually after HLT.
                        flush_worker_buffers(&mut next, w_idx, mutants);
                    }
                    next.workers[w_idx].pc = WorkerPc::Halted;
                }
                out.push(next);
            }
            WorkerPc::Halted => {
                // Only an incoming IPI wakes a halted worker.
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
                    next.agents[a_idx].notified_worker =
                        notify_target_worker::<W>(a_idx, mutants) as u8;
                    next.agents[a_idx].pc = AgentPc::NotifySetPending;
                } else {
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
                if should_wake_worker(active) {
                    next.workers[target].ipi_pending = true;
                }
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
    for (i, agent) in agents.iter_mut().enumerate() {
        *agent = AgentState::new(agent_budgets[i] == 0);
    }
    let init = TwoWorkerState {
        workers,
        agents,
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
                        "DEADLOCK / UNCONSUMED WORK at terminal state: unconsumed={unconsumed}, state={state:?}"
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
// Model 2: Agent-Side `used_event` Completion Mirror (IO02 + VG02, 2 queues)
// ============================================================================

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
    TakePending,
    ArmUsedEvent(u8),
    Fence,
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
    /// Two queues served by this agent (`0` = `EV_VIRTIO_BLK`, `1` = `EV_VIRTIO_NET`).
    queues: [CompletionWorkerState; 2],
    agent_pc: CompletionAgentPc,
    last_used_idx: [u16; 2],
    used_event_mem: [u16; 2],
    used_event_buf: [Option<u16>; 2],
    pending_events: bool,
    irq_pending: bool,
    abort_halt: bool,
}

fn check_completion_invariant(state: &CompletionState) -> Option<String> {
    if state.agent_pc == CompletionAgentPc::Halted && !state.irq_pending {
        for q in 0..2 {
            let qw = &state.queues[q];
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

    // 2. Device / worker completion transitions for both queues.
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
                    // Design §7.1: event injection sets pending_events and raises
                    // an interrupt that wakes PollOrHalt / exits RunUserAsid.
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

    // 3. Agent transitions.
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
                next.agent_pc = CompletionAgentPc::TakePending;
                out.push(next);
            }
        }
        CompletionAgentPc::TakePending => {
            let mut next = *state;
            let had = next.pending_events;
            next.pending_events = false;
            if had {
                next.irq_pending = false;
                next.agent_pc = CompletionAgentPc::Running;
            } else {
                next.abort_halt = false;
                next.agent_pc = CompletionAgentPc::ArmUsedEvent(0);
            }
            out.push(next);
        }
        CompletionAgentPc::ArmUsedEvent(q) => {
            let mut next = *state;
            if !mutants.skip_arm_used_event {
                let armed = next.last_used_idx[q as usize];
                next.used_event_buf[q as usize] = Some(armed);
            }
            next.agent_pc = if q == 0 {
                CompletionAgentPc::ArmUsedEvent(1)
            } else {
                CompletionAgentPc::Fence
            };
            out.push(next);
        }
        CompletionAgentPc::Fence => {
            let mut next = *state;
            if !mutants.missing_agent_fence {
                for q in 0..2 {
                    if let Some(ev) = next.used_event_buf[q].take() {
                        next.used_event_mem[q] = ev;
                    }
                }
            }
            next.agent_pc = CompletionAgentPc::RecheckUsed(0);
            out.push(next);
        }
        CompletionAgentPc::RecheckUsed(q) => {
            let mut next = *state;
            let check_this = !(mutants.skip_recheck_second_queue && q == 1);
            if check_this && next.queues[q as usize].used_idx_mem != next.last_used_idx[q as usize]
            {
                next.abort_halt = true;
            }
            if q == 0 {
                next.agent_pc = CompletionAgentPc::RecheckUsed(1);
            } else if next.abort_halt {
                next.abort_halt = false;
                next.agent_pc = CompletionAgentPc::Running;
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
                next.irq_pending = false;
                next.agent_pc = CompletionAgentPc::Running;
            } else {
                if mutants.missing_agent_fence {
                    for q in 0..2 {
                        if let Some(ev) = next.used_event_buf[q].take() {
                            next.used_event_mem[q] = ev;
                        }
                    }
                }
                next.agent_pc = CompletionAgentPc::Halted;
            }
            out.push(next);
        }
        CompletionAgentPc::Halted => {
            if state.irq_pending {
                let mut next = *state;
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
        abort_halt: false,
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
// Model 3: Standalone DmaNotify <-> PollOrHalt Store-Buffered Model (HV16+IO03)
// ============================================================================
//
// Models a pure `pending_events` / `poll_active` doorbell (e.g. `EV_SNAP_DOORBELL`
// or `wake_pending()` without an accompanying `avail.idx` ring recheck). Here
// the `SeqCst` fence in `DmaNotify` is strictly necessary: without it,
// `pending_events = true` stays buffered while `read poll_active` sees `true`,
// eliding the IPI and leaving the worker halted indefinitely.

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
                violation: Some(format!(
                    "LOST PURE DOORBELL (DmaNotify <-> PollOrHalt): {state:?}"
                )),
            };
        }

        succ.clear();
        // Store-buffer flushes.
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
        // Worker steps.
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
                // Real x86 PollOrHalt: CLI; check pending_events || ipi_pending; STI; HLT.
                if next.pending_events_mem || next.ipi_pending {
                    next.ipi_pending = false;
                    next.worker_pc = PureWorkerPc::Awake;
                } else {
                    // When missing_worker_fence is enabled, leave poll_active_buf to
                    // drain lazily via the store-buffer flush step after HLT.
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
        // HV DmaNotify steps.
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
// Model 4: Coupled Bidirectional Handshake (Request + Completion + Sleep + Halt)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BidirAgentPc {
    /// Publish request `avail.idx` -> fence -> read `avail_event` -> `DmaNotify` -> wait for completion.
    PublishAvail,
    AvailFence,
    ReadAvailEvent,
    NotifySetPending,
    NotifyFence,
    NotifyReadPollActive,
    /// Mirror `used_event` before calling `PollOrHalt`.
    DrainOrWait,
    TakePending,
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

    // Worker transitions.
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
            if model_store_buffers {
                next.avail_event_buf = Some(p.last_avail_idx);
            } else {
                next.avail_event_mem = p.last_avail_idx;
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

    // Agent transitions.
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
                next.agent_pc = BidirAgentPc::TakePending;
            }
            out.push(next);
        }
        BidirAgentPc::TakePending => {
            let mut next = p;
            let had = p.agent_pending;
            next.agent_pending = false;
            if had {
                next.agent_irq = false;
                next.agent_pc = BidirAgentPc::DrainOrWait;
            } else {
                next.agent_pc = BidirAgentPc::ArmUsedEvent;
            }
            out.push(next);
        }
        BidirAgentPc::ArmUsedEvent => {
            let mut next = p;
            if model_store_buffers {
                next.used_event_buf = Some(p.last_used_idx);
                next.agent_pc = BidirAgentPc::UsedFence;
            } else {
                next.used_event_mem = p.last_used_idx;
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
            | BidirAgentPc::TakePending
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

fn explore_bidirectional_pair_store_buffered() -> CheckReport {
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
        bidir_pair_successors(p, true, &mut succ);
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
                    violation: Some(format!("BIDIR SB DEADLOCK: {p:?}")),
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

fn explore_bidirectional_two_worker() -> CheckReport {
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
            bidir_pair_successors(state.pairs[i], false, &mut pair_succ);
            for np in pair_succ.drain(..) {
                expanded = true;
                transitions += 1;
                let mut next = state;
                next.pairs[i] = np;
                // Exact worker-permutation symmetry reduction (W0/A0 <-> W1/A1).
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
// Production-Type Verification Harness (IO03 + IO02 + VG02 + MockP0Frame)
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
    on_fence: core::cell::RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl<'a> RefCellFenceArena<'a> {
    fn new(inner: &'a MockArenaView, hook: impl FnOnce() + 'a) -> Self {
        Self {
            inner,
            on_fence: core::cell::RefCell::new(Some(Box::new(hook))),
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
    spurious_wakes: u64,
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
            spurious_wakes: 0,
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
                self.poll_active
                    .store(1, core::sync::atomic::Ordering::Release);
                self.ctx.set_poll_active(true);
            }
        }
    }
}

/// Real `PollSleepOps` bridge over two slice-borrowed `AgentNode`s so we run
/// `WorkerPoller::step_with_ops` verbatim with optional mid-transition injection.
struct LiveWorkerOps<'a> {
    agents: &'a mut [AgentNode],
    agent_indices: [usize; 2],
    pending_events: &'a AtomicU32,
    poll_active: &'a AtomicU32,
    ipi_pending: &'a mut bool,
    halted: &'a mut bool,
    now_ns: u64,
    inject_on_clear: Option<(usize, usize)>, // (agent_idx_in_slice, data_offset)
    did_inject_notify: bool,
}

impl PollSleepOps for LiveWorkerOps<'_> {
    fn ring_count(&self) -> usize {
        self.agent_indices.len()
    }

    fn take_pending_events(&mut self) -> u32 {
        self.pending_events
            .swap(0, core::sync::atomic::Ordering::AcqRel)
    }

    fn arm_avail_event(&mut self, ring_index: usize) -> Result<(), PollSleepError> {
        let a = &self.agents[self.agent_indices[ring_index]];
        a.dev_ring
            .arm_avail_event(&a.arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn set_poll_active(&mut self, active: bool) {
        self.poll_active
            .store(u32::from(active), core::sync::atomic::Ordering::Release);
        if !active {
            if let Some((slot, data_off)) = self.inject_on_clear.take() {
                let a = &mut self.agents[self.agent_indices[slot]];
                if a.guest_ring.free_count() > 0 {
                    let (_head, should_notify) = a.alloc_and_push_req(data_off, true);
                    if should_notify {
                        self.did_inject_notify = true;
                        if notify_worker_if_sleeping(
                            self.pending_events,
                            P0_EV_AGENT_DOORBELL,
                            self.poll_active,
                        ) {
                            *self.ipi_pending = true;
                        }
                    }
                }
            }
        }
    }

    fn fence_seq_cst(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    fn has_pending_avail(&mut self, ring_index: usize) -> Result<bool, PollSleepError> {
        let a = &self.agents[self.agent_indices[ring_index]];
        a.dev_ring
            .has_pending_avail(&a.arena)
            .map_err(|error| PollSleepError::Arena { ring_index, error })
    }

    fn wake_pending(&mut self) -> bool {
        *self.ipi_pending
            || self
                .pending_events
                .load(core::sync::atomic::Ordering::Acquire)
                != 0
    }

    fn sleep(&mut self) {
        *self.halted = true;
        // On the host model, simulate PollOrHalt returning immediately on wakeup.
        if *self.ipi_pending
            || self
                .pending_events
                .load(core::sync::atomic::Ordering::Acquire)
                != 0
        {
            *self.halted = false;
            *self.ipi_pending = false;
        }
    }

    fn monotonic_ns(&self) -> u64 {
        self.now_ns
    }
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn need_event_matches_between_partition0_and_virtio_guest() {
    let samples: &[u16] = &[0, 1, 2, 255, 256, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    for &event_idx in samples {
        for &old_idx in samples {
            for &new_idx in samples {
                let m = need_event_model(event_idx, new_idx, old_idx);
                assert_eq!(m, guest_need_event(event_idx, new_idx, old_idx));
                assert_eq!(m, p0_need_event(new_idx, old_idx, event_idx));
            }
        }
    }
}

#[test]
fn exhaustive_two_worker_four_agent_sleep_protocol_is_lossless() {
    let t0 = Instant::now();
    // 2 workers (W0: A0, A1; W1: A2, A3). A0 and A2 publish across the 0xFFFF -> 0x0000
    // wrap-around boundary; A1 and A3 share each worker's attached ring slice and
    // arming/recheck loop, verifying multi-tenant isolation per worker.
    let report = explore_sleep_model::<2, 4>([1, 0, 1, 0], SleepMutants::SOUND, false);
    eprintln!(
        "[IO41] 2W×4A sleep (SC, wrap 0xFFFF->0): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
        t0.elapsed(),
    );
    assert!(
        report.violation.is_none(),
        "unexpected violation: {:?}",
        report.violation
    );
    assert!(report.states_explored > 1_000);
    assert_eq!(report.deadlocks_found, 0);
    assert!(report.terminal_states >= 1);
}

#[test]
fn exhaustive_single_worker_two_agent_store_buffered_repeated_cycles() {
    let t0 = Instant::now();
    // Full PSO-like store-buffered model (avail.idx, avail_event, poll_active,
    // pending_events buffers flushed nondeterministically or by SeqCst MFENCE)
    // with BOTH agents attached to the same worker and A0 publishing 2 sequential
    // requests across wrap-around (0xFFFF -> 0x0000 -> 0x0001) while A1 publishes 1.
    let report = explore_sleep_model::<1, 2>([1, 1], SleepMutants::SOUND, true);
    eprintln!(
        "[IO41] 1W×2A sleep (store-buffered, both active): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
        t0.elapsed(),
    );
    assert!(
        report.violation.is_none(),
        "unexpected violation: {:?}",
        report.violation
    );
    assert!(report.states_explored > 1_000);
    assert_eq!(report.deadlocks_found, 0);

    // Also verify repeated 2-publish cycle across stale avail_event on A0 with co-tenant A1.
    let t1 = Instant::now();
    let report_repeat = explore_sleep_model::<1, 2>([2, 0], SleepMutants::SOUND, true);
    eprintln!(
        "[IO41] 1W×2A sleep (store-buffered, 2-cycle wrap): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        report_repeat.states_explored,
        report_repeat.transitions_explored,
        report_repeat.terminal_states,
        report_repeat.max_queue_depth,
        t1.elapsed(),
    );
    assert!(
        report_repeat.violation.is_none(),
        "unexpected violation: {:?}",
        report_repeat.violation
    );
    assert_eq!(report_repeat.deadlocks_found, 0);
}

#[test]
fn exhaustive_agent_used_event_mirror_two_queues_store_buffered() {
    let t0 = Instant::now();
    // Both queues (blk + net) publish completions across 0xFFFF -> 0x0000 with
    // stale used_event = 0x0004 while the agent runs the full two-queue arm +
    // SeqCst fence + recheck + PollOrHalt protocol under store buffering.
    let report = explore_completion_model([1, 1], CompletionMutants::SOUND);
    eprintln!(
        "[IO41] 2Q used_event mirror (store-buffered, wrap): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
        t0.elapsed(),
    );
    assert!(
        report.violation.is_none(),
        "unexpected violation: {:?}",
        report.violation
    );
    assert!(report.states_explored > 1_000);
    assert_eq!(report.deadlocks_found, 0);
}

#[test]
fn exhaustive_pure_dma_notify_store_buffered_and_mutants() {
    let t0 = Instant::now();
    let sound = explore_pure_dma_notify(PureNotifyMutants::SOUND);
    eprintln!(
        "[IO41] pure DmaNotify<->PollOrHalt (store-buffered): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        sound.states_explored,
        sound.transitions_explored,
        sound.terminal_states,
        sound.max_queue_depth,
        t0.elapsed(),
    );
    assert!(
        sound.violation.is_none(),
        "unexpected violation: {:?}",
        sound.violation
    );

    let miss_nf = explore_pure_dma_notify(PureNotifyMutants {
        missing_dma_notify_fence: true,
        ..PureNotifyMutants::SOUND
    });
    eprintln!(
        "[IO41] pure mutant MissingDmaNotifyFence: states={} violation={:?}",
        miss_nf.states_explored, miss_nf.violation
    );
    assert!(
        miss_nf.violation.is_some(),
        "must catch missing DmaNotify SeqCst fence on pure pending_events doorbell"
    );

    let miss_wf = explore_pure_dma_notify(PureNotifyMutants {
        missing_worker_fence: true,
        ..PureNotifyMutants::SOUND
    });
    eprintln!(
        "[IO41] pure mutant MissingWorkerFence: states={} violation={:?}",
        miss_wf.states_explored, miss_wf.violation
    );
    assert!(
        miss_wf.violation.is_some(),
        "must catch missing worker SeqCst fence on pure pending_events doorbell"
    );

    let late_clear = explore_pure_dma_notify(PureNotifyMutants {
        late_pending_clear: true,
        ..PureNotifyMutants::SOUND
    });
    eprintln!(
        "[IO41] pure mutant LatePendingClear: states={} violation={:?}",
        late_clear.states_explored, late_clear.violation
    );
    assert!(
        late_clear.violation.is_some(),
        "must catch late pending_events clear on pure pending_events doorbell"
    );
}

#[test]
fn exhaustive_bidirectional_two_worker_end_to_end_handshake() {
    let t0 = Instant::now();
    let sb_report = explore_bidirectional_pair_store_buffered();
    eprintln!(
        "[IO41] 1W bidir end-to-end (store-buffered, req+completion): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        sb_report.states_explored,
        sb_report.transitions_explored,
        sb_report.terminal_states,
        sb_report.max_queue_depth,
        t0.elapsed(),
    );
    assert!(
        sb_report.violation.is_none(),
        "unexpected store-buffered bidir violation: {:?}",
        sb_report.violation
    );
    assert!(sb_report.states_explored > 1_000);
    assert_eq!(sb_report.deadlocks_found, 0);

    let t1 = Instant::now();
    let report = explore_bidirectional_two_worker();
    eprintln!(
        "[IO41] 2W bidir end-to-end (SC, req+completion): states={} transitions={} terminals={} max_q={} elapsed={:?}",
        report.states_explored,
        report.transitions_explored,
        report.terminal_states,
        report.max_queue_depth,
        t1.elapsed(),
    );
    assert!(
        report.violation.is_none(),
        "unexpected violation: {:?}",
        report.violation
    );
    assert!(report.states_explored > 1_000);
    assert_eq!(report.deadlocks_found, 0);
}

#[test]
fn negative_mutants_catch_every_lost_doorbell_and_routing_bug() {
    // 1. Shared poll_active across W0 and W1 (the exact bug documented in design §7.1).
    let shared = explore_sleep_model::<2, 4>(
        [1, 0, 1, 0],
        SleepMutants {
            shared_poll_active: true,
            ..SleepMutants::SOUND
        },
        false,
    );
    eprintln!(
        "[IO41] mutant SharedPollActive: states={} violation={:?}",
        shared.states_explored, shared.violation
    );
    assert!(shared.violation.is_some(), "must catch shared poll_active");

    // 2. Cross-worker misrouted doorbell (agent 3 routed to W1 rings W0).
    let misroute = explore_sleep_model::<2, 4>(
        [0, 0, 0, 1],
        SleepMutants {
            misroute_agent3_to_worker0: true,
            ..SleepMutants::SOUND
        },
        false,
    );
    eprintln!(
        "[IO41] mutant MisroutedDoorbell: states={} violation={:?}",
        misroute.states_explored, misroute.violation
    );
    assert!(
        misroute.violation.is_some(),
        "must catch misrouted doorbell"
    );

    // 3. Missing worker SeqCst fence (store-buffered poll_active=false delayed past recheck).
    let missing_wf = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            missing_worker_fence: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    eprintln!(
        "[IO41] mutant MissingWorkerFence: states={} violation={:?}",
        missing_wf.states_explored, missing_wf.violation
    );
    assert!(
        missing_wf.violation.is_some(),
        "must catch missing worker SeqCst fence"
    );

    // 4. Missing guest publish SeqCst fence (avail.idx delayed past avail_event load).
    let missing_gf = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            missing_guest_publish_fence: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    eprintln!(
        "[IO41] mutant MissingGuestPublishFence: states={} violation={:?}",
        missing_gf.states_explored, missing_gf.violation
    );
    assert!(
        missing_gf.violation.is_some(),
        "must catch missing guest publish SeqCst fence"
    );

    // 5. Missing DmaNotify SeqCst fence on the avail.idx-protected path:
    // Because `avail.idx` is already fenced and visible before `DmaNotify` starts,
    // Step 4's `avail.idx` recheck masks this single mutant when a ring doorbell
    // accompanies `DmaNotify`. (The standalone `exhaustive_pure_dma_notify_store_buffered_and_mutants`
    // test proves `MissingDmaNotifyFence` immediately loses a non-ring doorbell such as
    // `EV_SNAP_DOORBELL` or `wake_pending()`.)
    let missing_nf_ring = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            missing_dma_notify_fence: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    eprintln!(
        "[IO41] mutant MissingDmaNotifyFence (avail.idx-masked): states={} violation={:?}",
        missing_nf_ring.states_explored, missing_nf_ring.violation
    );
    assert!(
        missing_nf_ring.violation.is_none(),
        "expected Step 4 avail.idx recheck to mask missing DmaNotify fence on ring path"
    );

    // 6. Clearing pending_events after Step 1 on the avail.idx-protected path:
    // Because `avail.idx` is already visible before `DmaNotify` starts, Step 4's
    // `avail.idx` recheck also masks a single late clear on the ring path; the
    // standalone `exhaustive_pure_dma_notify_store_buffered_and_mutants` test
    // proves `LatePendingClear` immediately loses a pure `pending_events` doorbell.
    let late_clear_ring = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            late_pending_events_clear: true,
            ..SleepMutants::SOUND
        },
        true,
    );
    eprintln!(
        "[IO41] mutant LatePendingEventsClear (avail.idx-masked): states={} violation={:?}",
        late_clear_ring.states_explored, late_clear_ring.violation
    );
    assert!(
        late_clear_ring.violation.is_none(),
        "expected Step 4 avail.idx recheck to mask late pending_events clear on ring path"
    );

    // 7. Skipping avail_event arming before sleep (stale avail_event suppresses kick).
    let skip_arm = explore_sleep_model::<1, 2>(
        [1, 0],
        SleepMutants {
            skip_arm_avail_event: true,
            ..SleepMutants::SOUND
        },
        false,
    );
    eprintln!(
        "[IO41] mutant SkipArmAvailEvent: states={} violation={:?}",
        skip_arm.states_explored, skip_arm.violation
    );
    assert!(
        skip_arm.violation.is_some(),
        "must catch skipped avail_event arming"
    );

    // 8. Forgetting to recheck ring 1 in Step 4 while agent 1 publishes.
    let skip_r1 = explore_sleep_model::<1, 2>(
        [0, 1],
        SleepMutants {
            skip_recheck_ring1: true,
            ..SleepMutants::SOUND
        },
        false,
    );
    eprintln!(
        "[IO41] mutant SkipRecheckRing1: states={} violation={:?}",
        skip_r1.states_explored, skip_r1.violation
    );
    assert!(
        skip_r1.violation.is_some(),
        "must catch skipped recheck of second ring"
    );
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

    for (name, mutants, budgets) in cases {
        let report = explore_completion_model(*budgets, *mutants);
        eprintln!(
            "[IO41] mutant {name}: states={} violation={:?}",
            report.states_explored, report.violation
        );
        assert!(
            report.violation.is_some(),
            "mutant {name} must fail invariant"
        );
    }
}

#[test]
fn production_two_worker_four_agent_stress_and_cross_worker_rejection() {
    // 2 Partition 0 workers serving 4 distinct agent partitions (1,2 on W0; 3,4 on W1).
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

    // Deterministic multi-step interleaving stress across both workers and all 4 agents.
    let mut rng = XorShift64(0x4149_4F34_3153_4C45);
    for step in 0..4_000usize {
        let action = rng.next_usize(10);
        match action {
            // Agent pushes a request (sometimes batched without immediate notify,
            // sometimes immediate push_avail_and_should_notify).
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
                let should_notify = agents[a_idx].flush_avail_notify();
                if should_notify {
                    let w_idx = agents[a_idx].worker_idx;
                    workers[w_idx].deliver_doorbell();
                }
            }
            // Worker polls its 2 assigned rings, pops available chains, and completes
            // some immediately or deferred (exercising coalesced used_event notifications).
            4..=6 => {
                let w_idx = rng.next_usize(2);
                let pair = if w_idx == 0 { [0usize, 1] } else { [2, 3] };
                let mut work = 0usize;
                for &a_idx in &pair {
                    let a = &mut agents[a_idx];
                    if let Some(chain) = a.dev_ring.pop_avail(&a.arena).unwrap() {
                        a.popped_by_dev += 1;
                        a.in_flight_heads.push_back(chain.head());
                        work += 1;
                    }
                    // Complete up to 1 in-flight request.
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

                // Advance worker clock either within or past the 50 us hot window.
                workers[w_idx].now_ns += if rng.next_usize(3) == 0 {
                    HOT_WINDOW_NS
                } else {
                    5_000
                };
                // Periodically inject a race strictly between set_poll_active(false) and recheck!
                let inject = if step % 37 == 0 {
                    let slot = rng.next_usize(2);
                    let a_idx = pair[slot];
                    let data_off = agents[a_idx].dev_ring.data_region().offset;
                    Some((slot, data_off))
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
                    did_inject_notify: false,
                };
                let outcome = w.poller.step_with_ops(&mut w.ctx, &mut ops, work).unwrap();
                match outcome {
                    PollStepOutcome::SleepAborted { .. } => w.sleep_aborts += 1,
                    PollStepOutcome::SleptAndWoke { .. } => w.sleep_entries += 1,
                    _ => {}
                }
            }
            // Agent runs `recheck_used_event_before_halt` (including mid-fence completion
            // injection!) and drains completed used entries.
            7..=8 => {
                let a_idx = rng.next_usize(4);
                let a = &mut agents[a_idx];
                let check = if step % 41 == 0 && !a.in_flight_heads.is_empty() {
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
                    res
                } else {
                    a.guest_ring
                        .recheck_used_event_before_halt(&a.arena)
                        .unwrap()
                };

                if matches!(check, HaltCheck::SafeToHalt) {
                    a.halted = true;
                } else {
                    a.halted = false;
                    while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
                        a.guest_ring.free_desc(used.id).unwrap();
                        a.reclaimed_by_guest += 1;
                    }
                }
                // Check liveness invariant: an agent cannot be halted with unconsumed used entries
                // unless an event bit was already queued for it.
                if a.halted {
                    let used_idx = a.dev_ring.used_idx();
                    if used_idx != a.guest_ring.last_used_idx() {
                        assert_ne!(
                            a.pending_events, 0,
                            "agent {} halted with unconsumed completion and zero pending_events",
                            a.id
                        );
                    }
                }
            }
            // Spurious wakeup on a random worker.
            _ => {
                let w_idx = rng.next_usize(2);
                let w = &mut workers[w_idx];
                w.halted = false;
                w.spurious_wakes += 1;
                w.poller.activate_with_ops(
                    &mut w.ctx,
                    &mut LiveWorkerOps {
                        agents: &mut agents,
                        agent_indices: if w_idx == 0 { [0, 1] } else { [2, 3] },
                        pending_events: &w.pending_events,
                        poll_active: &w.poll_active,
                        ipi_pending: &mut w.ipi_pending,
                        halted: &mut w.halted,
                        now_ns: w.now_ns,
                        inject_on_clear: None,
                        did_inject_notify: false,
                    },
                    w.now_ns,
                );
            }
        }
    }

    // Final quiescent drain: flush every coalesced notification, drain every worker
    // ring, complete every in-flight head, reclaim every descriptor.
    for a in &mut agents {
        if a.flush_avail_notify() {
            workers[a.worker_idx].deliver_doorbell();
        }
        while let Some(chain) = a.dev_ring.pop_avail(&a.arena).unwrap() {
            a.popped_by_dev += 1;
            a.in_flight_heads.push_back(chain.head());
        }
        while let Some(head) = a.in_flight_heads.pop_front() {
            let mut injector = P0FrameEventInjector(&mut frame);
            a.dev_ring
                .complete_used_and_notify(&a.arena, head, 512, &mut injector)
                .unwrap();
            a.completed_by_dev += 1;
        }
        while let Some(used) = a.guest_ring.pop_used(&a.arena).unwrap() {
            a.guest_ring.free_desc(used.id).unwrap();
            a.reclaimed_by_guest += 1;
        }

        // Strict conservation: zero lost doorbells, zero lost completions, no leaked descs.
        assert_eq!(a.submitted, a.popped_by_dev, "agent {} lost request", a.id);
        assert_eq!(
            a.popped_by_dev, a.completed_by_dev,
            "agent {} lost completion publish",
            a.id
        );
        assert_eq!(
            a.completed_by_dev, a.reclaimed_by_guest,
            "agent {} lost completion reclaim",
            a.id
        );
        assert_eq!(a.guest_ring.free_count(), 256);
        assert_eq!(a.guest_ring.num_in_flight(), 0);
        assert_eq!(a.dev_ring.num_in_flight(), 0);
        assert_eq!(
            a.guest_ring
                .recheck_used_event_before_halt(&a.arena)
                .unwrap(),
            HaltCheck::SafeToHalt
        );
    }

    // Confirm injected events went strictly to valid agents (1..=4).
    for &(pid, _mask) in &frame.injected_events {
        assert!((1..=4).contains(&pid), "unexpected target partition {pid}");
    }

    // Confirm every agent made real progress and both sleep aborts and entries occurred.
    for a in &agents {
        assert!(a.submitted > 0, "agent {} did zero work", a.id);
        eprintln!(
            "[IO41] live agent {}: reqs={} db_sent={} db_supp={} cmp_notif={} cmp_supp={}",
            a.id,
            a.submitted,
            a.doorbells_sent,
            a.doorbells_suppressed,
            a.completions_notified,
            a.completions_suppressed
        );
    }
    assert!(
        workers[0].sleep_aborts + workers[1].sleep_aborts > 0,
        "expected mid-transition sleep aborts under stress"
    );
    assert!(
        workers[0].sleep_entries + workers[1].sleep_entries > 0,
        "expected clean sleep entries under stress"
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

    // Park stale avail_event and used_event at 65,535 while indices wrap all the way
    // around 65,536 publications back to 0.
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

    // Even though avail.idx == last_avail_notified == 0 and used.idx == last_used_notified == 0,
    // both sides MUST force a wakeup check and return true due to 65,536 saturation.
    assert!(
        agent
            .guest_ring
            .publish_avail_and_should_notify(&agent.arena)
            .unwrap(),
        "VG02 saturation must force doorbell after 65,536 unchecked pushes"
    );
    assert!(
        agent
            .dev_ring
            .should_notify_pending_used(&agent.arena)
            .unwrap(),
        "IO02 saturation must force completion event after 65,536 unchecked completions"
    );

    // Follow-up checks with zero new traffic are cleanly suppressed.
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
