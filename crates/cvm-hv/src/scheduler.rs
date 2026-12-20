//! Per-core round-robin scheduler with an unmaskable 2 ms host quantum
//! (`HV11-scheduler-host-quantum`, design §3.3, §4.2).
//!
//! # Core §4.2 Invariants
//!
//! 1. **Unmaskable host quantum:** Every physical core maintains its own
//!    share-nothing [`CoreScheduler`] with a fixed [`HOST_QUANTUM_NS`] (`2 ms`)
//!    preemption deadline. Neither `VcpuSharedState::evt_masked` nor
//!    `HvCall::SetTimer` (whether set to a far-future deadline, `u64::MAX`, or
//!    cleared to `0`/`None`) can postpone, suppress, or disarm the host
//!    quantum.
//! 2. **Physical LAPIC deadline clamping:** [`effective_lapic_deadline_ns`]
//!    always returns `min(capped_host_quantum, active_guest_timer)` clamped
//!    strictly above `now_ns` (saturating only at `u64::MAX`).
//! 3. **Preemption delivers no guest event:** Host-quantum expiry rotates to
//!    the next runnable partition in FIFO round-robin order and invokes
//!    `HV10`'s [`switch_partition_context`] when switching between distinct
//!    partitions, without injecting `EV_TIMER` or any other guest event bit.
//!    `EV_TIMER` is latched **only** when the partition's own `SetTimer`
//!    deadline has elapsed, and is delivered immediately only when
//!    `evt_masked == false` (otherwise it stays pending until unmasked while
//!    host preemption still executes immediately).
//!
//! This module is `#![no_std]`, zero-heap, and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use core::fmt;

use hv_abi::{HvStatus, VcpuSharedState, EV_ALL_VALID, EV_TIMER};

use crate::context_switch::{
    switch_partition_context, ContextSwitchBackends, ContextSwitchError, CoreEntryStacks,
    GprBackend, MsrBackend, PartitionContext, XsaveBackend, XsaveConfig,
};
use crate::exceptions::EXCEPTION_COUNT;
use crate::lapic::{ns_to_lapic_ticks, LapicError};
use crate::partition_map::MAX_PARTITIONS;
pub use crate::smp::HOST_QUANTUM_NS;

/// Maximum number of partition slots tracked by a single [`CoreScheduler`]
/// (covers Partition 0 plus all agents `1..=MAX_AGENTS`).
pub const MAX_CORE_PARTITIONS: usize = MAX_PARTITIONS;

/// Execution eligibility of a partition registered on a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionRunState {
    /// Eligible to run in the core's FIFO round-robin rotation.
    Runnable,
    /// Blocked in `PollOrHalt` or stopped; excluded from round-robin rotation.
    Halted,
}

/// Per-partition scheduling metadata stored inline inside [`CoreScheduler`].
///
/// Architectural execution state (`SavedGprs`, `SegmentBases`, and the 4 KiB
/// `XsaveArea`) lives separately in [`PartitionContext`] so [`CoreScheduler`]
/// remains small enough for tight Ring-0 stacks and cache locality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSlot {
    /// Static partition identifier (`0..MAX_CORE_PARTITIONS`).
    pub partition_id: u16,
    /// Current scheduling state (`Runnable` or `Halted`).
    pub state: PartitionRunState,
    /// Cached copy of `VcpuSharedState::evt_masked != 0`.
    ///
    /// Defers guest event delivery only; **never** delays or suppresses the
    /// host quantum timer interrupt or round-robin preemption.
    pub guest_evt_masked: bool,
    /// Armed one-shot guest `SetTimer` deadline in monotonic nanoseconds.
    ///
    /// `None` means no guest timer is currently armed.
    pub guest_timer_deadline_ns: Option<u64>,
    /// Guest event bits latched pending for this partition (subset of `EV_ALL_VALID`).
    pub pending_events: u32,
    /// Number of host quanta that expired while this partition was executing.
    pub run_quanta: u64,
}

impl PartitionSlot {
    /// Constructs a new slot with zero pending events and no guest timer armed.
    #[must_use]
    pub const fn new(partition_id: u16, state: PartitionRunState) -> Self {
        Self {
            partition_id,
            state,
            guest_evt_masked: false,
            guest_timer_deadline_ns: None,
            pending_events: 0,
            run_quanta: 0,
        }
    }
}

/// Errors returned by [`CoreScheduler`] management and preemption helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedulerError {
    /// Partition ID is outside `0..MAX_CORE_PARTITIONS`.
    InvalidPartitionId(u16),
    /// Requested scheduler capacity is `0` or exceeds [`MAX_CORE_PARTITIONS`].
    InvalidCapacity(usize),
    /// Partition ID is already registered on this core.
    DuplicatePartition(u16),
    /// Scheduler has reached its configured partition capacity.
    CapacityExceeded {
        /// Maximum number of partitions allowed on this core.
        capacity: usize,
    },
    /// Partition ID is not registered on this core.
    PartitionNotFound(u16),
    /// Caller's [`PartitionContext`] slice does not contain a slot for `partition_id`.
    ContextSlotMissing(u16),
    /// Requested LAPIC timer interrupt vector collides with reserved x86
    /// architectural exception vectors (`0..32`).
    InvalidTimerVector(u8),
    /// Underlying `HV10` context-switch validation or backend failure.
    ContextSwitch(ContextSwitchError),
    /// Underlying Local APIC timer conversion or programming failure.
    Lapic(LapicError),
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidPartitionId(id) => {
                write!(
                    f,
                    "invalid partition id {id} (must be < {MAX_CORE_PARTITIONS})"
                )
            }
            Self::InvalidCapacity(cap) => {
                write!(
                    f,
                    "invalid scheduler capacity {cap} (must be in 1..={MAX_CORE_PARTITIONS})"
                )
            }
            Self::DuplicatePartition(id) => {
                write!(f, "partition {id} is already registered on this core")
            }
            Self::CapacityExceeded { capacity } => {
                write!(f, "core scheduler capacity exceeded (limit {capacity})")
            }
            Self::PartitionNotFound(id) => {
                write!(f, "partition {id} is not registered on this core")
            }
            Self::ContextSlotMissing(id) => {
                write!(f, "missing PartitionContext slot for partition {id}")
            }
            Self::InvalidTimerVector(vec) => {
                write!(
                    f,
                    "invalid LAPIC timer vector {vec} (must be >= {EXCEPTION_COUNT})"
                )
            }
            Self::ContextSwitch(err) => write!(f, "context switch failed: {err}"),
            Self::Lapic(err) => write!(f, "LAPIC timer error: {err:?}"),
        }
    }
}

impl core::error::Error for SchedulerError {}

impl From<ContextSwitchError> for SchedulerError {
    fn from(err: ContextSwitchError) -> Self {
        Self::ContextSwitch(err)
    }
}

impl From<LapicError> for SchedulerError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

impl From<SchedulerError> for HvStatus {
    fn from(err: SchedulerError) -> Self {
        match err {
            SchedulerError::CapacityExceeded { .. } => Self::Enomem,
            SchedulerError::ContextSwitch(inner) => inner.into(),
            SchedulerError::InvalidPartitionId(_)
            | SchedulerError::InvalidCapacity(_)
            | SchedulerError::DuplicatePartition(_)
            | SchedulerError::PartitionNotFound(_)
            | SchedulerError::ContextSlotMissing(_)
            | SchedulerError::InvalidTimerVector(_)
            | SchedulerError::Lapic(_) => Self::Einval,
        }
    }
}

/// Typed outcome returned by [`CoreScheduler::on_lapic_timer_tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerTickOutcome {
    /// Partition executing when the LAPIC timer interrupt fired.
    pub prev_partition: Option<u16>,
    /// Partition selected to execute after handling this tick.
    pub next_partition: Option<u16>,
    /// `true` iff the unmaskable 2 ms host quantum expired (`now_ns >= host_quantum_deadline_ns`).
    ///
    /// Always independent of `evt_masked` and guest `SetTimer`.
    pub host_preempt: bool,
    /// `true` iff `host_preempt` rotated to a different partition and requires a
    /// full [`switch_partition_context`] (save outgoing, scrub entry/IST stacks,
    /// restore incoming) plus a cross-partition `CR3` switch.
    pub switch_required: bool,
    /// `true` iff the previous/current partition's **own** `SetTimer` deadline
    /// elapsed on this tick (latching `EV_TIMER` pending and disarming the
    /// one-shot guest deadline).
    ///
    /// Never set merely because the host quantum expired.
    pub guest_timer_expired: bool,
    /// `true` iff `EV_TIMER` should be delivered immediately to the guest
    /// (`guest_timer_expired && !current_evt_masked`).
    ///
    /// When `guest_timer_expired && current_evt_masked`, this is `false` while
    /// `guest_ev_timer_pending` is `true`, deferring guest delivery until
    /// `evt_masked` clears — without delaying `host_preempt`.
    pub deliver_guest_ev_timer: bool,
    /// `true` iff `EV_TIMER` is pending in `prev_partition`'s event mask after
    /// handling this tick.
    pub guest_ev_timer_pending: bool,
    /// Active host quantum deadline after handling this tick (reset to
    /// `now_ns.saturating_add(HOST_QUANTUM_NS)` whenever `host_preempt` is `true`).
    pub new_host_quantum_deadline_ns: u64,
    /// Effective physical LAPIC timer deadline to program for `next_partition`.
    pub next_lapic_deadline_ns: u64,
}

/// Host-testable seam for programming the per-core Local APIC one-shot
/// preemption timer and sending End-Of-Interrupt (`EOI`).
pub trait QuantumTimerBackend {
    /// Arms the physical Local APIC timer in unmasked one-shot mode to fire at
    /// `deadline_ns` relative to `now_ns`.
    fn arm_deadline_ns(&mut self, now_ns: u64, deadline_ns: u64) -> Result<(), LapicError>;

    /// Sends End-Of-Interrupt (`EOI`) to the Local APIC.
    fn send_eoi(&mut self);
}

/// Reads the guest event-mask flag from a [`VcpuSharedState`] page.
#[must_use]
pub const fn evt_masked_from_shared(shared: &VcpuSharedState) -> bool {
    shared.evt_masked != 0
}

/// Computes the physical LAPIC timer deadline ensuring the 2 ms host quantum can
/// never be postponed, suppressed, or disarmed by a guest `SetTimer` call (§4.2).
///
/// Guarantees:
/// - `host_quantum_deadline_ns` is capped at `now_ns.saturating_add(HOST_QUANTUM_NS)`.
/// - `guest_timer_deadline_ns == None` or `Some(0)` (cleared/disarmed) leaves
///   the capped host quantum deadline unchanged.
/// - Any far-future guest deadline (e.g., `+100 ms` or `u64::MAX`) is ignored
///   in favor of the capped host quantum deadline.
/// - An earlier nonzero guest deadline (`< capped_host`) arms the LAPIC early
///   so `EV_TIMER` fires on time without altering the host quantum deadline.
/// - The returned deadline is strictly `> now_ns` (saturating at `u64::MAX`
///   only when `now_ns == u64::MAX`).
#[must_use]
pub const fn effective_lapic_deadline_ns(
    now_ns: u64,
    host_quantum_deadline_ns: u64,
    guest_timer_deadline_ns: Option<u64>,
) -> u64 {
    let max_host_deadline = now_ns.saturating_add(HOST_QUANTUM_NS);
    let capped_host = if host_quantum_deadline_ns < max_host_deadline {
        host_quantum_deadline_ns
    } else {
        max_host_deadline
    };

    let raw = match guest_timer_deadline_ns {
        Some(guest_ns) if guest_ns != 0 && guest_ns < capped_host => guest_ns,
        _ => capped_host,
    };

    let min_deadline = now_ns.saturating_add(1);
    if raw < min_deadline {
        min_deadline
    } else {
        raw
    }
}

/// Converts `(now_ns, deadline_ns)` to LAPIC timer ticks for `timer_hz`.
///
/// Returns `None` if `timer_hz == 0` or the tick count overflows `u32::MAX`.
/// For nonzero deltas that round down to `0` ticks, returns `Some(1)` so a
/// live one-shot LAPIC timer is never silently disarmed by writing `0`.
#[must_use]
pub const fn deadline_delta_to_lapic_ticks(
    now_ns: u64,
    deadline_ns: u64,
    timer_hz: u64,
) -> Option<u32> {
    let raw_delta = deadline_ns.saturating_sub(now_ns);
    let delta_ns = if raw_delta == 0 { 1 } else { raw_delta };
    match ns_to_lapic_ticks(delta_ns, timer_hz) {
        Some(0) => Some(1),
        other => other,
    }
}

/// Converts `(now_ns, deadline_ns)` to LAPIC timer ticks clamped into
/// `[1, u32::MAX]` (returning `None` only when `timer_hz == 0`).
///
/// Clamping prevents huge tick counts from overflowing `INITIAL_COUNT` and
/// prevents sub-tick deltas from writing `0` and silently disarming the
/// unmaskable host quantum timer.
#[must_use]
pub const fn deadline_delta_to_lapic_ticks_clamped(
    now_ns: u64,
    deadline_ns: u64,
    timer_hz: u64,
) -> Option<u32> {
    if timer_hz == 0 {
        return None;
    }
    match deadline_delta_to_lapic_ticks(now_ns, deadline_ns, timer_hz) {
        Some(ticks) => Some(ticks),
        None => Some(u32::MAX),
    }
}

/// Normalizes raw guest `SetTimer` deadlines (`0` = cleared/disarmed -> `None`).
const fn normalize_guest_deadline(deadline_ns: Option<u64>) -> Option<u64> {
    match deadline_ns {
        Some(0) | None => None,
        Some(ns) => Some(ns),
    }
}

/// Bounded FIFO ring buffer of runnable partition IDs waiting behind `current`.
#[derive(Clone, Copy, Debug)]
struct ReadyQueue {
    items: [u16; MAX_CORE_PARTITIONS],
    head: usize,
    len: usize,
}

impl ReadyQueue {
    const fn new() -> Self {
        Self {
            items: [0; MAX_CORE_PARTITIONS],
            head: 0,
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn peek_front(&self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        Some(self.items[self.head])
    }

    fn push_back(&mut self, partition_id: u16) {
        debug_assert!(self.len < MAX_CORE_PARTITIONS);
        let tail = (self.head + self.len) % MAX_CORE_PARTITIONS;
        self.items[tail] = partition_id;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        let id = self.items[self.head];
        self.head = (self.head + 1) % MAX_CORE_PARTITIONS;
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        Some(id)
    }

    fn remove(&mut self, partition_id: u16) -> bool {
        let mut found_idx = None;
        for i in 0..self.len {
            let idx = (self.head + i) % MAX_CORE_PARTITIONS;
            if self.items[idx] == partition_id {
                found_idx = Some(i);
                break;
            }
        }
        let Some(pos) = found_idx else {
            return false;
        };
        for i in pos..(self.len - 1) {
            let dst = (self.head + i) % MAX_CORE_PARTITIONS;
            let src = (self.head + i + 1) % MAX_CORE_PARTITIONS;
            self.items[dst] = self.items[src];
        }
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        true
    }
}

/// Share-nothing per-core FIFO round-robin scheduler with an unmaskable
/// [`HOST_QUANTUM_NS`] (`2 ms`) preemption quantum.
///
/// # Queue Invariants
///
/// - If `current == Some(id)`, `slots[id]` is `Some(slot)` with
///   `slot.state == PartitionRunState::Runnable`.
/// - `ready` contains no duplicates, never contains `current`, and contains
///   exactly every other registered `Runnable` partition ID in FIFO order.
/// - `Halted` partitions appear in neither `current` nor `ready`.
/// - `runnable_count() == usize::from(current.is_some()) + ready.len()`.
pub struct CoreScheduler {
    core_id: u16,
    capacity: usize,
    registered_count: usize,
    current: Option<u16>,
    host_quantum_deadline_ns: u64,
    ready: ReadyQueue,
    slots: [Option<PartitionSlot>; MAX_CORE_PARTITIONS],
}

impl CoreScheduler {
    /// Creates an empty scheduler for `core_id` with full capacity
    /// ([`MAX_CORE_PARTITIONS`]).
    #[must_use]
    pub const fn new(core_id: u16) -> Self {
        Self {
            core_id,
            capacity: MAX_CORE_PARTITIONS,
            registered_count: 0,
            current: None,
            host_quantum_deadline_ns: 0,
            ready: ReadyQueue::new(),
            slots: [const { None }; MAX_CORE_PARTITIONS],
        }
    }

    /// Creates an empty scheduler for `core_id` bounded to `capacity`
    /// registered partitions (`1..=MAX_CORE_PARTITIONS`).
    pub const fn with_capacity(core_id: u16, capacity: usize) -> Result<Self, SchedulerError> {
        if capacity == 0 || capacity > MAX_CORE_PARTITIONS {
            return Err(SchedulerError::InvalidCapacity(capacity));
        }
        Ok(Self {
            core_id,
            capacity,
            registered_count: 0,
            current: None,
            host_quantum_deadline_ns: 0,
            ready: ReadyQueue::new(),
            slots: [const { None }; MAX_CORE_PARTITIONS],
        })
    }

    /// Returns the logical physical core ID owning this scheduler.
    #[must_use]
    pub const fn core_id(&self) -> u16 {
        self.core_id
    }

    /// Returns the maximum number of partitions that may be registered on this core.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the total number of registered partitions (runnable + halted).
    #[must_use]
    pub const fn registered_count(&self) -> usize {
        self.registered_count
    }

    /// Returns the number of currently runnable partitions (including `current`).
    #[must_use]
    pub const fn runnable_count(&self) -> usize {
        let cur = if self.current.is_some() { 1 } else { 0 };
        cur + self.ready.len()
    }

    /// Returns the currently executing partition ID, if any partition is runnable.
    #[must_use]
    pub const fn current(&self) -> Option<u16> {
        self.current
    }

    /// Returns the active host quantum preemption deadline in monotonic nanoseconds.
    #[must_use]
    pub const fn host_quantum_deadline_ns(&self) -> u64 {
        self.host_quantum_deadline_ns
    }

    /// Returns a shared reference to the slot for `partition_id`, if registered.
    #[must_use]
    pub fn slot(&self, partition_id: u16) -> Option<&PartitionSlot> {
        let idx = usize::from(partition_id);
        if idx >= MAX_CORE_PARTITIONS {
            return None;
        }
        self.slots[idx].as_ref()
    }

    /// Returns a mutable reference to the slot for `partition_id`, if registered.
    #[must_use]
    pub fn slot_mut(&mut self, partition_id: u16) -> Option<&mut PartitionSlot> {
        let idx = usize::from(partition_id);
        if idx >= MAX_CORE_PARTITIONS {
            return None;
        }
        self.slots[idx].as_mut()
    }

    /// Arms a fresh 2 ms host quantum starting at `now_ns` and returns the
    /// effective physical LAPIC timer deadline for `current`, if one is running.
    pub fn start(&mut self, now_ns: u64) -> Option<u64> {
        self.host_quantum_deadline_ns = now_ns.saturating_add(HOST_QUANTUM_NS);
        self.current_effective_deadline_ns(now_ns)
    }

    /// Registers `partition_id` as [`PartitionRunState::Runnable`].
    ///
    /// If no partition is currently executing, `partition_id` becomes `current`;
    /// otherwise it is appended to the back of the FIFO ready queue.
    pub fn register(&mut self, partition_id: u16) -> Result<(), SchedulerError> {
        self.register_with_state(partition_id, PartitionRunState::Runnable)
    }

    /// Registers `partition_id` as [`PartitionRunState::Halted`].
    pub fn register_halted(&mut self, partition_id: u16) -> Result<(), SchedulerError> {
        self.register_with_state(partition_id, PartitionRunState::Halted)
    }

    fn register_with_state(
        &mut self,
        partition_id: u16,
        state: PartitionRunState,
    ) -> Result<(), SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        if self.slots[idx].is_some() {
            return Err(SchedulerError::DuplicatePartition(partition_id));
        }
        if self.registered_count >= self.capacity {
            return Err(SchedulerError::CapacityExceeded {
                capacity: self.capacity,
            });
        }
        self.slots[idx] = Some(PartitionSlot::new(partition_id, state));
        self.registered_count += 1;

        if state == PartitionRunState::Runnable {
            if self.current.is_none() {
                self.current = Some(partition_id);
            } else {
                self.ready.push_back(partition_id);
            }
        }
        Ok(())
    }

    /// Unregisters `partition_id` and returns its removed [`PartitionSlot`].
    ///
    /// If `partition_id` was `current`, the next runnable partition (if any) is
    /// promoted to `current`.
    pub fn unregister(&mut self, partition_id: u16) -> Result<PartitionSlot, SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].take() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        self.registered_count -= 1;

        if self.current == Some(partition_id) {
            self.current = self.ready.pop_front();
        } else {
            let _ = self.ready.remove(partition_id);
        }
        Ok(slot)
    }

    /// Marks `partition_id` as [`PartitionRunState::Runnable`].
    ///
    /// Calling this on an already-runnable partition is an idempotent no-op
    /// that preserves its FIFO position.
    pub fn mark_runnable(&mut self, partition_id: u16) -> Result<(), SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        if slot.state == PartitionRunState::Runnable {
            return Ok(());
        }
        slot.state = PartitionRunState::Runnable;
        if self.current.is_none() {
            self.current = Some(partition_id);
        } else {
            self.ready.push_back(partition_id);
        }
        Ok(())
    }

    /// Marks `partition_id` as [`PartitionRunState::Halted`] and returns the
    /// resulting `current()` partition (promoting the next runnable partition
    /// if `partition_id` was running).
    ///
    /// Calling this on an already-halted partition is an idempotent no-op.
    pub fn mark_halted(&mut self, partition_id: u16) -> Result<Option<u16>, SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        if slot.state == PartitionRunState::Halted {
            return Ok(self.current);
        }
        slot.state = PartitionRunState::Halted;
        if self.current == Some(partition_id) {
            self.current = self.ready.pop_front();
        } else {
            let _ = self.ready.remove(partition_id);
        }
        Ok(self.current)
    }

    /// Updates `partition_id`'s cached `guest_evt_masked` flag.
    ///
    /// Never modifies `host_quantum_deadline_ns`.
    pub fn set_guest_evt_masked(
        &mut self,
        partition_id: u16,
        masked: bool,
    ) -> Result<(), SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        slot.guest_evt_masked = masked;
        Ok(())
    }

    /// Synchronizes `partition_id`'s cached `guest_evt_masked` flag from its
    /// [`VcpuSharedState`] page and returns the observed value.
    ///
    /// Never modifies `host_quantum_deadline_ns`.
    pub fn sync_guest_evt_masked(
        &mut self,
        partition_id: u16,
        shared: &VcpuSharedState,
    ) -> Result<bool, SchedulerError> {
        let masked = evt_masked_from_shared(shared);
        self.set_guest_evt_masked(partition_id, masked)?;
        Ok(masked)
    }

    /// Records a guest `HvCall::SetTimer { deadline_ns }` update (`0` clears
    /// the guest timer).
    ///
    /// **Invariant §4.2:** Never modifies `host_quantum_deadline_ns`. If
    /// `partition_id` is currently running, returns the effective physical
    /// LAPIC deadline to program (`<= host_quantum_deadline_ns` and
    /// `<= now_ns + HOST_QUANTUM_NS`).
    pub fn on_guest_set_timer(
        &mut self,
        partition_id: u16,
        now_ns: u64,
        deadline_ns: u64,
    ) -> Result<Option<u64>, SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        slot.guest_timer_deadline_ns = normalize_guest_deadline(Some(deadline_ns));

        if self.current == Some(partition_id) {
            Ok(Some(effective_lapic_deadline_ns(
                now_ns,
                self.host_quantum_deadline_ns,
                slot.guest_timer_deadline_ns,
            )))
        } else {
            Ok(None)
        }
    }

    /// Clears `partition_id`'s guest `SetTimer` deadline without altering
    /// `host_quantum_deadline_ns`.
    pub fn clear_guest_timer(&mut self, partition_id: u16) -> Result<(), SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        slot.guest_timer_deadline_ns = None;
        Ok(())
    }

    /// Returns the pending guest event bitmask latched for `partition_id`.
    #[must_use]
    pub fn pending_events(&self, partition_id: u16) -> Option<u32> {
        self.slot(partition_id).map(|slot| slot.pending_events)
    }

    /// Atomically reads and clears `partition_id`'s latched pending guest events.
    pub fn take_pending_events(&mut self, partition_id: u16) -> Result<u32, SchedulerError> {
        let idx = validate_partition_id(partition_id)?;
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(SchedulerError::PartitionNotFound(partition_id));
        };
        let events = slot.pending_events & EV_ALL_VALID;
        slot.pending_events = 0;
        Ok(events)
    }

    /// Returns the effective physical LAPIC deadline for the currently running
    /// partition relative to `now_ns`, or `None` if no partition is runnable.
    #[must_use]
    pub fn current_effective_deadline_ns(&self, now_ns: u64) -> Option<u64> {
        let cur = self.current?;
        let guest_deadline = self.slots[usize::from(cur)]
            .as_ref()
            .and_then(|s| s.guest_timer_deadline_ns);
        Some(effective_lapic_deadline_ns(
            now_ns,
            self.host_quantum_deadline_ns,
            guest_deadline,
        ))
    }

    /// Handles a physical LAPIC timer tick at monotonic time `now_ns`.
    ///
    /// - Updates the current partition's `guest_evt_masked` and syncs its
    ///   `guest_timer_deadline_ns` (treating `Some(0)` as disarmed/`None`).
    /// - Sets `guest_timer_expired` (and latches `EV_TIMER` pending, disarming
    ///   the one-shot guest timer) **if and only if** the guest's own armed
    ///   `SetTimer` deadline is `<= now_ns`.
    /// - Sets `deliver_guest_ev_timer = guest_timer_expired && !current_evt_masked`.
    ///   Host preemption **never** sets `guest_timer_expired` or
    ///   `deliver_guest_ev_timer`.
    /// - Independently checks `host_preempt = now_ns >= self.host_quantum_deadline_ns`.
    ///   Even when `current_evt_masked == true` or `guest_timer_deadline_ns` is
    ///   `None` / `Some(0)` / `Some(u64::MAX)` / far future, `host_preempt`
    ///   fires immediately, rotates FIFO round-robin to the next runnable
    ///   partition, and resets `host_quantum_deadline_ns` to
    ///   `now_ns.saturating_add(HOST_QUANTUM_NS)`.
    /// - When only one partition is runnable, `host_preempt` is `true` while
    ///   `switch_required` is `false` so callers skip a spurious self-switch.
    pub fn on_lapic_timer_tick(
        &mut self,
        now_ns: u64,
        current_evt_masked: bool,
        guest_timer_deadline_ns: Option<u64>,
    ) -> TimerTickOutcome {
        let prev_partition = self.current;
        let normalized_guest_deadline = normalize_guest_deadline(guest_timer_deadline_ns);
        let host_preempt = now_ns >= self.host_quantum_deadline_ns;

        let mut guest_timer_expired = false;
        let mut guest_ev_timer_pending = false;

        if let Some(prev_id) = prev_partition {
            let slot = self.slots[usize::from(prev_id)]
                .as_mut()
                .expect("scheduler invariant: current partition slot must exist");
            slot.guest_evt_masked = current_evt_masked;
            slot.guest_timer_deadline_ns = normalized_guest_deadline;

            if let Some(deadline_ns) = normalized_guest_deadline {
                if now_ns >= deadline_ns {
                    guest_timer_expired = true;
                    slot.guest_timer_deadline_ns = None;
                    slot.pending_events |= EV_TIMER;
                }
            }

            guest_ev_timer_pending = (slot.pending_events & EV_TIMER) != 0;

            if host_preempt {
                slot.run_quanta = slot.run_quanta.saturating_add(1);
            }
        }

        let deliver_guest_ev_timer = guest_timer_expired && !current_evt_masked;

        let next_partition = if host_preempt {
            self.host_quantum_deadline_ns = now_ns.saturating_add(HOST_QUANTUM_NS);
            if let Some(prev_id) = prev_partition {
                if !self.ready.is_empty() {
                    self.ready.push_back(prev_id);
                    let next_id = self
                        .ready
                        .pop_front()
                        .expect("ready queue was checked non-empty");
                    self.current = Some(next_id);
                    Some(next_id)
                } else {
                    Some(prev_id)
                }
            } else {
                self.current
            }
        } else {
            prev_partition
        };

        let switch_required = host_preempt
            && match (prev_partition, next_partition) {
                (Some(prev), Some(next)) => prev != next,
                _ => false,
            };

        let next_guest_deadline = next_partition.and_then(|id| {
            self.slots[usize::from(id)]
                .as_ref()
                .and_then(|s| s.guest_timer_deadline_ns)
        });

        let next_lapic_deadline_ns =
            effective_lapic_deadline_ns(now_ns, self.host_quantum_deadline_ns, next_guest_deadline);

        TimerTickOutcome {
            prev_partition,
            next_partition,
            host_preempt,
            switch_required,
            guest_timer_expired,
            deliver_guest_ev_timer,
            guest_ev_timer_pending,
            new_host_quantum_deadline_ns: self.host_quantum_deadline_ns,
            next_lapic_deadline_ns,
        }
    }

    /// Runs [`Self::on_lapic_timer_tick`], acknowledges the interrupt via
    /// `EOI`, and re-arms the Local APIC one-shot timer to
    /// [`TimerTickOutcome::next_lapic_deadline_ns`].
    pub fn handle_timer_tick_with_backend<B: QuantumTimerBackend + ?Sized>(
        &mut self,
        now_ns: u64,
        current_evt_masked: bool,
        guest_timer_deadline_ns: Option<u64>,
        timer_backend: &mut B,
    ) -> Result<TimerTickOutcome, SchedulerError> {
        let outcome = self.on_lapic_timer_tick(now_ns, current_evt_masked, guest_timer_deadline_ns);
        timer_backend.send_eoi();
        timer_backend.arm_deadline_ns(now_ns, outcome.next_lapic_deadline_ns)?;
        Ok(outcome)
    }

    /// Full timer-tick integration with `HV10`'s [`switch_partition_context`]:
    ///
    /// 1. When a preemption rotation between two distinct partitions is due,
    ///    validates `contexts` bounds **before** mutating scheduler state so
    ///    [`SchedulerError::ContextSlotMissing`] leaves `self` untouched.
    /// 2. Saves a compact pre-tick snapshot of the outgoing slot and queue state
    ///    before calling [`Self::on_lapic_timer_tick`].
    /// 3. Sends `EOI` on `timer_backend`.
    /// 4. If `outcome.switch_required` (i.e., host quantum rotated between two
    ///    distinct partitions), calls [`switch_partition_context`] to save
    ///    outgoing GPRs/segment bases/`XSAVE`, scrub entry and IST stacks, and
    ///    restore the incoming partition's validated context. If the switch
    ///    returns an error, restores the saved scheduler snapshot so
    ///    `self.current` stays synchronized with CPU state. Skips the switch
    ///    when only one partition is runnable or on an early guest timer tick.
    /// 5. **Always** re-arms the physical LAPIC timer (including on error
    ///    paths) so a failed context lookup or switch can never leave the
    ///    unmaskable 2 ms host quantum timer disarmed.
    ///
    /// `contexts` is indexed directly by `partition_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_timer_tick_and_switch<B, G, M, X>(
        &mut self,
        now_ns: u64,
        current_evt_masked: bool,
        guest_timer_deadline_ns: Option<u64>,
        contexts: &mut [PartitionContext],
        xsave_config: &XsaveConfig,
        stacks: &mut CoreEntryStacks<'_>,
        cpu_backends: &mut ContextSwitchBackends<'_, G, M, X>,
        timer_backend: &mut B,
    ) -> Result<TimerTickOutcome, SchedulerError>
    where
        B: QuantumTimerBackend + ?Sized,
        G: GprBackend + ?Sized,
        M: MsrBackend + ?Sized,
        X: XsaveBackend + ?Sized,
    {
        let fallback_deadline_ns =
            effective_lapic_deadline_ns(now_ns, now_ns.saturating_add(HOST_QUANTUM_NS), None);

        // Pre-validate `contexts` bounds before mutating any scheduler state.
        let planned_switch = if now_ns >= self.host_quantum_deadline_ns {
            match (self.current, self.ready.peek_front()) {
                (Some(prev_id), Some(next_id)) if prev_id != next_id => {
                    if usize::from(prev_id) >= contexts.len() {
                        timer_backend.send_eoi();
                        let _ = timer_backend.arm_deadline_ns(now_ns, fallback_deadline_ns);
                        return Err(SchedulerError::ContextSlotMissing(prev_id));
                    }
                    if usize::from(next_id) >= contexts.len() {
                        timer_backend.send_eoi();
                        let _ = timer_backend.arm_deadline_ns(now_ns, fallback_deadline_ns);
                        return Err(SchedulerError::ContextSlotMissing(next_id));
                    }
                    let prev_slot = self.slots[usize::from(prev_id)]
                        .expect("scheduler invariant: current partition slot must exist");
                    Some((
                        prev_id,
                        prev_slot,
                        self.current,
                        self.host_quantum_deadline_ns,
                        self.ready,
                    ))
                }
                _ => None,
            }
        } else {
            None
        };

        let outcome = self.on_lapic_timer_tick(now_ns, current_evt_masked, guest_timer_deadline_ns);
        timer_backend.send_eoi();

        if outcome.switch_required {
            let prev_id = outcome
                .prev_partition
                .expect("switch_required implies prev_partition is Some");
            let next_id = outcome
                .next_partition
                .expect("switch_required implies next_partition is Some");
            let prev_idx = usize::from(prev_id);
            let next_idx = usize::from(next_id);
            let (outgoing, incoming) = pair_mut(contexts, prev_idx, next_idx)
                .expect("pre-validated distinct in-bounds partition context indices");
            if let Err(err) =
                switch_partition_context(outgoing, incoming, xsave_config, stacks, cpu_backends)
            {
                if let Some((snap_prev_id, snap_slot, old_current, old_deadline, old_ready)) =
                    planned_switch
                {
                    self.slots[usize::from(snap_prev_id)] = Some(snap_slot);
                    self.current = old_current;
                    self.host_quantum_deadline_ns = old_deadline;
                    self.ready = old_ready;
                }
                let _ = timer_backend.arm_deadline_ns(now_ns, fallback_deadline_ns);
                return Err(SchedulerError::ContextSwitch(err));
            }
        }

        timer_backend.arm_deadline_ns(now_ns, outcome.next_lapic_deadline_ns)?;
        Ok(outcome)
    }
}

/// Validates that a Local APIC timer interrupt vector does not collide with
/// reserved x86 architectural exception vectors (`0..32`).
pub const fn validate_lapic_timer_vector(vector: u8) -> Result<(), SchedulerError> {
    if (vector as usize) < EXCEPTION_COUNT {
        return Err(SchedulerError::InvalidTimerVector(vector));
    }
    Ok(())
}

const fn validate_partition_id(partition_id: u16) -> Result<usize, SchedulerError> {
    let idx = partition_id as usize;
    if idx >= MAX_CORE_PARTITIONS {
        return Err(SchedulerError::InvalidPartitionId(partition_id));
    }
    Ok(idx)
}

fn pair_mut<T>(slice: &mut [T], a: usize, b: usize) -> Option<(&mut T, &mut T)> {
    if a == b || a >= slice.len() || b >= slice.len() {
        return None;
    }
    if a < b {
        let (left, right) = slice.split_at_mut(b);
        Some((&mut left[a], &mut right[0]))
    } else {
        let (left, right) = slice.split_at_mut(a);
        Some((&mut right[0], &mut left[b]))
    }
}

/// Bare-metal Local APIC implementation of [`QuantumTimerBackend`] programming
/// the timer strictly in **unmasked** one-shot mode (`LVT_MASKED == 0`).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[derive(Clone, Copy, Debug)]
pub struct LapicQuantumTimer {
    lapic: crate::lapic::Lapic,
    dcr: u32,
    vector: u8,
    timer_hz: u64,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl LapicQuantumTimer {
    /// Creates a [`LapicQuantumTimer`] validating `dcr`, non-reserved `vector`
    /// (`>= 32`), and `timer_hz > 0`.
    pub fn new(
        lapic: crate::lapic::Lapic,
        dcr: u32,
        vector: u8,
        timer_hz: u64,
    ) -> Result<Self, SchedulerError> {
        if !crate::lapic::is_valid_dcr(dcr) {
            return Err(SchedulerError::Lapic(LapicError::InvalidDivideConfig(dcr)));
        }
        validate_lapic_timer_vector(vector)?;
        if timer_hz == 0 {
            return Err(SchedulerError::Lapic(LapicError::InvalidDivideConfig(0)));
        }
        Ok(Self {
            lapic,
            dcr,
            vector,
            timer_hz,
        })
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl QuantumTimerBackend for LapicQuantumTimer {
    fn arm_deadline_ns(&mut self, now_ns: u64, deadline_ns: u64) -> Result<(), LapicError> {
        let ticks = deadline_delta_to_lapic_ticks_clamped(now_ns, deadline_ns, self.timer_hz)
            .ok_or(LapicError::InvalidDivideConfig(0))?;
        self.lapic.configure_timer(
            self.dcr,
            self.vector,
            crate::lapic::TimerMode::OneShot,
            false,
            ticks,
        )
    }

    fn send_eoi(&mut self) {
        self.lapic.send_eoi();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::context_switch::{
        SavedGprs, SegmentBases, XsaveArea, ENTRY_AREA_STACK_SIZE, IA32_FS_BASE_MSR,
        IA32_GS_BASE_MSR, IA32_KERNEL_GS_BASE_MSR,
    };
    use crate::syscall::{RFLAGS_ALWAYS_1, RFLAGS_IF};

    struct MockTimerBackend {
        eoi_count: u64,
        armed: Vec<(u64, u64)>,
    }

    impl MockTimerBackend {
        fn new() -> Self {
            Self {
                eoi_count: 0,
                armed: Vec::new(),
            }
        }
    }

    impl QuantumTimerBackend for MockTimerBackend {
        fn arm_deadline_ns(&mut self, now_ns: u64, deadline_ns: u64) -> Result<(), LapicError> {
            assert!(
                deadline_ns > now_ns || now_ns == u64::MAX,
                "LAPIC deadline {deadline_ns} must be strictly > now_ns {now_ns}"
            );
            self.armed.push((now_ns, deadline_ns));
            Ok(())
        }

        fn send_eoi(&mut self) {
            self.eoi_count += 1;
        }
    }

    struct MockCpu {
        gprs: SavedGprs,
        fs_base: u64,
        gs_base: u64,
        kernel_gs_base: u64,
        xsave: XsaveArea,
    }

    impl MockCpu {
        fn from_context(ctx: &PartitionContext) -> Self {
            Self {
                gprs: ctx.gprs,
                fs_base: ctx.segment_bases.fs_base,
                gs_base: ctx.segment_bases.gs_base,
                kernel_gs_base: ctx.segment_bases.kernel_gs_base,
                xsave: ctx.xsave,
            }
        }
    }

    struct MockGpr<'a>(&'a mut SavedGprs);
    impl GprBackend for MockGpr<'_> {
        fn save_gprs(&mut self, out: &mut SavedGprs) {
            *out = *self.0;
        }
        fn restore_gprs(&mut self, gprs: &SavedGprs) {
            *self.0 = *gprs;
        }
    }

    struct MockMsr<'a> {
        fs: &'a mut u64,
        gs: &'a mut u64,
        kgs: &'a mut u64,
    }
    impl MsrBackend for MockMsr<'_> {
        fn read_msr(&self, msr: u32) -> u64 {
            match msr {
                IA32_FS_BASE_MSR => *self.fs,
                IA32_GS_BASE_MSR => *self.gs,
                IA32_KERNEL_GS_BASE_MSR => *self.kgs,
                other => panic!("unexpected rdmsr({other:#x})"),
            }
        }
        fn write_msr(&mut self, msr: u32, value: u64) {
            match msr {
                IA32_FS_BASE_MSR => *self.fs = value,
                IA32_GS_BASE_MSR => *self.gs = value,
                IA32_KERNEL_GS_BASE_MSR => *self.kgs = value,
                other => panic!("unexpected wrmsr({other:#x}, {value:#x})"),
            }
        }
    }

    struct MockXsave<'a>(&'a mut XsaveArea);
    impl XsaveBackend for MockXsave<'_> {
        fn save(
            &mut self,
            config: &XsaveConfig,
            area: &mut XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            config.validate()?;
            area.as_bytes_mut()[..config.area_size]
                .copy_from_slice(&self.0.as_bytes()[..config.area_size]);
            Ok(())
        }
        fn restore(
            &mut self,
            config: &XsaveConfig,
            area: &XsaveArea,
        ) -> Result<(), ContextSwitchError> {
            area.validate(config)?;
            self.0.as_bytes_mut().fill(0);
            self.0.as_bytes_mut()[..config.area_size]
                .copy_from_slice(&area.as_bytes()[..config.area_size]);
            Ok(())
        }
    }

    struct OwnedStacks {
        entry: [u8; ENTRY_AREA_STACK_SIZE],
        nmi: [u8; ENTRY_AREA_STACK_SIZE],
        db: [u8; ENTRY_AREA_STACK_SIZE],
        df: [u8; ENTRY_AREA_STACK_SIZE],
        mc: [u8; ENTRY_AREA_STACK_SIZE],
        vc_ve: [u8; ENTRY_AREA_STACK_SIZE],
    }

    impl OwnedStacks {
        fn filled(pattern: u8) -> Self {
            Self {
                entry: [pattern; ENTRY_AREA_STACK_SIZE],
                nmi: [pattern.wrapping_add(1); ENTRY_AREA_STACK_SIZE],
                db: [pattern.wrapping_add(2); ENTRY_AREA_STACK_SIZE],
                df: [pattern.wrapping_add(3); ENTRY_AREA_STACK_SIZE],
                mc: [pattern.wrapping_add(4); ENTRY_AREA_STACK_SIZE],
                vc_ve: [pattern.wrapping_add(5); ENTRY_AREA_STACK_SIZE],
            }
        }

        fn as_core_stacks(&mut self) -> CoreEntryStacks<'_> {
            CoreEntryStacks {
                entry_stack: &mut self.entry,
                ist_nmi: &mut self.nmi,
                ist_db: &mut self.db,
                ist_df: &mut self.df,
                ist_mc: &mut self.mc,
                ist_vc_ve: Some(&mut self.vc_ve),
            }
        }

        fn assert_all_zero(&self) {
            assert!(self.entry.iter().all(|&b| b == 0));
            assert!(self.nmi.iter().all(|&b| b == 0));
            assert!(self.db.iter().all(|&b| b == 0));
            assert!(self.df.iter().all(|&b| b == 0));
            assert!(self.mc.iter().all(|&b| b == 0));
            assert!(self.vc_ve.iter().all(|&b| b == 0));
        }

        fn assert_all_nonzero(&self) {
            assert!(self.entry.iter().all(|&b| b != 0));
            assert!(self.nmi.iter().all(|&b| b != 0));
            assert!(self.db.iter().all(|&b| b != 0));
            assert!(self.df.iter().all(|&b| b != 0));
            assert!(self.mc.iter().all(|&b| b != 0));
            assert!(self.vc_ve.iter().all(|&b| b != 0));
        }
    }

    fn make_partition_context(seed: u64, cfg: &XsaveConfig) -> PartitionContext {
        let mut ctx = PartitionContext::new_user_entry(
            0x0000_0000_0040_0000 + seed * 0x1000,
            0x0000_0000_0080_0000 + seed * 0x1000,
            RFLAGS_IF | RFLAGS_ALWAYS_1,
            SegmentBases {
                fs_base: 0x0000_0000_0100_0000 + seed * 0x1000,
                gs_base: 0x0000_0000_0200_0000 + seed * 0x1000,
                kernel_gs_base: 0x0000_0000_0300_0000 + seed * 0x1000,
            },
            cfg,
        )
        .expect("valid user entry context");
        ctx.gprs.rax = 0xAA00 + seed;
        ctx.gprs.rbx = 0xBB00 + seed;
        ctx.gprs.rcx = 0xCC00 + seed;
        ctx.gprs.rdx = 0xDD00 + seed;
        ctx.gprs.rsi = 0xEE00 + seed;
        ctx.gprs.rdi = 0xFF00 + seed;
        ctx.gprs.r12 = 0x1200 + seed;
        ctx.gprs.r15 = 0x1500 + seed;
        // Tag XMM0 (offset 160) and AVX YMM0 upper half (offset 576) with partition seed.
        let marker = (0x50u8).wrapping_add(seed as u8);
        ctx.xsave.as_bytes_mut()[160..176].fill(marker);
        if cfg.area_size >= 832 {
            ctx.xsave.as_bytes_mut()[576..592].fill(marker.wrapping_add(0x20));
            let bv = ctx.xsave.xstate_bv() | crate::context_switch::XCR0_AVX;
            ctx.xsave.set_xstate_bv(bv);
        }
        ctx
    }

    #[test]
    fn round_robin_2ms_fifo_rotation_across_three_partitions() {
        assert_eq!(HOST_QUANTUM_NS, 2_000_000);
        let mut sched = CoreScheduler::new(2);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        sched.register(3).unwrap();
        assert_eq!(sched.registered_count(), 3);
        assert_eq!(sched.runnable_count(), 3);
        assert_eq!(sched.current(), Some(1));
        assert_eq!(sched.start(0), Some(2_000_000));

        // Just before 2 ms: no preemption and no guest event.
        let early = sched.on_lapic_timer_tick(1_999_999, false, None);
        assert!(!early.host_preempt);
        assert!(!early.switch_required);
        assert!(!early.guest_timer_expired);
        assert!(!early.deliver_guest_ev_timer);
        assert_eq!(early.prev_partition, Some(1));
        assert_eq!(early.next_partition, Some(1));
        assert_eq!(early.new_host_quantum_deadline_ns, 2_000_000);
        assert_eq!(early.next_lapic_deadline_ns, 2_000_000);

        // Exact 2 ms ticks rotate A(1) -> B(2) -> C(3) -> A(1).
        let t1 = sched.on_lapic_timer_tick(2_000_000, false, None);
        assert!(t1.host_preempt);
        assert!(t1.switch_required);
        assert!(!t1.guest_timer_expired);
        assert!(!t1.deliver_guest_ev_timer);
        assert_eq!((t1.prev_partition, t1.next_partition), (Some(1), Some(2)));
        assert_eq!(t1.new_host_quantum_deadline_ns, 4_000_000);
        assert_eq!(t1.next_lapic_deadline_ns, 4_000_000);

        let t2 = sched.on_lapic_timer_tick(4_000_000, false, None);
        assert!(t2.host_preempt);
        assert!(t2.switch_required);
        assert!(!t2.deliver_guest_ev_timer);
        assert_eq!((t2.prev_partition, t2.next_partition), (Some(2), Some(3)));
        assert_eq!(t2.new_host_quantum_deadline_ns, 6_000_000);

        let t3 = sched.on_lapic_timer_tick(6_000_000, false, None);
        assert!(t3.host_preempt);
        assert!(t3.switch_required);
        assert!(!t3.deliver_guest_ev_timer);
        assert_eq!((t3.prev_partition, t3.next_partition), (Some(3), Some(1)));
        assert_eq!(t3.new_host_quantum_deadline_ns, 8_000_000);

        assert_eq!(sched.slot(1).unwrap().run_quanta, 1);
        assert_eq!(sched.slot(2).unwrap().run_quanta, 1);
        assert_eq!(sched.slot(3).unwrap().run_quanta, 1);
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(sched.pending_events(2), Some(0));
        assert_eq!(sched.pending_events(3), Some(0));
    }

    #[test]
    fn evt_masked_cannot_postpone_host_quantum_preemption() {
        let mut sched = CoreScheduler::new(3);
        sched.register(10).unwrap();
        sched.register(20).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        let mut shared = VcpuSharedState::new();
        shared.evt_masked = 1;
        assert!(sched.sync_guest_evt_masked(10, &shared).unwrap());
        assert!(sched.slot(10).unwrap().guest_evt_masked);
        assert_eq!(sched.host_quantum_deadline_ns(), 2_000_000);

        // Preemption MUST fire right at 2 ms even though evt_masked == true.
        let outcome = sched.on_lapic_timer_tick(2_000_000, true, None);
        assert!(outcome.host_preempt);
        assert!(outcome.switch_required);
        assert_eq!(outcome.prev_partition, Some(10));
        assert_eq!(outcome.next_partition, Some(20));
        assert!(!outcome.guest_timer_expired);
        assert!(!outcome.deliver_guest_ev_timer);
        assert!(!outcome.guest_ev_timer_pending);
        assert_eq!(outcome.new_host_quantum_deadline_ns, 4_000_000);
        assert_eq!(sched.current(), Some(20));
        assert_eq!(sched.pending_events(10), Some(0));
    }

    #[test]
    fn set_timer_cannot_postpone_or_disarm_host_quantum() {
        let now = 1_000_000;
        let host_deadline = now + HOST_QUANTUM_NS;

        // Far-future (+100 ms), u64::MAX, cleared (0 / None), and exact match.
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(now + 100_000_000)),
            host_deadline
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(u64::MAX)),
            host_deadline
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(0)),
            host_deadline
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, None),
            host_deadline
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(host_deadline)),
            host_deadline
        );
        // Even a bogus host_deadline beyond now + 2 ms is capped to now + 2 ms.
        assert_eq!(
            effective_lapic_deadline_ns(now, now + 100_000_000, Some(u64::MAX)),
            host_deadline
        );
        // Earlier guest timer fires early; nonzero past deadline clamps strictly > now_ns.
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(now + 500_000)),
            now + 500_000
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(now)),
            now + 1
        );
        assert_eq!(
            effective_lapic_deadline_ns(now, host_deadline, Some(now - 500_000)),
            now + 1
        );
        // Overflow safety at u64::MAX.
        assert_eq!(
            effective_lapic_deadline_ns(u64::MAX, u64::MAX, Some(u64::MAX)),
            u64::MAX
        );

        // Verify via CoreScheduler::on_guest_set_timer.
        let mut sched = CoreScheduler::new(4);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(now), Some(host_deadline));

        assert_eq!(
            sched.on_guest_set_timer(1, now, now + 100_000_000).unwrap(),
            Some(host_deadline)
        );
        assert_eq!(sched.host_quantum_deadline_ns(), host_deadline);

        assert_eq!(
            sched.on_guest_set_timer(1, now, u64::MAX).unwrap(),
            Some(host_deadline)
        );
        assert_eq!(sched.host_quantum_deadline_ns(), host_deadline);

        assert_eq!(
            sched.on_guest_set_timer(1, now, 0).unwrap(),
            Some(host_deadline)
        );
        assert_eq!(sched.slot(1).unwrap().guest_timer_deadline_ns, None);
        assert_eq!(sched.host_quantum_deadline_ns(), host_deadline);

        // Preemption still fires strictly at +2 ms.
        let outcome = sched.on_lapic_timer_tick(host_deadline, false, Some(u64::MAX));
        assert!(outcome.host_preempt);
        assert!(outcome.switch_required);
        assert!(!outcome.guest_timer_expired);
        assert!(!outcome.deliver_guest_ev_timer);
        assert_eq!(outcome.next_partition, Some(2));
        assert_eq!(sched.pending_events(1), Some(0));
    }

    #[test]
    fn preemption_delivers_no_guest_event_with_future_or_no_timer() {
        let mut sched = CoreScheduler::new(5);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        // Future guest timer at +5 ms does NOT expire when host quantum fires at +2 ms.
        let t1 = sched.on_lapic_timer_tick(2_000_000, false, Some(5_000_000));
        assert!(t1.host_preempt);
        assert!(t1.switch_required);
        assert!(!t1.guest_timer_expired);
        assert!(!t1.deliver_guest_ev_timer);
        assert!(!t1.guest_ev_timer_pending);
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(
            sched.slot(1).unwrap().guest_timer_deadline_ns,
            Some(5_000_000)
        );

        // No guest timer at all on partition 2.
        let t2 = sched.on_lapic_timer_tick(4_000_000, false, None);
        assert!(t2.host_preempt);
        assert!(t2.switch_required);
        assert!(!t2.guest_timer_expired);
        assert!(!t2.deliver_guest_ev_timer);
        assert!(!t2.guest_ev_timer_pending);
        assert_eq!(sched.pending_events(2), Some(0));
    }

    #[test]
    fn earlier_guest_timer_delivers_ev_timer_without_host_preemption() {
        let mut sched = CoreScheduler::new(6);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        // Guest arms timer at +500 us (< 2 ms quantum).
        assert_eq!(
            sched.on_guest_set_timer(1, 0, 500_000).unwrap(),
            Some(500_000)
        );

        let tick = sched.on_lapic_timer_tick(500_000, false, Some(500_000));
        assert!(!tick.host_preempt);
        assert!(!tick.switch_required);
        assert!(tick.guest_timer_expired);
        assert!(tick.deliver_guest_ev_timer);
        assert!(tick.guest_ev_timer_pending);
        assert_eq!(tick.prev_partition, Some(1));
        assert_eq!(tick.next_partition, Some(1));
        assert_eq!(tick.new_host_quantum_deadline_ns, 2_000_000);
        // Host quantum deadline remains 2 ms (NOT postponed or reset!).
        assert_eq!(tick.next_lapic_deadline_ns, 2_000_000);
        assert_eq!(sched.pending_events(1), Some(EV_TIMER));
        assert_eq!(sched.slot(1).unwrap().guest_timer_deadline_ns, None);

        // Next masked early guest timer latches pending without immediate delivery.
        let _ = sched.take_pending_events(1).unwrap();
        assert_eq!(
            sched.on_guest_set_timer(1, 500_000, 900_000).unwrap(),
            Some(900_000)
        );
        let masked_tick = sched.on_lapic_timer_tick(900_000, true, Some(900_000));
        assert!(!masked_tick.host_preempt);
        assert!(masked_tick.guest_timer_expired);
        assert!(!masked_tick.deliver_guest_ev_timer);
        assert!(masked_tick.guest_ev_timer_pending);
        assert_eq!(sched.pending_events(1), Some(EV_TIMER));
    }

    #[test]
    fn simultaneous_guest_timer_and_host_quantum_expiry() {
        // Case A: evt_masked == false -> both host_preempt and deliver_guest_ev_timer.
        let mut sched = CoreScheduler::new(7);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        let unmasked = sched.on_lapic_timer_tick(2_000_000, false, Some(2_000_000));
        assert!(unmasked.host_preempt);
        assert!(unmasked.switch_required);
        assert!(unmasked.guest_timer_expired);
        assert!(unmasked.deliver_guest_ev_timer);
        assert!(unmasked.guest_ev_timer_pending);
        assert_eq!(unmasked.prev_partition, Some(1));
        assert_eq!(unmasked.next_partition, Some(2));
        assert_eq!(sched.pending_events(1), Some(EV_TIMER));
        assert_eq!(sched.slot(1).unwrap().guest_timer_deadline_ns, None);
        assert_eq!(unmasked.new_host_quantum_deadline_ns, 4_000_000);

        // Case B: evt_masked == true -> host_preempt STILL fires immediately,
        // EV_TIMER stays pending without interrupting until unmasked.
        let masked = sched.on_lapic_timer_tick(4_000_000, true, Some(4_000_000));
        assert!(masked.host_preempt);
        assert!(masked.switch_required);
        assert!(masked.guest_timer_expired);
        assert!(!masked.deliver_guest_ev_timer);
        assert!(masked.guest_ev_timer_pending);
        assert_eq!(masked.prev_partition, Some(2));
        assert_eq!(masked.next_partition, Some(1));
        assert_eq!(sched.pending_events(2), Some(EV_TIMER));
        assert_eq!(masked.new_host_quantum_deadline_ns, 6_000_000);
    }

    #[test]
    fn single_runnable_partition_resets_quantum_without_self_switch() {
        let cfg = XsaveConfig::avx_default();
        let mut sched = CoreScheduler::new(8);
        sched.register(1).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        let mut contexts = [
            PartitionContext::new_clean(&cfg).unwrap(),
            make_partition_context(1, &cfg),
        ];
        let mut cpu = MockCpu::from_context(&contexts[1]);
        let mut stacks = OwnedStacks::filled(0xA5);
        let mut timer = MockTimerBackend::new();

        let outcome = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks.as_core_stacks();
            sched
                .handle_timer_tick_and_switch(
                    2_000_000,
                    true,
                    None,
                    &mut contexts,
                    &cfg,
                    &mut core_stacks,
                    &mut cpu_backends,
                    &mut timer,
                )
                .unwrap()
        };

        assert!(outcome.host_preempt);
        assert!(!outcome.switch_required);
        assert!(!outcome.deliver_guest_ev_timer);
        assert_eq!(outcome.prev_partition, Some(1));
        assert_eq!(outcome.next_partition, Some(1));
        assert_eq!(outcome.new_host_quantum_deadline_ns, 4_000_000);
        assert_eq!(outcome.next_lapic_deadline_ns, 4_000_000);
        assert_eq!(timer.eoi_count, 1);
        assert_eq!(timer.armed, [(2_000_000, 4_000_000)]);
        // Self-switch was skipped, so stacks were NOT scrubbed.
        stacks.assert_all_nonzero();
    }

    #[test]
    fn preemption_integration_with_hv10_context_switch_and_stack_scrub() {
        let cfg = XsaveConfig::avx_default();
        let mut sched = CoreScheduler::new(9);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        let mut contexts = [
            PartitionContext::new_clean(&cfg).unwrap(),
            make_partition_context(1, &cfg),
            make_partition_context(2, &cfg),
        ];
        // Partition 1 is live on the CPU with dirty runtime values.
        let mut cpu = MockCpu::from_context(&contexts[1]);
        cpu.gprs.rax = 0xDEAD_BEEF_0001;
        cpu.fs_base = 0x0000_0000_0111_2220;
        cpu.xsave.as_bytes_mut()[160..176].fill(0x91);
        cpu.xsave.as_bytes_mut()[576..592].fill(0xA1);
        let p1_live_xsave = cpu.xsave;
        let p2_expected = contexts[2];

        let mut stacks = OwnedStacks::filled(0xCC);
        let mut timer = MockTimerBackend::new();

        // Preempt partition 1 -> 2 at 2 ms while evt_masked == true and SetTimer = u64::MAX.
        let outcome = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks.as_core_stacks();
            sched
                .handle_timer_tick_and_switch(
                    2_000_000,
                    true,
                    Some(u64::MAX),
                    &mut contexts,
                    &cfg,
                    &mut core_stacks,
                    &mut cpu_backends,
                    &mut timer,
                )
                .unwrap()
        };

        assert!(outcome.host_preempt);
        assert!(outcome.switch_required);
        assert!(!outcome.guest_timer_expired);
        assert!(!outcome.deliver_guest_ev_timer);
        assert_eq!(
            (outcome.prev_partition, outcome.next_partition),
            (Some(1), Some(2))
        );
        assert_eq!(timer.eoi_count, 1);
        assert_eq!(timer.armed, [(2_000_000, 4_000_000)]);

        // Entry and all IST stacks must be scrubbed to zero.
        stacks.assert_all_zero();

        // Outgoing partition 1 state was saved cleanly.
        assert_eq!(contexts[1].gprs.rax, 0xDEAD_BEEF_0001);
        assert_eq!(contexts[1].segment_bases.fs_base, 0x0000_0000_0111_2220);
        assert_eq!(contexts[1].xsave.as_bytes()[160..176], [0x91; 16]);
        assert_eq!(contexts[1].xsave.as_bytes()[576..592], [0xA1; 16]);

        // Live CPU now holds EXACTLY partition 2's state (zero leakage from partition 1).
        assert_eq!(cpu.gprs, p2_expected.gprs);
        assert_eq!(cpu.fs_base, p2_expected.segment_bases.fs_base);
        assert_eq!(cpu.gs_base, p2_expected.segment_bases.gs_base);
        assert_eq!(cpu.kernel_gs_base, p2_expected.segment_bases.kernel_gs_base);
        assert_eq!(
            cpu.xsave.as_bytes()[..cfg.area_size],
            p2_expected.xsave.as_bytes()[..cfg.area_size]
        );
        assert_eq!(sched.pending_events(1), Some(0));

        // Rotate back 2 -> 1 at 4 ms and confirm partition 1's saved state is restored intact.
        let mut stacks2 = OwnedStacks::filled(0xEE);
        let outcome2 = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks2.as_core_stacks();
            sched
                .handle_timer_tick_and_switch(
                    4_000_000,
                    false,
                    None,
                    &mut contexts,
                    &cfg,
                    &mut core_stacks,
                    &mut cpu_backends,
                    &mut timer,
                )
                .unwrap()
        };

        assert!(outcome2.host_preempt);
        assert!(outcome2.switch_required);
        assert!(!outcome2.deliver_guest_ev_timer);
        assert_eq!(
            (outcome2.prev_partition, outcome2.next_partition),
            (Some(2), Some(1))
        );
        stacks2.assert_all_zero();
        assert_eq!(cpu.gprs.rax, 0xDEAD_BEEF_0001);
        assert_eq!(cpu.fs_base, 0x0000_0000_0111_2220);
        assert_eq!(
            cpu.xsave.as_bytes()[..cfg.area_size],
            p1_live_xsave.as_bytes()[..cfg.area_size]
        );
        assert_eq!(timer.eoi_count, 2);
        assert_eq!(
            timer.armed,
            [(2_000_000, 4_000_000), (4_000_000, 6_000_000)]
        );
    }

    #[test]
    fn registration_validation_halt_wake_and_unregister() {
        assert!(matches!(
            CoreScheduler::with_capacity(0, 0),
            Err(SchedulerError::InvalidCapacity(0))
        ));
        assert!(matches!(
            CoreScheduler::with_capacity(0, MAX_CORE_PARTITIONS + 1),
            Err(SchedulerError::InvalidCapacity(_))
        ));

        let mut sched = CoreScheduler::with_capacity(0, 2).unwrap();
        assert_eq!(
            sched.register(MAX_CORE_PARTITIONS as u16),
            Err(SchedulerError::InvalidPartitionId(
                MAX_CORE_PARTITIONS as u16
            ))
        );
        sched.register(1).unwrap();
        assert_eq!(
            sched.register(1),
            Err(SchedulerError::DuplicatePartition(1))
        );
        sched.register(2).unwrap();
        assert_eq!(
            sched.register(3),
            Err(SchedulerError::CapacityExceeded { capacity: 2 })
        );

        // Halting current promotes next runnable.
        assert_eq!(sched.mark_halted(1).unwrap(), Some(2));
        assert_eq!(sched.runnable_count(), 1);
        // Waking appends behind current.
        sched.mark_runnable(1).unwrap();
        assert_eq!(sched.runnable_count(), 2);
        assert_eq!(sched.current(), Some(2));

        // Unregistering current promotes next runnable; unregistering unknown errors.
        let removed = sched.unregister(2).unwrap();
        assert_eq!(removed.partition_id, 2);
        assert_eq!(sched.current(), Some(1));
        assert_eq!(sched.registered_count(), 1);
        assert_eq!(
            sched.unregister(2),
            Err(SchedulerError::PartitionNotFound(2))
        );

        // Halting the last runnable partition leaves current = None.
        assert_eq!(sched.mark_halted(1).unwrap(), None);
        assert_eq!(sched.runnable_count(), 0);
        assert_eq!(sched.current_effective_deadline_ns(0), None);
    }

    #[test]
    fn tick_conversion_clamping_never_disarms_timer() {
        assert_eq!(deadline_delta_to_lapic_ticks(0, 2_000_000, 0), None);
        assert_eq!(deadline_delta_to_lapic_ticks_clamped(0, 2_000_000, 0), None);
        // 2 ms at 62.5 MHz = 125_000 ticks.
        assert_eq!(
            deadline_delta_to_lapic_ticks(0, 2_000_000, 62_500_000),
            Some(125_000)
        );
        // Sub-tick delta rounds up to 1 (never 0!).
        assert_eq!(
            deadline_delta_to_lapic_ticks(1_000, 1_001, 100_000_000),
            Some(1)
        );
        // Zero delta also rounds up to 1.
        assert_eq!(
            deadline_delta_to_lapic_ticks(1_000, 1_000, 100_000_000),
            Some(1)
        );
        // Overflow clamps to u32::MAX in clamped helper and None in strict helper.
        assert_eq!(
            deadline_delta_to_lapic_ticks(0, u64::MAX, 1_000_000_000),
            None
        );
        assert_eq!(
            deadline_delta_to_lapic_ticks_clamped(0, u64::MAX, 1_000_000_000),
            Some(u32::MAX)
        );
    }

    #[test]
    fn scheduler_error_display_and_status_mapping() {
        assert_eq!(
            HvStatus::from(SchedulerError::InvalidPartitionId(99)),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(SchedulerError::CapacityExceeded { capacity: 2 }),
            HvStatus::Enomem
        );
        assert_eq!(
            HvStatus::from(SchedulerError::ContextSwitch(
                ContextSwitchError::ReservedXsaveHeaderBytes
            )),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(SchedulerError::InvalidTimerVector(14)),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(SchedulerError::Lapic(LapicError::InvalidDivideConfig(4))),
            HvStatus::Einval
        );
        let msg = std::format!("{}", SchedulerError::DuplicatePartition(7));
        assert!(msg.contains("7"));
        let vec_msg = std::format!("{}", SchedulerError::InvalidTimerVector(8));
        assert!(vec_msg.contains("8"));
    }

    #[test]
    fn context_slot_missing_leaves_scheduler_unmutated_and_rearms_timer() {
        let cfg = XsaveConfig::avx_default();
        let mut sched = CoreScheduler::new(10);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));

        // Only slots 0..=1 exist; partition 2 (next_id) is missing.
        let mut contexts = [
            PartitionContext::new_clean(&cfg).unwrap(),
            make_partition_context(1, &cfg),
        ];
        let mut cpu = MockCpu::from_context(&contexts[1]);
        let mut stacks = OwnedStacks::filled(0x5A);
        let mut timer = MockTimerBackend::new();

        let err = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks.as_core_stacks();
            sched.handle_timer_tick_and_switch(
                2_000_000,
                true,
                Some(2_000_000),
                &mut contexts,
                &cfg,
                &mut core_stacks,
                &mut cpu_backends,
                &mut timer,
            )
        };

        assert_eq!(err, Err(SchedulerError::ContextSlotMissing(2)));
        assert_eq!(sched.current(), Some(1));
        assert_eq!(sched.host_quantum_deadline_ns(), 2_000_000);
        assert_eq!(sched.slot(1).unwrap().run_quanta, 0);
        assert_eq!(sched.pending_events(1), Some(0));
        assert!(!sched.slot(1).unwrap().guest_evt_masked);
        assert_eq!(timer.eoi_count, 1);
        assert_eq!(timer.armed, [(2_000_000, 4_000_000)]);
        stacks.assert_all_nonzero();

        // Empty slice hits prev_id missing before mutating state and still re-arms timer.
        let mut empty_contexts: [PartitionContext; 0] = [];
        let err_prev = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks.as_core_stacks();
            sched.handle_timer_tick_and_switch(
                2_000_000,
                false,
                None,
                &mut empty_contexts,
                &cfg,
                &mut core_stacks,
                &mut cpu_backends,
                &mut timer,
            )
        };
        assert_eq!(err_prev, Err(SchedulerError::ContextSlotMissing(1)));
        assert_eq!(sched.current(), Some(1));
        assert_eq!(timer.eoi_count, 2);
        assert_eq!(
            timer.armed,
            [(2_000_000, 4_000_000), (2_000_000, 4_000_000)]
        );
    }

    #[test]
    fn context_switch_failure_restores_scheduler_snapshot_and_rearms_timer() {
        let cfg = XsaveConfig::avx_default();
        let mut sched = CoreScheduler::new(11);
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        assert_eq!(sched.start(0), Some(2_000_000));
        assert_eq!(
            sched.on_guest_set_timer(1, 0, 2_000_000).unwrap(),
            Some(2_000_000)
        );

        let mut contexts = [
            PartitionContext::new_clean(&cfg).unwrap(),
            make_partition_context(1, &cfg),
            make_partition_context(2, &cfg),
        ];
        // Corrupt incoming partition 2's XSAVE reserved header so HV10 rejects it.
        contexts[2].xsave.header_reserved_mut()[0] = 0xFF;

        let mut cpu = MockCpu::from_context(&contexts[1]);
        let mut stacks = OwnedStacks::filled(0x7E);
        let mut timer = MockTimerBackend::new();

        let err = {
            let mut gpr = MockGpr(&mut cpu.gprs);
            let mut msr = MockMsr {
                fs: &mut cpu.fs_base,
                gs: &mut cpu.gs_base,
                kgs: &mut cpu.kernel_gs_base,
            };
            let mut xsave = MockXsave(&mut cpu.xsave);
            let mut cpu_backends = ContextSwitchBackends {
                gpr: &mut gpr,
                msr: &mut msr,
                xsave: &mut xsave,
            };
            let mut core_stacks = stacks.as_core_stacks();
            sched.handle_timer_tick_and_switch(
                2_000_000,
                true,
                Some(2_000_000),
                &mut contexts,
                &cfg,
                &mut core_stacks,
                &mut cpu_backends,
                &mut timer,
            )
        };

        assert_eq!(
            err,
            Err(SchedulerError::ContextSwitch(
                ContextSwitchError::ReservedXsaveHeaderBytes
            ))
        );
        // Scheduler snapshot restored so `current` matches live CPU state (partition 1).
        assert_eq!(sched.current(), Some(1));
        assert_eq!(sched.host_quantum_deadline_ns(), 2_000_000);
        assert_eq!(sched.slot(1).unwrap().run_quanta, 0);
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(
            sched.slot(1).unwrap().guest_timer_deadline_ns,
            Some(2_000_000)
        );
        // HV10 still scrubbed stacks even on failure.
        stacks.assert_all_zero();
        // EOI was sent and timer was re-armed to now + 2 ms.
        assert_eq!(timer.eoi_count, 1);
        assert_eq!(timer.armed, [(2_000_000, 4_000_000)]);
    }

    #[test]
    fn lapic_timer_vector_validation_rejects_reserved_exception_vectors() {
        for vec in 0u8..32 {
            assert_eq!(
                validate_lapic_timer_vector(vec),
                Err(SchedulerError::InvalidTimerVector(vec))
            );
        }
        assert_eq!(validate_lapic_timer_vector(32), Ok(()));
        assert_eq!(
            validate_lapic_timer_vector(crate::lapic::LAPIC_TIMER_VECTOR),
            Ok(())
        );
        assert_eq!(validate_lapic_timer_vector(255), Ok(()));
    }
}
