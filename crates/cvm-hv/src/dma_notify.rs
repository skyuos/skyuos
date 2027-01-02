//! `HvCall::DmaNotify` static worker routing, per-worker doorbell pending
//! bitmaps, `SeqCst`-fenced `poll_active` checks, and conditional LAPIC IPI
//! delivery (`HV16-dma-notify`, design §3.2, §7.1).
//!
//! # Protocol (§7.1, pipeline 2)
//!
//! Each Partition 0 worker core owns its own [`hv_abi::VcpuSharedState`] (with
//! independent `pending_events` and `poll_active`) and its own cache-line-aligned
//! [`WorkerDoorbellSlot`]. When an agent invokes `HvCall::DmaNotify`:
//!
//! 1. Validate caller separation (§3.2): Partition 0 (`partition_id == 0`) is
//!    rejected with [`HvStatus::Eperm`].
//! 2. Resolve the agent's unique serving Partition 0 worker and pinned physical
//!    core exclusively from [`StaticPartitionMap`]. Unknown, non-agent, or
//!    misconfigured IDs are rejected with [`HvStatus::Einval`].
//! 3. Validate `dev_queue_mask` (nonzero and within
//!    [`DMA_NOTIFY_VALID_QUEUE_MASK`]).
//! 4. Atomically OR the caller's agent bit (`1u64 << (partition_id - 1)`) and
//!    `dev_queue_mask` into the serving worker's [`WorkerDoorbellSlot`] with
//!    `Release` ordering so they are visible before the doorbell event bit.
//! 5. Call [`SharedStateOps::raise_events_and_check_poll_active`] with
//!    [`P0_EV_AGENT_DOORBELL`], which executes:
//!    `pending_events.fetch_or(mask, AcqRel)` -> `fence(SeqCst)` ->
//!    `poll_active.load(Acquire)`.
//! 6. Deliver a fixed-mode doorbell IPI to the serving worker's pinned physical
//!    core **if and only if** `poll_active == 0`.
//!
//! Paired with the Partition 0 worker's poll-to-sleep transition
//! (`store_poll_active(false)` -> `fence(SeqCst)` -> re-check rings / pending
//! events), this guarantees no lost doorbell wakeups across cores.
//!
//! This module is `#![no_std]`, zero-heap, and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use core::fmt;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use hv_abi::{HvCall, HvCallNumber, HvStatus, P0_EV_AGENT_DOORBELL};

use crate::events_timer::SharedStateOps;
use crate::lapic::{
    encode_icr_high, wait_icr_idle_with, IcrAccess, LapicError, ICR_DELIVERY_FIXED,
    ICR_DEST_NO_SHORTHAND, ICR_LEVEL_ASSERT, ICR_TRIGGER_EDGE, LAPIC_REG_ICR_HIGH,
    LAPIC_REG_ICR_LOW, LAPIC_TIMER_VECTOR, SVR_SPURIOUS_VECTOR, XAPIC_BROADCAST_ID,
};
use crate::partition_map::{StaticPartitionMap, MAX_AGENTS, MAX_P0_WORKERS};
use crate::smp::{PerCoreState, UNREPORTED_APIC_ID};
use crate::syscall::{HypercallRegs, HypercallResult};

/// Maximum number of doorbell queue bits supported per `DmaNotify` mask (`0..=4`).
///
/// Covers queue-0 notifications (`1 << 0`), `EV_VIRTIO_BLK` (`1 << 1`),
/// `EV_VIRTIO_NET` (`1 << 2`), `EV_SNAP_DOORBELL` (`1 << 3`), and the console
/// notification bit (`1 << 4`).
pub const MAX_DOORBELL_RINGS: u32 = 5;

/// Valid bitmask for `HvCall::DmaNotify { dev_queue_mask }` (`0x1F`).
pub const DMA_NOTIFY_VALID_QUEUE_MASK: u32 = (1u32 << MAX_DOORBELL_RINGS) - 1;

/// Default interrupt vector assigned to cross-core Partition 0 doorbell IPIs (`0x41`).
pub const DOORBELL_IPI_VECTOR: u8 = 0x41;

/// Default maximum spin count waiting for xAPIC `ICR_LOW[12]` (delivery status) to clear.
pub const DEFAULT_IPI_IDLE_SPINS: u64 = 100_000;

/// First non-reserved x86-64 external interrupt vector (`0..32` are CPU exceptions).
const FIRST_EXTERNAL_VECTOR: u8 = 32;

const _: () = {
    assert!(MAX_AGENTS <= 64);
    assert!(MAX_DOORBELL_RINGS >= 1 && MAX_DOORBELL_RINGS <= 32);
    assert!(DOORBELL_IPI_VECTOR >= FIRST_EXTERNAL_VECTOR);
    assert!(DOORBELL_IPI_VECTOR != LAPIC_TIMER_VECTOR);
    assert!(DOORBELL_IPI_VECTOR != SVR_SPURIOUS_VECTOR);
};

/// Errors returned by `HV16` `DmaNotify` routing, validation, and IPI delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaNotifyError {
    /// Partition 0 attempted to invoke the agent-only `DmaNotify` hypercall (§3.2).
    Partition0NotAllowed,
    /// `partition_id` is outside `1..=MAX_AGENTS`.
    InvalidPartitionId {
        /// Offending caller partition ID.
        partition_id: u16,
    },
    /// `partition_id` is not present as an agent in [`StaticPartitionMap`].
    UnknownAgent {
        /// Offending caller partition ID.
        partition_id: u16,
    },
    /// Agent's `p0_worker_id` does not map to a configured Partition 0 worker.
    UnmappedWorker {
        /// Caller agent partition ID.
        partition_id: u16,
        /// Unmapped worker index.
        worker_id: u16,
    },
    /// Caller's `worker_shared` slice does not contain an entry for `worker_id`.
    MissingWorkerSharedState {
        /// Serving worker index missing from the slice.
        worker_id: u16,
    },
    /// `ring_index` is `>= MAX_DOORBELL_RINGS`.
    InvalidRingIndex {
        /// Out-of-range zero-based ring index.
        ring_index: u32,
    },
    /// `dev_queue_mask` is zero or sets bits outside `valid_mask`.
    InvalidQueueMask {
        /// Caller-supplied queue bitmask.
        mask: u32,
        /// Allowed bitmask.
        valid_mask: u32,
    },
    /// `worker_id` is `>= MAX_P0_WORKERS`.
    InvalidWorkerId {
        /// Out-of-range worker index.
        worker_id: u16,
    },
    /// Target physical core ID is out of bounds for the map or `PerCoreState` slice.
    InvalidTargetCore {
        /// Offending physical core ID.
        core_id: u16,
    },
    /// Target physical core is not in [`crate::smp::CoreState::Online`].
    TargetCoreOffline {
        /// Offline target physical core ID.
        core_id: u16,
    },
    /// Hardware-reported APIC ID disagrees with `PerCoreState::apic_id`.
    ApicIdMismatch {
        /// Target physical core ID.
        core_id: u16,
        /// Expected APIC ID stored in `PerCoreState`.
        expected: u32,
        /// Reported hardware APIC ID.
        actual: u32,
    },
    /// Doorbell IPI vector collides with reserved exceptions, timer, or spurious vector.
    InvalidIpiVector {
        /// Offending interrupt vector.
        vector: u8,
    },
    /// Underlying Local APIC error during ICR encoding or delivery.
    Lapic(LapicError),
}

impl fmt::Display for DmaNotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Partition0NotAllowed => {
                write!(f, "Partition 0 may not invoke agent-only DmaNotify")
            }
            Self::InvalidPartitionId { partition_id } => {
                write!(f, "invalid agent partition ID {partition_id}")
            }
            Self::UnknownAgent { partition_id } => {
                write!(f, "partition {partition_id} is not a mapped agent")
            }
            Self::UnmappedWorker {
                partition_id,
                worker_id,
            } => {
                write!(
                    f,
                    "agent {partition_id} maps to unconfigured P0 worker {worker_id}"
                )
            }
            Self::MissingWorkerSharedState { worker_id } => {
                write!(f, "missing VcpuSharedState for P0 worker {worker_id}")
            }
            Self::InvalidRingIndex { ring_index } => {
                write!(
                    f,
                    "doorbell ring index {ring_index} exceeds limit {MAX_DOORBELL_RINGS}"
                )
            }
            Self::InvalidQueueMask { mask, valid_mask } => {
                write!(
                    f,
                    "invalid DmaNotify queue mask {mask:#x} (valid bits {valid_mask:#x})"
                )
            }
            Self::InvalidWorkerId { worker_id } => {
                write!(f, "invalid P0 worker ID {worker_id}")
            }
            Self::InvalidTargetCore { core_id } => {
                write!(f, "invalid target physical core ID {core_id}")
            }
            Self::TargetCoreOffline { core_id } => {
                write!(f, "target physical core {core_id} is not online")
            }
            Self::ApicIdMismatch {
                core_id,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "core {core_id} APIC ID mismatch (expected {expected}, reported {actual})"
                )
            }
            Self::InvalidIpiVector { vector } => {
                write!(f, "invalid doorbell IPI vector {vector:#x}")
            }
            Self::Lapic(err) => write!(f, "LAPIC error: {err:?}"),
        }
    }
}

impl core::error::Error for DmaNotifyError {}

impl From<LapicError> for DmaNotifyError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

impl From<DmaNotifyError> for HvStatus {
    fn from(err: DmaNotifyError) -> Self {
        match err {
            DmaNotifyError::Partition0NotAllowed => Self::Eperm,
            DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout) => Self::Eio,
            DmaNotifyError::InvalidPartitionId { .. }
            | DmaNotifyError::UnknownAgent { .. }
            | DmaNotifyError::UnmappedWorker { .. }
            | DmaNotifyError::MissingWorkerSharedState { .. }
            | DmaNotifyError::InvalidRingIndex { .. }
            | DmaNotifyError::InvalidQueueMask { .. }
            | DmaNotifyError::InvalidWorkerId { .. }
            | DmaNotifyError::InvalidTargetCore { .. }
            | DmaNotifyError::TargetCoreOffline { .. }
            | DmaNotifyError::ApicIdMismatch { .. }
            | DmaNotifyError::InvalidIpiVector { .. }
            | DmaNotifyError::Lapic(_) => Self::Einval,
        }
    }
}

/// Resolved static destination for an agent's `DmaNotify` doorbell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaNotifyRoute {
    /// Serving Partition 0 worker index (`0..map.p0_worker_count`).
    pub worker_id: u16,
    /// Pinned physical CPU core ID backing `worker_id`.
    pub target_core_id: u16,
}

/// Result of handling a single `HvCall::DmaNotify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaNotifyOutcome {
    /// Serving Partition 0 worker index that received the pending bit.
    pub worker_id: u16,
    /// Pinned physical CPU core ID backing `worker_id`.
    pub target_core_id: u16,
    /// Validated `dev_queue_mask` recorded in the worker's doorbell slot.
    pub dev_queue_mask: u32,
    /// `true` iff `poll_active` read `0` after the `SeqCst` fence and an IPI was sent.
    pub ipi_sent: bool,
}

/// Validates a zero-based doorbell ring index (`< MAX_DOORBELL_RINGS`) and
/// returns its single-bit queue mask (`1 << ring_index`).
pub const fn ring_index_to_mask(ring_index: u32) -> Result<u32, DmaNotifyError> {
    if ring_index >= MAX_DOORBELL_RINGS {
        return Err(DmaNotifyError::InvalidRingIndex { ring_index });
    }
    Ok(1u32 << ring_index)
}

/// Validates that `mask` is nonzero and contains only bits within `valid_mask`.
pub const fn validate_queue_mask(mask: u32, valid_mask: u32) -> Result<(), DmaNotifyError> {
    if mask == 0 || (mask & !valid_mask) != 0 {
        return Err(DmaNotifyError::InvalidQueueMask { mask, valid_mask });
    }
    Ok(())
}

/// Returns the agent bitmask (`1u64 << (partition_id - 1)`) for `partition_id`
/// in `1..=MAX_AGENTS`.
pub const fn agent_bit_for_partition(partition_id: u16) -> Result<u64, DmaNotifyError> {
    if partition_id == 0 {
        return Err(DmaNotifyError::Partition0NotAllowed);
    }
    if (partition_id as usize) > MAX_AGENTS {
        return Err(DmaNotifyError::InvalidPartitionId { partition_id });
    }
    Ok(1u64 << (partition_id - 1))
}

/// Validates an interrupt vector for cross-core doorbell IPIs.
///
/// Rejects reserved x86 architectural exception vectors (`0..32`),
/// [`LAPIC_TIMER_VECTOR`], and [`SVR_SPURIOUS_VECTOR`].
pub const fn validate_doorbell_ipi_vector(vector: u8) -> Result<(), DmaNotifyError> {
    if vector < FIRST_EXTERNAL_VECTOR
        || vector == LAPIC_TIMER_VECTOR
        || vector == SVR_SPURIOUS_VECTOR
    {
        return Err(DmaNotifyError::InvalidIpiVector { vector });
    }
    Ok(())
}

/// Resolves and validates the static Partition 0 worker route for caller
/// `partition_id` using `map` (§3.2, §7.1).
///
/// - Rejects Partition 0 (`partition_id == 0`) with
///   [`DmaNotifyError::Partition0NotAllowed`] (`HvStatus::Eperm`).
/// - Rejects IDs outside `1..=MAX_AGENTS`, unmapped agents, or out-of-range
///   worker/core entries with `DmaNotifyError` mapping to `HvStatus::Einval`.
pub fn resolve_dma_notify_route(
    map: &StaticPartitionMap,
    partition_id: u16,
) -> Result<DmaNotifyRoute, DmaNotifyError> {
    let _ = agent_bit_for_partition(partition_id)?;
    let worker_id = map
        .worker_for_agent(partition_id)
        .ok_or(DmaNotifyError::UnknownAgent { partition_id })?;
    let target_core_id = map
        .worker_core(worker_id)
        .ok_or(DmaNotifyError::UnmappedWorker {
            partition_id,
            worker_id,
        })?;
    if target_core_id >= map.total_cores {
        return Err(DmaNotifyError::InvalidTargetCore {
            core_id: target_core_id,
        });
    }
    Ok(DmaNotifyRoute {
        worker_id,
        target_core_id,
    })
}

/// Consistent snapshot drained atomically per agent from a [`WorkerDoorbellSlot`].
///
/// Invariants guaranteed on every return of [`WorkerDoorbellSlot::drain_pending`]:
/// - For every `i` in `0..MAX_AGENTS`, `((agents >> i) & 1) != 0` **iff**
///   `per_agent_queues[i] != 0`.
/// - `queues` equals the bitwise OR of all entries in `per_agent_queues`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainedDoorbells {
    /// Bitmask of agents (`bit = partition_id - 1`) with nonzero queue masks in this drain.
    pub agents: u64,
    /// Bitwise OR of all drained per-agent `dev_queue_mask` values.
    pub queues: u32,
    /// Exact drained `dev_queue_mask` indexed by `partition_id - 1`.
    pub per_agent_queues: [u32; MAX_AGENTS],
}

impl DrainedDoorbells {
    /// Returns `true` iff no agent notifications were drained.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.agents == 0
    }

    /// Returns the drained `dev_queue_mask` for `partition_id` (`0` if absent or invalid).
    #[must_use]
    pub const fn queue_mask_for(&self, partition_id: u16) -> u32 {
        if partition_id == 0 || (partition_id as usize) > MAX_AGENTS {
            return 0;
        }
        self.per_agent_queues[(partition_id - 1) as usize]
    }
}

/// Cache-line-aligned per-worker doorbell pending bitmap and IPI telemetry.
///
/// Each Partition 0 worker core owns one slot in [`WorkerDoorbellTable`],
/// preventing false sharing across dedicated worker cores (§7.1).
///
/// Queue masks are stored **per agent** so [`Self::drain_pending`] always
/// returns a consistent `(agents, queues, per_agent_queues)` snapshot and a
/// concurrent notifier can never split an agent bit from its queue mask across
/// drain passes.
#[repr(C, align(64))]
pub struct WorkerDoorbellSlot {
    /// Bitmask of agents (`bit = partition_id - 1` for IDs `1..=64`) with a
    /// pending doorbell targeting this worker (published after `agent_queues[i]`).
    pending_agents: AtomicU64,
    /// Count of doorbell IPIs delivered to this worker (`poll_active == 0`).
    ipi_sent_count: AtomicU64,
    /// Count of doorbell IPIs elided for this worker (`poll_active != 0`).
    ipi_elided_count: AtomicU64,
    _pad: [u64; 5],
    /// Per-agent coalesced `dev_queue_mask` words indexed by `partition_id - 1`.
    agent_queues: [AtomicU32; MAX_AGENTS],
}

const _: () = {
    assert!(core::mem::align_of::<WorkerDoorbellSlot>() == 64);
    assert!(core::mem::size_of::<WorkerDoorbellSlot>() == 64 + MAX_AGENTS * 4);
    assert!(core::mem::size_of::<WorkerDoorbellSlot>().is_multiple_of(64));
};

impl Default for WorkerDoorbellSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerDoorbellSlot {
    /// Returns a zero-initialized [`WorkerDoorbellSlot`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_agents: AtomicU64::new(0),
            ipi_sent_count: AtomicU64::new(0),
            ipi_elided_count: AtomicU64::new(0),
            _pad: [0; 5],
            agent_queues: [const { AtomicU32::new(0) }; MAX_AGENTS],
        }
    }

    /// Atomically records `dev_queue_mask` for `agent_idx` (`0..MAX_AGENTS`)
    /// before publishing `pending_agents` bit `1u64 << agent_idx` (`Release`).
    fn record_pending(&self, agent_idx: usize, dev_queue_mask: u32) {
        self.agent_queues[agent_idx].fetch_or(dev_queue_mask, Ordering::Release);
        self.pending_agents
            .fetch_or(1u64 << agent_idx, Ordering::Release);
    }

    /// Atomically drains pending per-agent doorbells as a consistent snapshot
    /// (`AcqRel`).
    ///
    /// Because notifiers always OR a nonzero `dev_queue_mask` into
    /// `agent_queues[i]` **before** setting bit `i` in `pending_agents`, and
    /// this drain emits bit `i` in [`DrainedDoorbells::agents`] and its bits in
    /// [`DrainedDoorbells::queues`] **iff** `agent_queues[i].swap(0)` returns a
    /// nonzero mask, a concurrent notifier can never split an agent bit from
    /// its queue mask across drain passes.
    #[must_use]
    pub fn drain_pending(&self) -> DrainedDoorbells {
        let candidates = self.pending_agents.swap(0, Ordering::AcqRel);
        let mut agents = 0u64;
        let mut queues = 0u32;
        let mut per_agent_queues = [0u32; MAX_AGENTS];

        let mut bits = candidates;
        while bits != 0 {
            let idx = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let mask = self.agent_queues[idx].swap(0, Ordering::AcqRel);
            if mask != 0 {
                agents |= 1u64 << idx;
                queues |= mask;
                per_agent_queues[idx] = mask;
            }
        }

        DrainedDoorbells {
            agents,
            queues,
            per_agent_queues,
        }
    }

    /// Reads pending agent bits without clearing them (`Acquire`).
    #[must_use]
    pub fn pending_agents(&self) -> u64 {
        self.pending_agents.load(Ordering::Acquire)
    }

    /// Reads the coalesced pending queue mask across all agents without
    /// clearing it (`Acquire`).
    #[must_use]
    pub fn pending_queues(&self) -> u32 {
        let mut mask = 0u32;
        for q in &self.agent_queues {
            mask |= q.load(Ordering::Acquire);
        }
        mask
    }

    /// Reads the pending queue mask for `partition_id` without clearing it (`Acquire`).
    #[must_use]
    pub fn pending_queues_for(&self, partition_id: u16) -> u32 {
        if partition_id == 0 || usize::from(partition_id) > MAX_AGENTS {
            return 0;
        }
        self.agent_queues[usize::from(partition_id - 1)].load(Ordering::Acquire)
    }

    /// Returns `true` iff `partition_id` has a pending doorbell bit set on this worker.
    #[must_use]
    pub fn has_agent_pending(&self, partition_id: u16) -> bool {
        let Ok(bit) = agent_bit_for_partition(partition_id) else {
            return false;
        };
        (self.pending_agents() & bit) != 0
    }

    /// Returns the count of doorbell IPIs delivered to this worker.
    #[must_use]
    pub fn ipi_sent_count(&self) -> u64 {
        self.ipi_sent_count.load(Ordering::Relaxed)
    }

    /// Returns the count of doorbell IPIs elided for this worker.
    #[must_use]
    pub fn ipi_elided_count(&self) -> u64 {
        self.ipi_elided_count.load(Ordering::Relaxed)
    }

    /// Clears pending doorbell bits exclusively for agent `partition_id`,
    /// returning the cleared queue mask (`0` if none were pending or ID is invalid).
    ///
    /// Uses a `SeqCst` re-check on `pending_agents` matching `SnapAckQueue` so a
    /// concurrent producer never loses a newly posted doorbell bit.
    pub fn clear_agent(&self, partition_id: u16) -> u32 {
        let Ok(bit) = agent_bit_for_partition(partition_id) else {
            return 0;
        };
        let idx = usize::from(partition_id - 1);
        let cleared = self.agent_queues[idx].swap(0, Ordering::AcqRel);
        self.pending_agents.fetch_and(!bit, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if self.agent_queues[idx].load(Ordering::Acquire) != 0 {
            self.pending_agents.fetch_or(bit, Ordering::Release);
        }
        cleared
    }

    /// Clears all pending bits and telemetry counters (for quiesced resets/tests).
    pub fn reset(&self) {
        self.pending_agents.store(0, Ordering::Release);
        for q in &self.agent_queues {
            q.store(0, Ordering::Release);
        }
        self.ipi_sent_count.store(0, Ordering::Relaxed);
        self.ipi_elided_count.store(0, Ordering::Relaxed);
    }
}

/// Share-nothing per-worker doorbell table covering all `MAX_P0_WORKERS` slots.
pub struct WorkerDoorbellTable {
    slots: [WorkerDoorbellSlot; MAX_P0_WORKERS],
}

impl Default for WorkerDoorbellTable {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerDoorbellTable {
    /// Returns a zero-initialized [`WorkerDoorbellTable`] suitable for static `.bss`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { WorkerDoorbellSlot::new() }; MAX_P0_WORKERS],
        }
    }

    /// Returns the slot for `worker_id`, or `None` if `worker_id >= MAX_P0_WORKERS`.
    #[must_use]
    pub fn slot(&self, worker_id: u16) -> Option<&WorkerDoorbellSlot> {
        self.slots.get(usize::from(worker_id))
    }

    /// Returns the slot for `worker_id`, or [`DmaNotifyError::InvalidWorkerId`].
    pub fn slot_checked(&self, worker_id: u16) -> Result<&WorkerDoorbellSlot, DmaNotifyError> {
        self.slot(worker_id)
            .ok_or(DmaNotifyError::InvalidWorkerId { worker_id })
    }

    /// Clears pending doorbell bits exclusively for agent `partition_id` across
    /// all Partition 0 worker slots, returning the OR of all cleared queue masks.
    pub fn clear_agent_all(&self, partition_id: u16) -> u32 {
        let mut cleared = 0u32;
        for slot in &self.slots {
            cleared |= slot.clear_agent(partition_id);
        }
        cleared
    }

    /// Returns the sum of delivered IPIs across all workers.
    #[must_use]
    pub fn total_ipi_sent(&self) -> u64 {
        self.slots
            .iter()
            .map(WorkerDoorbellSlot::ipi_sent_count)
            .sum()
    }

    /// Returns the sum of elided IPIs across all workers.
    #[must_use]
    pub fn total_ipi_elided(&self) -> u64 {
        self.slots
            .iter()
            .map(WorkerDoorbellSlot::ipi_elided_count)
            .sum()
    }
}

/// Backend hook sending a point-to-point doorbell IPI to a Partition 0 worker's
/// pinned physical core.
pub trait DoorbellIpiSender {
    /// Sends a fixed-delivery doorbell IPI to `target_core_id`.
    fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError>;
}

/// Encodes an xAPIC `(icr_low, icr_high)` pair for an edge-triggered,
/// fixed-delivery point-to-point IPI targeting `dest_apic_id` and `vector`.
///
/// Rejects broadcast ID `0xFF` and reserved/timer/spurious vectors.
pub const fn encode_fixed_ipi_icr(
    dest_apic_id: u8,
    vector: u8,
) -> Result<(u32, u32), DmaNotifyError> {
    if let Err(err) = validate_doorbell_ipi_vector(vector) {
        return Err(err);
    }
    let high = match encode_icr_high(dest_apic_id) {
        Ok(h) => h,
        Err(err) => return Err(DmaNotifyError::Lapic(err)),
    };
    let low = ICR_DEST_NO_SHORTHAND
        | ICR_TRIGGER_EDGE
        | ICR_LEVEL_ASSERT
        | ICR_DELIVERY_FIXED
        | (vector as u32);
    Ok((low, high))
}

/// Issues a fixed-delivery point-to-point IPI over any [`IcrAccess`] handle
/// (bare-metal `crate::lapic::Lapic` or a host mock register bank).
pub fn send_fixed_ipi_with<A: IcrAccess + ?Sized>(
    access: &A,
    dest_apic_id: u8,
    vector: u8,
    max_spins: u64,
) -> Result<(), DmaNotifyError> {
    let (icr_low, icr_high) = encode_fixed_ipi_icr(dest_apic_id, vector)?;
    if !wait_icr_idle_with(access, max_spins) {
        return Err(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout));
    }
    access.write_reg(LAPIC_REG_ICR_HIGH, icr_high);
    access.write_reg(LAPIC_REG_ICR_LOW, icr_low);
    Ok(())
}

/// [`DoorbellIpiSender`] backed by a Local APIC [`IcrAccess`] handle and the
/// online [`PerCoreState`] table from `HV05` (`smp.rs`).
pub struct LapicDoorbellIpiSender<'a, A: IcrAccess + ?Sized> {
    icr: &'a A,
    per_core: &'a [PerCoreState],
    vector: u8,
    max_spins: u64,
}

impl<'a, A: IcrAccess + ?Sized> LapicDoorbellIpiSender<'a, A> {
    /// Constructs a [`LapicDoorbellIpiSender`] validating `vector` and using
    /// [`DEFAULT_IPI_IDLE_SPINS`].
    pub fn new(
        icr: &'a A,
        per_core: &'a [PerCoreState],
        vector: u8,
    ) -> Result<Self, DmaNotifyError> {
        validate_doorbell_ipi_vector(vector)?;
        Ok(Self {
            icr,
            per_core,
            vector,
            max_spins: DEFAULT_IPI_IDLE_SPINS,
        })
    }

    /// Overrides the ICR delivery-status spin timeout.
    #[must_use]
    pub const fn with_max_spins(mut self, max_spins: u64) -> Self {
        self.max_spins = max_spins;
        self
    }

    /// Returns the configured interrupt vector.
    #[must_use]
    pub const fn vector(&self) -> u8 {
        self.vector
    }
}

impl<A: IcrAccess + ?Sized> DoorbellIpiSender for LapicDoorbellIpiSender<'_, A> {
    fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
        let core = self.per_core.get(usize::from(target_core_id)).ok_or(
            DmaNotifyError::InvalidTargetCore {
                core_id: target_core_id,
            },
        )?;
        if !core.is_online() {
            return Err(DmaNotifyError::TargetCoreOffline {
                core_id: target_core_id,
            });
        }
        let reported = core.reported_apic_id();
        if reported != UNREPORTED_APIC_ID && reported != core.apic_id {
            return Err(DmaNotifyError::ApicIdMismatch {
                core_id: target_core_id,
                expected: core.apic_id,
                actual: reported,
            });
        }
        let dest_apic_id = u8::try_from(core.apic_id).map_err(|_| {
            DmaNotifyError::Lapic(LapicError::InvalidDestApicId(XAPIC_BROADCAST_ID))
        })?;
        send_fixed_ipi_with(self.icr, dest_apic_id, self.vector, self.max_spins)
    }
}

/// Executes the §7.1 doorbell protocol for an already-validated route:
///
/// 1. Atomically ORs `agent_bit` and `dev_queue_mask` into `slot` (`Release`).
/// 2. Atomically ORs [`P0_EV_AGENT_DOORBELL`] into `worker_shared.pending_events`,
///    issues a full `SeqCst` fence, and loads `worker_shared.poll_active` (`Acquire`).
/// 3. Sends an IPI to `route.target_core_id` **only** when `poll_active == 0`.
fn notify_worker_doorbell<S, I>(
    slot: &WorkerDoorbellSlot,
    worker_shared: &S,
    route: DmaNotifyRoute,
    agent_idx: usize,
    dev_queue_mask: u32,
    ipi_sender: &mut I,
) -> Result<DmaNotifyOutcome, DmaNotifyError>
where
    S: SharedStateOps + ?Sized,
    I: DoorbellIpiSender + ?Sized,
{
    slot.record_pending(agent_idx, dev_queue_mask);

    // Ordering contract (§7.1):
    //   pending_events.fetch_or(P0_EV_AGENT_DOORBELL, AcqRel)
    //   fence(SeqCst)
    //   poll_active.load(Acquire) != 0
    let poll_active = worker_shared.raise_events_and_check_poll_active(P0_EV_AGENT_DOORBELL);
    let ipi_sent = if poll_active {
        slot.ipi_elided_count.fetch_add(1, Ordering::Relaxed);
        false
    } else {
        ipi_sender.send_doorbell_ipi(route.target_core_id)?;
        slot.ipi_sent_count.fetch_add(1, Ordering::Relaxed);
        true
    };

    Ok(DmaNotifyOutcome {
        worker_id: route.worker_id,
        target_core_id: route.target_core_id,
        dev_queue_mask,
        ipi_sent,
    })
}

/// Handles `HvCall::DmaNotify { dev_queue_mask }` using
/// [`DMA_NOTIFY_VALID_QUEUE_MASK`], routing strictly by the caller's static
/// `p0_worker_id` in [`StaticPartitionMap`].
pub fn handle_dma_notify<S, I>(
    map: &StaticPartitionMap,
    doorbells: &WorkerDoorbellTable,
    worker_shared: &[&S],
    partition_id: u16,
    dev_queue_mask: u32,
    ipi_sender: &mut I,
) -> Result<DmaNotifyOutcome, DmaNotifyError>
where
    S: SharedStateOps + ?Sized,
    I: DoorbellIpiSender + ?Sized,
{
    handle_dma_notify_with_valid_mask(
        map,
        doorbells,
        worker_shared,
        partition_id,
        dev_queue_mask,
        DMA_NOTIFY_VALID_QUEUE_MASK,
        ipi_sender,
    )
}

/// Handles `HvCall::DmaNotify { dev_queue_mask }` with an explicit `valid_mask`
/// bound for queue validation.
pub fn handle_dma_notify_with_valid_mask<S, I>(
    map: &StaticPartitionMap,
    doorbells: &WorkerDoorbellTable,
    worker_shared: &[&S],
    partition_id: u16,
    dev_queue_mask: u32,
    valid_mask: u32,
    ipi_sender: &mut I,
) -> Result<DmaNotifyOutcome, DmaNotifyError>
where
    S: SharedStateOps + ?Sized,
    I: DoorbellIpiSender + ?Sized,
{
    let route = resolve_dma_notify_route(map, partition_id)?;
    let _ = agent_bit_for_partition(partition_id)?;
    let agent_idx = usize::from(partition_id - 1);
    validate_queue_mask(dev_queue_mask, valid_mask)?;

    let slot = doorbells.slot_checked(route.worker_id)?;
    let shared = worker_shared
        .get(usize::from(route.worker_id))
        .copied()
        .ok_or(DmaNotifyError::MissingWorkerSharedState {
            worker_id: route.worker_id,
        })?;

    notify_worker_doorbell(slot, shared, route, agent_idx, dev_queue_mask, ipi_sender)
}

/// Hypercall dispatch helper handling [`HvCallNumber::DmaNotify`] (`4`) for
/// `HV17` and `HV30`.
///
/// - Rejects Partition 0 (`partition_id == 0`) uniformly with
///   [`HvStatus::Eperm`] before decoding argument registers (§3.2).
/// - Returns `None` for any call number other than `DmaNotify` so a composite
///   hypercall dispatcher can continue routing remaining calls.
pub fn dispatch_dma_notify_call<S, I>(
    map: &StaticPartitionMap,
    doorbells: &WorkerDoorbellTable,
    worker_shared: &[&S],
    partition_id: u16,
    regs: &HypercallRegs,
    ipi_sender: &mut I,
) -> Option<HypercallResult>
where
    S: SharedStateOps + ?Sized,
    I: DoorbellIpiSender + ?Sized,
{
    match HvCallNumber::try_from(regs.rax) {
        Ok(HvCallNumber::DmaNotify) => {
            if partition_id == 0 {
                return Some(HypercallResult::status(HvStatus::Eperm));
            }
            let Ok(HvCall::DmaNotify { dev_queue_mask }) =
                HvCall::from_raw_regs(regs.as_raw_args())
            else {
                return Some(HypercallResult::status(HvStatus::Einval));
            };
            let status = match handle_dma_notify(
                map,
                doorbells,
                worker_shared,
                partition_id,
                dev_queue_mask,
                ipi_sender,
            ) {
                Ok(_) => HvStatus::Ok,
                Err(err) => err.into(),
            };
            Some(HypercallResult::status(status))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::{Cell, RefCell};
    use core::sync::atomic::{fence, AtomicBool};
    use std::string::ToString;
    use std::sync::Arc;
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{EV_SNAP_DOORBELL, EV_VIRTIO_BLK, EV_VIRTIO_NET};

    use super::*;
    use crate::events_timer::{AtomicVcpuSharedState, PvClockParams};
    use crate::lapic::ICR_DELIVERY_STATUS;
    use crate::partition_map::{
        HpaRange, PartitionKind, PartitionSlice, PtFramePool, AGENT_FIXED_KERNEL_MEM,
        MAX_PARTITIONS,
    };
    use crate::smp::{ap_signal_online, new_per_core_array};

    fn test_map() -> StaticPartitionMap {
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        p0_worker_cores[1] = 1;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x0500_0000, 16 * 1024 * 1024),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0600_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0A00_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 3,
            vcpu_count: 1,
            p0_worker_id: 1,
            pt_quota_frames: 256,
        });
        partitions[3] = Some(PartitionSlice {
            partition_id: 3,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x0E00_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 4,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });
        partitions[4] = Some(PartitionSlice {
            partition_id: 64,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x1200_0000, 64 * 1024 * 1024),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 5,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 256,
        });

        let map = StaticPartitionMap {
            hv_reserved: HpaRange::new(0x0020_0000, 8 * 1024 * 1024),
            swiotlb: HpaRange::new(0x00A0_0000, 64 * 1024 * 1024),
            pt_pool: PtFramePool::new(HpaRange::new(0x04A0_0000, 6 * 1024 * 1024)),
            p0_worker_cores,
            p0_worker_count: 2,
            total_cores: 6,
            partitions,
            partition_count: 5,
        };
        assert_eq!(map.validate(), Ok(()));
        map
    }

    #[derive(Default)]
    struct MockIpiSender {
        sent: Vec<u16>,
        fail_with: Option<DmaNotifyError>,
    }

    impl DoorbellIpiSender for MockIpiSender {
        fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
            if let Some(err) = self.fail_with {
                return Err(err);
            }
            self.sent.push(target_core_id);
            Ok(())
        }
    }

    type SpyHook<'a> = RefCell<Option<&'a dyn Fn(&AtomicVcpuSharedState)>>;

    struct OrderingSpyState<'a> {
        inner: &'a AtomicVcpuSharedState,
        doorbell_slot: &'a WorkerDoorbellSlot,
        trace: RefCell<Vec<&'static str>>,
        on_before_poll_load: Option<SpyHook<'a>>,
        on_after_poll_load: Option<SpyHook<'a>>,
    }

    impl<'a> OrderingSpyState<'a> {
        fn new(inner: &'a AtomicVcpuSharedState, doorbell_slot: &'a WorkerDoorbellSlot) -> Self {
            Self {
                inner,
                doorbell_slot,
                trace: RefCell::new(Vec::new()),
                on_before_poll_load: None,
                on_after_poll_load: None,
            }
        }
    }

    impl SharedStateOps for OrderingSpyState<'_> {
        fn load_pending_events(&self, ordering: Ordering) -> u32 {
            self.inner.load_pending_events(ordering)
        }

        fn raise_events(&self, mask: u32) {
            self.trace.borrow_mut().push("raise_events");
            self.inner.raise_events(mask);
        }

        fn swap_pending_events(&self, new_val: u32, ordering: Ordering) -> u32 {
            self.inner.swap_pending_events(new_val, ordering)
        }

        fn raise_events_and_check_poll_active(&self, mask: u32) -> bool {
            assert_ne!(
                self.doorbell_slot.pending_agents(),
                0,
                "agent bit must be recorded before P0_EV_AGENT_DOORBELL"
            );
            assert_ne!(
                self.doorbell_slot.pending_queues(),
                0,
                "queue bits must be recorded before P0_EV_AGENT_DOORBELL"
            );
            self.trace.borrow_mut().push("raise_pending_event");
            self.inner.raise_events(mask);
            self.trace.borrow_mut().push("fence_seq_cst");
            fence(Ordering::SeqCst);
            if let Some(hook) = &self.on_before_poll_load {
                if let Some(cb) = hook.borrow_mut().take() {
                    cb(self.inner);
                }
            }
            self.trace.borrow_mut().push("load_poll_active");
            let active = self.inner.load_poll_active();
            if let Some(hook) = &self.on_after_poll_load {
                if let Some(cb) = hook.borrow_mut().take() {
                    cb(self.inner);
                }
            }
            active
        }

        fn load_evt_masked(&self) -> bool {
            self.inner.load_evt_masked()
        }

        fn load_poll_active(&self) -> bool {
            self.inner.load_poll_active()
        }

        fn store_poll_active(&self, active: bool) {
            self.inner.store_poll_active(active);
        }

        fn load_device_event_vcpu(&self) -> u32 {
            self.inner.load_device_event_vcpu()
        }

        fn load_seq(&self, ordering: Ordering) -> u32 {
            self.inner.load_seq(ordering)
        }

        fn write_time_params(&self, params: &PvClockParams) {
            self.inner.write_time_params(params);
        }

        fn read_time_params(&self) -> PvClockParams {
            self.inner.read_time_params()
        }
    }

    #[derive(Default)]
    struct MockIcr {
        writes: RefCell<Vec<(u32, u32)>>,
        always_busy: Cell<bool>,
    }

    impl IcrAccess for MockIcr {
        fn read_reg(&self, offset: u32) -> u32 {
            if offset == LAPIC_REG_ICR_LOW && self.always_busy.get() {
                ICR_DELIVERY_STATUS
            } else {
                0
            }
        }

        fn write_reg(&self, offset: u32, value: u32) {
            self.writes.borrow_mut().push((offset, value));
        }
    }

    #[test]
    fn sleeping_worker_sets_bits_fences_and_sends_ipi() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        // Worker 0 is sleeping; worker 1 is polling (must stay untouched).
        w0.store_poll_active(false);
        w1.store_poll_active(true);

        let spy0 = OrderingSpyState::new(&w0, doorbells.slot(0).expect("slot 0"));
        let spy1 = OrderingSpyState::new(&w1, doorbells.slot(1).expect("slot 1"));
        let mut ipi = MockIpiSender::default();

        let outcome = handle_dma_notify(
            &map,
            &doorbells,
            &[&spy0, &spy1],
            1,
            EV_VIRTIO_BLK,
            &mut ipi,
        )
        .expect("notify succeeds");

        assert_eq!(
            outcome,
            DmaNotifyOutcome {
                worker_id: 0,
                target_core_id: 0,
                dev_queue_mask: EV_VIRTIO_BLK,
                ipi_sent: true,
            }
        );
        assert_eq!(
            *spy0.trace.borrow(),
            vec!["raise_pending_event", "fence_seq_cst", "load_poll_active"]
        );
        assert!(spy1.trace.borrow().is_empty());

        assert_eq!(
            w0.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL
        );
        assert_eq!(w1.load_pending_events(Ordering::Acquire), 0);
        assert_eq!(ipi.sent, vec![0]);

        let slot0 = doorbells.slot(0).expect("slot 0");
        let slot1 = doorbells.slot(1).expect("slot 1");
        assert!(slot0.has_agent_pending(1));
        assert!(!slot0.has_agent_pending(2));
        assert_eq!(slot0.pending_queues(), EV_VIRTIO_BLK);
        assert_eq!(slot0.ipi_sent_count(), 1);
        assert_eq!(slot0.ipi_elided_count(), 0);
        assert_eq!(slot1.pending_agents(), 0);
        assert_eq!(slot1.pending_queues(), 0);
        assert_eq!(doorbells.total_ipi_sent(), 1);
        assert_eq!(doorbells.total_ipi_elided(), 0);
    }

    #[test]
    fn polling_worker_sets_bits_fences_and_suppresses_ipi() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        // Worker 0 is polling; worker 1 is sleeping (must stay untouched).
        w0.store_poll_active(true);
        w1.store_poll_active(false);

        let spy0 = OrderingSpyState::new(&w0, doorbells.slot(0).expect("slot 0"));
        let spy1 = OrderingSpyState::new(&w1, doorbells.slot(1).expect("slot 1"));
        let mut ipi = MockIpiSender::default();

        let outcome = handle_dma_notify(
            &map,
            &doorbells,
            &[&spy0, &spy1],
            1,
            EV_VIRTIO_NET,
            &mut ipi,
        )
        .expect("notify succeeds");

        assert_eq!(
            outcome,
            DmaNotifyOutcome {
                worker_id: 0,
                target_core_id: 0,
                dev_queue_mask: EV_VIRTIO_NET,
                ipi_sent: false,
            }
        );
        assert_eq!(
            *spy0.trace.borrow(),
            vec!["raise_pending_event", "fence_seq_cst", "load_poll_active"]
        );
        assert_eq!(
            w0.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL
        );
        assert_eq!(w1.load_pending_events(Ordering::Acquire), 0);
        assert!(ipi.sent.is_empty());

        let slot0 = doorbells.slot(0).expect("slot 0");
        assert!(slot0.has_agent_pending(1));
        assert_eq!(slot0.pending_queues(), EV_VIRTIO_NET);
        assert_eq!(slot0.ipi_sent_count(), 0);
        assert_eq!(slot0.ipi_elided_count(), 1);
        assert_eq!(doorbells.total_ipi_elided(), 1);

        // Agent 2 routed to sleeping worker 1 still sends an IPI to core 1 only.
        let outcome2 = handle_dma_notify(
            &map,
            &doorbells,
            &[&spy0, &spy1],
            2,
            EV_VIRTIO_BLK,
            &mut ipi,
        )
        .expect("worker 1 notify succeeds");
        assert!(outcome2.ipi_sent);
        assert_eq!(outcome2.worker_id, 1);
        assert_eq!(outcome2.target_core_id, 1);
        assert_eq!(ipi.sent, vec![1]);
        assert_eq!(
            w1.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL
        );
        assert!(doorbells.slot(1).expect("slot 1").has_agent_pending(2));
        assert!(!doorbells.slot(1).expect("slot 1").has_agent_pending(1));
    }

    #[test]
    fn ipi_send_error_does_not_increment_sent_count_but_keeps_pending_bits() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let mut ipi = MockIpiSender {
            sent: Vec::new(),
            fail_with: Some(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout)),
        };

        let err = handle_dma_notify(&map, &doorbells, &[&w0, &w1], 1, EV_VIRTIO_BLK, &mut ipi)
            .expect_err("timeout propagates");
        assert_eq!(err, DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout));
        assert_eq!(HvStatus::from(err), HvStatus::Eio);

        let slot0 = doorbells.slot(0).expect("slot 0");
        assert_eq!(slot0.ipi_sent_count(), 0);
        assert!(slot0.has_agent_pending(1));
        assert_eq!(
            w0.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL
        );
    }

    #[test]
    fn poll_to_sleep_interleaving_never_loses_wakeup_deterministic() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();

        // Case A: worker clears poll_active between agent's raise_events and load_poll_active.
        // Agent MUST observe poll_active == 0 and send an IPI.
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        w0.store_poll_active(true);
        let clear_poll = |s: &AtomicVcpuSharedState| s.store_poll_active(false);
        let spy0 = OrderingSpyState {
            inner: &w0,
            doorbell_slot: doorbells.slot(0).expect("slot 0"),
            trace: RefCell::new(Vec::new()),
            on_before_poll_load: Some(RefCell::new(Some(&clear_poll))),
            on_after_poll_load: None,
        };
        let mut ipi = MockIpiSender::default();
        let out = handle_dma_notify(
            &map,
            &doorbells,
            &[&spy0 as &dyn SharedStateOps, &w1 as &dyn SharedStateOps],
            1,
            EV_VIRTIO_BLK,
            &mut ipi,
        )
        .expect("notify succeeds");
        assert!(out.ipi_sent);
        assert_eq!(ipi.sent, vec![0]);
        assert_eq!(
            w0.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL
        );

        // Case B: worker clears poll_active AFTER agent reads poll_active == 1.
        // Agent elides IPI, but worker's post-fence re-check MUST observe P0_EV_AGENT_DOORBELL.
        doorbells.slot(0).expect("slot 0").reset();
        let w0b = AtomicVcpuSharedState::new();
        w0b.store_poll_active(true);
        let worker_saw_pending = Cell::new(false);
        let worker_sleep_step = |s: &AtomicVcpuSharedState| {
            s.store_poll_active(false);
            fence(Ordering::SeqCst);
            worker_saw_pending
                .set((s.load_pending_events(Ordering::Acquire) & P0_EV_AGENT_DOORBELL) != 0);
        };
        let spy0b = OrderingSpyState {
            inner: &w0b,
            doorbell_slot: doorbells.slot(0).expect("slot 0"),
            trace: RefCell::new(Vec::new()),
            on_before_poll_load: None,
            on_after_poll_load: Some(RefCell::new(Some(&worker_sleep_step))),
        };
        let mut ipi_b = MockIpiSender::default();
        let out_b = handle_dma_notify(
            &map,
            &doorbells,
            &[&spy0b as &dyn SharedStateOps, &w1 as &dyn SharedStateOps],
            1,
            EV_VIRTIO_BLK,
            &mut ipi_b,
        )
        .expect("notify succeeds");
        assert!(!out_b.ipi_sent);
        assert!(ipi_b.sent.is_empty());
        assert!(
            worker_saw_pending.get(),
            "worker must observe pending bit after clearing poll_active + SeqCst fence"
        );
    }

    #[test]
    fn poll_to_sleep_multithreaded_no_lost_wakeup() {
        const ITERS: usize = 5_000;

        let map = Arc::new(test_map());
        let doorbells = Arc::new(WorkerDoorbellTable::new());
        let w0 = Arc::new(AtomicVcpuSharedState::new());
        let w1 = Arc::new(AtomicVcpuSharedState::new());
        let go = Arc::new(AtomicBool::new(false));
        let ipi_flag = Arc::new(AtomicBool::new(false));
        let worker_done = Arc::new(AtomicBool::new(false));

        for _ in 0..ITERS {
            w0.reset_zeroed();
            w0.store_poll_active(true);
            doorbells.slot(0).expect("slot 0").reset();
            go.store(false, Ordering::Release);
            ipi_flag.store(false, Ordering::Release);
            worker_done.store(false, Ordering::Release);

            let map_a = Arc::clone(&map);
            let db_a = Arc::clone(&doorbells);
            let w0_a = Arc::clone(&w0);
            let w1_a = Arc::clone(&w1);
            let go_a = Arc::clone(&go);
            let ipi_a = Arc::clone(&ipi_flag);

            struct FlagIpiSender<'a>(&'a AtomicBool);
            impl DoorbellIpiSender for FlagIpiSender<'_> {
                fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
                    assert_eq!(target_core_id, 0);
                    self.0.store(true, Ordering::Release);
                    Ok(())
                }
            }

            let agent = thread::spawn(move || {
                while !go_a.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                let mut sender = FlagIpiSender(&ipi_a);
                handle_dma_notify(
                    &map_a,
                    &db_a,
                    &[w0_a.as_ref(), w1_a.as_ref()],
                    1,
                    EV_VIRTIO_BLK,
                    &mut sender,
                )
                .expect("agent notify succeeds");
            });

            let w0_w = Arc::clone(&w0);
            let go_w = Arc::clone(&go);
            let done_w = Arc::clone(&worker_done);
            let worker = thread::spawn(move || {
                while !go_w.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                // Mirror IO03 poll-to-sleep steps 2b -> 3 -> 4.
                w0_w.store_poll_active(false);
                fence(Ordering::SeqCst);
                let saw_bit =
                    (w0_w.load_pending_events(Ordering::Acquire) & P0_EV_AGENT_DOORBELL) != 0;
                done_w.store(true, Ordering::Release);
                saw_bit
            });

            go.store(true, Ordering::Release);
            agent.join().expect("agent join");
            let saw_bit = worker.join().expect("worker join");
            let sent_ipi = ipi_flag.load(Ordering::Acquire);
            assert!(
                saw_bit || sent_ipi,
                "lost wakeup: neither worker saw pending bit nor agent sent IPI"
            );
        }
    }

    #[test]
    fn multiple_agents_on_same_worker_share_pending_bits_without_overwrite() {
        let map = Arc::new(test_map());
        let doorbells = Arc::new(WorkerDoorbellTable::new());
        let w0 = Arc::new(AtomicVcpuSharedState::new());
        let w1 = Arc::new(AtomicVcpuSharedState::new());
        w0.store_poll_active(true);

        // Concurrent notifications from agents 1, 3, and 64 (all routed to worker 0).
        let specs = [
            (1u16, 1u32 << 0),
            (3u16, EV_VIRTIO_BLK),
            (64u16, EV_SNAP_DOORBELL),
        ];
        let mut handles = Vec::new();
        for (agent_id, mask) in specs {
            let map_t = Arc::clone(&map);
            let db_t = Arc::clone(&doorbells);
            let w0_t = Arc::clone(&w0);
            let w1_t = Arc::clone(&w1);
            handles.push(thread::spawn(move || {
                let mut ipi = MockIpiSender::default();
                let out = handle_dma_notify(
                    &map_t,
                    &db_t,
                    &[w0_t.as_ref(), w1_t.as_ref()],
                    agent_id,
                    mask,
                    &mut ipi,
                )
                .expect("notify succeeds");
                assert!(!out.ipi_sent);
                assert_eq!(out.worker_id, 0);
                assert!(ipi.sent.is_empty());
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }

        let slot0 = doorbells.slot(0).expect("slot 0");
        assert!(slot0.has_agent_pending(1));
        assert!(slot0.has_agent_pending(3));
        assert!(slot0.has_agent_pending(64));
        assert!(!slot0.has_agent_pending(2));
        assert_eq!(
            slot0.pending_agents(),
            (1u64 << 0) | (1u64 << 2) | (1u64 << 63)
        );
        assert_eq!(
            slot0.pending_queues(),
            (1u32 << 0) | EV_VIRTIO_BLK | EV_SNAP_DOORBELL
        );
        assert_eq!(slot0.ipi_elided_count(), 3);
        assert_eq!(w1.load_pending_events(Ordering::Acquire), 0);

        assert_eq!(slot0.pending_queues_for(1), 1u32 << 0);
        assert_eq!(slot0.pending_queues_for(3), EV_VIRTIO_BLK);
        assert_eq!(slot0.pending_queues_for(64), EV_SNAP_DOORBELL);
        assert_eq!(slot0.pending_queues_for(2), 0);
        assert_eq!(slot0.pending_queues_for(0), 0);
        assert_eq!(slot0.pending_queues_for(65), 0);

        // Single consistent drain clears both agent and per-agent queue masks together.
        let drained = slot0.drain_pending();
        assert!(!drained.is_empty());
        assert_eq!(drained.agents, (1u64 << 0) | (1u64 << 2) | (1u64 << 63));
        assert_eq!(
            drained.queues,
            (1u32 << 0) | EV_VIRTIO_BLK | EV_SNAP_DOORBELL
        );
        assert_eq!(drained.queue_mask_for(1), 1u32 << 0);
        assert_eq!(drained.queue_mask_for(3), EV_VIRTIO_BLK);
        assert_eq!(drained.queue_mask_for(64), EV_SNAP_DOORBELL);
        assert_eq!(drained.queue_mask_for(2), 0);
        assert_eq!(drained.queue_mask_for(0), 0);
        assert_eq!(drained.queue_mask_for(65), 0);
        assert_eq!(slot0.pending_agents(), 0);
        assert_eq!(slot0.pending_queues(), 0);
        assert!(slot0.drain_pending().is_empty());
    }

    #[test]
    fn concurrent_notifier_vs_drainer_never_splits_agent_and_queue_bits() {
        const ITERS_PER_AGENT: usize = 10_000;
        let specs: [(u16, u32); 3] = [(1, 1u32 << 0), (3, EV_VIRTIO_BLK), (64, EV_SNAP_DOORBELL)];

        let map = Arc::new(test_map());
        let doorbells = Arc::new(WorkerDoorbellTable::new());
        let w0 = Arc::new(AtomicVcpuSharedState::new());
        let w1 = Arc::new(AtomicVcpuSharedState::new());
        w0.store_poll_active(true);

        let done = Arc::new(AtomicBool::new(false));
        let mut notifiers = Vec::new();
        for (agent_id, mask) in specs {
            let map_t = Arc::clone(&map);
            let db_t = Arc::clone(&doorbells);
            let w0_t = Arc::clone(&w0);
            let w1_t = Arc::clone(&w1);
            notifiers.push(thread::spawn(move || {
                let mut ipi = MockIpiSender::default();
                for _ in 0..ITERS_PER_AGENT {
                    let out = handle_dma_notify(
                        &map_t,
                        &db_t,
                        &[w0_t.as_ref(), w1_t.as_ref()],
                        agent_id,
                        mask,
                        &mut ipi,
                    )
                    .expect("notify succeeds");
                    assert!(!out.ipi_sent);
                }
            }));
        }

        let db_d = Arc::clone(&doorbells);
        let done_d = Arc::clone(&done);
        let drainer = thread::spawn(move || {
            let slot0 = db_d.slot(0).expect("slot 0");
            let mut seen_masks = [0u32; MAX_AGENTS];
            let mut check_snapshot = |d: DrainedDoorbells| {
                let mut recomputed_agents = 0u64;
                let mut recomputed_queues = 0u32;
                for (idx, &mask) in d.per_agent_queues.iter().enumerate() {
                    let bit = 1u64 << idx;
                    let agent_present = (d.agents & bit) != 0;
                    assert_eq!(
                        agent_present,
                        mask != 0,
                        "split notification for agent {}: agents={:#x}, mask={:#x}",
                        idx + 1,
                        d.agents,
                        mask
                    );
                    if mask != 0 {
                        recomputed_agents |= bit;
                        recomputed_queues |= mask;
                        seen_masks[idx] |= mask;
                    }
                }
                assert_eq!(d.agents, recomputed_agents);
                assert_eq!(d.queues, recomputed_queues);
            };

            while !done_d.load(Ordering::Acquire) {
                check_snapshot(slot0.drain_pending());
            }
            // Final quiesced drain catches any remaining notifications.
            check_snapshot(slot0.drain_pending());
            seen_masks
        });

        for handle in notifiers {
            handle.join().expect("notifier join");
        }
        done.store(true, Ordering::Release);
        let seen_masks = drainer.join().expect("drainer join");

        for (agent_id, expected_mask) in specs {
            assert_eq!(
                seen_masks[usize::from(agent_id - 1)],
                expected_mask,
                "agent {agent_id} observed unexpected queue bits"
            );
        }
        let slot0 = doorbells.slot(0).expect("slot 0");
        assert!(slot0.drain_pending().is_empty());
        assert_eq!(slot0.pending_queues(), 0);
    }

    #[test]
    fn routing_and_mask_rejections_mutate_nothing() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let mut ipi = MockIpiSender::default();

        // Partition 0 rejected with EPERM.
        let p0_err = handle_dma_notify(&map, &doorbells, &[&w0, &w1], 0, EV_VIRTIO_BLK, &mut ipi)
            .expect_err("p0 rejected");
        assert_eq!(p0_err, DmaNotifyError::Partition0NotAllowed);
        assert_eq!(HvStatus::from(p0_err), HvStatus::Eperm);

        // Unknown / out-of-range agent IDs rejected with EINVAL.
        for bad_id in [4u16, 63, 65, u16::MAX] {
            let err = handle_dma_notify(
                &map,
                &doorbells,
                &[&w0, &w1],
                bad_id,
                EV_VIRTIO_BLK,
                &mut ipi,
            )
            .expect_err("unknown agent rejected");
            assert_eq!(HvStatus::from(err), HvStatus::Einval);
        }

        // Invalid queue masks rejected with EINVAL.
        for bad_mask in [0u32, 1 << MAX_DOORBELL_RINGS, 1 << 31, u32::MAX] {
            let err = handle_dma_notify(&map, &doorbells, &[&w0, &w1], 1, bad_mask, &mut ipi)
                .expect_err("bad mask rejected");
            assert_eq!(
                err,
                DmaNotifyError::InvalidQueueMask {
                    mask: bad_mask,
                    valid_mask: DMA_NOTIFY_VALID_QUEUE_MASK,
                }
            );
            assert_eq!(HvStatus::from(err), HvStatus::Einval);
        }

        // Ring index helper bounds.
        for idx in 0..MAX_DOORBELL_RINGS {
            assert_eq!(ring_index_to_mask(idx), Ok(1u32 << idx));
        }
        assert_eq!(
            ring_index_to_mask(MAX_DOORBELL_RINGS),
            Err(DmaNotifyError::InvalidRingIndex {
                ring_index: MAX_DOORBELL_RINGS,
            })
        );
        assert_eq!(
            ring_index_to_mask(u32::MAX),
            Err(DmaNotifyError::InvalidRingIndex {
                ring_index: u32::MAX,
            })
        );

        // Missing worker shared state entry rejected.
        let missing_err = handle_dma_notify(&map, &doorbells, &[&w0], 2, EV_VIRTIO_BLK, &mut ipi)
            .expect_err("missing worker shared state rejected");
        assert_eq!(
            missing_err,
            DmaNotifyError::MissingWorkerSharedState { worker_id: 1 }
        );
        assert_eq!(HvStatus::from(missing_err), HvStatus::Einval);

        // Unmapped worker in unvalidated map rejected.
        let mut bad_map = test_map();
        bad_map.partitions[1]
            .as_mut()
            .expect("agent 1")
            .p0_worker_id = 7;
        assert_eq!(
            resolve_dma_notify_route(&bad_map, 1),
            Err(DmaNotifyError::UnmappedWorker {
                partition_id: 1,
                worker_id: 7,
            })
        );

        // Verify out-of-range worker core rejected.
        bad_map.partitions[1]
            .as_mut()
            .expect("agent 1")
            .p0_worker_id = 0;
        bad_map.p0_worker_cores[0] = bad_map.total_cores;
        assert_eq!(
            resolve_dma_notify_route(&bad_map, 1),
            Err(DmaNotifyError::InvalidTargetCore {
                core_id: bad_map.total_cores,
            })
        );

        // Nothing was mutated and zero IPIs were sent.
        assert_eq!(w0.load_pending_events(Ordering::Acquire), 0);
        assert_eq!(w1.load_pending_events(Ordering::Acquire), 0);
        assert_eq!(doorbells.slot(0).expect("slot 0").pending_agents(), 0);
        assert_eq!(doorbells.slot(1).expect("slot 1").pending_agents(), 0);
        assert!(ipi.sent.is_empty());
        assert!(!p0_err.to_string().is_empty());
        assert!(!missing_err.to_string().is_empty());
    }

    #[test]
    fn dispatch_dma_notify_call_enforces_abi_and_caller_separation() {
        let map = test_map();
        let doorbells = WorkerDoorbellTable::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let mut ipi = MockIpiSender::default();

        // Non-DmaNotify calls return None for downstream dispatchers.
        for rax in [
            HvCallNumber::MmuMap as u64,
            HvCallNumber::SetTimer as u64,
            HvCallNumber::PollOrHalt as u64,
            0x0100,
            0xFFFF,
        ] {
            let regs = HypercallRegs {
                rax,
                ..HypercallRegs::default()
            };
            assert!(
                dispatch_dma_notify_call(&map, &doorbells, &[&w0, &w1], 1, &regs, &mut ipi)
                    .is_none()
            );
        }

        // Partition 0 gets uniform EPERM even with malformed unused registers.
        let p0_bad_regs = HypercallRegs {
            rax: HvCallNumber::DmaNotify as u64,
            rdi: EV_VIRTIO_BLK as u64,
            rsi: 0xDEAD_BEEF,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_dma_notify_call(&map, &doorbells, &[&w0, &w1], 0, &p0_bad_regs, &mut ipi),
            Some(HypercallResult::status(HvStatus::Eperm))
        );

        // Agent with nonzero unused register or upper bits in u32 mask gets EINVAL.
        let bad_rsi = HypercallRegs {
            rax: HvCallNumber::DmaNotify as u64,
            rdi: EV_VIRTIO_BLK as u64,
            rsi: 1,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_dma_notify_call(&map, &doorbells, &[&w0, &w1], 1, &bad_rsi, &mut ipi),
            Some(HypercallResult::status(HvStatus::Einval))
        );
        let bad_upper = HypercallRegs {
            rax: HvCallNumber::DmaNotify as u64,
            rdi: (1u64 << 32) | (EV_VIRTIO_BLK as u64),
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_dma_notify_call(&map, &doorbells, &[&w0, &w1], 1, &bad_upper, &mut ipi),
            Some(HypercallResult::status(HvStatus::Einval))
        );

        // Valid agent call succeeds and delivers IPI to core 0.
        let valid = HypercallRegs {
            rax: HvCallNumber::DmaNotify as u64,
            rdi: (EV_VIRTIO_BLK | EV_VIRTIO_NET | (1 << 4)) as u64,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_dma_notify_call(&map, &doorbells, &[&w0, &w1], 1, &valid, &mut ipi),
            Some(HypercallResult::status(HvStatus::Ok))
        );
        assert_eq!(ipi.sent, vec![0]);
    }

    #[test]
    fn lapic_fixed_ipi_sender_encodes_and_validates() {
        assert_eq!(
            encode_fixed_ipi_icr(3, DOORBELL_IPI_VECTOR),
            Ok((0x0000_4041, 0x0300_0000))
        );
        assert_eq!(
            encode_fixed_ipi_icr(XAPIC_BROADCAST_ID, DOORBELL_IPI_VECTOR),
            Err(DmaNotifyError::Lapic(LapicError::InvalidDestApicId(0xFF)))
        );
        for bad_vec in [0u8, 14, 31, LAPIC_TIMER_VECTOR, SVR_SPURIOUS_VECTOR] {
            assert_eq!(
                encode_fixed_ipi_icr(1, bad_vec),
                Err(DmaNotifyError::InvalidIpiVector { vector: bad_vec })
            );
        }

        let mut cores = new_per_core_array();
        cores[0].configure(10, 0, 0);
        cores[0].mark_starting().expect("start 0");
        ap_signal_online(&cores[0], 10).expect("online 0");
        cores[1].configure(12, 0, 0); // offline
        cores[2].configure(14, 0, 0);
        cores[2].mark_starting().expect("start 2");
        ap_signal_online(&cores[2], 15).expect("mismatch reported");

        let icr = MockIcr::default();
        let mut sender = LapicDoorbellIpiSender::new(&icr, &cores[..3], DOORBELL_IPI_VECTOR)
            .expect("valid sender")
            .with_max_spins(8);

        assert_eq!(sender.vector(), DOORBELL_IPI_VECTOR);
        sender.send_doorbell_ipi(0).expect("core 0 online");
        assert_eq!(
            *icr.writes.borrow(),
            vec![
                (LAPIC_REG_ICR_HIGH, 10u32 << 24),
                (LAPIC_REG_ICR_LOW, 0x0000_4041),
            ]
        );

        assert_eq!(
            sender.send_doorbell_ipi(1),
            Err(DmaNotifyError::TargetCoreOffline { core_id: 1 })
        );
        assert_eq!(
            sender.send_doorbell_ipi(2),
            Err(DmaNotifyError::ApicIdMismatch {
                core_id: 2,
                expected: 14,
                actual: 15,
            })
        );
        assert_eq!(
            sender.send_doorbell_ipi(3),
            Err(DmaNotifyError::InvalidTargetCore { core_id: 3 })
        );

        icr.always_busy.set(true);
        assert_eq!(
            sender.send_doorbell_ipi(0),
            Err(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout))
        );
    }
}
