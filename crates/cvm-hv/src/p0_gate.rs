//! Partition 0 privileged call gate, event injection into running user ASIDs,
//! `SnapCommitAck` delivery, unified hypercall dispatcher, and feature-gated
//! `test-console` serial output (`HV17-p0-interface-events`, design §3.2, §3.3, §8).
//!
//! # Security Invariants
//!
//! 1. **Uniform caller check (§3.2):** Any non-Partition-0 caller
//!    (`caller_partition_id != 0`) attempting any call number `RAX >= P0_CALL_BASE`
//!    (`0x0100`) is rejected uniformly with [`HvStatus::Eperm`] (`rdx = rsi = rdi = 0`)
//!    **before** argument decoding or feature-gated dispatch of `0x0106`, so an
//!    agent cannot probe whether `test-console` is enabled. Conversely, Partition 0
//!    attempting agent-only calls (`0..=4`, `7..=9`) is rejected with [`HvStatus::Eperm`].
//! 2. **Copy-then-validate for DMA / Partition 0 inputs (§3.2):** `SnapCommitAck`
//!    copies the full 128-byte `SnapAck` wire record from the caller's
//!    `SNAP_CTRL_G2P_DATA` slot into a private stack buffer before decoding via
//!    `hv_abi::SnapAck::decode`. `ConsoleWrite` (when `test-console` is enabled)
//!    copies bounded chunks from Partition 0 memory before writing to serial.
//! 3. **Ordered event injection into running user ASIDs:** Paired with
//!    [`ActiveUserTracker::try_enter_user_asid`] (`store(pid, Release)` ->
//!    `fence(SeqCst)` -> check `has_unmasked_pending_events`),
//!    [`handle_inject_agent_event`] publishes into `VcpuSharedState::pending_events`,
//!    emits `fence(SeqCst)`, checks `!evt_masked`, and interrupts the target if
//!    it is running a user ASID (direct local-interrupt flag on the same core, or
//!    fixed-mode IPI on [`EVENT_INJECT_IPI_VECTOR`] across cores).
//! 4. **Default-off `test-console` (§8):** `ConsoleWrite` (`0x0106`),
//!    `ConsoleSink`, and `handle_console_write` exist **only** under
//!    `#[cfg(feature = "test-console")]`. Confidential builds keep it disabled
//!    so zero console-write code is compiled and `0x0106` returns [`HvStatus::Enosys`]
//!    to Partition 0 (`Eperm` to agents).

use core::fmt;
use core::mem::{align_of, size_of};
use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use hv_abi::{
    HvCall, HvCallNumber, HvStatus, P0Call, SnapAck, SnapCommitAckNotice, SnapCtrlError, EV_VCPU,
    MAX_AGENT_VCPUS, P0_CALL_BASE, P0_EV_SNAP_ACK, SNAP_ACK_LEN, SNAP_CTRL_G2P_DATA,
    SNAP_CTRL_G2P_SLOTS, SNAP_CTRL_G2P_SLOT_SIZE,
};

use crate::address_space::AddressSpaceSet;
use crate::context_switch::XsaveArea;
use crate::context_switch::XsaveConfig;
use crate::dma_notify::{
    dispatch_dma_notify_call, resolve_dma_notify_route, send_fixed_ipi_with, DmaNotifyError,
    DoorbellIpiSender, WorkerDoorbellTable, DEFAULT_IPI_IDLE_SPINS, DOORBELL_IPI_VECTOR,
};
use crate::events_timer::{
    dispatch_timer_or_halt_call, has_unmasked_pending_events, inject_guest_event,
    valid_event_mask_for_partition, EventsError, HaltCpuBackend, SharedStateOps,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::lapic::Lapic;
use crate::lapic::{
    IcrAccess, LapicError, LAPIC_TIMER_VECTOR, SVR_SPURIOUS_VECTOR, XAPIC_BROADCAST_ID,
};
use crate::mmu_batch::{mmu_batch_progress, mmu_unmap_progress, DmaOpReader};
use crate::mmu_map::{mmu_map_progress, TlbInvalidator};
use crate::page_table::PageTableMemory;
use crate::partition_map::{
    PartitionKind, StaticPartitionMap, MAX_AGENTS, MAX_CORES, MAX_P0_WORKERS, MAX_PARTITIONS,
};
use crate::run_user::{
    resolve_user_root, run_user_result_to_hypercall, run_user_root, UserRunBackend,
};
use crate::scheduler::{CoreScheduler, QuantumTimerBackend};
use crate::smp::{PerCoreState, UNREPORTED_APIC_ID};
use crate::syscall::{HypercallRegs, HypercallResult};

/// Default interrupt vector assigned to cross-core user-ASID event injection IPIs (`0x42`).
///
/// Distinct from exceptions (`0..32`), [`LAPIC_TIMER_VECTOR`] (`0x40`),
/// [`DOORBELL_IPI_VECTOR`] (`0x41`), and [`SVR_SPURIOUS_VECTOR`] (`0xFF`).
pub const EVENT_INJECT_IPI_VECTOR: u8 = 0x42;

/// Maximum bytes accepted per `P0Call::ConsoleWrite` invocation (`test-console` only).
#[cfg(feature = "test-console")]
pub const MAX_CONSOLE_WRITE_LEN: usize = 4096;

/// Encoded byte length of one [`SnapCommitAckNotice`] (`8` bytes).
pub const SNAP_ACK_NOTICE_LEN: usize = size_of::<SnapCommitAckNotice>();

/// Byte offset inside the 4 KiB `ENTRY_AREA_TRAMPOLINE_VA` page where `HV17`'s
/// external-IRQ/IPI `CR3`-switching stubs (`0x40`, `0x41`, `0x42`) are installed.
///
/// Placed strictly between `HV14`'s `run_user` trampoline (`[0x500..0x640)`) and
/// `HV07`'s exception/IST stubs (`[0x800..0x1000)`).
pub const EVENT_IRQ_STUB_OFFSET: usize = 0x640;

/// Maximum byte size reserved for `HV17`'s external-IRQ/IPI stubs (`[0x640..0x800)`).
pub const EVENT_IRQ_STUB_MAX_LEN: usize = 0x1C0;

/// Fixed stride in bytes between consecutive IRQ entry shims (`0x40`, `0x41`, `0x42`).
pub const EVENT_IRQ_STUB_STRIDE: usize = 16;

/// Virtual address of the `LAPIC_TIMER_VECTOR` (`0x40`) entry stub in `ENTRY_AREA_VA`.
pub const EVENT_IRQ_TIMER_STUB_VA: u64 =
    crate::entry_area::ENTRY_AREA_TRAMPOLINE_VA + (EVENT_IRQ_STUB_OFFSET as u64);
/// Virtual address of the `DOORBELL_IPI_VECTOR` (`0x41`) entry stub in `ENTRY_AREA_VA`.
pub const EVENT_IRQ_DOORBELL_STUB_VA: u64 =
    EVENT_IRQ_TIMER_STUB_VA + (EVENT_IRQ_STUB_STRIDE as u64);
/// Virtual address of the `EVENT_INJECT_IPI_VECTOR` (`0x42`) entry stub in `ENTRY_AREA_VA`.
pub const EVENT_IRQ_INJECT_STUB_VA: u64 =
    EVENT_IRQ_DOORBELL_STUB_VA + (EVENT_IRQ_STUB_STRIDE as u64);
/// Virtual address of the `TLB_SHOOTDOWN_VECTOR` (`0xEE`) entry stub in `ENTRY_AREA_VA`.
pub const EVENT_IRQ_SHOOTDOWN_STUB_VA: u64 =
    EVENT_IRQ_INJECT_STUB_VA + (EVENT_IRQ_STUB_STRIDE as u64);

const FIRST_EXTERNAL_VECTOR: u8 = 32;

const _: () = {
    assert!(SNAP_ACK_NOTICE_LEN == 8);
    assert!(SNAP_CTRL_G2P_SLOTS == 32);
    assert!(MAX_AGENTS <= 64);
    assert!(EVENT_INJECT_IPI_VECTOR >= FIRST_EXTERNAL_VECTOR);
    assert!(EVENT_INJECT_IPI_VECTOR != LAPIC_TIMER_VECTOR);
    assert!(EVENT_INJECT_IPI_VECTOR != DOORBELL_IPI_VECTOR);
    assert!(EVENT_INJECT_IPI_VECTOR != SVR_SPURIOUS_VECTOR);
    assert!(EVENT_IRQ_STUB_OFFSET >= crate::run_user::RUN_USER_STUB_OFFSET);
    assert!(
        EVENT_IRQ_STUB_OFFSET + EVENT_IRQ_STUB_MAX_LEN <= crate::exceptions::EXCEPTION_STUB_OFFSET
    );
};

/// Errors returned by `HV17` Partition 0 call gate, event injection,
/// `SnapCommitAck` delivery, and feature-gated `test-console` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P0GateError {
    /// Non-Partition-0 caller invoked a privileged Partition 0 call (`>= 0x0100`).
    NotPartition0 { caller_partition_id: u16 },
    /// Partition 0 invoked an agent-only call (`0..=4`, `7..=9`).
    Partition0NotAllowed,
    /// Target or agent partition ID is outside `1..=MAX_AGENTS` or unmapped.
    InvalidAgentPartition { partition_id: u16 },
    /// Event mask sets bits outside the target agent's valid event mask.
    InvalidEventMask { mask: u32, valid: u32 },
    /// Target agent's pinned physical core is missing or out of bounds.
    InvalidTargetCore { core_id: u16 },
    /// Target agent's `VcpuSharedState` handle was not supplied.
    MissingAgentSharedState { partition_id: u16 },
    /// Serving Partition 0 worker index is out of bounds or missing shared state.
    MissingWorkerState { worker_id: u16 },
    /// `ack_dma_off` is not 128-byte aligned or falls outside `SNAP_CTRL_G2P_DATA`.
    InvalidSnapAckOffset { ack_dma_off: u32 },
    /// Copied `SnapAck` wire record failed `hv_abi::SnapAck::decode`.
    InvalidSnapAckRecord(SnapCtrlError),
    /// Partition 0 buffer GPA is misaligned, overflows, exits `R_0`, or targets read-only memory.
    InvalidP0Buffer { gpa: u64, len: usize },
    /// `ConsoleWrite` length exceeds [`MAX_CONSOLE_WRITE_LEN`].
    #[cfg(feature = "test-console")]
    ConsoleWriteTooLarge { len: usize },
    /// Event-injection IPI vector collides with reserved, timer, doorbell, or spurious vectors.
    InvalidIpiVector { vector: u8 },
    /// Target physical core is offline during cross-core event-injection IPI.
    TargetCoreOffline { core_id: u16 },
    /// Target physical core APIC ID disagreed with `PerCoreState::apic_id`.
    ApicIdMismatch {
        core_id: u16,
        expected: u32,
        actual: u32,
    },
    /// Underlying `HV15` events/timer error.
    Events(EventsError),
    /// Underlying `HV16` doorbell/routing error.
    DmaNotify(DmaNotifyError),
    /// Underlying Local APIC error.
    Lapic(LapicError),
    /// Underlying hypercall status error.
    Hv(HvStatus),
}

impl fmt::Display for P0GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NotPartition0 {
                caller_partition_id,
            } => write!(
                f,
                "partition {caller_partition_id} may not invoke Partition 0 calls"
            ),
            Self::Partition0NotAllowed => {
                write!(f, "Partition 0 may not invoke agent-only hypercalls")
            }
            Self::InvalidAgentPartition { partition_id } => {
                write!(f, "invalid or unmapped agent partition ID {partition_id}")
            }
            Self::InvalidEventMask { mask, valid } => {
                write!(
                    f,
                    "invalid agent event mask {mask:#x} (valid bits {valid:#x})"
                )
            }
            Self::InvalidTargetCore { core_id } => {
                write!(f, "invalid target physical core ID {core_id}")
            }
            Self::MissingAgentSharedState { partition_id } => {
                write!(f, "missing VcpuSharedState for agent {partition_id}")
            }
            Self::MissingWorkerState { worker_id } => {
                write!(f, "missing state for Partition 0 worker {worker_id}")
            }
            Self::InvalidSnapAckOffset { ack_dma_off } => {
                write!(f, "invalid SnapAck DMA offset {ack_dma_off:#x}")
            }
            Self::InvalidSnapAckRecord(err) => {
                write!(f, "malformed SnapAck record: {err:?}")
            }
            Self::InvalidP0Buffer { gpa, len } => {
                write!(
                    f,
                    "invalid Partition 0 buffer range [{gpa:#x}, +{len} bytes)"
                )
            }
            #[cfg(feature = "test-console")]
            Self::ConsoleWriteTooLarge { len } => {
                write!(
                    f,
                    "ConsoleWrite length {len} exceeds limit {MAX_CONSOLE_WRITE_LEN}"
                )
            }
            Self::InvalidIpiVector { vector } => {
                write!(f, "invalid event-injection IPI vector {vector:#x}")
            }
            Self::TargetCoreOffline { core_id } => {
                write!(f, "target physical core {core_id} is offline")
            }
            Self::ApicIdMismatch {
                core_id,
                expected,
                actual,
            } => write!(
                f,
                "core {core_id} APIC ID mismatch (expected {expected}, reported {actual})"
            ),
            Self::Events(err) => write!(f, "events error: {err}"),
            Self::DmaNotify(err) => write!(f, "dma_notify error: {err}"),
            Self::Lapic(err) => write!(f, "LAPIC error: {err:?}"),
            Self::Hv(status) => write!(f, "hypervisor status: {status:?}"),
        }
    }
}

impl core::error::Error for P0GateError {}

impl From<EventsError> for P0GateError {
    fn from(err: EventsError) -> Self {
        Self::Events(err)
    }
}

impl From<DmaNotifyError> for P0GateError {
    fn from(err: DmaNotifyError) -> Self {
        Self::DmaNotify(err)
    }
}

impl From<SnapCtrlError> for P0GateError {
    fn from(err: SnapCtrlError) -> Self {
        Self::InvalidSnapAckRecord(err)
    }
}

impl From<LapicError> for P0GateError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

impl From<HvStatus> for P0GateError {
    fn from(status: HvStatus) -> Self {
        Self::Hv(status)
    }
}

impl From<P0GateError> for HvStatus {
    fn from(err: P0GateError) -> Self {
        match err {
            P0GateError::NotPartition0 { .. } | P0GateError::Partition0NotAllowed => Self::Eperm,
            P0GateError::Events(inner) => inner.into(),
            P0GateError::DmaNotify(inner) => inner.into(),
            P0GateError::Lapic(LapicError::IcrDeliveryTimeout) => Self::Eio,
            P0GateError::Hv(status) => status,
            P0GateError::InvalidAgentPartition { .. }
            | P0GateError::InvalidEventMask { .. }
            | P0GateError::InvalidTargetCore { .. }
            | P0GateError::MissingAgentSharedState { .. }
            | P0GateError::MissingWorkerState { .. }
            | P0GateError::InvalidSnapAckOffset { .. }
            | P0GateError::InvalidSnapAckRecord(_)
            | P0GateError::InvalidP0Buffer { .. }
            | P0GateError::InvalidIpiVector { .. }
            | P0GateError::TargetCoreOffline { .. }
            | P0GateError::ApicIdMismatch { .. }
            | P0GateError::Lapic(_) => Self::Einval,
            #[cfg(feature = "test-console")]
            P0GateError::ConsoleWriteTooLarge { .. } => Self::Einval,
        }
    }
}

/// Validates an interrupt vector for cross-core event-injection IPIs.
///
/// Rejects reserved exceptions (`0..32`), [`LAPIC_TIMER_VECTOR`],
/// [`DOORBELL_IPI_VECTOR`], and [`SVR_SPURIOUS_VECTOR`].
pub const fn validate_event_ipi_vector(vector: u8) -> Result<(), P0GateError> {
    if vector < FIRST_EXTERNAL_VECTOR
        || vector == LAPIC_TIMER_VECTOR
        || vector == DOORBELL_IPI_VECTOR
        || vector == SVR_SPURIOUS_VECTOR
    {
        return Err(P0GateError::InvalidIpiVector { vector });
    }
    Ok(())
}

/// Strict caller-separation gate checked before any argument decoding (design §3.2).
///
/// - Any `caller_partition_id != 0` with `call_nr >= P0_CALL_BASE` is rejected
///   uniformly with [`HvStatus::Eperm`] (never revealing whether `0x0106`
///   `test-console` is compiled in).
/// - Partition 0 (`caller_partition_id == 0`) calling agent-only hypercalls
///   (`0..=4`, `7..=9`) is rejected with [`HvStatus::Eperm`].
/// - Partition 0 calling `SetTimer` (`5`), `PollOrHalt` (`6`), or `>= P0_CALL_BASE`
///   is permitted through the gate (unknown numbers later yield [`HvStatus::Enosys`]).
pub const fn check_caller_permission(
    caller_partition_id: u16,
    call_nr: u64,
) -> Result<(), HvStatus> {
    if call_nr >= P0_CALL_BASE {
        if caller_partition_id != 0 {
            return Err(HvStatus::Eperm);
        }
        return Ok(());
    }
    if caller_partition_id == 0 {
        // Partition 0 may only invoke SetTimer (5) and PollOrHalt (6) in the agent range.
        match call_nr {
            0..=4 | 7..=9 => return Err(HvStatus::Eperm),
            _ => return Ok(()),
        }
    }
    Ok(())
}

/// Tracks which agent partition (if any) is currently executing a user ASID on
/// each physical core, plus a same-core pending-interrupt return flag.
///
/// Paired with `SeqCst` fencing on both [`Self::try_enter_user_asid`] and
/// [`handle_inject_agent_event`], this guarantees that an unmasked event
/// injected either before or during user-ASID execution always forces a return
/// to the kernel ASID with the event pending.
pub struct ActiveUserTracker {
    /// `0` = idle / kernel ASID; `1..=MAX_AGENTS` = executing that agent's user ASID.
    active_partition: [AtomicU16; MAX_CORES],
    /// Direct return flag set when `InjectAgentEvent` targets the calling core itself.
    local_interrupt: [AtomicBool; MAX_CORES],
    /// Per-partition mask of the vCPUs that are in `PollOrHalt`'s `STI; HLT` (§7.1 Dekker
    /// pairing).
    halted: [AtomicU8; MAX_PARTITIONS],
}

impl Default for ActiveUserTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ActiveUserTracker {
    /// Returns an idle [`ActiveUserTracker`] suitable for static `.bss`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_partition: [const { AtomicU16::new(0) }; MAX_CORES],
            local_interrupt: [const { AtomicBool::new(false) }; MAX_CORES],
            halted: [const { AtomicU8::new(0) }; MAX_PARTITIONS],
        }
    }

    /// Atomically publishes that `core_id` is entering `partition_id`'s user
    /// ASID, executes a `SeqCst` barrier, and checks for unmasked pending events.
    ///
    /// Returns `true` if safe to enter the user ASID, or `false` if an unmasked
    /// event is already pending (clearing the active slot back to `0` without
    /// consuming any pending event bits).
    pub fn try_enter_user_asid<S: SharedStateOps + ?Sized>(
        &self,
        core_id: u16,
        partition_id: u16,
        shared: &S,
    ) -> Result<bool, P0GateError> {
        let Some(slot) = self.active_partition.get(usize::from(core_id)) else {
            return Err(P0GateError::InvalidTargetCore { core_id });
        };
        if partition_id == 0 || usize::from(partition_id) > MAX_AGENTS {
            return Err(P0GateError::InvalidAgentPartition { partition_id });
        }
        if let Some(flag) = self.local_interrupt.get(usize::from(core_id)) {
            flag.store(false, Ordering::Release);
        }
        slot.store(partition_id, Ordering::Release);
        fence(Ordering::SeqCst);
        if has_unmasked_pending_events(partition_id, shared) {
            slot.store(0, Ordering::Release);
            return Ok(false);
        }
        Ok(true)
    }

    /// Clears `core_id`'s active user-ASID slot when returning to the kernel ASID.
    pub fn exit_user_asid(&self, core_id: u16, partition_id: u16) {
        if let Some(slot) = self.active_partition.get(usize::from(core_id)) {
            let _ = slot.compare_exchange(partition_id, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }

    /// Marks `vcpu` of `partition_id` halted right before entering `STI; HLT` in `PollOrHalt`
    /// (§7.1 Dekker pairing: call `mark_halted` -> `fence(SeqCst)` -> re-check
    /// `pending_events` before executing `STI; HLT`, then `clear_halted` on wake).
    pub fn mark_halted(&self, partition_id: u16, vcpu: u16) {
        if let Some(slot) = self.halted.get(usize::from(partition_id)) {
            slot.fetch_or(vcpu_bit(vcpu), Ordering::AcqRel);
        }
    }

    /// Clears the halted state of `vcpu` of `partition_id` after returning from `STI; HLT` (or
    /// aborting halt because a valid event became pending after the `SeqCst` fence).
    pub fn clear_halted(&self, partition_id: u16, vcpu: u16) {
        if let Some(slot) = self.halted.get(usize::from(partition_id)) {
            slot.fetch_and(!vcpu_bit(vcpu), Ordering::AcqRel);
        }
    }

    /// Returns `true` iff `vcpu` of `partition_id` is currently marked halted in `PollOrHalt`.
    #[must_use]
    pub fn is_halted(&self, partition_id: u16, vcpu: u16) -> bool {
        self.halted
            .get(usize::from(partition_id))
            .is_some_and(|slot| slot.load(Ordering::Acquire) & vcpu_bit(vcpu) != 0)
    }

    /// Marks `core_id` as requiring immediate same-core return from user ASID.
    pub fn request_local_interrupt(&self, core_id: u16) {
        if let Some(flag) = self.local_interrupt.get(usize::from(core_id)) {
            flag.store(true, Ordering::Release);
        }
    }

    /// Atomically reads and clears `core_id`'s same-core interrupt flag.
    #[must_use]
    pub fn take_local_interrupt(&self, core_id: u16) -> bool {
        self.local_interrupt
            .get(usize::from(core_id))
            .is_some_and(|flag| flag.swap(false, Ordering::AcqRel))
    }

    /// Returns the agent partition ID currently executing a user ASID on `core_id`,
    /// or `0` if none.
    #[must_use]
    pub fn active_partition(&self, core_id: u16) -> u16 {
        self.active_partition
            .get(usize::from(core_id))
            .map_or(0, |slot| slot.load(Ordering::Acquire))
    }
}

/// The bit of `vcpu` in a mask of vCPUs, or 0 if there can't be such a vCPU.
const fn vcpu_bit(vcpu: u16) -> u8 {
    const { assert!(MAX_AGENT_VCPUS <= 8) };
    if (vcpu as usize) < MAX_AGENT_VCPUS {
        1 << vcpu
    } else {
        0
    }
}

/// Outcome of handling `P0Call::InjectAgentEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InjectEventOutcome {
    /// Target agent partition ID (`1..=MAX_AGENTS`).
    pub target_partition: u16,
    /// The physical CPU core of the vCPU that gets the event.
    pub target_core_id: u16,
    /// Valid pending event mask observed after publishing `event_mask`.
    pub pending_events: u32,
    /// `true` iff the injected event was unmasked and targeted a running user ASID.
    pub interrupted_user_asid: bool,
    /// `true` iff the target partition was marked halted in `PollOrHalt`.
    pub woke_halted: bool,
    /// `true` iff a cross-core fixed-mode IPI succeeded in being sent to `target_core_id`.
    pub ipi_sent: bool,
}

/// Backend hook sending a fixed-mode event-injection IPI to a physical core
/// currently executing an agent's user ASID.
pub trait EventIpiSender {
    /// Sends a fixed-delivery event-injection IPI to `target_core_id`.
    fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError>;
}

/// Hardware xAPIC [`EventIpiSender`] reusing `HV16`'s [`send_fixed_ipi_with`]
/// and `HV05`'s [`PerCoreState`].
pub struct LapicEventIpiSender<'a, A: IcrAccess + ?Sized> {
    icr: &'a A,
    per_core: &'a [PerCoreState],
    vector: u8,
    max_idle_spins: u64,
}

impl<'a, A: IcrAccess + ?Sized> LapicEventIpiSender<'a, A> {
    /// Constructs a validated [`LapicEventIpiSender`] using
    /// [`EVENT_INJECT_IPI_VECTOR`] and [`DEFAULT_IPI_IDLE_SPINS`].
    pub fn new(icr: &'a A, per_core: &'a [PerCoreState], vector: u8) -> Result<Self, P0GateError> {
        validate_event_ipi_vector(vector)?;
        Ok(Self {
            icr,
            per_core,
            vector,
            max_idle_spins: DEFAULT_IPI_IDLE_SPINS,
        })
    }

    /// Overrides the ICR delivery-status idle spin limit.
    #[must_use]
    pub const fn with_max_idle_spins(mut self, max_idle_spins: u64) -> Self {
        self.max_idle_spins = max_idle_spins;
        self
    }

    /// Returns the configured fixed-delivery interrupt vector.
    #[must_use]
    pub const fn vector(&self) -> u8 {
        self.vector
    }
}

impl<A: IcrAccess + ?Sized> EventIpiSender for LapicEventIpiSender<'_, A> {
    fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
        let core = self.per_core.get(usize::from(target_core_id)).ok_or(
            P0GateError::InvalidTargetCore {
                core_id: target_core_id,
            },
        )?;
        if !core.is_online() {
            return Err(P0GateError::TargetCoreOffline {
                core_id: target_core_id,
            });
        }
        let reported = core.reported_apic_id();
        if reported != UNREPORTED_APIC_ID && reported != core.apic_id {
            return Err(P0GateError::ApicIdMismatch {
                core_id: target_core_id,
                expected: core.apic_id,
                actual: reported,
            });
        }
        let dest_apic_id = u8::try_from(core.apic_id)
            .map_err(|_| P0GateError::Lapic(LapicError::InvalidDestApicId(XAPIC_BROADCAST_ID)))?;
        send_fixed_ipi_with(self.icr, dest_apic_id, self.vector, self.max_idle_spins)?;
        Ok(())
    }
}

/// Validates and handles `P0Call::InjectAgentEvent { target_partition, event_mask }`.
///
/// - Rejects any caller other than Partition 0 with [`P0GateError::NotPartition0`]
///   (`HvStatus::Eperm`).
/// - Validates `target_partition` exists as an agent in `map` (`1..=MAX_AGENTS`).
/// - Validates `event_mask` fits within `valid_event_mask_for_partition(target_partition)`.
/// - Chooses the vCPU whose state is `target_shared[device_event_vcpu]`. The guest writes that
///   number into the state of vCPU 0. vCPU 0 gets the event if there is no such vCPU.
/// - Publishes `event_mask` into the state of that vCPU (delegating to `HV15`'s
///   [`inject_guest_event`] when `target_scheduler` is supplied), executes a
///   `SeqCst` fence, and checks `!evt_masked` and `active_users`.
/// - If `event_mask != 0` and either (`!evt_masked` and `target_partition` is
///   actively executing a user ASID on `target_core_id`) or `target_partition`
///   is halted in `PollOrHalt`:
///   - sets the same-core local-interrupt flag when `target_core_id == caller_core_id`, or
///   - invokes `ipi_sender.send_event_ipi(target_core_id)` across cores.
///
/// Once `event_mask` is published into `target_shared.pending_events`, an IPI
/// delivery error returns `Ok` with `ipi_sent = false` so callers inspecting
/// [`InjectEventOutcome::ipi_sent`] know whether delivery succeeded without
/// mistaking the error for an unpublished event (compare `handle_snap_commit_ack`,
/// which rolls back its slot bit and returns `Err`).
#[allow(clippy::too_many_arguments)]
pub fn handle_inject_agent_event<S, I>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    caller_core_id: u16,
    target_partition: u16,
    event_mask: u32,
    target_shared: &[&S],
    mut target_scheduler: Option<&mut CoreScheduler>,
    active_users: &ActiveUserTracker,
    ipi_sender: &mut I,
) -> Result<InjectEventOutcome, P0GateError>
where
    S: SharedStateOps + ?Sized,
    I: EventIpiSender + ?Sized,
{
    if caller_partition_id != 0 {
        return Err(P0GateError::NotPartition0 {
            caller_partition_id,
        });
    }
    if target_partition == 0 || usize::from(target_partition) > MAX_AGENTS {
        return Err(P0GateError::InvalidAgentPartition {
            partition_id: target_partition,
        });
    }
    let slice = map
        .partition(target_partition)
        .filter(|p| p.kind == PartitionKind::Agent)
        .ok_or(P0GateError::InvalidAgentPartition {
            partition_id: target_partition,
        })?;
    let vcpu0_shared = target_shared
        .first()
        .ok_or(P0GateError::InvalidAgentPartition {
            partition_id: target_partition,
        })?;
    let (vcpu, target_shared) = u16::try_from(vcpu0_shared.load_device_event_vcpu())
        .ok()
        .filter(|&vcpu| vcpu < slice.vcpu_count)
        .and_then(|vcpu| Some((vcpu, *target_shared.get(usize::from(vcpu))?)))
        .unwrap_or((0, vcpu0_shared));
    let target_core_id = slice.core_id + vcpu;
    if target_core_id >= map.total_cores || usize::from(target_core_id) >= MAX_CORES {
        return Err(P0GateError::InvalidTargetCore {
            core_id: target_core_id,
        });
    }

    let valid = valid_event_mask_for_partition(target_partition);
    if (event_mask & !valid) != 0 {
        return Err(P0GateError::InvalidEventMask {
            mask: event_mask,
            valid,
        });
    }

    let pending_events = if let Some(sched) = target_scheduler.as_mut() {
        inject_guest_event(sched, target_partition, target_shared, event_mask)?
    } else {
        if event_mask != 0 {
            target_shared.raise_events(event_mask);
        }
        target_shared.load_pending_events(Ordering::Acquire) & valid
    };

    let (interrupted_user_asid, woke_halted, ipi_sent) = if event_mask == 0 {
        (false, false, false)
    } else {
        interrupt_for_event(
            target_partition,
            vcpu,
            target_core_id,
            caller_core_id,
            target_shared,
            active_users,
            ipi_sender,
        )
    };

    Ok(InjectEventOutcome {
        target_partition,
        target_core_id,
        pending_events,
        interrupted_user_asid,
        woke_halted,
        ipi_sent,
    })
}

/// Interrupts a vCPU if it has to return to the guest kernel, or wake up, for an event that has
/// just been published in `shared`.
///
/// Returns whether the vCPU ran user code, whether it was halted, and whether the interrupt was
/// sent.
fn interrupt_for_event<S, I>(
    partition_id: u16,
    vcpu: u16,
    core_id: u16,
    caller_core_id: u16,
    shared: &S,
    active_users: &ActiveUserTracker,
    ipi_sender: &mut I,
) -> (bool, bool, bool)
where
    S: SharedStateOps + ?Sized,
    I: EventIpiSender + ?Sized,
{
    // Store-load barrier paired with both `ActiveUserTracker::try_enter_user_asid`
    // and `PollOrHalt`'s `mark_halted -> fence(SeqCst) -> re-check` sequence.
    fence(Ordering::SeqCst);

    let in_user_asid =
        !shared.load_evt_masked() && active_users.active_partition(core_id) == partition_id;
    let halted = active_users.is_halted(partition_id, vcpu);

    let mut ipi_sent = false;
    if in_user_asid || halted {
        if core_id == caller_core_id {
            active_users.request_local_interrupt(core_id);
        } else {
            // Event is already published in `pending_events`; do not return Err
            // after side effect so callers never duplicate retries.
            ipi_sent = ipi_sender.send_event_ipi(core_id).is_ok();
        }
    }
    (in_user_asid, halted, ipi_sent)
}

/// Sends interrupts, however long the local APIC is busy.
struct UntilSent<'a, I: ?Sized>(&'a mut I);

impl<I: EventIpiSender + ?Sized> EventIpiSender for UntilSent<'_, I> {
    fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
        loop {
            match self.0.send_event_ipi(target_core_id) {
                Err(
                    P0GateError::Lapic(LapicError::IcrDeliveryTimeout)
                    | P0GateError::DmaNotify(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout)),
                ) => {}
                result => return result,
            }
        }
    }
}

/// Handles `HvCall::InterruptVcpu`: sends [`EV_VCPU`] to `vcpu` of the calling agent, whose vCPUs
/// have the states `shared`.
///
/// The event stays pending if the vCPU hasn't started yet.
pub fn handle_interrupt_vcpu<S, I>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    caller_core_id: u16,
    vcpu: u16,
    shared: &[&S],
    active_users: &ActiveUserTracker,
    ipi_sender: &mut I,
) -> Result<(), HvStatus>
where
    S: SharedStateOps + ?Sized,
    I: EventIpiSender + ?Sized,
{
    let slice = map
        .partition(caller_partition_id)
        .filter(|p| p.kind == PartitionKind::Agent)
        .ok_or(HvStatus::Eperm)?;
    if vcpu >= slice.vcpu_count {
        return Err(HvStatus::Einval);
    }
    let shared = *shared.get(usize::from(vcpu)).ok_or(HvStatus::Einval)?;
    shared.raise_events(EV_VCPU);
    // The caller may wait until the vCPU leaves user mode, and nothing else may interrupt that.
    interrupt_for_event(
        caller_partition_id,
        vcpu,
        slice.core_id + vcpu,
        caller_core_id,
        shared,
        active_users,
        &mut UntilSent(ipi_sender),
    );
    Ok(())
}

/// Validates that `ack_dma_off` is 128-byte aligned and covers a full
/// [`SNAP_ACK_LEN`]-byte slot inside [`SNAP_CTRL_G2P_DATA`].
pub const fn validate_snap_ack_dma_off(ack_dma_off: u32) -> Result<usize, P0GateError> {
    let off = ack_dma_off as usize;
    if !off.is_multiple_of(SNAP_CTRL_G2P_SLOT_SIZE) {
        return Err(P0GateError::InvalidSnapAckOffset { ack_dma_off });
    }
    if !SNAP_CTRL_G2P_DATA.contains_range(off, SNAP_ACK_LEN) {
        return Err(P0GateError::InvalidSnapAckOffset { ack_dma_off });
    }
    Ok(off)
}

/// Single-pass copy seam for reading untrusted bytes from an agent's
/// `[STATIC_DMA_ARENA]` before validation (design §3.2 "No double fetches").
pub trait DmaArenaReader {
    /// Copies `dst.len()` bytes starting at `arena_offset` into `dst`.
    fn copy_arena_bytes(&self, arena_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus>;
}

/// Memory copy seam for validated Partition 0 GPA ranges (`R_0`).
pub trait P0MemIo {
    /// Copies `dst.len()` bytes from Partition 0 GPA `gpa` into `dst`.
    fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus>;
    /// Copies `src` into Partition 0 GPA `gpa`.
    fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus>;
}

/// Cache-line-aligned, lock-free, zero-`unsafe` per-worker `SnapCommitAck`
/// pending bitmap table.
///
/// Each agent's `SNAP_CTRL_G2P_DATA` ring holds exactly 32 fixed 128-byte slots
/// (`SNAP_CTRL_G2P_SLOTS == 32`), so one [`AtomicU32`] bitmap per agent
/// (`partition_id - 1`) records every pending slot idempotently with zero
/// cross-tenant starvation, zero `Ebusy`, and zero spinlocks.
///
/// Doorbell IPIs are raised only on a `0 -> 1` transition of a specific slot bit
/// so repeated `SnapCommitAck` calls on already-pending slots coalesce cleanly,
/// while a newly submitted distinct slot between `peek_into` and `consume_notices`
/// always raises `P0_EV_SNAP_ACK` and wakes a sleeping worker.
#[repr(C, align(64))]
pub struct SnapAckQueue {
    /// Bitmask of agents (`bit = partition_id - 1`) with at least one pending slot.
    pending_agents: AtomicU64,
    _pad: [u64; 7],
    /// Per-agent 32-bit `SNAP_CTRL_G2P_DATA` pending slot bitmaps.
    agent_slots: [AtomicU32; MAX_AGENTS],
}

const _: () = {
    assert!(core::mem::align_of::<SnapAckQueue>() == 64);
    assert!(core::mem::size_of::<SnapAckQueue>() == 64 + MAX_AGENTS * 4);
};

impl Default for SnapAckQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapAckQueue {
    /// Creates an empty [`SnapAckQueue`] suitable for static `.bss`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_agents: AtomicU64::new(0),
            _pad: [0; 7],
            agent_slots: [const { AtomicU32::new(0) }; MAX_AGENTS],
        }
    }

    /// Idempotently marks the `SNAP_CTRL_G2P_DATA` slot corresponding to
    /// `ack_dma_off` pending for agent `partition_id`.
    ///
    /// Returns `Ok(true)` **iff** that specific slot bit transitioned from `0`
    /// to `1` (suppressing duplicate same-slot spam while guaranteeing a newly
    /// submitted slot between `peek_into` and `consume_notices` still raises
    /// `P0_EV_SNAP_ACK` and wakes a sleeping worker).
    pub fn record_slot(&self, partition_id: u16, ack_dma_off: u32) -> Result<bool, P0GateError> {
        if partition_id == 0 || usize::from(partition_id) > MAX_AGENTS {
            return Err(P0GateError::InvalidAgentPartition { partition_id });
        }
        let off = validate_snap_ack_dma_off(ack_dma_off)?;
        let slot_idx = (off - SNAP_CTRL_G2P_DATA.offset) / SNAP_CTRL_G2P_SLOT_SIZE;
        let slot_bit = 1u32 << slot_idx;
        let agent_idx = usize::from(partition_id - 1);

        let prev_slots = self.agent_slots[agent_idx].fetch_or(slot_bit, Ordering::AcqRel);
        self.pending_agents
            .fetch_or(1u64 << agent_idx, Ordering::Release);
        Ok((prev_slots & slot_bit) == 0)
    }

    /// Atomically rolls back `ack_dma_off`'s slot bit after a failed doorbell IPI.
    ///
    /// Returns `true` iff the slot bit was still set when rolled back (meaning
    /// Partition 0 has not consumed it yet and the caller should return `Err` so
    /// the agent retries), or `false` if Partition 0 already raced and consumed it.
    /// Note that a failed doorbell IPI may still have been delivered (at-least-once
    /// semantics); Partition 0 must handle `SnapCommitAckNotice` idempotently.
    pub(crate) fn rollback_slot(&self, partition_id: u16, ack_dma_off: u32) -> bool {
        if partition_id == 0 || usize::from(partition_id) > MAX_AGENTS {
            return false;
        }
        let Ok(off) = validate_snap_ack_dma_off(ack_dma_off) else {
            return false;
        };
        let slot_idx = (off - SNAP_CTRL_G2P_DATA.offset) / SNAP_CTRL_G2P_SLOT_SIZE;
        let slot_bit = 1u32 << slot_idx;
        let agent_idx = usize::from(partition_id - 1);

        let prev = self.agent_slots[agent_idx].fetch_and(!slot_bit, Ordering::AcqRel);
        if (prev & !slot_bit) == 0 {
            self.pending_agents
                .fetch_and(!(1u64 << agent_idx), Ordering::AcqRel);
            fence(Ordering::SeqCst);
            if self.agent_slots[agent_idx].load(Ordering::Acquire) != 0 {
                self.pending_agents
                    .fetch_or(1u64 << agent_idx, Ordering::Release);
            }
        }
        (prev & slot_bit) != 0
    }

    /// Compatibility helper recording a [`SnapCommitAckNotice`] into the
    /// per-agent bitmap; returns `false` only for invalid agent/offset inputs.
    #[must_use]
    pub fn push(&self, notice: SnapCommitAckNotice) -> bool {
        self.record_slot(notice.partition_id, notice.ack_dma_off)
            .is_ok()
    }

    /// Non-destructively synthesizes up to `out.len()` pending
    /// [`SnapCommitAckNotice`] records in deterministic `(partition_id, slot_idx)`
    /// order without clearing any bitmap bits.
    pub fn peek_into(&self, out: &mut [SnapCommitAckNotice]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut agents = self.pending_agents.load(Ordering::Acquire);
        let mut written = 0usize;
        while agents != 0 && written < out.len() {
            let agent_idx = agents.trailing_zeros() as usize;
            agents &= agents - 1;
            let mut slots = self.agent_slots[agent_idx].load(Ordering::Acquire);
            while slots != 0 && written < out.len() {
                let slot_idx = slots.trailing_zeros() as usize;
                slots &= slots - 1;
                let ack_dma_off =
                    (SNAP_CTRL_G2P_DATA.offset + slot_idx * SNAP_CTRL_G2P_SLOT_SIZE) as u32;
                out[written] = SnapCommitAckNotice {
                    partition_id: (agent_idx + 1) as u16,
                    reserved: 0,
                    ack_dma_off,
                };
                written += 1;
            }
        }
        written
    }

    /// Clears the exact `(partition_id, slot_idx)` bitmap bits corresponding to
    /// `notices`, keeping `pending_agents` consistent under concurrent producers
    /// via a `SeqCst` re-check.
    ///
    /// Call strictly **after** `P0MemIo::write_p0_bytes` succeeds so failed
    /// writes never drop notices.
    pub fn consume_notices(&self, notices: &[SnapCommitAckNotice]) -> usize {
        let mut clear_masks = [0u32; MAX_AGENTS];
        let mut touched_agents = 0u64;
        for &notice in notices {
            if notice.partition_id == 0 || usize::from(notice.partition_id) > MAX_AGENTS {
                continue;
            }
            let Ok(off) = validate_snap_ack_dma_off(notice.ack_dma_off) else {
                continue;
            };
            let agent_idx = usize::from(notice.partition_id - 1);
            let slot_idx = (off - SNAP_CTRL_G2P_DATA.offset) / SNAP_CTRL_G2P_SLOT_SIZE;
            clear_masks[agent_idx] |= 1u32 << slot_idx;
            touched_agents |= 1u64 << agent_idx;
        }

        let mut cleared = 0usize;
        let mut bits = touched_agents;
        while bits != 0 {
            let agent_idx = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let mask = clear_masks[agent_idx];
            let prev = self.agent_slots[agent_idx].fetch_and(!mask, Ordering::AcqRel);
            cleared += (prev & mask).count_ones() as usize;
            if (prev & !mask) == 0 {
                self.pending_agents
                    .fetch_and(!(1u64 << agent_idx), Ordering::AcqRel);
                // Re-check after clearing `pending_agents` so a concurrent producer
                // racing on `agent_slots[agent_idx]` never loses its pending bit.
                fence(Ordering::SeqCst);
                if self.agent_slots[agent_idx].load(Ordering::Acquire) != 0 {
                    self.pending_agents
                        .fetch_or(1u64 << agent_idx, Ordering::Release);
                }
            }
        }
        cleared
    }

    /// Returns the total number of distinct pending `(agent, slot)` notices.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut count = 0usize;
        for slots in &self.agent_slots {
            count += slots.load(Ordering::Acquire).count_ones() as usize;
        }
        count
    }

    /// Returns `true` when no `(agent, slot)` bits are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the bitmask of agents (`bit = partition_id - 1`) with pending
    /// `SnapCommitAck` slots (`Acquire`).
    #[must_use]
    pub fn pending_agents(&self) -> u64 {
        self.pending_agents.load(Ordering::Acquire)
    }

    /// Clears all pending `SnapCommitAck` slot bits exclusively for agent
    /// `partition_id`, returning the count of cleared slot bits (`0` if none
    /// were pending or ID is invalid).
    pub fn clear_agent(&self, partition_id: u16) -> usize {
        if partition_id == 0 || usize::from(partition_id) > MAX_AGENTS {
            return 0;
        }
        let agent_idx = usize::from(partition_id - 1);
        let bit = 1u64 << agent_idx;
        let cleared = self.agent_slots[agent_idx].swap(0, Ordering::AcqRel);
        self.pending_agents.fetch_and(!bit, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if self.agent_slots[agent_idx].load(Ordering::Acquire) != 0 {
            self.pending_agents.fetch_or(bit, Ordering::Release);
        }
        cleared.count_ones() as usize
    }

    /// Clears all pending agent/slot bits (for quiesced resets/tests).
    pub fn reset(&self) {
        self.pending_agents.store(0, Ordering::Release);
        for slots in &self.agent_slots {
            slots.store(0, Ordering::Release);
        }
    }
}

/// Per-worker table of [`SnapAckQueue`]s covering all `MAX_P0_WORKERS` slots.
pub struct SnapAckQueueTable {
    queues: [SnapAckQueue; MAX_P0_WORKERS],
}

impl Default for SnapAckQueueTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapAckQueueTable {
    /// Creates an empty [`SnapAckQueueTable`] suitable for static `.bss`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queues: [const { SnapAckQueue::new() }; MAX_P0_WORKERS],
        }
    }

    /// Returns the queue for `worker_id`, or `None` if `worker_id >= MAX_P0_WORKERS`.
    #[must_use]
    pub fn queue(&self, worker_id: u16) -> Option<&SnapAckQueue> {
        self.queues.get(usize::from(worker_id))
    }

    /// Clears all pending `SnapCommitAck` slot bits exclusively for agent
    /// `partition_id` across all Partition 0 worker queues.
    pub fn clear_agent_all(&self, partition_id: u16) -> usize {
        let mut cleared = 0usize;
        for q in &self.queues {
            cleared += q.clear_agent(partition_id);
        }
        cleared
    }
}

/// Outcome of handling `HvCall::SnapCommitAck { ack_dma_off }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapCommitAckOutcome {
    /// Serving Partition 0 worker index.
    pub worker_id: u16,
    /// Pinned physical core of the serving worker.
    pub target_core_id: u16,
    /// Validated decoded `SnapAck` record copied once from `[STATIC_DMA_ARENA]`.
    pub ack: SnapAck,
    /// `true` iff `poll_active == 0` after raising `P0_EV_SNAP_ACK` and a doorbell IPI was sent.
    pub ipi_sent: bool,
}

/// Handles agent-callable `HvCall::SnapCommitAck { ack_dma_off }` (design §3.2, §6.3).
///
/// 1. Rejects Partition 0 callers (`Eperm`) and resolves the serving worker via
///    `HV16`'s [`resolve_dma_notify_route`].
/// 2. Validates `ack_dma_off` is 128-byte aligned and inside `SNAP_CTRL_G2P_DATA`.
/// 3. Copies 128 bytes once into a private stack buffer and decodes via
///    [`SnapAck::decode`].
/// 4. Idempotently sets the agent's `SNAP_CTRL_G2P_DATA` slot bit in the serving
///    worker's lock-free [`SnapAckQueue`].
/// 5. **Only on a `0 -> 1` transition of that specific slot bit**, raises
///    [`P0_EV_SNAP_ACK`] on the serving worker's `VcpuSharedState` using
///    `raise_events_and_check_poll_active` and sends a doorbell IPI iff `poll_active == 0`.
///    If `send_doorbell_ipi` fails, atomically rolls back the slot bit:
///    - if the bit was still set (Partition 0 had not consumed it yet), returns
///      `Err(ipi_err)` (at-least-once; `Err` means possibly delivered, so
///      Partition 0 must treat notices idempotently) so the agent's
///      `renotify_snapshot_commit` can retry cleanly (`0 -> 1` + fresh IPI);
///    - if Partition 0 already raced and consumed the bit, returns `Ok` with
///      `ipi_sent = false` (no lost ack).
#[allow(clippy::too_many_arguments)]
pub fn handle_snap_commit_ack<S, R, I>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    ack_dma_off: u32,
    arena_reader: &R,
    ack_queues: &SnapAckQueueTable,
    worker_shared: &[&S],
    ipi_sender: &mut I,
) -> Result<SnapCommitAckOutcome, P0GateError>
where
    S: SharedStateOps + ?Sized,
    R: DmaArenaReader + ?Sized,
    I: DoorbellIpiSender + ?Sized,
{
    let route = resolve_dma_notify_route(map, caller_partition_id)?;
    let off = validate_snap_ack_dma_off(ack_dma_off)?;

    // Copy-then-validate: read all 128 bytes once before decoding.
    let mut raw = [0u8; SNAP_ACK_LEN];
    arena_reader.copy_arena_bytes(off, &mut raw)?;
    let ack = SnapAck::decode(&raw)?;

    let queue = ack_queues
        .queue(route.worker_id)
        .ok_or(P0GateError::MissingWorkerState {
            worker_id: route.worker_id,
        })?;
    let shared =
        worker_shared
            .get(usize::from(route.worker_id))
            .ok_or(P0GateError::MissingWorkerState {
                worker_id: route.worker_id,
            })?;

    let slot_became_pending = queue.record_slot(caller_partition_id, ack_dma_off)?;
    let ipi_sent = if slot_became_pending {
        let worker_polling = shared.raise_events_and_check_poll_active(P0_EV_SNAP_ACK);
        if !worker_polling {
            if let Err(ipi_err) = ipi_sender.send_doorbell_ipi(route.target_core_id) {
                // Roll back so the caller sees the error (at-least-once; Err means
                // possibly delivered, so P0 must treat notices idempotently) and
                // `renotify_snapshot_commit` can retry a fresh `0 -> 1` transition;
                // if P0 already consumed the bit, return `Ok` (no lost ack).
                if queue.rollback_slot(caller_partition_id, ack_dma_off) {
                    return Err(ipi_err.into());
                }
                false
            } else {
                true
            }
        } else {
            false
        }
    } else {
        false
    };

    Ok(SnapCommitAckOutcome {
        worker_id: route.worker_id,
        target_core_id: route.target_core_id,
        ack,
        ipi_sent,
    })
}

fn validate_p0_buffer(
    map: &StaticPartitionMap,
    gpa: u64,
    byte_len: usize,
    align: usize,
    min_gpa: u64,
) -> Result<(), P0GateError> {
    let p0 = map
        .p0_slice()
        .ok_or(P0GateError::MissingWorkerState { worker_id: 0 })?;
    if gpa < min_gpa {
        return Err(P0GateError::InvalidP0Buffer { gpa, len: byte_len });
    }
    if align > 1 && !(gpa as usize).is_multiple_of(align) {
        return Err(P0GateError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let len_u64 =
        u64::try_from(byte_len).map_err(|_| P0GateError::InvalidP0Buffer { gpa, len: byte_len })?;
    let end = gpa
        .checked_add(len_u64)
        .ok_or(P0GateError::InvalidP0Buffer { gpa, len: byte_len })?;
    if end > p0.hpa.len {
        return Err(P0GateError::InvalidP0Buffer { gpa, len: byte_len });
    }
    Ok(())
}

/// Encodes a [`SnapCommitAckNotice`] into its 8-byte little-endian wire form.
#[must_use]
pub const fn encode_snap_ack_notice_le(notice: SnapCommitAckNotice) -> [u8; SNAP_ACK_NOTICE_LEN] {
    let pid = notice.partition_id.to_le_bytes();
    let res = notice.reserved.to_le_bytes();
    let off = notice.ack_dma_off.to_le_bytes();
    [
        pid[0], pid[1], res[0], res[1], off[0], off[1], off[2], off[3],
    ]
}

/// Handles `P0Call::PollSnapCommitAcks { out_gpa, cap }` for Partition 0.
///
/// **Drain contract:** `P0_EV_SNAP_ACK` is edge-triggered per slot bit, and
/// notices are synthesized from per-agent bitmaps in deterministic
/// `(partition_id, slot_idx)` order (not FIFO). Partition 0 must loop
/// `PollSnapCommitAcks` until `count < cap` before sleeping so every pending
/// slot is drained. A poll returning `0` after `P0_EV_SNAP_ACK` is expected
/// following a rollback.
///
/// Enforces `out_gpa >= p0_rodata_end` (matching `P0ProtLayout::rodata_end`) so
/// hypervisor writes can never target measured Partition 0 `.text` or `.rodata`.
/// Clears each chunk's bitmap bits strictly after `p0_mem.write_p0_bytes`
/// succeeds so write faults never drop pending notices.
#[allow(clippy::too_many_arguments)]
pub fn handle_poll_snap_commit_acks<M: P0MemIo + ?Sized>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    worker_id: u16,
    p0_rodata_end: u64,
    out_gpa: u64,
    cap: u16,
    ack_queues: &SnapAckQueueTable,
    p0_mem: &mut M,
) -> Result<usize, P0GateError> {
    if caller_partition_id != 0 {
        return Err(P0GateError::NotPartition0 {
            caller_partition_id,
        });
    }
    let byte_len =
        usize::from(cap)
            .checked_mul(SNAP_ACK_NOTICE_LEN)
            .ok_or(P0GateError::InvalidP0Buffer {
                gpa: out_gpa,
                len: usize::MAX,
            })?;
    if cap == 0 {
        return Ok(0);
    }
    validate_p0_buffer(
        map,
        out_gpa,
        byte_len,
        align_of::<SnapCommitAckNotice>(),
        p0_rodata_end,
    )?;

    let queue = ack_queues
        .queue(worker_id)
        .ok_or(P0GateError::MissingWorkerState { worker_id })?;

    let mut remaining = usize::from(cap);
    let mut written = 0usize;
    let mut chunk = [SnapCommitAckNotice::default(); 16];
    let mut wire = [0u8; 16 * SNAP_ACK_NOTICE_LEN];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let got = queue.peek_into(&mut chunk[..want]);
        if got == 0 {
            break;
        }
        for (i, &notice) in chunk[..got].iter().enumerate() {
            let start = i * SNAP_ACK_NOTICE_LEN;
            wire[start..start + SNAP_ACK_NOTICE_LEN]
                .copy_from_slice(&encode_snap_ack_notice_le(notice));
        }
        let dst_gpa = out_gpa + (written * SNAP_ACK_NOTICE_LEN) as u64;
        if let Err(status) = p0_mem.write_p0_bytes(dst_gpa, &wire[..got * SNAP_ACK_NOTICE_LEN]) {
            if written > 0 {
                return Ok(written);
            }
            return Err(status.into());
        }
        // Clear bitmap bits strictly after `write_p0_bytes` succeeds so notices are never dropped.
        let _ = queue.consume_notices(&chunk[..got]);
        written += got;
        remaining -= got;
        if got < want {
            break;
        }
    }
    Ok(written)
}

/// Output sink for `P0Call::ConsoleWrite` (compiled only under `test-console`).
#[cfg(feature = "test-console")]
pub trait ConsoleSink {
    /// Emits `bytes` tagged with `agent_partition` to the host test console.
    fn write_console(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), HvStatus>;
}

/// Serial COM1 sink implementing [`ConsoleSink`] (compiled only under `test-console`).
#[cfg(all(feature = "test-console", target_arch = "x86_64", target_os = "none"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SerialConsoleSink;

#[cfg(all(feature = "test-console", target_arch = "x86_64", target_os = "none"))]
impl ConsoleSink for SerialConsoleSink {
    fn write_console(&mut self, _agent_partition: u16, bytes: &[u8]) -> Result<(), HvStatus> {
        let mut port = crate::serial::SerialPort::com1();
        for &b in bytes {
            if b == b'\n' {
                port.write_byte(b'\r');
            }
            port.write_byte(b);
        }
        Ok(())
    }
}

/// Handles `P0Call::ConsoleWrite { agent_partition, buf_gpa, len }`.
///
/// Compiled **only** under the default-off `test-console` feature (§8).
#[cfg(feature = "test-console")]
pub fn handle_console_write<M, C>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    agent_partition: u16,
    buf_gpa: u64,
    len: u32,
    p0_mem: &M,
    console: &mut C,
) -> Result<(), P0GateError>
where
    M: P0MemIo + ?Sized,
    C: ConsoleSink + ?Sized,
{
    if caller_partition_id != 0 {
        return Err(P0GateError::NotPartition0 {
            caller_partition_id,
        });
    }
    if agent_partition == 0
        || usize::from(agent_partition) > MAX_AGENTS
        || map
            .partition(agent_partition)
            .is_none_or(|p| p.kind != PartitionKind::Agent)
    {
        return Err(P0GateError::InvalidAgentPartition {
            partition_id: agent_partition,
        });
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| P0GateError::ConsoleWriteTooLarge { len: len as usize })?;
    if len_usize > MAX_CONSOLE_WRITE_LEN {
        return Err(P0GateError::ConsoleWriteTooLarge { len: len_usize });
    }
    if len_usize == 0 {
        return Ok(());
    }
    validate_p0_buffer(map, buf_gpa, len_usize, 1, 0)?;

    // Copy-then-write in bounded stack chunks so Partition 0 cannot mutate bytes mid-write.
    let mut scratch = [0u8; 256];
    let mut off = 0usize;
    while off < len_usize {
        let take = (len_usize - off).min(scratch.len());
        let src_gpa = buf_gpa
            .checked_add(off as u64)
            .ok_or(P0GateError::InvalidP0Buffer {
                gpa: buf_gpa,
                len: len_usize,
            })?;
        p0_mem.read_p0_bytes(src_gpa, &mut scratch[..take])?;
        console.write_console(agent_partition, &scratch[..take])?;
        off += take;
    }
    Ok(())
}

/// Optional extension hook for Partition 0 calls owned by downstream tasks
/// (`HV18` `BounceIoSubmit`/`BounceIoPoll`, `HV19` `GetAttestationReport`/`PartitionControl`).
pub trait P0ExtensionHandler {
    /// Handles a decoded [`P0Call`] not handled directly by `HV17`, returning
    /// `None` if unsupported (resulting in [`HvStatus::Enosys`]).
    fn handle_extension(&mut self, worker_id: u16, call: P0Call) -> Option<HypercallResult>;
}

/// No-op [`P0ExtensionHandler`] returning `None` (`HvStatus::Enosys`) for
/// unimplemented `HV18`/`HV19` Partition 0 calls.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoP0Extension;

impl P0ExtensionHandler for NoP0Extension {
    fn handle_extension(&mut self, _worker_id: u16, _call: P0Call) -> Option<HypercallResult> {
        None
    }
}

/// Dispatches privileged Partition 0 calls (`RAX >= P0_CALL_BASE`).
///
/// Always rejects non-Partition-0 callers uniformly with [`HvStatus::Eperm`]
/// **before** decoding `regs` or inspecting `#[cfg(feature = "test-console")]`.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_p0_call<S, M, I, E>(
    map: &StaticPartitionMap,
    caller_partition_id: u16,
    caller_core_id: u16,
    caller_worker_id: u16,
    p0_rodata_end: u64,
    regs: &HypercallRegs,
    agent_shared: &[&[&S]],
    target_scheduler: Option<&mut CoreScheduler>,
    active_users: &ActiveUserTracker,
    ack_queues: &SnapAckQueueTable,
    p0_mem: &mut M,
    event_ipi_sender: &mut I,
    ext: &mut E,
    #[cfg(feature = "test-console")] console: &mut dyn ConsoleSink,
) -> HypercallResult
where
    S: SharedStateOps + ?Sized,
    M: P0MemIo + ?Sized,
    I: EventIpiSender + ?Sized,
    E: P0ExtensionHandler + ?Sized,
{
    if check_caller_permission(caller_partition_id, regs.rax).is_err() {
        return HypercallResult::status(HvStatus::Eperm);
    }
    let call = match P0Call::from_raw_regs(regs.as_raw_args()) {
        Ok(c) => c,
        Err(status) => return HypercallResult::status(status),
    };
    match call {
        P0Call::InjectAgentEvent {
            target_partition,
            event_mask,
        } => {
            let shared = agent_shared
                .get(usize::from(target_partition))
                .copied()
                .unwrap_or(&[]);
            if shared.is_empty() {
                return HypercallResult::status(HvStatus::Einval);
            }
            match handle_inject_agent_event(
                map,
                caller_partition_id,
                caller_core_id,
                target_partition,
                event_mask,
                shared,
                target_scheduler,
                active_users,
                event_ipi_sender,
            ) {
                Ok(_) => HypercallResult::status(HvStatus::Ok),
                Err(err) => HypercallResult::status(err.into()),
            }
        }
        P0Call::PollSnapCommitAcks { out_gpa, cap } => match handle_poll_snap_commit_acks(
            map,
            caller_partition_id,
            caller_worker_id,
            p0_rodata_end,
            out_gpa,
            cap,
            ack_queues,
            p0_mem,
        ) {
            Ok(count) => HypercallResult::with_outputs(HvStatus::Ok, count as u64, 0, 0),
            Err(err) => HypercallResult::status(err.into()),
        },
        #[cfg(feature = "test-console")]
        P0Call::ConsoleWrite {
            agent_partition,
            buf_gpa,
            len,
        } => match handle_console_write(
            map,
            caller_partition_id,
            agent_partition,
            buf_gpa,
            len,
            p0_mem,
            console,
        ) {
            Ok(()) => HypercallResult::status(HvStatus::Ok),
            Err(err) => HypercallResult::status(err.into()),
        },
        other => ext
            .handle_extension(caller_worker_id, other)
            .unwrap_or_else(|| HypercallResult::status(HvStatus::Enosys)),
    }
}

/// [`HaltCpuBackend`] wrapper enforcing the §7.1 Dekker pairing around
/// `PollOrHalt`'s `STI; HLT` (`mark_halted` -> `fence(SeqCst)` -> re-check
/// `pending_events & valid_mask` -> `sti_hlt_cli` -> `clear_halted`).
struct HaltedTrackingCpu<'a, H: HaltCpuBackend + ?Sized, S: SharedStateOps + ?Sized> {
    inner: &'a mut H,
    tracker: &'a ActiveUserTracker,
    shared: &'a S,
    partition_id: u16,
    vcpu: u16,
}

impl<H: HaltCpuBackend + ?Sized, S: SharedStateOps + ?Sized> HaltCpuBackend
    for HaltedTrackingCpu<'_, H, S>
{
    fn cli(&mut self) {
        self.inner.cli();
    }

    fn sti_hlt_cli(&mut self) {
        // Partition 0 workers share slot 0 and halted[0] is never read by InjectAgentEvent.
        if self.partition_id == 0 {
            self.inner.sti_hlt_cli();
            return;
        }
        struct ClearHaltedGuard<'g> {
            tracker: &'g ActiveUserTracker,
            partition_id: u16,
            vcpu: u16,
        }
        impl Drop for ClearHaltedGuard<'_> {
            fn drop(&mut self) {
                self.tracker.clear_halted(self.partition_id, self.vcpu);
            }
        }

        self.tracker.mark_halted(self.partition_id, self.vcpu);
        let _guard = ClearHaltedGuard {
            tracker: self.tracker,
            partition_id: self.partition_id,
            vcpu: self.vcpu,
        };
        fence(Ordering::SeqCst);
        let valid_mask = valid_event_mask_for_partition(self.partition_id);
        if (self.shared.load_pending_events(Ordering::Acquire) & valid_mask) != 0 {
            return;
        }
        self.inner.sti_hlt_cli();
    }
}

/// Unified hypercall dispatch context joining `HV12`/`HV13`/`HV14`/`HV15`/`HV16`/`HV17`
/// for `HV30` without requiring trait-object `dyn` indirection on sized backend APIs.
pub struct UnifiedDispatchCtx<'a, S, M, T, D, U, P, DI, EI, Q, H, N, E>
where
    S: SharedStateOps + ?Sized,
    M: PageTableMemory,
    T: TlbInvalidator,
    D: DmaOpReader,
    U: UserRunBackend,
    P: P0MemIo + ?Sized,
    DI: DoorbellIpiSender + ?Sized,
    EI: EventIpiSender + ?Sized,
    Q: QuantumTimerBackend + ?Sized,
    H: HaltCpuBackend + ?Sized,
    N: FnMut() -> u64,
    E: P0ExtensionHandler + ?Sized,
{
    pub map: &'a StaticPartitionMap,
    /// Exclusive end GPA of Partition 0's read-only `.text`/`.rodata` prefix
    /// (`P0ProtLayout::rodata_end`). Writable Partition 0 hypercall destinations
    /// must start at or above this offset.
    pub p0_rodata_end: u64,
    pub space_set: &'a mut AddressSpaceSet,
    pub pt_mem: &'a mut M,
    pub tlb: &'a mut T,
    pub dma_ops: &'a mut D,
    pub arena_reader: &'a dyn DmaArenaReader,
    pub user_run: &'a mut U,
    pub user_xsave: &'a mut XsaveArea,
    pub xsave_config: &'a XsaveConfig,
    pub scheduler: &'a mut CoreScheduler,
    pub caller_shared: &'a S,
    pub worker_shared: &'a [&'a S],
    /// The states of the vCPUs of each partition.
    pub agent_shared: &'a [&'a [&'a S]],
    pub doorbells: &'a WorkerDoorbellTable,
    pub ack_queues: &'a SnapAckQueueTable,
    pub active_users: &'a ActiveUserTracker,
    pub p0_mem: &'a mut P,
    pub doorbell_ipi: &'a mut DI,
    pub event_ipi: &'a mut EI,
    pub timer_backend: &'a mut Q,
    pub halt_cpu: &'a mut H,
    pub now_fn: &'a mut N,
    pub p0_ext: &'a mut E,
    #[cfg(feature = "test-console")]
    pub console: &'a mut dyn ConsoleSink,
}

/// Handles the calls that change page tables: `MmuMap`, `MmuUnmap` and `MmuBatch`.
///
/// Returns `None` for any other call.
pub fn dispatch_mmu_call<M, D, T>(
    space_set: &mut AddressSpaceSet,
    pt_mem: &mut M,
    dma_ops: &mut D,
    tlb: &mut T,
    caller_partition_id: u16,
    call: &HvCall,
) -> Option<HypercallResult>
where
    M: PageTableMemory,
    D: DmaOpReader,
    T: TlbInvalidator,
{
    let (status, done, resume_vaddr) = match *call {
        HvCall::MmuMap {
            asid,
            vaddr,
            gpa,
            prot,
        } => {
            let p = mmu_map_progress(
                space_set,
                pt_mem,
                tlb,
                caller_partition_id,
                asid,
                vaddr,
                gpa,
                prot.bits(),
            );
            (p.status, p.done, p.resume_vaddr)
        }
        HvCall::MmuUnmap { asid, vaddr, len } => {
            let p = mmu_unmap_progress(
                space_set,
                pt_mem,
                tlb,
                caller_partition_id,
                asid,
                vaddr,
                len,
            );
            (p.status, p.done, p.resume_vaddr)
        }
        HvCall::MmuBatch {
            asid,
            batch_dma_off,
            count,
        } => {
            let p = mmu_batch_progress(
                space_set,
                pt_mem,
                dma_ops,
                tlb,
                caller_partition_id,
                asid,
                batch_dma_off,
                count,
            );
            (p.status, p.done, p.resume_vaddr)
        }
        _ => return None,
    };
    Some(HypercallResult::with_outputs(
        HvStatus::try_from(status).unwrap_or(HvStatus::Einval),
        u64::from(done),
        resume_vaddr,
        0,
    ))
}

/// Calls `run` while `active_users` shows that `core_id` runs user code of `partition_id`, so
/// that an event for the partition interrupts it.
///
/// Returns [`hv_abi::UserExitReason::PendingEvent`] without calling `run` if an unmasked event
/// is already pending.
pub fn run_unless_event_pending<S: SharedStateOps + ?Sized>(
    active_users: &ActiveUserTracker,
    core_id: u16,
    partition_id: u16,
    shared: &S,
    run: impl FnOnce() -> Result<hv_abi::UserExitInfo, HvStatus>,
) -> Result<hv_abi::UserExitInfo, HvStatus> {
    struct ActiveUserGuard<'a> {
        tracker: &'a ActiveUserTracker,
        core_id: u16,
        partition_id: u16,
    }
    impl Drop for ActiveUserGuard<'_> {
        fn drop(&mut self) {
            self.tracker.exit_user_asid(self.core_id, self.partition_id);
        }
    }

    if !active_users.try_enter_user_asid(core_id, partition_id, shared)? {
        return Ok(hv_abi::UserExitInfo {
            reason: hv_abi::UserExitReason::PendingEvent as u32,
            vector: 0,
            fault_addr: 0,
            error_code: 0,
        });
    }
    let _guard = ActiveUserGuard {
        tracker: active_users,
        core_id,
        partition_id,
    };
    run()
}

/// Unified hypercall dispatcher enforcing §3.2 caller separation across the
/// full agent ABI (`0..=9`) and Partition 0 ABI (`0x0100..`).
///
/// It has no vCPUs to start, so `StartVcpu` returns [`HvStatus::Enosys`].
#[allow(clippy::type_complexity)]
pub fn dispatch_unified_hypercall<S, M, T, D, U, P, DI, EI, Q, H, N, E>(
    caller_partition_id: u16,
    caller_core_id: u16,
    caller_worker_id: u16,
    regs: &HypercallRegs,
    ctx: &mut UnifiedDispatchCtx<'_, S, M, T, D, U, P, DI, EI, Q, H, N, E>,
) -> HypercallResult
where
    S: SharedStateOps + ?Sized,
    M: PageTableMemory,
    T: TlbInvalidator,
    D: DmaOpReader,
    U: UserRunBackend,
    P: P0MemIo + ?Sized,
    DI: DoorbellIpiSender + ?Sized,
    EI: EventIpiSender + ?Sized,
    Q: QuantumTimerBackend + ?Sized,
    H: HaltCpuBackend + ?Sized,
    N: FnMut() -> u64,
    E: P0ExtensionHandler + ?Sized,
{
    // 1. Strict caller separation BEFORE any call decoding (prevents test-console probing).
    if check_caller_permission(caller_partition_id, regs.rax).is_err() {
        return HypercallResult::status(HvStatus::Eperm);
    }

    // 2. Partition 0 privileged range (>= 0x0100).
    if regs.rax >= P0_CALL_BASE {
        return dispatch_p0_call(
            ctx.map,
            caller_partition_id,
            caller_core_id,
            caller_worker_id,
            ctx.p0_rodata_end,
            regs,
            ctx.agent_shared,
            None,
            ctx.active_users,
            ctx.ack_queues,
            ctx.p0_mem,
            ctx.event_ipi,
            ctx.p0_ext,
            #[cfg(feature = "test-console")]
            ctx.console,
        );
    }

    // 3. Agent ABI range (0..=9); unknown numbers in 10..0x0100 return Enosys.
    let call_nr = match HvCallNumber::try_from(regs.rax) {
        Ok(nr) => nr,
        Err(_) => return HypercallResult::status(HvStatus::Enosys),
    };

    let caller_vcpu = ctx
        .map
        .partition(caller_partition_id)
        .and_then(|slice| caller_core_id.checked_sub(slice.core_id))
        .unwrap_or(0);

    // 4. Shared calls permitted for both Partition 0 and agents: SetTimer (5), PollOrHalt (6).
    let mut tracked_halt = HaltedTrackingCpu {
        inner: ctx.halt_cpu,
        tracker: ctx.active_users,
        shared: ctx.caller_shared,
        partition_id: caller_partition_id,
        vcpu: caller_vcpu,
    };
    if let Some(res) = dispatch_timer_or_halt_call(
        ctx.scheduler,
        caller_partition_id,
        ctx.caller_shared,
        regs,
        ctx.now_fn,
        ctx.timer_backend,
        &mut tracked_halt,
    ) {
        return res;
    }

    // 5. Agent-only calls (0..=4, 7..=9); decode strictly via HvCall::from_raw_regs.
    let call = match HvCall::from_raw_regs(regs.as_raw_args()) {
        Ok(c) => c,
        Err(status) => return HypercallResult::status(status),
    };

    if let Some(res) = dispatch_mmu_call(
        ctx.space_set,
        ctx.pt_mem,
        ctx.dma_ops,
        ctx.tlb,
        caller_partition_id,
        &call,
    ) {
        return res;
    }

    match (call_nr, call) {
        (_, HvCall::RunUserAsid { asid, regs_gpa }) => {
            // Invalid calls return their error even if an event is pending.
            let user_root = match resolve_user_root(
                ctx.space_set,
                ctx.map,
                caller_partition_id,
                asid,
                regs_gpa,
            ) {
                Ok(root) => root,
                Err(status) => return run_user_result_to_hypercall(Err(status)),
            };
            run_user_result_to_hypercall(run_unless_event_pending(
                ctx.active_users,
                caller_core_id,
                caller_partition_id,
                ctx.caller_shared,
                || {
                    run_user_root(
                        ctx.user_run,
                        user_root,
                        regs_gpa,
                        ctx.user_xsave,
                        ctx.xsave_config,
                    )
                },
            ))
        }
        (_, HvCall::DmaNotify { .. }) => dispatch_dma_notify_call(
            ctx.map,
            ctx.doorbells,
            ctx.worker_shared,
            caller_partition_id,
            regs,
            ctx.doorbell_ipi,
        )
        .unwrap_or_else(|| HypercallResult::status(HvStatus::Enosys)),
        (_, HvCall::SnapCommitAck { ack_dma_off }) => match handle_snap_commit_ack(
            ctx.map,
            caller_partition_id,
            ack_dma_off,
            ctx.arena_reader,
            ctx.ack_queues,
            ctx.worker_shared,
            ctx.doorbell_ipi,
        ) {
            Ok(_) => HypercallResult::status(HvStatus::Ok),
            Err(err) => HypercallResult::status(err.into()),
        },
        (_, HvCall::InterruptVcpu { vcpu }) => HypercallResult::status(
            handle_interrupt_vcpu(
                ctx.map,
                caller_partition_id,
                caller_core_id,
                vcpu,
                ctx.agent_shared
                    .get(usize::from(caller_partition_id))
                    .copied()
                    .unwrap_or(&[]),
                ctx.active_users,
                ctx.event_ipi,
            )
            .err()
            .unwrap_or(HvStatus::Ok),
        ),
        _ => HypercallResult::status(HvStatus::Enosys),
    }
}

/// Convenience helper issuing a fixed-mode event-injection IPI through a live
/// [`Lapic`] handle.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn send_event_ipi_via_lapic(
    lapic: &Lapic,
    per_core: &[PerCoreState],
    target_core_id: u16,
) -> Result<(), P0GateError> {
    let mut sender = LapicEventIpiSender::new(lapic, per_core, EVENT_INJECT_IPI_VECTOR)?;
    sender.send_event_ipi(target_core_id)
}

/// Bare-metal external IRQ/IPI `CR3`-switching entry stubs (`0x40`, `0x41`,
/// `0x42`) installed into `[ENTRY_AREA_TRAMPOLINE_VA + EVENT_IRQ_STUB_OFFSET ..]`.
///
/// Mirrors `HV07`'s §3.3 entry contract: unconditionally saves caller `CR3`,
/// switches to `hv_cr3[c]`, copies `ExceptionFrame` (80 B) and
/// `SavedExceptionGprs` (120 B) onto the private stack, swaps user `XSAVE`
/// state via `HV14`'s pure-asm helper before entering Rust, dispatches through
/// the installed [`EventIrqHandler`], and either unwinds into
/// `HV14`'s `cvm_hv_run_user_return` (`UserExitReason::PendingEvent`) or
/// restores user `XSAVE` + `CR3` + GPRs and executes `IRETQ`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use core::arch::global_asm;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hv_abi::HvStatus;

    use super::{
        EVENT_INJECT_IPI_VECTOR, EVENT_IRQ_DOORBELL_STUB_VA, EVENT_IRQ_INJECT_STUB_VA,
        EVENT_IRQ_SHOOTDOWN_STUB_VA, EVENT_IRQ_STUB_MAX_LEN, EVENT_IRQ_STUB_OFFSET,
        EVENT_IRQ_TIMER_STUB_VA,
    };
    use crate::dma_notify::DOORBELL_IPI_VECTOR;
    use crate::entry_area::{Idt, IdtEntry, ENTRY_AREA_META_VA};
    use crate::exceptions::{
        ExceptionFrame, SavedExceptionGprs, CR3_ADDR_MASK, HV_PRIVATE_STACK_NEST_LIMIT,
        STUB_ACTION_RESUME,
    };
    use crate::lapic::LAPIC_TIMER_VECTOR;
    use crate::page_table::is_valid_phys_4k;
    use crate::run_user::arch::{
        abort_user_asid_for_pending_event, cvm_hv_run_user_xsave_restore_rearm,
        cvm_hv_run_user_xsave_save_check,
    };
    use crate::syscall::{META_OFF_HV_CR3, META_OFF_HV_STACK_TOP};

    /// Runtime handler invoked on `hv_cr3[c]` for external vectors `0x40`
    /// (timer), `0x41` (doorbell IPI), and `0x42` (event-injection IPI).
    ///
    /// Return `true` to unwind an interrupted `CPL3` user ASID back to the
    /// kernel/hypervisor with `UserExitReason::PendingEvent`, or `false` to
    /// resume the interrupted context via `IRETQ`. Any LAPIC EOI must be sent
    /// inside this handler before returning.
    pub type EventIrqHandler =
        fn(vector: u8, frame: &ExceptionFrame, gprs: &SavedExceptionGprs) -> bool;

    static EVENT_IRQ_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
    static DEFAULT_IRQ_LAPIC_BASE: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(crate::lapic::LAPIC_DEFAULT_BASE);

    /// Overrides the xAPIC MMIO base used by [`default_event_irq_handler`] for EOI.
    pub fn set_default_irq_lapic_base(mmio_base: u64) {
        DEFAULT_IRQ_LAPIC_BASE.store(mmio_base, Ordering::Release);
    }

    /// Default production handler for external vectors `0x40..=0x42` when no
    /// custom [`EventIrqHandler`] is registered.
    ///
    /// Always issues LAPIC EOI on the configured xAPIC base, and returns `true`
    /// to unwind an interrupted `CPL3` user ASID to `UserExitReason::PendingEvent`
    /// on [`EVENT_INJECT_IPI_VECTOR`] (`0x42`).
    pub fn default_event_irq_handler(
        vector: u8,
        frame: &ExceptionFrame,
        _gprs: &SavedExceptionGprs,
    ) -> bool {
        let base = DEFAULT_IRQ_LAPIC_BASE.load(Ordering::Acquire);
        if base != 0 {
            // Safety: `hv_cr3[c]` maps the configured xAPIC MMIO base RW-, NX, PCD, PWT, U/S=0.
            let lapic = unsafe { crate::lapic::Lapic::from_mmio_base(base) };
            lapic.send_eoi();
        }
        vector == EVENT_INJECT_IPI_VECTOR && frame.from_user == 1
    }

    /// Registers the runtime [`EventIrqHandler`] for vectors `0x40..=0x42`.
    pub fn register_event_irq_handler(handler: EventIrqHandler) {
        EVENT_IRQ_HANDLER.store(handler as *const () as *mut (), Ordering::Release);
    }

    /// Clears any registered [`EventIrqHandler`], reverting to [`default_event_irq_handler`].
    pub fn clear_event_irq_handler() {
        EVENT_IRQ_HANDLER.store(core::ptr::null_mut(), Ordering::Release);
    }

    static TLB_SHOOTDOWN_HOOK: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    /// Registers the bare-metal handler invoked by `HV17`'s entry-area
    /// `CR3`-switching trampoline when `TLB_SHOOTDOWN_VECTOR` (`0xEE`) fires.
    pub fn register_tlb_shootdown_hook(handler: extern "C" fn()) {
        TLB_SHOOTDOWN_HOOK.store(handler as *const () as usize, Ordering::Release);
    }

    /// C-ABI bridge called from [`cvm_hv_event_irq_dispatch_entry`] strictly on
    /// `hv_cr3[c]` after user `XSAVE` state has been swapped safely.
    ///
    /// # Safety
    ///
    /// `frame_ptr` and `gprs_ptr` must point to valid, aligned private-stack copies.
    pub unsafe extern "C" fn cvm_hv_event_irq_dispatch(
        frame_ptr: *const ExceptionFrame,
        gprs_ptr: *const SavedExceptionGprs,
    ) -> u64 {
        let frame = &*frame_ptr;
        let gprs = &*gprs_ptr;
        if frame.vector == u64::from(crate::partition_lifecycle::TLB_SHOOTDOWN_VECTOR) {
            let ptr = TLB_SHOOTDOWN_HOOK.load(Ordering::Acquire);
            if ptr != 0 {
                // Safety: `TLB_SHOOTDOWN_HOOK` stores only `extern "C" fn()` pointers.
                let handler: extern "C" fn() = core::mem::transmute(ptr);
                handler();
            }
            return STUB_ACTION_RESUME;
        }
        let ptr = EVENT_IRQ_HANDLER.load(Ordering::Acquire);
        let should_abort_user = if ptr.is_null() {
            default_event_irq_handler(frame.vector as u8, frame, gprs)
        } else {
            // Safety: EVENT_IRQ_HANDLER stores only EventIrqHandler fn pointers.
            let handler: EventIrqHandler = core::mem::transmute(ptr);
            handler(frame.vector as u8, frame, gprs)
        };
        if should_abort_user {
            abort_user_asid_for_pending_event(frame, gprs);
        }
        STUB_ACTION_RESUME
    }

    global_asm!(
        r#"
        .section .text.event_irq, "ax", @progbits
        .p2align 4
        .global cvm_hv_event_irq_stubs_start
        cvm_hv_event_irq_stubs_start:

        // Fixed 16-byte shims for 0x40 (timer), 0x41 (doorbell), 0x42 (event inject), 0xEE (TLB shootdown).
        .p2align 4
            push 0
            push {vec_timer}
            jmp .Lirq_common
        .p2align 4
            push 0
            push {vec_doorbell}
            jmp .Lirq_common
        .p2align 4
            push 0
            push {vec_inject}
            jmp .Lirq_common
        .p2align 4
            push 0
            push {vec_shootdown}
            jmp .Lirq_common
        .p2align 4

        .Lirq_common:
            push rax
            push rbx
            push rcx
            push rdx
            push rsi
            push rdi
            push rbp
            push r8
            push r9
            push r10
            push r11
            push r12
            push r13
            push r14
            push r15

            mov r12, cr3
            push r12

            mov r13, qword ptr [{meta_hv_cr3}]
            mov cr3, r13

            mov rdi, qword ptr [rsp + 128]      // vector
            mov rsi, qword ptr [rsp + 136]      // error_code (0)
            mov rax, qword ptr [rsp + 152]      // cs
            xor r8d, r8d
            test rax, 3
            jz 1f
            mov r8d, 1
        1:
            mov r14, qword ptr [{meta_hv_stack_top}]
            mov r15, r14
            test r8d, r8d
            jnz 2f
            mov rax, r12
            movabs rcx, {cr3_addr_mask}
            and rax, rcx
            cmp rax, r13
            jne 2f
            cmp rsp, r14
            jae 2f
            mov rax, r14
            sub rax, rsp
            cmp rax, {hv_stack_nest_limit}
            jae 2f
            mov r15, rsp
        2:
            sub r15, 208
            and r15, -16

            // Copy ExceptionFrame (80 B) to [r15 + 0..80).
            mov qword ptr [r15 + 0],  rdi
            mov qword ptr [r15 + 8],  rsi
            mov rax, qword ptr [rsp + 144]      // rip
            mov qword ptr [r15 + 16], rax
            mov rax, qword ptr [rsp + 152]      // cs
            mov qword ptr [r15 + 24], rax
            mov rax, qword ptr [rsp + 160]      // rflags
            mov qword ptr [r15 + 32], rax
            mov rax, qword ptr [rsp + 168]      // rsp
            mov qword ptr [r15 + 40], rax
            mov rax, qword ptr [rsp + 176]      // ss
            mov qword ptr [r15 + 48], rax
            mov qword ptr [r15 + 56], 0         // cr2
            mov qword ptr [r15 + 64], r12       // saved_cr3
            mov qword ptr [r15 + 72], r8        // from_user

            // Copy SavedExceptionGprs (15 qwords) to [r15 + 80..200).
            xor ecx, ecx
        4:
            mov rax, qword ptr [rsp + rcx*8 + 8]
            mov qword ptr [r15 + rcx*8 + 80], rax
            inc ecx
            cmp ecx, 15
            jne 4b

            mov rbx, rsp                        // callee-saved IRQ stack ptr
            mov rsp, r15                        // 16-byte aligned private stack
            mov rdi, r15
            lea rsi, [r15 + 80]
            cld
            call qword ptr [rip + cvm_hv_event_irq_dispatch_slot]

            mov rsp, rbx
            pop r12
            mov cr3, r12

            pop r15
            pop r14
            pop r13
            pop r12
            pop r11
            pop r10
            pop r9
            pop r8
            pop rbp
            pop rdi
            pop rsi
            pop rdx
            pop rcx
            pop rbx
            pop rax
            add rsp, 16
            iretq

            .p2align 3
        .global cvm_hv_event_irq_dispatch_slot
        cvm_hv_event_irq_dispatch_slot:
            .quad 0
        .global cvm_hv_event_irq_stubs_end
        cvm_hv_event_irq_stubs_end:

        .section .text.event_irq_entry, "ax", @progbits
        .p2align 4
        .global cvm_hv_event_irq_dispatch_entry
        cvm_hv_event_irq_dispatch_entry:
            // Runs strictly on hv_cr3[c] with IF = 0.
            // Saves user XSAVE before Rust runs, and restores/re-arms on resume.
            push r12
            push r13
            push r14
            mov r12, rdi
            mov r13, rsi
            call {xsave_save_check}
            mov r14, rax
            mov rdi, r12
            mov rsi, r13
            call {irq_dispatch}
            test r14, r14
            jz 1f
            cmp rax, {stub_action_resume}
            jne 1f
            call {xsave_restore_rearm}
        1:
            pop r14
            pop r13
            pop r12
            ret
        "#,
        vec_timer = const LAPIC_TIMER_VECTOR as u64,
        vec_doorbell = const DOORBELL_IPI_VECTOR as u64,
        vec_inject = const EVENT_INJECT_IPI_VECTOR as u64,
        vec_shootdown = const crate::partition_lifecycle::TLB_SHOOTDOWN_VECTOR as u64,
        meta_hv_cr3 = const (ENTRY_AREA_META_VA + META_OFF_HV_CR3 as u64) as i32,
        meta_hv_stack_top = const (ENTRY_AREA_META_VA + META_OFF_HV_STACK_TOP as u64) as i32,
        cr3_addr_mask = const CR3_ADDR_MASK,
        hv_stack_nest_limit = const HV_PRIVATE_STACK_NEST_LIMIT,
        stub_action_resume = const STUB_ACTION_RESUME,
        xsave_save_check = sym cvm_hv_run_user_xsave_save_check,
        xsave_restore_rearm = sym cvm_hv_run_user_xsave_restore_rearm,
        irq_dispatch = sym cvm_hv_event_irq_dispatch,
    );

    extern "C" {
        static cvm_hv_event_irq_stubs_start: u8;
        static cvm_hv_event_irq_dispatch_slot: u8;
        static cvm_hv_event_irq_stubs_end: u8;
        fn cvm_hv_event_irq_dispatch_entry();
    }

    /// Returns the raw assembled `HV17` external IRQ/IPI stub bytes.
    #[must_use]
    pub fn event_irq_stub_bytes() -> &'static [u8] {
        let start = core::ptr::addr_of!(cvm_hv_event_irq_stubs_start) as usize;
        let end = core::ptr::addr_of!(cvm_hv_event_irq_stubs_end) as usize;
        let len = end.checked_sub(start).expect("event IRQ stub end < start");
        // Safety: symbols bracket immutable `.text.event_irq` bytes.
        unsafe { core::slice::from_raw_parts(start as *const u8, len) }
    }

    /// Copies the `HV17` external IRQ/IPI stubs into
    /// `trampoline_direct_va + EVENT_IRQ_STUB_OFFSET`, patches the indirect
    /// dispatch slot, and ensures no overlap with `HV14` or `HV07`.
    ///
    /// # Safety
    ///
    /// `trampoline_direct_va` must point to the exclusively owned, writable,
    /// 4 KiB-aligned backing frame mapped at `ENTRY_AREA_TRAMPOLINE_VA` (`R-X`).
    pub unsafe fn install_event_irq_stubs(trampoline_direct_va: u64) -> Result<(), HvStatus> {
        if trampoline_direct_va == 0 || !is_valid_phys_4k(trampoline_direct_va) {
            return Err(HvStatus::Einval);
        }
        let run_user_len = crate::run_user::arch::run_user_trampoline_bytes().len();
        if crate::run_user::RUN_USER_STUB_OFFSET + run_user_len > EVENT_IRQ_STUB_OFFSET {
            return Err(HvStatus::Einval);
        }
        let code = event_irq_stub_bytes();
        if code.is_empty() || code.len() > EVENT_IRQ_STUB_MAX_LEN {
            return Err(HvStatus::Einval);
        }
        let dst = (trampoline_direct_va as *mut u8).add(EVENT_IRQ_STUB_OFFSET);
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());

        let start = core::ptr::addr_of!(cvm_hv_event_irq_stubs_start) as usize;
        let slot_off = (core::ptr::addr_of!(cvm_hv_event_irq_dispatch_slot) as usize)
            .checked_sub(start)
            .ok_or(HvStatus::Einval)?;
        let entry_addr = cvm_hv_event_irq_dispatch_entry as *const () as usize as u64;
        core::ptr::write(dst.add(slot_off) as *mut u64, entry_addr);
        Ok(())
    }

    /// Installs `DPL = 0` 64-bit interrupt gates for `LAPIC_TIMER_VECTOR` (`0x40`),
    /// `DOORBELL_IPI_VECTOR` (`0x41`), and `EVENT_INJECT_IPI_VECTOR` (`0x42`)
    /// pointing to `HV17`'s entry-area stubs.
    pub fn install_event_irq_gates(idt: &mut Idt) {
        idt.entries[usize::from(LAPIC_TIMER_VECTOR)] =
            IdtEntry::interrupt_gate(EVENT_IRQ_TIMER_STUB_VA, 0);
        idt.entries[usize::from(DOORBELL_IPI_VECTOR)] =
            IdtEntry::interrupt_gate(EVENT_IRQ_DOORBELL_STUB_VA, 0);
        idt.entries[usize::from(EVENT_INJECT_IPI_VECTOR)] =
            IdtEntry::interrupt_gate(EVENT_IRQ_INJECT_STUB_VA, 0);
        idt.entries[usize::from(crate::partition_lifecycle::TLB_SHOOTDOWN_VECTOR)] =
            IdtEntry::interrupt_gate(EVENT_IRQ_SHOOTDOWN_STUB_VA, 0);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, VecDeque};
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{
        P0CallNumber, EV_ALL_VALID, EV_SNAP_DOORBELL, EV_TIMER, EV_VIRTIO_BLK, EV_VIRTIO_NET,
        P0_EV_AGENT_DOORBELL, P0_EV_TIMER, PAGE_SIZE, SNAP_ACK_TAG, SNAP_BLKPTR_LEN,
        SNAP_LINEAGE_ID_LEN, SNAP_RELEASE_TAG, USER_VA_LIMIT,
    };

    use super::*;
    use crate::address_space::{split_code_data_prot, P0ProtLayout};
    use crate::entry_area::{build_entry_area_pdpt, EntryAreaFrames};
    use crate::events_timer::{halt_until, AtomicVcpuSharedState, PollOrHaltOutcome, MAX_HALT_NS};
    use crate::lapic::{ICR_DELIVERY_FIXED, ICR_LEVEL_ASSERT, ICR_TRIGGER_EDGE};
    use crate::mmu_map::InvpcidDescriptor;
    use crate::mmu_map::InvpcidKind;
    use crate::page_table::{FrameId, ENTRIES_PER_TABLE};
    use crate::partition_map::{
        HpaRange, PartitionSlice, PtFramePool, AGENT_DMA_ARENA_SIZE, AGENT_FIXED_KERNEL_MEM,
    };
    use crate::run_user::UserExitTrap;
    use crate::scheduler::HOST_QUANTUM_NS;
    use crate::smp::CoreState;

    const BASE_HPA: u64 = 0x1000_0000;
    const P0_RAM_SIZE: u64 = 16 * 1024 * 1024;
    const AGENT_RAM_SIZE: u64 = 48 * 1024 * 1024;

    fn test_map_two_agents() -> StaticPartitionMap {
        use crate::partition_map::MAX_PARTITIONS;
        let p0_base = BASE_HPA + 32 * 1024 * 1024;
        let a1_base = p0_base + P0_RAM_SIZE;
        let a2_base = a1_base + AGENT_RAM_SIZE;
        let mut p0_worker_cores = [0u16; MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;
        p0_worker_cores[1] = 1;
        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(p0_base, P0_RAM_SIZE),
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            kernel_typed_len: 0,
            dma_offset: 0,
            pt_quota_frames: 128,
        });
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(a1_base, AGENT_RAM_SIZE),
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            pt_quota_frames: 128,
        });
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(a2_base, AGENT_RAM_SIZE),
            core_id: 3,
            vcpu_count: 1,
            p0_worker_id: 1,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            pt_quota_frames: 128,
        });
        let map = StaticPartitionMap {
            hv_reserved: HpaRange::new(BASE_HPA, 8 * 1024 * 1024),
            swiotlb: HpaRange::new(BASE_HPA + 8 * 1024 * 1024, 8 * 1024 * 1024),
            pt_pool: PtFramePool::new(HpaRange::new(BASE_HPA + 16 * 1024 * 1024, 16 * 1024 * 1024)),
            p0_worker_cores,
            p0_worker_count: 2,
            total_cores: 4,
            partitions,
            partition_count: 3,
        };
        map.validate().expect("valid test map");
        map
    }

    struct MockEventIpi(Vec<u16>);
    impl EventIpiSender for MockEventIpi {
        fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
            self.0.push(target_core_id);
            Ok(())
        }
    }

    struct MockDoorbellIpi(Vec<u16>);
    impl DoorbellIpiSender for MockDoorbellIpi {
        fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
            self.0.push(target_core_id);
            Ok(())
        }
    }

    struct MockArena {
        data: Vec<u8>,
        reads: RefCell<usize>,
        mutate_after_first_read: bool,
    }
    impl MockArena {
        fn new() -> Self {
            Self {
                data: vec![0u8; SNAP_CTRL_G2P_DATA.end()],
                reads: RefCell::new(0),
                mutate_after_first_read: false,
            }
        }
        fn write_at(&mut self, off: usize, bytes: &[u8]) {
            self.data[off..off + bytes.len()].copy_from_slice(bytes);
        }
    }
    impl DmaArenaReader for MockArena {
        fn copy_arena_bytes(&self, arena_offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
            let end = arena_offset
                .checked_add(dst.len())
                .ok_or(HvStatus::Einval)?;
            let slice = self.data.get(arena_offset..end).ok_or(HvStatus::Einval)?;
            dst.copy_from_slice(slice);
            *self.reads.borrow_mut() += 1;
            let _ = self.mutate_after_first_read;
            Ok(())
        }
    }

    struct MockP0Mem {
        ram: Vec<u8>,
    }
    impl MockP0Mem {
        fn new(size: usize) -> Self {
            Self {
                ram: vec![0u8; size],
            }
        }
    }
    impl P0MemIo for MockP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            let slice = self.ram.get(start..end).ok_or(HvStatus::Efault)?;
            dst.copy_from_slice(slice);
            Ok(())
        }
        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            let slice = self.ram.get_mut(start..end).ok_or(HvStatus::Efault)?;
            slice.copy_from_slice(src);
            Ok(())
        }
    }

    #[cfg(feature = "test-console")]
    struct MockConsole(Vec<(u16, Vec<u8>)>);
    #[cfg(feature = "test-console")]
    impl ConsoleSink for MockConsole {
        fn write_console(&mut self, agent_partition: u16, bytes: &[u8]) -> Result<(), HvStatus> {
            self.0.push((agent_partition, bytes.to_vec()));
            Ok(())
        }
    }

    struct MockIcr {
        low: RefCell<u32>,
        high: RefCell<u32>,
    }
    impl IcrAccess for MockIcr {
        fn read_reg(&self, _offset: u32) -> u32 {
            0
        }
        fn write_reg(&self, offset: u32, value: u32) {
            if offset == crate::lapic::LAPIC_REG_ICR_HIGH {
                *self.high.borrow_mut() = value;
            } else if offset == crate::lapic::LAPIC_REG_ICR_LOW {
                *self.low.borrow_mut() = value;
            }
        }
    }

    #[test]
    fn caller_check_blocks_agents_uniformly_and_blocks_p0_agent_calls() {
        // Every non-P0 caller attempting any call >= 0x0100 (including 0x0106 and 0xFFFF)
        // gets Eperm uniformly regardless of whether `test-console` is enabled.
        for caller in [1u16, 2, 64] {
            for call_nr in [
                0x0100u64, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0xFFFF,
            ] {
                assert_eq!(
                    check_caller_permission(caller, call_nr),
                    Err(HvStatus::Eperm),
                    "agent {caller} call {call_nr:#x} must be Eperm"
                );
            }
        }
        // Partition 0 blocked from agent-only calls (0..=4, 7..=9).
        for call_nr in [0u64, 1, 2, 3, 4, 7, 8, 9] {
            assert_eq!(check_caller_permission(0, call_nr), Err(HvStatus::Eperm));
        }
        // Partition 0 allowed SetTimer (5), PollOrHalt (6), and >= 0x0100.
        for call_nr in [5u64, 6, 0x0100, 0x0101, 0x0104, 0x0106] {
            assert_eq!(check_caller_permission(0, call_nr), Ok(()));
        }
        // Agent allowed 0..=9.
        for call_nr in 0u64..=9 {
            assert_eq!(check_caller_permission(1, call_nr), Ok(()));
        }
    }

    #[test]
    fn dispatch_p0_call_rejects_agents_before_decoding_even_for_0x0106() {
        let map = test_map_two_agents();
        let a1 = AtomicVcpuSharedState::new();
        let agent_shared: [&[&AtomicVcpuSharedState]; 2] = [&[], &[&a1]];
        let active = ActiveUserTracker::new();
        let queues = SnapAckQueueTable::new();
        let mut p0_mem = MockP0Mem::new(4096);
        let mut ipi = MockEventIpi(Vec::new());
        let mut ext = NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = MockConsole(Vec::new());

        for call_nr in [
            0x0100u64, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0199,
        ] {
            let regs = HypercallRegs {
                rax: call_nr,
                rdi: 0xDEAD_BEEF_DEAD_BEEF, // garbage args must NOT produce Einval
                rsi: 0xFFFF,
                rdx: 0xFFFF,
                r10: 0xFFFF,
                ..HypercallRegs::default()
            };
            let res = dispatch_p0_call(
                &map,
                1,
                2,
                0,
                0x100,
                &regs,
                &agent_shared,
                None,
                &active,
                &queues,
                &mut p0_mem,
                &mut ipi,
                &mut ext,
                #[cfg(feature = "test-console")]
                &mut console,
            );
            assert_eq!(res, HypercallResult::status(HvStatus::Eperm));
        }
        assert!(ipi.0.is_empty());
        assert_eq!(a1.load_pending_events(Ordering::Acquire), 0);

        // Partition 0 calling 0x0106 gets Enosys when `test-console` is disabled.
        #[cfg(not(feature = "test-console"))]
        {
            let regs = HypercallRegs {
                rax: 0x0106,
                rdi: 1,
                rsi: 0,
                rdx: 0,
                ..HypercallRegs::default()
            };
            let res = dispatch_p0_call(
                &map,
                0,
                0,
                0,
                0x100,
                &regs,
                &agent_shared,
                None,
                &active,
                &queues,
                &mut p0_mem,
                &mut ipi,
                &mut ext,
            );
            assert_eq!(res, HypercallResult::status(HvStatus::Enosys));
        }
    }

    #[test]
    fn events_go_to_one_vcpu() {
        let mut map = test_map_two_agents();
        map.partitions[1].as_mut().unwrap().vcpu_count = 2;
        map.partitions[2].as_mut().unwrap().core_id = 4;
        map.total_cores = 5;
        map.validate().unwrap();
        let states = [const { AtomicVcpuSharedState::new() }; 2];
        let shared = states.each_ref();
        let pending = |vcpu: usize| states[vcpu].swap_pending_events(0, Ordering::AcqRel);
        let active = ActiveUserTracker::new();
        let mut ipi = MockEventIpi(Vec::new());
        // vCPU 0 runs user code on core 2, and vCPU 1 waits on core 3.
        assert!(active.try_enter_user_asid(2, 1, &states[0]).unwrap());
        active.mark_halted(1, 1);

        // A device event goes to the vCPU that the guest chose, and to vCPU 0 if there is none.
        for (chosen, vcpu) in [(0, 0), (1, 1), (2, 0), (u32::MAX, 0)] {
            states[0].set_device_event_vcpu(chosen);
            let out = handle_inject_agent_event(
                &map,
                0,
                0,
                1,
                EV_VIRTIO_BLK,
                &shared,
                None,
                &active,
                &mut ipi,
            )
            .unwrap();
            assert!(out.ipi_sent);
            assert_eq!(out.interrupted_user_asid, vcpu == 0);
            assert_eq!(out.woke_halted, vcpu == 1);
            assert_eq!(out.target_core_id, 2 + vcpu as u16);
            assert_eq!(pending(vcpu), EV_VIRTIO_BLK);
            assert_eq!(pending(1 - vcpu), 0);
        }
        assert_eq!(ipi.0, [2, 3, 2, 2]);

        // A vCPU interrupts another one.
        ipi.0.clear();
        let mut interrupt = |caller_core, vcpu| {
            handle_interrupt_vcpu(&map, 1, caller_core, vcpu, &shared, &active, &mut ipi)
        };
        assert_eq!(interrupt(2, 1), Ok(()));
        assert_eq!([pending(0), pending(1)], [0, EV_VCPU]);
        // It gets no interrupt if it looks at its events anyway, before it runs user code or halts.
        active.clear_halted(1, 1);
        assert_eq!(interrupt(2, 1), Ok(()));
        assert_eq!([pending(0), pending(1)], [0, EV_VCPU]);
        assert_eq!(interrupt(2, 2), Err(HvStatus::Einval));
        assert_eq!(ipi.0, [3]);

        // A vCPU that runs user code must get the interrupt, even if the local APIC is busy.
        states[0].swap_pending_events(0, Ordering::AcqRel);
        for busy in [
            P0GateError::Lapic(LapicError::IcrDeliveryTimeout),
            DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout).into(),
        ] {
            let mut results = VecDeque::from([Err(busy), Err(busy), Ok(())]);
            let mut ipi = ScriptedEventIpi(&mut results);
            let status = handle_interrupt_vcpu(&map, 1, 3, 0, &shared, &active, &mut ipi);
            assert_eq!((status, results.len()), (Ok(()), 0));
            assert_eq!(pending(0), EV_VCPU);
        }

        // Partition 0 has just one vCPU, and agent 2 can't reach those of agent 1.
        let status = handle_interrupt_vcpu(&map, 0, 0, 0, &shared, &active, &mut ipi);
        assert_eq!(status, Err(HvStatus::Eperm));
        let status = handle_interrupt_vcpu(&map, 2, 4, 1, &shared, &active, &mut ipi);
        assert_eq!(status, Err(HvStatus::Einval));
    }

    #[test]
    fn inject_agent_event_interrupts_running_user_asid_cross_and_same_core() {
        let map = test_map_two_agents();
        let a1 = AtomicVcpuSharedState::new();
        let active = ActiveUserTracker::new();
        let mut ipi = MockEventIpi(Vec::new());

        // 1. Agent 1 running user ASID on core 2, unmasked -> cross-core IPI sent.
        assert!(active.try_enter_user_asid(2, 1, &a1).unwrap());
        let out = handle_inject_agent_event(
            &map,
            0,
            0,
            1,
            EV_VIRTIO_BLK,
            &[&a1],
            None,
            &active,
            &mut ipi,
        )
        .unwrap();
        assert!(out.interrupted_user_asid);
        assert!(out.ipi_sent);
        assert_eq!(out.target_core_id, 2);
        assert_eq!(out.pending_events, EV_VIRTIO_BLK);
        assert_eq!(ipi.0, vec![2]);
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);

        // 2. Trying to re-enter user ASID while unmasked event is pending fails fast!
        active.exit_user_asid(2, 1);
        assert!(!active.try_enter_user_asid(2, 1, &a1).unwrap());
        assert_eq!(active.active_partition(2), 0);

        // 3. Same-core injection sets local interrupt flag with zero IPI.
        a1.swap_pending_events(0, Ordering::AcqRel);
        ipi.0.clear();
        assert!(active.try_enter_user_asid(2, 1, &a1).unwrap());
        let out = handle_inject_agent_event(
            &map,
            0,
            2, // same core as agent 1
            1,
            EV_VIRTIO_NET,
            &[&a1],
            None,
            &active,
            &mut ipi,
        )
        .unwrap();
        assert!(out.interrupted_user_asid);
        assert!(!out.ipi_sent);
        assert!(ipi.0.is_empty());
        assert!(active.take_local_interrupt(2));
        assert!(!active.take_local_interrupt(2));

        // 4. Masked event latches pending_events without interrupting or sending IPI.
        a1.swap_pending_events(0, Ordering::AcqRel);
        a1.set_evt_masked(true);
        let out = handle_inject_agent_event(
            &map,
            0,
            0,
            1,
            EV_SNAP_DOORBELL,
            &[&a1],
            None,
            &active,
            &mut ipi,
        )
        .unwrap();
        assert!(!out.interrupted_user_asid);
        assert!(!out.ipi_sent);
        assert!(ipi.0.is_empty());
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_SNAP_DOORBELL);

        // 5. Rejects invalid target, non-P0 caller, and invalid event mask.
        assert_eq!(
            handle_inject_agent_event(&map, 1, 2, 2, EV_TIMER, &[&a1], None, &active, &mut ipi),
            Err(P0GateError::NotPartition0 {
                caller_partition_id: 1
            })
        );
        assert_eq!(
            handle_inject_agent_event(&map, 0, 0, 0, EV_TIMER, &[&a1], None, &active, &mut ipi),
            Err(P0GateError::InvalidAgentPartition { partition_id: 0 })
        );
        assert_eq!(
            handle_inject_agent_event(
                &map,
                0,
                0,
                1,
                EV_ALL_VALID | (1 << 31),
                &[&a1],
                None,
                &active,
                &mut ipi
            ),
            Err(P0GateError::InvalidEventMask {
                mask: EV_ALL_VALID | (1 << 31),
                valid: EV_ALL_VALID
            })
        );

        // 6. Scheduler-integrated injection flushes buffered scheduler bits too.
        a1.swap_pending_events(0, Ordering::AcqRel);
        a1.set_evt_masked(false);
        let mut sched = CoreScheduler::new(2);
        sched.register(1).unwrap();
        sched.start(1000).unwrap();
        let out = handle_inject_agent_event(
            &map,
            0,
            0,
            1,
            EV_TIMER,
            &[&a1],
            Some(&mut sched),
            &active,
            &mut ipi,
        )
        .unwrap();
        assert!(out.interrupted_user_asid);
        assert!(out.ipi_sent);
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_TIMER);
    }

    #[test]
    fn snap_commit_ack_validates_enqueues_notifies_and_drains() {
        let map = test_map_two_agents();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let queues = SnapAckQueueTable::new();
        let mut ipi = MockDoorbellIpi(Vec::new());
        let mut arena = MockArena::new();

        let ack = SnapAck::committed([0x11; SNAP_LINEAGE_ID_LEN], 42, 7, [0xAB; SNAP_BLKPTR_LEN]);
        let encoded = ack.encode().unwrap();
        let slot_off = SNAP_CTRL_G2P_DATA.offset;
        arena.write_at(slot_off, &encoded);

        // Sleeping worker -> P0_EV_SNAP_ACK raised + doorbell IPI sent.
        let out = handle_snap_commit_ack(
            &map,
            1,
            slot_off as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert_eq!(out.worker_id, 0);
        assert_eq!(out.target_core_id, 0);
        assert_eq!(out.ack, ack);
        assert!(out.ipi_sent);
        assert_eq!(ipi.0, vec![0]);
        assert_eq!(w0.load_pending_events(Ordering::Acquire), P0_EV_SNAP_ACK);
        assert_eq!(w1.load_pending_events(Ordering::Acquire), 0);

        // Polling worker -> P0_EV_SNAP_ACK raised, IPI elided.
        w1.store_poll_active(true);
        ipi.0.clear();
        let slot_off_2 = slot_off + SNAP_CTRL_G2P_SLOT_SIZE;
        arena.write_at(slot_off_2, &SnapAck::skipped([0x22; 16]).encode().unwrap());
        let out2 = handle_snap_commit_ack(
            &map,
            2,
            slot_off_2 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert_eq!(out2.worker_id, 1);
        assert!(!out2.ipi_sent);
        assert!(ipi.0.is_empty());
        assert_eq!(w1.load_pending_events(Ordering::Acquire), P0_EV_SNAP_ACK);

        // Partition 0 caller rejected with Eperm.
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(
                    &map,
                    0,
                    slot_off as u32,
                    &arena,
                    &queues,
                    &worker_shared,
                    &mut ipi,
                )
                .unwrap_err()
            ),
            HvStatus::Eperm
        );

        // Unaligned, out-of-ring, and malformed SnapAck rejected with Einval.
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(
                    &map,
                    1,
                    (slot_off + 64) as u32,
                    &arena,
                    &queues,
                    &worker_shared,
                    &mut ipi,
                )
                .unwrap_err()
            ),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(&map, 1, 0, &arena, &queues, &worker_shared, &mut ipi)
                    .unwrap_err()
            ),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(
                    &map,
                    1,
                    SNAP_CTRL_G2P_DATA.end() as u32,
                    &arena,
                    &queues,
                    &worker_shared,
                    &mut ipi,
                )
                .unwrap_err()
            ),
            HvStatus::Einval
        );
        let mut bad = encoded;
        bad[0] = SNAP_RELEASE_TAG; // wrong tag
        arena.write_at(slot_off, &bad);
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(
                    &map,
                    1,
                    slot_off as u32,
                    &arena,
                    &queues,
                    &worker_shared,
                    &mut ipi,
                )
                .unwrap_err()
            ),
            HvStatus::Einval
        );
        let mut bad_tag = encoded;
        bad_tag[0] = SNAP_ACK_TAG;
        bad_tag[2] = 0xFF; // nonzero reserved byte
        arena.write_at(slot_off, &bad_tag);
        assert_eq!(
            HvStatus::from(
                handle_snap_commit_ack(
                    &map,
                    1,
                    slot_off as u32,
                    &arena,
                    &queues,
                    &worker_shared,
                    &mut ipi,
                )
                .unwrap_err()
            ),
            HvStatus::Einval
        );

        // Drain via PollSnapCommitAcks (rejecting writes below p0_rodata_end = 0x100).
        let mut p0_mem = MockP0Mem::new(4096);
        assert_eq!(
            HvStatus::from(
                handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0, 4, &queues, &mut p0_mem)
                    .unwrap_err()
            ),
            HvStatus::Einval
        );
        assert_eq!(
            HvStatus::from(
                handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0xF8, 4, &queues, &mut p0_mem)
                    .unwrap_err()
            ),
            HvStatus::Einval
        );
        let count = handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut p0_mem)
            .unwrap();
        assert_eq!(count, 1);
        let got = &p0_mem.ram[0x100..0x108];
        assert_eq!(u16::from_le_bytes([got[0], got[1]]), 1);
        assert_eq!(u16::from_le_bytes([got[2], got[3]]), 0);
        assert_eq!(
            u32::from_le_bytes([got[4], got[5], got[6], got[7]]),
            slot_off as u32
        );
        assert_eq!(
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut p0_mem)
                .unwrap(),
            0
        );
        // Non-P0 rejected.
        assert_eq!(
            HvStatus::from(
                handle_poll_snap_commit_acks(&map, 1, 0, 0x100, 0x100, 4, &queues, &mut p0_mem)
                    .unwrap_err()
            ),
            HvStatus::Eperm
        );
    }

    #[test]
    fn snap_ack_bitmap_coalesces_spam_prevents_starvation_and_ipi_storm() {
        let mut map = test_map_two_agents();
        // Put both agent 1 and agent 2 on worker 0 so agent 1 spamming would
        // previously starve agent 2 in the shared FIFO.
        map.partitions[2].as_mut().unwrap().p0_worker_id = 0;

        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let queues = SnapAckQueueTable::new();
        let mut ipi = MockDoorbellIpi(Vec::new());
        let mut arena = MockArena::new();
        let slot0 = SNAP_CTRL_G2P_DATA.offset;
        let slot1 = slot0 + SNAP_CTRL_G2P_SLOT_SIZE;
        let encoded = SnapAck::skipped([0x11; 16]).encode().unwrap();
        arena.write_at(slot0, &encoded);
        arena.write_at(slot1, &encoded);

        // Agent 1 spams the same valid slot 200 times: all return Ok, only 1 IPI sent!
        for i in 0..200 {
            let out = handle_snap_commit_ack(
                &map,
                1,
                slot0 as u32,
                &arena,
                &queues,
                &worker_shared,
                &mut ipi,
            )
            .unwrap();
            assert_eq!(out.ipi_sent, i == 0);
        }
        // Agent 1 adds a second distinct slot while slot 0 is still un-drained:
        // triggers a 0 -> 1 transition for slot 1 (preventing lost wakeup between
        // peek_into and consume_notices), while repeating slot 1 is suppressed.
        let out_s1 = handle_snap_commit_ack(
            &map,
            1,
            slot1 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(out_s1.ipi_sent);
        let out_s1_dup = handle_snap_commit_ack(
            &map,
            1,
            slot1 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(!out_s1_dup.ipi_sent);
        assert_eq!(ipi.0, vec![0, 0]);

        // Agent 2 is NEVER starved and gets its own 0 -> 1 slot IPI.
        let out_a2 = handle_snap_commit_ack(
            &map,
            2,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(out_a2.ipi_sent);
        assert_eq!(ipi.0, vec![0, 0, 0]);

        // Drain synthesizes exactly 3 distinct (agent, slot) notices in order.
        let mut p0_mem = MockP0Mem::new(4096);
        let got = handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 8, &queues, &mut p0_mem)
            .unwrap();
        assert_eq!(got, 3);
        let mut parsed = Vec::new();
        for i in 0..3 {
            let b = &p0_mem.ram[0x100 + i * 8..0x100 + (i + 1) * 8];
            parsed.push((
                u16::from_le_bytes([b[0], b[1]]),
                u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            ));
        }
        assert_eq!(
            parsed,
            vec![(1, slot0 as u32), (1, slot1 as u32), (2, slot0 as u32)]
        );
        assert!(queues.queue(0).unwrap().is_empty());

        // After draining to 0, a new SnapCommitAck triggers a fresh 0 -> 1 IPI.
        ipi.0.clear();
        let out_again = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(out_again.ipi_sent);
        assert_eq!(ipi.0, vec![0]);
    }

    #[test]
    fn snap_ack_interleaved_slot_between_peek_and_consume_never_loses_wakeup() {
        let map = test_map_two_agents();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let queues = SnapAckQueueTable::new();
        let q0 = queues.queue(0).unwrap();
        let mut ipi = MockDoorbellIpi(Vec::new());
        let mut arena = MockArena::new();
        let slot0 = SNAP_CTRL_G2P_DATA.offset;
        let slot1 = slot0 + SNAP_CTRL_G2P_SLOT_SIZE;
        let encoded = SnapAck::skipped([0x33; 16]).encode().unwrap();
        arena.write_at(slot0, &encoded);
        arena.write_at(slot1, &encoded);

        // 1. Agent 1 submits slot 0 -> raises P0_EV_SNAP_ACK and sends IPI.
        let out0 = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(out0.ipi_sent);
        assert_eq!(w0.load_pending_events(Ordering::Acquire), P0_EV_SNAP_ACK);

        // 2. P0 wakes and clears P0_EV_SNAP_ACK, then peeks [slot 0].
        assert_eq!(w0.swap_pending_events(0, Ordering::AcqRel), P0_EV_SNAP_ACK);
        let mut peeked = [SnapCommitAckNotice::default(); 4];
        let n = q0.peek_into(&mut peeked);
        assert_eq!(n, 1);
        assert_eq!(peeked[0].ack_dma_off, slot0 as u32);

        // 3. Before P0 consumes [slot 0], Agent 1 submits slot 1!
        ipi.0.clear();
        let out1 = handle_snap_commit_ack(
            &map,
            1,
            slot1 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut ipi,
        )
        .unwrap();
        assert!(
            out1.ipi_sent,
            "new slot 1 must raise doorbell IPI even while slot 0 is un-consumed"
        );
        assert_eq!(ipi.0, vec![0]);
        assert_eq!(w0.load_pending_events(Ordering::Acquire), P0_EV_SNAP_ACK);

        // 4. P0 consumes only [slot 0]: slot 1 remains intact and pending_agents stays set.
        assert_eq!(q0.consume_notices(&peeked[..n]), 1);
        assert_eq!(q0.len(), 1);
        assert!(!q0.is_empty());

        // 5. Next PollSnapCommitAcks drains slot 1 cleanly; queue is now empty.
        let mut p0_mem = MockP0Mem::new(4096);
        let got = handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut p0_mem)
            .unwrap();
        assert_eq!(got, 1);
        let b = &p0_mem.ram[0x100..0x108];
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 1);
        assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), slot1 as u32);
        assert!(q0.is_empty());
    }

    /// Returns these results in turn.
    struct ScriptedEventIpi<'a>(&'a mut VecDeque<Result<(), P0GateError>>);
    impl EventIpiSender for ScriptedEventIpi<'_> {
        fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
            self.0.pop_front().expect("no more interrupts")
        }
    }

    struct FailingEventIpi;
    impl EventIpiSender for FailingEventIpi {
        fn send_event_ipi(&mut self, _target_core_id: u16) -> Result<(), P0GateError> {
            Err(P0GateError::Lapic(LapicError::IcrDeliveryTimeout))
        }
    }

    struct FailingDoorbellIpi;
    impl DoorbellIpiSender for FailingDoorbellIpi {
        fn send_doorbell_ipi(&mut self, _target_core_id: u16) -> Result<(), DmaNotifyError> {
            Err(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout))
        }
    }

    #[test]
    fn a_halted_agent_gets_an_event_without_an_interrupt() {
        let map = test_map_two_agents();
        let (a1, active) = (AtomicVcpuSharedState::new(), ActiveUserTracker::new());
        let (now_ns, halts) = (Cell::new(5_000), Cell::new(0));
        let has_event = || a1.load_pending_events(Ordering::Acquire) != 0;
        halt_until(
            None,
            || now_ns.get(),
            has_event,
            |now, at| {
                assert_eq!(now, now_ns.get());
                halts.set(halts.get() + 1);
                active.mark_halted(1, 0);
                // The event comes after the last look for one. The first interrupt fails, so
                // only the timer wakes the core.
                if halts.get() == 2 {
                    let out = handle_inject_agent_event(
                        &map,
                        0,
                        0,
                        1,
                        EV_VIRTIO_BLK,
                        &[&a1],
                        None,
                        &active,
                        &mut FailingEventIpi,
                    )
                    .unwrap();
                    assert!(out.woke_halted && !out.ipi_sent);
                }
                now_ns.set(at);
                active.clear_halted(1, 0);
            },
        );
        assert_eq!(halts.get(), 2);
        assert_eq!(now_ns.get(), 5_000 + 2 * MAX_HALT_NS);

        // A guest's own timer ends the halt at its time.
        a1.swap_pending_events(0, Ordering::AcqRel);
        let until_ns = now_ns.get() + MAX_HALT_NS + 7;
        halt_until(
            Some(until_ns),
            || now_ns.get(),
            has_event,
            |_, at| now_ns.set(at),
        );
        assert_eq!(now_ns.get(), until_ns);
    }

    #[test]
    fn inject_agent_event_wakes_halted_agent_and_returns_ok_on_ipi_failure() {
        let map = test_map_two_agents();
        let a1 = AtomicVcpuSharedState::new();
        let active = ActiveUserTracker::new();
        let mut ipi = MockEventIpi(Vec::new());

        // 1. Agent 1 halted in PollOrHalt (even with evt_masked = true, PollOrHalt waits
        //    for pending_events != 0): cross-core IPI wakes it!
        a1.set_evt_masked(true);
        active.mark_halted(1, 0);
        let out = handle_inject_agent_event(
            &map,
            0,
            0,
            1,
            EV_VIRTIO_BLK,
            &[&a1],
            None,
            &active,
            &mut ipi,
        )
        .unwrap();
        assert!(!out.interrupted_user_asid);
        assert!(out.woke_halted);
        assert!(out.ipi_sent);
        assert_eq!(ipi.0, vec![2]);
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);

        // 2. HaltedTracker Dekker re-check skips sti_hlt_cli if event is already pending.
        let mut halt_called = false;
        struct FlagHalt<'a>(&'a mut bool);
        impl HaltCpuBackend for FlagHalt<'_> {
            fn cli(&mut self) {}
            fn sti_hlt_cli(&mut self) {
                *self.0 = true;
            }
        }
        {
            let mut inner = FlagHalt(&mut halt_called);
            let mut tracked = HaltedTrackingCpu {
                inner: &mut inner,
                tracker: &active,
                shared: &a1,
                partition_id: 1,
                vcpu: 0,
            };
            tracked.sti_hlt_cli();
        }
        assert!(!halt_called);
        assert!(!active.is_halted(1, 0));

        // 3. Clearing pending_events lets sti_hlt_cli run and clears halted afterward.
        a1.swap_pending_events(0, Ordering::AcqRel);
        {
            let mut inner = FlagHalt(&mut halt_called);
            let mut tracked = HaltedTrackingCpu {
                inner: &mut inner,
                tracker: &active,
                shared: &a1,
                partition_id: 1,
                vcpu: 0,
            };
            tracked.sti_hlt_cli();
        }
        assert!(halt_called);
        assert!(!active.is_halted(1, 0));

        // 4. IPI failure after publishing returns Ok with ipi_sent = false (event stays set).
        a1.set_evt_masked(false);
        active.mark_halted(1, 0);
        let mut failing_event_ipi = FailingEventIpi;
        let out_err = handle_inject_agent_event(
            &map,
            0,
            0,
            1,
            EV_VIRTIO_NET,
            &[&a1],
            None,
            &active,
            &mut failing_event_ipi,
        )
        .unwrap();
        assert!(out_err.woke_halted);
        assert!(!out_err.ipi_sent);
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_VIRTIO_NET);

        // 5. handle_snap_commit_ack rolls back the slot bit and returns Err on IPI
        //    failure so `renotify_snapshot_commit` can retry cleanly.
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let queues = SnapAckQueueTable::new();
        let mut arena = MockArena::new();
        let slot0 = SNAP_CTRL_G2P_DATA.offset;
        arena.write_at(slot0, &SnapAck::skipped([0; 16]).encode().unwrap());
        let mut failing_db_ipi = FailingDoorbellIpi;
        let err = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut failing_db_ipi,
        )
        .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Eio);
        assert!(queues.queue(0).unwrap().is_empty());

        // 6. Partition 0 HaltedTrackingCpu skips halted[0] tracking completely.
        let mut p0_halt_called = false;
        let mut inner = FlagHalt(&mut p0_halt_called);
        let mut tracked_p0 = HaltedTrackingCpu {
            inner: &mut inner,
            tracker: &active,
            shared: &w0,
            partition_id: 0,
            vcpu: 0,
        };
        tracked_p0.sti_hlt_cli();
        assert!(p0_halt_called);
        assert!(!active.is_halted(0, 0));
    }

    #[test]
    fn snap_commit_ack_ipi_failure_rolls_back_for_renotify_and_handles_consumed_race() {
        let map = test_map_two_agents();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let queues = SnapAckQueueTable::new();
        let q0 = queues.queue(0).unwrap();
        let mut arena = MockArena::new();
        let slot0 = SNAP_CTRL_G2P_DATA.offset;
        arena.write_at(slot0, &SnapAck::skipped([0x44; 16]).encode().unwrap());

        // 1. Failing doorbell IPI rolls back slot bit and returns Err(Eio).
        let mut failing_ipi = FailingDoorbellIpi;
        let err = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut failing_ipi,
        )
        .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Eio);
        assert_eq!(q0.len(), 0);
        assert!(q0.is_empty());

        // 2. Subsequent re-notify with a healthy sender triggers 0 -> 1, sends 1 IPI,
        //    and P0 polls the slot cleanly.
        let mut healthy_ipi = MockDoorbellIpi(Vec::new());
        let retry_out = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut healthy_ipi,
        )
        .unwrap();
        assert!(retry_out.ipi_sent);
        assert_eq!(healthy_ipi.0, vec![0]);
        assert_eq!(q0.len(), 1);
        let mut p0_mem = MockP0Mem::new(4096);
        assert_eq!(
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut p0_mem)
                .unwrap(),
            1
        );
        assert!(q0.is_empty());

        // 3. Race: P0 consumes the slot bit while send_doorbell_ipi is failing.
        //    rollback_slot observes bit already cleared and handle_snap_commit_ack returns Ok(false).
        struct ConsumeAndFailIpi<'a> {
            queue: &'a SnapAckQueue,
            slot_off: u32,
        }
        impl DoorbellIpiSender for ConsumeAndFailIpi<'_> {
            fn send_doorbell_ipi(&mut self, _target_core_id: u16) -> Result<(), DmaNotifyError> {
                let notice = SnapCommitAckNotice {
                    partition_id: 1,
                    reserved: 0,
                    ack_dma_off: self.slot_off,
                };
                assert_eq!(self.queue.consume_notices(&[notice]), 1);
                Err(DmaNotifyError::Lapic(LapicError::IcrDeliveryTimeout))
            }
        }
        let mut racing_ipi = ConsumeAndFailIpi {
            queue: q0,
            slot_off: slot0 as u32,
        };
        let raced = handle_snap_commit_ack(
            &map,
            1,
            slot0 as u32,
            &arena,
            &queues,
            &worker_shared,
            &mut racing_ipi,
        )
        .unwrap();
        assert!(!raced.ipi_sent);
        assert!(q0.is_empty());
    }

    #[cfg(feature = "test-console")]
    #[test]
    fn console_write_validates_bounds_and_streams_chunks() {
        let map = test_map_two_agents();
        let mut p0_mem = MockP0Mem::new(8192);
        let msg: Vec<u8> = (0..300).map(|i| b'a' + (i % 26) as u8).collect();
        p0_mem.ram[0x200..0x200 + msg.len()].copy_from_slice(&msg);
        let mut console = MockConsole(Vec::new());

        handle_console_write(&map, 0, 1, 0x200, msg.len() as u32, &p0_mem, &mut console).unwrap();
        assert_eq!(console.0.len(), 2); // 256 + 44
        let mut joined = Vec::new();
        for (pid, chunk) in &console.0 {
            assert_eq!(*pid, 1);
            joined.extend_from_slice(chunk);
        }
        assert_eq!(joined, msg);

        // Non-P0 caller rejected.
        assert_eq!(
            HvStatus::from(
                handle_console_write(&map, 1, 1, 0x200, 4, &p0_mem, &mut console).unwrap_err()
            ),
            HvStatus::Eperm
        );
        // Oversized rejected.
        assert_eq!(
            HvStatus::from(
                handle_console_write(
                    &map,
                    0,
                    1,
                    0x200,
                    (MAX_CONSOLE_WRITE_LEN + 1) as u32,
                    &p0_mem,
                    &mut console
                )
                .unwrap_err()
            ),
            HvStatus::Einval
        );
        // Out of R_0 bounds rejected.
        assert_eq!(
            HvStatus::from(
                handle_console_write(&map, 0, 1, P0_RAM_SIZE - 2, 4, &p0_mem, &mut console)
                    .unwrap_err()
            ),
            HvStatus::Einval
        );
    }

    #[test]
    fn lapic_event_ipi_sender_encodes_vector_0x42() {
        let mut cores = [const { PerCoreState::new(0) }; 3];
        cores[2] = PerCoreState::new(2);
        cores[2].configure(5, 0x1000, 0x2000);
        cores[2].mark_starting().unwrap();
        cores[2].mark_online().unwrap();

        let icr = MockIcr {
            low: RefCell::new(0),
            high: RefCell::new(0),
        };
        let mut sender = LapicEventIpiSender::new(&icr, &cores, EVENT_INJECT_IPI_VECTOR).unwrap();
        sender.send_event_ipi(2).unwrap();
        assert_eq!(*icr.high.borrow(), 5u32 << 24);
        assert_eq!(
            *icr.low.borrow(),
            ICR_TRIGGER_EDGE
                | ICR_LEVEL_ASSERT
                | ICR_DELIVERY_FIXED
                | u32::from(EVENT_INJECT_IPI_VECTOR)
        );

        // Colliding vectors rejected.
        assert!(LapicEventIpiSender::new(&icr, &cores, LAPIC_TIMER_VECTOR).is_err());
        assert!(LapicEventIpiSender::new(&icr, &cores, DOORBELL_IPI_VECTOR).is_err());
        assert!(LapicEventIpiSender::new(&icr, &cores, SVR_SPURIOUS_VECTOR).is_err());
        assert!(LapicEventIpiSender::new(&icr, &cores, 14).is_err());
    }

    // Minimal mocks for unified dispatcher end-to-end test.
    struct DummyPtMem {
        frames: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live: BTreeMap<FrameId, u16>,
        next: FrameId,
    }
    impl DummyPtMem {
        fn new() -> Self {
            Self {
                frames: BTreeMap::new(),
                live: BTreeMap::new(),
                next: 0x0040_0000,
            }
        }
    }
    impl PageTableMemory for DummyPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let hpa = self.next;
            self.next += PAGE_SIZE;
            self.frames.insert(hpa, [0; ENTRIES_PER_TABLE]);
            self.live.insert(hpa, 0);
            Ok(hpa)
        }
        fn free_frame(&mut self, frame_hpa: FrameId) {
            self.frames.remove(&frame_hpa);
            self.live.remove(&frame_hpa);
        }
        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.frames[&table_hpa][index]
        }
        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.frames.get_mut(&table_hpa).unwrap()[index] = entry;
        }
        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live[&table_hpa]
        }
        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            *self.live.get_mut(&table_hpa).unwrap() = count;
        }
    }
    struct DummyTlb(Vec<(InvpcidKind, InvpcidDescriptor)>);
    impl TlbInvalidator for DummyTlb {
        fn invpcid(&mut self, kind: InvpcidKind, desc: InvpcidDescriptor) {
            self.0.push((kind, desc));
        }
    }
    struct DummyDmaOps;
    impl DmaOpReader for DummyDmaOps {
        fn copy_mmu_ops(&mut self, _off: u32, _out: &mut [hv_abi::MmuOp]) -> Result<(), HvStatus> {
            Ok(())
        }
    }
    struct DummyTimer;
    impl QuantumTimerBackend for DummyTimer {
        fn arm_deadline_ns(&mut self, _now: u64, _dl: u64) -> Result<(), LapicError> {
            Ok(())
        }
        fn send_eoi(&mut self) {}
    }
    struct DummyHalt;
    impl HaltCpuBackend for DummyHalt {
        fn cli(&mut self) {}
        fn sti_hlt_cli(&mut self) {}
    }
    struct DummyUserRun;
    impl UserRunBackend for DummyUserRun {
        fn read_user_regs(&self, _gpa: u64, _dst: &mut [u8; 160]) -> Result<(), HvStatus> {
            Err(HvStatus::Einval)
        }
        fn write_user_regs(&mut self, _gpa: u64, _src: &[u8; 160]) -> Result<(), HvStatus> {
            Err(HvStatus::Einval)
        }
        fn read_event_state(&self) -> (u32, u32) {
            (0, 0)
        }
        fn active_cr3(&self) -> u64 {
            0x0020_0000
        }
        fn entry_stacks_mut(&mut self) -> crate::context_switch::CoreEntryStacks<'_> {
            unreachable!()
        }
        fn enter_user_asid(
            &mut self,
            _user_root: crate::address_space::AsidRoot,
            _gprs: &crate::context_switch::SavedGprs,
            _segments: &crate::context_switch::SegmentBases,
            _xsave: &XsaveArea,
        ) -> UserExitTrap {
            unreachable!()
        }
    }

    #[test]
    fn unified_dispatcher_enforces_caller_separation_and_routes_all_calls() {
        let map = test_map_two_agents();
        let mut pt_mem = DummyPtMem::new();
        let frames = EntryAreaFrames {
            trampoline_hpa: 0x0010_0000,
            gdt_tss_hpa: 0x0010_1000,
            idt_hpa: 0x0010_2000,
            meta_hpa: 0x0010_3000,
            syscall_stack_hpas: [0x0010_4000, 0x0010_5000, 0x0010_6000, 0x0010_7000],
            ist_nmi_stack_hpas: [0x0010_8000, 0x0010_9000, 0x0010_A000, 0x0010_B000],
            ist_db_stack_hpas: [0x0010_C000, 0x0010_D000, 0x0010_E000, 0x0010_F000],
            ist_df_stack_hpas: [0x0011_0000, 0x0011_1000, 0x0011_2000, 0x0011_3000],
            ist_mc_stack_hpas: [0x0011_4000, 0x0011_5000, 0x0011_6000, 0x0011_7000],
            ist_vc_ve_stack_hpas: [0x0011_8000, 0x0011_9000, 0x0011_A000, 0x0011_B000],
        };
        let pdpt0 = build_entry_area_pdpt(&mut pt_mem, &frames).unwrap();
        let pdpt1 = build_entry_area_pdpt(&mut pt_mem, &frames).unwrap();
        let mut space_set = AddressSpaceSet::new();
        space_set
            .init_partition0(
                &mut pt_mem,
                &map,
                &[pdpt0, pdpt1],
                P0ProtLayout::data_only(),
            )
            .unwrap();
        space_set
            .init_agent(&mut pt_mem, &map, 1, pdpt0, |g| {
                split_code_data_prot(g, PAGE_SIZE)
            })
            .unwrap();

        let mut tlb = DummyTlb(Vec::new());
        let mut dma_ops = DummyDmaOps;
        let mut arena = MockArena::new();
        arena.write_at(
            SNAP_CTRL_G2P_DATA.offset,
            &SnapAck::skipped([0x55; 16]).encode().unwrap(),
        );
        let mut user_run = DummyUserRun;
        let mut user_xsave = XsaveArea::new_clean();
        let xsave_cfg = XsaveConfig::sse_default();
        let mut sched = CoreScheduler::new(0);
        sched.register(0).unwrap();
        sched.register(1).unwrap();
        sched.start(1000).unwrap();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let a1 = AtomicVcpuSharedState::new();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let agent_shared: [&[&AtomicVcpuSharedState]; 2] = [&[], &[&a1]];
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let active_users = ActiveUserTracker::new();
        let mut p0_mem = MockP0Mem::new(4096);
        let mut doorbell_ipi = MockDoorbellIpi(Vec::new());
        let mut event_ipi = MockEventIpi(Vec::new());
        let mut timer = DummyTimer;
        let mut halt = DummyHalt;
        let mut now_fn = || 1000u64;
        let mut ext = NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = MockConsole(Vec::new());

        let mut ctx = UnifiedDispatchCtx {
            map: &map,
            p0_rodata_end: 0x100,
            space_set: &mut space_set,
            pt_mem: &mut pt_mem,
            tlb: &mut tlb,
            dma_ops: &mut dma_ops,
            arena_reader: &arena,
            user_run: &mut user_run,
            user_xsave: &mut user_xsave,
            xsave_config: &xsave_cfg,
            scheduler: &mut sched,
            caller_shared: &a1,
            worker_shared: &worker_shared,
            agent_shared: &agent_shared,
            doorbells: &doorbells,
            ack_queues: &ack_queues,
            active_users: &active_users,
            p0_mem: &mut p0_mem,
            doorbell_ipi: &mut doorbell_ipi,
            event_ipi: &mut event_ipi,
            timer_backend: &mut timer,
            halt_cpu: &mut halt,
            now_fn: &mut now_fn,
            p0_ext: &mut ext,
            #[cfg(feature = "test-console")]
            console: &mut console,
        };

        // Agent invokes MmuMap -> Ok, done = 1.
        let untyped_gpa = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
        let map_regs = HypercallRegs {
            rax: HvCallNumber::MmuMap.as_u64(),
            rdi: 1,
            rsi: 0x4000,
            rdx: untyped_gpa,
            r10: hv_abi::ProtFlags::READ.bits() as u64,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &map_regs, &mut ctx),
            HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0)
        );
        // Partition 0 invokes MmuMap -> Eperm.
        assert_eq!(
            dispatch_unified_hypercall(0, 0, 0, &map_regs, &mut ctx),
            HypercallResult::status(HvStatus::Eperm)
        );
        // Agent invokes P0Call (0x0101 and 0x0106) -> Eperm.
        let p0_inj = HypercallRegs {
            rax: P0CallNumber::InjectAgentEvent.as_u64(),
            rdi: 1,
            rsi: EV_VIRTIO_BLK as u64,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &p0_inj, &mut ctx),
            HypercallResult::status(HvStatus::Eperm)
        );
        // Partition 0 invokes InjectAgentEvent -> Ok.
        assert_eq!(
            dispatch_unified_hypercall(0, 0, 0, &p0_inj, &mut ctx),
            HypercallResult::status(HvStatus::Ok)
        );
        assert_eq!(a1.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);
        // Agent invokes SnapCommitAck -> Ok, enqueued for P0.
        let ack_regs = HypercallRegs {
            rax: HvCallNumber::SnapCommitAck.as_u64(),
            rdi: SNAP_CTRL_G2P_DATA.offset as u64,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &ack_regs, &mut ctx),
            HypercallResult::status(HvStatus::Ok)
        );
        assert_eq!(w0.load_pending_events(Ordering::Acquire), P0_EV_SNAP_ACK);
        // Partition 0 invokes PollSnapCommitAcks -> Ok, count = 1.
        let poll_regs = HypercallRegs {
            rax: P0CallNumber::PollSnapCommitAcks.as_u64(),
            rdi: 0x100,
            rsi: 4,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(0, 0, 0, &poll_regs, &mut ctx),
            HypercallResult::with_outputs(HvStatus::Ok, 1, 0, 0)
        );
        // Unknown call in agent range -> Enosys.
        let unknown = HypercallRegs {
            rax: 99,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &unknown, &mut ctx),
            HypercallResult::status(HvStatus::Enosys)
        );
        // Both P0 and agent may invoke SetTimer.
        let set_timer = HypercallRegs {
            rax: HvCallNumber::SetTimer.as_u64(),
            rdi: 1000 + HOST_QUANTUM_NS,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(0, 0, 0, &set_timer, &mut ctx),
            HypercallResult::status(HvStatus::Ok)
        );
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &set_timer, &mut ctx),
            HypercallResult::status(HvStatus::Ok)
        );
        // Confirm PollOrHalt returns Ok (event already pending).
        let poh = HypercallRegs {
            rax: HvCallNumber::PollOrHalt.as_u64(),
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &poh, &mut ctx),
            HypercallResult::status(HvStatus::Ok)
        );
        // Keep unused imports check clean.
        let _ = (
            P0_EV_TIMER,
            P0_EV_AGENT_DOORBELL,
            USER_VA_LIMIT,
            core::mem::size_of::<PollOrHaltOutcome>(),
            CoreState::Online,
            Rc::new(0u8),
        );
    }

    struct FailingP0Mem {
        ram: Vec<u8>,
        fail_on_call: Option<usize>,
        writes: usize,
    }
    impl FailingP0Mem {
        fn new(size: usize, fail_on_call: Option<usize>) -> Self {
            Self {
                ram: vec![0u8; size],
                fail_on_call,
                writes: 0,
            }
        }
    }
    impl P0MemIo for FailingP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            let slice = self.ram.get(start..end).ok_or(HvStatus::Efault)?;
            dst.copy_from_slice(slice);
            Ok(())
        }
        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            let call_idx = self.writes;
            self.writes += 1;
            if self.fail_on_call == Some(call_idx) {
                return Err(HvStatus::Efault);
            }
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            let slice = self.ram.get_mut(start..end).ok_or(HvStatus::Efault)?;
            slice.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn poll_snap_commit_acks_preserves_queue_on_write_failure() {
        let map = test_map_two_agents();
        let queues = SnapAckQueueTable::new();
        let q0 = queues.queue(0).unwrap();
        let slot_off = SNAP_CTRL_G2P_DATA.offset as u32;

        // 1. Failing on chunk 0 returns Efault and keeps every notice intact.
        for i in 0..4u32 {
            assert!(q0.push(SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: slot_off + i * SNAP_CTRL_G2P_SLOT_SIZE as u32,
            }));
        }
        let mut fail_first = FailingP0Mem::new(4096, Some(0));
        let err =
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut fail_first)
                .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Efault);
        assert_eq!(q0.len(), 4);

        // Retrying with working memory drains all 4 in original FIFO order.
        let mut ok_mem = MockP0Mem::new(4096);
        assert_eq!(
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 4, &queues, &mut ok_mem)
                .unwrap(),
            4
        );
        assert_eq!(q0.len(), 0);
        for i in 0..4u32 {
            let off = 0x100 + (i as usize) * SNAP_ACK_NOTICE_LEN;
            let got = &ok_mem.ram[off..off + SNAP_ACK_NOTICE_LEN];
            assert_eq!(
                u32::from_le_bytes([got[4], got[5], got[6], got[7]]),
                slot_off + i * SNAP_CTRL_G2P_SLOT_SIZE as u32
            );
        }

        // 2. Multi-chunk write where chunk 0 (16) succeeds and chunk 1 (4) fails:
        //    returns Ok(16) and preserves the remaining 4 notices in FIFO order.
        for i in 0..20u32 {
            assert!(q0.push(SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: slot_off + i * SNAP_CTRL_G2P_SLOT_SIZE as u32,
            }));
        }
        let mut fail_second = FailingP0Mem::new(4096, Some(1));
        let partial =
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x100, 20, &queues, &mut fail_second)
                .unwrap();
        assert_eq!(partial, 16);
        assert_eq!(q0.len(), 4);

        let mut ok_tail = MockP0Mem::new(4096);
        assert_eq!(
            handle_poll_snap_commit_acks(&map, 0, 0, 0x100, 0x200, 8, &queues, &mut ok_tail)
                .unwrap(),
            4
        );
        assert!(q0.is_empty());
        for i in 0..4u32 {
            let off = 0x200 + (i as usize) * SNAP_ACK_NOTICE_LEN;
            let got = &ok_tail.ram[off..off + SNAP_ACK_NOTICE_LEN];
            assert_eq!(
                u32::from_le_bytes([got[4], got[5], got[6], got[7]]),
                slot_off + (16 + i) * SNAP_CTRL_G2P_SLOT_SIZE as u32
            );
        }
    }

    struct InjectingUserRun<'a> {
        map: &'a StaticPartitionMap,
        shared: &'a AtomicVcpuSharedState,
        active_users: &'a ActiveUserTracker,
        regs_buf: [u8; 160],
        stacks: [[u8; 64]; 5],
        entered: usize,
        observed_active_pid: u16,
        cross_core_ipis: Vec<u16>,
    }

    impl<'a> InjectingUserRun<'a> {
        fn new(
            map: &'a StaticPartitionMap,
            shared: &'a AtomicVcpuSharedState,
            active_users: &'a ActiveUserTracker,
        ) -> Self {
            let regs = hv_abi::UserRegs {
                rip: 0x0040_0000,
                rsp: 0x0040_1000,
                rflags: crate::syscall::RFLAGS_IF | crate::syscall::RFLAGS_ALWAYS_1,
                ..hv_abi::UserRegs::default()
            };
            Self {
                map,
                shared,
                active_users,
                regs_buf: crate::run_user::encode_user_regs_le(&regs),
                stacks: [[0u8; 64]; 5],
                entered: 0,
                observed_active_pid: 0,
                cross_core_ipis: Vec::new(),
            }
        }
    }

    impl UserRunBackend for InjectingUserRun<'_> {
        fn read_user_regs(&self, _gpa: u64, dst: &mut [u8; 160]) -> Result<(), HvStatus> {
            *dst = self.regs_buf;
            Ok(())
        }
        fn write_user_regs(&mut self, _gpa: u64, src: &[u8; 160]) -> Result<(), HvStatus> {
            self.regs_buf = *src;
            Ok(())
        }
        fn read_event_state(&self) -> (u32, u32) {
            (
                self.shared.load_pending_events(Ordering::Acquire),
                u32::from(self.shared.load_evt_masked()),
            )
        }
        fn active_cr3(&self) -> u64 {
            0x0020_0000
        }
        fn entry_stacks_mut(&mut self) -> crate::context_switch::CoreEntryStacks<'_> {
            let [s0, s1, s2, s3, s4] = &mut self.stacks;
            crate::context_switch::CoreEntryStacks {
                entry_stack: s0,
                ist_nmi: s1,
                ist_db: s2,
                ist_df: s3,
                ist_mc: s4,
                ist_vc_ve: None,
            }
        }
        fn enter_user_asid(
            &mut self,
            _user_root: crate::address_space::AsidRoot,
            gprs: &crate::context_switch::SavedGprs,
            segments: &crate::context_switch::SegmentBases,
            xsave: &XsaveArea,
        ) -> UserExitTrap {
            self.entered += 1;
            self.observed_active_pid = self.active_users.active_partition(2);
            let mut ipi = MockEventIpi(Vec::new());
            let out = handle_inject_agent_event(
                self.map,
                0, // Partition 0 on core 0
                0,
                1, // Agent 1 running on core 2
                EV_VIRTIO_NET,
                &[self.shared],
                None,
                self.active_users,
                &mut ipi,
            )
            .expect("cross-core InjectAgentEvent inside user ASID");
            assert!(out.interrupted_user_asid);
            assert!(out.ipi_sent);
            self.cross_core_ipis = ipi.0;
            UserExitTrap::PendingEvent {
                gprs: *gprs,
                segments: *segments,
                xsave: *xsave,
            }
        }
    }

    #[test]
    fn unified_dispatcher_brackets_run_user_asid_for_inject_preemption() {
        let map = test_map_two_agents();
        let mut pt_mem = DummyPtMem::new();
        let frames = EntryAreaFrames {
            trampoline_hpa: 0x0010_0000,
            gdt_tss_hpa: 0x0010_1000,
            idt_hpa: 0x0010_2000,
            meta_hpa: 0x0010_3000,
            syscall_stack_hpas: [0x0010_4000, 0x0010_5000, 0x0010_6000, 0x0010_7000],
            ist_nmi_stack_hpas: [0x0010_8000, 0x0010_9000, 0x0010_A000, 0x0010_B000],
            ist_db_stack_hpas: [0x0010_C000, 0x0010_D000, 0x0010_E000, 0x0010_F000],
            ist_df_stack_hpas: [0x0011_0000, 0x0011_1000, 0x0011_2000, 0x0011_3000],
            ist_mc_stack_hpas: [0x0011_4000, 0x0011_5000, 0x0011_6000, 0x0011_7000],
            ist_vc_ve_stack_hpas: [0x0011_8000, 0x0011_9000, 0x0011_A000, 0x0011_B000],
        };
        let pdpt0 = build_entry_area_pdpt(&mut pt_mem, &frames).unwrap();
        let pdpt1 = build_entry_area_pdpt(&mut pt_mem, &frames).unwrap();
        let mut space_set = AddressSpaceSet::new();
        space_set
            .init_partition0(
                &mut pt_mem,
                &map,
                &[pdpt0, pdpt1],
                P0ProtLayout::data_only(),
            )
            .unwrap();
        space_set
            .init_agent(&mut pt_mem, &map, 1, pdpt0, |g| {
                split_code_data_prot(g, PAGE_SIZE)
            })
            .unwrap();
        space_set
            .get_mut(1)
            .unwrap()
            .create_user_asid(&mut pt_mem, 1)
            .unwrap();

        let mut tlb = DummyTlb(Vec::new());
        let mut dma_ops = DummyDmaOps;
        let arena = MockArena::new();
        let w0 = AtomicVcpuSharedState::new();
        let w1 = AtomicVcpuSharedState::new();
        let a1 = AtomicVcpuSharedState::new();
        let active_users = ActiveUserTracker::new();
        let mut user_run = InjectingUserRun::new(&map, &a1, &active_users);
        let mut user_xsave = XsaveArea::new_clean();
        let xsave_cfg = XsaveConfig::sse_default();
        let mut sched = CoreScheduler::new(2);
        sched.register(1).unwrap();
        sched.start(1000).unwrap();
        let worker_shared: [&AtomicVcpuSharedState; 2] = [&w0, &w1];
        let agent_shared: [&[&AtomicVcpuSharedState]; 2] = [&[], &[&a1]];
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut p0_mem = MockP0Mem::new(4096);
        let mut doorbell_ipi = MockDoorbellIpi(Vec::new());
        let mut event_ipi = MockEventIpi(Vec::new());
        let mut timer = DummyTimer;
        let mut halt = DummyHalt;
        let mut now_fn = || 1000u64;
        let mut ext = NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = MockConsole(Vec::new());

        let mut ctx = UnifiedDispatchCtx {
            map: &map,
            p0_rodata_end: 0x100,
            space_set: &mut space_set,
            pt_mem: &mut pt_mem,
            tlb: &mut tlb,
            dma_ops: &mut dma_ops,
            arena_reader: &arena,
            user_run: &mut user_run,
            user_xsave: &mut user_xsave,
            xsave_config: &xsave_cfg,
            scheduler: &mut sched,
            caller_shared: &a1,
            worker_shared: &worker_shared,
            agent_shared: &agent_shared,
            doorbells: &doorbells,
            ack_queues: &ack_queues,
            active_users: &active_users,
            p0_mem: &mut p0_mem,
            doorbell_ipi: &mut doorbell_ipi,
            event_ipi: &mut event_ipi,
            timer_backend: &mut timer,
            halt_cpu: &mut halt,
            now_fn: &mut now_fn,
            p0_ext: &mut ext,
            #[cfg(feature = "test-console")]
            console: &mut console,
        };

        let run_regs = HypercallRegs {
            rax: HvCallNumber::RunUserAsid.as_u64(),
            rdi: 1,           // asid 1
            rsi: 0x0010_0000, // valid 8-byte aligned regs_gpa in [KERNEL_TYPED_MEM]
            ..HypercallRegs::default()
        };
        let res = dispatch_unified_hypercall(1, 2, 0, &run_regs, &mut ctx);
        assert_eq!(
            res,
            HypercallResult::with_outputs(
                HvStatus::Ok,
                u64::from(hv_abi::UserExitReason::PendingEvent as u32),
                0,
                0,
            )
        );
        assert_eq!(ctx.user_run.entered, 1);
        assert_eq!(ctx.user_run.observed_active_pid, 1);
        assert_eq!(ctx.user_run.cross_core_ipis, vec![2]);
        assert_eq!(ctx.active_users.active_partition(2), 0);

        // Re-entry while unmasked EV_VIRTIO_NET is still pending returns PendingEvent
        // immediately without invoking `enter_user_asid`.
        let res2 = dispatch_unified_hypercall(1, 2, 0, &run_regs, &mut ctx);
        assert_eq!(
            res2,
            HypercallResult::with_outputs(
                HvStatus::Ok,
                u64::from(hv_abi::UserExitReason::PendingEvent as u32),
                0,
                0,
            )
        );
        assert_eq!(ctx.user_run.entered, 1);
        assert_eq!(ctx.active_users.active_partition(2), 0);

        // Invalid ASID 0 still returns Einval instead of masking behind PendingEvent.
        let bad_asid = HypercallRegs {
            rax: HvCallNumber::RunUserAsid.as_u64(),
            rdi: 0,
            rsi: 0x0010_0000,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_unified_hypercall(1, 2, 0, &bad_asid, &mut ctx),
            HypercallResult::status(HvStatus::Einval)
        );
    }
}
