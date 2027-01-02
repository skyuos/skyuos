//! Static partition slot scrub, reload, and restart lifecycle (`HV19-partition-lifecycle`,
//! design §2.1, §3.2, §3.3, §5).
//!
//! # Scope
//!
//! This module implements the library state machine, validation logic, and
//! [`P0ExtensionHandler`] adapter for `P0Call::PartitionControl` (`0x0105`).
//! Production bare-metal wiring into `crates/cvm-hv/src/bin/cvm-hv.rs`, a real
//! volatile-zeroing [`PartitionSlotMemory`] backing over static HPA slices, a
//! synchronous remote-core [`CoreTlbInvalidator`] shootdown IPI implementation,
//! and a QEMU self-test banner are deferred to `IT03`. Currently
//! [`PartitionSlotMemory`] is exercised via `MockSlotMem` in unit tests.
//!
//! Enforces strict Partition 0 authority over `P0Call::PartitionControl` (`0x0105`):
//! - Only Partition 0 (`caller_partition_id == 0`) may invoke any lifecycle op;
//!   agent callers are rejected with [`HvStatus::Eperm`] before `arg_gpa` checks.
//! - Only valid static **agent** slots (`1..=MAX_AGENTS`, present in
//!   [`StaticPartitionMap`] with `PartitionKind::Agent`) may be targeted;
//!   Partition 0 (`0`), out-of-range IDs, and sparse gaps are rejected.
//! - An explicit per-slot state machine ([`LifecycleSlotState`]) with private
//!   fields and a boot-only `configure_slot` prevents double-start,
//!   reload-while-running, scrub-while-running, and restart-with-unscrubbed-memory.
//! - `Stop` rejects any target that is still on-core — either in a user ASID
//!   (`ActiveUserTracker::active_partition`) **or** running its kernel ASID as
//!   `scheduler.current()` — or owns in-flight/quarantined bounce I/O
//!   ([`BounceQuiesceTracker`]). While on-core, `Stop` transitions to `Quiescing`,
//!   marks halted on `ActiveUserTracker`, signals the target core, and returns
//!   [`LifecycleError::PartitionActiveOnCore`] (`EBUSY`) without moving
//!   `scheduler.current()`. Once off-core and bounce-quiesced, `Stop` marks
//!   halted in [`CoreScheduler`] (preserving pending events, doorbells,
//!   `SnapCommitAck` queue bits, guest timer deadline, and `evt_masked` so a
//!   subsequent `Start` resume loses zero wakeups) and enters `Stopped`.
//! - `Scrub` requires off-core (neither user-ASID nor `scheduler.current()`)
//!   and bounce-I/O quiescence, drains target-only pending events, doorbells,
//!   and `SnapCommitAck` queue bits, unregisters from [`CoreScheduler`],
//!   synchronously invalidates every active user ASID (`1..=MAX_USER_ASIDS`) and
//!   the kernel ASID (`0`) on `slice.core_id` strictly **before** freeing any
//!   page-table frames, and volatile-zeroes `PartitionContext` (GPRs, segment
//!   bases, and full 4 KiB `XSAVE` area), `vcpu_state`, `[STATIC_DMA_ARENA]`,
//!   and the target's entire static RAM slice. Any shootdown or zeroize failure
//!   leaves the slot in [`LifecycleSlotState::Scrubbing`] with
//!   `scrub_required = true` (and frames unfreed on shootdown failure) so
//!   reload and start remain refused until a subsequent scrub completes cleanly.
//! - `LoadElf` performs a strictly bounded, single-pass copy-then-validate of
//!   `PartitionLoadSpec`, ELF64 image, and `BootInfo` page from Partition 0
//!   memory into hypervisor-private buffers (always volatile-scrubbed on exit),
//!   validates byte-exact canonical `BootInfo` encoding via
//!   `decode_boot_info_page` + `encode_boot_info_page`, validates W^X ELF64
//!   invariants via `validate_elf64`, constructs a verified kernel root via
//!   `AddressSpaceSet::init_agent` (matching `elf_loader`'s
//!   `stage_elf_into_ram` workflow so the entire kernel-typed region, DMA
//!   arena, user-untyped region, and `PML4[511]` entry area are mapped and
//!   isolation-checked), and rolls back completely on any post-mutation error.
//! - `Start` from `Loaded` installs a sanitized CPL3 `PartitionContext`, clears
//!   halted flags and stale pending events/doorbells/`SnapCommitAck` bits, and
//!   registers a fresh slot into [`CoreScheduler`] without resetting sibling
//!   partitions or the core's host quantum deadline. `Start` from clean
//!   `Stopped` (`!scrub_required`) resumes without clearing any pending state.
//! - Note for `HV46`: [`PartitionSlotEntry::reload_count`] tracks per-slot
//!   incarnation generations locally but is not yet exposed on the wire ABI;
//!   stale `InjectAgentEvent` / `SnapCommitAck` correlation relies on `Scrub`
//!   and fresh `Start` clearing pending target state.
//!
//! This module is `#![no_std]`, allocation-free, and contains zero `unsafe`
//! (the two volatile field-scrub helpers in `context_switch.rs` use allowlisted
//! `write_volatile` `unsafe` blocks).

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use hv_abi::{
    BootInfo, HvStatus, P0Call, PartitionLoadSpec, PartitionOp, PartitionState, MAX_USER_ASIDS,
    PAGE_SIZE,
};

use crate::address_space::{AddressSpaceError, AddressSpaceSet, P0ProtLayout, USER_ASID_SLOTS};
use crate::bounce_io::BounceIoService;
use crate::context_switch::{
    scrub_slice_volatile, ContextSwitchError, PartitionContext, SegmentBases, XsaveConfig,
};
use crate::dma_notify::{WorkerDoorbellTable, DOORBELL_IPI_VECTOR};
use crate::elf_loader::{
    decode_boot_info_page, encode_boot_info_page, stage_elf_into_ram, validate_elf64, ElfError,
    LoadedPartition, PartitionRam, BOOT_INFO_PAGE_LEN, INITIAL_CPL3_RFLAGS,
};
use crate::events_timer::{
    validate_vcpu_shared_state_gpa, verify_vcpu_shared_state_mapping, EventsError, SharedStateOps,
};
use crate::lapic::{
    wait_icr_idle_with, IcrAccess, ICR_DELIVERY_FIXED, ICR_LEVEL_ASSERT, ICR_TRIGGER_EDGE,
    LAPIC_REG_ICR_HIGH, LAPIC_REG_ICR_LOW, LAPIC_TIMER_VECTOR, SVR_SPURIOUS_VECTOR,
};
use crate::mmu_map::{InvpcidDescriptor, InvpcidKind, TlbInvalidator};
use crate::p0_gate::{
    ActiveUserTracker, EventIpiSender, P0ExtensionHandler, P0MemIo, SnapAckQueueTable,
    EVENT_INJECT_IPI_VECTOR,
};
use crate::page_table::{is_valid_phys_4k, FrameId, PageTableMemory};
use crate::partition_map::{
    HpaRange, PartitionKind, PartitionSlice, StaticPartitionMap, AGENT_DMA_ARENA_SIZE, MAX_AGENTS,
    MAX_CORES,
};
use crate::scheduler::{CoreScheduler, SchedulerError};
use crate::smp::{CoreState, PerCoreState};
use crate::syscall::HypercallResult;

/// Static partition ID reserved for privileged Partition 0.
pub const PARTITION_ZERO_ID: u16 = 0;

/// Wire size in bytes of [`PartitionLoadSpec`].
pub const PARTITION_LOAD_SPEC_LEN: usize = core::mem::size_of::<PartitionLoadSpec>();

const _: () = {
    assert!(PARTITION_LOAD_SPEC_LEN == 32);
};

/// Internal fine-grained lifecycle state of a static agent partition slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleSlotState {
    /// Slot is completely scrubbed (zero residue) and ready for `LoadElf`.
    ReadyToLoad,
    /// Fresh ELF64 image and `BootInfo` are validated and mapped, ready for `Start`.
    Loaded,
    /// Slot is actively scheduled / runnable on its pinned core.
    Running,
    /// Stop requested; awaiting off-core exit and/or bounce-I/O quiescence.
    /// Blocks `Scrub`, `LoadElf`, and `Start`.
    Quiescing,
    /// Halted, off-core, drained, unregistered from scheduler, and bounce-quiesced.
    Stopped,
    /// Scrub in progress or failed partway; memory/context must be treated as dirty.
    /// Blocks `LoadElf` and `Start` until a subsequent `Scrub` succeeds completely.
    Scrubbing,
    /// Terminated due to a fatal guest fault; must be stopped and scrubbed before
    /// reload or restart.
    Faulted,
}

impl LifecycleSlotState {
    /// Maps this internal state onto the public `hv-abi` [`PartitionState`] value
    /// returned in `RDX` by `PartitionOp::QueryState`.
    #[must_use]
    pub const fn abi_state(self) -> PartitionState {
        match self {
            Self::ReadyToLoad | Self::Scrubbing => PartitionState::Empty,
            Self::Loaded => PartitionState::Ready,
            Self::Running => PartitionState::Running,
            Self::Quiescing | Self::Stopped => PartitionState::Stopped,
            Self::Faulted => PartitionState::Faulted,
        }
    }
}

/// Errors returned by `HV19` partition lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// Non-Partition-0 caller attempted a privileged lifecycle operation (`Eperm`).
    NotPartition0 { caller_partition_id: u16 },
    /// Target ID is `0` (Partition 0), out of range, or absent from `StaticPartitionMap`.
    InvalidTargetPartition { partition_id: u16 },
    /// The target partition has several vCPUs, which these operations can't stop yet.
    SeveralVcpus { partition_id: u16 },
    /// Target partition's core ID is invalid or does not match the supplied scheduler.
    InvalidTargetCore {
        partition_id: u16,
        expected_core_id: u16,
        actual_core_id: u16,
    },
    /// Operation is illegal in the slot's current [`LifecycleSlotState`].
    InvalidState {
        partition_id: u16,
        state: LifecycleSlotState,
        op: PartitionOp,
    },
    /// Slot memory/context is unscrubbed (`Scrubbing` or `scrub_required == true`).
    SlotUnscrubbed {
        partition_id: u16,
        state: LifecycleSlotState,
    },
    /// Target partition is still executing on a physical CPU core (`Ebusy`).
    PartitionActiveOnCore { partition_id: u16, core_id: u16 },
    /// Target partition still has in-flight or quarantined `L0_SWIOTLB` bounce I/O (`Ebusy`).
    BounceIoNotQuiesced {
        partition_id: u16,
        in_flight: usize,
        quarantined: usize,
    },
    /// Slot was already configured via `configure_slot` (boot-only).
    SlotAlreadyConfigured { partition_id: u16 },
    /// Missing [`SlotLoadLayout`] configuration for target slot.
    MissingSlotLayout { partition_id: u16 },
    /// Invalid [`SlotLoadLayout`] configuration for target slice.
    InvalidSlotLayout { partition_id: u16 },
    /// Missing `VcpuSharedState` handle for target partition.
    MissingSharedState { partition_id: u16 },
    /// Missing `PartitionContext` entry for target partition.
    MissingContext { partition_id: u16 },
    /// Missing `PartitionAddressSpace` when attempting to start a slot.
    MissingAddressSpace { partition_id: u16 },
    /// Target slot already owns an initialized address space during `LoadElf`.
    AddressSpaceAlreadyPresent { partition_id: u16 },
    /// Invalid `PartitionLoadSpec` encoding or field mismatch.
    InvalidLoadSpec,
    /// Partition 0 buffer GPA is misaligned, overflows, exits `R_0`, overlaps
    /// `.text`, or overlaps a non-P0 HPA region.
    InvalidP0Buffer { gpa: u64, len: usize },
    /// Declared ELF size exceeds the staging buffer or the slot's `kernel_typed_len`.
    ElfTooLarge { elf_len: u64, limit: u64 },
    /// Decoded `BootInfo` does not match the target static partition slot.
    BootInfoMismatch { partition_id: u16 },
    /// Underlying zeroize/scrub step failed (`Eio`); slot remains unscrubbed.
    ScrubFailed {
        partition_id: u16,
        phase: ScrubPhase,
    },
    /// Synchronous TLB shootdown on target agent's pinned core failed;
    /// page-table frames were NOT freed and slot remains unscrubbed.
    TlbShootdownFailed {
        partition_id: u16,
        core_id: u16,
        pcid: u16,
        status: HvStatus,
    },
    /// Underlying `elf_loader` error.
    Elf(ElfError),
    /// Underlying `address_space` error.
    AddressSpace(AddressSpaceError),
    /// Underlying `events_timer` error.
    Events(EventsError),
    /// Underlying `context_switch` error.
    ContextSwitch(ContextSwitchError),
    /// Underlying `scheduler` error.
    Scheduler(SchedulerError),
    /// Underlying `HvStatus` error from a memory I/O backend.
    Hv(HvStatus),
}

/// Identifies which sub-step failed during slot scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubPhase {
    /// Zeroing/resetting target's `vcpu_state`.
    VcpuState,
    /// Zeroing target's static RAM slice `[0, slice.hpa.len)`.
    Ram,
    /// Zeroing target's `[STATIC_DMA_ARENA]`.
    DmaArena,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NotPartition0 {
                caller_partition_id,
            } => write!(
                f,
                "partition {caller_partition_id} may not invoke PartitionControl"
            ),
            Self::SeveralVcpus { partition_id } => {
                write!(f, "agent {partition_id} has several vCPUs")
            }
            Self::InvalidTargetPartition { partition_id } => {
                write!(f, "invalid or unmapped target agent slot {partition_id}")
            }
            Self::InvalidTargetCore {
                partition_id,
                expected_core_id,
                actual_core_id,
            } => write!(
                f,
                "core mismatch for agent {partition_id}: expected core {expected_core_id}, got {actual_core_id}"
            ),
            Self::InvalidState {
                partition_id,
                state,
                op,
            } => write!(
                f,
                "invalid lifecycle op {op:?} for agent {partition_id} in state {state:?}"
            ),
            Self::SlotUnscrubbed {
                partition_id,
                state,
            } => write!(
                f,
                "agent {partition_id} slot is unscrubbed (state {state:?})"
            ),
            Self::PartitionActiveOnCore {
                partition_id,
                core_id,
            } => write!(
                f,
                "agent {partition_id} is still actively executing on core {core_id}"
            ),
            Self::BounceIoNotQuiesced {
                partition_id,
                in_flight,
                quarantined,
            } => write!(
                f,
                "agent {partition_id} bounce I/O not quiesced (in_flight={in_flight}, quarantined={quarantined})"
            ),
            Self::SlotAlreadyConfigured { partition_id } => {
                write!(f, "agent {partition_id} slot is already configured")
            }
            Self::MissingSlotLayout { partition_id } => {
                write!(f, "missing load layout for agent {partition_id}")
            }
            Self::InvalidSlotLayout { partition_id } => {
                write!(f, "invalid load layout for agent {partition_id}")
            }
            Self::MissingSharedState { partition_id } => {
                write!(f, "missing VcpuSharedState for agent {partition_id}")
            }
            Self::MissingContext { partition_id } => {
                write!(f, "missing PartitionContext for agent {partition_id}")
            }
            Self::MissingAddressSpace { partition_id } => {
                write!(f, "missing address space for agent {partition_id}")
            }
            Self::AddressSpaceAlreadyPresent { partition_id } => {
                write!(
                    f,
                    "agent {partition_id} already has an initialized address space"
                )
            }
            Self::InvalidLoadSpec => write!(f, "invalid PartitionLoadSpec"),
            Self::InvalidP0Buffer { gpa, len } => {
                write!(f, "invalid P0 buffer range [{gpa:#x}, +{len} bytes)")
            }
            Self::ElfTooLarge { elf_len, limit } => {
                write!(f, "ELF image size {elf_len} exceeds limit {limit}")
            }
            Self::BootInfoMismatch { partition_id } => {
                write!(f, "BootInfo does not match static slot {partition_id}")
            }
            Self::ScrubFailed {
                partition_id,
                phase,
            } => write!(f, "scrub failed for agent {partition_id} during {phase:?}"),
            Self::TlbShootdownFailed {
                partition_id,
                core_id,
                pcid,
                status,
            } => write!(
                f,
                "TLB shootdown failed for agent {partition_id} pcid {pcid} on core {core_id}: {status:?}"
            ),
            Self::Elf(err) => write!(f, "ELF loader error: {err:?}"),
            Self::AddressSpace(err) => write!(f, "address space error: {err:?}"),
            Self::Events(err) => write!(f, "events error: {err}"),
            Self::ContextSwitch(err) => write!(f, "context switch error: {err}"),
            Self::Scheduler(err) => write!(f, "scheduler error: {err}"),
            Self::Hv(status) => write!(f, "hypervisor status: {status:?}"),
        }
    }
}

impl core::error::Error for LifecycleError {}

impl From<ElfError> for LifecycleError {
    fn from(err: ElfError) -> Self {
        Self::Elf(err)
    }
}

impl From<AddressSpaceError> for LifecycleError {
    fn from(err: AddressSpaceError) -> Self {
        Self::AddressSpace(err)
    }
}

impl From<EventsError> for LifecycleError {
    fn from(err: EventsError) -> Self {
        Self::Events(err)
    }
}

impl From<ContextSwitchError> for LifecycleError {
    fn from(err: ContextSwitchError) -> Self {
        Self::ContextSwitch(err)
    }
}

impl From<SchedulerError> for LifecycleError {
    fn from(err: SchedulerError) -> Self {
        Self::Scheduler(err)
    }
}

impl From<HvStatus> for LifecycleError {
    fn from(status: HvStatus) -> Self {
        Self::Hv(status)
    }
}

impl From<LifecycleError> for HvStatus {
    fn from(err: LifecycleError) -> Self {
        match err {
            LifecycleError::NotPartition0 { .. } => Self::Eperm,
            LifecycleError::SeveralVcpus { .. } => Self::Enosys,
            LifecycleError::SlotUnscrubbed { .. }
            | LifecycleError::PartitionActiveOnCore { .. }
            | LifecycleError::BounceIoNotQuiesced { .. }
            | LifecycleError::SlotAlreadyConfigured { .. }
            | LifecycleError::AddressSpaceAlreadyPresent { .. } => Self::Ebusy,
            LifecycleError::InvalidState { state, op, .. } => match (state, op) {
                (
                    LifecycleSlotState::Running
                    | LifecycleSlotState::Quiescing
                    | LifecycleSlotState::Scrubbing,
                    _,
                ) => Self::Ebusy,
                _ => Self::Einval,
            },
            LifecycleError::ScrubFailed { .. } => Self::Eio,
            LifecycleError::TlbShootdownFailed { status, .. } => status,
            LifecycleError::Elf(inner) => match inner {
                ElfError::PageTable(s) => s,
                _ => Self::Einval,
            },
            LifecycleError::AddressSpace(inner) => match inner {
                AddressSpaceError::QuotaExhausted => Self::Enomem,
                _ => Self::Einval,
            },
            LifecycleError::Events(inner) => inner.into(),
            LifecycleError::ContextSwitch(inner) => inner.into(),
            LifecycleError::Scheduler(_) => Self::Einval,
            LifecycleError::Hv(status) => status,
            LifecycleError::InvalidTargetPartition { .. }
            | LifecycleError::InvalidTargetCore { .. }
            | LifecycleError::MissingSlotLayout { .. }
            | LifecycleError::InvalidSlotLayout { .. }
            | LifecycleError::MissingSharedState { .. }
            | LifecycleError::MissingContext { .. }
            | LifecycleError::MissingAddressSpace { .. }
            | LifecycleError::InvalidLoadSpec
            | LifecycleError::InvalidP0Buffer { .. }
            | LifecycleError::ElfTooLarge { .. }
            | LifecycleError::BootInfoMismatch { .. } => Self::Einval,
        }
    }
}

/// Target-core-aware synchronous TLB shootdown seam for partition scrub and
/// failed-load rollback.
///
/// Implementations targeting a remote physical core (`target_core_id !=
/// local_core_id`) must complete a synchronous shootdown IPI on
/// `target_core_id` before returning `Ok(())` so stale TLB entries cannot
/// survive on freed/reused page-table frames.
pub trait CoreTlbInvalidator {
    /// Synchronously executes `INVPCID(SingleContext, pcid)` on
    /// `target_core_id` (`0` = kernel ASID, `1..=63` = user ASID).
    fn invpcid_single_context_on_core(
        &mut self,
        target_core_id: u16,
        pcid: u16,
    ) -> Result<(), HvStatus>;
}

/// [`CoreTlbInvalidator`] adapter wrapping a core-local [`TlbInvalidator`]
/// that fails closed with [`HvStatus::Einval`] when asked to invalidate a
/// different physical core (where synchronous remote shootdown is unavailable).
pub struct LocalCoreTlbInvalidator<'a, T: TlbInvalidator + ?Sized> {
    local_core_id: u16,
    tlb: &'a mut T,
}

impl<'a, T: TlbInvalidator + ?Sized> LocalCoreTlbInvalidator<'a, T> {
    /// Wraps a local [`TlbInvalidator`] bound strictly to `local_core_id`.
    pub fn new(local_core_id: u16, tlb: &'a mut T) -> Self {
        Self { local_core_id, tlb }
    }
}

impl<T: TlbInvalidator + ?Sized> CoreTlbInvalidator for LocalCoreTlbInvalidator<'_, T> {
    fn invpcid_single_context_on_core(
        &mut self,
        target_core_id: u16,
        pcid: u16,
    ) -> Result<(), HvStatus> {
        if target_core_id != self.local_core_id {
            return Err(HvStatus::Einval);
        }
        self.tlb.invpcid(
            InvpcidKind::SingleContext,
            InvpcidDescriptor::for_context(pcid),
        );
        Ok(())
    }
}

/// Dedicated LAPIC fixed-mode IPI vector for synchronous remote-core TLB
/// shootdown during partition scrub and failed-load rollback.
pub const TLB_SHOOTDOWN_VECTOR: u8 = 0xEE;

const _: () = {
    assert!(TLB_SHOOTDOWN_VECTOR >= 0x20);
    assert!(TLB_SHOOTDOWN_VECTOR != LAPIC_TIMER_VECTOR);
    assert!(TLB_SHOOTDOWN_VECTOR != DOORBELL_IPI_VECTOR);
    assert!(TLB_SHOOTDOWN_VECTOR != EVENT_INJECT_IPI_VECTOR);
    assert!(TLB_SHOOTDOWN_VECTOR != SVR_SPURIOUS_VECTOR);
};

/// Default spin bound waiting for a remote core to acknowledge a TLB shootdown IPI.
pub const DEFAULT_TLB_SHOOTDOWN_MAX_SPINS: u64 = 10_000_000;

/// Cache-line-aligned per-core mailbox coordinating synchronous TLB shootdown IPIs.
#[repr(C, align(64))]
pub struct TlbShootdownMailbox {
    /// Monotonic request generation published by the requester before sending IPI.
    pub req_gen: AtomicU64,
    /// Target PCID (`0` = kernel ASID, `1..=63` = user ASID) for the active request.
    pub pcid: AtomicU64,
    /// Last request generation acknowledged by the target core after invalidation.
    pub ack_gen: AtomicU64,
    /// Total shootdown interrupts handled by the target core (telemetry/self-test).
    pub handled_count: AtomicU64,
    /// Last PCID invalidated by the target core (telemetry/self-test).
    pub last_pcid: AtomicU64,
}

impl Default for TlbShootdownMailbox {
    fn default() -> Self {
        Self::new()
    }
}

impl TlbShootdownMailbox {
    /// Constructs a zero-initialized shootdown mailbox.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            req_gen: AtomicU64::new(0),
            pcid: AtomicU64::new(0),
            ack_gen: AtomicU64::new(0),
            handled_count: AtomicU64::new(0),
            last_pcid: AtomicU64::new(0),
        }
    }

    /// Publishes a new shootdown request for `pcid` and returns its generation.
    pub fn publish_request(&self, pcid: u16) -> u64 {
        self.pcid.store(u64::from(pcid), Ordering::Relaxed);
        let prev = self.req_gen.fetch_add(1, Ordering::Release);
        prev.wrapping_add(1)
    }

    /// Returns `true` iff `gen` has been acknowledged by the target core.
    #[must_use]
    pub fn is_acked(&self, gen: u64) -> bool {
        self.ack_gen.load(Ordering::Acquire) == gen
    }

    /// Total number of shootdown interrupts processed by this core.
    #[must_use]
    pub fn handled_count(&self) -> u64 {
        self.handled_count.load(Ordering::Acquire)
    }

    /// Last PCID invalidated by this core.
    #[must_use]
    pub fn last_pcid(&self) -> u16 {
        self.last_pcid.load(Ordering::Acquire) as u16
    }

    /// Executes `invalidate(pcid)` for the latest published request, records
    /// `last_pcid`, bumps `handled_count`, and publishes `ack_gen = req_gen`.
    pub fn handle_local_irq<F: FnOnce(u16)>(&self, invalidate: F) {
        let req_gen = self.req_gen.load(Ordering::Acquire);
        let pcid = self.pcid.load(Ordering::Relaxed) as u16;
        invalidate(pcid);
        self.last_pcid.store(u64::from(pcid), Ordering::Release);
        self.handled_count.fetch_add(1, Ordering::AcqRel);
        self.ack_gen.store(req_gen, Ordering::Release);
    }
}

/// Synchronous cross-core [`CoreTlbInvalidator`] issuing fixed-mode LAPIC
/// shootdown IPIs on [`TLB_SHOOTDOWN_VECTOR`] and spinning until the remote
/// core publishes its matching `ack_gen`.
pub struct SmpCoreTlbInvalidator<'a, I: IcrAccess + ?Sized, T: TlbInvalidator + ?Sized> {
    local_core_id: u16,
    icr: &'a I,
    per_core: &'a [Option<&'a PerCoreState>],
    mailboxes: &'a [Option<&'a TlbShootdownMailbox>],
    local_tlb: &'a mut T,
    max_spins: u64,
}

impl<'a, I: IcrAccess + ?Sized, T: TlbInvalidator + ?Sized> SmpCoreTlbInvalidator<'a, I, T> {
    /// Constructs a synchronous cross-core TLB invalidator bound to `local_core_id`.
    pub fn new(
        local_core_id: u16,
        icr: &'a I,
        per_core: &'a [Option<&'a PerCoreState>],
        mailboxes: &'a [Option<&'a TlbShootdownMailbox>],
        local_tlb: &'a mut T,
        max_spins: u64,
    ) -> Self {
        Self {
            local_core_id,
            icr,
            per_core,
            mailboxes,
            local_tlb,
            max_spins,
        }
    }
}

impl<I: IcrAccess + ?Sized, T: TlbInvalidator + ?Sized> CoreTlbInvalidator
    for SmpCoreTlbInvalidator<'_, I, T>
{
    fn invpcid_single_context_on_core(
        &mut self,
        target_core_id: u16,
        pcid: u16,
    ) -> Result<(), HvStatus> {
        if target_core_id == self.local_core_id {
            self.local_tlb.invpcid(
                InvpcidKind::SingleContext,
                InvpcidDescriptor::for_context(pcid),
            );
            return Ok(());
        }
        let idx = usize::from(target_core_id);
        let core_state = self
            .per_core
            .get(idx)
            .and_then(|c| *c)
            .ok_or(HvStatus::Einval)?;
        if core_state.state() != CoreState::Online {
            return Err(HvStatus::Einval);
        }
        let mailbox = self
            .mailboxes
            .get(idx)
            .and_then(|m| *m)
            .ok_or(HvStatus::Einval)?;
        let apic_id = u8::try_from(core_state.reported_apic_id()).map_err(|_| HvStatus::Einval)?;
        if apic_id == 0xFF {
            return Err(HvStatus::Einval);
        }
        if !wait_icr_idle_with(self.icr, self.max_spins) {
            return Err(HvStatus::Eio);
        }

        let req_gen = mailbox.publish_request(pcid);
        let icr_low = ICR_DELIVERY_FIXED
            | ICR_LEVEL_ASSERT
            | ICR_TRIGGER_EDGE
            | u32::from(TLB_SHOOTDOWN_VECTOR);
        self.icr
            .write_reg(LAPIC_REG_ICR_HIGH, u32::from(apic_id) << 24);
        self.icr.write_reg(LAPIC_REG_ICR_LOW, icr_low);

        for _ in 0..self.max_spins {
            if mailbox.is_acked(req_gen) {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HvStatus::Eio)
    }
}

/// Physical-HPA-backed [`PartitionSlotMemory`] for bare-metal `cvm-hv`.
///
/// Uses [`scrub_slice_volatile`] (volatile writes + `SeqCst` compiler fence)
/// for all RAM, `[STATIC_DMA_ARENA]`, and `vcpu_state` zeroization, enforcing
/// strict bounds and overflow checks against [`StaticPartitionMap`].
pub struct BareMetalPartitionSlotMemory<'a> {
    map: &'a StaticPartitionMap,
    vcpu_states: &'a mut [Option<(*mut u8, usize)>],
}

impl<'a> BareMetalPartitionSlotMemory<'a> {
    /// Creates a [`BareMetalPartitionSlotMemory`] over the validated agent HPA
    /// slices in `map` and per-partition `vcpu_state` backing ranges indexed by
    /// `partition_id`.
    ///
    /// # Safety
    ///
    /// Every agent partition slice in `map` and every `Some((ptr, len))` in
    /// `vcpu_states` must be identity-mapped, writable, disjoint from
    /// hypervisor/P0/other-agent memory, and exclusively owned by this handle
    /// for lifetime `'a`.
    pub unsafe fn new(
        map: &'a StaticPartitionMap,
        vcpu_states: &'a mut [Option<(*mut u8, usize)>],
    ) -> Self {
        Self { map, vcpu_states }
    }

    fn agent_slice(&self, partition_id: u16) -> Result<&PartitionSlice, HvStatus> {
        if partition_id == PARTITION_ZERO_ID {
            return Err(HvStatus::Einval);
        }
        let slice = self.map.partition(partition_id).ok_or(HvStatus::Einval)?;
        if slice.kind != PartitionKind::Agent {
            return Err(HvStatus::Einval);
        }
        Ok(slice)
    }

    fn checked_ram_ptr(
        &self,
        partition_id: u16,
        offset: u64,
        len: u64,
    ) -> Result<(*mut u8, usize), HvStatus> {
        let slice = self.agent_slice(partition_id)?;
        let end = offset.checked_add(len).ok_or(HvStatus::Einval)?;
        if end > slice.hpa.len {
            return Err(HvStatus::Einval);
        }
        let addr_u64 = slice.hpa.base.checked_add(offset).ok_or(HvStatus::Einval)?;
        let addr = usize::try_from(addr_u64).map_err(|_| HvStatus::Einval)?;
        let byte_len = usize::try_from(len).map_err(|_| HvStatus::Einval)?;
        if addr.checked_add(byte_len).is_none() || addr == 0 && byte_len > 0 {
            return Err(HvStatus::Einval);
        }
        Ok((addr as *mut u8, byte_len))
    }
}

impl PartitionSlotMemory for BareMetalPartitionSlotMemory<'_> {
    fn ram_len(&self, partition_id: u16) -> Result<u64, HvStatus> {
        Ok(self.agent_slice(partition_id)?.hpa.len)
    }

    fn zero_ram_range(&mut self, partition_id: u16, offset: u64, len: u64) -> Result<(), HvStatus> {
        if len == 0 {
            let _ = self.checked_ram_ptr(partition_id, offset, 0)?;
            return Ok(());
        }
        let (ptr, byte_len) = self.checked_ram_ptr(partition_id, offset, len)?;
        // Safety: caller guaranteed exclusive writable identity-mapped agent RAM
        // in `BareMetalPartitionSlotMemory::new`, and bounds were checked above.
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr, byte_len) };
        scrub_slice_volatile(slice);
        Ok(())
    }

    fn zero_dma_arena(&mut self, partition_id: u16) -> Result<(), HvStatus> {
        let slice = self.agent_slice(partition_id)?;
        let dma_off = slice.dma_offset;
        self.zero_ram_range(partition_id, dma_off, AGENT_DMA_ARENA_SIZE)
    }

    fn scrub_vcpu_state(&mut self, partition_id: u16) -> Result<(), HvStatus> {
        let _ = self.agent_slice(partition_id)?;
        let entry = self
            .vcpu_states
            .get_mut(usize::from(partition_id))
            .and_then(|slot| *slot)
            .ok_or(HvStatus::Einval)?;
        let (ptr, len) = entry;
        if len == 0 {
            return Ok(());
        }
        if ptr.is_null() || (ptr as usize).checked_add(len).is_none() {
            return Err(HvStatus::Einval);
        }
        // Safety: caller guaranteed exclusive writable vcpu_state slice in `new`.
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr, len) };
        scrub_slice_volatile(slice);
        Ok(())
    }

    fn write_ram_bytes(
        &mut self,
        partition_id: u16,
        offset: u64,
        src: &[u8],
    ) -> Result<(), HvStatus> {
        if src.is_empty() {
            let _ = self.checked_ram_ptr(partition_id, offset, 0)?;
            return Ok(());
        }
        let (ptr, byte_len) = self.checked_ram_ptr(partition_id, offset, src.len() as u64)?;
        // Safety: caller guaranteed exclusive writable identity-mapped agent RAM
        // in `new`, and bounds were checked above.
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr, byte_len) };
        dst.copy_from_slice(src);
        Ok(())
    }
}

/// Coordinates bounce-I/O quiescence checks before stopping, scrubbing, or
/// reloading a static agent slot.
pub trait BounceQuiesceTracker {
    /// Returns `Ok(())` iff `partition_id` owns no pending in-flight bounce
    /// operations and no active/quarantined `L0_SWIOTLB` extents blocking
    /// lifecycle teardown or reload.
    fn check_partition_quiesced(&self, partition_id: u16) -> Result<(), LifecycleError>;
}

/// Trivial [`BounceQuiesceTracker`] for configurations without bounce I/O.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoBounceActivity;

impl BounceQuiesceTracker for NoBounceActivity {
    fn check_partition_quiesced(&self, _partition_id: u16) -> Result<(), LifecycleError> {
        Ok(())
    }
}

/// Fine-grained per-agent bounce-I/O ownership counter implementing
/// [`BounceQuiesceTracker`] with zero heap allocation.
#[derive(Clone, Debug)]
pub struct PartitionBounceQuiesce {
    in_flight: [usize; MAX_AGENTS],
    quarantined: [usize; MAX_AGENTS],
}

impl Default for PartitionBounceQuiesce {
    fn default() -> Self {
        Self::new()
    }
}

impl PartitionBounceQuiesce {
    /// Returns a zeroed [`PartitionBounceQuiesce`] suitable for static `.bss`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            in_flight: [0; MAX_AGENTS],
            quarantined: [0; MAX_AGENTS],
        }
    }

    /// Sets the active in-flight bounce-op count for agent `partition_id`.
    pub fn set_in_flight(&mut self, partition_id: u16, count: usize) -> Result<(), LifecycleError> {
        let idx = agent_slot_index(partition_id)?;
        self.in_flight[idx] = count;
        Ok(())
    }

    /// Sets the quarantined `L0_SWIOTLB` extent count for agent `partition_id`.
    pub fn set_quarantined(
        &mut self,
        partition_id: u16,
        count: usize,
    ) -> Result<(), LifecycleError> {
        let idx = agent_slot_index(partition_id)?;
        self.quarantined[idx] = count;
        Ok(())
    }
}

impl BounceQuiesceTracker for PartitionBounceQuiesce {
    fn check_partition_quiesced(&self, partition_id: u16) -> Result<(), LifecycleError> {
        let idx = agent_slot_index(partition_id)?;
        let in_flight = self.in_flight[idx];
        let quarantined = self.quarantined[idx];
        if in_flight != 0 || quarantined != 0 {
            return Err(LifecycleError::BounceIoNotQuiesced {
                partition_id,
                in_flight,
                quarantined,
            });
        }
        Ok(())
    }
}

/// [`BounceQuiesceTracker`] adapter querying `HV18`'s [`BounceIoService`] for a
/// mapped upstream device owned by each agent partition.
pub struct BounceIoQuiesceAdapter<'a, F>
where
    F: Fn(u16) -> Option<u16>,
{
    service: &'a BounceIoService,
    device_for_partition: F,
}

impl<'a, F> BounceIoQuiesceAdapter<'a, F>
where
    F: Fn(u16) -> Option<u16>,
{
    /// Creates an adapter mapping agent `partition_id` to an optional upstream
    /// `device_id` tracked by `service`.
    pub const fn new(service: &'a BounceIoService, device_for_partition: F) -> Self {
        Self {
            service,
            device_for_partition,
        }
    }
}

impl<F> BounceQuiesceTracker for BounceIoQuiesceAdapter<'_, F>
where
    F: Fn(u16) -> Option<u16>,
{
    fn check_partition_quiesced(&self, partition_id: u16) -> Result<(), LifecycleError> {
        let _ = agent_slot_index(partition_id)?;
        let Some(device_id) = (self.device_for_partition)(partition_id) else {
            return Ok(());
        };
        if !self.service.is_device_quiesced(device_id) {
            return Err(LifecycleError::BounceIoNotQuiesced {
                partition_id,
                in_flight: self.service.device_in_flight_count(device_id),
                quarantined: usize::from(self.service.has_quarantined_for_device(device_id)),
            });
        }
        Ok(())
    }
}

/// Host-testable backing memory seam for scrubbing and reloading static agent
/// partition slots.
///
/// Production implementations must zeroize memory using volatile writes plus a
/// `SeqCst` compiler fence (e.g., [`scrub_slice_volatile`]).
pub trait PartitionSlotMemory {
    /// Returns the total length in bytes of agent `partition_id`'s static RAM slice.
    fn ram_len(&self, partition_id: u16) -> Result<u64, HvStatus>;

    /// Zeroizes `[offset, offset + len)` inside agent `partition_id`'s static RAM slice.
    fn zero_ram_range(&mut self, partition_id: u16, offset: u64, len: u64) -> Result<(), HvStatus>;

    /// Zeroizes agent `partition_id`'s entire `[STATIC_DMA_ARENA]`.
    fn zero_dma_arena(&mut self, partition_id: u16) -> Result<(), HvStatus>;

    /// Zeroizes agent `partition_id`'s backing `vcpu_state` storage.
    fn scrub_vcpu_state(&mut self, partition_id: u16) -> Result<(), HvStatus>;

    /// Writes `src` into `[offset, offset + src.len())` of agent `partition_id`'s RAM slice.
    fn write_ram_bytes(
        &mut self,
        partition_id: u16,
        offset: u64,
        src: &[u8],
    ) -> Result<(), HvStatus>;
}

/// Per-slot static load geometry used by `PartitionOp::LoadElf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotLoadLayout {
    /// 4 KiB-aligned guest VA/GPA inside `[0, slice.kernel_typed_len)` where the
    /// encoded `BootInfo` page will be mapped read-only (`R--`, `NX`).
    pub guest_boot_info_gpa: u64,
    /// 16-byte-aligned initial CPL3 stack pointer inside `(0, slice.kernel_typed_len]`.
    pub initial_rsp: u64,
    /// Non-zero 4 KiB-aligned HPA of the pinned core's supervisor-only entry-area `PDPT`.
    pub entry_area_pdpt_hpa: FrameId,
}

impl SlotLoadLayout {
    /// Validates alignment and containment against `slice`.
    pub const fn validate_for_slice(&self, slice: &PartitionSlice) -> Result<(), LifecycleError> {
        if self.entry_area_pdpt_hpa == 0 || !is_valid_phys_4k(self.entry_area_pdpt_hpa) {
            return Err(LifecycleError::InvalidSlotLayout {
                partition_id: slice.partition_id,
            });
        }
        if (self.guest_boot_info_gpa & (PAGE_SIZE - 1)) != 0 {
            return Err(LifecycleError::InvalidSlotLayout {
                partition_id: slice.partition_id,
            });
        }
        let Some(boot_end) = self.guest_boot_info_gpa.checked_add(PAGE_SIZE) else {
            return Err(LifecycleError::InvalidSlotLayout {
                partition_id: slice.partition_id,
            });
        };
        if boot_end > slice.kernel_typed_len {
            return Err(LifecycleError::InvalidSlotLayout {
                partition_id: slice.partition_id,
            });
        }
        if self.initial_rsp == 0
            || (self.initial_rsp & 0xF) != 0
            || self.initial_rsp > slice.kernel_typed_len
        {
            return Err(LifecycleError::InvalidSlotLayout {
                partition_id: slice.partition_id,
            });
        }
        Ok(())
    }
}

/// Summary returned by [`PartitionLifecycleTable::handle_scrub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubOutcome {
    /// Number of active user ASIDs (`1..=MAX_USER_ASIDS`) destroyed and TLB-invalidated.
    pub destroyed_user_asids: usize,
    /// Whether the kernel ASID (`0`) root was destroyed and TLB-invalidated.
    pub destroyed_kernel_asid: bool,
    /// Cleared doorbell queue mask across all Partition 0 workers.
    pub cleared_doorbells: u32,
    /// Number of cleared `SnapCommitAck` slot bits across all Partition 0 workers.
    pub cleared_snap_acks: usize,
}

/// Per-agent lifecycle tracking entry.
///
/// Fields are private so callers cannot bypass the [`PartitionLifecycleTable`]
/// state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSlotEntry {
    state: LifecycleSlotState,
    scrub_required: bool,
    configured: bool,
    layout: Option<SlotLoadLayout>,
    loaded: Option<LoadedPartition>,
    reload_count: u64,
}

impl PartitionSlotEntry {
    const fn empty() -> Self {
        Self {
            state: LifecycleSlotState::ReadyToLoad,
            scrub_required: false,
            configured: false,
            layout: None,
            loaded: None,
            reload_count: 0,
        }
    }

    /// Returns the current internal lifecycle state.
    #[must_use]
    pub const fn state(&self) -> LifecycleSlotState {
        self.state
    }

    /// Returns `true` whenever memory/context may contain unscrubbed residue
    /// (blocks `LoadElf` and `Start` until a full `Scrub` succeeds).
    #[must_use]
    pub const fn scrub_required(&self) -> bool {
        self.scrub_required
    }

    /// Returns `true` once boot-time [`PartitionLifecycleTable::configure_slot`]
    /// has run for this slot.
    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.configured
    }

    /// Returns the static load geometry configured for `LoadElf`, if any.
    #[must_use]
    pub const fn layout(&self) -> Option<SlotLoadLayout> {
        self.layout
    }

    /// Returns loaded ELF/`BootInfo` metadata while in `Loaded`, `Running`,
    /// `Quiescing`, or `Stopped`.
    #[must_use]
    pub const fn loaded(&self) -> Option<LoadedPartition> {
        self.loaded
    }

    /// Returns the count of successful `LoadElf` completions on this slot.
    #[must_use]
    pub const fn reload_count(&self) -> u64 {
        self.reload_count
    }
}

/// Fixed-capacity table managing static agent slot lifecycles (`1..=MAX_AGENTS`).
///
/// Zero heap allocation; safe for static `.bss`.
#[derive(Clone, Debug)]
pub struct PartitionLifecycleTable {
    slots: [PartitionSlotEntry; MAX_AGENTS],
}

impl Default for PartitionLifecycleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PartitionLifecycleTable {
    /// Creates a table with all agent slots initially in
    /// [`LifecycleSlotState::ReadyToLoad`] (`PartitionState::Empty`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [PartitionSlotEntry::empty(); MAX_AGENTS],
        }
    }

    /// Returns the internal [`LifecycleSlotState`] for agent `partition_id`.
    #[must_use]
    pub fn state(&self, partition_id: u16) -> Option<LifecycleSlotState> {
        let idx = agent_slot_index(partition_id).ok()?;
        Some(self.slots[idx].state)
    }

    /// Returns the ABI [`PartitionState`] for agent `partition_id`.
    #[must_use]
    pub fn abi_state(&self, partition_id: u16) -> Option<PartitionState> {
        self.state(partition_id).map(LifecycleSlotState::abi_state)
    }

    /// Returns a shared reference to the tracking entry for agent `partition_id`.
    #[must_use]
    pub fn slot(&self, partition_id: u16) -> Option<&PartitionSlotEntry> {
        let idx = agent_slot_index(partition_id).ok()?;
        Some(&self.slots[idx])
    }

    /// Boot-only configuration of `layout` and `initial_state` for an
    /// unconfigured static agent slot.
    ///
    /// Rejects already-configured slots with
    /// [`LifecycleError::SlotAlreadyConfigured`] so callers cannot reset a
    /// dirty or running slot back to `ReadyToLoad`.
    pub fn configure_slot(
        &mut self,
        map: &StaticPartitionMap,
        partition_id: u16,
        layout: SlotLoadLayout,
        initial_state: LifecycleSlotState,
    ) -> Result<(), LifecycleError> {
        let slice = validate_target_agent(map, partition_id)?;
        layout.validate_for_slice(&slice)?;
        let idx = agent_slot_index(partition_id)?;
        if self.slots[idx].configured {
            return Err(LifecycleError::SlotAlreadyConfigured { partition_id });
        }
        self.slots[idx] = PartitionSlotEntry {
            state: initial_state,
            scrub_required: matches!(
                initial_state,
                LifecycleSlotState::Scrubbing | LifecycleSlotState::Faulted
            ),
            configured: true,
            layout: Some(layout),
            loaded: None,
            reload_count: 0,
        };
        Ok(())
    }

    /// Records a fatal guest fault on an active/stopped agent slot
    /// (`Running`, `Quiescing`, or `Stopped`), forcing `Stop` -> `Scrub` before
    /// any reload or restart can occur.
    pub fn mark_faulted(
        &mut self,
        map: &StaticPartitionMap,
        partition_id: u16,
    ) -> Result<(), LifecycleError> {
        let _ = validate_target_agent(map, partition_id)?;
        let idx = agent_slot_index(partition_id)?;
        let state = self.slots[idx].state;
        if !matches!(
            state,
            LifecycleSlotState::Running
                | LifecycleSlotState::Quiescing
                | LifecycleSlotState::Stopped
        ) {
            return Err(LifecycleError::InvalidState {
                partition_id,
                state,
                op: PartitionOp::Stop,
            });
        }
        self.slots[idx].state = LifecycleSlotState::Faulted;
        self.slots[idx].scrub_required = true;
        self.slots[idx].loaded = None;
        Ok(())
    }

    /// Handles `PartitionOp::QueryState` with strict P0 privilege and target validation.
    pub fn handle_query_state(
        &self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        target_partition: u16,
    ) -> Result<PartitionState, LifecycleError> {
        check_p0_caller(caller_partition_id)?;
        let _ = validate_target_agent(map, target_partition)?;
        let idx = agent_slot_index(target_partition)?;
        Ok(self.slots[idx].state.abi_state())
    }

    /// Handles `PartitionOp::Stop`: halts the target, verifies off-core
    /// (neither user ASID nor `scheduler.current()`) and bounce-I/O quiescence,
    /// and transitions to `Stopped` without draining pending events, doorbells,
    /// `SnapCommitAck` queue bits, or dropping its scheduler slot so a
    /// subsequent `Start` resume preserves all wakeups and timer state.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_stop<S, B, I>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        caller_core_id: u16,
        target_partition: u16,
        agent_shared: &[Option<&S>],
        scheduler: &mut CoreScheduler,
        active_users: &ActiveUserTracker,
        _doorbells: &WorkerDoorbellTable,
        _ack_queues: &SnapAckQueueTable,
        bounce_quiesce: &B,
        event_ipi: &mut I,
    ) -> Result<(), LifecycleError>
    where
        S: SharedStateOps + ?Sized,
        B: BounceQuiesceTracker + ?Sized,
        I: EventIpiSender + ?Sized,
    {
        check_p0_caller(caller_partition_id)?;
        let slice = validate_target_agent(map, target_partition)?;
        validate_scheduler_core(target_partition, slice.core_id, scheduler.core_id())?;
        let idx = agent_slot_index(target_partition)?;

        let state = self.slots[idx].state;
        if !matches!(
            state,
            LifecycleSlotState::Running
                | LifecycleSlotState::Faulted
                | LifecycleSlotState::Quiescing
                | LifecycleSlotState::Stopped
        ) {
            return Err(LifecycleError::InvalidState {
                partition_id: target_partition,
                state,
                op: PartitionOp::Stop,
            });
        }

        let _shared = lookup_shared(agent_shared, target_partition)?;

        // Transition to Quiescing immediately so concurrent/retried Scrub, LoadElf,
        // or Start cannot proceed until off-core and bounce quiescence succeed.
        self.slots[idx].state = LifecycleSlotState::Quiescing;
        active_users.mark_halted(target_partition, 0);

        // Reject while target is executing on its core in EITHER a user ASID
        // (`active_users`) OR its kernel ASID (`scheduler.current()`). Never
        // mutate `scheduler.current()` out from under a live executing agent!
        if is_partition_on_core(active_users, scheduler, slice.core_id, target_partition) {
            if slice.core_id == caller_core_id {
                active_users.request_local_interrupt(caller_core_id);
            } else {
                let _ = event_ipi.send_event_ipi(slice.core_id);
            }
            return Err(LifecycleError::PartitionActiveOnCore {
                partition_id: target_partition,
                core_id: slice.core_id,
            });
        }

        bounce_quiesce.check_partition_quiesced(target_partition)?;

        // Mark halted in the scheduler without unregistering or draining events,
        // doorbells, SnapCommitAck bits, guest_timer_deadline_ns, or evt_masked.
        if scheduler.slot(target_partition).is_some() {
            let _ = scheduler.mark_halted(target_partition);
        }

        self.slots[idx].state = LifecycleSlotState::Stopped;
        Ok(())
    }

    /// Handles `PartitionOp::Scrub`: destroys all user ASIDs and the kernel ASID,
    /// synchronously invalidating every destroyed ASID on `slice.core_id`
    /// strictly before freeing page-table frames, drains target-only events,
    /// doorbells, and `SnapCommitAck` queue bits, unregisters from `scheduler`,
    /// and volatile-zeroes `PartitionContext`, `vcpu_state`, entire static RAM
    /// slice, and `[STATIC_DMA_ARENA]`.
    ///
    /// If any shootdown or zeroization step fails, the slot remains in
    /// [`LifecycleSlotState::Scrubbing`] with `scrub_required = true`, refusing
    /// `LoadElf` and `Start` until a subsequent scrub succeeds completely.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_scrub<S, M, T, R, B>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        target_partition: u16,
        address_spaces: &mut AddressSpaceSet,
        pt_mem: &mut M,
        tlb: &mut T,
        slot_mem: &mut R,
        agent_shared: &[Option<&S>],
        contexts: &mut [PartitionContext],
        scheduler: &mut CoreScheduler,
        active_users: &ActiveUserTracker,
        doorbells: &WorkerDoorbellTable,
        ack_queues: &SnapAckQueueTable,
        bounce_quiesce: &B,
    ) -> Result<ScrubOutcome, LifecycleError>
    where
        S: SharedStateOps + ?Sized,
        M: PageTableMemory,
        T: CoreTlbInvalidator,
        R: PartitionSlotMemory + ?Sized,
        B: BounceQuiesceTracker + ?Sized,
    {
        check_p0_caller(caller_partition_id)?;
        let slice = validate_target_agent(map, target_partition)?;
        validate_scheduler_core(target_partition, slice.core_id, scheduler.core_id())?;
        let idx = agent_slot_index(target_partition)?;

        let state = self.slots[idx].state;
        if !matches!(
            state,
            LifecycleSlotState::Stopped
                | LifecycleSlotState::Scrubbing
                | LifecycleSlotState::ReadyToLoad
                | LifecycleSlotState::Loaded
        ) {
            return Err(LifecycleError::InvalidState {
                partition_id: target_partition,
                state,
                op: PartitionOp::Scrub,
            });
        }

        if is_partition_on_core(active_users, scheduler, slice.core_id, target_partition) {
            return Err(LifecycleError::PartitionActiveOnCore {
                partition_id: target_partition,
                core_id: slice.core_id,
            });
        }
        bounce_quiesce.check_partition_quiesced(target_partition)?;

        let shared = lookup_shared(agent_shared, target_partition)?;
        let ctx = lookup_context_mut(contexts, target_partition)?;

        // Mark slot Scrubbing BEFORE destroying page tables or zeroing memory.
        self.slots[idx].state = LifecycleSlotState::Scrubbing;
        self.slots[idx].scrub_required = true;
        self.slots[idx].loaded = None;
        active_users.mark_halted(target_partition, 0);

        if scheduler.slot(target_partition).is_some() {
            let _ = scheduler.unregister(target_partition);
        }

        shared.swap_pending_events(0, Ordering::AcqRel);
        shared.store_poll_active(false);
        let cleared_doorbells = doorbells.clear_agent_all(target_partition);
        let cleared_snap_acks = ack_queues.clear_agent_all(target_partition);

        let (destroyed_user_asids, destroyed_kernel_asid) = destroy_partition_address_spaces(
            address_spaces,
            target_partition,
            slice.core_id,
            pt_mem,
            tlb,
        )?;

        ctx.scrub();

        if let Err(phase) = scrub_target_backing_memory(slot_mem, &slice) {
            return Err(LifecycleError::ScrubFailed {
                partition_id: target_partition,
                phase,
            });
        }

        self.slots[idx].state = LifecycleSlotState::ReadyToLoad;
        self.slots[idx].scrub_required = false;

        Ok(ScrubOutcome {
            destroyed_user_asids,
            destroyed_kernel_asid,
            cleared_doorbells,
            cleared_snap_acks,
        })
    }

    /// Handles `PartitionOp::LoadElf`: performs a bounded single-pass
    /// copy-then-validate of `PartitionLoadSpec`, ELF64 image, and `BootInfo`
    /// page from Partition 0 memory into hypervisor-private buffers, builds a
    /// verified W^X kernel root, and stages the image into the scrubbed slot.
    ///
    /// Rolls back page tables and re-scrubs target memory on any post-mutation
    /// error; if rollback scrub fails, the slot stays in
    /// [`LifecycleSlotState::Scrubbing`] with `scrub_required = true`.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn handle_load_elf<M, T, R, P, B>(
        &mut self,
        map: &StaticPartitionMap,
        p0_prot: P0ProtLayout,
        caller_partition_id: u16,
        target_partition: u16,
        arg_gpa: u64,
        address_spaces: &mut AddressSpaceSet,
        pt_mem: &mut M,
        tlb: &mut T,
        slot_mem: &mut R,
        p0_mem: &mut P,
        contexts: &mut [PartitionContext],
        scheduler: &CoreScheduler,
        active_users: &ActiveUserTracker,
        bounce_quiesce: &B,
        xsave_config: &XsaveConfig,
        elf_scratch: &mut [u8],
    ) -> Result<LoadedPartition, LifecycleError>
    where
        M: PageTableMemory,
        T: CoreTlbInvalidator,
        R: PartitionSlotMemory + ?Sized,
        P: P0MemIo + ?Sized,
        B: BounceQuiesceTracker + ?Sized,
    {
        check_p0_caller(caller_partition_id)?;
        let slice = validate_target_agent(map, target_partition)?;
        validate_scheduler_core(target_partition, slice.core_id, scheduler.core_id())?;
        let idx = agent_slot_index(target_partition)?;

        let state = self.slots[idx].state;
        if state == LifecycleSlotState::Scrubbing || self.slots[idx].scrub_required {
            return Err(LifecycleError::SlotUnscrubbed {
                partition_id: target_partition,
                state,
            });
        }
        if state != LifecycleSlotState::ReadyToLoad {
            return Err(LifecycleError::InvalidState {
                partition_id: target_partition,
                state,
                op: PartitionOp::LoadElf,
            });
        }
        if is_partition_on_core(active_users, scheduler, slice.core_id, target_partition) {
            return Err(LifecycleError::PartitionActiveOnCore {
                partition_id: target_partition,
                core_id: slice.core_id,
            });
        }
        bounce_quiesce.check_partition_quiesced(target_partition)?;

        let layout = self.slots[idx]
            .layout
            .ok_or(LifecycleError::MissingSlotLayout {
                partition_id: target_partition,
            })?;
        layout.validate_for_slice(&slice)?;

        if address_spaces.get(target_partition).is_some() {
            return Err(LifecycleError::AddressSpaceAlreadyPresent {
                partition_id: target_partition,
            });
        }

        // Single-pass copy of PartitionLoadSpec (32 bytes, 8-byte aligned).
        let _ = validate_p0_read_buffer(
            map,
            p0_prot,
            arg_gpa,
            PARTITION_LOAD_SPEC_LEN,
            core::mem::align_of::<PartitionLoadSpec>(),
        )?;
        let mut spec_raw = [0u8; PARTITION_LOAD_SPEC_LEN];
        p0_mem.read_p0_bytes(arg_gpa, &mut spec_raw)?;
        let spec = decode_load_spec_le(&spec_raw);
        scrub_slice_volatile(&mut spec_raw);
        spec.validate()?;

        if spec.ram_len != slice.hpa.len {
            return Err(LifecycleError::InvalidLoadSpec);
        }
        let max_elf = (elf_scratch.len() as u64).min(slice.kernel_typed_len);
        if spec.elf_len > max_elf {
            return Err(LifecycleError::ElfTooLarge {
                elf_len: spec.elf_len,
                limit: max_elf,
            });
        }
        let elf_len = usize::try_from(spec.elf_len).map_err(|_| LifecycleError::InvalidLoadSpec)?;

        let _ = validate_p0_read_buffer(map, p0_prot, spec.elf_gpa, elf_len, 1)?;
        let _ = validate_p0_read_buffer(
            map,
            p0_prot,
            spec.boot_info_gpa,
            BOOT_INFO_PAGE_LEN,
            PAGE_SIZE as usize,
        )?;

        // Copy both ELF image and BootInfo page single-pass into hypervisor-private
        // buffers before validating; always volatile-scrub scratch buffers on exit.
        let elf_guard = ScrubGuard::new(&mut elf_scratch[..elf_len]);
        p0_mem.read_p0_bytes(spec.elf_gpa, elf_guard.buf)?;

        let mut boot_info_raw = [0u8; BOOT_INFO_PAGE_LEN];
        let boot_guard = ScrubGuard::new(&mut boot_info_raw);
        p0_mem.read_p0_bytes(spec.boot_info_gpa, boot_guard.buf)?;

        let boot_info_arr: &[u8; BOOT_INFO_PAGE_LEN] = (&*boot_guard.buf)
            .try_into()
            .map_err(|_| LifecycleError::InvalidLoadSpec)?;
        let boot_info = decode_boot_info_page(boot_info_arr)?;
        let canonical_boot_info = encode_boot_info_page(&boot_info)?;
        if boot_info_arr != &canonical_boot_info {
            return Err(LifecycleError::BootInfoMismatch {
                partition_id: target_partition,
            });
        }
        validate_boot_info_for_slot(&boot_info, &slice)?;
        let _ = validate_vcpu_shared_state_gpa(&slice, boot_info.vcpu_shared_state_gpa)?;

        let elf = validate_elf64(elf_guard.buf)?;
        let ctx = lookup_context_mut(contexts, target_partition)?;

        // Build fresh verified kernel-ASID root matching exact W^X segment permissions,
        // read-only BootInfo page, 2 MiB DMA/untyped leaves, and PML4[511] entry area.
        let root_hpa_opt = address_spaces
            .init_agent(
                pt_mem,
                map,
                target_partition,
                layout.entry_area_pdpt_hpa,
                |gpa| elf.prot_for_kernel_page(gpa, layout.guest_boot_info_gpa),
            )?
            .agent_kernel_root()
            .map(|r| r.root_hpa);
        let Some(root_hpa) = root_hpa_opt else {
            self.rollback_failed_load(
                idx,
                target_partition,
                &slice,
                address_spaces,
                pt_mem,
                tlb,
                slot_mem,
                ctx,
            );
            return Err(LifecycleError::MissingAddressSpace {
                partition_id: target_partition,
            });
        };

        // Stage ELF segments and BootInfo page into target RAM; roll back fully on error.
        let mut ram_adapter = SlotPartitionRam {
            mem: slot_mem,
            partition_id: target_partition,
            len: slice.hpa.len,
        };
        let loaded = match stage_elf_into_ram(
            &elf,
            &boot_info,
            layout.guest_boot_info_gpa,
            layout.initial_rsp,
            &mut ram_adapter,
        ) {
            Ok(loaded) => loaded,
            Err(err) => {
                self.rollback_failed_load(
                    idx,
                    target_partition,
                    &slice,
                    address_spaces,
                    pt_mem,
                    tlb,
                    ram_adapter.mem,
                    ctx,
                );
                return Err(LifecycleError::Elf(err));
            }
        };

        if let Err(err) = verify_vcpu_shared_state_mapping(
            pt_mem,
            root_hpa,
            &slice,
            boot_info.vcpu_shared_state_gpa,
        ) {
            self.rollback_failed_load(
                idx,
                target_partition,
                &slice,
                address_spaces,
                pt_mem,
                tlb,
                slot_mem,
                ctx,
            );
            return Err(LifecycleError::Events(err));
        }

        let fresh_ctx = match PartitionContext::new_user_entry(
            loaded.entry_point,
            layout.initial_rsp,
            INITIAL_CPL3_RFLAGS,
            SegmentBases::zeroed(),
            xsave_config,
        ) {
            Ok(c) => c,
            Err(err) => {
                self.rollback_failed_load(
                    idx,
                    target_partition,
                    &slice,
                    address_spaces,
                    pt_mem,
                    tlb,
                    slot_mem,
                    ctx,
                );
                return Err(LifecycleError::ContextSwitch(err));
            }
        };
        *ctx = fresh_ctx;

        self.slots[idx].loaded = Some(loaded);
        self.slots[idx].state = LifecycleSlotState::Loaded;
        self.slots[idx].scrub_required = false;
        self.slots[idx].reload_count = self.slots[idx].reload_count.saturating_add(1);

        Ok(loaded)
    }

    /// Handles `PartitionOp::Start`: starts a `Loaded` slot with a fresh clean
    /// [`PartitionContext`] or resumes a clean `Stopped` slot, clears halted
    /// flags and pending events (for fresh start), and registers the target into
    /// `scheduler` without disturbing siblings or the core's host quantum deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_start<S>(
        &mut self,
        map: &StaticPartitionMap,
        caller_partition_id: u16,
        target_partition: u16,
        address_spaces: &AddressSpaceSet,
        agent_shared: &[Option<&S>],
        contexts: &mut [PartitionContext],
        scheduler: &mut CoreScheduler,
        active_users: &ActiveUserTracker,
        doorbells: &WorkerDoorbellTable,
        ack_queues: &SnapAckQueueTable,
        xsave_config: &XsaveConfig,
    ) -> Result<(), LifecycleError>
    where
        S: SharedStateOps + ?Sized,
    {
        check_p0_caller(caller_partition_id)?;
        let slice = validate_target_agent(map, target_partition)?;
        validate_scheduler_core(target_partition, slice.core_id, scheduler.core_id())?;
        let idx = agent_slot_index(target_partition)?;

        let state = self.slots[idx].state;
        if state == LifecycleSlotState::Scrubbing || self.slots[idx].scrub_required {
            return Err(LifecycleError::SlotUnscrubbed {
                partition_id: target_partition,
                state,
            });
        }
        if !matches!(
            state,
            LifecycleSlotState::Loaded | LifecycleSlotState::Stopped
        ) {
            return Err(LifecycleError::InvalidState {
                partition_id: target_partition,
                state,
                op: PartitionOp::Start,
            });
        }
        if is_partition_on_core(active_users, scheduler, slice.core_id, target_partition) {
            return Err(LifecycleError::PartitionActiveOnCore {
                partition_id: target_partition,
                core_id: slice.core_id,
            });
        }
        if address_spaces.get(target_partition).is_none() {
            return Err(LifecycleError::MissingAddressSpace {
                partition_id: target_partition,
            });
        }

        let shared = lookup_shared(agent_shared, target_partition)?;
        let ctx = lookup_context_mut(contexts, target_partition)?;

        match state {
            LifecycleSlotState::Loaded => {
                let loaded = self.slots[idx].loaded.ok_or(LifecycleError::InvalidState {
                    partition_id: target_partition,
                    state,
                    op: PartitionOp::Start,
                })?;
                let fresh_ctx = PartitionContext::new_user_entry(
                    loaded.entry_point,
                    loaded.entry_frame.rsp,
                    INITIAL_CPL3_RFLAGS,
                    SegmentBases::zeroed(),
                    xsave_config,
                )?;
                *ctx = fresh_ctx;

                shared.swap_pending_events(0, Ordering::AcqRel);
                shared.store_poll_active(false);
                let _ = doorbells.clear_agent_all(target_partition);
                let _ = ack_queues.clear_agent_all(target_partition);

                if scheduler.slot(target_partition).is_some() {
                    let _ = scheduler.unregister(target_partition);
                }
                scheduler.register(target_partition)?;
            }
            LifecycleSlotState::Stopped => {
                ctx.validate(xsave_config)?;
                if scheduler.slot(target_partition).is_some() {
                    scheduler.mark_runnable(target_partition)?;
                } else {
                    scheduler.register(target_partition)?;
                }
            }
            other => {
                return Err(LifecycleError::InvalidState {
                    partition_id: target_partition,
                    state: other,
                    op: PartitionOp::Start,
                });
            }
        }

        active_users.clear_halted(target_partition, 0);
        self.slots[idx].state = LifecycleSlotState::Running;
        Ok(())
    }

    /// Dispatches a decoded `P0Call::PartitionControl` request into the matching
    /// lifecycle operation, returning `RDX` output on success (`PartitionState`
    /// for `QueryState`, `0` otherwise).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_partition_control<S, M, T, R, P, B, I>(
        &mut self,
        map: &StaticPartitionMap,
        p0_prot: P0ProtLayout,
        caller_partition_id: u16,
        caller_core_id: u16,
        target_partition: u16,
        op: PartitionOp,
        arg_gpa: u64,
        address_spaces: &mut AddressSpaceSet,
        pt_mem: &mut M,
        tlb: &mut T,
        slot_mem: &mut R,
        p0_mem: &mut P,
        agent_shared: &[Option<&S>],
        contexts: &mut [PartitionContext],
        scheduler: &mut CoreScheduler,
        active_users: &ActiveUserTracker,
        doorbells: &WorkerDoorbellTable,
        ack_queues: &SnapAckQueueTable,
        bounce_quiesce: &B,
        event_ipi: &mut I,
        xsave_config: &XsaveConfig,
        elf_scratch: &mut [u8],
    ) -> Result<u64, LifecycleError>
    where
        S: SharedStateOps + ?Sized,
        M: PageTableMemory,
        T: CoreTlbInvalidator,
        R: PartitionSlotMemory + ?Sized,
        P: P0MemIo + ?Sized,
        B: BounceQuiesceTracker + ?Sized,
        I: EventIpiSender + ?Sized,
    {
        check_p0_caller(caller_partition_id)?;
        if op != PartitionOp::LoadElf && arg_gpa != 0 {
            return Err(LifecycleError::InvalidLoadSpec);
        }
        match op {
            PartitionOp::Stop => {
                self.handle_stop(
                    map,
                    caller_partition_id,
                    caller_core_id,
                    target_partition,
                    agent_shared,
                    scheduler,
                    active_users,
                    doorbells,
                    ack_queues,
                    bounce_quiesce,
                    event_ipi,
                )?;
                Ok(0)
            }
            PartitionOp::Scrub => {
                let _ = self.handle_scrub(
                    map,
                    caller_partition_id,
                    target_partition,
                    address_spaces,
                    pt_mem,
                    tlb,
                    slot_mem,
                    agent_shared,
                    contexts,
                    scheduler,
                    active_users,
                    doorbells,
                    ack_queues,
                    bounce_quiesce,
                )?;
                Ok(0)
            }
            PartitionOp::LoadElf => {
                let _ = self.handle_load_elf(
                    map,
                    p0_prot,
                    caller_partition_id,
                    target_partition,
                    arg_gpa,
                    address_spaces,
                    pt_mem,
                    tlb,
                    slot_mem,
                    p0_mem,
                    contexts,
                    scheduler,
                    active_users,
                    bounce_quiesce,
                    xsave_config,
                    elf_scratch,
                )?;
                Ok(0)
            }
            PartitionOp::Start => {
                self.handle_start(
                    map,
                    caller_partition_id,
                    target_partition,
                    address_spaces,
                    agent_shared,
                    contexts,
                    scheduler,
                    active_users,
                    doorbells,
                    ack_queues,
                    xsave_config,
                )?;
                Ok(0)
            }
            PartitionOp::QueryState => {
                let state = self.handle_query_state(map, caller_partition_id, target_partition)?;
                Ok(u64::from(state.as_u32()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_failed_load<M, T, R>(
        &mut self,
        idx: usize,
        target_partition: u16,
        slice: &PartitionSlice,
        address_spaces: &mut AddressSpaceSet,
        pt_mem: &mut M,
        tlb: &mut T,
        slot_mem: &mut R,
        ctx: &mut PartitionContext,
    ) where
        M: PageTableMemory,
        T: CoreTlbInvalidator,
        R: PartitionSlotMemory + ?Sized,
    {
        ctx.scrub();
        self.slots[idx].loaded = None;
        let tlb_ok = destroy_partition_address_spaces(
            address_spaces,
            target_partition,
            slice.core_id,
            pt_mem,
            tlb,
        )
        .is_ok();
        let scrub_ok = scrub_target_backing_memory(slot_mem, slice).is_ok();
        if tlb_ok && scrub_ok {
            self.slots[idx].state = LifecycleSlotState::ReadyToLoad;
            self.slots[idx].scrub_required = false;
        } else {
            self.slots[idx].state = LifecycleSlotState::Scrubbing;
            self.slots[idx].scrub_required = true;
        }
    }
}

/// [`P0ExtensionHandler`] adapter wiring `P0Call::PartitionControl` (`0x0105`)
/// into `p0_gate::dispatch_p0_call` / `dispatch_unified_hypercall`, forwarding
/// any other extension call to `inner`.
pub struct PartitionLifecycleExtHandler<'a, S, M, T, R, P, B, I, E>
where
    S: SharedStateOps + ?Sized,
    M: PageTableMemory,
    T: CoreTlbInvalidator,
    R: PartitionSlotMemory + ?Sized,
    P: P0MemIo + ?Sized,
    B: BounceQuiesceTracker + ?Sized,
    I: EventIpiSender + ?Sized,
    E: P0ExtensionHandler + ?Sized,
{
    pub table: &'a mut PartitionLifecycleTable,
    pub map: &'a StaticPartitionMap,
    pub p0_prot: P0ProtLayout,
    pub caller_core_id: u16,
    pub address_spaces: &'a mut AddressSpaceSet,
    pub pt_mem: &'a mut M,
    pub tlb: &'a mut T,
    pub slot_mem: &'a mut R,
    pub p0_mem: &'a mut P,
    pub agent_shared: &'a [Option<&'a S>],
    pub contexts: &'a mut [PartitionContext],
    pub scheduler: &'a mut CoreScheduler,
    pub active_users: &'a ActiveUserTracker,
    pub doorbells: &'a WorkerDoorbellTable,
    pub ack_queues: &'a SnapAckQueueTable,
    pub bounce_quiesce: &'a B,
    pub event_ipi: &'a mut I,
    pub xsave_config: &'a XsaveConfig,
    pub elf_scratch: &'a mut [u8],
    pub inner: &'a mut E,
}

impl<S, M, T, R, P, B, I, E> P0ExtensionHandler
    for PartitionLifecycleExtHandler<'_, S, M, T, R, P, B, I, E>
where
    S: SharedStateOps + ?Sized,
    M: PageTableMemory,
    T: CoreTlbInvalidator,
    R: PartitionSlotMemory + ?Sized,
    P: P0MemIo + ?Sized,
    B: BounceQuiesceTracker + ?Sized,
    I: EventIpiSender + ?Sized,
    E: P0ExtensionHandler + ?Sized,
{
    fn handle_extension(&mut self, worker_id: u16, call: P0Call) -> Option<HypercallResult> {
        match call {
            P0Call::PartitionControl {
                target_partition,
                op,
                arg_gpa,
            } => {
                let res = self.table.handle_partition_control(
                    self.map,
                    self.p0_prot,
                    PARTITION_ZERO_ID, // caller verified == 0 by dispatch_p0_call
                    self.caller_core_id,
                    target_partition,
                    op,
                    arg_gpa,
                    self.address_spaces,
                    self.pt_mem,
                    self.tlb,
                    self.slot_mem,
                    self.p0_mem,
                    self.agent_shared,
                    self.contexts,
                    self.scheduler,
                    self.active_users,
                    self.doorbells,
                    self.ack_queues,
                    self.bounce_quiesce,
                    self.event_ipi,
                    self.xsave_config,
                    self.elf_scratch,
                );
                match res {
                    Ok(rdx) => Some(HypercallResult::with_outputs(HvStatus::Ok, rdx, 0, 0)),
                    Err(err) => Some(HypercallResult::status(err.into())),
                }
            }
            other => self.inner.handle_extension(worker_id, other),
        }
    }
}

/// Decodes a 32-byte little-endian [`PartitionLoadSpec`].
#[must_use]
pub fn decode_load_spec_le(raw: &[u8; PARTITION_LOAD_SPEC_LEN]) -> PartitionLoadSpec {
    PartitionLoadSpec {
        elf_gpa: u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]),
        elf_len: u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        boot_info_gpa: u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]),
        ram_len: u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]),
    }
}

/// Encodes a [`PartitionLoadSpec`] into its 32-byte little-endian wire form.
#[must_use]
pub fn encode_load_spec_le(spec: &PartitionLoadSpec) -> [u8; PARTITION_LOAD_SPEC_LEN] {
    let mut out = [0u8; PARTITION_LOAD_SPEC_LEN];
    out[0..8].copy_from_slice(&spec.elf_gpa.to_le_bytes());
    out[8..16].copy_from_slice(&spec.elf_len.to_le_bytes());
    out[16..24].copy_from_slice(&spec.boot_info_gpa.to_le_bytes());
    out[24..32].copy_from_slice(&spec.ram_len.to_le_bytes());
    out
}

/// Validates a readable Partition 0 source buffer against `map`, `p0_prot`,
/// alignment, overflow, and disjointness from all non-P0 physical regions.
///
/// Rejects addresses inside Partition 0's executable `.text` prefix
/// (`gpa < p0_prot.text_end`) while allowing read-only `.rodata` and `.data`/heap
/// buffers up to `R_0.len`.
pub fn validate_p0_read_buffer(
    map: &StaticPartitionMap,
    p0_prot: P0ProtLayout,
    gpa: u64,
    byte_len: usize,
    align: usize,
) -> Result<HpaRange, LifecycleError> {
    map.validate()
        .map_err(|_| LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    let p0 = map
        .p0_slice()
        .ok_or(LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    p0_prot
        .validate(p0.hpa.len)
        .map_err(|_| LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    if byte_len == 0 || gpa < p0_prot.text_end {
        return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
    }
    if align > 1 && !(gpa as usize).is_multiple_of(align) {
        return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let len_u64 = u64::try_from(byte_len)
        .map_err(|_| LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    let end = gpa
        .checked_add(len_u64)
        .ok_or(LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    if end > p0.hpa.len {
        return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let hpa_base = p0
        .hpa
        .base
        .checked_add(gpa)
        .ok_or(LifecycleError::InvalidP0Buffer { gpa, len: byte_len })?;
    let range = HpaRange::new(hpa_base, len_u64);
    if range.end().is_none() || !p0.hpa.contains_range(&range) {
        return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
    }
    if range.overlaps(&map.hv_reserved)
        || range.overlaps(&map.swiotlb)
        || range.overlaps(&map.pt_pool.hpa)
    {
        return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
    }
    let limit = map.partition_count.min(map.partitions.len());
    for part in map.partitions[..limit].iter().flatten() {
        if part.partition_id != PARTITION_ZERO_ID && range.overlaps(&part.hpa) {
            return Err(LifecycleError::InvalidP0Buffer { gpa, len: byte_len });
        }
    }
    Ok(range)
}

/// Validates that `caller_partition_id == PARTITION_ZERO_ID`.
pub const fn check_p0_caller(caller_partition_id: u16) -> Result<(), LifecycleError> {
    if caller_partition_id != PARTITION_ZERO_ID {
        return Err(LifecycleError::NotPartition0 {
            caller_partition_id,
        });
    }
    Ok(())
}

/// Validates that `target_partition` names an active static **agent** slot in
/// `map` (never Partition 0, never out of range, never a sparse gap).
pub fn validate_target_agent(
    map: &StaticPartitionMap,
    target_partition: u16,
) -> Result<PartitionSlice, LifecycleError> {
    let _ = agent_slot_index(target_partition)?;
    let slice = map
        .partition(target_partition)
        .copied()
        .filter(|p| p.kind == PartitionKind::Agent)
        .ok_or(LifecycleError::InvalidTargetPartition {
            partition_id: target_partition,
        })?;
    if slice.core_id >= map.total_cores || usize::from(slice.core_id) >= MAX_CORES {
        return Err(LifecycleError::InvalidTargetCore {
            partition_id: target_partition,
            expected_core_id: map.total_cores.min(MAX_CORES as u16),
            actual_core_id: slice.core_id,
        });
    }
    if slice.vcpu_count != 1 {
        return Err(LifecycleError::SeveralVcpus {
            partition_id: target_partition,
        });
    }
    Ok(slice)
}

/// Returns `true` iff `partition_id` is currently on `core_id` in either a user
/// ASID (`active_users`) or its kernel ASID (`scheduler.current()`).
#[inline]
fn is_partition_on_core(
    active_users: &ActiveUserTracker,
    scheduler: &CoreScheduler,
    core_id: u16,
    partition_id: u16,
) -> bool {
    active_users.active_partition(core_id) == partition_id
        || scheduler.current() == Some(partition_id)
}

const fn agent_slot_index(partition_id: u16) -> Result<usize, LifecycleError> {
    if partition_id == PARTITION_ZERO_ID || (partition_id as usize) > MAX_AGENTS {
        return Err(LifecycleError::InvalidTargetPartition { partition_id });
    }
    Ok((partition_id - 1) as usize)
}

const fn validate_scheduler_core(
    partition_id: u16,
    expected_core_id: u16,
    actual_core_id: u16,
) -> Result<(), LifecycleError> {
    if expected_core_id != actual_core_id {
        return Err(LifecycleError::InvalidTargetCore {
            partition_id,
            expected_core_id,
            actual_core_id,
        });
    }
    Ok(())
}

fn lookup_shared<'a, S: SharedStateOps + ?Sized>(
    agent_shared: &'a [Option<&'a S>],
    partition_id: u16,
) -> Result<&'a S, LifecycleError> {
    agent_shared
        .get(usize::from(partition_id))
        .and_then(|s| *s)
        .ok_or(LifecycleError::MissingSharedState { partition_id })
}

fn lookup_context_mut(
    contexts: &mut [PartitionContext],
    partition_id: u16,
) -> Result<&mut PartitionContext, LifecycleError> {
    contexts
        .get_mut(usize::from(partition_id))
        .ok_or(LifecycleError::MissingContext { partition_id })
}

fn validate_boot_info_for_slot(
    boot_info: &BootInfo,
    slice: &PartitionSlice,
) -> Result<(), LifecycleError> {
    if boot_info.partition_id != u32::from(slice.partition_id)
        || boot_info.partition_id == 0
        || boot_info.ram_len != slice.hpa.len
        || boot_info.kernel_typed_base != 0
        || boot_info.kernel_typed_len != slice.kernel_typed_len
        || boot_info.dma_arena_base != slice.dma_offset
        || boot_info.dma_arena_len != AGENT_DMA_ARENA_SIZE
        || boot_info.vcpu_count() != usize::from(slice.vcpu_count)
    {
        return Err(LifecycleError::BootInfoMismatch {
            partition_id: slice.partition_id,
        });
    }
    Ok(())
}

fn destroy_partition_address_spaces<M: PageTableMemory, T: CoreTlbInvalidator>(
    address_spaces: &mut AddressSpaceSet,
    target_partition: u16,
    target_core_id: u16,
    pt_mem: &mut M,
    tlb: &mut T,
) -> Result<(usize, bool), LifecycleError> {
    let mut active_asids = [false; USER_ASID_SLOTS];
    let Some(space) = address_spaces.get(target_partition) else {
        return Ok((0, false));
    };
    let has_kernel = space.agent_kernel_root().is_some();
    for asid in 1..=MAX_USER_ASIDS {
        if space.user_root(asid).is_some() {
            active_asids[usize::from(asid - 1)] = true;
        }
    }

    // Flush ALL active PCIDs on target_core_id strictly BEFORE freeing any
    // page-table frames back to `pt_mem`. If any shootdown fails, leave
    // `address_spaces` intact so no freed frame can ever have a stale TLB entry.
    let mut destroyed_user_asids = 0usize;
    for (slot_idx, was_active) in active_asids.iter().enumerate() {
        if *was_active {
            let asid = (slot_idx as u16) + 1;
            tlb.invpcid_single_context_on_core(target_core_id, asid)
                .map_err(|status| LifecycleError::TlbShootdownFailed {
                    partition_id: target_partition,
                    core_id: target_core_id,
                    pcid: asid,
                    status,
                })?;
            destroyed_user_asids += 1;
        }
    }
    if has_kernel {
        tlb.invpcid_single_context_on_core(target_core_id, 0)
            .map_err(|status| LifecycleError::TlbShootdownFailed {
                partition_id: target_partition,
                core_id: target_core_id,
                pcid: 0,
                status,
            })?;
    }

    let _destroyed = address_spaces.destroy_partition(target_partition, pt_mem);
    Ok((destroyed_user_asids, has_kernel))
}

fn scrub_target_backing_memory<R: PartitionSlotMemory + ?Sized>(
    slot_mem: &mut R,
    slice: &PartitionSlice,
) -> Result<(), ScrubPhase> {
    slot_mem
        .scrub_vcpu_state(slice.partition_id)
        .map_err(|_| ScrubPhase::VcpuState)?;
    slot_mem
        .zero_ram_range(slice.partition_id, 0, slice.hpa.len)
        .map_err(|_| ScrubPhase::Ram)?;
    slot_mem
        .zero_dma_arena(slice.partition_id)
        .map_err(|_| ScrubPhase::DmaArena)?;
    Ok(())
}

struct ScrubGuard<'a> {
    buf: &'a mut [u8],
}

impl<'a> ScrubGuard<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf }
    }
}

impl Drop for ScrubGuard<'_> {
    fn drop(&mut self) {
        scrub_slice_volatile(self.buf);
    }
}

struct SlotPartitionRam<'a, R: PartitionSlotMemory + ?Sized> {
    mem: &'a mut R,
    partition_id: u16,
    len: u64,
}

impl<R: PartitionSlotMemory + ?Sized> PartitionRam for SlotPartitionRam<'_, R> {
    fn len(&self) -> u64 {
        self.len
    }

    fn zero_range(&mut self, gpa: u64, len: u64) -> Result<(), ElfError> {
        self.mem
            .zero_ram_range(self.partition_id, gpa, len)
            .map_err(ElfError::PageTable)
    }

    fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), ElfError> {
        self.mem
            .write_ram_bytes(self.partition_id, gpa, src)
            .map_err(ElfError::PageTable)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{
        BOOT_INFO_MAGIC, BOOT_INFO_VERSION, EV_SNAP_DOORBELL, EV_TIMER, EV_VIRTIO_BLK,
        LARGE_PAGE_SIZE, STATIC_DMA_ARENA_SIZE,
    };

    use super::*;
    use crate::address_space::verify_partition_isolation;
    use crate::context_switch::SavedGprs;
    use crate::dma_notify::{handle_dma_notify, DmaNotifyError, DoorbellIpiSender};
    use crate::elf_loader::{EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};
    use crate::entry_area::{build_entry_area_pdpt, EntryAreaFrames};
    use crate::events_timer::AtomicVcpuSharedState;
    use crate::p0_gate::{dispatch_p0_call, NoP0Extension, P0GateError};
    use crate::page_table::PageTableMemory;
    use crate::partition_map::{AGENT_FIXED_KERNEL_MEM, MAX_PARTITIONS, P0_PT_QUOTA_FRAMES};
    use crate::syscall::HypercallRegs;

    const AGENT_RAM_LEN: u64 = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE + LARGE_PAGE_SIZE;
    const P0_RAM_LEN: u64 = 4 * LARGE_PAGE_SIZE;
    const GUEST_BOOT_INFO_GPA: u64 = 0x0040_0000;
    const INITIAL_RSP: u64 = 0x0040_4000;
    const VCPU_SHARED_GPA: u64 = 0x0040_5000;
    const ENTRY_PDPT_1: FrameId = 0x10_0000;

    fn sample_entry_area_frames(base: FrameId) -> EntryAreaFrames {
        let mut cur = base;
        let mut next = || {
            let f = cur;
            cur += PAGE_SIZE;
            f
        };
        let trampoline_hpa = next();
        let gdt_tss_hpa = next();
        let idt_hpa = next();
        let meta_hpa = next();
        let mut stack = || [next(), next(), next(), next()];
        EntryAreaFrames {
            trampoline_hpa,
            gdt_tss_hpa,
            idt_hpa,
            meta_hpa,
            syscall_stack_hpas: stack(),
            ist_nmi_stack_hpas: stack(),
            ist_db_stack_hpas: stack(),
            ist_df_stack_hpas: stack(),
            ist_mc_stack_hpas: stack(),
            ist_vc_ve_stack_hpas: stack(),
        }
    }

    fn setup_entry_area(pt_mem: &mut MockPtMem, base: FrameId) -> FrameId {
        let saved_alloc = pt_mem.allocated_frames;
        let pdpt = build_entry_area_pdpt(pt_mem, &sample_entry_area_frames(base))
            .expect("valid entry area pdpt");
        pt_mem.allocated_frames = saved_alloc;
        pdpt
    }

    fn test_map() -> StaticPartitionMap {
        let mut base = 0x0100_0000u64;
        let hv_reserved = HpaRange::new(base, LARGE_PAGE_SIZE);
        base += LARGE_PAGE_SIZE;
        let swiotlb = HpaRange::new(base, LARGE_PAGE_SIZE);
        base += LARGE_PAGE_SIZE;
        let pt_pool =
            crate::partition_map::PtFramePool::new(HpaRange::new(base, 16 * LARGE_PAGE_SIZE));
        base += 16 * LARGE_PAGE_SIZE;

        let mut p0_worker_cores = [0u16; crate::partition_map::MAX_P0_WORKERS];
        p0_worker_cores[0] = 0;

        let mut partitions = [None; MAX_PARTITIONS];
        partitions[0] = Some(PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(base, P0_RAM_LEN),
            dma_offset: 0,
            kernel_typed_len: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: P0_PT_QUOTA_FRAMES,
        });
        base += P0_RAM_LEN;

        // Agent 1 pinned to core 1.
        partitions[1] = Some(PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(base, AGENT_RAM_LEN),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 2048,
        });
        base += AGENT_RAM_LEN;

        // Agent 2 pinned to core 1 (sibling on the same core!).
        partitions[2] = Some(PartitionSlice {
            partition_id: 2,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(base, AGENT_RAM_LEN),
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            core_id: 1,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 2048,
        });

        let map = StaticPartitionMap {
            hv_reserved,
            swiotlb,
            pt_pool,
            p0_worker_cores,
            p0_worker_count: 1,
            total_cores: 2,
            partitions,
            partition_count: 3,
        };
        map.validate().expect("test map valid");
        map
    }

    struct MockPtMem {
        next_frame: FrameId,
        frames: BTreeMap<FrameId, [u64; 512]>,
        live_counts: BTreeMap<FrameId, u16>,
        freed_frames: usize,
        allocated_frames: usize,
        seq: Option<std::sync::Arc<core::sync::atomic::AtomicU64>>,
        first_free_seq: Option<u64>,
    }

    impl MockPtMem {
        fn new() -> Self {
            Self {
                next_frame: 0x0020_0000,
                frames: BTreeMap::new(),
                live_counts: BTreeMap::new(),
                freed_frames: 0,
                allocated_frames: 0,
                seq: None,
                first_free_seq: None,
            }
        }

        fn live_frames(&self) -> usize {
            self.frames.len()
        }
    }

    impl PageTableMemory for MockPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let f = self.next_frame;
            self.next_frame += PAGE_SIZE;
            self.frames.insert(f, [0u64; 512]);
            self.live_counts.insert(f, 0);
            self.allocated_frames += 1;
            Ok(f)
        }

        fn free_frame(&mut self, frame: FrameId) {
            if self.frames.remove(&frame).is_some() {
                if let Some(seq) = &self.seq {
                    let s = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    if self.first_free_seq.is_none() {
                        self.first_free_seq = Some(s);
                    }
                }
                self.live_counts.remove(&frame);
                self.freed_frames += 1;
            }
        }

        fn read_entry(&self, table: FrameId, index: usize) -> u64 {
            self.frames.get(&table).map_or(0, |t| t[index])
        }

        fn write_entry(&mut self, table: FrameId, index: usize, value: u64) {
            if let Some(t) = self.frames.get_mut(&table) {
                t[index] = value;
            }
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live_counts.get(&table_hpa).copied().unwrap_or(0)
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            self.live_counts.insert(table_hpa, count);
        }
    }

    #[derive(Default)]
    struct MockTlb {
        calls: Vec<(u16, u16)>,
        fail_on_pcid: Option<u16>,
        seq: Option<std::sync::Arc<core::sync::atomic::AtomicU64>>,
        last_flush_seq: u64,
    }

    impl CoreTlbInvalidator for MockTlb {
        fn invpcid_single_context_on_core(
            &mut self,
            target_core_id: u16,
            pcid: u16,
        ) -> Result<(), HvStatus> {
            self.calls.push((target_core_id, pcid));
            if self.fail_on_pcid == Some(pcid) {
                return Err(HvStatus::Eio);
            }
            if let Some(seq) = &self.seq {
                self.last_flush_seq = seq.fetch_add(1, Ordering::SeqCst) + 1;
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockIpi {
        sent_to: Vec<u16>,
    }

    impl EventIpiSender for MockIpi {
        fn send_event_ipi(&mut self, target_core_id: u16) -> Result<(), P0GateError> {
            self.sent_to.push(target_core_id);
            Ok(())
        }
    }

    impl DoorbellIpiSender for MockIpi {
        fn send_doorbell_ipi(&mut self, target_core_id: u16) -> Result<(), DmaNotifyError> {
            self.sent_to.push(target_core_id);
            Ok(())
        }
    }

    fn regs_from_raw(raw: [u64; 5]) -> HypercallRegs {
        HypercallRegs {
            rax: raw[0],
            rdi: raw[1],
            rsi: raw[2],
            rdx: raw[3],
            r10: raw[4],
            ..HypercallRegs::default()
        }
    }

    #[cfg(feature = "test-console")]
    struct NoConsole;

    #[cfg(feature = "test-console")]
    impl crate::p0_gate::ConsoleSink for NoConsole {
        fn write_console(&mut self, _agent_partition: u16, _bytes: &[u8]) -> Result<(), HvStatus> {
            Ok(())
        }
    }

    struct MockP0Mem {
        data: Vec<u8>,
    }

    impl MockP0Mem {
        fn new(len: usize) -> Self {
            Self {
                data: vec![0u8; len],
            }
        }

        fn write_at(&mut self, gpa: u64, bytes: &[u8]) {
            let start = gpa as usize;
            self.data[start..start + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl P0MemIo for MockP0Mem {
        fn read_p0_bytes(&self, gpa: u64, dst: &mut [u8]) -> Result<(), HvStatus> {
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(dst.len()).ok_or(HvStatus::Efault)?;
            let slice = self.data.get(start..end).ok_or(HvStatus::Efault)?;
            dst.copy_from_slice(slice);
            Ok(())
        }

        fn write_p0_bytes(&mut self, gpa: u64, src: &[u8]) -> Result<(), HvStatus> {
            let start = usize::try_from(gpa).map_err(|_| HvStatus::Efault)?;
            let end = start.checked_add(src.len()).ok_or(HvStatus::Efault)?;
            let slice = self.data.get_mut(start..end).ok_or(HvStatus::Efault)?;
            slice.copy_from_slice(src);
            Ok(())
        }
    }

    struct MockSlotMem {
        ram: BTreeMap<u16, Vec<u8>>,
        dma: BTreeMap<u16, Vec<u8>>,
        vcpu: BTreeMap<u16, [u8; 64]>,
        fail_ram_zero: Option<u16>,
        fail_dma_zero: Option<u16>,
        fail_vcpu_scrub: Option<u16>,
        fail_write_after: Option<usize>,
        write_calls: usize,
    }

    impl MockSlotMem {
        fn new(map: &StaticPartitionMap) -> Self {
            let mut ram = BTreeMap::new();
            let mut dma = BTreeMap::new();
            let mut vcpu = BTreeMap::new();
            for pid in [1u16, 2u16] {
                let s = map.partition(pid).unwrap();
                ram.insert(pid, vec![0u8; s.hpa.len as usize]);
                dma.insert(pid, vec![0u8; AGENT_DMA_ARENA_SIZE as usize]);
                vcpu.insert(pid, [0u8; 64]);
            }
            Self {
                ram,
                dma,
                vcpu,
                fail_ram_zero: None,
                fail_dma_zero: None,
                fail_vcpu_scrub: None,
                fail_write_after: None,
                write_calls: 0,
            }
        }

        fn fill_dirty(&mut self, pid: u16, byte: u8) {
            self.ram.get_mut(&pid).unwrap().fill(byte);
            self.dma.get_mut(&pid).unwrap().fill(byte);
            self.vcpu.get_mut(&pid).unwrap().fill(byte);
        }

        fn is_all_zero(&self, pid: u16) -> bool {
            self.ram[&pid].iter().all(|&b| b == 0)
                && self.dma[&pid].iter().all(|&b| b == 0)
                && self.vcpu[&pid].iter().all(|&b| b == 0)
        }

        fn is_all_byte(&self, pid: u16, byte: u8) -> bool {
            self.ram[&pid].iter().all(|&b| b == byte)
                && self.dma[&pid].iter().all(|&b| b == byte)
                && self.vcpu[&pid].iter().all(|&b| b == byte)
        }
    }

    impl PartitionSlotMemory for MockSlotMem {
        fn ram_len(&self, partition_id: u16) -> Result<u64, HvStatus> {
            self.ram
                .get(&partition_id)
                .map(|v| v.len() as u64)
                .ok_or(HvStatus::Einval)
        }

        fn zero_ram_range(
            &mut self,
            partition_id: u16,
            offset: u64,
            len: u64,
        ) -> Result<(), HvStatus> {
            if self.fail_ram_zero == Some(partition_id) {
                return Err(HvStatus::Eio);
            }
            let buf = self.ram.get_mut(&partition_id).ok_or(HvStatus::Einval)?;
            let start = usize::try_from(offset).map_err(|_| HvStatus::Einval)?;
            let end = start
                .checked_add(usize::try_from(len).map_err(|_| HvStatus::Einval)?)
                .ok_or(HvStatus::Einval)?;
            let slice = buf.get_mut(start..end).ok_or(HvStatus::Einval)?;
            scrub_slice_volatile(slice);
            Ok(())
        }

        fn zero_dma_arena(&mut self, partition_id: u16) -> Result<(), HvStatus> {
            if self.fail_dma_zero == Some(partition_id) {
                return Err(HvStatus::Eio);
            }
            let buf = self.dma.get_mut(&partition_id).ok_or(HvStatus::Einval)?;
            scrub_slice_volatile(buf);
            Ok(())
        }

        fn scrub_vcpu_state(&mut self, partition_id: u16) -> Result<(), HvStatus> {
            if self.fail_vcpu_scrub == Some(partition_id) {
                return Err(HvStatus::Eio);
            }
            let buf = self.vcpu.get_mut(&partition_id).ok_or(HvStatus::Einval)?;
            scrub_slice_volatile(buf);
            Ok(())
        }

        fn write_ram_bytes(
            &mut self,
            partition_id: u16,
            offset: u64,
            src: &[u8],
        ) -> Result<(), HvStatus> {
            if let Some(limit) = self.fail_write_after {
                if self.write_calls >= limit {
                    return Err(HvStatus::Eio);
                }
            }
            self.write_calls += 1;
            let buf = self.ram.get_mut(&partition_id).ok_or(HvStatus::Einval)?;
            let start = usize::try_from(offset).map_err(|_| HvStatus::Einval)?;
            let end = start.checked_add(src.len()).ok_or(HvStatus::Einval)?;
            let slice = buf.get_mut(start..end).ok_or(HvStatus::Einval)?;
            slice.copy_from_slice(src);
            Ok(())
        }
    }

    fn make_boot_info(pid: u16) -> BootInfo {
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = u32::from(pid);
        bi.ram_len = AGENT_RAM_LEN;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = AGENT_FIXED_KERNEL_MEM;
        bi.dma_arena_base = AGENT_FIXED_KERNEL_MEM;
        bi.dma_arena_len = STATIC_DMA_ARENA_SIZE as u64;
        bi.user_untyped_base = AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE;
        bi.user_untyped_len = LARGE_PAGE_SIZE;
        bi.vcpu_shared_state_gpa = VCPU_SHARED_GPA;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.tsc_mult = 1;
        bi.tsc_shift = 0;
        bi.tsc_khz = 1_000_000;
        bi
    }

    fn make_elf(text_flags: u32, text_fill: u8) -> Vec<u8> {
        let mut img = vec![0u8; 0x3000];
        // ELF header
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&0x0010_0000u64.to_le_bytes()); // e_entry
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PH0: R-X .text at 0x10_0000 (file off 0x1000, size 0x1000)
        let ph0 = 64usize;
        img[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[ph0 + 4..ph0 + 8].copy_from_slice(&text_flags.to_le_bytes());
        img[ph0 + 8..ph0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        img[ph0 + 16..ph0 + 24].copy_from_slice(&0x0010_0000u64.to_le_bytes());
        img[ph0 + 24..ph0 + 32].copy_from_slice(&0x0010_0000u64.to_le_bytes());
        img[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        img[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        img[ph0 + 48..ph0 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

        // PH1: RW- .data/.bss at 0x20_0000 (file off 0x2000, filesz 0x400, memsz 0x2000)
        let ph1 = 64 + 56;
        img[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[ph1 + 4..ph1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        img[ph1 + 8..ph1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
        img[ph1 + 16..ph1 + 24].copy_from_slice(&0x0020_0000u64.to_le_bytes());
        img[ph1 + 24..ph1 + 32].copy_from_slice(&0x0020_0000u64.to_le_bytes());
        img[ph1 + 32..ph1 + 40].copy_from_slice(&0x400u64.to_le_bytes());
        img[ph1 + 40..ph1 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        img[ph1 + 48..ph1 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

        img[0x1000..0x2000].fill(text_fill);
        img[0x2000..0x2400].fill(0x5A);
        img
    }

    fn stage_load_in_p0(
        p0_mem: &mut MockP0Mem,
        elf: &[u8],
        boot_info: &BootInfo,
        spec_gpa: u64,
        elf_gpa: u64,
        boot_gpa: u64,
    ) -> PartitionLoadSpec {
        let encoded_bi = encode_boot_info_page(boot_info).expect("valid boot info");
        p0_mem.write_at(elf_gpa, elf);
        p0_mem.write_at(boot_gpa, &encoded_bi);
        let spec = PartitionLoadSpec {
            elf_gpa,
            elf_len: elf.len() as u64,
            boot_info_gpa: boot_gpa,
            ram_len: AGENT_RAM_LEN,
        };
        p0_mem.write_at(spec_gpa, &encode_load_spec_le(&spec));
        spec
    }

    fn make_contexts(xsave_cfg: &XsaveConfig) -> Vec<PartitionContext> {
        let clean = PartitionContext::new_clean(xsave_cfg).unwrap();
        vec![clean; 3]
    }

    fn test_p0_prot() -> P0ProtLayout {
        P0ProtLayout {
            typed_len: LARGE_PAGE_SIZE,
            text_end: 0x1000,
            rodata_end: 0x10_0000,
        }
    }

    #[test]
    fn rejects_non_p0_caller_and_invalid_targets() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 4096, 0xFFFF, false).unwrap();
        let mut table = PartitionLifecycleTable::new();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let shared2 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] =
            [None, Some(&shared1), Some(&shared2)];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];

        // Non-P0 callers rejected with Eperm for every op.
        for op in [
            PartitionOp::Stop,
            PartitionOp::Scrub,
            PartitionOp::LoadElf,
            PartitionOp::Start,
            PartitionOp::QueryState,
        ] {
            let arg_gpa = if op == PartitionOp::LoadElf {
                0x2000
            } else {
                0
            };
            let err = table
                .handle_partition_control(
                    &map,
                    test_p0_prot(),
                    1,
                    1,
                    2,
                    op,
                    arg_gpa,
                    &mut address_spaces,
                    &mut pt_mem,
                    &mut tlb,
                    &mut slot_mem,
                    &mut p0_mem,
                    &agent_shared,
                    &mut contexts,
                    &mut sched,
                    &active,
                    &doorbells,
                    &ack_queues,
                    &bounce,
                    &mut ipi,
                    &xsave_cfg,
                    &mut scratch,
                )
                .unwrap_err();
            assert_eq!(HvStatus::from(err), HvStatus::Eperm);
        }

        // Targeting Partition 0, sparse gap (3), or out-of-range (65, u16::MAX) rejected.
        for target in [0u16, 3, 65, u16::MAX] {
            let err = table.handle_query_state(&map, 0, target).unwrap_err();
            assert_eq!(
                err,
                LifecycleError::InvalidTargetPartition {
                    partition_id: target
                }
            );
            assert_eq!(HvStatus::from(err), HvStatus::Einval);
        }

        // Also check dispatch_p0_call rejects agent callers with Eperm before decoding.
        let regs = regs_from_raw(
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::QueryState,
                arg_gpa: 0,
            }
            .to_raw_regs(),
        );
        let mut ext = NoP0Extension;
        #[cfg(feature = "test-console")]
        let mut console = NoConsole;
        let res = dispatch_p0_call(
            &map,
            2,
            1,
            0,
            0x10_0000,
            &regs,
            &[] as &[&[&AtomicVcpuSharedState]],
            None,
            &active,
            &ack_queues,
            &mut p0_mem,
            &mut ipi,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console,
        );
        assert_eq!(res.rax, HvStatus::Eperm.as_u64());
    }

    #[test]
    fn refuses_stop_scrub_reload_while_active_on_core_or_bounce_unquiesced() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ENTRY_PDPT_1,
                },
                LifecycleSlotState::Running,
            )
            .unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        sched.register(1).unwrap();
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut bounce = PartitionBounceQuiesce::new();
        let mut ipi = MockIpi::default();

        // Active on remote core 1: Stop sends IPI, marks Quiescing, and returns Ebusy.
        assert!(active.try_enter_user_asid(1, 1, &shared1).unwrap());
        let err = table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);
        assert_eq!(table.state(1), Some(LifecycleSlotState::Quiescing));
        assert_eq!(ipi.sent_to, vec![1]);
        assert!(active.is_halted(1, 0));

        // While Quiescing, Scrub and Start are refused with Ebusy.
        let scrub_err = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(scrub_err), HvStatus::Ebusy);

        // Even after leaving user ASID, agent 1 is still scheduler.current() in kernel ASID:
        // Stop MUST still refuse with PartitionActiveOnCore (P1-1)!
        active.exit_user_asid(1, 1);
        let err = table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::PartitionActiveOnCore {
                partition_id: 1,
                core_id: 1,
            }
        );
        assert_eq!(sched.current(), Some(1));

        // Simulate target core exiting/descheduling agent 1; now in-flight bounce I/O blocks Stop.
        let _ = sched.mark_halted(1);
        bounce.set_in_flight(1, 1).unwrap();
        let err = table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::BounceIoNotQuiesced {
                partition_id: 1,
                in_flight: 1,
                quarantined: 0,
            }
        );
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Quarantined extent also blocks Stop and Scrub.
        bounce.set_in_flight(1, 0).unwrap();
        bounce.set_quarantined(1, 2).unwrap();
        let err = table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            LifecycleError::BounceIoNotQuiesced {
                partition_id: 1,
                in_flight: 0,
                quarantined: 2,
            }
        ));

        // After bounce quiesces, Stop succeeds; Scrub still refuses if quarantined reappears.
        bounce.set_quarantined(1, 0).unwrap();
        table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap();
        assert_eq!(table.state(1), Some(LifecycleSlotState::Stopped));

        bounce.set_quarantined(1, 1).unwrap();
        let err = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);
        assert_eq!(table.state(1), Some(LifecycleSlotState::Stopped));
    }

    #[test]
    fn full_lifecycle_scrubs_target_without_touching_sibling_and_restarts_clean() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let ea2 = setup_entry_area(&mut pt_mem, 0x0060_0000);
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        table
            .configure_slot(
                &map,
                2,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea2,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let shared2 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] =
            [None, Some(&shared1), Some(&shared2)];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let initial_quantum = sched.start(1_000_000).unwrap_or(0);
        let _ = initial_quantum;
        let saved_quantum_deadline = sched.host_quantum_deadline_ns();
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];

        // Load and start both agent 1 and sibling agent 2.
        let elf1 = make_elf(PF_R | PF_X, 0xCC);
        let bi1 = make_boot_info(1);
        stage_load_in_p0(&mut p0_mem, &elf1, &bi1, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        // Verify scratch buffer was scrubbed after LoadElf.
        assert!(scratch.iter().all(|&b| b == 0));

        let elf2 = make_elf(PF_R | PF_X, 0x90);
        let bi2 = make_boot_info(2);
        stage_load_in_p0(&mut p0_mem, &elf2, &bi2, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                2,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();

        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();
        table
            .handle_start(
                &map,
                0,
                2,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();

        // Double-start rejected with Ebusy.
        let err = table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Reload-while-running rejected with Ebusy.
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Create user ASIDs on agent 1 and agent 2, dirty RAM/DMA/vcpu/context,
        // and queue events/doorbells/SnapAck bits for both.
        let _ = address_spaces
            .get_mut(1)
            .unwrap()
            .create_user_asid(&mut pt_mem, 1)
            .unwrap();
        let _ = address_spaces
            .get_mut(1)
            .unwrap()
            .create_user_asid(&mut pt_mem, 7)
            .unwrap();
        let _ = address_spaces
            .get_mut(2)
            .unwrap()
            .create_user_asid(&mut pt_mem, 3)
            .unwrap();
        let sibling_frames_before = address_spaces.get(2).unwrap().quota().used_frames();

        slot_mem.fill_dirty(1, 0xA5);
        slot_mem.fill_dirty(2, 0x3C);
        contexts[1] = PartitionContext {
            gprs: SavedGprs::new_user_entry(0xDEAD, 0xBEEF, 0x202),
            segment_bases: SegmentBases {
                fs_base: 0x1111,
                gs_base: 0x2222,
                kernel_gs_base: 0x3333,
            },
            xsave: {
                let mut x = crate::context_switch::XsaveArea::new_init(&xsave_cfg).unwrap();
                x.as_bytes_mut()[128..256].fill(0xEE);
                x
            },
        };
        let sibling_ctx_before = contexts[2];

        shared1.raise_events(EV_TIMER | EV_VIRTIO_BLK);
        shared1.store_poll_active(true);
        shared2.raise_events(EV_SNAP_DOORBELL);
        let p0_shared = AtomicVcpuSharedState::new();
        let worker_shared = [&p0_shared];
        let _ = handle_dma_notify(&map, &doorbells, &worker_shared, 1, 0x5, &mut ipi).unwrap();
        let _ = handle_dma_notify(&map, &doorbells, &worker_shared, 2, 0xA, &mut ipi).unwrap();
        assert_eq!(
            ack_queues.queue(0).unwrap().record_slot(1, 0x2000),
            Ok(true)
        );
        assert_eq!(
            ack_queues.queue(0).unwrap().record_slot(2, 0x2080),
            Ok(true)
        );

        // Stop agent 1 while it is still scheduler.current() in kernel ASID -> refused (EBUSY).
        let err = table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::PartitionActiveOnCore {
                partition_id: 1,
                core_id: 1,
            }
        );
        assert_eq!(table.state(1), Some(LifecycleSlotState::Quiescing));
        assert_eq!(sched.current(), Some(1));

        // Simulate target core 1 halting/switching away to sibling agent 2.
        let _ = sched.mark_halted(1);
        assert_eq!(sched.current(), Some(2));

        // Retry Stop -> succeeds and preserves pending state (P2-4: no wakeup loss on resume!).
        table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap();
        assert_eq!(table.abi_state(1), Some(PartitionState::Stopped));
        assert_eq!(sched.current(), Some(2));
        assert_eq!(sched.host_quantum_deadline_ns(), saved_quantum_deadline);
        assert_eq!(
            shared1.load_pending_events(Ordering::Acquire),
            EV_TIMER | EV_VIRTIO_BLK
        );
        assert!(shared1.load_poll_active());
        assert!(doorbells.slot(0).unwrap().has_agent_pending(1));
        assert_eq!(ack_queues.queue(0).unwrap().pending_agents() & 0b11, 0b11);
        assert!(sched.slot(1).is_some());

        // Scrub agent 1 -> drains target-only events/doorbells/SnapAck, unregisters scheduler slot,
        // clears loaded(), flushes core 1 PCIDs strictly BEFORE freeing frames, zeroes all bytes,
        // and leaves sibling agent 2 completely untouched.
        let seq = std::sync::Arc::new(core::sync::atomic::AtomicU64::new(0));
        tlb.seq = Some(seq.clone());
        pt_mem.seq = Some(seq);
        pt_mem.first_free_seq = None;
        tlb.last_flush_seq = 0;
        tlb.calls.clear();
        let outcome = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap();
        assert_eq!(outcome.destroyed_user_asids, 2);
        assert!(outcome.destroyed_kernel_asid);
        assert!(address_spaces.get(1).is_none());
        assert!(table.slot(1).unwrap().loaded().is_none());
        assert!(sched.slot(1).is_none());
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);
        assert!(!shared1.load_poll_active());
        assert_eq!(
            shared2.load_pending_events(Ordering::Acquire),
            EV_SNAP_DOORBELL
        );
        assert!(!doorbells.slot(0).unwrap().has_agent_pending(1));
        assert!(doorbells.slot(0).unwrap().has_agent_pending(2));
        assert_eq!(doorbells.slot(0).unwrap().pending_queues_for(2), 0xA);
        // M71: SnapAckQueue::clear_agent cleared bit 0 (agent 1) while preserving bit 1 (agent 2).
        assert_eq!(ack_queues.queue(0).unwrap().pending_agents() & 0b11, 0b10);
        let mut notices = [hv_abi::SnapCommitAckNotice::default(); 4];
        let n = ack_queues.queue(0).unwrap().peek_into(&mut notices);
        assert_eq!(n, 1);
        assert_eq!(notices[0].partition_id, 2);
        assert!(slot_mem.is_all_zero(1));
        assert_eq!(contexts[1].gprs, SavedGprs::zeroed());
        assert_eq!(contexts[1].segment_bases, SegmentBases::zeroed());
        assert!(contexts[1].xsave.as_bytes().iter().all(|&b| b == 0));
        assert_eq!(tlb.calls, vec![(1, 1), (1, 7), (1, 0)]);
        assert!(tlb.last_flush_seq > 0);
        assert!(tlb.last_flush_seq < pt_mem.first_free_seq.unwrap());

        // Sibling agent 2 is completely untouched.
        assert!(slot_mem.is_all_byte(2, 0x3C));
        assert_eq!(contexts[2], sibling_ctx_before);
        assert_eq!(
            address_spaces.get(2).unwrap().quota().used_frames(),
            sibling_frames_before
        );
        assert!(address_spaces.get(2).unwrap().user_root(3).is_some());
        verify_partition_isolation(&pt_mem, &map, address_spaces.get(2).unwrap()).unwrap();

        // Reload fresh ELF into agent 1 and restart.
        let elf1_v2 = make_elf(PF_R | PF_X, 0x77);
        stage_load_in_p0(&mut p0_mem, &elf1_v2, &bi1, 0x10_0000, 0x11_0000, 0x12_0000);
        let loaded = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        assert_eq!(loaded.entry_point, 0x0010_0000);
        assert_eq!(table.abi_state(1), Some(PartitionState::Ready));
        verify_partition_isolation(&pt_mem, &map, address_spaces.get(1).unwrap()).unwrap();

        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();
        assert_eq!(table.abi_state(1), Some(PartitionState::Running));
        assert!(!active.is_halted(1, 0));
        assert_eq!(contexts[1].gprs.rip, 0x0010_0000);
        assert_eq!(contexts[1].gprs.rsp, INITIAL_RSP);
        assert_eq!(contexts[1].gprs.rflags, INITIAL_CPL3_RFLAGS);
        assert_eq!(contexts[1].segment_bases, SegmentBases::zeroed());
        assert_eq!(
            contexts[1].xsave,
            crate::context_switch::XsaveArea::new_init(&xsave_cfg).unwrap()
        );
        // Sibling remains current and uninterrupted with original host quantum deadline.
        assert_eq!(sched.current(), Some(2));
        assert_eq!(sched.host_quantum_deadline_ns(), saved_quantum_deadline);
        assert!(sched.slot(1).is_some());
    }

    #[test]
    fn malformed_oversized_wx_and_mid_load_failure_fail_closed_and_scrub() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let base_frames = pt_mem.live_frames();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut scratch = vec![0u8; 0x8000];
        let bi1 = make_boot_info(1);

        // 1. W+X ELF rejected.
        let wx_elf = make_elf(PF_R | PF_W | PF_X, 0xAA);
        stage_load_in_p0(&mut p0_mem, &wx_elf, &bi1, 0x10_0000, 0x11_0000, 0x12_0000);
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Einval);
        assert!(address_spaces.get(1).is_none());
        assert_eq!(pt_mem.live_frames(), base_frames);
        assert!(scratch.iter().all(|&b| b == 0));

        // 2. Source buffer inside P0 .text rejected.
        let good_elf = make_elf(PF_R | PF_X, 0x90);
        stage_load_in_p0(&mut p0_mem, &good_elf, &bi1, 0x0, 0x11_0000, 0x12_0000);
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x0,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            LifecycleError::InvalidP0Buffer { gpa: 0, .. }
        ));

        // 3. Oversized ELF rejected.
        let mut tiny_scratch = vec![0u8; 0x100];
        stage_load_in_p0(
            &mut p0_mem,
            &good_elf,
            &bi1,
            0x10_0000,
            0x11_0000,
            0x12_0000,
        );
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut tiny_scratch,
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleError::ElfTooLarge { .. }));

        // 4. BootInfo with the partition ID or the number of vCPUs of another agent rejected.
        let mut more_vcpus = make_boot_info(1);
        more_vcpus.extra_vcpus = 1;
        for bi_wrong in [make_boot_info(2), more_vcpus] {
            stage_load_in_p0(
                &mut p0_mem,
                &good_elf,
                &bi_wrong,
                0x10_0000,
                0x11_0000,
                0x12_0000,
            );
            let err = table
                .handle_load_elf(
                    &map,
                    test_p0_prot(),
                    0,
                    1,
                    0x10_0000,
                    &mut address_spaces,
                    &mut pt_mem,
                    &mut tlb,
                    &mut slot_mem,
                    &mut p0_mem,
                    &mut contexts,
                    &sched,
                    &active,
                    &bounce,
                    &xsave_cfg,
                    &mut scratch,
                )
                .unwrap_err();
            assert_eq!(err, LifecycleError::BootInfoMismatch { partition_id: 1 });
        }

        // 5. Malformed ELF magic rejected.
        let mut bad_elf = good_elf.clone();
        bad_elf[0] = 0x00;
        stage_load_in_p0(&mut p0_mem, &bad_elf, &bi1, 0x10_0000, 0x11_0000, 0x12_0000);
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleError::Elf(_)));
        assert_eq!(table.state(1), Some(LifecycleSlotState::ReadyToLoad));

        // 6. Mid-load write failure rolls back page tables and scrubs partial RAM writes.
        stage_load_in_p0(
            &mut p0_mem,
            &good_elf,
            &bi1,
            0x10_0000,
            0x11_0000,
            0x12_0000,
        );
        slot_mem.fail_write_after = Some(1);
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleError::Elf(_)));
        assert!(address_spaces.get(1).is_none());
        assert_eq!(pt_mem.live_frames(), base_frames);
        assert!(slot_mem.is_all_zero(1));
        assert_eq!(table.state(1), Some(LifecycleSlotState::ReadyToLoad));

        // Cannot start empty slot.
        let err = table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Einval);
    }

    #[test]
    fn repeated_reload_cycles_leak_zero_frames_asids_or_slots() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let base_frames = pt_mem.live_frames();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];
        let bi1 = make_boot_info(1);

        for cycle in 0..3u8 {
            let elf = make_elf(PF_R | PF_X, 0x40 + cycle);
            stage_load_in_p0(&mut p0_mem, &elf, &bi1, 0x10_0000, 0x11_0000, 0x12_0000);
            table
                .handle_load_elf(
                    &map,
                    test_p0_prot(),
                    0,
                    1,
                    0x10_0000,
                    &mut address_spaces,
                    &mut pt_mem,
                    &mut tlb,
                    &mut slot_mem,
                    &mut p0_mem,
                    &mut contexts,
                    &sched,
                    &active,
                    &bounce,
                    &xsave_cfg,
                    &mut scratch,
                )
                .unwrap();
            table
                .handle_start(
                    &map,
                    0,
                    1,
                    &address_spaces,
                    &agent_shared,
                    &mut contexts,
                    &mut sched,
                    &active,
                    &doorbells,
                    &ack_queues,
                    &xsave_cfg,
                )
                .unwrap();
            let _ = address_spaces
                .get_mut(1)
                .unwrap()
                .create_user_asid(&mut pt_mem, 2)
                .unwrap();
            let _ = address_spaces
                .get_mut(1)
                .unwrap()
                .create_user_asid(&mut pt_mem, 5)
                .unwrap();
            slot_mem.fill_dirty(1, 0x80 + cycle);
            // Simulate target core 1 descheduling agent 1 before P0 completes Stop.
            let _ = sched.mark_halted(1);
            table
                .handle_stop(
                    &map,
                    0,
                    0,
                    1,
                    &agent_shared,
                    &mut sched,
                    &active,
                    &doorbells,
                    &ack_queues,
                    &bounce,
                    &mut ipi,
                )
                .unwrap();
            table
                .handle_scrub(
                    &map,
                    0,
                    1,
                    &mut address_spaces,
                    &mut pt_mem,
                    &mut tlb,
                    &mut slot_mem,
                    &agent_shared,
                    &mut contexts,
                    &mut sched,
                    &active,
                    &doorbells,
                    &ack_queues,
                    &bounce,
                )
                .unwrap();
            assert_eq!(pt_mem.live_frames(), base_frames);
            assert_eq!(pt_mem.allocated_frames, pt_mem.freed_frames);
            assert_eq!(sched.registered_count(), 0);
            assert!(slot_mem.is_all_zero(1));
        }
        assert_eq!(table.slot(1).unwrap().reload_count(), 3);
    }

    #[test]
    fn partial_scrub_failure_leaves_slot_unscrubbed_and_blocks_reload_and_start() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ENTRY_PDPT_1,
                },
                LifecycleSlotState::Stopped,
            )
            .unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        slot_mem.fill_dirty(1, 0xF0);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut scratch = vec![0u8; 0x8000];

        // Fail DMA zeroize during scrub -> Scrubbing state, Eio, scrub_required == true.
        slot_mem.fail_dma_zero = Some(1);
        let err = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::ScrubFailed {
                partition_id: 1,
                phase: ScrubPhase::DmaArena,
            }
        );
        assert_eq!(HvStatus::from(err), HvStatus::Eio);
        assert_eq!(table.state(1), Some(LifecycleSlotState::Scrubbing));
        assert_eq!(
            table.handle_query_state(&map, 0, 1).unwrap(),
            PartitionState::Empty
        );
        assert!(table.slot(1).unwrap().scrub_required());

        // Reload and Start are both refused with SlotUnscrubbed (Ebusy) until Scrub succeeds.
        let good_elf = make_elf(PF_R | PF_X, 0x90);
        let bi1 = make_boot_info(1);
        stage_load_in_p0(
            &mut p0_mem,
            &good_elf,
            &bi1,
            0x10_0000,
            0x11_0000,
            0x12_0000,
        );
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::SlotUnscrubbed {
                partition_id: 1,
                state: LifecycleSlotState::Scrubbing,
            }
        );
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        let err = table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::SlotUnscrubbed {
                partition_id: 1,
                state: LifecycleSlotState::Scrubbing,
            }
        );
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Once zeroize succeeds on retry, slot transitions cleanly to ReadyToLoad.
        slot_mem.fail_dma_zero = None;
        table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap();
        assert_eq!(table.state(1), Some(LifecycleSlotState::ReadyToLoad));
        assert!(!table.slot(1).unwrap().scrub_required());
        assert!(slot_mem.is_all_zero(1));
    }

    #[test]
    fn ext_handler_wires_partition_control_through_dispatch_p0_call() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ENTRY_PDPT_1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem_ext = MockP0Mem::new(P0_RAM_LEN as usize);
        let mut p0_mem_gate = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi_ext = MockIpi::default();
        let mut ipi_gate = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];
        let mut inner = NoP0Extension;

        let mut ext = PartitionLifecycleExtHandler {
            table: &mut table,
            map: &map,
            p0_prot: test_p0_prot(),
            caller_core_id: 0,
            address_spaces: &mut address_spaces,
            pt_mem: &mut pt_mem,
            tlb: &mut tlb,
            slot_mem: &mut slot_mem,
            p0_mem: &mut p0_mem_ext,
            agent_shared: &agent_shared,
            contexts: &mut contexts,
            scheduler: &mut sched,
            active_users: &active,
            doorbells: &doorbells,
            ack_queues: &ack_queues,
            bounce_quiesce: &bounce,
            event_ipi: &mut ipi_ext,
            xsave_config: &xsave_cfg,
            elf_scratch: &mut scratch,
            inner: &mut inner,
        };

        let regs = regs_from_raw(
            P0Call::PartitionControl {
                target_partition: 1,
                op: PartitionOp::QueryState,
                arg_gpa: 0,
            }
            .to_raw_regs(),
        );
        #[cfg(feature = "test-console")]
        let mut console = NoConsole;
        let res = dispatch_p0_call(
            &map,
            0,
            0,
            0,
            0x10_0000,
            &regs,
            &[] as &[&[&AtomicVcpuSharedState]],
            None,
            &active,
            &ack_queues,
            &mut p0_mem_gate,
            &mut ipi_gate,
            &mut ext,
            #[cfg(feature = "test-console")]
            &mut console,
        );
        assert_eq!(res.rax, HvStatus::Ok.as_u64());
        assert_eq!(res.rdx, u64::from(PartitionState::Empty.as_u32()));
    }

    #[test]
    fn faulted_slot_requires_stop_and_scrub_before_reload_or_start() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::Running,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        sched.register(1).unwrap();
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];

        table.mark_faulted(&map, 1).unwrap();
        assert_eq!(table.abi_state(1), Some(PartitionState::Faulted));
        assert!(table.slot(1).unwrap().scrub_required());

        // Cannot Scrub or Start directly from Faulted.
        let err = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Einval);
        let err = table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Simulate target core descheduling agent 1; Stop succeeds, scrub_required stays true.
        let _ = sched.mark_halted(1);
        table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap();
        assert_eq!(table.state(1), Some(LifecycleSlotState::Stopped));
        assert!(table.slot(1).unwrap().scrub_required());

        let err = table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap_err();
        assert_eq!(HvStatus::from(err), HvStatus::Ebusy);

        // Scrub clears scrub_required; LoadElf + Start then succeed cleanly.
        table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap();
        let elf = make_elf(PF_R | PF_X, 0x90);
        let bi = make_boot_info(1);
        stage_load_in_p0(&mut p0_mem, &elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();
        assert_eq!(table.abi_state(1), Some(PartitionState::Running));
    }

    #[test]
    fn rollback_failed_load_leaves_slot_scrubbing_when_rezero_fails() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let base_frames = pt_mem.live_frames();
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let mut contexts = make_contexts(&xsave_cfg);
        let sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let bounce = NoBounceActivity;
        let mut scratch = vec![0u8; 0x8000];

        let elf = make_elf(PF_R | PF_X, 0x55);
        let bi = make_boot_info(1);
        stage_load_in_p0(&mut p0_mem, &elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        // Dirty contexts[1] with all-ones GPRs (incl. r15) so rollback ctx.scrub() is tested (M33, M65).
        contexts[1] = PartitionContext {
            gprs: SavedGprs {
                rax: u64::MAX,
                rbx: u64::MAX,
                rcx: u64::MAX,
                rdx: u64::MAX,
                rsi: u64::MAX,
                rdi: u64::MAX,
                rbp: u64::MAX,
                r8: u64::MAX,
                r9: u64::MAX,
                r10: u64::MAX,
                r11: u64::MAX,
                r12: u64::MAX,
                r13: u64::MAX,
                r14: u64::MAX,
                r15: u64::MAX,
                rsp: u64::MAX,
                rip: u64::MAX,
                rflags: u64::MAX,
            },
            segment_bases: SegmentBases {
                fs_base: 0xDEAD,
                gs_base: 0xBEEF,
                kernel_gs_base: 0xCAFE,
            },
            xsave: {
                let mut x = crate::context_switch::XsaveArea::new_init(&xsave_cfg).unwrap();
                x.as_bytes_mut().fill(0xFF);
                x
            },
        };
        // Fail mid-stage write AND fail rollback RAM zeroization.
        slot_mem.fail_write_after = Some(1);
        slot_mem.fail_ram_zero = Some(1);
        let err = table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap_err();
        assert!(matches!(err, LifecycleError::Elf(_)));
        assert!(address_spaces.get(1).is_none());
        assert_eq!(pt_mem.live_frames(), base_frames);
        assert_eq!(contexts[1].gprs, SavedGprs::zeroed());
        assert_eq!(contexts[1].segment_bases, SegmentBases::zeroed());
        assert!(contexts[1].xsave.as_bytes().iter().all(|&b| b == 0));
        assert_eq!(table.state(1), Some(LifecycleSlotState::Scrubbing));
        assert!(table.slot(1).unwrap().scrub_required());
    }

    #[test]
    fn bounce_io_quiesce_adapter_blocks_in_flight_and_quarantined_device() {
        use crate::bounce_io::{
            BounceMem, UpstreamDeviceEntry, UpstreamDeviceKind, VIRTIO_BLK_F_FLUSH,
            VIRTIO_F_VERSION_1,
        };

        struct DummyBounceMem {
            swiotlb: Vec<u8>,
        }
        impl BounceMem for DummyBounceMem {
            fn read_swiotlb(&self, offset: usize, dst: &mut [u8]) -> Result<(), HvStatus> {
                dst.copy_from_slice(&self.swiotlb[offset..offset + dst.len()]);
                Ok(())
            }
            fn write_swiotlb(&mut self, offset: usize, src: &[u8]) -> Result<(), HvStatus> {
                self.swiotlb[offset..offset + src.len()].copy_from_slice(src);
                Ok(())
            }
            fn zero_swiotlb(&mut self, offset: usize, len: usize) -> Result<(), HvStatus> {
                self.swiotlb[offset..offset + len].fill(0);
                Ok(())
            }
        }

        let map = test_map();
        let mut svc = BounceIoService::new(&map, 0x1000).unwrap();
        svc.register_device(UpstreamDeviceEntry {
            device_id: 7,
            kind: UpstreamDeviceKind::Blk,
            capacity_sectors: 1024,
            negotiated_features: VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH,
            online: true,
        })
        .unwrap();
        let mut bmem = DummyBounceMem {
            swiotlb: vec![0u8; map.swiotlb.len as usize],
        };

        // Initially quiesced for agent 1 (mapped to device 7) and agent 2 (unmapped).
        {
            let adapter = BounceIoQuiesceAdapter::new(&svc, |pid| (pid == 1).then_some(7));
            assert!(adapter.check_partition_quiesced(1).is_ok());
            assert!(adapter.check_partition_quiesced(2).is_ok());
        }

        // Allocate an extent owned by device 7, mark in-flight, and quarantine it.
        let ext = svc.alloc_extent(4096, &mut bmem).unwrap();
        svc.arena_mut().set_owner_device(ext, 7).unwrap();
        svc.arena_mut().mark_in_flight(ext).unwrap();
        {
            let adapter = BounceIoQuiesceAdapter::new(&svc, |pid| (pid == 1).then_some(7));
            assert_eq!(
                HvStatus::from(adapter.check_partition_quiesced(1).unwrap_err()),
                HvStatus::Ebusy
            );
            assert!(adapter.check_partition_quiesced(2).is_ok());
        }

        svc.arena_mut().quarantine_for_device(ext, 7).unwrap();
        {
            let adapter = BounceIoQuiesceAdapter::new(&svc, |pid| (pid == 1).then_some(7));
            assert!(matches!(
                adapter.check_partition_quiesced(1),
                Err(LifecycleError::BounceIoNotQuiesced {
                    partition_id: 1,
                    in_flight: 0,
                    quarantined: 1,
                })
            ));
        }

        svc.arena_mut().release_quarantined(ext, &mut bmem).unwrap();
        {
            let adapter = BounceIoQuiesceAdapter::new(&svc, |pid| (pid == 1).then_some(7));
            assert!(adapter.check_partition_quiesced(1).is_ok());
        }
    }

    #[test]
    fn tlb_shootdown_targets_agent_core_before_free_and_fails_closed() {
        // 1. LocalCoreTlbInvalidator refuses remote core invalidation.
        struct RecordingLocalTlb {
            count: usize,
        }
        impl TlbInvalidator for RecordingLocalTlb {
            fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
                self.count += 1;
            }
        }
        let mut raw_local = RecordingLocalTlb { count: 0 };
        {
            let mut local = LocalCoreTlbInvalidator::new(0, &mut raw_local);
            assert_eq!(
                local.invpcid_single_context_on_core(1, 0),
                Err(HvStatus::Einval)
            );
            assert_eq!(local.invpcid_single_context_on_core(0, 3), Ok(()));
        }
        assert_eq!(raw_local.count, 1);

        // 2. Failed shootdown during Scrub does NOT free PT frames and leaves slot Scrubbing.
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut scratch = vec![0u8; 0x8000];

        let elf = make_elf(PF_R | PF_X, 0x90);
        let bi = make_boot_info(1);
        stage_load_in_p0(&mut p0_mem, &elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        let _ = address_spaces
            .get_mut(1)
            .unwrap()
            .create_user_asid(&mut pt_mem, 4)
            .unwrap();

        let frames_before_scrub = pt_mem.live_frames();
        tlb.fail_on_pcid = Some(4);
        let err = table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap_err();
        assert_eq!(
            err,
            LifecycleError::TlbShootdownFailed {
                partition_id: 1,
                core_id: 1,
                pcid: 4,
                status: HvStatus::Eio,
            }
        );
        // Zero PT frames freed and address space remains intact.
        assert_eq!(pt_mem.live_frames(), frames_before_scrub);
        assert!(address_spaces.get(1).is_some());
        assert_eq!(table.state(1), Some(LifecycleSlotState::Scrubbing));
        assert!(table.slot(1).unwrap().scrub_required());

        // Retry with working shootdown frees all frames strictly after flushing core 1.
        let seq = std::sync::Arc::new(core::sync::atomic::AtomicU64::new(0));
        tlb.fail_on_pcid = None;
        tlb.seq = Some(seq.clone());
        tlb.calls.clear();
        pt_mem.seq = Some(seq);
        pt_mem.first_free_seq = None;
        table
            .handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            )
            .unwrap();
        assert_eq!(tlb.calls, vec![(1, 4), (1, 0)]);
        assert!(tlb.last_flush_seq < pt_mem.first_free_seq.unwrap());
        assert!(address_spaces.get(1).is_none());
        assert_eq!(table.state(1), Some(LifecycleSlotState::ReadyToLoad));
    }

    #[test]
    fn validate_p0_read_buffer_rejects_unvalidated_and_overflowing_map() {
        let mut bad_map = test_map();
        // Overflowing hv_reserved would silently return false from overlaps() without map.validate().
        bad_map.hv_reserved = HpaRange::new(u64::MAX - 0x1000, LARGE_PAGE_SIZE);
        let err = validate_p0_read_buffer(&bad_map, test_p0_prot(), 0x10_0000, 32, 8).unwrap_err();
        assert_eq!(
            err,
            LifecycleError::InvalidP0Buffer {
                gpa: 0x10_0000,
                len: 32,
            }
        );

        let mut overlap_map = test_map();
        // Force P0 slice to overlap agent 1 slice.
        overlap_map.partitions[0].as_mut().unwrap().hpa =
            overlap_map.partitions[1].as_ref().unwrap().hpa;
        let err =
            validate_p0_read_buffer(&overlap_map, test_p0_prot(), 0x10_0000, 32, 8).unwrap_err();
        assert!(matches!(err, LifecycleError::InvalidP0Buffer { .. }));
    }

    #[test]
    fn non_p0_caller_with_nonzero_arg_gpa_gets_eperm() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut table = PartitionLifecycleTable::new();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];

        for op in [
            PartitionOp::Stop,
            PartitionOp::Scrub,
            PartitionOp::Start,
            PartitionOp::QueryState,
        ] {
            let err = table
                .handle_partition_control(
                    &map,
                    test_p0_prot(),
                    1, // unauthorized agent caller
                    1,
                    2,
                    op,
                    0x2000, // nonzero arg_gpa
                    &mut address_spaces,
                    &mut pt_mem,
                    &mut tlb,
                    &mut slot_mem,
                    &mut p0_mem,
                    &agent_shared,
                    &mut contexts,
                    &mut sched,
                    &active,
                    &doorbells,
                    &ack_queues,
                    &bounce,
                    &mut ipi,
                    &xsave_cfg,
                    &mut scratch,
                )
                .unwrap_err();
            assert_eq!(
                err,
                LifecycleError::NotPartition0 {
                    caller_partition_id: 1
                }
            );
            assert_eq!(HvStatus::from(err), HvStatus::Eperm);
        }
    }

    #[test]
    fn fable_review_mutant_killing_guards() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let mut table = PartitionLifecycleTable::new();
        let layout = SlotLoadLayout {
            guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
            initial_rsp: INITIAL_RSP,
            entry_area_pdpt_hpa: ea1,
        };
        table
            .configure_slot(&map, 1, layout, LifecycleSlotState::ReadyToLoad)
            .unwrap();

        // P2-5: boot-only configure_slot refuses reconfiguring an already-configured slot.
        assert_eq!(
            table.configure_slot(&map, 1, layout, LifecycleSlotState::ReadyToLoad),
            Err(LifecycleError::SlotAlreadyConfigured { partition_id: 1 })
        );
        // P2-5: mark_faulted refuses ReadyToLoad.
        assert_eq!(
            table.mark_faulted(&map, 1),
            Err(LifecycleError::InvalidState {
                partition_id: 1,
                state: LifecycleSlotState::ReadyToLoad,
                op: PartitionOp::Stop,
            })
        );

        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let mut wrong_sched = CoreScheduler::new(0);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let mut bounce = PartitionBounceQuiesce::new();
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];
        let good_elf = make_elf(PF_R | PF_X, 0x90);
        let bi = make_boot_info(1);

        // M45: Stop rejects ReadyToLoad.
        assert_eq!(
            table.handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            ),
            Err(LifecycleError::InvalidState {
                partition_id: 1,
                state: LifecycleSlotState::ReadyToLoad,
                op: PartitionOp::Stop,
            })
        );
        // M53: Stop rejects mismatched scheduler core.
        assert_eq!(
            table.handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut wrong_sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            ),
            Err(LifecycleError::InvalidTargetCore {
                partition_id: 1,
                expected_core_id: 1,
                actual_core_id: 0,
            })
        );

        // M58: validate_p0_read_buffer rejects range extending past R_0.len.
        assert_eq!(
            validate_p0_read_buffer(&map, test_p0_prot(), P0_RAM_LEN - 16, 32, 8),
            Err(LifecycleError::InvalidP0Buffer {
                gpa: P0_RAM_LEN - 16,
                len: 32,
            })
        );
        // M59: validate_p0_read_buffer rejects misaligned GPA.
        assert_eq!(
            validate_p0_read_buffer(&map, test_p0_prot(), 0x10_0004, 32, 8),
            Err(LifecycleError::InvalidP0Buffer {
                gpa: 0x10_0004,
                len: 32,
            })
        );

        // M08: Scrub rejects target while it is scheduler.current() in kernel ASID.
        sched.register(1).unwrap();
        assert_eq!(
            table.handle_scrub(
                &map,
                0,
                1,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
            ),
            Err(LifecycleError::PartitionActiveOnCore {
                partition_id: 1,
                core_id: 1,
            })
        );
        // M22: LoadElf rejects target while it is on-core.
        stage_load_in_p0(&mut p0_mem, &good_elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        assert_eq!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::PartitionActiveOnCore {
                partition_id: 1,
                core_id: 1,
            })
        );
        let _ = sched.unregister(1);

        // M23: LoadElf rejects while bounce I/O is unquiesced.
        bounce.set_in_flight(1, 1).unwrap();
        assert_eq!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::BounceIoNotQuiesced {
                partition_id: 1,
                in_flight: 1,
                quarantined: 0,
            })
        );
        bounce.set_in_flight(1, 0).unwrap();

        // M25: LoadElf rejects spec.ram_len != slice.hpa.len.
        let mut bad_ram_spec = PartitionLoadSpec {
            elf_gpa: 0x11_0000,
            elf_len: good_elf.len() as u64,
            boot_info_gpa: 0x12_0000,
            ram_len: AGENT_RAM_LEN - PAGE_SIZE,
        };
        p0_mem.write_at(0x10_0000, &encode_load_spec_le(&bad_ram_spec));
        assert_eq!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::InvalidLoadSpec)
        );

        // M26: LoadElf rejects spec.elf_len > slice.kernel_typed_len even if scratch is larger.
        let mut big_scratch = vec![0u8; (AGENT_FIXED_KERNEL_MEM as usize) + 0x1000];
        bad_ram_spec.ram_len = AGENT_RAM_LEN;
        bad_ram_spec.elf_len = AGENT_FIXED_KERNEL_MEM + PAGE_SIZE;
        p0_mem.write_at(0x10_0000, &encode_load_spec_le(&bad_ram_spec));
        assert_eq!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut big_scratch,
            ),
            Err(LifecycleError::ElfTooLarge {
                elf_len: AGENT_FIXED_KERNEL_MEM + PAGE_SIZE,
                limit: AGENT_FIXED_KERNEL_MEM,
            })
        );

        // M29: LoadElf rejects elf_gpa inside P0 .text.
        bad_ram_spec.elf_len = good_elf.len() as u64;
        bad_ram_spec.elf_gpa = 0;
        p0_mem.write_at(0x10_0000, &encode_load_spec_le(&bad_ram_spec));
        assert_eq!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::InvalidP0Buffer {
                gpa: 0,
                len: good_elf.len(),
            })
        );

        // Canonical BootInfo check: non-zero byte in tail padding fails closed.
        let mut non_canon_bi = encode_boot_info_page(&bi).unwrap();
        non_canon_bi[BOOT_INFO_PAGE_LEN - 1] = 0x42;
        p0_mem.write_at(0x12_0000, &non_canon_bi);
        bad_ram_spec.elf_gpa = 0x11_0000;
        p0_mem.write_at(0x10_0000, &encode_load_spec_le(&bad_ram_spec));
        assert!(matches!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::BootInfoMismatch { partition_id: 1 } | LifecycleError::Elf(_))
        ));

        // M28: LoadElf rejects invalid vcpu_shared_state_gpa inside [STATIC_DMA_ARENA].
        let mut bad_vcpu_raw = encode_boot_info_page(&bi).unwrap();
        let vcpu_off = core::mem::offset_of!(BootInfo, vcpu_shared_state_gpa);
        bad_vcpu_raw[vcpu_off..vcpu_off + 8].copy_from_slice(&AGENT_FIXED_KERNEL_MEM.to_le_bytes());
        p0_mem.write_at(0x11_0000, &good_elf);
        p0_mem.write_at(0x12_0000, &bad_vcpu_raw);
        bad_ram_spec.elf_gpa = 0x11_0000;
        bad_ram_spec.elf_len = good_elf.len() as u64;
        bad_ram_spec.boot_info_gpa = 0x12_0000;
        bad_ram_spec.ram_len = AGENT_RAM_LEN;
        p0_mem.write_at(0x10_0000, &encode_load_spec_le(&bad_ram_spec));
        assert!(matches!(
            table.handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            ),
            Err(LifecycleError::Elf(_) | LifecycleError::Events(_))
        ));

        // Valid load -> Loaded; M45: Stop rejects Loaded; P2-5: mark_faulted rejects Loaded.
        stage_load_in_p0(&mut p0_mem, &good_elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        assert_eq!(
            table.handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            ),
            Err(LifecycleError::InvalidState {
                partition_id: 1,
                state: LifecycleSlotState::Loaded,
                op: PartitionOp::Stop,
            })
        );
        assert_eq!(
            table.mark_faulted(&map, 1),
            Err(LifecycleError::InvalidState {
                partition_id: 1,
                state: LifecycleSlotState::Loaded,
                op: PartitionOp::Stop,
            })
        );

        // M39: Start rejects while on-core.
        sched.register(1).unwrap();
        assert_eq!(
            table.handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            ),
            Err(LifecycleError::PartitionActiveOnCore {
                partition_id: 1,
                core_id: 1,
            })
        );
        let _ = sched.unregister(1);

        // M40: Start rejects missing address space.
        let mut empty_spaces = AddressSpaceSet::new();
        assert_eq!(
            table.handle_start(
                &map,
                0,
                1,
                &empty_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            ),
            Err(LifecycleError::MissingAddressSpace { partition_id: 1 })
        );
        empty_spaces.destroy_all(&mut pt_mem);

        // M44: Start resume from Stopped validates PartitionContext.
        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();
        let _ = sched.mark_halted(1);
        table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap();
        contexts[1].segment_bases.fs_base = hv_abi::USER_VA_LIMIT; // invalid upper-half base
        assert!(matches!(
            table.handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            ),
            Err(LifecycleError::ContextSwitch(_))
        ));
    }

    #[test]
    fn stop_then_start_resume_preserves_events_doorbells_acks_and_timer() {
        let map = test_map();
        let xsave_cfg = XsaveConfig::new(0x3, 576, 0xFFFF, false).unwrap();
        let mut address_spaces = AddressSpaceSet::new();
        let mut pt_mem = MockPtMem::new();
        let ea1 = setup_entry_area(&mut pt_mem, 0x0050_0000);
        let mut table = PartitionLifecycleTable::new();
        table
            .configure_slot(
                &map,
                1,
                SlotLoadLayout {
                    guest_boot_info_gpa: GUEST_BOOT_INFO_GPA,
                    initial_rsp: INITIAL_RSP,
                    entry_area_pdpt_hpa: ea1,
                },
                LifecycleSlotState::ReadyToLoad,
            )
            .unwrap();
        let mut tlb = MockTlb::default();
        let mut slot_mem = MockSlotMem::new(&map);
        let mut p0_mem = MockP0Mem::new(P0_RAM_LEN as usize);
        let shared1 = AtomicVcpuSharedState::new();
        let agent_shared: [Option<&AtomicVcpuSharedState>; 3] = [None, Some(&shared1), None];
        let mut contexts = make_contexts(&xsave_cfg);
        let mut sched = CoreScheduler::new(1);
        let active = ActiveUserTracker::new();
        let doorbells = WorkerDoorbellTable::new();
        let ack_queues = SnapAckQueueTable::new();
        let bounce = NoBounceActivity;
        let mut ipi = MockIpi::default();
        let mut scratch = vec![0u8; 0x8000];

        let elf = make_elf(PF_R | PF_X, 0x90);
        let bi = make_boot_info(1);
        stage_load_in_p0(&mut p0_mem, &elf, &bi, 0x10_0000, 0x11_0000, 0x12_0000);
        table
            .handle_load_elf(
                &map,
                test_p0_prot(),
                0,
                1,
                0x10_0000,
                &mut address_spaces,
                &mut pt_mem,
                &mut tlb,
                &mut slot_mem,
                &mut p0_mem,
                &mut contexts,
                &sched,
                &active,
                &bounce,
                &xsave_cfg,
                &mut scratch,
            )
            .unwrap();
        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();

        // Populate wakeups and scheduler timer/mask state before Stop.
        shared1.raise_events(EV_TIMER | EV_VIRTIO_BLK);
        shared1.store_poll_active(true);
        let p0_shared = AtomicVcpuSharedState::new();
        let worker_shared = [&p0_shared];
        let _ = handle_dma_notify(&map, &doorbells, &worker_shared, 1, 0x3, &mut ipi).unwrap();
        assert_eq!(
            ack_queues.queue(0).unwrap().record_slot(1, 0x2000),
            Ok(true)
        );
        let _ = sched.on_guest_set_timer(1, 1000, 50_000).unwrap();
        sched.set_guest_evt_masked(1, true).unwrap();

        // Simulate target core descheduling agent 1, then Stop -> Start resume.
        let _ = sched.mark_halted(1);
        table
            .handle_stop(
                &map,
                0,
                0,
                1,
                &agent_shared,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &bounce,
                &mut ipi,
            )
            .unwrap();
        table
            .handle_start(
                &map,
                0,
                1,
                &address_spaces,
                &agent_shared,
                &mut contexts,
                &mut sched,
                &active,
                &doorbells,
                &ack_queues,
                &xsave_cfg,
            )
            .unwrap();

        assert_eq!(table.state(1), Some(LifecycleSlotState::Running));
        assert_eq!(
            shared1.load_pending_events(Ordering::Acquire),
            EV_TIMER | EV_VIRTIO_BLK
        );
        assert!(shared1.load_poll_active());
        assert_eq!(doorbells.slot(0).unwrap().pending_queues_for(1), 0x3);
        assert_eq!(ack_queues.queue(0).unwrap().pending_agents() & 1, 1);
        let slot = sched.slot(1).unwrap();
        assert_eq!(slot.guest_timer_deadline_ns, Some(50_000));
        assert!(slot.guest_evt_masked);
    }

    #[test]
    fn bare_metal_partition_slot_memory_bounds_and_volatile_scrub() {
        use std::boxed::Box;
        // Allocate a real 2 MiB-aligned buffer for agent 1 (24 MiB) + vcpu_state (64 B).
        const ALIGN: usize = 2 * 1024 * 1024;
        const RAM_LEN: usize = 24 * 1024 * 1024;
        let layout = std::alloc::Layout::from_size_align(RAM_LEN, ALIGN).unwrap();
        // SAFETY: `layout` has non-zero size and power-of-two alignment.
        let raw_ptr = unsafe { std::alloc::alloc(layout) };
        assert!(!raw_ptr.is_null());
        // SAFETY: `raw_ptr` owns `RAM_LEN` initialized bytes until explicit dealloc below.
        let mut backing =
            unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(raw_ptr, RAM_LEN)) };
        backing.fill(0xA5);
        let base_hpa = backing.as_ptr() as u64;
        let mut vcpu_buf = [0x5Au8; 64];

        let mut map = test_map();
        let slice1 = map.partitions[1].as_mut().unwrap();
        slice1.hpa = HpaRange::new(base_hpa, RAM_LEN as u64);
        slice1.kernel_typed_len = 4 * 1024 * 1024;
        slice1.dma_offset = 4 * 1024 * 1024;
        // Guard against test-host addresses where P0 could theoretically overlap.
        let mut vcpu_slots: [Option<(*mut u8, usize)>; 2] =
            [None, Some((vcpu_buf.as_mut_ptr(), vcpu_buf.len()))];
        // SAFETY: `backing` and `vcpu_buf` are exclusively owned for the scope.
        let mut mem = unsafe { BareMetalPartitionSlotMemory::new(&map, &mut vcpu_slots) };

        assert_eq!(mem.ram_len(0), Err(HvStatus::Einval));
        assert_eq!(mem.ram_len(1), Ok(RAM_LEN as u64));

        // Bounds & overflow checks.
        assert_eq!(mem.zero_ram_range(1, u64::MAX, 16), Err(HvStatus::Einval));
        assert_eq!(
            mem.zero_ram_range(1, RAM_LEN as u64, 4096),
            Err(HvStatus::Einval)
        );
        assert_eq!(
            mem.write_ram_bytes(1, (RAM_LEN - 2) as u64, &[1, 2, 3, 4]),
            Err(HvStatus::Einval)
        );

        // Write and verify RAM bytes.
        let payload = [0x11u8, 0x22, 0x33, 0x44];
        mem.write_ram_bytes(1, 0x1000, &payload).unwrap();
        assert_eq!(&backing[0x1000..0x1004], &payload);

        // Scrub RAM range, DMA arena, and vcpu_state.
        mem.zero_ram_range(1, 0x1000, 16).unwrap();
        assert!(backing[0x1000..0x1010].iter().all(|&b| b == 0));
        assert_eq!(backing[0x1010], 0xA5);

        mem.zero_dma_arena(1).unwrap();
        let dma_start = 4 * 1024 * 1024;
        let dma_end = dma_start + (AGENT_DMA_ARENA_SIZE as usize);
        assert!(backing[dma_start..dma_end].iter().all(|&b| b == 0));
        assert_eq!(backing[dma_end], 0xA5);

        mem.scrub_vcpu_state(1).unwrap();
        assert!(vcpu_buf.iter().all(|&b| b == 0));

        // Restore default alloc/dealloc layout matching `layout`.
        let raw_back = Box::into_raw(backing) as *mut u8;
        // SAFETY: `raw_back` was allocated with `layout`.
        unsafe { std::alloc::dealloc(raw_back, layout) };
    }

    #[test]
    fn smp_core_tlb_invalidator_local_offline_ack_and_timeout() {
        use core::cell::RefCell;

        #[derive(Default)]
        struct CountTlb {
            calls: usize,
        }
        impl TlbInvalidator for CountTlb {
            fn invpcid(&mut self, _kind: InvpcidKind, _desc: InvpcidDescriptor) {
                self.calls += 1;
            }
        }

        struct MockIcr<'a> {
            icr_high: RefCell<u32>,
            icr_low: RefCell<u32>,
            mailbox: &'a TlbShootdownMailbox,
            auto_ack: bool,
            sent: RefCell<Vec<(u8, u8)>>,
        }
        impl IcrAccess for MockIcr<'_> {
            fn read_reg(&self, _offset: u32) -> u32 {
                0
            }
            fn write_reg(&self, offset: u32, value: u32) {
                if offset == LAPIC_REG_ICR_HIGH {
                    *self.icr_high.borrow_mut() = value;
                } else if offset == LAPIC_REG_ICR_LOW {
                    *self.icr_low.borrow_mut() = value;
                    let dest = (*self.icr_high.borrow() >> 24) as u8;
                    let vec = (value & 0xFF) as u8;
                    self.sent.borrow_mut().push((dest, vec));
                    if self.auto_ack {
                        self.mailbox.handle_local_irq(|_pcid| {});
                    }
                }
            }
        }

        let core0 = PerCoreState::new(0);
        let core1_offline = PerCoreState::new(1);
        let mut core1_online = PerCoreState::new(1);
        core1_online.configure(3, 0x2000, 0x3000);
        core1_online.mark_starting().unwrap();
        crate::smp::ap_signal_online(&core1_online, 3).unwrap();
        let mb1 = TlbShootdownMailbox::new();

        let icr_ok = MockIcr {
            icr_high: RefCell::new(0),
            icr_low: RefCell::new(0),
            mailbox: &mb1,
            auto_ack: true,
            sent: RefCell::new(Vec::new()),
        };

        // 1. Offline remote core fails closed with Einval and sends no IPI.
        let offline_cores: [Option<&PerCoreState>; 2] = [Some(&core0), Some(&core1_offline)];
        let mailboxes: [Option<&TlbShootdownMailbox>; 2] = [None, Some(&mb1)];
        let mut local_tlb = CountTlb::default();
        let mut inv_off =
            SmpCoreTlbInvalidator::new(0, &icr_ok, &offline_cores, &mailboxes, &mut local_tlb, 16);
        assert_eq!(
            inv_off.invpcid_single_context_on_core(1, 7),
            Err(HvStatus::Einval)
        );
        assert!(icr_ok.sent.borrow().is_empty());

        // 2. Local core executes INVPCID directly without sending an IPI.
        let online_cores: [Option<&PerCoreState>; 2] = [Some(&core0), Some(&core1_online)];
        let mut inv_on =
            SmpCoreTlbInvalidator::new(0, &icr_ok, &online_cores, &mailboxes, &mut local_tlb, 16);
        assert_eq!(inv_on.invpcid_single_context_on_core(0, 5), Ok(()));
        assert!(icr_ok.sent.borrow().is_empty());

        // 3. Online remote core receives fixed IPI on TLB_SHOOTDOWN_VECTOR and acks.
        assert_eq!(inv_on.invpcid_single_context_on_core(1, 9), Ok(()));
        assert_eq!(local_tlb.calls, 1);
        assert_eq!(*icr_ok.sent.borrow(), std::vec![(3, TLB_SHOOTDOWN_VECTOR)]);
        assert_eq!(mb1.handled_count(), 1);
        assert_eq!(mb1.pcid.load(Ordering::Acquire), 9);

        // 4. Unacked remote core returns bounded timeout error (Eio).
        let mb2 = TlbShootdownMailbox::new();
        let icr_hang = MockIcr {
            icr_high: RefCell::new(0),
            icr_low: RefCell::new(0),
            mailbox: &mb2,
            auto_ack: false,
            sent: RefCell::new(Vec::new()),
        };
        let mb2_slice: [Option<&TlbShootdownMailbox>; 2] = [None, Some(&mb2)];
        let mut inv_hang =
            SmpCoreTlbInvalidator::new(0, &icr_hang, &online_cores, &mb2_slice, &mut local_tlb, 8);
        assert_eq!(
            inv_hang.invpcid_single_context_on_core(1, 3),
            Err(HvStatus::Eio)
        );
        assert_eq!(mb2.handled_count(), 0);
    }
}
