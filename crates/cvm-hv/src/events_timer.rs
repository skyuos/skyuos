//! Per-vCPU shared event/time page mapping, paravirtual TSC clock parameters,
//! `SetTimer` / `EV_TIMER` delivery, and lost-wakeup-free `PollOrHalt`
//! (`HV15-events-timer-halt`, design §3.2, §4.2, §5, §7.1).
//!
//! # Key Invariants
//!
//! 1. **Same-width atomics & seqlock writer order:** Every field of
//!    [`VcpuSharedState`] is accessed with matching atomic widths (`AtomicU32`
//!    for `u32` fields, `AtomicU64` for 64-bit time fields). Time updates follow
//!    the exact `FR04`/`IO01` writer protocol:
//!    `odd Relaxed` -> `fence(Release)` -> payload `Relaxed` -> `even Release`.
//! 2. **Unmaskable `HV11` host quantum:** Neither `SetTimer` (far future,
//!    `u64::MAX`, or `0`/cancel) nor `evt_masked` can postpone, suppress, or
//!    disarm [`CoreScheduler`]'s 2 ms host preemption quantum. Host preemption
//!    delivers **zero** guest event bits; `EV_TIMER` is raised **only** when a
//!    partition's own nonzero `SetTimer` deadline expires.
//! 3. **Lost-wakeup-free `PollOrHalt`:** [`poll_or_halt_with_backend`] executes
//!    `CLI`, checks guest timer expiry and `pending_events`, returns
//!    immediately without halting if any valid bit is set (leaving bits set
//!    until taken by the guest), and otherwise executes `STI; HLT; CLI` inside
//!    one indivisible inline-assembly block so x86-64's one-instruction `STI`
//!    shadow covers `HLT` and prevents lost wakeups.

#[cfg(not(target_has_atomic = "64"))]
compile_error!("cvm-hv events_timer requires 64-bit atomics");

#[cfg(not(target_endian = "little"))]
compile_error!("cvm-hv events_timer requires a little-endian target");

use core::fmt;
use core::mem::offset_of;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use hv_abi::{
    BootInfo, HvCall, HvCallNumber, HvStatus, ProtFlags, VcpuSharedState, EV_ALL_VALID, EV_TIMER,
    LARGE_PAGE_SIZE, P0_EV_ALL_VALID, P0_EV_TIMER, PAGE_SIZE,
};

use crate::lapic::LapicError;
use crate::page_table::{
    pt_index, FrameId, PageTableEntry, PageTableMemory, PageTableRoot, PTE_HUGE, PTE_NX,
    PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};
use crate::partition_map::{PartitionKind, PartitionSlice, AGENT_DMA_ARENA_SIZE};
use crate::scheduler::{
    effective_lapic_deadline_ns, CoreScheduler, QuantumTimerBackend, SchedulerError,
    TimerTickOutcome,
};
use crate::syscall::{HypercallRegs, HypercallResult};

// Verify event-bit alignment between agent and Partition 0 ABIs. The scheduler uses the mask of
// agents for both.
const _: () = {
    assert!(EV_TIMER == P0_EV_TIMER);
    assert!(P0_EV_ALL_VALID & !EV_ALL_VALID == 0);
};

/// TSC frequency (2 GHz) that is assumed when neither CPUID nor the PIT tells it.
pub const DEFAULT_FALLBACK_TSC_KHZ: u64 = 2_000_000;

/// Frequency of the counters of the PIT (Intel 8254).
const PIT_HZ: u64 = 1_193_182;

/// Expected architectural PTE flags for a mapped [`VcpuSharedState`] page:
/// present, user-accessible, writable, and non-executable (`U/S = 1, RW-, NX`).
const SHARED_STATE_REQUIRED_PTE_BITS: u64 = PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX;

/// Errors returned by `HV15` shared-state mapping, paravirtual clock, timer,
/// and `PollOrHalt` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventsError {
    /// `vcpu_shared_state_gpa` is not 64-byte aligned.
    MisalignedSharedState { gpa: u64 },
    /// `[gpa, gpa + 64)` overflows or extends past the partition's allowed range.
    SharedStateOutOfBounds { gpa: u64, limit: u64 },
    /// `[gpa, gpa + 64)` overlaps `[STATIC_DMA_ARENA]` or `[USER_AND_CACHE_UNTYPED]`.
    SharedStateOverlapsForbiddenRegion { gpa: u64 },
    /// The mapped page does not resolve to the expected partition HPA.
    SharedStateMappingMismatch {
        gpa: u64,
        expected_hpa: u64,
        actual_hpa: Option<u64>,
    },
    /// The mapped page lacks `P | U/S | RW | NX` permissions.
    SharedStateMappingBadProt { gpa: u64 },
    /// `tsc_khz` is zero or outside the representable fixed-point range.
    InvalidTscFrequency { tsc_khz: u64 },
    /// `tsc_mult == 0` or `tsc_shift >= 64`.
    InvalidTscScale { mult: u32, shift: u32 },
    /// Scaling a TSC reading or computing a monotonic epoch overflowed `u64`.
    ClockOverflow,
    /// Attempted to inject event bits outside the partition's valid event mask.
    InvalidEventMask { mask: u32, valid: u32 },
    /// Underlying scheduler error.
    Scheduler(SchedulerError),
    /// Underlying Local APIC error.
    Lapic(LapicError),
    /// Underlying page-table or ABI error.
    Hv(HvStatus),
}

impl fmt::Display for EventsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MisalignedSharedState { gpa } => {
                write!(f, "VcpuSharedState GPA {gpa:#x} is not 64-byte aligned")
            }
            Self::SharedStateOutOfBounds { gpa, limit } => {
                write!(
                    f,
                    "VcpuSharedState GPA {gpa:#x} exceeds allowed region limit {limit:#x}"
                )
            }
            Self::SharedStateOverlapsForbiddenRegion { gpa } => {
                write!(
                    f,
                    "VcpuSharedState GPA {gpa:#x} overlaps DMA arena or untyped memory"
                )
            }
            Self::SharedStateMappingMismatch {
                gpa,
                expected_hpa,
                actual_hpa,
            } => {
                write!(
                    f,
                    "VcpuSharedState GPA {gpa:#x} maps to {actual_hpa:#x?}, expected {expected_hpa:#x}"
                )
            }
            Self::SharedStateMappingBadProt { gpa } => {
                write!(
                    f,
                    "VcpuSharedState GPA {gpa:#x} mapping must be U/S=1, RW-, NX"
                )
            }
            Self::InvalidTscFrequency { tsc_khz } => {
                write!(f, "invalid TSC frequency {tsc_khz} kHz")
            }
            Self::InvalidTscScale { mult, shift } => {
                write!(f, "invalid TSC scale (mult={mult}, shift={shift})")
            }
            Self::ClockOverflow => write!(f, "paravirtual clock calculation overflowed u64"),
            Self::InvalidEventMask { mask, valid } => {
                write!(f, "invalid event mask {mask:#x} (valid bits {valid:#x})")
            }
            Self::Scheduler(err) => write!(f, "scheduler error: {err}"),
            Self::Lapic(err) => write!(f, "LAPIC error: {err:?}"),
            Self::Hv(status) => write!(f, "hypervisor status error: {status:?}"),
        }
    }
}

impl core::error::Error for EventsError {}

impl From<SchedulerError> for EventsError {
    fn from(err: SchedulerError) -> Self {
        Self::Scheduler(err)
    }
}

impl From<LapicError> for EventsError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

impl From<HvStatus> for EventsError {
    fn from(status: HvStatus) -> Self {
        Self::Hv(status)
    }
}

impl From<EventsError> for HvStatus {
    fn from(err: EventsError) -> Self {
        match err {
            EventsError::Scheduler(inner) => inner.into(),
            EventsError::Hv(status) => status,
            EventsError::MisalignedSharedState { .. }
            | EventsError::SharedStateOutOfBounds { .. }
            | EventsError::SharedStateOverlapsForbiddenRegion { .. }
            | EventsError::SharedStateMappingMismatch { .. }
            | EventsError::SharedStateMappingBadProt { .. }
            | EventsError::InvalidTscFrequency { .. }
            | EventsError::InvalidTscScale { .. }
            | EventsError::ClockOverflow
            | EventsError::InvalidEventMask { .. }
            | EventsError::Lapic(_) => Self::Einval,
        }
    }
}

/// Returns the valid `pending_events` bitmask for `partition_id`.
#[must_use]
pub const fn valid_event_mask_for_partition(partition_id: u16) -> u32 {
    if partition_id == 0 {
        P0_EV_ALL_VALID
    } else {
        EV_ALL_VALID
    }
}

/// Validates that `gpa` is a 64-byte-aligned [`VcpuSharedState`] inside `slice`'s
/// kernel-owned region (strictly within `[KERNEL_TYPED_MEM]` for agents, or `R_0`
/// for Partition 0) and disjoint from DMA and untyped sub-slices.
///
/// Returns the corresponding host physical address `slice.hpa.base + gpa`.
pub const fn validate_vcpu_shared_state_gpa(
    slice: &PartitionSlice,
    gpa: u64,
) -> Result<u64, EventsError> {
    let state_align = core::mem::align_of::<VcpuSharedState>() as u64;
    let state_size = core::mem::size_of::<VcpuSharedState>() as u64;
    if (gpa & (state_align - 1)) != 0 {
        return Err(EventsError::MisalignedSharedState { gpa });
    }
    let Some(end) = gpa.checked_add(state_size) else {
        return Err(EventsError::SharedStateOutOfBounds {
            gpa,
            limit: slice.hpa.len,
        });
    };

    match slice.kind {
        PartitionKind::Partition0 => {
            if end > slice.hpa.len {
                return Err(EventsError::SharedStateOutOfBounds {
                    gpa,
                    limit: slice.hpa.len,
                });
            }
        }
        PartitionKind::Agent => {
            if end > slice.hpa.len {
                return Err(EventsError::SharedStateOutOfBounds {
                    gpa,
                    limit: slice.hpa.len,
                });
            }
            // Must not overlap [STATIC_DMA_ARENA].
            if let Some(dma_end) = slice.dma_offset.checked_add(AGENT_DMA_ARENA_SIZE) {
                if gpa < dma_end && end > slice.dma_offset {
                    return Err(EventsError::SharedStateOverlapsForbiddenRegion { gpa });
                }
            } else {
                return Err(EventsError::SharedStateOverlapsForbiddenRegion { gpa });
            }
            // Must reside inside [KERNEL_TYPED_MEM] (disjoint from [USER_AND_CACHE_UNTYPED]).
            if end > slice.kernel_typed_len {
                return Err(EventsError::SharedStateOverlapsForbiddenRegion { gpa });
            }
        }
    }

    match slice.hpa.base.checked_add(gpa) {
        Some(hpa) => Ok(hpa),
        None => Err(EventsError::SharedStateOutOfBounds {
            gpa,
            limit: slice.hpa.len,
        }),
    }
}

/// Validates and maps the 4 KiB page containing `gpa` as `U/S = 1, RW-, NX` in
/// `root` (or verifies the existing mapping if already present).
///
/// Used when building an agent's kernel-ASID root if the page backing
/// `BootInfo::vcpu_shared_state_gpa` is not yet mapped. Rejects huge,
/// supervisor-only, executable, read-only, or mismatched-HPA existing entries.
/// Returns the exact HPA of the 64-byte [`VcpuSharedState`] entry.
pub fn map_vcpu_shared_state_page<M: PageTableMemory>(
    mem: &mut M,
    root_hpa: FrameId,
    slice: &PartitionSlice,
    gpa: u64,
) -> Result<u64, EventsError> {
    let expected_hpa = validate_vcpu_shared_state_gpa(slice, gpa)?;
    let page_gpa = gpa & !(PAGE_SIZE - 1);
    let page_hpa = expected_hpa & !(PAGE_SIZE - 1);

    if PageTableRoot::translate(mem, root_hpa, page_gpa).is_some() {
        verify_vcpu_shared_state_mapping(mem, root_hpa, slice, gpa)?;
        return Ok(expected_hpa);
    }

    let rw_prot = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits())
        .ok_or(EventsError::Hv(HvStatus::Einval))?;
    PageTableRoot::map_4k(mem, root_hpa, page_gpa, page_hpa, rw_prot)?;
    verify_vcpu_shared_state_mapping(mem, root_hpa, slice, gpa)?;
    Ok(expected_hpa)
}

/// Verifies that `gpa` translates in `root_hpa` (via either a 4 KiB leaf or a
/// 2 MiB leaf) to `slice.hpa.base + gpa` with `P | U/S | RW | NX` set on the
/// leaf and `P | U/S` set on all traversed intermediate tables.
///
/// Returns the validated host physical address `slice.hpa.base + gpa`.
pub fn verify_vcpu_shared_state_mapping<M: PageTableMemory>(
    mem: &M,
    root_hpa: FrameId,
    slice: &PartitionSlice,
    gpa: u64,
) -> Result<u64, EventsError> {
    let expected_hpa = validate_vcpu_shared_state_gpa(slice, gpa)?;
    let leaf =
        walk_user_leaf_pte(mem, root_hpa, gpa).ok_or(EventsError::SharedStateMappingMismatch {
            gpa,
            expected_hpa,
            actual_hpa: None,
        })?;

    let actual_hpa = if leaf.is_huge() {
        let base = leaf.0 & !(LARGE_PAGE_SIZE - 1) & crate::page_table::PTE_ADDR_MASK;
        base | (gpa & (LARGE_PAGE_SIZE - 1))
    } else {
        leaf.addr() | (gpa & (PAGE_SIZE - 1))
    };

    if actual_hpa != expected_hpa {
        return Err(EventsError::SharedStateMappingMismatch {
            gpa,
            expected_hpa,
            actual_hpa: Some(actual_hpa),
        });
    }

    if (leaf.0 & SHARED_STATE_REQUIRED_PTE_BITS) != SHARED_STATE_REQUIRED_PTE_BITS {
        return Err(EventsError::SharedStateMappingBadProt { gpa });
    }

    Ok(expected_hpa)
}

fn walk_user_leaf_pte<M: PageTableMemory>(
    mem: &M,
    root_hpa: FrameId,
    vaddr: u64,
) -> Option<PageTableEntry> {
    use crate::page_table::{pd_index, pdpt_index, pml4_index};

    let pml4e = PageTableEntry(mem.read_entry(root_hpa, pml4_index(vaddr)));
    if !pml4e.is_present() || !pml4e.is_user() || !pml4e.is_writable() || pml4e.is_huge() {
        return None;
    }
    let pdpte = PageTableEntry(mem.read_entry(pml4e.addr(), pdpt_index(vaddr)));
    if !pdpte.is_present() || !pdpte.is_user() || !pdpte.is_writable() || pdpte.is_huge() {
        return None;
    }
    let pde = PageTableEntry(mem.read_entry(pdpte.addr(), pd_index(vaddr)));
    if !pde.is_present() || !pde.is_user() {
        return None;
    }
    if (pde.0 & PTE_HUGE) != 0 {
        return Some(pde);
    }
    if !pde.is_writable() {
        return None;
    }
    let pte = PageTableEntry(mem.read_entry(pde.addr(), pt_index(vaddr)));
    if !pte.is_present() || !pte.is_user() {
        return None;
    }
    Some(pte)
}

/// Fixed-point `RDTSC`-to-nanoseconds scaling parameters matching `BootInfo`
/// and `VcpuSharedState` (`ns = (cycles * mult) >> shift`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TscScale {
    /// Fixed-point multiplier (nonzero).
    pub mult: u32,
    /// Right-shift exponent (`< 64`).
    pub shift: u32,
    /// Nominal TSC frequency in kHz.
    pub tsc_khz: u64,
}

impl TscScale {
    /// Computes high-precision fixed-point `(mult, shift)` parameters for a
    /// nominal TSC frequency in kHz without floating-point arithmetic.
    ///
    /// Selects the largest `shift < 64` whose rounded multiplier
    /// `round((1_000_000 << shift) / tsc_khz)` fits in `1..=u32::MAX`.
    pub const fn from_tsc_khz(tsc_khz: u64) -> Result<Self, EventsError> {
        if tsc_khz == 0 {
            return Err(EventsError::InvalidTscFrequency { tsc_khz });
        }
        let denom = tsc_khz as u128;
        let half = denom / 2;
        let mut shift = 63u32;
        loop {
            let numer = 1_000_000u128 << shift;
            let rounded = (numer + half) / denom;
            if rounded >= 1 && rounded <= (u32::MAX as u128) {
                return Ok(Self {
                    mult: rounded as u32,
                    shift,
                    tsc_khz,
                });
            }
            if shift == 0 {
                return Err(EventsError::InvalidTscFrequency { tsc_khz });
            }
            shift -= 1;
        }
    }

    /// Validates `mult != 0` and `shift < 64`.
    pub const fn validate(self) -> Result<(), EventsError> {
        if self.mult == 0 || self.shift >= 64 {
            return Err(EventsError::InvalidTscScale {
                mult: self.mult,
                shift: self.shift,
            });
        }
        Ok(())
    }

    /// Extracts and validates TSC scaling fields from a [`BootInfo`] page.
    pub const fn from_boot_info(boot_info: &BootInfo) -> Result<Self, EventsError> {
        let scale = Self {
            mult: boot_info.tsc_mult,
            shift: boot_info.tsc_shift,
            tsc_khz: boot_info.tsc_khz,
        };
        if scale.mult == 0 || scale.shift >= 64 {
            return Err(EventsError::InvalidTscScale {
                mult: scale.mult,
                shift: scale.shift,
            });
        }
        Ok(scale)
    }

    /// Writes `tsc_mult`, `tsc_shift`, and `tsc_khz` into `boot_info`.
    pub fn apply_to_boot_info(self, boot_info: &mut BootInfo) {
        boot_info.tsc_mult = self.mult;
        boot_info.tsc_shift = self.shift;
        boot_info.tsc_khz = self.tsc_khz;
    }

    /// Converts an elapsed TSC cycle delta to nanoseconds using overflow-safe
    /// `u128` arithmetic, returning `None` if `shift >= 64` or the result
    /// overflows `u64`.
    #[must_use]
    pub const fn cycles_to_ns(self, cycles: u64) -> Option<u64> {
        if self.shift >= 64 {
            return None;
        }
        let scaled = ((cycles as u128) * (self.mult as u128)) >> self.shift;
        if scaled > (u64::MAX as u128) {
            return None;
        }
        Some(scaled as u64)
    }
}

/// Complete paravirtual clock parameter tuple published under
/// [`VcpuSharedState::seq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PvClockParams {
    /// Fixed-point `RDTSC`-to-nanoseconds multiplier and shift.
    pub scale: TscScale,
    /// Raw `RDTSC` baseline corresponding to `monotonic_epoch_ns`.
    pub tsc_epoch_raw: u64,
    /// Monotonic timestamp (nanoseconds) at `tsc_epoch_raw`.
    pub monotonic_epoch_ns: u64,
    /// Signed offset (nanoseconds) added to monotonic time for wall-clock time.
    pub wall_offset_ns: i64,
}

impl PvClockParams {
    /// Constructs and validates a [`PvClockParams`] tuple.
    pub const fn new(
        scale: TscScale,
        tsc_epoch_raw: u64,
        monotonic_epoch_ns: u64,
        wall_offset_ns: i64,
    ) -> Result<Self, EventsError> {
        if scale.mult == 0 || scale.shift >= 64 {
            return Err(EventsError::InvalidTscScale {
                mult: scale.mult,
                shift: scale.shift,
            });
        }
        Ok(Self {
            scale,
            tsc_epoch_raw,
            monotonic_epoch_ns,
            wall_offset_ns,
        })
    }

    /// Validates that `scale.mult != 0` and `scale.shift < 64`.
    pub const fn validate(&self) -> Result<(), EventsError> {
        self.scale.validate()
    }

    /// Converts a raw `RDTSC` sample to monotonic nanoseconds using
    /// [`VcpuSharedState::monotonic_ns_from_tsc`] as the single source of truth.
    #[must_use]
    pub const fn monotonic_ns_from_tsc(&self, tsc: u64) -> Option<u64> {
        let mut s = VcpuSharedState::new();
        s.tsc_mult = self.scale.mult;
        s.tsc_shift = self.scale.shift;
        s.tsc_epoch_raw = self.tsc_epoch_raw;
        s.monotonic_epoch_ns = self.monotonic_epoch_ns;
        s.wall_offset_ns = self.wall_offset_ns;
        s.monotonic_ns_from_tsc(tsc)
    }

    /// Converts a raw `RDTSC` sample to wall-clock nanoseconds, saturating
    /// negative results to `0` and positive overflow to `u64::MAX` (matching
    /// `ostd-hv` `FR04`).
    #[must_use]
    pub const fn wall_clock_ns_from_tsc(&self, tsc: u64) -> Option<u64> {
        let Some(mono) = self.monotonic_ns_from_tsc(tsc) else {
            return None;
        };
        let sum = (mono as i128) + (self.wall_offset_ns as i128);
        if sum < 0 {
            Some(0)
        } else if sum > (u64::MAX as i128) {
            Some(u64::MAX)
        } else {
            Some(sum as u64)
        }
    }

    /// Rebases the epoch continuously to `new_tsc` (and optionally updates
    /// `wall_offset_ns`) so monotonic time never moves backwards on refresh.
    pub const fn reepoch(
        &self,
        new_tsc: u64,
        new_wall_offset_ns: Option<i64>,
    ) -> Result<Self, EventsError> {
        let Some(new_mono) = self.monotonic_ns_from_tsc(new_tsc) else {
            return Err(EventsError::ClockOverflow);
        };
        let wall_offset_ns = match new_wall_offset_ns {
            Some(offset) => offset,
            None => self.wall_offset_ns,
        };
        let tsc_epoch_raw = if new_tsc < self.tsc_epoch_raw {
            self.tsc_epoch_raw
        } else {
            new_tsc
        };
        Self::new(self.scale, tsc_epoch_raw, new_mono, wall_offset_ns)
    }

    /// Copies `tsc_mult`, `tsc_shift`, and `tsc_khz` into `boot_info`.
    pub fn apply_to_boot_info(&self, boot_info: &mut BootInfo) {
        self.scale.apply_to_boot_info(boot_info);
    }

    /// Validates and publishes these clock parameters to `shared` using the
    /// `FR04`/`IO01` seqlock writer protocol.
    pub fn publish_to<S: SharedStateOps + ?Sized>(&self, shared: &S) -> Result<(), EventsError> {
        self.validate()?;
        shared.write_time_params(self);
        Ok(())
    }
}

/// Derives nominal TSC frequency in kHz from CPUID leaf `0x15` (TSC / Core
/// Crystal Clock) and leaf `0x16` (Processor Base Frequency, MHz), returning
/// `None` if neither leaf reports usable nonzero values.
#[must_use]
pub const fn tsc_khz_from_cpuid(
    leaf15: (u32, u32, u32, u32),
    leaf16: (u32, u32, u32, u32),
) -> Option<u64> {
    let (denom, numer, crystal_hz, _) = leaf15;
    if denom != 0 && numer != 0 && crystal_hz != 0 {
        let tsc_hz = ((crystal_hz as u128) * (numer as u128)) / (denom as u128);
        let khz = tsc_hz / 1_000;
        if khz > 0 && khz <= (u64::MAX as u128) {
            return Some(khz as u64);
        }
    }
    let base_mhz = (leaf16.0 & 0xFFFF) as u64;
    if base_mhz != 0 {
        return base_mhz.checked_mul(1_000);
    }
    None
}

/// A reading of a PIT counter that counts down from `0xFFFF` once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PitSample {
    /// TSC right before and right after the PIT latched its counter.
    pub tsc_before: u64,
    pub tsc_after: u64,
    pub count: u16,
    /// Whether the counter had passed zero soon after that. Then it has started over, and `count`
    /// doesn't show how often.
    pub expired: bool,
}

impl PitSample {
    /// How much later than `tsc_before` the PIT can have latched the counter.
    const fn uncertainty(&self) -> u64 {
        self.tsc_after.saturating_sub(self.tsc_before)
    }

    /// Returns the sample with the smaller uncertainty. The first one wins a tie.
    #[must_use]
    pub const fn better(self, other: Self) -> Self {
        if other.uncertainty() < self.uncertainty() {
            other
        } else {
            self
        }
    }
}

/// Derives the TSC frequency in kHz from two readings of a PIT counter.
///
/// Returns `None` if the counter had passed zero, if the result could be off by more than 1%, for
/// example because there is no PIT, or if it is not a plausible frequency (500 MHz to 10 GHz).
#[must_use]
pub fn tsc_khz_from_pit(start: PitSample, end: PitSample) -> Option<u64> {
    if end.expired {
        return None;
    }
    let ticks = u64::from(start.count.checked_sub(end.count)?);
    let middle = |s: &PitSample| s.tsc_before + s.uncertainty() / 2;
    let cycles = middle(&end).checked_sub(middle(&start))?;
    let error = (start.uncertainty() + end.uncertainty()) / 2;
    if ticks < 100 || error > cycles / 100 {
        return None;
    }
    let khz = u128::from(cycles) * u128::from(PIT_HZ) / (u128::from(ticks) * 1000);
    let khz = u64::try_from(khz).ok()?;
    (500_000..=10_000_000).contains(&khz).then_some(khz)
}

/// Same-width atomic operations over a partition's 64-byte [`VcpuSharedState`].
pub trait SharedStateOps {
    /// Atomically loads `pending_events` with `ordering`.
    fn load_pending_events(&self, ordering: Ordering) -> u32;

    /// Atomically ORs `mask` into `pending_events` with `Release` ordering.
    fn raise_events(&self, mask: u32);

    /// Atomically swaps `pending_events` with `new_val` and returns the prior value.
    fn swap_pending_events(&self, new_val: u32, ordering: Ordering) -> u32;

    /// Atomically ORs `mask` into `pending_events`, issues a full `SeqCst` fence,
    /// and reads `poll_active` (`Acquire`) per §7.1 `DmaNotify` protocol.
    ///
    /// Returns `true` when `poll_active != 0` (caller elides the IPI), or
    /// `false` when `poll_active == 0` (caller must send an IPI).
    fn raise_events_and_check_poll_active(&self, mask: u32) -> bool {
        self.raise_events(mask);
        fence(Ordering::SeqCst);
        self.load_poll_active()
    }

    /// Returns `true` if `evt_masked != 0` (`Acquire`).
    fn load_evt_masked(&self) -> bool;

    /// Returns `true` if `poll_active != 0` (`Acquire`).
    fn load_poll_active(&self) -> bool;

    /// Atomically stores `poll_active` (`1` if `active`, else `0`) with `Release` ordering.
    fn store_poll_active(&self, active: bool);

    /// Atomically loads `device_event_vcpu` (`Acquire`).
    fn load_device_event_vcpu(&self) -> u32;

    /// Atomically loads `seq` with `ordering`.
    fn load_seq(&self, ordering: Ordering) -> u32;

    /// Publishes `params` under the single-writer `VcpuSharedState::seq` seqlock
    /// (`odd Relaxed` -> `fence(Release)` -> payload `Relaxed` -> `even Release`).
    fn write_time_params(&self, params: &PvClockParams);

    /// Reads a coherent snapshot of the paravirtual time parameters under
    /// `VcpuSharedState::seq` (`seq1 Acquire` -> payload `Relaxed` ->
    /// `fence(Acquire)` -> `seq2 Relaxed`).
    fn read_time_params(&self) -> PvClockParams;

    /// Returns `true` when `!evt_masked` and at least one bit in `valid_mask`
    /// is pending.
    fn has_unmasked_pending(&self, valid_mask: u32) -> bool {
        !self.load_evt_masked() && (self.load_pending_events(Ordering::Acquire) & valid_mask) != 0
    }
}

/// Safe, zero-`unsafe`, 64-byte-aligned atomic backing matching the exact ABI
/// layout of [`VcpuSharedState`].
///
/// Useful for host unit tests (including multi-threaded seqlock and wakeup-race
/// tests) as well as static hypervisor-owned test cells in `.bss`.
#[repr(C, align(64))]
pub struct AtomicVcpuSharedState {
    pending_events: AtomicU32,
    evt_masked: AtomicU32,
    poll_active: AtomicU32,
    device_event_vcpu: AtomicU32,
    tsc_mult: AtomicU32,
    tsc_shift: AtomicU32,
    tsc_epoch_raw: AtomicU64,
    monotonic_epoch_ns: AtomicU64,
    wall_offset_ns: AtomicU64,
    seq: AtomicU32,
    reserved1: [AtomicU32; 3],
}

const _: () = {
    assert!(
        core::mem::size_of::<AtomicVcpuSharedState>() == core::mem::size_of::<VcpuSharedState>()
    );
    assert!(
        core::mem::align_of::<AtomicVcpuSharedState>() == core::mem::align_of::<VcpuSharedState>()
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, pending_events)
            == offset_of!(VcpuSharedState, pending_events)
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, evt_masked) == offset_of!(VcpuSharedState, evt_masked)
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, poll_active) == offset_of!(VcpuSharedState, poll_active)
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, device_event_vcpu)
            == offset_of!(VcpuSharedState, device_event_vcpu)
    );
    assert!(offset_of!(AtomicVcpuSharedState, tsc_mult) == offset_of!(VcpuSharedState, tsc_mult));
    assert!(offset_of!(AtomicVcpuSharedState, tsc_shift) == offset_of!(VcpuSharedState, tsc_shift));
    assert!(
        offset_of!(AtomicVcpuSharedState, tsc_epoch_raw)
            == offset_of!(VcpuSharedState, tsc_epoch_raw)
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, monotonic_epoch_ns)
            == offset_of!(VcpuSharedState, monotonic_epoch_ns)
    );
    assert!(
        offset_of!(AtomicVcpuSharedState, wall_offset_ns)
            == offset_of!(VcpuSharedState, wall_offset_ns)
    );
    assert!(offset_of!(AtomicVcpuSharedState, seq) == offset_of!(VcpuSharedState, seq));
    assert!(offset_of!(AtomicVcpuSharedState, reserved1) == offset_of!(VcpuSharedState, reserved1));
};

impl Default for AtomicVcpuSharedState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVcpuSharedState {
    /// Returns a zero-initialized [`AtomicVcpuSharedState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_events: AtomicU32::new(0),
            evt_masked: AtomicU32::new(0),
            poll_active: AtomicU32::new(0),
            device_event_vcpu: AtomicU32::new(0),
            tsc_mult: AtomicU32::new(0),
            tsc_shift: AtomicU32::new(0),
            tsc_epoch_raw: AtomicU64::new(0),
            monotonic_epoch_ns: AtomicU64::new(0),
            wall_offset_ns: AtomicU64::new(0),
            seq: AtomicU32::new(0),
            reserved1: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)],
        }
    }

    /// Sets or clears `evt_masked` (mirrors the guest kernel masking/unmasking
    /// guest event delivery).
    pub fn set_evt_masked(&self, masked: bool) {
        self.evt_masked.store(u32::from(masked), Ordering::Release);
    }

    /// Chooses the vCPU that gets the events of devices, as the guest does.
    pub fn set_device_event_vcpu(&self, vcpu: u32) {
        self.device_event_vcpu.store(vcpu, Ordering::Release);
    }

    /// Resets all event, flag, and clock fields to zero.
    pub fn reset_zeroed(&self) {
        self.pending_events.store(0, Ordering::Release);
        self.evt_masked.store(0, Ordering::Release);
        self.poll_active.store(0, Ordering::Release);
        self.device_event_vcpu.store(0, Ordering::Relaxed);
        let odd = self.seq.load(Ordering::Relaxed).wrapping_add(1) | 1;
        self.seq.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);
        self.tsc_mult.store(0, Ordering::Relaxed);
        self.tsc_shift.store(0, Ordering::Relaxed);
        self.tsc_epoch_raw.store(0, Ordering::Relaxed);
        self.monotonic_epoch_ns.store(0, Ordering::Relaxed);
        self.wall_offset_ns.store(0, Ordering::Relaxed);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
        for slot in &self.reserved1 {
            slot.store(0, Ordering::Relaxed);
        }
    }

    /// Captures a relaxed field-by-field snapshot into a plain [`VcpuSharedState`].
    #[must_use]
    pub fn snapshot_plain(&self) -> VcpuSharedState {
        VcpuSharedState {
            pending_events: self.pending_events.load(Ordering::Acquire),
            evt_masked: self.evt_masked.load(Ordering::Acquire),
            poll_active: self.poll_active.load(Ordering::Acquire),
            device_event_vcpu: self.device_event_vcpu.load(Ordering::Relaxed),
            tsc_mult: self.tsc_mult.load(Ordering::Relaxed),
            tsc_shift: self.tsc_shift.load(Ordering::Relaxed),
            tsc_epoch_raw: self.tsc_epoch_raw.load(Ordering::Relaxed),
            monotonic_epoch_ns: self.monotonic_epoch_ns.load(Ordering::Relaxed),
            wall_offset_ns: self.wall_offset_ns.load(Ordering::Relaxed) as i64,
            seq: self.seq.load(Ordering::Acquire),
            reserved1: [
                self.reserved1[0].load(Ordering::Relaxed),
                self.reserved1[1].load(Ordering::Relaxed),
                self.reserved1[2].load(Ordering::Relaxed),
            ],
        }
    }
}

impl SharedStateOps for AtomicVcpuSharedState {
    fn load_pending_events(&self, ordering: Ordering) -> u32 {
        self.pending_events.load(ordering)
    }

    fn raise_events(&self, mask: u32) {
        self.pending_events.fetch_or(mask, Ordering::Release);
    }

    fn swap_pending_events(&self, new_val: u32, ordering: Ordering) -> u32 {
        self.pending_events.swap(new_val, ordering)
    }

    fn raise_events_and_check_poll_active(&self, mask: u32) -> bool {
        self.pending_events.fetch_or(mask, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        self.poll_active.load(Ordering::Acquire) != 0
    }

    fn load_evt_masked(&self) -> bool {
        self.evt_masked.load(Ordering::Acquire) != 0
    }

    fn load_poll_active(&self) -> bool {
        self.poll_active.load(Ordering::Acquire) != 0
    }

    fn store_poll_active(&self, active: bool) {
        self.poll_active.store(u32::from(active), Ordering::Release);
    }

    fn load_device_event_vcpu(&self) -> u32 {
        self.device_event_vcpu.load(Ordering::Acquire)
    }

    fn load_seq(&self, ordering: Ordering) -> u32 {
        self.seq.load(ordering)
    }

    fn write_time_params(&self, params: &PvClockParams) {
        let odd = self.seq.load(Ordering::Relaxed).wrapping_add(1) | 1;
        self.seq.store(odd, Ordering::Relaxed);
        // Prevent payload stores from floating ahead of odd `seq`.
        fence(Ordering::Release);

        self.tsc_mult.store(params.scale.mult, Ordering::Relaxed);
        self.tsc_shift.store(params.scale.shift, Ordering::Relaxed);
        self.tsc_epoch_raw
            .store(params.tsc_epoch_raw, Ordering::Relaxed);
        self.monotonic_epoch_ns
            .store(params.monotonic_epoch_ns, Ordering::Relaxed);
        self.wall_offset_ns
            .store(params.wall_offset_ns as u64, Ordering::Relaxed);

        // Publish completed even generation.
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    fn read_time_params(&self) -> PvClockParams {
        loop {
            let seq1 = self.seq.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mult = self.tsc_mult.load(Ordering::Relaxed);
            let shift = self.tsc_shift.load(Ordering::Relaxed);
            let tsc_epoch_raw = self.tsc_epoch_raw.load(Ordering::Relaxed);
            let monotonic_epoch_ns = self.monotonic_epoch_ns.load(Ordering::Relaxed);
            let wall_offset_ns = self.wall_offset_ns.load(Ordering::Relaxed) as i64;
            // Roach-motel rule: Acquire fence strictly before Relaxed seq2 load.
            fence(Ordering::Acquire);
            let seq2 = self.seq.load(Ordering::Relaxed);
            if seq1 == seq2 {
                return PvClockParams {
                    scale: TscScale {
                        mult,
                        shift,
                        tsc_khz: 0,
                    },
                    tsc_epoch_raw,
                    monotonic_epoch_ns,
                    wall_offset_ns,
                };
            }
            core::hint::spin_loop();
        }
    }
}

/// Raw-pointer atomic accessor for a mapped [`VcpuSharedState`] entry in
/// guest RAM, avoiding `&`/`&mut` references over memory shared with a guest.
#[derive(Clone, Copy, Debug)]
pub struct RawVcpuSharedState {
    base: *mut u8,
}

// Safety: all accesses go exclusively through naturally aligned same-width
// atomic operations (`AtomicU32::from_ptr` / `AtomicU64::from_ptr`); callers
// uphold valid mapping lifetime at construction.
unsafe impl Send for RawVcpuSharedState {}
unsafe impl Sync for RawVcpuSharedState {}

impl RawVcpuSharedState {
    /// Constructs a [`RawVcpuSharedState`] after checking non-null and 64-byte
    /// alignment.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a valid, mapped, writable 64-byte [`VcpuSharedState`]
    /// for the entire lifetime this handle is used, and all concurrent peers
    /// must access its fields using matching same-width atomics.
    pub unsafe fn from_ptr(ptr: *mut VcpuSharedState) -> Result<Self, EventsError> {
        let addr = ptr as u64;
        if ptr.is_null() {
            return Err(EventsError::SharedStateOutOfBounds { gpa: 0, limit: 0 });
        }
        if !addr.is_multiple_of(core::mem::align_of::<VcpuSharedState>() as u64) {
            return Err(EventsError::MisalignedSharedState { gpa: addr });
        }
        Ok(Self {
            base: ptr.cast::<u8>(),
        })
    }

    /// Constructs a [`RawVcpuSharedState`] from a validated direct-mapped host
    /// physical address (`hpa`).
    ///
    /// # Safety
    ///
    /// `hpa` must be identity-mapped, valid, writable, and remain backed by the
    /// partition's [`VcpuSharedState`] for the lifetime of this handle, with all
    /// concurrent peers using matching same-width atomics.
    pub unsafe fn from_hpa(hpa: u64) -> Result<Self, EventsError> {
        let addr = usize::try_from(hpa).map_err(|_| EventsError::SharedStateOutOfBounds {
            gpa: hpa,
            limit: usize::MAX as u64,
        })?;
        let ptr = core::ptr::with_exposed_provenance_mut::<VcpuSharedState>(addr);
        // Safety: caller guarantees identity-mapped lifetime and atomic protocol.
        unsafe { Self::from_ptr(ptr) }
    }

    #[inline]
    unsafe fn atomic_u32(&self, offset: usize) -> &AtomicU32 {
        // Safety: caller guarantees `base` is valid and 64-byte aligned and
        // `offset` comes from `offset_of!(VcpuSharedState, ...)`.
        unsafe { AtomicU32::from_ptr(self.base.add(offset).cast::<u32>()) }
    }

    #[inline]
    unsafe fn atomic_u64(&self, offset: usize) -> &AtomicU64 {
        // Safety: caller guarantees `base` is valid and 64-byte aligned and
        // `offset` comes from `offset_of!(VcpuSharedState, ...)`.
        unsafe { AtomicU64::from_ptr(self.base.add(offset).cast::<u64>()) }
    }
}

impl SharedStateOps for RawVcpuSharedState {
    fn load_pending_events(&self, ordering: Ordering) -> u32 {
        // Safety: `pending_events` is a 4-byte-aligned u32 at offset 0.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, pending_events)) }.load(ordering)
    }

    fn raise_events(&self, mask: u32) {
        // Safety: `pending_events` is a 4-byte-aligned u32 at offset 0.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, pending_events)) }
            .fetch_or(mask, Ordering::Release);
    }

    fn swap_pending_events(&self, new_val: u32, ordering: Ordering) -> u32 {
        // Safety: `pending_events` is a 4-byte-aligned u32 at offset 0.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, pending_events)) }
            .swap(new_val, ordering)
    }

    fn raise_events_and_check_poll_active(&self, mask: u32) -> bool {
        // Safety: `pending_events` and `poll_active` are naturally aligned u32 fields.
        unsafe {
            self.atomic_u32(offset_of!(VcpuSharedState, pending_events))
                .fetch_or(mask, Ordering::AcqRel);
            fence(Ordering::SeqCst);
            self.atomic_u32(offset_of!(VcpuSharedState, poll_active))
                .load(Ordering::Acquire)
                != 0
        }
    }

    fn load_evt_masked(&self) -> bool {
        // Safety: `evt_masked` is a 4-byte-aligned u32 field.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, evt_masked)) }.load(Ordering::Acquire)
            != 0
    }

    fn load_poll_active(&self) -> bool {
        // Safety: `poll_active` is a 4-byte-aligned u32 field.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, poll_active)) }.load(Ordering::Acquire)
            != 0
    }

    fn store_poll_active(&self, active: bool) {
        // Safety: `poll_active` is a 4-byte-aligned u32 field.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, poll_active)) }
            .store(u32::from(active), Ordering::Release);
    }

    fn load_device_event_vcpu(&self) -> u32 {
        // Safety: `device_event_vcpu` is a 4-byte-aligned u32 field.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, device_event_vcpu)) }
            .load(Ordering::Acquire)
    }

    fn load_seq(&self, ordering: Ordering) -> u32 {
        // Safety: `seq` is a 4-byte-aligned u32 field.
        unsafe { self.atomic_u32(offset_of!(VcpuSharedState, seq)) }.load(ordering)
    }

    fn write_time_params(&self, params: &PvClockParams) {
        // Safety: all offsets come from `offset_of!` on a 64-byte-aligned `VcpuSharedState`.
        unsafe {
            let seq = self.atomic_u32(offset_of!(VcpuSharedState, seq));
            let odd = seq.load(Ordering::Relaxed).wrapping_add(1) | 1;
            seq.store(odd, Ordering::Relaxed);
            fence(Ordering::Release);

            self.atomic_u32(offset_of!(VcpuSharedState, tsc_mult))
                .store(params.scale.mult, Ordering::Relaxed);
            self.atomic_u32(offset_of!(VcpuSharedState, tsc_shift))
                .store(params.scale.shift, Ordering::Relaxed);
            self.atomic_u64(offset_of!(VcpuSharedState, tsc_epoch_raw))
                .store(params.tsc_epoch_raw, Ordering::Relaxed);
            self.atomic_u64(offset_of!(VcpuSharedState, monotonic_epoch_ns))
                .store(params.monotonic_epoch_ns, Ordering::Relaxed);
            self.atomic_u64(offset_of!(VcpuSharedState, wall_offset_ns))
                .store(params.wall_offset_ns as u64, Ordering::Relaxed);

            seq.store(odd.wrapping_add(1), Ordering::Release);
        }
    }

    fn read_time_params(&self) -> PvClockParams {
        loop {
            // Safety: all offsets come from `offset_of!` on a 64-byte-aligned `VcpuSharedState`.
            let (seq1, mult, shift, tsc_epoch_raw, monotonic_epoch_ns, wall_offset_ns, seq2) = unsafe {
                let seq = self.atomic_u32(offset_of!(VcpuSharedState, seq));
                let seq1 = seq.load(Ordering::Acquire);
                if (seq1 & 1) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                let mult = self
                    .atomic_u32(offset_of!(VcpuSharedState, tsc_mult))
                    .load(Ordering::Relaxed);
                let shift = self
                    .atomic_u32(offset_of!(VcpuSharedState, tsc_shift))
                    .load(Ordering::Relaxed);
                let tsc_epoch_raw = self
                    .atomic_u64(offset_of!(VcpuSharedState, tsc_epoch_raw))
                    .load(Ordering::Relaxed);
                let monotonic_epoch_ns = self
                    .atomic_u64(offset_of!(VcpuSharedState, monotonic_epoch_ns))
                    .load(Ordering::Relaxed);
                let wall_offset_ns = self
                    .atomic_u64(offset_of!(VcpuSharedState, wall_offset_ns))
                    .load(Ordering::Relaxed) as i64;
                fence(Ordering::Acquire);
                let seq2 = seq.load(Ordering::Relaxed);
                (
                    seq1,
                    mult,
                    shift,
                    tsc_epoch_raw,
                    monotonic_epoch_ns,
                    wall_offset_ns,
                    seq2,
                )
            };
            if seq1 == seq2 {
                return PvClockParams {
                    scale: TscScale {
                        mult,
                        shift,
                        tsc_khz: 0,
                    },
                    tsc_epoch_raw,
                    monotonic_epoch_ns,
                    wall_offset_ns,
                };
            }
            core::hint::spin_loop();
        }
    }
}

/// Outcome of handling `HvCall::SetTimer { deadline_ns }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetTimerOutcome {
    /// Armed one-shot guest deadline after the call (`None` if cancelled or
    /// immediately expired).
    pub armed_deadline_ns: Option<u64>,
    /// `true` iff `0 < deadline_ns <= now_ns` caused immediate `EV_TIMER` latching.
    pub expired_immediately: bool,
    /// Effective physical LAPIC deadline to program if `partition_id` is currently
    /// running (`<= host_quantum_deadline_ns`).
    pub effective_lapic_deadline_ns: Option<u64>,
    /// Unchanged host quantum preemption deadline from `HV11`.
    pub host_quantum_deadline_ns: u64,
}

/// Outcome of handling `HvCall::PollOrHalt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollOrHaltOutcome {
    /// Returned immediately without executing `STI; HLT` because a valid event
    /// was already pending (or the guest timer had already expired).
    ReturnedImmediately {
        /// Valid pending event bitmask (left set until taken by the guest).
        events: u32,
        /// `true` iff this call expired an elapsed guest timer deadline.
        timer_expired: bool,
        /// Observed `VcpuSharedState::evt_masked != 0`.
        evt_masked: bool,
    },
    /// Executed `STI; HLT; CLI` and woke up.
    HaltedAndWoke {
        /// Valid pending event bitmask observed upon wakeup (may be `0` if woken
        /// by a host-quantum preemption or spurious interrupt).
        events: u32,
        /// `true` iff the guest timer had expired by wakeup time.
        timer_expired: bool,
        /// Observed `VcpuSharedState::evt_masked != 0` upon wakeup.
        evt_masked: bool,
    },
}

impl PollOrHaltOutcome {
    /// Returns `true` iff `STI; HLT; CLI` was executed.
    #[must_use]
    pub const fn halted(&self) -> bool {
        matches!(self, Self::HaltedAndWoke { .. })
    }

    /// Returns the observed valid pending event mask.
    #[must_use]
    pub const fn events(&self) -> u32 {
        match *self {
            Self::ReturnedImmediately { events, .. } | Self::HaltedAndWoke { events, .. } => events,
        }
    }

    /// Returns `true` iff a guest timer expired during this call.
    #[must_use]
    pub const fn timer_expired(&self) -> bool {
        match *self {
            Self::ReturnedImmediately { timer_expired, .. }
            | Self::HaltedAndWoke { timer_expired, .. } => timer_expired,
        }
    }

    /// Returns the observed `evt_masked` state.
    #[must_use]
    pub const fn evt_masked(&self) -> bool {
        match *self {
            Self::ReturnedImmediately { evt_masked, .. }
            | Self::HaltedAndWoke { evt_masked, .. } => evt_masked,
        }
    }
}

/// Host-testable CPU interrupt/halt seam for `PollOrHalt` (`CLI` -> check ->
/// `STI; HLT; CLI`).
pub trait HaltCpuBackend {
    /// Disables maskable interrupts (`CLI`).
    fn cli(&mut self);

    /// Atomically enables interrupts for x86-64's one-instruction shadow, halts
    /// until an interrupt arrives, and disables interrupts again (`STI; HLT; CLI`).
    ///
    /// Bare-metal implementations **must** place `sti` and `hlt` adjacent inside
    /// a single `asm!` block so no instruction can break the shadow.
    fn sti_hlt_cli(&mut self);
}

/// The longest time for which [`halt_until`] halts a core without looking for events.
pub const MAX_HALT_NS: u64 = 100_000_000;

/// Halts a core until `has_event` or until the time `until_ns`.
///
/// `halt(now_ns, at_ns)` halts until an interrupt arrives, and at `at_ns` at the
/// latest. A sender of events interrupts a halted core, but the LAPIC can fail to
/// take that interrupt. So this also looks for events from time to time.
pub fn halt_until(
    until_ns: Option<u64>,
    mut now_ns: impl FnMut() -> u64,
    has_event: impl Fn() -> bool,
    mut halt: impl FnMut(u64, u64),
) {
    loop {
        let now = now_ns();
        if has_event() || until_ns.is_some_and(|until| until <= now) {
            return;
        }
        let at = now.saturating_add(MAX_HALT_NS);
        halt(now, until_ns.map_or(at, |until| until.min(at)));
    }
}

/// Returns `true` iff `partition_id`'s shared state has `evt_masked == 0` and at
/// least one valid pending event bit set.
#[must_use]
pub fn has_unmasked_pending_events<S: SharedStateOps + ?Sized>(
    partition_id: u16,
    shared: &S,
) -> bool {
    shared.has_unmasked_pending(valid_event_mask_for_partition(partition_id))
}

/// Validates `mask` against `partition_id`'s valid event bits, ensures
/// `partition_id` is registered in `scheduler`, flushes any buffered valid
/// scheduler bits into `shared`, and atomically ORs `mask` into
/// `shared.pending_events`.
///
/// Clears published bits from `scheduler`'s slot so once the guest takes
/// `shared.pending_events`, a later `PollOrHalt` will not reassert them.
/// Returns the partition's updated valid pending event mask.
pub fn inject_guest_event<S: SharedStateOps + ?Sized>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    mask: u32,
) -> Result<u32, EventsError> {
    let valid = valid_event_mask_for_partition(partition_id);
    if (mask & !valid) != 0 {
        return Err(EventsError::InvalidEventMask { mask, valid });
    }
    let slot = scheduler
        .slot_mut(partition_id)
        .ok_or(SchedulerError::PartitionNotFound(partition_id))?;
    let buffered = slot.pending_events & valid;
    let to_raise = buffered | mask;
    if to_raise != 0 {
        shared.raise_events(to_raise);
        slot.pending_events &= !buffered;
    }
    Ok(shared.load_pending_events(Ordering::Acquire) & valid)
}

/// Handles `HvCall::SetTimer { deadline_ns }` while strictly preserving `HV11`'s
/// unmaskable 2 ms host quantum:
///
/// - `deadline_ns == 0`: cancels/disarms the guest timer (leaves `host_quantum_deadline_ns`
///   and `pending_events` untouched).
/// - `0 < deadline_ns <= now_ns`: expires immediately, disarming the one-shot guest
///   deadline and publishing `EV_TIMER` into `shared` (avoiding a 1 ns LAPIC timer
///   storm and allowing an immediate `PollOrHalt` to return; leaves `slot.pending_events`
///   clear of `EV_TIMER` so guest consumption is permanent).
/// - `deadline_ns > now_ns`: arms/re-arms the guest timer; if `partition_id` is
///   running, computes `min(capped_host_quantum, deadline_ns)` strictly `> now_ns`.
pub fn handle_set_timer<S: SharedStateOps + ?Sized>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    now_ns: u64,
    deadline_ns: u64,
) -> Result<SetTimerOutcome, EventsError> {
    let host_before = scheduler.host_quantum_deadline_ns();

    if deadline_ns == 0 {
        let effective = scheduler.on_guest_set_timer(partition_id, now_ns, 0)?;
        debug_assert_eq!(scheduler.host_quantum_deadline_ns(), host_before);
        return Ok(SetTimerOutcome {
            armed_deadline_ns: None,
            expired_immediately: false,
            effective_lapic_deadline_ns: effective,
            host_quantum_deadline_ns: host_before,
        });
    }

    if deadline_ns <= now_ns {
        let slot = scheduler
            .slot_mut(partition_id)
            .ok_or(SchedulerError::PartitionNotFound(partition_id))?;
        slot.guest_timer_deadline_ns = None;
        shared.raise_events(EV_TIMER);
        slot.pending_events &= !EV_TIMER;

        let effective = if scheduler.current() == Some(partition_id) {
            Some(effective_lapic_deadline_ns(now_ns, host_before, None))
        } else {
            None
        };
        debug_assert_eq!(scheduler.host_quantum_deadline_ns(), host_before);
        return Ok(SetTimerOutcome {
            armed_deadline_ns: None,
            expired_immediately: true,
            effective_lapic_deadline_ns: effective,
            host_quantum_deadline_ns: host_before,
        });
    }

    let effective = scheduler.on_guest_set_timer(partition_id, now_ns, deadline_ns)?;
    debug_assert_eq!(scheduler.host_quantum_deadline_ns(), host_before);
    Ok(SetTimerOutcome {
        armed_deadline_ns: Some(deadline_ns),
        expired_immediately: false,
        effective_lapic_deadline_ns: effective,
        host_quantum_deadline_ns: host_before,
    })
}

/// Calls [`handle_set_timer`] and, when `partition_id` is currently running,
/// programs `timer_backend` with the capped effective LAPIC deadline.
pub fn handle_set_timer_with_backend<S, B>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    now_ns: u64,
    deadline_ns: u64,
    timer_backend: &mut B,
) -> Result<SetTimerOutcome, EventsError>
where
    S: SharedStateOps + ?Sized,
    B: QuantumTimerBackend + ?Sized,
{
    let outcome = handle_set_timer(scheduler, partition_id, shared, now_ns, deadline_ns)?;
    if let Some(lapic_deadline) = outcome.effective_lapic_deadline_ns {
        timer_backend.arm_deadline_ns(now_ns, lapic_deadline)?;
    }
    Ok(outcome)
}

/// Processes a physical LAPIC timer tick against `current_shared`, delivering
/// `EV_TIMER` into `VcpuSharedState::pending_events` **if and only if** the
/// executing partition's own `SetTimer` deadline elapsed.
///
/// Clears `EV_TIMER` from the originating (`prev_partition`) scheduler slot once
/// published into `current_shared` so the guest's atomic clear is never undone
/// by a later `PollOrHalt`. Host-quantum expiry (`outcome.host_preempt == true`)
/// never writes any guest event bit when `outcome.guest_timer_expired == false`.
pub fn deliver_timer_tick_events<S: SharedStateOps + ?Sized>(
    scheduler: &mut CoreScheduler,
    current_shared: &S,
    now_ns: u64,
) -> TimerTickOutcome {
    let evt_masked = current_shared.load_evt_masked();
    let guest_deadline = scheduler
        .current()
        .and_then(|id| scheduler.slot(id))
        .and_then(|slot| slot.guest_timer_deadline_ns);

    let outcome = scheduler.on_lapic_timer_tick(now_ns, evt_masked, guest_deadline);
    if outcome.guest_timer_expired {
        current_shared.raise_events(EV_TIMER);
        if let Some(prev_id) = outcome.prev_partition {
            if let Some(slot) = scheduler.slot_mut(prev_id) {
                slot.pending_events &= !EV_TIMER;
            }
        }
    }
    outcome
}

fn check_timer_and_sync_pending<S: SharedStateOps + ?Sized>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    now_ns: u64,
    valid_mask: u32,
) -> Result<(u32, bool, bool), EventsError> {
    let evt_masked = shared.load_evt_masked();
    let slot = scheduler
        .slot_mut(partition_id)
        .ok_or(SchedulerError::PartitionNotFound(partition_id))?;
    slot.guest_evt_masked = evt_masked;

    let mut timer_expired = false;
    if let Some(deadline_ns) = slot.guest_timer_deadline_ns {
        if deadline_ns == 0 {
            slot.guest_timer_deadline_ns = None;
        } else if now_ns >= deadline_ns {
            slot.guest_timer_deadline_ns = None;
            slot.pending_events |= EV_TIMER;
            timer_expired = true;
        }
    }

    // Transfer any buffered scheduler bits into the single-source-of-truth shared
    // page and clear only those published bits from `slot` so a later guest clear
    // of `shared.pending_events` is never reasserted by a subsequent PollOrHalt.
    let slot_pending = slot.pending_events & valid_mask;
    if slot_pending != 0 {
        shared.raise_events(slot_pending);
        slot.pending_events &= !slot_pending;
    }
    let pending = shared.load_pending_events(Ordering::Acquire) & valid_mask;
    Ok((pending, timer_expired, evt_masked))
}

/// Implements `HvCall::PollOrHalt` with the lost-wakeup-free sequence (§7.1):
///
/// 1. Executes `cpu.cli()`.
/// 2. Syncs `evt_masked`, checks whether the guest's armed `SetTimer` deadline
///    has elapsed (latching `EV_TIMER` in both `scheduler` and `shared`), and
///    checks `pending_events & valid_mask`.
/// 3. If any valid event bit is set, returns
///    [`PollOrHaltOutcome::ReturnedImmediately`] without halting (leaving bits
///    set until the guest takes them).
/// 4. Otherwise executes `cpu.sti_hlt_cli()` (`STI; HLT; CLI` atomically),
///    re-samples `now_fn()`, re-checks timer expiry and `pending_events`, and
///    returns [`PollOrHaltOutcome::HaltedAndWoke`].
///
/// Never alters `scheduler.host_quantum_deadline_ns()`.
pub fn poll_or_halt_with_backend<S, C, N>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    now_fn: &mut N,
    cpu: &mut C,
) -> Result<PollOrHaltOutcome, EventsError>
where
    S: SharedStateOps + ?Sized,
    C: HaltCpuBackend + ?Sized,
    N: FnMut() -> u64,
{
    let valid_mask = valid_event_mask_for_partition(partition_id);
    cpu.cli();

    let now_before = now_fn();
    let (pending_before, timer_expired_before, evt_masked_before) =
        check_timer_and_sync_pending(scheduler, partition_id, shared, now_before, valid_mask)?;

    if pending_before != 0 {
        return Ok(PollOrHaltOutcome::ReturnedImmediately {
            events: pending_before,
            timer_expired: timer_expired_before,
            evt_masked: evt_masked_before,
        });
    }

    cpu.sti_hlt_cli();

    let now_after = now_fn();
    let (pending_after, timer_expired_after, evt_masked_after) =
        check_timer_and_sync_pending(scheduler, partition_id, shared, now_after, valid_mask)?;

    Ok(PollOrHaltOutcome::HaltedAndWoke {
        events: pending_after,
        timer_expired: timer_expired_after,
        evt_masked: evt_masked_after,
    })
}

/// Hypercall dispatch helper handling [`HvCallNumber::SetTimer`] (`5`) and
/// [`HvCallNumber::PollOrHalt`] (`6`) for both Partition 0 and agent partitions
/// (§3.2).
///
/// Returns `None` for any other call number so a composite dispatcher (`HV17`)
/// can continue routing remaining calls.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_timer_or_halt_call<S, B, C, N>(
    scheduler: &mut CoreScheduler,
    partition_id: u16,
    shared: &S,
    regs: &HypercallRegs,
    now_fn: &mut N,
    timer_backend: &mut B,
    cpu: &mut C,
) -> Option<HypercallResult>
where
    S: SharedStateOps + ?Sized,
    B: QuantumTimerBackend + ?Sized,
    C: HaltCpuBackend + ?Sized,
    N: FnMut() -> u64,
{
    match HvCallNumber::try_from(regs.rax) {
        Ok(HvCallNumber::SetTimer) => {
            let Ok(HvCall::SetTimer { deadline_ns }) = HvCall::from_raw_regs(regs.as_raw_args())
            else {
                return Some(HypercallResult::status(HvStatus::Einval));
            };
            let now_ns = now_fn();
            let status = match handle_set_timer_with_backend(
                scheduler,
                partition_id,
                shared,
                now_ns,
                deadline_ns,
                timer_backend,
            ) {
                Ok(_) => HvStatus::Ok,
                Err(err) => err.into(),
            };
            Some(HypercallResult::status(status))
        }
        Ok(HvCallNumber::PollOrHalt) => {
            let Ok(HvCall::PollOrHalt) = HvCall::from_raw_regs(regs.as_raw_args()) else {
                return Some(HypercallResult::status(HvStatus::Einval));
            };
            let status =
                match poll_or_halt_with_backend(scheduler, partition_id, shared, now_fn, cpu) {
                    Ok(_) => HvStatus::Ok,
                    Err(err) => err.into(),
                };
            Some(HypercallResult::status(status))
        }
        _ => None,
    }
}

/// Bare-metal x86-64 helpers for `PollOrHalt` (`CLI` / `STI; HLT; CLI`),
/// fenced `RDTSC`, and CPUID TSC-frequency discovery.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch {
    use super::{
        tsc_khz_from_cpuid, tsc_khz_from_pit, HaltCpuBackend, PitSample, DEFAULT_FALLBACK_TSC_KHZ,
    };
    use crate::smp::cpuid_count;
    use crate::{inb, outb};

    /// Hardware implementation of [`HaltCpuBackend`].
    #[derive(Clone, Copy, Debug, Default)]
    pub struct HardwareHaltCpu;

    impl HaltCpuBackend for HardwareHaltCpu {
        #[inline]
        fn cli(&mut self) {
            // Safety: `cvm-hv` executes at CPL0. Omitting `nomem` keeps this as a
            // compiler memory barrier so pending-event checks cannot hoist ahead of CLI.
            unsafe {
                core::arch::asm!("cli", options(nostack));
            }
        }

        #[inline]
        fn sti_hlt_cli(&mut self) {
            // Safety: `cvm-hv` executes at CPL0. Placing `sti` and `hlt` adjacent in
            // one asm block guarantees x86-64's one-instruction interrupt shadow covers
            // `hlt` (preventing lost wakeups); trailing `cli` restores IF=0 for the
            // SYSCALL return path. Omitting `nomem` prevents memory reordering across it.
            unsafe {
                core::arch::asm!("sti", "hlt", "cli", options(nostack));
            }
        }
    }

    /// Reads the CPU timestamp counter bracketed by `LFENCE` instructions.
    ///
    /// Matches `ostd-hv`'s `FR04` contract: omits `nomem` so neither LLVM nor
    /// x86-64 TSO can reorder `RDTSC` relative to surrounding seqlock loads.
    #[inline]
    #[must_use]
    pub fn rdtsc() -> u64 {
        let lo: u32;
        let hi: u32;
        // Safety: `RDTSC` and `LFENCE` are unprivileged x86-64 instructions.
        unsafe {
            core::arch::asm!(
                "lfence",
                "rdtsc",
                "lfence",
                out("eax") lo,
                out("edx") hi,
                options(nostack),
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }

    /// Detects the TSC frequency in kHz from CPUID leaves `0x15` / `0x16`.
    ///
    /// AMD processors don't have these leaves, and neither has QEMU's TCG. There this measures the
    /// TSC with the PIT for about 10 ms, and assumes [`DEFAULT_FALLBACK_TSC_KHZ`] if that fails too.
    #[must_use]
    pub fn detect_tsc_khz() -> u64 {
        let max_basic = cpuid_count(0, 0).eax;
        let leaf15 = if max_basic >= 0x15 {
            let r = cpuid_count(0x15, 0);
            (r.eax, r.ebx, r.ecx, r.edx)
        } else {
            (0, 0, 0, 0)
        };
        let leaf16 = if max_basic >= 0x16 {
            let r = cpuid_count(0x16, 0);
            (r.eax, r.ebx, r.ecx, r.edx)
        } else {
            (0, 0, 0, 0)
        };
        tsc_khz_from_cpuid(leaf15, leaf16)
            .or_else(measure_tsc_khz)
            .unwrap_or(DEFAULT_FALLBACK_TSC_KHZ)
    }

    /// Measures the TSC frequency in kHz with channel 2 of the PIT, which nothing else uses.
    fn measure_tsc_khz() -> Option<u64> {
        const PIT_CHANNEL_2: u16 = 0x42;
        const PIT_COMMAND: u16 = 0x43;
        /// Bit 0 lets channel 2 count, bit 1 connects it to the speaker, and bit 5 is its output.
        const PIT_GATE: u16 = 0x61;
        const PIT_OUTPUT: u8 = 1 << 5;
        /// 50 ms at 500 MHz, and 2.5 ms at 10 GHz.
        const CYCLES: u64 = 25_000_000;

        // Safety: `cvm-hv` executes at CPL0 and owns these ports. Without a PIT, reads return ones.
        let sample = || unsafe {
            let tsc_before = rdtsc();
            // Latch the counter. The device does that during the `out`.
            outb(PIT_COMMAND, 0b1000_0000);
            let tsc_after = rdtsc();
            let count = u16::from_le_bytes([inb(PIT_CHANNEL_2), inb(PIT_CHANNEL_2)]);
            PitSample {
                tsc_before,
                tsc_after,
                count,
                expired: inb(PIT_GATE) & PIT_OUTPUT != 0,
            }
        };
        // The host can take the processor away between two instructions, so use the best of a few.
        let best_sample = || (0..4).fold(sample(), |best, _| best.better(sample()));

        // The host can also take it away for longer than the counter runs (55 ms).
        (0..3).find_map(|_| {
            // Safety: as above.
            unsafe {
                outb(PIT_GATE, (inb(PIT_GATE) & !0b10) | 0b01);
                // Channel 2, low and then high byte, mode 0: count down from 0xFFFF. The output is
                // low until the counter passes zero, and then stays high.
                outb(PIT_COMMAND, 0b1011_0000);
                outb(PIT_CHANNEL_2, 0xFF);
                outb(PIT_CHANNEL_2, 0xFF);
            }
            let start = best_sample();
            while rdtsc().wrapping_sub(start.tsc_after) < CYCLES {
                core::hint::spin_loop();
            }
            tsc_khz_from_pit(start, best_sample())
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::BTreeMap;
    use std::format;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    use hv_abi::{
        BOOT_INFO_MAGIC, BOOT_INFO_VERSION, EV_SNAP_DOORBELL, EV_VIRTIO_BLK, EV_VIRTIO_NET,
        P0_EV_AGENT_DOORBELL, P0_EV_SNAP_ACK, STATIC_DMA_ARENA_SIZE,
    };

    use super::*;
    use crate::page_table::{PtQuota, QuotaTrackedMem, ENTRIES_PER_TABLE};
    use crate::partition_map::{HpaRange, AGENT_FIXED_KERNEL_MEM};
    use crate::scheduler::HOST_QUANTUM_NS;

    // -- Mock page-table memory (safe, zero-unsafe) --

    struct MockPtMem {
        next_frame: FrameId,
        tables: BTreeMap<FrameId, [u64; ENTRIES_PER_TABLE]>,
        live: BTreeMap<FrameId, u16>,
    }

    impl MockPtMem {
        fn new() -> Self {
            Self {
                next_frame: 0x10_0000,
                tables: BTreeMap::new(),
                live: BTreeMap::new(),
            }
        }
    }

    impl PageTableMemory for MockPtMem {
        fn alloc_zeroed_frame(&mut self) -> Result<FrameId, HvStatus> {
            let hpa = self.next_frame;
            self.next_frame += PAGE_SIZE;
            self.tables.insert(hpa, [0; ENTRIES_PER_TABLE]);
            self.live.insert(hpa, 0);
            Ok(hpa)
        }

        fn free_frame(&mut self, frame_hpa: FrameId) {
            assert_eq!(self.live.get(&frame_hpa).copied().unwrap_or(0), 0);
            self.tables.remove(&frame_hpa);
            self.live.remove(&frame_hpa);
        }

        fn read_entry(&self, table_hpa: FrameId, index: usize) -> u64 {
            self.tables[&table_hpa][index]
        }

        fn write_entry(&mut self, table_hpa: FrameId, index: usize, entry: u64) {
            self.tables.get_mut(&table_hpa).unwrap()[index] = entry;
        }

        fn live_count(&self, table_hpa: FrameId) -> u16 {
            self.live[&table_hpa]
        }

        fn set_live_count(&mut self, table_hpa: FrameId, count: u16) {
            self.live.insert(table_hpa, count);
        }
    }

    // -- Mock timer & CPU backends --

    struct MockTimer {
        armed: Vec<(u64, u64)>,
        eois: u64,
    }

    impl MockTimer {
        fn new() -> Self {
            Self {
                armed: Vec::new(),
                eois: 0,
            }
        }

        fn last_deadline(&self) -> Option<u64> {
            self.armed.last().map(|&(_, dl)| dl)
        }
    }

    impl QuantumTimerBackend for MockTimer {
        fn arm_deadline_ns(&mut self, now_ns: u64, deadline_ns: u64) -> Result<(), LapicError> {
            self.armed.push((now_ns, deadline_ns));
            Ok(())
        }

        fn send_eoi(&mut self) {
            self.eois += 1;
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CpuOp {
        Cli,
        StiHltCli,
    }

    struct SpyCpu<'a> {
        ops: Vec<CpuOp>,
        on_halt: Option<&'a mut dyn FnMut()>,
    }

    impl<'a> SpyCpu<'a> {
        fn new() -> Self {
            Self {
                ops: Vec::new(),
                on_halt: None,
            }
        }

        fn with_on_halt(on_halt: &'a mut dyn FnMut()) -> Self {
            Self {
                ops: Vec::new(),
                on_halt: Some(on_halt),
            }
        }
    }

    impl HaltCpuBackend for SpyCpu<'_> {
        fn cli(&mut self) {
            self.ops.push(CpuOp::Cli);
        }

        fn sti_hlt_cli(&mut self) {
            self.ops.push(CpuOp::StiHltCli);
            if let Some(cb) = self.on_halt.as_deref_mut() {
                cb();
            }
        }
    }

    fn agent_slice() -> PartitionSlice {
        PartitionSlice {
            partition_id: 1,
            kind: PartitionKind::Agent,
            hpa: HpaRange::new(0x4000_0000, 64 * 1024 * 1024),
            kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
            dma_offset: AGENT_FIXED_KERNEL_MEM,
            core_id: 2,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 64,
        }
    }

    fn p0_slice() -> PartitionSlice {
        PartitionSlice {
            partition_id: 0,
            kind: PartitionKind::Partition0,
            hpa: HpaRange::new(0x2000_0000, 64 * 1024 * 1024),
            kernel_typed_len: 0,
            dma_offset: 0,
            core_id: 0,
            vcpu_count: 1,
            p0_worker_id: 0,
            pt_quota_frames: 64,
        }
    }

    fn sample_boot_info() -> BootInfo {
        let mut bi = BootInfo::zeroed();
        bi.magic = BOOT_INFO_MAGIC;
        bi.version = BOOT_INFO_VERSION;
        bi.partition_id = 1;
        bi.ram_len = 64 * 1024 * 1024;
        bi.kernel_typed_base = 0;
        bi.kernel_typed_len = AGENT_FIXED_KERNEL_MEM;
        bi.dma_arena_base = AGENT_FIXED_KERNEL_MEM;
        bi.dma_arena_len = STATIC_DMA_ARENA_SIZE as u64;
        bi.user_untyped_base = AGENT_FIXED_KERNEL_MEM + STATIC_DMA_ARENA_SIZE as u64;
        bi.user_untyped_len = 32 * 1024 * 1024;
        bi.vcpu_shared_state_gpa = 0x2000;
        bi.ipv4_addr = [10, 0, 2, 2];
        bi.ipv4_prefix_len = 30;
        bi.ipv4_gateway = [10, 0, 2, 1];
        bi.ext_mtu = 1500;
        bi.ext_mss = 1460;
        bi.tsc_mult = 1;
        bi.tsc_shift = 0;
        bi
    }

    // -- Tests: VcpuSharedState validation & page-table mapping --

    #[test]
    fn shared_state_gpa_validation_and_mapping() {
        let rw = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::WRITE.bits()).unwrap();
        let rx = ProtFlags::from_bits(ProtFlags::READ.bits() | ProtFlags::EXEC.bits()).unwrap();
        let agent = agent_slice();
        let p0 = p0_slice();

        // Valid agent GPA inside [KERNEL_TYPED_MEM], 64-byte aligned.
        assert_eq!(
            validate_vcpu_shared_state_gpa(&agent, 0x2040),
            Ok(agent.hpa.base + 0x2040)
        );
        // Last valid 64-byte slot in [KERNEL_TYPED_MEM].
        let last_ok = agent.kernel_typed_len - 64;
        assert_eq!(
            validate_vcpu_shared_state_gpa(&agent, last_ok),
            Ok(agent.hpa.base + last_ok)
        );

        // Misaligned GPA rejected.
        assert_eq!(
            validate_vcpu_shared_state_gpa(&agent, 0x2020),
            Err(EventsError::MisalignedSharedState { gpa: 0x2020 })
        );
        // Inside DMA arena rejected.
        assert_eq!(
            validate_vcpu_shared_state_gpa(&agent, agent.dma_offset),
            Err(EventsError::SharedStateOverlapsForbiddenRegion {
                gpa: agent.dma_offset
            })
        );
        // Inside user untyped rejected.
        let untyped = agent.dma_offset + STATIC_DMA_ARENA_SIZE as u64;
        assert_eq!(
            validate_vcpu_shared_state_gpa(&agent, untyped),
            Err(EventsError::SharedStateOverlapsForbiddenRegion { gpa: untyped })
        );
        // Overflow rejected.
        assert!(matches!(
            validate_vcpu_shared_state_gpa(&agent, !63u64),
            Err(EventsError::SharedStateOutOfBounds { .. })
        ));
        // Partition 0 accepts 64-byte aligned GPA within R_0 and rejects past R_0.
        assert_eq!(
            validate_vcpu_shared_state_gpa(&p0, 0x20_0040),
            Ok(p0.hpa.base + 0x20_0040)
        );
        assert!(matches!(
            validate_vcpu_shared_state_gpa(&p0, p0.hpa.len),
            Err(EventsError::SharedStateOutOfBounds { .. })
        ));

        // Map 4 KiB page for agent and verify U/S=1, RW-, NX.
        let mut mem = MockPtMem::new();
        let mut quota = PtQuota::new(16);
        let root_hpa = mem.alloc_zeroed_frame().unwrap();
        {
            let mut tracked = QuotaTrackedMem::new(&mut mem, &mut quota);
            let hpa = map_vcpu_shared_state_page(&mut tracked, root_hpa, &agent, 0x3040).unwrap();
            assert_eq!(hpa, agent.hpa.base + 0x3040);
            // Idempotent when already mapped with exact HPA & RW-/NX.
            assert_eq!(
                map_vcpu_shared_state_page(&mut tracked, root_hpa, &agent, 0x3040).unwrap(),
                hpa
            );
        }

        // Wrong HPA rejected.
        let bad_root = mem.alloc_zeroed_frame().unwrap();
        PageTableRoot::map_4k(&mut mem, bad_root, 0x3000, agent.hpa.base + 0x9000, rw).unwrap();
        assert!(matches!(
            verify_vcpu_shared_state_mapping(&mem, bad_root, &agent, 0x3040),
            Err(EventsError::SharedStateMappingMismatch { .. })
        ));

        // Read-only or executable mapping rejected.
        let ro_root = mem.alloc_zeroed_frame().unwrap();
        PageTableRoot::map_4k(
            &mut mem,
            ro_root,
            0x3000,
            agent.hpa.base + 0x3000,
            ProtFlags::READ,
        )
        .unwrap();
        assert_eq!(
            verify_vcpu_shared_state_mapping(&mem, ro_root, &agent, 0x3040),
            Err(EventsError::SharedStateMappingBadProt { gpa: 0x3040 })
        );

        let exec_root = mem.alloc_zeroed_frame().unwrap();
        PageTableRoot::map_4k(&mut mem, exec_root, 0x3000, agent.hpa.base + 0x3000, rx).unwrap();
        assert_eq!(
            verify_vcpu_shared_state_mapping(&mem, exec_root, &agent, 0x3040),
            Err(EventsError::SharedStateMappingBadProt { gpa: 0x3040 })
        );

        // 2 MiB user RW-/NX leaf (as used for Partition 0 R_0) is accepted.
        let huge_root = mem.alloc_zeroed_frame().unwrap();
        PageTableRoot::map_static_2m(
            &mut mem,
            huge_root,
            0x20_0000,
            p0.hpa.base + 0x20_0000,
            rw,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_vcpu_shared_state_mapping(&mem, huge_root, &p0, 0x20_0040),
            Ok(p0.hpa.base + 0x20_0040)
        );
        // Supervisor-only 2 MiB leaf rejected.
        let sup_root = mem.alloc_zeroed_frame().unwrap();
        PageTableRoot::map_static_2m(
            &mut mem,
            sup_root,
            0x20_0000,
            p0.hpa.base + 0x20_0000,
            rw,
            false,
        )
        .unwrap();
        assert!(matches!(
            verify_vcpu_shared_state_mapping(&mem, sup_root, &p0, 0x20_0040),
            Err(EventsError::SharedStateMappingMismatch { .. })
        ));

        // Read-only intermediate entries (PML4E / PDPTE / non-huge PDE) rejected.
        for level in 0..3 {
            let ro_mid = mem.alloc_zeroed_frame().unwrap();
            PageTableRoot::map_4k(&mut mem, ro_mid, 0x3000, agent.hpa.base + 0x3000, rw).unwrap();
            let pdpt = PageTableEntry(mem.read_entry(ro_mid, 0)).addr();
            let pd = PageTableEntry(mem.read_entry(pdpt, 0)).addr();
            match level {
                0 => {
                    let e = mem.read_entry(ro_mid, 0) & !PTE_WRITABLE;
                    mem.write_entry(ro_mid, 0, e);
                }
                1 => {
                    let e = mem.read_entry(pdpt, 0) & !PTE_WRITABLE;
                    mem.write_entry(pdpt, 0, e);
                }
                _ => {
                    let e = mem.read_entry(pd, 0) & !PTE_WRITABLE;
                    mem.write_entry(pd, 0, e);
                }
            }
            assert!(
                matches!(
                    verify_vcpu_shared_state_mapping(&mem, ro_mid, &agent, 0x3040),
                    Err(EventsError::SharedStateMappingMismatch { .. })
                ),
                "expected read-only intermediate level {level} to be rejected"
            );
        }
    }

    // -- Tests: event mask / pending / poll_active semantics --

    #[test]
    fn shared_state_event_mask_pending_and_poll_active() {
        let shared = AtomicVcpuSharedState::new();
        assert_eq!(shared.load_pending_events(Ordering::Acquire), 0);
        assert!(!shared.load_evt_masked());
        assert!(!shared.load_poll_active());
        assert!(!shared.has_unmasked_pending(EV_ALL_VALID));

        // Raising while unmasked -> unmasked pending.
        shared.raise_events(EV_VIRTIO_BLK);
        assert!(shared.has_unmasked_pending(EV_ALL_VALID));
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);

        // Masking hides unmasked pending without clearing the latched bit.
        shared.set_evt_masked(true);
        assert!(!shared.has_unmasked_pending(EV_ALL_VALID));
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);

        // Unmasking exposes previously latched bits immediately.
        shared.set_evt_masked(false);
        assert!(shared.has_unmasked_pending(EV_ALL_VALID));

        // Atomic swap drains all bits.
        assert_eq!(
            shared.swap_pending_events(0, Ordering::AcqRel),
            EV_VIRTIO_BLK
        );
        assert_eq!(shared.load_pending_events(Ordering::Acquire), 0);

        // DmaNotify helper: raises bit and returns poll_active snapshot.
        assert!(!shared.raise_events_and_check_poll_active(P0_EV_AGENT_DOORBELL));
        shared.store_poll_active(true);
        assert!(shared.raise_events_and_check_poll_active(P0_EV_SNAP_ACK));
        assert_eq!(
            shared.load_pending_events(Ordering::Acquire),
            P0_EV_AGENT_DOORBELL | P0_EV_SNAP_ACK
        );

        // inject_guest_event rejects unknown bits.
        let mut sched = CoreScheduler::new(0);
        sched.register(1).unwrap();
        let err = inject_guest_event(&mut sched, 1, &shared, 1 << 7).unwrap_err();
        assert_eq!(
            err,
            EventsError::InvalidEventMask {
                mask: 1 << 7,
                valid: EV_ALL_VALID
            }
        );
        assert_eq!(
            inject_guest_event(&mut sched, 1, &shared, EV_VIRTIO_NET).unwrap(),
            P0_EV_AGENT_DOORBELL | P0_EV_SNAP_ACK | EV_VIRTIO_NET
        );

        // RawVcpuSharedState matches AtomicVcpuSharedState bit-for-bit.
        let raw_ptr = (&shared as *const AtomicVcpuSharedState)
            .cast_mut()
            .cast::<VcpuSharedState>();
        // Safety: test exclusively holds `shared` on stack; both use matching same-width atomics.
        let raw = unsafe { RawVcpuSharedState::from_ptr(raw_ptr).unwrap() };
        assert!(raw.load_poll_active());
        raw.raise_events(EV_SNAP_DOORBELL);
        assert_eq!(
            shared.load_pending_events(Ordering::Acquire) & EV_SNAP_DOORBELL,
            EV_SNAP_DOORBELL
        );
        raw.store_poll_active(false);
        assert!(!shared.load_poll_active());
        shared.reset_zeroed();
        assert_eq!(shared.snapshot_plain().pending_events, 0);
        assert_eq!(shared.load_seq(Ordering::Acquire) & 1, 0);
    }

    // -- Tests: SetTimer arming/canceling/re-arming & host quantum isolation --

    #[test]
    fn set_timer_arm_rearm_cancel_and_host_quantum_isolation() {
        let mut sched = CoreScheduler::new(2);
        let shared1 = AtomicVcpuSharedState::new();
        let shared2 = AtomicVcpuSharedState::new();
        let mut timer = MockTimer::new();

        sched.register(1).unwrap();
        sched.register(2).unwrap();
        let t0 = 10_000_000u64;
        let initial_dl = sched.start(t0).unwrap();
        let host_dl = t0 + HOST_QUANTUM_NS;
        assert_eq!(initial_dl, host_dl);

        // Far-future SetTimer (+100 ms) must NOT postpone the 2 ms host quantum.
        let out = handle_set_timer_with_backend(
            &mut sched,
            1,
            &shared1,
            t0 + 100_000,
            t0 + 100_000_000,
            &mut timer,
        )
        .unwrap();
        assert!(!out.expired_immediately);
        assert_eq!(out.armed_deadline_ns, Some(t0 + 100_000_000));
        assert_eq!(out.host_quantum_deadline_ns, host_dl);
        assert_eq!(out.effective_lapic_deadline_ns, Some(host_dl));
        assert_eq!(timer.last_deadline(), Some(host_dl));
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl);

        // u64::MAX must NOT postpone or overflow host quantum.
        let out = handle_set_timer_with_backend(
            &mut sched,
            1,
            &shared1,
            t0 + 200_000,
            u64::MAX,
            &mut timer,
        )
        .unwrap();
        assert_eq!(out.effective_lapic_deadline_ns, Some(host_dl));
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl);

        // Re-arming to an earlier deadline (500 us) arms the LAPIC early without
        // modifying the 2 ms host quantum.
        let early = t0 + 500_000;
        let out =
            handle_set_timer_with_backend(&mut sched, 1, &shared1, t0 + 250_000, early, &mut timer)
                .unwrap();
        assert_eq!(out.armed_deadline_ns, Some(early));
        assert_eq!(out.effective_lapic_deadline_ns, Some(early));
        assert_eq!(timer.last_deadline(), Some(early));
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl);

        // Cancel (`deadline_ns = 0`) restores the capped 2 ms host quantum deadline
        // and raises NO guest event.
        let out =
            handle_set_timer_with_backend(&mut sched, 1, &shared1, t0 + 300_000, 0, &mut timer)
                .unwrap();
        assert_eq!(out.armed_deadline_ns, None);
        assert!(!out.expired_immediately);
        assert_eq!(out.effective_lapic_deadline_ns, Some(host_dl));
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);

        // Host quantum expiry with `evt_masked = true` and NO elapsed guest timer:
        // preempts partition 1 -> 2 and delivers ZERO guest events.
        shared1.set_evt_masked(true);
        let tick = deliver_timer_tick_events(&mut sched, &shared1, host_dl);
        assert!(tick.host_preempt);
        assert!(tick.switch_required);
        assert_eq!(tick.prev_partition, Some(1));
        assert_eq!(tick.next_partition, Some(2));
        assert!(!tick.guest_timer_expired);
        assert!(!tick.deliver_guest_ev_timer);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);
        assert_eq!(shared2.load_pending_events(Ordering::Acquire), 0);

        // Past/immediate nonzero deadline latches EV_TIMER immediately without
        // postponing the new host quantum.
        let host_dl2 = host_dl + HOST_QUANTUM_NS;
        let out = handle_set_timer_with_backend(
            &mut sched,
            2,
            &shared2,
            host_dl + 10_000,
            host_dl + 5_000,
            &mut timer,
        )
        .unwrap();
        assert!(out.expired_immediately);
        assert_eq!(out.armed_deadline_ns, None);
        assert_eq!(out.effective_lapic_deadline_ns, Some(host_dl2));
        assert_eq!(shared2.load_pending_events(Ordering::Acquire), EV_TIMER);
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl2);
    }

    #[test]
    fn guest_timer_expiry_delivers_ev_timer_when_unmasked_and_latches_when_masked() {
        let mut sched = CoreScheduler::new(2);
        let shared = AtomicVcpuSharedState::new();
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        let t0 = 1_000_000u64;
        sched.start(t0).unwrap();

        // Unmasked early guest timer -> EV_TIMER delivered, no premature preemption.
        handle_set_timer(&mut sched, 1, &shared, t0, t0 + 400_000).unwrap();
        let tick = deliver_timer_tick_events(&mut sched, &shared, t0 + 400_000);
        assert!(!tick.host_preempt);
        assert!(tick.guest_timer_expired);
        assert!(tick.deliver_guest_ev_timer);
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_TIMER);
        assert_eq!(shared.swap_pending_events(0, Ordering::AcqRel), EV_TIMER);

        // Masked guest timer expiring simultaneously with host quantum:
        // host preemption fires, EV_TIMER latches pending, deliver_guest_ev_timer=false.
        shared.set_evt_masked(true);
        let host_dl = t0 + HOST_QUANTUM_NS;
        handle_set_timer(&mut sched, 1, &shared, t0 + 500_000, host_dl).unwrap();
        let tick = deliver_timer_tick_events(&mut sched, &shared, host_dl);
        assert!(tick.host_preempt);
        assert!(tick.switch_required);
        assert!(tick.guest_timer_expired);
        assert!(!tick.deliver_guest_ev_timer);
        assert!(tick.guest_ev_timer_pending);
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_TIMER);
    }

    // -- Tests: PollOrHalt (CLI / check / STI; HLT; CLI) --

    #[test]
    fn poll_or_halt_returns_immediately_when_pending_or_timer_expired() {
        let mut sched = CoreScheduler::new(0);
        let shared = AtomicVcpuSharedState::new();
        sched.register(1).unwrap();
        let mut now = 5_000_000u64;
        sched.start(now).unwrap();

        // Already-pending event -> CLI, no STI; HLT, bits remain set.
        shared.raise_events(EV_VIRTIO_BLK);
        let mut cpu = SpyCpu::new();
        let out = poll_or_halt_with_backend(&mut sched, 1, &shared, &mut || now, &mut cpu).unwrap();
        assert!(!out.halted());
        assert_eq!(out.events(), EV_VIRTIO_BLK);
        assert!(!out.timer_expired());
        assert_eq!(cpu.ops, vec![CpuOp::Cli]);
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_VIRTIO_BLK);

        // Clear event, arm guest timer, advance past deadline -> expires & returns immediately.
        shared.swap_pending_events(0, Ordering::AcqRel);
        handle_set_timer(&mut sched, 1, &shared, now, now + 100_000).unwrap();
        now += 100_000;
        let mut cpu2 = SpyCpu::new();
        let out2 =
            poll_or_halt_with_backend(&mut sched, 1, &shared, &mut || now, &mut cpu2).unwrap();
        assert!(!out2.halted());
        assert!(out2.timer_expired());
        assert_eq!(out2.events(), EV_TIMER);
        assert_eq!(cpu2.ops, vec![CpuOp::Cli]);
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_TIMER);
    }

    #[test]
    fn poll_or_halt_executes_sti_hlt_cli_and_observes_wakeup_event() {
        let mut sched = CoreScheduler::new(0);
        let shared = AtomicVcpuSharedState::new();
        sched.register(1).unwrap();
        let t0 = 5_000_000u64;
        sched.start(t0).unwrap();
        let host_dl = sched.host_quantum_deadline_ns();

        // Simulate an IPI arriving during the STI; HLT shadow/halt window.
        let now = core::cell::Cell::new(t0);
        let mut on_halt = || {
            shared.raise_events(EV_VIRTIO_NET);
            now.set(now.get() + 50_000);
        };
        let mut cpu = SpyCpu::with_on_halt(&mut on_halt);
        let out =
            poll_or_halt_with_backend(&mut sched, 1, &shared, &mut || now.get(), &mut cpu).unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), EV_VIRTIO_NET);
        assert!(!out.timer_expired());
        assert_eq!(cpu.ops, vec![CpuOp::Cli, CpuOp::StiHltCli]);
        assert_eq!(sched.host_quantum_deadline_ns(), host_dl);
        // Bits stay set until guest takes them.
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_VIRTIO_NET);

        // Simulate timer waking HLT.
        shared.swap_pending_events(0, Ordering::AcqRel);
        handle_set_timer(&mut sched, 1, &shared, now.get(), now.get() + 200_000).unwrap();
        let mut on_halt_timer = || {
            now.set(now.get() + 200_000);
        };
        let mut cpu_timer = SpyCpu::with_on_halt(&mut on_halt_timer);
        let out_timer =
            poll_or_halt_with_backend(&mut sched, 1, &shared, &mut || now.get(), &mut cpu_timer)
                .unwrap();
        assert!(out_timer.halted());
        assert!(out_timer.timer_expired());
        assert_eq!(out_timer.events(), EV_TIMER);
        assert_eq!(cpu_timer.ops, vec![CpuOp::Cli, CpuOp::StiHltCli]);
    }

    #[test]
    fn cleared_shared_events_are_never_reasserted_by_poll_or_halt() {
        let mut sched = CoreScheduler::new(0);
        let shared1 = AtomicVcpuSharedState::new();
        sched.register(1).unwrap();
        sched.register(2).unwrap();
        let t0 = 10_000_000u64;
        sched.start(t0).unwrap();

        // 1. Immediate past SetTimer -> guest clears shared -> PollOrHalt sleeps.
        handle_set_timer(&mut sched, 1, &shared1, t0, t0 - 1).unwrap();
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(shared1.swap_pending_events(0, Ordering::AcqRel), EV_TIMER);
        let mut cpu = SpyCpu::new();
        let out = poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || t0, &mut cpu).unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), 0);
        assert_eq!(cpu.ops, vec![CpuOp::Cli, CpuOp::StiHltCli]);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);

        // 2. inject_guest_event -> guest clears shared -> PollOrHalt sleeps.
        inject_guest_event(&mut sched, 1, &shared1, EV_VIRTIO_BLK).unwrap();
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(
            shared1.swap_pending_events(0, Ordering::AcqRel),
            EV_VIRTIO_BLK
        );
        let mut cpu = SpyCpu::new();
        let out = poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || t0, &mut cpu).unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), 0);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);

        // 3. Direct scheduler-buffered bit -> first PollOrHalt transfers to shared & clears slot
        //    -> guest clears shared -> second PollOrHalt sleeps without reasserting.
        sched.slot_mut(1).unwrap().pending_events |= EV_VIRTIO_NET;
        let mut cpu = SpyCpu::new();
        let out = poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || t0, &mut cpu).unwrap();
        assert!(!out.halted());
        assert_eq!(out.events(), EV_VIRTIO_NET);
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(
            shared1.swap_pending_events(0, Ordering::AcqRel),
            EV_VIRTIO_NET
        );
        let mut cpu = SpyCpu::new();
        let out = poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || t0, &mut cpu).unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), 0);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);

        // 4. Simultaneous guest timer expiry + host quantum preemption (1 -> 2):
        //    EV_TIMER clears from prev_partition (1)'s slot once raised in shared1.
        let host_dl = t0 + HOST_QUANTUM_NS;
        handle_set_timer(&mut sched, 1, &shared1, t0, host_dl).unwrap();
        let tick = deliver_timer_tick_events(&mut sched, &shared1, host_dl);
        assert!(tick.host_preempt);
        assert!(tick.guest_timer_expired);
        assert_eq!(tick.prev_partition, Some(1));
        assert_eq!(tick.next_partition, Some(2));
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(shared1.swap_pending_events(0, Ordering::AcqRel), EV_TIMER);
        let mut cpu = SpyCpu::new();
        let out =
            poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || host_dl, &mut cpu).unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), 0);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);

        // 5. Armed guest timer expiring inside PollOrHalt -> guest clears shared -> sleeps cleanly.
        handle_set_timer(&mut sched, 1, &shared1, host_dl, host_dl + 100_000).unwrap();
        let mut cpu = SpyCpu::new();
        let out =
            poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || host_dl + 100_000, &mut cpu)
                .unwrap();
        assert!(!out.halted());
        assert!(out.timer_expired());
        assert_eq!(out.events(), EV_TIMER);
        assert_eq!(sched.pending_events(1), Some(0));
        assert_eq!(shared1.swap_pending_events(0, Ordering::AcqRel), EV_TIMER);
        let mut cpu = SpyCpu::new();
        let out =
            poll_or_halt_with_backend(&mut sched, 1, &shared1, &mut || host_dl + 100_000, &mut cpu)
                .unwrap();
        assert!(out.halted());
        assert_eq!(out.events(), 0);
        assert_eq!(shared1.load_pending_events(Ordering::Acquire), 0);
    }

    #[test]
    fn hypercall_dispatcher_routes_set_timer_and_poll_or_halt() {
        let mut sched = CoreScheduler::new(0);
        let shared = AtomicVcpuSharedState::new();
        let mut timer = MockTimer::new();
        let mut cpu = SpyCpu::new();
        let mut now = 2_000_000u64;
        sched.register(0).unwrap(); // Partition 0 is permitted SetTimer & PollOrHalt.
        sched.start(now).unwrap();

        // Valid SetTimer from Partition 0.
        let set_regs = HypercallRegs {
            rax: HvCallNumber::SetTimer.as_u64(),
            rdi: now + 300_000,
            ..HypercallRegs::default()
        };
        let res = dispatch_timer_or_halt_call(
            &mut sched,
            0,
            &shared,
            &set_regs,
            &mut || now,
            &mut timer,
            &mut cpu,
        );
        assert_eq!(res, Some(HypercallResult::status(HvStatus::Ok)));
        assert_eq!(timer.last_deadline(), Some(now + 300_000));

        // Nonzero unused register rejected with Einval.
        let bad_set = HypercallRegs {
            rax: HvCallNumber::SetTimer.as_u64(),
            rdi: now + 300_000,
            rsi: 1,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_timer_or_halt_call(
                &mut sched,
                0,
                &shared,
                &bad_set,
                &mut || now,
                &mut timer,
                &mut cpu
            ),
            Some(HypercallResult::status(HvStatus::Einval))
        );

        // Nonzero arg on PollOrHalt rejected with Einval.
        let bad_poll = HypercallRegs {
            rax: HvCallNumber::PollOrHalt.as_u64(),
            rdi: 1,
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_timer_or_halt_call(
                &mut sched,
                0,
                &shared,
                &bad_poll,
                &mut || now,
                &mut timer,
                &mut cpu
            ),
            Some(HypercallResult::status(HvStatus::Einval))
        );

        // Valid PollOrHalt returns Ok and advances timer when elapsed.
        now += 300_000;
        let poll_regs = HypercallRegs {
            rax: HvCallNumber::PollOrHalt.as_u64(),
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_timer_or_halt_call(
                &mut sched,
                0,
                &shared,
                &poll_regs,
                &mut || now,
                &mut timer,
                &mut cpu
            ),
            Some(HypercallResult::status(HvStatus::Ok))
        );
        assert_eq!(shared.load_pending_events(Ordering::Acquire), EV_TIMER);

        // Unrelated call returns None for downstream dispatch.
        let other = HypercallRegs {
            rax: HvCallNumber::MmuMap.as_u64(),
            ..HypercallRegs::default()
        };
        assert_eq!(
            dispatch_timer_or_halt_call(
                &mut sched,
                0,
                &shared,
                &other,
                &mut || now,
                &mut timer,
                &mut cpu
            ),
            None
        );
    }

    // -- Tests: Paravirtual clock math & seqlock protocol --

    #[test]
    fn pv_clock_tsc_scale_boot_info_and_conversions() {
        assert_eq!(
            TscScale::from_tsc_khz(0),
            Err(EventsError::InvalidTscFrequency { tsc_khz: 0 })
        );

        // 1 GHz: exactly 1 ns / cycle.
        let s1 = TscScale::from_tsc_khz(1_000_000).unwrap();
        assert_eq!(s1.cycles_to_ns(1_000_000_000), Some(1_000_000_000));
        assert_eq!(s1.cycles_to_ns(2_000_000), Some(2_000_000));

        // 2 GHz: exactly 0.5 ns / cycle.
        let s2 = TscScale::from_tsc_khz(2_000_000).unwrap();
        assert_eq!(s2.cycles_to_ns(4_000_000), Some(2_000_000));

        // 3 GHz: exact to the nanosecond across 1 s and 2 ms quantum.
        let s3 = TscScale::from_tsc_khz(3_000_000).unwrap();
        assert_eq!(s3.cycles_to_ns(3_000_000_000), Some(1_000_000_000));
        assert_eq!(s3.cycles_to_ns(6_000_000), Some(2_000_000));

        // BootInfo round-trip.
        let mut bi = sample_boot_info();
        let params = PvClockParams::new(s3, 1_000_000, 50_000, -100_000).unwrap();
        params.apply_to_boot_info(&mut bi);
        assert_eq!(bi.validate(), Ok(()));
        assert_eq!(TscScale::from_boot_info(&bi), Ok(s3));

        // Monotonic conversion & wall-clock saturation.
        assert_eq!(params.monotonic_ns_from_tsc(900_000), Some(50_000)); // skew clamps to epoch
        assert_eq!(
            params.monotonic_ns_from_tsc(1_000_000 + 3_000_000),
            Some(50_000 + 1_000_000)
        );
        assert_eq!(params.wall_clock_ns_from_tsc(1_000_000), Some(0)); // 50_000 - 100_000 saturates to 0
        assert_eq!(
            params.wall_clock_ns_from_tsc(1_000_000 + 3_000_000),
            Some(950_000)
        );

        let pos_sat = PvClockParams::new(s1, 0, u64::MAX - 10, 100).unwrap();
        assert_eq!(pos_sat.wall_clock_ns_from_tsc(0), Some(u64::MAX));

        // Continuous reepoch.
        let re = params.reepoch(4_000_000, Some(200)).unwrap();
        assert_eq!(re.tsc_epoch_raw, 4_000_000);
        assert_eq!(re.monotonic_epoch_ns, 1_050_000);
        assert_eq!(re.wall_offset_ns, 200);
        assert_eq!(re.wall_clock_ns_from_tsc(4_000_000), Some(1_050_200));

        // Invalid scale rejected.
        assert_eq!(
            PvClockParams::new(
                TscScale {
                    mult: 0,
                    shift: 10,
                    tsc_khz: 1_000_000
                },
                0,
                0,
                0
            ),
            Err(EventsError::InvalidTscScale { mult: 0, shift: 10 })
        );
        assert_eq!(
            PvClockParams::new(
                TscScale {
                    mult: 1,
                    shift: 64,
                    tsc_khz: 1_000_000
                },
                0,
                0,
                0
            ),
            Err(EventsError::InvalidTscScale { mult: 1, shift: 64 })
        );

        // CPUID leaf 0x15 / 0x16 decoding.
        assert_eq!(
            tsc_khz_from_cpuid((2, 200, 24_000_000, 0), (0, 0, 0, 0)),
            Some(2_400_000)
        );
        assert_eq!(
            tsc_khz_from_cpuid((0, 0, 0, 0), (3_200, 0, 0, 0)),
            Some(3_200_000)
        );
        assert_eq!(tsc_khz_from_cpuid((0, 0, 0, 0), (0, 0, 0, 0)), None);
    }

    #[test]
    fn tsc_frequency_from_two_pit_readings() {
        let sample = |tsc_before, took, count| PitSample {
            tsc_before,
            tsc_after: tsc_before + took,
            count,
            expired: false,
        };
        // 10 ms at 2.445 GHz are 11932 ticks of the PIT.
        let start = sample(1_000_000, 20_000, 0xFF00);
        let end = sample(1_000_000 + 24_450_000, 20_000, 0xFF00 - 11_932);
        let khz = tsc_khz_from_pit(start, end).unwrap();
        assert!(khz.abs_diff(2_445_000) < 500, "{khz}");

        // The host stopped this processor for 80 ms, which is longer than the counter runs. The
        // readings look like 25 ms, and a TSC of 6.4 GHz instead of 2.
        let start_2ghz = sample(1_000_000, 100, 65_000);
        let late = sample(161_000_000, 100, 35_081);
        assert_eq!(tsc_khz_from_pit(start_2ghz, late), Some(6_380_865));
        let late = PitSample {
            expired: true,
            ..late
        };
        assert_eq!(tsc_khz_from_pit(start_2ghz, late), None);
        // The same if the count is higher than at the start.
        let higher = sample(end.tsc_before, 20_000, 0xFF01);
        assert_eq!(tsc_khz_from_pit(start, higher), None);

        // A reading that took long says little, so the other one counts.
        let slow = sample(start.tsc_before, 900_000, 0xFF00);
        assert_eq!(slow.better(start), start);
        assert_eq!(start.better(slow), start);
        assert_eq!(tsc_khz_from_pit(slow, end), None);

        // Without a PIT, the count never changes.
        let none = [start, end].map(|s| PitSample { count: 0xFFFF, ..s });
        assert_eq!(tsc_khz_from_pit(none[0], none[1]), None);
        // Implausible: 24 GHz, and a TSC that goes back.
        let fast = sample(end.tsc_before, 20_000, 0xFF00 - 1_193);
        assert_eq!(tsc_khz_from_pit(start, fast), None);
        assert_eq!(tsc_khz_from_pit(end, start), None);
    }

    #[test]
    fn pv_clock_seqlock_no_tearing_across_threads() {
        let shared = Arc::new(AtomicVcpuSharedState::new());
        let done = Arc::new(AtomicBool::new(false));
        let p_a = PvClockParams::new(
            TscScale {
                mult: 1_000_000,
                shift: 20,
                tsc_khz: 1_048_576,
            },
            10_000,
            20_000,
            -500,
        )
        .unwrap();
        let p_b = PvClockParams::new(
            TscScale {
                mult: 2_000_000,
                shift: 21,
                tsc_khz: 2_097_152,
            },
            90_000,
            80_000,
            777,
        )
        .unwrap();
        p_a.publish_to(&*shared).unwrap();
        assert_eq!(shared.load_seq(Ordering::Acquire), 2);

        let writer_shared = Arc::clone(&shared);
        let writer_done = Arc::clone(&done);
        let writer = thread::spawn(move || {
            for i in 0..10_000u32 {
                let p = if i % 2 == 0 { &p_a } else { &p_b };
                p.publish_to(&*writer_shared).unwrap();
            }
            writer_done.store(true, Ordering::Release);
        });

        let mut reads = 0u32;
        while !done.load(Ordering::Acquire) || reads < 10 {
            let snap = shared.read_time_params();
            let is_a = snap.scale.mult == p_a.scale.mult
                && snap.scale.shift == p_a.scale.shift
                && snap.tsc_epoch_raw == p_a.tsc_epoch_raw
                && snap.monotonic_epoch_ns == p_a.monotonic_epoch_ns
                && snap.wall_offset_ns == p_a.wall_offset_ns;
            let is_b = snap.scale.mult == p_b.scale.mult
                && snap.scale.shift == p_b.scale.shift
                && snap.tsc_epoch_raw == p_b.tsc_epoch_raw
                && snap.monotonic_epoch_ns == p_b.monotonic_epoch_ns
                && snap.wall_offset_ns == p_b.wall_offset_ns;
            assert!(is_a || is_b, "torn seqlock snapshot: {snap:?}");
            reads += 1;
        }
        writer.join().unwrap();
        assert_eq!(shared.load_seq(Ordering::Acquire) & 1, 0);
    }

    #[test]
    fn events_error_display_and_status_mapping() {
        let e = EventsError::InvalidTscFrequency { tsc_khz: 0 };
        assert!(format!("{e}").contains("0 kHz"));
        assert_eq!(HvStatus::from(e), HvStatus::Einval);
        assert_eq!(
            HvStatus::from(EventsError::Scheduler(SchedulerError::CapacityExceeded {
                capacity: 1
            })),
            HvStatus::Enomem
        );
        assert_eq!(
            HvStatus::from(EventsError::Hv(HvStatus::Eperm)),
            HvStatus::Eperm
        );
    }
}
