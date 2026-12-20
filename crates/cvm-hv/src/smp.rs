//! SMP bring-up, `nosmt` CPUID topology enforcement, and cache-line-aligned
//! share-nothing per-core state (`HV05-smp-bringup`, design §3.1, §4.2, §7.3, §8).
//!
//! Host builds compile purely safe, `#![no_std]`, zero-heap logic so topology
//! checks, per-core layout guarantees, the atomic CAS `CoreState` lifecycle,
//! and the INIT-SIPI-SIPI protocol are unit tested without bare-metal hardware.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::lapic::{send_init_sipi_sipi_with, startup_page_from_phys, IcrAccess, LapicError};
pub use crate::partition_map::MAX_CORES;

/// Fixed preemption quantum per core (`2 ms` in nanoseconds, design §4.2).
pub const HOST_QUANTUM_NS: u64 = 2_000_000;

/// Reference physical core count from design §7.3 (`MAX_CORES` in `partition_map` is `64`).
pub const REF_CORES: usize = 16;

/// `CPUID` leaf `0x1` `EDX[28]`: Hyper-Threading / multi-threading capable bit.
pub const CPUID_LEAF1_EDX_HTT: u32 = 1 << 28;

/// `CPUID` leaf `0x8000_0001` `ECX[22]`: AMD Topology Extensions (`TOPOEXT`).
pub const CPUID_EXT1_ECX_TOPOEXT: u32 = 1 << 22;

/// Intel extended topology leaf `0xB` / `0x1F` level type for invalid/end sentinel.
pub const CPUID_TOPO_LEVEL_INVALID: u32 = 0;

/// Intel extended topology leaf `0xB` / `0x1F` level type for SMT.
pub const CPUID_TOPO_LEVEL_SMT: u32 = 1;

/// Intel extended topology leaf `0xB` / `0x1F` level type for Core (package logical count).
pub const CPUID_TOPO_LEVEL_CORE: u32 = 2;

/// Maximum subleaves scanned in Intel topology leaves `0xB` / `0x1F`.
pub const MAX_TOPOLOGY_SUBLEAVES: u32 = 16;

/// Raw four-register result of one `CPUID(leaf, subleaf)` instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidResult {
    /// `EAX` register output.
    pub eax: u32,
    /// `EBX` register output.
    pub ebx: u32,
    /// `ECX` register output.
    pub ecx: u32,
    /// `EDX` register output.
    pub edx: u32,
}

/// CPU vendor identified from `CPUID` leaf `0x0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuVendor {
    /// `"GenuineIntel"`.
    Intel,
    /// `"AuthenticAMD"`.
    Amd,
    /// Any unrecognized vendor string.
    Other,
}

impl CpuVendor {
    /// Decodes `CpuVendor` from `CPUID(0, 0)` `(ebx, ecx, edx)`.
    #[must_use]
    pub const fn from_cpuid0(ebx: u32, ecx: u32, edx: u32) -> Self {
        if ebx == 0x756E_6547 && edx == 0x4965_6E69 && ecx == 0x6C65_746E {
            Self::Intel
        } else if ebx == 0x6874_7541 && edx == 0x6974_6E65 && ecx == 0x444D_4163 {
            Self::Amd
        } else {
            Self::Other
        }
    }
}

/// Verified `nosmt` topology summary extracted from `CPUID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NosmtTopology {
    /// Logical threads per physical core (`1` when `nosmt` passes).
    pub threads_per_core: u32,
    /// Bit shift from `APIC ID` to physical core ID (`0` when `nosmt` passes).
    pub smt_shift: u8,
    /// Total logical processors reported at package/core scope (`>= 1`).
    pub logical_cpus: u32,
}

/// Lifecycle state of a single physical CPU core stored atomically in [`PerCoreState`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreState {
    /// Core has not been started.
    Offline = 0,
    /// BSP has configured the slot and is issuing INIT-SIPI-SIPI.
    Starting = 1,
    /// Core completed bring-up and published its distinct hardware APIC ID.
    Online = 2,
    /// Core bring-up failed (e.g., `nosmt`, ICR timeout, or AP check failure).
    Failed = 3,
}

impl CoreState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Offline,
            1 => Self::Starting,
            2 => Self::Online,
            _ => Self::Failed,
        }
    }
}

/// Error returned by SMP topology checks, trampoline validation, and AP startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpError {
    /// Hardware reports more than one logical thread per physical core (`nosmt` violation).
    SmtEnabled {
        /// Number of logical processors (threads) reported per physical core.
        threads_per_core: u32,
    },
    /// CPUID topology leaves are malformed, incomplete, or ambiguous with `HTT == 1`.
    AmbiguousTopology,
    /// An APIC ID has nonzero SMT thread bits under `smt_shift`.
    SmtSiblingApicId {
        /// Offending Local APIC ID.
        apic_id: u32,
        /// SMT bit shift width from CPUID.
        smt_shift: u8,
    },
    /// Two APIC IDs map to the same physical core ID (`apic_id >> smt_shift`).
    DuplicateCoreId {
        /// Colliding physical core ID.
        core_id: u32,
    },
    /// Requested logical core ID is invalid (`>= MAX_CORES`, or `0` for AP startup).
    InvalidCoreId(u16),
    /// Attempted to start core `0` (BSP) as an AP.
    InvalidTargetCore(u16),
    /// Attempted to send INIT-SIPI-SIPI to the BSP's own APIC ID.
    SelfSipi(u8),
    /// Application Processor failed to signal `Online` within the bounded timeout.
    StartupTimeout {
        /// Logical core ID that failed to come online.
        core_id: u16,
        /// Target Local APIC ID.
        apic_id: u32,
    },
    /// Application Processor explicitly transitioned to [`CoreState::Failed`].
    CoreFailed {
        /// Logical core ID that failed bring-up.
        core_id: u16,
        /// Target Local APIC ID.
        apic_id: u32,
    },
    /// Attempted to start a core whose `state` was not [`CoreState::Offline`].
    InvalidStateTransition {
        /// Logical core ID.
        core_id: u16,
        /// Expected state before transition.
        expected: CoreState,
        /// Actual observed state.
        actual: CoreState,
    },
    /// Target APIC ID does not match the configured [`PerCoreState::apic_id`].
    ApicIdMismatch {
        /// Logical core ID.
        core_id: u16,
        /// Expected APIC ID stored in [`PerCoreState`].
        expected: u32,
        /// Actual destination or hardware-reported APIC ID.
        actual: u32,
    },
    /// Underlying Local APIC validation error.
    Lapic(LapicError),
    /// ACPI MADT table is truncated, has a bad signature/checksum, or malformed entry.
    InvalidMadt,
}

impl From<LapicError> for SmpError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

/// Sentinel stored in [`PerCoreState::reported_apic_id`] before a core reports in.
pub const UNREPORTED_APIC_ID: u32 = u32::MAX;

/// Cache-line-aligned, share-nothing per-core state (zero cross-core locks).
///
/// Each element of `[PerCoreState; MAX_CORES]` occupies exactly one 64-byte
/// cache line so concurrent updates on distinct cores never falsely share lines.
///
/// Concurrency protocol: the BSP writes non-atomic fields (`apic_id`, `hv_cr3`,
/// `entry_area_pdpt_hpa`, `quantum_ns`) strictly before transitioning `state`
/// from [`CoreState::Offline`] to [`CoreState::Starting`] and issuing
/// INIT-SIPI-SIPI. Thereafter both BSP and AP hold only `&PerCoreState` and
/// communicate strictly via `reported_apic_id` and atomic CAS transitions on
/// `state` (`Offline -> Starting -> Online | Failed`).
#[repr(C, align(64))]
pub struct PerCoreState {
    /// Logical core identifier (`0..MAX_CORES`).
    pub core_id: u16,
    /// Atomic [`CoreState`] lifecycle flag (`Offline -> Starting -> Online | Failed`).
    pub state: AtomicU8,
    /// Expected hardware Local APIC ID configured by BSP before startup.
    pub apic_id: u32,
    /// Hardware Local APIC ID published by the core itself via `Release` store.
    pub reported_apic_id: AtomicU32,
    /// Physical address of this core's private hypervisor `CR3` root (`hv_cr3[c]`).
    pub hv_cr3: u64,
    /// Physical address of this core's supervisor entry-area `PDPT` frame.
    pub entry_area_pdpt_hpa: u64,
    /// Monotonic counter of LAPIC timer ticks observed on this core.
    pub timer_ticks: AtomicU64,
    /// Fixed preemption quantum length in nanoseconds (default [`HOST_QUANTUM_NS`]).
    pub quantum_ns: u64,
}

const _: () = {
    assert!(core::mem::align_of::<PerCoreState>() == 64);
    assert!(core::mem::size_of::<PerCoreState>() == 64);
    assert!(core::mem::size_of::<PerCoreState>().is_multiple_of(64));
};

impl PerCoreState {
    /// Constructs an offline [`PerCoreState`] for `core_id` with default [`HOST_QUANTUM_NS`].
    #[must_use]
    pub const fn new(core_id: u16) -> Self {
        Self {
            core_id,
            state: AtomicU8::new(CoreState::Offline as u8),
            apic_id: 0,
            reported_apic_id: AtomicU32::new(UNREPORTED_APIC_ID),
            hv_cr3: 0,
            entry_area_pdpt_hpa: 0,
            timer_ticks: AtomicU64::new(0),
            quantum_ns: HOST_QUANTUM_NS,
        }
    }

    /// Populates hardware identifiers and paging roots while the core is offline.
    pub fn configure(&mut self, apic_id: u32, hv_cr3: u64, entry_area_pdpt_hpa: u64) {
        self.apic_id = apic_id;
        self.hv_cr3 = hv_cr3;
        self.entry_area_pdpt_hpa = entry_area_pdpt_hpa;
    }

    /// Reads the current lifecycle [`CoreState`] (`Acquire` ordering).
    #[must_use]
    pub fn state(&self) -> CoreState {
        CoreState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Atomically transitions `state` from `expected` to `new` (`AcqRel`/`Acquire`).
    pub fn try_transition_state(
        &self,
        expected: CoreState,
        new: CoreState,
    ) -> Result<(), CoreState> {
        self.state
            .compare_exchange(
                expected as u8,
                new as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(CoreState::from_u8)
    }

    /// Publishes this core's hardware-observed APIC ID (`Release` ordering).
    pub fn set_reported_apic_id(&self, apic_id: u32) {
        self.reported_apic_id.store(apic_id, Ordering::Release);
    }

    /// Reads this core's hardware-observed APIC ID (`Acquire` ordering).
    #[must_use]
    pub fn reported_apic_id(&self) -> u32 {
        self.reported_apic_id.load(Ordering::Acquire)
    }

    /// Transitions `Offline -> Starting` via atomic CAS before AP startup.
    pub fn mark_starting(&self) -> Result<(), SmpError> {
        self.try_transition_state(CoreState::Offline, CoreState::Starting)
            .map_err(|actual| SmpError::InvalidStateTransition {
                core_id: self.core_id,
                expected: CoreState::Offline,
                actual,
            })
    }

    /// Transitions `Starting -> Online` via atomic CAS.
    pub fn mark_online(&self) -> Result<(), SmpError> {
        self.try_transition_state(CoreState::Starting, CoreState::Online)
            .map_err(|actual| SmpError::InvalidStateTransition {
                core_id: self.core_id,
                expected: CoreState::Starting,
                actual,
            })
    }

    /// Transitions `Starting -> Failed` via atomic CAS (best-effort if already `Failed`).
    pub fn mark_failed(&self) {
        let _ = self.try_transition_state(CoreState::Starting, CoreState::Failed);
    }

    /// Returns `true` if this core has reached [`CoreState::Online`].
    #[must_use]
    pub fn is_online(&self) -> bool {
        self.state() == CoreState::Online
    }

    /// Increments this core's observed LAPIC timer tick counter and returns the new value.
    pub fn record_timer_tick(&self) -> u64 {
        self.timer_ticks.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Reads this core's observed LAPIC timer tick counter.
    #[must_use]
    pub fn timer_ticks(&self) -> u64 {
        self.timer_ticks.load(Ordering::Relaxed)
    }
}

/// Builds a `[PerCoreState; MAX_CORES]` array with each slot pre-tagged with its `core_id`.
#[must_use]
pub const fn new_per_core_array() -> [PerCoreState; MAX_CORES] {
    let mut out = [const { PerCoreState::new(0) }; MAX_CORES];
    let mut i = 0;
    while i < MAX_CORES {
        out[i].core_id = i as u16;
        i += 1;
    }
    out
}

/// Signals from an Application Processor that its local initialization completed,
/// publishing its hardware-observed `hw_apic_id` before CAS `Starting -> Online`.
pub fn ap_signal_online(state: &PerCoreState, hw_apic_id: u32) -> Result<(), SmpError> {
    state.set_reported_apic_id(hw_apic_id);
    state.mark_online()
}

/// Spins up to `max_spins` iterations waiting for `state` to reach [`CoreState::Online`].
///
/// Returns early with [`SmpError::CoreFailed`] if the AP marks [`CoreState::Failed`],
/// or [`SmpError::StartupTimeout`] if `max_spins` expires.
pub fn wait_core_online(state: &PerCoreState, max_spins: u64) -> Result<(), SmpError> {
    for _ in 0..max_spins {
        match state.state() {
            CoreState::Online => return Ok(()),
            CoreState::Failed => {
                return Err(SmpError::CoreFailed {
                    core_id: state.core_id,
                    apic_id: state.apic_id,
                });
            }
            CoreState::Offline | CoreState::Starting => core::hint::spin_loop(),
        }
    }
    Err(SmpError::StartupTimeout {
        core_id: state.core_id,
        apic_id: state.apic_id,
    })
}

/// Validates a real-mode AP startup trampoline physical address (`< 1 MiB` and
/// 4 KiB-aligned), returning its SIPI vector page index (`0..=255`).
pub const fn validate_trampoline_addr(phys_addr: u64) -> Result<u8, LapicError> {
    startup_page_from_phys(phys_addr)
}

/// Verifies that `apic_id` has zero SMT thread bits under `smt_shift` and returns
/// its physical core ID (`apic_id >> smt_shift`).
pub const fn validate_apic_id_nosmt(apic_id: u32, smt_shift: u8) -> Result<u32, SmpError> {
    if smt_shift >= 32 {
        return Err(SmpError::AmbiguousTopology);
    }
    let mask = if smt_shift == 0 {
        0
    } else {
        (1u32 << smt_shift) - 1
    };
    if (apic_id & mask) != 0 {
        return Err(SmpError::SmtSiblingApicId { apic_id, smt_shift });
    }
    Ok(apic_id >> smt_shift)
}

/// Verifies that `bsp_apic_id` and `ap_apic_id` both pass [`validate_apic_id_nosmt`]
/// and map to distinct physical core IDs, returning the AP's physical core ID.
pub const fn verify_distinct_core_id(
    bsp_apic_id: u32,
    ap_apic_id: u32,
    smt_shift: u8,
) -> Result<u32, SmpError> {
    let bsp_core = match validate_apic_id_nosmt(bsp_apic_id, smt_shift) {
        Ok(id) => id,
        Err(err) => return Err(err),
    };
    let ap_core = match validate_apic_id_nosmt(ap_apic_id, smt_shift) {
        Ok(id) => id,
        Err(err) => return Err(err),
    };
    if bsp_core == ap_core {
        return Err(SmpError::DuplicateCoreId { core_id: ap_core });
    }
    Ok(ap_core)
}

/// Verifies that every APIC ID in `apic_ids` has zero SMT thread bits under
/// `smt_shift` and maps to a strictly unique physical core ID (`apic_id >> smt_shift`).
pub fn check_unique_core_ids(apic_ids: &[u32], smt_shift: u8) -> Result<(), SmpError> {
    for (i, &apic_i) in apic_ids.iter().enumerate() {
        let core_i = validate_apic_id_nosmt(apic_i, smt_shift)?;
        for &apic_j in &apic_ids[..i] {
            let core_j = validate_apic_id_nosmt(apic_j, smt_shift)?;
            if core_i == core_j {
                return Err(SmpError::DuplicateCoreId { core_id: core_i });
            }
        }
    }
    Ok(())
}

/// Xen PVH `hvm_start_info` magic value (`0x336E_C578`).
pub const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336E_C578;

/// ACPI RSDP 8-byte signature (`"RSD PTR "`).
pub const RSDP_SIGNATURE: [u8; 8] = *b"RSD PTR ";

/// ACPI SDT header byte length (`36`).
pub const SDT_HEADER_LEN: usize = 36;

/// ACPI MADT 4-byte signature (`"APIC"`).
pub const MADT_SIGNATURE: [u8; 4] = *b"APIC";

/// ACPI MADT header byte length (`36` SDT header + `4` LAPIC addr + `4` flags).
pub const MADT_HEADER_LEN: usize = 44;

/// ACPI MADT Interrupt Controller Structure type: Processor Local APIC (`0`).
pub const ACPI_MADT_TYPE_LOCAL_APIC: u8 = 0;

/// ACPI MADT Processor Local APIC flag: Enabled (`bit 0`).
pub const ACPI_LAPIC_FLAG_ENABLED: u32 = 1 << 0;

/// ACPI MADT Processor Local APIC flag: Online Capable (`bit 1`).
pub const ACPI_LAPIC_FLAG_ONLINE_CAPABLE: u32 = 1 << 1;

/// Validates an ACPI table/RSDP byte checksum (wrapping byte sum equals `0`).
#[must_use]
pub const fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        sum = sum.wrapping_add(bytes[i]);
        i += 1;
    }
    sum == 0
}

/// Selects the first enabled secondary APIC ID from `enabled_apic_ids` that is
/// valid for point-to-point xAPIC delivery (`!= 0xFF`, `<= 0xFE`), differs from
/// `bsp_apic_id`, and maps to a distinct physical core under `smt_shift`.
#[must_use]
pub fn select_secondary_apic_id(
    bsp_apic_id: u32,
    enabled_apic_ids: &[u32],
    smt_shift: u8,
) -> Option<u32> {
    for &apic_id in enabled_apic_ids {
        if apic_id >= u32::from(crate::lapic::XAPIC_BROADCAST_ID) {
            continue;
        }
        if apic_id == bsp_apic_id {
            continue;
        }
        if verify_distinct_core_id(bsp_apic_id, apic_id, smt_shift).is_ok() {
            return Some(apic_id);
        }
    }
    None
}

/// Parses ACPI MADT (`"APIC"`) Processor Local APIC entries (`type 0`) into `out`,
/// returning the total number of enabled or online-capable APIC IDs found.
///
/// Validates header bounds, `"APIC"` signature, SDT `length`, checksum, and
/// every ICS entry length without panicking on malformed input.
pub fn parse_madt_local_apic_ids(madt: &[u8], out: &mut [u32]) -> Result<usize, SmpError> {
    if madt.len() < MADT_HEADER_LEN {
        return Err(SmpError::InvalidMadt);
    }
    if madt[0..4] != MADT_SIGNATURE {
        return Err(SmpError::InvalidMadt);
    }
    let length = u32::from_le_bytes([madt[4], madt[5], madt[6], madt[7]]) as usize;
    if length < MADT_HEADER_LEN || length > madt.len() {
        return Err(SmpError::InvalidMadt);
    }
    if !acpi_checksum_valid(&madt[..length]) {
        return Err(SmpError::InvalidMadt);
    }

    let mut offset = MADT_HEADER_LEN;
    let mut count = 0usize;
    while offset < length {
        if offset.checked_add(2).is_none_or(|end| end > length) {
            return Err(SmpError::InvalidMadt);
        }
        let entry_type = madt[offset];
        let entry_len = madt[offset + 1] as usize;
        if entry_len < 2 {
            return Err(SmpError::InvalidMadt);
        }
        let Some(next) = offset.checked_add(entry_len) else {
            return Err(SmpError::InvalidMadt);
        };
        if next > length {
            return Err(SmpError::InvalidMadt);
        }

        if entry_type == ACPI_MADT_TYPE_LOCAL_APIC {
            if entry_len < 8 {
                return Err(SmpError::InvalidMadt);
            }
            let apic_id = u32::from(madt[offset + 3]);
            let flags = u32::from_le_bytes([
                madt[offset + 4],
                madt[offset + 5],
                madt[offset + 6],
                madt[offset + 7],
            ]);
            if (flags & (ACPI_LAPIC_FLAG_ENABLED | ACPI_LAPIC_FLAG_ONLINE_CAPABLE)) != 0 {
                if count < out.len() {
                    out[count] = apic_id;
                }
                count += 1;
            }
        }
        offset = next;
    }

    Ok(count)
}

/// Decodes `threads_per_core` from AMD `CPUID` leaf `0x8000_001E` `EBX`.
///
/// Rejects reserved nonzero upper bits (`EBX[31:16]`) as ambiguous and rejects
/// `threads_per_core > 1` with [`SmpError::SmtEnabled`].
pub const fn check_amd_threads_per_core(ebx: u32) -> Result<u32, SmpError> {
    if (ebx >> 16) != 0 {
        return Err(SmpError::AmbiguousTopology);
    }
    let threads_per_core = ((ebx >> 8) & 0xFF) + 1;
    if threads_per_core > 1 {
        return Err(SmpError::SmtEnabled { threads_per_core });
    }
    Ok(threads_per_core)
}

/// Inspects a single Intel extended topology leaf (`0xB` or `0x1F`) subleaf
/// using the architectural `EAX[4:0]` SMT shift width.
///
/// Returns:
/// - `Ok(None)` for valid non-SMT intermediate levels or the clean end sentinel.
/// - `Ok(Some(0))` for a valid SMT level with `smt_shift == 0` (1 thread per core).
/// - `Err(SmpError::SmtEnabled)` if `smt_shift > 0` (or `ebx > 1`).
/// - `Err(SmpError::AmbiguousTopology)` for malformed nonzero sentinel or zero `ebx` SMT entries.
pub const fn check_intel_topology_level(
    eax: u32,
    ebx: u32,
    ecx: u32,
) -> Result<Option<u8>, SmpError> {
    let level_type = (ecx >> 8) & 0xFF;
    let logical_processors = ebx & 0xFFFF;
    let shift = (eax & 0x1F) as u8;
    match level_type {
        CPUID_TOPO_LEVEL_INVALID => {
            if logical_processors != 0 {
                return Err(SmpError::AmbiguousTopology);
            }
            Ok(None)
        }
        CPUID_TOPO_LEVEL_SMT => {
            if logical_processors == 0 {
                return Err(SmpError::AmbiguousTopology);
            }
            // Enforce architectural EAX[4:0] SMT shift (not diagnostic EBX[15:0]).
            if shift > 0 {
                return Err(SmpError::SmtEnabled {
                    threads_per_core: 1u32 << shift,
                });
            }
            if logical_processors > 1 {
                return Err(SmpError::SmtEnabled {
                    threads_per_core: logical_processors,
                });
            }
            Ok(Some(shift))
        }
        _ => Ok(None),
    }
}

fn scan_intel_topology_leaf<F>(leaf: u32, cpuid: &mut F) -> Result<Option<(u8, u32)>, SmpError>
where
    F: FnMut(u32, u32) -> CpuidResult,
{
    let mut found_smt_shift: Option<u8> = None;
    let mut logical_cpus: u32 = 1;
    let mut saw_any_level = false;

    for subleaf in 0..MAX_TOPOLOGY_SUBLEAVES {
        let res = cpuid(leaf, subleaf);
        let level_type = (res.ecx >> 8) & 0xFF;
        if level_type == CPUID_TOPO_LEVEL_INVALID {
            let _ = check_intel_topology_level(res.eax, res.ebx, res.ecx)?;
            if !saw_any_level {
                return Ok(None);
            }
            return found_smt_shift.map_or(Err(SmpError::AmbiguousTopology), |shift| {
                Ok(Some((shift, logical_cpus)))
            });
        }
        saw_any_level = true;
        if let Some(shift) = check_intel_topology_level(res.eax, res.ebx, res.ecx)? {
            if found_smt_shift.is_some() {
                return Err(SmpError::AmbiguousTopology);
            }
            found_smt_shift = Some(shift);
        }
        if level_type == CPUID_TOPO_LEVEL_CORE {
            let count = res.ebx & 0xFFFF;
            if count > logical_cpus {
                logical_cpus = count;
            }
        }
    }

    Err(SmpError::AmbiguousTopology)
}

/// Enforces `nosmt` (`threads_per_core == 1`, `smt_shift == 0`) using the
/// supplied `cpuid(leaf, subleaf)` query function and returns the full
/// [`NosmtTopology`] summary.
pub fn verify_nosmt_topology_with<F>(mut cpuid: F) -> Result<NosmtTopology, SmpError>
where
    F: FnMut(u32, u32) -> CpuidResult,
{
    let leaf0 = cpuid(0, 0);
    let max_basic = leaf0.eax;
    if max_basic < 1 {
        return Err(SmpError::AmbiguousTopology);
    }

    let vendor = CpuVendor::from_cpuid0(leaf0.ebx, leaf0.ecx, leaf0.edx);
    let leaf1 = cpuid(1, 0);
    if (leaf1.edx & CPUID_LEAF1_EDX_HTT) == 0 {
        return Ok(NosmtTopology {
            threads_per_core: 1,
            smt_shift: 0,
            logical_cpus: 1,
        });
    }

    let leaf1_logical = ((leaf1.ebx >> 16) & 0xFF).max(1);
    let max_ext = cpuid(0x8000_0000, 0).eax;
    let has_topoext = if max_ext >= 0x8000_0001 {
        (cpuid(0x8000_0001, 0).ecx & CPUID_EXT1_ECX_TOPOEXT) != 0
    } else {
        false
    };

    if vendor == CpuVendor::Amd {
        if has_topoext && max_ext >= 0x8000_001E {
            let ext1e = cpuid(0x8000_001E, 0);
            let threads = check_amd_threads_per_core(ext1e.ebx)?;
            return Ok(NosmtTopology {
                threads_per_core: threads,
                smt_shift: 0,
                logical_cpus: leaf1_logical,
            });
        }
        // Reject conservatively when HTT=1 on AMD without TOPOEXT / leaf 0x8000_001E.
        return Err(SmpError::AmbiguousTopology);
    }

    // Prefer Intel V2 Extended Topology leaf 0x1F, falling back to leaf 0xB.
    if max_basic >= 0x1F {
        if let Some((smt_shift, logical_cpus)) = scan_intel_topology_leaf(0x1F, &mut cpuid)? {
            return Ok(NosmtTopology {
                threads_per_core: 1u32 << smt_shift,
                smt_shift,
                logical_cpus,
            });
        }
    }
    if max_basic >= 0x0B {
        if let Some((smt_shift, logical_cpus)) = scan_intel_topology_leaf(0x0B, &mut cpuid)? {
            return Ok(NosmtTopology {
                threads_per_core: 1u32 << smt_shift,
                smt_shift,
                logical_cpus,
            });
        }
    }

    // For non-Intel vendors that advertise TOPOEXT and expose leaf 0x8000_001E, check it as well.
    if vendor == CpuVendor::Other && has_topoext && max_ext >= 0x8000_001E {
        let ext1e = cpuid(0x8000_001E, 0);
        let threads = check_amd_threads_per_core(ext1e.ebx)?;
        return Ok(NosmtTopology {
            threads_per_core: threads,
            smt_shift: 0,
            logical_cpus: leaf1_logical,
        });
    }

    Err(SmpError::AmbiguousTopology)
}

/// Enforces `nosmt` (`threads_per_core == 1`) using the supplied `cpuid(leaf, subleaf)`
/// query function.
pub fn verify_nosmt_with<F>(cpuid: F) -> Result<u32, SmpError>
where
    F: FnMut(u32, u32) -> CpuidResult,
{
    verify_nosmt_topology_with(cpuid).map(|t| t.threads_per_core)
}

/// Host-testable AP bring-up driver enforcing target-core, `0xFF`, BSP self-SIPI,
/// `APIC ID` match, atomic `Offline -> Starting` CAS, `Release` fence,
/// INIT-SIPI-SIPI delivery, and bounded `Online | Failed` wait.
pub fn start_ap_with<A: IcrAccess + ?Sized, D: FnMut(u64)>(
    access: &A,
    state: &PerCoreState,
    bsp_apic_id: u8,
    dest_apic_id: u8,
    trampoline_phys_addr: u64,
    max_spins: u64,
    delay: D,
) -> Result<(), SmpError> {
    let _ = validate_trampoline_addr(trampoline_phys_addr)?;
    if state.core_id == 0 {
        return Err(SmpError::InvalidTargetCore(state.core_id));
    }
    if dest_apic_id == crate::lapic::XAPIC_BROADCAST_ID {
        return Err(SmpError::Lapic(LapicError::InvalidDestApicId(dest_apic_id)));
    }
    if dest_apic_id == bsp_apic_id {
        return Err(SmpError::SelfSipi(dest_apic_id));
    }
    let actual_apic_id = u32::from(dest_apic_id);
    if state.apic_id != actual_apic_id {
        return Err(SmpError::ApicIdMismatch {
            core_id: state.core_id,
            expected: state.apic_id,
            actual: actual_apic_id,
        });
    }

    state.mark_starting()?;
    // Ensure non-volatile PerCoreState::configure stores are visible before the ICR MMIO writes.
    core::sync::atomic::fence(Ordering::Release);

    if let Err(err) = send_init_sipi_sipi_with(access, dest_apic_id, trampoline_phys_addr, delay) {
        state.mark_failed();
        return Err(SmpError::Lapic(err));
    }

    wait_core_online(state, max_spins)
}

/// Executes the architectural `CPUID(leaf, subleaf)` instruction on bare-metal x86-64.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[must_use]
pub fn cpuid_count(leaf: u32, subleaf: u32) -> CpuidResult {
    let raw = core::arch::x86_64::__cpuid_count(leaf, subleaf);
    CpuidResult {
        eax: raw.eax,
        ebx: raw.ebx,
        ecx: raw.ecx,
        edx: raw.edx,
    }
}

/// Enforces `nosmt` against the live CPU via `CPUID` and returns the topology summary.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn verify_nosmt_topology() -> Result<NosmtTopology, SmpError> {
    verify_nosmt_topology_with(cpuid_count)
}

/// Enforces `nosmt` against the live CPU via `CPUID`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn verify_nosmt() -> Result<u32, SmpError> {
    verify_nosmt_with(cpuid_count)
}

/// Issues the INIT-SIPI-SIPI sequence targeting an AP's validated real-mode
/// trampoline page (`< 1 MiB`, 4 KiB-aligned) and waits for it to publish
/// `CoreState::Online` via [`ap_signal_online`].
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn start_ap(
    lapic: &crate::lapic::Lapic,
    state: &PerCoreState,
    bsp_apic_id: u8,
    dest_apic_id: u8,
    trampoline_phys_addr: u64,
    max_spins: u64,
) -> Result<(), SmpError> {
    start_ap_with(
        lapic,
        state,
        bsp_apic_id,
        dest_apic_id,
        trampoline_phys_addr,
        max_spins,
        |iters| {
            for _ in 0..iters {
                core::hint::spin_loop();
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    const INTEL_EBX: u32 = 0x756E_6547;
    const INTEL_EDX: u32 = 0x4965_6E69;
    const INTEL_ECX: u32 = 0x6C65_746E;

    const AMD_EBX: u32 = 0x6874_7541;
    const AMD_EDX: u32 = 0x6974_6E65;
    const AMD_ECX: u32 = 0x444D_4163;

    #[test]
    fn per_core_state_layout_and_no_false_sharing() {
        assert_eq!(MAX_CORES, crate::partition_map::MAX_CORES);
        assert_eq!(REF_CORES, 16);
        assert_eq!(HOST_QUANTUM_NS, 2_000_000);
        assert_eq!(align_of::<PerCoreState>(), 64);
        assert_eq!(size_of::<PerCoreState>(), 64);
        assert!(size_of::<PerCoreState>().is_multiple_of(64));

        let cores = new_per_core_array();
        assert_eq!(cores.len(), MAX_CORES);
        for (idx, core) in cores.iter().enumerate() {
            assert_eq!(usize::from(core.core_id), idx);
            assert_eq!(core.state(), CoreState::Offline);
            assert!(!core.is_online());
            assert_eq!(core.reported_apic_id(), UNREPORTED_APIC_ID);
            assert_eq!(core.quantum_ns, HOST_QUANTUM_NS);
            assert_eq!(core.timer_ticks(), 0);
        }

        // Adjacent elements must lie on distinct 64-byte cache lines.
        for pair in cores.windows(2) {
            let a = core::ptr::addr_of!(pair[0]) as usize;
            let b = core::ptr::addr_of!(pair[1]) as usize;
            assert_eq!(a % 64, 0);
            assert_eq!(b % 64, 0);
            assert!(b - a >= 64);
            assert_ne!(a / 64, b / 64);
        }
    }

    #[test]
    fn ap_cas_handshake_and_rejections() {
        struct NoopIcr;
        impl IcrAccess for NoopIcr {
            fn read_reg(&self, _offset: u32) -> u32 {
                0
            }
            fn write_reg(&self, _offset: u32, _value: u32) {}
        }

        let mut core0 = PerCoreState::new(0);
        core0.configure(0, 0x0020_0000, 0x0020_1000);
        assert_eq!(
            start_ap_with(&NoopIcr, &core0, 0, 1, 0x8000, 8, |_| {}),
            Err(SmpError::InvalidTargetCore(0))
        );

        let mut core1 = PerCoreState::new(1);
        core1.configure(1, 0x0020_0000, 0x0020_1000);
        assert_eq!(
            start_ap_with(&NoopIcr, &core1, 0, 0xFF, 0x8000, 8, |_| {}),
            Err(SmpError::Lapic(LapicError::InvalidDestApicId(0xFF)))
        );
        assert_eq!(
            start_ap_with(&NoopIcr, &core1, 1, 1, 0x8000, 8, |_| {}),
            Err(SmpError::SelfSipi(1))
        );
        assert_eq!(
            start_ap_with(&NoopIcr, &core1, 0, 2, 0x8000, 8, |_| {}),
            Err(SmpError::ApicIdMismatch {
                core_id: 1,
                expected: 1,
                actual: 2
            })
        );

        // Offline -> Starting -> timeout while still Starting.
        assert_eq!(
            start_ap_with(&NoopIcr, &core1, 0, 1, 0x8000, 8, |_| {}),
            Err(SmpError::StartupTimeout {
                core_id: 1,
                apic_id: 1
            })
        );
        assert_eq!(core1.state(), CoreState::Starting);
        // Re-starting while Starting is rejected by CAS.
        assert_eq!(
            start_ap_with(&NoopIcr, &core1, 0, 1, 0x8000, 8, |_| {}),
            Err(SmpError::InvalidStateTransition {
                core_id: 1,
                expected: CoreState::Offline,
                actual: CoreState::Starting
            })
        );

        assert_eq!(ap_signal_online(&core1, 1), Ok(()));
        assert!(core1.is_online());
        assert_eq!(core1.reported_apic_id(), 1);
        assert_eq!(wait_core_online(&core1, 1), Ok(()));
        assert_eq!(core1.record_timer_tick(), 1);
        assert_eq!(core1.record_timer_tick(), 2);
        assert_eq!(core1.timer_ticks(), 2);

        // Starting -> Failed surfaces CoreFailed immediately.
        let mut core2 = PerCoreState::new(2);
        core2.configure(2, 0x0020_0000, 0x0020_2000);
        assert_eq!(core2.mark_starting(), Ok(()));
        core2.mark_failed();
        assert_eq!(
            wait_core_online(&core2, 16),
            Err(SmpError::CoreFailed {
                core_id: 2,
                apic_id: 2
            })
        );
    }

    #[test]
    fn nosmt_passes_when_htt_is_zero() {
        let res = verify_nosmt_topology_with(|leaf, _sub| match leaf {
            0 => CpuidResult {
                eax: 0x0B,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            1 => CpuidResult {
                edx: 0, // HTT = 0
                ..CpuidResult::default()
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(
            res,
            Ok(NosmtTopology {
                threads_per_core: 1,
                smt_shift: 0,
                logical_cpus: 1,
            })
        );
    }

    #[test]
    fn nosmt_intel_uses_eax_smt_shift_and_checks_unique_core_ids() {
        // EAX[4:0] = 1 with diagnostic EBX = 1 MUST still reject as SMT enabled.
        let shift_nonzero_ebx_one = verify_nosmt_with(|leaf, sub| match (leaf, sub) {
            (0, 0) => CpuidResult {
                eax: 0x1F,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            (1, 0) => CpuidResult {
                edx: CPUID_LEAF1_EDX_HTT,
                ebx: 4 << 16,
                ..CpuidResult::default()
            },
            (0x1F, 0) => CpuidResult {
                eax: 1, // SMT shift = 1 (2 APIC ID slots per core)
                ebx: 1, // diagnostic count misleadingly 1
                ecx: CPUID_TOPO_LEVEL_SMT << 8,
                edx: 0,
            },
            (0x1F, 1) => CpuidResult {
                eax: 2,
                ebx: 2,
                ecx: (CPUID_TOPO_LEVEL_CORE << 8) | 1,
                edx: 0,
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(
            shift_nonzero_ebx_one,
            Err(SmpError::SmtEnabled {
                threads_per_core: 2
            })
        );

        // APIC ID masking and unique physical core ID verification under smt_shift = 0 and 1.
        assert_eq!(validate_apic_id_nosmt(0, 0), Ok(0));
        assert_eq!(validate_apic_id_nosmt(1, 0), Ok(1));
        assert_eq!(verify_distinct_core_id(0, 1, 0), Ok(1));
        assert_eq!(
            verify_distinct_core_id(1, 1, 0),
            Err(SmpError::DuplicateCoreId { core_id: 1 })
        );
        assert_eq!(check_unique_core_ids(&[0, 2, 4], 1), Ok(()));
        assert_eq!(
            check_unique_core_ids(&[0, 1], 1),
            Err(SmpError::SmtSiblingApicId {
                apic_id: 1,
                smt_shift: 1
            })
        );
        assert_eq!(
            check_unique_core_ids(&[2, 2], 1),
            Err(SmpError::DuplicateCoreId { core_id: 1 })
        );
    }

    #[test]
    fn nosmt_intel_leaf_b_and_1f_accept_smt1_and_reject_smt2() {
        for &topo_leaf in &[0x0B_u32, 0x1F_u32] {
            // SMT = 1 passes and extracts package core count.
            let pass = verify_nosmt_topology_with(|leaf, sub| match (leaf, sub) {
                (0, 0) => CpuidResult {
                    eax: 0x1F,
                    ebx: INTEL_EBX,
                    ecx: INTEL_ECX,
                    edx: INTEL_EDX,
                },
                (1, 0) => CpuidResult {
                    edx: CPUID_LEAF1_EDX_HTT,
                    ebx: 4 << 16,
                    ..CpuidResult::default()
                },
                (l, 0) if l == topo_leaf => CpuidResult {
                    eax: 0,
                    ebx: 1,
                    ecx: CPUID_TOPO_LEVEL_SMT << 8,
                    edx: 0,
                },
                (l, 1) if l == topo_leaf => CpuidResult {
                    eax: 2,
                    ebx: 4,
                    ecx: (CPUID_TOPO_LEVEL_CORE << 8) | 1,
                    edx: 0,
                },
                _ => CpuidResult::default(),
            });
            assert_eq!(
                pass,
                Ok(NosmtTopology {
                    threads_per_core: 1,
                    smt_shift: 0,
                    logical_cpus: 4,
                }),
                "leaf {topo_leaf:#x} SMT=1 should pass"
            );

            // SMT = 2 rejects.
            let reject = verify_nosmt_with(|leaf, sub| match (leaf, sub) {
                (0, 0) => CpuidResult {
                    eax: 0x1F,
                    ebx: INTEL_EBX,
                    ecx: INTEL_ECX,
                    edx: INTEL_EDX,
                },
                (1, 0) => CpuidResult {
                    edx: CPUID_LEAF1_EDX_HTT,
                    ebx: 4 << 16,
                    ..CpuidResult::default()
                },
                (l, 0) if l == topo_leaf => CpuidResult {
                    eax: 1,
                    ebx: 2,
                    ecx: CPUID_TOPO_LEVEL_SMT << 8,
                    edx: 0,
                },
                (l, 1) if l == topo_leaf => CpuidResult {
                    eax: 2,
                    ebx: 4,
                    ecx: (CPUID_TOPO_LEVEL_CORE << 8) | 1,
                    edx: 0,
                },
                _ => CpuidResult::default(),
            });
            assert_eq!(
                reject,
                Err(SmpError::SmtEnabled {
                    threads_per_core: 2
                }),
                "leaf {topo_leaf:#x} SMT=2 should reject"
            );
        }
    }

    #[test]
    fn nosmt_amd_leaf_8000_001e_accept_smt1_and_reject_smt2() {
        let amd_check = |ext1e_ebx: u32| {
            verify_nosmt_with(|leaf, _sub| match leaf {
                0 => CpuidResult {
                    eax: 0x0D,
                    ebx: AMD_EBX,
                    ecx: AMD_ECX,
                    edx: AMD_EDX,
                },
                1 => CpuidResult {
                    edx: CPUID_LEAF1_EDX_HTT,
                    ebx: 8 << 16,
                    ..CpuidResult::default()
                },
                0x8000_0000 => CpuidResult {
                    eax: 0x8000_001E,
                    ..CpuidResult::default()
                },
                0x8000_0001 => CpuidResult {
                    ecx: CPUID_EXT1_ECX_TOPOEXT,
                    ..CpuidResult::default()
                },
                0x8000_001E => CpuidResult {
                    ebx: ext1e_ebx,
                    ..CpuidResult::default()
                },
                _ => CpuidResult::default(),
            })
        };

        assert_eq!(amd_check(0x0000_0003), Ok(1)); // core 3, 1 thread per core (0 + 1)
        assert_eq!(
            amd_check(0x0000_0103),
            Err(SmpError::SmtEnabled {
                threads_per_core: 2
            })
        );
        // Reserved bits set in EBX[31:16] fail closed without panicking.
        assert_eq!(amd_check(0x0001_0000), Err(SmpError::AmbiguousTopology));
    }

    #[test]
    fn nosmt_malformed_or_ambiguous_leaves_fail_closed() {
        // Intel SMT level with 0 logical processors.
        assert_eq!(
            check_intel_topology_level(0, 0, CPUID_TOPO_LEVEL_SMT << 8),
            Err(SmpError::AmbiguousTopology)
        );
        // Intel invalid sentinel with nonzero logical processors.
        assert_eq!(
            check_intel_topology_level(0, 2, CPUID_TOPO_LEVEL_INVALID << 8),
            Err(SmpError::AmbiguousTopology)
        );
        // Duplicate SMT subleaf fails closed.
        let dup_smt = verify_nosmt_with(|leaf, sub| match (leaf, sub) {
            (0, 0) => CpuidResult {
                eax: 0x0B,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            (1, 0) => CpuidResult {
                edx: CPUID_LEAF1_EDX_HTT,
                ..CpuidResult::default()
            },
            (0x0B, 0) | (0x0B, 1) => CpuidResult {
                eax: 0,
                ebx: 1,
                ecx: CPUID_TOPO_LEVEL_SMT << 8,
                ..CpuidResult::default()
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(dup_smt, Err(SmpError::AmbiguousTopology));

        // HTT=1 with missing topology leaves fails closed.
        let missing = verify_nosmt_with(|leaf, _sub| match leaf {
            0 => CpuidResult {
                eax: 1,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            1 => CpuidResult {
                edx: CPUID_LEAF1_EDX_HTT,
                ..CpuidResult::default()
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(missing, Err(SmpError::AmbiguousTopology));

        // Endless non-sentinel subleaves terminate and fail closed.
        let endless = verify_nosmt_with(|leaf, _sub| match leaf {
            0 => CpuidResult {
                eax: 0x0B,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            1 => CpuidResult {
                edx: CPUID_LEAF1_EDX_HTT,
                ..CpuidResult::default()
            },
            0x0B => CpuidResult {
                eax: 0,
                ebx: 1,
                ecx: CPUID_TOPO_LEVEL_CORE << 8,
                ..CpuidResult::default()
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(endless, Err(SmpError::AmbiguousTopology));
    }

    #[test]
    fn nosmt_fails_closed_when_max_basic_zero() {
        let res = verify_nosmt_with(|leaf, _sub| match leaf {
            0 => CpuidResult {
                eax: 0,
                ebx: INTEL_EBX,
                ecx: INTEL_ECX,
                edx: INTEL_EDX,
            },
            _ => CpuidResult::default(),
        });
        assert_eq!(res, Err(SmpError::AmbiguousTopology));
    }

    #[test]
    fn nosmt_fails_closed_when_topoext_missing_even_with_nonzero_leaf() {
        let vendors = [
            (AMD_EBX, AMD_ECX, AMD_EDX),
            (0x6972_6956, 0x616C_7472, 0x6F43_7472),
        ];
        for (v_ebx, v_ecx, v_edx) in vendors {
            let res = verify_nosmt_with(|leaf, _sub| match leaf {
                0 => CpuidResult {
                    eax: 1,
                    ebx: v_ebx,
                    ecx: v_ecx,
                    edx: v_edx,
                },
                1 => CpuidResult {
                    edx: CPUID_LEAF1_EDX_HTT,
                    ebx: 4 << 16,
                    ..CpuidResult::default()
                },
                0x8000_0000 => CpuidResult {
                    eax: 0x8000_001E,
                    ..CpuidResult::default()
                },
                0x8000_0001 => CpuidResult {
                    ecx: 0, // TOPOEXT = 0
                    ..CpuidResult::default()
                },
                0x8000_001E => CpuidResult {
                    eax: 0xDEAD_BEEF,
                    ebx: 0, // would look like SMT=1 if trusted without TOPOEXT
                    ecx: 0x1234_5678,
                    edx: 0x9ABC_DEF0,
                },
                _ => CpuidResult::default(),
            });
            assert_eq!(res, Err(SmpError::AmbiguousTopology));
        }
    }

    #[test]
    fn select_secondary_apic_id_handles_sparse_and_invalid_ids() {
        assert_eq!(select_secondary_apic_id(0, &[0, 2], 0), Some(2));
        assert_eq!(select_secondary_apic_id(0, &[0], 0), None);
        assert_eq!(select_secondary_apic_id(0, &[0xFF, 0, 0, 2], 0), Some(2));
        assert_eq!(select_secondary_apic_id(0, &[0xFF, 0], 0), None);
        // Under smt_shift=1, APIC ID 1 is a sibling thread of core 0 and must be skipped.
        assert_eq!(select_secondary_apic_id(0, &[0, 1, 2], 1), Some(2));
    }

    #[test]
    fn parse_madt_local_apic_ids_handles_enabled_disabled_and_malformed_tables() {
        let mut madt = [0u8; MADT_HEADER_LEN + 8 + 8 + 8 + 8];
        madt[0..4].copy_from_slice(&MADT_SIGNATURE);
        let len_bytes = (madt.len() as u32).to_le_bytes();
        madt[4..8].copy_from_slice(&len_bytes);
        // Entry 0: enabled LAPIC ID 0.
        let mut off = MADT_HEADER_LEN;
        madt[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        madt[off + 1] = 8;
        madt[off + 2] = 0;
        madt[off + 3] = 0;
        madt[off + 4..off + 8].copy_from_slice(&ACPI_LAPIC_FLAG_ENABLED.to_le_bytes());
        off += 8;
        // Entry 1: disabled LAPIC ID 1 (neither enabled nor online-capable).
        madt[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        madt[off + 1] = 8;
        madt[off + 2] = 1;
        madt[off + 3] = 1;
        madt[off + 4..off + 8].copy_from_slice(&0u32.to_le_bytes());
        off += 8;
        // Entry 2: enabled LAPIC ID 2.
        madt[off] = ACPI_MADT_TYPE_LOCAL_APIC;
        madt[off + 1] = 8;
        madt[off + 2] = 2;
        madt[off + 3] = 2;
        madt[off + 4..off + 8].copy_from_slice(&ACPI_LAPIC_FLAG_ONLINE_CAPABLE.to_le_bytes());
        off += 8;
        // Entry 3: non-LAPIC entry (type 1 I/O APIC, len 8) ignored.
        madt[off] = 1;
        madt[off + 1] = 8;

        // Compute valid ACPI checksum in byte 9.
        let sum = madt.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        madt[9] = 0u8.wrapping_sub(sum);

        let mut ids = [0u32; 8];
        let count = parse_madt_local_apic_ids(&madt, &mut ids).expect("valid MADT");
        assert_eq!(count, 2);
        assert_eq!(&ids[..count], &[0, 2]);
        assert_eq!(select_secondary_apic_id(0, &ids[..count], 0), Some(2));

        // Corrupt checksum rejected.
        let mut bad_csum = madt;
        bad_csum[9] = bad_csum[9].wrapping_add(1);
        assert_eq!(
            parse_madt_local_apic_ids(&bad_csum, &mut ids),
            Err(SmpError::InvalidMadt)
        );

        // Truncated table rejected.
        assert_eq!(
            parse_madt_local_apic_ids(&madt[..madt.len() - 1], &mut ids),
            Err(SmpError::InvalidMadt)
        );

        // Bad signature rejected.
        let mut bad_sig = madt;
        bad_sig[0] = b'X';
        let sum = bad_sig
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 9)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        bad_sig[9] = 0u8.wrapping_sub(sum);
        assert_eq!(
            parse_madt_local_apic_ids(&bad_sig, &mut ids),
            Err(SmpError::InvalidMadt)
        );

        // Entry with entry_len < 2 rejected.
        let mut bad_entry = madt;
        bad_entry[MADT_HEADER_LEN + 1] = 1;
        let sum = bad_entry
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 9)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        bad_entry[9] = 0u8.wrapping_sub(sum);
        assert_eq!(
            parse_madt_local_apic_ids(&bad_entry, &mut ids),
            Err(SmpError::InvalidMadt)
        );
    }

    #[test]
    fn trampoline_address_validator_enforces_real_mode_bounds() {
        assert_eq!(validate_trampoline_addr(0x8000), Ok(0x08));
        assert_eq!(
            validate_trampoline_addr(0x8001),
            Err(LapicError::UnalignedStartupAddr(0x8001))
        );
        assert_eq!(
            validate_trampoline_addr(0x10_0000),
            Err(LapicError::StartupAddrOutOfRange(0x10_0000))
        );
    }
}
