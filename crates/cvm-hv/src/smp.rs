//! SMP bring-up, `nosmt` CPUID topology enforcement, and cache-line-aligned
//! share-nothing per-core state (`HV05-smp-bringup`, design §3.1, §4.2, §7.3, §8).
//!
//! Host builds compile purely safe, `#![no_std]`, zero-heap logic so topology
//! checks, per-core layout guarantees, and the AP `online` handshake are unit
//! tested without bare-metal hardware.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::lapic::{startup_page_from_phys, LapicError};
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
    /// Requested logical core ID is `>= MAX_CORES`.
    InvalidCoreId(u16),
    /// Application Processor failed to signal `online` within the bounded timeout.
    StartupTimeout {
        /// Logical core ID that failed to come online.
        core_id: u16,
        /// Target Local APIC ID.
        apic_id: u32,
    },
    /// Attempted to start a core whose `online` flag is already set.
    CoreAlreadyOnline(u16),
    /// Target APIC ID does not match the configured [`PerCoreState::apic_id`].
    ApicIdMismatch {
        /// Logical core ID.
        core_id: u16,
        /// Expected APIC ID stored in [`PerCoreState`].
        expected: u32,
        /// Destination APIC ID passed to `start_ap`.
        actual: u32,
    },
    /// Underlying Local APIC validation error.
    Lapic(LapicError),
}

impl From<LapicError> for SmpError {
    fn from(err: LapicError) -> Self {
        Self::Lapic(err)
    }
}

/// Cache-line-aligned, share-nothing per-core state (zero cross-core locks).
///
/// Each element of `[PerCoreState; MAX_CORES]` occupies exactly one 64-byte
/// cache line so concurrent updates on distinct cores never falsely share lines.
#[repr(C, align(64))]
pub struct PerCoreState {
    /// Logical core identifier (`0..MAX_CORES`).
    pub core_id: u16,
    /// Hardware Local APIC ID for this core.
    pub apic_id: u32,
    /// Online handshake flag set with `Release` by the core and read with `Acquire`.
    pub online: AtomicBool,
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
            apic_id: 0,
            online: AtomicBool::new(false),
            hv_cr3: 0,
            entry_area_pdpt_hpa: 0,
            timer_ticks: AtomicU64::new(0),
            quantum_ns: HOST_QUANTUM_NS,
        }
    }

    /// Populates hardware identifiers and paging roots while keeping the core offline.
    pub fn configure(&mut self, apic_id: u32, hv_cr3: u64, entry_area_pdpt_hpa: u64) {
        self.apic_id = apic_id;
        self.hv_cr3 = hv_cr3;
        self.entry_area_pdpt_hpa = entry_area_pdpt_hpa;
    }

    /// Signals that this core has finished bring-up (`Release` ordering).
    pub fn mark_online(&self) {
        self.online.store(true, Ordering::Release);
    }

    /// Returns `true` if this core has published its online flag (`Acquire` ordering).
    #[must_use]
    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::Acquire)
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

/// Signals from an Application Processor that its local initialization completed.
pub fn ap_signal_online(state: &PerCoreState) {
    state.mark_online();
}

/// Spins up to `max_spins` iterations waiting for `state.online` (`Acquire` load).
///
/// Returns `Err(SmpError::StartupTimeout)` if the AP does not come online within
/// `max_spins` iterations.
pub fn wait_core_online(state: &PerCoreState, max_spins: u64) -> Result<(), SmpError> {
    for _ in 0..max_spins {
        if state.is_online() {
            return Ok(());
        }
        core::hint::spin_loop();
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

/// Inspects a single Intel extended topology leaf (`0xB` or `0x1F`) subleaf.
///
/// Returns:
/// - `Ok(None)` for valid non-SMT intermediate levels or the clean end sentinel.
/// - `Ok(Some(1))` for a valid SMT level reporting exactly 1 thread per core.
/// - `Err(SmpError::SmtEnabled)` if the SMT level reports `> 1` threads per core.
/// - `Err(SmpError::AmbiguousTopology)` for malformed nonzero sentinel/SMT entries.
pub const fn check_intel_topology_level(ebx: u32, ecx: u32) -> Result<Option<u32>, SmpError> {
    let level_type = (ecx >> 8) & 0xFF;
    let logical_processors = ebx & 0xFFFF;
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
            if logical_processors > 1 {
                return Err(SmpError::SmtEnabled {
                    threads_per_core: logical_processors,
                });
            }
            Ok(Some(logical_processors))
        }
        _ => Ok(None),
    }
}

fn scan_intel_topology_leaf<F>(leaf: u32, cpuid: &mut F) -> Result<Option<u32>, SmpError>
where
    F: FnMut(u32, u32) -> CpuidResult,
{
    let mut found_smt: Option<u32> = None;
    let mut saw_any_level = false;

    for subleaf in 0..MAX_TOPOLOGY_SUBLEAVES {
        let res = cpuid(leaf, subleaf);
        let level_type = (res.ecx >> 8) & 0xFF;
        if level_type == CPUID_TOPO_LEVEL_INVALID {
            let _ = check_intel_topology_level(res.ebx, res.ecx)?;
            if !saw_any_level {
                return Ok(None);
            }
            return found_smt.map_or(Err(SmpError::AmbiguousTopology), |t| Ok(Some(t)));
        }
        saw_any_level = true;
        if let Some(threads) = check_intel_topology_level(res.ebx, res.ecx)? {
            if found_smt.is_some() {
                return Err(SmpError::AmbiguousTopology);
            }
            found_smt = Some(threads);
        }
    }

    Err(SmpError::AmbiguousTopology)
}

/// Enforces `nosmt` (`threads_per_core == 1`) using the supplied `cpuid(leaf, subleaf)`
/// query function.
///
/// Checks:
/// - Leaf `0x1` `EDX[28]` (`HTT`): if `0`, SMT is unsupported/disabled and returns `Ok(1)`.
/// - Intel (or fallback when `HTT == 1`): leaf `0x1F` preferred over leaf `0xB`,
///   checking level-type `1` (SMT) logical processors per core.
/// - AMD: leaf `0x8000_001E` (`EBX[15:8] + 1` threads per core).
///
/// Malformed or ambiguous nonzero topology leaves fail closed with
/// [`SmpError::AmbiguousTopology`] without panicking.
pub fn verify_nosmt_with<F>(mut cpuid: F) -> Result<u32, SmpError>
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
        return Ok(1);
    }

    let max_ext = cpuid(0x8000_0000, 0).eax;
    let has_topoext = if max_ext >= 0x8000_0001 {
        (cpuid(0x8000_0001, 0).ecx & CPUID_EXT1_ECX_TOPOEXT) != 0
    } else {
        false
    };

    if vendor == CpuVendor::Amd {
        if has_topoext && max_ext >= 0x8000_001E {
            let ext1e = cpuid(0x8000_001E, 0);
            return check_amd_threads_per_core(ext1e.ebx);
        }
        // Reject conservatively when HTT=1 on AMD without TOPOEXT / leaf 0x8000_001E.
        return Err(SmpError::AmbiguousTopology);
    }

    // Prefer Intel V2 Extended Topology leaf 0x1F, falling back to leaf 0xB.
    if max_basic >= 0x1F {
        if let Some(threads) = scan_intel_topology_leaf(0x1F, &mut cpuid)? {
            return Ok(threads);
        }
    }
    if max_basic >= 0x0B {
        if let Some(threads) = scan_intel_topology_leaf(0x0B, &mut cpuid)? {
            return Ok(threads);
        }
    }

    // For non-Intel vendors that advertise TOPOEXT and expose leaf 0x8000_001E, check it as well.
    if vendor == CpuVendor::Other && has_topoext && max_ext >= 0x8000_001E {
        let ext1e = cpuid(0x8000_001E, 0);
        return check_amd_threads_per_core(ext1e.ebx);
    }

    Err(SmpError::AmbiguousTopology)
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

/// Enforces `nosmt` against the live CPU via `CPUID`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn verify_nosmt() -> Result<u32, SmpError> {
    verify_nosmt_with(cpuid_count)
}

/// Issues the INIT-SIPI-SIPI sequence targeting an AP's validated real-mode
/// trampoline page (`< 1 MiB`, 4 KiB-aligned) and waits for it to publish
/// `state.online` via [`ap_signal_online`].
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn start_ap(
    lapic: &crate::lapic::Lapic,
    state: &PerCoreState,
    dest_apic_id: u8,
    trampoline_phys_addr: u64,
    max_spins: u64,
) -> Result<(), SmpError> {
    let _ = validate_trampoline_addr(trampoline_phys_addr)?;
    if state.is_online() {
        return Err(SmpError::CoreAlreadyOnline(state.core_id));
    }
    let actual_apic_id = u32::from(dest_apic_id);
    if state.apic_id != actual_apic_id {
        return Err(SmpError::ApicIdMismatch {
            core_id: state.core_id,
            expected: state.apic_id,
            actual: actual_apic_id,
        });
    }
    // Ensure non-volatile PerCoreState::configure stores are visible before the ICR MMIO writes.
    core::sync::atomic::fence(Ordering::Release);
    lapic.send_init_sipi_sipi(dest_apic_id, trampoline_phys_addr)?;
    wait_core_online(state, max_spins)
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
        assert_eq!(size_of::<PerCoreState>() % 64, 0);

        let cores = new_per_core_array();
        assert_eq!(cores.len(), MAX_CORES);
        for (idx, core) in cores.iter().enumerate() {
            assert_eq!(usize::from(core.core_id), idx);
            assert!(!core.is_online());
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
    fn ap_online_handshake_and_timeout() {
        let mut core1 = PerCoreState::new(1);
        core1.configure(1, 0x0020_0000, 0x0020_1000);
        assert_eq!(core1.apic_id, 1);
        assert!(!core1.is_online());
        assert_eq!(
            wait_core_online(&core1, 16),
            Err(SmpError::StartupTimeout {
                core_id: 1,
                apic_id: 1
            })
        );

        ap_signal_online(&core1);
        assert!(core1.is_online());
        assert_eq!(wait_core_online(&core1, 1), Ok(()));
        assert_eq!(core1.record_timer_tick(), 1);
        assert_eq!(core1.record_timer_tick(), 2);
        assert_eq!(core1.timer_ticks(), 2);
    }

    #[test]
    fn nosmt_passes_when_htt_is_zero() {
        let res = verify_nosmt_with(|leaf, _sub| match leaf {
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
        assert_eq!(res, Ok(1));
    }

    #[test]
    fn nosmt_intel_leaf_b_and_1f_accept_smt1_and_reject_smt2() {
        for &topo_leaf in &[0x0B_u32, 0x1F_u32] {
            // SMT = 1 passes.
            let pass = verify_nosmt_with(|leaf, sub| match (leaf, sub) {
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
                    ecx: (2 << 8) | 1,
                    edx: 0,
                },
                _ => CpuidResult::default(),
            });
            assert_eq!(pass, Ok(1), "leaf {topo_leaf:#x} SMT=1 should pass");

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
                    ecx: (2 << 8) | 1,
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
            check_intel_topology_level(0, CPUID_TOPO_LEVEL_SMT << 8),
            Err(SmpError::AmbiguousTopology)
        );
        // Intel invalid sentinel with nonzero logical processors.
        assert_eq!(
            check_intel_topology_level(2, CPUID_TOPO_LEVEL_INVALID << 8),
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
                ebx: 1,
                ecx: 2 << 8, // core level forever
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
