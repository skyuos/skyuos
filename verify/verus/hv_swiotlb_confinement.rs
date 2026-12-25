//! Verus ghost model and proofs for `L0_SWIOTLB`-only shared-page confinement
//! under SEV-SNP RMP / `PVALIDATE` / `PSC` and TDX S-EPT / `MapGPA` /
//! `TDG.MEM.PAGE.ACCEPT` (`HV45-proof-swiotlb-kani`, design §3.3 Invariant 4
//! & §4.3).
//!
//! # Mirrored Source Commit & Files
//!
//! - Mirrored commit SHA: `8ff109e` (`main`) plus PR #133's pure-helper
//!   extractions (`verify_shared_range_against_validated_map`,
//!   `validate_map_gpa_against_validated_map`, `bounce_extent_frames_needed`,
//!   `bounce_extent_byte_bounds`).
//! - `crates/hv-abi/src/hypercall.rs` (`PAGE_SIZE`, `LARGE_PAGE_SIZE`)
//! - `crates/cvm-hv/src/partition_map.rs` (`HpaRange`, `StaticPartitionMap`,
//!   `MAX_PARTITIONS`, `HV_CODE_DATA_SIZE`, `SWIOTLB_DEFAULT_SIZE`, `MAX_HPA_END`)
//! - `crates/cvm-hv/src/page_table.rs` (`PTE_PRESENT`, `PTE_HUGE`, `PTE_ADDR_MASK`)
//! - `crates/cvm-hv/src/bounce_io.rs` (`is_hpa_range_in_swiotlb`,
//!   `swiotlb_contains_pfn`, `verify_swiotlb_disjoint`, `BounceArena`
//!   quarantine/zeroize-before-release lifecycle)
//! - `crates/cvm-hv/src/snp.rs` (`verify_shared_range_in_swiotlb`,
//!   `register_ghcb_gpa`, `msr_page_state_change`, `validate_boot_private_ram`,
//!   `submit_psc_batch`, `transition_range_to_shared`, `transition_range_to_private`)
//! - `crates/cvm-hv/src/tdx.rs` (`tdx_shared_gpa_bit`, `validate_map_gpa_request`,
//!   `accept_private_range_strict`, `tdx_boot_init`, `map_swiotlb_to_shared`,
//!   `reclaim_swiotlb_to_private`, `validate_pte_shared_bit_policy`)
//! - `docs/skyuos-design.md` §3.3 (Invariant 4: `L0_SWIOTLB` RMP/shared-GPA
//!   confinement) and §4.3 (verification matrix)
//!
//! The 32 architectural constants below are AST drift-checked against
//! `crates/cvm-hv` and `crates/hv-abi` by `scripts/run-verus.sh`; correspondence
//! of the hand-mirrored guard logic (`check_snp_shared_range`,
//! `check_tdx_map_gpa`, `check_pte_shared_bit_policy`, `check_psc_batch`) is by
//! manual inspection only.
//!
//! # Explicit Scope Limits
//!
//! 1. **Model-level correspondence:** Verus runs outside the workspace
//!    `Cargo.toml`, so no automated proof-to-Rust or hardware-instruction
//!    refinement link exists; only the mirrored constants are drift-checked
//!    automatically by `scripts/run-verus.sh`. Bounds/overflow/decoding checks
//!    on the real Rust functions are additionally covered by Kani harnesses in
//!    `crates/cvm-hv/src/tee_kani.rs`.
//! 2. **Hardware RMP / S-EPT semantics:** Models AMD SEV-SNP RMP validation
//!    (`PVALIDATE`), `PSC` transitions, and Intel TDX S-EPT acceptance
//!    (`TDG.MEM.PAGE.ACCEPT`) / `MapGPA` as frame-level sets (`accepted`,
//!    `shared`, `quarantined`). Hardware TLB shootdown, microcode correctness,
//!    and PSP/TDX-Module firmware bugs are out of scope.
//! 3. **Abstract byte contents / zeroization:** Models zeroization as a
//!    boolean precondition (`zeroize_ok`) blocking `ReleaseQuarantined` and
//!    `ShareRange` on failure; actual volatile byte scrubbing and L0 DMA
//!    hardware quiesce are abstracted.
//! 4. **Single-PTE policy:** `check_pte_shared_bit_policy` models the single-entry
//!    TDX policy (`tdx.rs::validate_pte_shared_bit_policy`); full 4-level
//!    `U/S = 1` leaf confinement belongs to `HV41` (`hv_pte_confinement.rs`).
//! 5. **Boot pre-validated launch range:** `step_boot_validate` abstracts
//!    `validate_boot_private_ram`'s optional `pre_validated_launch_range` skip
//!    to the clean case where all private regions start unaccepted and are
//!    strictly accepted at boot.
//! 6. **Proof hygiene:** Zero `assume`, `admit`, `external_body`, or `axiom`;
//!    zero Z3 warnings or trigger notes; all lemmas verify at default rlimit.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Mirrored architectural constants (drift-checked by scripts/run-verus.sh)
// ---------------------------------------------------------------------------

pub const PAGE_SIZE: u64 = 4096;
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const MAX_PARTITIONS: usize = 65;
pub const HV_CODE_DATA_SIZE: u64 = 8 * 1024 * 1024;
pub const SWIOTLB_DEFAULT_SIZE: u64 = 64 * 1024 * 1024;
pub const MAX_HPA_END: u64 = 1u64 << 52;
pub const SWIOTLB_FRAME_SIZE: u64 = 4096;
pub const SWIOTLB_MAX_FRAMES: usize = 16384;
pub const PTE_PRESENT: u64 = 1u64 << 0;
pub const PTE_HUGE: u64 = 1u64 << 7;
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
pub const PVALIDATE_OK: u32 = 0;
pub const PAGES_PER_2M: u64 = 512;
pub const GHCB_SHARED_BUF_SIZE: usize = 2032;
pub const MAX_PSC_ENTRIES: usize = 253;
pub const GHCB_MSR_INFO_MASK: u64 = 0xFFF;
pub const GHCB_MSR_CPUID_RESP: u64 = 0x005;
pub const GHCB_MSR_SNP_GPA_REGISTER_REQ: u64 = 0x012;
pub const GHCB_MSR_SNP_GPA_REGISTER_RESP: u64 = 0x013;
pub const GHCB_MSR_PAGE_STATE_CHANGE_REQ: u64 = 0x014;
pub const GHCB_MSR_PAGE_STATE_CHANGE_RESP: u64 = 0x015;
pub const SVM_VMGEXIT_PSC: u64 = 0x8000_0010;
pub const TDX_SUCCESS: u64 = 0;
pub const TDX_PAGE_ALREADY_ACCEPTED: u64 = 0x0000_0B0A_0000_0000;
pub const TDVMCALL_MAP_GPA: u64 = 0x10001;
pub const TDX_GPAW_48: u8 = 48;
pub const TDX_GPAW_52: u8 = 52;
pub const TDX_PAGE_LEVEL_4K: u64 = 0;
pub const TDX_PAGE_LEVEL_2M: u64 = 1;
pub const MAX_MAP_GPA_RETRIES: usize = 64;
pub const MAX_ACCEPT_BUSY_RETRIES: usize = 16;

// Private constant mirrored from tdx.rs (bits 20:13; bit 12 is PAT).
pub const HUGE_2M_RESERVED_MASK: u64 = 0x0000_0000_001F_E000;

// ---------------------------------------------------------------------------
// Spatial range & static partition map model (mirrors HpaRange / StaticPartitionMap)
// ---------------------------------------------------------------------------

pub struct HpaRangeSpec {
    pub base: nat,
    pub len: nat,
}

pub open spec fn range_end(r: HpaRangeSpec) -> nat {
    r.base + r.len
}

pub open spec fn range_valid_aligned(r: HpaRangeSpec, align: nat) -> bool {
    align > 0
        && r.len > 0
        && r.base % align == 0
        && r.len % align == 0
        && range_end(r) <= MAX_HPA_END as nat
}

pub open spec fn ranges_overlap(a: HpaRangeSpec, b: HpaRangeSpec) -> bool {
    a.len > 0 && b.len > 0 && a.base < range_end(b) && b.base < range_end(a)
}

pub open spec fn range_contains(outer: HpaRangeSpec, inner: HpaRangeSpec) -> bool {
    inner.len > 0
        && outer.len > 0
        && inner.base >= outer.base
        && range_end(inner) <= range_end(outer)
}

pub open spec fn frame_range(pfn: nat) -> HpaRangeSpec {
    HpaRangeSpec {
        base: pfn * (PAGE_SIZE as nat),
        len: PAGE_SIZE as nat,
    }
}

pub open spec fn pfn_in_range(r: HpaRangeSpec, pfn: nat) -> bool {
    range_contains(r, frame_range(pfn))
}

pub open spec fn range_pfns(base: nat, len: nat) -> spec_fn(nat) -> bool {
    |pfn: nat| pfn_in_range(HpaRangeSpec { base, len }, pfn)
}

pub struct StaticMapSpec {
    pub hv_reserved: HpaRangeSpec,
    pub swiotlb: HpaRangeSpec,
    pub pt_pool: HpaRangeSpec,
    /// Active partition slices: slot 0 is Partition 0 (`R_0`), slots `1..N` are agents (`R_1..R_N`).
    pub partitions: Seq<HpaRangeSpec>,
}

pub open spec fn map_wf(m: StaticMapSpec) -> bool {
    &&& range_valid_aligned(m.hv_reserved, LARGE_PAGE_SIZE as nat)
    &&& range_valid_aligned(m.swiotlb, LARGE_PAGE_SIZE as nat)
    &&& range_valid_aligned(m.pt_pool, LARGE_PAGE_SIZE as nat)
    &&& 1 <= m.partitions.len()
    &&& m.partitions.len() <= MAX_PARTITIONS
    &&& (forall|i: int| 0 <= i < m.partitions.len() ==>
            #[trigger] range_valid_aligned(m.partitions[i], LARGE_PAGE_SIZE as nat))
    // Pairwise disjointness across hv_reserved, swiotlb, pt_pool
    &&& !ranges_overlap(m.hv_reserved, m.swiotlb)
    &&& !ranges_overlap(m.hv_reserved, m.pt_pool)
    &&& !ranges_overlap(m.swiotlb, m.pt_pool)
    // Disjointness of every partition slice from hv_reserved, swiotlb, pt_pool
    &&& (forall|i: int| 0 <= i < m.partitions.len() ==> {
            &&& !ranges_overlap(m.hv_reserved, #[trigger] m.partitions[i])
            &&& !ranges_overlap(m.swiotlb, m.partitions[i])
            &&& !ranges_overlap(m.pt_pool, m.partitions[i])
        })
    // Pairwise disjointness among partitions R_0..R_N
    &&& (forall|i: int, j: int|
            0 <= i < m.partitions.len() && 0 <= j < m.partitions.len() && i != j ==>
                !ranges_overlap(#[trigger] m.partitions[i], #[trigger] m.partitions[j]))
}

pub open spec fn in_any_partition(m: StaticMapSpec, pfn: nat) -> bool {
    exists|i: int| 0 <= i < m.partitions.len() && pfn_in_range(#[trigger] m.partitions[i], pfn)
}

pub open spec fn in_private_region(m: StaticMapSpec, pfn: nat) -> bool {
    pfn_in_range(m.hv_reserved, pfn)
        || pfn_in_range(m.pt_pool, pfn)
        || in_any_partition(m, pfn)
}

pub open spec fn range_disjoint_from_private(m: StaticMapSpec, r: HpaRangeSpec) -> bool {
    &&& !ranges_overlap(r, m.hv_reserved)
    &&& !ranges_overlap(r, m.pt_pool)
    &&& (forall|i: int| 0 <= i < m.partitions.len() ==>
            !ranges_overlap(r, #[trigger] m.partitions[i]))
}

pub proof fn lemma_contains_implies_no_overlap(
    outer: HpaRangeSpec,
    inner: HpaRangeSpec,
    other: HpaRangeSpec,
)
    requires
        range_contains(outer, inner),
        !ranges_overlap(outer, other),
    ensures
        !ranges_overlap(inner, other),
{
}

pub proof fn lemma_swiotlb_pfn_not_private(m: StaticMapSpec, pfn: nat)
    requires
        map_wf(m),
        pfn_in_range(m.swiotlb, pfn),
    ensures
        !in_private_region(m, pfn),
{
    let fr = frame_range(pfn);
    lemma_contains_implies_no_overlap(m.swiotlb, fr, m.hv_reserved);
    lemma_contains_implies_no_overlap(m.swiotlb, fr, m.pt_pool);
    assert forall|i: int| 0 <= i < m.partitions.len() implies !pfn_in_range(#[trigger] m.partitions[i], pfn) by {
        lemma_contains_implies_no_overlap(m.swiotlb, fr, m.partitions[i]);
        if pfn_in_range(m.partitions[i], pfn) {
            assert(ranges_overlap(fr, m.partitions[i]));
        }
    };
}

pub proof fn lemma_subrange_of_swiotlb_disjoint_from_private(m: StaticMapSpec, r: HpaRangeSpec)
    requires
        map_wf(m),
        range_contains(m.swiotlb, r),
    ensures
        range_disjoint_from_private(m, r),
{
    lemma_contains_implies_no_overlap(m.swiotlb, r, m.hv_reserved);
    lemma_contains_implies_no_overlap(m.swiotlb, r, m.pt_pool);
    assert forall|i: int| 0 <= i < m.partitions.len() implies !ranges_overlap(r, #[trigger] m.partitions[i]) by {
        lemma_contains_implies_no_overlap(m.swiotlb, r, m.partitions[i]);
    };
}

// ---------------------------------------------------------------------------
// Production guard models (SNP & TDX)
// ---------------------------------------------------------------------------

pub open spec fn is_valid_shared_gpa_bit(shared_bit: u64) -> bool {
    shared_bit == (1u64 << 47) || shared_bit == (1u64 << 51)
}

/// Mirrors `snp.rs::verify_shared_range_in_swiotlb`.
pub open spec fn check_snp_shared_range(m: StaticMapSpec, base: u64, len: u64) -> bool {
    let r = HpaRangeSpec { base: base as nat, len: len as nat };
    &&& map_wf(m)
    &&& len > 0
    &&& (base as nat) + (len as nat) <= (u64::MAX as nat)
    &&& (base as nat) + (len as nat) <= (MAX_HPA_END as nat)
    &&& (base as nat) % (PAGE_SIZE as nat) == 0
    &&& (len as nat) % (PAGE_SIZE as nat) == 0
    &&& range_contains(m.swiotlb, r)
    &&& range_disjoint_from_private(m, r)
}

/// Mirrors `snp.rs::register_ghcb_gpa`.
pub open spec fn check_ghcb_register(m: StaticMapSpec, ghcb_gpa: u64) -> bool {
    &&& ghcb_gpa != 0
    &&& ghcb_gpa < MAX_HPA_END
    &&& (ghcb_gpa as nat) % (PAGE_SIZE as nat) == 0
    &&& check_snp_shared_range(m, ghcb_gpa, PAGE_SIZE)
}

/// Mirrors `tdx.rs::validate_map_gpa_request`.
pub open spec fn check_tdx_map_gpa(
    m: StaticMapSpec,
    shared_bit: u64,
    raw_gpa: u64,
    len: u64,
    to_shared: bool,
) -> Option<u64> {
    if !is_valid_shared_gpa_bit(shared_bit) || !map_wf(m) {
        None
    } else if ((raw_gpa & shared_bit) != 0) != to_shared {
        None
    } else {
        let base = raw_gpa & !shared_bit;
        let r = HpaRangeSpec { base: base as nat, len: len as nat };
        if len == 0
            || (base as nat) % (PAGE_SIZE as nat) != 0
            || (len as nat) % (PAGE_SIZE as nat) != 0
            || (base as nat) + (len as nat) > (u64::MAX as nat)
            || (base as nat) + (len as nat) > (shared_bit as nat)
            || !range_contains(m.swiotlb, r)
            || !range_disjoint_from_private(m, r)
        {
            None
        } else {
            Some(base)
        }
    }
}

/// Mirrors `snp.rs::SnpPageStateEntry` validated inside `submit_psc_batch`.
pub struct PscEntrySpec {
    pub cur_page: u16,
    pub gfn: u64,
    pub op_valid: bool,
    pub is_2m: bool,
    pub upper_reserved_zero: bool,
}

pub open spec fn check_psc_entry(m: StaticMapSpec, e: PscEntrySpec) -> bool {
    let gpa: u64 = (e.gfn * PAGE_SIZE) as u64;
    let len: u64 = if e.is_2m { LARGE_PAGE_SIZE } else { PAGE_SIZE };
    &&& e.cur_page == 0
    &&& e.upper_reserved_zero
    &&& e.op_valid
    &&& (e.gfn as nat) * (PAGE_SIZE as nat) <= (u64::MAX as nat)
    &&& (gpa as nat) % (len as nat) == 0
    &&& check_snp_shared_range(m, gpa, len)
}

pub open spec fn check_psc_batch(
    m: StaticMapSpec,
    ghcb_gpa: u64,
    entries: Seq<PscEntrySpec>,
) -> bool {
    &&& entries.len() <= MAX_PSC_ENTRIES
    &&& (entries.len() == 0
        || (check_snp_shared_range(m, ghcb_gpa, PAGE_SIZE)
            && forall|i: int| 0 <= i < entries.len() ==> check_psc_entry(m, #[trigger] entries[i])))
}

/// Mirrors `tdx.rs::validate_pte_shared_bit_policy`.
pub open spec fn check_pte_shared_bit_policy(
    pte: u64,
    shared_bit: u64,
    swiotlb: HpaRangeSpec,
    level: u8,
) -> bool {
    if !is_valid_shared_gpa_bit(shared_bit) || level == 0 || level > 4 {
        false
    } else if (pte & PTE_PRESENT) == 0 {
        true
    } else {
        let is_huge = (pte & PTE_HUGE) != 0;
        if (level == 3 || level == 4) && is_huge {
            false
        } else if level == 3 || level == 4 || (level == 2 && !is_huge) {
            // Intermediate entry: must never set shared_bit or bits >= shared_bit
            (pte & PTE_ADDR_MASK) < shared_bit
        } else if level == 2 {
            // 2 MiB huge leaf
            if (pte & HUGE_2M_RESERVED_MASK) != 0 {
                false
            } else {
                let base_with_shared = (pte & PTE_ADDR_MASK) & !((LARGE_PAGE_SIZE - 1) as u64);
                if (pte & shared_bit) == 0 {
                    base_with_shared < shared_bit
                } else {
                    let phys = base_with_shared & !shared_bit;
                    phys < shared_bit
                        && range_contains(
                            swiotlb,
                            HpaRangeSpec { base: phys as nat, len: LARGE_PAGE_SIZE as nat },
                        )
                }
            }
        } else {
            // level == 1: 4 KiB leaf
            let phys_masked = pte & PTE_ADDR_MASK;
            if (pte & shared_bit) == 0 {
                phys_masked < shared_bit
            } else {
                let phys = phys_masked & !shared_bit;
                phys < shared_bit
                    && range_contains(
                        swiotlb,
                        HpaRangeSpec { base: phys as nat, len: PAGE_SIZE as nat },
                    )
            }
        }
    }
}

/// Core theorem for `tdx.rs::validate_pte_shared_bit_policy`: any present
/// entry carrying `shared_bit` that passes policy validation is necessarily a
/// leaf (4 KiB or 2 MiB) pointing strictly inside `L0_SWIOTLB`, and therefore
/// disjoint from every private region.
pub proof fn theorem_pte_shared_confined_to_swiotlb(
    m: StaticMapSpec,
    pte: u64,
    shared_bit: u64,
    level: u8,
)
    requires
        map_wf(m),
        check_pte_shared_bit_policy(pte, shared_bit, m.swiotlb, level),
        (pte & PTE_PRESENT) != 0,
        (pte & shared_bit) != 0,
    ensures
        level == 1 || (level == 2 && (pte & PTE_HUGE) != 0),
        ({
            let size: nat = if level == 2 { LARGE_PAGE_SIZE as nat } else { PAGE_SIZE as nat };
            let phys: nat = if level == 2 {
                (((pte & PTE_ADDR_MASK) & !((LARGE_PAGE_SIZE - 1) as u64)) & !shared_bit) as nat
            } else {
                ((pte & PTE_ADDR_MASK) & !shared_bit) as nat
            };
            &&& range_contains(m.swiotlb, HpaRangeSpec { base: phys, len: size })
            &&& range_disjoint_from_private(m, HpaRangeSpec { base: phys, len: size })
        }),
{
    assert(is_valid_shared_gpa_bit(shared_bit));
    // Prove intermediate entries cannot pass when shared_bit is set because
    // shared_bit is in PTE_ADDR_MASK (bits 47 or 51).
    let addr_bits = pte & PTE_ADDR_MASK;
    assert((shared_bit & PTE_ADDR_MASK) == shared_bit) by (bit_vector)
        requires shared_bit == (1u64 << 47) || shared_bit == (1u64 << 51);
    assert(addr_bits >= shared_bit) by (bit_vector)
        requires
            (pte & shared_bit) != 0,
            shared_bit == (1u64 << 47) || shared_bit == (1u64 << 51),
            addr_bits == (pte & 0x000F_FFFF_FFFF_F000);
    assert(level == 1 || (level == 2 && (pte & PTE_HUGE) != 0));
    let size: nat = if level == 2 { LARGE_PAGE_SIZE as nat } else { PAGE_SIZE as nat };
    let phys: nat = if level == 2 {
        (((pte & PTE_ADDR_MASK) & !((LARGE_PAGE_SIZE - 1) as u64)) & !shared_bit) as nat
    } else {
        ((pte & PTE_ADDR_MASK) & !shared_bit) as nat
    };
    lemma_subrange_of_swiotlb_disjoint_from_private(m, HpaRangeSpec { base: phys, len: size });
}

// ---------------------------------------------------------------------------
// Hardware TEE memory state machine (SEV-SNP RMP & TDX S-EPT)
// ---------------------------------------------------------------------------

pub enum TeeBackend {
    Snp,
    Tdx,
}

pub open spec fn set_empty() -> spec_fn(nat) -> bool {
    |_pfn: nat| false
}

pub open spec fn set_union(a: spec_fn(nat) -> bool, b: spec_fn(nat) -> bool) -> spec_fn(nat) -> bool {
    |pfn: nat| a(pfn) || b(pfn)
}

pub open spec fn set_diff(a: spec_fn(nat) -> bool, b: spec_fn(nat) -> bool) -> spec_fn(nat) -> bool {
    |pfn: nat| a(pfn) && !b(pfn)
}

pub struct TeeMemState {
    pub map: StaticMapSpec,
    pub backend: TeeBackend,
    pub shared_bit: u64,
    pub boot_done: bool,
    /// Validated encrypted private PFNs (RMP Validated=1 or TDX accepted).
    pub accepted: spec_fn(nat) -> bool,
    /// PFNs carrying the SEV-SNP shared RMP attribute or TDX shared-GPA bit.
    pub shared: spec_fn(nat) -> bool,
    /// Quarantined PFNs (failed/mid-transition/unzeroed); blocked from sharing.
    pub quarantined: spec_fn(nat) -> bool,
    /// Registered SNP GHCB page PFN (must stay inside `L0_SWIOTLB`).
    pub ghcb_pfn: Option<nat>,
}

pub open spec fn is_accepted(s: TeeMemState, pfn: nat) -> bool {
    (s.accepted)(pfn)
}

pub open spec fn is_shared(s: TeeMemState, pfn: nat) -> bool {
    (s.shared)(pfn)
}

pub open spec fn is_quarantined(s: TeeMemState, pfn: nat) -> bool {
    (s.quarantined)(pfn)
}

/// Core §3.3 Invariant 4: only `L0_SWIOTLB` PFNs ever appear in `shared`.
pub open spec fn swiotlb_only_shared(s: TeeMemState) -> bool {
    forall|pfn: nat| #[trigger] is_shared(s, pfn) ==> pfn_in_range(s.map.swiotlb, pfn)
}

pub open spec fn inv(s: TeeMemState) -> bool {
    &&& map_wf(s.map)
    &&& (s.backend == TeeBackend::Tdx ==> is_valid_shared_gpa_bit(s.shared_bit))
    &&& swiotlb_only_shared(s)
    // Mutual exclusion: no PFN is simultaneously private-accepted and shared.
    &&& (forall|pfn: nat| #[trigger] is_shared(s, pfn) ==> !is_accepted(s, pfn))
    // Quarantined PFNs are never simultaneously accepted private.
    &&& (forall|pfn: nat| #[trigger] is_quarantined(s, pfn) ==> !is_accepted(s, pfn))
    // GHCB page (when registered) stays strictly inside L0_SWIOTLB.
    &&& (match s.ghcb_pfn {
            Some(g) => pfn_in_range(s.map.swiotlb, g),
            None => true,
        })
    // Post-boot private coverage: every private frame is accepted, unshared, and unquarantined.
    &&& (s.boot_done ==> forall|pfn: nat| #[trigger] in_private_region(s.map, pfn) ==> {
            &&& is_accepted(s, pfn)
            &&& !is_shared(s, pfn)
            &&& !is_quarantined(s, pfn)
        })
}

pub open spec fn init_state(
    map: StaticMapSpec,
    backend: TeeBackend,
    shared_bit: u64,
) -> Option<TeeMemState> {
    if !map_wf(map) {
        None
    } else if backend == TeeBackend::Tdx && !is_valid_shared_gpa_bit(shared_bit) {
        None
    } else {
        Some(TeeMemState {
            map,
            backend,
            shared_bit,
            boot_done: false,
            accepted: set_empty(),
            shared: set_empty(),
            quarantined: set_empty(),
            ghcb_pfn: None,
        })
    }
}

pub proof fn lemma_init_preserves_inv(
    map: StaticMapSpec,
    backend: TeeBackend,
    shared_bit: u64,
)
    ensures
        match init_state(map, backend, shared_bit) {
            Some(s) => inv(s),
            None => true,
        },
{
}

pub proof fn lemma_inv_implies_no_private_shared(s: TeeMemState, pfn: nat)
    requires
        inv(s),
        in_private_region(s.map, pfn),
    ensures
        !is_shared(s, pfn),
{
    if is_shared(s, pfn) {
        lemma_swiotlb_pfn_not_private(s.map, pfn);
    }
}

// ---------------------------------------------------------------------------
// State-machine actions and transition functions
// ---------------------------------------------------------------------------

pub enum TeeAction {
    /// Boot-time validation of `hv_reserved`, `pt_pool`, and all active `R_0..R_N`.
    /// Rejects if any private frame is already accepted (strict accept / `CF=1`).
    BootValidatePrivate,
    /// SNP `register_ghcb_gpa`.
    RegisterGhcb { ghcb_gpa: u64 },
    /// `Private -> Shared` (SNP `PSC(Shared)` or TDX `MapGPA(to_shared=true)`).
    ShareRange { raw_gpa: u64, len: u64, zeroize_ok: bool },
    /// `Shared -> Private` with strict accept (rejects already-accepted).
    ReclaimToPrivate { raw_gpa: u64, len: u64, l0_already_accepted: bool, zeroize_ok: bool },
    /// Quarantine an `L0_SWIOTLB` range after reset/timeout/failed transition.
    QuarantineSwiotlb { base: u64, len: u64 },
    /// Release a quarantined `L0_SWIOTLB` range once upstream DMA quiesced and zeroized.
    ReleaseQuarantined { base: u64, len: u64, zeroize_ok: bool },
    /// SNP `submit_psc_batch` pre-flight check (enforces `check_psc_batch`).
    ValidatePscBatch { ghcb_gpa: u64, entries: Seq<PscEntrySpec> },
}

pub open spec fn all_private_pfns(m: StaticMapSpec) -> spec_fn(nat) -> bool {
    |pfn: nat| in_private_region(m, pfn)
}

pub open spec fn validate_share_request(s: TeeMemState, raw_gpa: u64, len: u64) -> Option<u64> {
    match s.backend {
        TeeBackend::Snp => {
            if check_snp_shared_range(s.map, raw_gpa, len) {
                Some(raw_gpa)
            } else {
                None
            }
        }
        TeeBackend::Tdx => check_tdx_map_gpa(s.map, s.shared_bit, raw_gpa, len, true),
    }
}

pub open spec fn validate_reclaim_request(s: TeeMemState, raw_gpa: u64, len: u64) -> Option<u64> {
    match s.backend {
        TeeBackend::Snp => {
            if check_snp_shared_range(s.map, raw_gpa, len) {
                Some(raw_gpa)
            } else {
                None
            }
        }
        TeeBackend::Tdx => check_tdx_map_gpa(s.map, s.shared_bit, raw_gpa, len, false),
    }
}

pub open spec fn step_boot_validate(s: TeeMemState) -> Option<TeeMemState> {
    let priv_pfns = all_private_pfns(s.map);
    if s.boot_done {
        None
    } else if exists|pfn: nat| #[trigger] in_private_region(s.map, pfn) && is_accepted(s, pfn) {
        // Strict boot accept rejects already-accepted private pages.
        None
    } else if exists|pfn: nat| #[trigger] in_private_region(s.map, pfn) && is_quarantined(s, pfn) {
        None
    } else {
        Some(TeeMemState {
            accepted: set_union(s.accepted, priv_pfns),
            boot_done: true,
            ..s
        })
    }
}

pub open spec fn step_register_ghcb(s: TeeMemState, ghcb_gpa: u64) -> Option<TeeMemState> {
    if s.backend != TeeBackend::Snp || !check_ghcb_register(s.map, ghcb_gpa) {
        None
    } else {
        Some(TeeMemState {
            ghcb_pfn: Some((ghcb_gpa as nat) / (PAGE_SIZE as nat)),
            ..s
        })
    }
}

pub open spec fn step_share_range(
    s: TeeMemState,
    raw_gpa: u64,
    len: u64,
    zeroize_ok: bool,
) -> Option<TeeMemState> {
    if !zeroize_ok {
        // SNP transition_range_to_shared zeroizes before exposing to L0.
        None
    } else {
        match validate_share_request(s, raw_gpa, len) {
            None => None,
            Some(base) => {
                let target = range_pfns(base as nat, len as nat);
                let target_r = HpaRangeSpec { base: base as nat, len: len as nat };
                if exists|pfn: nat| #[trigger] pfn_in_range(target_r, pfn) && is_quarantined(s, pfn) {
                    // Quarantined L0_SWIOTLB extents cannot be re-shared until quiesced+zeroized.
                    None
                } else {
                    Some(TeeMemState {
                        accepted: set_diff(s.accepted, target),
                        shared: set_union(s.shared, target),
                        ..s
                    })
                }
            }
        }
    }
}

pub open spec fn step_reclaim_to_private(
    s: TeeMemState,
    raw_gpa: u64,
    len: u64,
    l0_already_accepted: bool,
    zeroize_ok: bool,
) -> Option<TeeMemState> {
    match validate_reclaim_request(s, raw_gpa, len) {
        None => None,
        Some(base) => {
            if l0_already_accepted || !zeroize_ok {
                // Strict accept rejects hostile L0 claiming TDX_PAGE_ALREADY_ACCEPTED
                // or PVALIDATE CF=1; failed zeroize also refuses to mark pages private.
                None
            } else {
                let target = range_pfns(base as nat, len as nat);
                Some(TeeMemState {
                    shared: set_diff(s.shared, target),
                    quarantined: set_diff(s.quarantined, target),
                    accepted: set_union(s.accepted, target),
                    ..s
                })
            }
        }
    }
}

pub open spec fn step_quarantine_swiotlb(
    s: TeeMemState,
    base: u64,
    len: u64,
) -> Option<TeeMemState> {
    if !check_snp_shared_range(s.map, base, len) {
        None
    } else {
        let target = range_pfns(base as nat, len as nat);
        Some(TeeMemState {
            accepted: set_diff(s.accepted, target),
            quarantined: set_union(s.quarantined, target),
            ..s
        })
    }
}

pub open spec fn step_release_quarantined(
    s: TeeMemState,
    base: u64,
    len: u64,
    zeroize_ok: bool,
) -> Option<TeeMemState> {
    if !zeroize_ok || !check_snp_shared_range(s.map, base, len) {
        None
    } else {
        let target = range_pfns(base as nat, len as nat);
        Some(TeeMemState {
            quarantined: set_diff(s.quarantined, target),
            ..s
        })
    }
}

pub open spec fn step_validate_psc_batch(
    s: TeeMemState,
    ghcb_gpa: u64,
    entries: Seq<PscEntrySpec>,
) -> Option<TeeMemState> {
    if s.backend != TeeBackend::Snp || !check_psc_batch(s.map, ghcb_gpa, entries) {
        None
    } else {
        Some(s)
    }
}

pub open spec fn step(s: TeeMemState, act: TeeAction) -> Option<TeeMemState> {
    match act {
        TeeAction::BootValidatePrivate => step_boot_validate(s),
        TeeAction::RegisterGhcb { ghcb_gpa } => step_register_ghcb(s, ghcb_gpa),
        TeeAction::ShareRange { raw_gpa, len, zeroize_ok } =>
            step_share_range(s, raw_gpa, len, zeroize_ok),
        TeeAction::ReclaimToPrivate { raw_gpa, len, l0_already_accepted, zeroize_ok } =>
            step_reclaim_to_private(s, raw_gpa, len, l0_already_accepted, zeroize_ok),
        TeeAction::QuarantineSwiotlb { base, len } =>
            step_quarantine_swiotlb(s, base, len),
        TeeAction::ReleaseQuarantined { base, len, zeroize_ok } =>
            step_release_quarantined(s, base, len, zeroize_ok),
        TeeAction::ValidatePscBatch { ghcb_gpa, entries } =>
            step_validate_psc_batch(s, ghcb_gpa, entries),
    }
}

// ---------------------------------------------------------------------------
// Inductive preservation theorem
// ---------------------------------------------------------------------------

// Note: we use `is_accepted` / `is_shared` / `is_quarantined` with explicit
// triggers, and prove exact bit-shift values via `by (bit_vector)`.

pub proof fn lemma_max_hpa_end_val()
    ensures
        MAX_HPA_END == 0x0010_0000_0000_0000u64,
        (1u64 << 47) == 0x0000_8000_0000_0000u64,
        (1u64 << 51) == 0x0008_0000_0000_0000u64,
        (1u64 << 46) == 0x0000_4000_0000_0000u64,
        PTE_PRESENT == 1u64,
        PTE_HUGE == 128u64,
{
    assert((1u64 << 52) == 0x0010_0000_0000_0000u64) by (bit_vector);
    assert((1u64 << 47) == 0x0000_8000_0000_0000u64) by (bit_vector);
    assert((1u64 << 51) == 0x0008_0000_0000_0000u64) by (bit_vector);
    assert((1u64 << 46) == 0x0000_4000_0000_0000u64) by (bit_vector);
    assert((1u64 << 0) == 1u64) by (bit_vector);
    assert((1u64 << 7) == 128u64) by (bit_vector);
}

pub proof fn lemma_target_subset_swiotlb(m: StaticMapSpec, base: u64, len: u64, pfn: nat)
    requires
        range_contains(m.swiotlb, HpaRangeSpec { base: base as nat, len: len as nat }),
        (range_pfns(base as nat, len as nat))(pfn),
    ensures
        pfn_in_range(m.swiotlb, pfn),
{
}

pub proof fn lemma_step_preserves_inv(s: TeeMemState, act: TeeAction)
    requires
        inv(s),
    ensures
        match step(s, act) {
            Some(s2) => inv(s2),
            None => true,
        },
{
    match act {
        TeeAction::BootValidatePrivate => {
            if let Some(s2) = step_boot_validate(s) {
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    assert(is_shared(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_shared(s, pfn));
                    assert(pfn_in_range(s.map.swiotlb, pfn));
                    if in_private_region(s.map, pfn) {
                        lemma_swiotlb_pfn_not_private(s.map, pfn);
                    }
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_quarantined(s, pfn));
                    assert(!in_private_region(s.map, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    assert(is_accepted(s2, pfn));
                    if is_shared(s, pfn) {
                        lemma_swiotlb_pfn_not_private(s.map, pfn);
                    }
                    assert(!is_shared(s2, pfn));
                    assert(!is_quarantined(s2, pfn));
                };
            }
        }
        TeeAction::RegisterGhcb { ghcb_gpa } => {
            if let Some(s2) = step_register_ghcb(s, ghcb_gpa) {
                let g: nat = (ghcb_gpa as nat) / (PAGE_SIZE as nat);
                assert(g * (PAGE_SIZE as nat) == ghcb_gpa as nat);
                assert(pfn_in_range(s.map.swiotlb, g));
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    assert(is_shared(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_shared(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_quarantined(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) && s2.boot_done implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    assert(is_accepted(s, pfn));
                    assert(!is_shared(s, pfn));
                    assert(!is_quarantined(s, pfn));
                };
            }
        }
        TeeAction::ShareRange { raw_gpa, len, zeroize_ok } => {
            if let Some(s2) = step_share_range(s, raw_gpa, len, zeroize_ok) {
                let base = validate_share_request(s, raw_gpa, len).unwrap();
                let r = HpaRangeSpec { base: base as nat, len: len as nat };
                assert(range_contains(s.map.swiotlb, r));
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    if is_shared(s, pfn) {
                        assert(pfn_in_range(s.map.swiotlb, pfn));
                    } else {
                        assert(pfn_in_range(r, pfn));
                        lemma_target_subset_swiotlb(s.map, base, len, pfn);
                    }
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    if is_shared(s, pfn) {
                        assert(!is_accepted(s, pfn));
                    } else {
                        assert(pfn_in_range(r, pfn));
                    }
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_quarantined(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) && s2.boot_done implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    if pfn_in_range(r, pfn) {
                        lemma_target_subset_swiotlb(s.map, base, len, pfn);
                        lemma_swiotlb_pfn_not_private(s.map, pfn);
                    }
                };
            }
        }
        TeeAction::ReclaimToPrivate { raw_gpa, len, l0_already_accepted, zeroize_ok } => {
            if let Some(s2) = step_reclaim_to_private(s, raw_gpa, len, l0_already_accepted, zeroize_ok) {
                let base = validate_reclaim_request(s, raw_gpa, len).unwrap();
                let r = HpaRangeSpec { base: base as nat, len: len as nat };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    assert(is_shared(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_shared(s, pfn));
                    assert(!pfn_in_range(r, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_quarantined(s, pfn));
                    assert(!pfn_in_range(r, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) && s2.boot_done implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    assert(is_accepted(s, pfn));
                    assert(!is_shared(s, pfn));
                    assert(!is_quarantined(s, pfn));
                };
            }
        }
        TeeAction::QuarantineSwiotlb { base, len } => {
            if let Some(s2) = step_quarantine_swiotlb(s, base, len) {
                let r = HpaRangeSpec { base: base as nat, len: len as nat };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    assert(is_shared(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_shared(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    if is_quarantined(s, pfn) {
                        assert(!is_accepted(s, pfn));
                    } else {
                        assert(pfn_in_range(r, pfn));
                    }
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) && s2.boot_done implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    if pfn_in_range(r, pfn) {
                        lemma_target_subset_swiotlb(s.map, base, len, pfn);
                        lemma_swiotlb_pfn_not_private(s.map, pfn);
                    }
                };
            }
        }
        TeeAction::ReleaseQuarantined { base, len, zeroize_ok } => {
            if let Some(s2) = step_release_quarantined(s, base, len, zeroize_ok) {
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies pfn_in_range(s2.map.swiotlb, pfn) by {
                    assert(is_shared(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_shared(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_shared(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] is_quarantined(s2, pfn) implies !is_accepted(s2, pfn) by {
                    assert(is_quarantined(s, pfn));
                    assert(!is_accepted(s, pfn));
                };
                assert forall|pfn: nat| #[trigger] in_private_region(s2.map, pfn) && s2.boot_done implies {
                    &&& is_accepted(s2, pfn)
                    &&& !is_shared(s2, pfn)
                    &&& !is_quarantined(s2, pfn)
                } by {
                    assert(is_accepted(s, pfn));
                    assert(!is_shared(s, pfn));
                    assert(!is_quarantined(s, pfn));
                };
            }
        }
        TeeAction::ValidatePscBatch { ghcb_gpa, entries } => {
            let _ = step_validate_psc_batch(s, ghcb_gpa, entries);
        }
    }
}

pub open spec fn reachable_trace(
    s0: TeeMemState,
    acts: Seq<TeeAction>,
    sn: TeeMemState,
) -> bool
    decreases acts.len(),
{
    if acts.len() == 0 {
        sn == s0
    } else {
        match step(s0, acts[0]) {
            Some(smid) => reachable_trace(smid, acts.subrange(1, acts.len() as int), sn),
            None => false,
        }
    }
}

/// Main inductive safety theorem: along any finite sequence of transitions from
/// a valid initial state, only `L0_SWIOTLB` frames ever hold the shared attribute,
/// no private frame is ever shared, and post-boot all private frames stay accepted.
pub proof fn theorem_trace_swiotlb_confinement(
    s0: TeeMemState,
    acts: Seq<TeeAction>,
    sn: TeeMemState,
)
    requires
        inv(s0),
        reachable_trace(s0, acts, sn),
    ensures
        inv(sn),
        swiotlb_only_shared(sn),
        forall|pfn: nat| #[trigger] in_private_region(sn.map, pfn) ==> !is_shared(sn, pfn),
    decreases acts.len(),
{
    if acts.len() > 0 {
        let smid = step(s0, acts[0]).unwrap();
        lemma_step_preserves_inv(s0, acts[0]);
        theorem_trace_swiotlb_confinement(smid, acts.subrange(1, acts.len() as int), sn);
    }
    assert forall|pfn: nat| #[trigger] in_private_region(sn.map, pfn) implies !is_shared(sn, pfn) by {
        lemma_inv_implies_no_private_shared(sn, pfn);
    };
}

/// Rejection theorem: any share request overlapping `hv_reserved`, `pt_pool`, or
/// any active partition slice `R_i` is unconditionally rejected on both SNP and TDX.
pub proof fn theorem_share_rejects_private_overlap(
    s: TeeMemState,
    raw_gpa: u64,
    len: u64,
    zeroize_ok: bool,
)
    requires
        inv(s),
        ({
            let base = if s.backend == TeeBackend::Tdx { raw_gpa & !s.shared_bit } else { raw_gpa };
            let r = HpaRangeSpec { base: base as nat, len: len as nat };
            ranges_overlap(r, s.map.hv_reserved)
                || ranges_overlap(r, s.map.pt_pool)
                || exists|i: int| 0 <= i < s.map.partitions.len()
                    && ranges_overlap(r, #[trigger] s.map.partitions[i])
        }),
    ensures
        step_share_range(s, raw_gpa, len, zeroize_ok).is_none(),
{
    match s.backend {
        TeeBackend::Snp => {
            assert(!check_snp_shared_range(s.map, raw_gpa, len));
        }
        TeeBackend::Tdx => {
            assert(check_tdx_map_gpa(s.map, s.shared_bit, raw_gpa, len, true).is_none());
        }
    }
}

// ---------------------------------------------------------------------------
// Non-vacuity positive and negative witnesses
// ---------------------------------------------------------------------------

pub open spec fn witness_map() -> StaticMapSpec {
    // 8 MiB hv_reserved @ 0x0020_0000
    // 64 MiB L0_SWIOTLB @ 0x00A0_0000
    // 8 MiB pt_pool @ 0x04A0_0000
    // 16 MiB R_0 @ 0x0520_0000
    // 16 MiB R_1 @ 0x0620_0000
    StaticMapSpec {
        hv_reserved: HpaRangeSpec { base: 0x0020_0000, len: 0x0080_0000 },
        swiotlb: HpaRangeSpec { base: 0x00A0_0000, len: 0x0400_0000 },
        pt_pool: HpaRangeSpec { base: 0x04A0_0000, len: 0x0080_0000 },
        partitions: seq![
            HpaRangeSpec { base: 0x0520_0000, len: 0x0100_0000 },
            HpaRangeSpec { base: 0x0620_0000, len: 0x0100_0000 },
        ],
    }
}

pub proof fn lemma_witness_map_wf()
    ensures
        map_wf(witness_map()),
{
    lemma_max_hpa_end_val();
    let m = witness_map();
    assert(m.partitions.len() == 2);
    assert(range_valid_aligned(m.hv_reserved, LARGE_PAGE_SIZE as nat));
    assert(range_valid_aligned(m.swiotlb, LARGE_PAGE_SIZE as nat));
    assert(range_valid_aligned(m.pt_pool, LARGE_PAGE_SIZE as nat));
    assert(range_valid_aligned(m.partitions[0], LARGE_PAGE_SIZE as nat));
    assert(range_valid_aligned(m.partitions[1], LARGE_PAGE_SIZE as nat));
}

/// Positive & negative witnesses for SEV-SNP boot, GHCB registration, share,
/// strict reclaim, and hostile rejections.
pub proof fn lemma_witness_snp_lifecycle()
{
    lemma_max_hpa_end_val();
    lemma_witness_map_wf();
    let m = witness_map();
    let s0 = init_state(m, TeeBackend::Snp, 0).unwrap();
    assert(inv(s0));

    // Boot validate succeeds, accepts hv_reserved/pt_pool/R_0/R_1, excludes L0_SWIOTLB.
    let s1 = step_boot_validate(s0).unwrap();
    lemma_step_preserves_inv(s0, TeeAction::BootValidatePrivate);
    assert(s1.boot_done);
    let r0_pfn: nat = 0x0520_0000nat / 4096nat;
    assert(pfn_in_range(m.partitions[0], r0_pfn));
    assert(is_accepted(s1, r0_pfn));
    assert(!is_shared(s1, r0_pfn));

    // Register GHCB page inside L0_SWIOTLB succeeds.
    let ghcb_gpa: u64 = 0x00A0_0000;
    let s2 = step_register_ghcb(s1, ghcb_gpa).unwrap();
    assert(s2.ghcb_pfn == Some(0x00A0_0000nat / 4096nat));

    // Negative: GHCB inside R_0 is rejected.
    assert(step_register_ghcb(s1, 0x0520_0000).is_none());

    // Positive: share 2 MiB extent strictly inside L0_SWIOTLB.
    let share_gpa: u64 = 0x00C0_0000;
    let share_len: u64 = 0x0020_0000;
    let share_pfn: nat = 0x00C0_0000nat / 4096nat;
    let s3 = step_share_range(s2, share_gpa, share_len, true).unwrap();
    lemma_step_preserves_inv(s2, TeeAction::ShareRange { raw_gpa: share_gpa, len: share_len, zeroize_ok: true });
    assert(is_shared(s3, share_pfn));

    // Negative: share overlapping hv_reserved, pt_pool, R_0, R_1 rejected.
    assert(step_share_range(s2, 0x0020_0000, 0x1000, true).is_none());
    assert(step_share_range(s2, 0x04A0_0000, 0x1000, true).is_none());
    assert(step_share_range(s2, 0x0520_0000, 0x1000, true).is_none());
    assert(step_share_range(s2, 0x0620_0000, 0x1000, true).is_none());

    // Negative: straddling boundary, overflow, empty, unaligned, failed zeroize.
    assert(step_share_range(s2, 0x049F_F000, 0x2000, true).is_none());
    assert(step_share_range(s2, 0xFFFF_FFFF_FFFF_F000, 0x2000, true).is_none());
    assert(step_share_range(s2, 0x00C0_0000, 0, true).is_none());
    assert(step_share_range(s2, 0x00C0_0001, 0x1000, true).is_none());
    assert(step_share_range(s2, share_gpa, share_len, false).is_none());

    // Negative: strict reclaim rejects hostile L0 claiming already-accepted.
    assert(step_reclaim_to_private(s3, share_gpa, share_len, true, true).is_none());

    // Positive: clean strict reclaim removes from shared and marks accepted.
    let s4 = step_reclaim_to_private(s3, share_gpa, share_len, false, true).unwrap();
    lemma_step_preserves_inv(s3, TeeAction::ReclaimToPrivate {
        raw_gpa: share_gpa, len: share_len, l0_already_accepted: false, zeroize_ok: true,
    });
    assert(!is_shared(s4, share_pfn));
    assert(is_accepted(s4, share_pfn));

    // Positive & Negative quarantine lifecycle witnesses:
    let sq = step_quarantine_swiotlb(s4, share_gpa, share_len).unwrap();
    assert(is_quarantined(sq, share_pfn));
    // Negative: sharing a quarantined range is strictly rejected.
    let target_q = HpaRangeSpec { base: share_gpa as nat, len: share_len as nat };
    assert(pfn_in_range(target_q, share_pfn) && is_quarantined(sq, share_pfn));
    assert(step_share_range(sq, share_gpa, share_len, true).is_none());
    // Negative: releasing a quarantined range without zeroization is strictly rejected.
    assert(step_release_quarantined(sq, share_gpa, share_len, false).is_none());
    // Positive: releasing after zeroization succeeds and clears quarantine.
    let sr = step_release_quarantined(sq, share_gpa, share_len, true).unwrap();
    assert(!is_quarantined(sr, share_pfn));

    // Positive & negative ValidatePscBatch step witnesses.
    let good_e = PscEntrySpec {
        cur_page: 0,
        gfn: 0x00A0_0000u64 / 4096u64,
        op_valid: true,
        is_2m: false,
        upper_reserved_zero: true,
    };
    assert(step_validate_psc_batch(s2, ghcb_gpa, seq![good_e]).is_some());
    let bad_e = PscEntrySpec {
        cur_page: 0,
        gfn: 0x0520_0000u64 / 4096u64,
        op_valid: true,
        is_2m: false,
        upper_reserved_zero: true,
    };
    assert(!check_psc_entry(m, seq![bad_e][0]));
    assert(step_validate_psc_batch(s2, ghcb_gpa, seq![bad_e]).is_none());
}

/// Positive & negative witnesses for TDX (GPAW=48 and GPAW=52) + PTE policy + PSC batch.
pub proof fn lemma_witness_tdx_and_pte_and_psc()
{
    lemma_max_hpa_end_val();
    lemma_witness_map_wf();
    let m = witness_map();
    let sb48: u64 = 1u64 << 47;
    let sb52: u64 = 1u64 << 51;
    let s0 = init_state(m, TeeBackend::Tdx, sb48).unwrap();
    assert(inv(s0));
    assert(init_state(m, TeeBackend::Tdx, sb52).is_some());
    assert(init_state(m, TeeBackend::Tdx, 1u64 << 46).is_none());

    let s1 = step_boot_validate(s0).unwrap();
    // Positive: share 4 KiB page inside L0_SWIOTLB with shared_bit set.
    let gpa: u64 = 0x00A0_0000;
    let pfn: nat = 0x00A0_0000nat / 4096nat;
    let tagged: u64 = gpa | sb48;
    assert((tagged & sb48) != 0) by (bit_vector) requires sb48 == 0x0000_8000_0000_0000u64, tagged == (0x00A0_0000u64 | sb48);
    assert((tagged & !sb48) == gpa) by (bit_vector) requires gpa == 0x00A0_0000u64, sb48 == 0x0000_8000_0000_0000u64, tagged == (gpa | sb48);
    assert((gpa & sb48) == 0) by (bit_vector) requires gpa == 0x00A0_0000u64, sb48 == 0x0000_8000_0000_0000u64;
    let s2 = step_share_range(s1, tagged, 0x1000, true).unwrap();
    assert(is_shared(s2, pfn));

    // Negative: wrong polarity (shared_bit clear on share, set on reclaim).
    assert(step_share_range(s1, gpa, 0x1000, true).is_none());
    assert(step_reclaim_to_private(s2, tagged, 0x1000, false, true).is_none());

    // Negative: private regions rejected even with shared_bit set.
    assert((0x0020_0000u64 | sb48) & !sb48 == 0x0020_0000u64) by (bit_vector) requires sb48 == 0x0000_8000_0000_0000u64;
    assert((0x04A0_0000u64 | sb48) & !sb48 == 0x04A0_0000u64) by (bit_vector) requires sb48 == 0x0000_8000_0000_0000u64;
    assert((0x0520_0000u64 | sb48) & !sb48 == 0x0520_0000u64) by (bit_vector) requires sb48 == 0x0000_8000_0000_0000u64;
    assert((0x0620_0000u64 | sb48) & !sb48 == 0x0620_0000u64) by (bit_vector) requires sb48 == 0x0000_8000_0000_0000u64;
    assert(step_share_range(s1, 0x0020_0000u64 | sb48, 0x1000, true).is_none());
    assert(step_share_range(s1, 0x04A0_0000u64 | sb48, 0x1000, true).is_none());
    assert(step_share_range(s1, 0x0520_0000u64 | sb48, 0x1000, true).is_none());
    assert(step_share_range(s1, 0x0620_0000u64 | sb48, 0x1000, true).is_none());

    // Negative: GPAW-48 range ending strictly above bit 47 is rejected even if swiotlb straddles bit 47.
    let gpaw_edge: u64 = 0x0000_7FFF_FFFF_F000u64;
    assert((gpaw_edge | sb48) & !sb48 == gpaw_edge) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, gpaw_edge == 0x0000_7FFF_FFFF_F000u64;
    assert(step_share_range(s1, gpaw_edge | sb48, 0x2000, true).is_none());
    let high_swiotlb_map = StaticMapSpec {
        hv_reserved: HpaRangeSpec { base: 0x0020_0000, len: 0x0080_0000 },
        swiotlb: HpaRangeSpec { base: 0x0000_7FFF_FFE0_0000, len: 0x0040_0000 },
        pt_pool: HpaRangeSpec { base: 0x04A0_0000, len: 0x0080_0000 },
        partitions: seq![HpaRangeSpec { base: 0x0520_0000, len: 0x0100_0000 }],
    };
    assert(check_tdx_map_gpa(high_swiotlb_map, sb48, gpaw_edge | sb48, 0x2000, true).is_none());

    // Positive: reclaim with shared_bit clear & strict accept.
    assert((gpa & !sb48) == gpa) by (bit_vector) requires gpa == 0x00A0_0000u64, sb48 == 0x0000_8000_0000_0000u64;
    let s3 = step_reclaim_to_private(s2, gpa, 0x1000, false, true).unwrap();
    assert(!is_shared(s3, pfn));
    assert(is_accepted(s3, pfn));

    // PTE policy witnesses: valid shared 4K leaf & 2M leaf inside L0_SWIOTLB.
    let pte_4k: u64 = 0x00A0_0000u64 | sb48 | PTE_PRESENT;
    let pte_2m: u64 = 0x00C0_0000u64 | sb48 | PTE_PRESENT | PTE_HUGE;
    let pte_r0: u64 = 0x0520_0000u64 | sb48 | PTE_PRESENT;
    assert(((pte_4k & PTE_ADDR_MASK) & !sb48) == 0x00A0_0000u64) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_4k == (0x00A0_0000u64 | sb48 | 1u64);
    assert((pte_4k & PTE_PRESENT) != 0) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_4k == (0x00A0_0000u64 | sb48 | 1u64);
    assert((pte_4k & sb48) != 0) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_4k == (0x00A0_0000u64 | sb48 | 1u64);
    assert((pte_2m & PTE_PRESENT) != 0 && (pte_2m & PTE_HUGE) != 0 && (pte_2m & sb48) != 0 && (pte_2m & 0x0000_0000_001F_E000u64) == 0) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_2m == (0x00C0_0000u64 | sb48 | 1u64 | 128u64);
    assert((((pte_2m & PTE_ADDR_MASK) & !0x1F_FFFFu64) & !sb48) == 0x00C0_0000u64) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_2m == (0x00C0_0000u64 | sb48 | 1u64 | 128u64);
    assert((pte_r0 & PTE_PRESENT) != 0 && (pte_r0 & sb48) != 0 && ((pte_r0 & PTE_ADDR_MASK) & !sb48) == 0x0520_0000u64) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_r0 == (0x0520_0000u64 | sb48 | 1u64);
    assert((pte_4k & PTE_ADDR_MASK) >= sb48) by (bit_vector)
        requires sb48 == 0x0000_8000_0000_0000u64, pte_4k == (0x00A0_0000u64 | sb48 | 1u64);
    assert(check_pte_shared_bit_policy(pte_4k, sb48, m.swiotlb, 1));
    assert(check_pte_shared_bit_policy(pte_2m, sb48, m.swiotlb, 2));
    // Negative PTE: shared 4K leaf pointing to R_0, or intermediate entry with shared_bit.
    assert(!check_pte_shared_bit_policy(pte_r0, sb48, m.swiotlb, 1));
    assert(!check_pte_shared_bit_policy(pte_4k, sb48, m.swiotlb, 4));
    assert(!check_pte_shared_bit_policy(pte_4k, sb48, m.swiotlb, 3));

    // PSC batch witnesses: valid 1-entry batch accepted; R_0 entry & oversized batch rejected.
    let good_e = PscEntrySpec {
        cur_page: 0,
        gfn: 0x00A0_0000u64 / 4096u64,
        op_valid: true,
        is_2m: false,
        upper_reserved_zero: true,
    };
    let bad_e = PscEntrySpec {
        cur_page: 0,
        gfn: 0x0520_0000u64 / 4096u64,
        op_valid: true,
        is_2m: false,
        upper_reserved_zero: true,
    };
    assert(check_psc_batch(m, 0x00A0_1000, seq![good_e]));
    let bad_batch = seq![bad_e];
    assert(!check_psc_entry(m, bad_batch[0]));
    assert(!check_psc_batch(m, 0x00A0_1000, bad_batch));
    let too_many = Seq::new(MAX_PSC_ENTRIES as nat + 1, |_i: int| good_e);
    assert(!check_psc_batch(m, 0x00A0_1000, too_many));
}

} // verus!

fn main() {}
