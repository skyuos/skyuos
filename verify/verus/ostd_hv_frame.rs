//! Model-level Verus ghost specification and safety proofs for `ostd-hv`
//! (`FR40-ostd-hv-proofs`).
//!
//! Companion model to:
//! - `crates/ostd-hv/src/layout.rs` (`GpaSplit`, `checked_segment_end`,
//!   `ranges_overlap`, `range_within`, `dma_off_to_gpa`)
//! - `crates/ostd-hv/src/userspace.rs` (`OstdUserSpace`, `ShadowMap`,
//!   `stage_ops`, `map_batch_with`, `map_batch_all_with`, `unmap_with`,
//!   `unmap_all_with`, `check_user_range`, `validate_user_copy_range`)
//! - `docs/skyuos-design.md` §4.2 & §4.3
//!
//! # Scope and Abstraction Relation
//!
//! - These are **model-level** proofs; the mirrored constants below are pinned
//!   against `hv-abi` by compile-time `const` assertions in
//!   `crates/ostd-hv/src/userspace.rs`.
//! - `ShadowMapModel` is an unbounded logical map related to the bounded
//!   256-slot runtime `ShadowMap` by subset refinement: `real_shadow ⊆ model`
//!   (when full, the runtime map drops inserts conservatively so `copy_*_user`
//!   returns `Fault` rather than forging a translation).
//! - Mapping confinement in Verus (`lemma_user_mapping_confined_to_untyped` and
//!   `ShadowMapModel::wf` preservation) is **conditional on `valid_for_split`**:
//!   enforcement on the real Rust code is discharged separately by the Kani
//!   harnesses over `validate_mmu_op`, `map_untyped_with`, `map_batch_with`,
//!   `protect_with`, and `unmap_with` in `crates/ostd-hv/src/kani_harnesses.rs`.
//! - `validate_copy_user_walk` models single-page chunking and cursor bounds
//!   only (multi-page shadow lookup and permission checking are checked by
//!   `lemma_user_copy_chunk_confined_and_disjoint` and Kani).
//! - `lemma_full_budget_batch_rounds` assumes the hypervisor completes a full
//!   `min(remaining, 64)` chunk per round.
//!
//! Proves (zero `assume` / `admit` / `external_body`):
//! 1. Pairwise spatial disjointness of `TypedMem`, `DmaArena`, and `UserSpace`
//!    GPA and identity-mapped VA regions under `GpaSplitModel::from_segments`
//!    (plus `vcpu_shared_state` separation and conditional `ShadowMapModel`
//!    confinement).
//! 2. `MmuBatch` staging array bounds (`count <= 64 == MMU_WORK_BUDGET`),
//!    disjoint 24-byte slot indexing and 4-byte `AtomicU32` word alignment
//!    inside `MMU_BATCH_STAGING` (`1536 <= 4096`), and strict monotonicity /
//!    termination of resume-from-`MmuProgress` loops.
//! 3. Bounds-checked `copy_user`: `vaddr + len` overflow freedom, containment
//!    within `USER_VA_LIMIT`, page-by-page chunk bounds and termination,
//!    permission soundness, and physical disjointness from `TypedMem`,
//!    `DmaArena`, and `vcpu_shared_state`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Architectural and ABI constants (pinned by const asserts in `ostd-hv::userspace`)
// ---------------------------------------------------------------------------

/// 4 KiB base page size (`hv_abi::PAGE_SIZE`).
pub const PAGE_SIZE: u64 = 4096;

/// 2 MiB large-page alignment unit (`hv_abi::LARGE_PAGE_SIZE`).
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// Fixed `[STATIC_DMA_ARENA]` length in bytes (`16 MiB`, `hv_abi::STATIC_DMA_ARENA_SIZE`).
pub const STATIC_DMA_ARENA_SIZE: u64 = 16 * 1024 * 1024;

/// Exclusive upper bound for canonical user virtual addresses (`2^47`, `hv_abi::USER_VA_LIMIT`).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Maximum concurrent user-process ASID (`1..=MAX_USER_ASIDS`, `hv_abi::MAX_USER_ASIDS`).
pub const MAX_USER_ASIDS: u16 = 63;

/// Per-hypercall MMU work budget (`hv_abi::MMU_WORK_BUDGET`).
pub const MMU_WORK_BUDGET: u32 = 64;

/// `MMU_BATCH_STAGING` offset inside `[STATIC_DMA_ARENA]` (`hv_abi::MMU_BATCH_STAGING.offset`).
pub const MMU_BATCH_STAGING_OFFSET: usize = 0;

/// `MMU_BATCH_STAGING` byte length (`hv_abi::MMU_BATCH_STAGING.len`).
pub const MMU_BATCH_STAGING_LEN: usize = 0x1000;

/// Size of one `#[repr(C)] MmuOp` entry in bytes (`core::mem::size_of::<MmuOp>()`).
pub const MMU_OP_SIZE: usize = 24;

/// Maximum number of `MmuOp` entries staged per `MmuBatch` call (`hv_abi::MMU_BATCH_STAGING_CAPACITY`).
pub const MMU_BATCH_STAGING_CAPACITY: usize = 64;

/// Number of 32-bit words in one `MmuOp` (`24 / 4`).
pub const MMU_OP_WORDS: usize = 6;

/// Size and alignment of `hv_abi::VcpuSharedState`.
pub const VCPU_STATE_SIZE: u64 = 64;
pub const VCPU_STATE_ALIGN: u64 = 64;

/// Protection flag bits matching `hv_abi::ProtFlags`.
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1 << 0;
pub const PROT_WRITE: u32 = 1 << 1;
pub const PROT_EXEC: u32 = 1 << 2;
pub const PROT_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

// ---------------------------------------------------------------------------
// 1. Range arithmetic and static three-way GPA split (`ostd-hv::layout`)
// ---------------------------------------------------------------------------

/// Half-open address range `[base, base + len)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AddrRange {
    pub base: u64,
    pub len: u64,
}

impl AddrRange {
    /// Exclusive end address in unbounded arithmetic.
    pub open spec fn end_nat(self) -> nat {
        (self.base as nat) + (self.len as nat)
    }

    /// True iff `a` and `b` share at least one byte.
    pub open spec fn overlaps(a: AddrRange, b: AddrRange) -> bool {
        a.len > 0
            && b.len > 0
            && (a.base as nat) < b.end_nat()
            && (b.base as nat) < a.end_nat()
    }

    /// True iff `a` and `b` share zero bytes.
    pub open spec fn disjoint(a: AddrRange, b: AddrRange) -> bool {
        !Self::overlaps(a, b)
    }

    /// True iff every byte of `inner` lies within `outer`.
    pub open spec fn contains_range(outer: AddrRange, inner: AddrRange) -> bool {
        inner.base >= outer.base && inner.end_nat() <= outer.end_nat()
    }

    /// True iff byte `addr` lies in `[base, base + len)`.
    pub open spec fn contains_addr(self, addr: nat) -> bool {
        (self.base as nat) <= addr && addr < self.end_nat()
    }

    /// Well-formed non-empty 4 KiB-aligned segment inside `[0, ram_len)`.
    pub open spec fn wf_segment(self, ram_len: u64) -> bool {
        self.len > 0
            && self.base % PAGE_SIZE == 0
            && self.len % PAGE_SIZE == 0
            && self.end_nat() <= ram_len as nat
            && self.end_nat() <= u64::MAX as nat
    }

    /// True iff `frame` is 4 KiB-aligned and `[frame, frame + PAGE_SIZE)` fits in `self`.
    pub open spec fn contains_page(self, frame: u64) -> bool {
        frame % PAGE_SIZE == 0
            && Self::contains_range(self, AddrRange { base: frame, len: PAGE_SIZE })
    }
}

/// Bitmask alignment equivalence for `PAGE_SIZE`.
pub proof fn lemma_page_align_mask_iff_mod(x: u64)
    ensures
        ((x & ((PAGE_SIZE - 1) as u64)) == 0) == (x % PAGE_SIZE == 0),
{
    assert(((x & 0xFFFu64) == 0) == (x % 0x1000u64 == 0)) by (bit_vector);
}

/// Bitmask alignment equivalence for `LARGE_PAGE_SIZE`.
pub proof fn lemma_large_align_mask_iff_mod(x: u64)
    ensures
        ((x & ((LARGE_PAGE_SIZE - 1) as u64)) == 0) == (x % LARGE_PAGE_SIZE == 0),
{
    assert(((x & 0x1F_FFFFu64) == 0) == (x % 0x20_0000u64 == 0)) by (bit_vector);
}

/// `USER_VA_LIMIT` equals `2^47 = 0x0000_8000_0000_0000`.
pub proof fn lemma_user_va_limit_value()
    ensures
        USER_VA_LIMIT == 0x0000_8000_0000_0000u64,
        USER_VA_LIMIT <= u64::MAX,
{
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
}

/// Mirrors `ostd_hv::layout::ranges_overlap`.
pub fn ranges_overlap_exec(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> (res: bool)
    requires
        a_start <= a_end,
        b_start <= b_end,
    ensures
        res == (a_start < b_end && b_start < a_end),
        (a_start < a_end && b_start < b_end) ==> res == AddrRange::overlaps(
            AddrRange { base: a_start, len: (a_end - a_start) as u64 },
            AddrRange { base: b_start, len: (b_end - b_start) as u64 },
        ),
{
    a_start < b_end && b_start < a_end
}

/// Mirrors `ostd_hv::layout::range_within`.
pub fn range_within_exec(range: AddrRange, addr: u64, len: u64) -> (res: bool)
    ensures
        res <==> (
            range.end_nat() <= u64::MAX as nat
                && (addr as nat) + (len as nat) <= u64::MAX as nat
                && AddrRange::contains_range(range, AddrRange { base: addr, len })
        ),
{
    let range_end = match range.base.checked_add(range.len) {
        Some(v) => v,
        None => return false,
    };
    let end = match addr.checked_add(len) {
        Some(v) => v,
        None => return false,
    };
    addr >= range.base && end <= range_end
}

/// Mirrors `ostd_hv::layout::checked_segment_end`.
pub fn checked_segment_end_exec(seg: AddrRange, ram_len: u64) -> (res: Option<u64>)
    ensures
        match res {
            Some(end) => {
                seg.wf_segment(ram_len)
                    && (end as nat) == seg.end_nat()
                    && end <= ram_len
            },
            None => !seg.wf_segment(ram_len),
        },
{
    if seg.len == 0 || seg.base % PAGE_SIZE != 0 || seg.len % PAGE_SIZE != 0 {
        return None;
    }
    let end = match seg.base.checked_add(seg.len) {
        Some(v) => v,
        None => return None,
    };
    if end > ram_len {
        return None;
    }
    Some(end)
}

/// Mirrors `ostd_hv::layout::GpaSplit`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GpaSplitModel {
    pub ram_len: u64,
    pub kernel_typed: AddrRange,
    pub dma_arena: AddrRange,
    pub user_untyped: AddrRange,
    pub vcpu_shared_state_gpa: u64,
}

impl GpaSplitModel {
    /// Spec representation of `vcpu_shared_state` as a 64-byte GPA range.
    pub open spec fn vcpu_state_range(self) -> AddrRange {
        AddrRange { base: self.vcpu_shared_state_gpa, len: VCPU_STATE_SIZE }
    }

    /// Full invariant established by `BootInfo::validate` + `GpaSplit::from_boot_info`.
    pub open spec fn wf(self) -> bool {
        &&& self.ram_len > 0
        &&& self.ram_len % PAGE_SIZE == 0
        &&& self.ram_len <= USER_VA_LIMIT
        &&& self.kernel_typed.wf_segment(self.ram_len)
        &&& self.dma_arena.wf_segment(self.ram_len)
        &&& self.user_untyped.wf_segment(self.ram_len)
        &&& self.dma_arena.base % LARGE_PAGE_SIZE == 0
        &&& self.dma_arena.len == STATIC_DMA_ARENA_SIZE
        &&& AddrRange::disjoint(self.kernel_typed, self.dma_arena)
        &&& AddrRange::disjoint(self.kernel_typed, self.user_untyped)
        &&& AddrRange::disjoint(self.dma_arena, self.user_untyped)
        &&& self.vcpu_shared_state_gpa % VCPU_STATE_ALIGN == 0
        &&& self.vcpu_state_range().end_nat() <= self.ram_len as nat
        &&& AddrRange::disjoint(self.vcpu_state_range(), self.dma_arena)
        &&& AddrRange::disjoint(self.vcpu_state_range(), self.user_untyped)
    }

    /// Executable validator mirroring `GpaSplit::from_boot_info`.
    pub fn from_segments(
        ram_len: u64,
        kernel_typed: AddrRange,
        dma_arena: AddrRange,
        user_untyped: AddrRange,
        vcpu_shared_state_gpa: u64,
    ) -> (res: Option<Self>)
        ensures
            match res {
                Some(split) => {
                    split.wf()
                        && split.ram_len == ram_len
                        && split.kernel_typed == kernel_typed
                        && split.dma_arena == dma_arena
                        && split.user_untyped == user_untyped
                        && split.vcpu_shared_state_gpa == vcpu_shared_state_gpa
                },
                None => true,
            },
    {
        if ram_len == 0 || ram_len % PAGE_SIZE != 0 || ram_len > USER_VA_LIMIT {
            return None;
        }
        let kernel_end = match checked_segment_end_exec(kernel_typed, ram_len) {
            Some(v) => v,
            None => return None,
        };
        let dma_end = match checked_segment_end_exec(dma_arena, ram_len) {
            Some(v) => v,
            None => return None,
        };
        let user_end = match checked_segment_end_exec(user_untyped, ram_len) {
            Some(v) => v,
            None => return None,
        };

        if dma_arena.base % LARGE_PAGE_SIZE != 0 || dma_arena.len != STATIC_DMA_ARENA_SIZE {
            return None;
        }

        if ranges_overlap_exec(kernel_typed.base, kernel_end, dma_arena.base, dma_end)
            || ranges_overlap_exec(kernel_typed.base, kernel_end, user_untyped.base, user_end)
            || ranges_overlap_exec(dma_arena.base, dma_end, user_untyped.base, user_end)
        {
            return None;
        }

        if vcpu_shared_state_gpa % VCPU_STATE_ALIGN != 0 {
            return None;
        }
        let state_end = match vcpu_shared_state_gpa.checked_add(VCPU_STATE_SIZE) {
            Some(v) => v,
            None => return None,
        };
        if state_end > ram_len
            || ranges_overlap_exec(vcpu_shared_state_gpa, state_end, dma_arena.base, dma_end)
            || ranges_overlap_exec(vcpu_shared_state_gpa, state_end, user_untyped.base, user_end)
        {
            return None;
        }

        Some(Self {
            ram_len,
            kernel_typed,
            dma_arena,
            user_untyped,
            vcpu_shared_state_gpa,
        })
    }

    /// Mirrors `GpaSplit::gpa_in_kernel_typed`.
    pub fn gpa_in_kernel_typed(&self, gpa: u64, len: u64) -> (res: bool)
        requires
            self.wf(),
        ensures
            res <==> (
                (gpa as nat) + (len as nat) <= u64::MAX as nat
                    && AddrRange::contains_range(self.kernel_typed, AddrRange { base: gpa, len })
            ),
    {
        range_within_exec(self.kernel_typed, gpa, len)
    }

    /// Mirrors `GpaSplit::gpa_in_dma_arena`.
    pub fn gpa_in_dma_arena(&self, gpa: u64, len: u64) -> (res: bool)
        requires
            self.wf(),
        ensures
            res <==> (
                (gpa as nat) + (len as nat) <= u64::MAX as nat
                    && AddrRange::contains_range(self.dma_arena, AddrRange { base: gpa, len })
            ),
    {
        range_within_exec(self.dma_arena, gpa, len)
    }

    /// Mirrors `GpaSplit::gpa_in_user_untyped`.
    pub fn gpa_in_user_untyped(&self, gpa: u64, len: u64) -> (res: bool)
        requires
            self.wf(),
        ensures
            res <==> (
                (gpa as nat) + (len as nat) <= u64::MAX as nat
                    && AddrRange::contains_range(self.user_untyped, AddrRange { base: gpa, len })
            ),
    {
        range_within_exec(self.user_untyped, gpa, len)
    }

    /// Mirrors `GpaSplit::dma_off_to_gpa`.
    pub fn dma_off_to_gpa(&self, off: usize, len: usize) -> (res: Option<u64>)
        requires
            self.wf(),
        ensures
            match res {
                Some(gpa) => {
                    (off as nat) + (len as nat) <= self.dma_arena.len as nat
                        && (gpa as nat) == (self.dma_arena.base as nat) + (off as nat)
                        && AddrRange::contains_range(
                            self.dma_arena,
                            AddrRange { base: gpa, len: len as u64 },
                        )
                        && (len > 0 ==> AddrRange::disjoint(
                            AddrRange { base: gpa, len: len as u64 },
                            self.kernel_typed,
                        ))
                        && (len > 0 ==> AddrRange::disjoint(
                            AddrRange { base: gpa, len: len as u64 },
                            self.user_untyped,
                        ))
                        && (len > 0 ==> AddrRange::disjoint(
                            AddrRange { base: gpa, len: len as u64 },
                            self.vcpu_state_range(),
                        ))
                },
                None => (off as nat) + (len as nat) > self.dma_arena.len as nat,
            },
    {
        let off_u64 = off as u64;
        let len_u64 = len as u64;
        let rel_end = match off_u64.checked_add(len_u64) {
            Some(v) => v,
            None => return None,
        };
        if rel_end > self.dma_arena.len {
            return None;
        }
        let gpa = match self.dma_arena.base.checked_add(off_u64) {
            Some(v) => v,
            None => {
                // Unreachable when `self.wf()` holds, since `dma_arena.end_nat() <= u64::MAX`.
                proof {
                    assert(false);
                }
                return None;
            },
        };
        Some(gpa)
    }
}

/// Theorem 1a: Containment implies disjointness transfers to sub-ranges.
pub proof fn lemma_subrange_disjoint(
    outer_a: AddrRange,
    inner_a: AddrRange,
    outer_b: AddrRange,
    inner_b: AddrRange,
)
    requires
        AddrRange::disjoint(outer_a, outer_b),
        AddrRange::contains_range(outer_a, inner_a),
        AddrRange::contains_range(outer_b, inner_b),
    ensures
        AddrRange::disjoint(inner_a, inner_b),
{
}

/// Theorem 1b: Under a valid `GpaSplitModel`, `TypedMem`, `DmaArena`, and
/// `UserSpace` are pairwise disjoint, bounded by `USER_VA_LIMIT`, and no byte
/// address can belong to two segments.
pub proof fn lemma_gpa_split_pairwise_disjoint(split: GpaSplitModel, addr: nat)
    requires
        split.wf(),
    ensures
        AddrRange::disjoint(split.kernel_typed, split.dma_arena),
        AddrRange::disjoint(split.kernel_typed, split.user_untyped),
        AddrRange::disjoint(split.dma_arena, split.user_untyped),
        AddrRange::disjoint(split.vcpu_state_range(), split.dma_arena),
        AddrRange::disjoint(split.vcpu_state_range(), split.user_untyped),
        split.kernel_typed.end_nat() <= USER_VA_LIMIT as nat,
        split.dma_arena.end_nat() <= USER_VA_LIMIT as nat,
        split.user_untyped.end_nat() <= USER_VA_LIMIT as nat,
        split.vcpu_state_range().end_nat() <= USER_VA_LIMIT as nat,
        !(split.kernel_typed.contains_addr(addr) && split.dma_arena.contains_addr(addr)),
        !(split.kernel_typed.contains_addr(addr) && split.user_untyped.contains_addr(addr)),
        !(split.dma_arena.contains_addr(addr) && split.user_untyped.contains_addr(addr)),
{
}

/// Theorem 1c: Any non-empty GPA range belongs to at most one of `TypedMem`,
/// `DmaArena`, or `UserSpace`.
pub proof fn lemma_gpa_membership_exclusive(split: GpaSplitModel, r: AddrRange)
    requires
        split.wf(),
        r.len > 0,
    ensures
        !(AddrRange::contains_range(split.kernel_typed, r)
            && AddrRange::contains_range(split.dma_arena, r)),
        !(AddrRange::contains_range(split.kernel_typed, r)
            && AddrRange::contains_range(split.user_untyped, r)),
        !(AddrRange::contains_range(split.dma_arena, r)
            && AddrRange::contains_range(split.user_untyped, r)),
{
    let addr = r.base as nat;
    lemma_gpa_split_pairwise_disjoint(split, addr);
}

/// Theorem 1d: Under `ostd-hv`'s kernel identity map (`VA == GPA`), the virtual
/// address regions for `TypedMem`, `DmaArena`, and `UserSpace` are pairwise
/// disjoint and strictly below `USER_VA_LIMIT`.
pub proof fn lemma_identity_va_disjoint(split: GpaSplitModel)
    requires
        split.wf(),
    ensures
        AddrRange::disjoint(split.kernel_typed, split.dma_arena),
        AddrRange::disjoint(split.kernel_typed, split.user_untyped),
        AddrRange::disjoint(split.dma_arena, split.user_untyped),
        split.kernel_typed.end_nat() <= USER_VA_LIMIT as nat,
        split.dma_arena.end_nat() <= USER_VA_LIMIT as nat,
        split.user_untyped.end_nat() <= USER_VA_LIMIT as nat,
{
}

/// Theorem 1e: `MMU_BATCH_STAGING` sits inside `DmaArena`, holds all 64 `MmuOp`s
/// (`64 * 24 = 1536 <= 4096`), and is disjoint from `TypedMem`, `UserSpace`,
/// and `vcpu_shared_state`.
pub proof fn lemma_staging_buffer_confined_and_disjoint(split: GpaSplitModel)
    requires
        split.wf(),
    ensures
        MMU_BATCH_STAGING_CAPACITY == MMU_WORK_BUDGET as usize,
        MMU_BATCH_STAGING_CAPACITY * MMU_OP_SIZE == 1536,
        MMU_BATCH_STAGING_CAPACITY * MMU_OP_SIZE <= MMU_BATCH_STAGING_LEN,
        MMU_BATCH_STAGING_OFFSET + MMU_BATCH_STAGING_LEN <= STATIC_DMA_ARENA_SIZE as usize,
        AddrRange::contains_range(
            split.dma_arena,
            AddrRange {
                base: (split.dma_arena.base + MMU_BATCH_STAGING_OFFSET as u64) as u64,
                len: MMU_BATCH_STAGING_LEN as u64,
            },
        ),
        AddrRange::disjoint(
            AddrRange {
                base: (split.dma_arena.base + MMU_BATCH_STAGING_OFFSET as u64) as u64,
                len: MMU_BATCH_STAGING_LEN as u64,
            },
            split.kernel_typed,
        ),
        AddrRange::disjoint(
            AddrRange {
                base: (split.dma_arena.base + MMU_BATCH_STAGING_OFFSET as u64) as u64,
                len: MMU_BATCH_STAGING_LEN as u64,
            },
            split.user_untyped,
        ),
        AddrRange::disjoint(
            AddrRange {
                base: (split.dma_arena.base + MMU_BATCH_STAGING_OFFSET as u64) as u64,
                len: MMU_BATCH_STAGING_LEN as u64,
            },
            split.vcpu_state_range(),
        ),
{
}

// ---------------------------------------------------------------------------
// 2. `MmuOp`, `ShadowMap` confinement, and `MmuBatch` staging/progress proofs
// ---------------------------------------------------------------------------

/// Kind of a single-page `MmuOp` (`hv_abi::MmuOpKind`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MmuOpKindModel {
    Map,
    Unmap,
    Protect,
}

/// Ghost/exec model of `hv_abi::MmuOp`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MmuOpModel {
    pub vaddr: u64,
    pub gpa: u64,
    pub kind: MmuOpKindModel,
    pub prot: u32,
    pub pad: u32,
}

impl MmuOpModel {
    /// Mirrors `MmuOp::validate` composed with `OstdUserSpace::validate_mmu_op`.
    pub open spec fn valid_for_split(self, split: GpaSplitModel) -> bool {
        &&& self.pad == 0
        &&& (self.prot & !PROT_MASK) == 0
        &&& self.vaddr % PAGE_SIZE == 0
        &&& self.vaddr < USER_VA_LIMIT
        &&& match self.kind {
            MmuOpKindModel::Unmap => self.gpa == 0 && self.prot == PROT_NONE,
            MmuOpKindModel::Map | MmuOpKindModel::Protect => {
                self.prot != PROT_NONE && split.user_untyped.contains_page(self.gpa)
            },
        }
    }
}

/// Validates a single user ASID (`1..=MAX_USER_ASIDS`).
pub fn check_asid_exec(asid: u16) -> (res: bool)
    ensures
        res <==> (1 <= asid && asid <= MAX_USER_ASIDS),
{
    asid != 0 && asid <= MAX_USER_ASIDS
}

/// Validates a user page virtual address (`4 KiB`-aligned and `< USER_VA_LIMIT`).
pub fn check_user_vaddr_page_exec(vaddr: u64) -> (res: bool)
    ensures
        res <==> (vaddr % PAGE_SIZE == 0 && vaddr < USER_VA_LIMIT),
{
    vaddr % PAGE_SIZE == 0 && vaddr < USER_VA_LIMIT
}

/// Mirrors `OstdUserSpace::untyped_offset` bounds checking.
pub fn untyped_offset_exec(
    untyped_base_gpa: u64,
    untyped_len: usize,
    gpa: u64,
    len: usize,
) -> (res: Option<usize>)
    requires
        (untyped_base_gpa as nat) + (untyped_len as nat) <= u64::MAX as nat,
    ensures
        match res {
            Some(start) => {
                gpa >= untyped_base_gpa
                    && (start as nat) == (gpa as nat) - (untyped_base_gpa as nat)
                    && (start as nat) + (len as nat) <= untyped_len as nat
                    && (gpa as nat) + (len as nat) <= u64::MAX as nat
                    && AddrRange::contains_range(
                        AddrRange { base: untyped_base_gpa, len: untyped_len as u64 },
                        AddrRange { base: gpa, len: len as u64 },
                    )
            },
            None => {
                !AddrRange::contains_range(
                    AddrRange { base: untyped_base_gpa, len: untyped_len as u64 },
                    AddrRange { base: gpa, len: len as u64 },
                )
                    || (gpa as nat) + (len as nat) > u64::MAX as nat
            },
        },
{
    let rel = match gpa.checked_sub(untyped_base_gpa) {
        Some(v) => v,
        None => return None,
    };
    if rel > usize::MAX as u64 {
        return None;
    }
    let start = rel as usize;
    let end = match start.checked_add(len) {
        Some(v) => v,
        None => return None,
    };
    if end > untyped_len {
        return None;
    }
    Some(start)
}

/// Theorem 2a: Any validated `Map` or `Protect` op targets a user page strictly
/// inside `UserSpace`, disjoint from `TypedMem`, `DmaArena`, and `vcpu_shared_state`.
pub proof fn lemma_user_mapping_confined_to_untyped(split: GpaSplitModel, op: MmuOpModel)
    requires
        split.wf(),
        op.valid_for_split(split),
        op.kind != MmuOpKindModel::Unmap,
    ensures
        op.vaddr % PAGE_SIZE == 0,
        op.vaddr < USER_VA_LIMIT,
        op.gpa % PAGE_SIZE == 0,
        AddrRange::contains_range(
            split.user_untyped,
            AddrRange { base: op.gpa, len: PAGE_SIZE },
        ),
        AddrRange::disjoint(
            AddrRange { base: op.gpa, len: PAGE_SIZE },
            split.kernel_typed,
        ),
        AddrRange::disjoint(
            AddrRange { base: op.gpa, len: PAGE_SIZE },
            split.dma_arena,
        ),
        AddrRange::disjoint(
            AddrRange { base: op.gpa, len: PAGE_SIZE },
            split.vcpu_state_range(),
        ),
{
}

/// Active shadow-map entry mirroring `ostd_hv::userspace::ShadowEntry`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShadowEntrySpec {
    pub vaddr: u64,
    pub gpa: u64,
    pub prot: u32,
}

/// Logical key for `(asid, page_vaddr)` in `ShadowMap`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShadowKey {
    pub asid: u16,
    pub page_vaddr: u64,
}

/// Ghost model of `ostd_hv::userspace::ShadowMap`.
pub struct ShadowMapModel {
    pub entries: Map<ShadowKey, ShadowEntrySpec>,
}

impl ShadowMapModel {
    /// Empty shadow map at boot.
    pub open spec fn empty() -> Self {
        Self { entries: Map::empty() }
    }

    /// Confinement invariant: every committed entry belongs to a user ASID,
    /// maps a 4 KiB-aligned VA below `USER_VA_LIMIT` to a 4 KiB-aligned GPA
    /// page strictly inside `split.user_untyped`, with valid non-empty `prot`.
    pub open spec fn wf(self, split: GpaSplitModel) -> bool {
        forall|k: ShadowKey|
            #[trigger] self.entries.contains_key(k) ==> {
                let e = self.entries[k];
                &&& 1 <= k.asid && k.asid <= MAX_USER_ASIDS
                &&& k.page_vaddr % PAGE_SIZE == 0
                &&& k.page_vaddr < USER_VA_LIMIT
                &&& e.vaddr == k.page_vaddr
                &&& e.prot != PROT_NONE
                &&& (e.prot & !PROT_MASK) == 0
                &&& split.user_untyped.contains_page(e.gpa)
            }
    }

    /// Apply a single validated `MmuOp` (mirrors `ShadowMap::apply_op`).
    pub open spec fn apply_op(self, asid: u16, op: MmuOpModel) -> Self {
        let key = ShadowKey { asid, page_vaddr: op.vaddr };
        match op.kind {
            MmuOpKindModel::Map | MmuOpKindModel::Protect => Self {
                entries: self.entries.insert(
                    key,
                    ShadowEntrySpec { vaddr: op.vaddr, gpa: op.gpa, prot: op.prot },
                ),
            },
            MmuOpKindModel::Unmap => Self { entries: self.entries.remove(key) },
        }
    }

    /// Apply a committed prefix `ops[..done]`.
    pub open spec fn apply_prefix(self, asid: u16, ops: Seq<MmuOpModel>, done: nat) -> Self
        decreases done,
    {
        if done == 0 {
            self
        } else {
            self.apply_prefix(asid, ops, (done - 1) as nat).apply_op(asid, ops[(done - 1) as int])
        }
    }

    /// Remove all entries in `[start_va, end_va)` for `asid` (mirrors `ShadowMap::remove_range`).
    pub open spec fn remove_range(self, asid: u16, start_va: u64, end_va: u64) -> Self {
        Self {
            entries: self.entries.remove_keys(
                self.entries.dom().filter(|k: ShadowKey| {
                    k.asid == asid && start_va <= k.page_vaddr && k.page_vaddr < end_va
                }),
            ),
        }
    }
}

/// Theorem 2b: The empty shadow map satisfies `wf`.
pub proof fn lemma_shadow_empty_wf(split: GpaSplitModel)
    ensures
        ShadowMapModel::empty().wf(split),
{
}

/// Theorem 2c: Applying a validated `MmuOp` for a valid user ASID preserves
/// `ShadowMapModel::wf`.
pub proof fn lemma_shadow_apply_op_preserves_wf(
    shadow: ShadowMapModel,
    split: GpaSplitModel,
    asid: u16,
    op: MmuOpModel,
)
    requires
        shadow.wf(split),
        1 <= asid && asid <= MAX_USER_ASIDS,
        op.valid_for_split(split),
    ensures
        shadow.apply_op(asid, op).wf(split),
{
}

/// Theorem 2d: Applying a committed prefix `ops[..done]` of validated ops
/// preserves `ShadowMapModel::wf` by induction on `done`.
pub proof fn lemma_shadow_apply_prefix_preserves_wf(
    shadow: ShadowMapModel,
    split: GpaSplitModel,
    asid: u16,
    ops: Seq<MmuOpModel>,
    done: nat,
)
    requires
        shadow.wf(split),
        1 <= asid && asid <= MAX_USER_ASIDS,
        done <= ops.len(),
        forall|i: int| 0 <= i < done ==> (#[trigger] ops[i]).valid_for_split(split),
    ensures
        shadow.apply_prefix(asid, ops, done).wf(split),
    decreases done,
{
    if done > 0 {
        lemma_shadow_apply_prefix_preserves_wf(shadow, split, asid, ops, (done - 1) as nat);
        lemma_shadow_apply_op_preserves_wf(
            shadow.apply_prefix(asid, ops, (done - 1) as nat),
            split,
            asid,
            ops[(done - 1) as int],
        );
    }
}

/// Theorem 2e: Removing a VA range preserves `ShadowMapModel::wf`.
pub proof fn lemma_shadow_remove_range_preserves_wf(
    shadow: ShadowMapModel,
    split: GpaSplitModel,
    asid: u16,
    start_va: u64,
    end_va: u64,
)
    requires
        shadow.wf(split),
    ensures
        shadow.remove_range(asid, start_va, end_va).wf(split),
{
}

/// Mirrors `count = ops.len().min(self.staging_cap)` in `map_batch_with`.
pub fn batch_chunk_count(ops_len: usize, staging_cap: usize) -> (cnt: usize)
    requires
        1 <= staging_cap && staging_cap <= MMU_BATCH_STAGING_CAPACITY,
    ensures
        cnt <= staging_cap,
        cnt <= MMU_BATCH_STAGING_CAPACITY,
        cnt <= MMU_WORK_BUDGET as usize,
        cnt <= ops_len,
        ops_len > 0 ==> cnt >= 1,
{
    if ops_len < staging_cap {
        ops_len
    } else {
        staging_cap
    }
}

/// Computes the byte range `[off, off + 24)` for staged slot `idx` and proves it
/// lies strictly within `MMU_BATCH_STAGING` and is 4-byte aligned for `AtomicU32`
/// stores in `stage_ops`.
pub fn staged_slot_byte_range(idx: usize, staging_cap: usize) -> (res: (usize, usize))
    requires
        1 <= staging_cap && staging_cap <= MMU_BATCH_STAGING_CAPACITY,
        idx < staging_cap,
    ensures
        res.0 == idx * MMU_OP_SIZE,
        res.1 == res.0 + MMU_OP_SIZE,
        res.0 % 4 == 0,
        res.1 <= staging_cap * MMU_OP_SIZE,
        res.1 <= MMU_BATCH_STAGING_CAPACITY * MMU_OP_SIZE,
        res.1 <= MMU_BATCH_STAGING_LEN,
{
    let byte_off = idx * MMU_OP_SIZE;
    let byte_end = byte_off + MMU_OP_SIZE;
    (byte_off, byte_end)
}

/// Proves every 32-bit word offset `idx * 24 + w_idx * 4` (`w_idx < 6`) written
/// by `stage_ops` is 4-byte aligned and fits inside `MMU_BATCH_STAGING`.
pub proof fn lemma_staged_word_bounds_and_alignment(
    idx: usize,
    w_idx: usize,
    staging_cap: usize,
)
    requires
        1 <= staging_cap && staging_cap <= MMU_BATCH_STAGING_CAPACITY,
        idx < staging_cap,
        w_idx < MMU_OP_WORDS,
    ensures
        idx * MMU_OP_SIZE + w_idx * 4 + 4 <= staging_cap * MMU_OP_SIZE,
        idx * MMU_OP_SIZE + w_idx * 4 + 4 <= MMU_BATCH_STAGING_LEN,
        (idx * MMU_OP_SIZE + w_idx * 4) % 4 == 0,
{
}

/// Proves distinct staging slots occupy disjoint 24-byte ranges (no aliasing).
pub proof fn lemma_staged_slots_disjoint(idx1: usize, idx2: usize, staging_cap: usize)
    requires
        1 <= staging_cap && staging_cap <= MMU_BATCH_STAGING_CAPACITY,
        idx1 < staging_cap,
        idx2 < staging_cap,
        idx1 != idx2,
    ensures
        AddrRange::disjoint(
            AddrRange { base: (idx1 * MMU_OP_SIZE) as u64, len: MMU_OP_SIZE as u64 },
            AddrRange { base: (idx2 * MMU_OP_SIZE) as u64, len: MMU_OP_SIZE as u64 },
        ),
{
}

/// Step outcome for `map_batch_all_with`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BatchStepOutcome {
    Continue(usize),
    StoppedError(usize),
    InvalidState,
}

/// Mirrors one iteration of `map_batch_all_with` resuming from `MmuProgress::done`.
pub fn mmu_batch_step(
    total_len: usize,
    total_done: usize,
    staging_cap: usize,
    valid_prefix: usize,
    reported_done: u32,
    status_ok: bool,
) -> (outcome: BatchStepOutcome)
    requires
        1 <= staging_cap && staging_cap <= MMU_BATCH_STAGING_CAPACITY,
        total_done < total_len,
        valid_prefix <= batch_chunk_spec((total_len - total_done) as usize, staging_cap),
    ensures
        match outcome {
            BatchStepOutcome::Continue(new_done) => {
                status_ok
                    && new_done > total_done
                    && new_done <= total_len
                    && new_done == total_done + (reported_done as usize)
                    && (reported_done as usize) <= valid_prefix
                    && (reported_done as usize) <= MMU_WORK_BUDGET as usize
                    && total_len - new_done < total_len - total_done
            },
            BatchStepOutcome::StoppedError(new_done) => {
                !status_ok
                    && new_done >= total_done
                    && new_done <= total_len
                    && new_done == total_done + (reported_done as usize)
                    && (reported_done as usize) <= valid_prefix
                    && (reported_done as usize) <= MMU_WORK_BUDGET as usize
            },
            BatchStepOutcome::InvalidState => {
                (reported_done as usize) > valid_prefix || (status_ok && reported_done == 0)
            },
        },
{
    let step = reported_done as usize;
    if step > valid_prefix {
        return BatchStepOutcome::InvalidState;
    }
    let new_done = total_done + step;
    if !status_ok {
        return BatchStepOutcome::StoppedError(new_done);
    }
    if step == 0 {
        return BatchStepOutcome::InvalidState;
    }
    BatchStepOutcome::Continue(new_done)
}

/// Helper spec matching `batch_chunk_count`.
pub open spec fn batch_chunk_spec(remaining: usize, staging_cap: usize) -> usize {
    if remaining < staging_cap {
        remaining
    } else {
        staging_cap
    }
}

/// Upper bound on iterations when each `MmuBatch` call completes a full
/// `min(remaining, 64)` chunk.
pub open spec fn ceil_div_64(n: nat) -> nat {
    (n + 63) / 64
}

/// Theorem 2f: Full `MMU_WORK_BUDGET` batching finishes `n` ops in exactly
/// `ceil(n / 64)` hypercalls.
pub proof fn lemma_full_budget_batch_rounds(remaining: nat, rounds_left: nat)
    requires
        rounds_left == ceil_div_64(remaining),
    ensures
        remaining == 0 ==> rounds_left == 0,
        remaining > 0 ==> (
            rounds_left >= 1
                && ceil_div_64(if remaining > 64 { (remaining - 64) as nat } else { 0 })
                    == (rounds_left - 1) as nat
        ),
{
}

/// Step outcome for `unmap_all_with`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnmapStepOutcome {
    Continue(u64),
    StoppedError(u64),
    InvalidState,
}

/// Mirrors one iteration of `unmap_all_with` resuming from `MmuProgress::resume_vaddr`.
pub fn mmu_unmap_step(
    cur: u64,
    end: u64,
    resume_vaddr: u64,
    status_ok: bool,
) -> (outcome: UnmapStepOutcome)
    requires
        cur < end,
        end <= USER_VA_LIMIT,
    ensures
        match outcome {
            UnmapStepOutcome::Continue(next) => {
                status_ok
                    && next == resume_vaddr
                    && cur < next
                    && next <= end
                    && end - next < end - cur
            },
            UnmapStepOutcome::StoppedError(committed_end) => {
                !status_ok && cur <= committed_end && committed_end <= end
            },
            UnmapStepOutcome::InvalidState => {
                status_ok && (resume_vaddr <= cur || resume_vaddr > end)
            },
        },
{
    if !status_ok {
        let committed_end = if resume_vaddr <= cur {
            cur
        } else if resume_vaddr > end {
            end
        } else {
            resume_vaddr
        };
        return UnmapStepOutcome::StoppedError(committed_end);
    }
    if resume_vaddr <= cur || resume_vaddr > end {
        return UnmapStepOutcome::InvalidState;
    }
    UnmapStepOutcome::Continue(resume_vaddr)
}

// ---------------------------------------------------------------------------
// 3. Bounds-checked `copy_user` (`ostd-hv::userspace`)
// ---------------------------------------------------------------------------

/// Mirrors `OstdUserSpace::check_user_range`.
pub fn check_user_range_exec(user_vaddr: u64, len: usize) -> (res: Option<u64>)
    ensures
        match res {
            Some(end) => {
                (user_vaddr as nat) + (len as nat) <= u64::MAX as nat
                    && (end as nat) == (user_vaddr as nat) + (len as nat)
                    && end <= USER_VA_LIMIT
            },
            None => (user_vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat,
        },
{
    let end = match user_vaddr.checked_add(len as u64) {
        Some(v) => v,
        None => {
            proof {
                lemma_user_va_limit_value();
            }
            return None;
        },
    };
    if end > USER_VA_LIMIT {
        return None;
    }
    Some(end)
}

/// Bitmask page-rounding properties used by `validate_user_copy_range`,
/// `copy_from_user`, and `copy_to_user`.
pub proof fn lemma_page_floor_props(cur: u64)
    requires
        cur < USER_VA_LIMIT,
    ensures
        (cur & !((PAGE_SIZE - 1) as u64)) % PAGE_SIZE == 0,
        (cur & !((PAGE_SIZE - 1) as u64)) <= cur,
        cur - (cur & !((PAGE_SIZE - 1) as u64)) < PAGE_SIZE,
        (cur & !((PAGE_SIZE - 1) as u64)) < USER_VA_LIMIT,
{
    assert(
        ((cur & !0xFFFu64) % 0x1000u64 == 0)
            && ((cur & !0xFFFu64) <= cur)
            && ((cur - (cur & !0xFFFu64)) < 0x1000u64)
    ) by (bit_vector);
}

/// One page-bounded chunk computed in `validate_user_copy_range` / `copy_*_user`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserCopyChunk {
    pub page_va: u64,
    pub page_off: usize,
    pub chunk_len: usize,
    pub next_cur: u64,
}

/// Executable chunk calculation mirroring `ostd-hv::userspace`.
pub fn user_copy_chunk_exec(cur: u64, end: u64) -> (c: UserCopyChunk)
    requires
        cur < end,
        end <= USER_VA_LIMIT,
    ensures
        c.page_va % PAGE_SIZE == 0,
        c.page_va < USER_VA_LIMIT,
        c.page_va <= cur,
        c.page_off < PAGE_SIZE as usize,
        (c.page_off as u64) == cur - c.page_va,
        c.chunk_len >= 1,
        c.chunk_len <= PAGE_SIZE as usize,
        c.page_off + c.chunk_len <= PAGE_SIZE as usize,
        (c.next_cur as nat) == (cur as nat) + (c.chunk_len as nat),
        c.next_cur > cur,
        c.next_cur <= end,
        end - c.next_cur < end - cur,
{
    let mask = !(PAGE_SIZE - 1);
    let page_va = cur & mask;
    proof {
        lemma_page_floor_props(cur);
    }
    let page_off = (cur - page_va) as usize;
    let space_in_page = (PAGE_SIZE as usize) - page_off;
    let rem_u64 = end - cur;
    let chunk_len = if rem_u64 < space_in_page as u64 {
        rem_u64 as usize
    } else {
        space_in_page
    };
    let next_cur = cur + chunk_len as u64;
    UserCopyChunk {
        page_va,
        page_off,
        chunk_len,
        next_cur,
    }
}

/// Theorem 3a: For any validated `copy_from_user` / `copy_to_user` chunk backed
/// by a well-formed `ShadowMapModel`, the target GPA slice is overflow-free,
/// strictly contained in `UserSpace`, disjoint from `TypedMem`, `DmaArena`, and
/// `vcpu_shared_state`, and carries the required permission bit.
pub proof fn lemma_user_copy_chunk_confined_and_disjoint(
    split: GpaSplitModel,
    shadow: ShadowMapModel,
    asid: u16,
    c: UserCopyChunk,
    required_prot: u32,
)
    requires
        split.wf(),
        shadow.wf(split),
        required_prot == PROT_READ || required_prot == PROT_WRITE,
        c.page_off + c.chunk_len <= PAGE_SIZE as usize,
        shadow.entries.contains_key(ShadowKey { asid, page_vaddr: c.page_va }),
        (shadow.entries[ShadowKey { asid, page_vaddr: c.page_va }].prot & required_prot)
            == required_prot,
    ensures
        ({
            let e = shadow.entries[ShadowKey { asid, page_vaddr: c.page_va }];
            let copy_range = AddrRange {
                base: (e.gpa + c.page_off as u64) as u64,
                len: c.chunk_len as u64,
            };
            &&& (e.gpa as nat) + (c.page_off as nat) + (c.chunk_len as nat) <= u64::MAX as nat
            &&& (e.prot & required_prot) == required_prot
            &&& AddrRange::contains_range(split.user_untyped, copy_range)
            &&& AddrRange::disjoint(copy_range, split.kernel_typed)
            &&& AddrRange::disjoint(copy_range, split.dma_arena)
            &&& AddrRange::disjoint(copy_range, split.vcpu_state_range())
        }),
{
    let key = ShadowKey { asid, page_vaddr: c.page_va };
    let e = shadow.entries[key];
    assert(split.user_untyped.contains_page(e.gpa));
}

/// Validates every page of `[user_vaddr, user_vaddr + len)` and proves the
/// cursor `cur` and buffer position `pos` stay strictly in bounds and reach
/// `(end, len)` cleanly.
pub fn validate_copy_user_walk(
    user_vaddr: u64,
    len: usize,
    untyped: AddrRange,
    mapped_page_gpa: u64,
) -> (res: Option<usize>)
    requires
        untyped.end_nat() <= u64::MAX as nat,
    ensures
        match res {
            Some(total_copied) => {
                total_copied == len
                    && (user_vaddr as nat) + (len as nat) <= USER_VA_LIMIT as nat
            },
            None => true,
        },
{
    let end = match check_user_range_exec(user_vaddr, len) {
        Some(v) => v,
        None => return None,
    };
    if len == 0 {
        return Some(0);
    }
    let mut cur: u64 = user_vaddr;
    let mut pos: usize = 0;
    while cur < end
        invariant
            user_vaddr <= cur && cur <= end,
            end <= USER_VA_LIMIT,
            (end as nat) == (user_vaddr as nat) + (len as nat),
            (pos as nat) == (cur as nat) - (user_vaddr as nat),
            pos <= len,
            untyped.end_nat() <= u64::MAX as nat,
        decreases end - cur,
    {
        let c = user_copy_chunk_exec(cur, end);
        let gpa = match mapped_page_gpa.checked_add(c.page_off as u64) {
            Some(v) => v,
            None => return None,
        };
        if untyped_offset_exec(untyped.base, untyped.len as usize, gpa, c.chunk_len).is_none() {
            return None;
        }
        cur = c.next_cur;
        pos = pos + c.chunk_len;
    }
    Some(pos)
}

/// Satisfiability witness showing `GpaSplitModel::wf` is inhabited and
/// composing pairwise disjointness, staging confinement, and conditional
/// `ShadowMapModel` preservation on a concrete partition split.
pub proof fn lemma_gpa_split_wf_satisfiable()
    ensures
        MMU_BATCH_STAGING_CAPACITY == 64,
        MMU_BATCH_STAGING_CAPACITY * MMU_OP_SIZE <= MMU_BATCH_STAGING_LEN,
{
    let kernel = AddrRange { base: 0, len: 0x0100_0000u64 };
    let dma = AddrRange { base: 0x0100_0000u64, len: STATIC_DMA_ARENA_SIZE };
    let user = AddrRange { base: 0x0200_0000u64, len: 0x0400_0000u64 };
    let split = GpaSplitModel {
        ram_len: 0x0600_0000u64,
        kernel_typed: kernel,
        dma_arena: dma,
        user_untyped: user,
        vcpu_shared_state_gpa: 0x1000,
    };
    lemma_user_va_limit_value();
    assert(STATIC_DMA_ARENA_SIZE == 0x0100_0000u64) by (compute);
    assert(LARGE_PAGE_SIZE == 0x0020_0000u64) by (compute);
    assert(split.ram_len == 0x0600_0000u64);
    assert(split.wf()) by {
        assert(0x0100_0000u64 % 0x0020_0000u64 == 0);
        assert(0x0600_0000u64 % 4096u64 == 0);
        assert(0x0100_0000u64 % 4096u64 == 0);
        assert(0x0200_0000u64 % 4096u64 == 0);
        assert(0x0400_0000u64 % 4096u64 == 0);
        assert(0x1000u64 % 64u64 == 0);
    };
    lemma_gpa_split_pairwise_disjoint(split, 0x2000_0000);
    lemma_staging_buffer_confined_and_disjoint(split);

    let shadow = ShadowMapModel::empty();
    lemma_shadow_empty_wf(split);
    let op = MmuOpModel {
        vaddr: 0x40_0000,
        gpa: 0x0200_0000u64,
        kind: MmuOpKindModel::Map,
        prot: PROT_READ | PROT_WRITE,
        pad: 0,
    };
    assert(((PROT_READ | PROT_WRITE) & !PROT_MASK) == 0u32) by (compute);
    assert((PROT_READ | PROT_WRITE) != PROT_NONE) by (compute);
    assert(0x40_0000u64 % 4096u64 == 0);
    assert(0x0200_0000u64 % 4096u64 == 0);
    assert(op.valid_for_split(split));
    lemma_shadow_apply_op_preserves_wf(shadow, split, 1, op);
}

fn main() {}

} // verus!
