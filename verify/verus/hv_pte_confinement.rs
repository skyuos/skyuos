//! Verus proof of PTE leaf confinement, inductive `MmuBatch` safety,
//! kernel-ASID immutability, and supervisor-only entry-area protection
//! (`HV41-proof-pte-confinement`, design §3.2 & §3.3).
//!
//! Standalone Verus model building on the `HV40` foundation (`hv_disjointness.rs`)
//! and mirroring the pure-Rust 4-level x86-64 page-table implementation at commit
//! `d696299` (unchanged in the mirrored files since `12b157f`):
//! - `crates/hv-abi/src/hypercall.rs` (`MMU_OP_KIND_MASK = 0x3 << 8`, `MMU_WORK_BUDGET = 64`)
//! - `crates/cvm-hv/src/page_table.rs` (`HV03-page-table-core`)
//! - `crates/cvm-hv/src/entry_area.rs` (`HV04-entry-area-core-roots`)
//! - `crates/cvm-hv/src/address_space.rs` (`HV08-partition-address-spaces`)
//! - `crates/cvm-hv/src/mmu_map.rs` (`HV12-mmu-map`)
//! - `crates/cvm-hv/src/mmu_batch.rs` (`HV13-mmu-unmap-batch`)
//!
//! Scope & modeling notes:
//! - **Standalone model (`cvm-hv` only):** Verus runs outside the workspace `Cargo.toml`,
//!   so constants and transitions mirror `hv-abi`/`cvm-hv` directly (compile-time drift
//!   guards in `crates/cvm-hv` are deferred to a follow-up PR because `HV41` makes zero
//!   edits to `crates/cvm-hv`). Does not cover `ostd-hv`, `virtio-guest`, or `snapfs-core`.
//! - **`caller_idx` vs `partition_id`:** `partitions[0]` is Partition 0 and
//!   `partitions[1..partitions.len()]` are configured agents (sparse IDs in `cvm-hv`
//!   map to indices via slot lookup).
//! - **`AllocSupply`:** Models a fixed sequence of fresh unallocated `pt_pool` frames at
//!   call/batch start; frames freed by `Unmap`/`destroy_user_asid` are removed from
//!   `PtMem` and are not recycled back into `AllocSupply` within the same modeled batch.
//! - **`MmuUnmap` algorithm abstraction:** `exec_unmap_pages` abstracts
//!   `page_table.rs:702 unmap_range_bounded` by charging 1 unit per 4 KiB page and
//!   reclaiming empty tables per page; faithful upper-level-entry skip accounting is
//!   deferred to `HV42`.
//! - **`live_count` assumption:** Reclaiming empty tables on `PtFrame::is_empty()` assumes
//!   `cvm-hv`'s out-of-band `inc_live`/`dec_live` counters match actual present PTE counts.
//! - **`HvCoreRootState`:** Tracks `hv_cr3[c]` ownership, supervisor-only `PML4[511]`
//!   entry-area link, and frame immutability under guest MMU calls (not the internal
//!   layout of `cvm-hv`'s private mappings).
//! - **Proof hygiene:** Zero `assume`, `admit`, `external_body`, or `axiom`; zero trigger
//!   warnings. One proof (`lemma_non_vacuity_witness`) uses `#[verifier::rlimit(40)]`;
//!   all other lemmas and theorems verify at Verus's default rlimit.
//!
//! What is proved:
//! 1. **4-level leaf confinement for `MmuMap`:** Any valid `MmuMap(asid, vaddr, gpa, prot)`
//!    maps exclusively a 4 KiB user leaf (`U/S = 1` on all 4 levels, `!PS`, W^X) resolving
//!    to `R_owner.base + gpa` inside the caller's `[USER_AND_CACHE_UNTYPED]` slice, never
//!    aliasing `hv_reserved` (including `cvm-hv` text/stacks and entry-area frames),
//!    `swiotlb`, `pt_pool` (including `hv_cr3[c]` and all page-table frames),
//!    `[KERNEL_TYPED_MEM]`, `[STATIC_DMA_ARENA]`, another partition's slice, or unmapped
//!    host RAM. Every intermediate `PML4E`/`PDPTE`/`PDE` in `[0, 256)` points strictly
//!    inside the partition's own frame pool slice within `pt_quota_frames`.
//! 2. **Inductive safety for `MmuBatch` and bounded `MmuUnmap`:** By induction over any
//!    sequence of `0..=64` (`MMU_WORK_BUDGET`) operations (`Map`/`Unmap`/`Protect`,
//!    including partial `MmuProgress` stops and resume continuations, plus rejected
//!    ops), `MmuBatch` and `MmuUnmap` preserve 4-level leaf confinement, cross-partition
//!    HPA disjointness, W^X, tree/acyclicity invariants, and `pt_quota_frames` bounds
//!    across all user-ASID roots.
//! 3. **Kernel-ASID immutability:** `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch`
//!    strictly reject `asid == 0` with zero state change. Furthermore, because frame
//!    ownership is pairwise disjoint across roots, NO user-ASID operation (`1..=63`) can
//!    modify any kernel-ASID page-table frame (Partition 0 worker roots, agent `asid = 0`
//!    roots, static 2 MiB leaves, or `[KERNEL_TYPED_MEM]` 4 KiB leaves), any other user
//!    ASID's frames, any other partition's frames, or any `hv_cr3[c]` frame.
//! 4. **Supervisor-only entry area in every root:** Every address-space root (`hv_cr3[c]`,
//!    Partition 0 worker roots, agent kernel-ASID roots, and all active user-ASID roots
//!    `1..=63`) links its physical core's `ENTRY_AREA_VA` subtree at `PML4[511]` strictly
//!    supervisor-only (`U/S = 0`, W^X, guards/padding unmapped, backing frames in
//!    `hv_reserved`). This invariant is preserved across `create_user_asid`,
//!    `destroy_user_asid`, `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch`.
//! 5. **Hostile / negative rejections:** Explicit proofs that `asid = 0`, `asid > 63`,
//!    Partition 0 callers, `vaddr >= USER_VA_LIMIT` (including `ENTRY_AREA_VA`),
//!    unaligned `vaddr`/`gpa`, out-of-slice / kernel-typed / DMA-arena `gpa`, invalid
//!    `prot_bits` (`NONE`, `W+X`, unknown bits), `MmuBatch` staging violations,
//!    mismatched `MmuProtect` targets, and exhausted `pt_quota` leave the entire system
//!    state untouched (`s' == s`) and well-formed.
//! 6. **Non-vacuity witness:** Concrete P0 + 2-agent + `hv_cr3[0..2]` + entry-area
//!    system witness exercising valid `MmuMap`, `MmuProtect`, `MmuUnmap`, and mixed
//!    `MmuBatch` transitions.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Architectural & ABI constants (matching `hv-abi` and `cvm-hv`)
// ---------------------------------------------------------------------------

pub const PAGE_SIZE: u64 = 4096;
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const MAX_HPA_END: u64 = 1u64 << 52;
pub const USER_VA_LIMIT: u64 = 1u64 << 47;
pub const ENTRY_AREA_VA: u64 = 0xFFFF_FFFF_C000_0000;
pub const TOP_2GIB_BASE: u64 = 0xFFFF_FFFF_8000_0000;

pub const ENTRIES_PER_TABLE: usize = 512;
pub const USER_PML4_ENTRIES: usize = 256;
pub const ENTRY_AREA_PML4_INDEX: usize = 511;
pub const ENTRY_AREA_PDPT_INDEX: usize = 511;
pub const ENTRY_AREA_PD_INDEX: usize = 0;

pub const MAX_AGENTS: usize = 64;
pub const MAX_PARTITIONS: usize = 1 + MAX_AGENTS;
pub const AGENT_FIXED_KERNEL_MEM: u64 = 16 * 1024 * 1024;
pub const AGENT_DMA_ARENA_SIZE: u64 = 16 * 1024 * 1024;

pub const KERNEL_ASID: u16 = 0;
pub const MAX_USER_ASIDS: u16 = 63;
pub const MMU_WORK_BUDGET: u32 = 64;
pub const MMU_OP_SIZE: usize = 24;
pub const MMU_OP_ALIGN: usize = 8;
pub const STATIC_DMA_ARENA_SIZE: usize = 16 * 1024 * 1024;

// Architectural x86-64 PTE bit masks (matching `cvm_hv::page_table`).
pub const PTE_INDEX_MASK: u64 = 0x1FF;
pub const PTE_PRESENT: u64 = 1u64 << 0;
pub const PTE_WRITABLE: u64 = 1u64 << 1;
pub const PTE_USER: u64 = 1u64 << 2;
pub const PTE_HUGE: u64 = 1u64 << 7;
pub const PTE_NX: u64 = 1u64 << 63;
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// `hv_abi::ProtFlags` bit masks.
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1u32 << 0;
pub const PROT_WRITE: u32 = 1u32 << 1;
pub const PROT_EXEC: u32 = 1u32 << 2;
pub const PROT_ALL_BITS: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

// `hv_abi::MmuOpKind` discriminants in bits 8..10 of `MmuOp.flags`.
pub const MMU_OP_MAP: u32 = 1;
pub const MMU_OP_UNMAP: u32 = 2;
pub const MMU_OP_PROTECT: u32 = 3;

// Entry-area page offsets (matching `cvm_hv::entry_area`).
pub const OFF_TRAMPOLINE: u64 = 0x0000;
pub const OFF_GDT_TSS: u64 = 0x1000;
pub const OFF_IDT: u64 = 0x2000;
pub const OFF_META: u64 = 0x3000;
pub const OFF_GUARD_SYSCALL: u64 = 0x4000;
pub const OFF_GUARD_NMI: u64 = 0x9000;
pub const OFF_GUARD_DB: u64 = 0xE000;
pub const OFF_GUARD_DF: u64 = 0x13000;
pub const OFF_GUARD_MC: u64 = 0x18000;
pub const OFF_GUARD_VC_VE: u64 = 0x1D000;
pub const OFF_GUARD_END: u64 = 0x22000;
pub const ENTRY_AREA_SIZE: u64 = OFF_GUARD_END + PAGE_SIZE;

// ---------------------------------------------------------------------------
// 2. Status, MMU op, and progress records (matching `hv-abi`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HvStatus {
    Ok,
    Eperm,
    Enomem,
    Einval,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MmuOpKind {
    Map,
    Unmap,
    Protect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MmuOp {
    pub vaddr: u64,
    pub gpa: u64,
    pub flags: u32,
    pub pad: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MmuProgress {
    pub done: u32,
    pub status: HvStatus,
    pub resume_vaddr: u64,
}

pub open spec fn decode_mmu_op_flags(flags: u32) -> Option<(MmuOpKind, u32)> {
    let prot_bits = flags & PROT_ALL_BITS;
    let kind_bits = (flags >> 8u32) & 0x03u32;
    let reserved_mask = !(PROT_ALL_BITS | (0x03u32 << 8u32));
    if (flags & reserved_mask) != 0 {
        None
    } else if kind_bits == MMU_OP_MAP {
        Some((MmuOpKind::Map, prot_bits))
    } else if kind_bits == MMU_OP_UNMAP {
        Some((MmuOpKind::Unmap, prot_bits))
    } else if kind_bits == MMU_OP_PROTECT {
        Some((MmuOpKind::Protect, prot_bits))
    } else {
        None
    }
}

pub open spec fn is_valid_user_prot(prot_bits: u32) -> bool {
    (prot_bits & !PROT_ALL_BITS) == 0
        && prot_bits != PROT_NONE
        && !((prot_bits & PROT_WRITE) != 0 && (prot_bits & PROT_EXEC) != 0)
}

pub open spec fn encode_mmu_op_flags(kind: MmuOpKind, prot_bits: u32) -> u32 {
    let k: u32 = match kind {
        MmuOpKind::Map => MMU_OP_MAP,
        MmuOpKind::Unmap => MMU_OP_UNMAP,
        MmuOpKind::Protect => MMU_OP_PROTECT,
    };
    (k << 8u32) | (prot_bits & PROT_ALL_BITS)
}

pub open spec fn mmu_op_validate(op: MmuOp) -> Option<(MmuOpKind, u32)> {
    if op.pad != 0 || !is_valid_user_va_4k(op.vaddr) {
        None
    } else {
        match decode_mmu_op_flags(op.flags) {
            None => None,
            Some((kind, prot)) => match kind {
                MmuOpKind::Unmap => {
                    if op.gpa == 0 && prot == PROT_NONE {
                        Some((kind, prot))
                    } else {
                        None
                    }
                }
                MmuOpKind::Map | MmuOpKind::Protect => {
                    if (op.gpa & ((PAGE_SIZE - 1) as u64)) == 0 {
                        Some((kind, prot))
                    } else {
                        None
                    }
                }
            },
        }
    }
}

pub open spec fn validate_batch_staging(batch_dma_off: u32, count: u16) -> bool {
    let c = count as nat;
    let off = batch_dma_off as nat;
    c <= MMU_WORK_BUDGET as nat
        && off % (MMU_OP_ALIGN as nat) == 0
        && off + c * (MMU_OP_SIZE as nat) <= STATIC_DMA_ARENA_SIZE as nat
}

// ---------------------------------------------------------------------------
// 3. Address & PTE bit-level specs and bit-vector lemmas
// ---------------------------------------------------------------------------

pub open spec fn is_valid_phys_4k(addr: u64) -> bool {
    (addr & !PTE_ADDR_MASK) == 0
}

pub open spec fn is_valid_phys_2m(addr: u64) -> bool {
    (addr & ((LARGE_PAGE_SIZE - 1) as u64)) == 0 && (addr & !PTE_ADDR_MASK) == 0
}

pub open spec fn is_canonical_va(vaddr: u64) -> bool {
    ((((vaddr as i64) << 16) >> 16) as u64) == vaddr
}

pub open spec fn is_valid_user_va_4k(vaddr: u64) -> bool {
    (vaddr & ((PAGE_SIZE - 1) as u64)) == 0 && vaddr < USER_VA_LIMIT
}

pub open spec fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & PTE_INDEX_MASK) as usize
}

pub open spec fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & PTE_INDEX_MASK) as usize
}

pub open spec fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & PTE_INDEX_MASK) as usize
}

pub open spec fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & PTE_INDEX_MASK) as usize
}

pub open spec fn pte_is_present(e: u64) -> bool { (e & PTE_PRESENT) != 0 }
pub open spec fn pte_is_writable(e: u64) -> bool { (e & PTE_WRITABLE) != 0 }
pub open spec fn pte_is_user(e: u64) -> bool { (e & PTE_USER) != 0 }
pub open spec fn pte_is_huge(e: u64) -> bool { (e & PTE_HUGE) != 0 }
pub open spec fn pte_is_nx(e: u64) -> bool { (e & PTE_NX) != 0 }
pub open spec fn pte_addr(e: u64) -> u64 { e & PTE_ADDR_MASK }

pub open spec fn pte_wx_safe(e: u64) -> bool {
    !(pte_is_writable(e) && !pte_is_nx(e))
}

pub open spec fn encode_user_leaf_4k(hpa: u64, prot: u32) -> u64 {
    let base = (hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_USER;
    let with_w = if (prot & PROT_WRITE) != 0 { base | PTE_WRITABLE } else { base };
    if (prot & PROT_EXEC) == 0 { with_w | PTE_NX } else { with_w }
}

pub open spec fn encode_static_leaf_2m(hpa: u64, prot: u32, user: bool) -> u64 {
    let base = (hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_HUGE;
    let with_u = if user { base | PTE_USER } else { base };
    let with_w = if (prot & PROT_WRITE) != 0 { with_u | PTE_WRITABLE } else { with_u };
    if (prot & PROT_EXEC) == 0 { with_w | PTE_NX } else { with_w }
}

pub open spec fn encode_intermediate(table_hpa: u64, user: bool) -> u64 {
    let base = (table_hpa & PTE_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
    if user { base | PTE_USER } else { base }
}

pub open spec fn encode_supervisor_leaf_4k(hpa: u64, writable: bool, exec: bool) -> u64 {
    let base = (hpa & PTE_ADDR_MASK) | PTE_PRESENT;
    let with_w = if writable { base | PTE_WRITABLE } else { base };
    if !exec { with_w | PTE_NX } else { with_w }
}

pub open spec fn apply_prot_bits(entry: u64, prot: u32) -> u64 {
    let cleared = entry & !(PTE_WRITABLE | PTE_NX);
    let with_w = if (prot & PROT_WRITE) != 0 { cleared | PTE_WRITABLE } else { cleared };
    if (prot & PROT_EXEC) == 0 { with_w | PTE_NX } else { with_w }
}

proof fn lemma_page_align_mask_iff_mod(x: u64)
    ensures
        ((x & ((PAGE_SIZE - 1) as u64)) == 0) == (x % PAGE_SIZE == 0),
{
    assert(((x & 0xFFFu64) == 0) == (x % 0x1000u64 == 0)) by (bit_vector);
}

proof fn lemma_large_align_implies_page_align(x: u64)
    requires
        x % LARGE_PAGE_SIZE == 0,
    ensures
        x % PAGE_SIZE == 0,
{
    assert(x % 0x20_0000u64 == 0 ==> x % 0x1000u64 == 0) by (bit_vector);
}

proof fn lemma_addr_in_52bit_is_valid_phys_4k(addr: u64)
    requires
        addr % PAGE_SIZE == 0,
        (addr as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat,
    ensures
        is_valid_phys_4k(addr),
{
    assert((1u64 << 52u64) == 0x0010_0000_0000_0000u64) by (bit_vector);
    assert(
        (addr % 0x1000u64 == 0 && addr < 0x0010_0000_0000_0000u64)
            ==> (addr & !0x000F_FFFF_FFFF_F000u64) == 0
    ) by (bit_vector);
}

pub proof fn lemma_user_va_indices_bounded(vaddr: u64)
    requires
        vaddr < USER_VA_LIMIT,
    ensures
        pml4_index(vaddr) < USER_PML4_ENTRIES,
        pdpt_index(vaddr) < ENTRIES_PER_TABLE,
        pd_index(vaddr) < ENTRIES_PER_TABLE,
        pt_index(vaddr) < ENTRIES_PER_TABLE,
        pml4_index(vaddr) != ENTRY_AREA_PML4_INDEX,
{
    assert(
        vaddr < (1u64 << 47u64) ==> ((vaddr >> 39u64) & 0x1FFu64) < 256u64
    ) by (bit_vector);
    assert(((vaddr >> 30u64) & 0x1FFu64) < 512u64) by (bit_vector);
    assert(((vaddr >> 21u64) & 0x1FFu64) < 512u64) by (bit_vector);
    assert(((vaddr >> 12u64) & 0x1FFu64) < 512u64) by (bit_vector);
}

pub proof fn lemma_entry_area_indices(offset: u64)
    requires
        offset < ENTRY_AREA_SIZE,
    ensures
        ENTRY_AREA_VA + offset >= USER_VA_LIMIT,
        ENTRY_AREA_VA + offset >= TOP_2GIB_BASE,
        pml4_index((ENTRY_AREA_VA + offset) as u64) == ENTRY_AREA_PML4_INDEX,
        pdpt_index((ENTRY_AREA_VA + offset) as u64) == ENTRY_AREA_PDPT_INDEX,
        pd_index((ENTRY_AREA_VA + offset) as u64) == ENTRY_AREA_PD_INDEX,
        pt_index((ENTRY_AREA_VA + offset) as u64) < ENTRIES_PER_TABLE,
{
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    let va: u64 = (ENTRY_AREA_VA + offset) as u64;
    assert(va >= 0xFFFF_FFFF_C000_0000u64 && va < 0xFFFF_FFFF_C020_0000u64);
    assert(
        (va >= 0xFFFF_FFFF_C000_0000u64 && va < 0xFFFF_FFFF_C020_0000u64) ==> (
            ((va >> 39u64) & 0x1FFu64) == 511u64
                && ((va >> 30u64) & 0x1FFu64) == 511u64
                && ((va >> 21u64) & 0x1FFu64) == 0u64
                && ((va >> 12u64) & 0x1FFu64) < 512u64
        )
    ) by (bit_vector);
}

proof fn lemma_pte_const_values()
    ensures
        PTE_PRESENT == 1u64,
        PTE_WRITABLE == 2u64,
        PTE_USER == 4u64,
        PTE_HUGE == 128u64,
        PTE_NX == 0x8000_0000_0000_0000u64,
        PTE_ADDR_MASK == 0x000F_FFFF_FFFF_F000u64,
{
    assert((1u64 << 0u64) == 1u64) by (bit_vector);
    assert((1u64 << 1u64) == 2u64) by (bit_vector);
    assert((1u64 << 2u64) == 4u64) by (bit_vector);
    assert((1u64 << 7u64) == 128u64) by (bit_vector);
    assert((1u64 << 63u64) == 0x8000_0000_0000_0000u64) by (bit_vector);
}

proof fn lemma_pte_zero_not_present()
    ensures
        !pte_is_present(0u64),
{
    lemma_pte_const_values();
    assert((0u64 & 1u64) == 0u64) by (bit_vector);
}

pub proof fn lemma_encode_user_leaf_4k_props(hpa: u64, prot: u32)
    requires
        is_valid_phys_4k(hpa),
        is_valid_user_prot(prot),
    ensures
        ({
            let e = encode_user_leaf_4k(hpa, prot);
            pte_is_present(e)
                && pte_is_user(e)
                && !pte_is_huge(e)
                && pte_addr(e) == hpa
                && pte_wx_safe(e)
                && (pte_is_writable(e) == ((prot & PROT_WRITE) != 0))
                && (pte_is_nx(e) == ((prot & PROT_EXEC) == 0))
        }),
{
    lemma_pte_const_values();
    let w = (prot & PROT_WRITE) != 0;
    let x = (prot & PROT_EXEC) != 0;
    assert(!(w && x));
    let e = encode_user_leaf_4k(hpa, prot);
    if w {
        assert(e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64) | 2u64 | 0x8000_0000_0000_0000u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64) | 2u64 | 0x8000_0000_0000_0000u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) != 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) != 0 && (e & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else if !x {
        assert(e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64) | 0x8000_0000_0000_0000u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64) | 0x8000_0000_0000_0000u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) != 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) == 0 && (e & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else {
        assert(e == ((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == ((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 4u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) != 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) == 0 && (e & 0x8000_0000_0000_0000u64) == 0)
        ) by (bit_vector);
    }
}

pub proof fn lemma_encode_intermediate_props(table_hpa: u64, user: bool)
    requires
        is_valid_phys_4k(table_hpa),
    ensures
        ({
            let e = encode_intermediate(table_hpa, user);
            pte_is_present(e)
                && pte_is_writable(e)
                && (pte_is_user(e) == user)
                && !pte_is_huge(e)
                && !pte_is_nx(e)
                && pte_addr(e) == table_hpa
        }),
{
    lemma_pte_const_values();
    let e = encode_intermediate(table_hpa, user);
    if user {
        assert(e == (((table_hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 2u64) | 4u64));
        assert(
            (table_hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == (((table_hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 2u64) | 4u64)
                ==> ((e & 1u64) != 0 && (e & 2u64) != 0 && (e & 4u64) != 0
                    && (e & 128u64) == 0 && (e & 0x8000_0000_0000_0000u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == table_hpa)
        ) by (bit_vector);
    } else {
        assert(e == ((table_hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 2u64));
        assert(
            (table_hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == ((table_hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64 | 2u64)
                ==> ((e & 1u64) != 0 && (e & 2u64) != 0 && (e & 4u64) == 0
                    && (e & 128u64) == 0 && (e & 0x8000_0000_0000_0000u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == table_hpa)
        ) by (bit_vector);
    }
}

pub proof fn lemma_apply_prot_bits_props(entry: u64, prot: u32)
    requires
        is_valid_user_prot(prot),
    ensures
        ({
            let u = apply_prot_bits(entry, prot);
            pte_is_present(u) == pte_is_present(entry)
                && pte_is_user(u) == pte_is_user(entry)
                && pte_is_huge(u) == pte_is_huge(entry)
                && pte_addr(u) == pte_addr(entry)
                && pte_wx_safe(u)
                && (pte_is_writable(u) == ((prot & PROT_WRITE) != 0))
                && (pte_is_nx(u) == ((prot & PROT_EXEC) == 0))
        }),
{
    lemma_pte_const_values();
    let w = (prot & PROT_WRITE) != 0;
    let x = (prot & PROT_EXEC) != 0;
    assert(!(w && x));
    let u = apply_prot_bits(entry, prot);
    let c = entry & !(2u64 | 0x8000_0000_0000_0000u64);
    if w {
        assert(u == (c | 2u64 | 0x8000_0000_0000_0000u64));
        assert(
            u == ((entry & !(2u64 | 0x8000_0000_0000_0000u64)) | 2u64 | 0x8000_0000_0000_0000u64)
                ==> (((u & 1u64) != 0) == ((entry & 1u64) != 0)
                    && ((u & 4u64) != 0) == ((entry & 4u64) != 0)
                    && ((u & 128u64) != 0) == ((entry & 128u64) != 0)
                    && (u & 0x000F_FFFF_FFFF_F000u64) == (entry & 0x000F_FFFF_FFFF_F000u64)
                    && (u & 2u64) != 0 && (u & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else if !x {
        assert(u == (c | 0x8000_0000_0000_0000u64));
        assert(
            u == ((entry & !(2u64 | 0x8000_0000_0000_0000u64)) | 0x8000_0000_0000_0000u64)
                ==> (((u & 1u64) != 0) == ((entry & 1u64) != 0)
                    && ((u & 4u64) != 0) == ((entry & 4u64) != 0)
                    && ((u & 128u64) != 0) == ((entry & 128u64) != 0)
                    && (u & 0x000F_FFFF_FFFF_F000u64) == (entry & 0x000F_FFFF_FFFF_F000u64)
                    && (u & 2u64) == 0 && (u & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else {
        assert(u == c);
        assert(
            u == (entry & !(2u64 | 0x8000_0000_0000_0000u64))
                ==> (((u & 1u64) != 0) == ((entry & 1u64) != 0)
                    && ((u & 4u64) != 0) == ((entry & 4u64) != 0)
                    && ((u & 128u64) != 0) == ((entry & 128u64) != 0)
                    && (u & 0x000F_FFFF_FFFF_F000u64) == (entry & 0x000F_FFFF_FFFF_F000u64)
                    && (u & 2u64) == 0 && (u & 0x8000_0000_0000_0000u64) == 0)
        ) by (bit_vector);
    }
}

pub proof fn lemma_encode_supervisor_leaf_4k_props(hpa: u64, writable: bool, exec: bool)
    requires
        is_valid_phys_4k(hpa),
        !(writable && exec),
    ensures
        ({
            let e = encode_supervisor_leaf_4k(hpa, writable, exec);
            pte_is_present(e)
                && !pte_is_user(e)
                && !pte_is_huge(e)
                && pte_addr(e) == hpa
                && pte_wx_safe(e)
                && (pte_is_writable(e) == writable)
                && (pte_is_nx(e) == !exec)
        }),
{
    lemma_pte_const_values();
    let e = encode_supervisor_leaf_4k(hpa, writable, exec);
    if writable {
        assert(e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64) | 2u64 | 0x8000_0000_0000_0000u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64) | 2u64 | 0x8000_0000_0000_0000u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) == 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) != 0 && (e & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else if !exec {
        assert(e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64) | 0x8000_0000_0000_0000u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == (((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64) | 0x8000_0000_0000_0000u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) == 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) == 0 && (e & 0x8000_0000_0000_0000u64) != 0)
        ) by (bit_vector);
    } else {
        assert(e == ((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64));
        assert(
            (hpa & !0x000F_FFFF_FFFF_F000u64) == 0
                && e == ((hpa & 0x000F_FFFF_FFFF_F000u64) | 1u64)
                ==> ((e & 1u64) != 0 && (e & 4u64) == 0 && (e & 128u64) == 0
                    && (e & 0x000F_FFFF_FFFF_F000u64) == hpa
                    && (e & 2u64) == 0 && (e & 0x8000_0000_0000_0000u64) == 0)
        ) by (bit_vector);
    }
}

// ---------------------------------------------------------------------------
// 4. Static partition map & spatial disjointness (matching `hv_disjointness.rs`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HpaRange {
    pub base: u64,
    pub len: u64,
}

impl HpaRange {
    pub open spec fn end_nat(self) -> nat {
        (self.base as nat) + (self.len as nat)
    }

    pub open spec fn wf(self) -> bool {
        self.len > 0
            && self.end_nat() <= MAX_HPA_END as nat
            && self.base % LARGE_PAGE_SIZE == 0
            && self.len % LARGE_PAGE_SIZE == 0
    }

    pub open spec fn overlaps(a: HpaRange, b: HpaRange) -> bool {
        a.len > 0
            && b.len > 0
            && (a.base as nat) < b.end_nat()
            && (b.base as nat) < a.end_nat()
    }

    pub open spec fn disjoint(a: HpaRange, b: HpaRange) -> bool {
        !Self::overlaps(a, b)
    }

    pub open spec fn contains_range(outer: HpaRange, inner: HpaRange) -> bool {
        inner.base >= outer.base && inner.end_nat() <= outer.end_nat()
    }

    pub open spec fn contains_frame(self, frame: u64) -> bool {
        frame % PAGE_SIZE == 0
            && Self::contains_range(self, HpaRange { base: frame, len: PAGE_SIZE })
    }

    pub open spec fn contains_huge_2m(self, base: u64) -> bool {
        base % LARGE_PAGE_SIZE == 0
            && (self.base as nat) <= base as nat
            && (base as nat) + (LARGE_PAGE_SIZE as nat) <= self.end_nat()
    }
}

pub proof fn lemma_disjoint_implies_no_shared_frame(a: HpaRange, b: HpaRange, f: u64)
    requires
        HpaRange::disjoint(a, b),
    ensures
        !(a.contains_frame(f) && b.contains_frame(f)),
{
    if a.contains_frame(f) && b.contains_frame(f) {
        assert(HpaRange::overlaps(a, b));
    }
}

pub proof fn lemma_contains_range_monotone_frames(outer: HpaRange, inner: HpaRange, f: u64)
    requires
        HpaRange::contains_range(outer, inner),
        inner.contains_frame(f),
    ensures
        outer.contains_frame(f),
{
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PartitionKind {
    Partition0,
    Agent,
}

pub struct PartitionSlice {
    pub partition_id: u16,
    pub kind: PartitionKind,
    pub hpa: HpaRange,
    pub dma_offset: u64,
    pub kernel_typed_len: u64,
    pub core_id: u16,
    pub p0_worker_id: u16,
    pub pt_quota_frames: u32,
}

impl PartitionSlice {
    pub open spec fn kernel_typed_range(self) -> HpaRange {
        HpaRange { base: self.hpa.base, len: self.kernel_typed_len }
    }

    pub open spec fn dma_arena_range(self) -> HpaRange {
        HpaRange { base: (self.hpa.base + self.dma_offset) as u64, len: AGENT_DMA_ARENA_SIZE }
    }

    pub open spec fn user_untyped_contains_frame(self, frame: u64) -> bool {
        self.kind == PartitionKind::Agent
            && self.hpa.contains_frame(frame)
            && !self.kernel_typed_range().contains_frame(frame)
            && !self.dma_arena_range().contains_frame(frame)
    }

    pub open spec fn kernel_typed_contains_frame(self, frame: u64) -> bool {
        self.kind == PartitionKind::Agent && self.kernel_typed_range().contains_frame(frame)
    }

    pub open spec fn dma_arena_contains_frame(self, frame: u64) -> bool {
        self.kind == PartitionKind::Agent && self.dma_arena_range().contains_frame(frame)
    }

    pub open spec fn dma_arena_contains_huge_2m(self, base: u64) -> bool {
        self.kind == PartitionKind::Agent && self.dma_arena_range().contains_huge_2m(base)
    }

    /// Mirrors `PartitionAddressSpace::user_untyped_gpa_to_hpa` in `address_space.rs`.
    pub open spec fn user_untyped_gpa_to_hpa(self, gpa: u64) -> Option<u64> {
        if self.kind != PartitionKind::Agent {
            None
        } else if (gpa & ((PAGE_SIZE - 1) as u64)) != 0 {
            None
        } else if (gpa as nat) + (PAGE_SIZE as nat) > self.hpa.len as nat {
            None
        } else if gpa < self.kernel_typed_len {
            None
        } else if (gpa as nat) < (self.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat)
            && (gpa as nat) + (PAGE_SIZE as nat) > self.dma_offset as nat
        {
            None
        } else if (self.hpa.base as nat) + (gpa as nat) > u64::MAX as nat {
            None
        } else {
            Some((self.hpa.base + gpa) as u64)
        }
    }

    pub open spec fn wf(self) -> bool {
        self.hpa.wf()
            && self.hpa.len <= USER_VA_LIMIT
            && self.pt_quota_frames > 0
            && match self.kind {
                PartitionKind::Partition0 =>
                    self.partition_id == 0
                        && self.dma_offset == 0
                        && self.kernel_typed_len == 0,
                PartitionKind::Agent =>
                    self.partition_id >= 1
                        && (self.partition_id as usize) <= MAX_AGENTS
                        && self.kernel_typed_len > 0
                        && self.kernel_typed_len % LARGE_PAGE_SIZE == 0
                        && (self.kernel_typed_len as nat) + (AGENT_DMA_ARENA_SIZE as nat)
                            + (LARGE_PAGE_SIZE as nat) <= self.hpa.len as nat
                        && self.dma_offset % LARGE_PAGE_SIZE == 0
                        && (self.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat)
                            <= self.hpa.len as nat
                        && HpaRange::disjoint(
                            HpaRange { base: 0, len: self.kernel_typed_len },
                            HpaRange { base: self.dma_offset, len: AGENT_DMA_ARENA_SIZE },
                        ),
            }
    }
}

pub proof fn lemma_user_untyped_gpa_to_hpa_confined(
    p: PartitionSlice,
    gpa: u64,
    hpa: u64,
)
    requires
        p.wf(),
        p.user_untyped_gpa_to_hpa(gpa) == Some(hpa),
    ensures
        hpa == p.hpa.base + gpa,
        p.user_untyped_contains_frame(hpa),
        p.hpa.contains_frame(hpa),
        !p.kernel_typed_range().contains_frame(hpa),
        !p.dma_arena_range().contains_frame(hpa),
        is_valid_phys_4k(hpa),
{
    assert(p.kind == PartitionKind::Agent);
    lemma_large_align_implies_page_align(p.hpa.base);
    lemma_page_align_mask_iff_mod(gpa);
    assert(gpa % PAGE_SIZE == 0);
    assert(p.hpa.base % PAGE_SIZE == 0);
    assert(hpa as nat == (p.hpa.base as nat) + (gpa as nat));
    assert(hpa % PAGE_SIZE == 0) by (nonlinear_arith)
        requires
            p.hpa.base % PAGE_SIZE == 0,
            gpa % PAGE_SIZE == 0,
            hpa as nat == (p.hpa.base as nat) + (gpa as nat);
    assert((hpa as nat) + (PAGE_SIZE as nat) <= p.hpa.end_nat());
    assert((hpa as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
    lemma_addr_in_52bit_is_valid_phys_4k(hpa);

    let kt = p.kernel_typed_range();
    let dma = p.dma_arena_range();
    assert(gpa >= p.kernel_typed_len);
    assert(hpa as nat >= kt.end_nat());
    assert(!kt.contains_frame(hpa));
    if dma.contains_frame(hpa) {
        assert((gpa as nat) >= p.dma_offset as nat);
        assert((gpa as nat) + (PAGE_SIZE as nat) <= (p.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat));
        assert(false);
    }
    assert(!dma.contains_frame(hpa));
    assert(p.user_untyped_contains_frame(hpa));
}

pub struct PtFramePool {
    pub hpa: HpaRange,
}

impl PtFramePool {
    pub open spec fn wf(self) -> bool {
        self.hpa.wf()
    }

    pub open spec fn total_frames(self) -> nat {
        (self.hpa.len / PAGE_SIZE) as nat
    }
}

pub open spec fn sum_quotas_prefix(parts: Seq<PartitionSlice>, n: int) -> nat
    decreases n,
{
    if n <= 0 {
        0
    } else {
        sum_quotas_prefix(parts, n - 1) + parts[n - 1].pt_quota_frames as nat
    }
}

pub open spec fn sum_quotas(parts: Seq<PartitionSlice>) -> nat {
    sum_quotas_prefix(parts, parts.len() as int)
}

pub struct StaticPartitionMap {
    pub hv_reserved: HpaRange,
    pub swiotlb: HpaRange,
    pub pt_pool: PtFramePool,
    pub partitions: Seq<PartitionSlice>,
}

impl StaticPartitionMap {
    pub open spec fn region_count(self) -> int {
        3 + self.partitions.len() as int
    }

    pub open spec fn region_at(self, idx: int) -> HpaRange
        recommends
            0 <= idx < self.region_count(),
    {
        if idx == 0 {
            self.hv_reserved
        } else if idx == 1 {
            self.swiotlb
        } else if idx == 2 {
            self.pt_pool.hpa
        } else {
            self.partitions[idx - 3].hpa
        }
    }

    pub open spec fn wf(self) -> bool {
        self.hv_reserved.wf()
            && self.swiotlb.wf()
            && self.pt_pool.wf()
            && self.partitions.len() >= 1
            && self.partitions.len() <= MAX_PARTITIONS
            && self.partitions[0].kind == PartitionKind::Partition0
            && (forall|k: int| 1 <= k < self.partitions.len() ==>
                (#[trigger] self.partitions[k]).kind == PartitionKind::Agent)
            && (forall|k: int| 0 <= k < self.partitions.len() ==>
                (#[trigger] self.partitions[k]).wf())
            && (forall|k1: int, k2: int|
                #![trigger self.partitions[k1].partition_id, self.partitions[k2].partition_id]
                0 <= k1 < k2 < self.partitions.len() ==>
                    self.partitions[k1].partition_id < self.partitions[k2].partition_id)
            && sum_quotas(self.partitions) <= self.pt_pool.total_frames()
            && (forall|i: int, j: int|
                0 <= i < self.region_count()
                    && 0 <= j < self.region_count()
                    && i != j
                ==> HpaRange::disjoint(self.region_at(i), self.region_at(j)))
    }
}

pub proof fn lemma_agent_frame_isolated_from_all_other_regions(
    map: StaticPartitionMap,
    owner: int,
    f: u64,
)
    requires
        map.wf(),
        1 <= owner < map.partitions.len(),
        map.partitions[owner].hpa.contains_frame(f),
    ensures
        !map.hv_reserved.contains_frame(f),
        !map.swiotlb.contains_frame(f),
        !map.pt_pool.hpa.contains_frame(f),
        forall|j: int| 0 <= j < map.partitions.len() && j != owner ==>
            !(#[trigger] map.partitions[j]).hpa.contains_frame(f),
{
    assert(map.region_at(0) == map.hv_reserved);
    assert(map.region_at(1) == map.swiotlb);
    assert(map.region_at(2) == map.pt_pool.hpa);
    assert(map.region_at(3 + owner) == map.partitions[owner].hpa);
    lemma_disjoint_implies_no_shared_frame(map.region_at(3 + owner), map.region_at(0), f);
    lemma_disjoint_implies_no_shared_frame(map.region_at(3 + owner), map.region_at(1), f);
    lemma_disjoint_implies_no_shared_frame(map.region_at(3 + owner), map.region_at(2), f);
    assert forall|j: int| 0 <= j < map.partitions.len() && j != owner implies
        !(#[trigger] map.partitions[j]).hpa.contains_frame(f)
    by {
        assert(map.region_at(3 + j) == map.partitions[j].hpa);
        lemma_disjoint_implies_no_shared_frame(map.region_at(3 + owner), map.region_at(3 + j), f);
    };
}

pub open spec fn allowed_guest_frame(map: StaticPartitionMap, owner: int, f: u64) -> bool
    recommends
        0 <= owner < map.partitions.len(),
{
    if owner == 0 {
        map.partitions[0].hpa.contains_frame(f)
            || exists|k: int| 1 <= k < map.partitions.len()
                && (#[trigger] map.partitions[k]).dma_arena_contains_frame(f)
    } else {
        map.partitions[owner].hpa.contains_frame(f)
    }
}

pub open spec fn allowed_guest_huge_2m(map: StaticPartitionMap, owner: int, base: u64) -> bool
    recommends
        0 <= owner < map.partitions.len(),
{
    if owner == 0 {
        map.partitions[0].hpa.contains_huge_2m(base)
            || exists|k: int| 1 <= k < map.partitions.len()
                && (#[trigger] map.partitions[k]).dma_arena_contains_huge_2m(base)
    } else {
        map.partitions[owner].hpa.contains_huge_2m(base)
    }
}

// ---------------------------------------------------------------------------
// 5. Raw 4-level page-table memory & hardware walk model
// ---------------------------------------------------------------------------

/// A single 4 KiB page-table frame holding 512 64-bit architectural entries.
pub struct PtFrame {
    pub entries: Seq<u64>,
}

impl PtFrame {
    pub open spec fn wf(self) -> bool {
        self.entries.len() == ENTRIES_PER_TABLE as int
    }

    pub open spec fn zeroed() -> PtFrame {
        PtFrame {
            entries: Seq::new(ENTRIES_PER_TABLE as nat, |_i: int| 0u64),
        }
    }

    pub open spec fn is_empty(self) -> bool {
        forall|i: int| 0 <= i < ENTRIES_PER_TABLE as int ==> !pte_is_present(#[trigger] self.entries[i])
    }

    pub open spec fn write(self, idx: usize, val: u64) -> PtFrame {
        PtFrame { entries: self.entries.update(idx as int, val) }
    }
}

/// Abstract backing frame memory storing all live 4 KiB page-table frames.
pub struct PtMem {
    pub frames: Map<u64, PtFrame>,
}

impl PtMem {
    pub open spec fn has_frame(self, f: u64) -> bool {
        self.frames.contains_key(f) && self.frames[f].wf()
    }

    pub open spec fn read_entry(self, f: u64, idx: usize) -> u64 {
        self.frames[f].entries[idx as int]
    }

    pub open spec fn write_entry(self, f: u64, idx: usize, val: u64) -> PtMem {
        PtMem {
            frames: self.frames.insert(f, self.frames[f].write(idx, val)),
        }
    }

    pub open spec fn alloc_zeroed(self, f: u64) -> PtMem {
        PtMem {
            frames: self.frames.insert(f, PtFrame::zeroed()),
        }
    }

    pub open spec fn free_frame(self, f: u64) -> PtMem {
        PtMem {
            frames: self.frames.remove(f),
        }
    }
}

/// Every frame outside `allowed` is identical (same existence and exact 512 entries).
pub open spec fn frames_unchanged_except(m1: PtMem, m2: PtMem, allowed: Set<u64>) -> bool {
    forall|f: u64| #![auto] !allowed.contains(f) ==> (
        m1.has_frame(f) == m2.has_frame(f)
            && (m1.has_frame(f) ==> m1.frames[f] == m2.frames[f])
    )
}

pub proof fn lemma_frames_unchanged_refl(m: PtMem, allowed: Set<u64>)
    ensures
        frames_unchanged_except(m, m, allowed),
{
}

pub proof fn lemma_frames_unchanged_trans(
    m1: PtMem,
    m2: PtMem,
    m3: PtMem,
    a1: Set<u64>,
    a2: Set<u64>,
)
    requires
        frames_unchanged_except(m1, m2, a1),
        frames_unchanged_except(m2, m3, a2),
    ensures
        frames_unchanged_except(m1, m3, a1.union(a2)),
{
}

pub proof fn lemma_frames_unchanged_mono(
    m1: PtMem,
    m2: PtMem,
    small: Set<u64>,
    large: Set<u64>,
)
    requires
        frames_unchanged_except(m1, m2, small),
        small.subset_of(large),
    ensures
        frames_unchanged_except(m1, m2, large),
{
}

/// Result of a hardware 4-level x86-64 page-table walk from `root_hpa` for `vaddr`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WalkLeaf {
    pub phys_frame: u64,
    pub is_huge_2m: bool,
    pub leaf_entry: u64,
    pub effective_user: bool,
    pub pml4e: u64,
    pub pdpte: u64,
    pub pde: u64,
}

/// Faithful architectural 4-level x86-64 translation walk for 4 KiB and 2 MiB leaves.
///
/// Computes `effective_user` as the conjunction of `U/S` across every traversed level,
/// matching Intel SDM Vol. 3A / AMD APM Vol. 2 paging rules.
pub open spec fn hw_walk_4level(mem: PtMem, root_hpa: u64, vaddr: u64) -> Option<WalkLeaf> {
    if !mem.has_frame(root_hpa) {
        None
    } else {
        let pml4e = mem.read_entry(root_hpa, pml4_index(vaddr));
        if !pte_is_present(pml4e) || pte_is_huge(pml4e) {
            None
        } else {
            let pdpt_hpa = pte_addr(pml4e);
            if !mem.has_frame(pdpt_hpa) {
                None
            } else {
                let pdpte = mem.read_entry(pdpt_hpa, pdpt_index(vaddr));
                if !pte_is_present(pdpte) || pte_is_huge(pdpte) {
                    None
                } else {
                    let pd_hpa = pte_addr(pdpte);
                    if !mem.has_frame(pd_hpa) {
                        None
                    } else {
                        let pde = mem.read_entry(pd_hpa, pd_index(vaddr));
                        if !pte_is_present(pde) {
                            None
                        } else if pte_is_huge(pde) {
                            Some(WalkLeaf {
                                phys_frame: pte_addr(pde),
                                is_huge_2m: true,
                                leaf_entry: pde,
                                effective_user: pte_is_user(pml4e)
                                    && pte_is_user(pdpte)
                                    && pte_is_user(pde),
                                pml4e,
                                pdpte,
                                pde,
                            })
                        } else {
                            let pt_hpa = pte_addr(pde);
                            if !mem.has_frame(pt_hpa) {
                                None
                            } else {
                                let pte = mem.read_entry(pt_hpa, pt_index(vaddr));
                                if !pte_is_present(pte) {
                                    None
                                } else {
                                    Some(WalkLeaf {
                                        phys_frame: pte_addr(pte),
                                        is_huge_2m: false,
                                        leaf_entry: pte,
                                        effective_user: pte_is_user(pml4e)
                                            && pte_is_user(pdpte)
                                            && pte_is_user(pde)
                                            && pte_is_user(pte),
                                        pml4e,
                                        pdpte,
                                        pde,
                                    })
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Finite supply of fresh, unallocated 4 KiB frames in `pt_pool` (modeling `PageTableMemory::alloc_zeroed_frame`).
pub struct AllocSupply {
    pub frames: Seq<u64>,
    pub cursor: nat,
}

impl AllocSupply {
    pub open spec fn remaining(self) -> nat {
        if self.cursor <= self.frames.len() {
            (self.frames.len() - self.cursor) as nat
        } else {
            0
        }
    }

    pub open spec fn valid_for(self, mem: PtMem, map: StaticPartitionMap) -> bool {
        self.cursor <= self.frames.len()
            && (forall|i: int| self.cursor as int <= i < self.frames.len() ==> (
                map.pt_pool.hpa.contains_frame(#[trigger] self.frames[i])
                    && is_valid_phys_4k(self.frames[i])
                    && !mem.frames.contains_key(self.frames[i])
            ))
            && (forall|i: int, j: int|
                self.cursor as int <= i < j < self.frames.len() ==>
                    self.frames[i] != self.frames[j])
    }

    pub open spec fn pop(self) -> (AllocSupply, Option<u64>) {
        if self.cursor < self.frames.len() {
            (
                AllocSupply { frames: self.frames, cursor: self.cursor + 1 },
                Some(self.frames[self.cursor as int]),
            )
        } else {
            (self, None)
        }
    }

    pub open spec fn advance(self, n: nat) -> AllocSupply {
        AllocSupply { frames: self.frames, cursor: self.cursor + n }
    }
}

// ---------------------------------------------------------------------------
// 6. Supervisor-only entry-area subtree (matching `cvm_hv::entry_area`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EntrySlotExpectation {
    Mapped { writable: bool, nx: bool },
    Unmapped,
}

/// Mirrors `expected_pt_slot` in `crates/cvm-hv/src/entry_area.rs`.
pub open spec fn expected_entry_pt_slot(idx: int) -> EntrySlotExpectation {
    let off: u64 = ((idx as u64) * PAGE_SIZE) as u64;
    if off == OFF_TRAMPOLINE {
        EntrySlotExpectation::Mapped { writable: false, nx: false }
    } else if off == OFF_GDT_TSS || off == OFF_IDT {
        EntrySlotExpectation::Mapped { writable: false, nx: true }
    } else if off == OFF_META {
        EntrySlotExpectation::Mapped { writable: true, nx: true }
    } else if off == OFF_GUARD_SYSCALL
        || off == OFF_GUARD_NMI
        || off == OFF_GUARD_DB
        || off == OFF_GUARD_DF
        || off == OFF_GUARD_MC
        || off == OFF_GUARD_VC_VE
        || off == OFF_GUARD_END
    {
        EntrySlotExpectation::Unmapped
    } else if off < OFF_GUARD_END {
        EntrySlotExpectation::Mapped { writable: true, nx: true }
    } else {
        EntrySlotExpectation::Unmapped
    }
}

pub open spec fn is_supervisor_parent_entry(e: u64, target_hpa: u64) -> bool {
    pte_is_present(e)
        && !pte_is_user(e)
        && !pte_is_huge(e)
        && pte_is_writable(e)
        && !pte_is_nx(e)
        && pte_addr(e) == target_hpa
}

/// Per-core supervisor-only `ENTRY_AREA_VA` subtree (`PDPT -> PD -> PT`).
pub struct EntryAreaSubtree {
    pub pdpt_hpa: u64,
    pub pd_hpa: u64,
    pub pt_hpa: u64,
}

impl EntryAreaSubtree {
    pub open spec fn table_frames(self) -> Set<u64> {
        Set::empty().insert(self.pdpt_hpa).insert(self.pd_hpa).insert(self.pt_hpa)
    }

    pub open spec fn wf(self, mem: PtMem, map: StaticPartitionMap) -> bool {
        self.pdpt_hpa != self.pd_hpa
            && self.pdpt_hpa != self.pt_hpa
            && self.pd_hpa != self.pt_hpa
            && map.pt_pool.hpa.contains_frame(self.pdpt_hpa)
            && map.pt_pool.hpa.contains_frame(self.pd_hpa)
            && map.pt_pool.hpa.contains_frame(self.pt_hpa)
            && mem.has_frame(self.pdpt_hpa)
            && mem.has_frame(self.pd_hpa)
            && mem.has_frame(self.pt_hpa)
            // PDPT[511] -> PD (U/S=0, RW, !NX, !PS); siblings absent.
            && is_supervisor_parent_entry(
                mem.read_entry(self.pdpt_hpa, ENTRY_AREA_PDPT_INDEX),
                self.pd_hpa,
            )
            && (forall|i: usize| i < ENTRIES_PER_TABLE && i != ENTRY_AREA_PDPT_INDEX ==>
                !pte_is_present(#[trigger] mem.read_entry(self.pdpt_hpa, i)))
            // PD[0] -> PT (U/S=0, RW, !NX, !PS); siblings absent.
            && is_supervisor_parent_entry(
                mem.read_entry(self.pd_hpa, ENTRY_AREA_PD_INDEX),
                self.pt_hpa,
            )
            && (forall|i: usize| i < ENTRIES_PER_TABLE && i != ENTRY_AREA_PD_INDEX ==>
                !pte_is_present(#[trigger] mem.read_entry(self.pd_hpa, i)))
            // PT slots match `expected_entry_pt_slot`, strictly U/S=0, non-huge, W^X, in hv_reserved.
            && (forall|i: usize| i < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(self.pt_hpa, i);
                match expected_entry_pt_slot(i as int) {
                    EntrySlotExpectation::Unmapped => !pte_is_present(e),
                    EntrySlotExpectation::Mapped { writable, nx } =>
                        pte_is_present(e)
                            && !pte_is_user(e)
                            && !pte_is_huge(e)
                            && pte_wx_safe(e)
                            && (pte_is_writable(e) == writable)
                            && (pte_is_nx(e) == nx)
                            && map.hv_reserved.contains_frame(pte_addr(e)),
                }
            }))
    }

    pub open spec fn linked_in_root(self, mem: PtMem, root_hpa: u64) -> bool {
        mem.has_frame(root_hpa)
            && is_supervisor_parent_entry(
                mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX),
                self.pdpt_hpa,
            )
    }
}

/// Hardware-walk consequence: any root linking a well-formed `EntryAreaSubtree` maps
/// every mapped entry-area page strictly supervisor-only (`!effective_user`), 4 KiB, W^X,
/// inside `hv_reserved` (disjoint from `swiotlb`, `pt_pool`, and all partitions).
pub proof fn lemma_entry_area_walk_supervisor_only(
    mem: PtMem,
    map: StaticPartitionMap,
    ea: EntryAreaSubtree,
    root_hpa: u64,
    idx: usize,
)
    requires
        map.wf(),
        ea.wf(mem, map),
        ea.linked_in_root(mem, root_hpa),
        idx < ENTRIES_PER_TABLE,
    ensures
        ({
            let va: u64 = (ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE) as u64;
            let w = hw_walk_4level(mem, root_hpa, va);
            match expected_entry_pt_slot(idx as int) {
                EntrySlotExpectation::Unmapped => w.is_none(),
                EntrySlotExpectation::Mapped { writable, nx } =>
                    w.is_some()
                        && !w.unwrap().is_huge_2m
                        && !w.unwrap().effective_user
                        && !pte_is_user(w.unwrap().pml4e)
                        && !pte_is_user(w.unwrap().pdpte)
                        && !pte_is_user(w.unwrap().pde)
                        && !pte_is_user(w.unwrap().leaf_entry)
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && (pte_is_writable(w.unwrap().leaf_entry) == writable)
                        && (pte_is_nx(w.unwrap().leaf_entry) == nx)
                        && map.hv_reserved.contains_frame(w.unwrap().phys_frame)
                        && !map.swiotlb.contains_frame(w.unwrap().phys_frame)
                        && !map.pt_pool.hpa.contains_frame(w.unwrap().phys_frame)
                        && (forall|k: int| 0 <= k < map.partitions.len() ==>
                            !(#[trigger] map.partitions[k]).hpa.contains_frame(w.unwrap().phys_frame)),
            }
        }),
{
    let off: u64 = ((idx as u64) * PAGE_SIZE) as u64;
    assert(off < 0x0020_0000u64);
    let va: u64 = (ENTRY_AREA_VA + off) as u64;
    assert(va >= 0xFFFF_FFFF_C000_0000u64 && va < 0xFFFF_FFFF_C020_0000u64);
    assert(
        (va >= 0xFFFF_FFFF_C000_0000u64 && va < 0xFFFF_FFFF_C020_0000u64) ==> (
            ((va >> 39u64) & 0x1FFu64) == 511u64
                && ((va >> 30u64) & 0x1FFu64) == 511u64
                && ((va >> 21u64) & 0x1FFu64) == 0u64
        )
    ) by (bit_vector);
    assert(pt_index(va) == idx) by (bit_vector)
        requires
            idx < 512usize,
            va == (0xFFFF_FFFF_C000_0000u64 + (idx as u64) * 4096u64) as u64;

    match expected_entry_pt_slot(idx as int) {
        EntrySlotExpectation::Unmapped => {},
        EntrySlotExpectation::Mapped { writable: _, nx: _ } => {
            let e = mem.read_entry(ea.pt_hpa, idx);
            let f = pte_addr(e);
            assert(map.hv_reserved.contains_frame(f));
            assert(map.region_at(0) == map.hv_reserved);
            assert(map.region_at(1) == map.swiotlb);
            assert(map.region_at(2) == map.pt_pool.hpa);
            lemma_disjoint_implies_no_shared_frame(map.region_at(0), map.region_at(1), f);
            lemma_disjoint_implies_no_shared_frame(map.region_at(0), map.region_at(2), f);
            assert forall|k: int| 0 <= k < map.partitions.len() implies
                !(#[trigger] map.partitions[k]).hpa.contains_frame(f)
            by {
                assert(map.region_at(3 + k) == map.partitions[k].hpa);
                lemma_disjoint_implies_no_shared_frame(map.region_at(0), map.region_at(3 + k), f);
            };
        }
    }
}

proof fn lemma_ea_preserved_by_unchanged_frames(
    m1: PtMem,
    m2: PtMem,
    map: StaticPartitionMap,
    ea: EntryAreaSubtree,
    allowed: Set<u64>,
)
    requires
        ea.wf(m1, map),
        frames_unchanged_except(m1, m2, allowed),
        ea.table_frames().disjoint(allowed),
    ensures
        ea.wf(m2, map),
{
    assert(ea.table_frames().contains(ea.pdpt_hpa));
    assert(ea.table_frames().contains(ea.pd_hpa));
    assert(ea.table_frames().contains(ea.pt_hpa));
    assert(!allowed.contains(ea.pdpt_hpa));
    assert(!allowed.contains(ea.pd_hpa));
    assert(!allowed.contains(ea.pt_hpa));
    assert(m2.frames[ea.pdpt_hpa] == m1.frames[ea.pdpt_hpa]);
    assert(m2.frames[ea.pd_hpa] == m1.frames[ea.pd_hpa]);
    assert(m2.frames[ea.pt_hpa] == m1.frames[ea.pt_hpa]);
    assert forall|i: usize| i < ENTRIES_PER_TABLE implies
        #[trigger] m2.read_entry(ea.pdpt_hpa, i) == m1.read_entry(ea.pdpt_hpa, i) by {};
    assert forall|i: usize| i < ENTRIES_PER_TABLE implies
        #[trigger] m2.read_entry(ea.pd_hpa, i) == m1.read_entry(ea.pd_hpa, i) by {};
    assert forall|i: usize| i < ENTRIES_PER_TABLE implies
        #[trigger] m2.read_entry(ea.pt_hpa, i) == m1.read_entry(ea.pt_hpa, i) by {};
}

proof fn lemma_ea_link_preserved_by_unchanged_root(
    m1: PtMem,
    m2: PtMem,
    ea: EntryAreaSubtree,
    root_hpa: u64,
    allowed: Set<u64>,
)
    requires
        ea.linked_in_root(m1, root_hpa),
        frames_unchanged_except(m1, m2, allowed),
        !allowed.contains(root_hpa),
    ensures
        ea.linked_in_root(m2, root_hpa),
{
    assert(m2.frames[root_hpa] == m1.frames[root_hpa]);
}

// ---------------------------------------------------------------------------
// 7. 4-level page-table root states (`UserRootState`, `StaticKernelRootState`, `HvCoreRootState`)
// ---------------------------------------------------------------------------

/// 4-level user-ASID root (`asid in 1..=63`) with strict level-stratified ownership,
/// single-parent tree injectivity, W^X, `U/S = 1`, and `[USER_AND_CACHE_UNTYPED]` confinement.
pub struct UserRootState {
    pub root_hpa: u64,
    pub pdpts: Set<u64>,
    pub pds: Set<u64>,
    pub pts: Set<u64>,
}

impl UserRootState {
    pub open spec fn owned_frames(self) -> Set<u64> {
        self.pdpts.union(self.pds).union(self.pts).insert(self.root_hpa)
    }

    pub open spec fn wf(
        self,
        mem: PtMem,
        map: StaticPartitionMap,
        owner: int,
        ea: EntryAreaSubtree,
    ) -> bool {
        1 <= owner < map.partitions.len()
            // Finiteness for exact quota accounting.
            // Pairwise disjoint level sets (guarantees acyclicity & no cross-level aliasing).
            && !self.pdpts.contains(self.root_hpa)
            && !self.pds.contains(self.root_hpa)
            && !self.pts.contains(self.root_hpa)
            && self.pdpts.disjoint(self.pds)
            && self.pdpts.disjoint(self.pts)
            && self.pds.disjoint(self.pts)
            // All owned frames lie in `pt_pool` and are live in `mem`.
            && (forall|t: u64| #[trigger] self.owned_frames().contains(t) ==> (
                map.pt_pool.hpa.contains_frame(t) && mem.has_frame(t)
            ))
            // Supervisor-only entry area linked at PML4[511]; upper half [256, 511) empty.
            && ea.linked_in_root(mem, self.root_hpa)
            && (forall|i4: usize| USER_PML4_ENTRIES <= i4 < ENTRY_AREA_PML4_INDEX ==>
                !pte_is_present(#[trigger] mem.read_entry(self.root_hpa, i4)))
            // PML4[0..256]: present => U/S=1, !PS, points to distinct table in `pdpts`.
            && (forall|i4: usize| i4 < USER_PML4_ENTRIES ==> ({
                let e = #[trigger] mem.read_entry(self.root_hpa, i4);
                pte_is_present(e) ==> (
                    pte_is_user(e) && !pte_is_huge(e) && self.pdpts.contains(pte_addr(e))
                )
            }))
            && (forall|i: usize, j: usize|
                i < USER_PML4_ENTRIES && j < USER_PML4_ENTRIES && i != j
                    && pte_is_present(#[trigger] mem.read_entry(self.root_hpa, i))
                    && pte_is_present(#[trigger] mem.read_entry(self.root_hpa, j))
                ==> pte_addr(mem.read_entry(self.root_hpa, i))
                    != pte_addr(mem.read_entry(self.root_hpa, j)))
            // PDPT level: present => U/S=1, !PS, points to table in `pds`; single parent.
            && (forall|t: u64, i3: usize| self.pdpts.contains(t) && i3 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i3);
                pte_is_present(e) ==> (
                    pte_is_user(e) && !pte_is_huge(e) && self.pds.contains(pte_addr(e))
                )
            }))
            && (forall|t1: u64, i1: usize, t2: u64, i2: usize|
                self.pdpts.contains(t1) && i1 < ENTRIES_PER_TABLE
                    && self.pdpts.contains(t2) && i2 < ENTRIES_PER_TABLE
                    && (t1 != t2 || i1 != i2)
                    && pte_is_present(#[trigger] mem.read_entry(t1, i1))
                    && pte_is_present(#[trigger] mem.read_entry(t2, i2))
                ==> pte_addr(mem.read_entry(t1, i1)) != pte_addr(mem.read_entry(t2, i2)))
            // PD level: present => U/S=1, !PS (no huge leaves in user ASIDs), points to `pts`; single parent.
            && (forall|t: u64, i2: usize| self.pds.contains(t) && i2 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i2);
                pte_is_present(e) ==> (
                    pte_is_user(e) && !pte_is_huge(e) && self.pts.contains(pte_addr(e))
                )
            }))
            && (forall|t1: u64, i1: usize, t2: u64, i2: usize|
                self.pds.contains(t1) && i1 < ENTRIES_PER_TABLE
                    && self.pds.contains(t2) && i2 < ENTRIES_PER_TABLE
                    && (t1 != t2 || i1 != i2)
                    && pte_is_present(#[trigger] mem.read_entry(t1, i1))
                    && pte_is_present(#[trigger] mem.read_entry(t2, i2))
                ==> pte_addr(mem.read_entry(t1, i1)) != pte_addr(mem.read_entry(t2, i2)))
            // PT level: present => 4 KiB leaf, U/S=1, !PS, W^X, strictly inside `[USER_AND_CACHE_UNTYPED]`.
            && (forall|t: u64, i1: usize| self.pts.contains(t) && i1 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i1);
                pte_is_present(e) ==> (
                    pte_is_user(e)
                        && !pte_is_huge(e)
                        && pte_wx_safe(e)
                        && map.partitions[owner].user_untyped_contains_frame(pte_addr(e))
                )
            }))
    }
}

proof fn lemma_user_root_preserved_by_unchanged_frames(
    m1: PtMem,
    m2: PtMem,
    map: StaticPartitionMap,
    owner: int,
    ea: EntryAreaSubtree,
    u: UserRootState,
    allowed: Set<u64>,
)
    requires
        u.wf(m1, map, owner, ea),
        frames_unchanged_except(m1, m2, allowed),
        u.owned_frames().disjoint(allowed),
    ensures
        u.wf(m2, map, owner, ea),
{
    assert forall|t: u64| #[trigger] u.owned_frames().contains(t) implies (
        map.pt_pool.hpa.contains_frame(t)
            && m2.has_frame(t)
            && m2.frames[t] == m1.frames[t]
    ) by {
        assert(!allowed.contains(t));
    };
    assert(u.owned_frames().contains(u.root_hpa));
    assert(m2.frames[u.root_hpa] == m1.frames[u.root_hpa]);
    assert forall|t: u64, i: usize| u.owned_frames().contains(t) && i < ENTRIES_PER_TABLE implies
        #[trigger] m2.read_entry(t, i) == m1.read_entry(t, i) by {};
}

/// Any successful 4-level lower-half walk on a well-formed `UserRootState` is strictly
/// confined to the owner's `[USER_AND_CACHE_UNTYPED]` slice with `U/S = 1` on all levels,
/// W^X, non-huge, and disjoint from every other static region and partition.
pub proof fn lemma_user_root_walk_confined(
    mem: PtMem,
    map: StaticPartitionMap,
    owner: int,
    ea: EntryAreaSubtree,
    u: UserRootState,
    vaddr: u64,
    leaf: WalkLeaf,
)
    requires
        map.wf(),
        u.wf(mem, map, owner, ea),
        vaddr < USER_VA_LIMIT,
        hw_walk_4level(mem, u.root_hpa, vaddr) == Some(leaf),
    ensures
        !leaf.is_huge_2m,
        leaf.effective_user,
        pte_is_user(leaf.pml4e),
        pte_is_user(leaf.pdpte),
        pte_is_user(leaf.pde),
        pte_is_user(leaf.leaf_entry),
        pte_wx_safe(leaf.leaf_entry),
        u.pdpts.contains(pte_addr(leaf.pml4e)),
        u.pds.contains(pte_addr(leaf.pdpte)),
        u.pts.contains(pte_addr(leaf.pde)),
        map.partitions[owner].user_untyped_contains_frame(leaf.phys_frame),
        map.partitions[owner].hpa.contains_frame(leaf.phys_frame),
        !map.hv_reserved.contains_frame(leaf.phys_frame),
        !map.swiotlb.contains_frame(leaf.phys_frame),
        !map.pt_pool.hpa.contains_frame(leaf.phys_frame),
        forall|j: int| 0 <= j < map.partitions.len() && j != owner ==>
            !(#[trigger] map.partitions[j]).hpa.contains_frame(leaf.phys_frame),
{
    lemma_user_va_indices_bounded(vaddr);
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    assert(i4 < USER_PML4_ENTRIES);
    let pml4e = mem.read_entry(u.root_hpa, i4);
    assert(pte_is_present(pml4e) && pte_is_user(pml4e) && !pte_is_huge(pml4e));
    let pdpt_hpa = pte_addr(pml4e);
    assert(u.pdpts.contains(pdpt_hpa));
    let pdpte = mem.read_entry(pdpt_hpa, i3);
    assert(pte_is_present(pdpte) && pte_is_user(pdpte) && !pte_is_huge(pdpte));
    let pd_hpa = pte_addr(pdpte);
    assert(u.pds.contains(pd_hpa));
    let pde = mem.read_entry(pd_hpa, i2);
    assert(pte_is_present(pde) && pte_is_user(pde) && !pte_is_huge(pde));
    let pt_hpa = pte_addr(pde);
    assert(u.pts.contains(pt_hpa));
    let pte = mem.read_entry(pt_hpa, i1);
    assert(pte_is_present(pte) && pte_is_user(pte) && !pte_is_huge(pte) && pte_wx_safe(pte));
    assert(map.partitions[owner].user_untyped_contains_frame(leaf.phys_frame));
    lemma_agent_frame_isolated_from_all_other_regions(map, owner, leaf.phys_frame);
}

/// Static `asid = 0` root (agent kernel ASID or Partition 0 worker root).
pub struct StaticKernelRootState {
    pub root_hpa: u64,
    pub pdpts: Set<u64>,
    pub pds: Set<u64>,
    pub pts: Set<u64>,
}

impl StaticKernelRootState {
    pub open spec fn owned_frames(self) -> Set<u64> {
        self.pdpts.union(self.pds).union(self.pts).insert(self.root_hpa)
    }

    pub open spec fn wf(
        self,
        mem: PtMem,
        map: StaticPartitionMap,
        owner: int,
        ea: EntryAreaSubtree,
    ) -> bool {
        0 <= owner < map.partitions.len()
            && !self.pdpts.contains(self.root_hpa)
            && !self.pds.contains(self.root_hpa)
            && !self.pts.contains(self.root_hpa)
            && self.pdpts.disjoint(self.pds)
            && self.pdpts.disjoint(self.pts)
            && self.pds.disjoint(self.pts)
            && (forall|t: u64| #[trigger] self.owned_frames().contains(t) ==> (
                map.pt_pool.hpa.contains_frame(t) && mem.has_frame(t)
            ))
            && ea.linked_in_root(mem, self.root_hpa)
            && (forall|i4: usize| USER_PML4_ENTRIES <= i4 < ENTRY_AREA_PML4_INDEX ==>
                !pte_is_present(#[trigger] mem.read_entry(self.root_hpa, i4)))
            && (forall|i4: usize| i4 < USER_PML4_ENTRIES ==> ({
                let e = #[trigger] mem.read_entry(self.root_hpa, i4);
                pte_is_present(e) ==> (
                    pte_is_user(e) && !pte_is_huge(e) && self.pdpts.contains(pte_addr(e))
                )
            }))
            && (forall|t: u64, i3: usize| self.pdpts.contains(t) && i3 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i3);
                pte_is_present(e) ==> (
                    pte_is_user(e) && !pte_is_huge(e) && self.pds.contains(pte_addr(e))
                )
            }))
            && (forall|t: u64, i2: usize| self.pds.contains(t) && i2 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i2);
                pte_is_present(e) ==> (
                    pte_is_user(e)
                        && if pte_is_huge(e) {
                            pte_wx_safe(e)
                                && pte_is_nx(e)
                                && allowed_guest_huge_2m(map, owner, pte_addr(e))
                        } else {
                            self.pts.contains(pte_addr(e))
                        }
                )
            }))
            && (forall|t: u64, i1: usize| self.pts.contains(t) && i1 < ENTRIES_PER_TABLE ==> ({
                let e = #[trigger] mem.read_entry(t, i1);
                pte_is_present(e) ==> (
                    pte_is_user(e)
                        && !pte_is_huge(e)
                        && pte_wx_safe(e)
                        && (if owner >= 1 {
                            map.partitions[owner].kernel_typed_contains_frame(pte_addr(e))
                        } else {
                            map.partitions[0].hpa.contains_frame(pte_addr(e))
                        })
                )
            }))
    }
}

proof fn lemma_kernel_root_preserved_by_unchanged_frames(
    m1: PtMem,
    m2: PtMem,
    map: StaticPartitionMap,
    owner: int,
    ea: EntryAreaSubtree,
    kr: StaticKernelRootState,
    allowed: Set<u64>,
)
    requires
        kr.wf(m1, map, owner, ea),
        frames_unchanged_except(m1, m2, allowed),
        kr.owned_frames().disjoint(allowed),
    ensures
        kr.wf(m2, map, owner, ea),
{
    assert forall|t: u64| #[trigger] kr.owned_frames().contains(t) implies (
        map.pt_pool.hpa.contains_frame(t)
            && m2.has_frame(t)
            && m2.frames[t] == m1.frames[t]
    ) by {
        assert(!allowed.contains(t));
    };
    assert(kr.owned_frames().contains(kr.root_hpa));
    assert(m2.frames[kr.root_hpa] == m1.frames[kr.root_hpa]);
    assert forall|t: u64, i: usize| kr.owned_frames().contains(t) && i < ENTRIES_PER_TABLE implies
        #[trigger] m2.read_entry(t, i) == m1.read_entry(t, i) by {};
}

/// Private per-core hypervisor root `hv_cr3[c]`.
pub struct HvCoreRootState {
    pub root_hpa: u64,
    pub private_tables: Set<u64>,
}

impl HvCoreRootState {
    pub open spec fn owned_frames(self) -> Set<u64> {
        self.private_tables.insert(self.root_hpa)
    }

    pub open spec fn wf(
        self,
        mem: PtMem,
        map: StaticPartitionMap,
        ea: EntryAreaSubtree,
    ) -> bool {
!self.private_tables.contains(self.root_hpa)
            && (forall|t: u64| #[trigger] self.owned_frames().contains(t) ==> (
                map.pt_pool.hpa.contains_frame(t) && mem.has_frame(t)
            ))
            && ea.linked_in_root(mem, self.root_hpa)
    }
}

// ---------------------------------------------------------------------------
// 8. Partition & full system state
// ---------------------------------------------------------------------------

pub struct PartitionState {
    pub kind: PartitionKind,
    pub core_id: usize,
    /// For Partition 0, `kernel_roots[0..w]` are its per-worker `asid = 0` roots.
    /// For Agents, `kernel_roots` has length 1 holding its `asid = 0` kernel root.
    pub kernel_roots: Seq<StaticKernelRootState>,
    pub worker_core_ids: Seq<usize>,
    /// Active user-ASID roots (`1..=MAX_USER_ASIDS`); always empty for Partition 0.
    pub user_roots: Map<u16, UserRootState>,
    /// Exact set of all page-table frames currently charged to this partition's quota.
    pub charged_frames: Set<u64>,
    pub quota_limit: nat,
}

impl PartitionState {
    pub open spec fn kernel_owns_frame(self, f: u64) -> bool {
        exists|w: int| 0 <= w < self.kernel_roots.len()
            && (#[trigger] self.kernel_roots[w]).owned_frames().contains(f)
    }

    pub open spec fn kernel_owned_frames(self) -> Set<u64> {
        self.charged_frames.filter(|f: u64| self.kernel_owns_frame(f))
    }

    pub open spec fn user_owned_frames(self, asid: u16) -> Set<u64> {
        if self.user_roots.contains_key(asid) {
            self.user_roots[asid].owned_frames()
        } else {
            Set::empty()
        }
    }

    pub open spec fn quota_used(self) -> nat {
        self.charged_frames.len()
    }

    pub open spec fn wf(
        self,
        mem: PtMem,
        map: StaticPartitionMap,
        owner: int,
        eas: Seq<EntryAreaSubtree>,
    ) -> bool {
        0 <= owner < map.partitions.len()
            && self.kind == map.partitions[owner].kind
            && self.quota_limit == map.partitions[owner].pt_quota_frames as nat
            && self.charged_frames.len() <= self.quota_limit
            && (forall|f: u64| #[trigger] self.charged_frames.contains(f) ==> map.pt_pool.hpa.contains_frame(f))
            && self.core_id < eas.len()
            && self.kernel_roots.len() == self.worker_core_ids.len()
            && self.kernel_roots.len() >= 1
            && (self.kind == PartitionKind::Agent ==>
                self.kernel_roots.len() == 1 && self.worker_core_ids[0] == self.core_id)
            && (self.kind == PartitionKind::Partition0 ==> self.user_roots.dom().is_empty())
            // All worker core ids valid; every kernel root well-formed and linked to its core's EA.
            && (forall|w: int| 0 <= w < self.worker_core_ids.len() ==>
                (#[trigger] self.worker_core_ids[w]) < eas.len())
            && (forall|w: int| 0 <= w < self.kernel_roots.len() ==> (
                (#[trigger] self.kernel_roots[w]).wf(mem, map, owner, eas[self.worker_core_ids[w] as int])
                    && self.kernel_roots[w].owned_frames().subset_of(self.charged_frames)
            ))
            // Kernel roots pairwise disjoint across workers.
            && (forall|w1: int, w2: int|
                0 <= w1 < w2 < self.kernel_roots.len() ==>
                    self.kernel_roots[w1].owned_frames().disjoint(self.kernel_roots[w2].owned_frames()))
            // All user-ASID keys in 1..=63; every user root well-formed and linked to core_id's EA.
            && (forall|a: u16| #[trigger] self.user_roots.contains_key(a) ==> (
                a >= 1 && a <= MAX_USER_ASIDS
                    && self.user_roots[a].wf(mem, map, owner, eas[self.core_id as int])
                    && self.user_roots[a].owned_frames().subset_of(self.charged_frames)
            ))
            // Every user root is disjoint from every kernel root.
            && (forall|a: u16, w: int|
                self.user_roots.contains_key(a) && 0 <= w < self.kernel_roots.len() ==>
                    (#[trigger] self.user_roots[a]).owned_frames().disjoint(
                        (#[trigger] self.kernel_roots[w]).owned_frames()
                    ))
            // Distinct user roots are pairwise disjoint.
            && (forall|a1: u16, a2: u16|
                self.user_roots.contains_key(a1)
                    && self.user_roots.contains_key(a2)
                    && a1 != a2
                ==> (#[trigger] self.user_roots[a1]).owned_frames().disjoint(
                    (#[trigger] self.user_roots[a2]).owned_frames()
                ))
            // Exact charge accounting: every charged frame belongs to a kernel or user root.
            && (forall|f: u64| #[trigger] self.charged_frames.contains(f) ==> (
                (exists|w: int| 0 <= w < self.kernel_roots.len()
                    && (#[trigger] self.kernel_roots[w]).owned_frames().contains(f))
                || (exists|a: u16| self.user_roots.contains_key(a)
                    && #[trigger] self.user_roots[a].owned_frames().contains(f))
            ))
    }
}

pub struct HvSystemState {
    pub map: StaticPartitionMap,
    pub mem: PtMem,
    pub entry_areas: Seq<EntryAreaSubtree>,
    pub hv_roots: Seq<HvCoreRootState>,
    pub partitions: Seq<PartitionState>,
}

impl HvSystemState {
    pub open spec fn wf(self) -> bool {
        self.map.wf()
            && self.entry_areas.len() >= 1
            && self.hv_roots.len() == self.entry_areas.len()
            && self.partitions.len() == self.map.partitions.len()
            // Entry areas well-formed and pairwise disjoint.
            && (forall|c: int| 0 <= c < self.entry_areas.len() ==>
                (#[trigger] self.entry_areas[c]).wf(self.mem, self.map))
            && (forall|c1: int, c2: int| 0 <= c1 < c2 < self.entry_areas.len() ==>
                self.entry_areas[c1].table_frames().disjoint(self.entry_areas[c2].table_frames()))
            // Per-core `hv_cr3[c]` roots well-formed, pairwise disjoint, disjoint from all entry areas.
            && (forall|c: int| 0 <= c < self.hv_roots.len() ==>
                (#[trigger] self.hv_roots[c]).wf(self.mem, self.map, self.entry_areas[c]))
            && (forall|c1: int, c2: int| 0 <= c1 < c2 < self.hv_roots.len() ==>
                self.hv_roots[c1].owned_frames().disjoint(self.hv_roots[c2].owned_frames()))
            && (forall|c1: int, c2: int|
                0 <= c1 < self.hv_roots.len() && 0 <= c2 < self.entry_areas.len() ==>
                    self.hv_roots[c1].owned_frames().disjoint(self.entry_areas[c2].table_frames()))
            // Partitions well-formed, pairwise disjoint, disjoint from all `hv_cr3[c]` and entry areas.
            && (forall|k: int| 0 <= k < self.partitions.len() ==>
                (#[trigger] self.partitions[k]).wf(self.mem, self.map, k, self.entry_areas))
            && (forall|k1: int, k2: int| 0 <= k1 < k2 < self.partitions.len() ==>
                self.partitions[k1].charged_frames.disjoint(self.partitions[k2].charged_frames))
            && (forall|k: int, c: int|
                0 <= k < self.partitions.len() && 0 <= c < self.entry_areas.len() ==>
                    self.partitions[k].charged_frames.disjoint(self.entry_areas[c].table_frames()))
            && (forall|k: int, c: int|
                0 <= k < self.partitions.len() && 0 <= c < self.hv_roots.len() ==>
                    self.partitions[k].charged_frames.disjoint(self.hv_roots[c].owned_frames()))
    }

    pub open spec fn update_mem_and_partition(
        self,
        new_mem: PtMem,
        idx: int,
        new_p: PartitionState,
    ) -> HvSystemState {
        HvSystemState {
            map: self.map,
            mem: new_mem,
            entry_areas: self.entry_areas,
            hv_roots: self.hv_roots,
            partitions: self.partitions.update(idx, new_p),
        }
    }
}

/// System-wide supervisor-only entry-area invariant covering every root in existence:
/// `hv_cr3[c]`, Partition 0 worker roots, agent kernel-ASID roots, and active user-ASID roots.
pub open spec fn root_entry_area_ok(s: HvSystemState, c: int, root_hpa: u64) -> bool {
    0 <= c < s.entry_areas.len()
        && s.entry_areas[c].wf(s.mem, s.map)
        && s.entry_areas[c].linked_in_root(s.mem, root_hpa)
}

pub open spec fn all_roots_have_supervisor_entry_area(s: HvSystemState) -> bool {
    (forall|c: int| 0 <= c < s.hv_roots.len() ==>
        root_entry_area_ok(s, c, (#[trigger] s.hv_roots[c]).root_hpa))
    && (forall|k: int, w: int|
        0 <= k < s.partitions.len()
            && 0 <= w < s.partitions[k].kernel_roots.len()
            && 0 <= w < s.partitions[k].worker_core_ids.len()
        ==> root_entry_area_ok(
            s,
            s.partitions[k].worker_core_ids[w] as int,
            (#[trigger] s.partitions[k].kernel_roots[w]).root_hpa,
        ))
    && (forall|k: int, a: u16|
        0 <= k < s.partitions.len() && #[trigger] s.partitions[k].user_roots.contains_key(a)
        ==> root_entry_area_ok(
            s,
            s.partitions[k].core_id as int,
            s.partitions[k].user_roots[a].root_hpa,
        ))
}

pub proof fn lemma_wf_implies_all_roots_supervisor_entry_area(s: HvSystemState)
    requires
        s.wf(),
    ensures
        all_roots_have_supervisor_entry_area(s),
{
    assert forall|c: int| 0 <= c < s.hv_roots.len() implies
        root_entry_area_ok(s, c, (#[trigger] s.hv_roots[c]).root_hpa)
    by {
        assert(s.entry_areas[c].wf(s.mem, s.map));
        assert(s.hv_roots[c].wf(s.mem, s.map, s.entry_areas[c]));
    };
    assert forall|k: int, w: int|
        0 <= k < s.partitions.len()
            && 0 <= w < s.partitions[k].kernel_roots.len()
            && 0 <= w < s.partitions[k].worker_core_ids.len()
        implies root_entry_area_ok(
            s,
            s.partitions[k].worker_core_ids[w] as int,
            (#[trigger] s.partitions[k].kernel_roots[w]).root_hpa,
        )
    by {
        let p = s.partitions[k];
        assert(p.wf(s.mem, s.map, k, s.entry_areas));
        let kr = p.kernel_roots[w];
        let c = p.worker_core_ids[w] as int;
        assert(0 <= c < s.entry_areas.len());
        assert(s.entry_areas[c].wf(s.mem, s.map));
        assert(kr.wf(s.mem, s.map, k, s.entry_areas[c]));
    };
    assert forall|k: int, a: u16|
        0 <= k < s.partitions.len() && #[trigger] s.partitions[k].user_roots.contains_key(a)
        implies root_entry_area_ok(
            s,
            s.partitions[k].core_id as int,
            s.partitions[k].user_roots[a].root_hpa,
        )
    by {
        let p = s.partitions[k];
        assert(p.wf(s.mem, s.map, k, s.entry_areas));
        let c = p.core_id as int;
        assert(0 <= c < s.entry_areas.len());
        assert(s.entry_areas[c].wf(s.mem, s.map));
        assert(p.user_roots[a].wf(s.mem, s.map, k, s.entry_areas[c]));
    };
}

/// Frame-preservation predicate ensuring that kernel ASIDs, entry areas, `hv_cr3[c]`,
/// all other partitions, and all other user ASIDs are 100% unmodified.
pub open spec fn kernel_and_isolation_preserved(
    s: HvSystemState,
    s2: HvSystemState,
    caller_idx: int,
    asid: u16,
) -> bool {
    s2.map == s.map
        && s2.entry_areas == s.entry_areas
        && s2.hv_roots == s.hv_roots
        && s2.partitions.len() == s.partitions.len()
        // All other partitions' metadata untouched.
        && (forall|j: int| 0 <= j < s.partitions.len() && j != caller_idx ==>
            s2.partitions[j] == s.partitions[j])
        // Caller's kernel root(s), core_id, quota_limit, and other user ASIDs untouched.
        && (0 <= caller_idx < s.partitions.len() ==> (
            s2.partitions[caller_idx].kind == s.partitions[caller_idx].kind
                && s2.partitions[caller_idx].core_id == s.partitions[caller_idx].core_id
                && s2.partitions[caller_idx].kernel_roots == s.partitions[caller_idx].kernel_roots
                && s2.partitions[caller_idx].worker_core_ids == s.partitions[caller_idx].worker_core_ids
                && s2.partitions[caller_idx].quota_limit == s.partitions[caller_idx].quota_limit
                && s2.partitions[caller_idx].user_roots.remove(asid)
                    == s.partitions[caller_idx].user_roots.remove(asid)
        ))
        // Entry-area table frames byte-for-byte unchanged.
        && (forall|c: int, f: u64|
            0 <= c < s.entry_areas.len()
                && #[trigger] s.entry_areas[c].table_frames().contains(f)
            ==> s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f]))
        // `hv_cr3[c]` frames byte-for-byte unchanged.
        && (forall|c: int, f: u64|
            0 <= c < s.hv_roots.len()
                && #[trigger] s.hv_roots[c].owned_frames().contains(f)
            ==> s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f]))
        // Every partition's kernel-ASID (asid=0) frames byte-for-byte unchanged.
        && (forall|k: int, w: int, f: u64|
            0 <= k < s.partitions.len()
                && 0 <= w < s.partitions[k].kernel_roots.len()
                && #[trigger] s.partitions[k].kernel_roots[w].owned_frames().contains(f)
            ==> s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f]))
        // Every other partition's user-ASID frames byte-for-byte unchanged.
        && (forall|k: int, a: u16, f: u64|
            0 <= k < s.partitions.len()
                && k != caller_idx
                && s.partitions[k].user_roots.contains_key(a)
                && #[trigger] s.partitions[k].user_roots[a].owned_frames().contains(f)
            ==> s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f]))
        // Caller's other user-ASID frames (a != asid) byte-for-byte unchanged.
        && (0 <= caller_idx < s.partitions.len() ==>
            forall|a: u16, f: u64|
                a != asid
                    && s.partitions[caller_idx].user_roots.contains_key(a)
                    && #[trigger] s.partitions[caller_idx].user_roots[a].owned_frames().contains(f)
                ==> s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f]))
}

proof fn lemma_kernel_and_isolation_refl(s: HvSystemState, caller_idx: int, asid: u16)
    ensures
        kernel_and_isolation_preserved(s, s, caller_idx, asid),
{
}

proof fn lemma_kernel_and_isolation_trans(
    s1: HvSystemState,
    s2: HvSystemState,
    s3: HvSystemState,
    caller_idx: int,
    asid: u16,
)
    requires
        kernel_and_isolation_preserved(s1, s2, caller_idx, asid),
        kernel_and_isolation_preserved(s2, s3, caller_idx, asid),
    ensures
        kernel_and_isolation_preserved(s1, s3, caller_idx, asid),
{
    assert forall|c: int, f: u64|
        0 <= c < s1.entry_areas.len()
            && #[trigger] s1.entry_areas[c].table_frames().contains(f)
        implies s3.mem.has_frame(f) == s1.mem.has_frame(f)
            && (s1.mem.has_frame(f) ==> s3.mem.frames[f] == s1.mem.frames[f])
    by {
        assert(s2.entry_areas[c] == s1.entry_areas[c]);
    };
    assert forall|c: int, f: u64|
        0 <= c < s1.hv_roots.len()
            && #[trigger] s1.hv_roots[c].owned_frames().contains(f)
        implies s3.mem.has_frame(f) == s1.mem.has_frame(f)
            && (s1.mem.has_frame(f) ==> s3.mem.frames[f] == s1.mem.frames[f])
    by {
        assert(s2.hv_roots[c] == s1.hv_roots[c]);
    };
    assert forall|k: int, w: int, f: u64|
        0 <= k < s1.partitions.len()
            && 0 <= w < s1.partitions[k].kernel_roots.len()
            && #[trigger] s1.partitions[k].kernel_roots[w].owned_frames().contains(f)
        implies s3.mem.has_frame(f) == s1.mem.has_frame(f)
            && (s1.mem.has_frame(f) ==> s3.mem.frames[f] == s1.mem.frames[f])
    by {
        if k == caller_idx {
            assert(s2.partitions[caller_idx].kernel_roots == s1.partitions[caller_idx].kernel_roots);
        } else {
            assert(s2.partitions[k] == s1.partitions[k]);
        }
    };
    assert forall|k: int, a: u16, f: u64|
        0 <= k < s1.partitions.len()
            && k != caller_idx
            && s1.partitions[k].user_roots.contains_key(a)
            && #[trigger] s1.partitions[k].user_roots[a].owned_frames().contains(f)
        implies s3.mem.has_frame(f) == s1.mem.has_frame(f)
            && (s1.mem.has_frame(f) ==> s3.mem.frames[f] == s1.mem.frames[f])
    by {
        assert(s2.partitions[k] == s1.partitions[k]);
    };
    if 0 <= caller_idx < s1.partitions.len() {
        assert forall|a: u16, f: u64|
            a != asid
                && s1.partitions[caller_idx].user_roots.contains_key(a)
                && #[trigger] s1.partitions[caller_idx].user_roots[a].owned_frames().contains(f)
            implies s3.mem.has_frame(f) == s1.mem.has_frame(f)
                && (s1.mem.has_frame(f) ==> s3.mem.frames[f] == s1.mem.frames[f])
        by {
            let m1 = s1.partitions[caller_idx].user_roots;
            let m2 = s2.partitions[caller_idx].user_roots;
            assert(m2.remove(asid) == m1.remove(asid));
            assert(m1.remove(asid).contains_key(a));
            assert(m2.remove(asid).contains_key(a));
            assert(m2.contains_key(a));
            assert(m2[a] == m2.remove(asid)[a]);
            assert(m1[a] == m1.remove(asid)[a]);
        };
    }
    assert forall|j: int| 0 <= j < s1.partitions.len() && j != caller_idx implies
        s3.partitions[j] == s1.partitions[j]
    by {
        assert(s2.partitions[j] == s1.partitions[j]);
    };
}

proof fn lemma_charged_frames_all_live(
    p: PartitionState,
    mem: PtMem,
    map: StaticPartitionMap,
    owner: int,
    eas: Seq<EntryAreaSubtree>,
)
    requires
        p.wf(mem, map, owner, eas),
    ensures
        forall|f: u64| #[trigger] p.charged_frames.contains(f) ==> mem.has_frame(f),
{
    assert forall|f: u64| #[trigger] p.charged_frames.contains(f) implies mem.has_frame(f) by {
        if exists|w: int| 0 <= w < p.kernel_roots.len()
            && (#[trigger] p.kernel_roots[w]).owned_frames().contains(f)
        {
            let w = choose|w: int| 0 <= w < p.kernel_roots.len()
                && (#[trigger] p.kernel_roots[w]).owned_frames().contains(f);
            assert(p.kernel_roots[w].wf(mem, map, owner, eas[p.worker_core_ids[w] as int]));
        } else {
            let a = choose|a: u16| p.user_roots.contains_key(a)
                && #[trigger] p.user_roots[a].owned_frames().contains(f);
            assert(p.user_roots[a].wf(mem, map, owner, eas[p.core_id as int]));
        }
    };
}

proof fn lemma_partition_disjoint_sym(s: HvSystemState, i: int, j: int)
    requires
        s.wf(),
        0 <= i < s.partitions.len(),
        0 <= j < s.partitions.len(),
        i != j,
    ensures
        s.partitions[i].charged_frames.disjoint(s.partitions[j].charged_frames),
{
    if i < j {
        assert(s.partitions[i].charged_frames.disjoint(s.partitions[j].charged_frames));
    } else {
        assert(s.partitions[j].charged_frames.disjoint(s.partitions[i].charged_frames));
    }
}

proof fn lemma_partition_preserved_by_unchanged_frames(
    m1: PtMem,
    m2: PtMem,
    map: StaticPartitionMap,
    owner: int,
    eas: Seq<EntryAreaSubtree>,
    p: PartitionState,
    allowed: Set<u64>,
)
    requires
        p.wf(m1, map, owner, eas),
        frames_unchanged_except(m1, m2, allowed),
        p.charged_frames.disjoint(allowed),
    ensures
        p.wf(m2, map, owner, eas),
{
    assert forall|w: int| 0 <= w < p.kernel_roots.len() implies (
        p.worker_core_ids[w] < eas.len()
            && (#[trigger] p.kernel_roots[w]).wf(
                m2, map, owner, eas[p.worker_core_ids[w] as int],
            )
            && p.kernel_roots[w].owned_frames().subset_of(p.charged_frames)
    ) by {
        assert(p.kernel_roots[w].owned_frames().subset_of(p.charged_frames));
        assert(p.kernel_roots[w].owned_frames().disjoint(allowed));
        lemma_kernel_root_preserved_by_unchanged_frames(
            m1, m2, map, owner,
            eas[p.worker_core_ids[w] as int],
            p.kernel_roots[w], allowed,
        );
    };
    assert forall|a: u16| #[trigger] p.user_roots.contains_key(a) implies (
        a >= 1 && a <= MAX_USER_ASIDS
            && p.user_roots[a].wf(m2, map, owner, eas[p.core_id as int])
            && p.user_roots[a].owned_frames().subset_of(p.charged_frames)
    ) by {
        assert(p.user_roots[a].owned_frames().subset_of(p.charged_frames));
        assert(p.user_roots[a].owned_frames().disjoint(allowed));
        lemma_user_root_preserved_by_unchanged_frames(
            m1, m2, map, owner,
            eas[p.core_id as int],
            p.user_roots[a], allowed,
        );
    };
    assert(0 <= owner < map.partitions.len());
    assert(p.kind == map.partitions[owner].kind);
    assert(p.quota_limit == map.partitions[owner].pt_quota_frames as nat);
    assert(p.charged_frames.len() <= p.quota_limit);
    assert forall|f: u64| #[trigger] p.charged_frames.contains(f) implies map.pt_pool.hpa.contains_frame(f) by {};
    assert(p.core_id < eas.len());
    assert(p.kernel_roots.len() == p.worker_core_ids.len() && p.kernel_roots.len() >= 1);
    assert(p.kind == PartitionKind::Agent ==> p.kernel_roots.len() == 1 && p.worker_core_ids[0] == p.core_id);
    assert(p.kind == PartitionKind::Partition0 ==> p.user_roots.dom().is_empty());
    assert forall|w1: int, w2: int| 0 <= w1 < w2 < p.kernel_roots.len() implies
        p.kernel_roots[w1].owned_frames().disjoint(p.kernel_roots[w2].owned_frames()) by {};
    assert forall|a: u16, w: int| p.user_roots.contains_key(a) && 0 <= w < p.kernel_roots.len() implies
        (#[trigger] p.user_roots[a]).owned_frames().disjoint((#[trigger] p.kernel_roots[w]).owned_frames()) by {};
    assert forall|a1: u16, a2: u16| p.user_roots.contains_key(a1) && p.user_roots.contains_key(a2) && a1 != a2 implies
        (#[trigger] p.user_roots[a1]).owned_frames().disjoint((#[trigger] p.user_roots[a2]).owned_frames()) by {};
    assert forall|f: u64| #[trigger] p.charged_frames.contains(f) implies (
        (exists|w: int| 0 <= w < p.kernel_roots.len()
            && (#[trigger] p.kernel_roots[w]).owned_frames().contains(f))
        || (exists|a: u16| p.user_roots.contains_key(a)
            && #[trigger] p.user_roots[a].owned_frames().contains(f))
    ) by {};
    assert(p.wf(m2, map, owner, eas));
}

proof fn lemma_frame_update_preserves_system_wf_and_isolation(
    s: HvSystemState,
    s2: HvSystemState,
    caller_idx: int,
    asid: u16,
    new_u: Option<UserRootState>,
    new_charged: Set<u64>,
    touched: Set<u64>,
)
    requires
        s.wf(),
        1 <= caller_idx < s.partitions.len(),
        1 <= asid <= MAX_USER_ASIDS,
        s2.map == s.map,
        s2.entry_areas == s.entry_areas,
        s2.hv_roots == s.hv_roots,
        s2.partitions.len() == s.partitions.len(),
        forall|j: int| 0 <= j < s.partitions.len() && j != caller_idx ==>
            s2.partitions[j] == s.partitions[j],
        ({
            let p1 = s.partitions[caller_idx];
            let p2 = s2.partitions[caller_idx];
            p2.kind == p1.kind
                && p2.core_id == p1.core_id
                && p2.kernel_roots == p1.kernel_roots
                && p2.worker_core_ids == p1.worker_core_ids
                && p2.quota_limit == p1.quota_limit
                && p2.charged_frames == new_charged
                && (match new_u {
                    Some(u) => p2.user_roots == p1.user_roots.insert(asid, u),
                    None => p2.user_roots == p1.user_roots.remove(asid),
                })
        }),
        frames_unchanged_except(s.mem, s2.mem, touched),
        // `touched` only affects frames in the caller's old user root or newly allocated fresh frames.
        forall|f: u64| #[trigger] touched.contains(f) ==> (
            s.partitions[caller_idx].user_owned_frames(asid).contains(f)
                || (map_pt_pool_contains(s.map, f) && !s.mem.has_frame(f))
        ),
        // `new_charged` stays within quota, in `pt_pool`, and only adds fresh unallocated frames.
        new_charged.len() <= s.partitions[caller_idx].quota_limit,
        forall|f: u64| #[trigger] new_charged.contains(f) ==> (
            s.map.pt_pool.hpa.contains_frame(f)
                && (s.partitions[caller_idx].charged_frames.contains(f) || !s.mem.has_frame(f))
        ),
        // New user root (if present) is well-formed and its frames are in `new_charged` and
        // disjoint from kernel roots, other user roots, and untouched old frames.
        match new_u {
            Some(u) =>
                u.wf(s2.mem, s.map, caller_idx, s.entry_areas[s.partitions[caller_idx].core_id as int])
                    && u.owned_frames().subset_of(new_charged)
                    && (forall|f: u64| #[trigger] u.owned_frames().contains(f) ==> (
                        s.partitions[caller_idx].user_owned_frames(asid).contains(f)
                            || !s.mem.has_frame(f)
                    )),
            None => true,
        },
        // Unchanged kernel frames and other user-ASID frames remain in `new_charged`.
        s.partitions[caller_idx].kernel_owned_frames().subset_of(new_charged),
        forall|a: u16| a != asid && s.partitions[caller_idx].user_roots.contains_key(a) ==>
            (#[trigger] s.partitions[caller_idx].user_roots[a]).owned_frames().subset_of(new_charged),
        // Exact charge accounting for `new_charged`.
        forall|f: u64| #[trigger] new_charged.contains(f) ==> (
            s.partitions[caller_idx].kernel_owned_frames().contains(f)
                || (exists|a: u16| a != asid
                    && s.partitions[caller_idx].user_roots.contains_key(a)
                    && #[trigger] s.partitions[caller_idx].user_roots[a].owned_frames().contains(f))
                || (match new_u {
                    Some(u) => u.owned_frames().contains(f),
                    None => false,
                })
        ),
    ensures
        s2.wf(),
        kernel_and_isolation_preserved(s, s2, caller_idx, asid),
        all_roots_have_supervisor_entry_area(s2),
{
    let p1 = s.partitions[caller_idx];
    let p2 = s2.partitions[caller_idx];

    // Establish that `touched` is disjoint from every frame belonging to entry areas,
    // `hv_cr3[c]`, other partitions, kernel roots, and caller's other user ASIDs.
    assert forall|c: int| 0 <= c < s.entry_areas.len() implies
        (#[trigger] s.entry_areas[c]).table_frames().disjoint(touched)
    by {
        assert forall|f: u64| #[trigger] s.entry_areas[c].table_frames().contains(f) implies !touched.contains(f) by {
            assert(s.entry_areas[c].wf(s.mem, s.map));
            assert(s.mem.has_frame(f));
            assert(s.partitions[caller_idx].charged_frames.disjoint(s.entry_areas[c].table_frames()));
            if p1.user_owned_frames(asid).contains(f) {
                assert(p1.user_roots.contains_key(asid));
                assert(p1.user_roots[asid].owned_frames().subset_of(p1.charged_frames));
                assert(false);
            }
        };
    };

    assert forall|c: int| 0 <= c < s.hv_roots.len() implies
        (#[trigger] s.hv_roots[c]).owned_frames().disjoint(touched)
    by {
        assert forall|f: u64| #[trigger] s.hv_roots[c].owned_frames().contains(f) implies !touched.contains(f) by {
            assert(s.mem.has_frame(f));
            assert(p1.charged_frames.disjoint(s.hv_roots[c].owned_frames()));
            if p1.user_owned_frames(asid).contains(f) {
                assert(p1.user_roots.contains_key(asid));
                assert(p1.user_roots[asid].owned_frames().subset_of(p1.charged_frames));
                assert(false);
            }
        };
    };

    assert forall|j: int| #![auto] 0 <= j < s.partitions.len() && j != caller_idx implies
        s.partitions[j].charged_frames.disjoint(touched)
    by {
        lemma_partition_disjoint_sym(s, caller_idx, j);
        lemma_charged_frames_all_live(s.partitions[j], s.mem, s.map, j, s.entry_areas);
        assert forall|f: u64| #[trigger] s.partitions[j].charged_frames.contains(f) implies !touched.contains(f) by {
            if p1.user_owned_frames(asid).contains(f) {
                assert(p1.user_roots.contains_key(asid));
                assert(p1.user_roots[asid].owned_frames().subset_of(p1.charged_frames));
                assert(false);
            }
            assert(s.mem.has_frame(f));
        };
    };

    assert forall|w: int| 0 <= w < p1.kernel_roots.len() implies
        (#[trigger] p1.kernel_roots[w]).owned_frames().disjoint(touched)
    by {
        assert forall|f: u64| #[trigger] p1.kernel_roots[w].owned_frames().contains(f) implies !touched.contains(f) by {
            assert(s.mem.has_frame(f));
            if p1.user_owned_frames(asid).contains(f) {
                assert(p1.user_roots.contains_key(asid));
                assert(p1.user_roots[asid].owned_frames().disjoint(p1.kernel_roots[w].owned_frames()));
                assert(false);
            }
        };
    };

    assert forall|a: u16| a != asid && p1.user_roots.contains_key(a) implies
        (#[trigger] p1.user_roots[a]).owned_frames().disjoint(touched)
    by {
        assert forall|f: u64| #[trigger] p1.user_roots[a].owned_frames().contains(f) implies !touched.contains(f) by {
            assert(s.mem.has_frame(f));
            if p1.user_owned_frames(asid).contains(f) {
                assert(p1.user_roots.contains_key(asid));
                assert(p1.user_roots[asid].owned_frames().disjoint(p1.user_roots[a].owned_frames()));
                assert(false);
            }
        };
    };

    // Re-establish entry-area subtrees.
    assert forall|c: int| 0 <= c < s2.entry_areas.len() implies
        (#[trigger] s2.entry_areas[c]).wf(s2.mem, s2.map)
    by {
        lemma_ea_preserved_by_unchanged_frames(s.mem, s2.mem, s.map, s.entry_areas[c], touched);
    };

    // Re-establish `hv_cr3[c]` roots.
    assert forall|c: int| 0 <= c < s2.hv_roots.len() implies
        (#[trigger] s2.hv_roots[c]).wf(s2.mem, s2.map, s2.entry_areas[c])
    by {
        let hr = s.hv_roots[c];
        assert(hr.owned_frames().disjoint(touched));
        assert(hr.wf(s.mem, s.map, s.entry_areas[c]));
        assert forall|t: u64| #[trigger] hr.owned_frames().contains(t) implies (
            s2.map.pt_pool.hpa.contains_frame(t) && s2.mem.has_frame(t)
        ) by {
            assert(s.mem.has_frame(t));
            assert(!touched.contains(t));
        };
        assert(hr.owned_frames().contains(hr.root_hpa));
        lemma_ea_link_preserved_by_unchanged_root(
            s.mem, s2.mem, s.entry_areas[c], hr.root_hpa, touched,
        );
    };

    // Re-establish unchanged partitions.
    assert forall|j: int| 0 <= j < s2.partitions.len() && j != caller_idx implies
        (#[trigger] s2.partitions[j]).wf(s2.mem, s2.map, j, s2.entry_areas)
    by {
        lemma_partition_preserved_by_unchanged_frames(
            s.mem, s2.mem, s.map, j, s.entry_areas, s.partitions[j], touched,
        );
    };

    // Re-establish caller partition's wf.
    assert forall|w: int| 0 <= w < p2.kernel_roots.len() implies (
        p2.worker_core_ids[w] < s2.entry_areas.len()
            && (#[trigger] p2.kernel_roots[w]).wf(
                s2.mem, s2.map, caller_idx, s2.entry_areas[p2.worker_core_ids[w] as int],
            )
            && p2.kernel_roots[w].owned_frames().subset_of(p2.charged_frames)
    ) by {
        lemma_kernel_root_preserved_by_unchanged_frames(
            s.mem, s2.mem, s.map, caller_idx,
            s.entry_areas[p1.worker_core_ids[w] as int],
            p1.kernel_roots[w], touched,
        );
        assert forall|f: u64| #[trigger] p1.kernel_roots[w].owned_frames().contains(f) implies
            p2.charged_frames.contains(f)
        by {
            assert(p1.kernel_owned_frames().contains(f));
        };
    };

    assert forall|a: u16| #[trigger] p2.user_roots.contains_key(a) implies (
        a >= 1 && a <= MAX_USER_ASIDS
            && p2.user_roots[a].wf(
                s2.mem, s2.map, caller_idx, s2.entry_areas[p2.core_id as int],
            )
            && p2.user_roots[a].owned_frames().subset_of(p2.charged_frames)
    ) by {
        if a == asid {
            match new_u {
                Some(u) => assert(p2.user_roots[a] == u),
                None => assert(false),
            }
        } else {
            assert(p1.user_roots.contains_key(a));
            assert(p2.user_roots[a] == p1.user_roots[a]);
            lemma_user_root_preserved_by_unchanged_frames(
                s.mem, s2.mem, s.map, caller_idx,
                s.entry_areas[p1.core_id as int],
                p1.user_roots[a], touched,
            );
        }
    };

    // Disjointness of `new_u` from kernel roots and other user roots in caller.
    match new_u {
        Some(u) => {
            assert forall|w: int| 0 <= w < p2.kernel_roots.len() implies
                u.owned_frames().disjoint((#[trigger] p2.kernel_roots[w]).owned_frames())
            by {
                assert forall|f: u64| #[trigger] u.owned_frames().contains(f) implies
                    !p1.kernel_roots[w].owned_frames().contains(f)
                by {
                    if p1.user_owned_frames(asid).contains(f) {
                        assert(p1.user_roots.contains_key(asid));
                        assert(p1.user_roots[asid].owned_frames().disjoint(p1.kernel_roots[w].owned_frames()));
                    } else {
                        assert(!s.mem.has_frame(f));
                        assert(p1.kernel_roots[w].wf(s.mem, s.map, caller_idx, s.entry_areas[p1.worker_core_ids[w] as int]));
                    }
                };
            };
            assert forall|a: u16| a != asid && p2.user_roots.contains_key(a) implies
                u.owned_frames().disjoint((#[trigger] p2.user_roots[a]).owned_frames())
            by {
                assert forall|f: u64| #[trigger] u.owned_frames().contains(f) implies
                    !p1.user_roots[a].owned_frames().contains(f)
                by {
                    if p1.user_owned_frames(asid).contains(f) {
                        assert(p1.user_roots.contains_key(asid));
                        assert(p1.user_roots[asid].owned_frames().disjoint(p1.user_roots[a].owned_frames()));
                    } else {
                        assert(!s.mem.has_frame(f));
                    }
                };
            };
        }
        None => {}
    }

    // Disjointness of `new_charged` from other partitions, entry areas, and `hv_cr3[c]`.
    assert forall|j: int| 0 <= j < s2.partitions.len() && j != caller_idx implies
        p2.charged_frames.disjoint((#[trigger] s2.partitions[j]).charged_frames)
    by {
        lemma_partition_disjoint_sym(s, caller_idx, j);
        lemma_charged_frames_all_live(s.partitions[j], s.mem, s.map, j, s.entry_areas);
        assert forall|f: u64| #[trigger] p2.charged_frames.contains(f) implies
            !s.partitions[j].charged_frames.contains(f)
        by {
            if !p1.charged_frames.contains(f) {
                assert(!s.mem.has_frame(f));
            }
        };
    };

    assert forall|c: int| 0 <= c < s2.entry_areas.len() implies
        p2.charged_frames.disjoint((#[trigger] s2.entry_areas[c]).table_frames())
    by {
        assert forall|f: u64| #[trigger] p2.charged_frames.contains(f) implies
            !s.entry_areas[c].table_frames().contains(f)
        by {
            if p1.charged_frames.contains(f) {
                assert(p1.charged_frames.disjoint(s.entry_areas[c].table_frames()));
            } else {
                assert(!s.mem.has_frame(f));
            }
        };
    };

    assert forall|c: int| 0 <= c < s2.hv_roots.len() implies
        p2.charged_frames.disjoint((#[trigger] s2.hv_roots[c]).owned_frames())
    by {
        assert forall|f: u64| #[trigger] p2.charged_frames.contains(f) implies
            !s.hv_roots[c].owned_frames().contains(f)
        by {
            if p1.charged_frames.contains(f) {
                assert(p1.charged_frames.disjoint(s.hv_roots[c].owned_frames()));
            } else {
                assert(!s.mem.has_frame(f));
            }
        };
    };

    // Exact charge accounting for p2.
    assert forall|f: u64| #[trigger] p2.charged_frames.contains(f) implies (
        (exists|w: int| 0 <= w < p2.kernel_roots.len()
            && (#[trigger] p2.kernel_roots[w]).owned_frames().contains(f))
        || (exists|a: u16| p2.user_roots.contains_key(a)
            && (#[trigger] p2.user_roots[a]).owned_frames().contains(f))
    ) by {
        if p1.kernel_owned_frames().contains(f) {
            let w = choose|w: int| 0 <= w < p1.kernel_roots.len()
                && (#[trigger] p1.kernel_roots[w]).owned_frames().contains(f);
            assert(p2.kernel_roots[w].owned_frames().contains(f));
        } else if exists|a: u16| a != asid
            && p1.user_roots.contains_key(a)
            && #[trigger] p1.user_roots[a].owned_frames().contains(f)
        {
            let a = choose|a: u16| a != asid
                && p1.user_roots.contains_key(a)
                && #[trigger] p1.user_roots[a].owned_frames().contains(f);
            assert(p2.user_roots.contains_key(a) && p2.user_roots[a].owned_frames().contains(f));
        } else {
            match new_u {
                Some(u) => {
                    assert(p2.user_roots.contains_key(asid) && p2.user_roots[asid] == u);
                    assert(u.owned_frames().contains(f));
                }
                None => assert(false),
            }
        }
    };

    assert(p1.wf(s.mem, s.map, caller_idx, s.entry_areas));
    assert(p2.kind == PartitionKind::Agent);
    assert(p2.user_roots.contains_key(asid) == new_u.is_some());
    assert(p2.charged_frames.len() <= p2.quota_limit);
    assert forall|f: u64| #[trigger] p2.charged_frames.contains(f) implies
        s2.map.pt_pool.hpa.contains_frame(f) by {};
    assert(p2.wf(s2.mem, s2.map, caller_idx, s2.entry_areas));
    assert forall|k1: int, k2: int| 0 <= k1 < k2 < s2.partitions.len() implies
        s2.partitions[k1].charged_frames.disjoint(s2.partitions[k2].charged_frames)
    by {
        if k1 == caller_idx {
            assert(p2.charged_frames.disjoint(s2.partitions[k2].charged_frames));
        } else if k2 == caller_idx {
            assert(p2.charged_frames.disjoint(s2.partitions[k1].charged_frames));
        } else {
            assert(s2.partitions[k1] == s.partitions[k1]);
            assert(s2.partitions[k2] == s.partitions[k2]);
        }
    };
    assert(s2.wf());

    // Prove `kernel_and_isolation_preserved`.
    assert(p2.user_roots.remove(asid) =~= p1.user_roots.remove(asid));
    assert forall|c: int, f: u64|
        0 <= c < s.entry_areas.len()
            && #[trigger] s.entry_areas[c].table_frames().contains(f)
        implies s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f])
    by {
        assert(!touched.contains(f));
    };
    assert forall|c: int, f: u64|
        0 <= c < s.hv_roots.len()
            && #[trigger] s.hv_roots[c].owned_frames().contains(f)
        implies s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f])
    by {
        assert(!touched.contains(f));
    };
    assert forall|k: int, w: int, f: u64|
        0 <= k < s.partitions.len()
            && 0 <= w < s.partitions[k].kernel_roots.len()
            && #[trigger] s.partitions[k].kernel_roots[w].owned_frames().contains(f)
        implies s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f])
    by {
        if k == caller_idx {
            assert(!touched.contains(f));
        } else {
            assert(s.partitions[k].kernel_roots[w].owned_frames().subset_of(s.partitions[k].charged_frames));
            assert(!touched.contains(f));
        }
    };
    assert forall|k: int, a: u16, f: u64|
        0 <= k < s.partitions.len()
            && k != caller_idx
            && s.partitions[k].user_roots.contains_key(a)
            && #[trigger] s.partitions[k].user_roots[a].owned_frames().contains(f)
        implies s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f])
    by {
        assert(s.partitions[k].user_roots[a].owned_frames().subset_of(s.partitions[k].charged_frames));
        assert(!touched.contains(f));
    };
    assert forall|a: u16, f: u64|
        a != asid
            && p1.user_roots.contains_key(a)
            && #[trigger] p1.user_roots[a].owned_frames().contains(f)
        implies s2.mem.has_frame(f) == s.mem.has_frame(f) && (s.mem.has_frame(f) ==> s2.mem.frames[f] == s.mem.frames[f])
    by {
        assert(!touched.contains(f));
    };
    lemma_wf_implies_all_roots_supervisor_entry_area(s2);
}

pub open spec fn map_pt_pool_contains(map: StaticPartitionMap, f: u64) -> bool {
    map.pt_pool.hpa.contains_frame(f)
}

// ---------------------------------------------------------------------------
// 9. User-ASID lifecycle (`create_user_asid`, `destroy_user_asid`)
// ---------------------------------------------------------------------------

pub open spec fn step_create_user_asid(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, HvStatus) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, alloc, HvStatus::Eperm)
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, alloc, HvStatus::Einval)
    } else {
        let p = s.partitions[caller_idx];
        if p.kind != PartitionKind::Agent {
            (s, alloc, HvStatus::Eperm)
        } else if p.user_roots.contains_key(asid) {
            (s, alloc, HvStatus::Einval)
        } else if p.charged_frames.len() + 1 > p.quota_limit {
            (s, alloc, HvStatus::Enomem)
        } else {
            let (alloc2, root_opt) = alloc.pop();
            match root_opt {
                None => (s, alloc, HvStatus::Enomem),
                Some(root_hpa) => {
                    let ea = s.entry_areas[p.core_id as int];
                    let ea_link = encode_intermediate(ea.pdpt_hpa, false);
                    let mem1 = s.mem.alloc_zeroed(root_hpa);
                    let mem2 = mem1.write_entry(root_hpa, ENTRY_AREA_PML4_INDEX, ea_link);
                    let u = UserRootState {
                        root_hpa,
                        pdpts: Set::empty(),
                        pds: Set::empty(),
                        pts: Set::empty(),
                    };
                    let new_p = PartitionState {
                        kind: p.kind,
                        core_id: p.core_id,
                        kernel_roots: p.kernel_roots,
                        worker_core_ids: p.worker_core_ids,
                        user_roots: p.user_roots.insert(asid, u),
                        charged_frames: p.charged_frames.insert(root_hpa),
                        quota_limit: p.quota_limit,
                    };
                    (s.update_mem_and_partition(mem2, caller_idx, new_p), alloc2, HvStatus::Ok)
                }
            }
        }
    }
}

pub proof fn lemma_create_user_asid_preserves_wf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s2, alloc2, status) = step_create_user_asid(s, caller_idx, asid, alloc);
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (status != HvStatus::Ok ==> s2 == s && alloc2 == alloc)
                && (status == HvStatus::Ok ==> (
                    1 <= caller_idx < s.partitions.len()
                        && 1 <= asid <= MAX_USER_ASIDS
                        && s2.partitions[caller_idx].user_roots.contains_key(asid)
                        && s2.partitions[caller_idx].charged_frames.len()
                            == s.partitions[caller_idx].charged_frames.len() + 1
                ))
        }),
{
    let (s2, alloc2, status) = step_create_user_asid(s, caller_idx, asid, alloc);
    if status != HvStatus::Ok {
        assert(s2 == s && alloc2 == alloc);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }

    let p = s.partitions[caller_idx];
    let root_hpa = alloc.frames[alloc.cursor as int];
    let ea = s.entry_areas[p.core_id as int];
    assert(s.map.pt_pool.hpa.contains_frame(ea.pdpt_hpa));
    assert((ea.pdpt_hpa as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
    lemma_addr_in_52bit_is_valid_phys_4k(ea.pdpt_hpa);
    lemma_encode_intermediate_props(ea.pdpt_hpa, false);

    assert(!s.mem.has_frame(root_hpa));
    assert(!p.charged_frames.contains(root_hpa)) by {
        if p.charged_frames.contains(root_hpa) {
            if p.kernel_owned_frames().contains(root_hpa) {
                let w = choose|w: int| 0 <= w < p.kernel_roots.len()
                    && (#[trigger] p.kernel_roots[w]).owned_frames().contains(root_hpa);
                assert(s.mem.has_frame(root_hpa));
            } else {
                let a = choose|a: u16| p.user_roots.contains_key(a)
                    && (#[trigger] p.user_roots[a]).owned_frames().contains(root_hpa);
                assert(s.mem.has_frame(root_hpa));
            }
        }
    };
    let u = UserRootState {
        root_hpa,
        pdpts: Set::empty(),
        pds: Set::empty(),
        pts: Set::empty(),
    };
    let touched = Set::empty().insert(root_hpa);
    assert(u.owned_frames() =~= Set::empty().insert(root_hpa));
    assert(s2.mem.has_frame(root_hpa));
    assert(s2.mem.read_entry(root_hpa, ENTRY_AREA_PML4_INDEX) == encode_intermediate(ea.pdpt_hpa, false));
    assert(ea.linked_in_root(s2.mem, root_hpa));
    lemma_pte_zero_not_present();
    assert forall|i: usize| i < ENTRY_AREA_PML4_INDEX implies
        !pte_is_present(#[trigger] s2.mem.read_entry(root_hpa, i))
    by {
        assert(s2.mem.read_entry(root_hpa, i) == 0u64);
    };
    assert(u.wf(s2.mem, s.map, caller_idx, ea));
    assert(s2.partitions[caller_idx].charged_frames.len() == p.charged_frames.len() + 1);

    lemma_frame_update_preserves_system_wf_and_isolation(
        s, s2, caller_idx, asid, Some(u), p.charged_frames.insert(root_hpa), touched,
    );
}

/// Removes every frame in `drop_set` from `mem` (modeling reclamation of a user ASID's
/// `PT`/`PD`/`PDPT` subtree and `PML4` root frame back to `pt_pool`).
pub open spec fn remove_frames(mem: PtMem, drop_set: Set<u64>) -> PtMem {
    PtMem { frames: mem.frames.remove_keys(drop_set) }
}

/// Tears down an active user-ASID root (`1..=MAX_USER_ASIDS`), reclaiming all frames
/// in `u.owned_frames()` (`pdpts`, `pds`, `pts`, and `root_hpa`), unlinking `PML4[511]`
/// without touching the shared core `EntryAreaSubtree`, and returning the partition quota.
/// Mirrors `PartitionAddressSpace::destroy_user_asid` in `address_space.rs`.
pub open spec fn step_destroy_user_asid(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
) -> (HvSystemState, HvStatus) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, HvStatus::Eperm)
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, HvStatus::Einval)
    } else {
        let p = s.partitions[caller_idx];
        if p.kind != PartitionKind::Agent {
            (s, HvStatus::Eperm)
        } else if !p.user_roots.contains_key(asid) {
            (s, HvStatus::Einval)
        } else {
            let u = p.user_roots[asid];
            let drop_set = u.owned_frames();
            let mem2 = remove_frames(s.mem, drop_set);
            let new_p = PartitionState {
                kind: p.kind,
                core_id: p.core_id,
                kernel_roots: p.kernel_roots,
                worker_core_ids: p.worker_core_ids,
                user_roots: p.user_roots.remove(asid),
                charged_frames: p.charged_frames.difference(drop_set),
                quota_limit: p.quota_limit,
            };
            (s.update_mem_and_partition(mem2, caller_idx, new_p), HvStatus::Ok)
        }
    }
}

pub proof fn lemma_destroy_user_asid_preserves_wf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
)
    requires
        s.wf(),
    ensures
        ({
            let (s2, status) = step_destroy_user_asid(s, caller_idx, asid);
            s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (forall|f: u64| #[trigger] s2.mem.has_frame(f) ==> s.mem.has_frame(f))
                && (status != HvStatus::Ok ==> s2 == s)
                && (status == HvStatus::Ok ==> ({
                    let p1 = s.partitions[caller_idx];
                    let p2 = s2.partitions[caller_idx];
                    let u = p1.user_roots[asid];
                    !p2.user_roots.contains_key(asid)
                        && p2.charged_frames.len() + u.owned_frames().len()
                            == p1.charged_frames.len()
                }))
        }),
{
    let (s2, status) = step_destroy_user_asid(s, caller_idx, asid);
    if status != HvStatus::Ok {
        assert(s2 == s);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }

    let p1 = s.partitions[caller_idx];
    let u = p1.user_roots[asid];
    let drop_set = u.owned_frames();
    let new_charged = p1.charged_frames.difference(drop_set);

    assert(p1.wf(s.mem, s.map, caller_idx, s.entry_areas));
    assert(drop_set.subset_of(p1.charged_frames));
    assert(new_charged.subset_of(p1.charged_frames));
    vstd::set_lib::lemma_len_subset(new_charged, p1.charged_frames);
    assert(new_charged.disjoint(drop_set));
    assert(new_charged.union(drop_set) =~= p1.charged_frames);
    assert(new_charged.union(drop_set) == p1.charged_frames);
    vstd::set_lib::lemma_set_disjoint_lens(new_charged, drop_set);
    assert(new_charged.len() + drop_set.len() == p1.charged_frames.len());
    assert(s2.partitions[caller_idx].charged_frames == new_charged);

    assert forall|f: u64| #[trigger] s2.mem.has_frame(f) implies s.mem.has_frame(f) by {};
    assert(frames_unchanged_except(s.mem, s2.mem, drop_set));

    // Disjointness ensures kernel frames and other user-ASID frames stay in `new_charged`.
    assert forall|f: u64| #[trigger] p1.kernel_owned_frames().contains(f) implies new_charged.contains(f) by {
        assert(p1.charged_frames.contains(f));
        let w = choose|w: int| 0 <= w < p1.kernel_roots.len()
            && (#[trigger] p1.kernel_roots[w]).owned_frames().contains(f);
        assert(u.owned_frames().disjoint(p1.kernel_roots[w].owned_frames()));
    };
    assert forall|a: u16| a != asid && p1.user_roots.contains_key(a) implies
        (#[trigger] p1.user_roots[a]).owned_frames().subset_of(new_charged)
    by {
        assert(u.owned_frames().disjoint(p1.user_roots[a].owned_frames()));
    };
    assert forall|f: u64| #[trigger] new_charged.contains(f) implies (
        p1.kernel_owned_frames().contains(f)
            || (exists|a: u16| a != asid
                && p1.user_roots.contains_key(a)
                && #[trigger] p1.user_roots[a].owned_frames().contains(f))
    ) by {
        assert(p1.charged_frames.contains(f) && !drop_set.contains(f));
    };

    lemma_frame_update_preserves_system_wf_and_isolation(
        s, s2, caller_idx, asid, None, new_charged, drop_set,
    );
}

/// Exact rollback proof for `destroy_user_asid(create_user_asid(s)) == s` (frame memory,
/// active user ASIDs, entry areas, `hv_cr3[c]`, and quota all restored identically).
pub proof fn lemma_destroy_after_create_empty_roundtrip(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s1, _, st1) = step_create_user_asid(s, caller_idx, asid, alloc);
            let (s2, st2) = step_destroy_user_asid(s1, caller_idx, asid);
            st1 == HvStatus::Ok ==> (st2 == HvStatus::Ok && s2 == s)
        }),
{
    let (s1, _, st1) = step_create_user_asid(s, caller_idx, asid, alloc);
    if st1 != HvStatus::Ok {
        return;
    }
    lemma_create_user_asid_preserves_wf(s, caller_idx, asid, alloc);
    let (s2, st2) = step_destroy_user_asid(s1, caller_idx, asid);
    assert(st2 == HvStatus::Ok);

    let p = s.partitions[caller_idx];
    let root_hpa = alloc.frames[alloc.cursor as int];
    let u = s1.partitions[caller_idx].user_roots[asid];
    assert(!s.mem.has_frame(root_hpa));
    assert(!p.user_roots.contains_key(asid));
    lemma_charged_frames_all_live(p, s.mem, s.map, caller_idx, s.entry_areas);
    assert(!p.charged_frames.contains(root_hpa));
    assert(u.owned_frames() =~= Set::empty().insert(root_hpa));

    assert(s2.mem.frames =~= s.mem.frames);
    assert(s2.mem == s.mem);
    assert(s2.partitions[caller_idx].user_roots =~= p.user_roots);
    assert(s2.partitions[caller_idx].charged_frames =~= p.charged_frames);
    assert(s2.partitions[caller_idx] == p);
    assert(s2.partitions =~= s.partitions);
    assert(s2 == s);
}

// ---------------------------------------------------------------------------
// 10. Core 4-level operations: `map_4k`, `protect_4k`, `unmap_4k`
// ---------------------------------------------------------------------------

/// Core 4-level `map_4k` transition on an already-created `UserRootState` (mirrors
/// `PageTableRoot::map_4k` in `crates/cvm-hv/src/page_table.rs`).
pub open spec fn step_map_4k_on_root(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    hpa: u64,
    prot: u32,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, HvStatus) {
    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    let pml4e = s.mem.read_entry(u.root_hpa, i4);
    let need_pdpt = !pte_is_present(pml4e);
    let need_pd = need_pdpt || !pte_is_present(s.mem.read_entry(pte_addr(pml4e), i3));
    let need_pt = need_pd
        || !pte_is_present(s.mem.read_entry(pte_addr(s.mem.read_entry(pte_addr(pml4e), i3)), i2));
    let needed: nat =
        (if need_pdpt { 1nat } else { 0nat })
        + (if need_pd { 1nat } else { 0nat })
        + (if need_pt { 1nat } else { 0nat });

    if p.charged_frames.len() + needed > p.quota_limit || alloc.remaining() < needed {
        (s, alloc, HvStatus::Enomem)
    } else {
        let cur0 = alloc.cursor as int;
        let (pdpt_hpa, cur1) = if need_pdpt {
            (alloc.frames[cur0], cur0 + 1)
        } else {
            (pte_addr(pml4e), cur0)
        };
        let (pd_hpa, cur2) = if need_pd {
            (alloc.frames[cur1], cur1 + 1)
        } else {
            (pte_addr(s.mem.read_entry(pdpt_hpa, i3)), cur1)
        };
        let (pt_hpa, cur3) = if need_pt {
            (alloc.frames[cur2], cur2 + 1)
        } else {
            (pte_addr(s.mem.read_entry(pd_hpa, i2)), cur2)
        };

        // Allocate newly required intermediate tables zeroed.
        let m1 = if need_pdpt { s.mem.alloc_zeroed(pdpt_hpa) } else { s.mem };
        let m2 = if need_pd { m1.alloc_zeroed(pd_hpa) } else { m1 };
        let m3 = if need_pt { m2.alloc_zeroed(pt_hpa) } else { m2 };

        // Link bottom-up with U/S = 1 everywhere.
        let m4 = m3.write_entry(pt_hpa, i1, encode_user_leaf_4k(hpa, prot));
        let m5 = if need_pt {
            m4.write_entry(pd_hpa, i2, encode_intermediate(pt_hpa, true))
        } else {
            m4
        };
        let m6 = if need_pd {
            m5.write_entry(pdpt_hpa, i3, encode_intermediate(pd_hpa, true))
        } else {
            m5
        };
        let m7 = if need_pdpt {
            m6.write_entry(u.root_hpa, i4, encode_intermediate(pdpt_hpa, true))
        } else {
            m6
        };

        let new_pdpts = if need_pdpt { u.pdpts.insert(pdpt_hpa) } else { u.pdpts };
        let new_pds = if need_pd { u.pds.insert(pd_hpa) } else { u.pds };
        let new_pts = if need_pt { u.pts.insert(pt_hpa) } else { u.pts };
        let new_u = UserRootState {
            root_hpa: u.root_hpa,
            pdpts: new_pdpts,
            pds: new_pds,
            pts: new_pts,
        };
        let c1 = if need_pdpt { p.charged_frames.insert(pdpt_hpa) } else { p.charged_frames };
        let c2 = if need_pd { c1.insert(pd_hpa) } else { c1 };
        let c3 = if need_pt { c2.insert(pt_hpa) } else { c2 };
        let new_p = PartitionState {
            kind: p.kind,
            core_id: p.core_id,
            kernel_roots: p.kernel_roots,
            worker_core_ids: p.worker_core_ids,
            user_roots: p.user_roots.insert(asid, new_u),
            charged_frames: c3,
            quota_limit: p.quota_limit,
        };
        let alloc2 = AllocSupply { frames: alloc.frames, cursor: cur3 as nat };
        (s.update_mem_and_partition(m7, caller_idx, new_p), alloc2, HvStatus::Ok)
    }
}

proof fn lemma_map_4k_u2_wf(
    m1: PtMem,
    m2: PtMem,
    map: StaticPartitionMap,
    owner: int,
    ea: EntryAreaSubtree,
    u: UserRootState,
    u2: UserRootState,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
    pdpt_hpa: u64,
    pd_hpa: u64,
    pt_hpa: u64,
    need_pdpt: bool,
    need_pd: bool,
    need_pt: bool,
    hpa: u64,
    prot: u32,
)
    requires
        u.wf(m1, map, owner, ea),
        i4 < USER_PML4_ENTRIES,
        i3 < ENTRIES_PER_TABLE,
        i2 < ENTRIES_PER_TABLE,
        i1 < ENTRIES_PER_TABLE,
        map.pt_pool.hpa.contains_frame(pdpt_hpa),
        map.pt_pool.hpa.contains_frame(pd_hpa),
        map.pt_pool.hpa.contains_frame(pt_hpa),
        map.partitions[owner].user_untyped_contains_frame(hpa),
        is_valid_phys_4k(pdpt_hpa) && is_valid_phys_4k(pd_hpa) && is_valid_phys_4k(pt_hpa),
        is_valid_phys_4k(hpa) && is_valid_user_prot(prot),
        u.root_hpa != pdpt_hpa && u.root_hpa != pd_hpa && u.root_hpa != pt_hpa,
        pdpt_hpa != pd_hpa && pdpt_hpa != pt_hpa && pd_hpa != pt_hpa,
        need_pdpt ==> need_pd,
        need_pd ==> need_pt,
        need_pdpt ==> !u.owned_frames().contains(pdpt_hpa) && !m1.has_frame(pdpt_hpa),
        !need_pdpt ==> u.pdpts.contains(pdpt_hpa) && m1.has_frame(pdpt_hpa),
        need_pd ==> !u.owned_frames().contains(pd_hpa) && !m1.has_frame(pd_hpa),
        !need_pd ==> u.pds.contains(pd_hpa) && m1.has_frame(pd_hpa),
        need_pt ==> !u.owned_frames().contains(pt_hpa) && !m1.has_frame(pt_hpa),
        !need_pt ==> u.pts.contains(pt_hpa) && m1.has_frame(pt_hpa),
        u2.root_hpa == u.root_hpa,
        u2.pdpts == (if need_pdpt { u.pdpts.insert(pdpt_hpa) } else { u.pdpts }),
        u2.pds == (if need_pd { u.pds.insert(pd_hpa) } else { u.pds }),
        u2.pts == (if need_pt { u.pts.insert(pt_hpa) } else { u.pts }),
        m2.has_frame(u2.root_hpa) && m2.has_frame(pdpt_hpa) && m2.has_frame(pd_hpa) && m2.has_frame(pt_hpa),
        forall|t: u64| #[trigger] u.owned_frames().contains(t) ==> m2.has_frame(t),
        forall|k: usize| k < ENTRIES_PER_TABLE && k != i4 ==>
            #[trigger] m2.read_entry(u2.root_hpa, k) == m1.read_entry(u.root_hpa, k),
        m2.read_entry(u2.root_hpa, i4) == (if need_pdpt {
            encode_intermediate(pdpt_hpa, true)
        } else {
            m1.read_entry(u.root_hpa, i4)
        }),
        forall|t: u64, k: usize| u.pdpts.contains(t) && k < ENTRIES_PER_TABLE && (t != pdpt_hpa || k != i3) ==>
            #[trigger] m2.read_entry(t, k) == m1.read_entry(t, k),
        need_pdpt ==> forall|k: usize| k < ENTRIES_PER_TABLE && k != i3 ==>
            #[trigger] m2.read_entry(pdpt_hpa, k) == 0u64,
        m2.read_entry(pdpt_hpa, i3) == (if need_pd {
            encode_intermediate(pd_hpa, true)
        } else {
            m1.read_entry(pdpt_hpa, i3)
        }),
        forall|t: u64, k: usize| u.pds.contains(t) && k < ENTRIES_PER_TABLE && (t != pd_hpa || k != i2) ==>
            #[trigger] m2.read_entry(t, k) == m1.read_entry(t, k),
        need_pd ==> forall|k: usize| k < ENTRIES_PER_TABLE && k != i2 ==>
            #[trigger] m2.read_entry(pd_hpa, k) == 0u64,
        m2.read_entry(pd_hpa, i2) == (if need_pt {
            encode_intermediate(pt_hpa, true)
        } else {
            m1.read_entry(pd_hpa, i2)
        }),
        forall|t: u64, k: usize| u.pts.contains(t) && k < ENTRIES_PER_TABLE && (t != pt_hpa || k != i1) ==>
            #[trigger] m2.read_entry(t, k) == m1.read_entry(t, k),
        need_pt ==> forall|k: usize| k < ENTRIES_PER_TABLE && k != i1 ==>
            #[trigger] m2.read_entry(pt_hpa, k) == 0u64,
        m2.read_entry(pt_hpa, i1) == encode_user_leaf_4k(hpa, prot),
    ensures
        u2.wf(m2, map, owner, ea),
{
    lemma_pte_zero_not_present();
    lemma_encode_user_leaf_4k_props(hpa, prot);
    lemma_encode_intermediate_props(pt_hpa, true);
    lemma_encode_intermediate_props(pd_hpa, true);
    lemma_encode_intermediate_props(pdpt_hpa, true);

    assert(!u2.pdpts.contains(u2.root_hpa) && !u2.pds.contains(u2.root_hpa) && !u2.pts.contains(u2.root_hpa));
    assert(u2.pdpts.disjoint(u2.pds) && u2.pdpts.disjoint(u2.pts) && u2.pds.disjoint(u2.pts));
    assert forall|t: u64| #[trigger] u2.owned_frames().contains(t) implies (
        map.pt_pool.hpa.contains_frame(t) && m2.has_frame(t)
    ) by {
        if t == pdpt_hpa && need_pdpt {
        } else if t == pd_hpa && need_pd {
        } else if t == pt_hpa && need_pt {
        } else {
            assert(u.owned_frames().contains(t));
        }
    };
    assert(i4 != ENTRY_AREA_PML4_INDEX);
    assert(m2.read_entry(u2.root_hpa, ENTRY_AREA_PML4_INDEX) == m1.read_entry(u.root_hpa, ENTRY_AREA_PML4_INDEX));
    assert(ea.linked_in_root(m2, u2.root_hpa));
    assert forall|k: usize| USER_PML4_ENTRIES <= k < ENTRY_AREA_PML4_INDEX implies
        !pte_is_present(#[trigger] m2.read_entry(u2.root_hpa, k))
    by {
        assert(k != i4);
    };
    assert forall|k: usize| k < USER_PML4_ENTRIES implies ({
        let e = #[trigger] m2.read_entry(u2.root_hpa, k);
        pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pdpts.contains(pte_addr(e)))
    }) by {
        if k == i4 && need_pdpt {
            assert(u2.pdpts.contains(pdpt_hpa));
        }
    };
    assert forall|a: usize, b: usize|
        a < USER_PML4_ENTRIES && b < USER_PML4_ENTRIES && a != b
            && pte_is_present(#[trigger] m2.read_entry(u2.root_hpa, a))
            && pte_is_present(#[trigger] m2.read_entry(u2.root_hpa, b))
        implies pte_addr(m2.read_entry(u2.root_hpa, a))
            != pte_addr(m2.read_entry(u2.root_hpa, b))
    by {
        if a == i4 && need_pdpt {
            assert(!u.pdpts.contains(pdpt_hpa));
            assert(u.pdpts.contains(pte_addr(m1.read_entry(u.root_hpa, b))));
        } else if b == i4 && need_pdpt {
            assert(!u.pdpts.contains(pdpt_hpa));
            assert(u.pdpts.contains(pte_addr(m1.read_entry(u.root_hpa, a))));
        }
    };
    assert forall|t: u64, k: usize| u2.pdpts.contains(t) && k < ENTRIES_PER_TABLE implies ({
        let e = #[trigger] m2.read_entry(t, k);
        pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pds.contains(pte_addr(e)))
    }) by {
        if t == pdpt_hpa && k == i3 && need_pd {
            assert(u2.pds.contains(pd_hpa));
        } else if t == pdpt_hpa && need_pdpt {
            assert(need_pd && k != i3);
            assert(m2.read_entry(t, k) == 0u64);
        }
    };
    assert forall|t1: u64, k1: usize, t2: u64, k2: usize|
        u2.pdpts.contains(t1) && k1 < ENTRIES_PER_TABLE
            && u2.pdpts.contains(t2) && k2 < ENTRIES_PER_TABLE
            && (t1 != t2 || k1 != k2)
            && pte_is_present(#[trigger] m2.read_entry(t1, k1))
            && pte_is_present(#[trigger] m2.read_entry(t2, k2))
        implies pte_addr(m2.read_entry(t1, k1)) != pte_addr(m2.read_entry(t2, k2))
    by {
        if t1 == pdpt_hpa && k1 == i3 && need_pd {
            assert(!u.pds.contains(pd_hpa));
            if t2 == pdpt_hpa && need_pdpt {
                assert(k2 != i3 && m2.read_entry(t2, k2) == 0u64);
            } else {
                assert(u.pdpts.contains(t2));
                assert(u.pds.contains(pte_addr(m1.read_entry(t2, k2))));
            }
        } else if t2 == pdpt_hpa && k2 == i3 && need_pd {
            assert(!u.pds.contains(pd_hpa));
            if t1 == pdpt_hpa && need_pdpt {
                assert(k1 != i3 && m2.read_entry(t1, k1) == 0u64);
            } else {
                assert(u.pdpts.contains(t1));
                assert(u.pds.contains(pte_addr(m1.read_entry(t1, k1))));
            }
        }
    };
    assert forall|t: u64, k: usize| u2.pds.contains(t) && k < ENTRIES_PER_TABLE implies ({
        let e = #[trigger] m2.read_entry(t, k);
        pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pts.contains(pte_addr(e)))
    }) by {
        if t == pd_hpa && k == i2 && need_pt {
            assert(u2.pts.contains(pt_hpa));
        } else if t == pd_hpa && need_pd {
            assert(need_pt && k != i2);
            assert(m2.read_entry(t, k) == 0u64);
        }
    };
    assert forall|t1: u64, k1: usize, t2: u64, k2: usize|
        u2.pds.contains(t1) && k1 < ENTRIES_PER_TABLE
            && u2.pds.contains(t2) && k2 < ENTRIES_PER_TABLE
            && (t1 != t2 || k1 != k2)
            && pte_is_present(#[trigger] m2.read_entry(t1, k1))
            && pte_is_present(#[trigger] m2.read_entry(t2, k2))
        implies pte_addr(m2.read_entry(t1, k1)) != pte_addr(m2.read_entry(t2, k2))
    by {
        if t1 == pd_hpa && k1 == i2 && need_pt {
            assert(!u.pts.contains(pt_hpa));
            if t2 == pd_hpa && need_pd {
                assert(k2 != i2 && m2.read_entry(t2, k2) == 0u64);
            } else {
                assert(u.pds.contains(t2));
                assert(u.pts.contains(pte_addr(m1.read_entry(t2, k2))));
            }
        } else if t2 == pd_hpa && k2 == i2 && need_pt {
            assert(!u.pts.contains(pt_hpa));
            if t1 == pd_hpa && need_pd {
                assert(k1 != i2 && m2.read_entry(t1, k1) == 0u64);
            } else {
                assert(u.pds.contains(t1));
                assert(u.pts.contains(pte_addr(m1.read_entry(t1, k1))));
            }
        }
    };
    assert forall|t: u64, k: usize| u2.pts.contains(t) && k < ENTRIES_PER_TABLE implies ({
        let e = #[trigger] m2.read_entry(t, k);
        pte_is_present(e) ==> (
            pte_is_user(e)
                && !pte_is_huge(e)
                && pte_wx_safe(e)
                && map.partitions[owner].user_untyped_contains_frame(pte_addr(e))
        )
    }) by {
        if t == pt_hpa && k == i1 {
            assert(pte_addr(m2.read_entry(pt_hpa, i1)) == hpa);
        } else if t == pt_hpa && need_pt {
            assert(m2.read_entry(t, k) == 0u64);
        }
    };
}

proof fn lemma_map_4k_on_root_preserves_wf_and_maps_leaf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    hpa: u64,
    prot: u32,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        1 <= caller_idx < s.partitions.len(),
        1 <= asid <= MAX_USER_ASIDS,
        s.partitions[caller_idx].user_roots.contains_key(asid),
        is_valid_user_va_4k(vaddr),
        is_valid_phys_4k(hpa),
        s.map.partitions[caller_idx].user_untyped_contains_frame(hpa),
        is_valid_user_prot(prot),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s2, alloc2, status) = step_map_4k_on_root(s, caller_idx, asid, vaddr, hpa, prot, alloc);
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (status != HvStatus::Ok ==> s2 == s && alloc2 == alloc)
                && (status == HvStatus::Ok ==> ({
                    let u2 = s2.partitions[caller_idx].user_roots[asid];
                    let w = hw_walk_4level(s2.mem, u2.root_hpa, vaddr);
                    w.is_some()
                        && !w.unwrap().is_huge_2m
                        && w.unwrap().effective_user
                        && w.unwrap().phys_frame == hpa
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && (pte_is_writable(w.unwrap().leaf_entry) == ((prot & PROT_WRITE) != 0))
                        && (pte_is_nx(w.unwrap().leaf_entry) == ((prot & PROT_EXEC) == 0))
                        && s.map.partitions[caller_idx].user_untyped_contains_frame(hpa)
                        && s2.partitions[caller_idx].charged_frames.len()
                            <= s2.partitions[caller_idx].quota_limit
                }))
        }),
{
    let (s2, alloc2, status) = step_map_4k_on_root(s, caller_idx, asid, vaddr, hpa, prot, alloc);
    if status != HvStatus::Ok {
        assert(s2 == s && alloc2 == alloc);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }

    lemma_user_va_indices_bounded(vaddr);
    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    let ea = s.entry_areas[p.core_id as int];
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);

    let pml4e = s.mem.read_entry(u.root_hpa, i4);
    let need_pdpt = !pte_is_present(pml4e);
    let need_pd = need_pdpt || !pte_is_present(s.mem.read_entry(pte_addr(pml4e), i3));
    let need_pt = need_pd
        || !pte_is_present(s.mem.read_entry(pte_addr(s.mem.read_entry(pte_addr(pml4e), i3)), i2));

    let cur0 = alloc.cursor as int;
    let (pdpt_hpa, cur1) = if need_pdpt { (alloc.frames[cur0], cur0 + 1) } else { (pte_addr(pml4e), cur0) };
    let (pd_hpa, cur2) = if need_pd { (alloc.frames[cur1], cur1 + 1) } else { (pte_addr(s.mem.read_entry(pdpt_hpa, i3)), cur1) };
    let (pt_hpa, cur3) = if need_pt { (alloc.frames[cur2], cur2 + 1) } else { (pte_addr(s.mem.read_entry(pd_hpa, i2)), cur2) };

    assert(u.wf(s.mem, s.map, caller_idx, ea));
    if !need_pdpt {
        assert(pte_is_present(pml4e));
        assert(u.pdpts.contains(pdpt_hpa));
        assert(u.owned_frames().contains(pdpt_hpa));
    }
    assert(s.map.pt_pool.hpa.contains_frame(pdpt_hpa));
    assert(need_pdpt || s.mem.has_frame(pdpt_hpa));
    if !need_pd {
        let pdpte = s.mem.read_entry(pdpt_hpa, i3);
        assert(pte_is_present(pdpte));
        assert(u.pds.contains(pd_hpa));
        assert(u.owned_frames().contains(pd_hpa));
    }
    assert(s.map.pt_pool.hpa.contains_frame(pd_hpa));
    assert(need_pd || s.mem.has_frame(pd_hpa));
    if !need_pt {
        let pde = s.mem.read_entry(pd_hpa, i2);
        assert(pte_is_present(pde));
        assert(u.pts.contains(pt_hpa));
        assert(u.owned_frames().contains(pt_hpa));
    }
    assert(s.map.pt_pool.hpa.contains_frame(pt_hpa));
    assert((pdpt_hpa as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
    assert((pd_hpa as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
    assert((pt_hpa as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
    lemma_addr_in_52bit_is_valid_phys_4k(pdpt_hpa);
    lemma_addr_in_52bit_is_valid_phys_4k(pd_hpa);
    lemma_addr_in_52bit_is_valid_phys_4k(pt_hpa);

    lemma_encode_user_leaf_4k_props(hpa, prot);
    lemma_encode_intermediate_props(pt_hpa, true);
    lemma_encode_intermediate_props(pd_hpa, true);
    lemma_encode_intermediate_props(pdpt_hpa, true);

    // Distinctness of freshly allocated frames from existing frames and from each other.
    lemma_charged_frames_all_live(p, s.mem, s.map, caller_idx, s.entry_areas);
    if need_pdpt {
        assert(!s.mem.has_frame(pdpt_hpa));
        assert(!u.owned_frames().contains(pdpt_hpa));
        assert(!p.charged_frames.contains(pdpt_hpa));
    } else {
        assert(u.pdpts.contains(pdpt_hpa));
        assert(s.mem.has_frame(pdpt_hpa));
    }
    if need_pd {
        assert(!s.mem.has_frame(pd_hpa));
        assert(!u.owned_frames().contains(pd_hpa));
        assert(pd_hpa != pdpt_hpa);
        assert(!p.charged_frames.contains(pd_hpa));
    } else {
        assert(u.pds.contains(pd_hpa));
        assert(s.mem.has_frame(pd_hpa));
    }
    if need_pt {
        assert(!s.mem.has_frame(pt_hpa));
        assert(!u.owned_frames().contains(pt_hpa));
        assert(pt_hpa != pdpt_hpa && pt_hpa != pd_hpa);
        assert(!p.charged_frames.contains(pt_hpa));
    } else {
        assert(u.pts.contains(pt_hpa));
        assert(s.mem.has_frame(pt_hpa));
    }

    // Also distinct across levels even when reused.
    assert(u.root_hpa != pdpt_hpa && u.root_hpa != pd_hpa && u.root_hpa != pt_hpa);
    assert(pdpt_hpa != pd_hpa && pdpt_hpa != pt_hpa && pd_hpa != pt_hpa);

    let u2 = s2.partitions[caller_idx].user_roots[asid];
    let c3 = s2.partitions[caller_idx].charged_frames;
    let touched = u2.owned_frames();

    assert(s2.mem.has_frame(u2.root_hpa));
    assert(s2.mem.has_frame(pdpt_hpa));
    assert(s2.mem.has_frame(pd_hpa));
    assert(s2.mem.has_frame(pt_hpa));

    // Entry-area slot PML4[511] is untouched because i4 < 256 != 511.
    assert(i4 != ENTRY_AREA_PML4_INDEX);
    assert(s2.mem.read_entry(u2.root_hpa, ENTRY_AREA_PML4_INDEX)
        == s.mem.read_entry(u.root_hpa, ENTRY_AREA_PML4_INDEX));
    assert(ea.linked_in_root(s2.mem, u2.root_hpa));

    // Verify new user root well-formedness via isolated helper.
    assert(need_pdpt ==> need_pd);
    assert(need_pd ==> need_pt);
    lemma_map_4k_u2_wf(
        s.mem, s2.mem, s.map, caller_idx, ea, u, u2,
        i4, i3, i2, i1, pdpt_hpa, pd_hpa, pt_hpa,
        need_pdpt, need_pd, need_pt, hpa, prot,
    );

    assert(c3.len() <= p.quota_limit);
    assert(u2.owned_frames().subset_of(c3));
    assert(frames_unchanged_except(s.mem, s2.mem, touched));
    lemma_frame_update_preserves_system_wf_and_isolation(
        s, s2, caller_idx, asid, Some(u2), c3, touched,
    );

    // Check the resulting 4-level walk directly.
    assert(pte_addr(s2.mem.read_entry(u2.root_hpa, i4)) == pdpt_hpa);
    assert(pte_addr(s2.mem.read_entry(pdpt_hpa, i3)) == pd_hpa);
    assert(pte_addr(s2.mem.read_entry(pd_hpa, i2)) == pt_hpa);
    assert(s2.mem.read_entry(pt_hpa, i1) == encode_user_leaf_4k(hpa, prot));
}

/// Core 4-level `protect_4k` transition (mirrors `PageTableRoot::protect_4k` + `execute_batch_protect`
/// GPA match check in `crates/cvm-hv/src/mmu_batch.rs`).
pub open spec fn step_protect_4k_on_root(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    expected_hpa: u64,
    prot: u32,
) -> (HvSystemState, HvStatus) {
    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    match hw_walk_4level(s.mem, u.root_hpa, vaddr) {
        None => (s, HvStatus::Einval),
        Some(leaf) => {
            if leaf.is_huge_2m || !leaf.effective_user || leaf.phys_frame != expected_hpa {
                (s, HvStatus::Einval)
            } else {
                let pt_hpa = pte_addr(leaf.pde);
                let i1 = pt_index(vaddr);
                let new_bits = apply_prot_bits(leaf.leaf_entry, prot);
                let m2 = s.mem.write_entry(pt_hpa, i1, new_bits);
                (s.update_mem_and_partition(m2, caller_idx, p), HvStatus::Ok)
            }
        }
    }
}

proof fn lemma_protect_4k_on_root_preserves_wf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    expected_hpa: u64,
    prot: u32,
)
    requires
        s.wf(),
        1 <= caller_idx < s.partitions.len(),
        1 <= asid <= MAX_USER_ASIDS,
        s.partitions[caller_idx].user_roots.contains_key(asid),
        is_valid_user_va_4k(vaddr),
        is_valid_user_prot(prot),
    ensures
        ({
            let (s2, status) = step_protect_4k_on_root(s, caller_idx, asid, vaddr, expected_hpa, prot);
            s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (status != HvStatus::Ok ==> s2 == s)
                && (status == HvStatus::Ok ==> ({
                    let u2 = s2.partitions[caller_idx].user_roots[asid];
                    let w = hw_walk_4level(s2.mem, u2.root_hpa, vaddr);
                    w.is_some()
                        && !w.unwrap().is_huge_2m
                        && w.unwrap().effective_user
                        && w.unwrap().phys_frame == expected_hpa
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && (pte_is_writable(w.unwrap().leaf_entry) == ((prot & PROT_WRITE) != 0))
                        && (pte_is_nx(w.unwrap().leaf_entry) == ((prot & PROT_EXEC) == 0))
                        && s.map.partitions[caller_idx].user_untyped_contains_frame(expected_hpa)
                        && s2.partitions[caller_idx].charged_frames
                            == s.partitions[caller_idx].charged_frames
                }))
        }),
{
    let (s2, status) = step_protect_4k_on_root(s, caller_idx, asid, vaddr, expected_hpa, prot);
    if status != HvStatus::Ok {
        assert(s2 == s);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }

    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    let ea = s.entry_areas[p.core_id as int];
    let leaf = hw_walk_4level(s.mem, u.root_hpa, vaddr).unwrap();
    lemma_user_root_walk_confined(s.mem, s.map, caller_idx, ea, u, vaddr, leaf);
    let pt_hpa = pte_addr(leaf.pde);
    let i1 = pt_index(vaddr);
    assert(u.pts.contains(pt_hpa));
    assert(!u.pdpts.contains(pt_hpa) && !u.pds.contains(pt_hpa) && pt_hpa != u.root_hpa);
    lemma_apply_prot_bits_props(leaf.leaf_entry, prot);

    let touched = Set::empty().insert(pt_hpa);
    assert(frames_unchanged_except(s.mem, s2.mem, touched));
    assert(u.wf(s.mem, s.map, caller_idx, ea));
    assert forall|t: u64| #[trigger] u.owned_frames().contains(t) implies (
        s.map.pt_pool.hpa.contains_frame(t) && s2.mem.has_frame(t)
    ) by {};
    assert(s2.mem.read_entry(u.root_hpa, ENTRY_AREA_PML4_INDEX)
        == s.mem.read_entry(u.root_hpa, ENTRY_AREA_PML4_INDEX));
    assert forall|k: usize| k < ENTRIES_PER_TABLE implies
        #[trigger] s2.mem.read_entry(u.root_hpa, k) == s.mem.read_entry(u.root_hpa, k) by {};
    assert forall|t: u64, k: usize| u.pdpts.contains(t) && k < ENTRIES_PER_TABLE implies
        #[trigger] s2.mem.read_entry(t, k) == s.mem.read_entry(t, k) by {};
    assert forall|t: u64, k: usize| u.pds.contains(t) && k < ENTRIES_PER_TABLE implies
        #[trigger] s2.mem.read_entry(t, k) == s.mem.read_entry(t, k) by {};
    assert forall|t: u64, k: usize| u.pts.contains(t) && k < ENTRIES_PER_TABLE implies ({
        let e = #[trigger] s2.mem.read_entry(t, k);
        pte_is_present(e) ==> (
            pte_is_user(e)
                && !pte_is_huge(e)
                && pte_wx_safe(e)
                && s.map.partitions[caller_idx].user_untyped_contains_frame(pte_addr(e))
        )
    }) by {
        if t == pt_hpa && k == i1 {
            assert(s2.mem.read_entry(pt_hpa, i1) == apply_prot_bits(leaf.leaf_entry, prot));
            assert(pte_addr(s2.mem.read_entry(pt_hpa, i1)) == expected_hpa);
            assert(s.map.partitions[caller_idx].user_untyped_contains_frame(expected_hpa));
        } else {
            assert(s2.mem.read_entry(t, k) == s.mem.read_entry(t, k));
        }
    };
    assert(u.wf(s2.mem, s.map, caller_idx, ea));
    assert(p.user_roots.insert(asid, u) == p.user_roots);
    lemma_frame_update_preserves_system_wf_and_isolation(
        s, s2, caller_idx, asid, Some(u), p.charged_frames, touched,
    );
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    lemma_user_va_indices_bounded(vaddr);
    assert(i1 < ENTRIES_PER_TABLE);
    assert(s.mem.has_frame(pt_hpa));
    assert(u.pdpts.contains(pte_addr(leaf.pml4e)));
    assert(u.pds.contains(pte_addr(leaf.pdpte)));
    assert(u.pts.contains(pt_hpa));
    assert(s2.mem.read_entry(u.root_hpa, i4) == leaf.pml4e);
    assert(s2.mem.read_entry(pte_addr(leaf.pml4e), i3) == leaf.pdpte);
    assert(s2.mem.read_entry(pte_addr(leaf.pdpte), i2) == leaf.pde);
    assert(s2.mem.read_entry(pt_hpa, i1) == apply_prot_bits(leaf.leaf_entry, prot));
}

/// Core 4-level `unmap_4k` transition with empty `PT`/`PD`/`PDPT` reclamation
/// (mirrors `PageTableRoot::unmap_4k` in `crates/cvm-hv/src/page_table.rs`).
pub open spec fn step_unmap_4k_on_root(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
) -> (HvSystemState, HvStatus) {
    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);

    let pml4e = s.mem.read_entry(u.root_hpa, i4);
    if !pte_is_present(pml4e) {
        (s, HvStatus::Ok)
    } else {
        let pdpt_hpa = pte_addr(pml4e);
        let pdpte = s.mem.read_entry(pdpt_hpa, i3);
        if !pte_is_present(pdpte) {
            (s, HvStatus::Ok)
        } else {
            let pd_hpa = pte_addr(pdpte);
            let pde = s.mem.read_entry(pd_hpa, i2);
            if !pte_is_present(pde) {
                (s, HvStatus::Ok)
            } else {
                let pt_hpa = pte_addr(pde);
                let pte = s.mem.read_entry(pt_hpa, i1);
                if !pte_is_present(pte) {
                    (s, HvStatus::Ok)
                } else {
                    let m1 = s.mem.write_entry(pt_hpa, i1, 0u64);
                    let pt_empty = m1.frames[pt_hpa].is_empty();
                    let (m2, new_pts, c1) = if pt_empty {
                        (
                            m1.write_entry(pd_hpa, i2, 0u64).free_frame(pt_hpa),
                            u.pts.remove(pt_hpa),
                            p.charged_frames.remove(pt_hpa),
                        )
                    } else {
                        (m1, u.pts, p.charged_frames)
                    };
                    let pd_empty = pt_empty && m2.frames[pd_hpa].is_empty();
                    let (m3, new_pds, c2) = if pd_empty {
                        (
                            m2.write_entry(pdpt_hpa, i3, 0u64).free_frame(pd_hpa),
                            u.pds.remove(pd_hpa),
                            c1.remove(pd_hpa),
                        )
                    } else {
                        (m2, u.pds, c1)
                    };
                    let pdpt_empty = pd_empty && m3.frames[pdpt_hpa].is_empty();
                    let (m4, new_pdpts, c3) = if pdpt_empty {
                        (
                            m3.write_entry(u.root_hpa, i4, 0u64).free_frame(pdpt_hpa),
                            u.pdpts.remove(pdpt_hpa),
                            c2.remove(pdpt_hpa),
                        )
                    } else {
                        (m3, u.pdpts, c2)
                    };
                    let new_u = UserRootState {
                        root_hpa: u.root_hpa,
                        pdpts: new_pdpts,
                        pds: new_pds,
                        pts: new_pts,
                    };
                    let new_p = PartitionState {
                        kind: p.kind,
                        core_id: p.core_id,
                        kernel_roots: p.kernel_roots,
                        worker_core_ids: p.worker_core_ids,
                        user_roots: p.user_roots.insert(asid, new_u),
                        charged_frames: c3,
                        quota_limit: p.quota_limit,
                    };
                    (s.update_mem_and_partition(m4, caller_idx, new_p), HvStatus::Ok)
                }
            }
        }
    }
}

proof fn lemma_unmap_4k_on_root_preserves_wf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
)
    requires
        s.wf(),
        1 <= caller_idx < s.partitions.len(),
        1 <= asid <= MAX_USER_ASIDS,
        s.partitions[caller_idx].user_roots.contains_key(asid),
        is_valid_user_va_4k(vaddr),
    ensures
        ({
            let (s2, status) = step_unmap_4k_on_root(s, caller_idx, asid, vaddr);
            status == HvStatus::Ok
                && s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && hw_walk_4level(
                    s2.mem,
                    s2.partitions[caller_idx].user_roots[asid].root_hpa,
                    vaddr,
                ).is_none()
                && (forall|f: u64| #[trigger] s2.mem.frames.contains_key(f) ==> s.mem.frames.contains_key(f))
                && s2.partitions[caller_idx].charged_frames.len()
                    <= s.partitions[caller_idx].charged_frames.len()
        }),
{
    let (s2, status) = step_unmap_4k_on_root(s, caller_idx, asid, vaddr);
    assert(status == HvStatus::Ok);
    if s2 == s {
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        let u = s.partitions[caller_idx].user_roots[asid];
        lemma_user_va_indices_bounded(vaddr);
        let p = s.partitions[caller_idx];
        assert(u.wf(s.mem, s.map, caller_idx, s.entry_areas[p.core_id as int]));
        let pml4e = s.mem.read_entry(u.root_hpa, pml4_index(vaddr));
        if pte_is_present(pml4e) {
            let pdpt_hpa = pte_addr(pml4e);
            assert(u.pdpts.contains(pdpt_hpa));
            let pdpte = s.mem.read_entry(pdpt_hpa, pdpt_index(vaddr));
            if pte_is_present(pdpte) {
                let pd_hpa = pte_addr(pdpte);
                assert(u.pds.contains(pd_hpa));
                let pde = s.mem.read_entry(pd_hpa, pd_index(vaddr));
                if pte_is_present(pde) {
                    let pt_hpa = pte_addr(pde);
                    assert(u.pts.contains(pt_hpa));
                    assert(u.owned_frames().contains(pt_hpa));
                    assert(s.mem.has_frame(pt_hpa));
                    let i1 = pt_index(vaddr);
                    let pte = s.mem.read_entry(pt_hpa, i1);
                    if pte_is_present(pte) {
                        lemma_pte_zero_not_present();
                        let m1 = s.mem.write_entry(pt_hpa, i1, 0u64);
                        assert(!pte_is_present(m1.read_entry(pt_hpa, i1)));
                        assert(u.pdpts.disjoint(u.pds) && u.pds.disjoint(u.pts) && u.pdpts.disjoint(u.pts));
                        assert(u.root_hpa != pt_hpa && pdpt_hpa != pt_hpa && pd_hpa != pt_hpa);
                        let pt_empty = m1.frames[pt_hpa].is_empty();
                        if pt_empty {
                            assert(!s2.mem.has_frame(pt_hpa));
                        } else {
                            assert(s2.mem.read_entry(pt_hpa, i1) == 0u64);
                        }
                        assert(false);
                    }
                }
            }
        }
        return;
    }

    lemma_user_va_indices_bounded(vaddr);
    let p = s.partitions[caller_idx];
    let u = p.user_roots[asid];
    let ea = s.entry_areas[p.core_id as int];
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);

    assert(u.wf(s.mem, s.map, caller_idx, ea));
    let pdpt_hpa = pte_addr(s.mem.read_entry(u.root_hpa, i4));
    let pd_hpa = pte_addr(s.mem.read_entry(pdpt_hpa, i3));
    let pt_hpa = pte_addr(s.mem.read_entry(pd_hpa, i2));
    assert(u.pdpts.contains(pdpt_hpa));
    assert(u.pds.contains(pd_hpa));
    assert(u.pts.contains(pt_hpa));
    assert(u.owned_frames().contains(u.root_hpa));
    assert(u.owned_frames().contains(pdpt_hpa));
    assert(u.owned_frames().contains(pd_hpa));
    assert(u.owned_frames().contains(pt_hpa));
    assert(u.root_hpa != pdpt_hpa && u.root_hpa != pd_hpa && u.root_hpa != pt_hpa);
    assert(pdpt_hpa != pd_hpa && pdpt_hpa != pt_hpa && pd_hpa != pt_hpa);
    assert(i4 < USER_PML4_ENTRIES && i3 < ENTRIES_PER_TABLE && i2 < ENTRIES_PER_TABLE && i1 < ENTRIES_PER_TABLE);
    assert(s.mem.has_frame(u.root_hpa) && s.mem.has_frame(pdpt_hpa) && s.mem.has_frame(pd_hpa) && s.mem.has_frame(pt_hpa));

    let m1 = s.mem.write_entry(pt_hpa, i1, 0u64);
    let pt_empty = m1.frames[pt_hpa].is_empty();
    let m2 = if pt_empty { m1.write_entry(pd_hpa, i2, 0u64).free_frame(pt_hpa) } else { m1 };
    let pd_empty = pt_empty && m2.frames[pd_hpa].is_empty();
    let m3 = if pd_empty { m2.write_entry(pdpt_hpa, i3, 0u64).free_frame(pd_hpa) } else { m2 };
    let pdpt_empty = pd_empty && m3.frames[pdpt_hpa].is_empty();

    let u2 = s2.partitions[caller_idx].user_roots[asid];
    let c3 = s2.partitions[caller_idx].charged_frames;
    let touched = u.owned_frames();
    assert(u2.owned_frames().subset_of(u.owned_frames()));
    assert(c3.subset_of(p.charged_frames));
    vstd::set_lib::lemma_len_subset(c3, p.charged_frames);

    // Entry-area slot PML4[511] is untouched (i4 < 256 != 511).
    assert(i4 != ENTRY_AREA_PML4_INDEX);
    assert(s2.mem.read_entry(u2.root_hpa, ENTRY_AREA_PML4_INDEX)
        == s.mem.read_entry(u.root_hpa, ENTRY_AREA_PML4_INDEX));
    assert(ea.linked_in_root(s2.mem, u2.root_hpa));

    // Re-establish `u2.wf` using single-parent tree injectivity: freed child has no other parent.
    lemma_pte_zero_not_present();
    assert forall|k: usize| k < ENTRIES_PER_TABLE && k != i4 implies
        #[trigger] s2.mem.read_entry(u2.root_hpa, k) == s.mem.read_entry(u.root_hpa, k)
    by {
        assert(u.root_hpa != pt_hpa && u.root_hpa != pd_hpa && u.root_hpa != pdpt_hpa);
    };
    assert forall|t: u64, k: usize| u2.pdpts.contains(t) && k < ENTRIES_PER_TABLE && (t != pdpt_hpa || k != i3) implies
        #[trigger] s2.mem.read_entry(t, k) == s.mem.read_entry(t, k)
    by {
        assert(u.pdpts.disjoint(u.pds) && u.pdpts.disjoint(u.pts));
    };
    assert forall|t: u64, k: usize| u2.pds.contains(t) && k < ENTRIES_PER_TABLE && (t != pd_hpa || k != i2) implies
        #[trigger] s2.mem.read_entry(t, k) == s.mem.read_entry(t, k)
    by {
        assert(u.pds.disjoint(u.pts) && u.pdpts.disjoint(u.pds));
    };
    assert forall|t: u64, k: usize| u2.pts.contains(t) && k < ENTRIES_PER_TABLE && (t != pt_hpa || k != i1) implies
        #[trigger] s2.mem.read_entry(t, k) == s.mem.read_entry(t, k)
    by {};
    assert(u2.wf(s2.mem, s.map, caller_idx, ea)) by {
        assert forall|t: u64| #[trigger] u2.owned_frames().contains(t) implies (
            s.map.pt_pool.hpa.contains_frame(t) && s2.mem.has_frame(t)
        ) by {
            assert(u.owned_frames().contains(t));
            assert(s.mem.has_frame(t));
            assert(s.map.pt_pool.hpa.contains_frame(t));
            if pt_empty { assert(t != pt_hpa); }
            if pd_empty { assert(t != pd_hpa); }
            if pdpt_empty { assert(t != pdpt_hpa); }
        };
        assert(!u2.pdpts.contains(u2.root_hpa) && !u2.pds.contains(u2.root_hpa) && !u2.pts.contains(u2.root_hpa));
        assert(u2.pdpts.disjoint(u2.pds) && u2.pdpts.disjoint(u2.pts) && u2.pds.disjoint(u2.pts));
        assert forall|k: usize| USER_PML4_ENTRIES <= k < ENTRY_AREA_PML4_INDEX implies
            !pte_is_present(#[trigger] s2.mem.read_entry(u2.root_hpa, k))
        by {
            assert(k != i4);
            assert(s2.mem.read_entry(u2.root_hpa, k) == s.mem.read_entry(u.root_hpa, k));
        };
        assert forall|k: usize| k < USER_PML4_ENTRIES implies ({
            let e = #[trigger] s2.mem.read_entry(u2.root_hpa, k);
            pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pdpts.contains(pte_addr(e)))
        }) by {
            if pdpt_empty && k != i4 && pte_is_present(s.mem.read_entry(u.root_hpa, k)) {
                assert(pte_addr(s.mem.read_entry(u.root_hpa, k)) != pdpt_hpa);
            }
        };
        assert forall|t: u64, k: usize| u2.pdpts.contains(t) && k < ENTRIES_PER_TABLE implies ({
            let e = #[trigger] s2.mem.read_entry(t, k);
            pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pds.contains(pte_addr(e)))
        }) by {
            if pd_empty && t == pdpt_hpa && k == i3 {
                assert(!pdpt_empty);
                assert(s2.mem.read_entry(pdpt_hpa, i3) == 0u64);
            } else {
                assert(s2.mem.read_entry(t, k) == s.mem.read_entry(t, k));
                if pd_empty && pte_is_present(s.mem.read_entry(t, k)) {
                    assert(u.pdpts.contains(t));
                    assert(u.pdpts.contains(pdpt_hpa));
                    assert(pte_is_present(s.mem.read_entry(pdpt_hpa, i3)));
                    assert(pte_addr(s.mem.read_entry(pdpt_hpa, i3)) == pd_hpa);
                    assert(pte_addr(s.mem.read_entry(t, k)) != pd_hpa);
                }
            }
        };
        assert forall|t: u64, k: usize| u2.pds.contains(t) && k < ENTRIES_PER_TABLE implies ({
            let e = #[trigger] s2.mem.read_entry(t, k);
            pte_is_present(e) ==> (pte_is_user(e) && !pte_is_huge(e) && u2.pts.contains(pte_addr(e)))
        }) by {
            if pt_empty && t == pd_hpa && k == i2 {
                assert(!pd_empty);
                assert(s2.mem.read_entry(pd_hpa, i2) == 0u64);
            } else {
                assert(s2.mem.read_entry(t, k) == s.mem.read_entry(t, k));
                if pt_empty && pte_is_present(s.mem.read_entry(t, k)) {
                    assert(u.pds.contains(t));
                    assert(u.pds.contains(pd_hpa));
                    assert(pte_is_present(s.mem.read_entry(pd_hpa, i2)));
                    assert(pte_addr(s.mem.read_entry(pd_hpa, i2)) == pt_hpa);
                    assert(pte_addr(s.mem.read_entry(t, k)) != pt_hpa);
                }
            }
        };
        assert forall|t: u64, k: usize| u2.pts.contains(t) && k < ENTRIES_PER_TABLE implies ({
            let e = #[trigger] s2.mem.read_entry(t, k);
            pte_is_present(e) ==> (
                pte_is_user(e)
                    && !pte_is_huge(e)
                    && pte_wx_safe(e)
                    && s.map.partitions[caller_idx].user_untyped_contains_frame(pte_addr(e))
            )
        }) by {
            if t == pt_hpa && k == i1 {
                assert(s2.mem.read_entry(pt_hpa, i1) == 0u64);
            } else {
                assert(s2.mem.read_entry(t, k) == s.mem.read_entry(t, k));
            }
        };
        assert forall|a: usize, b: usize|
            a < USER_PML4_ENTRIES && b < USER_PML4_ENTRIES && a != b
                && pte_is_present(#[trigger] s2.mem.read_entry(u2.root_hpa, a))
                && pte_is_present(#[trigger] s2.mem.read_entry(u2.root_hpa, b))
            implies pte_addr(s2.mem.read_entry(u2.root_hpa, a))
                != pte_addr(s2.mem.read_entry(u2.root_hpa, b))
        by {
            assert(s2.mem.read_entry(u2.root_hpa, a) == s.mem.read_entry(u.root_hpa, a));
            assert(s2.mem.read_entry(u2.root_hpa, b) == s.mem.read_entry(u.root_hpa, b));
        };
        assert forall|t1: u64, k1: usize, t2: u64, k2: usize|
            u2.pdpts.contains(t1) && k1 < ENTRIES_PER_TABLE
                && u2.pdpts.contains(t2) && k2 < ENTRIES_PER_TABLE
                && (t1 != t2 || k1 != k2)
                && pte_is_present(#[trigger] s2.mem.read_entry(t1, k1))
                && pte_is_present(#[trigger] s2.mem.read_entry(t2, k2))
            implies pte_addr(s2.mem.read_entry(t1, k1)) != pte_addr(s2.mem.read_entry(t2, k2))
        by {
            assert(s2.mem.read_entry(t1, k1) == s.mem.read_entry(t1, k1));
            assert(s2.mem.read_entry(t2, k2) == s.mem.read_entry(t2, k2));
        };
        assert forall|t1: u64, k1: usize, t2: u64, k2: usize|
            u2.pds.contains(t1) && k1 < ENTRIES_PER_TABLE
                && u2.pds.contains(t2) && k2 < ENTRIES_PER_TABLE
                && (t1 != t2 || k1 != k2)
                && pte_is_present(#[trigger] s2.mem.read_entry(t1, k1))
                && pte_is_present(#[trigger] s2.mem.read_entry(t2, k2))
            implies pte_addr(s2.mem.read_entry(t1, k1)) != pte_addr(s2.mem.read_entry(t2, k2))
        by {
            assert(s2.mem.read_entry(t1, k1) == s.mem.read_entry(t1, k1));
            assert(s2.mem.read_entry(t2, k2) == s.mem.read_entry(t2, k2));
        };
    };

    assert(frames_unchanged_except(s.mem, s2.mem, touched));
    lemma_frame_update_preserves_system_wf_and_isolation(
        s, s2, caller_idx, asid, Some(u2), c3, touched,
    );

    // Check `hw_walk_4level` returns None after unmap.
    if pdpt_empty {
        assert(!pte_is_present(s2.mem.read_entry(u2.root_hpa, i4)));
    } else if pd_empty {
        assert(!pte_is_present(s2.mem.read_entry(pdpt_hpa, i3)));
    } else if pt_empty {
        assert(!pte_is_present(s2.mem.read_entry(pd_hpa, i2)));
    } else {
        assert(!pte_is_present(s2.mem.read_entry(pt_hpa, i1)));
    }
}

// ---------------------------------------------------------------------------
// 11. Top-level hypercall handlers: `MmuMap`, `MmuUnmap`, `MmuProtect`, `MmuBatch`
// ---------------------------------------------------------------------------

/// Full `HvCall::MmuMap` handler matching `crates/cvm-hv/src/mmu_map.rs::mmu_map`.
pub open spec fn step_mmu_map(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, MmuProgress) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if s.map.partitions[caller_idx].kind != PartitionKind::Agent {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if !is_valid_user_va_4k(vaddr) || !is_valid_user_prot(prot_bits) {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else {
        match s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa) {
            None => (s, alloc, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 }),
            Some(hpa) => {
                if s.partitions[caller_idx].user_roots.contains_key(asid) {
                    let (s2, alloc2, st) = step_map_4k_on_root(
                        s, caller_idx, asid, vaddr, hpa, prot_bits, alloc,
                    );
                    if st == HvStatus::Ok {
                        (s2, alloc2, MmuProgress { done: 1, status: HvStatus::Ok, resume_vaddr: 0 })
                    } else {
                        (s, alloc, MmuProgress { done: 0, status: st, resume_vaddr: 0 })
                    }
                } else {
                    let (s1, alloc1, st1) = step_create_user_asid(s, caller_idx, asid, alloc);
                    if st1 != HvStatus::Ok {
                        (s, alloc, MmuProgress { done: 0, status: st1, resume_vaddr: 0 })
                    } else {
                        let (s2, alloc2, st2) = step_map_4k_on_root(
                            s1, caller_idx, asid, vaddr, hpa, prot_bits, alloc1,
                        );
                        if st2 == HvStatus::Ok {
                            (s2, alloc2, MmuProgress { done: 1, status: HvStatus::Ok, resume_vaddr: 0 })
                        } else {
                            // Roll back lazily created user ASID cleanly (zero leaked frames).
                            (s, alloc, MmuProgress { done: 0, status: st2, resume_vaddr: 0 })
                        }
                    }
                }
            }
        }
    }
}

/// **Theorem 1 (Leaf Confinement & Full Invariant Preservation for `MmuMap`):**
/// For ANY system state `s` satisfying `s.wf()` and ANY arguments (valid or hostile):
/// - `s'.wf()` holds (4-level confinement, W^X, tree/acyclicity, quota bounds),
/// - kernel ASIDs, entry areas, `hv_cr3[c]`, other partitions, and other user ASIDs
///   are byte-for-byte unchanged,
/// - every root retains its supervisor-only entry area,
/// - on `Ok`, `hw_walk_4level(vaddr)` yields a 4 KiB user leaf (`U/S = 1` on all 4 levels)
///   targeting `R_owner.base + gpa` inside `[USER_AND_CACHE_UNTYPED]`, disjoint from
///   `hv_reserved`, `swiotlb`, `pt_pool`, `[KERNEL_TYPED_MEM]`, `[STATIC_DMA_ARENA]`, and
///   all other partitions, with all intermediate pointers in the caller's pool slice,
/// - on error, `s' == s` and `done == 0`.
pub proof fn theorem_mmu_map_confinement(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s2, alloc2, prog) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (prog.status != HvStatus::Ok ==> (s2 == s && alloc2 == alloc && prog.done == 0))
                && (prog.status == HvStatus::Ok ==> ({
                    let p = s2.partitions[caller_idx];
                    let u = p.user_roots[asid];
                    let w = hw_walk_4level(s2.mem, u.root_hpa, vaddr);
                    prog.done == 1
                        && prog.resume_vaddr == 0
                        && 1 <= caller_idx < s.partitions.len()
                        && 1 <= asid <= MAX_USER_ASIDS
                        && w.is_some()
                        && !w.unwrap().is_huge_2m
                        && w.unwrap().effective_user
                        && w.unwrap().phys_frame == s.map.partitions[caller_idx].hpa.base + gpa
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && s.map.partitions[caller_idx].user_untyped_contains_frame(w.unwrap().phys_frame)
                        && s.map.partitions[caller_idx].hpa.contains_frame(w.unwrap().phys_frame)
                        && !s.map.hv_reserved.contains_frame(w.unwrap().phys_frame)
                        && !s.map.swiotlb.contains_frame(w.unwrap().phys_frame)
                        && !s.map.pt_pool.hpa.contains_frame(w.unwrap().phys_frame)
                        && (forall|j: int| 0 <= j < s.map.partitions.len() && j != caller_idx ==>
                            !(#[trigger] s.map.partitions[j]).hpa.contains_frame(w.unwrap().phys_frame))
                        && u.pdpts.contains(pte_addr(w.unwrap().pml4e))
                        && u.pds.contains(pte_addr(w.unwrap().pdpte))
                        && u.pts.contains(pte_addr(w.unwrap().pde))
                        && p.charged_frames.len() <= p.quota_limit
                }))
        }),
{
    let (s2, alloc2, prog) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
    if prog.status != HvStatus::Ok {
        assert(s2 == s && alloc2 == alloc && prog.done == 0);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }

    let hpa = s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).unwrap();
    lemma_user_untyped_gpa_to_hpa_confined(s.map.partitions[caller_idx], gpa, hpa);
    lemma_agent_frame_isolated_from_all_other_regions(s.map, caller_idx, hpa);

    if s.partitions[caller_idx].user_roots.contains_key(asid) {
        lemma_map_4k_on_root_preserves_wf_and_maps_leaf(
            s, caller_idx, asid, vaddr, hpa, prot_bits, alloc,
        );
    } else {
        let (s1, alloc1, st1) = step_create_user_asid(s, caller_idx, asid, alloc);
        lemma_create_user_asid_preserves_wf(s, caller_idx, asid, alloc);
        assert(st1 == HvStatus::Ok);
        lemma_map_4k_on_root_preserves_wf_and_maps_leaf(
            s1, caller_idx, asid, vaddr, hpa, prot_bits, alloc1,
        );
        lemma_kernel_and_isolation_trans(s, s1, s2, caller_idx, asid);
    }
    assert(s2.wf());
    let p2 = s2.partitions[caller_idx];
    assert(p2.wf(s2.mem, s2.map, caller_idx, s2.entry_areas));
    assert(p2.user_roots.contains_key(asid));
    let u2 = p2.user_roots[asid];
    let ea = s2.entry_areas[p2.core_id as int];
    assert(u2.wf(s2.mem, s2.map, caller_idx, ea));
    let w = hw_walk_4level(s2.mem, u2.root_hpa, vaddr).unwrap();
    lemma_user_root_walk_confined(s2.mem, s2.map, caller_idx, ea, u2, vaddr, w);
}

/// Standalone `MmuProtect` operation (mirrors `execute_batch_protect`).
pub open spec fn step_mmu_protect(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> (HvSystemState, MmuProgress) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if s.map.partitions[caller_idx].kind != PartitionKind::Agent {
        (s, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if !is_valid_user_va_4k(vaddr) || !is_valid_user_prot(prot_bits) {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if !s.partitions[caller_idx].user_roots.contains_key(asid) {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else {
        match s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa) {
            None => (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 }),
            Some(expected_hpa) => {
                let (s2, st) = step_protect_4k_on_root(
                    s, caller_idx, asid, vaddr, expected_hpa, prot_bits,
                );
                if st == HvStatus::Ok {
                    (s2, MmuProgress { done: 1, status: HvStatus::Ok, resume_vaddr: 0 })
                } else {
                    (s, MmuProgress { done: 0, status: st, resume_vaddr: 0 })
                }
            }
        }
    }
}

pub proof fn theorem_mmu_protect_confinement(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
)
    requires
        s.wf(),
    ensures
        ({
            let (s2, prog) = step_mmu_protect(s, caller_idx, asid, vaddr, gpa, prot_bits);
            s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (prog.status != HvStatus::Ok ==> (s2 == s && prog.done == 0))
        }),
{
    let (s2, prog) = step_mmu_protect(s, caller_idx, asid, vaddr, gpa, prot_bits);
    if prog.status != HvStatus::Ok {
        assert(s2 == s && prog.done == 0);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }
    let expected_hpa = s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).unwrap();
    lemma_protect_4k_on_root_preserves_wf(s, caller_idx, asid, vaddr, expected_hpa, prot_bits);
}

/// Single-page `MmuUnmap` step (for `MmuBatch` and bounded `MmuUnmap` induction).
pub open spec fn step_mmu_unmap_page(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
) -> (HvSystemState, HvStatus) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, HvStatus::Eperm)
    } else if s.map.partitions[caller_idx].kind != PartitionKind::Agent {
        (s, HvStatus::Eperm)
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, HvStatus::Einval)
    } else if !is_valid_user_va_4k(vaddr) {
        (s, HvStatus::Einval)
    } else if !s.partitions[caller_idx].user_roots.contains_key(asid) {
        (s, HvStatus::Ok)
    } else {
        step_unmap_4k_on_root(s, caller_idx, asid, vaddr)
    }
}

/// Bounded `MmuUnmap` processing up to `budget` (`<= MMU_WORK_BUDGET = 64`) 4 KiB pages
/// in `[vaddr, end_vaddr)`, returning `MmuProgress { resume_vaddr }` for partial resume.
pub open spec fn exec_unmap_pages(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    end_vaddr: u64,
    budget: u32,
) -> (HvSystemState, MmuProgress)
    decreases budget,
{
    if budget == 0 || vaddr >= end_vaddr {
        (s, MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: vaddr })
    } else {
        let (s1, st) = step_mmu_unmap_page(s, caller_idx, asid, vaddr);
        if st != HvStatus::Ok {
            (s, MmuProgress { done: 0, status: st, resume_vaddr: vaddr })
        } else {
            let next_va = (vaddr + PAGE_SIZE) as u64;
            exec_unmap_pages(s1, caller_idx, asid, next_va, end_vaddr, (budget - 1) as u32)
        }
    }
}

/// Full `HvCall::MmuUnmap` entry point matching `crates/cvm-hv/src/mmu_batch.rs::mmu_unmap`.
pub open spec fn step_mmu_unmap(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    len: u64,
) -> (HvSystemState, MmuProgress) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if s.map.partitions[caller_idx].kind != PartitionKind::Agent {
        (s, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if !is_valid_user_va_4k(vaddr) || (len & ((PAGE_SIZE - 1) as u64)) != 0 {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if (vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat {
        (s, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if len == 0 {
        (s, MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: vaddr })
    } else if !s.partitions[caller_idx].user_roots.contains_key(asid) {
        (s, MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: (vaddr + len) as u64 })
    } else {
        exec_unmap_pages(s, caller_idx, asid, vaddr, (vaddr + len) as u64, MMU_WORK_BUDGET)
    }
}

proof fn lemma_exec_unmap_pages_inductive(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    end_vaddr: u64,
    budget: u32,
)
    requires
        s.wf(),
        1 <= caller_idx < s.partitions.len(),
        s.map.partitions[caller_idx].kind == PartitionKind::Agent,
        1 <= asid <= MAX_USER_ASIDS,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        end_vaddr <= USER_VA_LIMIT,
        vaddr <= end_vaddr,
    ensures
        ({
            let (s2, prog) = exec_unmap_pages(s, caller_idx, asid, vaddr, end_vaddr, budget);
            prog.status == HvStatus::Ok
                && s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && vaddr <= prog.resume_vaddr
                && prog.resume_vaddr <= end_vaddr
                && s2.partitions[caller_idx].charged_frames.len()
                    <= s.partitions[caller_idx].charged_frames.len()
        }),
    decreases budget,
{
    if budget == 0 || vaddr >= end_vaddr {
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    lemma_page_align_mask_iff_mod(vaddr);
    lemma_page_align_mask_iff_mod(end_vaddr);
    assert(vaddr < end_vaddr && vaddr < USER_VA_LIMIT);
    assert(vaddr % PAGE_SIZE == 0 && end_vaddr % PAGE_SIZE == 0);
    assert((vaddr as nat) + (PAGE_SIZE as nat) <= end_vaddr as nat) by (nonlinear_arith)
        requires
            vaddr < end_vaddr,
            vaddr % PAGE_SIZE == 0,
            end_vaddr % PAGE_SIZE == 0;
    let next_va = (vaddr + PAGE_SIZE) as u64;
    assert((next_va & 0xFFFu64) == 0) by (bit_vector)
        requires
            (vaddr & 0xFFFu64) == 0,
            vaddr < 0x0000_8000_0000_0000u64,
            next_va == add(vaddr, 4096u64);

    let (s1, st) = step_mmu_unmap_page(s, caller_idx, asid, vaddr);
    assert(st == HvStatus::Ok);
    if s.partitions[caller_idx].user_roots.contains_key(asid) {
        lemma_unmap_4k_on_root_preserves_wf(s, caller_idx, asid, vaddr);
    } else {
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
    }
    lemma_exec_unmap_pages_inductive(s1, caller_idx, asid, next_va, end_vaddr, (budget - 1) as u32);
    let (s2, _) = exec_unmap_pages(s1, caller_idx, asid, next_va, end_vaddr, (budget - 1) as u32);
    lemma_kernel_and_isolation_trans(s, s1, s2, caller_idx, asid);
}

pub proof fn theorem_mmu_unmap_confinement(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    len: u64,
)
    requires
        s.wf(),
    ensures
        ({
            let (s2, prog) = step_mmu_unmap(s, caller_idx, asid, vaddr, len);
            s2.wf()
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (prog.status != HvStatus::Ok ==> s2 == s)
        }),
{
    let (s2, prog) = step_mmu_unmap(s, caller_idx, asid, vaddr, len);
    if caller_idx <= 0
        || caller_idx >= s.partitions.len()
        || s.map.partitions[caller_idx].kind != PartitionKind::Agent
        || asid == KERNEL_ASID
        || asid > MAX_USER_ASIDS
        || !is_valid_user_va_4k(vaddr)
        || (len & ((PAGE_SIZE - 1) as u64)) != 0
        || (vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat
        || len == 0
        || !s.partitions[caller_idx].user_roots.contains_key(asid)
    {
        assert(s2 == s);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }
    let end_vaddr = (vaddr + len) as u64;
    assert((end_vaddr & 0xFFFu64) == 0) by (bit_vector)
        requires
            (vaddr & 0xFFFu64) == 0,
            (len & 0xFFFu64) == 0,
            end_vaddr == add(vaddr, len);
    lemma_exec_unmap_pages_inductive(s, caller_idx, asid, vaddr, end_vaddr, MMU_WORK_BUDGET);
}

/// Executes a single validated or hostile `MmuOp` inside `MmuBatch`.
pub open spec fn step_mmu_batch_op(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    op: MmuOp,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, HvStatus) {
    match mmu_op_validate(op) {
        None => (s, alloc, HvStatus::Einval),
        Some((kind, prot)) => match kind {
            MmuOpKind::Map => {
                let (s2, alloc2, prog) = step_mmu_map(
                    s, caller_idx, asid, op.vaddr, op.gpa, prot, alloc,
                );
                (s2, alloc2, prog.status)
            }
            MmuOpKind::Unmap => {
                let (s2, st) = step_mmu_unmap_page(s, caller_idx, asid, op.vaddr);
                (s2, alloc, st)
            }
            MmuOpKind::Protect => {
                let (s2, prog) = step_mmu_protect(s, caller_idx, asid, op.vaddr, op.gpa, prot);
                (s2, alloc, prog.status)
            }
        },
    }
}

pub proof fn lemma_mmu_batch_op_preserves_wf(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    op: MmuOp,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s2, alloc2, st) = step_mmu_batch_op(s, caller_idx, asid, op, alloc);
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && (st != HvStatus::Ok ==> s2 == s && alloc2 == alloc)
        }),
{
    match mmu_op_validate(op) {
        None => {
            lemma_kernel_and_isolation_refl(s, caller_idx, asid);
            lemma_wf_implies_all_roots_supervisor_entry_area(s);
        }
        Some((kind, prot)) => match kind {
            MmuOpKind::Map =>
                theorem_mmu_map_confinement(s, caller_idx, asid, op.vaddr, op.gpa, prot, alloc),
            MmuOpKind::Unmap => {
                let (s2, st) = step_mmu_unmap_page(s, caller_idx, asid, op.vaddr);
                if st != HvStatus::Ok
                    || caller_idx <= 0
                    || caller_idx >= s.partitions.len()
                    || !s.partitions[caller_idx].user_roots.contains_key(asid)
                {
                    assert(s2 == s);
                    lemma_kernel_and_isolation_refl(s, caller_idx, asid);
                    lemma_wf_implies_all_roots_supervisor_entry_area(s);
                } else {
                    lemma_unmap_4k_on_root_preserves_wf(s, caller_idx, asid, op.vaddr);
                    assert forall|i: int| alloc.cursor as int <= i < alloc.frames.len() implies (
                        s2.map.pt_pool.hpa.contains_frame(#[trigger] alloc.frames[i])
                            && is_valid_phys_4k(alloc.frames[i])
                            && !s2.mem.frames.contains_key(alloc.frames[i])
                    ) by {
                        assert(!s.mem.frames.contains_key(alloc.frames[i]));
                    };
                }
            }
            MmuOpKind::Protect =>
                theorem_mmu_protect_confinement(s, caller_idx, asid, op.vaddr, op.gpa, prot),
        },
    }
}

/// Inductive loop executing `ops[idx..ops.len()]`, stopping on the first error and
/// reporting exact committed prefix count in `MmuProgress.done`.
pub open spec fn exec_mmu_batch_from(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    ops: Seq<MmuOp>,
    idx: nat,
    done: u32,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, MmuProgress)
    decreases ops.len() - idx,
{
    if idx >= ops.len() {
        (s, alloc, MmuProgress { done, status: HvStatus::Ok, resume_vaddr: 0 })
    } else {
        let (s1, alloc1, st) = step_mmu_batch_op(s, caller_idx, asid, ops[idx as int], alloc);
        if st != HvStatus::Ok {
            (s, alloc, MmuProgress { done, status: st, resume_vaddr: 0 })
        } else {
            exec_mmu_batch_from(s1, caller_idx, asid, ops, idx + 1, (done + 1) as u32, alloc1)
        }
    }
}

/// Full `HvCall::MmuBatch` handler matching `crates/cvm-hv/src/mmu_batch.rs::mmu_batch`.
pub open spec fn step_mmu_batch(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    batch_dma_off: u32,
    count: u16,
    staged_ops: Seq<MmuOp>,
    alloc: AllocSupply,
) -> (HvSystemState, AllocSupply, MmuProgress) {
    if caller_idx <= 0 || caller_idx >= s.partitions.len() {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if s.map.partitions[caller_idx].kind != PartitionKind::Agent {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Eperm, resume_vaddr: 0 })
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if !validate_batch_staging(batch_dma_off, count) || staged_ops.len() != count as nat {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 })
    } else if count == 0 {
        (s, alloc, MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: 0 })
    } else {
        exec_mmu_batch_from(s, caller_idx, asid, staged_ops, 0, 0, alloc)
    }
}

proof fn lemma_exec_mmu_batch_from_inductive(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    ops: Seq<MmuOp>,
    idx: nat,
    done: u32,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
        ops.len() <= MMU_WORK_BUDGET as nat,
        idx <= ops.len(),
        done as nat == idx,
    ensures
        ({
            let (s2, alloc2, prog) = exec_mmu_batch_from(s, caller_idx, asid, ops, idx, done, alloc);
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && idx <= prog.done as nat
                && prog.done as nat <= ops.len()
                && prog.resume_vaddr == 0
                && ((prog.status == HvStatus::Ok) == (prog.done as nat == ops.len()))
        }),
    decreases ops.len() - idx,
{
    if idx >= ops.len() {
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }
    let (s1, alloc1, st) = step_mmu_batch_op(s, caller_idx, asid, ops[idx as int], alloc);
    lemma_mmu_batch_op_preserves_wf(s, caller_idx, asid, ops[idx as int], alloc);
    if st != HvStatus::Ok {
        assert(s1 == s && alloc1 == alloc);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
        return;
    }
    lemma_exec_mmu_batch_from_inductive(s1, caller_idx, asid, ops, idx + 1, (done + 1) as u32, alloc1);
    let (s2, _, _) = exec_mmu_batch_from(s1, caller_idx, asid, ops, idx + 1, (done + 1) as u32, alloc1);
    lemma_kernel_and_isolation_trans(s, s1, s2, caller_idx, asid);
}

/// **Theorem 2 (Inductive Confinement & Quota Preservation for `MmuBatch`):**
/// For ANY sequence of `0..=64` (`MMU_WORK_BUDGET`) ops (including mixed `Map`/`Unmap`/
/// `Protect`, partial `MmuProgress` stops, and hostile ops), `MmuBatch` preserves:
/// - `s'.wf()` (full 4-level leaf confinement, W^X, `U/S = 1`, tree injectivity),
/// - cross-partition HPA disjointness (every lower-half leaf in every active user root
///   of every partition stays strictly inside its owner's `[USER_AND_CACHE_UNTYPED]`),
/// - page-table frame quota bounds (`charged_frames.len() <= pt_quota_frames`) for all partitions,
/// - kernel-ASID immutability, `hv_cr3[c]` immutability, and supervisor-only entry areas,
/// - exact `MmuProgress` contract (`0 <= done <= count <= 64`, `Ok <==> done == count`).
pub proof fn theorem_mmu_batch_inductive_confinement(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    batch_dma_off: u32,
    count: u16,
    staged_ops: Seq<MmuOp>,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        ({
            let (s2, alloc2, prog) = step_mmu_batch(
                s, caller_idx, asid, batch_dma_off, count, staged_ops, alloc,
            );
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
                && prog.resume_vaddr == 0
                && prog.done as nat <= MMU_WORK_BUDGET as nat
                && (validate_batch_staging(batch_dma_off, count) && staged_ops.len() == count as nat
                    && caller_idx > 0 && caller_idx < s.partitions.len()
                    && s.map.partitions[caller_idx].kind == PartitionKind::Agent
                    && 1 <= asid <= MAX_USER_ASIDS
                    ==> (
                        prog.done as nat <= count as nat
                            && ((prog.status == HvStatus::Ok) == (prog.done as nat == count as nat))
                    ))
                // Cross-partition quota & confinement corollary across all partitions and active ASIDs.
                && (forall|k: int| 0 <= k < s2.partitions.len() ==>
                    (#[trigger] s2.partitions[k]).charged_frames.len() <= s2.partitions[k].quota_limit)
                && (forall|k: int, a: u16, va: u64|
                    1 <= k < s2.partitions.len()
                        && s2.partitions[k].user_roots.contains_key(a)
                        && va < USER_VA_LIMIT
                        && (#[trigger] hw_walk_4level(s2.mem, s2.partitions[k].user_roots[a].root_hpa, va)).is_some()
                    ==> ({
                        let leaf = hw_walk_4level(s2.mem, s2.partitions[k].user_roots[a].root_hpa, va).unwrap();
                        leaf.effective_user
                            && !leaf.is_huge_2m
                            && pte_wx_safe(leaf.leaf_entry)
                            && s2.map.partitions[k].user_untyped_contains_frame(leaf.phys_frame)
                            && (forall|j: int| 0 <= j < s2.map.partitions.len() && j != k ==>
                                !(#[trigger] s2.map.partitions[j]).hpa.contains_frame(leaf.phys_frame))
                    }))
        }),
{
    let (s2, alloc2, prog) = step_mmu_batch(
        s, caller_idx, asid, batch_dma_off, count, staged_ops, alloc,
    );
    if caller_idx <= 0
        || caller_idx >= s.partitions.len()
        || s.map.partitions[caller_idx].kind != PartitionKind::Agent
        || asid == KERNEL_ASID
        || asid > MAX_USER_ASIDS
        || !validate_batch_staging(batch_dma_off, count)
        || staged_ops.len() != count as nat
        || count == 0
    {
        assert(s2 == s && alloc2 == alloc);
        lemma_kernel_and_isolation_refl(s, caller_idx, asid);
        lemma_wf_implies_all_roots_supervisor_entry_area(s);
    } else {
        lemma_exec_mmu_batch_from_inductive(s, caller_idx, asid, staged_ops, 0, 0, alloc);
    }

    assert forall|k: int, a: u16, va: u64|
        1 <= k < s2.partitions.len()
            && s2.partitions[k].user_roots.contains_key(a)
            && va < USER_VA_LIMIT
            && (#[trigger] hw_walk_4level(s2.mem, s2.partitions[k].user_roots[a].root_hpa, va)).is_some()
        implies ({
            let leaf = hw_walk_4level(s2.mem, s2.partitions[k].user_roots[a].root_hpa, va).unwrap();
            leaf.effective_user
                && !leaf.is_huge_2m
                && pte_wx_safe(leaf.leaf_entry)
                && s2.map.partitions[k].user_untyped_contains_frame(leaf.phys_frame)
                && (forall|j: int| 0 <= j < s2.map.partitions.len() && j != k ==>
                    !(#[trigger] s2.map.partitions[j]).hpa.contains_frame(leaf.phys_frame))
        })
    by {
        let p = s2.partitions[k];
        let leaf = hw_walk_4level(s2.mem, p.user_roots[a].root_hpa, va).unwrap();
        lemma_user_root_walk_confined(
            s2.mem, s2.map, k, s2.entry_areas[p.core_id as int], p.user_roots[a], va, leaf,
        );
    };
}

/// Corollary: resuming a remaining suffix after a partial `MmuProgress` stop also preserves
/// all invariants, confinement, kernel-ASID immutability, and entry-area protection.
pub proof fn theorem_mmu_batch_partial_resume(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    ops1: Seq<MmuOp>,
    ops2: Seq<MmuOp>,
    off1: u32,
    off2: u32,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
        validate_batch_staging(off1, ops1.len() as u16),
        validate_batch_staging(off2, ops2.len() as u16),
        ops1.len() <= MMU_WORK_BUDGET as nat,
        ops2.len() <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let (s1, alloc1, _p1) = step_mmu_batch(
                s, caller_idx, asid, off1, ops1.len() as u16, ops1, alloc,
            );
            let (s2, alloc2, _p2) = step_mmu_batch(
                s1, caller_idx, asid, off2, ops2.len() as u16, ops2, alloc1,
            );
            s2.wf()
                && alloc2.valid_for(s2.mem, s2.map)
                && kernel_and_isolation_preserved(s, s2, caller_idx, asid)
                && all_roots_have_supervisor_entry_area(s2)
        }),
{
    let (s1, alloc1, _) = step_mmu_batch(
        s, caller_idx, asid, off1, ops1.len() as u16, ops1, alloc,
    );
    theorem_mmu_batch_inductive_confinement(
        s, caller_idx, asid, off1, ops1.len() as u16, ops1, alloc,
    );
    theorem_mmu_batch_inductive_confinement(
        s1, caller_idx, asid, off2, ops2.len() as u16, ops2, alloc1,
    );
    let (s2, _, _) = step_mmu_batch(
        s1, caller_idx, asid, off2, ops2.len() as u16, ops2, alloc1,
    );
    lemma_kernel_and_isolation_trans(s, s1, s2, caller_idx, asid);
}

// ---------------------------------------------------------------------------
// 12. Theorem 3: Kernel-ASID immutability & hostile / negative rejection proofs
// ---------------------------------------------------------------------------

/// **Theorem 3 (Kernel-ASID Immutability):**
/// 1. Every MMU hypercall (`MmuMap`, `MmuUnmap`, `MmuProtect`, `MmuBatch`) strictly rejects
///    `asid == KERNEL_ASID` (`0`) and leaves `s` completely unmodified (`s' == s`).
/// 2. No valid user-ASID call (`1..=63`) can modify any kernel-ASID page-table frame
///    (Partition 0 worker roots, agent `asid = 0` roots, static 2 MiB leaves, or
///    `[KERNEL_TYPED_MEM]` 4 KiB leaves) — exact frame-by-frame equality.
pub proof fn theorem_kernel_asid_immutable(
    s: HvSystemState,
    caller_idx: int,
    user_asid: u16,
    vaddr: u64,
    gpa: u64,
    len: u64,
    prot_bits: u32,
    batch_dma_off: u32,
    count: u16,
    staged_ops: Seq<MmuOp>,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        // Direct calls targeting `asid == 0` are strictly rejected with zero state change.
        ({
            let (sm, _, pm) = step_mmu_map(s, caller_idx, KERNEL_ASID, vaddr, gpa, prot_bits, alloc);
            let (su, pu) = step_mmu_unmap(s, caller_idx, KERNEL_ASID, vaddr, len);
            let (sp, pp) = step_mmu_protect(s, caller_idx, KERNEL_ASID, vaddr, gpa, prot_bits);
            let (sb, _, pb) = step_mmu_batch(
                s, caller_idx, KERNEL_ASID, batch_dma_off, count, staged_ops, alloc,
            );
            sm == s && pm.status != HvStatus::Ok && pm.done == 0
                && su == s && pu.status != HvStatus::Ok
                && sp == s && pp.status != HvStatus::Ok && pp.done == 0
                && sb == s && pb.status != HvStatus::Ok && pb.done == 0
        }),
        // Even arbitrary user-ASID calls leave every kernel-ASID root & table frame untouched.
        ({
            let (sm, _, _) = step_mmu_map(s, caller_idx, user_asid, vaddr, gpa, prot_bits, alloc);
            let (su, _) = step_mmu_unmap(s, caller_idx, user_asid, vaddr, len);
            let (sp, _) = step_mmu_protect(s, caller_idx, user_asid, vaddr, gpa, prot_bits);
            let (sb, _, _) = step_mmu_batch(
                s, caller_idx, user_asid, batch_dma_off, count, staged_ops, alloc,
            );
            kernel_and_isolation_preserved(s, sm, caller_idx, user_asid)
                && kernel_and_isolation_preserved(s, su, caller_idx, user_asid)
                && kernel_and_isolation_preserved(s, sp, caller_idx, user_asid)
                && kernel_and_isolation_preserved(s, sb, caller_idx, user_asid)
        }),
{
    theorem_mmu_map_confinement(s, caller_idx, user_asid, vaddr, gpa, prot_bits, alloc);
    theorem_mmu_unmap_confinement(s, caller_idx, user_asid, vaddr, len);
    theorem_mmu_protect_confinement(s, caller_idx, user_asid, vaddr, gpa, prot_bits);
    theorem_mmu_batch_inductive_confinement(
        s, caller_idx, user_asid, batch_dma_off, count, staged_ops, alloc,
    );
}

/// **Theorem 4 (Supervisor-Only Entry Area in Every Root Across All Operations):**
/// Every `hv_cr3[c]`, Partition 0 worker root, agent kernel-ASID root, and active user-ASID
/// root maps `ENTRY_AREA_VA` strictly supervisor-only (`!effective_user`), non-huge, W^X,
/// inside `hv_reserved`, and `MmuMap`/`MmuUnmap`/`MmuProtect`/`MmuBatch` preserve it.
pub proof fn theorem_entry_area_supervisor_only_every_root(
    s: HvSystemState,
    idx: usize,
)
    requires
        s.wf(),
        idx < ENTRIES_PER_TABLE,
    ensures
        all_roots_have_supervisor_entry_area(s),
        ({
            let va: u64 = (ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE) as u64;
            // All `hv_cr3[c]` roots.
            (forall|c: int| 0 <= c < s.hv_roots.len() ==> ({
                let w = hw_walk_4level(s.mem, (#[trigger] s.hv_roots[c]).root_hpa, va);
                match expected_entry_pt_slot(idx as int) {
                    EntrySlotExpectation::Unmapped => w.is_none(),
                    EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                        w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                            && pte_wx_safe(w.unwrap().leaf_entry)
                            && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
                }
            }))
            // All Partition 0 worker & agent kernel-ASID roots.
            && (forall|k: int, wk: int|
                0 <= k < s.partitions.len() && 0 <= wk < s.partitions[k].kernel_roots.len() ==> ({
                    let w = hw_walk_4level(
                        s.mem,
                        (#[trigger] s.partitions[k].kernel_roots[wk]).root_hpa,
                        va,
                    );
                    match expected_entry_pt_slot(idx as int) {
                        EntrySlotExpectation::Unmapped => w.is_none(),
                        EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                            w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                                && pte_wx_safe(w.unwrap().leaf_entry)
                                && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
                    }
                }))
            // All active user-ASID roots.
            && (forall|k: int, a: u16|
                0 <= k < s.partitions.len() && #[trigger] s.partitions[k].user_roots.contains_key(a) ==> ({
                    let w = hw_walk_4level(
                        s.mem,
                        s.partitions[k].user_roots[a].root_hpa,
                        va,
                    );
                    match expected_entry_pt_slot(idx as int) {
                        EntrySlotExpectation::Unmapped => w.is_none(),
                        EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                            w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                                && pte_wx_safe(w.unwrap().leaf_entry)
                                && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
                    }
                }))
        }),
{
    lemma_wf_implies_all_roots_supervisor_entry_area(s);
    assert forall|c: int| 0 <= c < s.hv_roots.len() implies ({
        let va: u64 = (ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE) as u64;
        let w = hw_walk_4level(s.mem, (#[trigger] s.hv_roots[c]).root_hpa, va);
        match expected_entry_pt_slot(idx as int) {
            EntrySlotExpectation::Unmapped => w.is_none(),
            EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                    && pte_wx_safe(w.unwrap().leaf_entry)
                    && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
        }
    }) by {
        lemma_entry_area_walk_supervisor_only(
            s.mem, s.map, s.entry_areas[c], s.hv_roots[c].root_hpa, idx,
        );
    };

    assert forall|k: int, wk: int|
        0 <= k < s.partitions.len() && 0 <= wk < s.partitions[k].kernel_roots.len()
        implies ({
            let va: u64 = (ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE) as u64;
            let w = hw_walk_4level(
                s.mem,
                (#[trigger] s.partitions[k].kernel_roots[wk]).root_hpa,
                va,
            );
            match expected_entry_pt_slot(idx as int) {
                EntrySlotExpectation::Unmapped => w.is_none(),
                EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                    w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
            }
        })
    by {
        let c = s.partitions[k].worker_core_ids[wk] as int;
        lemma_entry_area_walk_supervisor_only(
            s.mem, s.map, s.entry_areas[c], s.partitions[k].kernel_roots[wk].root_hpa, idx,
        );
    };

    assert forall|k: int, a: u16|
        0 <= k < s.partitions.len() && #[trigger] s.partitions[k].user_roots.contains_key(a)
        implies ({
            let va: u64 = (ENTRY_AREA_VA + (idx as u64) * PAGE_SIZE) as u64;
            let w = hw_walk_4level(
                s.mem,
                s.partitions[k].user_roots[a].root_hpa,
                va,
            );
            match expected_entry_pt_slot(idx as int) {
                EntrySlotExpectation::Unmapped => w.is_none(),
                EntrySlotExpectation::Mapped { writable: _, nx: _ } =>
                    w.is_some() && !w.unwrap().effective_user && !w.unwrap().is_huge_2m
                        && pte_wx_safe(w.unwrap().leaf_entry)
                        && s.map.hv_reserved.contains_frame(w.unwrap().phys_frame),
            }
        })
    by {
        let c = s.partitions[k].core_id as int;
        lemma_entry_area_walk_supervisor_only(
            s.mem, s.map, s.entry_areas[c], s.partitions[k].user_roots[a].root_hpa, idx,
        );
    };
}

/// **Theorem 5 (Hostile / Negative Case Rejections):**
/// Proves that invalid `asid`, Partition 0 caller, `vaddr >= USER_VA_LIMIT` (including
/// `ENTRY_AREA_VA`), unaligned `vaddr`/`gpa`, out-of-slice / kernel-typed / DMA-arena `gpa`,
/// invalid `prot_bits` (`NONE`, `W+X`, unknown bits), `MmuBatch` staging violations, and
/// exhausted `pt_quota` are strictly rejected and leave `s` untouched and well-formed.
pub proof fn theorem_hostile_rejections(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
    batch_dma_off: u32,
    count: u16,
    staged_ops: Seq<MmuOp>,
    alloc: AllocSupply,
)
    requires
        s.wf(),
        alloc.valid_for(s.mem, s.map),
    ensures
        // 1. Partition 0 rejected with Eperm.
        ({
            let (s2, _, p) = step_mmu_map(s, 0, 1, 0x1000, gpa, PROT_READ, alloc);
            s2 == s && p.status == HvStatus::Eperm && p.done == 0
        }),
        // 2. Out-of-range ASID (> 63) rejected with Einval.
        (asid > MAX_USER_ASIDS ==> ({
            let (s2, _, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
            let (su, pu) = step_mmu_unmap(s, caller_idx, asid, vaddr, PAGE_SIZE);
            let (sb, _, pb) = step_mmu_batch(s, caller_idx, asid, batch_dma_off, count, staged_ops, alloc);
            s2 == s && p.status != HvStatus::Ok && p.done == 0
                && su == s && pu.status != HvStatus::Ok
                && sb == s && pb.status != HvStatus::Ok && pb.done == 0
        })),
        // 3. vaddr >= USER_VA_LIMIT (incl. ENTRY_AREA_VA) or unaligned vaddr rejected.
        ((vaddr >= USER_VA_LIMIT || (vaddr & ((PAGE_SIZE - 1) as u64)) != 0) ==> ({
            let (s2, _, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
            s2 == s && p.status != HvStatus::Ok && p.done == 0
        })),
        // 4. Targeting ENTRY_AREA_VA specifically is always rejected.
        ({
            let (s2, _, p) = step_mmu_map(s, caller_idx, asid, ENTRY_AREA_VA, gpa, prot_bits, alloc);
            let (su, pu) = step_mmu_unmap(s, caller_idx, asid, ENTRY_AREA_VA, PAGE_SIZE);
            let (sp, pp) = step_mmu_protect(s, caller_idx, asid, ENTRY_AREA_VA, gpa, prot_bits);
            s2 == s && p.status != HvStatus::Ok && p.done == 0
                && su == s && pu.status != HvStatus::Ok
                && sp == s && pp.status != HvStatus::Ok && pp.done == 0
        }),
        // 5. Unaligned or out-of-slice / kernel-typed / DMA-arena GPA rejected.
        ((1 <= caller_idx < s.partitions.len()
            && s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).is_none())
            ==> ({
                let (s2, _, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
                let (sp, pp) = step_mmu_protect(s, caller_idx, asid, vaddr, gpa, prot_bits);
                s2 == s && p.status != HvStatus::Ok && p.done == 0
                    && sp == s && pp.status != HvStatus::Ok && pp.done == 0
            })),
        // 6. Invalid prot_bits (NONE, W+X, unknown bits) rejected.
        (!is_valid_user_prot(prot_bits) ==> ({
            let (s2, _, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
            let (sp, pp) = step_mmu_protect(s, caller_idx, asid, vaddr, gpa, prot_bits);
            s2 == s && p.status != HvStatus::Ok && p.done == 0
                && sp == s && pp.status != HvStatus::Ok && pp.done == 0
        })),
        // 7. MmuBatch with count > 64 or invalid staging rejected.
        ((count as nat > MMU_WORK_BUDGET as nat || !validate_batch_staging(batch_dma_off, count)) ==> ({
            let (sb, _, pb) = step_mmu_batch(s, caller_idx, asid, batch_dma_off, count, staged_ops, alloc);
            sb == s && pb.status != HvStatus::Ok && pb.done == 0
        })),
        // 8. Exhausted pt_quota when creating a new user ASID rolls back cleanly with Enomem.
        ((1 <= caller_idx < s.partitions.len()
            && s.map.partitions[caller_idx].kind == PartitionKind::Agent
            && 1 <= asid <= MAX_USER_ASIDS
            && !s.partitions[caller_idx].user_roots.contains_key(asid)
            && s.partitions[caller_idx].charged_frames.len() >= s.partitions[caller_idx].quota_limit
            && is_valid_user_va_4k(vaddr)
            && is_valid_user_prot(prot_bits)
            && s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).is_some())
            ==> ({
                let (s2, alloc2, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
                s2 == s && alloc2 == alloc && p.status == HvStatus::Enomem && p.done == 0
            })),
        // 9. Exhausted pt_quota when mapping a new PML4 slot in an existing ASID returns Enomem cleanly.
        ((1 <= caller_idx < s.partitions.len()
            && s.map.partitions[caller_idx].kind == PartitionKind::Agent
            && 1 <= asid <= MAX_USER_ASIDS
            && s.partitions[caller_idx].user_roots.contains_key(asid)
            && s.partitions[caller_idx].charged_frames.len() >= s.partitions[caller_idx].quota_limit
            && is_valid_user_va_4k(vaddr)
            && is_valid_user_prot(prot_bits)
            && s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).is_some()
            && !pte_is_present(s.mem.read_entry(
                s.partitions[caller_idx].user_roots[asid].root_hpa,
                pml4_index(vaddr),
            )))
            ==> ({
                let (s2, alloc2, p) = step_mmu_map(s, caller_idx, asid, vaddr, gpa, prot_bits, alloc);
                s2 == s && alloc2 == alloc && p.status == HvStatus::Enomem && p.done == 0
            })),
        // 10. MmuProtect targeting a leaf mapped to a different GPA than `op.gpa` is rejected.
        ((1 <= caller_idx < s.partitions.len()
            && s.map.partitions[caller_idx].kind == PartitionKind::Agent
            && 1 <= asid <= MAX_USER_ASIDS
            && s.partitions[caller_idx].user_roots.contains_key(asid)
            && is_valid_user_va_4k(vaddr)
            && is_valid_user_prot(prot_bits)
            && s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).is_some()
            && hw_walk_4level(
                s.mem,
                s.partitions[caller_idx].user_roots[asid].root_hpa,
                vaddr,
            ).is_some()
            && hw_walk_4level(
                s.mem,
                s.partitions[caller_idx].user_roots[asid].root_hpa,
                vaddr,
            ).unwrap().phys_frame
                != s.map.partitions[caller_idx].user_untyped_gpa_to_hpa(gpa).unwrap())
            ==> ({
                let (sp, pp) = step_mmu_protect(s, caller_idx, asid, vaddr, gpa, prot_bits);
                sp == s && pp.status == HvStatus::Einval && pp.done == 0
            })),
{
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    assert(ENTRY_AREA_VA >= USER_VA_LIMIT);
}

// ---------------------------------------------------------------------------
// 13. Non-vacuity witness: P0 + 2 agents + hv_cr3[0..2] + entry area + MmuBatch
// ---------------------------------------------------------------------------

spec fn witness_entry_pt() -> PtFrame {
    PtFrame {
        entries: Seq::new(ENTRIES_PER_TABLE as nat, |i: int| {
            let base: u64 = (0x0020_0000u64 + (i as u64) * PAGE_SIZE) as u64;
            match expected_entry_pt_slot(i) {
                EntrySlotExpectation::Unmapped => 0u64,
                EntrySlotExpectation::Mapped { writable, nx } =>
                    encode_supervisor_leaf_4k(base, writable, !nx),
            }
        }),
    }
}

spec fn witness_map() -> StaticPartitionMap {
    let hv_reserved = HpaRange { base: 0x0020_0000, len: 0x0080_0000 }; // [2 MiB, 10 MiB)
    let swiotlb = HpaRange { base: 0x00A0_0000, len: 0x0400_0000 };     // [10 MiB, 74 MiB)
    let pt_pool = PtFramePool {
        hpa: HpaRange { base: 0x04A0_0000, len: 0x0060_0000 },          // [74 MiB, 80 MiB), 1536 frames
    };
    let p0 = PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange { base: 0x0500_0000, len: 0x0100_0000 },
        dma_offset: 0,
        kernel_typed_len: 0,
        core_id: 0,
        p0_worker_id: 0,
        pt_quota_frames: 512,
    };
    let a1 = PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x0600_0000, len: 0x0400_0000 },          // 16M kt + 16M dma + 32M untyped
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 1,
        p0_worker_id: 0,
        pt_quota_frames: 512,
    };
    let a2 = PartitionSlice {
        partition_id: 2,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x0A00_0000, len: 0x0400_0000 },
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 1,
        p0_worker_id: 0,
        pt_quota_frames: 512,
    };
    StaticPartitionMap { hv_reserved, swiotlb, pt_pool, partitions: seq![p0, a1, a2] }
}

proof fn lemma_witness_ea_wf(map: StaticPartitionMap, mem: PtMem, ea: EntryAreaSubtree)
    requires
        map == witness_map(),
        ea.pdpt_hpa != ea.pd_hpa && ea.pdpt_hpa != ea.pt_hpa && ea.pd_hpa != ea.pt_hpa,
        map.pt_pool.hpa.contains_frame(ea.pdpt_hpa),
        map.pt_pool.hpa.contains_frame(ea.pd_hpa),
        map.pt_pool.hpa.contains_frame(ea.pt_hpa),
        mem.has_frame(ea.pdpt_hpa),
        mem.has_frame(ea.pd_hpa),
        mem.has_frame(ea.pt_hpa),
        mem.frames[ea.pdpt_hpa] == PtFrame::zeroed().write(ENTRY_AREA_PDPT_INDEX, encode_intermediate(ea.pd_hpa, false)),
        mem.frames[ea.pd_hpa] == PtFrame::zeroed().write(ENTRY_AREA_PD_INDEX, encode_intermediate(ea.pt_hpa, false)),
        mem.frames[ea.pt_hpa] == witness_entry_pt(),
    ensures
        ea.wf(mem, map),
{
    assert((1u64 << 52u64) == 0x0010_0000_0000_0000u64) by (bit_vector);
    lemma_addr_in_52bit_is_valid_phys_4k(ea.pd_hpa);
    lemma_addr_in_52bit_is_valid_phys_4k(ea.pt_hpa);
    lemma_pte_zero_not_present();
    lemma_encode_intermediate_props(ea.pd_hpa, false);
    lemma_encode_intermediate_props(ea.pt_hpa, false);
    assert forall|i: usize| i < ENTRIES_PER_TABLE implies ({
        let e = #[trigger] mem.read_entry(ea.pt_hpa, i);
        match expected_entry_pt_slot(i as int) {
            EntrySlotExpectation::Unmapped => !pte_is_present(e),
            EntrySlotExpectation::Mapped { writable, nx } =>
                pte_is_present(e)
                    && !pte_is_user(e)
                    && !pte_is_huge(e)
                    && pte_wx_safe(e)
                    && (pte_is_writable(e) == writable)
                    && (pte_is_nx(e) == nx)
                    && map.hv_reserved.contains_frame(pte_addr(e)),
        }
    }) by {
        let base: u64 = (0x0020_0000u64 + (i as u64) * PAGE_SIZE) as u64;
        match expected_entry_pt_slot(i as int) {
            EntrySlotExpectation::Unmapped => {},
            EntrySlotExpectation::Mapped { writable, nx } => {
                assert(base % PAGE_SIZE == 0) by (nonlinear_arith)
                    requires
                        base == 0x0020_0000u64 + (i as u64) * 4096u64,
                        i < 512usize;
                assert((base as nat) + (PAGE_SIZE as nat) <= MAX_HPA_END as nat);
                lemma_addr_in_52bit_is_valid_phys_4k(base);
                lemma_encode_supervisor_leaf_4k_props(base, writable, !nx);
                assert(map.hv_reserved.contains_frame(base));
            }
        }
    };
}

/// Concrete end-to-end witness proving `HvSystemState::wf()` is satisfiable and exercising
/// `MmuMap` + `MmuBatch([Map, Protect, Unmap])` on Agent 1 while verifying leaf confinement,
/// kernel-ASID immutability, and supervisor-only entry areas.
proof fn lemma_batch_3_step(
    s: HvSystemState,
    caller_idx: int,
    asid: u16,
    op0: MmuOp,
    op1: MmuOp,
    op2: MmuOp,
    alloc: AllocSupply,
)
    requires
        step_mmu_batch_op(s, caller_idx, asid, op0, alloc).2 == HvStatus::Ok,
        ({
            let (s1, a1, _) = step_mmu_batch_op(s, caller_idx, asid, op0, alloc);
            step_mmu_batch_op(s1, caller_idx, asid, op1, a1).2 == HvStatus::Ok
        }),
        ({
            let (s1, a1, _) = step_mmu_batch_op(s, caller_idx, asid, op0, alloc);
            let (s2, a2, _) = step_mmu_batch_op(s1, caller_idx, asid, op1, a1);
            step_mmu_batch_op(s2, caller_idx, asid, op2, a2).2 == HvStatus::Ok
        }),
        caller_idx > 0 && caller_idx < s.partitions.len(),
        s.map.partitions[caller_idx].kind == PartitionKind::Agent,
        1 <= asid <= MAX_USER_ASIDS,
        validate_batch_staging(0, 3),
    ensures
        ({
            let (s_out, _, prog) = step_mmu_batch(s, caller_idx, asid, 0, 3, seq![op0, op1, op2], alloc);
            let (s1, a1, _) = step_mmu_batch_op(s, caller_idx, asid, op0, alloc);
            let (s2, a2, _) = step_mmu_batch_op(s1, caller_idx, asid, op1, a1);
            let (s3, _, _) = step_mmu_batch_op(s2, caller_idx, asid, op2, a2);
            s_out == s3 && prog.status == HvStatus::Ok && prog.done == 3
        }),
{
    let ops = seq![op0, op1, op2];
    let (s1, a1, _) = step_mmu_batch_op(s, caller_idx, asid, op0, alloc);
    let (s2, a2, _) = step_mmu_batch_op(s1, caller_idx, asid, op1, a1);
    let (s3, a3, _) = step_mmu_batch_op(s2, caller_idx, asid, op2, a2);
    assert(ops.len() == 3);
    assert(ops[0] == op0 && ops[1] == op1 && ops[2] == op2);
    assert(exec_mmu_batch_from(s3, caller_idx, asid, ops, 3, 3, a3)
        == (s3, a3, MmuProgress { done: 3, status: HvStatus::Ok, resume_vaddr: 0 }));
    assert(exec_mmu_batch_from(s2, caller_idx, asid, ops, 2, 2, a2)
        == exec_mmu_batch_from(s3, caller_idx, asid, ops, 3, 3, a3));
    assert(exec_mmu_batch_from(s1, caller_idx, asid, ops, 1, 1, a1)
        == exec_mmu_batch_from(s2, caller_idx, asid, ops, 2, 2, a2));
    assert(exec_mmu_batch_from(s, caller_idx, asid, ops, 0, 0, alloc)
        == exec_mmu_batch_from(s1, caller_idx, asid, ops, 1, 1, a1));
}

#[verifier::rlimit(40)]
pub proof fn lemma_non_vacuity_witness()
    ensures
        exists|s: HvSystemState, ops: Seq<MmuOp>, alloc: AllocSupply| ({
            let (s2, _alloc2, prog) = #[trigger] step_mmu_batch(s, 1, 1, 0, 3, ops, alloc);
            s.wf()
                && alloc.valid_for(s.mem, s.map)
                && ops.len() == 3
                && s2.wf()
                && prog.status == HvStatus::Ok
                && prog.done == 3
                && kernel_and_isolation_preserved(s, s2, 1, 1)
                && all_roots_have_supervisor_entry_area(s2)
        }),
{
    let map = witness_map();
    assert((1u64 << 52u64) == 0x0010_0000_0000_0000u64) by (bit_vector);
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    assert(sum_quotas_prefix(map.partitions, 0) == 0);
    assert(sum_quotas_prefix(map.partitions, 1) == 512);
    assert(sum_quotas_prefix(map.partitions, 2) == 1024);
    assert(sum_quotas_prefix(map.partitions, 3) == 1536);
    assert(map.pt_pool.total_frames() == 1536);
    assert(LARGE_PAGE_SIZE == 0x0020_0000u64);
    assert(map.hv_reserved.base == 0x0020_0000u64 && map.hv_reserved.len == 0x0080_0000u64);
    assert(map.swiotlb.base == 0x00A0_0000u64 && map.swiotlb.len == 0x0400_0000u64);
    assert(map.pt_pool.hpa.base == 0x04A0_0000u64 && map.pt_pool.hpa.len == 0x0060_0000u64);
    assert(map.hv_reserved.wf());
    assert(map.swiotlb.wf());
    assert(map.pt_pool.wf());
    assert(map.partitions[0].wf());
    assert(map.partitions[1].wf());
    assert(map.partitions[2].wf());
    assert(map.wf()) by {
        assert forall|i: int, j: int|
            0 <= i < map.region_count() && 0 <= j < map.region_count() && i != j
            implies HpaRange::disjoint(map.region_at(i), map.region_at(j))
        by {
            assert(map.region_count() == 6);
        };
    };

    // Frame layout inside pt_pool [0x04A0_0000, 0x0500_0000):
    //   0x04A0_0000..0x04A0_3000: EA 0 (pdpt, pd, pt)
    //   0x04A0_3000..0x04A0_6000: EA 1 (pdpt, pd, pt)
    //   0x04A0_6000: hv_cr3[0]
    //   0x04A0_7000: hv_cr3[1]
    //   0x04A0_8000: P0 kernel root
    //   0x04A0_9000: Agent 1 kernel root
    //   0x04A0_A000: Agent 2 kernel root
    //   0x04A1_0000..0x04A1_4000: fresh AllocSupply frames (4 frames for lazy PML4 + PDPT + PD + PT)
    let ea0 = EntryAreaSubtree { pdpt_hpa: 0x04A0_0000, pd_hpa: 0x04A0_1000, pt_hpa: 0x04A0_2000 };
    let ea1 = EntryAreaSubtree { pdpt_hpa: 0x04A0_3000, pd_hpa: 0x04A0_4000, pt_hpa: 0x04A0_5000 };

    lemma_addr_in_52bit_is_valid_phys_4k(ea0.pdpt_hpa);
    lemma_addr_in_52bit_is_valid_phys_4k(ea1.pdpt_hpa);
    lemma_encode_intermediate_props(ea0.pdpt_hpa, false);
    lemma_encode_intermediate_props(ea1.pdpt_hpa, false);

    let root_ea0 = PtFrame::zeroed().write(ENTRY_AREA_PML4_INDEX, encode_intermediate(ea0.pdpt_hpa, false));
    let root_ea1 = PtFrame::zeroed().write(ENTRY_AREA_PML4_INDEX, encode_intermediate(ea1.pdpt_hpa, false));

    let mem = PtMem {
        frames: Map::empty()
            .insert(ea0.pdpt_hpa, PtFrame::zeroed().write(ENTRY_AREA_PDPT_INDEX, encode_intermediate(ea0.pd_hpa, false)))
            .insert(ea0.pd_hpa, PtFrame::zeroed().write(ENTRY_AREA_PD_INDEX, encode_intermediate(ea0.pt_hpa, false)))
            .insert(ea0.pt_hpa, witness_entry_pt())
            .insert(ea1.pdpt_hpa, PtFrame::zeroed().write(ENTRY_AREA_PDPT_INDEX, encode_intermediate(ea1.pd_hpa, false)))
            .insert(ea1.pd_hpa, PtFrame::zeroed().write(ENTRY_AREA_PD_INDEX, encode_intermediate(ea1.pt_hpa, false)))
            .insert(ea1.pt_hpa, witness_entry_pt())
            .insert(0x04A0_6000u64, root_ea0)
            .insert(0x04A0_7000u64, root_ea1)
            .insert(0x04A0_8000u64, root_ea0)
            .insert(0x04A0_9000u64, root_ea1)
            .insert(0x04A0_A000u64, root_ea1),
    };

    lemma_witness_ea_wf(map, mem, ea0);
    lemma_witness_ea_wf(map, mem, ea1);

    let hv0 = HvCoreRootState { root_hpa: 0x04A0_6000, private_tables: Set::empty() };
    let hv1 = HvCoreRootState { root_hpa: 0x04A0_7000, private_tables: Set::empty() };

    let p0_kr = StaticKernelRootState {
        root_hpa: 0x04A0_8000,
        pdpts: Set::empty(),
        pds: Set::empty(),
        pts: Set::empty(),
    };
    let a1_kr = StaticKernelRootState {
        root_hpa: 0x04A0_9000,
        pdpts: Set::empty(),
        pds: Set::empty(),
        pts: Set::empty(),
    };
    let a2_kr = StaticKernelRootState {
        root_hpa: 0x04A0_A000,
        pdpts: Set::empty(),
        pds: Set::empty(),
        pts: Set::empty(),
    };

    let p0 = PartitionState {
        kind: PartitionKind::Partition0,
        core_id: 0,
        kernel_roots: seq![p0_kr],
        worker_core_ids: seq![0usize],
        user_roots: Map::empty(),
        charged_frames: Set::empty().insert(0x04A0_8000u64),
        quota_limit: 512,
    };
    let p1 = PartitionState {
        kind: PartitionKind::Agent,
        core_id: 1,
        kernel_roots: seq![a1_kr],
        worker_core_ids: seq![1usize],
        user_roots: Map::empty(),
        charged_frames: Set::empty().insert(0x04A0_9000u64),
        quota_limit: 512,
    };
    let p2 = PartitionState {
        kind: PartitionKind::Agent,
        core_id: 1,
        kernel_roots: seq![a2_kr],
        worker_core_ids: seq![1usize],
        user_roots: Map::empty(),
        charged_frames: Set::empty().insert(0x04A0_A000u64),
        quota_limit: 512,
    };

    let s = HvSystemState {
        map,
        mem,
        entry_areas: seq![ea0, ea1],
        hv_roots: seq![hv0, hv1],
        partitions: seq![p0, p1, p2],
    };

    assert(s.wf()) by {
        assert(hv0.owned_frames() =~= Set::empty().insert(0x04A0_6000u64));
        assert(hv1.owned_frames() =~= Set::empty().insert(0x04A0_7000u64));
        assert(p0_kr.owned_frames() =~= Set::empty().insert(0x04A0_8000u64));
        assert(a1_kr.owned_frames() =~= Set::empty().insert(0x04A0_9000u64));
        assert(a2_kr.owned_frames() =~= Set::empty().insert(0x04A0_A000u64));
        lemma_pte_zero_not_present();
        assert(p0_kr.wf(mem, map, 0, ea0));
        assert(a1_kr.wf(mem, map, 1, ea1));
        assert(a2_kr.wf(mem, map, 2, ea1));
        assert(p0.charged_frames.len() == 1);
        assert(p1.charged_frames.len() == 1);
        assert(p2.charged_frames.len() == 1);
        assert(p0.kernel_roots[0].owned_frames().subset_of(p0.charged_frames));
        assert(p1.kernel_roots[0].owned_frames().subset_of(p1.charged_frames));
        assert(p2.kernel_roots[0].owned_frames().subset_of(p2.charged_frames));
        assert(p0.wf(mem, map, 0, s.entry_areas));
        assert(p1.wf(mem, map, 1, s.entry_areas));
        assert(p2.wf(mem, map, 2, s.entry_areas));
    };

    let alloc = AllocSupply {
        frames: seq![0x04A1_0000u64, 0x04A1_1000u64, 0x04A1_2000u64, 0x04A1_3000u64],
        cursor: 0,
    };
    assert(alloc.valid_for(s.mem, s.map)) by {
        assert forall|i: int| 0 <= i < 4 implies (
            map.pt_pool.hpa.contains_frame(#[trigger] alloc.frames[i])
                && is_valid_phys_4k(alloc.frames[i])
                && !s.mem.frames.contains_key(alloc.frames[i])
        ) by {
            lemma_addr_in_52bit_is_valid_phys_4k(alloc.frames[i]);
        };
    };

    // Execute mixed MmuBatch: [Map(0x1000, untyped_gpa, RW), Protect(0x1000, untyped_gpa, RX), Unmap(0x1000)].
    let untyped_gpa: u64 = 0x0200_0000u64; // 32 MiB offset, inside Agent 1's [USER_AND_CACHE_UNTYPED]
    let op_map = MmuOp {
        vaddr: 0x1000u64,
        gpa: untyped_gpa,
        flags: encode_mmu_op_flags(MmuOpKind::Map, PROT_READ | PROT_WRITE),
        pad: 0,
    };
    let op_prot = MmuOp {
        vaddr: 0x1000u64,
        gpa: untyped_gpa,
        flags: encode_mmu_op_flags(MmuOpKind::Protect, PROT_READ | PROT_EXEC),
        pad: 0,
    };
    let op_unmap = MmuOp {
        vaddr: 0x1000u64,
        gpa: 0u64,
        flags: encode_mmu_op_flags(MmuOpKind::Unmap, PROT_NONE),
        pad: 0,
    };
    let ops = seq![op_map, op_prot, op_unmap];

    assert(validate_batch_staging(0, 3));
    assert(decode_mmu_op_flags(encode_mmu_op_flags(MmuOpKind::Map, PROT_READ | PROT_WRITE))
        == Some((MmuOpKind::Map, PROT_READ | PROT_WRITE))) by (bit_vector);
    assert(decode_mmu_op_flags(encode_mmu_op_flags(MmuOpKind::Protect, PROT_READ | PROT_EXEC))
        == Some((MmuOpKind::Protect, PROT_READ | PROT_EXEC))) by (bit_vector);
    assert(decode_mmu_op_flags(encode_mmu_op_flags(MmuOpKind::Unmap, PROT_NONE))
        == Some((MmuOpKind::Unmap, PROT_NONE))) by (bit_vector);
    assert(PROT_READ == 1u32 && PROT_WRITE == 2u32 && PROT_EXEC == 4u32 && PROT_ALL_BITS == 7u32) by (bit_vector);
    assert((PROT_READ | PROT_WRITE) == 3u32 && (PROT_READ | PROT_EXEC) == 5u32) by (bit_vector);
    assert(is_valid_user_prot(3u32)) by (bit_vector);
    assert(is_valid_user_prot(5u32)) by (bit_vector);
    assert(is_valid_user_prot(PROT_READ | PROT_WRITE));
    assert(is_valid_user_prot(PROT_READ | PROT_EXEC));
    assert((0x1000u64 & 0xFFFu64) == 0u64 && (0x0200_0000u64 & 0xFFFu64) == 0u64) by (bit_vector);
    assert(is_valid_user_va_4k(0x1000u64));
    assert(mmu_op_validate(op_map) == Some((MmuOpKind::Map, PROT_READ | PROT_WRITE)));
    assert(mmu_op_validate(op_prot) == Some((MmuOpKind::Protect, PROT_READ | PROT_EXEC)));
    assert(mmu_op_validate(op_unmap) == Some((MmuOpKind::Unmap, PROT_NONE)));
    assert(is_valid_user_va_4k(0x1000u64));
    assert(s.map.partitions[1].user_untyped_gpa_to_hpa(untyped_gpa) == Some(0x0800_0000u64));

    let (s_after_map, alloc_after_map, st_map) = step_mmu_batch_op(s, 1, 1, op_map, alloc);
    theorem_mmu_map_confinement(s, 1, 1, 0x1000u64, untyped_gpa, PROT_READ | PROT_WRITE, alloc);
    assert(st_map == HvStatus::Ok);

    let (s_after_prot, alloc_after_prot, st_prot) =
        step_mmu_batch_op(s_after_map, 1, 1, op_prot, alloc_after_map);
    theorem_mmu_protect_confinement(s_after_map, 1, 1, 0x1000u64, untyped_gpa, PROT_READ | PROT_EXEC);
    assert(st_prot == HvStatus::Ok);

    let (s_after_unmap, _, st_unmap) =
        step_mmu_batch_op(s_after_prot, 1, 1, op_unmap, alloc_after_prot);
    lemma_unmap_4k_on_root_preserves_wf(s_after_prot, 1, 1, 0x1000u64);
    assert(st_unmap == HvStatus::Ok);

    lemma_batch_3_step(s, 1, 1, op_map, op_prot, op_unmap, alloc);
    let (s2, _, prog) = step_mmu_batch(s, 1, 1, 0, 3, ops, alloc);
    theorem_mmu_batch_inductive_confinement(s, 1, 1, 0, 3, ops, alloc);
    assert(s2 == s_after_unmap);
    assert(prog.status == HvStatus::Ok && prog.done == 3);
}

} // verus!

fn main() {}
