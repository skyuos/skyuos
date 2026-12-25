//! Verus proof of MMU work bounds (including holes), partial-progress and
//! resumption contracts, single-ASID `INVPCID` invalidation, and
//! copy-before-validate TOCTOU immunity (`HV42-proof-mmu-bounds`, design §3.2).
//!
//! Standalone Verus model mirroring `main` commit `68c9f8d`:
//! - `crates/hv-abi/src/hypercall.rs` (`PAGE_SIZE`, `LARGE_PAGE_SIZE`,
//!   `MMU_WORK_BUDGET`, `USER_VA_LIMIT`, `KERNEL_ASID`, `MAX_USER_ASIDS`,
//!   `MMU_OP_PROT_MASK`, `MMU_OP_KIND_SHIFT`, `MMU_OP_KIND_MASK`, `HvStatus`,
//!   `MmuOpKind`, `MmuOp`, `MmuProgress`, `MmuOp::validate`)
//! - `crates/cvm-hv/src/page_table.rs` (`PML4_SPAN`, `PDPT_SPAN`, `PD_SPAN`,
//!   `PT_SPAN`, `ENTRIES_PER_TABLE`, `next_boundary`, `map_4k`, `protect_4k`,
//!   `unmap_4k`, `unmap_range_bounded`)
//! - `crates/cvm-hv/src/address_space.rs` (`user_untyped_gpa_to_hpa`)
//! - `crates/cvm-hv/src/mmu_map.rs` (`PCID_MASK`, `InvpcidKind`,
//!   `InvpcidDescriptor`, `validate_user_prot_bits`, `mmu_map`)
//! - `crates/cvm-hv/src/mmu_batch.rs` (`decode_mmu_op_words`, `DmaOpReader`,
//!   `ClearTrackingMem`, `validate_batch_staging`, `validate_agent_and_asid`,
//!   `mmu_unmap`, `mmu_batch`)
//!
//! Note on mirrored constants:
//! - There is **no** separate `MAX_MMU_BATCH_LEN` constant in `hv-abi` or
//!   `cvm-hv`; `mmu_batch.rs:134` caps `count` directly against
//!   `MMU_WORK_BUDGET` (`64`).
//! - Because Verus verifies standalone files outside the workspace `Cargo.toml`,
//!   the following constants and small pure helpers are duplicated from
//!   `verify/verus/hv_pte_confinement.rs`: `PAGE_SIZE`, `LARGE_PAGE_SIZE`,
//!   `USER_VA_LIMIT`, `ENTRIES_PER_TABLE`, `KERNEL_ASID`, `MAX_USER_ASIDS`,
//!   `MMU_WORK_BUDGET`, `MMU_OP_SIZE`, `MMU_OP_ALIGN`, `STATIC_DMA_ARENA_SIZE`,
//!   `AGENT_DMA_ARENA_SIZE`, `PROT_*`, `MMU_OP_*`, `HvStatus`, `MmuOpKind`,
//!   `MmuOp`, `MmuProgress`, `decode_mmu_op_flags`, `is_valid_user_prot`,
//!   `mmu_op_validate`, `validate_batch_staging`, `is_valid_user_va_4k`,
//!   `is_canonical_va`, `pml4_index`, `pdpt_index`, `pd_index`, `pt_index`,
//!   `lemma_page_align_mask_iff_mod`, `lemma_user_va_indices_bounded`.
//! - `hv_abi::MmuProgress` on the wire is `{ done: u32, status: u32,
//!   resume_vaddr: u64 }` (not `{ completed, complete }`). For `MmuUnmap`,
//!   completion is `status == Ok && resume_vaddr == end_vaddr`, and partial
//!   progress is `status == Ok && start_vaddr < resume_vaddr < end_vaddr`. For
//!   `MmuBatch`, completion is `status == Ok && done == count`.
//!
//! Explicit scope limits:
//! - **Model-level correspondence by inspection:** Verus runs standalone outside
//!   `Cargo.toml`, with no edits to `crates/cvm-hv` and no compile-time drift
//!   guards in `crates/cvm-hv` (deferred to a follow-up PR).
//! - **Sparse 4-level radix tree vs. raw physical frames:** Spatial HPA
//!   disjointness, raw PTE bit encodings, W^X, `hv_cr3[c]`, and supervisor-only
//!   `PML4[511]` entry-area protection are already proved in
//!   `verify/verus/hv_pte_confinement.rs` (`HV41`). This file abstracts each
//!   user ASID's 4-level table as a sparse structural radix tree
//!   (`UserAsidTable` -> `PdptTable` -> `PdTable` -> `PtTable`) keyed by
//!   `(i4, i3, i2, i1)` so it can faithfully model `unmap_range_bounded`'s exact
//!   4-level hole skipping, `spent` accounting, deferred empty-table reclamation
//!   at loop exit, and `mid_error` stops without duplicating `HV41`'s 5,300-line
//!   frame-allocator proof.
//! - **`live_count` exactness assumption:** Empty-table reclamation checks
//!   `is_empty()` directly on each table map, assuming `cvm-hv`'s out-of-band
//!   `inc_live`/`dec_live` counters match actual present PTE counts.
//! - **`ClearTrackingMem` abstraction:** `cleared_any` tracks directly whether
//!   any present leaf PTE was cleared (or modified for `MmuBatch`). In
//!   `mmu_batch.rs`, `ClearTrackingMem` sets `cleared_any` on `write_entry(_, _, 0)`,
//!   which inside `unmap_range_bounded` executes exclusively when clearing a
//!   present user leaf and unlinking tables emptied as a result.
//! - **Single-pass DMA reader model:** `Step::BatchBeginCopy` models
//!   `DmaOpReader::copy_mmu_ops` as an atomic single-pass snapshot from
//!   `shared_dma` into Ring-0 `priv_buf`. It does not model word-by-word torn
//!   reads from a concurrent writer *during* the copy loop itself (only that
//!   `copy_mmu_ops` runs once and any `Step::HostileDmaMutate` *after* the copy
//!   has zero effect). It also does not model `MmuMap`/`MmuUnmap` argument
//!   registers (passed by CPU register, not DMA) or `RunUserAsid` register-frame
//!   copying.
//! - **Non-user / huge entries in `MmuUnmap`:** No guest hypercall in `Step`
//!   can create `bad` (`!U/S || PS`) entries in a user ASID, so reachable states
//!   keep `bad` sets empty. Mid-scan `Einval` behavior against planted `bad`
//!   entries is proved separately in `theorem_unmap_mid_error_contract` and
//!   witnessed in `witness_unmap_mid_error_after_clear`.
//! - **Proof scope:** Safety and bounded termination of `MmuUnmap` and caller
//!   chunked `MmuBatch` loops; does not model hardware TLB shootdowns across
//!   physical cores, `CR3` switching, `destroy_user_asid` teardown, `ostd-hv`,
//!   or `virtio-guest`.
//! - **Proof hygiene:** Zero `assume`, `admit`, `external_body`, `external_fn`,
//!   `external_type`, `external_code`, `axiom`, or `unsafe`. Zero Verus trigger
//!   notes. `lemma_unmap_loop_lookup` uses `#[verifier::rlimit(25)]` and
//!   `witness_batch_toctou_immune_reachable` uses `#[verifier::rlimit(30)]`; all
//!   other proofs verify at Verus default rlimit. Z3 prints 5
//!   `WARNING: 'if' cannot be used in patterns.` lines from Verus-generated
//!   SMT2 (similar to `snapfs_block_conservation.rs`).
//!
//! What is proved:
//! 1. **Work bound including holes (`theorem_unmap_work_bound`,
//!    `theorem_reachable_invpcid_and_work_bounds`,
//!    `lemma_unmap_hole_skips_charge_one_unit`,
//!    `theorem_unmap_hole_budget_one_charges_one_unit`):**
//!    Both mapped leaves and unmapped holes/absent upper-level subtrees
//!    (`PML4E`, `PDPTE`, `PDE`, `PTE`) charge exactly 1 work unit, and every
//!    `MmuUnmap` (even with `budget > 64`) and `MmuBatch` spends strictly
//!    `<= MMU_WORK_BUDGET` (64) work units.
//! 2. **Partial-progress & resumption contract (`theorem_unmap_partial_progress`,
//!    `theorem_unmap_completes_in_bounded_steps`,
//!    `theorem_unmap_mid_error_contract`, `theorem_batch_partial_error_rollback`,
//!    `theorem_multi_batch_completes_in_bounded_calls`):**
//!    For any valid non-empty range, `MmuUnmap` returns `Ok` with strictly
//!    advancing `resume_vaddr`, unmaps the exact prefix `[start_vaddr, resume_vaddr)`,
//!    leaves `[resume_vaddr, end_vaddr)` and `< start_vaddr` intact (within
//!    `< USER_VA_LIMIT`), and when incomplete (`resume_vaddr < end_vaddr`) spends
//!    the full `MMU_WORK_BUDGET` and strictly reduces both remaining bytes and
//!    `remaining_unmap_work`, completing in at most
//!    `ceil(remaining_unmap_work / 64)` rounds. `MmuBatch` commits exact prefix
//!    `[0, done)`, leaves `[done, count)` untouched, and rolls back failing
//!    allocations cleanly.
//! 3. **One-ASID invalidation (`theorem_reachable_invpcid_and_work_bounds`,
//!    `theorem_unmap_invpcid_contract`, `theorem_batch_invpcid_contract`,
//!    `theorem_mmu_map_invpcid_contract`):**
//!    Every `MmuMap`, `MmuUnmap`, and `MmuBatch` issues at most one `INVPCID`,
//!    strictly targeting the caller's own valid user PCID (`1 <= pcid <= 63`,
//!    never `KERNEL_ASID = 0`, never another ASID, never `AllContexts` or
//!    `AllContextsRetainGlobal`), with `MmuUnmap`/`MmuBatch` skipping `INVPCID`
//!    if and only if no present leaf was cleared/modified.
//! 4. **Copy-before-validate / TOCTOU immunity (`lemma_hostile_dma_mutate_preserves_batch_and_tables`,
//!    `lemma_batch_exec_independent_of_shared_dma`,
//!    `lemma_batch_finish_independent_of_shared_dma`,
//!    `lemma_batch_single_pass_dma_reads`,
//!    `theorem_reachable_batch_dma_isolation`):**
//!    `Step::HostileDmaMutate` overwriting `shared_dma` after `BatchBeginCopy`
//!    has zero effect on validation, PTE updates, work counts, `MmuProgress`,
//!    or `INVPCID` — every executed op matches the single-pass copied snapshot
//!    and satisfies validation and untyped-GPA confinement.
//! 5. **Concrete `reachable` non-vacuity witnesses** covering sparse/dense
//!    `MmuUnmap` with partial resume, hole-only `MmuUnmap` with zero `INVPCID`,
//!    mid-batch `HostileDmaMutate` TOCTOU attack, pre-call rejections & `Enomem`
//!    rollback, and `mid_error` stop after clearing an earlier leaf.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// 1. Constants (mirrored from `hv-abi` & `cvm-hv` at commit `68c9f8d`)
// ---------------------------------------------------------------------------

// Duplicated from `hv_pte_confinement.rs` (standalone Verus file):
pub const PAGE_SIZE: u64 = 4096;
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const USER_VA_LIMIT: u64 = 1u64 << 47;
pub const ENTRIES_PER_TABLE: usize = 512;
pub const KERNEL_ASID: u16 = 0;
pub const MAX_USER_ASIDS: u16 = 63;
pub const MMU_WORK_BUDGET: u32 = 64;
pub const MMU_OP_SIZE: usize = 24;
pub const MMU_OP_ALIGN: usize = 8;
pub const STATIC_DMA_ARENA_SIZE: usize = 16 * 1024 * 1024;
pub const AGENT_DMA_ARENA_SIZE: u64 = 16 * 1024 * 1024;

pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1u32 << 0;
pub const PROT_WRITE: u32 = 1u32 << 1;
pub const PROT_EXEC: u32 = 1u32 << 2;
pub const PROT_ALL_BITS: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

pub const MMU_OP_MAP: u32 = 1;
pub const MMU_OP_UNMAP: u32 = 2;
pub const MMU_OP_PROTECT: u32 = 3;

// Added in `HV42` (from `cvm-hv/src/page_table.rs` & `mmu_map.rs`):
pub const PML4_SPAN: u64 = 1u64 << 39;
pub const PDPT_SPAN: u64 = 1u64 << 30;
pub const PD_SPAN: u64 = LARGE_PAGE_SIZE;
pub const PT_SPAN: u64 = PAGE_SIZE;
pub const PCID_MASK: u64 = 0x0FFF;

// ---------------------------------------------------------------------------
// 2. ABI, TLB invalidation, and partition configuration types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HvStatus {
    Ok,
    Eperm,
    Enomem,
    Efault,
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

/// Architectural `INVPCID` types (`cvm-hv/src/mmu_map.rs:23`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InvpcidKind {
    IndividualAddress,
    SingleContext,
    AllContexts,
    AllContextsRetainGlobal,
}

/// 16-byte architectural `INVPCID` descriptor (`cvm-hv/src/mmu_map.rs:37`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvpcidDescriptor {
    pub pcid: u64,
    pub vaddr: u64,
}

/// Recorded TLB invalidation event emitted by an MMU hypercall.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvpcidEvent {
    pub caller_pid: u16,
    pub expected_asid: u16,
    pub kind: InvpcidKind,
    pub desc: InvpcidDescriptor,
}

/// Single-agent configuration parameters for the state machine.
pub struct AgentConfig {
    pub partition_id: u16,
    pub ram_len: u64,
    pub kernel_typed_len: u64,
    pub dma_offset: u64,
    pub pt_quota_limit: nat,
}

impl AgentConfig {
    pub open spec fn wf(self) -> bool {
        self.partition_id >= 1
            && self.ram_len > 0
            && self.ram_len <= USER_VA_LIMIT
            && self.ram_len % LARGE_PAGE_SIZE == 0
            && self.kernel_typed_len > 0
            && self.kernel_typed_len % LARGE_PAGE_SIZE == 0
            && self.dma_offset % LARGE_PAGE_SIZE == 0
            && (self.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat) <= self.ram_len as nat
            && (self.kernel_typed_len as nat) + (AGENT_DMA_ARENA_SIZE as nat)
                + (LARGE_PAGE_SIZE as nat) <= self.ram_len as nat
            && ((self.dma_offset as nat) >= self.kernel_typed_len as nat
                || (self.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat) == 0)
            && self.pt_quota_limit > 0
    }

    /// Mirrors `PartitionAddressSpace::user_untyped_gpa_to_hpa` validity check
    /// (`cvm-hv/src/address_space.rs:701`).
    pub open spec fn is_valid_user_untyped_gpa(self, gpa: u64) -> bool {
        (gpa & ((PAGE_SIZE - 1) as u64)) == 0
            && (gpa as nat) + (PAGE_SIZE as nat) <= self.ram_len as nat
            && gpa >= self.kernel_typed_len
            && !((gpa as nat) < (self.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat)
                && (gpa as nat) + (PAGE_SIZE as nat) > self.dma_offset as nat)
    }
}

// ---------------------------------------------------------------------------
// 3. Bit-level specs, validation helpers, and bit-vector lemmas
// ---------------------------------------------------------------------------

pub open spec fn is_canonical_va(vaddr: u64) -> bool {
    ((((vaddr as i64) << 16) >> 16) as u64) == vaddr
}

pub open spec fn is_valid_user_va_4k(vaddr: u64) -> bool {
    (vaddr & ((PAGE_SIZE - 1) as u64)) == 0 && vaddr < USER_VA_LIMIT
}

pub open spec fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39u64) & 0x1FFu64) as usize
}

pub open spec fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30u64) & 0x1FFu64) as usize
}

pub open spec fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21u64) & 0x1FFu64) as usize
}

pub open spec fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12u64) & 0x1FFu64) as usize
}

/// Mirrors `cvm_hv::page_table::next_boundary` (`page_table.rs:411`).
pub open spec fn next_boundary(vaddr: u64, span: u64) -> u64 {
    let aligned = vaddr & !((span - 1) as u64);
    if (aligned as nat) + (span as nat) > u64::MAX as nat {
        u64::MAX
    } else {
        (aligned + span) as u64
    }
}

pub open spec fn min_u64(a: u64, b: u64) -> u64 {
    if a <= b { a } else { b }
}

pub open spec fn min_u32(a: u32, b: u32) -> u32 {
    if a <= b { a } else { b }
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

/// Mirrors `InvpcidDescriptor::validate` (`cvm-hv/src/mmu_map.rs:65`).
pub open spec fn invpcid_desc_validate(kind: InvpcidKind, desc: InvpcidDescriptor) -> bool {
    if (desc.pcid & !PCID_MASK) != 0 {
        false
    } else {
        match kind {
            InvpcidKind::IndividualAddress => is_canonical_va(desc.vaddr),
            InvpcidKind::SingleContext
            | InvpcidKind::AllContexts
            | InvpcidKind::AllContextsRetainGlobal => desc.vaddr == 0,
        }
    }
}

/// Single-ASID confinement predicate for an emitted `INVPCID` event.
pub open spec fn invpcid_event_confined(ev: InvpcidEvent) -> bool {
    invpcid_desc_validate(ev.kind, ev.desc)
        && (ev.kind == InvpcidKind::IndividualAddress || ev.kind == InvpcidKind::SingleContext)
        && ev.kind != InvpcidKind::AllContexts
        && ev.kind != InvpcidKind::AllContextsRetainGlobal
        && ev.desc.pcid >= 1
        && ev.desc.pcid <= MAX_USER_ASIDS as u64
        && ev.desc.pcid != KERNEL_ASID as u64
        && ev.desc.pcid == ev.expected_asid as u64
}

pub open spec fn all_invpcid_confined(log: Seq<InvpcidEvent>) -> bool {
    forall|i: int| 0 <= i < log.len() ==> invpcid_event_confined(#[trigger] log[i])
}

/// Mirrors `cvm_hv::mmu_batch::decode_mmu_op_words` (`mmu_batch.rs:52`).
pub open spec fn decode_mmu_op_words(
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    w5: u32,
) -> MmuOp {
    MmuOp {
        vaddr: (w0 as u64) | ((w1 as u64) << 32u64),
        gpa: (w2 as u64) | ((w3 as u64) << 32u64),
        flags: w4,
        pad: w5,
    }
}

pub open spec fn dma_word(dma: Map<nat, u32>, word_idx: nat) -> u32 {
    if dma.contains_key(word_idx) {
        dma[word_idx]
    } else {
        0u32
    }
}

/// Decodes the `i`-th 24-byte (6-word) `MmuOp` at byte offset `batch_dma_off`.
pub open spec fn decode_mmu_op_at(dma: Map<nat, u32>, batch_dma_off: u32, i: nat) -> MmuOp {
    let base: nat = (batch_dma_off as nat) / 4 + i * 6;
    decode_mmu_op_words(
        dma_word(dma, base),
        dma_word(dma, base + 1),
        dma_word(dma, base + 2),
        dma_word(dma, base + 3),
        dma_word(dma, base + 4),
        dma_word(dma, base + 5),
    )
}

/// Single-pass copy of `count` `MmuOp` records out of `shared_dma` into Ring-0 `priv_buf`.
pub open spec fn copy_mmu_ops(
    shared_dma: Map<nat, u32>,
    batch_dma_off: u32,
    count: u16,
) -> Seq<MmuOp> {
    Seq::new(count as nat, |i: int| decode_mmu_op_at(shared_dma, batch_dma_off, i as nat))
}

proof fn lemma_page_align_mask_iff_mod(x: u64)
    ensures
        ((x & ((PAGE_SIZE - 1) as u64)) == 0) == (x % PAGE_SIZE == 0),
{
    assert(((x & 0xFFFu64) == 0) == (x % 0x1000u64 == 0)) by (bit_vector);
}

proof fn lemma_user_va_is_canonical(vaddr: u64)
    requires
        vaddr < USER_VA_LIMIT,
    ensures
        is_canonical_va(vaddr),
{
    assert(vaddr < (1u64 << 47u64) ==> ((((vaddr as i64) << 16) >> 16) as u64) == vaddr)
        by (bit_vector);
}

proof fn lemma_valid_pcid_mask(asid: u16)
    requires
        1 <= asid <= MAX_USER_ASIDS,
    ensures
        ((asid as u64) & !PCID_MASK) == 0,
{
    assert((asid as u64 <= 63u64) ==> ((asid as u64) & !0x0FFFu64) == 0u64) by (bit_vector);
}

proof fn lemma_user_va_indices_bounded(vaddr: u64)
    requires
        vaddr < USER_VA_LIMIT,
    ensures
        pml4_index(vaddr) < 256,
        pdpt_index(vaddr) < ENTRIES_PER_TABLE,
        pd_index(vaddr) < ENTRIES_PER_TABLE,
        pt_index(vaddr) < ENTRIES_PER_TABLE,
{
    assert(vaddr < (1u64 << 47u64) ==> ((vaddr >> 39u64) & 0x1FFu64) < 256u64) by (bit_vector);
    assert(((vaddr >> 30u64) & 0x1FFu64) < 512u64) by (bit_vector);
    assert(((vaddr >> 21u64) & 0x1FFu64) < 512u64) by (bit_vector);
    assert(((vaddr >> 12u64) & 0x1FFu64) < 512u64) by (bit_vector);
}

proof fn lemma_span_values()
    ensures
        PML4_SPAN == 0x80_0000_0000u64,
        PDPT_SPAN == 0x4000_0000u64,
        PD_SPAN == 0x0020_0000u64,
        PT_SPAN == 0x1000u64,
        USER_VA_LIMIT == 0x0000_8000_0000_0000u64,
{
    assert((1u64 << 39u64) == 0x80_0000_0000u64) by (bit_vector);
    assert((1u64 << 30u64) == 0x4000_0000u64) by (bit_vector);
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
}

proof fn lemma_next_boundary_progress(vaddr: u64, end_vaddr: u64, span: u64)
    requires
        vaddr < end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        span == PML4_SPAN || span == PDPT_SPAN || span == PD_SPAN || span == PT_SPAN,
    ensures
        ({
            let nxt = min_u64(next_boundary(vaddr, span), end_vaddr);
            vaddr < nxt
                && nxt <= end_vaddr
                && (nxt as nat) >= (vaddr as nat) + (PAGE_SIZE as nat)
                && (nxt & ((PAGE_SIZE - 1) as u64)) == 0
                && (nxt as nat) <= (vaddr as nat) + (span as nat)
                && (nxt < end_vaddr ==> (nxt % span == 0))
        }),
{
    lemma_span_values();
    lemma_add_page_size_aligned(vaddr, end_vaddr);
    let nb = next_boundary(vaddr, span);
    if span == PML4_SPAN {
        assert((vaddr & !0x7F_FFFF_FFFFu64) <= 0x0000_7F80_0000_0000u64) by (bit_vector)
            requires vaddr < 0x0000_8000_0000_0000u64;
        assert(!((span - 1) as u64) == !0x7F_FFFF_FFFFu64) by (bit_vector) requires span == 0x80_0000_0000u64;
        assert(nb == add(vaddr & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64));
        assert(
            vaddr < nb && nb <= 0x0000_8000_0000_0000u64 && (nb & 0xFFFu64) == 0
                && nb % 0x80_0000_0000u64 == 0 && nb >= add(vaddr, 0x1000u64)
                && nb <= add(vaddr, 0x80_0000_0000u64)
        ) by (bit_vector)
            requires
                vaddr < 0x0000_8000_0000_0000u64,
                (vaddr & 0xFFFu64) == 0,
                nb == add(vaddr & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64);
        assert((nb as nat) >= (vaddr as nat) + (PAGE_SIZE as nat));
        assert((nb as nat) <= (vaddr as nat) + (span as nat));
    } else if span == PDPT_SPAN {
        assert((vaddr & !0x3FFF_FFFFu64) <= 0x0000_7FFF_C000_0000u64) by (bit_vector)
            requires vaddr < 0x0000_8000_0000_0000u64;
        assert(!((span - 1) as u64) == !0x3FFF_FFFFu64) by (bit_vector) requires span == 0x4000_0000u64;
        assert(nb == add(vaddr & !0x3FFF_FFFFu64, 0x4000_0000u64));
        assert(
            vaddr < nb && nb <= 0x0000_8000_0000_0000u64 && (nb & 0xFFFu64) == 0
                && nb % 0x4000_0000u64 == 0 && nb >= add(vaddr, 0x1000u64)
                && nb <= add(vaddr, 0x4000_0000u64)
        ) by (bit_vector)
            requires
                vaddr < 0x0000_8000_0000_0000u64,
                (vaddr & 0xFFFu64) == 0,
                nb == add(vaddr & !0x3FFF_FFFFu64, 0x4000_0000u64);
        assert((nb as nat) >= (vaddr as nat) + (PAGE_SIZE as nat));
        assert((nb as nat) <= (vaddr as nat) + (span as nat));
    } else if span == PD_SPAN {
        assert((vaddr & !0x1F_FFFFu64) <= 0x0000_7FFF_FFE0_0000u64) by (bit_vector)
            requires vaddr < 0x0000_8000_0000_0000u64;
        assert(!((span - 1) as u64) == !0x1F_FFFFu64) by (bit_vector) requires span == 0x20_0000u64;
        assert(nb == add(vaddr & !0x1F_FFFFu64, 0x20_0000u64));
        assert(
            vaddr < nb && nb <= 0x0000_8000_0000_0000u64 && (nb & 0xFFFu64) == 0
                && nb % 0x20_0000u64 == 0 && nb >= add(vaddr, 0x1000u64)
                && nb <= add(vaddr, 0x20_0000u64)
        ) by (bit_vector)
            requires
                vaddr < 0x0000_8000_0000_0000u64,
                (vaddr & 0xFFFu64) == 0,
                nb == add(vaddr & !0x1F_FFFFu64, 0x20_0000u64);
        assert((nb as nat) >= (vaddr as nat) + (PAGE_SIZE as nat));
        assert((nb as nat) <= (vaddr as nat) + (span as nat));
    } else {
        assert((vaddr & !0xFFFu64) <= 0x0000_7FFF_FFFF_F000u64) by (bit_vector)
            requires vaddr < 0x0000_8000_0000_0000u64;
        assert(!((span - 1) as u64) == !0xFFFu64) by (bit_vector) requires span == 0x1000u64;
        assert(nb == add(vaddr & !0xFFFu64, 0x1000u64));
        assert(
            vaddr < nb && nb <= end_vaddr && (nb & 0xFFFu64) == 0
                && nb % 0x1000u64 == 0 && nb == add(vaddr, 0x1000u64)
        ) by (bit_vector)
            requires
                vaddr < end_vaddr,
                end_vaddr <= 0x0000_8000_0000_0000u64,
                (vaddr & 0xFFFu64) == 0,
                (end_vaddr & 0xFFFu64) == 0,
                nb == add(vaddr & !0xFFFu64, 0x1000u64);
    }
}

proof fn lemma_add_page_size_aligned(vaddr: u64, end_vaddr: u64)
    requires
        vaddr < end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
    ensures
        (vaddr as nat) + (PAGE_SIZE as nat) <= end_vaddr as nat,
        (((vaddr + PAGE_SIZE) as u64) & ((PAGE_SIZE - 1) as u64)) == 0,
{
    lemma_span_values();
    assert(
        (vaddr < end_vaddr && end_vaddr <= 0x0000_8000_0000_0000u64
            && (vaddr & 0xFFFu64) == 0 && (end_vaddr & 0xFFFu64) == 0)
            ==> (add(vaddr, 0x1000u64) <= end_vaddr && (add(vaddr, 0x1000u64) & 0xFFFu64) == 0)
    ) by (bit_vector);
}

// ---------------------------------------------------------------------------
// 4. Sparse 4-level radix-tree model matching `page_table.rs`
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeafEntry {
    pub gpa: u64,
    pub prot_bits: u32,
}

impl LeafEntry {
    pub open spec fn wf_for(self, cfg: AgentConfig) -> bool {
        cfg.is_valid_user_untyped_gpa(self.gpa) && is_valid_user_prot(self.prot_bits)
    }
}

pub struct PtTable {
    pub leaves: Map<usize, LeafEntry>,
    pub bad: Set<usize>,
}

pub struct PdTable {
    pub pts: Map<usize, PtTable>,
    pub bad: Set<usize>,
}

pub struct PdptTable {
    pub pds: Map<usize, PdTable>,
    pub bad: Set<usize>,
}

pub struct UserAsidTable {
    pub pdpts: Map<usize, PdptTable>,
    pub bad: Set<usize>,
    /// Ghost set of all allocated intermediate table paths `(lvl, i4, i3, i2)`.
    pub frames: Set<(nat, usize, usize, usize)>,
}

pub open spec fn empty_pt() -> PtTable {
    PtTable { leaves: Map::empty(), bad: Set::empty() }
}

pub open spec fn empty_pd() -> PdTable {
    PdTable { pts: Map::empty(), bad: Set::empty() }
}

pub open spec fn empty_pdpt() -> PdptTable {
    PdptTable { pds: Map::empty(), bad: Set::empty() }
}

pub open spec fn empty_asid_table() -> UserAsidTable {
    UserAsidTable { pdpts: Map::empty(), bad: Set::empty(), frames: Set::empty() }
}

impl PtTable {
    pub open spec fn is_empty(self) -> bool {
        self.leaves.dom().is_empty() && self.bad.is_empty()
    }

    pub open spec fn wf_for(self, cfg: AgentConfig, allow_bad: bool) -> bool {
self.leaves.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.leaves.contains_key(i) ==> (
                i < ENTRIES_PER_TABLE && self.leaves[i].wf_for(cfg)
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < ENTRIES_PER_TABLE)
            && (!allow_bad ==> self.bad.is_empty())
    }
}

impl PdTable {
    pub open spec fn is_empty(self) -> bool {
        self.pts.dom().is_empty() && self.bad.is_empty()
    }

    pub open spec fn wf_for(self, cfg: AgentConfig, allow_bad: bool) -> bool {
self.pts.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pts.contains_key(i) ==> (
                i < ENTRIES_PER_TABLE
                    && self.pts[i].wf_for(cfg, allow_bad)
                    && !self.pts[i].is_empty()
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < ENTRIES_PER_TABLE)
            && (!allow_bad ==> self.bad.is_empty())
    }

    /// Table validity allowing `pts[active_i2]` to be temporarily empty during
    /// an active inner `PT` unmap scan (matching `page_table.rs:787-815`).
    pub open spec fn wf_during_unmap(
        self,
        cfg: AgentConfig,
        allow_bad: bool,
        active_i2: usize,
    ) -> bool {
self.pts.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pts.contains_key(i) ==> (
                i < ENTRIES_PER_TABLE
                    && self.pts[i].wf_for(cfg, allow_bad)
                    && (i == active_i2 || !self.pts[i].is_empty())
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < ENTRIES_PER_TABLE)
            && (!allow_bad ==> self.bad.is_empty())
    }
}

impl PdptTable {
    pub open spec fn is_empty(self) -> bool {
        self.pds.dom().is_empty() && self.bad.is_empty()
    }

    pub open spec fn wf_for(self, cfg: AgentConfig, allow_bad: bool) -> bool {
self.pds.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pds.contains_key(i) ==> (
                i < ENTRIES_PER_TABLE
                    && self.pds[i].wf_for(cfg, allow_bad)
                    && !self.pds[i].is_empty()
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < ENTRIES_PER_TABLE)
            && (!allow_bad ==> self.bad.is_empty())
    }

    pub open spec fn wf_during_unmap(
        self,
        cfg: AgentConfig,
        allow_bad: bool,
        active_i3: usize,
        active_i2: usize,
    ) -> bool {
self.pds.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pds.contains_key(i) ==> (
                i < ENTRIES_PER_TABLE
                    && (i == active_i3
                        || (self.pds[i].wf_for(cfg, allow_bad)
                            && !self.pds[i].is_empty()))
            ))
            && (self.pds.dom().contains(active_i3) ==> (
                self.pds[active_i3].wf_during_unmap(cfg, allow_bad, active_i2)
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < ENTRIES_PER_TABLE)
            && (!allow_bad ==> self.bad.is_empty())
    }
}

pub open spec fn frame_path_mem(t: UserAsidTable, p: (nat, usize, usize, usize)) -> bool {
    let (lvl, i4, i3, i2) = p;
    if lvl == 1 {
        i3 == 0 && i2 == 0 && t.pdpts.contains_key(i4)
    } else if lvl == 2 {
        i2 == 0 && t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
    } else if lvl == 3 {
        t.pdpts.contains_key(i4)
            && t.pdpts[i4].pds.contains_key(i3)
            && t.pdpts[i4].pds[i3].pts.contains_key(i2)
    } else {
        false
    }
}

impl UserAsidTable {
    pub open spec fn is_empty(self) -> bool {
        self.pdpts.dom().is_empty() && self.bad.is_empty()
    }

    pub open spec fn frame_paths(self) -> Set<(nat, usize, usize, usize)> {
        self.frames
    }

    pub open spec fn frames_synced(self) -> bool {
        forall|p: (nat, usize, usize, usize)| #[trigger] self.frames.contains(p) <==> frame_path_mem(self, p)
    }

    pub open spec fn wf_for(self, cfg: AgentConfig, allow_bad: bool) -> bool {
self.pdpts.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pdpts.contains_key(i) ==> (
                i < 256
                    && self.pdpts[i].wf_for(cfg, allow_bad)
                    && !self.pdpts[i].is_empty()
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < 256)
            && self.frames_synced()
            && (!allow_bad ==> self.bad.is_empty())
    }

    pub open spec fn wf_during_unmap(
        self,
        cfg: AgentConfig,
        allow_bad: bool,
        active_i4: usize,
        active_i3: usize,
        active_i2: usize,
    ) -> bool {
self.pdpts.dom().disjoint(self.bad)
            && (forall|i: usize| #[trigger] self.pdpts.contains_key(i) ==> (
                i < 256
                    && (i == active_i4
                        || (self.pdpts[i].wf_for(cfg, allow_bad)
                            && !self.pdpts[i].is_empty()))
            ))
            && (self.pdpts.dom().contains(active_i4) ==> (
                self.pdpts[active_i4].wf_during_unmap(cfg, allow_bad, active_i3, active_i2)
            ))
            && (forall|i: usize| self.bad.contains(i) ==> i < 256)
            && self.frames_synced()
            && (!allow_bad ==> self.bad.is_empty())
    }

    /// Clean user-ASID invariant: zero non-user/huge entries at any of the 4 levels.
    pub open spec fn no_bad_entries(self) -> bool {
        self.bad.is_empty()
            && (forall|i4: usize| #[trigger] self.pdpts.contains_key(i4) ==> (
                self.pdpts[i4].bad.is_empty()
                    && (forall|i3: usize| #[trigger] self.pdpts[i4].pds.contains_key(i3) ==> (
                        self.pdpts[i4].pds[i3].bad.is_empty()
                            && (forall|i2: usize| #[trigger] self.pdpts[i4].pds[i3].pts.contains_key(i2) ==> (
                                self.pdpts[i4].pds[i3].pts[i2].bad.is_empty()
                            ))
                    ))
            ))
    }

    /// 4-level translation lookup returning `Some(leaf)` iff a valid 4 KiB user leaf exists.
    pub open spec fn lookup(self, vaddr: u64) -> Option<LeafEntry> {
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);
        if self.pdpts.contains_key(i4) {
            let pdpt = self.pdpts[i4];
            if pdpt.pds.contains_key(i3) {
                let pd = pdpt.pds[i3];
                if pd.pts.contains_key(i2) {
                    let pt = pd.pts[i2];
                    if pt.leaves.contains_key(i1) {
                        Some(pt.leaves[i1])
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Number of intermediate tables (`PDPT` + `PD` + `PT`) needed to map `vaddr`.
    pub open spec fn map_alloc_cost(self, vaddr: u64) -> nat {
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        if !self.pdpts.contains_key(i4) {
            3
        } else if !self.pdpts[i4].pds.contains_key(i3) {
            2
        } else if !self.pdpts[i4].pds[i3].pts.contains_key(i2) {
            1
        } else {
            0
        }
    }

    /// Total intermediate frames (`PDPT` + `PD` + `PT`) owned by this user ASID
    /// (excluding the `PML4` root frame itself).
    pub open spec fn intermediate_frame_count(self) -> nat {
        self.frame_paths().len()
    }

    /// Reclaims `pt` at `(i4, i3, i2)` (and `pd`, `pdpt` if they become empty),
    /// matching `page_table.rs:809-831`.
    pub open spec fn reclaim_empty_path(
        self,
        i4: usize,
        i3: usize,
        i2: usize,
    ) -> (UserAsidTable, nat) {
        if !self.pdpts.contains_key(i4) {
            (self, 0)
        } else {
            let pdpt = self.pdpts[i4];
            if !pdpt.pds.contains_key(i3) {
                (self, 0)
            } else {
                let pd = pdpt.pds[i3];
                if !pd.pts.contains_key(i2) || !pd.pts[i2].is_empty() {
                    (self, 0)
                } else {
                    let f1 = self.frames.remove((3nat, i4, i3, i2));
                    let pd2 = PdTable { pts: pd.pts.remove(i2), bad: pd.bad };
                    if !pd2.is_empty() {
                        let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
                        (UserAsidTable { pdpts: self.pdpts.insert(i4, pdpt2), bad: self.bad, frames: f1 }, 1)
                    } else {
                        let f2 = f1.remove((2nat, i4, i3, 0usize));
                        let pdpt2 = PdptTable { pds: pdpt.pds.remove(i3), bad: pdpt.bad };
                        if !pdpt2.is_empty() {
                            (UserAsidTable { pdpts: self.pdpts.insert(i4, pdpt2), bad: self.bad, frames: f2 }, 2)
                        } else {
                            let f3 = f2.remove((1nat, i4, 0usize, 0usize));
                            (UserAsidTable { pdpts: self.pdpts.remove(i4), bad: self.bad, frames: f3 }, 3)
                        }
                    }
                }
            }
        }
    }

    /// Clears a single leaf at `(i4, i3, i2, i1)` WITHOUT reclaiming empty tables yet
    /// (deferred until leaving the `PT` loop, matching `page_table.rs:800-831`).
    pub open spec fn clear_leaf_raw(
        self,
        i4: usize,
        i3: usize,
        i2: usize,
        i1: usize,
    ) -> (UserAsidTable, bool) {
        if self.pdpts.contains_key(i4) {
            let pdpt = self.pdpts[i4];
            if pdpt.pds.contains_key(i3) {
                let pd = pdpt.pds[i3];
                if pd.pts.contains_key(i2) {
                    let pt = pd.pts[i2];
                    if pt.leaves.contains_key(i1) {
                        let pt2 = PtTable { leaves: pt.leaves.remove(i1), bad: pt.bad };
                        let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
                        let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
                        (UserAsidTable { pdpts: self.pdpts.insert(i4, pdpt2), bad: self.bad, frames: self.frames }, true)
                    } else {
                        (self, false)
                    }
                } else {
                    (self, false)
                }
            } else {
                (self, false)
            }
        } else {
            (self, false)
        }
    }

    /// Installs or replaces a 4 KiB user leaf at `vaddr`, checking `bad` entries
    /// and charging `map_alloc_cost(vaddr)` frames against `quota_rem`.
    pub open spec fn map_4k(
        self,
        vaddr: u64,
        leaf: LeafEntry,
        quota_rem: nat,
    ) -> (UserAsidTable, nat, HvStatus) {
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);
        if self.bad.contains(i4) {
            (self, 0, HvStatus::Einval)
        } else if self.pdpts.contains_key(i4) && self.pdpts[i4].bad.contains(i3) {
            (self, 0, HvStatus::Einval)
        } else if self.pdpts.contains_key(i4)
            && self.pdpts[i4].pds.contains_key(i3)
            && self.pdpts[i4].pds[i3].bad.contains(i2)
        {
            (self, 0, HvStatus::Einval)
        } else if self.pdpts.contains_key(i4)
            && self.pdpts[i4].pds.contains_key(i3)
            && self.pdpts[i4].pds[i3].pts.contains_key(i2)
            && self.pdpts[i4].pds[i3].pts[i2].bad.contains(i1)
        {
            (self, 0, HvStatus::Einval)
        } else {
            let cost = self.map_alloc_cost(vaddr);
            if cost > quota_rem {
                (self, 0, HvStatus::Enomem)
            } else {
                let pdpt = if self.pdpts.contains_key(i4) { self.pdpts[i4] } else { empty_pdpt() };
                let pd = if pdpt.pds.contains_key(i3) { pdpt.pds[i3] } else { empty_pd() };
                let pt = if pd.pts.contains_key(i2) { pd.pts[i2] } else { empty_pt() };
                let pt2 = PtTable { leaves: pt.leaves.insert(i1, leaf), bad: pt.bad };
                let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
                let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
                let new_frames = self.frames
                    .insert((1nat, i4, 0usize, 0usize))
                    .insert((2nat, i4, i3, 0usize))
                    .insert((3nat, i4, i3, i2));
                let t2 = UserAsidTable { pdpts: self.pdpts.insert(i4, pdpt2), bad: self.bad, frames: new_frames };
                (t2, cost, HvStatus::Ok)
            }
        }
    }

    /// Updates `prot_bits` of an existing 4 KiB user leaf matching `expected_gpa`.
    /// Returns `(new_table, changed, status)`.
    pub open spec fn protect_4k(
        self,
        vaddr: u64,
        expected_gpa: u64,
        prot_bits: u32,
    ) -> (UserAsidTable, bool, HvStatus) {
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);
        match self.lookup(vaddr) {
            None => (self, false, HvStatus::Einval),
            Some(old) => {
                if old.gpa != expected_gpa {
                    (self, false, HvStatus::Einval)
                } else if old.prot_bits == prot_bits {
                    (self, false, HvStatus::Ok)
                } else {
                    let pdpt = self.pdpts[i4];
                    let pd = pdpt.pds[i3];
                    let pt = pd.pts[i2];
                    let new_leaf = LeafEntry { gpa: old.gpa, prot_bits };
                    let pt2 = PtTable { leaves: pt.leaves.insert(i1, new_leaf), bad: pt.bad };
                    let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
                    let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
                    let t2 = UserAsidTable { pdpts: self.pdpts.insert(i4, pdpt2), bad: self.bad, frames: self.frames };
                    (t2, true, HvStatus::Ok)
                }
            }
        }
    }

    /// Unmaps a single 4 KiB user leaf at `vaddr`, reclaiming emptied tables.
    /// Returns `(new_table, freed_frames, cleared_any, status)`.
    pub open spec fn unmap_4k(self, vaddr: u64) -> (UserAsidTable, nat, bool, HvStatus) {
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        let i1 = pt_index(vaddr);
        if self.bad.contains(i4) {
            (self, 0, false, HvStatus::Einval)
        } else if !self.pdpts.contains_key(i4) {
            (self, 0, false, HvStatus::Ok)
        } else {
            let pdpt = self.pdpts[i4];
            if pdpt.bad.contains(i3) {
                (self, 0, false, HvStatus::Einval)
            } else if !pdpt.pds.contains_key(i3) {
                (self, 0, false, HvStatus::Ok)
            } else {
                let pd = pdpt.pds[i3];
                if pd.bad.contains(i2) {
                    (self, 0, false, HvStatus::Einval)
                } else if !pd.pts.contains_key(i2) {
                    (self, 0, false, HvStatus::Ok)
                } else {
                    let pt = pd.pts[i2];
                    if pt.bad.contains(i1) {
                        (self, 0, false, HvStatus::Einval)
                    } else if !pt.leaves.contains_key(i1) {
                        (self, 0, false, HvStatus::Ok)
                    } else {
                        let (t1, _) = self.clear_leaf_raw(i4, i3, i2, i1);
                        let (t2, freed) = t1.reclaim_empty_path(i4, i3, i2);
                        (t2, freed, true, HvStatus::Ok)
                    }
                }
            }
        }
    }
}

/// Outcome of one iteration inside `unmap_range_bounded` (`page_table.rs:733-840`).
pub enum UnmapProbe {
    /// Absent `PML4E`, `PDPTE`, or `PDE` skipped as a whole (1 work unit).
    SkipHole { next_vaddr: u64, span: u64 },
    /// Absent `PT` leaf slot examined (1 work unit, `cleared = false`).
    EmptyLeaf { next_vaddr: u64 },
    /// Present 4 KiB user leaf cleared (1 work unit, `cleared = true`).
    ClearLeaf { next_vaddr: u64, i4: usize, i3: usize, i2: usize, i1: usize },
    /// Non-user or huge entry encountered (0 extra work units, mid-scan `Einval`).
    MidError,
}

/// Exact single-step dispatch mirroring `page_table.rs:733-807`.
pub open spec fn unmap_probe(t: UserAsidTable, vaddr: u64, end_vaddr: u64) -> UnmapProbe {
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    if t.bad.contains(i4) {
        UnmapProbe::MidError
    } else if !t.pdpts.contains_key(i4) {
        UnmapProbe::SkipHole { next_vaddr: min_u64(next_boundary(vaddr, PML4_SPAN), end_vaddr), span: PML4_SPAN }
    } else {
        let pdpt = t.pdpts[i4];
        if pdpt.bad.contains(i3) {
            UnmapProbe::MidError
        } else if !pdpt.pds.contains_key(i3) {
            UnmapProbe::SkipHole { next_vaddr: min_u64(next_boundary(vaddr, PDPT_SPAN), end_vaddr), span: PDPT_SPAN }
        } else {
            let pd = pdpt.pds[i3];
            if pd.bad.contains(i2) {
                UnmapProbe::MidError
            } else if !pd.pts.contains_key(i2) {
                UnmapProbe::SkipHole { next_vaddr: min_u64(next_boundary(vaddr, PD_SPAN), end_vaddr), span: PD_SPAN }
            } else {
                let pt = pd.pts[i2];
                if pt.bad.contains(i1) {
                    UnmapProbe::MidError
                } else if pt.leaves.contains_key(i1) {
                    UnmapProbe::ClearLeaf {
                        next_vaddr: (vaddr + PAGE_SIZE) as u64,
                        i4,
                        i3,
                        i2,
                        i1,
                    }
                } else {
                    UnmapProbe::EmptyLeaf { next_vaddr: (vaddr + PAGE_SIZE) as u64 }
                }
            }
        }
    }
}

/// Result of `unmap_range_bounded_loop` (tracking exact work units, reclaimed frames,
/// and `cleared_any`).
pub struct UnmapRunResult {
    pub table: UserAsidTable,
    pub progress: MmuProgress,
    pub work_spent: u32,
    pub freed_frames: nat,
    pub cleared_any: bool,
}

/// Exact model of the 4-level nested loop in `page_table.rs:733-846`, including
/// deferred empty-table reclamation when leaving `(i4, i3, i2)` or exiting the loop.
pub open spec fn unmap_loop(
    t: UserAsidTable,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pending_reclaim: Option<(usize, usize, usize)>,
) -> UnmapRunResult
    decreases rem_budget,
{
    if vaddr >= end_vaddr || rem_budget == 0 {
        let (t_fin, f_extra) = match pending_reclaim {
            None => (t, 0nat),
            Some((ri4, ri3, ri2)) => t.reclaim_empty_path(ri4, ri3, ri2),
        };
        UnmapRunResult {
            table: t_fin,
            progress: MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: vaddr },
            work_spent: spent,
            freed_frames: freed + f_extra,
            cleared_any: cleared,
        }
    } else {
        // Reclaim a previously emptied PT when we have crossed out of its `(i4, i3, i2)`.
        let (t_cur, f_cur, pend_cur) = match pending_reclaim {
            None => (t, freed, None),
            Some((ri4, ri3, ri2)) => {
                if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                    let (tr, fr) = t.reclaim_empty_path(ri4, ri3, ri2);
                    (tr, freed + fr, None)
                } else {
                    (t, freed, Some((ri4, ri3, ri2)))
                }
            }
        };
        match unmap_probe(t_cur, vaddr, end_vaddr) {
            UnmapProbe::MidError => {
                let (t_fin, f_extra) = match pend_cur {
                    None => (t_cur, 0nat),
                    Some((ri4, ri3, ri2)) => t_cur.reclaim_empty_path(ri4, ri3, ri2),
                };
                UnmapRunResult {
                    table: t_fin,
                    progress: MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: vaddr },
                    work_spent: spent,
                    freed_frames: f_cur + f_extra,
                    cleared_any: cleared,
                }
            }
            UnmapProbe::SkipHole { next_vaddr, span: _ } => {
                unmap_loop(
                    t_cur,
                    next_vaddr,
                    end_vaddr,
                    (rem_budget - 1) as u32,
                    (spent + 1) as u32,
                    f_cur,
                    cleared,
                    pend_cur,
                )
            }
            UnmapProbe::EmptyLeaf { next_vaddr } => {
                unmap_loop(
                    t_cur,
                    next_vaddr,
                    end_vaddr,
                    (rem_budget - 1) as u32,
                    (spent + 1) as u32,
                    f_cur,
                    cleared,
                    pend_cur,
                )
            }
            UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
                let (t_cleared, _) = t_cur.clear_leaf_raw(i4, i3, i2, i1);
                let new_pend = Some((i4, i3, i2));
                unmap_loop(
                    t_cleared,
                    next_vaddr,
                    end_vaddr,
                    (rem_budget - 1) as u32,
                    (spent + 1) as u32,
                    f_cur,
                    true,
                    new_pend,
                )
            }
        }
    }
}

/// Top-level `PageTableRoot::unmap_range_bounded` mirroring `page_table.rs:702`.
pub open spec fn unmap_range_bounded(
    t: UserAsidTable,
    start_vaddr: u64,
    len: u64,
    budget: u32,
) -> UnmapRunResult {
    if (start_vaddr & ((PAGE_SIZE - 1) as u64)) != 0
        || (len & ((PAGE_SIZE - 1) as u64)) != 0
        || start_vaddr >= USER_VA_LIMIT
        || (start_vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat
    {
        UnmapRunResult {
            table: t,
            progress: MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 },
            work_spent: 0,
            freed_frames: 0,
            cleared_any: false,
        }
    } else {
        let max_units = min_u32(budget, MMU_WORK_BUDGET);
        unmap_loop(t, start_vaddr, (start_vaddr + len) as u64, max_units, 0, 0, false, None)
    }
}

/// Exact number of work units required to unmap `[vaddr, end_vaddr)` to completion
/// (or until hitting a `MidError`). Termination measure for resumption!
pub open spec fn remaining_unmap_work(
    t: UserAsidTable,
    vaddr: u64,
    end_vaddr: u64,
) -> nat
    decreases end_vaddr - vaddr,
{
    if vaddr >= end_vaddr || end_vaddr > USER_VA_LIMIT
        || (vaddr & ((PAGE_SIZE - 1) as u64)) != 0
        || (end_vaddr & ((PAGE_SIZE - 1) as u64)) != 0
    {
        0
    } else {
        match unmap_probe(t, vaddr, end_vaddr) {
            UnmapProbe::MidError => 0,
            UnmapProbe::SkipHole { next_vaddr, span: _ } => {
                if next_vaddr > vaddr && next_vaddr <= end_vaddr {
                    1 + remaining_unmap_work(t, next_vaddr, end_vaddr)
                } else {
                    0
                }
            }
            UnmapProbe::EmptyLeaf { next_vaddr } => {
                if next_vaddr > vaddr && next_vaddr <= end_vaddr {
                    1 + remaining_unmap_work(t, next_vaddr, end_vaddr)
                } else {
                    0
                }
            }
            UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
                if next_vaddr > vaddr && next_vaddr <= end_vaddr {
                    let (t1, _) = t.clear_leaf_raw(i4, i3, i2, i1);
                    1 + remaining_unmap_work(t1, next_vaddr, end_vaddr)
                } else {
                    0
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Key lemmas on `unmap_probe`, `reclaim_empty_path`, and `unmap_loop`
// ---------------------------------------------------------------------------

proof fn lemma_clear_leaf_raw_preserves_lookup_other(
    t: UserAsidTable,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
    va: u64,
)
    requires
        !(pml4_index(va) == i4 && pdpt_index(va) == i3 && pd_index(va) == i2 && pt_index(va) == i1),
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.lookup(va) == t.lookup(va),
{
}

proof fn lemma_clear_leaf_raw_preserves_wf_during(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
)
    requires
        t.wf_for(cfg, allow_bad),
        t.pdpts.contains_key(i4),
        t.pdpts[i4].pds.contains_key(i3),
        t.pdpts[i4].pds[i3].pts.contains_key(i2),
        t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1),
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.wf_during_unmap(cfg, allow_bad, i4, i3, i2),
        t.clear_leaf_raw(i4, i3, i2, i1).1,
        t.clear_leaf_raw(i4, i3, i2, i1).0.bad == t.bad,
{
    let pdpt = t.pdpts[i4];
    let pd = pdpt.pds[i3];
    let pt = pd.pts[i2];
    let pt2 = PtTable { leaves: pt.leaves.remove(i1), bad: pt.bad };
    assert(pt2.leaves.dom().disjoint(pt2.bad));
    assert forall|i: usize| #[trigger] pt2.leaves.contains_key(i) implies (
        i < ENTRIES_PER_TABLE && pt2.leaves[i].wf_for(cfg)
    ) by {
        assert(pt.leaves.contains_key(i));
        assert(pt2.leaves[i] == pt.leaves[i]);
    };
    assert(pt2.wf_for(cfg, allow_bad));
    let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
    assert(pd2.pts.dom() =~= pd.pts.dom());
    assert(pd2.wf_during_unmap(cfg, allow_bad, i2));
    let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
    assert(pdpt2.pds.dom() =~= pdpt.pds.dom());
    assert(pdpt2.wf_during_unmap(cfg, allow_bad, i3, i2));
    let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: t.frames };
    assert(t2.pdpts.dom() =~= t.pdpts.dom());
    assert(t2.frames_synced());
    assert(t2.wf_during_unmap(cfg, allow_bad, i4, i3, i2));
}

proof fn lemma_clear_leaf_raw_keeps_wf_during(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
)
    requires
        t.wf_during_unmap(cfg, allow_bad, i4, i3, i2),
        t.pdpts.contains_key(i4),
        t.pdpts[i4].pds.contains_key(i3),
        t.pdpts[i4].pds[i3].pts.contains_key(i2),
        t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1),
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.wf_during_unmap(cfg, allow_bad, i4, i3, i2),
        t.clear_leaf_raw(i4, i3, i2, i1).1,
        t.clear_leaf_raw(i4, i3, i2, i1).0.bad == t.bad,
{
    let pdpt = t.pdpts[i4];
    let pd = pdpt.pds[i3];
    let pt = pd.pts[i2];
    let pt2 = PtTable { leaves: pt.leaves.remove(i1), bad: pt.bad };
    assert(pt2.leaves.dom().disjoint(pt2.bad));
    assert forall|i: usize| #[trigger] pt2.leaves.contains_key(i) implies (
        i < ENTRIES_PER_TABLE && pt2.leaves[i].wf_for(cfg)
    ) by {
        assert(pt.leaves.contains_key(i));
        assert(pt2.leaves[i] == pt.leaves[i]);
    };
    assert(pt2.wf_for(cfg, allow_bad));
    let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
    assert(pd2.pts.dom() =~= pd.pts.dom());
    assert(pd2.wf_during_unmap(cfg, allow_bad, i2));
    let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
    assert(pdpt2.pds.dom() =~= pdpt.pds.dom());
    assert(pdpt2.wf_during_unmap(cfg, allow_bad, i3, i2));
    let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: t.frames };
    assert(t2.pdpts.dom() =~= t.pdpts.dom());
    assert(t2.frames_synced());
    assert(t2.wf_during_unmap(cfg, allow_bad, i4, i3, i2));
}

proof fn lemma_reclaim_empty_path_restores_wf(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    i4: usize,
    i3: usize,
    i2: usize,
)
    requires
        t.wf_during_unmap(cfg, allow_bad, i4, i3, i2),
        t.pdpts.contains_key(i4),
        t.pdpts[i4].pds.contains_key(i3),
        t.pdpts[i4].pds[i3].pts.contains_key(i2),
    ensures
        ({
            let (t2, freed) = t.reclaim_empty_path(i4, i3, i2);
            t2.wf_for(cfg, allow_bad)
                && freed <= 3
                && (forall|va: u64| t2.lookup(va) == t.lookup(va))
        }),
{
    let pdpt = t.pdpts[i4];
    let pd = pdpt.pds[i3];
    if !pd.pts.contains_key(i2) || !pd.pts[i2].is_empty() {
        assert(pd.wf_for(cfg, allow_bad)) by {
            assert forall|i: usize| #[trigger] pd.pts.contains_key(i) implies !pd.pts[i].is_empty() by {
                if i == i2 { assert(!pd.pts[i2].is_empty()); }
            };
        };
        assert(pdpt.wf_for(cfg, allow_bad));
        assert(t.wf_for(cfg, allow_bad));
        return;
    }
    let pd2 = PdTable { pts: pd.pts.remove(i2), bad: pd.bad };
    if !pd2.is_empty() {
        let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
        let f1 = t.frames.remove((3nat, i4, i3, i2));
        let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: f1 };
        assert(pd2.wf_for(cfg, allow_bad));
        assert(pdpt2.wf_for(cfg, allow_bad));
        assert(t2.frames_synced());
        assert(t2.wf_for(cfg, allow_bad));
    } else {
        let pdpt2 = PdptTable { pds: pdpt.pds.remove(i3), bad: pdpt.bad };
        if !pdpt2.is_empty() {
            let f2 = t.frames.remove((3nat, i4, i3, i2)).remove((2nat, i4, i3, 0usize));
            let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: f2 };
            assert(pdpt2.wf_for(cfg, allow_bad));
            assert(t2.frames_synced());
            assert(t2.wf_for(cfg, allow_bad));
        } else {
            let f3 = t.frames.remove((3nat, i4, i3, i2)).remove((2nat, i4, i3, 0usize)).remove((1nat, i4, 0usize, 0usize));
            let t2 = UserAsidTable { pdpts: t.pdpts.remove(i4), bad: t.bad, frames: f3 };
            assert(t2.frames_synced());
            assert(t2.wf_for(cfg, allow_bad));
        }
    }
}

/// Strengthened invariant for `pending_reclaim`: when `Some((ri4, ri3, ri2))` is active,
/// `(ri4, ri3, ri2)` is present in `t` so reclaiming never leaves a dangling empty `pd`/`pdpt`.
pub open spec fn unmap_pend_inv(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    pend: Option<(usize, usize, usize)>,
) -> bool {
    match pend {
        None => t.wf_for(cfg, allow_bad),
        Some((ri4, ri3, ri2)) => {
            t.wf_during_unmap(cfg, allow_bad, ri4, ri3, ri2)
                && t.pdpts.contains_key(ri4)
                && t.pdpts[ri4].pds.contains_key(ri3)
                && t.pdpts[ri4].pds[ri3].pts.contains_key(ri2)
        }
    }
}

proof fn lemma_reclaim_pend_inv(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, allow_bad, pend),
    ensures
        ({
            let (t2, freed) = match pend {
                None => (t, 0nat),
                Some((ri4, ri3, ri2)) => t.reclaim_empty_path(ri4, ri3, ri2),
            };
            t2.wf_for(cfg, allow_bad)
                && freed <= 3
                && (forall|va: u64| t2.lookup(va) == t.lookup(va))
        }),
{
    match pend {
        None => {},
        Some((ri4, ri3, ri2)) => {
            lemma_reclaim_empty_path_restores_wf(t, cfg, allow_bad, ri4, ri3, ri2);
        }
    }
}

/// Same-entry `unmap_probe` equivalence after clearing a leaf at a different VA.
proof fn lemma_unmap_probe_same_after_clear_diff(
    t: UserAsidTable,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
    va: u64,
    end_vaddr: u64,
)
    requires
        !(pml4_index(va) == i4 && pdpt_index(va) == i3 && pd_index(va) == i2 && pt_index(va) == i1),
    ensures
        unmap_probe(t.clear_leaf_raw(i4, i3, i2, i1).0, va, end_vaddr)
            == unmap_probe(t, va, end_vaddr),
{
    let t1 = t.clear_leaf_raw(i4, i3, i2, i1).0;
    assert(t1.bad == t.bad);
    assert(t1.pdpts.dom() == t.pdpts.dom());
}

proof fn lemma_remaining_work_after_clear_diff(
    t: UserAsidTable,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
    vaddr: u64,
    end_vaddr: u64,
)
    requires
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        forall|va: u64| vaddr <= va < end_vaddr ==>
            !(pml4_index(va) == i4 && pdpt_index(va) == i3 && pd_index(va) == i2 && pt_index(va) == i1),
    ensures
        remaining_unmap_work(t.clear_leaf_raw(i4, i3, i2, i1).0, vaddr, end_vaddr)
            == remaining_unmap_work(t, vaddr, end_vaddr),
    decreases end_vaddr - vaddr,
{
    if vaddr >= end_vaddr {
        return;
    }
    let t1 = t.clear_leaf_raw(i4, i3, i2, i1).0;
    assert(!(pml4_index(vaddr) == i4 && pdpt_index(vaddr) == i3
        && pd_index(vaddr) == i2 && pt_index(vaddr) == i1));
    lemma_unmap_probe_same_after_clear_diff(t, i4, i3, i2, i1, vaddr, end_vaddr);
    match unmap_probe(t, vaddr, end_vaddr) {
        UnmapProbe::MidError => {},
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            lemma_remaining_work_after_clear_diff(t, i4, i3, i2, i1, next_vaddr, end_vaddr);
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            lemma_remaining_work_after_clear_diff(t, i4, i3, i2, i1, next_vaddr, end_vaddr);
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4: j4, i3: j3, i2: j2, i1: j1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            let (ta, _) = t.clear_leaf_raw(j4, j3, j2, j1);
            let (tb, _) = t1.clear_leaf_raw(j4, j3, j2, j1);
            // Clearing two distinct leaves commutes.
            lemma_clear_leaf_raw_commute(t, i4, i3, i2, i1, j4, j3, j2, j1);
            assert(tb == ta.clear_leaf_raw(i4, i3, i2, i1).0);
            lemma_remaining_work_after_clear_diff(ta, i4, i3, i2, i1, next_vaddr, end_vaddr);
        }
    }
}

proof fn lemma_clear_leaf_raw_commute(
    t: UserAsidTable,
    i4: usize, i3: usize, i2: usize, i1: usize,
    j4: usize, j3: usize, j2: usize, j1: usize,
)
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.clear_leaf_raw(j4, j3, j2, j1).0
            == t.clear_leaf_raw(j4, j3, j2, j1).0.clear_leaf_raw(i4, i3, i2, i1).0,
{
    let lhs = t.clear_leaf_raw(i4, i3, i2, i1).0.clear_leaf_raw(j4, j3, j2, j1).0;
    let rhs = t.clear_leaf_raw(j4, j3, j2, j1).0.clear_leaf_raw(i4, i3, i2, i1).0;
    assert(lhs.bad =~= rhs.bad);
    assert(lhs.pdpts.dom() =~= rhs.pdpts.dom());
    assert forall|k4: usize| lhs.pdpts.contains_key(k4) implies #[trigger] lhs.pdpts[k4] == rhs.pdpts[k4] by {
        let lp3 = lhs.pdpts[k4];
        let rp3 = rhs.pdpts[k4];
        assert(lp3.bad =~= rp3.bad);
        assert(lp3.pds.dom() =~= rp3.pds.dom());
        assert forall|k3: usize| lp3.pds.contains_key(k3) implies #[trigger] lp3.pds[k3] == rp3.pds[k3] by {
            let lp2 = lp3.pds[k3];
            let rp2 = rp3.pds[k3];
            assert(lp2.bad =~= rp2.bad);
            assert(lp2.pts.dom() =~= rp2.pts.dom());
            assert forall|k2: usize| lp2.pts.contains_key(k2) implies #[trigger] lp2.pts[k2] == rp2.pts[k2] by {
                let lp1 = lp2.pts[k2];
                let rp1 = rp2.pts[k2];
                assert(lp1.bad =~= rp1.bad);
                assert(lp1.leaves =~= rp1.leaves);
                assert(lp1 == rp1);
            };
            assert(lp2.pts =~= rp2.pts);
            assert(lp2 == rp2);
        };
        assert(lp3.pds =~= rp3.pds);
        assert(lp3 == rp3);
    };
    assert(lhs.pdpts =~= rhs.pdpts);
    assert(lhs == rhs);
}

proof fn lemma_no_bad_implies_not_mid_error(t: UserAsidTable, va: u64, end_vaddr: u64)
    requires
        t.no_bad_entries(),
    ensures
        !(unmap_probe(t, va, end_vaddr) is MidError),
{
    let i4 = pml4_index(va);
    let i3 = pdpt_index(va);
    let i2 = pd_index(va);
    if t.pdpts.contains_key(i4) {
        assert(t.pdpts[i4].bad.is_empty());
        if t.pdpts[i4].pds.contains_key(i3) {
            assert(t.pdpts[i4].pds[i3].bad.is_empty());
            if t.pdpts[i4].pds[i3].pts.contains_key(i2) {
                assert(t.pdpts[i4].pds[i3].pts[i2].bad.is_empty());
            }
        }
    }
}

proof fn lemma_wf_implies_no_bad_entries(t: UserAsidTable, cfg: AgentConfig)
    requires
        t.wf_for(cfg, false),
    ensures
        t.no_bad_entries(),
{
    assert forall|i4: usize| #[trigger] t.pdpts.contains_key(i4) implies (
        t.pdpts[i4].bad.is_empty()
            && (forall|i3: usize| #[trigger] t.pdpts[i4].pds.contains_key(i3) ==> (
                t.pdpts[i4].pds[i3].bad.is_empty()
                    && (forall|i2: usize| #[trigger] t.pdpts[i4].pds[i3].pts.contains_key(i2) ==> (
                        t.pdpts[i4].pds[i3].pts[i2].bad.is_empty()
                    ))
            ))
    ) by {
        assert(t.pdpts[i4].wf_for(cfg, false));
    };
}

proof fn lemma_wf_during_implies_no_bad_entries(
    t: UserAsidTable,
    cfg: AgentConfig,
    ri4: usize,
    ri3: usize,
    ri2: usize,
)
    requires
        t.wf_during_unmap(cfg, false, ri4, ri3, ri2),
    ensures
        t.no_bad_entries(),
{
    assert forall|i4: usize| #[trigger] t.pdpts.contains_key(i4) implies (
        t.pdpts[i4].bad.is_empty()
            && (forall|i3: usize| #[trigger] t.pdpts[i4].pds.contains_key(i3) ==> (
                t.pdpts[i4].pds[i3].bad.is_empty()
                    && (forall|i2: usize| #[trigger] t.pdpts[i4].pds[i3].pts.contains_key(i2) ==> (
                        t.pdpts[i4].pds[i3].pts[i2].bad.is_empty()
                    ))
            ))
    ) by {
        if i4 == ri4 {
            assert(t.pdpts[ri4].wf_during_unmap(cfg, false, ri3, ri2));
        } else {
            assert(t.pdpts[i4].wf_for(cfg, false));
        }
    };
}

proof fn lemma_clear_leaf_raw_preserves_no_bad(
    t: UserAsidTable,
    i4: usize, i3: usize, i2: usize, i1: usize,
)
    requires
        t.no_bad_entries(),
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.no_bad_entries(),
{
}

proof fn lemma_reclaim_preserves_no_bad(
    t: UserAsidTable,
    ri4: usize, ri3: usize, ri2: usize,
)
    requires
        t.no_bad_entries(),
    ensures
        t.reclaim_empty_path(ri4, ri3, ri2).0.no_bad_entries(),
{
}

proof fn lemma_min_boundary_mono(vaddr: u64, end_vaddr: u64, span_lo: u64, span_hi: u64)
    requires
        vaddr < end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        span_lo == PML4_SPAN || span_lo == PDPT_SPAN || span_lo == PD_SPAN,
        span_hi == PML4_SPAN || span_hi == PDPT_SPAN || span_hi == PD_SPAN,
        span_lo <= span_hi,
    ensures
        min_u64(next_boundary(vaddr, span_lo), end_vaddr)
            <= min_u64(next_boundary(vaddr, span_hi), end_vaddr),
{
    lemma_span_values();
    let n_lo = next_boundary(vaddr, span_lo);
    let n_hi = next_boundary(vaddr, span_hi);
    if span_lo == span_hi {
        return;
    } else if span_lo == PD_SPAN && span_hi == PDPT_SPAN {
        assert((vaddr & !0x1F_FFFFu64) <= 0x0000_7FFF_FFE0_0000u64
            && (vaddr & !0x3FFF_FFFFu64) <= 0x0000_7FFF_C000_0000u64)
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(add(vaddr & !0x1F_FFFFu64, 0x20_0000u64) <= add(vaddr & !0x3FFF_FFFFu64, 0x4000_0000u64))
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(n_lo <= n_hi);
    } else if span_lo == PD_SPAN && span_hi == PML4_SPAN {
        assert((vaddr & !0x1F_FFFFu64) <= 0x0000_7FFF_FFE0_0000u64
            && (vaddr & !0x7F_FFFF_FFFFu64) <= 0x0000_7F80_0000_0000u64)
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(add(vaddr & !0x1F_FFFFu64, 0x20_0000u64) <= add(vaddr & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64))
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(n_lo <= n_hi);
    } else {
        assert((vaddr & !0x3FFF_FFFFu64) <= 0x0000_7FFF_C000_0000u64
            && (vaddr & !0x7F_FFFF_FFFFu64) <= 0x0000_7F80_0000_0000u64)
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(add(vaddr & !0x3FFF_FFFFu64, 0x4000_0000u64) <= add(vaddr & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64))
            by (bit_vector) requires vaddr < 0x0000_8000_0000_0000u64;
        assert(n_lo <= n_hi);
    }
}

proof fn lemma_remaining_work_reclaim_le(
    t: UserAsidTable,
    ri4: usize,
    ri3: usize,
    ri2: usize,
    vaddr: u64,
    end_vaddr: u64,
)
    requires
        t.no_bad_entries(),
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
    ensures
        remaining_unmap_work(t.reclaim_empty_path(ri4, ri3, ri2).0, vaddr, end_vaddr)
            <= remaining_unmap_work(t, vaddr, end_vaddr),
    decreases end_vaddr - vaddr,
{
    let tr = t.reclaim_empty_path(ri4, ri3, ri2).0;
    if vaddr >= end_vaddr || tr == t {
        return;
    }
    lemma_reclaim_preserves_no_bad(t, ri4, ri3, ri2);
    lemma_no_bad_implies_not_mid_error(t, vaddr, end_vaddr);
    lemma_no_bad_implies_not_mid_error(tr, vaddr, end_vaddr);
    match unmap_probe(t, vaddr, end_vaddr) {
        UnmapProbe::MidError => { assert(false); }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            assert(!(i4 == ri4 && i3 == ri3 && i2 == ri2));
            let (t1, _) = t.clear_leaf_raw(i4, i3, i2, i1);
            let (tr1, _) = tr.clear_leaf_raw(i4, i3, i2, i1);
            lemma_clear_leaf_raw_preserves_no_bad(t, i4, i3, i2, i1);
            lemma_clear_reclaim_disjoint_commute(t, ri4, ri3, ri2, i4, i3, i2, i1);
            assert(t1.reclaim_empty_path(ri4, ri3, ri2).0 == tr1);
            lemma_remaining_work_reclaim_le(t1, ri4, ri3, ri2, next_vaddr, end_vaddr);
        }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            match unmap_probe(tr, vaddr, end_vaddr) {
                UnmapProbe::MidError => { assert(false); }
                UnmapProbe::SkipHole { next_vaddr: next_r, span: span_r } => {
                    lemma_next_boundary_progress(vaddr, end_vaddr, span_r);
                    assert(span <= span_r) by {
                        lemma_span_values();
                        let i4 = pml4_index(vaddr);
                        let i3 = pdpt_index(vaddr);
                        if !tr.pdpts.contains_key(i4) {
                            assert(span_r == PML4_SPAN);
                        } else if !tr.pdpts[i4].pds.contains_key(i3) {
                            assert(span_r == PDPT_SPAN);
                        } else {
                            assert(span_r == PD_SPAN);
                        }
                    };
                    lemma_min_boundary_mono(vaddr, end_vaddr, span, span_r);
                    assert(next_vaddr <= next_r);
                    lemma_remaining_work_reclaim_le(t, ri4, ri3, ri2, next_r, end_vaddr);
                    lemma_remaining_work_monotone_start(t, next_vaddr, next_r, end_vaddr);
                }
                UnmapProbe::EmptyLeaf { .. } => { assert(false); }
                UnmapProbe::ClearLeaf { .. } => { assert(false); }
            }
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            match unmap_probe(tr, vaddr, end_vaddr) {
                UnmapProbe::MidError => { assert(false); }
                UnmapProbe::EmptyLeaf { next_vaddr: next_r } => {
                    assert(next_r == next_vaddr);
                    lemma_remaining_work_reclaim_le(t, ri4, ri3, ri2, next_vaddr, end_vaddr);
                }
                UnmapProbe::SkipHole { next_vaddr: next_r, span: span_r } => {
                    lemma_next_boundary_progress(vaddr, end_vaddr, span_r);
                    lemma_remaining_work_reclaim_le(t, ri4, ri3, ri2, next_r, end_vaddr);
                    lemma_remaining_work_monotone_start(t, next_vaddr, next_r, end_vaddr);
                }
                UnmapProbe::ClearLeaf { .. } => { assert(false); }
            }
        }
    }
}

proof fn lemma_clear_reclaim_disjoint_commute(
    t: UserAsidTable,
    ri4: usize, ri3: usize, ri2: usize,
    i4: usize, i3: usize, i2: usize, i1: usize,
)
    requires
        t.pdpts.contains_key(ri4),
        t.pdpts[ri4].pds.contains_key(ri3),
        t.pdpts[ri4].pds[ri3].pts.contains_key(ri2),
        t.pdpts[ri4].pds[ri3].pts[ri2].is_empty(),
        !(i4 == ri4 && i3 == ri3 && i2 == ri2),
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.reclaim_empty_path(ri4, ri3, ri2).0
            == t.reclaim_empty_path(ri4, ri3, ri2).0.clear_leaf_raw(i4, i3, i2, i1).0,
{
    let lhs = t.clear_leaf_raw(i4, i3, i2, i1).0.reclaim_empty_path(ri4, ri3, ri2).0;
    let rhs = t.reclaim_empty_path(ri4, ri3, ri2).0.clear_leaf_raw(i4, i3, i2, i1).0;
    assert(lhs.bad =~= rhs.bad);
    assert(lhs.frames =~= rhs.frames);
    assert(lhs.pdpts.dom() =~= rhs.pdpts.dom());
    assert forall|k4: usize| lhs.pdpts.contains_key(k4) implies #[trigger] lhs.pdpts[k4] == rhs.pdpts[k4] by {
        let lp3 = lhs.pdpts[k4];
        let rp3 = rhs.pdpts[k4];
        assert(lp3.bad =~= rp3.bad);
        assert(lp3.pds.dom() =~= rp3.pds.dom());
        assert forall|k3: usize| lp3.pds.contains_key(k3) implies #[trigger] lp3.pds[k3] == rp3.pds[k3] by {
            let lp2 = lp3.pds[k3];
            let rp2 = rp3.pds[k3];
            assert(lp2.bad =~= rp2.bad);
            assert(lp2.pts.dom() =~= rp2.pts.dom());
            assert forall|k2: usize| lp2.pts.contains_key(k2) implies #[trigger] lp2.pts[k2] == rp2.pts[k2] by {
                assert(lp2.pts[k2] == rp2.pts[k2]);
            };
            assert(lp2.pts =~= rp2.pts);
            assert(lp2 == rp2);
        };
        assert(lp3.pds =~= rp3.pds);
        assert(lp3 == rp3);
    };
    assert(lhs.pdpts =~= rhs.pdpts);
    assert(lhs == rhs);
}

proof fn lemma_remaining_work_monotone_start(
    t: UserAsidTable,
    va1: u64,
    va2: u64,
    end_vaddr: u64,
)
    requires
        t.no_bad_entries(),
        va1 <= va2,
        va2 <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (va1 & ((PAGE_SIZE - 1) as u64)) == 0,
        (va2 & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
    ensures
        remaining_unmap_work(t, va2, end_vaddr) <= remaining_unmap_work(t, va1, end_vaddr),
    decreases va2 - va1,
{
    if va1 >= va2 || va2 >= end_vaddr {
        return;
    }
    lemma_span_values();
    lemma_no_bad_implies_not_mid_error(t, va1, end_vaddr);
    lemma_no_bad_implies_not_mid_error(t, va2, end_vaddr);
    match unmap_probe(t, va1, end_vaddr) {
        UnmapProbe::MidError => { assert(false); }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(va1, end_vaddr, span);
            if next_vaddr <= va2 {
                lemma_remaining_work_monotone_start(t, next_vaddr, va2, end_vaddr);
            } else {
                lemma_span_values();
                lemma_skip_hole_covers_subrange(t, va1, va2, end_vaddr, span);
                let i4 = pml4_index(va1);
                let i3 = pdpt_index(va1);
                let i2 = pd_index(va1);
                if span == PML4_SPAN {
                    assert(!t.pdpts.contains_key(i4));
                    assert(unmap_probe(t, va2, end_vaddr) == UnmapProbe::SkipHole { next_vaddr, span });
                } else if span == PDPT_SPAN {
                    assert(t.pdpts.contains_key(i4) && !t.pdpts[i4].pds.contains_key(i3));
                    assert(unmap_probe(t, va2, end_vaddr) == UnmapProbe::SkipHole { next_vaddr, span });
                } else {
                    assert(t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
                        && !t.pdpts[i4].pds[i3].pts.contains_key(i2));
                    assert(unmap_probe(t, va2, end_vaddr) == UnmapProbe::SkipHole { next_vaddr, span });
                }
                assert(remaining_unmap_work(t, va2, end_vaddr) == remaining_unmap_work(t, va1, end_vaddr));
            }
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(va1, end_vaddr);
            assert(next_vaddr <= va2) by {
                lemma_span_values();
                assert(add(va1, 0x1000u64) <= va2) by (bit_vector)
                    requires
                        va1 < va2,
                        va2 < 0x0000_8000_0000_0000u64,
                        (va1 & 0xFFFu64) == 0,
                        (va2 & 0xFFFu64) == 0;
            };
            lemma_remaining_work_monotone_start(t, next_vaddr, va2, end_vaddr);
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(va1, end_vaddr);
            assert(next_vaddr <= va2) by {
                lemma_span_values();
                assert(add(va1, 0x1000u64) <= va2) by (bit_vector)
                    requires
                        va1 < va2,
                        va2 < 0x0000_8000_0000_0000u64,
                        (va1 & 0xFFFu64) == 0,
                        (va2 & 0xFFFu64) == 0;
            };
            let (t1, _) = t.clear_leaf_raw(i4, i3, i2, i1);
            lemma_clear_leaf_raw_preserves_no_bad(t, i4, i3, i2, i1);
            assert forall|va: u64| va2 <= va < end_vaddr implies
                !(pml4_index(va) == i4 && pdpt_index(va) == i3 && pd_index(va) == i2 && pt_index(va) == i1)
            by {
                lemma_span_values();
                let va_p: u64 = va & !((PAGE_SIZE - 1) as u64);
                assert((va_p & 0xFFFu64) == 0u64 && next_vaddr <= va_p && va_p < 0x0000_8000_0000_0000u64)
                    by (bit_vector)
                    requires
                        next_vaddr <= va,
                        va < 0x0000_8000_0000_0000u64,
                        (next_vaddr & 0xFFFu64) == 0u64,
                        va_p == (va & !0xFFFu64);
                assert(((va_p >> 39u64) & 0x1FFu64) == ((va >> 39u64) & 0x1FFu64)
                    && ((va_p >> 30u64) & 0x1FFu64) == ((va >> 30u64) & 0x1FFu64)
                    && ((va_p >> 21u64) & 0x1FFu64) == ((va >> 21u64) & 0x1FFu64)
                    && ((va_p >> 12u64) & 0x1FFu64) == ((va >> 12u64) & 0x1FFu64))
                    by (bit_vector)
                    requires va_p == (va & !0xFFFu64);
                lemma_va_not_in_cleared_slot(va1, next_vaddr, va_p);
            };
            lemma_remaining_work_after_clear_diff(t, i4, i3, i2, i1, va2, end_vaddr);
            lemma_remaining_work_monotone_start(t1, next_vaddr, va2, end_vaddr);
        }
    }
}

proof fn lemma_skip_hole_covers_subrange(
    t: UserAsidTable,
    va1: u64,
    va2: u64,
    end_vaddr: u64,
    span: u64,
)
    requires
        va1 <= va2,
        va2 < min_u64(next_boundary(va1, span), end_vaddr),
        end_vaddr <= USER_VA_LIMIT,
        (va1 & ((PAGE_SIZE - 1) as u64)) == 0,
        (va2 & ((PAGE_SIZE - 1) as u64)) == 0,
        span == PML4_SPAN || span == PDPT_SPAN || span == PD_SPAN,
    ensures
        min_u64(next_boundary(va2, span), end_vaddr)
            == min_u64(next_boundary(va1, span), end_vaddr),
        pml4_index(va2) == pml4_index(va1),
        span <= PDPT_SPAN ==> pdpt_index(va2) == pdpt_index(va1),
        span == PD_SPAN ==> pd_index(va2) == pd_index(va1),
{
    lemma_span_values();
    assert(va1 < end_vaddr && va1 < USER_VA_LIMIT && va2 < end_vaddr && va2 < USER_VA_LIMIT);
    if span == PML4_SPAN {
        assert((va1 & !0x7F_FFFF_FFFFu64) <= 0x0000_7F80_0000_0000u64) by (bit_vector)
            requires va1 < 0x0000_8000_0000_0000u64;
        assert(next_boundary(va1, span) == add(va1 & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64));
        assert(
            (va1 <= va2 && va2 < add(va1 & !0x7F_FFFF_FFFFu64, 0x80_0000_0000u64)
                && va1 < 0x0000_8000_0000_0000u64)
            ==> (
                (va2 & !0x7F_FFFF_FFFFu64) == (va1 & !0x7F_FFFF_FFFFu64)
                    && ((va2 >> 39u64) & 0x1FFu64) == ((va1 >> 39u64) & 0x1FFu64)
            )
        ) by (bit_vector);
        assert((va2 & !0x7F_FFFF_FFFFu64) == (va1 & !0x7F_FFFF_FFFFu64));
    } else if span == PDPT_SPAN {
        assert((va1 & !0x3FFF_FFFFu64) <= 0x0000_7FFF_C000_0000u64) by (bit_vector)
            requires va1 < 0x0000_8000_0000_0000u64;
        assert(next_boundary(va1, span) == add(va1 & !0x3FFF_FFFFu64, 0x4000_0000u64));
        assert(
            (va1 <= va2 && va2 < add(va1 & !0x3FFF_FFFFu64, 0x4000_0000u64)
                && va1 < 0x0000_8000_0000_0000u64)
            ==> (
                (va2 & !0x3FFF_FFFFu64) == (va1 & !0x3FFF_FFFFu64)
                    && ((va2 >> 39u64) & 0x1FFu64) == ((va1 >> 39u64) & 0x1FFu64)
                    && ((va2 >> 30u64) & 0x1FFu64) == ((va1 >> 30u64) & 0x1FFu64)
            )
        ) by (bit_vector);
        assert((va2 & !0x3FFF_FFFFu64) == (va1 & !0x3FFF_FFFFu64));
    } else {
        assert((va1 & !0x1F_FFFFu64) <= 0x0000_7FFF_FFE0_0000u64) by (bit_vector)
            requires va1 < 0x0000_8000_0000_0000u64;
        assert(next_boundary(va1, span) == add(va1 & !0x1F_FFFFu64, 0x20_0000u64));
        assert(
            (va1 <= va2 && va2 < add(va1 & !0x1F_FFFFu64, 0x20_0000u64)
                && va1 < 0x0000_8000_0000_0000u64)
            ==> (
                (va2 & !0x1F_FFFFu64) == (va1 & !0x1F_FFFFu64)
                    && ((va2 >> 39u64) & 0x1FFu64) == ((va1 >> 39u64) & 0x1FFu64)
                    && ((va2 >> 30u64) & 0x1FFu64) == ((va1 >> 30u64) & 0x1FFu64)
                    && ((va2 >> 21u64) & 0x1FFu64) == ((va1 >> 21u64) & 0x1FFu64)
            )
        ) by (bit_vector);
        assert((va2 & !0x1F_FFFFu64) == (va1 & !0x1F_FFFFu64));
    }
}

proof fn lemma_va_not_in_cleared_slot(
    vaddr: u64,
    next_va: u64,
    va: u64,
)
    requires
        next_va == (vaddr + PAGE_SIZE) as u64,
        vaddr < USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (va & ((PAGE_SIZE - 1) as u64)) == 0,
        next_va <= va,
        va < USER_VA_LIMIT,
    ensures
        !(pml4_index(va) == pml4_index(vaddr)
            && pdpt_index(va) == pdpt_index(vaddr)
            && pd_index(va) == pd_index(vaddr)
            && pt_index(va) == pt_index(vaddr)),
{
    lemma_span_values();
    lemma_user_va_indices_bounded(vaddr);
    lemma_user_va_indices_bounded(va);
    let a4: u64 = (va >> 39u64) & 0x1FFu64;
    let a3: u64 = (va >> 30u64) & 0x1FFu64;
    let a2: u64 = (va >> 21u64) & 0x1FFu64;
    let a1: u64 = (va >> 12u64) & 0x1FFu64;
    let b4: u64 = (vaddr >> 39u64) & 0x1FFu64;
    let b3: u64 = (vaddr >> 30u64) & 0x1FFu64;
    let b2: u64 = (vaddr >> 21u64) & 0x1FFu64;
    let b1: u64 = (vaddr >> 12u64) & 0x1FFu64;
    assert(a4 < 512 && a3 < 512 && a2 < 512 && a1 < 512
        && b4 < 512 && b3 < 512 && b2 < 512 && b1 < 512) by (bit_vector)
        requires
            a4 == ((va >> 39u64) & 0x1FFu64),
            a3 == ((va >> 30u64) & 0x1FFu64),
            a2 == ((va >> 21u64) & 0x1FFu64),
            a1 == ((va >> 12u64) & 0x1FFu64),
            b4 == ((vaddr >> 39u64) & 0x1FFu64),
            b3 == ((vaddr >> 30u64) & 0x1FFu64),
            b2 == ((vaddr >> 21u64) & 0x1FFu64),
            b1 == ((vaddr >> 12u64) & 0x1FFu64);
    assert(!(a4 == b4 && a3 == b3 && a2 == b2 && a1 == b1)) by (bit_vector)
        requires
            vaddr < 0x0000_8000_0000_0000u64,
            va < 0x0000_8000_0000_0000u64,
            (vaddr & 0xFFFu64) == 0,
            (va & 0xFFFu64) == 0,
            add(vaddr, 0x1000u64) <= va,
            a4 == ((va >> 39u64) & 0x1FFu64),
            a3 == ((va >> 30u64) & 0x1FFu64),
            a2 == ((va >> 21u64) & 0x1FFu64),
            a1 == ((va >> 12u64) & 0x1FFu64),
            b4 == ((vaddr >> 39u64) & 0x1FFu64),
            b3 == ((vaddr >> 30u64) & 0x1FFu64),
            b2 == ((vaddr >> 21u64) & 0x1FFu64),
            b1 == ((vaddr >> 12u64) & 0x1FFu64);
    assert(a4 as usize != b4 as usize || a3 as usize != b3 as usize
        || a2 as usize != b2 as usize || a1 as usize != b1 as usize);
}

proof fn lemma_unique_4k_in_step(vaddr: u64, next_vaddr: u64, va: u64)
    requires
        vaddr < USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        next_vaddr == (vaddr + PAGE_SIZE) as u64,
        vaddr <= va,
        va < next_vaddr,
        (va & ((PAGE_SIZE - 1) as u64)) == 0,
    ensures
        va == vaddr,
{
    lemma_span_values();
    assert(va == vaddr) by (bit_vector)
        requires
            vaddr < 0x0000_8000_0000_0000u64,
            (vaddr & 0xFFFu64) == 0,
            next_vaddr == add(vaddr, 0x1000u64),
            vaddr <= va,
            va < next_vaddr,
            (va & 0xFFFu64) == 0;
}

/// Fast quantifier-free structural invariants for `unmap_loop`.
#[verifier::spinoff_prover]
proof fn lemma_unmap_loop_basic(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, allow_bad, pend),
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (spent as nat) + (rem_budget as nat) <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
            r.table.wf_for(cfg, allow_bad)
                && r.progress.done == 0
                && r.work_spent >= spent
                && (r.work_spent as nat) <= (spent as nat) + (rem_budget as nat)
                && r.work_spent <= MMU_WORK_BUDGET
                && vaddr <= r.progress.resume_vaddr
                && r.progress.resume_vaddr <= end_vaddr
                && (r.progress.resume_vaddr & ((PAGE_SIZE - 1) as u64)) == 0
                && (cleared ==> r.cleared_any)
                && (r.progress.status == HvStatus::Ok || r.progress.status == HvStatus::Einval)
                && (!allow_bad ==> r.progress.status == HvStatus::Ok)
                && ((r.progress.status == HvStatus::Ok && r.progress.resume_vaddr < end_vaddr)
                    ==> r.work_spent == spent + rem_budget)
                && (r.progress.status == HvStatus::Ok
                    && rem_budget > 0
                    && vaddr < end_vaddr
                    ==> r.progress.resume_vaddr > vaddr
                        && (r.progress.resume_vaddr as nat) >= (vaddr as nat) + (PAGE_SIZE as nat))
        }),
    decreases rem_budget,
{
    if vaddr >= end_vaddr || rem_budget == 0 {
        lemma_reclaim_pend_inv(t, cfg, allow_bad, pend);
        return;
    }
    let (t_cur, f_cur, pend_cur) = match pend {
        None => (t, freed, None),
        Some((ri4, ri3, ri2)) => {
            if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                lemma_reclaim_empty_path_restores_wf(t, cfg, allow_bad, ri4, ri3, ri2);
                let (tr, fr) = t.reclaim_empty_path(ri4, ri3, ri2);
                (tr, freed + fr, None)
            } else {
                (t, freed, Some((ri4, ri3, ri2)))
            }
        }
    };
    if !allow_bad {
        match pend_cur {
            None => lemma_wf_implies_no_bad_entries(t_cur, cfg),
            Some((ri4, ri3, ri2)) => lemma_wf_during_implies_no_bad_entries(t_cur, cfg, ri4, ri3, ri2),
        }
        lemma_no_bad_implies_not_mid_error(t_cur, vaddr, end_vaddr);
    }
    match unmap_probe(t_cur, vaddr, end_vaddr) {
        UnmapProbe::MidError => {
            lemma_reclaim_pend_inv(t_cur, cfg, allow_bad, pend_cur);
        }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            lemma_unmap_loop_basic(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            lemma_unmap_loop_basic(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            let (t_cleared, _) = t_cur.clear_leaf_raw(i4, i3, i2, i1);
            match pend_cur {
                None => lemma_clear_leaf_raw_preserves_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1),
                Some((ri4, ri3, ri2)) => {
                    assert(i4 == ri4 && i3 == ri3 && i2 == ri2);
                    lemma_clear_leaf_raw_keeps_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1);
                }
            }
            lemma_unmap_loop_basic(
                t_cleared, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, true, Some((i4, i3, i2)),
            );
        }
    }
}

/// Isolated prefix/suffix/cleared_any step lemma for `SkipHole`.
proof fn lemma_unmap_lookup_step_skip(
    t: UserAsidTable,
    t_cur: UserAsidTable,
    r_tbl: UserAsidTable,
    vaddr: u64,
    next_vaddr: u64,
    resume_vaddr: u64,
    end_vaddr: u64,
    span: u64,
    cleared: bool,
    r_cleared: bool,
)
    requires
        unmap_probe(t_cur, vaddr, end_vaddr) == (UnmapProbe::SkipHole { next_vaddr, span }),
        vaddr < next_vaddr,
        next_vaddr <= resume_vaddr,
        resume_vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (next_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        span == PML4_SPAN || span == PDPT_SPAN || span == PD_SPAN,
        next_vaddr == min_u64(next_boundary(vaddr, span), end_vaddr),
        forall|va: u64| #[trigger] t_cur.lookup(va) == t.lookup(va),
        forall|va: u64| next_vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < next_vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t_cur.lookup(va),
        r_cleared == (cleared || (exists|va: u64|
            next_vaddr <= va < resume_vaddr
                && (va & ((PAGE_SIZE - 1) as u64)) == 0
                && (#[trigger] t_cur.lookup(va)).is_some())),
    ensures
        forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t.lookup(va),
        r_cleared == (cleared || (exists|va: u64|
            vaddr <= va < resume_vaddr
                && (va & ((PAGE_SIZE - 1) as u64)) == 0
                && (#[trigger] t.lookup(va)).is_some())),
{
    lemma_span_values();
    assert forall|va: u64| vaddr <= va < next_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] t_cur.lookup(va)).is_none() by {
        lemma_skip_hole_covers_subrange(t_cur, vaddr, va, end_vaddr, span);
        let i4 = pml4_index(vaddr);
        let i3 = pdpt_index(vaddr);
        let i2 = pd_index(vaddr);
        if span == PML4_SPAN {
            assert(!t_cur.pdpts.contains_key(i4));
        } else if span == PDPT_SPAN {
            assert(t_cur.pdpts.contains_key(i4) && !t_cur.pdpts[i4].pds.contains_key(i3));
        } else {
            assert(t_cur.pdpts.contains_key(i4) && t_cur.pdpts[i4].pds.contains_key(i3)
                && !t_cur.pdpts[i4].pds[i3].pts.contains_key(i2));
        }
    };
    assert forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)).is_none() by {
        if va < next_vaddr {
            assert(t_cur.lookup(va).is_none());
            assert(r_tbl.lookup(va) == t_cur.lookup(va));
        }
    };
    assert forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)) == t.lookup(va) by {
        assert(va < next_vaddr || va >= resume_vaddr);
        assert(r_tbl.lookup(va) == t_cur.lookup(va));
        assert(t_cur.lookup(va) == t.lookup(va));
    };
    if r_cleared && !cleared {
        let va = choose|va: u64| next_vaddr <= va < resume_vaddr
            && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t_cur.lookup(va)).is_some();
        assert(t_cur.lookup(va) == t.lookup(va));
        assert(vaddr <= va < resume_vaddr && t.lookup(va).is_some());
    }
    if !r_cleared && exists|va: u64| vaddr <= va < resume_vaddr
        && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t.lookup(va)).is_some()
    {
        let va = choose|va: u64| vaddr <= va < resume_vaddr
            && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t.lookup(va)).is_some();
        assert(next_vaddr <= va && t_cur.lookup(va).is_some());
        assert(false);
    }
}

/// Isolated prefix/suffix/cleared_any step lemma for `EmptyLeaf`.
proof fn lemma_unmap_lookup_step_empty(
    t: UserAsidTable,
    t_cur: UserAsidTable,
    r_tbl: UserAsidTable,
    vaddr: u64,
    next_vaddr: u64,
    resume_vaddr: u64,
    end_vaddr: u64,
    cleared: bool,
    r_cleared: bool,
)
    requires
        t_cur.lookup(vaddr).is_none(),
        next_vaddr == (vaddr + PAGE_SIZE) as u64,
        vaddr < end_vaddr,
        next_vaddr <= resume_vaddr,
        resume_vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        forall|va: u64| #[trigger] t_cur.lookup(va) == t.lookup(va),
        forall|va: u64| next_vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < next_vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t_cur.lookup(va),
        r_cleared == (cleared || (exists|va: u64|
            next_vaddr <= va < resume_vaddr
                && (va & ((PAGE_SIZE - 1) as u64)) == 0
                && (#[trigger] t_cur.lookup(va)).is_some())),
    ensures
        forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t.lookup(va),
        r_cleared == (cleared || (exists|va: u64|
            vaddr <= va < resume_vaddr
                && (va & ((PAGE_SIZE - 1) as u64)) == 0
                && (#[trigger] t.lookup(va)).is_some())),
{
    lemma_add_page_size_aligned(vaddr, end_vaddr);
    assert(vaddr < next_vaddr);
    assert forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)).is_none() by {
        if va < next_vaddr {
            lemma_unique_4k_in_step(vaddr, next_vaddr, va);
            assert(t_cur.lookup(vaddr).is_none());
            assert(r_tbl.lookup(va) == t_cur.lookup(va));
        }
    };
    assert forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)) == t.lookup(va) by {
        assert(va < next_vaddr || va >= resume_vaddr);
        assert(r_tbl.lookup(va) == t_cur.lookup(va));
        assert(t_cur.lookup(va) == t.lookup(va));
    };
    if r_cleared && !cleared {
        let va = choose|va: u64| next_vaddr <= va < resume_vaddr
            && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t_cur.lookup(va)).is_some();
        assert(vaddr <= va < resume_vaddr && t.lookup(va).is_some());
    }
    if !r_cleared && exists|va: u64| vaddr <= va < resume_vaddr
        && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t.lookup(va)).is_some()
    {
        let va = choose|va: u64| vaddr <= va < resume_vaddr
            && (va & ((PAGE_SIZE - 1) as u64)) == 0 && (#[trigger] t.lookup(va)).is_some();
        if va < next_vaddr {
            lemma_unique_4k_in_step(vaddr, next_vaddr, va);
            assert(t_cur.lookup(vaddr).is_none());
            assert(false);
        }
        assert(next_vaddr <= va && t_cur.lookup(va).is_some());
        assert(false);
    }
}

/// Isolated prefix/suffix/cleared_any step lemma for `ClearLeaf`.
proof fn lemma_unmap_lookup_step_clear(
    t: UserAsidTable,
    t_cur: UserAsidTable,
    t_cleared: UserAsidTable,
    r_tbl: UserAsidTable,
    vaddr: u64,
    next_vaddr: u64,
    resume_vaddr: u64,
    end_vaddr: u64,
    i4: usize, i3: usize, i2: usize, i1: usize,
    cleared: bool,
    r_cleared: bool,
)
    requires
        t_cur.lookup(vaddr).is_some(),
        i4 == pml4_index(vaddr) && i3 == pdpt_index(vaddr)
            && i2 == pd_index(vaddr) && i1 == pt_index(vaddr),
        t_cleared == t_cur.clear_leaf_raw(i4, i3, i2, i1).0,
        next_vaddr == (vaddr + PAGE_SIZE) as u64,
        vaddr < end_vaddr,
        next_vaddr <= resume_vaddr,
        resume_vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        forall|va: u64| #[trigger] t_cur.lookup(va) == t.lookup(va),
        forall|va: u64| next_vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < next_vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t_cleared.lookup(va),
        r_cleared,
    ensures
        forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)).is_none(),
        forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
            ==> (#[trigger] r_tbl.lookup(va)) == t.lookup(va),
        r_cleared == (cleared || (exists|va: u64|
            vaddr <= va < resume_vaddr
                && (va & ((PAGE_SIZE - 1) as u64)) == 0
                && (#[trigger] t.lookup(va)).is_some())),
{
    lemma_add_page_size_aligned(vaddr, end_vaddr);
    assert(vaddr < next_vaddr);
    assert(t_cleared.lookup(vaddr).is_none());
    assert forall|va: u64| vaddr <= va < resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)).is_none() by {
        if va < next_vaddr {
            lemma_unique_4k_in_step(vaddr, next_vaddr, va);
            assert(r_tbl.lookup(va) == t_cleared.lookup(va));
        }
    };
    assert forall|va: u64| (va < vaddr || va >= resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
        implies (#[trigger] r_tbl.lookup(va)) == t.lookup(va) by {
        assert(va < next_vaddr || va >= resume_vaddr);
        assert(r_tbl.lookup(va) == t_cleared.lookup(va));
        if va < vaddr {
            lemma_add_page_size_aligned(va, vaddr);
            lemma_va_not_in_cleared_slot(va, (va + PAGE_SIZE) as u64, vaddr);
        } else {
            lemma_va_not_in_cleared_slot(vaddr, next_vaddr, va);
        }
        lemma_clear_leaf_raw_preserves_lookup_other(t_cur, i4, i3, i2, i1, va);
        assert(t_cur.lookup(va) == t.lookup(va));
    };
    assert(vaddr <= vaddr < resume_vaddr && (vaddr & ((PAGE_SIZE - 1) as u64)) == 0 && t.lookup(vaddr).is_some());
}

/// Prefix-cleared / suffix-intact / `cleared_any` iff invariant for `unmap_loop`.
#[verifier::spinoff_prover]
#[verifier::rlimit(25)]
proof fn lemma_unmap_loop_lookup(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, allow_bad, pend),
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (spent as nat) + (rem_budget as nat) <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
            (forall|va: u64| vaddr <= va < r.progress.resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
                ==> (#[trigger] r.table.lookup(va)).is_none())
                && (forall|va: u64| (va < vaddr || va >= r.progress.resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> (#[trigger] r.table.lookup(va)) == t.lookup(va))
                && (r.cleared_any == (cleared || (exists|va: u64|
                    vaddr <= va < r.progress.resume_vaddr
                        && (va & ((PAGE_SIZE - 1) as u64)) == 0
                        && (#[trigger] t.lookup(va)).is_some())))
        }),
    decreases rem_budget,
{
    lemma_unmap_loop_basic(t, cfg, allow_bad, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
    if vaddr >= end_vaddr || rem_budget == 0 {
        lemma_reclaim_pend_inv(t, cfg, allow_bad, pend);
        return;
    }
    let (t_cur, f_cur, pend_cur) = match pend {
        None => (t, freed, None),
        Some((ri4, ri3, ri2)) => {
            if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                lemma_reclaim_empty_path_restores_wf(t, cfg, allow_bad, ri4, ri3, ri2);
                let (tr, fr) = t.reclaim_empty_path(ri4, ri3, ri2);
                (tr, freed + fr, None)
            } else {
                (t, freed, Some((ri4, ri3, ri2)))
            }
        }
    };
    let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
    assert(forall|va: u64| #[trigger] t_cur.lookup(va) == t.lookup(va)) by {
        match pend {
            None => {},
            Some((ri4, ri3, ri2)) => {
                if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                    lemma_reclaim_empty_path_restores_wf(t, cfg, allow_bad, ri4, ri3, ri2);
                }
            }
        }
    };
    match unmap_probe(t_cur, vaddr, end_vaddr) {
        UnmapProbe::MidError => {
            lemma_reclaim_pend_inv(t_cur, cfg, allow_bad, pend_cur);
        }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            lemma_unmap_loop_basic(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
            lemma_unmap_loop_lookup(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
            lemma_unmap_lookup_step_skip(
                t, t_cur, r.table, vaddr, next_vaddr, r.progress.resume_vaddr, end_vaddr, span, cleared, r.cleared_any,
            );
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            lemma_unmap_loop_basic(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
            lemma_unmap_loop_lookup(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
            lemma_unmap_lookup_step_empty(
                t, t_cur, r.table, vaddr, next_vaddr, r.progress.resume_vaddr, end_vaddr, cleared, r.cleared_any,
            );
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            let (t_cleared, _) = t_cur.clear_leaf_raw(i4, i3, i2, i1);
            match pend_cur {
                None => lemma_clear_leaf_raw_preserves_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1),
                Some((ri4, ri3, ri2)) => {
                    assert(i4 == ri4 && i3 == ri3 && i2 == ri2);
                    lemma_clear_leaf_raw_keeps_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1);
                }
            }
            lemma_unmap_loop_basic(
                t_cleared, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, true, Some((i4, i3, i2)),
            );
            lemma_unmap_loop_lookup(
                t_cleared, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, true, Some((i4, i3, i2)),
            );
            lemma_unmap_lookup_step_clear(
                t, t_cur, t_cleared, r.table, vaddr, next_vaddr, r.progress.resume_vaddr, end_vaddr,
                i4, i3, i2, i1, cleared, r.cleared_any,
            );
        }
    }
}

/// Core inductive theorem for `unmap_loop` (composes `lemma_unmap_loop_basic`
/// and `lemma_unmap_loop_lookup`).
proof fn lemma_unmap_loop_contract(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, allow_bad, pend),
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (spent as nat) + (rem_budget as nat) <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
            r.table.wf_for(cfg, allow_bad)
                && r.progress.done == 0
                && r.work_spent >= spent
                && (r.work_spent as nat) <= (spent as nat) + (rem_budget as nat)
                && r.work_spent <= MMU_WORK_BUDGET
                && vaddr <= r.progress.resume_vaddr
                && r.progress.resume_vaddr <= end_vaddr
                && (r.progress.resume_vaddr & ((PAGE_SIZE - 1) as u64)) == 0
                && (cleared ==> r.cleared_any)
                && (r.progress.status == HvStatus::Ok || r.progress.status == HvStatus::Einval)
                && (!allow_bad ==> r.progress.status == HvStatus::Ok)
                && ((r.progress.status == HvStatus::Ok && r.progress.resume_vaddr < end_vaddr)
                    ==> r.work_spent == spent + rem_budget)
                && (r.progress.status == HvStatus::Ok
                    && rem_budget > 0
                    && vaddr < end_vaddr
                    ==> r.progress.resume_vaddr > vaddr
                        && (r.progress.resume_vaddr as nat) >= (vaddr as nat) + (PAGE_SIZE as nat))
                && (forall|va: u64| vaddr <= va < r.progress.resume_vaddr && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> (#[trigger] r.table.lookup(va)).is_none())
                && (forall|va: u64| (va < vaddr || va >= r.progress.resume_vaddr) && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> (#[trigger] r.table.lookup(va)) == t.lookup(va))
                && (r.cleared_any == (cleared || (exists|va: u64|
                    vaddr <= va < r.progress.resume_vaddr
                        && (va & ((PAGE_SIZE - 1) as u64)) == 0
                        && (#[trigger] t.lookup(va)).is_some())))
        }),
{
    lemma_unmap_loop_basic(t, cfg, allow_bad, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
    lemma_unmap_loop_lookup(t, cfg, allow_bad, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
}

/// Exact work-unit termination measure reduction for `unmap_loop` on clean user ASIDs.
#[verifier::spinoff_prover]
proof fn lemma_unmap_loop_work_bound(
    t: UserAsidTable,
    cfg: AgentConfig,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, false, pend),
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (spent as nat) + (rem_budget as nat) <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
            r.progress.status == HvStatus::Ok
                && r.work_spent >= spent
                && remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
                    + ((r.work_spent - spent) as nat)
                    <= remaining_unmap_work(t, vaddr, end_vaddr)
        }),
    decreases rem_budget,
{
    match pend {
        None => lemma_wf_implies_no_bad_entries(t, cfg),
        Some((ri4, ri3, ri2)) => lemma_wf_during_implies_no_bad_entries(t, cfg, ri4, ri3, ri2),
    }
    if vaddr >= end_vaddr || rem_budget == 0 {
        match pend {
            None => {},
            Some((ri4, ri3, ri2)) => {
                lemma_remaining_work_reclaim_le(t, ri4, ri3, ri2, vaddr, end_vaddr);
            }
        }
        return;
    }
    let (t_cur, f_cur, pend_cur) = match pend {
        None => (t, freed, None),
        Some((ri4, ri3, ri2)) => {
            if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                lemma_reclaim_empty_path_restores_wf(t, cfg, false, ri4, ri3, ri2);
                lemma_remaining_work_reclaim_le(t, ri4, ri3, ri2, vaddr, end_vaddr);
                let (tr, fr) = t.reclaim_empty_path(ri4, ri3, ri2);
                (tr, freed + fr, None)
            } else {
                (t, freed, Some((ri4, ri3, ri2)))
            }
        }
    };
    assert(remaining_unmap_work(t_cur, vaddr, end_vaddr) <= remaining_unmap_work(t, vaddr, end_vaddr));
    assert(unmap_pend_inv(t_cur, cfg, false, pend_cur));
    match pend_cur {
        None => lemma_wf_implies_no_bad_entries(t_cur, cfg),
        Some((ri4, ri3, ri2)) => lemma_wf_during_implies_no_bad_entries(t_cur, cfg, ri4, ri3, ri2),
    }
    lemma_no_bad_implies_not_mid_error(t_cur, vaddr, end_vaddr);
    match unmap_probe(t_cur, vaddr, end_vaddr) {
        UnmapProbe::MidError => { assert(false); }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            assert(remaining_unmap_work(t_cur, vaddr, end_vaddr)
                == 1 + remaining_unmap_work(t_cur, next_vaddr, end_vaddr));
            lemma_unmap_loop_work_bound(
                t_cur, cfg, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            assert(remaining_unmap_work(t_cur, vaddr, end_vaddr)
                == 1 + remaining_unmap_work(t_cur, next_vaddr, end_vaddr));
            lemma_unmap_loop_work_bound(
                t_cur, cfg, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            let (t_cleared, _) = t_cur.clear_leaf_raw(i4, i3, i2, i1);
            match pend_cur {
                None => lemma_clear_leaf_raw_preserves_wf_during(t_cur, cfg, false, i4, i3, i2, i1),
                Some((ri4, ri3, ri2)) => {
                    assert(i4 == ri4 && i3 == ri3 && i2 == ri2);
                    lemma_clear_leaf_raw_keeps_wf_during(t_cur, cfg, false, i4, i3, i2, i1);
                }
            }
            assert(remaining_unmap_work(t_cur, vaddr, end_vaddr)
                == 1 + remaining_unmap_work(t_cleared, next_vaddr, end_vaddr));
            lemma_unmap_loop_work_bound(
                t_cleared, cfg, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, true, Some((i4, i3, i2)),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 6. System state machine with single `enum Step`, `next`, and `reachable`
// ---------------------------------------------------------------------------

pub enum BatchPhase {
    Idle,
    /// Multi-step `MmuBatch` execution state after single-pass copy into Ring-0 `priv_buf`.
    ActiveBatch {
        caller_pid: u16,
        asid: u16,
        batch_dma_off: u32,
        count: u16,
        /// Private Ring-0 buffer copied once from `shared_dma`.
        priv_buf: Seq<MmuOp>,
        /// Ghost witness of `shared_dma` at copy time (proves TOCTOU immunity).
        dma_snapshot: Map<nat, u32>,
        /// Committed prefix index (`0 <= next_idx <= count`).
        next_idx: nat,
        /// Whether any op in `[0, next_idx)` changed or cleared a leaf PTE.
        needs_invpcid: bool,
        /// First error stopping the batch (if any).
        stopped: Option<HvStatus>,
        /// Ops committed so far (ghost log matching `priv_buf.subrange(0, next_idx)`).
        committed_ops: Seq<MmuOp>,
    },
}

pub struct MmuSystemState {
    pub cfg: AgentConfig,
    /// Active user-ASID tables (`1 <= asid <= MAX_USER_ASIDS`).
    pub asids: Map<u16, UserAsidTable>,
    /// Total charged page-table frames (1 `PML4` root + intermediate tables per active ASID).
    pub quota_used: nat,
    /// Guest-shared `[STATIC_DMA_ARENA]` words (adversarially mutable at any step).
    pub shared_dma: Map<nat, u32>,
    /// Active `MmuBatch` phase (allows `HostileDmaMutate` interleavings mid-batch).
    pub batch: BatchPhase,
    /// Cumulative single-pass DMA reads executed by `MmuBatch`.
    pub dma_reads: nat,
    /// Total `INVPCID` instructions emitted across the entire trace.
    pub invpcid_log: Seq<InvpcidEvent>,
    /// Work units consumed by the most recent completed MMU hypercall.
    pub last_work_units: u32,
    /// `INVPCID` count emitted by the most recent completed MMU hypercall (`0` or `1`).
    pub last_invpcid_delta: nat,
    /// `MmuProgress` returned by the most recent completed MMU hypercall.
    pub last_progress: MmuProgress,
    /// Whether the most recent `MmuUnmap`/`MmuBatch` call cleared/changed any present leaf.
    pub last_cleared_or_changed: bool,
    /// DMA read count performed by the most recent `MmuBatch` call (`0` or `1`).
    pub last_batch_dma_reads: nat,
    /// Last `BatchFinish` snapshot (for trace-level TOCTOU witness theorem).
    pub last_finished_ops: Seq<MmuOp>,
    pub last_finished_snapshot: Map<nat, u32>,
    pub last_finished_off: u32,
}

pub open spec fn all_frame_path_mem(
    asids: Map<u16, UserAsidTable>,
    p: (u16, nat, usize, usize, usize),
) -> bool {
    let (a, lvl, i4, i3, i2) = p;
    asids.contains_key(a)
        && ((lvl == 0 && i4 == 0 && i3 == 0 && i2 == 0)
            || frame_path_mem(asids[a], (lvl, i4, i3, i2)))
}

pub open spec fn total_frames_of(asids: Map<u16, UserAsidTable>) -> nat {
    MmuSystemState::all_frame_paths_ghost(asids).len()
}

pub open spec fn all_frames_synced(
    asids: Map<u16, UserAsidTable>,
    fs: Set<(u16, nat, usize, usize, usize)>,
) -> bool {
    forall|p: (u16, nat, usize, usize, usize)|
        #[trigger] fs.contains(p) <==> all_frame_path_mem(asids, p)
}

impl MmuSystemState {
    pub open spec fn all_frame_paths_ghost(
        asids: Map<u16, UserAsidTable>,
    ) -> Set<(u16, nat, usize, usize, usize)> {
        choose|fs: Set<(u16, nat, usize, usize, usize)>|
            #[trigger] all_frames_synced(asids, fs)
    }

    pub open spec fn all_frame_paths(
        asids: Map<u16, UserAsidTable>,
    ) -> Set<(u16, nat, usize, usize, usize)> {
        Self::all_frame_paths_ghost(asids)
    }

    pub open spec fn total_frames_of(asids: Map<u16, UserAsidTable>) -> nat {
        Self::all_frame_paths(asids).len()
    }

    pub open spec fn init(cfg: AgentConfig, shared_dma: Map<nat, u32>) -> MmuSystemState {
        MmuSystemState {
            cfg,
            asids: Map::empty(),
            quota_used: 0,
            shared_dma,
            batch: BatchPhase::Idle,
            dma_reads: 0,
            invpcid_log: Seq::empty(),
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: 0 },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            last_finished_ops: Seq::empty(),
            last_finished_snapshot: Map::empty(),
            last_finished_off: 0,
        }
    }

    pub open spec fn quota_remaining(self) -> nat {
        if self.quota_used <= self.cfg.pt_quota_limit {
            (self.cfg.pt_quota_limit - self.quota_used) as nat
        } else {
            0
        }
    }

    pub open spec fn active_batch_wf(self) -> bool {
        match self.batch {
            BatchPhase::Idle => true,
            BatchPhase::ActiveBatch {
                caller_pid,
                asid,
                batch_dma_off,
                count,
                priv_buf,
                dma_snapshot,
                next_idx,
                needs_invpcid: _,
                stopped,
                committed_ops,
            } => {
                caller_pid == self.cfg.partition_id
                    && 1 <= asid <= MAX_USER_ASIDS
                    && validate_batch_staging(batch_dma_off, count)
                    && count >= 1
                    && priv_buf.len() == count as nat
                    && priv_buf == copy_mmu_ops(dma_snapshot, batch_dma_off, count)
                    && next_idx <= count as nat
                    && committed_ops.len() == next_idx
                    && (forall|k: int| 0 <= k < next_idx as int ==> (
                        #[trigger] committed_ops[k] == priv_buf[k]
                            && committed_ops[k] == decode_mmu_op_at(dma_snapshot, batch_dma_off, k as nat)
                            && mmu_op_validate(committed_ops[k]).is_some()
                    ))
                    && (stopped.is_some() ==> stopped != Some(HvStatus::Ok))
            }
        }
    }

    pub open spec fn wf(self) -> bool {
        self.cfg.wf()
            && (forall|a: u16| #[trigger] self.asids.contains_key(a) ==> (
                1 <= a <= MAX_USER_ASIDS
                    && self.asids[a].wf_for(self.cfg, false)
            ))
            && (exists|fs: Set<(u16, nat, usize, usize, usize)>|
                #[trigger] all_frames_synced(self.asids, fs))
            && self.quota_used == Self::total_frames_of(self.asids)
            && self.quota_used <= self.cfg.pt_quota_limit
            && self.last_work_units <= MMU_WORK_BUDGET
            && self.last_invpcid_delta <= 1
            && self.last_batch_dma_reads <= 1
            && all_invpcid_confined(self.invpcid_log)
            && self.active_batch_wf()
            && (forall|k: int| 0 <= k < self.last_finished_ops.len() as int ==> (
                #[trigger] self.last_finished_ops[k]
                    == decode_mmu_op_at(self.last_finished_snapshot, self.last_finished_off, k as nat)
                    && mmu_op_validate(self.last_finished_ops[k]).is_some()
            ))
    }
}

/// Non-DMA projection of `MmuSystemState` (used to state TOCTOU non-interference).
pub open spec fn same_non_dma_state(a: MmuSystemState, b: MmuSystemState) -> bool {
    a.cfg == b.cfg
        && a.asids == b.asids
        && a.quota_used == b.quota_used
        && a.batch == b.batch
        && a.dma_reads == b.dma_reads
        && a.invpcid_log == b.invpcid_log
        && a.last_work_units == b.last_work_units
        && a.last_invpcid_delta == b.last_invpcid_delta
        && a.last_progress == b.last_progress
        && a.last_cleared_or_changed == b.last_cleared_or_changed
        && a.last_batch_dma_reads == b.last_batch_dma_reads
        && a.last_finished_ops == b.last_finished_ops
        && a.last_finished_snapshot == b.last_finished_snapshot
        && a.last_finished_off == b.last_finished_off
}

pub open spec fn tagged_inter_mem(
    a: u16,
    t: UserAsidTable,
    p: (u16, nat, usize, usize, usize),
) -> bool {
    p.0 == a && frame_path_mem(t, (p.1, p.2, p.3, p.4))
}

pub open spec fn tagged_inter_paths(
    a: u16,
    t: UserAsidTable,
) -> Set<(u16, nat, usize, usize, usize)> {
    tag_frame_set(a, t.frames)
}

pub open spec fn tag_frame_set(
    a: u16,
    s: Set<(nat, usize, usize, usize)>,
) -> Set<(u16, nat, usize, usize, usize)> {
    s.map(|q: (nat, usize, usize, usize)| (a, q.0, q.1, q.2, q.3))
}

proof fn lemma_tag_frame_set_len(a: u16, s: Set<(nat, usize, usize, usize)>)
    requires
    ensures
        tag_frame_set(a, s).len() == s.len(),
    decreases s.len(),
{
    if s.is_empty() {
        assert(tag_frame_set(a, s) =~= Set::empty());
    } else {
        let x = s.choose();
        let rest = s.remove(x);
        lemma_tag_frame_set_len(a, rest);
        let tx = (a, x.0, x.1, x.2, x.3);
        assert(!tag_frame_set(a, rest).contains(tx));
        assert(tag_frame_set(a, s) =~= tag_frame_set(a, rest).insert(tx));
    }
}

proof fn lemma_tagged_inter_len(a: u16, t: UserAsidTable)
    requires
    ensures
        tagged_inter_paths(a, t).len() == t.intermediate_frame_count(),
{
    lemma_tag_frame_set_len(a, t.frame_paths());
    assert(tagged_inter_paths(a, t) =~= tag_frame_set(a, t.frame_paths()));
}

proof fn lemma_asid_frames_le_total(asids: Map<u16, UserAsidTable>, a: u16)
    requires
        asids.contains_key(a),
        asids[a].frames_synced(),
        exists|fs: Set<(u16, nat, usize, usize, usize)>|
            #[trigger] all_frames_synced(asids, fs),
    ensures
        asids[a].intermediate_frame_count() <= MmuSystemState::total_frames_of(asids),
{
    let inter = tagged_inter_paths(a, asids[a]);
    lemma_tagged_inter_len(a, asids[a]);
    let all0 = MmuSystemState::all_frame_paths(asids);
    assert(inter.subset_of(all0)) by {
        assert forall|p: (u16, nat, usize, usize, usize)| inter.contains(p) implies all0.contains(p) by {
            assert(all_frames_synced(asids, all0));
            assert(all_frame_path_mem(asids, p));
            assert(all0.contains(p) <==> all_frame_path_mem(asids, p));
        };
    };
    vstd::set_lib::lemma_len_subset(inter, all0);
}

/// Frame-count delta when inserting or updating one ASID table in `asids`.
proof fn lemma_fold_insert_asid(
    asids: Map<u16, UserAsidTable>,
    a: u16,
    t: UserAsidTable,
)
    requires
        exists|fs: Set<(u16, nat, usize, usize, usize)>|
            #[trigger] all_frames_synced(asids, fs),
        t.frames_synced(),
        asids.contains_key(a) ==> asids[a].frames_synced(),
    ensures
        exists|fs: Set<(u16, nat, usize, usize, usize)>|
            #[trigger] all_frames_synced(asids.insert(a, t), fs),
        MmuSystemState::total_frames_of(asids.insert(a, t))
            == if asids.contains_key(a) {
                (MmuSystemState::total_frames_of(asids) - asids[a].intermediate_frame_count()
                    + t.intermediate_frame_count()) as nat
            } else {
                MmuSystemState::total_frames_of(asids) + 1 + t.intermediate_frame_count()
            },
{
    let root_p: (u16, nat, usize, usize, usize) = (a, 0nat, 0usize, 0usize, 0usize);
    let new_inter = tagged_inter_paths(a, t);
    lemma_tagged_inter_len(a, t);
    assert(!new_inter.contains(root_p));

    let all0 = MmuSystemState::all_frame_paths(asids);
    let all1 = MmuSystemState::all_frame_paths(asids.insert(a, t));

    if asids.contains_key(a) {
        let old_inter = tagged_inter_paths(a, asids[a]);
        lemma_tagged_inter_len(a, asids[a]);
        assert(old_inter.subset_of(all0)) by {
            assert forall|p: (u16, nat, usize, usize, usize)| old_inter.contains(p) implies all0.contains(p) by {
                assert(all_frame_path_mem(asids, p));
                assert(all_frames_synced(asids, all0));
            };
        };
        let rest = all0.difference(old_inter);
        assert(all0 =~= rest.union(old_inter));
        assert(rest.disjoint(old_inter));
        let target = rest.union(new_inter);
        assert(all_frames_synced(asids.insert(a, t), target)) by {
            assert forall|p: (u16, nat, usize, usize, usize)|
                #[trigger] target.contains(p) <==> all_frame_path_mem(asids.insert(a, t), p) by {
                assert(all0.contains(p) <==> all_frame_path_mem(asids, p));
                if p.0 == a {
                    let q = (p.1, p.2, p.3, p.4);
                    assert(new_inter.contains(p) <==> t.frames.contains(q)) by {
                        if new_inter.contains(p) {
                            let q0 = choose|q0: (nat, usize, usize, usize)|
                                #[trigger] t.frames.contains(q0) && (a, q0.0, q0.1, q0.2, q0.3) == p;
                            assert(q0 == q);
                        }
                        if t.frames.contains(q) {
                            assert((a, q.0, q.1, q.2, q.3) == p);
                        }
                    };
                    assert(old_inter.contains(p) <==> asids[a].frames.contains(q)) by {
                        if old_inter.contains(p) {
                            let q0 = choose|q0: (nat, usize, usize, usize)|
                                #[trigger] asids[a].frames.contains(q0) && (a, q0.0, q0.1, q0.2, q0.3) == p;
                            assert(q0 == q);
                        }
                        if asids[a].frames.contains(q) {
                            assert((a, q.0, q.1, q.2, q.3) == p);
                        }
                    };
                    assert(t.frames.contains(q) <==> frame_path_mem(t, q));
                    assert(asids[a].frames.contains(q) <==> frame_path_mem(asids[a], q));
                } else {
                    assert(!new_inter.contains(p));
                    assert(!old_inter.contains(p));
                    assert(asids.insert(a, t).contains_key(p.0) == asids.contains_key(p.0));
                }
            };
        };
        assert(all1 =~= target) by {
            assert(all_frames_synced(asids.insert(a, t), all1));
        };
        assert(rest.disjoint(new_inter)) by {
            assert forall|p: (u16, nat, usize, usize, usize)| !(rest.contains(p) && new_inter.contains(p)) by {
                if rest.contains(p) && new_inter.contains(p) {
                    assert(all0.contains(p));
                    assert(all0.contains(p) <==> all_frame_path_mem(asids, p));
                    let q0 = choose|q0: (nat, usize, usize, usize)|
                        #[trigger] t.frames.contains(q0) && (a, q0.0, q0.1, q0.2, q0.3) == p;
                    assert(p.0 == a);
                    assert(q0.0 == 1 || q0.0 == 2 || q0.0 == 3) by {
                        assert(t.frames.contains(q0) <==> frame_path_mem(t, q0));
                    };
                    assert(frame_path_mem(asids[a], q0));
                    assert(asids[a].frames.contains(q0));
                    assert(old_inter.contains(p));
                    assert(!rest.contains(p));
                    assert(false);
                }
            };
        };
        vstd::set_lib::lemma_set_disjoint_lens(rest, old_inter);
        vstd::set_lib::lemma_set_disjoint_lens(rest, new_inter);
    } else {
        let slice_a = new_inter.insert(root_p);
        assert(all0.disjoint(slice_a)) by {
            assert forall|p: (u16, nat, usize, usize, usize)| !(all0.contains(p) && slice_a.contains(p)) by {
                if all0.contains(p) && slice_a.contains(p) {
                    assert(all_frames_synced(asids, all0));
                    assert(p.0 == a);
                    assert(asids.contains_key(a));
                    assert(false);
                }
            };
        };
        let target = all0.union(slice_a);
        assert(all_frames_synced(asids.insert(a, t), target)) by {
            assert forall|p: (u16, nat, usize, usize, usize)|
                #[trigger] target.contains(p) <==> all_frame_path_mem(asids.insert(a, t), p) by {
                assert(all0.contains(p) <==> all_frame_path_mem(asids, p));
                if p.0 == a {
                    let q = (p.1, p.2, p.3, p.4);
                    assert(new_inter.contains(p) <==> t.frames.contains(q)) by {
                        if new_inter.contains(p) {
                            let q0 = choose|q0: (nat, usize, usize, usize)|
                                #[trigger] t.frames.contains(q0) && (a, q0.0, q0.1, q0.2, q0.3) == p;
                            assert(q0 == q);
                        }
                        if t.frames.contains(q) {
                            assert((a, q.0, q.1, q.2, q.3) == p);
                        }
                    };
                    assert(t.frames.contains(q) <==> frame_path_mem(t, q));
                } else {
                    assert(!slice_a.contains(p));
                    assert(asids.insert(a, t).contains_key(p.0) == asids.contains_key(p.0));
                }
            };
        };
        assert(all1 =~= target) by {
            assert(all_frames_synced(asids.insert(a, t), all1));
        };
        vstd::set_lib::lemma_set_disjoint_lens(all0, slice_a);
    }
}

proof fn lemma_map_4k_frame_count_and_wf(
    t: UserAsidTable,
    cfg: AgentConfig,
    vaddr: u64,
    leaf: LeafEntry,
    quota_rem: nat,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(vaddr),
        leaf.wf_for(cfg),
    ensures
        ({
            let (t2, cost, st) = t.map_4k(vaddr, leaf, quota_rem);
            t2.wf_for(cfg, false)
                && cost <= 3
                && (st == HvStatus::Ok ==> (
                    cost <= quota_rem
                        && t2.intermediate_frame_count() == t.intermediate_frame_count() + cost
                        && t2.lookup(vaddr) == Some(leaf)
                ))
                && (st != HvStatus::Ok ==> t2 == t && cost == 0)
        }),
{
    lemma_user_va_indices_bounded(vaddr);
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    let cost = t.map_alloc_cost(vaddr);
    if cost > quota_rem {
        return;
    }
    let pdpt = if t.pdpts.contains_key(i4) { t.pdpts[i4] } else { empty_pdpt() };
    let pd = if pdpt.pds.contains_key(i3) { pdpt.pds[i3] } else { empty_pd() };
    let pt = if pd.pts.contains_key(i2) { pd.pts[i2] } else { empty_pt() };
    let pt2 = PtTable { leaves: pt.leaves.insert(i1, leaf), bad: pt.bad };
    let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
    let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
    let new_frames = t.frames
        .insert((1nat, i4, 0usize, 0usize))
        .insert((2nat, i4, i3, 0usize))
        .insert((3nat, i4, i3, i2));
    let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: new_frames };

    let fp0 = t.frame_paths();
    let fp1 = t2.frame_paths();
    let p1: (nat, usize, usize, usize) = (1nat, i4, 0usize, 0usize);
    let p2: (nat, usize, usize, usize) = (2nat, i4, i3, 0usize);
    let p3: (nat, usize, usize, usize) = (3nat, i4, i3, i2);

    if !t.pdpts.contains_key(i4) {
        assert(!fp0.contains(p1) && !fp0.contains(p2) && !fp0.contains(p3));
        assert(fp1 =~= fp0.insert(p1).insert(p2).insert(p3));
    } else if !t.pdpts[i4].pds.contains_key(i3) {
        assert(!fp0.contains(p2) && !fp0.contains(p3));
        assert(fp1 =~= fp0.insert(p2).insert(p3));
    } else if !t.pdpts[i4].pds[i3].pts.contains_key(i2) {
        assert(!fp0.contains(p3));
        assert(fp1 =~= fp0.insert(p3));
    } else {
        assert(fp1 =~= fp0);
    }

    assert(!pt2.is_empty()) by { assert(pt2.leaves.contains_key(i1)); };
    assert(!pd2.is_empty()) by { assert(pd2.pts.contains_key(i2)); };
    assert(!pdpt2.is_empty()) by { assert(pdpt2.pds.contains_key(i3)); };
    assert(t2.frames_synced()) by {
        assert forall|p: (nat, usize, usize, usize)| #[trigger] t2.frames.contains(p) <==> frame_path_mem(t2, p) by {
            assert(t.frames.contains(p) <==> frame_path_mem(t, p));
        };
    };
    assert(t2.wf_for(cfg, false));
    assert(t2.lookup(vaddr) == Some(leaf));
}

proof fn lemma_protect_4k_frame_count_and_wf(
    t: UserAsidTable,
    cfg: AgentConfig,
    vaddr: u64,
    expected_gpa: u64,
    prot_bits: u32,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(vaddr),
        is_valid_user_prot(prot_bits),
    ensures
        ({
            let (t2, changed, st) = t.protect_4k(vaddr, expected_gpa, prot_bits);
            t2.wf_for(cfg, false)
                && t2.intermediate_frame_count() == t.intermediate_frame_count()
                && (st != HvStatus::Ok ==> t2 == t && !changed)
                && (!changed ==> t2 == t)
        }),
{
    lemma_user_va_indices_bounded(vaddr);
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    match t.lookup(vaddr) {
        None => {},
        Some(old) => {
            if old.gpa != expected_gpa || old.prot_bits == prot_bits {
                return;
            }
            let pdpt = t.pdpts[i4];
            let pd = pdpt.pds[i3];
            let pt = pd.pts[i2];
            let new_leaf = LeafEntry { gpa: old.gpa, prot_bits };
            let pt2 = PtTable { leaves: pt.leaves.insert(i1, new_leaf), bad: pt.bad };
            let pd2 = PdTable { pts: pd.pts.insert(i2, pt2), bad: pd.bad };
            let pdpt2 = PdptTable { pds: pdpt.pds.insert(i3, pd2), bad: pdpt.bad };
            let t2 = UserAsidTable { pdpts: t.pdpts.insert(i4, pdpt2), bad: t.bad, frames: t.frames };
            assert(t2.frames_synced()) by {
                assert forall|p: (nat, usize, usize, usize)| #[trigger] t2.frames.contains(p) <==> frame_path_mem(t2, p) by {
                    assert(t.frames.contains(p) <==> frame_path_mem(t, p));
                };
            };
            assert(!pt2.is_empty()) by { assert(pt2.leaves.contains_key(i1)); };
            assert(!pd2.is_empty()) by { assert(pd2.pts.contains_key(i2)); };
            assert(!pdpt2.is_empty()) by { assert(pdpt2.pds.contains_key(i3)); };
            assert(t2.wf_for(cfg, false));
        }
    }
}

proof fn lemma_reclaim_empty_path_frame_count(
    t: UserAsidTable,
    i4: usize,
    i3: usize,
    i2: usize,
)
    requires
        t.frames_synced(),
    ensures
        ({
            let (t2, freed) = t.reclaim_empty_path(i4, i3, i2);
t2.intermediate_frame_count() + freed == t.intermediate_frame_count()
        }),
{
    if !t.pdpts.contains_key(i4) {
        return;
    }
    let pdpt = t.pdpts[i4];
    if !pdpt.pds.contains_key(i3) {
        return;
    }
    let pd = pdpt.pds[i3];
    if !pd.pts.contains_key(i2) || !pd.pts[i2].is_empty() {
        return;
    }
    let fp0 = t.frame_paths();
    let p1: (nat, usize, usize, usize) = (1nat, i4, 0usize, 0usize);
    let p2: (nat, usize, usize, usize) = (2nat, i4, i3, 0usize);
    let p3: (nat, usize, usize, usize) = (3nat, i4, i3, i2);
    assert(fp0.contains(p1) && fp0.contains(p2) && fp0.contains(p3));

    let pd2 = PdTable { pts: pd.pts.remove(i2), bad: pd.bad };
    let (t2, _freed) = t.reclaim_empty_path(i4, i3, i2);
    let fp1 = t2.frame_paths();
    if !pd2.is_empty() {
        assert(fp1 =~= fp0.remove(p3));
    } else {
        let pdpt2 = PdptTable { pds: pdpt.pds.remove(i3), bad: pdpt.bad };
        if !pdpt2.is_empty() {
            assert(fp1 =~= fp0.remove(p3).remove(p2));
        } else {
            assert(fp1 =~= fp0.remove(p3).remove(p2).remove(p1));
        }
    }
}

proof fn lemma_clear_leaf_raw_frame_count(
    t: UserAsidTable,
    i4: usize,
    i3: usize,
    i2: usize,
    i1: usize,
)
    requires
    ensures
        t.clear_leaf_raw(i4, i3, i2, i1).0.frame_paths() =~= t.frame_paths(),
        t.clear_leaf_raw(i4, i3, i2, i1).0.intermediate_frame_count()
            == t.intermediate_frame_count(),
{
    assert(t.clear_leaf_raw(i4, i3, i2, i1).0.frame_paths() =~= t.frame_paths());
}

proof fn lemma_unmap_loop_frame_count(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    vaddr: u64,
    end_vaddr: u64,
    rem_budget: u32,
    spent: u32,
    freed: nat,
    cleared: bool,
    pend: Option<(usize, usize, usize)>,
)
    requires
        unmap_pend_inv(t, cfg, allow_bad, pend),
        (vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        (spent as nat) + (rem_budget as nat) <= MMU_WORK_BUDGET as nat,
    ensures
        ({
            let r = unmap_loop(t, vaddr, end_vaddr, rem_budget, spent, freed, cleared, pend);
            r.table.intermediate_frame_count() + (r.freed_frames - freed)
                == t.intermediate_frame_count()
                && r.freed_frames >= freed
        }),
    decreases rem_budget,
{
    if vaddr >= end_vaddr || rem_budget == 0 {
        match pend {
            None => {},
            Some((ri4, ri3, ri2)) => {
                lemma_reclaim_empty_path_frame_count(t, ri4, ri3, ri2);
            }
        }
        return;
    }
    let (t_cur, f_cur, pend_cur) = match pend {
        None => (t, freed, None),
        Some((ri4, ri3, ri2)) => {
            if pml4_index(vaddr) != ri4 || pdpt_index(vaddr) != ri3 || pd_index(vaddr) != ri2 {
                lemma_reclaim_empty_path_frame_count(t, ri4, ri3, ri2);
                lemma_reclaim_empty_path_restores_wf(t, cfg, allow_bad, ri4, ri3, ri2);
                let (tr, fr) = t.reclaim_empty_path(ri4, ri3, ri2);
                (tr, freed + fr, None)
            } else {
                (t, freed, Some((ri4, ri3, ri2)))
            }
        }
    };
    match unmap_probe(t_cur, vaddr, end_vaddr) {
        UnmapProbe::MidError => {
            match pend_cur {
                None => {},
                Some((ri4, ri3, ri2)) => {
                    lemma_reclaim_empty_path_frame_count(t_cur, ri4, ri3, ri2);
                }
            }
        }
        UnmapProbe::SkipHole { next_vaddr, span } => {
            lemma_next_boundary_progress(vaddr, end_vaddr, span);
            lemma_unmap_loop_frame_count(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::EmptyLeaf { next_vaddr } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            lemma_unmap_loop_frame_count(
                t_cur, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, cleared, pend_cur,
            );
        }
        UnmapProbe::ClearLeaf { next_vaddr, i4, i3, i2, i1 } => {
            lemma_add_page_size_aligned(vaddr, end_vaddr);
            lemma_clear_leaf_raw_frame_count(t_cur, i4, i3, i2, i1);
            let (t_cleared, _) = t_cur.clear_leaf_raw(i4, i3, i2, i1);
            match pend_cur {
                None => lemma_clear_leaf_raw_preserves_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1),
                Some((ri4, ri3, ri2)) => {
                    assert(i4 == ri4 && i3 == ri3 && i2 == ri2);
                    lemma_clear_leaf_raw_keeps_wf_during(t_cur, cfg, allow_bad, i4, i3, i2, i1);
                }
            }
            lemma_unmap_loop_frame_count(
                t_cleared, cfg, allow_bad, next_vaddr, end_vaddr,
                (rem_budget - 1) as u32, (spent + 1) as u32, f_cur, true, Some((i4, i3, i2)),
            );
        }
    }
}

proof fn lemma_unmap_4k_frame_count_and_wf(
    t: UserAsidTable,
    cfg: AgentConfig,
    vaddr: u64,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(vaddr),
    ensures
        ({
            let (t2, freed, cleared, st) = t.unmap_4k(vaddr);
            t2.wf_for(cfg, false)
                && st == HvStatus::Ok
                && freed <= 3
                && t2.intermediate_frame_count() + freed == t.intermediate_frame_count()
                && (cleared == t.lookup(vaddr).is_some())
                && (!cleared ==> t2 == t && freed == 0)
                && t2.lookup(vaddr).is_none()
        }),
{
    lemma_user_va_indices_bounded(vaddr);
    let i4 = pml4_index(vaddr);
    let i3 = pdpt_index(vaddr);
    let i2 = pd_index(vaddr);
    let i1 = pt_index(vaddr);
    if !t.pdpts.contains_key(i4) { return; }
    let pdpt = t.pdpts[i4];
    if !pdpt.pds.contains_key(i3) { return; }
    let pd = pdpt.pds[i3];
    if !pd.pts.contains_key(i2) { return; }
    let pt = pd.pts[i2];
    if !pt.leaves.contains_key(i1) { return; }
    lemma_clear_leaf_raw_preserves_wf_during(t, cfg, false, i4, i3, i2, i1);
    lemma_clear_leaf_raw_frame_count(t, i4, i3, i2, i1);
    let (t1, _) = t.clear_leaf_raw(i4, i3, i2, i1);
    lemma_reclaim_empty_path_restores_wf(t1, cfg, false, i4, i3, i2);
    lemma_reclaim_empty_path_frame_count(t1, i4, i3, i2);
}

// ---------------------------------------------------------------------------
// 7. Single `enum Step`, `step_enabled`, `step_apply`, `next`, `reachable`
// ---------------------------------------------------------------------------

pub enum Step {
    MmuMap { caller_pid: u16, asid: u16, vaddr: u64, gpa: u64, prot_bits: u32 },
    MmuUnmap { caller_pid: u16, asid: u16, vaddr: u64, len: u64, budget: u32 },
    BatchBeginCopy { caller_pid: u16, asid: u16, batch_dma_off: u32, count: u16 },
    BatchCopyError { caller_pid: u16, asid: u16, batch_dma_off: u32, count: u16, err: HvStatus },
    BatchExecOp,
    BatchFinish,
    HostileDmaMutate { new_dma: Map<nat, u32> },
}

pub open spec fn validate_caller_and_asid(cfg: AgentConfig, caller_pid: u16, asid: u16) -> HvStatus {
    if caller_pid == 0 {
        HvStatus::Eperm
    } else if caller_pid != cfg.partition_id {
        HvStatus::Einval
    } else if asid == KERNEL_ASID || asid > MAX_USER_ASIDS {
        HvStatus::Einval
    } else {
        HvStatus::Ok
    }
}

pub open spec fn exec_map_on_system(
    asids: Map<u16, UserAsidTable>,
    quota_used: nat,
    cfg: AgentConfig,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> (Map<u16, UserAsidTable>, nat, HvStatus) {
    if !is_valid_user_va_4k(vaddr)
        || !cfg.is_valid_user_untyped_gpa(gpa)
        || !is_valid_user_prot(prot_bits)
    {
        (asids, quota_used, HvStatus::Einval)
    } else {
        let leaf = LeafEntry { gpa, prot_bits };
        let q_rem = if quota_used <= cfg.pt_quota_limit { (cfg.pt_quota_limit - quota_used) as nat } else { 0 };
        if asids.contains_key(asid) {
            let (t2, cost, st) = asids[asid].map_4k(vaddr, leaf, q_rem);
            if st == HvStatus::Ok {
                (asids.insert(asid, t2), quota_used + cost, HvStatus::Ok)
            } else {
                (asids, quota_used, st)
            }
        } else if q_rem < 1 {
            (asids, quota_used, HvStatus::Enomem)
        } else {
            // Lazy `PML4` root allocation (rolled back cleanly on `map_4k` failure!).
            let (t2, cost, st) = empty_asid_table().map_4k(vaddr, leaf, (q_rem - 1) as nat);
            if st == HvStatus::Ok {
                (asids.insert(asid, t2), quota_used + 1 + cost, HvStatus::Ok)
            } else {
                (asids, quota_used, st)
            }
        }
    }
}

pub open spec fn exec_batch_op_on_system(
    asids: Map<u16, UserAsidTable>,
    quota_used: nat,
    cfg: AgentConfig,
    asid: u16,
    op: MmuOp,
) -> (Map<u16, UserAsidTable>, nat, bool, HvStatus) {
    match mmu_op_validate(op) {
        None => (asids, quota_used, false, HvStatus::Einval),
        Some((kind, prot)) => match kind {
            MmuOpKind::Map => {
                let (a2, q2, st) = exec_map_on_system(asids, quota_used, cfg, asid, op.vaddr, op.gpa, prot);
                (a2, q2, st == HvStatus::Ok, st)
            }
            MmuOpKind::Unmap => {
                if !asids.contains_key(asid) {
                    (asids, quota_used, false, HvStatus::Ok)
                } else {
                    let (t2, freed, cleared, st) = asids[asid].unmap_4k(op.vaddr);
                    if st == HvStatus::Ok {
                        let q2 = if freed <= quota_used { (quota_used - freed) as nat } else { 0 };
                        (asids.insert(asid, t2), q2, cleared, HvStatus::Ok)
                    } else {
                        (asids, quota_used, false, st)
                    }
                }
            }
            MmuOpKind::Protect => {
                if !cfg.is_valid_user_untyped_gpa(op.gpa) || !is_valid_user_prot(prot) {
                    (asids, quota_used, false, HvStatus::Einval)
                } else if !asids.contains_key(asid) {
                    (asids, quota_used, false, HvStatus::Einval)
                } else {
                    let (t2, changed, st) = asids[asid].protect_4k(op.vaddr, op.gpa, prot);
                    if st == HvStatus::Ok {
                        (asids.insert(asid, t2), quota_used, changed, HvStatus::Ok)
                    } else {
                        (asids, quota_used, false, st)
                    }
                }
            }
        },
    }
}

pub open spec fn step_enabled(s: MmuSystemState, step: Step) -> bool {
    match step {
        Step::MmuMap { .. } | Step::MmuUnmap { .. }
        | Step::BatchBeginCopy { .. } | Step::BatchCopyError { .. } => {
            s.batch is Idle
        }
        Step::BatchExecOp => {
            match s.batch {
                BatchPhase::ActiveBatch { count, next_idx, stopped, .. } => {
                    next_idx < count as nat && stopped.is_none()
                }
                BatchPhase::Idle => false,
            }
        }
        Step::BatchFinish => {
            match s.batch {
                BatchPhase::ActiveBatch { count, next_idx, stopped, .. } => {
                    next_idx == count as nat || stopped.is_some()
                }
                BatchPhase::Idle => false,
            }
        }
        Step::HostileDmaMutate { .. } => true,
    }
}

pub open spec fn step_mmu_map(
    s: MmuSystemState,
    caller_pid: u16,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
) -> MmuSystemState {
    let pre = validate_caller_and_asid(s.cfg, caller_pid, asid);
    if pre != HvStatus::Ok {
        MmuSystemState {
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress { done: 0, status: pre, resume_vaddr: 0 },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            ..s
        }
    } else {
        let (a2, q2, st) = exec_map_on_system(s.asids, s.quota_used, s.cfg, asid, vaddr, gpa, prot_bits);
        if st == HvStatus::Ok {
            let ev = InvpcidEvent {
                caller_pid,
                expected_asid: asid,
                kind: InvpcidKind::IndividualAddress,
                desc: InvpcidDescriptor { pcid: asid as u64, vaddr },
            };
            MmuSystemState {
                asids: a2,
                quota_used: q2,
                invpcid_log: s.invpcid_log.push(ev),
                last_work_units: 1,
                last_invpcid_delta: 1,
                last_progress: MmuProgress { done: 1, status: HvStatus::Ok, resume_vaddr: 0 },
                last_cleared_or_changed: true,
                last_batch_dma_reads: 0,
                ..s
            }
        } else {
            MmuSystemState {
                last_work_units: 0,
                last_invpcid_delta: 0,
                last_progress: MmuProgress { done: 0, status: st, resume_vaddr: 0 },
                last_cleared_or_changed: false,
                last_batch_dma_reads: 0,
                ..s
            }
        }
    }
}

pub open spec fn step_mmu_unmap(
    s: MmuSystemState,
    caller_pid: u16,
    asid: u16,
    vaddr: u64,
    len: u64,
    budget: u32,
) -> MmuSystemState {
    let pre = validate_caller_and_asid(s.cfg, caller_pid, asid);
    if pre != HvStatus::Ok {
        MmuSystemState {
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress { done: 0, status: pre, resume_vaddr: 0 },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            ..s
        }
    } else if !is_valid_user_va_4k(vaddr)
        || (len & ((PAGE_SIZE - 1) as u64)) != 0
        || (vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat
    {
        MmuSystemState {
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            ..s
        }
    } else if len == 0 {
        MmuSystemState {
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: vaddr },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            ..s
        }
    } else if !s.asids.contains_key(asid) {
        MmuSystemState {
            last_work_units: 0,
            last_invpcid_delta: 0,
            last_progress: MmuProgress {
                done: 0,
                status: HvStatus::Ok,
                resume_vaddr: (vaddr + len) as u64,
            },
            last_cleared_or_changed: false,
            last_batch_dma_reads: 0,
            ..s
        }
    } else {
        let r = unmap_range_bounded(s.asids[asid], vaddr, len, budget);
        let q2 = if r.freed_frames <= s.quota_used { (s.quota_used - r.freed_frames) as nat } else { 0 };
        let new_log = if r.cleared_any {
            s.invpcid_log.push(InvpcidEvent {
                caller_pid,
                expected_asid: asid,
                kind: InvpcidKind::SingleContext,
                desc: InvpcidDescriptor { pcid: asid as u64, vaddr: 0 },
            })
        } else {
            s.invpcid_log
        };
        let delta: nat = if r.cleared_any { 1 } else { 0 };
        MmuSystemState {
            asids: s.asids.insert(asid, r.table),
            quota_used: q2,
            invpcid_log: new_log,
            last_work_units: r.work_spent,
            last_invpcid_delta: delta,
            last_progress: r.progress,
            last_cleared_or_changed: r.cleared_any,
            last_batch_dma_reads: 0,
            ..s
        }
    }
}

pub open spec fn step_apply(s: MmuSystemState, step: Step) -> MmuSystemState {
    match step {
        Step::MmuMap { caller_pid, asid, vaddr, gpa, prot_bits } => {
            step_mmu_map(s, caller_pid, asid, vaddr, gpa, prot_bits)
        }
        Step::MmuUnmap { caller_pid, asid, vaddr, len, budget } => {
            step_mmu_unmap(s, caller_pid, asid, vaddr, len, budget)
        }
        Step::BatchBeginCopy { caller_pid, asid, batch_dma_off, count } => {
            let pre = validate_caller_and_asid(s.cfg, caller_pid, asid);
            if pre != HvStatus::Ok {
                MmuSystemState {
                    last_work_units: 0,
                    last_invpcid_delta: 0,
                    last_progress: MmuProgress { done: 0, status: pre, resume_vaddr: 0 },
                    last_cleared_or_changed: false,
                    last_batch_dma_reads: 0,
                    ..s
                }
            } else if !validate_batch_staging(batch_dma_off, count) {
                MmuSystemState {
                    last_work_units: 0,
                    last_invpcid_delta: 0,
                    last_progress: MmuProgress { done: 0, status: HvStatus::Einval, resume_vaddr: 0 },
                    last_cleared_or_changed: false,
                    last_batch_dma_reads: 0,
                    ..s
                }
            } else if count == 0 {
                MmuSystemState {
                    last_work_units: 0,
                    last_invpcid_delta: 0,
                    last_progress: MmuProgress { done: 0, status: HvStatus::Ok, resume_vaddr: 0 },
                    last_cleared_or_changed: false,
                    last_batch_dma_reads: 0,
                    last_finished_ops: Seq::empty(),
                    last_finished_snapshot: s.shared_dma,
                    last_finished_off: batch_dma_off,
                    ..s
                }
            } else {
                // Single-pass copy into private Ring-0 buffer `priv_buf`.
                let priv_buf = copy_mmu_ops(s.shared_dma, batch_dma_off, count);
                MmuSystemState {
                    batch: BatchPhase::ActiveBatch {
                        caller_pid,
                        asid,
                        batch_dma_off,
                        count,
                        priv_buf,
                        dma_snapshot: s.shared_dma,
                        next_idx: 0,
                        needs_invpcid: false,
                        stopped: None,
                        committed_ops: Seq::empty(),
                    },
                    dma_reads: s.dma_reads + 1,
                    last_batch_dma_reads: 1,
                    ..s
                }
            }
        }
        Step::BatchCopyError { caller_pid, asid, batch_dma_off, count, err } => {
            let pre = validate_caller_and_asid(s.cfg, caller_pid, asid);
            let out_err = if pre != HvStatus::Ok {
                pre
            } else if !validate_batch_staging(batch_dma_off, count) {
                HvStatus::Einval
            } else if err == HvStatus::Ok {
                HvStatus::Efault
            } else {
                err
            };
            MmuSystemState {
                last_work_units: 0,
                last_invpcid_delta: 0,
                last_progress: MmuProgress { done: 0, status: out_err, resume_vaddr: 0 },
                last_cleared_or_changed: false,
                last_batch_dma_reads: if pre == HvStatus::Ok
                    && validate_batch_staging(batch_dma_off, count)
                    && count > 0 { 1 } else { 0 },
                ..s
            }
        }
        Step::BatchExecOp => {
            match s.batch {
                BatchPhase::Idle => s,
                BatchPhase::ActiveBatch {
                    caller_pid,
                    asid,
                    batch_dma_off,
                    count,
                    priv_buf,
                    dma_snapshot,
                    next_idx,
                    needs_invpcid,
                    stopped,
                    committed_ops,
                } => {
                    // Reads STRICTLY from `priv_buf[next_idx]`; NEVER touches `s.shared_dma`!
                    let op = priv_buf[next_idx as int];
                    let (a2, q2, changed, st) =
                        exec_batch_op_on_system(s.asids, s.quota_used, s.cfg, asid, op);
                    if st == HvStatus::Ok {
                        MmuSystemState {
                            asids: a2,
                            quota_used: q2,
                            batch: BatchPhase::ActiveBatch {
                                caller_pid,
                                asid,
                                batch_dma_off,
                                count,
                                priv_buf,
                                dma_snapshot,
                                next_idx: next_idx + 1,
                                needs_invpcid: needs_invpcid || changed,
                                stopped,
                                committed_ops: committed_ops.push(op),
                            },
                            ..s
                        }
                    } else {
                        MmuSystemState {
                            batch: BatchPhase::ActiveBatch {
                                caller_pid,
                                asid,
                                batch_dma_off,
                                count,
                                priv_buf,
                                dma_snapshot,
                                next_idx,
                                needs_invpcid,
                                stopped: Some(st),
                                committed_ops,
                            },
                            ..s
                        }
                    }
                }
            }
        }
        Step::BatchFinish => {
            match s.batch {
                BatchPhase::Idle => s,
                BatchPhase::ActiveBatch {
                    caller_pid,
                    asid,
                    batch_dma_off,
                    count: _,
                    priv_buf: _,
                    dma_snapshot,
                    next_idx,
                    needs_invpcid,
                    stopped,
                    committed_ops,
                } => {
                    let st = match stopped {
                        None => HvStatus::Ok,
                        Some(e) => e,
                    };
                    let new_log = if needs_invpcid {
                        s.invpcid_log.push(InvpcidEvent {
                            caller_pid,
                            expected_asid: asid,
                            kind: InvpcidKind::SingleContext,
                            desc: InvpcidDescriptor { pcid: asid as u64, vaddr: 0 },
                        })
                    } else {
                        s.invpcid_log
                    };
                    let delta: nat = if needs_invpcid { 1 } else { 0 };
                    MmuSystemState {
                        batch: BatchPhase::Idle,
                        invpcid_log: new_log,
                        last_work_units: next_idx as u32,
                        last_invpcid_delta: delta,
                        last_progress: MmuProgress {
                            done: next_idx as u32,
                            status: st,
                            resume_vaddr: 0,
                        },
                        last_cleared_or_changed: needs_invpcid,
                        last_finished_ops: committed_ops,
                        last_finished_snapshot: dma_snapshot,
                        last_finished_off: batch_dma_off,
                        ..s
                    }
                }
            }
        }
        Step::HostileDmaMutate { new_dma } => {
            MmuSystemState {
                shared_dma: new_dma,
                ..s
            }
        }
    }
}

pub open spec fn next(s: MmuSystemState, s2: MmuSystemState) -> bool {
    exists|step: Step| step_enabled(s, step) && s2 == step_apply(s, step)
}

pub open spec fn reachable_in(cfg: AgentConfig, s: MmuSystemState, n: nat) -> bool
    decreases n,
{
    if n == 0 {
        exists|dma0: Map<nat, u32>| cfg.wf() && s == MmuSystemState::init(cfg, dma0)
    } else {
        exists|prev: MmuSystemState| reachable_in(cfg, prev, (n - 1) as nat) && next(prev, s)
    }
}

pub open spec fn reachable(cfg: AgentConfig, s: MmuSystemState) -> bool {
    exists|n: nat| reachable_in(cfg, s, n)
}

// ---------------------------------------------------------------------------
// 8. Inductive preservation (`lemma_step_preserves_wf`, `lemma_next_preserves_wf`)
// ---------------------------------------------------------------------------

proof fn lemma_exec_map_preserves_wf(
    asids: Map<u16, UserAsidTable>,
    quota_used: nat,
    cfg: AgentConfig,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
)
    requires
        cfg.wf(),
        forall|a: u16| #[trigger] asids.contains_key(a) ==> (
            1 <= a <= MAX_USER_ASIDS && asids[a].wf_for(cfg, false)
        ),
        exists|fs: Set<(u16, nat, usize, usize, usize)>|
            #[trigger] all_frames_synced(asids, fs),
        quota_used == MmuSystemState::total_frames_of(asids),
        quota_used <= cfg.pt_quota_limit,
        1 <= asid <= MAX_USER_ASIDS,
    ensures
        ({
            let (a2, q2, st) = exec_map_on_system(asids, quota_used, cfg, asid, vaddr, gpa, prot_bits);
            (forall|a: u16| #[trigger] a2.contains_key(a) ==> (
                    1 <= a <= MAX_USER_ASIDS && a2[a].wf_for(cfg, false)
                ))
                && (exists|fs: Set<(u16, nat, usize, usize, usize)>|
                    #[trigger] all_frames_synced(a2, fs))
                && q2 == MmuSystemState::total_frames_of(a2)
                && q2 <= cfg.pt_quota_limit
                && (st != HvStatus::Ok ==> a2 == asids && q2 == quota_used)
        }),
{
    if !is_valid_user_va_4k(vaddr)
        || !cfg.is_valid_user_untyped_gpa(gpa)
        || !is_valid_user_prot(prot_bits)
    {
        return;
    }
    let leaf = LeafEntry { gpa, prot_bits };
    let q_rem = (cfg.pt_quota_limit - quota_used) as nat;
    if asids.contains_key(asid) {
        lemma_map_4k_frame_count_and_wf(asids[asid], cfg, vaddr, leaf, q_rem);
        let (t2, cost, st) = asids[asid].map_4k(vaddr, leaf, q_rem);
        if st == HvStatus::Ok {
            lemma_asid_frames_le_total(asids, asid);
            lemma_fold_insert_asid(asids, asid, t2);
        }
    } else if q_rem >= 1 {
        let emp = empty_asid_table();
        assert(emp.frames_synced());
        assert(emp.wf_for(cfg, false));
        assert(emp.intermediate_frame_count() == 0) by {
            assert(emp.frames == Set::<(nat, usize, usize, usize)>::empty());
        };
        lemma_map_4k_frame_count_and_wf(emp, cfg, vaddr, leaf, (q_rem - 1) as nat);
        let (t2, cost, st) = emp.map_4k(vaddr, leaf, (q_rem - 1) as nat);
        if st == HvStatus::Ok {
            lemma_fold_insert_asid(asids, asid, t2);
        }
    }
}

proof fn lemma_step_preserves_wf(s: MmuSystemState, step: Step)
    requires
        s.wf(),
        step_enabled(s, step),
    ensures
        step_apply(s, step).wf(),
{
    let s2 = step_apply(s, step);
    match step {
        Step::MmuMap { caller_pid, asid, vaddr, gpa, prot_bits } => {
            if validate_caller_and_asid(s.cfg, caller_pid, asid) == HvStatus::Ok {
                lemma_exec_map_preserves_wf(s.asids, s.quota_used, s.cfg, asid, vaddr, gpa, prot_bits);
                lemma_valid_pcid_mask(asid);
                if is_valid_user_va_4k(vaddr) {
                    lemma_user_va_is_canonical(vaddr);
                }
            }
            assert(s2.wf());
        }
        Step::MmuUnmap { caller_pid, asid, vaddr, len, budget } => {
            if validate_caller_and_asid(s.cfg, caller_pid, asid) == HvStatus::Ok
                && is_valid_user_va_4k(vaddr)
                && (len & ((PAGE_SIZE - 1) as u64)) == 0
                && (vaddr as nat) + (len as nat) <= USER_VA_LIMIT as nat
                && len > 0
                && s.asids.contains_key(asid)
            {
                let end_vaddr = (vaddr + len) as u64;
                assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
                    requires
                        (vaddr & 0xFFFu64) == 0,
                        (len & 0xFFFu64) == 0,
                        end_vaddr == add(vaddr, len);
                let max_units = min_u32(budget, MMU_WORK_BUDGET);
                lemma_unmap_loop_contract(
                    s.asids[asid], s.cfg, false, vaddr, end_vaddr, max_units, 0, 0, false, None,
                );
                lemma_unmap_loop_frame_count(
                    s.asids[asid], s.cfg, false, vaddr, end_vaddr, max_units, 0, 0, false, None,
                );
                let r = unmap_range_bounded(s.asids[asid], vaddr, len, budget);
                lemma_asid_frames_le_total(s.asids, asid);
                lemma_fold_insert_asid(s.asids, asid, r.table);
                lemma_valid_pcid_mask(asid);
            }
            assert(s2.wf());
        }
        Step::BatchBeginCopy { caller_pid, asid, batch_dma_off, count } => {
            if validate_caller_and_asid(s.cfg, caller_pid, asid) == HvStatus::Ok
                && validate_batch_staging(batch_dma_off, count)
                && count > 0
            {
                assert(s2.active_batch_wf());
            }
        }
        Step::BatchCopyError { .. } => {}
        Step::BatchExecOp => {
            match s.batch {
                BatchPhase::Idle => {},
                BatchPhase::ActiveBatch {
                    caller_pid, asid, batch_dma_off, count, priv_buf,
                    dma_snapshot, next_idx, needs_invpcid, stopped, committed_ops,
                } => {
                    let op = priv_buf[next_idx as int];
                    match mmu_op_validate(op) {
                        None => {}
                        Some((kind, prot)) => match kind {
                            MmuOpKind::Map => {
                                lemma_exec_map_preserves_wf(
                                    s.asids, s.quota_used, s.cfg, asid, op.vaddr, op.gpa, prot,
                                );
                                assert(s2.quota_used == MmuSystemState::total_frames_of(s2.asids));
                                assert(s2.active_batch_wf());
                            }
                            MmuOpKind::Unmap => {
                                if s.asids.contains_key(asid) {
                                    lemma_unmap_4k_frame_count_and_wf(s.asids[asid], s.cfg, op.vaddr);
                                    let (t2, freed, cleared, st) = s.asids[asid].unmap_4k(op.vaddr);
                                    if st == HvStatus::Ok {
                                        lemma_asid_frames_le_total(s.asids, asid);
                                        lemma_fold_insert_asid(s.asids, asid, t2);
                                    }
                                }
                                assert(s2.quota_used == MmuSystemState::total_frames_of(s2.asids));
                                assert(s2.active_batch_wf());
                            }
                            MmuOpKind::Protect => {
                                if s.cfg.is_valid_user_untyped_gpa(op.gpa)
                                    && is_valid_user_prot(prot)
                                    && s.asids.contains_key(asid)
                                {
                                    lemma_protect_4k_frame_count_and_wf(
                                        s.asids[asid], s.cfg, op.vaddr, op.gpa, prot,
                                    );
                                    let (t2, changed, st) = s.asids[asid].protect_4k(op.vaddr, op.gpa, prot);
                                    if st == HvStatus::Ok {
                                        lemma_asid_frames_le_total(s.asids, asid);
                                        lemma_fold_insert_asid(s.asids, asid, t2);
                                    }
                                }
                                assert(s2.quota_used == MmuSystemState::total_frames_of(s2.asids));
                                assert(s2.active_batch_wf());
                            }
                        },
                    }
                    assert(s2.active_batch_wf());
                }
            }
            assert(s2.wf());
        }
        Step::BatchFinish => {
            match s.batch {
                BatchPhase::Idle => {},
                BatchPhase::ActiveBatch { caller_pid, asid, needs_invpcid, next_idx, count, .. } => {
                    lemma_valid_pcid_mask(asid);
                    assert(next_idx <= count as nat && count <= MMU_WORK_BUDGET);
                    assert(s2.last_work_units <= MMU_WORK_BUDGET);
                    if needs_invpcid {
                        let ev = InvpcidEvent {
                            caller_pid,
                            expected_asid: asid,
                            kind: InvpcidKind::SingleContext,
                            desc: InvpcidDescriptor { pcid: asid as u64, vaddr: 0 },
                        };
                        assert(invpcid_desc_validate(ev.kind, ev.desc));
                        assert(invpcid_event_confined(ev));
                        assert(all_invpcid_confined(s2.invpcid_log));
                    }
                    assert(all_invpcid_confined(s2.invpcid_log));
                    assert(s2.last_finished_ops.len() == next_idx);
                    assert(s2.batch is Idle);
                    assert(s2.active_batch_wf());
                }
            }
            assert(s2.wf());
        }
        Step::HostileDmaMutate { .. } => {}
    }
}

pub proof fn lemma_next_preserves_wf(s: MmuSystemState, s2: MmuSystemState)
    requires
        s.wf(),
        next(s, s2),
    ensures
        s2.wf(),
{
    let step = choose|step: Step| step_enabled(s, step) && s2 == step_apply(s, step);
    lemma_step_preserves_wf(s, step);
}

pub proof fn lemma_reachable_in_wf(cfg: AgentConfig, s: MmuSystemState, n: nat)
    requires
        reachable_in(cfg, s, n),
    ensures
        s.wf(),
    decreases n,
{
    if n == 0 {
        let dma0 = choose|dma0: Map<nat, u32>| cfg.wf() && s == MmuSystemState::init(cfg, dma0);
        assert(s.asids.dom().is_empty());
        assert(all_frames_synced(s.asids, Set::empty()));
        assert(MmuSystemState::all_frame_paths(s.asids) =~= Set::empty()) by {
            assert(all_frames_synced(s.asids, MmuSystemState::all_frame_paths(s.asids)));
        };
        assert(MmuSystemState::total_frames_of(s.asids) == 0);
        assert(s.wf());
    } else {
        let prev = choose|prev: MmuSystemState| reachable_in(cfg, prev, (n - 1) as nat) && next(prev, s);
        lemma_reachable_in_wf(cfg, prev, (n - 1) as nat);
        lemma_next_preserves_wf(prev, s);
    }
}

pub proof fn lemma_reachable_wf(cfg: AgentConfig, s: MmuSystemState)
    requires
        reachable(cfg, s),
    ensures
        s.wf(),
{
    let n = choose|n: nat| reachable_in(cfg, s, n);
    lemma_reachable_in_wf(cfg, s, n);
}

// ---------------------------------------------------------------------------
// 9. Property 1: Work bound including holes
// ---------------------------------------------------------------------------

/// Every `unmap_range_bounded` call (even with `budget > MMU_WORK_BUDGET`) spends
/// strictly `<= MMU_WORK_BUDGET` (64) work units, charges holes/empty subtrees,
/// and leaves the tree well-formed.
pub proof fn theorem_unmap_work_bound(
    t: UserAsidTable,
    cfg: AgentConfig,
    allow_bad: bool,
    start_vaddr: u64,
    len: u64,
    budget: u32,
)
    requires
        t.wf_for(cfg, allow_bad),
    ensures
        ({
            let r = unmap_range_bounded(t, start_vaddr, len, budget);
            r.work_spent <= MMU_WORK_BUDGET
                && r.work_spent <= min_u32(budget, MMU_WORK_BUDGET)
                && r.table.wf_for(cfg, allow_bad)
                && (r.freed_frames + r.table.intermediate_frame_count()
                    == t.intermediate_frame_count())
        }),
{
    if (start_vaddr & ((PAGE_SIZE - 1) as u64)) != 0
        || (len & ((PAGE_SIZE - 1) as u64)) != 0
        || start_vaddr >= USER_VA_LIMIT
        || (start_vaddr as nat) + (len as nat) > USER_VA_LIMIT as nat
    {
        return;
    }
    lemma_span_values();
    let end_vaddr = (start_vaddr + len) as u64;
    assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires
            (start_vaddr & 0xFFFu64) == 0,
            (len & 0xFFFu64) == 0,
            end_vaddr == add(start_vaddr, len);
    let max_units = min_u32(budget, MMU_WORK_BUDGET);
    lemma_unmap_loop_contract(t, cfg, allow_bad, start_vaddr, end_vaddr, max_units, 0, 0, false, None);
    lemma_unmap_loop_frame_count(t, cfg, allow_bad, start_vaddr, end_vaddr, max_units, 0, 0, false, None);
}

/// Explicitly proves that skipping an absent span-aligned `PML4E`, `PDPTE`, `PDE`,
/// or empty `PTE` hole consumes strictly 1 work unit (never 0) and emits zero `INVPCID`.
pub proof fn lemma_unmap_hole_skips_charge_one_unit(
    t: UserAsidTable,
    cfg: AgentConfig,
    start_vaddr: u64,
    span: u64,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(start_vaddr),
        (start_vaddr as nat) + (span as nat) <= USER_VA_LIMIT as nat,
        (span == PML4_SPAN || span == PDPT_SPAN || span == PD_SPAN || span == PT_SPAN),
        start_vaddr % span == 0,
        ({
            let i4 = pml4_index(start_vaddr);
            let i3 = pdpt_index(start_vaddr);
            let i2 = pd_index(start_vaddr);
            let i1 = pt_index(start_vaddr);
            (span == PML4_SPAN && !t.pdpts.contains_key(i4))
                || (span == PDPT_SPAN && t.pdpts.contains_key(i4) && !t.pdpts[i4].pds.contains_key(i3))
                || (span == PD_SPAN && t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
                    && !t.pdpts[i4].pds[i3].pts.contains_key(i2))
                || (span == PT_SPAN && t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
                    && t.pdpts[i4].pds[i3].pts.contains_key(i2)
                    && !t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1))
        }),
    ensures
        ({
            let r = unmap_range_bounded(t, start_vaddr, span, MMU_WORK_BUDGET);
            r.work_spent == 1
                && r.progress.status == HvStatus::Ok
                && r.progress.resume_vaddr == (start_vaddr + span) as u64
                && !r.cleared_any
                && r.freed_frames == 0
                && r.table == t
        }),
{
    lemma_span_values();
    let end_vaddr = (start_vaddr + span) as u64;
    assert((span & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires span == 0x80_0000_0000u64 || span == 0x4000_0000u64 || span == 0x20_0000u64 || span == 0x1000u64;
    assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires (start_vaddr & 0xFFFu64) == 0, (span & 0xFFFu64) == 0, end_vaddr == add(start_vaddr, span);
    assert(next_boundary(start_vaddr, span) == end_vaddr) by {
        if span == PML4_SPAN {
            assert((start_vaddr % 0x80_0000_0000u64 == 0 && start_vaddr < 0x0000_8000_0000_0000u64)
                ==> (start_vaddr & !0x7F_FFFF_FFFFu64) == start_vaddr) by (bit_vector);
        } else if span == PDPT_SPAN {
            assert((start_vaddr % 0x4000_0000u64 == 0 && start_vaddr < 0x0000_8000_0000_0000u64)
                ==> (start_vaddr & !0x3FFF_FFFFu64) == start_vaddr) by (bit_vector);
        } else if span == PD_SPAN {
            assert((start_vaddr % 0x20_0000u64 == 0 && start_vaddr < 0x0000_8000_0000_0000u64)
                ==> (start_vaddr & !0x1F_FFFFu64) == start_vaddr) by (bit_vector);
        } else {
            assert((start_vaddr % 0x1000u64 == 0 && start_vaddr < 0x0000_8000_0000_0000u64)
                ==> (start_vaddr & !0xFFFu64) == start_vaddr) by (bit_vector);
        }
    };
    assert(t.bad.is_empty());
    let i4 = pml4_index(start_vaddr);
    let i3 = pdpt_index(start_vaddr);
    let i2 = pd_index(start_vaddr);
    let i1 = pt_index(start_vaddr);
    assert(min_u64(next_boundary(start_vaddr, span), end_vaddr) == end_vaddr);
    if span == PML4_SPAN {
        assert(!t.pdpts.contains_key(i4));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: end_vaddr, span });
    } else if span == PDPT_SPAN {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty() && !t.pdpts[i4].pds.contains_key(i3));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: end_vaddr, span });
    } else if span == PD_SPAN {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty()
            && t.pdpts[i4].pds.contains_key(i3) && t.pdpts[i4].pds[i3].bad.is_empty()
            && !t.pdpts[i4].pds[i3].pts.contains_key(i2));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: end_vaddr, span });
    } else {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty()
            && t.pdpts[i4].pds.contains_key(i3) && t.pdpts[i4].pds[i3].bad.is_empty()
            && t.pdpts[i4].pds[i3].pts.contains_key(i2) && t.pdpts[i4].pds[i3].pts[i2].bad.is_empty()
            && !t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::EmptyLeaf { next_vaddr: end_vaddr });
    }
    assert(unmap_loop(t, end_vaddr, end_vaddr, (MMU_WORK_BUDGET - 1) as u32, 1, 0, false, None).work_spent == 1);
}

/// Exact single-unit `unmap_range_bounded` work-charge theorem for any absent
/// upper-level entry (`PML4E`/`PDPTE`/`PDE`) or absent `PTE` slot.
pub proof fn theorem_unmap_hole_budget_one_charges_one_unit(
    t: UserAsidTable,
    cfg: AgentConfig,
    start_vaddr: u64,
    len: u64,
    span: u64,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(start_vaddr),
        len > 0,
        (len & ((PAGE_SIZE - 1) as u64)) == 0,
        (start_vaddr as nat) + (len as nat) <= USER_VA_LIMIT as nat,
        (span == PML4_SPAN || span == PDPT_SPAN || span == PD_SPAN || span == PT_SPAN),
        ({
            let i4 = pml4_index(start_vaddr);
            let i3 = pdpt_index(start_vaddr);
            let i2 = pd_index(start_vaddr);
            let i1 = pt_index(start_vaddr);
            (span == PML4_SPAN && !t.pdpts.contains_key(i4))
                || (span == PDPT_SPAN && t.pdpts.contains_key(i4) && !t.pdpts[i4].pds.contains_key(i3))
                || (span == PD_SPAN && t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
                    && !t.pdpts[i4].pds[i3].pts.contains_key(i2))
                || (span == PT_SPAN && t.pdpts.contains_key(i4) && t.pdpts[i4].pds.contains_key(i3)
                    && t.pdpts[i4].pds[i3].pts.contains_key(i2)
                    && !t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1))
        }),
    ensures
        ({
            let r = unmap_range_bounded(t, start_vaddr, len, 1);
            r.work_spent == 1
                && r.progress.status == HvStatus::Ok
                && r.progress.resume_vaddr
                    == min_u64(next_boundary(start_vaddr, span), (start_vaddr + len) as u64)
                && !r.cleared_any
                && r.freed_frames == 0
                && r.table == t
        }),
{
    lemma_span_values();
    let end_vaddr = (start_vaddr + len) as u64;
    assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires (start_vaddr & 0xFFFu64) == 0, (len & 0xFFFu64) == 0, end_vaddr == add(start_vaddr, len);
    lemma_next_boundary_progress(start_vaddr, end_vaddr, span);
    assert(min_u32(1, MMU_WORK_BUDGET) == 1);
    assert(t.bad.is_empty());
    let i4 = pml4_index(start_vaddr);
    let i3 = pdpt_index(start_vaddr);
    let i2 = pd_index(start_vaddr);
    let i1 = pt_index(start_vaddr);
    let nxt = if span == PT_SPAN {
        (start_vaddr + PAGE_SIZE) as u64
    } else {
        min_u64(next_boundary(start_vaddr, span), end_vaddr)
    };
    if span == PML4_SPAN {
        assert(!t.pdpts.contains_key(i4));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: nxt, span });
    } else if span == PDPT_SPAN {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty() && !t.pdpts[i4].pds.contains_key(i3));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: nxt, span });
    } else if span == PD_SPAN {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty()
            && t.pdpts[i4].pds.contains_key(i3) && t.pdpts[i4].pds[i3].bad.is_empty()
            && !t.pdpts[i4].pds[i3].pts.contains_key(i2));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::SkipHole { next_vaddr: nxt, span });
    } else {
        assert(t.pdpts.contains_key(i4) && t.pdpts[i4].bad.is_empty()
            && t.pdpts[i4].pds.contains_key(i3) && t.pdpts[i4].pds[i3].bad.is_empty()
            && t.pdpts[i4].pds[i3].pts.contains_key(i2) && t.pdpts[i4].pds[i3].pts[i2].bad.is_empty()
            && !t.pdpts[i4].pds[i3].pts[i2].leaves.contains_key(i1));
        assert(unmap_probe(t, start_vaddr, end_vaddr) == UnmapProbe::EmptyLeaf { next_vaddr: nxt });
    }
    assert(unmap_loop(t, nxt, end_vaddr, 0, 1, 0, false, None).work_spent == 1);
}

// ---------------------------------------------------------------------------
// 10. Property 2: Partial-progress, resumption, and error/rollback contracts
// ---------------------------------------------------------------------------

/// When remaining work exceeds `MMU_WORK_BUDGET`, `MmuUnmap` returns `Ok` with
/// strictly advancing `resume_vaddr`, commits the exact prefix, leaves the suffix
/// intact, and strictly decreases `remaining_unmap_work`!
pub proof fn theorem_unmap_partial_progress(
    t: UserAsidTable,
    cfg: AgentConfig,
    start_vaddr: u64,
    len: u64,
)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(start_vaddr),
        len > 0,
        (len & ((PAGE_SIZE - 1) as u64)) == 0,
        (start_vaddr as nat) + (len as nat) <= USER_VA_LIMIT as nat,
    ensures
        ({
            let end_vaddr = (start_vaddr + len) as u64;
            let r = unmap_range_bounded(t, start_vaddr, len, MMU_WORK_BUDGET);
            r.progress.status == HvStatus::Ok
                && r.work_spent <= MMU_WORK_BUDGET
                && start_vaddr < r.progress.resume_vaddr
                && r.progress.resume_vaddr <= end_vaddr
                && (r.progress.resume_vaddr & ((PAGE_SIZE - 1) as u64)) == 0
                // When incomplete, spent full budget and strictly reduced remaining bytes and work:
                && (r.progress.resume_vaddr < end_vaddr ==> (
                    r.work_spent == MMU_WORK_BUDGET
                        && remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
                            + (MMU_WORK_BUDGET as nat)
                            <= remaining_unmap_work(t, start_vaddr, end_vaddr)
                        && (end_vaddr - r.progress.resume_vaddr) < len
                ))
                // Exact prefix unmapped:
                && (forall|va: u64| start_vaddr <= va < r.progress.resume_vaddr
                    && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> r.table.lookup(va).is_none())
                // Exact suffix intact:
                && (forall|va: u64| (va < start_vaddr || va >= r.progress.resume_vaddr)
                    && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> (#[trigger] r.table.lookup(va)) == t.lookup(va))
                // Monotone remaining-work reduction on all calls:
                && remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
                    + (r.work_spent as nat)
                    <= remaining_unmap_work(t, start_vaddr, end_vaddr)
        }),
{
    let end_vaddr = (start_vaddr + len) as u64;
    assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires (start_vaddr & 0xFFFu64) == 0, (len & 0xFFFu64) == 0, end_vaddr == add(start_vaddr, len);
    lemma_unmap_loop_contract(t, cfg, false, start_vaddr, end_vaddr, MMU_WORK_BUDGET, 0, 0, false, None);
    lemma_unmap_loop_work_bound(t, cfg, start_vaddr, end_vaddr, MMU_WORK_BUDGET, 0, 0, false, None);
}

/// Repeated `MmuUnmap` resumption finishes any valid range in at most
/// `ceil(remaining_unmap_work / MMU_WORK_BUDGET)` bounded calls!
pub proof fn theorem_unmap_completes_in_bounded_steps(
    t: UserAsidTable,
    cfg: AgentConfig,
    start_vaddr: u64,
    end_vaddr: u64,
    max_rounds: nat,
)
    requires
        t.wf_for(cfg, false),
        (start_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        (end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0,
        start_vaddr <= end_vaddr,
        end_vaddr <= USER_VA_LIMIT,
        remaining_unmap_work(t, start_vaddr, end_vaddr) <= max_rounds * (MMU_WORK_BUDGET as nat),
    ensures
        ({
            let (t_fin, _used_rounds) = unmap_resume_rounds(t, start_vaddr, end_vaddr, max_rounds);
            t_fin.wf_for(cfg, false)
                && (forall|va: u64| start_vaddr <= va < end_vaddr
                    && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> t_fin.lookup(va).is_none())
                && (forall|va: u64| (va < start_vaddr || va >= end_vaddr)
                    && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> t_fin.lookup(va) == t.lookup(va))
        }),
    decreases max_rounds,
{
    if start_vaddr >= end_vaddr {
        return;
    }
    assert(remaining_unmap_work(t, start_vaddr, end_vaddr) >= 1) by {
        match unmap_probe(t, start_vaddr, end_vaddr) {
            UnmapProbe::MidError => {
                assert(t.bad.is_empty());
                assert(false);
            }
            UnmapProbe::SkipHole { next_vaddr, span } => {
                lemma_next_boundary_progress(start_vaddr, end_vaddr, span);
            }
            UnmapProbe::EmptyLeaf { next_vaddr } => {
                lemma_add_page_size_aligned(start_vaddr, end_vaddr);
            }
            UnmapProbe::ClearLeaf { next_vaddr, .. } => {
                lemma_add_page_size_aligned(start_vaddr, end_vaddr);
            }
        }
    };
    assert(max_rounds >= 1);
    let len = (end_vaddr - start_vaddr) as u64;
    assert((len & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires
            (start_vaddr & 0xFFFu64) == 0,
            (end_vaddr & 0xFFFu64) == 0,
            start_vaddr <= end_vaddr,
            len == sub(end_vaddr, start_vaddr);
    lemma_unmap_loop_contract(t, cfg, false, start_vaddr, end_vaddr, MMU_WORK_BUDGET, 0, 0, false, None);
    lemma_unmap_loop_work_bound(t, cfg, start_vaddr, end_vaddr, MMU_WORK_BUDGET, 0, 0, false, None);
    let r = unmap_range_bounded(t, start_vaddr, len, MMU_WORK_BUDGET);
    if r.progress.resume_vaddr < end_vaddr {
        assert(r.work_spent == MMU_WORK_BUDGET);
        assert(remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
            + (MMU_WORK_BUDGET as nat) <= remaining_unmap_work(t, start_vaddr, end_vaddr));
        assert(remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
            <= (max_rounds - 1) as nat * (MMU_WORK_BUDGET as nat)) by (nonlinear_arith)
            requires
                remaining_unmap_work(r.table, r.progress.resume_vaddr, end_vaddr)
                    + (MMU_WORK_BUDGET as nat) <= max_rounds * (MMU_WORK_BUDGET as nat),
                max_rounds >= 1;
        theorem_unmap_completes_in_bounded_steps(
            r.table, cfg, r.progress.resume_vaddr, end_vaddr, (max_rounds - 1) as nat,
        );
    }
}

pub open spec fn unmap_resume_rounds(
    t: UserAsidTable,
    start_vaddr: u64,
    end_vaddr: u64,
    max_rounds: nat,
) -> (UserAsidTable, nat)
    decreases max_rounds,
{
    if start_vaddr >= end_vaddr || max_rounds == 0 {
        (t, 0)
    } else {
        let len = (end_vaddr - start_vaddr) as u64;
        let r = unmap_range_bounded(t, start_vaddr, len, MMU_WORK_BUDGET);
        if r.progress.status != HvStatus::Ok || r.progress.resume_vaddr >= end_vaddr {
            (r.table, 1)
        } else {
            let (t_fin, used) = unmap_resume_rounds(
                r.table, r.progress.resume_vaddr, end_vaddr, (max_rounds - 1) as nat,
            );
            (t_fin, 1 + used)
        }
    }
}

/// Caller-side multi-batch chunking bound: submitting `total_ops` in chunks of
/// `min(remaining, MMU_WORK_BUDGET)` strictly advances (`0 < chunk <= remaining`)
/// and completes in exact `ceil(total_ops / 64)` bounded `MmuBatch` calls.
pub open spec fn batch_rounds_needed(total_ops: nat) -> nat {
    if total_ops == 0 {
        0
    } else {
        (((total_ops as int) + (MMU_WORK_BUDGET as int) - 1) / (MMU_WORK_BUDGET as int)) as nat
    }
}

pub proof fn theorem_multi_batch_completes_in_bounded_calls(total_ops: nat)
    ensures
        total_ops > 0 ==> ({
            let chunk = if total_ops <= MMU_WORK_BUDGET as nat {
                total_ops
            } else {
                MMU_WORK_BUDGET as nat
            };
            0 < chunk
                && chunk <= total_ops
                && chunk <= MMU_WORK_BUDGET as nat
                && (total_ops - chunk) < total_ops
                && batch_rounds_needed((total_ops - chunk) as nat) + 1 == batch_rounds_needed(total_ops)
        }),
{
}

/// Mid-scan error contract when a non-user or huge entry (`bad`) is encountered
/// inside `unmap_range_bounded`: returns `Einval` at exact `resume_vaddr`,
/// unmaps the prefix before `resume_vaddr`, leaves `resume_vaddr` onward intact,
/// spends `<= MMU_WORK_BUDGET`, reclaims emptied tables, and sets `cleared_any`
/// iff at least one earlier leaf was cleared (requiring 1 `SingleContext` `INVPCID`).
pub proof fn theorem_unmap_mid_error_contract(
    t: UserAsidTable,
    cfg: AgentConfig,
    start_vaddr: u64,
    len: u64,
    budget: u32,
)
    requires
        t.wf_for(cfg, true),
        is_valid_user_va_4k(start_vaddr),
        (len & ((PAGE_SIZE - 1) as u64)) == 0,
        (start_vaddr as nat) + (len as nat) <= USER_VA_LIMIT as nat,
    ensures
        ({
            let r = unmap_range_bounded(t, start_vaddr, len, budget);
            r.table.wf_for(cfg, true)
                && r.work_spent <= MMU_WORK_BUDGET
                && r.progress.done == 0
                && (r.progress.status == HvStatus::Ok || r.progress.status == HvStatus::Einval)
                && start_vaddr <= r.progress.resume_vaddr
                && r.progress.resume_vaddr <= (start_vaddr + len) as u64
                && (r.cleared_any == (exists|va: u64|
                    start_vaddr <= va < r.progress.resume_vaddr
                        && (va & ((PAGE_SIZE - 1) as u64)) == 0
                        && t.lookup(va).is_some()))
                && (forall|va: u64| start_vaddr <= va < r.progress.resume_vaddr
                    && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> r.table.lookup(va).is_none())
                && (forall|va: u64| (va < start_vaddr || va >= r.progress.resume_vaddr)
                    && va < USER_VA_LIMIT && (va & ((PAGE_SIZE - 1) as u64)) == 0
                    ==> (#[trigger] r.table.lookup(va)) == t.lookup(va))
        }),
{
    let end_vaddr = (start_vaddr + len) as u64;
    assert((end_vaddr & ((PAGE_SIZE - 1) as u64)) == 0) by (bit_vector)
        requires (start_vaddr & 0xFFFu64) == 0, (len & 0xFFFu64) == 0, end_vaddr == add(start_vaddr, len);
    let max_units = min_u32(budget, MMU_WORK_BUDGET);
    lemma_unmap_loop_contract(t, cfg, true, start_vaddr, end_vaddr, max_units, 0, 0, false, None);
}

/// Partial-error / rollback contract for `MmuBatch`: a failing op in `BatchExecOp`
/// leaves `asids`, `quota_used`, `next_idx`, `needs_invpcid`, and `committed_ops`
/// completely unchanged, and sets `stopped = Some(err)` so `BatchFinish` reports
/// exact committed prefix `done = next_idx`.
pub proof fn theorem_batch_partial_error_rollback(s: MmuSystemState)
    requires
        s.wf(),
        step_enabled(s, Step::BatchExecOp),
    ensures
        ({
            let s2 = step_apply(s, Step::BatchExecOp);
            match (s.batch, s2.batch) {
                (
                    BatchPhase::ActiveBatch { priv_buf, next_idx, .. },
                    BatchPhase::ActiveBatch { next_idx: next2, stopped: st2, .. },
                ) => {
                    let op = priv_buf[next_idx as int];
                    let (_a2, _q2, _chg, st) = exec_batch_op_on_system(
                        s.asids, s.quota_used, s.cfg,
                        match s.batch { BatchPhase::ActiveBatch { asid, .. } => asid, BatchPhase::Idle => 0 },
                        op,
                    );
                    (st != HvStatus::Ok ==> (
                        s2.asids == s.asids
                            && s2.quota_used == s.quota_used
                            && next2 == next_idx
                            && st2 == Some(st)
                    ))
                        && (st == HvStatus::Ok ==> (next2 == next_idx + 1 && st2.is_none()))
                }
                _ => false,
            }
        }),
{
}

// ---------------------------------------------------------------------------
// 11. Property 3: One-ASID invalidation
// ---------------------------------------------------------------------------

/// Trace-level theorem: on EVERY reachable state, every `INVPCID` ever emitted
/// targets strictly the caller's own valid user PCID (`1..=63`, never `KERNEL_ASID`,
/// never `AllContexts`/`AllContextsRetainGlobal`), and every hypercall records at
/// most 1 `INVPCID` and at most `MMU_WORK_BUDGET` (64) work units.
pub proof fn theorem_reachable_invpcid_and_work_bounds(cfg: AgentConfig, s: MmuSystemState)
    requires
        reachable(cfg, s),
    ensures
        all_invpcid_confined(s.invpcid_log),
        s.last_invpcid_delta <= 1,
        s.last_work_units <= MMU_WORK_BUDGET,
        s.last_batch_dma_reads <= 1,
{
    lemma_reachable_wf(cfg, s);
}

/// Exact `INVPCID` contract for `MmuMap`: 1 `IndividualAddress` for `(asid, vaddr)`
/// on `Ok`; 0 `INVPCID` and unchanged state on any error.
pub proof fn theorem_mmu_map_invpcid_contract(
    s: MmuSystemState,
    caller_pid: u16,
    asid: u16,
    vaddr: u64,
    gpa: u64,
    prot_bits: u32,
)
    requires
        s.wf(),
        step_enabled(s, Step::MmuMap { caller_pid, asid, vaddr, gpa, prot_bits }),
    ensures
        ({
            let s2 = step_apply(s, Step::MmuMap { caller_pid, asid, vaddr, gpa, prot_bits });
            s2.last_invpcid_delta == (if s2.last_progress.status == HvStatus::Ok { 1nat } else { 0nat })
                && s2.invpcid_log.len() == s.invpcid_log.len() + s2.last_invpcid_delta
                && (s2.last_progress.status != HvStatus::Ok ==> (
                    s2.asids == s.asids && s2.quota_used == s.quota_used
                ))
                && (s2.last_progress.status == HvStatus::Ok ==> (
                    invpcid_event_confined(s2.invpcid_log[s2.invpcid_log.len() - 1])
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].kind == InvpcidKind::IndividualAddress
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].desc.pcid == asid as u64
                ))
        }),
{
    lemma_step_preserves_wf(s, Step::MmuMap { caller_pid, asid, vaddr, gpa, prot_bits });
}

/// Exact `INVPCID` contract for `MmuUnmap`: 1 `SingleContext` for `asid` iff
/// `cleared_any == true`; 0 `INVPCID` whenever no present leaf was cleared
/// (including hole-only ranges, `len == 0`, unallocated root, and pre-scan errors).
pub proof fn theorem_unmap_invpcid_contract(
    s: MmuSystemState,
    caller_pid: u16,
    asid: u16,
    vaddr: u64,
    len: u64,
    budget: u32,
)
    requires
        s.wf(),
        step_enabled(s, Step::MmuUnmap { caller_pid, asid, vaddr, len, budget }),
    ensures
        ({
            let s2 = step_apply(s, Step::MmuUnmap { caller_pid, asid, vaddr, len, budget });
            s2.last_work_units <= MMU_WORK_BUDGET
                && s2.last_invpcid_delta == (if s2.last_cleared_or_changed { 1nat } else { 0nat })
                && s2.invpcid_log.len() == s.invpcid_log.len() + s2.last_invpcid_delta
                && (s2.last_cleared_or_changed ==> (
                    invpcid_event_confined(s2.invpcid_log[s2.invpcid_log.len() - 1])
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].kind == InvpcidKind::SingleContext
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].desc.pcid == asid as u64
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].desc.vaddr == 0
                ))
                && (!s2.last_cleared_or_changed ==> s2.invpcid_log == s.invpcid_log)
        }),
{
    lemma_step_preserves_wf(s, Step::MmuUnmap { caller_pid, asid, vaddr, len, budget });
}

/// Exact `INVPCID` contract for `BatchFinish`: 1 `SingleContext` for `asid` iff
/// at least one committed op in `[0, done)` changed/cleared a present leaf; 0 otherwise.
pub proof fn theorem_batch_invpcid_contract(s: MmuSystemState)
    requires
        s.wf(),
        step_enabled(s, Step::BatchFinish),
    ensures
        ({
            let s2 = step_apply(s, Step::BatchFinish);
            s2.last_work_units <= MMU_WORK_BUDGET
                && s2.last_invpcid_delta == (if s2.last_cleared_or_changed { 1nat } else { 0nat })
                && s2.invpcid_log.len() == s.invpcid_log.len() + s2.last_invpcid_delta
                && (s2.last_cleared_or_changed ==> (
                    invpcid_event_confined(s2.invpcid_log[s2.invpcid_log.len() - 1])
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].kind == InvpcidKind::SingleContext
                        && s2.invpcid_log[s2.invpcid_log.len() - 1].desc.vaddr == 0
                ))
                && (!s2.last_cleared_or_changed ==> s2.invpcid_log == s.invpcid_log)
        }),
{
    lemma_step_preserves_wf(s, Step::BatchFinish);
}

// ---------------------------------------------------------------------------
// 12. Property 4: Copy-before-validate / TOCTOU immunity
// ---------------------------------------------------------------------------

/// `Step::HostileDmaMutate` leaves `priv_buf`, `dma_snapshot`, `asids`, `quota_used`,
/// `invpcid_log`, work counters, and `last_progress` completely untouched.
pub proof fn lemma_hostile_dma_mutate_preserves_batch_and_tables(
    s: MmuSystemState,
    new_dma: Map<nat, u32>,
)
    ensures
        same_non_dma_state(s, step_apply(s, Step::HostileDmaMutate { new_dma })),
{
}

/// `Step::BatchExecOp` depends strictly on `priv_buf` and NEVER reads `shared_dma`.
pub proof fn lemma_batch_exec_independent_of_shared_dma(
    s1: MmuSystemState,
    s2: MmuSystemState,
)
    requires
        same_non_dma_state(s1, s2),
        step_enabled(s1, Step::BatchExecOp),
    ensures
        step_enabled(s2, Step::BatchExecOp),
        same_non_dma_state(
            step_apply(s1, Step::BatchExecOp),
            step_apply(s2, Step::BatchExecOp),
        ),
{
}

/// `Step::BatchFinish` depends strictly on `priv_buf` / committed metadata and NEVER reads `shared_dma`.
pub proof fn lemma_batch_finish_independent_of_shared_dma(
    s1: MmuSystemState,
    s2: MmuSystemState,
)
    requires
        same_non_dma_state(s1, s2),
        step_enabled(s1, Step::BatchFinish),
    ensures
        step_enabled(s2, Step::BatchFinish),
        same_non_dma_state(
            step_apply(s1, Step::BatchFinish),
            step_apply(s2, Step::BatchFinish),
        ),
{
}

/// Trace-level TOCTOU immunity theorem: on EVERY reachable state (regardless of
/// any `Step::HostileDmaMutate` interleavings after `BatchBeginCopy`), every
/// committed op in both an active batch and the last finished batch matches the
/// single-pass `dma_snapshot` captured by `BatchBeginCopy` and passed validation.
pub proof fn theorem_reachable_batch_dma_isolation(cfg: AgentConfig, s: MmuSystemState)
    requires
        reachable(cfg, s),
    ensures
        (match s.batch {
            BatchPhase::Idle => true,
            BatchPhase::ActiveBatch {
                batch_dma_off,
                count,
                priv_buf,
                dma_snapshot,
                next_idx,
                committed_ops,
                ..
            } => {
                priv_buf == copy_mmu_ops(dma_snapshot, batch_dma_off, count)
                    && committed_ops.len() == next_idx
                    && (forall|k: int| 0 <= k < next_idx as int ==> (
                        #[trigger] committed_ops[k] == priv_buf[k]
                            && committed_ops[k] == decode_mmu_op_at(dma_snapshot, batch_dma_off, k as nat)
                            && mmu_op_validate(committed_ops[k]).is_some()
                    ))
            }
        }),
        (forall|k: int| 0 <= k < s.last_finished_ops.len() as int ==> (
            #[trigger] s.last_finished_ops[k]
                == decode_mmu_op_at(s.last_finished_snapshot, s.last_finished_off, k as nat)
                && mmu_op_validate(s.last_finished_ops[k]).is_some()
        )),
{
    lemma_reachable_wf(cfg, s);
}

/// End-to-end single-pass DMA read proof: `BatchBeginCopy` on `1 <= count <= 64`
/// increments `dma_reads` by exactly 1; `count == 0` performs 0 DMA reads.
pub proof fn lemma_batch_single_pass_dma_reads(
    s: MmuSystemState,
    caller_pid: u16,
    asid: u16,
    batch_dma_off: u32,
    count: u16,
)
    requires
        s.wf(),
        step_enabled(s, Step::BatchBeginCopy { caller_pid, asid, batch_dma_off, count }),
        validate_caller_and_asid(s.cfg, caller_pid, asid) == HvStatus::Ok,
        validate_batch_staging(batch_dma_off, count),
    ensures
        ({
            let s2 = step_apply(s, Step::BatchBeginCopy { caller_pid, asid, batch_dma_off, count });
            if count == 0 {
                s2.dma_reads == s.dma_reads
                    && s2.last_batch_dma_reads == 0
                    && s2.last_invpcid_delta == 0
            } else {
                s2.dma_reads == s.dma_reads + 1
                    && s2.last_batch_dma_reads == 1
                    && s2.batch is ActiveBatch
            }
        }),
{
}

// ---------------------------------------------------------------------------
// 13. Concrete `reachable` non-vacuity witnesses
// ---------------------------------------------------------------------------

pub open spec fn witness_cfg() -> AgentConfig {
    AgentConfig {
        partition_id: 1,
        ram_len: (48 * 1024 * 1024) as u64,          // 16 MiB kernel + 16 MiB DMA + 16 MiB untyped
        kernel_typed_len: (16 * 1024 * 1024) as u64,
        dma_offset: (16 * 1024 * 1024) as u64,
        pt_quota_limit: 64,
    }
}

proof fn lemma_witness_cfg_wf()
    ensures
        witness_cfg().wf(),
{
    lemma_span_values();
}

/// Witness 1: Reachable trace performing a valid `MmuMap`, a hole-only `MmuUnmap`
/// across an entire 512 GiB absent `PML4` slot (1 work unit, 0 `INVPCID`), and a
/// valid `MmuUnmap` clearing the mapped leaf (1 `SingleContext` `INVPCID`, frames reclaimed).
proof fn lemma_unmap_single_present_page(t: UserAsidTable, cfg: AgentConfig, va: u64)
    requires
        t.wf_for(cfg, false),
        is_valid_user_va_4k(va),
        t.lookup(va).is_some(),
    ensures
        ({
            let r = unmap_range_bounded(t, va, PAGE_SIZE, MMU_WORK_BUDGET);
            r.work_spent == 1 && r.cleared_any && r.progress.status == HvStatus::Ok
        }),
{
    lemma_wf_implies_no_bad_entries(t, cfg);
    lemma_span_values();
    let end_v: u64 = (va + PAGE_SIZE) as u64;
    assert((end_v & ((PAGE_SIZE - 1) as u64)) == 0u64) by (bit_vector)
        requires (va & 0xFFFu64) == 0u64, va < 0x0000_8000_0000_0000u64, end_v == add(va, 0x1000u64);
    let i4 = pml4_index(va);
    let i3 = pdpt_index(va);
    let i2 = pd_index(va);
    let i1 = pt_index(va);
    lemma_no_bad_implies_not_mid_error(t, va, end_v);
    assert(unmap_probe(t, va, end_v) == UnmapProbe::ClearLeaf { next_vaddr: end_v, i4, i3, i2, i1 });
    let (t1, _) = t.clear_leaf_raw(i4, i3, i2, i1);
    assert(va < end_v && MMU_WORK_BUDGET > 0u32);
    let r1 = unmap_loop(t1, end_v, end_v, (MMU_WORK_BUDGET - 1) as u32, 1, 0, true, Some((i4, i3, i2)));
    assert(r1.work_spent == 1 && r1.cleared_any && r1.progress.status == HvStatus::Ok);
    assert(min_u32(MMU_WORK_BUDGET, MMU_WORK_BUDGET) == MMU_WORK_BUDGET);
    assert((PAGE_SIZE & ((PAGE_SIZE - 1) as u64)) == 0u64) by (bit_vector);
    assert(va < USER_VA_LIMIT && (va as nat) + (PAGE_SIZE as nat) <= USER_VA_LIMIT as nat) by {
        lemma_span_values();
        assert((USER_VA_LIMIT & ((PAGE_SIZE - 1) as u64)) == 0u64) by (bit_vector)
            requires USER_VA_LIMIT == 0x0000_8000_0000_0000u64;
        lemma_add_page_size_aligned(va, USER_VA_LIMIT);
    };
    assert(unmap_range_bounded(t, va, PAGE_SIZE, MMU_WORK_BUDGET)
        == unmap_loop(t, va, end_v, MMU_WORK_BUDGET, 0, 0, false, None));
    assert(unmap_loop(t, va, end_v, MMU_WORK_BUDGET, 0, 0, false, None) == r1) by {
        reveal_with_fuel(unmap_loop, 2);
    };
}

pub proof fn witness_sparse_hole_and_unmap_reachable()
    ensures
        exists|s_final: MmuSystemState|
            #[trigger] reachable(witness_cfg(), s_final)
                && s_final.last_progress.status == HvStatus::Ok
                && s_final.last_work_units <= MMU_WORK_BUDGET
                && s_final.invpcid_log.len() == 2
                && all_invpcid_confined(s_final.invpcid_log),
{
    let cfg = witness_cfg();
    lemma_witness_cfg_wf();
    lemma_span_values();

    let dma0: Map<nat, u32> = Map::empty();
    let s0 = MmuSystemState::init(cfg, dma0);
    assert(reachable_in(cfg, s0, 0));
    lemma_reachable_in_wf(cfg, s0, 0);

    let va0: u64 = 0x1000u64;
    let gpa0: u64 = (32 * 1024 * 1024) as u64;
    assert((0x1000u64 & 0xFFFu64) == 0u64) by (bit_vector);
    assert((gpa0 & 0xFFFu64) == 0u64) by (bit_vector) requires gpa0 == 0x0200_0000u64;
    assert(is_valid_user_va_4k(va0));
    assert(cfg.is_valid_user_untyped_gpa(gpa0));
    assert((PROT_READ & !PROT_ALL_BITS) == 0u32 && PROT_READ != 0u32
        && !((PROT_READ & PROT_WRITE) != 0u32 && (PROT_READ & PROT_EXEC) != 0u32)) by (bit_vector);
    let st_map = Step::MmuMap { caller_pid: 1, asid: 1, vaddr: va0, gpa: gpa0, prot_bits: PROT_READ };
    assert(step_enabled(s0, st_map));
    let s1 = step_apply(s0, st_map);
    assert(next(s0, s1));
    assert(reachable_in(cfg, s1, 1));
    lemma_step_preserves_wf(s0, st_map);
    assert(is_valid_user_va_4k(va0));
    assert(cfg.is_valid_user_untyped_gpa(gpa0));
    assert(is_valid_user_prot(PROT_READ));
    assert(s1.last_progress.status == HvStatus::Ok);
    assert(s1.invpcid_log.len() == 1);

    // Unmap an absent 512 GiB PML4[1] hole with budget = 200 (clamped to 64):
    // consumes exactly 1 work unit and emits ZERO INVPCID!
    let hole_va: u64 = PML4_SPAN;
    let st_hole = Step::MmuUnmap {
        caller_pid: 1, asid: 1, vaddr: hole_va, len: PML4_SPAN, budget: 200,
    };
    assert(pml4_index(va0) == 0usize) by (bit_vector) requires va0 == 0x1000u64;
    assert(pml4_index(hole_va) == 1usize) by (bit_vector) requires hole_va == 0x80_0000_0000u64;
    assert((hole_va & 0xFFFu64) == 0u64 && (PML4_SPAN & 0xFFFu64) == 0u64 && hole_va % PML4_SPAN == 0u64)
        by (bit_vector) requires hole_va == 0x80_0000_0000u64, PML4_SPAN == 0x80_0000_0000u64;
    assert(s1.asids.contains_key(1u16));
    assert(!s1.asids[1u16].pdpts.contains_key(1usize));
    lemma_unmap_hole_skips_charge_one_unit(s1.asids[1u16], cfg, hole_va, PML4_SPAN);
    assert(step_enabled(s1, st_hole));
    let s2 = step_apply(s1, st_hole);
    assert(next(s1, s2));
    assert(reachable_in(cfg, s2, 2));
    lemma_step_preserves_wf(s1, st_hole);
    assert(s2.last_work_units == 1);
    assert(s2.last_invpcid_delta == 0);
    assert(s2.invpcid_log.len() == 1);
    assert(s2.last_progress.resume_vaddr == 2 * PML4_SPAN);

    // Unmap the mapped page at `va0`: emits 1 SingleContext INVPCID for pcid = 1.
    let st_unmap = Step::MmuUnmap {
        caller_pid: 1, asid: 1, vaddr: va0, len: PAGE_SIZE, budget: MMU_WORK_BUDGET,
    };
    assert(step_enabled(s2, st_unmap));
    let s3 = step_apply(s2, st_unmap);
    assert(next(s2, s3));
    assert(reachable_in(cfg, s3, 3));
    lemma_step_preserves_wf(s2, st_unmap);
    assert(s2.asids[1u16].lookup(va0).is_some());
    lemma_unmap_single_present_page(s2.asids[1u16], cfg, va0);
    assert(s3.last_work_units == 1);
    assert(s3.last_cleared_or_changed);
    assert(s3.last_invpcid_delta == 1);
    assert(s3.invpcid_log.len() == 2);
    assert(s3.last_progress.status == HvStatus::Ok);
    assert(reachable(cfg, s3));
}

/// Witness 2: Reachable TOCTOU trace where `Step::HostileDmaMutate` overwrites
/// `shared_dma` with hostile `ENTRY_AREA_VA` / `W+X` op immediately after
/// `BatchBeginCopy`; `BatchExecOp` and `BatchFinish` commit the original safe
/// snapshot op, perform 1 DMA read, and emit 1 `SingleContext` `INVPCID`.
#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
pub proof fn witness_batch_toctou_immune_reachable()
    ensures
        exists|s_final: MmuSystemState|
            #[trigger] reachable(witness_cfg(), s_final)
                && s_final.dma_reads == 1
                && s_final.last_progress.status == HvStatus::Ok
                && s_final.last_progress.done == 1
                && s_final.last_work_units == 1
                && s_final.last_invpcid_delta == 1
                && s_final.last_finished_ops.len() == 1
                && s_final.last_finished_ops[0].vaddr == 0x2000u64,
{
    let cfg = witness_cfg();
    lemma_witness_cfg_wf();
    lemma_span_values();

    let safe_flags: u32 = (MMU_OP_MAP << 8u32) | PROT_READ;
    let gpa0: u64 = (32 * 1024 * 1024) as u64;
    let dma_safe: Map<nat, u32> = Map::empty()
        .insert(0nat, 0x2000u32)        // vaddr low
        .insert(1nat, 0u32)             // vaddr high
        .insert(2nat, gpa0 as u32)      // gpa low
        .insert(3nat, 0u32)             // gpa high
        .insert(4nat, safe_flags)       // MAP | READ
        .insert(5nat, 0u32);            // pad = 0

    let s0 = MmuSystemState::init(cfg, dma_safe);
    assert(reachable_in(cfg, s0, 0));
    lemma_reachable_in_wf(cfg, s0, 0);

    let st_begin = Step::BatchBeginCopy { caller_pid: 1, asid: 2, batch_dma_off: 0, count: 1 };
    assert(step_enabled(s0, st_begin));
    let s1 = step_apply(s0, st_begin);
    assert(next(s0, s1));
    assert(reachable_in(cfg, s1, 1));
    lemma_step_preserves_wf(s0, st_begin);
    assert(s1.batch is ActiveBatch);
    assert(s1.dma_reads == 1);

    // Hostile concurrent writer overwrites shared_dma with ENTRY_AREA_VA + W+X!
    let evil_dma: Map<nat, u32> = Map::empty()
        .insert(0nat, 0xC000_0000u32)
        .insert(1nat, 0xFFFF_FFFFu32)
        .insert(2nat, 0u32)
        .insert(3nat, 0u32)
        .insert(4nat, (MMU_OP_MAP << 8u32) | PROT_WRITE | PROT_EXEC)
        .insert(5nat, 0xDEADBEEFu32);
    let st_evil = Step::HostileDmaMutate { new_dma: evil_dma };
    assert(step_enabled(s1, st_evil));
    let s2 = step_apply(s1, st_evil);
    assert(next(s1, s2));
    assert(reachable_in(cfg, s2, 2));
    lemma_step_preserves_wf(s1, st_evil);
    lemma_hostile_dma_mutate_preserves_batch_and_tables(s1, evil_dma);

    let op0 = decode_mmu_op_at(dma_safe, 0, 0);
    assert(op0.vaddr == ((0x2000u32 as u64) | ((0u32 as u64) << 32u64)));
    assert(((0x2000u32 as u64) | ((0u32 as u64) << 32u64)) == 0x2000u64) by (bit_vector);
    assert(op0.gpa == ((0x0200_0000u32 as u64) | ((0u32 as u64) << 32u64)));
    assert(((0x0200_0000u32 as u64) | ((0u32 as u64) << 32u64)) == 0x0200_0000u64) by (bit_vector);
    assert(op0.flags == safe_flags);
    assert(op0.pad == 0);
    assert((0x2000u64 & 0xFFFu64) == 0u64 && (0x0200_0000u64 & 0xFFFu64) == 0u64) by (bit_vector);
    assert(PROT_READ == 1u32 && PROT_WRITE == 2u32 && PROT_EXEC == 4u32 && PROT_ALL_BITS == 7u32)
        by (bit_vector);
    assert(MMU_OP_MAP == 1u32);
    let reserved_mask: u32 = !(PROT_ALL_BITS | (0x03u32 << 8u32));
    assert(safe_flags == 0x101u32) by (bit_vector)
        requires safe_flags == ((1u32 << 8u32) | 1u32);
    assert((safe_flags & 7u32) == 1u32
        && ((safe_flags >> 8u32) & 0x03u32) == 1u32
        && (safe_flags & reserved_mask) == 0u32) by (bit_vector)
        requires
            safe_flags == 0x101u32,
            reserved_mask == !(7u32 | (0x03u32 << 8u32));
    assert(decode_mmu_op_flags(safe_flags) == Some((MmuOpKind::Map, PROT_READ)));
    assert(is_valid_user_va_4k(0x2000u64) && cfg.is_valid_user_untyped_gpa(gpa0));
    assert(is_valid_user_prot(PROT_READ)) by (bit_vector);
    assert(mmu_op_validate(op0) == Some((MmuOpKind::Map, PROT_READ)));

    let st_exec = Step::BatchExecOp;
    assert(step_enabled(s2, st_exec));
    let s3 = step_apply(s2, st_exec);
    assert(next(s2, s3));
    assert(reachable_in(cfg, s3, 3));
    lemma_step_preserves_wf(s2, st_exec);

    let st_fin = Step::BatchFinish;
    assert(step_enabled(s3, st_fin));
    let s4 = step_apply(s3, st_fin);
    assert(next(s3, s4));
    assert(reachable_in(cfg, s4, 4));
    lemma_step_preserves_wf(s3, st_fin);
    assert(s4.dma_reads == 1);
    assert(s4.last_progress.status == HvStatus::Ok);
    assert(s4.last_progress.done == 1);
    assert(s4.last_work_units == 1);
    assert(s4.last_invpcid_delta == 1);
    assert(s4.last_finished_ops.len() == 1);
    assert(s4.last_finished_ops[0].vaddr == 0x2000u64);
    assert(reachable(cfg, s4));
}

/// Witness 3: Hostile / boundary rejections (`asid = 0`, `asid = 64`, Partition 0,
/// `count = 65`) leave state untouched with 0 work units and 0 `INVPCID`.
pub proof fn witness_hostile_rejections_reachable()
    ensures
        exists|s_final: MmuSystemState|
            #[trigger] reachable(witness_cfg(), s_final)
                && s_final.asids.dom().is_empty()
                && s_final.quota_used == 0
                && s_final.invpcid_log.len() == 0
                && s_final.last_progress.status == HvStatus::Einval,
{
    let cfg = witness_cfg();
    lemma_witness_cfg_wf();
    let s0 = MmuSystemState::init(cfg, Map::empty());
    assert(reachable_in(cfg, s0, 0));

    let s1 = step_apply(s0, Step::MmuMap {
        caller_pid: 0, asid: 1, vaddr: 0x1000, gpa: (32 * 1024 * 1024) as u64, prot_bits: PROT_READ,
    });
    assert(next(s0, s1) && s1.last_progress.status == HvStatus::Eperm && s1.invpcid_log.len() == 0);
    assert(reachable_in(cfg, s1, 1));

    let s2 = step_apply(s1, Step::MmuMap {
        caller_pid: 1, asid: 0, vaddr: 0x1000, gpa: (32 * 1024 * 1024) as u64, prot_bits: PROT_READ,
    });
    assert(next(s1, s2) && s2.last_progress.status == HvStatus::Einval && s2.invpcid_log.len() == 0);
    assert(reachable_in(cfg, s2, 2));

    let s3 = step_apply(s2, Step::BatchBeginCopy {
        caller_pid: 1, asid: 1, batch_dma_off: 0, count: 65,
    });
    assert(next(s2, s3) && s3.last_progress.status == HvStatus::Einval && s3.dma_reads == 0);
    assert(reachable_in(cfg, s3, 3));
    assert(reachable(cfg, s3));
}

/// Witness 4: Planted `bad` entry (`!U/S || PS`) hit mid-scan after clearing an
/// earlier valid leaf returns `Einval` at exact `resume_vaddr` while still
/// setting `cleared_any == true` (so caller emits 1 `SingleContext` `INVPCID`).
pub proof fn witness_unmap_mid_error_after_clear()
{
    let cfg = witness_cfg();
    lemma_witness_cfg_wf();
    lemma_span_values();

    let gpa0: u64 = (32 * 1024 * 1024) as u64;
    assert((gpa0 & 0xFFFu64) == 0u64) by (bit_vector) requires gpa0 == 0x0200_0000u64;
    assert((PROT_READ & !PROT_ALL_BITS) == 0u32 && PROT_READ != 0u32
        && !((PROT_READ & PROT_WRITE) != 0u32 && (PROT_READ & PROT_EXEC) != 0u32)) by (bit_vector);
    assert(LeafEntry { gpa: gpa0, prot_bits: PROT_READ }.wf_for(cfg));
    let pt0 = PtTable {
        leaves: Map::empty().insert(0usize, LeafEntry { gpa: gpa0, prot_bits: PROT_READ }),
        bad: Set::empty().insert(1usize),
    };
    assert(pt0.wf_for(cfg, true));
    let pd0 = PdTable { pts: Map::empty().insert(0usize, pt0), bad: Set::empty() };
    assert(pd0.wf_for(cfg, true));
    let pdpt0 = PdptTable { pds: Map::empty().insert(0usize, pd0), bad: Set::empty() };
    assert(pdpt0.wf_for(cfg, true));
    let t = UserAsidTable {
        pdpts: Map::empty().insert(0usize, pdpt0),
        bad: Set::empty(),
        frames: Set::empty()
            .insert((1nat, 0usize, 0usize, 0usize))
            .insert((2nat, 0usize, 0usize, 0usize))
            .insert((3nat, 0usize, 0usize, 0usize)),
    };
    assert(t.frames_synced()) by {
        assert forall|p: (nat, usize, usize, usize)| #[trigger] t.frames.contains(p) <==> frame_path_mem(t, p) by {};
    };
    assert(t.wf_for(cfg, true));

    assert(((0u64 >> 39u64) & 0x1FFu64) == 0u64 && ((0u64 >> 30u64) & 0x1FFu64) == 0u64
        && ((0u64 >> 21u64) & 0x1FFu64) == 0u64 && ((0u64 >> 12u64) & 0x1FFu64) == 0u64) by (bit_vector);
    assert(((0x1000u64 >> 39u64) & 0x1FFu64) == 0u64 && ((0x1000u64 >> 30u64) & 0x1FFu64) == 0u64
        && ((0x1000u64 >> 21u64) & 0x1FFu64) == 0u64 && ((0x1000u64 >> 12u64) & 0x1FFu64) == 1u64) by (bit_vector);
    let end_v: u64 = (2 * PAGE_SIZE) as u64;
    assert(unmap_probe(t, 0u64, end_v) == UnmapProbe::ClearLeaf {
        next_vaddr: PAGE_SIZE, i4: 0usize, i3: 0usize, i2: 0usize, i1: 0usize,
    });
    let (t1, _) = t.clear_leaf_raw(0usize, 0usize, 0usize, 0usize);
    assert(unmap_probe(t1, PAGE_SIZE, end_v) == UnmapProbe::MidError);
    assert(0u64 < end_v && PAGE_SIZE < end_v && MMU_WORK_BUDGET > 0u32);
    let r1 = unmap_loop(t1, PAGE_SIZE, end_v, (MMU_WORK_BUDGET - 1) as u32, 1, 0, true, Some((0usize, 0usize, 0usize)));
    assert(r1.progress.status == HvStatus::Einval);
    assert(r1.progress.resume_vaddr == PAGE_SIZE);
    assert(r1.work_spent == 1);
    assert(r1.cleared_any);
    assert((0u64 & ((PAGE_SIZE - 1) as u64)) == 0u64
        && (end_v & ((PAGE_SIZE - 1) as u64)) == 0u64) by (bit_vector)
        requires end_v == 0x2000u64;
    assert(0u64 < USER_VA_LIMIT && (0u64 as nat) + (end_v as nat) <= USER_VA_LIMIT as nat);
    assert(unmap_range_bounded(t, 0u64, end_v, MMU_WORK_BUDGET)
        == unmap_loop(t, 0u64, end_v, MMU_WORK_BUDGET, 0, 0, false, None));
    assert(unmap_loop(t, 0u64, end_v, MMU_WORK_BUDGET, 0, 0, false, None) == r1) by {
        reveal_with_fuel(unmap_loop, 2);
    };
    let r = unmap_range_bounded(t, 0u64, end_v, MMU_WORK_BUDGET);
    assert(r.progress.status == HvStatus::Einval);
    assert(r.progress.resume_vaddr == PAGE_SIZE);
    assert(r.work_spent == 1);
    assert(r.cleared_any);
    assert(r.table.lookup(0u64).is_none());
}

} // verus!

fn main() {}
