//! Verus ghost model and spatial HPA disjointness proofs (`HV40-verus-model-disjointness`).
//!
//! Mirrors the pure Rust data structures and validation invariants of:
//! - `crates/cvm-hv/src/partition_map.rs` (`HV02-static-partition-map`)
//! - `crates/cvm-hv/src/page_table.rs` (`HV03-page-table-core`)
//! - `docs/skyuos-design.md` §3.3 (Invariant 1: Spatial Partition Disjointness;
//!   Invariant 2: Hardware Page-Table Confinement)
//!
//! All proofs are discharged by Verus with zero `assume` / `admit`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Architectural and ABI constants (matching `hv-abi` and `cvm-hv::partition_map`)
// ---------------------------------------------------------------------------

/// 4 KiB base page size.
pub const PAGE_SIZE: u64 = 4096;

/// 2 MiB large-page alignment unit for static partition slices.
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// Exclusive architectural upper bound for x86-64 52-bit physical addresses (`2^52`).
pub const MAX_HPA_END: u64 = 1u64 << 52;

/// Exclusive upper bound for canonical user-space virtual addresses (`2^47`).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Inclusive lower bound for the supervisor-only entry area in the top 2 GiB (`ENTRY_AREA_VA`).
pub const ENTRY_AREA_VA_MIN: u64 = 0xFFFF_FFFF_8000_0000;

/// Maximum number of concurrent agent partitions (`1..=MAX_AGENTS`).
pub const MAX_AGENTS: usize = 64;

/// Maximum number of total partition slots (Partition 0 + `MAX_AGENTS` agents).
pub const MAX_PARTITIONS: usize = 1 + MAX_AGENTS;

/// Default fixed `[KERNEL_TYPED_MEM]` length per agent (`16 MiB`).
pub const AGENT_FIXED_KERNEL_MEM: u64 = 16 * 1024 * 1024;

/// Fixed `[STATIC_DMA_ARENA]` length per agent (`16 MiB`, `hv_abi::STATIC_DMA_ARENA_SIZE`).
pub const AGENT_DMA_ARENA_SIZE: u64 = 16 * 1024 * 1024;

/// Kernel address-space identifier (`asid = 0`).
pub const KERNEL_ASID: u16 = 0;

/// Maximum concurrent user-process ASID (`1..=MAX_USER_ASIDS`).
pub const MAX_USER_ASIDS: u16 = 63;

/// Most vCPUs of an agent (`hv_abi::MAX_AGENT_VCPUS`).
pub const MAX_AGENT_VCPUS: usize = 4;

// ---------------------------------------------------------------------------
// Half-open host physical address range (`HpaRange`)
// ---------------------------------------------------------------------------

/// Half-open host physical address range `[base, base + len)`.
///
/// Mirrors `cvm_hv::partition_map::HpaRange`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HpaRange {
    pub base: u64,
    pub len: u64,
}

impl HpaRange {
    /// Exclusive end address in unbounded arithmetic.
    pub open spec fn end_nat(self) -> nat {
        (self.base as nat) + (self.len as nat)
    }

    /// Well-formed static 2 MiB-aligned HPA range fitting within 52-bit physical space.
    pub open spec fn wf(self) -> bool {
        self.len > 0
            && self.end_nat() <= MAX_HPA_END as nat
            && self.base % LARGE_PAGE_SIZE == 0
            && self.len % LARGE_PAGE_SIZE == 0
    }

    /// Well-formed non-empty 4 KiB-aligned HPA range fitting within 52-bit physical space.
    pub open spec fn wf_4k(self) -> bool {
        self.len > 0
            && self.end_nat() <= MAX_HPA_END as nat
            && self.base % PAGE_SIZE == 0
            && self.len % PAGE_SIZE == 0
    }

    /// True iff `a` and `b` share at least one physical byte.
    pub open spec fn overlaps(a: HpaRange, b: HpaRange) -> bool {
        a.len > 0
            && b.len > 0
            && (a.base as nat) < b.end_nat()
            && (b.base as nat) < a.end_nat()
    }

    /// True iff `a` and `b` share zero physical bytes.
    pub open spec fn disjoint(a: HpaRange, b: HpaRange) -> bool {
        !Self::overlaps(a, b)
    }

    /// True iff every byte of `inner` lies within `outer`.
    pub open spec fn contains_range(outer: HpaRange, inner: HpaRange) -> bool {
        inner.base >= outer.base && inner.end_nat() <= outer.end_nat()
    }

    /// True iff physical byte address `addr` lies in `[base, base + len)`.
    pub open spec fn contains_addr(self, addr: nat) -> bool {
        (self.base as nat) <= addr && addr < self.end_nat()
    }

    /// True iff `frame` is 4 KiB-aligned and `[frame, frame + PAGE_SIZE)` lies in `self`.
    pub open spec fn contains_frame(self, frame: u64) -> bool {
        frame % PAGE_SIZE == 0
            && Self::contains_range(self, HpaRange { base: frame, len: PAGE_SIZE })
    }

    /// True iff `base` is 2 MiB-aligned and the entire 2 MiB extent
    /// `[base, base + LARGE_PAGE_SIZE)` lies within `self`.
    pub open spec fn contains_huge_2m(self, base: u64) -> bool {
        base % LARGE_PAGE_SIZE == 0
            && (self.base as nat) <= base as nat
            && (base as nat) + (LARGE_PAGE_SIZE as nat) <= self.end_nat()
    }
}

/// Helper: bitmask alignment for `LARGE_PAGE_SIZE` equals modulo alignment.
proof fn lemma_large_align_mask_iff_mod(x: u64)
    ensures
        ((x & ((LARGE_PAGE_SIZE - 1) as u64)) == 0) == (x % LARGE_PAGE_SIZE == 0),
{
    assert(((x & 0x1F_FFFFu64) == 0) == (x % 0x20_0000u64 == 0)) by (bit_vector);
}

/// Helper: any 2 MiB-aligned address is also 4 KiB-aligned.
proof fn lemma_large_align_implies_page_align(x: u64)
    requires
        x % LARGE_PAGE_SIZE == 0,
    ensures
        x % PAGE_SIZE == 0,
{
    assert(x % 0x20_0000u64 == 0 ==> x % 0x1000u64 == 0) by (bit_vector);
}

/// Helper: `MAX_HPA_END` equals `2^52 = 0x0010_0000_0000_0000`.
proof fn lemma_max_hpa_end_value()
    ensures
        MAX_HPA_END == 0x0010_0000_0000_0000u64,
{
    assert((1u64 << 52u64) == 0x0010_0000_0000_0000u64) by (bit_vector);
}

/// Helper: a positive multiple of `m` is at least `m`.
proof fn lemma_pos_multiple_ge(x: nat, m: nat)
    requires
        m > 0,
        x > 0,
        x % m == 0,
    ensures
        x >= m,
{
    assert(x == (x / m) * m + x % m) by (nonlinear_arith)
        requires m > 0;
    assert(x >= m) by (nonlinear_arith)
        requires m > 0, x > 0, x == (x / m) * m;
}

/// Helper: sum of two multiples of `m` is a multiple of `m`.
proof fn lemma_add_multiple_is_multiple(a: nat, b: nat, m: nat)
    requires
        m > 0,
        a % m == 0,
        b % m == 0,
    ensures
        (a + b) % m == 0,
{
    let qa = a / m;
    let qb = b / m;
    assert(a == qa * m) by (nonlinear_arith)
        requires m > 0, a % m == 0, qa == a / m;
    assert(b == qb * m) by (nonlinear_arith)
        requires m > 0, b % m == 0, qb == b / m;
    assert(a + b == (qa + qb) * m) by (nonlinear_arith)
        requires a == qa * m, b == qb * m;
    vstd::arithmetic::div_mod::lemma_mod_multiples_basic((qa + qb) as int, m as int);
}

/// Helper: if `a < b` and both are multiples of `m > 0`, then `a + m <= b`.
proof fn lemma_lt_multiple_add_le(a: nat, b: nat, m: nat)
    requires
        m > 0,
        a < b,
        a % m == 0,
        b % m == 0,
    ensures
        a + m <= b,
{
    let qa = a / m;
    let qb = b / m;
    assert(a == qa * m) by (nonlinear_arith)
        requires m > 0, a % m == 0, qa == a / m;
    assert(b == qb * m) by (nonlinear_arith)
        requires m > 0, b % m == 0, qb == b / m;
    if qa >= qb {
        assert(qa * m >= qb * m) by (nonlinear_arith)
            requires m > 0, qa >= qb;
        assert(false);
    }
    assert(qa + 1 <= qb);
    assert((qa + 1) * m <= qb * m) by (nonlinear_arith)
        requires m > 0, qa + 1 <= qb;
    assert((qa + 1) * m == qa * m + m) by (nonlinear_arith);
}

/// Disjointness is symmetric.
pub proof fn lemma_disjoint_symmetric(a: HpaRange, b: HpaRange)
    ensures
        HpaRange::disjoint(a, b) == HpaRange::disjoint(b, a),
{
}

/// No well-formed (non-empty) range is disjoint from itself (irreflexivity of disjointness).
pub proof fn lemma_disjoint_irreflexive(a: HpaRange)
    requires
        a.len > 0,
    ensures
        HpaRange::overlaps(a, a),
        !HpaRange::disjoint(a, a),
{
}

/// Range containment is reflexive.
pub proof fn lemma_contains_range_reflexive(r: HpaRange)
    ensures
        HpaRange::contains_range(r, r),
{
}

/// Range containment is transitive.
pub proof fn lemma_contains_range_transitive(a: HpaRange, b: HpaRange, c: HpaRange)
    requires
        HpaRange::contains_range(a, b),
        HpaRange::contains_range(b, c),
    ensures
        HpaRange::contains_range(a, c),
{
}

/// Containment is monotone with respect to 4 KiB frame membership.
pub proof fn lemma_contains_range_monotone_frames(outer: HpaRange, inner: HpaRange, f: u64)
    requires
        HpaRange::contains_range(outer, inner),
        inner.contains_frame(f),
    ensures
        outer.contains_frame(f),
{
}

/// Disjoint ranges share no physical byte address.
pub proof fn lemma_disjoint_implies_no_shared_addr(a: HpaRange, b: HpaRange, addr: nat)
    requires
        HpaRange::disjoint(a, b),
    ensures
        !(a.contains_addr(addr) && b.contains_addr(addr)),
{
}

/// Disjoint ranges share no 4 KiB physical frame.
pub proof fn lemma_disjoint_implies_no_shared_frame(a: HpaRange, b: HpaRange, f: u64)
    requires
        HpaRange::disjoint(a, b),
    ensures
        !(a.contains_frame(f) && b.contains_frame(f)),
{
    if a.contains_frame(f) && b.contains_frame(f) {
        assert(a.len > 0);
        assert(b.len > 0);
        assert((a.base as nat) < b.end_nat());
        assert((b.base as nat) < a.end_nat());
        assert(HpaRange::overlaps(a, b));
    }
}

/// Converse for well-formed 2 MiB-aligned ranges: no shared 4 KiB frame implies disjointness.
pub proof fn lemma_no_shared_frame_implies_disjoint(a: HpaRange, b: HpaRange)
    requires
        a.wf(),
        b.wf(),
        forall|f: u64| !(a.contains_frame(f) && b.contains_frame(f)),
    ensures
        HpaRange::disjoint(a, b),
{
    if HpaRange::overlaps(a, b) {
        let f: u64 = if a.base >= b.base { a.base } else { b.base };
        lemma_large_align_implies_page_align(a.base);
        lemma_large_align_implies_page_align(b.base);
        assert(f % LARGE_PAGE_SIZE == 0);
        assert(f % PAGE_SIZE == 0);
        lemma_pos_multiple_ge(a.len as nat, LARGE_PAGE_SIZE as nat);
        lemma_pos_multiple_ge(b.len as nat, LARGE_PAGE_SIZE as nat);
        assert(a.len >= LARGE_PAGE_SIZE);
        assert(b.len >= LARGE_PAGE_SIZE);
        assert((f as nat) + (PAGE_SIZE as nat) <= (f as nat) + (LARGE_PAGE_SIZE as nat));
        if a.base >= b.base {
            assert(a.base == f);
            assert(f < b.end_nat());
            lemma_add_multiple_is_multiple(b.base as nat, b.len as nat, LARGE_PAGE_SIZE as nat);
            lemma_lt_multiple_add_le(f as nat, b.end_nat(), LARGE_PAGE_SIZE as nat);
            assert((f as nat) + (LARGE_PAGE_SIZE as nat) <= b.end_nat());
        } else {
            assert(b.base == f);
            assert(f < a.end_nat());
            lemma_add_multiple_is_multiple(a.base as nat, a.len as nat, LARGE_PAGE_SIZE as nat);
            lemma_lt_multiple_add_le(f as nat, a.end_nat(), LARGE_PAGE_SIZE as nat);
            assert((f as nat) + (LARGE_PAGE_SIZE as nat) <= a.end_nat());
        }
        assert(a.contains_frame(f));
        assert(b.contains_frame(f));
        assert(false);
    }
}

/// Sub-slices of disjoint outer ranges are themselves disjoint.
pub proof fn lemma_sub_ranges_disjoint(
    outer_a: HpaRange,
    outer_b: HpaRange,
    sub_a: HpaRange,
    sub_b: HpaRange,
)
    requires
        HpaRange::disjoint(outer_a, outer_b),
        HpaRange::contains_range(outer_a, sub_a),
        HpaRange::contains_range(outer_b, sub_b),
    ensures
        HpaRange::disjoint(sub_a, sub_b),
{
}

// ---------------------------------------------------------------------------
// Ghost model of partitions, frame pool, and StaticPartitionMap
// ---------------------------------------------------------------------------

/// Role of a static partition slot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PartitionKind {
    Partition0,
    Agent,
}

/// Ghost model of `cvm_hv::partition_map::PartitionSlice`.
pub struct PartitionSlice {
    pub partition_id: u16,
    pub kind: PartitionKind,
    pub hpa: HpaRange,
    pub dma_offset: u64,
    pub kernel_typed_len: u64,
    pub core_id: u16,
    pub vcpu_count: u16,
    pub p0_worker_id: u16,
    pub pt_quota_frames: u32,
}

impl PartitionSlice {
    /// Agent `[KERNEL_TYPED_MEM]` sub-slice: `[hpa.base, hpa.base + kernel_typed_len)`.
    pub open spec fn kernel_typed_range(self) -> HpaRange {
        HpaRange { base: self.hpa.base, len: self.kernel_typed_len }
    }

    /// Agent `[STATIC_DMA_ARENA]` sub-slice: `[hpa.base + dma_offset, hpa.base + dma_offset + 16 MiB)`.
    /// Defined for valid agents where `hpa.base + dma_offset` does not overflow `u64`.
    pub open spec fn dma_arena_range(self) -> HpaRange {
        HpaRange { base: (self.hpa.base + self.dma_offset) as u64, len: AGENT_DMA_ARENA_SIZE }
    }

    /// Membership in an agent's `[USER_AND_CACHE_UNTYPED]` region.
    ///
    /// Defined as frames strictly inside `self.hpa` and outside both `[KERNEL_TYPED_MEM]`
    /// and `[STATIC_DMA_ARENA]`, matching any valid `dma_offset` layout (including gaps).
    pub open spec fn user_untyped_contains_frame(self, frame: u64) -> bool {
        self.hpa.contains_frame(frame)
            && !self.kernel_typed_range().contains_frame(frame)
            && !self.dma_arena_range().contains_frame(frame)
    }

    /// Membership in `[KERNEL_TYPED_MEM]` for an agent.
    pub open spec fn kernel_typed_contains_frame(self, frame: u64) -> bool {
        self.kind == PartitionKind::Agent && self.kernel_typed_range().contains_frame(frame)
    }

    /// Membership in `[STATIC_DMA_ARENA]` for an agent.
    pub open spec fn dma_arena_contains_frame(self, frame: u64) -> bool {
        self.kind == PartitionKind::Agent && self.dma_arena_range().contains_frame(frame)
    }

    /// True iff the entire 2 MiB extent `[base, base + LARGE_PAGE_SIZE)` lies in an agent's
    /// `[STATIC_DMA_ARENA]`.
    pub open spec fn dma_arena_contains_huge_2m(self, base: u64) -> bool {
        self.kind == PartitionKind::Agent && self.dma_arena_range().contains_huge_2m(base)
    }

    /// vCPU `n` runs on core `core_id + n`.
    pub open spec fn runs_on(self, core: int) -> bool {
        self.core_id <= core < self.core_id + self.vcpu_count
    }

    /// True iff `self` satisfies all single-partition invariants checked by
    /// `StaticPartitionMap::validate()`.
    pub open spec fn wf(self) -> bool {
        self.hpa.wf()
            && self.hpa.len <= USER_VA_LIMIT
            && self.pt_quota_frames > 0
            && self.vcpu_count >= 1
            && match self.kind {
                PartitionKind::Partition0 =>
                    self.partition_id == 0
                        && self.vcpu_count == 1
                        && self.dma_offset == 0
                        && self.kernel_typed_len == 0,
                PartitionKind::Agent =>
                    self.partition_id >= 1
                        && (self.partition_id as usize) <= MAX_AGENTS
                        && (self.vcpu_count as usize) <= MAX_AGENT_VCPUS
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

    /// Translates `gpa` within this partition to its host physical address.
    pub open spec fn gpa_to_hpa(self, gpa: u64) -> nat {
        (self.hpa.base as nat) + (gpa as nat)
    }
}

/// Ghost model of `cvm_hv::partition_map::PtFramePool`.
pub struct PtFramePool {
    pub hpa: HpaRange,
}

impl PtFramePool {
    pub open spec fn wf(self) -> bool {
        self.hpa.wf()
    }

    /// Total number of 4 KiB frames in the pool.
    pub open spec fn total_frames(self) -> nat {
        (self.hpa.len / PAGE_SIZE) as nat
    }

    /// Physical frame address of the `idx`-th 4 KiB frame in the pool.
    pub open spec fn frame_at(self, idx: nat) -> nat {
        (self.hpa.base as nat) + idx * (PAGE_SIZE as nat)
    }
}

/// Prefix sum of `pt_quota_frames` across `parts[0..n]`.
pub open spec fn sum_quotas_prefix(parts: Seq<PartitionSlice>, n: int) -> nat
    decreases n,
{
    if n <= 0 {
        0
    } else {
        sum_quotas_prefix(parts, n - 1) + parts[n - 1].pt_quota_frames as nat
    }
}

/// Total `pt_quota_frames` requested across all partitions in `parts`.
pub open spec fn sum_quotas(parts: Seq<PartitionSlice>) -> nat {
    sum_quotas_prefix(parts, parts.len() as int)
}

/// Each partition's quota is bounded above by the sum of all quotas.
pub proof fn lemma_quota_le_sum(parts: Seq<PartitionSlice>, idx: int)
    requires
        0 <= idx < parts.len(),
    ensures
        parts[idx].pt_quota_frames as nat <= sum_quotas(parts),
{
    lemma_quota_le_sum_prefix(parts, idx, parts.len() as int);
}

proof fn lemma_quota_le_sum_prefix(parts: Seq<PartitionSlice>, idx: int, n: int)
    requires
        0 <= idx < n,
        n <= parts.len(),
    ensures
        parts[idx].pt_quota_frames as nat <= sum_quotas_prefix(parts, n),
    decreases n,
{
    if idx == n - 1 {
        assert(sum_quotas_prefix(parts, n)
            == sum_quotas_prefix(parts, n - 1) + parts[n - 1].pt_quota_frames as nat);
    } else {
        lemma_quota_le_sum_prefix(parts, idx, n - 1);
    }
}

/// If every partition allocates `used[i] <= parts[i].pt_quota_frames`, total allocated frames
/// do not exceed `sum_quotas(parts)`.
pub proof fn lemma_sum_used_le_sum_quotas(
    parts: Seq<PartitionSlice>,
    used: Seq<nat>,
)
    requires
        parts.len() == used.len(),
        forall|i: int| 0 <= i < parts.len() ==> used[i] <= parts[i].pt_quota_frames as nat,
    ensures
        sum_nat_prefix(used, used.len() as int) <= sum_quotas(parts),
{
    lemma_sum_used_le_sum_quotas_prefix(parts, used, parts.len() as int);
}

pub open spec fn sum_nat_prefix(xs: Seq<nat>, n: int) -> nat
    decreases n,
{
    if n <= 0 {
        0
    } else {
        sum_nat_prefix(xs, n - 1) + xs[n - 1]
    }
}

proof fn lemma_sum_used_le_sum_quotas_prefix(
    parts: Seq<PartitionSlice>,
    used: Seq<nat>,
    n: int,
)
    requires
        parts.len() == used.len(),
        0 <= n <= parts.len(),
        forall|i: int| 0 <= i < n ==> used[i] <= parts[i].pt_quota_frames as nat,
    ensures
        sum_nat_prefix(used, n) <= sum_quotas_prefix(parts, n),
    decreases n,
{
    if n > 0 {
        lemma_sum_used_le_sum_quotas_prefix(parts, used, n - 1);
    }
}

/// Ghost model of `cvm_hv::partition_map::StaticPartitionMap`.
pub struct StaticPartitionMap {
    pub hv_reserved: HpaRange,
    pub swiotlb: HpaRange,
    pub pt_pool: PtFramePool,
    pub partitions: Seq<PartitionSlice>,
}

impl StaticPartitionMap {
    /// Total number of static regions tracked for disjointness:
    /// `0` = `hv_reserved`, `1` = `swiotlb`, `2` = `pt_pool`, `3 + k` = `partitions[k].hpa`.
    pub open spec fn region_count(self) -> int {
        3 + self.partitions.len() as int
    }

    /// Indexes the unified array of static HPA regions (matching `StaticPartitionMap::validate()`).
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

    /// Well-formedness predicate matching `StaticPartitionMap::validate()`.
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
                0 <= k1 < k2 < self.partitions.len() ==>
                    self.partitions[k1].partition_id < self.partitions[k2].partition_id)
            && sum_quotas(self.partitions) <= self.pt_pool.total_frames()
            && (forall|k1: int, k2: int, core: int|
                0 <= k1 < k2 < self.partitions.len()
                    && (k1 == 0 || self.partitions[k1].vcpu_count > 1
                        || self.partitions[k2].vcpu_count > 1)
                ==> !(#[trigger] self.partitions[k1].runs_on(core)
                    && #[trigger] self.partitions[k2].runs_on(core)))
            && (forall|i: int, j: int|
                0 <= i < self.region_count()
                    && 0 <= j < self.region_count()
                    && i != j
                ==> HpaRange::disjoint(self.region_at(i), self.region_at(j)))
    }
}

// ---------------------------------------------------------------------------
// Core spatial disjointness proofs (Invariant 1, §3.3)
// ---------------------------------------------------------------------------

/// Nothing else runs on the cores of an agent with several vCPUs, and each of its cores runs one
/// of them. Neither does an agent run on the core of Partition 0.
pub proof fn lemma_vcpus_have_cores_of_their_own(map: StaticPartitionMap, k: int, j: int, core: int)
    requires
        map.wf(),
        1 <= k < map.partitions.len(),
        0 <= j < map.partitions.len(),
        map.partitions[k].runs_on(core),
        map.partitions[j].runs_on(core),
    ensures
        j != 0,
        map.partitions[k].vcpu_count > 1 ==> j == k,
        0 <= core - map.partitions[k].core_id < MAX_AGENT_VCPUS,
{
    assert(map.partitions[k].wf());
}

/// Every pair of distinct static regions among `{hv_reserved, swiotlb, pt_pool, partition[0..N]}`
/// has zero overlapping 4 KiB physical frames.
pub proof fn lemma_disjoint_slices_have_disjoint_frames(
    map: StaticPartitionMap,
    i: int,
    j: int,
    f: u64,
)
    requires
        map.wf(),
        0 <= i < map.region_count(),
        0 <= j < map.region_count(),
        i != j,
    ensures
        !(map.region_at(i).contains_frame(f) && map.region_at(j).contains_frame(f)),
{
    lemma_disjoint_implies_no_shared_frame(map.region_at(i), map.region_at(j), f);
}

/// For every agent `k >= 1`, `kernel_typed`, `dma_arena`, and `user_untyped` are:
/// 1. strictly contained in `R_k` (`partitions[k].hpa`),
/// 2. pairwise disjoint (so `dma_arena` never overlaps `kernel_typed` or `user_untyped`), and
/// 3. completely disjoint from every other partition `j != k`, `hv_reserved`, `swiotlb`,
///    and `pt_pool`.
pub proof fn lemma_agent_sub_slices_disjoint_and_confined(
    map: StaticPartitionMap,
    k: int,
)
    requires
        map.wf(),
        1 <= k < map.partitions.len(),
    ensures
        ({
            let p = map.partitions[k];
            let kt = p.kernel_typed_range();
            let dma = p.dma_arena_range();
            // Containment inside R_k
            HpaRange::contains_range(p.hpa, kt)
                && HpaRange::contains_range(p.hpa, dma)
                // Pairwise disjointness of the three agent sub-slices
                && HpaRange::disjoint(kt, dma)
                && (forall|f: u64| !(kt.contains_frame(f) && dma.contains_frame(f)))
                && (forall|f: u64| !(dma.contains_frame(f) && p.user_untyped_contains_frame(f)))
                && (forall|f: u64| !(kt.contains_frame(f) && p.user_untyped_contains_frame(f)))
                // Isolation from all other partitions j != k
                && (forall|j: int, f: u64|
                    0 <= j < map.partitions.len() && j != k ==>
                        !(map.partitions[j].hpa.contains_frame(f) && p.hpa.contains_frame(f)))
                // Isolation from hv_reserved, swiotlb, and pt_pool
                && (forall|f: u64|
                    p.hpa.contains_frame(f) ==>
                        !map.hv_reserved.contains_frame(f)
                            && !map.swiotlb.contains_frame(f)
                            && !map.pt_pool.hpa.contains_frame(f))
                // Non-empty kernel_typed, dma_arena, and remaining user_untyped capacity
                && kt.len > 0
                && dma.len == AGENT_DMA_ARENA_SIZE
                && (p.hpa.len as nat) >= (kt.len as nat) + (dma.len as nat) + (LARGE_PAGE_SIZE as nat)
        }),
{
    let p = map.partitions[k];
    assert(p.wf());
    assert(p.kind == PartitionKind::Agent);
    assert(p.hpa.end_nat() <= MAX_HPA_END as nat);
    assert((p.hpa.base as nat) + (p.dma_offset as nat) + (AGENT_DMA_ARENA_SIZE as nat)
        <= p.hpa.end_nat());

    let kt = p.kernel_typed_range();
    let dma = p.dma_arena_range();
    let kt_rel = HpaRange { base: 0, len: p.kernel_typed_len };
    let dma_rel = HpaRange { base: p.dma_offset, len: AGENT_DMA_ARENA_SIZE };

    // Shifting both disjoint relative ranges by p.hpa.base preserves disjointness.
    assert(HpaRange::disjoint(kt_rel, dma_rel));
    assert(kt.base == p.hpa.base);
    assert(dma.base == p.hpa.base + p.dma_offset);
    assert(HpaRange::disjoint(kt, dma));

    assert(HpaRange::contains_range(p.hpa, kt));
    assert(HpaRange::contains_range(p.hpa, dma));

    assert forall|f: u64| !(kt.contains_frame(f) && dma.contains_frame(f)) by {
        lemma_disjoint_implies_no_shared_frame(kt, dma, f);
    };

    assert forall|j: int, f: u64|
        0 <= j < map.partitions.len() && j != k implies
            !(map.partitions[j].hpa.contains_frame(f) && p.hpa.contains_frame(f))
    by {
        assert(map.region_at(3 + j) == map.partitions[j].hpa);
        assert(map.region_at(3 + k) == p.hpa);
        lemma_disjoint_slices_have_disjoint_frames(map, 3 + j, 3 + k, f);
    };

    assert forall|f: u64|
        p.hpa.contains_frame(f) implies
            !map.hv_reserved.contains_frame(f)
                && !map.swiotlb.contains_frame(f)
                && !map.pt_pool.hpa.contains_frame(f)
    by {
        assert(map.region_at(0) == map.hv_reserved);
        assert(map.region_at(1) == map.swiotlb);
        assert(map.region_at(2) == map.pt_pool.hpa);
        assert(map.region_at(3 + k) == p.hpa);
        lemma_disjoint_slices_have_disjoint_frames(map, 3 + k, 0, f);
        lemma_disjoint_slices_have_disjoint_frames(map, 3 + k, 1, f);
        lemma_disjoint_slices_have_disjoint_frames(map, 3 + k, 2, f);
    };
}

/// The sum of per-partition page-table quotas never exceeds `pt_pool.total_frames()`,
/// any per-partition usage within quota fits in the pool, and every frame allocated from
/// `pt_pool` is disjoint from `hv_reserved`, `swiotlb`, and every partition slice `R_k`.
pub proof fn lemma_pt_pool_quota_bounds(map: StaticPartitionMap, used: Seq<nat>)
    requires
        map.wf(),
        used.len() == map.partitions.len(),
        forall|i: int| 0 <= i < map.partitions.len() ==> used[i] <= map.partitions[i].pt_quota_frames as nat,
    ensures
        sum_quotas(map.partitions) <= map.pt_pool.total_frames(),
        sum_nat_prefix(used, used.len() as int) <= map.pt_pool.total_frames(),
        forall|idx: nat| idx < map.pt_pool.total_frames() ==> ({
            let f = (#[trigger] map.pt_pool.frame_at(idx)) as u64;
            map.pt_pool.frame_at(idx) < MAX_HPA_END as nat
                && map.pt_pool.hpa.contains_frame(f)
                && !map.hv_reserved.contains_frame(f)
                && !map.swiotlb.contains_frame(f)
                && (forall|k: int| 0 <= k < map.partitions.len() ==>
                    !(#[trigger] map.partitions[k]).hpa.contains_frame(f))
        }),
{
    lemma_sum_used_le_sum_quotas(map.partitions, used);
    lemma_large_align_implies_page_align(map.pt_pool.hpa.base);
    lemma_large_align_implies_page_align(map.pt_pool.hpa.len);

    assert forall|idx: nat| idx < map.pt_pool.total_frames() implies ({
        let f = (#[trigger] map.pt_pool.frame_at(idx)) as u64;
        map.pt_pool.frame_at(idx) < MAX_HPA_END as nat
            && map.pt_pool.hpa.contains_frame(f)
            && !map.hv_reserved.contains_frame(f)
            && !map.swiotlb.contains_frame(f)
            && (forall|k: int| 0 <= k < map.partitions.len() ==>
                !(#[trigger] map.partitions[k]).hpa.contains_frame(f))
    }) by {
        let total = map.pt_pool.total_frames();
        assert(total * (PAGE_SIZE as nat) == map.pt_pool.hpa.len as nat);
        assert((idx + 1) * (PAGE_SIZE as nat) <= total * (PAGE_SIZE as nat)) by (nonlinear_arith)
            requires idx < total;
        let addr = map.pt_pool.frame_at(idx);
        assert(addr + (PAGE_SIZE as nat) <= map.pt_pool.hpa.end_nat());
        assert(addr < MAX_HPA_END as nat);
        let f = addr as u64;
        assert(f as nat == addr);
        assert(f % PAGE_SIZE == 0) by (nonlinear_arith)
            requires
                map.pt_pool.hpa.base % PAGE_SIZE == 0,
                addr == (map.pt_pool.hpa.base as nat) + idx * (PAGE_SIZE as nat),
                f as nat == addr;
        assert(map.pt_pool.hpa.contains_frame(f));
        assert(map.region_at(0) == map.hv_reserved);
        assert(map.region_at(1) == map.swiotlb);
        assert(map.region_at(2) == map.pt_pool.hpa);
        lemma_disjoint_slices_have_disjoint_frames(map, 2, 0, f);
        lemma_disjoint_slices_have_disjoint_frames(map, 2, 1, f);
        assert forall|k: int| 0 <= k < map.partitions.len() implies
            !(#[trigger] map.partitions[k]).hpa.contains_frame(f)
        by {
            assert(map.region_at(3 + k) == map.partitions[k].hpa);
            lemma_disjoint_slices_have_disjoint_frames(map, 2, 3 + k, f);
        };
    };
}

/// Refinement of `StaticPartitionMap::gpa_to_hpa`: in-bounds GPA translation maps
/// strictly inside `R_k` and is injective across distinct partitions.
pub proof fn lemma_refinement_gpa_to_hpa(
    map: StaticPartitionMap,
    k1: int,
    g1: u64,
    k2: int,
    g2: u64,
)
    requires
        map.wf(),
        0 <= k1 < map.partitions.len(),
        g1 < map.partitions[k1].hpa.len,
        0 <= k2 < map.partitions.len(),
        g2 < map.partitions[k2].hpa.len,
    ensures
        map.partitions[k1].hpa.contains_addr(map.partitions[k1].gpa_to_hpa(g1)),
        map.partitions[k2].hpa.contains_addr(map.partitions[k2].gpa_to_hpa(g2)),
        map.partitions[k1].gpa_to_hpa(g1) < MAX_HPA_END as nat,
        map.partitions[k2].gpa_to_hpa(g2) < MAX_HPA_END as nat,
        k1 != k2 ==> map.partitions[k1].gpa_to_hpa(g1) != map.partitions[k2].gpa_to_hpa(g2),
        (k1 == k2 && g1 != g2) ==>
            map.partitions[k1].gpa_to_hpa(g1) != map.partitions[k2].gpa_to_hpa(g2),
{
    let a1 = map.partitions[k1].gpa_to_hpa(g1);
    let a2 = map.partitions[k2].gpa_to_hpa(g2);
    assert(map.partitions[k1].hpa.contains_addr(a1));
    assert(map.partitions[k2].hpa.contains_addr(a2));
    if k1 != k2 {
        assert(map.region_at(3 + k1) == map.partitions[k1].hpa);
        assert(map.region_at(3 + k2) == map.partitions[k2].hpa);
        lemma_disjoint_implies_no_shared_addr(map.region_at(3 + k1), map.region_at(3 + k2), a1);
        assert(!map.partitions[k2].hpa.contains_addr(a1));
        assert(a1 != a2);
    }
}

// ---------------------------------------------------------------------------
// Ghost model of page-table state (`PtEntry`, `PtState`) — foundation for HV41
// ---------------------------------------------------------------------------

/// Ghost leaf mapping attributes matching `cvm_hv::page_table::PageTableEntry`.
pub struct PtEntry {
    pub phys_frame: u64,
    pub is_user: bool,
    pub is_writable: bool,
    pub is_executable: bool,
    pub is_huge_2m: bool,
}

impl PtEntry {
    /// True iff 4 KiB frame `f` is covered by this leaf entry.
    ///
    /// For a 4 KiB leaf, only `phys_frame` is covered; for a 2 MiB huge leaf, every
    /// 4 KiB-aligned frame in `[phys_frame, phys_frame + LARGE_PAGE_SIZE)` is covered.
    pub open spec fn covers_frame(self, f: u64) -> bool {
        if !self.is_huge_2m {
            f == self.phys_frame
        } else {
            f % PAGE_SIZE == 0
                && self.phys_frame as nat <= f as nat
                && (f as nat) + (PAGE_SIZE as nat)
                    <= (self.phys_frame as nat) + (LARGE_PAGE_SIZE as nat)
        }
    }
}

/// Helper: every 4 KiB frame covered by a confined entry lies inside `outer`.
proof fn lemma_covers_frame_in_range(outer: HpaRange, e: PtEntry, f: u64)
    requires
        e.covers_frame(f),
        e.is_huge_2m ==> outer.contains_huge_2m(e.phys_frame),
        !e.is_huge_2m ==> outer.contains_frame(e.phys_frame),
    ensures
        outer.contains_frame(f),
{
}

/// True iff `va` lies in the guest-installable lower half (`va < 2^47`).
pub open spec fn is_user_va(va: u64) -> bool {
    va < USER_VA_LIMIT
}

/// True iff `va` lies in the supervisor-only entry area (`ENTRY_AREA_VA`).
pub open spec fn is_entry_area_va(va: u64) -> bool {
    va >= ENTRY_AREA_VA_MIN
}

/// Ghost page-table state for a single hardware `CR3` root belonging to one partition.
pub struct PtState {
    pub asid: u16,
    pub root_frame: u64,
    /// Virtual-address -> leaf translation map.
    pub mappings: Map<u64, PtEntry>,
    /// Intermediate table frames (PDPT/PD/PT) owned by this root within `pt_pool`.
    pub owned_tables: Set<u64>,
}

impl PtState {
    /// True iff `f` is a valid 4 KiB target frame for Partition `owner`'s lower-half mappings.
    ///
    /// - Agents (`owner >= 1`) may map only frames strictly inside their own slice `R_owner`.
    /// - Partition 0 (`owner == 0`) may map frames inside `R_0` or any agent `k`'s
    ///   `[STATIC_DMA_ARENA]` (`D_k`).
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

    /// True iff the entire 2 MiB extent `[base, base + LARGE_PAGE_SIZE)` is a valid target
    /// for Partition `owner`'s lower-half huge-leaf mappings.
    ///
    /// - Agents (`owner >= 1`) may map only 2 MiB extents strictly inside `R_owner`.
    /// - Partition 0 (`owner == 0`) may map 2 MiB extents strictly inside `R_0` or any
    ///   agent `k`'s `[STATIC_DMA_ARENA]` (`D_k`).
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

    /// Well-formedness and confinement invariant for a `CR3` root owned by `partitions[owner]`.
    pub open spec fn wf(self, map: StaticPartitionMap, owner: int) -> bool {
        0 <= owner < map.partitions.len()
            && self.asid <= MAX_USER_ASIDS
            && self.owned_tables.len() <= map.partitions[owner].pt_quota_frames as nat
            && map.pt_pool.hpa.contains_frame(self.root_frame)
            && (forall|t: u64| self.owned_tables.contains(t) ==> map.pt_pool.hpa.contains_frame(t))
            // Every mapped virtual address lies in either the lower half or ENTRY_AREA_VA.
            && (forall|va: u64| self.mappings.contains_key(va) ==>
                is_user_va(va) || is_entry_area_va(va))
            // Lower-half confinement (Invariant 2, §3.3), covering full 2 MiB extents for huge leaves.
            && (forall|va: u64| self.mappings.contains_key(va) && is_user_va(va) ==> ({
                let e = #[trigger] self.mappings[va];
                e.is_user
                    && if e.is_huge_2m {
                        self.asid == KERNEL_ASID
                            && va % LARGE_PAGE_SIZE == 0
                            && (va as nat) + (LARGE_PAGE_SIZE as nat) <= USER_VA_LIMIT as nat
                            && Self::allowed_guest_huge_2m(map, owner, e.phys_frame)
                    } else {
                        va % PAGE_SIZE == 0
                            && Self::allowed_guest_frame(map, owner, e.phys_frame)
                    }
            }))
            // Supervisor entry-area confinement (§3.3): 4 KiB-aligned, U/S = 0, inside hv_reserved, no W+X.
            && (forall|va: u64| self.mappings.contains_key(va) && is_entry_area_va(va) ==> ({
                let e = #[trigger] self.mappings[va];
                va % PAGE_SIZE == 0
                    && !e.is_user
                    && !e.is_huge_2m
                    && !(e.is_writable && e.is_executable)
                    && map.hv_reserved.contains_frame(e.phys_frame)
            }))
    }
}

/// Confinement consequence for any well-formed `PtState` on a valid `StaticPartitionMap`:
/// 1. Every intermediate table frame (and `root_frame`) is disjoint from `hv_reserved`,
///    `swiotlb`, and every partition slice `R_k`.
/// 2. Every constituent 4 KiB frame `f` covered by any lower-half leaf (4 KiB or 2 MiB) of an
///    agent `k >= 1` never aliases `hv_reserved`, `swiotlb`, `pt_pool`, or any other partition `j != k`.
/// 3. Every constituent 4 KiB frame `f` covered by any lower-half leaf (4 KiB or 2 MiB) of
///    Partition 0 never aliases `hv_reserved`, `swiotlb`, `pt_pool`, or any agent's
///    `kernel_typed_mem` or `user_untyped`.
/// 4. Every entry-area leaf is 4 KiB-aligned, supervisor-only (`!is_user`), non-W+X, and
///    disjoint from `swiotlb`, `pt_pool`, and all partition slices `R_k`.
pub proof fn lemma_pt_state_confinement(
    map: StaticPartitionMap,
    owner: int,
    pt: PtState,
)
    requires
        map.wf(),
        pt.wf(map, owner),
    ensures
        // 1. Root and owned table frames stay inside pt_pool and away from all other static regions.
        !map.hv_reserved.contains_frame(pt.root_frame)
            && !map.swiotlb.contains_frame(pt.root_frame)
            && (forall|k: int| 0 <= k < map.partitions.len() ==>
                !(#[trigger] map.partitions[k]).hpa.contains_frame(pt.root_frame)),
        forall|t: u64|
            #[trigger] pt.owned_tables.contains(t) ==>
                !map.hv_reserved.contains_frame(t)
                    && !map.swiotlb.contains_frame(t)
                    && (forall|k: int| 0 <= k < map.partitions.len() ==>
                        !(#[trigger] map.partitions[k]).hpa.contains_frame(t)),
        // 2. Every 4 KiB frame covered by an agent lower-half leaf is strictly confined to R_owner.
        owner >= 1 ==> forall|va: u64, f: u64|
            pt.mappings.contains_key(va)
                && is_user_va(va)
                && #[trigger] pt.mappings[va].covers_frame(f)
            ==>
                !map.hv_reserved.contains_frame(f)
                    && !map.swiotlb.contains_frame(f)
                    && !map.pt_pool.hpa.contains_frame(f)
                    && (forall|j: int| 0 <= j < map.partitions.len() && j != owner ==>
                        !(#[trigger] map.partitions[j]).hpa.contains_frame(f)),
        // 3. Every 4 KiB frame covered by a Partition 0 lower-half leaf never exposes any agent's
        //    kernel_typed_mem or user_untyped.
        owner == 0 ==> forall|va: u64, f: u64|
            pt.mappings.contains_key(va)
                && is_user_va(va)
                && #[trigger] pt.mappings[va].covers_frame(f)
            ==>
                !map.hv_reserved.contains_frame(f)
                    && !map.swiotlb.contains_frame(f)
                    && !map.pt_pool.hpa.contains_frame(f)
                    && (forall|k: int| 1 <= k < map.partitions.len() ==>
                        !(#[trigger] map.partitions[k]).kernel_typed_contains_frame(f)
                            && !map.partitions[k].user_untyped_contains_frame(f)),
        // 4. Supervisor entry-area mappings are disjoint from swiotlb, pt_pool, and all R_k.
        forall|va: u64|
            pt.mappings.contains_key(va) && is_entry_area_va(va) ==> ({
                let e = #[trigger] pt.mappings[va];
                !e.is_user
                    && !(e.is_writable && e.is_executable)
                    && !map.swiotlb.contains_frame(e.phys_frame)
                    && !map.pt_pool.hpa.contains_frame(e.phys_frame)
                    && (forall|k: int| 0 <= k < map.partitions.len() ==>
                        !(#[trigger] map.partitions[k]).hpa.contains_frame(e.phys_frame))
            }),
{
    assert(map.region_at(0) == map.hv_reserved);
    assert(map.region_at(1) == map.swiotlb);
    assert(map.region_at(2) == map.pt_pool.hpa);
    lemma_disjoint_slices_have_disjoint_frames(map, 2, 0, pt.root_frame);
    lemma_disjoint_slices_have_disjoint_frames(map, 2, 1, pt.root_frame);
    assert forall|k: int| 0 <= k < map.partitions.len() implies
        !(#[trigger] map.partitions[k]).hpa.contains_frame(pt.root_frame)
    by {
        assert(map.region_at(3 + k) == map.partitions[k].hpa);
        lemma_disjoint_slices_have_disjoint_frames(map, 2, 3 + k, pt.root_frame);
    };

    assert forall|t: u64|
        #[trigger] pt.owned_tables.contains(t) implies
            !map.hv_reserved.contains_frame(t)
                && !map.swiotlb.contains_frame(t)
                && (forall|k: int| 0 <= k < map.partitions.len() ==>
                    !(#[trigger] map.partitions[k]).hpa.contains_frame(t))
    by {
        assert(map.pt_pool.hpa.contains_frame(t));
        lemma_disjoint_slices_have_disjoint_frames(map, 2, 0, t);
        lemma_disjoint_slices_have_disjoint_frames(map, 2, 1, t);
        assert forall|k: int| 0 <= k < map.partitions.len() implies
            !(#[trigger] map.partitions[k]).hpa.contains_frame(t)
        by {
            assert(map.region_at(3 + k) == map.partitions[k].hpa);
            lemma_disjoint_slices_have_disjoint_frames(map, 2, 3 + k, t);
        };
    };

    if owner >= 1 {
        lemma_agent_sub_slices_disjoint_and_confined(map, owner);
        assert forall|va: u64, f: u64|
            pt.mappings.contains_key(va)
                && is_user_va(va)
                && #[trigger] pt.mappings[va].covers_frame(f)
            implies
                !map.hv_reserved.contains_frame(f)
                    && !map.swiotlb.contains_frame(f)
                    && !map.pt_pool.hpa.contains_frame(f)
                    && (forall|j: int| 0 <= j < map.partitions.len() && j != owner ==>
                        !(#[trigger] map.partitions[j]).hpa.contains_frame(f))
        by {
            let e = pt.mappings[va];
            lemma_covers_frame_in_range(map.partitions[owner].hpa, e, f);
            assert(map.partitions[owner].hpa.contains_frame(f));
        };
    } else {
        assert forall|va: u64, f: u64|
            pt.mappings.contains_key(va)
                && is_user_va(va)
                && #[trigger] pt.mappings[va].covers_frame(f)
            implies
                !map.hv_reserved.contains_frame(f)
                    && !map.swiotlb.contains_frame(f)
                    && !map.pt_pool.hpa.contains_frame(f)
                    && (forall|k: int| 1 <= k < map.partitions.len() ==>
                        !(#[trigger] map.partitions[k]).kernel_typed_contains_frame(f)
                            && !map.partitions[k].user_untyped_contains_frame(f))
        by {
            let e = pt.mappings[va];
            let in_p0 = if e.is_huge_2m {
                map.partitions[0].hpa.contains_huge_2m(e.phys_frame)
            } else {
                map.partitions[0].hpa.contains_frame(e.phys_frame)
            };
            if in_p0 {
                lemma_covers_frame_in_range(map.partitions[0].hpa, e, f);
                assert(map.partitions[0].hpa.contains_frame(f));
                assert(map.region_at(3) == map.partitions[0].hpa);
                lemma_disjoint_slices_have_disjoint_frames(map, 3, 0, f);
                lemma_disjoint_slices_have_disjoint_frames(map, 3, 1, f);
                lemma_disjoint_slices_have_disjoint_frames(map, 3, 2, f);
                assert forall|k: int| 1 <= k < map.partitions.len() implies
                    !(#[trigger] map.partitions[k]).kernel_typed_contains_frame(f)
                        && !map.partitions[k].user_untyped_contains_frame(f)
                by {
                    assert(map.region_at(3 + k) == map.partitions[k].hpa);
                    lemma_disjoint_slices_have_disjoint_frames(map, 3, 3 + k, f);
                    if map.partitions[k].kernel_typed_range().contains_frame(f) {
                        lemma_contains_range_monotone_frames(
                            map.partitions[k].hpa,
                            map.partitions[k].kernel_typed_range(),
                            f,
                        );
                    }
                };
            } else {
                let src_k = if e.is_huge_2m {
                    assert(exists|k: int| 1 <= k < map.partitions.len()
                        && (#[trigger] map.partitions[k]).dma_arena_contains_huge_2m(e.phys_frame));
                    choose|k: int| 1 <= k < map.partitions.len()
                        && (#[trigger] map.partitions[k]).dma_arena_contains_huge_2m(e.phys_frame)
                } else {
                    assert(exists|k: int| 1 <= k < map.partitions.len()
                        && (#[trigger] map.partitions[k]).dma_arena_contains_frame(e.phys_frame));
                    choose|k: int| 1 <= k < map.partitions.len()
                        && (#[trigger] map.partitions[k]).dma_arena_contains_frame(e.phys_frame)
                };
                lemma_covers_frame_in_range(map.partitions[src_k].dma_arena_range(), e, f);
                lemma_agent_sub_slices_disjoint_and_confined(map, src_k);
                assert(map.partitions[src_k].dma_arena_range().contains_frame(f));
                lemma_contains_range_monotone_frames(
                    map.partitions[src_k].hpa,
                    map.partitions[src_k].dma_arena_range(),
                    f,
                );
                assert(map.partitions[src_k].hpa.contains_frame(f));
                assert forall|k: int| 1 <= k < map.partitions.len() implies
                    !(#[trigger] map.partitions[k]).kernel_typed_contains_frame(f)
                        && !map.partitions[k].user_untyped_contains_frame(f)
                by {
                    if k == src_k {
                        assert(map.partitions[k].dma_arena_range().contains_frame(f));
                    } else {
                        assert(map.region_at(3 + src_k) == map.partitions[src_k].hpa);
                        assert(map.region_at(3 + k) == map.partitions[k].hpa);
                        lemma_disjoint_slices_have_disjoint_frames(map, 3 + src_k, 3 + k, f);
                        if map.partitions[k].kernel_typed_range().contains_frame(f) {
                            lemma_contains_range_monotone_frames(
                                map.partitions[k].hpa,
                                map.partitions[k].kernel_typed_range(),
                                f,
                            );
                        }
                    }
                };
            }
        };
    }

    assert forall|va: u64|
        pt.mappings.contains_key(va) && is_entry_area_va(va) implies ({
            let e = #[trigger] pt.mappings[va];
            !e.is_user
                && !(e.is_writable && e.is_executable)
                && !map.swiotlb.contains_frame(e.phys_frame)
                && !map.pt_pool.hpa.contains_frame(e.phys_frame)
                && (forall|k: int| 0 <= k < map.partitions.len() ==>
                    !(#[trigger] map.partitions[k]).hpa.contains_frame(e.phys_frame))
        })
    by {
        let e = pt.mappings[va];
        assert(map.hv_reserved.contains_frame(e.phys_frame));
        assert(map.region_at(0) == map.hv_reserved);
        assert(map.region_at(1) == map.swiotlb);
        assert(map.region_at(2) == map.pt_pool.hpa);
        lemma_disjoint_slices_have_disjoint_frames(map, 0, 1, e.phys_frame);
        lemma_disjoint_slices_have_disjoint_frames(map, 0, 2, e.phys_frame);
        assert forall|k: int| 0 <= k < map.partitions.len() implies
            !(#[trigger] map.partitions[k]).hpa.contains_frame(e.phys_frame)
        by {
            assert(map.region_at(3 + k) == map.partitions[k].hpa);
            lemma_disjoint_slices_have_disjoint_frames(map, 0, 3 + k, e.phys_frame);
        };
    };
}

// ---------------------------------------------------------------------------
// Executable runtime checks mirroring `cvm_hv::partition_map`
// ---------------------------------------------------------------------------

/// Runtime check equivalent to `HpaRange::wf()` (`is_valid_large_range` in `partition_map.rs`).
pub fn is_valid_large_range(r: &HpaRange) -> (ok: bool)
    ensures
        ok == r.wf(),
{
    if r.len == 0 {
        return false;
    }
    let mask = LARGE_PAGE_SIZE - 1;
    let base_aligned = (r.base & mask) == 0;
    let len_aligned = (r.len & mask) == 0;
    proof {
        lemma_large_align_mask_iff_mod(r.base);
        lemma_large_align_mask_iff_mod(r.len);
    }
    if !base_aligned || !len_aligned {
        return false;
    }
    match r.base.checked_add(r.len) {
        Some(end) => end <= MAX_HPA_END,
        None => false,
    }
}

/// Runtime disjointness check between two validated `HpaRange`s, proving it implies
/// mathematical byte- and frame-level disjointness.
pub fn check_disjoint_ranges(a: &HpaRange, b: &HpaRange) -> (disjoint: bool)
    requires
        a.wf(),
        b.wf(),
    ensures
        disjoint == HpaRange::disjoint(*a, *b),
        disjoint ==> (forall|f: u64| !(a.contains_frame(f) && b.contains_frame(f))),
        disjoint ==> (forall|addr: nat| !(a.contains_addr(addr) && b.contains_addr(addr))),
{
    let a_end = a.base + a.len;
    let b_end = b.base + b.len;
    let overlaps = a.base < b_end && b.base < a_end;
    let disjoint = !overlaps;
    proof {
        if disjoint {
            assert forall|f: u64| !(a.contains_frame(f) && b.contains_frame(f)) by {
                lemma_disjoint_implies_no_shared_frame(*a, *b, f);
            };
            assert forall|addr: nat| !(a.contains_addr(addr) && b.contains_addr(addr)) by {
                lemma_disjoint_implies_no_shared_addr(*a, *b, addr);
            };
        }
    }
    disjoint
}

/// Runtime pairwise validation and disjointness check mirroring the overlap loop in
/// `StaticPartitionMap::validate()` (`crates/cvm-hv/src/partition_map.rs`).
pub fn check_partition_map_disjoint(ranges: &[HpaRange]) -> (ok: bool)
    ensures
        ok ==> (forall|i: int| 0 <= i < ranges@.len() ==> (#[trigger] ranges@[i]).wf()),
        ok ==> (forall|i: int, j: int|
            0 <= i < ranges@.len() && 0 <= j < ranges@.len() && i != j ==>
                HpaRange::disjoint(ranges@[i], ranges@[j])),
        ok ==> (forall|i: int, j: int, f: u64|
            0 <= i < ranges@.len() && 0 <= j < ranges@.len() && i != j ==>
                !(ranges@[i].contains_frame(f) && ranges@[j].contains_frame(f))),
{
    let n = ranges.len();

    let mut idx: usize = 0;
    while idx < n
        invariant
            0 <= idx <= n,
            n == ranges@.len(),
            forall|k: int| 0 <= k < idx ==> (#[trigger] ranges@[k]).wf(),
        decreases n - idx,
    {
        if !is_valid_large_range(&ranges[idx]) {
            return false;
        }
        idx += 1;
    }

    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == ranges@.len(),
            forall|k: int| 0 <= k < n ==> (#[trigger] ranges@[k]).wf(),
            forall|a: int, b: int|
                0 <= a < i && a < b < n ==> HpaRange::disjoint(ranges@[a], ranges@[b]),
        decreases n - i,
    {
        let mut j: usize = i + 1;
        while j < n
            invariant
                0 <= i < n,
                i + 1 <= j <= n,
                n == ranges@.len(),
                forall|k: int| 0 <= k < n ==> (#[trigger] ranges@[k]).wf(),
                forall|a: int, b: int|
                    0 <= a < i && a < b < n ==> HpaRange::disjoint(ranges@[a], ranges@[b]),
                forall|b: int|
                    i < b < j ==> HpaRange::disjoint(ranges@[i as int], ranges@[b]),
            decreases n - j,
        {
            if !check_disjoint_ranges(&ranges[i], &ranges[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }

    proof {
        assert forall|a: int, b: int|
            0 <= a < n && 0 <= b < n && a != b implies
                HpaRange::disjoint(ranges@[a], ranges@[b])
        by {
            if a < b {
                assert(HpaRange::disjoint(ranges@[a], ranges@[b]));
            } else {
                assert(HpaRange::disjoint(ranges@[b], ranges@[a]));
                lemma_disjoint_symmetric(ranges@[b], ranges@[a]);
            }
        };
        assert forall|a: int, b: int, f: u64|
            0 <= a < n && 0 <= b < n && a != b implies
                !(ranges@[a].contains_frame(f) && ranges@[b].contains_frame(f))
        by {
            lemma_disjoint_implies_no_shared_frame(ranges@[a], ranges@[b], f);
        };
    }

    true
}

// ---------------------------------------------------------------------------
// Non-vacuity witness: P0 + 2 agents + hv_reserved + swiotlb + pt_pool
// ---------------------------------------------------------------------------

/// Shared concrete two-agent `StaticPartitionMap` mirroring `small_valid_map()` in
/// `crates/cvm-hv/src/partition_map.rs`.
pub open spec fn two_agent_witness_map() -> StaticPartitionMap {
    let hv_reserved = HpaRange { base: 0x0020_0000, len: 0x0080_0000 };     // 8 MiB: [2 MiB, 10 MiB)
    let swiotlb = HpaRange { base: 0x00A0_0000, len: 0x0400_0000 };         // 64 MiB: [10 MiB, 74 MiB)
    let pt_pool = PtFramePool {
        hpa: HpaRange { base: 0x04A0_0000, len: 0x0060_0000 },              // 6 MiB: [74 MiB, 80 MiB), 1536 frames
    };

    let p0 = PartitionSlice {
        partition_id: 0,
        kind: PartitionKind::Partition0,
        hpa: HpaRange { base: 0x0500_0000, len: 0x0100_0000 },              // 16 MiB: [80 MiB, 96 MiB)
        dma_offset: 0,
        kernel_typed_len: 0,
        core_id: 0,
        vcpu_count: 1,
        p0_worker_id: 0,
        pt_quota_frames: 512,
    };

    let a1 = PartitionSlice {
        partition_id: 1,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x0600_0000, len: 0x0400_0000 },              // 64 MiB: [96 MiB, 160 MiB)
        dma_offset: AGENT_FIXED_KERNEL_MEM,                                 // [0x0700_0000, 0x0800_0000)
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,                           // [0x0600_0000, 0x0700_0000)
        core_id: 2,
        vcpu_count: 1,
        p0_worker_id: 0,
        pt_quota_frames: 512,
    };

    let a2 = PartitionSlice {
        partition_id: 2,
        kind: PartitionKind::Agent,
        hpa: HpaRange { base: 0x0A00_0000, len: 0x0400_0000 },              // 64 MiB: [160 MiB, 224 MiB)
        dma_offset: AGENT_FIXED_KERNEL_MEM,
        kernel_typed_len: AGENT_FIXED_KERNEL_MEM,
        core_id: 3,
        vcpu_count: 4,
        p0_worker_id: 1,
        pt_quota_frames: 512,
    };

    StaticPartitionMap { hv_reserved, swiotlb, pt_pool, partitions: seq![p0, a1, a2] }
}

/// Proves `two_agent_witness_map()` satisfies `StaticPartitionMap::wf()`.
proof fn lemma_two_agent_witness_map_wf()
    ensures
        two_agent_witness_map().wf(),
        two_agent_witness_map().partitions.len() == 3,
{
    let map = two_agent_witness_map();
    let hv_reserved = map.hv_reserved;
    let swiotlb = map.swiotlb;
    let pt_pool = map.pt_pool;
    let p0 = map.partitions[0];
    let a1 = map.partitions[1];
    let a2 = map.partitions[2];
    let parts = map.partitions;

    // Unroll the 3-element quota sum: 512 + 512 + 512 == 1536 == (6 MiB / 4 KiB).
    assert(sum_quotas_prefix(parts, 0) == 0);
    assert(sum_quotas_prefix(parts, 1) == 512);
    assert(sum_quotas_prefix(parts, 2) == 1024);
    assert(sum_quotas_prefix(parts, 3) == 1536);
    assert(map.pt_pool.total_frames() == 1536);

    // Establish exact shifted constant values for bit-shift constants.
    lemma_max_hpa_end_value();
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);

    assert(hv_reserved.base == 0x0020_0000u64 && hv_reserved.len == 0x0080_0000u64);
    assert(swiotlb.base == 0x00A0_0000u64 && swiotlb.len == 0x0400_0000u64);
    assert(pt_pool.hpa.base == 0x04A0_0000u64 && pt_pool.hpa.len == 0x0060_0000u64);
    assert(LARGE_PAGE_SIZE == 0x0020_0000u64);
    assert(hv_reserved.base % LARGE_PAGE_SIZE == 0 && hv_reserved.len % LARGE_PAGE_SIZE == 0);
    assert(swiotlb.base % LARGE_PAGE_SIZE == 0 && swiotlb.len % LARGE_PAGE_SIZE == 0);
    assert(pt_pool.hpa.base % LARGE_PAGE_SIZE == 0 && pt_pool.hpa.len % LARGE_PAGE_SIZE == 0);
    assert(map.hv_reserved.wf());
    assert(map.swiotlb.wf());
    assert(map.pt_pool.wf());
    assert(p0.wf());
    assert(a1.wf());
    assert(a2.wf());

    assert forall|i: int, j: int|
        0 <= i < map.region_count()
            && 0 <= j < map.region_count()
            && i != j
        implies HpaRange::disjoint(map.region_at(i), map.region_at(j))
    by {
        assert(map.region_count() == 6);
        assert(map.region_at(0) == hv_reserved);
        assert(map.region_at(1) == swiotlb);
        assert(map.region_at(2) == pt_pool.hpa);
        assert(map.region_at(3) == p0.hpa);
        assert(map.region_at(4) == a1.hpa);
        assert(map.region_at(5) == a2.hpa);
    };

    assert(map.wf());
}

/// Concrete two-agent `StaticPartitionMap` proving that `StaticPartitionMap::wf()`
/// and `PtState::wf()` are satisfiable (non-vacuous), for both 4 KiB and 2 MiB leaves.
pub proof fn lemma_two_agent_witness()
    ensures
        exists|map: StaticPartitionMap|
            map.wf()
                && map.partitions.len() == 3
                && (exists|pt0: PtState, pt1: PtState|
                    pt0.wf(map, 0) && pt1.wf(map, 1)),
{
    lemma_two_agent_witness_map_wf();
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    let map = two_agent_witness_map();
    let a1 = map.partitions[1];

    let entry_trampoline_va: u64 = 0xFFFF_FFFF_C000_0000;
    let entry_trampoline_pa: u64 = 0x0020_0000; // inside hv_reserved
    let a1_dma_frame: u64 = 0x0700_0000;        // inside a1.dma_arena
    let a1_user_frame: u64 = 0x0800_0000;       // inside a1.user_untyped

    let entry_pte = PtEntry {
        phys_frame: entry_trampoline_pa,
        is_user: false,
        is_writable: false,
        is_executable: true,
        is_huge_2m: false,
    };

    let pt0 = PtState {
        asid: 1,
        root_frame: 0x04A0_0000,
        mappings: Map::empty()
            .insert(0x40_0000u64, PtEntry {
                phys_frame: a1_dma_frame,
                is_user: true,
                is_writable: true,
                is_executable: false,
                is_huge_2m: false,
            })
            .insert(entry_trampoline_va, entry_pte),
        owned_tables: Set::empty().insert(0x04A0_1000u64),
    };

    let pt1 = PtState {
        asid: 1,
        root_frame: 0x04A0_2000,
        mappings: Map::empty()
            .insert(0x1000u64, PtEntry {
                phys_frame: a1_user_frame,
                is_user: true,
                is_writable: true,
                is_executable: false,
                is_huge_2m: false,
            })
            .insert(entry_trampoline_va, entry_pte),
        owned_tables: Set::empty().insert(0x04A0_3000u64),
    };

    assert(pt0.owned_tables.len() == 1);
    assert(pt1.owned_tables.len() == 1);
    assert(a1.dma_arena_contains_frame(a1_dma_frame));
    assert(PtState::allowed_guest_frame(map, 0, a1_dma_frame));
    assert(a1.hpa.contains_frame(a1_user_frame));
    assert(pt0.wf(map, 0));
    assert(pt1.wf(map, 1));

    // Exercise the confinement lemma on both witnesses.
    lemma_pt_state_confinement(map, 0, pt0);
    lemma_pt_state_confinement(map, 1, pt1);
    lemma_agent_sub_slices_disjoint_and_confined(map, 1);
    lemma_agent_sub_slices_disjoint_and_confined(map, 2);
}

/// Positive witness for full 2 MiB huge-leaf mappings in `asid == KERNEL_ASID`:
/// - Agent 1 maps its final aligned 2 MiB slot `[0x09E0_0000, 0x0A00_0000)`.
/// - Partition 0 maps the final aligned 2 MiB slot `[0x07E0_0000, 0x0800_0000)` of Agent 1's DMA arena.
pub proof fn lemma_huge_2m_boundary_witness()
    ensures
        exists|map: StaticPartitionMap, pt0_kern: PtState, pt1_kern: PtState|
            map.wf()
                && pt0_kern.wf(map, 0)
                && pt1_kern.wf(map, 1),
{
    lemma_two_agent_witness_map_wf();
    let map = two_agent_witness_map();
    let a1 = map.partitions[1];
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);

    let a1_last_2m: u64 = 0x09E0_0000;      // [0x09E0_0000, 0x0A00_0000), ends exactly at a1.end
    let a1_dma_last_2m: u64 = 0x07E0_0000;  // [0x07E0_0000, 0x0800_0000), ends exactly at a1.dma_arena.end

    let pt0_kern = PtState {
        asid: KERNEL_ASID,
        root_frame: 0x04A0_4000,
        mappings: Map::empty().insert(0x0020_0000u64, PtEntry {
            phys_frame: a1_dma_last_2m,
            is_user: true,
            is_writable: true,
            is_executable: false,
            is_huge_2m: true,
        }),
        owned_tables: Set::empty().insert(0x04A0_5000u64),
    };

    let pt1_kern = PtState {
        asid: KERNEL_ASID,
        root_frame: 0x04A0_6000,
        mappings: Map::empty().insert(0x0020_0000u64, PtEntry {
            phys_frame: a1_last_2m,
            is_user: true,
            is_writable: true,
            is_executable: false,
            is_huge_2m: true,
        }),
        owned_tables: Set::empty().insert(0x04A0_7000u64),
    };

    assert(pt0_kern.owned_tables.len() == 1);
    assert(pt1_kern.owned_tables.len() == 1);
    assert(a1.dma_arena_contains_huge_2m(a1_dma_last_2m));
    assert(PtState::allowed_guest_huge_2m(map, 0, a1_dma_last_2m));
    assert(a1.hpa.contains_huge_2m(a1_last_2m));
    assert(pt0_kern.wf(map, 0));
    assert(pt1_kern.wf(map, 1));

    lemma_pt_state_confinement(map, 0, pt0_kern);
    lemma_pt_state_confinement(map, 1, pt1_kern);
}

/// Negative rejection proofs:
/// 1. A 2 MiB huge leaf at `0x09FF_F000` (the last 4 KiB of Agent 1, misaligned and crossing
///    into Agent 2 at `0x0A00_0000`) is rejected by `PtState::wf(map, 1)`.
/// 2. A 2 MiB huge leaf mapped at an unaligned virtual address (`0x0020_1000`) is rejected.
pub proof fn lemma_huge_2m_rejects_crossing_and_unaligned_va()
    ensures
        ({
            let map = two_agent_witness_map();
            let crossing_pt = PtState {
                asid: KERNEL_ASID,
                root_frame: 0x04A0_8000,
                mappings: Map::empty().insert(0x0020_0000u64, PtEntry {
                    phys_frame: 0x09FF_F000u64,
                    is_user: true,
                    is_writable: true,
                    is_executable: false,
                    is_huge_2m: true,
                }),
                owned_tables: Set::empty(),
            };
            let unaligned_va_pt = PtState {
                asid: KERNEL_ASID,
                root_frame: 0x04A0_8000,
                mappings: Map::empty().insert(0x0020_1000u64, PtEntry {
                    phys_frame: 0x09E0_0000u64,
                    is_user: true,
                    is_writable: true,
                    is_executable: false,
                    is_huge_2m: true,
                }),
                owned_tables: Set::empty(),
            };
            map.wf() && !crossing_pt.wf(map, 1) && !unaligned_va_pt.wf(map, 1)
        }),
{
    lemma_two_agent_witness_map_wf();
    assert((1u64 << 47u64) == 0x0000_8000_0000_0000u64) by (bit_vector);
    let map = two_agent_witness_map();
    let crossing_pt = PtState {
        asid: KERNEL_ASID,
        root_frame: 0x04A0_8000,
        mappings: Map::empty().insert(0x0020_0000u64, PtEntry {
            phys_frame: 0x09FF_F000u64,
            is_user: true,
            is_writable: true,
            is_executable: false,
            is_huge_2m: true,
        }),
        owned_tables: Set::empty(),
    };
    let unaligned_va_pt = PtState {
        asid: KERNEL_ASID,
        root_frame: 0x04A0_8000,
        mappings: Map::empty().insert(0x0020_1000u64, PtEntry {
            phys_frame: 0x09E0_0000u64,
            is_user: true,
            is_writable: true,
            is_executable: false,
            is_huge_2m: true,
        }),
        owned_tables: Set::empty(),
    };

    if crossing_pt.wf(map, 1) {
        let va: u64 = 0x0020_0000u64;
        assert(crossing_pt.mappings.contains_key(va));
        assert(is_user_va(va));
        let e = crossing_pt.mappings[va];
        assert(e.is_huge_2m);
        assert(PtState::allowed_guest_huge_2m(map, 1, e.phys_frame));
        assert(map.partitions[1].hpa.contains_huge_2m(0x09FF_F000u64));
        assert(false);
    }

    if unaligned_va_pt.wf(map, 1) {
        let va: u64 = 0x0020_1000u64;
        assert(unaligned_va_pt.mappings.contains_key(va));
        assert(is_user_va(va));
        let e = unaligned_va_pt.mappings[va];
        assert(e.is_huge_2m);
        assert(va % LARGE_PAGE_SIZE == 0);
        assert(false);
    }
}

} // verus!

fn main() {}
