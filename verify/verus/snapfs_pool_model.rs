//! Verus ghost model of SnapFS pool state, on-disk set partition, in-memory
//! `FreeAllocTree` split, state-transition preservation lemmas, and
//! tree-to-block refinement skeleton (`FS40-verus-pool-model`).
//!
//! Mirrors the pure Rust data structures and invariants of:
//! - `crates/snapfs-core/src/uberblock.rs` (`PoolLayout`, `ObjectType`, `Uberblock`)
//! - `crates/snapfs-core/src/blkptr.rs` (`BlkPtr`, `BLKPTRS_PER_INDIRECT`, `MAX_LEVEL`)
//! - `crates/snapfs-core/src/alloc_tree.rs` (`PoolAllocator` two-set invariant)
//! - `crates/snapfs-core/src/release.rs` (`ReleaseTracker`, `SnapshotGate`, `HoldHook`)
//! - `crates/snapfs-core/src/txg.rs` (`Pool`, four-phase commit durability barrier)
//! - `docs/skyuos-design.md` §4.3, §6.1, §6.2 (Set-Partition Invariant), and §6.3
//!
//! Designed as the shared formal foundation extended by:
//! - `FS41-proof-block-conservation` (conservation & deadlist deletion proofs)
//! - `FS42-proof-crash-atomicity` (four-phase commit barrier & recovery root proofs)
//! - `FS43-proof-send-recv` (logical-digest equivalence of `recv(R, send(A, B))`)
//!
//! All proofs are discharged by Verus with zero `assume` / `admit`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Architectural constants (matching `snapfs-core`)
// ---------------------------------------------------------------------------

/// Number of 4 KiB slots in each uberblock ring (primary and mirror).
pub const UBERBLOCK_RING_SLOTS: u64 = 32;

/// Default intent log length in 4 KiB blocks (8 MiB).
pub const DEFAULT_LOG_BLOCKS: u64 = 2048;

/// Minimum allowed intent log length in 4 KiB blocks.
pub const MIN_LOG_BLOCKS: u64 = 4;

/// Minimum allowed CoW data region length in 4 KiB blocks.
pub const MIN_DATA_BLOCKS: u64 = 64;

/// Default inclusive start of the CoW data region (`32 + 2048 = 2080`).
pub const DEFAULT_DATA_START: u64 = UBERBLOCK_RING_SLOTS + DEFAULT_LOG_BLOCKS;

/// Maximum number of durable user snapshots recorded in an uberblock.
pub const MAX_SNAPSHOTS: usize = 16;

/// Fan-out per 4 KiB indirect block (`4096 / 64 = 64`).
pub const BLKPTRS_PER_INDIRECT: usize = 64;

/// Maximum valid tree level (3-bit field: `0..=7`, where `0` is a leaf).
pub const MAX_LEVEL: u8 = 7;

/// Maximum supported height (`nlevels`) for a non-free dnode.
pub const MAX_NLEVELS: u8 = 5;

/// Canonical sparse hole physical block offset (`BlockId::HOLE`).
pub const HOLE_BLOCK: u64 = 0;

/// Ghost alias for a 4 KiB physical block index (`snapfs_core::BlockId`).
pub type BlockId = u64;

/// Ghost alias for a transaction group number (`snapfs_core::Txg`).
pub type Txg = u64;

/// Ghost alias for a 128-bit truncated BLAKE3 digest (`[u8; 16]`).
pub type Digest128 = Seq<u8>;

// ---------------------------------------------------------------------------
// Pool physical layout (matching `snapfs_core::uberblock::PoolLayout`)
// ---------------------------------------------------------------------------

/// Ghost model of `snapfs_core::uberblock::PoolLayout`.
///
/// Regions partition `[0, total_blocks)`:
/// - Primary uberblock ring: `[0, 32)`
/// - Circular intent log: `[32, 32 + log_blocks)`
/// - CoW data region: `[data_start, data_end)`
/// - Mirror uberblock ring: `[total_blocks - 32, total_blocks)`
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PoolLayout {
    pub total_blocks: u64,
    pub log_blocks: u64,
}

impl PoolLayout {
    /// Well-formedness matching `PoolLayout::new`.
    pub open spec fn wf(self) -> bool {
        self.log_blocks >= MIN_LOG_BLOCKS
            && (self.log_blocks as nat)
                + (2 * UBERBLOCK_RING_SLOTS as nat)
                + (MIN_DATA_BLOCKS as nat)
                <= self.total_blocks as nat
    }

    /// Inclusive start of the circular intent log (`32`).
    pub open spec fn log_start(self) -> u64 {
        UBERBLOCK_RING_SLOTS
    }

    /// Exclusive end of the circular intent log (`32 + log_blocks`).
    pub open spec fn log_end(self) -> nat {
        (UBERBLOCK_RING_SLOTS as nat) + (self.log_blocks as nat)
    }

    /// Inclusive start of the CoW data region (`32 + log_blocks`).
    pub open spec fn data_start(self) -> nat {
        self.log_end()
    }

    /// Exclusive end of the CoW data region (`total_blocks - 32`).
    pub open spec fn data_end(self) -> nat {
        ((self.total_blocks as nat) - (UBERBLOCK_RING_SLOTS as nat)) as nat
    }

    /// Number of 4 KiB blocks in the CoW data region.
    pub open spec fn data_blocks_count(self) -> nat {
        (self.data_end() - self.data_start()) as nat
    }

    /// True iff `b` lies strictly inside `[data_start, data_end)`.
    pub open spec fn is_data_block(self, b: BlockId) -> bool {
        self.data_start() <= (b as nat) && (b as nat) < self.data_end()
    }

    /// Complete finite set of physical block IDs in `[data_start, data_end)`.
    pub open spec fn data_region(self) -> Set<BlockId> {
        block_range_set(self.data_start(), self.data_end())
    }

    /// Primary uberblock ring membership: `[0, 32)`.
    pub open spec fn is_primary_ub_block(self, b: BlockId) -> bool {
        b < UBERBLOCK_RING_SLOTS
    }

    /// Intent log ring membership: `[32, 32 + log_blocks)`.
    pub open spec fn is_log_block(self, b: BlockId) -> bool {
        (self.log_start() as nat) <= (b as nat) && (b as nat) < self.log_end()
    }

    /// Mirror uberblock ring membership: `[total_blocks - 32, total_blocks)`.
    pub open spec fn is_mirror_ub_block(self, b: BlockId) -> bool {
        self.data_end() <= (b as nat) && (b as nat) < (self.total_blocks as nat)
    }
}

/// Every data block is non-hole (`b != 0`) and disjoint from both uberblock
/// rings and the intent log.
pub proof fn lemma_layout_data_region_disjoint_from_meta(layout: PoolLayout, b: BlockId)
    requires
        layout.wf(),
        layout.is_data_block(b),
    ensures
        b != HOLE_BLOCK,
        !layout.is_primary_ub_block(b),
        !layout.is_log_block(b),
        !layout.is_mirror_ub_block(b),
{
}

/// A well-formed default layout (`log_blocks = 2048`) has `data_start == 2080`
/// and `data_end == total_blocks - 32`, matching §6.2 line 622.
pub proof fn lemma_default_layout_bounds(layout: PoolLayout)
    requires
        layout.wf(),
        layout.log_blocks == DEFAULT_LOG_BLOCKS,
    ensures
        layout.data_start() == 2080,
        layout.data_end() == (layout.total_blocks as nat) - 32,
        layout.data_blocks_count() >= MIN_DATA_BLOCKS as nat,
{
}

/// Constructs the finite half-open block set `[lo, hi)`.
pub open spec fn block_range_set(lo: nat, hi: nat) -> Set<BlockId>
    decreases (hi - lo),
{
    if lo >= hi || hi > (u64::MAX as nat) + 1 {
        Set::empty()
    } else {
        block_range_set(lo, (hi - 1) as nat).insert((hi - 1) as u64)
    }
}

/// Exact membership characterization for `block_range_set`.
pub proof fn lemma_block_range_contains_iff(lo: nat, hi: nat, b: BlockId)
    requires
        lo <= hi,
        hi <= (u64::MAX as nat) + 1,
    ensures
        block_range_set(lo, hi).contains(b) <==> (lo <= (b as nat) && (b as nat) < hi),
    decreases hi - lo,
{
    if lo < hi {
        lemma_block_range_contains_iff(lo, (hi - 1) as nat, b);
    }
}

/// Exact cardinality for `block_range_set`.
pub proof fn lemma_block_range_len(lo: nat, hi: nat)
    requires
        lo <= hi,
        hi <= (u64::MAX as nat) + 1,
    ensures
        block_range_set(lo, hi).len() == hi - lo,
    decreases hi - lo,
{
    if lo < hi {
        lemma_block_range_len(lo, (hi - 1) as nat);
        let top: BlockId = (hi - 1) as u64;
        lemma_block_range_contains_iff(lo, (hi - 1) as nat, top);
        assert(!block_range_set(lo, (hi - 1) as nat).contains(top));
    }
}

/// `layout.data_region().contains(b) <==> layout.is_data_block(b)`.
pub proof fn lemma_data_region_contains_iff(layout: PoolLayout, b: BlockId)
    requires
        layout.wf(),
    ensures
        layout.data_region().contains(b) <==> layout.is_data_block(b),
{
    lemma_block_range_contains_iff(layout.data_start(), layout.data_end(), b);
}

/// The CoW data region set has cardinality `data_blocks_count()`.
pub proof fn lemma_data_region_len(layout: PoolLayout)
    requires
        layout.wf(),
    ensures
        layout.data_region().len() == layout.data_blocks_count(),
{
    lemma_block_range_len(layout.data_start(), layout.data_end());
}

// ---------------------------------------------------------------------------
// Ghost set-union helpers over TXG / snapshot / hold maps
// ---------------------------------------------------------------------------

/// Recursive union of `m[k]` over a finite key set `keys`.
pub open spec fn map_set_union_on(m: Map<u64, Set<BlockId>>, keys: Set<u64>) -> Set<BlockId>
    decreases keys.len(),
{
    if keys.len() == 0 {
        Set::empty()
    } else {
        let k = keys.choose();
        let rest = keys.remove(k);
        let cur = if m.contains_key(k) { m[k] } else { Set::empty() };
        cur.union(map_set_union_on(m, rest))
    }
}

/// Union of all block sets stored as values in a `Map<u64, Set<BlockId>>`.
pub open spec fn map_set_union(m: Map<u64, Set<BlockId>>) -> Set<BlockId> {
    map_set_union_on(m, m.dom())
}

/// Union of all block sets in `m` with keys `<= limit`.
pub open spec fn map_set_union_le(m: Map<u64, Set<BlockId>>, limit: Txg) -> Set<BlockId> {
    map_set_union_on(m, m.dom().filter(|k: u64| k <= limit))
}

/// Union of all block sets in `m` with keys `> limit`.
pub open spec fn map_set_union_gt(m: Map<u64, Set<BlockId>>, limit: Txg) -> Set<BlockId> {
    map_set_union_on(m, m.dom().filter(|k: u64| k > limit))
}

proof fn lemma_map_set_union_on_contains_iff(
    m: Map<u64, Set<BlockId>>,
    keys: Set<u64>,
    b: BlockId,
)
    ensures
        map_set_union_on(m, keys).contains(b)
            <==> exists|k: u64|
                keys.contains(k) && #[trigger] m.contains_key(k) && m[k].contains(b),
    decreases keys.len(),
{
    if keys.len() == 0 {
    } else {
        let k0 = keys.choose();
        let rest = keys.remove(k0);
        lemma_map_set_union_on_contains_iff(m, rest, b);
        if map_set_union_on(m, keys).contains(b) {
            if m.contains_key(k0) && m[k0].contains(b) {
                assert(keys.contains(k0) && m.contains_key(k0) && m[k0].contains(b));
            } else {
                let kw = choose|k: u64|
                    rest.contains(k) && #[trigger] m.contains_key(k) && m[k].contains(b);
                assert(keys.contains(kw) && m.contains_key(kw) && m[kw].contains(b));
            }
        }
        if exists|k: u64|
            keys.contains(k) && #[trigger] m.contains_key(k) && m[k].contains(b)
        {
            let kw = choose|k: u64|
                keys.contains(k) && #[trigger] m.contains_key(k) && m[k].contains(b);
            if kw == k0 {
                assert(m.contains_key(k0) && m[k0].contains(b));
            } else {
                assert(rest.contains(kw));
                assert(map_set_union_on(m, rest).contains(b));
            }
        }
    }
}

/// Extensional membership characterization of `map_set_union`.
pub proof fn lemma_map_set_union_contains_iff(m: Map<u64, Set<BlockId>>, b: BlockId)
    ensures
        map_set_union(m).contains(b)
            <==> exists|k: u64| #[trigger] m.contains_key(k) && m[k].contains(b),
{
    lemma_map_set_union_on_contains_iff(m, m.dom(), b);
}

/// Extensional membership characterization of `map_set_union_le`.
pub proof fn lemma_map_set_union_le_contains_iff(
    m: Map<u64, Set<BlockId>>,
    limit: Txg,
    b: BlockId,
)
    ensures
        map_set_union_le(m, limit).contains(b)
            <==> exists|k: u64| #[trigger] m.contains_key(k) && k <= limit && m[k].contains(b),
{
    lemma_map_set_union_on_contains_iff(m, m.dom().filter(|k: u64| k <= limit), b);
}

/// Extensional membership characterization of `map_set_union_gt`.
pub proof fn lemma_map_set_union_gt_contains_iff(
    m: Map<u64, Set<BlockId>>,
    limit: Txg,
    b: BlockId,
)
    ensures
        map_set_union_gt(m, limit).contains(b)
            <==> exists|k: u64| #[trigger] m.contains_key(k) && k > limit && m[k].contains(b),
{
    lemma_map_set_union_on_contains_iff(m, m.dom().filter(|k: u64| k > limit), b);
}

/// Pairwise disjointness across distinct buckets of a `Map<u64, Set<BlockId>>`.
pub open spec fn map_sets_pairwise_disjoint(m: Map<u64, Set<BlockId>>) -> bool {
    forall|k1: u64, k2: u64, b: BlockId|
        k1 != k2 && m.contains_key(k1) && m.contains_key(k2) ==>
            !(#[trigger] m[k1].contains(b) && #[trigger] m[k2].contains(b))
}

/// Inserts a single block `b` into bucket `k` of `m` (creating the bucket if absent).
pub open spec fn map_set_insert(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    b: BlockId,
) -> Map<u64, Set<BlockId>> {
    let cur = if m.contains_key(k) { m[k] } else { Set::empty() };
    m.insert(k, cur.insert(b))
}

/// Removes a single block `b` from bucket `k` of `m` (no-op if bucket absent).
pub open spec fn map_set_remove(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    b: BlockId,
) -> Map<u64, Set<BlockId>> {
    if m.contains_key(k) {
        m.insert(k, m[k].remove(b))
    } else {
        m
    }
}

/// Removes all buckets with keys `<= limit` from `m`.
pub open spec fn map_set_drain_le(
    m: Map<u64, Set<BlockId>>,
    limit: Txg,
) -> Map<u64, Set<BlockId>> {
    Map::new(
        m.dom().filter(|k: u64| k > limit),
        |k: u64| m[k],
    )
}

proof fn lemma_map_set_insert_union(m: Map<u64, Set<BlockId>>, k: u64, b: BlockId)
    ensures
        map_set_union(map_set_insert(m, k, b)) =~= map_set_union(m).insert(b),
{
    let m2 = map_set_insert(m, k, b);
    assert forall|x: BlockId|
        map_set_union(m2).contains(x) == map_set_union(m).insert(b).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let witness = choose|j: u64| #[trigger] m2.contains_key(j) && m2[j].contains(x);
            if witness == k {
                if x != b {
                    assert(m.contains_key(k) && m[k].contains(x));
                }
            } else {
                assert(m.contains_key(witness) && m[witness].contains(x));
            }
        }
        if map_set_union(m).insert(b).contains(x) {
            if x == b {
                assert(m2.contains_key(k) && m2[k].contains(b));
            } else {
                let witness = choose|j: u64| #[trigger] m.contains_key(j) && m[j].contains(x);
                assert(m2.contains_key(witness) && m2[witness].contains(x));
            }
        }
    };
}

proof fn lemma_map_set_remove_union(m: Map<u64, Set<BlockId>>, k: u64, b: BlockId)
    requires
        map_sets_pairwise_disjoint(m),
        m.contains_key(k),
        m[k].contains(b),
    ensures
        map_set_union(map_set_remove(m, k, b)) =~= map_set_union(m).remove(b),
{
    let m2 = map_set_remove(m, k, b);
    assert forall|x: BlockId|
        map_set_union(m2).contains(x) == map_set_union(m).remove(b).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let witness = choose|j: u64| #[trigger] m2.contains_key(j) && m2[j].contains(x);
            if witness == k {
                assert(x != b);
                assert(m.contains_key(k) && m[k].contains(x));
            } else {
                assert(m.contains_key(witness) && m[witness].contains(x));
                if x == b {
                    assert(m[k].contains(b) && m[witness].contains(b));
                    assert(false);
                }
            }
        }
        if map_set_union(m).remove(b).contains(x) {
            assert(x != b);
            let witness = choose|j: u64| #[trigger] m.contains_key(j) && m[j].contains(x);
            assert(m2.contains_key(witness) && m2[witness].contains(x));
        }
    };
}

proof fn lemma_map_set_insert_pairwise_disjoint(m: Map<u64, Set<BlockId>>, k: u64, b: BlockId)
    requires
        map_sets_pairwise_disjoint(m),
        !map_set_union(m).contains(b),
    ensures
        map_sets_pairwise_disjoint(map_set_insert(m, k, b)),
{
    let m2 = map_set_insert(m, k, b);
    lemma_map_set_union_contains_iff(m, b);
    assert forall|k1: u64, k2: u64, x: BlockId|
        k1 != k2 && m2.contains_key(k1) && m2.contains_key(k2)
        implies !(#[trigger] m2[k1].contains(x) && #[trigger] m2[k2].contains(x))
    by {
        if m2[k1].contains(x) && m2[k2].contains(x) {
            if x == b {
                if k1 != k {
                    assert(m.contains_key(k1) && m[k1].contains(b));
                } else {
                    assert(m.contains_key(k2) && m[k2].contains(b));
                }
            } else {
                assert(m.contains_key(k1) && m[k1].contains(x));
                assert(m.contains_key(k2) && m[k2].contains(x));
            }
        }
    };
}

proof fn lemma_map_set_remove_pairwise_disjoint(m: Map<u64, Set<BlockId>>, k: u64, b: BlockId)
    requires
        map_sets_pairwise_disjoint(m),
    ensures
        map_sets_pairwise_disjoint(map_set_remove(m, k, b)),
{
}

proof fn lemma_map_set_drain_le_partition(m: Map<u64, Set<BlockId>>, limit: Txg)
    requires
        map_sets_pairwise_disjoint(m),
    ensures
        map_set_union(map_set_drain_le(m, limit)) =~= map_set_union_gt(m, limit),
        map_set_union(m) =~= map_set_union_le(m, limit).union(map_set_union_gt(m, limit)),
        map_set_union_le(m, limit).disjoint(map_set_union_gt(m, limit)),
        map_sets_pairwise_disjoint(map_set_drain_le(m, limit)),
{
    let drained = map_set_drain_le(m, limit);
    assert forall|x: BlockId|
        map_set_union(drained).contains(x) == map_set_union_gt(m, limit).contains(x)
    by {
        lemma_map_set_union_contains_iff(drained, x);
        lemma_map_set_union_gt_contains_iff(m, limit, x);
        if map_set_union(drained).contains(x) {
            let k = choose|k: u64| #[trigger] drained.contains_key(k) && drained[k].contains(x);
            assert(m.contains_key(k) && k > limit && m[k].contains(x));
        }
        if map_set_union_gt(m, limit).contains(x) {
            let k = choose|k: u64| #[trigger] m.contains_key(k) && k > limit && m[k].contains(x);
            assert(drained.contains_key(k) && drained[k].contains(x));
        }
    };
    assert forall|x: BlockId|
        map_set_union(m).contains(x)
            == map_set_union_le(m, limit).union(map_set_union_gt(m, limit)).contains(x)
    by {
        lemma_map_set_union_contains_iff(m, x);
        lemma_map_set_union_le_contains_iff(m, limit, x);
        lemma_map_set_union_gt_contains_iff(m, limit, x);
        if map_set_union(m).contains(x) {
            let k = choose|k: u64| #[trigger] m.contains_key(k) && m[k].contains(x);
            if k <= limit {
                assert(map_set_union_le(m, limit).contains(x));
            } else {
                assert(map_set_union_gt(m, limit).contains(x));
            }
        }
    };
    assert forall|x: BlockId|
        !(map_set_union_le(m, limit).contains(x) && map_set_union_gt(m, limit).contains(x))
    by {
        lemma_map_set_union_le_contains_iff(m, limit, x);
        lemma_map_set_union_gt_contains_iff(m, limit, x);
        if map_set_union_le(m, limit).contains(x) && map_set_union_gt(m, limit).contains(x) {
            let k1 = choose|k: u64| #[trigger] m.contains_key(k) && k <= limit && m[k].contains(x);
            let k2 = choose|k: u64| #[trigger] m.contains_key(k) && k > limit && m[k].contains(x);
            assert(k1 != k2);
            assert(false);
        }
    };
}

// ---------------------------------------------------------------------------
// On-disk set partition invariant (§6.2 line 622)
// ---------------------------------------------------------------------------

/// On-disk partition of `[data_start, data_end)` at a committed TXG boundary.
///
/// Every physical block `b` in `[data_start, data_end)` belongs to **exactly
/// one** of:
/// - `live_reachable` (active dataset + `ObjSetRoot` + `MetaDnode` + `alloc_tree`)
/// - `deadlist_union()` (union over `deadlists[S_k]` for all active snapshots `S_k`)
/// - `free_alloc_tree` (`FreeAllocTree` stored at `Uberblock::alloc_tree_bp`)
pub struct OnDiskPartition {
    pub tx_id: Txg,
    pub live_reachable: Set<BlockId>,
    pub deadlists: Map<u64, Set<BlockId>>,
    pub free_alloc_tree: Set<BlockId>,
}

impl OnDiskPartition {
    /// Union of all snapshot deadlists `⋃_k Deadlist[S_k]`.
    pub open spec fn deadlist_union(self) -> Set<BlockId> {
        map_set_union(self.deadlists)
    }

    /// True iff `b` belongs to at least one of the three on-disk sets.
    pub open spec fn in_any_set(self, b: BlockId) -> bool {
        self.live_reachable.contains(b)
            || self.deadlist_union().contains(b)
            || self.free_alloc_tree.contains(b)
    }

    /// True iff `b` belongs to **exactly one** of `LiveReachable`, `Deadlist`,
    /// or `FreeAllocTree`.
    pub open spec fn in_exactly_one_set(self, b: BlockId) -> bool {
        let in_live = self.live_reachable.contains(b);
        let in_dead = self.deadlist_union().contains(b);
        let in_free = self.free_alloc_tree.contains(b);
        (in_live && !in_dead && !in_free)
            || (!in_live && in_dead && !in_free)
            || (!in_live && !in_dead && in_free)
    }

    /// §6.2 line 622 On-Disk Set-Partition Invariant.
    pub open spec fn wf(self, layout: PoolLayout) -> bool {
        let data = layout.data_region();
        let dead = self.deadlist_union();
        layout.wf()
            // Pairwise disjointness across the three top-level on-disk sets
            && self.live_reachable.disjoint(dead)
            && self.live_reachable.disjoint(self.free_alloc_tree)
            && dead.disjoint(self.free_alloc_tree)
            // Pairwise disjointness across distinct snapshot deadlists
            && map_sets_pairwise_disjoint(self.deadlists)
            // Exact coverage of the CoW data region `[data_start, data_end)`
            && self.live_reachable.union(dead).union(self.free_alloc_tree) =~= data
    }
}

/// Equivalence between the set-algebraic partition predicate and the pointwise
/// "every block in `[data_start, data_end)` belongs to **exactly one** set"
/// formulation from `docs/skyuos-design.md` §6.2 line 622.
pub proof fn lemma_on_disk_partition_exactly_one(p: OnDiskPartition, layout: PoolLayout, b: BlockId)
    requires
        p.wf(layout),
    ensures
        layout.is_data_block(b) <==> p.in_any_set(b),
        layout.is_data_block(b) ==> p.in_exactly_one_set(b),
        !layout.is_data_block(b) ==> !p.in_any_set(b),
{
    lemma_data_region_contains_iff(layout, b);
    let data = layout.data_region();
    let dead = p.deadlist_union();
    assert(data.contains(b) == p.live_reachable.union(dead).union(p.free_alloc_tree).contains(b));
    if layout.is_data_block(b) {
        assert(data.contains(b));
        if p.live_reachable.contains(b) {
            assert(!dead.contains(b));
            assert(!p.free_alloc_tree.contains(b));
        } else if dead.contains(b) {
            assert(!p.free_alloc_tree.contains(b));
        } else {
            assert(p.free_alloc_tree.contains(b));
        }
    }
}

/// Block-count conservation identity at every committed TXG boundary:
/// `|LiveReachable| + |Deadlist| + |FreeAllocTree| == data_blocks_count()`.
pub proof fn lemma_on_disk_partition_conservation(p: OnDiskPartition, layout: PoolLayout)
    requires
        p.wf(layout),
    ensures
        p.live_reachable.len() + p.deadlist_union().len() + p.free_alloc_tree.len()
            == layout.data_blocks_count(),
{
    lemma_data_region_len(layout);
    let data = layout.data_region();
    let dead = p.deadlist_union();
    let ld = p.live_reachable.union(dead);
    assert(ld.union(p.free_alloc_tree) =~= data);
    vstd::set_lib::lemma_set_disjoint_lens(p.live_reachable, dead);
    assert(ld.disjoint(p.free_alloc_tree));
    vstd::set_lib::lemma_set_disjoint_lens(ld, p.free_alloc_tree);
}

// ---------------------------------------------------------------------------
// Active send holds and full PoolState (on-disk + in-memory split)
// ---------------------------------------------------------------------------

/// Ghost descriptor for an active volatile send hold `H_t` (§6.3).
pub struct HoldInfo {
    /// Committed TXG pinned by this hold.
    pub hold_txg: Txg,
    /// Set of physical blocks reachable from the held root `R_t`.
    pub root_blocks: Set<BlockId>,
}

/// Complete ghost state of a SnapFS pool spanning:
/// - `durable_on_disk`: the last **durably committed** on-disk partition
///   (unchanged during an open TXG; atomically swapped on `commit_txg`).
/// - `live_reachable`, `deadlists`, `free_alloc_tree`: the working/staged
///   on-disk partition being built for `curr_txg`.
/// - `allocatable`, `deferred_free`, `held_for_send`: the in-memory split of
///   `free_alloc_tree` (§6.2 line 622).
/// - `recovery_root_blocks`, `send_holds`: the roots that must remain
///   completely disjoint from `allocatable`.
pub struct PoolState {
    pub layout: PoolLayout,
    pub durable_txg: Txg,
    pub curr_txg: Txg,
    pub latest_snap_txg: Option<Txg>,

    /// Last durable on-disk partition (referenced by recovery root `R_d`).
    pub durable_on_disk: OnDiskPartition,

    /// Working on-disk partition sets for `curr_txg`.
    pub live_reachable: Set<BlockId>,
    pub deadlists: Map<u64, Set<BlockId>>,
    pub free_alloc_tree: Set<BlockId>,

    /// In-memory split of `free_alloc_tree` (`Allocatable ⊎ DeferredFree ⊎ HeldForSend`).
    pub allocatable: Set<BlockId>,
    pub deferred_free: Map<u64, Set<BlockId>>,
    pub held_for_send: Map<u64, Set<BlockId>>,
    /// Original `freeing_txg` recorded alongside each held block (§6.2).
    pub held_freeing_txg: Map<BlockId, Txg>,

    /// Ghost birth TXG for every live, deadlist, deferred, or held block.
    pub birth_txg: Map<BlockId, Txg>,

    /// Physical blocks reachable from the newest durable recovery root `R_d`.
    pub recovery_root_blocks: Set<BlockId>,

    /// Active volatile send holds indexed by `hold_id`.
    pub send_holds: Map<u64, HoldInfo>,
}

impl PoolState {
    /// Working on-disk partition view.
    pub open spec fn staged_partition(self) -> OnDiskPartition {
        OnDiskPartition {
            tx_id: self.curr_txg,
            live_reachable: self.live_reachable,
            deadlists: self.deadlists,
            free_alloc_tree: self.free_alloc_tree,
        }
    }

    /// Union of all `DeferredFree[txg]` buckets.
    pub open spec fn deferred_union(self) -> Set<BlockId> {
        map_set_union(self.deferred_free)
    }

    /// Union of all `HeldForSend[hold_id]` buckets.
    pub open spec fn held_union(self) -> Set<BlockId> {
        map_set_union(self.held_for_send)
    }

    /// True iff some active send hold satisfies `bp_birth <= hold.hold_txg < freeing_txg`.
    pub open spec fn has_covering_hold(self, bp_birth: Txg, freeing_txg: Txg) -> bool {
        exists|hid: u64|
            #[trigger] self.send_holds.contains_key(hid)
                && bp_birth <= self.send_holds[hid].hold_txg
                && self.send_holds[hid].hold_txg < freeing_txg
    }

    /// True iff `hid` is an active hold covering `(bp_birth, freeing_txg)`.
    pub open spec fn is_covering_hold(self, hid: u64, bp_birth: Txg, freeing_txg: Txg) -> bool {
        self.send_holds.contains_key(hid)
            && bp_birth <= self.send_holds[hid].hold_txg
            && self.send_holds[hid].hold_txg < freeing_txg
    }

    /// True iff `latest_snap_txg` protects a dataset block born at `bp_birth`.
    pub open spec fn snapshot_protects(self, bp_birth: Txg) -> bool {
        match self.latest_snap_txg {
            Some(snap_txg) => bp_birth <= snap_txg,
            None => false,
        }
    }

    /// In-memory split invariant of `FreeAllocTree`:
    /// `FreeAllocTree == Allocatable ⊎ DeferredFree ⊎ HeldForSend`.
    pub open spec fn free_split_wf(self) -> bool {
        let def_u = self.deferred_union();
        let held_u = self.held_union();
        // Pairwise disjointness across the three in-memory free sets
        self.allocatable.disjoint(def_u)
            && self.allocatable.disjoint(held_u)
            && def_u.disjoint(held_u)
            // Pairwise disjointness across buckets
            && map_sets_pairwise_disjoint(self.deferred_free)
            && map_sets_pairwise_disjoint(self.held_for_send)
            // Exact split equality
            && self.allocatable.union(def_u).union(held_u) =~= self.free_alloc_tree
    }

    /// Safety invariant for the recovery root and all active send-hold roots:
    /// NO block reachable from `recovery_root_blocks` or from any active
    /// `send_holds[hid].root_blocks` is in `allocatable`.
    pub open spec fn roots_safe_wf(self) -> bool {
        // Recovery root safety
        self.recovery_root_blocks.disjoint(self.allocatable)
            // All blocks in recovery root were born at or before durable_txg
            && (forall|b: BlockId|
                #[trigger] self.recovery_root_blocks.contains(b) ==>
                    self.birth_txg.contains_key(b) && self.birth_txg[b] <= self.durable_txg)
            // Deferred blocks at or before durable_txg are already dropped from recovery root
            && (forall|k: u64, b: BlockId|
                self.deferred_free.contains_key(k)
                    && k <= self.durable_txg
                    && #[trigger] self.deferred_free[k].contains(b)
                ==> !self.recovery_root_blocks.contains(b))
            // Send-hold root safety
            && (forall|hid: u64|
                #[trigger] self.send_holds.contains_key(hid) ==>
                    self.send_holds[hid].root_blocks.disjoint(self.allocatable)
                        && self.send_holds[hid].hold_txg <= self.durable_txg
                        && self.send_holds[hid].root_blocks.disjoint(self.deferred_union()))
            // Every block reachable from a hold root has birth_txg <= hold.hold_txg
            && (forall|hid: u64, b: BlockId|
                self.send_holds.contains_key(hid)
                    && #[trigger] self.send_holds[hid].root_blocks.contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.birth_txg[b] <= self.send_holds[hid].hold_txg)
            // Held blocks carry valid birth_txg & freeing_txg metadata, and no active hold
            // with hold_txg >= freeing_txg can reference them.
            && (forall|hid: u64, b: BlockId|
                self.held_for_send.contains_key(hid)
                    && #[trigger] self.held_for_send[hid].contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.held_freeing_txg.contains_key(b)
                        && self.birth_txg[b] <= self.held_freeing_txg[b]
                        && self.held_freeing_txg[b] <= self.curr_txg
                        && (forall|h2: u64|
                            #[trigger] self.send_holds.contains_key(h2)
                                && self.send_holds[h2].hold_txg >= self.held_freeing_txg[b]
                            ==> !self.send_holds[h2].root_blocks.contains(b)))
    }

    /// Full pool-state invariant maintained across every open-TXG step and
    /// committed TXG boundary.
    pub open spec fn wf(self) -> bool {
        self.layout.wf()
            && self.durable_txg < self.curr_txg
            && self.durable_on_disk.tx_id == self.durable_txg
            && self.durable_on_disk.wf(self.layout)
            && self.staged_partition().wf(self.layout)
            && self.free_split_wf()
            && self.roots_safe_wf()
            // Every live block has a recorded birth_txg <= curr_txg
            && (forall|b: BlockId|
                #[trigger] self.live_reachable.contains(b) ==>
                    self.birth_txg.contains_key(b) && self.birth_txg[b] <= self.curr_txg)
            // Every deferred block's bucket TXG is in [birth_txg, curr_txg]
            && (forall|k: u64, b: BlockId|
                self.deferred_free.contains_key(k)
                    && #[trigger] self.deferred_free[k].contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.birth_txg[b] <= k
                        && k <= self.curr_txg)
            // Snapshot bound
            && match self.latest_snap_txg {
                Some(snap_txg) => snap_txg <= self.durable_txg && self.deadlists.contains_key(snap_txg),
                None => true,
            }
    }

    /// Strengthened invariant holding at a committed TXG boundary (right after
    /// `commit_txg` finishes barrier #2, before new open-TXG mutations).
    pub open spec fn at_commit_boundary(self) -> bool {
        self.wf()
            && self.durable_on_disk.live_reachable =~= self.live_reachable
            && self.durable_on_disk.deadlists =~= self.deadlists
            && self.durable_on_disk.free_alloc_tree =~= self.free_alloc_tree
            && self.recovery_root_blocks =~= self.live_reachable
    }
}

/// Immediate corollary of `PoolState::wf`: `allocatable`, `deferred_union`,
/// and `held_union` are all subsets of `free_alloc_tree`.
pub proof fn lemma_allocatable_subset_free_alloc_tree(s: PoolState)
    requires
        s.wf(),
    ensures
        s.allocatable.subset_of(s.free_alloc_tree),
        s.deferred_union().subset_of(s.free_alloc_tree),
        s.held_union().subset_of(s.free_alloc_tree),
{
}

/// Conservation of the in-memory `FreeAllocTree` split:
/// `|Allocatable| + |DeferredFree| + |HeldForSend| == |FreeAllocTree|`.
pub proof fn lemma_free_split_conservation(s: PoolState)
    requires
        s.wf(),
    ensures
        s.allocatable.len() + s.deferred_union().len() + s.held_union().len()
            == s.free_alloc_tree.len(),
{
    let def_u = s.deferred_union();
    let held_u = s.held_union();
    let ad = s.allocatable.union(def_u);
    vstd::set_lib::lemma_set_disjoint_lens(s.allocatable, def_u);
    assert(ad.disjoint(held_u));
    vstd::set_lib::lemma_set_disjoint_lens(ad, held_u);
}

// ---------------------------------------------------------------------------
// State transition specs & preservation lemmas
// ---------------------------------------------------------------------------

/// Constructs an empty committed pool at `durable_txg = 0`, `curr_txg = 1`.
pub open spec fn step_init_empty(layout: PoolLayout) -> PoolState {
    let data = layout.data_region();
    let disk = OnDiskPartition {
        tx_id: 0,
        live_reachable: Set::empty(),
        deadlists: Map::empty(),
        free_alloc_tree: data,
    };
    PoolState {
        layout,
        durable_txg: 0,
        curr_txg: 1,
        latest_snap_txg: None,
        durable_on_disk: disk,
        live_reachable: Set::empty(),
        deadlists: Map::empty(),
        free_alloc_tree: data,
        allocatable: data,
        deferred_free: Map::empty(),
        held_for_send: Map::empty(),
        held_freeing_txg: Map::empty(),
        birth_txg: Map::empty(),
        recovery_root_blocks: Set::empty(),
        send_holds: Map::empty(),
    }
}

pub proof fn lemma_init_empty_wf(layout: PoolLayout)
    requires
        layout.wf(),
    ensures
        step_init_empty(layout).at_commit_boundary(),
{
    let s = step_init_empty(layout);
    assert(s.durable_on_disk.deadlist_union() =~= Set::<BlockId>::empty());
    assert(s.staged_partition().deadlist_union() =~= Set::<BlockId>::empty());
    assert(s.deferred_union() =~= Set::<BlockId>::empty());
    assert(s.held_union() =~= Set::<BlockId>::empty());
    assert(s.durable_on_disk.wf(layout));
    assert(s.staged_partition().wf(layout));
    assert(s.free_split_wf());
    assert(s.roots_safe_wf());
}

/// Allocation: moves `b` from `Allocatable` (and staged `FreeAllocTree`) into
/// `LiveReachable`, stamping `birth_txg[b] = curr_txg`.
pub open spec fn step_alloc(s: PoolState, b: BlockId) -> PoolState {
    PoolState {
        live_reachable: s.live_reachable.insert(b),
        free_alloc_tree: s.free_alloc_tree.remove(b),
        allocatable: s.allocatable.remove(b),
        birth_txg: s.birth_txg.insert(b, s.curr_txg),
        ..s
    }
}

pub proof fn lemma_step_alloc_preserves(s: PoolState, b: BlockId)
    requires
        s.wf(),
        s.allocatable.contains(b),
    ensures
        ({
            let s2 = step_alloc(s, b);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.deferred_free == s.deferred_free
                && s2.held_for_send == s.held_for_send
                && s2.deadlists == s.deadlists
                && s2.live_reachable =~= s.live_reachable.insert(b)
                && s2.allocatable =~= s.allocatable.remove(b)
        }),
{
    let s2 = step_alloc(s, b);
    assert(s.free_alloc_tree.contains(b));
    assert(!s.live_reachable.contains(b));
    assert(!s.staged_partition().deadlist_union().contains(b));
    assert(!s.deferred_union().contains(b));
    assert(!s.held_union().contains(b));
    assert(!s.recovery_root_blocks.contains(b));
    assert forall|hid: u64| #[trigger] s.send_holds.contains_key(hid)
        implies !s.send_holds[hid].root_blocks.contains(b)
    by {
        assert(s.send_holds[hid].root_blocks.disjoint(s.allocatable));
    };
    assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union());
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        let data = s.layout.data_region();
        let dead = s.staged_partition().deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree) =~= data);
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).remove(b));
    };
    lemma_map_set_union_contains_iff(s.deferred_free, b);
    lemma_map_set_union_contains_iff(s.held_for_send, b);
    assert(s2.roots_safe_wf()) by {
        assert forall|hid: u64, x: BlockId|
            s2.held_for_send.contains_key(hid) && #[trigger] s2.held_for_send[hid].contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            assert(s.held_for_send[hid].contains(x));
        };
    };
    assert(s2.wf()) by {
        assert forall|k: u64, x: BlockId|
            s2.deferred_free.contains_key(k) && #[trigger] s2.deferred_free[k].contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            assert(s.deferred_free[k].contains(x));
        };
    };
}

/// Same-TXG immediate free: block born in `curr_txg` returns straight from
/// `LiveReachable` to `Allocatable` (and staged `FreeAllocTree`).
///
/// Safety theorem: because every block in `recovery_root_blocks` and every
/// active `send_holds[h].root_blocks` has `birth_txg <= durable_txg < curr_txg`,
/// `b` is provably absent from all protected roots.
pub open spec fn step_same_txg_free(s: PoolState, b: BlockId) -> PoolState {
    PoolState {
        live_reachable: s.live_reachable.remove(b),
        free_alloc_tree: s.free_alloc_tree.insert(b),
        allocatable: s.allocatable.insert(b),
        ..s
    }
}

pub proof fn lemma_step_same_txg_free_preserves(s: PoolState, b: BlockId)
    requires
        s.wf(),
        s.live_reachable.contains(b),
        s.birth_txg[b] == s.curr_txg,
    ensures
        ({
            let s2 = step_same_txg_free(s, b);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && !s.recovery_root_blocks.contains(b)
                && (forall|hid: u64|
                    #[trigger] s.send_holds.contains_key(hid) ==>
                        !s.send_holds[hid].root_blocks.contains(b))
                && s2.allocatable =~= s.allocatable.insert(b)
                && s2.live_reachable =~= s.live_reachable.remove(b)
        }),
{
    let s2 = step_same_txg_free(s, b);
    assert(!s.recovery_root_blocks.contains(b)) by {
        if s.recovery_root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.durable_txg);
            assert(false);
        }
    };
    assert forall|hid: u64| #[trigger] s.send_holds.contains_key(hid)
        implies !s.send_holds[hid].root_blocks.contains(b)
    by {
        if s.send_holds[hid].root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.send_holds[hid].hold_txg);
            assert(s.send_holds[hid].hold_txg <= s.durable_txg);
            assert(false);
        }
    };
    assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union());
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(!s.free_alloc_tree.contains(b));
    assert(!s.staged_partition().deadlist_union().contains(b));
    assert(s2.staged_partition().wf(s2.layout)) by {
        let data = s.layout.data_region();
        let dead = s.staged_partition().deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree) =~= data);
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).insert(b));
    };
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Overwrite Rule 1 (§6.2): dataset block with `birth_txg <= latest_snap_txg`
/// moves from `LiveReachable` to `Deadlist[S_latest]`.
/// `FreeAllocTree`, `Allocatable`, `DeferredFree`, `HeldForSend`, and
/// `durable_on_disk` remain untouched.
pub open spec fn step_overwrite_to_deadlist(
    s: PoolState,
    b: BlockId,
    snap_txg: Txg,
) -> PoolState {
    PoolState {
        live_reachable: s.live_reachable.remove(b),
        deadlists: map_set_insert(s.deadlists, snap_txg, b),
        ..s
    }
}

pub proof fn lemma_step_overwrite_to_deadlist_preserves(
    s: PoolState,
    b: BlockId,
    snap_txg: Txg,
)
    requires
        s.wf(),
        s.live_reachable.contains(b),
        s.latest_snap_txg == Some(snap_txg),
        s.birth_txg[b] <= snap_txg,
    ensures
        ({
            let s2 = step_overwrite_to_deadlist(s, b, snap_txg);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.free_alloc_tree == s.free_alloc_tree
                && s2.allocatable == s.allocatable
                && s2.deferred_free == s.deferred_free
                && s2.held_for_send == s.held_for_send
                && s2.deadlists[snap_txg].contains(b)
                && !s2.live_reachable.contains(b)
        }),
{
    let s2 = step_overwrite_to_deadlist(s, b, snap_txg);
    let old_dead = s.staged_partition().deadlist_union();
    assert(!old_dead.contains(b));
    assert(!s.free_alloc_tree.contains(b));
    lemma_map_set_insert_union(s.deadlists, snap_txg, b);
    lemma_map_set_insert_pairwise_disjoint(s.deadlists, snap_txg, b);
    assert(s2.staged_partition().deadlist_union() =~= old_dead.insert(b));
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        let data = s.layout.data_region();
        assert(s2.live_reachable.union(old_dead.insert(b)).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(old_dead).union(s.free_alloc_tree));
        assert(s2.live_reachable.union(s2.staged_partition().deadlist_union()).union(s2.free_alloc_tree)
            =~= data);
    };
    assert(s2.free_split_wf());
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Release path into `DeferredFree[freeing_txg]` (§6.2):
/// moves `b` from `LiveReachable` to `DeferredFree[freeing_txg]` (and staged
/// `FreeAllocTree`), keeping `Allocatable` and on-disk `durable_on_disk`
/// completely untouched.
pub open spec fn step_release_to_deferred(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
) -> PoolState {
    PoolState {
        live_reachable: s.live_reachable.remove(b),
        free_alloc_tree: s.free_alloc_tree.insert(b),
        deferred_free: map_set_insert(s.deferred_free, freeing_txg, b),
        ..s
    }
}

pub proof fn lemma_step_release_to_deferred_preserves(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
)
    requires
        s.wf(),
        s.live_reachable.contains(b),
        s.birth_txg[b] < s.curr_txg,
        s.birth_txg[b] <= freeing_txg,
        freeing_txg <= s.curr_txg,
        freeing_txg > s.durable_txg,
        !s.snapshot_protects(s.birth_txg[b]),
        !s.has_covering_hold(s.birth_txg[b], freeing_txg),
    ensures
        ({
            let s2 = step_release_to_deferred(s, b, freeing_txg);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.allocatable == s.allocatable
                && !s2.allocatable.contains(b)
                && s2.deferred_free[freeing_txg].contains(b)
                && s2.free_alloc_tree.contains(b)
                && !s2.live_reachable.contains(b)
        }),
{
    let s2 = step_release_to_deferred(s, b, freeing_txg);
    let old_def = s.deferred_union();
    assert(!s.free_alloc_tree.contains(b));
    assert(!old_def.contains(b));
    assert(!s.allocatable.contains(b));
    assert(!s.held_union().contains(b));
    assert(!s.staged_partition().deadlist_union().contains(b));
    assert forall|hid: u64| #[trigger] s.send_holds.contains_key(hid)
        implies !s.send_holds[hid].root_blocks.contains(b)
    by {
        if s.send_holds[hid].root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.send_holds[hid].hold_txg);
            assert(s.send_holds[hid].hold_txg <= s.durable_txg);
            assert(s.send_holds[hid].hold_txg < freeing_txg);
            assert(s.has_covering_hold(s.birth_txg[b], freeing_txg));
            assert(false);
        }
    };
    lemma_map_set_insert_union(s.deferred_free, freeing_txg, b);
    lemma_map_set_insert_pairwise_disjoint(s.deferred_free, freeing_txg, b);
    assert(s2.deferred_union() =~= old_def.insert(b));
    assert(s2.held_union() =~= s.held_union());
    assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        let data = s.layout.data_region();
        let dead = s.staged_partition().deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree) =~= data);
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(old_def).union(s.held_union()).insert(b));
    };
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Release path into `HeldForSend[hold_id]` (§6.2):
/// moves `b` from `LiveReachable` into `HeldForSend[hold_id]` (and staged
/// `FreeAllocTree`), keeping `Allocatable` and on-disk `durable_on_disk`
/// completely untouched.
pub open spec fn step_release_to_hold(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
    hold_id: u64,
) -> PoolState {
    PoolState {
        live_reachable: s.live_reachable.remove(b),
        free_alloc_tree: s.free_alloc_tree.insert(b),
        held_for_send: map_set_insert(s.held_for_send, hold_id, b),
        held_freeing_txg: s.held_freeing_txg.insert(b, freeing_txg),
        ..s
    }
}

pub proof fn lemma_step_release_to_hold_preserves(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
    hold_id: u64,
)
    requires
        s.wf(),
        s.live_reachable.contains(b),
        s.birth_txg[b] < s.curr_txg,
        s.birth_txg[b] <= freeing_txg,
        freeing_txg <= s.curr_txg,
        !s.snapshot_protects(s.birth_txg[b]),
        s.is_covering_hold(hold_id, s.birth_txg[b], freeing_txg),
        // Upper-bound soundness: no hold at or after freeing_txg references `b`.
        forall|h2: u64|
            #[trigger] s.send_holds.contains_key(h2) && s.send_holds[h2].hold_txg >= freeing_txg ==>
                !s.send_holds[h2].root_blocks.contains(b),
    ensures
        ({
            let s2 = step_release_to_hold(s, b, freeing_txg, hold_id);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.allocatable == s.allocatable
                && !s2.allocatable.contains(b)
                && s2.held_for_send[hold_id].contains(b)
                && s2.held_freeing_txg[b] == freeing_txg
                && s2.free_alloc_tree.contains(b)
                && !s2.live_reachable.contains(b)
        }),
{
    let s2 = step_release_to_hold(s, b, freeing_txg, hold_id);
    let old_held = s.held_union();
    assert(!s.free_alloc_tree.contains(b));
    assert(!old_held.contains(b));
    assert(!s.allocatable.contains(b));
    assert(!s.deferred_union().contains(b));
    assert(!s.staged_partition().deadlist_union().contains(b));
    lemma_map_set_insert_union(s.held_for_send, hold_id, b);
    lemma_map_set_insert_pairwise_disjoint(s.held_for_send, hold_id, b);
    assert(s2.held_union() =~= old_held.insert(b));
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        let data = s.layout.data_region();
        let dead = s.staged_partition().deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree) =~= data);
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(old_held).insert(b));
    };
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Re-entry from `HeldForSend[old_hold]` into `DeferredFree[freeing_txg]`
/// (matching `ReleaseTracker::release_already_marked_with_hook` when a hold is
/// released/revoked and no older covering hold remains).
///
/// Leaves `free_alloc_tree`, `live_reachable`, `deadlists`, `allocatable`, and
/// `durable_on_disk` completely untouched.
pub open spec fn step_release_from_hold_to_deferred(
    s: PoolState,
    b: BlockId,
    old_hold: u64,
    freeing_txg: Txg,
) -> PoolState {
    PoolState {
        held_for_send: map_set_remove(s.held_for_send, old_hold, b),
        held_freeing_txg: s.held_freeing_txg.remove(b),
        deferred_free: map_set_insert(s.deferred_free, freeing_txg, b),
        ..s
    }
}

pub proof fn lemma_step_release_from_hold_to_deferred_preserves(
    s: PoolState,
    b: BlockId,
    old_hold: u64,
    freeing_txg: Txg,
)
    requires
        s.wf(),
        s.held_for_send.contains_key(old_hold),
        s.held_for_send[old_hold].contains(b),
        s.held_freeing_txg[b] == freeing_txg,
        freeing_txg > s.durable_txg,
        !s.has_covering_hold(s.birth_txg[b], freeing_txg),
    ensures
        ({
            let s2 = step_release_from_hold_to_deferred(s, b, old_hold, freeing_txg);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.free_alloc_tree == s.free_alloc_tree
                && s2.live_reachable == s.live_reachable
                && s2.deadlists == s.deadlists
                && s2.allocatable == s.allocatable
                && !s2.allocatable.contains(b)
                && s2.deferred_free[freeing_txg].contains(b)
                && !s2.held_union().contains(b)
        }),
{
    let s2 = step_release_from_hold_to_deferred(s, b, old_hold, freeing_txg);
    let old_def = s.deferred_union();
    let old_held = s.held_union();
    lemma_map_set_union_contains_iff(s.held_for_send, b);
    assert(old_held.contains(b));
    assert(!old_def.contains(b));
    assert(!s.allocatable.contains(b));
    assert forall|hid: u64| #[trigger] s.send_holds.contains_key(hid)
        implies !s.send_holds[hid].root_blocks.contains(b)
    by {
        if s.send_holds[hid].root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.send_holds[hid].hold_txg);
            assert(s.send_holds[hid].hold_txg <= s.durable_txg);
            assert(s.send_holds[hid].hold_txg < freeing_txg);
            assert(s.has_covering_hold(s.birth_txg[b], freeing_txg));
            assert(false);
        }
    };
    lemma_map_set_remove_union(s.held_for_send, old_hold, b);
    lemma_map_set_remove_pairwise_disjoint(s.held_for_send, old_hold, b);
    lemma_map_set_insert_union(s.deferred_free, freeing_txg, b);
    lemma_map_set_insert_pairwise_disjoint(s.deferred_free, freeing_txg, b);
    assert(s2.held_union() =~= old_held.remove(b));
    assert(s2.deferred_union() =~= old_def.insert(b));
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(old_def).union(old_held));
    };
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Re-entry from `HeldForSend[old_hold]` to an older covering hold `new_hold`
/// (`birth_txg <= new_hold.hold_txg < freeing_txg`, matching §6.2).
pub open spec fn step_release_from_hold_to_hold(
    s: PoolState,
    b: BlockId,
    old_hold: u64,
    new_hold: u64,
) -> PoolState {
    PoolState {
        held_for_send: map_set_insert(map_set_remove(s.held_for_send, old_hold, b), new_hold, b),
        ..s
    }
}

pub proof fn lemma_step_release_from_hold_to_hold_preserves(
    s: PoolState,
    b: BlockId,
    old_hold: u64,
    new_hold: u64,
)
    requires
        s.wf(),
        old_hold != new_hold,
        s.held_for_send.contains_key(old_hold),
        s.held_for_send[old_hold].contains(b),
        s.is_covering_hold(new_hold, s.birth_txg[b], s.held_freeing_txg[b]),
    ensures
        ({
            let s2 = step_release_from_hold_to_hold(s, b, old_hold, new_hold);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.free_alloc_tree == s.free_alloc_tree
                && s2.allocatable == s.allocatable
                && s2.held_for_send[new_hold].contains(b)
                && !s2.held_for_send[old_hold].contains(b)
        }),
{
    let s2 = step_release_from_hold_to_hold(s, b, old_hold, new_hold);
    let mid = map_set_remove(s.held_for_send, old_hold, b);
    lemma_map_set_union_contains_iff(s.held_for_send, b);
    assert(s.held_union().contains(b));
    lemma_map_set_remove_union(s.held_for_send, old_hold, b);
    lemma_map_set_remove_pairwise_disjoint(s.held_for_send, old_hold, b);
    assert(!map_set_union(mid).contains(b));
    lemma_map_set_insert_union(mid, new_hold, b);
    lemma_map_set_insert_pairwise_disjoint(mid, new_hold, b);
    assert(s2.held_union() =~= s.held_union());
    assert(s2.free_split_wf());
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Drops an active send hold from `send_holds` (called before re-releasing
/// its held blocks through `step_release_from_hold_to_hold` or
/// `step_release_from_hold_to_deferred`).
pub open spec fn step_drop_send_hold(s: PoolState, hold_id: u64) -> PoolState {
    PoolState {
        send_holds: s.send_holds.remove(hold_id),
        ..s
    }
}

pub proof fn lemma_step_drop_send_hold_preserves(s: PoolState, hold_id: u64)
    requires
        s.wf(),
        s.send_holds.contains_key(hold_id),
    ensures
        step_drop_send_hold(s, hold_id).wf(),
        !step_drop_send_hold(s, hold_id).send_holds.contains_key(hold_id),
{
    let s2 = step_drop_send_hold(s, hold_id);
    assert(s2.roots_safe_wf());
    assert(s2.wf());
}

/// Advances the durable TXG boundary (modeling successful completion of
/// `Pool::commit_txg` barriers #1 and #2): swaps `durable_on_disk` to the
/// staged partition, updates `recovery_root_blocks = live_reachable`, and
/// opens `curr_txg + 1` (leaving `DeferredFree` draining to `step_drain_durable`).
pub open spec fn step_commit_txg(s: PoolState) -> PoolState {
    let committed = OnDiskPartition {
        tx_id: s.curr_txg,
        live_reachable: s.live_reachable,
        deadlists: s.deadlists,
        free_alloc_tree: s.free_alloc_tree,
    };
    PoolState {
        durable_txg: s.curr_txg,
        curr_txg: (s.curr_txg + 1) as u64,
        durable_on_disk: committed,
        recovery_root_blocks: s.live_reachable,
        ..s
    }
}

pub proof fn lemma_step_commit_txg_preserves(s: PoolState)
    requires
        s.wf(),
        s.curr_txg < u64::MAX,
    ensures
        step_commit_txg(s).at_commit_boundary(),
        step_commit_txg(s).allocatable == s.allocatable,
        step_commit_txg(s).deferred_free == s.deferred_free,
        step_commit_txg(s).held_for_send == s.held_for_send,
{
    let s2 = step_commit_txg(s);
    assert(s2.staged_partition().wf(s2.layout)) by {
        assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union());
    };
    assert(s2.durable_on_disk.wf(s2.layout));
    assert(s2.free_split_wf());
    assert(s2.roots_safe_wf()) by {
        assert(s2.recovery_root_blocks.disjoint(s2.free_alloc_tree));
        assert(s2.allocatable.subset_of(s2.free_alloc_tree));
        assert(s2.recovery_root_blocks.disjoint(s2.allocatable));
        assert forall|k: u64, b: BlockId|
            s2.deferred_free.contains_key(k)
                && k <= s2.durable_txg
                && #[trigger] s2.deferred_free[k].contains(b)
            implies !s2.recovery_root_blocks.contains(b)
        by {
            lemma_map_set_union_contains_iff(s2.deferred_free, b);
            assert(s2.deferred_union().contains(b));
            assert(s2.free_alloc_tree.contains(b));
            assert(s2.live_reachable.disjoint(s2.free_alloc_tree));
        };
    };
    assert(s2.at_commit_boundary());
}

/// `drain_durable(txg)` (§6.2 / `ReleaseTracker::drain_durable`):
/// moves every block in `DeferredFree[k]` with `k <= durable_limit` into
/// `Allocatable`, removing those drained buckets from `deferred_free`.
pub open spec fn step_drain_durable(s: PoolState, durable_limit: Txg) -> PoolState {
    PoolState {
        allocatable: s.allocatable.union(map_set_union_le(s.deferred_free, durable_limit)),
        deferred_free: map_set_drain_le(s.deferred_free, durable_limit),
        ..s
    }
}

pub proof fn lemma_step_drain_durable_preserves(s: PoolState, durable_limit: Txg)
    requires
        s.wf(),
        durable_limit <= s.durable_txg,
    ensures
        ({
            let s2 = step_drain_durable(s, durable_limit);
            s2.wf()
                && s2.durable_on_disk == s.durable_on_disk
                && s2.free_alloc_tree == s.free_alloc_tree
                && s2.live_reachable == s.live_reachable
                && s2.deadlists == s.deadlists
                && s2.held_for_send == s.held_for_send
                && s2.allocatable =~= s.allocatable.union(
                    map_set_union_le(s.deferred_free, durable_limit))
                && (forall|k: u64|
                    #[trigger] s2.deferred_free.contains_key(k) ==> k > durable_limit)
        }),
{
    let s2 = step_drain_durable(s, durable_limit);
    let drained_blocks = map_set_union_le(s.deferred_free, durable_limit);
    let kept_blocks = map_set_union_gt(s.deferred_free, durable_limit);
    lemma_map_set_drain_le_partition(s.deferred_free, durable_limit);
    assert(s2.deferred_union() =~= kept_blocks);
    assert(s.deferred_union() =~= drained_blocks.union(kept_blocks));
    assert(drained_blocks.disjoint(kept_blocks));
    assert(s2.held_union() =~= s.held_union());
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(kept_blocks).union(s.held_union())
            =~= s.allocatable.union(drained_blocks.union(kept_blocks)).union(s.held_union()));
    };
    assert(s2.roots_safe_wf()) by {
        assert(s.recovery_root_blocks.disjoint(drained_blocks)) by {
            assert forall|b: BlockId|
                !(s.recovery_root_blocks.contains(b) && drained_blocks.contains(b))
            by {
                lemma_map_set_union_le_contains_iff(s.deferred_free, durable_limit, b);
                if s.recovery_root_blocks.contains(b) && drained_blocks.contains(b) {
                    let k = choose|k: u64|
                        #[trigger] s.deferred_free.contains_key(k)
                            && k <= durable_limit
                            && s.deferred_free[k].contains(b);
                    assert(k <= s.durable_txg);
                    assert(!s.recovery_root_blocks.contains(b));
                }
            };
        };
        assert forall|hid: u64| #[trigger] s2.send_holds.contains_key(hid)
            implies s2.send_holds[hid].root_blocks.disjoint(s2.allocatable)
                && s2.send_holds[hid].root_blocks.disjoint(s2.deferred_union())
        by {
            assert(s.send_holds[hid].root_blocks.disjoint(s.deferred_union()));
            assert(drained_blocks.subset_of(s.deferred_union()));
            assert(kept_blocks.subset_of(s.deferred_union()));
        };
    };
    assert(s2.wf());
}

/// Snapshot creation at `durable_txg` (records a new snapshot with empty
/// initial deadlist; all currently shared blocks remain in `LiveReachable`
/// until overwritten).
pub open spec fn step_create_snapshot(s: PoolState, snap_txg: Txg) -> PoolState {
    PoolState {
        latest_snap_txg: Some(snap_txg),
        deadlists: s.deadlists.insert(snap_txg, Set::empty()),
        ..s
    }
}

pub proof fn lemma_step_create_snapshot_preserves(s: PoolState, snap_txg: Txg)
    requires
        s.wf(),
        snap_txg == s.durable_txg,
        !s.deadlists.contains_key(snap_txg),
    ensures
        step_create_snapshot(s, snap_txg).wf(),
        step_create_snapshot(s, snap_txg).latest_snap_txg == Some(snap_txg),
{
    let s2 = step_create_snapshot(s, snap_txg);
    assert(s2.staged_partition().deadlist_union() =~= s.staged_partition().deadlist_union()) by {
        assert forall|x: BlockId|
            s2.staged_partition().deadlist_union().contains(x)
                == s.staged_partition().deadlist_union().contains(x)
        by {
            lemma_map_set_union_contains_iff(s2.deadlists, x);
            lemma_map_set_union_contains_iff(s.deadlists, x);
            if s2.staged_partition().deadlist_union().contains(x) {
                let k = choose|k: u64|
                    #[trigger] s2.deadlists.contains_key(k) && s2.deadlists[k].contains(x);
                assert(k != snap_txg);
                assert(s.deadlists.contains_key(k) && s.deadlists[k].contains(x));
            }
            if s.staged_partition().deadlist_union().contains(x) {
                let k = choose|k: u64|
                    #[trigger] s.deadlists.contains_key(k) && s.deadlists[k].contains(x);
                assert(k != snap_txg);
                assert(s2.deadlists.contains_key(k) && s2.deadlists[k].contains(x));
            }
        };
    };
    assert(s2.wf());
}

/// Registers an active volatile send hold `hold_id` pinning the current
/// committed recovery root `recovery_root_blocks` at `durable_txg` (§6.3).
pub open spec fn step_create_send_hold(s: PoolState, hold_id: u64) -> PoolState {
    PoolState {
        send_holds: s.send_holds.insert(hold_id, HoldInfo {
            hold_txg: s.durable_txg,
            root_blocks: s.recovery_root_blocks,
        }),
        ..s
    }
}

pub proof fn lemma_step_create_send_hold_preserves(s: PoolState, hold_id: u64)
    requires
        s.at_commit_boundary(),
        !s.send_holds.contains_key(hold_id),
    ensures
        step_create_send_hold(s, hold_id).wf(),
        step_create_send_hold(s, hold_id).send_holds.contains_key(hold_id),
{
    let s2 = step_create_send_hold(s, hold_id);
    assert(s2.roots_safe_wf()) by {
        assert(s.recovery_root_blocks.disjoint(s.free_alloc_tree));
        assert(s.deferred_union().subset_of(s.free_alloc_tree));
        assert(s.recovery_root_blocks.disjoint(s.deferred_union()));
        assert forall|hid: u64, b: BlockId|
            s2.held_for_send.contains_key(hid)
                && #[trigger] s2.held_for_send[hid].contains(b)
            implies !s2.send_holds[hold_id].root_blocks.contains(b)
        by {
            lemma_map_set_union_contains_iff(s.held_for_send, b);
            assert(s.held_union().contains(b));
            assert(s.free_alloc_tree.contains(b));
            assert(s.recovery_root_blocks.disjoint(s.free_alloc_tree));
        };
    };
    assert(s2.wf());
}

// ---------------------------------------------------------------------------
// Tree-to-block refinement skeleton (foundation for FS41 / FS42 / FS43)
// ---------------------------------------------------------------------------

/// Ghost model of `snapfs_core::blkptr::BlkPtr`.
///
/// Separates physical/placement fields (`offset_blocks`, `birth_txg`,
/// `phys_len_sectors`, `compression`, `phys_blake3`) from logical fields
/// (`level`, `obj_type`, `logical_blake3`).
pub struct GhostBlkPtr {
    pub offset_blocks: BlockId,
    pub birth_txg: Txg,
    pub phys_len_sectors: u16,
    pub compression: u8,
    pub level: u8,
    pub obj_type: u8,
    pub phys_blake3: Digest128,
    pub logical_blake3: Digest128,
}

impl GhostBlkPtr {
    pub open spec fn is_hole(self) -> bool {
        self.offset_blocks == HOLE_BLOCK
    }

    pub open spec fn wf_hole(self) -> bool {
        self.offset_blocks == HOLE_BLOCK
            && self.birth_txg == 0
            && self.phys_len_sectors == 0
            && self.compression == 0
            && self.level == 0
            && self.obj_type == 0
    }

    pub open spec fn wf_non_hole(
        self,
        layout: PoolLayout,
        expected_level: u8,
        expected_obj_type: u8,
        max_txg: Txg,
    ) -> bool {
        layout.is_data_block(self.offset_blocks)
            && self.birth_txg <= max_txg
            && self.phys_len_sectors >= 1
            && self.phys_len_sectors <= 8
            && self.compression <= 1
            && self.level == expected_level
            && self.level <= MAX_LEVEL
            && self.obj_type == expected_obj_type
            && self.phys_blake3.len() == 16
            && self.logical_blake3.len() == 16
    }
}

/// Abstract physical CoW Merkle tree node (leaves, fan-out-64 indirects, holes).
pub enum TreeNode {
    Hole,
    Leaf {
        bp: GhostBlkPtr,
        logical_payload: Seq<u8>,
    },
    Indirect {
        bp: GhostBlkPtr,
        children: Seq<TreeNode>,
    },
}

/// Placement-, TXG-, and compression-independent logical projection of a tree.
pub enum LogicalNode {
    Hole,
    Leaf {
        logical_payload: Seq<u8>,
    },
    Indirect {
        children: Seq<LogicalNode>,
    },
}

/// Returns the root `BlkPtr` of a non-hole tree node.
pub open spec fn tree_root_bp(t: TreeNode) -> GhostBlkPtr
    recommends
        !(t is Hole),
{
    match t {
        TreeNode::Leaf { bp, .. } => bp,
        TreeNode::Indirect { bp, .. } => bp,
        TreeNode::Hole => GhostBlkPtr {
            offset_blocks: HOLE_BLOCK,
            birth_txg: 0,
            phys_len_sectors: 0,
            compression: 0,
            level: 0,
            obj_type: 0,
            phys_blake3: Seq::empty(),
            logical_blake3: Seq::empty(),
        },
    }
}

/// Returns the height/level (`0` for leaves and holes) of `t`.
pub open spec fn tree_level(t: TreeNode) -> nat {
    match t {
        TreeNode::Hole => 0,
        TreeNode::Leaf { bp, .. } => bp.level as nat,
        TreeNode::Indirect { bp, .. } => bp.level as nat,
    }
}

/// Placement-independent logical projection of `t`.
///
/// Strips `offset_blocks`, `birth_txg`, `phys_len_sectors`, `compression`, and
/// `phys_blake3` while preserving tree shape and leaf logical payloads.
pub open spec fn tree_logical_proj(t: TreeNode) -> LogicalNode
    decreases t,
{
    match t {
        TreeNode::Hole => LogicalNode::Hole,
        TreeNode::Leaf { logical_payload, .. } => LogicalNode::Leaf { logical_payload },
        TreeNode::Indirect { children, .. } => LogicalNode::Indirect {
            children: Seq::new(
                children.len(),
                |i: int| if 0 <= i < children.len() {
                    tree_logical_proj(children[i])
                } else {
                    LogicalNode::Hole
                },
            ),
        },
    }
}

/// True iff at least one entry in `children` is non-hole.
pub open spec fn has_non_hole_child(children: Seq<TreeNode>) -> bool {
    exists|i: int| 0 <= i < children.len() && !(#[trigger] children[i] is Hole)
}

/// Well-formedness predicate for a physical CoW Merkle tree `t` (`wf_tree`).
///
/// Enforces:
/// - canonical data-region bounds for every non-hole block pointer,
/// - `birth_txg <= max_txg` and monotonic `child.birth_txg <= parent.birth_txg`,
/// - `level` decreases strictly by 1 at each indirect hop,
/// - uniform `obj_type`,
/// - fan-out `BLKPTRS_PER_INDIRECT == 64` for every indirect block,
/// - no all-hole indirect blocks (canonical sparsity).
pub open spec fn wf_tree(
    t: TreeNode,
    layout: PoolLayout,
    expected_obj_type: u8,
    max_txg: Txg,
) -> bool
    decreases t,
{
    match t {
        TreeNode::Hole => true,
        TreeNode::Leaf { bp, .. } =>
            bp.wf_non_hole(layout, 0, expected_obj_type, max_txg),
        TreeNode::Indirect { bp, children } =>
            bp.level >= 1
                && bp.wf_non_hole(layout, bp.level, expected_obj_type, max_txg)
                && children.len() == BLKPTRS_PER_INDIRECT
                && has_non_hole_child(children)
                && (forall|i: int| 0 <= i < children.len() ==>
                    wf_tree(#[trigger] children[i], layout, expected_obj_type, bp.birth_txg)
                        && (!(children[i] is Hole) ==>
                            tree_root_bp(children[i]).level == bp.level - 1))
    }
}

/// Union of physical block sets over a prefix `children[0..n]`.
pub open spec fn tree_blocks_prefix(children: Seq<TreeNode>, n: int) -> Set<BlockId>
    decreases children, n,
{
    if n <= 0 || n > children.len() {
        Set::empty()
    } else {
        tree_blocks_prefix(children, n - 1).union(tree_blocks(children[n - 1]))
    }
}

/// Set of physical block offsets reachable from tree node `t`.
pub open spec fn tree_blocks(t: TreeNode) -> Set<BlockId>
    decreases t,
{
    match t {
        TreeNode::Hole => Set::empty(),
        TreeNode::Leaf { bp, .. } => Set::empty().insert(bp.offset_blocks),
        TreeNode::Indirect { bp, children } =>
            tree_blocks_prefix(children, children.len() as int).insert(bp.offset_blocks),
    }
}

/// Sum of node counts over a prefix `children[0..n]`.
pub open spec fn tree_block_count_prefix(children: Seq<TreeNode>, n: int) -> nat
    decreases children, n,
{
    if n <= 0 || n > children.len() {
        0
    } else {
        tree_block_count_prefix(children, n - 1) + tree_block_count(children[n - 1])
    }
}

/// Total number of non-hole tree nodes (leaves + indirects) in `t`.
pub open spec fn tree_block_count(t: TreeNode) -> nat
    decreases t,
{
    match t {
        TreeNode::Hole => 0,
        TreeNode::Leaf { .. } => 1,
        TreeNode::Indirect { children, .. } =>
            1 + tree_block_count_prefix(children, children.len() as int),
    }
}

/// True iff every child in `children[0..n]` has pairwise disjoint physical
/// block sets and none contains `parent_blk`.
pub open spec fn children_no_aliasing(children: Seq<TreeNode>, n: int, parent_blk: BlockId) -> bool
    decreases children, n,
{
    if n <= 0 || n > children.len() {
        true
    } else {
        children_no_aliasing(children, n - 1, parent_blk)
            && tree_no_aliasing(children[n - 1])
            && !tree_blocks(children[n - 1]).contains(parent_blk)
            && tree_blocks_prefix(children, n - 1).disjoint(tree_blocks(children[n - 1]))
    }
}

/// True iff no physical block offset is aliased across parent/child or sibling
/// subtrees in `t`.
pub open spec fn tree_no_aliasing(t: TreeNode) -> bool
    decreases t,
{
    match t {
        TreeNode::Hole => true,
        TreeNode::Leaf { .. } => true,
        TreeNode::Indirect { bp, children } =>
            children_no_aliasing(children, children.len() as int, bp.offset_blocks),
    }
}

/// Constrains a `Digest128` value to exactly 16 bytes (`BLAKE3-128`).
pub open spec fn is_digest128(d: Digest128) -> bool {
    d.len() == 16
}

/// Inductive logical-digest consistency predicate relating `bp.logical_blake3`
/// (constrained to 16 bytes) at every non-hole node to `digest_fn` applied to
/// its `LogicalNode`.
pub open spec fn tree_digest_wf(
    t: TreeNode,
    digest_fn: spec_fn(LogicalNode) -> Digest128,
) -> bool
    decreases t,
{
    match t {
        TreeNode::Hole => true,
        TreeNode::Leaf { bp, .. } =>
            is_digest128(bp.logical_blake3)
                && bp.logical_blake3 == digest_fn(tree_logical_proj(t)),
        TreeNode::Indirect { bp, children } =>
            is_digest128(bp.logical_blake3)
                && bp.logical_blake3 == digest_fn(tree_logical_proj(t))
                && (forall|i: int| 0 <= i < children.len() ==>
                    tree_digest_wf(#[trigger] children[i], digest_fn))
    }
}

/// Explicit pair-specific cryptographic trust assumption: `digest_fn` has no
/// 128-bit collision on the particular compared pair `(a, b)`.
///
/// A finite 128-bit codomain (`BLAKE3-128`) cannot be universally injective
/// over the unbounded `LogicalNode` domain. `FS43` must carry this assumption
/// strictly for the compared pair, or prove structural logical equality
/// directly and apply `lemma_same_logical_proj_implies_equal_digest`.
pub open spec fn no_collision_for_pair(
    digest_fn: spec_fn(LogicalNode) -> Digest128,
    a: LogicalNode,
    b: LogicalNode,
) -> bool {
    is_digest128(digest_fn(a))
        && is_digest128(digest_fn(b))
        && (digest_fn(a) == digest_fn(b) ==> a == b)
}

/// Base case: a sparse hole tree occupies zero physical blocks.
pub proof fn lemma_hole_tree_empty_blocks()
    ensures
        tree_blocks(TreeNode::Hole) =~= Set::<BlockId>::empty(),
        tree_block_count(TreeNode::Hole) == 0,
        tree_logical_proj(TreeNode::Hole) == LogicalNode::Hole,
{
}

/// Every non-hole tree contains its root pointer's physical block offset.
pub proof fn lemma_non_hole_tree_contains_root(t: TreeNode)
    requires
        !(t is Hole),
    ensures
        tree_blocks(t).contains(tree_root_bp(t).offset_blocks),
{
}

proof fn lemma_tree_blocks_prefix_in_data_region(
    children: Seq<TreeNode>,
    n: int,
    layout: PoolLayout,
    expected_obj_type: u8,
    max_txg: Txg,
)
    requires
        0 <= n <= children.len(),
        forall|i: int| 0 <= i < children.len() ==>
            wf_tree(#[trigger] children[i], layout, expected_obj_type, max_txg),
    ensures
        forall|b: BlockId|
            #[trigger] tree_blocks_prefix(children, n).contains(b) ==> layout.is_data_block(b),
    decreases children, n,
{
    if n > 0 {
        lemma_tree_blocks_prefix_in_data_region(
            children, n - 1, layout, expected_obj_type, max_txg,
        );
        lemma_tree_blocks_in_data_region(
            children[n - 1], layout, expected_obj_type, max_txg,
        );
        assert forall|b: BlockId|
            #[trigger] tree_blocks_prefix(children, n).contains(b)
            implies layout.is_data_block(b)
        by {
            if tree_blocks_prefix(children, n - 1).contains(b) {
            } else {
                assert(tree_blocks(children[n - 1]).contains(b));
            }
        };
    }
}

/// Every well-formed tree spans physical blocks lying strictly inside
/// `[data_start, data_end)`.
pub proof fn lemma_tree_blocks_in_data_region(
    t: TreeNode,
    layout: PoolLayout,
    expected_obj_type: u8,
    max_txg: Txg,
)
    requires
        wf_tree(t, layout, expected_obj_type, max_txg),
    ensures
        forall|b: BlockId| #[trigger] tree_blocks(t).contains(b) ==> layout.is_data_block(b),
    decreases t,
{
    match t {
        TreeNode::Hole => {},
        TreeNode::Leaf { bp, .. } => {
            assert(layout.is_data_block(bp.offset_blocks));
        },
        TreeNode::Indirect { bp, children } => {
            assert(layout.is_data_block(bp.offset_blocks));
            lemma_tree_blocks_prefix_in_data_region(
                children, children.len() as int, layout, expected_obj_type, bp.birth_txg,
            );
            assert forall|b: BlockId|
                #[trigger] tree_blocks(t).contains(b)
                implies layout.is_data_block(b)
            by {
                if b == bp.offset_blocks {
                } else {
                    assert(tree_blocks_prefix(children, children.len() as int).contains(b));
                }
            };
        },
    }
}

proof fn lemma_tree_blocks_prefix_count(
    children: Seq<TreeNode>,
    n: int,
    parent_blk: BlockId,
)
    requires
        0 <= n <= children.len(),
        children_no_aliasing(children, n, parent_blk),
    ensures
        tree_blocks_prefix(children, n).len() == tree_block_count_prefix(children, n),
        !tree_blocks_prefix(children, n).contains(parent_blk),
    decreases children, n,
{
    if n > 0 {
        lemma_tree_blocks_prefix_count(children, n - 1, parent_blk);
        lemma_tree_no_aliasing_block_count(children[n - 1]);
        vstd::set_lib::lemma_set_disjoint_lens(
            tree_blocks_prefix(children, n - 1),
            tree_blocks(children[n - 1]),
        );
    }
}

/// Without physical block aliasing, `|tree_blocks(t)| == tree_block_count(t)`.
pub proof fn lemma_tree_no_aliasing_block_count(t: TreeNode)
    requires
        tree_no_aliasing(t),
    ensures
        tree_blocks(t).len() == tree_block_count(t),
    decreases t,
{
    match t {
        TreeNode::Hole => {},
        TreeNode::Leaf { .. } => {},
        TreeNode::Indirect { bp, children } => {
            lemma_tree_blocks_prefix_count(
                children, children.len() as int, bp.offset_blocks,
            );
        },
    }
}

/// Equal physical root trees have identical logical projections and identical
/// reachable block sets.
pub proof fn lemma_tree_root_eq_implies_same_logical_proj(t1: TreeNode, t2: TreeNode)
    requires
        t1 == t2,
    ensures
        tree_logical_proj(t1) == tree_logical_proj(t2),
        tree_blocks(t1) =~= tree_blocks(t2),
{
}

/// Unconditional forward direction: two well-digested non-hole trees with
/// identical logical projections always have equal 16-byte root digests,
/// regardless of physical placement, TXG, or compression (no cryptographic
/// assumption required).
pub proof fn lemma_same_logical_proj_implies_equal_digest(
    t1: TreeNode,
    t2: TreeNode,
    digest_fn: spec_fn(LogicalNode) -> Digest128,
)
    requires
        !(t1 is Hole),
        !(t2 is Hole),
        tree_digest_wf(t1, digest_fn),
        tree_digest_wf(t2, digest_fn),
        tree_logical_proj(t1) == tree_logical_proj(t2),
    ensures
        is_digest128(tree_root_bp(t1).logical_blake3),
        tree_root_bp(t1).logical_blake3 == tree_root_bp(t2).logical_blake3,
{
}

/// Conditional converse under an explicit **pair-specific** collision-freedom
/// assumption (`no_collision_for_pair`): if two well-digested non-hole trees
/// have equal 16-byte root `logical_blake3` and `digest_fn` does not collide on
/// that particular pair, their logical projections are equal — regardless of
/// physical placement, TXG, or compression.
///
/// This does **not** assume universal injectivity of `BLAKE3-128`.
pub proof fn lemma_equal_logical_root_digest_implies_same_proj(
    t1: TreeNode,
    t2: TreeNode,
    digest_fn: spec_fn(LogicalNode) -> Digest128,
)
    requires
        !(t1 is Hole),
        !(t2 is Hole),
        tree_digest_wf(t1, digest_fn),
        tree_digest_wf(t2, digest_fn),
        no_collision_for_pair(digest_fn, tree_logical_proj(t1), tree_logical_proj(t2)),
        tree_root_bp(t1).logical_blake3 == tree_root_bp(t2).logical_blake3,
    ensures
        is_digest128(tree_root_bp(t1).logical_blake3),
        tree_logical_proj(t1) == tree_logical_proj(t2),
{
    let l1 = tree_logical_proj(t1);
    let l2 = tree_logical_proj(t2);
    assert(digest_fn(l1) == digest_fn(l2));
}

/// Placement, TXG, and compression independence for leaf nodes: two leaves with
/// identical logical payloads project to the exact same `LogicalNode` even when
/// every physical field differs.
pub proof fn lemma_leaf_logical_proj_ignores_placement(
    bp1: GhostBlkPtr,
    bp2: GhostBlkPtr,
    payload: Seq<u8>,
)
    ensures
        tree_logical_proj(TreeNode::Leaf { bp: bp1, logical_payload: payload })
            == tree_logical_proj(TreeNode::Leaf { bp: bp2, logical_payload: payload }),
{
}

/// Birth-TXG monotonicity: in a well-formed non-hole tree, every node's
/// `birth_txg` is bounded above by the root pointer's `birth_txg`.
pub proof fn lemma_wf_tree_birth_txg_bounded_by_root(
    t: TreeNode,
    layout: PoolLayout,
    expected_obj_type: u8,
    max_txg: Txg,
)
    requires
        !(t is Hole),
        wf_tree(t, layout, expected_obj_type, max_txg),
    ensures
        tree_root_bp(t).birth_txg <= max_txg,
        match t {
            TreeNode::Indirect { bp, children } => forall|i: int|
                0 <= i < children.len() && !((#[trigger] children[i]) is Hole) ==>
                    tree_root_bp(children[i]).birth_txg <= bp.birth_txg,
            _ => true,
        },
{
    match t {
        TreeNode::Indirect { bp, children } => {
            assert forall|i: int|
                0 <= i < children.len() && !((#[trigger] children[i]) is Hole)
                implies tree_root_bp(children[i]).birth_txg <= bp.birth_txg
            by {
                assert(wf_tree(children[i], layout, expected_obj_type, bp.birth_txg));
            };
        },
        _ => {},
    }
}

// ---------------------------------------------------------------------------
// Non-vacuity witness: end-to-end TXG / snapshot / hold / drain scenario
// ---------------------------------------------------------------------------

/// End-to-end witness proving the entire invariant hierarchy is satisfiable
/// and preserved across pure transitions (zero synthetic overrides):
/// `init -> alloc(b1, b4) -> same_txg_free(b4) -> commit(1) -> snapshot(1) ->`
/// `overwrite_to_deadlist(b1, 1) -> alloc(b2) -> commit(2) -> hold(h1@2) ->`
/// `release_to_hold(b2, 3, h1) -> alloc(b3) -> commit(3) ->`
/// `release_to_deferred(b3, 4) -> commit(4) -> drain_durable(4)`.
pub proof fn lemma_pool_state_witness_and_transitions()
    ensures
        exists|s_final: PoolState|
            s_final.at_commit_boundary()
                && s_final.durable_txg == 4
                && s_final.curr_txg == 5
                && s_final.deadlists[1u64].contains(2080u64)
                && s_final.held_for_send[10u64].contains(2081u64)
                && s_final.allocatable.contains(2082u64)
                && !s_final.allocatable.contains(2080u64)
                && !s_final.allocatable.contains(2081u64),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    assert(layout.wf());
    assert(layout.data_start() == 2080);
    assert(layout.data_end() == 2144);

    let b1: BlockId = 2080;
    let b2: BlockId = 2081;
    let b3: BlockId = 2082;
    let b4: BlockId = 2083;
    lemma_data_region_contains_iff(layout, b1);
    lemma_data_region_contains_iff(layout, b2);
    lemma_data_region_contains_iff(layout, b3);
    lemma_data_region_contains_iff(layout, b4);

    let s0 = step_init_empty(layout);
    lemma_init_empty_wf(layout);

    // TXG 1: allocate b1 and ephemeral b4; free b4 immediately within TXG 1; commit TXG 1.
    let s1 = step_alloc(s0, b1);
    lemma_step_alloc_preserves(s0, b1);
    let s2 = step_alloc(s1, b4);
    lemma_step_alloc_preserves(s1, b4);
    let s3 = step_same_txg_free(s2, b4);
    lemma_step_same_txg_free_preserves(s2, b4);
    let s4 = step_commit_txg(s3);
    lemma_step_commit_txg_preserves(s3);

    // Create snapshot S_1 at TXG 1.
    let s5 = step_create_snapshot(s4, 1);
    lemma_step_create_snapshot_preserves(s4, 1);

    // TXG 2: overwrite b1 -> Deadlist[S_1], allocate b2 (birth_txg = 2 > 1), commit TXG 2.
    let s6 = step_overwrite_to_deadlist(s5, b1, 1);
    lemma_step_overwrite_to_deadlist_preserves(s5, b1, 1);
    let s7 = step_alloc(s6, b2);
    lemma_step_alloc_preserves(s6, b2);
    let s8 = step_commit_txg(s7);
    lemma_step_commit_txg_preserves(s7);

    // Create send hold h1 = 10 pinning recovery root at TXG 2.
    let s9 = step_create_send_hold(s8, 10);
    lemma_step_create_send_hold_preserves(s8, 10);

    // TXG 3: release b2 (birth 2 <= hold 2 < freeing 3) -> HeldForSend[10];
    //        allocate b3 (birth 3 > hold 2); commit TXG 3 (durable = 3, curr = 4).
    let s10 = step_release_to_hold(s9, b2, 3, 10);
    lemma_step_release_to_hold_preserves(s9, b2, 3, 10);
    let s11 = step_alloc(s10, b3);
    lemma_step_alloc_preserves(s10, b3);
    let s12 = step_commit_txg(s11);
    lemma_step_commit_txg_preserves(s11);

    // TXG 4: release b3 (birth 3 > hold 2, > snap 1, freeing 4 > durable 3) -> DeferredFree[4];
    //        commit TXG 4 (durable = 4, curr = 5); drain_durable(4) -> b3 becomes allocatable.
    assert(!s12.has_covering_hold(s12.birth_txg[b3], 4));
    let s13 = step_release_to_deferred(s12, b3, 4);
    lemma_step_release_to_deferred_preserves(s12, b3, 4);
    let s14 = step_commit_txg(s13);
    lemma_step_commit_txg_preserves(s13);
    let s15 = step_drain_durable(s14, 4);
    lemma_step_drain_durable_preserves(s14, 4);

    assert(s15.at_commit_boundary());
    assert(s15.deadlists[1u64].contains(b1));
    assert(s15.held_for_send[10u64].contains(b2));
    assert(s15.allocatable.contains(b3));
    assert(!s15.allocatable.contains(b1));
    assert(!s15.allocatable.contains(b2));
}

} // verus!

fn main() {}
