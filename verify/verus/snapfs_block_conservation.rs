//! Standalone Verus ghost proof of SnapFS block conservation, snapshot &
//! send-hold non-reuse, oldest-to-newest hold revocation, and leak-free
//! reclamation on hold release and restart (`FS41-proof-block-conservation`).
//!
//! ## Scope & Correspondence
//!
//! Duplicates and specializes the `FS40` model-level pool state
//! (`verify/verus/snapfs_pool_model.rs`) rather than importing it directly
//! (standalone single-file Verus target in `scripts/run-verus.sh`).
//!
//! Mirrored `snapfs-core` commit: `e6121f33f082b338f420cd4bf2fe8f90378232d6`.
//! Mirrored constants verified by inspection against `snapfs-core`:
//! - `UBERBLOCK_RING_SLOTS = 32` (`uberblock.rs:11`)
//! - `DEFAULT_LOG_BLOCKS = 2048` (`uberblock.rs:14`)
//! - `MIN_LOG_BLOCKS = 4` (`uberblock.rs:17`)
//! - `MIN_DATA_BLOCKS = 64` (`uberblock.rs:20`)
//! - `MAX_SNAPSHOTS = 16` (`uberblock.rs:29`)
//! - `MAX_SEND_HOLDS = 2` (`holds.rs:37`)
//!
//! Partially mirrors the pure Rust logic of:
//! - `crates/snapfs-core/src/release.rs` (`ReleaseTracker`, `SnapshotGate`,
//!   `HoldHook`, `drain_durable`, `release_already_marked_with_hook`)
//! - `crates/snapfs-core/src/holds.rs` (`SendHoldTable`, `MAX_SEND_HOLDS = 2`,
//!   `release_hold`, `oldest_hold_id`, `drop_all` / `drop_all_with_revokes`)
//! - `crates/snapfs-core/src/snapshot.rs` (`prepare_snapshot_delete`,
//!   `append_to_deadlist`, Rule 1 & Rule 2 deadlist entry partitioning and merge)
//! - `crates/snapfs-core/src/txg.rs` (`Pool::delete_snapshot*`,
//!   `Pool::release_hold`, `Pool::drain_deferred_tracker`, and the hold-aware
//!   release/commit boundary)
//! - `crates/snapfs-core/src/alloc_tree.rs` (`PoolAllocator` two-set invariant)
//! - `docs/skyuos-design.md` §6.2 (Set-Partition Invariant & Draft v4/v5
//!   counterexamples), §6.3 (volatile send holds & revocation), and §9.
//!
//! ## Explicit Scope Limits
//!
//! - Model-level correspondence is by inspection (matching `HV40`, `FS40`, and
//!   `VG41`). No automated refinement link binds the ghost model to Rust MIR.
//! - Cross-snapshot physical deadlist disjointness in `PoolState::wf` covers
//!   deadlist **entry sets only** (`map_sets_pairwise_disjoint(deadlists)`),
//!   matching the entry-level check in `FS16`'s `prepare_snapshot_delete`.
//!   Deadlist tree-node blocks freed by Rule 2 are not modeled separately.
//! - `step_create_snapshot` updates `durable_on_disk.deadlists` and
//!   `durable_on_disk.snapshots` directly and requires `at_commit_boundary()`,
//!   whereas `Pool::create_snapshot` (`txg.rs:643`) only stages the slot until
//!   the next commit and permits a dirty open TXG.
//! - The real `Pool` batches frees in `pending_freed` and routes them after
//!   barrier #2 (`txg.rs:1931-1980`), whereas this model routes each free
//!   eagerly at the step boundary.
//! - Old `alloc_tree` blocks go straight to `DeferredFree` with no hold hook
//!   (`txg.rs:1931`), whereas `Step::ReleaseLiveBlock { snap_gated: false }`
//!   consults the hold hook.
//! - The public `Pool::commit_txg` path (`txg.rs:1140`) does not consult holds;
//!   this model models the hold-aware release/commit path.
//! - Hold release uses the pool's `durable_txg` to classify already-durable
//!   blocks; `ReleaseTracker` uses its own possibly stale `durable_txg`
//!   (`release.rs:729`), which is strictly more conservative.
//! - Reserve/pressure stop conditions (`enforce_hold_reserve`,
//!   `reclaim_for_allocation`, `prepare_write`) are not modeled — only
//!   oldest-to-newest revocation order and full draining are modeled.
//! - Not modeled: `PoolAllocator::persist` `NoSpace` and the `FS10`/`FS11`
//!   headroom contract, `VolumeState::Failed`, deadlist tree-node blocks freed
//!   by Rule 2, `FS05` rewind guard, byte-level codec verification
//!   (`SKYUEX01`/`SKYUDL01`), four-phase commit crash atomicity (`FS42`), and
//!   logical-digest `send`/`recv` equivalence (`FS43`).
//! - `Step::RollbackAll` models failed commit/delete rollback as an identity
//!   stutter on the abstract state (`txg.rs:1390`).
//! - Zero `assume`, `admit`, `external_body`, or custom `axiom` items.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Architectural constants (matching `snapfs-core` & `FS40`)
// ---------------------------------------------------------------------------

/// Number of 4 KiB slots in each uberblock ring (primary and mirror).
pub const UBERBLOCK_RING_SLOTS: u64 = 32;

/// Default intent log length in 4 KiB blocks (8 MiB).
pub const DEFAULT_LOG_BLOCKS: u64 = 2048;

/// Minimum allowed intent log length in 4 KiB blocks.
pub const MIN_LOG_BLOCKS: u64 = 4;

/// Minimum allowed CoW data region length in 4 KiB blocks.
pub const MIN_DATA_BLOCKS: u64 = 64;

/// Maximum number of durable user snapshots recorded in an uberblock (`FS15`).
pub const MAX_SNAPSHOTS: usize = 16;

/// Maximum number of concurrently active volatile send holds (`FS20`, §6.3).
pub const MAX_SEND_HOLDS: usize = 2;

/// Ghost alias for a 4 KiB physical block index (`snapfs_core::BlockId`).
pub type BlockId = u64;

/// Ghost alias for a transaction group number (`snapfs_core::Txg`).
pub type Txg = u64;

// ---------------------------------------------------------------------------
// Pool physical layout (matching `FS40` / `snapfs_core::uberblock::PoolLayout`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PoolLayout {
    pub total_blocks: u64,
    pub log_blocks: u64,
}

impl PoolLayout {
    pub open spec fn wf(self) -> bool {
        self.log_blocks >= MIN_LOG_BLOCKS
            && (self.log_blocks as nat)
                + (2 * UBERBLOCK_RING_SLOTS as nat)
                + (MIN_DATA_BLOCKS as nat)
                <= self.total_blocks as nat
    }

    pub open spec fn log_end(self) -> nat {
        (UBERBLOCK_RING_SLOTS as nat) + (self.log_blocks as nat)
    }

    pub open spec fn data_start(self) -> nat {
        self.log_end()
    }

    pub open spec fn data_end(self) -> nat {
        ((self.total_blocks as nat) - (UBERBLOCK_RING_SLOTS as nat)) as nat
    }

    pub open spec fn data_blocks_count(self) -> nat {
        (self.data_end() - self.data_start()) as nat
    }

    pub open spec fn is_data_block(self, b: BlockId) -> bool {
        self.data_start() <= (b as nat) && (b as nat) < self.data_end()
    }

    pub open spec fn data_region(self) -> Set<BlockId> {
        block_range_set(self.data_start(), self.data_end())
    }
}

pub open spec fn block_range_set(lo: nat, hi: nat) -> Set<BlockId>
    decreases (hi - lo),
{
    if lo >= hi || hi > (u64::MAX as nat) + 1 {
        Set::empty()
    } else {
        block_range_set(lo, (hi - 1) as nat).insert((hi - 1) as u64)
    }
}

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
    }
}

pub proof fn lemma_data_region_contains_iff(layout: PoolLayout, b: BlockId)
    requires
        layout.wf(),
    ensures
        layout.data_region().contains(b) <==> layout.is_data_block(b),
{
    lemma_block_range_contains_iff(layout.data_start(), layout.data_end(), b);
}

pub proof fn lemma_data_region_len(layout: PoolLayout)
    requires
        layout.wf(),
    ensures
        layout.data_region().len() == layout.data_blocks_count(),
{
    lemma_block_range_len(layout.data_start(), layout.data_end());
}

// ---------------------------------------------------------------------------
// Finite map-of-sets helpers (union, sum of cardinalities, disjointness)
// ---------------------------------------------------------------------------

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

pub open spec fn map_set_sum_len_on(m: Map<u64, Set<BlockId>>, keys: Set<u64>) -> nat
    decreases keys.len(),
{
    if keys.len() == 0 {
        0
    } else {
        let k = keys.choose();
        let rest = keys.remove(k);
        let cur = if m.contains_key(k) { m[k].len() } else { 0 };
        cur + map_set_sum_len_on(m, rest)
    }
}

pub open spec fn map_set_union(m: Map<u64, Set<BlockId>>) -> Set<BlockId> {
    map_set_union_on(m, m.dom())
}

pub open spec fn map_set_sum_len(m: Map<u64, Set<BlockId>>) -> nat {
    map_set_sum_len_on(m, m.dom())
}

pub open spec fn map_set_union_le(m: Map<u64, Set<BlockId>>, limit: Txg) -> Set<BlockId> {
    map_set_union_on(m, m.dom().filter(|k: u64| k <= limit))
}

pub open spec fn map_set_union_gt(m: Map<u64, Set<BlockId>>, limit: Txg) -> Set<BlockId> {
    map_set_union_on(m, m.dom().filter(|k: u64| k > limit))
}

pub open spec fn map_sets_pairwise_disjoint(m: Map<u64, Set<BlockId>>) -> bool {
    forall|k1: u64, k2: u64, b: BlockId|
        k1 != k2 && m.contains_key(k1) && m.contains_key(k2) ==>
            !(#[trigger] m[k1].contains(b) && #[trigger] m[k2].contains(b))
}

pub open spec fn map_set_insert(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    b: BlockId,
) -> Map<u64, Set<BlockId>> {
    let cur = if m.contains_key(k) { m[k] } else { Set::empty() };
    m.insert(k, cur.insert(b))
}

pub open spec fn map_set_union_bucket(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    extra: Set<BlockId>,
) -> Map<u64, Set<BlockId>> {
    let cur = if m.contains_key(k) { m[k] } else { Set::empty() };
    m.insert(k, cur.union(extra))
}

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

pub open spec fn map_set_drain_le(
    m: Map<u64, Set<BlockId>>,
    limit: Txg,
) -> Map<u64, Set<BlockId>> {
    Map::new(
        m.dom().filter(|k: u64| k > limit),
        |k: u64| m[k],
    )
}

/// Collects the image `{ ft[b] | b ∈ blocks }` as a finite key set.
pub open spec fn key_image(blocks: Set<BlockId>, ft: Map<BlockId, Txg>) -> Set<u64>
    decreases blocks.len(),
{
    if blocks.len() == 0 {
        Set::empty()
    } else {
        let b = blocks.choose();
        let rest = blocks.remove(b);
        if ft.contains_key(b) {
            key_image(rest, ft).insert(ft[b])
        } else {
            key_image(rest, ft)
        }
    }
}

proof fn lemma_key_image_contains_iff(blocks: Set<BlockId>, ft: Map<BlockId, Txg>, k: u64)
    ensures
        key_image(blocks, ft).contains(k)
            <==> exists|b: BlockId|
                #[trigger] blocks.contains(b) && ft.contains_key(b) && ft[b] == k,
    decreases blocks.len(),
{
    if blocks.len() > 0 {
        let b0 = blocks.choose();
        let rest = blocks.remove(b0);
        lemma_key_image_contains_iff(rest, ft, k);
        if key_image(blocks, ft).contains(k) {
            if ft.contains_key(b0) && ft[b0] == k {
                assert(blocks.contains(b0) && ft.contains_key(b0) && ft[b0] == k);
            } else {
                let bw = choose|b: BlockId|
                    #[trigger] rest.contains(b) && ft.contains_key(b) && ft[b] == k;
                assert(blocks.contains(bw) && ft.contains_key(bw) && ft[bw] == k);
            }
        }
        if exists|b: BlockId|
            #[trigger] blocks.contains(b) && ft.contains_key(b) && ft[b] == k
        {
            let bw = choose|b: BlockId|
                #[trigger] blocks.contains(b) && ft.contains_key(b) && ft[b] == k;
            if bw == b0 {
                assert(ft.contains_key(b0) && ft[b0] == k);
            } else {
                assert(rest.contains(bw));
            }
        }
    }
}

pub open spec fn insert_by_key_bucket(
    m: Map<u64, Set<BlockId>>,
    blocks: Set<BlockId>,
    ft: Map<BlockId, Txg>,
    k: u64,
) -> Set<BlockId> {
    let cur = if m.contains_key(k) { m[k] } else { Set::empty() };
    cur.union(blocks.filter(|b: BlockId| ft.contains_key(b) && ft[b] == k))
}

/// Inserts each block `b ∈ blocks` into bucket `ft[b]` of `m`.
pub open spec fn map_set_insert_by_key(
    m: Map<u64, Set<BlockId>>,
    blocks: Set<BlockId>,
    ft: Map<BlockId, Txg>,
) -> Map<u64, Set<BlockId>> {
    Map::new(
        m.dom().union(key_image(blocks, ft)),
        |k: u64| insert_by_key_bucket(m, blocks, ft, k),
    )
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
    if keys.len() > 0 {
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
            }
        }
    }
}

pub proof fn lemma_map_set_union_contains_iff(m: Map<u64, Set<BlockId>>, b: BlockId)
    ensures
        map_set_union(m).contains(b)
            <==> exists|k: u64| #[trigger] m.contains_key(k) && m[k].contains(b),
{
    lemma_map_set_union_on_contains_iff(m, m.dom(), b);
}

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

proof fn lemma_map_set_sum_len_on_eq_union_len(m: Map<u64, Set<BlockId>>, keys: Set<u64>)
    requires
        map_sets_pairwise_disjoint(m),
    ensures
        map_set_sum_len_on(m, keys) == map_set_union_on(m, keys).len(),
    decreases keys.len(),
{
    if keys.len() > 0 {
        let k0 = keys.choose();
        let rest = keys.remove(k0);
        lemma_map_set_sum_len_on_eq_union_len(m, rest);
        let cur = if m.contains_key(k0) { m[k0] } else { Set::empty() };
        assert(cur.disjoint(map_set_union_on(m, rest))) by {
            assert forall|b: BlockId|
                !(cur.contains(b) && #[trigger] map_set_union_on(m, rest).contains(b))
            by {
                if cur.contains(b) && map_set_union_on(m, rest).contains(b) {
                    lemma_map_set_union_on_contains_iff(m, rest, b);
                    let k2 = choose|k: u64|
                        rest.contains(k) && #[trigger] m.contains_key(k) && m[k].contains(b);
                    assert(k0 != k2);
                    assert(m.contains_key(k0) && m[k0].contains(b));
                    assert(false);
                }
            };
        };
        vstd::set_lib::lemma_set_disjoint_lens(cur, map_set_union_on(m, rest));
    }
}

/// Under pairwise disjointness, summing bucket cardinalities equals the
/// cardinality of the union (zero aliasing / zero double-counting across buckets).
pub proof fn lemma_map_set_sum_len_eq_union_len(m: Map<u64, Set<BlockId>>)
    requires
        map_sets_pairwise_disjoint(m),
    ensures
        map_set_sum_len(m) == map_set_union(m).len(),
{
    lemma_map_set_sum_len_on_eq_union_len(m, m.dom());
}

proof fn lemma_map_set_insert_union(m: Map<u64, Set<BlockId>>, k: u64, b: BlockId)
    ensures
        map_set_union(map_set_insert(m, k, b)) =~= map_set_union(m).insert(b),
{
    let m2 = map_set_insert(m, k, b);
    assert forall|x: BlockId|
        #![trigger map_set_union(m2).contains(x)]
        map_set_union(m2).contains(x) == map_set_union(m).insert(b).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let j = choose|j: u64| #[trigger] m2.contains_key(j) && m2[j].contains(x);
            if j == k {
                if x != b {
                    assert(m.contains_key(k) && m[k].contains(x));
                }
            } else {
                assert(m.contains_key(j) && m[j].contains(x));
            }
        }
        if map_set_union(m).insert(b).contains(x) {
            if x == b {
                assert(m2.contains_key(k) && m2[k].contains(b));
            } else {
                let j = choose|j: u64| #[trigger] m.contains_key(j) && m[j].contains(x);
                assert(m2.contains_key(j) && m2[j].contains(x));
            }
        }
    };
}

proof fn lemma_map_set_union_bucket_union(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    extra: Set<BlockId>,
)
    ensures
        map_set_union(map_set_union_bucket(m, k, extra)) =~= map_set_union(m).union(extra),
{
    let m2 = map_set_union_bucket(m, k, extra);
    assert forall|x: BlockId|
        #![trigger map_set_union(m2).contains(x)]
        map_set_union(m2).contains(x) == map_set_union(m).union(extra).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let j = choose|j: u64| #[trigger] m2.contains_key(j) && m2[j].contains(x);
            if j == k {
                if !extra.contains(x) {
                    assert(m.contains_key(k) && m[k].contains(x));
                }
            } else {
                assert(m.contains_key(j) && m[j].contains(x));
            }
        }
        if map_set_union(m).union(extra).contains(x) {
            if extra.contains(x) {
                assert(m2.contains_key(k) && m2[k].contains(x));
            } else {
                let j = choose|j: u64| #[trigger] m.contains_key(j) && m[j].contains(x);
                assert(m2.contains_key(j) && m2[j].contains(x));
            }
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

proof fn lemma_map_set_union_bucket_pairwise_disjoint(
    m: Map<u64, Set<BlockId>>,
    k: u64,
    extra: Set<BlockId>,
)
    requires
        map_sets_pairwise_disjoint(m),
        map_set_union(m).disjoint(extra),
    ensures
        map_sets_pairwise_disjoint(map_set_union_bucket(m, k, extra)),
{
    let m2 = map_set_union_bucket(m, k, extra);
    assert forall|k1: u64, k2: u64, x: BlockId|
        k1 != k2 && m2.contains_key(k1) && m2.contains_key(k2)
        implies !(#[trigger] m2[k1].contains(x) && #[trigger] m2[k2].contains(x))
    by {
        if m2[k1].contains(x) && m2[k2].contains(x) {
            if extra.contains(x) {
                lemma_map_set_union_contains_iff(m, x);
                if k1 != k {
                    assert(m.contains_key(k1) && m[k1].contains(x));
                } else {
                    assert(m.contains_key(k2) && m[k2].contains(x));
                }
            } else {
                assert(m.contains_key(k1) && m[k1].contains(x));
                assert(m.contains_key(k2) && m[k2].contains(x));
            }
        }
    };
}

proof fn lemma_map_set_remove_key_union(m: Map<u64, Set<BlockId>>, k: u64)
    requires
        map_sets_pairwise_disjoint(m),
        m.contains_key(k),
    ensures
        map_set_union(m.remove(k)) =~= map_set_union(m).difference(m[k]),
        m[k].disjoint(map_set_union(m.remove(k))),
        map_sets_pairwise_disjoint(m.remove(k)),
{
    let m2 = m.remove(k);
    assert forall|x: BlockId|
        #![trigger map_set_union(m2).contains(x)]
        map_set_union(m2).contains(x) == map_set_union(m).difference(m[k]).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let j = choose|j: u64| #[trigger] m2.contains_key(j) && m2[j].contains(x);
            assert(j != k && m.contains_key(j) && m[j].contains(x));
            assert(!m[k].contains(x));
        }
        if map_set_union(m).difference(m[k]).contains(x) {
            let j = choose|j: u64| #[trigger] m.contains_key(j) && m[j].contains(x);
            assert(j != k);
            assert(m2.contains_key(j) && m2[j].contains(x));
        }
    };
}

proof fn lemma_map_set_insert_by_key_props(
    m: Map<u64, Set<BlockId>>,
    blocks: Set<BlockId>,
    ft: Map<BlockId, Txg>,
)
    requires
        map_sets_pairwise_disjoint(m),
        map_set_union(m).disjoint(blocks),
        forall|b: BlockId| #[trigger] blocks.contains(b) ==> ft.contains_key(b),
    ensures
        map_set_union(map_set_insert_by_key(m, blocks, ft)) =~= map_set_union(m).union(blocks),
        map_sets_pairwise_disjoint(map_set_insert_by_key(m, blocks, ft)),
{
    let m2 = map_set_insert_by_key(m, blocks, ft);
    assert forall|x: BlockId|
        #![trigger map_set_union(m2).contains(x)]
        map_set_union(m2).contains(x) == map_set_union(m).union(blocks).contains(x)
    by {
        lemma_map_set_union_contains_iff(m2, x);
        lemma_map_set_union_contains_iff(m, x);
        if map_set_union(m2).contains(x) {
            let k = choose|k: u64| #[trigger] m2.contains_key(k) && m2[k].contains(x);
            if blocks.contains(x) {
            } else {
                assert(m.contains_key(k) && m[k].contains(x));
            }
        }
        if map_set_union(m).union(blocks).contains(x) {
            if blocks.contains(x) {
                let k = ft[x];
                lemma_key_image_contains_iff(blocks, ft, k);
                assert(key_image(blocks, ft).contains(k));
                assert(m2.contains_key(k) && m2[k].contains(x));
            } else {
                let k = choose|k: u64| #[trigger] m.contains_key(k) && m[k].contains(x);
                assert(m2.contains_key(k) && m2[k].contains(x));
            }
        }
    };
    assert forall|k1: u64, k2: u64, x: BlockId|
        k1 != k2 && m2.contains_key(k1) && m2.contains_key(k2)
        implies !(#[trigger] m2[k1].contains(x) && #[trigger] m2[k2].contains(x))
    by {
        if m2[k1].contains(x) && m2[k2].contains(x) {
            if blocks.contains(x) {
                lemma_map_set_union_contains_iff(m, x);
                assert(!m.contains_key(k1) || !m[k1].contains(x));
                assert(!m.contains_key(k2) || !m[k2].contains(x));
                assert(ft[x] == k1 && ft[x] == k2);
                assert(false);
            } else {
                assert(m.contains_key(k1) && m[k1].contains(x));
                assert(m.contains_key(k2) && m[k2].contains(x));
            }
        }
    };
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
        #![trigger map_set_union(drained).contains(x)]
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
        #![trigger map_set_union(m).contains(x)]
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
// On-disk partition, snapshots, and send holds (extended from `FS40`)
// ---------------------------------------------------------------------------

/// On-disk partition of `[data_start, data_end)` into `{LiveCurrent, Deadlists, OnDiskFree}`,
/// together with its durable snapshot table (`S_k`).
pub struct OnDiskPartition {
    pub tx_id: Txg,
    pub snapshots: Seq<SnapshotInfo>,
    pub live_reachable: Set<BlockId>,
    pub deadlists: Map<u64, Set<BlockId>>,
    pub free_alloc_tree: Set<BlockId>,
}

impl OnDiskPartition {
    pub open spec fn deadlist_union(self) -> Set<BlockId> {
        map_set_union(self.deadlists)
    }

    pub open spec fn in_any_set(self, b: BlockId) -> bool {
        self.live_reachable.contains(b)
            || self.deadlist_union().contains(b)
            || self.free_alloc_tree.contains(b)
    }

    pub open spec fn in_exactly_one_set(self, b: BlockId) -> bool {
        let in_live = self.live_reachable.contains(b);
        let in_dead = self.deadlist_union().contains(b);
        let in_free = self.free_alloc_tree.contains(b);
        (in_live && !in_dead && !in_free)
            || (!in_live && in_dead && !in_free)
            || (!in_live && !in_dead && in_free)
    }

    pub open spec fn wf(self, layout: PoolLayout) -> bool {
        let data = layout.data_region();
        let dead = self.deadlist_union();
        layout.wf()
            && self.live_reachable.disjoint(dead)
            && self.live_reachable.disjoint(self.free_alloc_tree)
            && dead.disjoint(self.free_alloc_tree)
            && map_sets_pairwise_disjoint(self.deadlists)
            && self.live_reachable.union(dead).union(self.free_alloc_tree) =~= data
    }
}

/// Shared well-formedness predicate for a snapshot table and its deadlists
/// (used for both `durable_on_disk` and the working staged state).
pub open spec fn snapshots_wf_for(
    snapshots: Seq<SnapshotInfo>,
    deadlists: Map<u64, Set<BlockId>>,
    live_reachable: Set<BlockId>,
    free_alloc_tree: Set<BlockId>,
    birth_txg: Map<BlockId, Txg>,
    max_txg: Txg,
) -> bool {
    snapshots.len() <= MAX_SNAPSHOTS
        && (forall|j: int| 0 <= j < snapshots.len() ==>
            1 <= (#[trigger] snapshots[j]).snap_txg
                && snapshots[j].snap_txg <= max_txg)
        && (forall|i: int, j: int|
            0 <= i && i < j && j < snapshots.len() ==>
                (#[trigger] snapshots[i]).snap_txg
                    < (#[trigger] snapshots[j]).snap_txg)
        && (forall|j: int| 0 <= j < snapshots.len() ==>
            deadlists.contains_key((#[trigger] snapshots[j]).snap_txg))
        && (forall|k: u64| #[trigger] deadlists.contains_key(k) ==>
            exists|j: int| 0 <= j < snapshots.len()
                && (#[trigger] snapshots[j]).snap_txg == k)
        && (forall|k: u64, b: BlockId|
            deadlists.contains_key(k) && #[trigger] deadlists[k].contains(b) ==>
                birth_txg.contains_key(b)
                    && 1 <= birth_txg[b]
                    && birth_txg[b] <= k)
        && (forall|j: int| 0 <= j < snapshots.len() ==>
            (#[trigger] snapshots[j]).root_blocks.disjoint(free_alloc_tree)
                && snapshots[j].root_blocks.subset_of(
                    live_reachable.union(deadlist_union_from(deadlists, snapshots, j))
                ))
        && (forall|j: int, b: BlockId|
            0 <= j && j < snapshots.len()
                && #[trigger] snapshots[j].root_blocks.contains(b)
            ==> birth_txg.contains_key(b)
                    && birth_txg[b] <= snapshots[j].snap_txg)
}

/// Ghost descriptor for a durable user snapshot `S_k` (`FS15` / `FS16`).
pub struct SnapshotInfo {
    pub snap_txg: Txg,
    /// Dataset physical blocks reachable from snapshot `S_k`'s root.
    pub root_blocks: Set<BlockId>,
}

/// Ghost descriptor for an active volatile send hold `H_t` (`FS20` / `FS21`).
pub struct HoldInfo {
    pub hold_txg: Txg,
    /// Physical blocks reachable from the held checkpoint root `R_t`.
    pub root_blocks: Set<BlockId>,
}

/// Union of `deadlists[snapshots[j].snap_txg]` for all `start_idx <= j < snapshots.len()`.
pub open spec fn deadlist_union_from(
    deadlists: Map<u64, Set<BlockId>>,
    snapshots: Seq<SnapshotInfo>,
    start_idx: int,
) -> Set<BlockId>
    decreases (snapshots.len() - start_idx),
{
    if start_idx < 0 || start_idx >= snapshots.len() {
        Set::empty()
    } else {
        let st = snapshots[start_idx].snap_txg;
        let cur = if deadlists.contains_key(st) { deadlists[st] } else { Set::empty() };
        cur.union(deadlist_union_from(deadlists, snapshots, start_idx + 1))
    }
}

proof fn lemma_deadlist_union_from_contains_iff(
    deadlists: Map<u64, Set<BlockId>>,
    snapshots: Seq<SnapshotInfo>,
    start_idx: int,
    b: BlockId,
)
    requires
        0 <= start_idx <= snapshots.len(),
    ensures
        deadlist_union_from(deadlists, snapshots, start_idx).contains(b)
            <==> exists|j: int|
                start_idx <= j && j < snapshots.len()
                    && deadlists.contains_key(#[trigger] snapshots[j].snap_txg)
                    && deadlists[snapshots[j].snap_txg].contains(b),
    decreases (snapshots.len() - start_idx),
{
    if start_idx < snapshots.len() {
        lemma_deadlist_union_from_contains_iff(deadlists, snapshots, start_idx + 1, b);
        if deadlist_union_from(deadlists, snapshots, start_idx).contains(b) {
            let st0 = snapshots[start_idx].snap_txg;
            if deadlists.contains_key(st0) && deadlists[st0].contains(b) {
                assert(start_idx <= start_idx && start_idx < snapshots.len());
            } else {
                let j = choose|j: int|
                    start_idx + 1 <= j && j < snapshots.len()
                        && deadlists.contains_key(#[trigger] snapshots[j].snap_txg)
                        && deadlists[snapshots[j].snap_txg].contains(b);
                assert(start_idx <= j && j < snapshots.len());
            }
        }
        if exists|j: int|
            start_idx <= j && j < snapshots.len()
                && deadlists.contains_key(#[trigger] snapshots[j].snap_txg)
                && deadlists[snapshots[j].snap_txg].contains(b)
        {
            let j = choose|j: int|
                start_idx <= j && j < snapshots.len()
                    && deadlists.contains_key(#[trigger] snapshots[j].snap_txg)
                    && deadlists[snapshots[j].snap_txg].contains(b);
            if j == start_idx {
            } else {
                assert(start_idx + 1 <= j);
            }
        }
    }
}

/// Ordering on active send holds matching `SendHoldTable` (`(hold_txg, hold_id)`).
pub open spec fn hold_is_newer(
    holds: Map<u64, HoldInfo>,
    h_a: u64,
    h_b: u64,
) -> bool {
    holds.contains_key(h_a)
        && holds.contains_key(h_b)
        && (holds[h_a].hold_txg > holds[h_b].hold_txg
            || (holds[h_a].hold_txg == holds[h_b].hold_txg && h_a > h_b))
}

pub open spec fn has_covering_hold_in(
    holds: Map<u64, HoldInfo>,
    bp_birth: Txg,
    freeing_txg: Txg,
) -> bool {
    exists|hid: u64|
        #[trigger] holds.contains_key(hid)
            && bp_birth <= holds[hid].hold_txg
            && holds[hid].hold_txg < freeing_txg
}

/// Selects the newest active hold in `holds[keys]` covering `(bp_birth, freeing_txg)`.
pub open spec fn newest_covering_hold_on(
    holds: Map<u64, HoldInfo>,
    keys: Set<u64>,
    bp_birth: Txg,
    freeing_txg: Txg,
) -> Option<u64>
    decreases keys.len(),
{
    if keys.len() == 0 {
        None
    } else {
        let h0 = keys.choose();
        let rest_best = newest_covering_hold_on(holds, keys.remove(h0), bp_birth, freeing_txg);
        let h0_covers = holds.contains_key(h0)
            && bp_birth <= holds[h0].hold_txg
            && holds[h0].hold_txg < freeing_txg;
        match rest_best {
            None => if h0_covers { Some(h0) } else { None },
            Some(hb) => if h0_covers && hold_is_newer(holds, h0, hb) {
                Some(h0)
            } else {
                Some(hb)
            },
        }
    }
}

pub open spec fn newest_covering_hold_in(
    holds: Map<u64, HoldInfo>,
    bp_birth: Txg,
    freeing_txg: Txg,
) -> Option<u64> {
    newest_covering_hold_on(holds, holds.dom(), bp_birth, freeing_txg)
}

proof fn lemma_newest_covering_hold_on_spec(
    holds: Map<u64, HoldInfo>,
    keys: Set<u64>,
    bp_birth: Txg,
    freeing_txg: Txg,
)
    ensures
        match newest_covering_hold_on(holds, keys, bp_birth, freeing_txg) {
            None => forall|hid: u64|
                keys.contains(hid) && #[trigger] holds.contains_key(hid) ==>
                    !(bp_birth <= holds[hid].hold_txg && holds[hid].hold_txg < freeing_txg),
            Some(best) => keys.contains(best)
                && holds.contains_key(best)
                && bp_birth <= holds[best].hold_txg
                && holds[best].hold_txg < freeing_txg
                && (forall|hid: u64|
                    keys.contains(hid) && #[trigger] holds.contains_key(hid)
                        && bp_birth <= holds[hid].hold_txg
                        && holds[hid].hold_txg < freeing_txg
                    ==> hid == best || hold_is_newer(holds, best, hid)),
        },
    decreases keys.len(),
{
    if keys.len() > 0 {
        let h0 = keys.choose();
        let rest = keys.remove(h0);
        lemma_newest_covering_hold_on_spec(holds, rest, bp_birth, freeing_txg);
        let rest_best = newest_covering_hold_on(holds, rest, bp_birth, freeing_txg);
        let h0_covers = holds.contains_key(h0)
            && bp_birth <= holds[h0].hold_txg
            && holds[h0].hold_txg < freeing_txg;
        match rest_best {
            None => {
                if h0_covers {
                    assert forall|hid: u64|
                        keys.contains(hid) && #[trigger] holds.contains_key(hid)
                            && bp_birth <= holds[hid].hold_txg
                            && holds[hid].hold_txg < freeing_txg
                        implies hid == h0 || hold_is_newer(holds, h0, hid)
                    by {
                        if hid != h0 {
                            assert(rest.contains(hid));
                        }
                    };
                }
            },
            Some(hb) => {
                if h0_covers && hold_is_newer(holds, h0, hb) {
                    assert forall|hid: u64|
                        keys.contains(hid) && #[trigger] holds.contains_key(hid)
                            && bp_birth <= holds[hid].hold_txg
                            && holds[hid].hold_txg < freeing_txg
                        implies hid == h0 || hold_is_newer(holds, h0, hid)
                    by {
                        if hid != h0 {
                            assert(rest.contains(hid));
                            assert(hid == hb || hold_is_newer(holds, hb, hid));
                        }
                    };
                } else {
                    assert forall|hid: u64|
                        keys.contains(hid) && #[trigger] holds.contains_key(hid)
                            && bp_birth <= holds[hid].hold_txg
                            && holds[hid].hold_txg < freeing_txg
                        implies hid == hb || hold_is_newer(holds, hb, hid)
                    by {
                        if hid == h0 {
                            assert(h0_covers);
                            assert(!hold_is_newer(holds, h0, hb));
                            assert(h0 != hb);
                            assert(hold_is_newer(holds, hb, h0));
                        } else {
                            assert(rest.contains(hid));
                        }
                    };
                }
            },
        }
    }
}

proof fn lemma_newest_covering_hold_iff(
    holds: Map<u64, HoldInfo>,
    bp_birth: Txg,
    freeing_txg: Txg,
)
    ensures
        newest_covering_hold_in(holds, bp_birth, freeing_txg).is_some()
            <==> has_covering_hold_in(holds, bp_birth, freeing_txg),
        forall|best: u64|
            newest_covering_hold_in(holds, bp_birth, freeing_txg) == Some(best) ==>
                #[trigger] holds.contains_key(best)
                    && bp_birth <= holds[best].hold_txg
                    && holds[best].hold_txg < freeing_txg
                    && (forall|hid: u64|
                        #[trigger] holds.contains_key(hid)
                            && bp_birth <= holds[hid].hold_txg
                            && holds[hid].hold_txg < freeing_txg
                        ==> hid == best || hold_is_newer(holds, best, hid)),
{
    lemma_newest_covering_hold_on_spec(holds, holds.dom(), bp_birth, freeing_txg);
}

/// Selects the oldest active hold in `holds[keys]` (minimal `(hold_txg, hold_id)`),
/// matching `SendHoldTable::oldest_hold_id` (`FS21`).
pub open spec fn oldest_hold_on(holds: Map<u64, HoldInfo>, keys: Set<u64>) -> Option<u64>
    decreases keys.len(),
{
    if keys.len() == 0 {
        None
    } else {
        let h0 = keys.choose();
        let rest_best = oldest_hold_on(holds, keys.remove(h0));
        match rest_best {
            None => if holds.contains_key(h0) { Some(h0) } else { None },
            Some(hb) => if holds.contains_key(h0) && hold_is_newer(holds, hb, h0) {
                Some(h0)
            } else {
                Some(hb)
            },
        }
    }
}

pub open spec fn oldest_hold_id(holds: Map<u64, HoldInfo>) -> Option<u64> {
    oldest_hold_on(holds, holds.dom())
}

proof fn lemma_oldest_hold_on_spec(holds: Map<u64, HoldInfo>, keys: Set<u64>)
    ensures
        match oldest_hold_on(holds, keys) {
            None => forall|hid: u64| !(keys.contains(hid) && #[trigger] holds.contains_key(hid)),
            Some(best) => keys.contains(best)
                && holds.contains_key(best)
                && (forall|hid: u64|
                    keys.contains(hid) && #[trigger] holds.contains_key(hid)
                    ==> hid == best || hold_is_newer(holds, hid, best)),
        },
    decreases keys.len(),
{
    if keys.len() > 0 {
        let h0 = keys.choose();
        let rest = keys.remove(h0);
        lemma_oldest_hold_on_spec(holds, rest);
        match oldest_hold_on(holds, rest) {
            None => {},
            Some(hb) => {
                if holds.contains_key(h0) && hold_is_newer(holds, hb, h0) {
                    assert forall|hid: u64|
                        keys.contains(hid) && #[trigger] holds.contains_key(hid)
                        implies hid == h0 || hold_is_newer(holds, hid, h0)
                    by {
                        if hid != h0 {
                            assert(rest.contains(hid));
                            assert(hid == hb || hold_is_newer(holds, hid, hb));
                        }
                    };
                } else {
                    assert forall|hid: u64|
                        keys.contains(hid) && #[trigger] holds.contains_key(hid)
                        implies hid == hb || hold_is_newer(holds, hid, hb)
                    by {
                        if hid == h0 {
                            assert(!hold_is_newer(holds, hb, h0));
                            assert(h0 != hb);
                            assert(hold_is_newer(holds, h0, hb));
                        } else {
                            assert(rest.contains(hid));
                        }
                    };
                }
            },
        }
    }
}

proof fn lemma_oldest_hold_id_spec(holds: Map<u64, HoldInfo>)
    ensures
        holds.dom().len() == 0 <==> oldest_hold_id(holds).is_none(),
        forall|best: u64|
            oldest_hold_id(holds) == Some(best) ==>
                #[trigger] holds.contains_key(best)
                    && (forall|hid: u64|
                        #[trigger] holds.contains_key(hid)
                        ==> hid == best || hold_is_newer(holds, hid, best)),
{
    lemma_oldest_hold_on_spec(holds, holds.dom());
    if holds.dom().len() == 0 {
        assert(oldest_hold_id(holds).is_none());
    } else {
        let h = holds.dom().choose();
        assert(holds.contains_key(h));
        assert(oldest_hold_id(holds).is_some());
    }
}

// ---------------------------------------------------------------------------
// Full PoolState (on-disk partition + in-memory split + snapshots + holds)
// ---------------------------------------------------------------------------

pub struct PoolState {
    pub layout: PoolLayout,
    pub durable_txg: Txg,
    pub curr_txg: Txg,

    /// Strictly ascending durable user snapshots (max `MAX_SNAPSHOTS = 16`).
    pub snapshots: Seq<SnapshotInfo>,

    /// Last durable on-disk partition (recovery root `R_d`).
    pub durable_on_disk: OnDiskPartition,

    /// Working on-disk partition sets for `curr_txg`.
    pub live_reachable: Set<BlockId>,
    pub deadlists: Map<u64, Set<BlockId>>,
    pub free_alloc_tree: Set<BlockId>,

    /// In-memory split of `free_alloc_tree` (`Allocatable ⊎ DeferredFree ⊎ HeldForSend`).
    pub allocatable: Set<BlockId>,
    pub deferred_free: Map<u64, Set<BlockId>>,
    pub held_for_send: Map<u64, Set<BlockId>>,
    /// Original `freeing_txg` stored alongside every held block (§6.2).
    pub held_freeing_txg: Map<BlockId, Txg>,

    /// Ghost birth TXG for every tracked block.
    pub birth_txg: Map<BlockId, Txg>,

    /// Physical blocks reachable from the newest durable recovery root `R_d`.
    pub recovery_root_blocks: Set<BlockId>,

    /// Active volatile send holds (max `MAX_SEND_HOLDS = 2`).
    pub send_holds: Map<u64, HoldInfo>,
}

impl PoolState {
    pub open spec fn staged_partition(self) -> OnDiskPartition {
        OnDiskPartition {
            tx_id: self.curr_txg,
            snapshots: self.snapshots,
            live_reachable: self.live_reachable,
            deadlists: self.deadlists,
            free_alloc_tree: self.free_alloc_tree,
        }
    }

    pub open spec fn deadlist_union(self) -> Set<BlockId> {
        map_set_union(self.deadlists)
    }

    pub open spec fn deferred_union(self) -> Set<BlockId> {
        map_set_union(self.deferred_free)
    }

    pub open spec fn held_union(self) -> Set<BlockId> {
        map_set_union(self.held_for_send)
    }

    pub open spec fn latest_snap_txg(self) -> Option<Txg> {
        if self.snapshots.len() == 0 {
            None
        } else {
            Some(self.snapshots[self.snapshots.len() - 1].snap_txg)
        }
    }

    pub open spec fn snapshot_protects(self, bp_birth: Txg) -> bool {
        match self.latest_snap_txg() {
            Some(snap_txg) => bp_birth <= snap_txg,
            None => false,
        }
    }

    pub open spec fn has_covering_hold(self, bp_birth: Txg, freeing_txg: Txg) -> bool {
        has_covering_hold_in(self.send_holds, bp_birth, freeing_txg)
    }

    pub open spec fn newest_covering_hold(self, bp_birth: Txg, freeing_txg: Txg) -> Option<u64> {
        newest_covering_hold_in(self.send_holds, bp_birth, freeing_txg)
    }

    /// True iff `b` belongs to **exactly one** of the 5 fine-grained sets:
    /// `{LiveCurrent, DeadlistUnion, Allocatable, DeferredFree, HeldForSend}`.
    pub open spec fn in_exactly_one_fine_set(self, b: BlockId) -> bool {
        let c_live = self.live_reachable.contains(b);
        let c_dead = self.deadlist_union().contains(b);
        let c_alloc = self.allocatable.contains(b);
        let c_def = self.deferred_union().contains(b);
        let c_held = self.held_union().contains(b);
        (c_live && !c_dead && !c_alloc && !c_def && !c_held)
            || (!c_live && c_dead && !c_alloc && !c_def && !c_held)
            || (!c_live && !c_dead && c_alloc && !c_def && !c_held)
            || (!c_live && !c_dead && !c_alloc && c_def && !c_held)
            || (!c_live && !c_dead && !c_alloc && !c_def && c_held)
    }

    pub open spec fn in_any_fine_set(self, b: BlockId) -> bool {
        self.live_reachable.contains(b)
            || self.deadlist_union().contains(b)
            || self.allocatable.contains(b)
            || self.deferred_union().contains(b)
            || self.held_union().contains(b)
    }

    pub open spec fn free_split_wf(self) -> bool {
        let def_u = self.deferred_union();
        let held_u = self.held_union();
        self.allocatable.disjoint(def_u)
            && self.allocatable.disjoint(held_u)
            && def_u.disjoint(held_u)
            && map_sets_pairwise_disjoint(self.deferred_free)
            && map_sets_pairwise_disjoint(self.held_for_send)
            && self.allocatable.union(def_u).union(held_u) =~= self.free_alloc_tree
    }

    /// Snapshot table, deadlist ownership, and reachability invariants (`FS15` / `FS16`).
    pub open spec fn snapshots_wf(self) -> bool {
        self.snapshots.len() <= MAX_SNAPSHOTS
            // Strictly ascending TXGs, all in [1, durable_txg]
            && (forall|j: int| 0 <= j < self.snapshots.len() ==>
                1 <= (#[trigger] self.snapshots[j]).snap_txg
                    && self.snapshots[j].snap_txg <= self.durable_txg)
            && (forall|i: int, j: int|
                0 <= i && i < j && j < self.snapshots.len() ==>
                    (#[trigger] self.snapshots[i]).snap_txg
                        < (#[trigger] self.snapshots[j]).snap_txg)
            // Exact 1-to-1 correspondence between snapshot table and deadlist buckets
            && (forall|j: int| 0 <= j < self.snapshots.len() ==>
                self.deadlists.contains_key((#[trigger] self.snapshots[j]).snap_txg))
            && (forall|k: u64| #[trigger] self.deadlists.contains_key(k) ==>
                exists|j: int| 0 <= j < self.snapshots.len()
                    && (#[trigger] self.snapshots[j]).snap_txg == k)
            // Every deadlist entry has 1 <= birth_txg <= owning snapshot's TXG
            && (forall|k: u64, b: BlockId|
                self.deadlists.contains_key(k) && #[trigger] self.deadlists[k].contains(b) ==>
                    self.birth_txg.contains_key(b)
                        && 1 <= self.birth_txg[b]
                        && self.birth_txg[b] <= k)
            // Every surviving snapshot root block is bounded by snap_txg, disjoint
            // from FreeAllocTree (hence Allocatable, DeferredFree, HeldForSend),
            // and reachable in LiveCurrent ∪ ⋃_{m >= j} Deadlist[S_m].
            && (forall|j: int| 0 <= j < self.snapshots.len() ==>
                (#[trigger] self.snapshots[j]).root_blocks.disjoint(self.free_alloc_tree)
                    && self.snapshots[j].root_blocks.subset_of(
                        self.live_reachable.union(
                            deadlist_union_from(self.deadlists, self.snapshots, j)
                        )
                    ))
            && (forall|j: int, b: BlockId|
                0 <= j && j < self.snapshots.len()
                    && #[trigger] self.snapshots[j].root_blocks.contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.birth_txg[b] <= self.snapshots[j].snap_txg)
    }

    /// Safety invariant for recovery root `R_d`, durable snapshots/deadlists,
    /// and all active send-hold roots (`FS20` / `FS21`).
    pub open spec fn roots_safe_wf(self) -> bool {
        self.send_holds.dom().len() <= MAX_SEND_HOLDS
            // Every held bucket belongs to an active send hold
            && (forall|hid: u64| #[trigger] self.held_for_send.contains_key(hid) ==>
                self.send_holds.contains_key(hid))
            // Recovery root is bound strictly to the durable uberblock's live root
            && self.recovery_root_blocks =~= self.durable_on_disk.live_reachable
            && self.recovery_root_blocks.disjoint(self.allocatable)
            && self.durable_on_disk.live_reachable.disjoint(self.allocatable)
            && self.durable_on_disk.deadlist_union().disjoint(self.allocatable)
            && (forall|b: BlockId|
                #[trigger] self.durable_on_disk.live_reachable.contains(b) ==>
                    self.birth_txg.contains_key(b)
                        && 1 <= self.birth_txg[b]
                        && self.birth_txg[b] <= self.durable_txg)
            && (forall|k: u64, b: BlockId|
                self.deferred_free.contains_key(k)
                    && k <= self.durable_txg
                    && #[trigger] self.deferred_free[k].contains(b)
                ==> !self.durable_on_disk.live_reachable.contains(b)
                        && !self.durable_on_disk.deadlist_union().contains(b))
            && (forall|hid: u64, b: BlockId|
                self.held_for_send.contains_key(hid)
                    && #[trigger] self.held_for_send[hid].contains(b)
                    && self.held_freeing_txg[b] <= self.durable_txg
                ==> !self.durable_on_disk.live_reachable.contains(b)
                        && !self.durable_on_disk.deadlist_union().contains(b))
            // Send-hold root safety
            && (forall|hid: u64| #[trigger] self.send_holds.contains_key(hid) ==>
                self.send_holds[hid].root_blocks.disjoint(self.allocatable)
                    && self.send_holds[hid].root_blocks.disjoint(self.deferred_union())
                    && 1 <= self.send_holds[hid].hold_txg
                    && self.send_holds[hid].hold_txg <= self.durable_txg)
            && (forall|hid: u64, b: BlockId|
                self.send_holds.contains_key(hid)
                    && #[trigger] self.send_holds[hid].root_blocks.contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.birth_txg[b] <= self.send_holds[hid].hold_txg)
            // Held block metadata and upper-bound soundness (`hold.txg < freeing_txg`)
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

    /// Durable snapshot table and deadlist invariants on `durable_on_disk`.
    pub open spec fn durable_snapshots_wf(self) -> bool {
        snapshots_wf_for(
            self.durable_on_disk.snapshots,
            self.durable_on_disk.deadlists,
            self.durable_on_disk.live_reachable,
            self.durable_on_disk.free_alloc_tree,
            self.birth_txg,
            self.durable_txg,
        )
    }

    /// Full pool-state invariant maintained across every transition.
    pub open spec fn wf(self) -> bool {
        self.layout.wf()
            && self.durable_txg < self.curr_txg
            && self.durable_on_disk.tx_id == self.durable_txg
            && self.durable_on_disk.wf(self.layout)
            && self.durable_snapshots_wf()
            && self.staged_partition().wf(self.layout)
            && self.free_split_wf()
            && self.snapshots_wf()
            && self.roots_safe_wf()
            && (forall|b: BlockId| #[trigger] self.live_reachable.contains(b) ==>
                self.birth_txg.contains_key(b)
                    && 1 <= self.birth_txg[b]
                    && self.birth_txg[b] <= self.curr_txg)
            && (forall|k: u64, b: BlockId|
                self.deferred_free.contains_key(k)
                    && #[trigger] self.deferred_free[k].contains(b)
                ==> self.birth_txg.contains_key(b)
                        && self.birth_txg[b] <= k
                        && k <= self.curr_txg)
    }

    pub open spec fn at_commit_boundary(self) -> bool {
        self.wf()
            && self.durable_on_disk.snapshots == self.snapshots
            && self.durable_on_disk.live_reachable =~= self.live_reachable
            && self.durable_on_disk.deadlists =~= self.deadlists
            && self.durable_on_disk.free_alloc_tree =~= self.free_alloc_tree
            && self.recovery_root_blocks =~= self.live_reachable
    }
}

// ---------------------------------------------------------------------------
// Core Conservation & Non-Reuse Theorems
// ---------------------------------------------------------------------------

/// Theorem 1a: Exact pointwise 5-way partition and zero double-counting.
/// Every data block in `[data_start, data_end)` belongs to **exactly one** of
/// `{LiveCurrent, DeadlistUnion, Allocatable, DeferredFree, HeldForSend}`,
/// and every block outside `[data_start, data_end)` belongs to none.
pub proof fn theorem_exact_five_way_partition(s: PoolState, b: BlockId)
    requires
        s.wf(),
    ensures
        s.layout.is_data_block(b) <==> s.in_any_fine_set(b),
        s.layout.is_data_block(b) ==> s.in_exactly_one_fine_set(b),
        !s.layout.is_data_block(b) ==> !s.in_any_fine_set(b),
{
    lemma_data_region_contains_iff(s.layout, b);
    let data = s.layout.data_region();
    let dead = s.deadlist_union();
    let def_u = s.deferred_union();
    let held_u = s.held_union();
    assert(data.contains(b)
        == s.live_reachable.union(dead).union(s.free_alloc_tree).contains(b));
    assert(s.free_alloc_tree.contains(b)
        == s.allocatable.union(def_u).union(held_u).contains(b));
    if s.layout.is_data_block(b) {
        if s.live_reachable.contains(b) {
            assert(!dead.contains(b));
            assert(!s.free_alloc_tree.contains(b));
        } else if dead.contains(b) {
            assert(!s.free_alloc_tree.contains(b));
        } else {
            assert(s.free_alloc_tree.contains(b));
            if s.allocatable.contains(b) {
                assert(!def_u.contains(b) && !held_u.contains(b));
            } else if def_u.contains(b) {
                assert(!held_u.contains(b));
            } else {
                assert(held_u.contains(b));
            }
        }
    }
}

/// Theorem 1b: Exact block-count conservation across both on-disk and
/// in-memory partitions, including bucket-sum equality (no leaks, no
/// double-free, no cross-snapshot deadlist aliasing).
pub proof fn theorem_exact_block_conservation(s: PoolState)
    requires
        s.wf(),
    ensures
        s.allocatable.len() + s.deferred_union().len() + s.held_union().len()
            == s.free_alloc_tree.len(),
        s.live_reachable.len() + s.deadlist_union().len() + s.free_alloc_tree.len()
            == s.layout.data_blocks_count(),
        s.live_reachable.len() + s.deadlist_union().len()
            + s.allocatable.len() + s.deferred_union().len() + s.held_union().len()
            == s.layout.data_blocks_count(),
        map_set_sum_len(s.deadlists) == s.deadlist_union().len(),
        map_set_sum_len(s.deferred_free) == s.deferred_union().len(),
        map_set_sum_len(s.held_for_send) == s.held_union().len(),
{
    lemma_data_region_len(s.layout);
    let data = s.layout.data_region();
    let dead = s.deadlist_union();
    let def_u = s.deferred_union();
    let held_u = s.held_union();

    let ad = s.allocatable.union(def_u);
    vstd::set_lib::lemma_set_disjoint_lens(s.allocatable, def_u);
    assert(ad.disjoint(held_u));
    vstd::set_lib::lemma_set_disjoint_lens(ad, held_u);

    let ld = s.live_reachable.union(dead);
    vstd::set_lib::lemma_set_disjoint_lens(s.live_reachable, dead);
    assert(ld.disjoint(s.free_alloc_tree));
    vstd::set_lib::lemma_set_disjoint_lens(ld, s.free_alloc_tree);
    assert(ld.union(s.free_alloc_tree) =~= data);

    lemma_map_set_sum_len_eq_union_len(s.deadlists);
    lemma_map_set_sum_len_eq_union_len(s.deferred_free);
    lemma_map_set_sum_len_eq_union_len(s.held_for_send);
}

/// Theorem 2: No premature reuse of ANY block reachable from the recovery
/// root, ANY surviving snapshot `S_k`, or ANY active send hold `H_t`.
pub proof fn theorem_no_premature_reuse(s: PoolState, b: BlockId)
    requires
        s.wf(),
    ensures
        s.recovery_root_blocks.contains(b) ==> !s.allocatable.contains(b),
        s.durable_on_disk.live_reachable.contains(b) ==> !s.allocatable.contains(b),
        s.durable_on_disk.deadlist_union().contains(b) ==> !s.allocatable.contains(b),
        forall|j: int|
            0 <= j && j < s.durable_on_disk.snapshots.len()
                && (#[trigger] s.durable_on_disk.snapshots[j]).root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
        forall|j: int|
            0 <= j && j < s.snapshots.len()
                && (#[trigger] s.snapshots[j]).root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
        forall|hid: u64|
            #[trigger] s.send_holds.contains_key(hid)
                && s.send_holds[hid].root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
        forall|hid: u64|
            #[trigger] s.send_holds.contains_key(hid)
                && s.held_for_send.contains_key(hid)
                && s.held_for_send[hid].contains(b)
                && s.birth_txg[b] <= s.send_holds[hid].hold_txg
                && s.send_holds[hid].hold_txg < s.held_freeing_txg[b]
            ==> !s.allocatable.contains(b),
{
    assert forall|j: int|
        0 <= j && j < s.durable_on_disk.snapshots.len()
            && (#[trigger] s.durable_on_disk.snapshots[j]).root_blocks.contains(b)
        implies !s.allocatable.contains(b)
    by {
        let sn = s.durable_on_disk.snapshots;
        let dl = s.durable_on_disk.deadlists;
        assert(sn[j].root_blocks.subset_of(
            s.durable_on_disk.live_reachable.union(deadlist_union_from(dl, sn, j))
        ));
        if !s.durable_on_disk.live_reachable.contains(b) {
            lemma_deadlist_union_from_contains_iff(dl, sn, j, b);
            let m = choose|m: int|
                j <= m && m < sn.len()
                    && dl.contains_key(#[trigger] sn[m].snap_txg)
                    && dl[sn[m].snap_txg].contains(b);
            lemma_map_set_union_contains_iff(dl, b);
            assert(s.durable_on_disk.deadlist_union().contains(b));
        }
    };
    assert forall|j: int|
        0 <= j && j < s.snapshots.len()
            && (#[trigger] s.snapshots[j]).root_blocks.contains(b)
        implies !s.allocatable.contains(b)
    by {
        assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
        assert(s.allocatable.subset_of(s.free_alloc_tree));
    };
    assert forall|hid: u64|
        #[trigger] s.send_holds.contains_key(hid)
            && s.held_for_send.contains_key(hid)
            && s.held_for_send[hid].contains(b)
            && s.birth_txg[b] <= s.send_holds[hid].hold_txg
            && s.send_holds[hid].hold_txg < s.held_freeing_txg[b]
        implies !s.allocatable.contains(b)
    by {
        lemma_map_set_union_contains_iff(s.held_for_send, b);
        assert(s.held_union().contains(b));
        assert(s.allocatable.disjoint(s.held_union()));
    };
}

// ---------------------------------------------------------------------------
// State transitions & preservation proofs
// ---------------------------------------------------------------------------

pub open spec fn step_init_empty(layout: PoolLayout) -> PoolState {
    let data = layout.data_region();
    let disk = OnDiskPartition {
        tx_id: 0,
        snapshots: Seq::empty(),
        live_reachable: Set::empty(),
        deadlists: Map::empty(),
        free_alloc_tree: data,
    };
    PoolState {
        layout,
        durable_txg: 0,
        curr_txg: 1,
        snapshots: Seq::empty(),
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
    assert(s.deadlist_union() =~= Set::<BlockId>::empty());
    assert(s.deferred_union() =~= Set::<BlockId>::empty());
    assert(s.held_union() =~= Set::<BlockId>::empty());
}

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
        step_alloc(s, b).wf(),
        step_alloc(s, b).live_reachable =~= s.live_reachable.insert(b),
        step_alloc(s, b).allocatable =~= s.allocatable.remove(b),
{
    let s2 = step_alloc(s, b);
    assert(s.free_alloc_tree.contains(b));
    assert(!s.live_reachable.contains(b));
    assert(!s.deadlist_union().contains(b));
    assert(!s.deferred_union().contains(b));
    assert(!s.held_union().contains(b));
    assert(!s.recovery_root_blocks.contains(b));
    lemma_map_set_union_contains_iff(s.deadlists, b);
    lemma_map_set_union_contains_iff(s.deferred_free, b);
    lemma_map_set_union_contains_iff(s.held_for_send, b);
    assert(s2.deadlist_union() =~= s.deadlist_union());
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        let dead = s.deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).remove(b));
    };
    assert(s2.snapshots_wf()) by {
        assert forall|j: int| 0 <= j < s2.snapshots.len()
            implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
                && s2.snapshots[j].root_blocks.subset_of(
                    s2.live_reachable.union(
                        deadlist_union_from(s2.deadlists, s2.snapshots, j)
                    )
                )
        by {
            assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
            assert(s.snapshots[j].root_blocks.subset_of(
                s.live_reachable.union(deadlist_union_from(s.deadlists, s.snapshots, j))
            ));
        };
        assert forall|j: int, x: BlockId|
            0 <= j && j < s2.snapshots.len()
                && #[trigger] s2.snapshots[j].root_blocks.contains(x)
            implies s2.birth_txg.contains_key(x)
                && s2.birth_txg[x] <= s2.snapshots[j].snap_txg
        by {
            assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
            assert(x != b);
        };
    };
    assert(s2.durable_snapshots_wf()) by {
        assert forall|k: u64, x: BlockId|
            s2.durable_on_disk.deadlists.contains_key(k)
                && #[trigger] s2.durable_on_disk.deadlists[k].contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            lemma_map_set_union_contains_iff(s.durable_on_disk.deadlists, x);
            assert(s.durable_on_disk.deadlist_union().contains(x));
        };
        assert forall|j: int, x: BlockId|
            0 <= j && j < s2.durable_on_disk.snapshots.len()
                && #[trigger] s2.durable_on_disk.snapshots[j].root_blocks.contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            theorem_no_premature_reuse(s, x);
        };
    };
    assert(s2.roots_safe_wf()) by {
        assert forall|x: BlockId|
            #[trigger] s2.durable_on_disk.live_reachable.contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            assert(s.durable_on_disk.live_reachable.disjoint(s.allocatable));
        };
        assert forall|hid: u64, x: BlockId|
            s2.send_holds.contains_key(hid)
                && #[trigger] s2.send_holds[hid].root_blocks.contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            assert(s.send_holds[hid].root_blocks.disjoint(s.allocatable));
        };
        assert forall|hid: u64, x: BlockId|
            s2.held_for_send.contains_key(hid)
                && #[trigger] s2.held_for_send[hid].contains(x)
            implies x != b && s2.birth_txg[x] == s.birth_txg[x]
        by {
            assert(s.held_for_send[hid].contains(x));
        };
    };
}

/// Same-TXG ephemeral free: `b` born in `curr_txg` returns straight to `Allocatable`.
/// Safe because recovery root, all snapshots, and all holds have `txg <= durable_txg < curr_txg`.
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
        step_same_txg_free(s, b).wf(),
        !s.recovery_root_blocks.contains(b),
        forall|j: int| 0 <= j < s.snapshots.len() ==>
            !(#[trigger] s.snapshots[j]).root_blocks.contains(b),
        forall|hid: u64| #[trigger] s.send_holds.contains_key(hid) ==>
            !s.send_holds[hid].root_blocks.contains(b),
{
    let s2 = step_same_txg_free(s, b);
    assert(!s.recovery_root_blocks.contains(b)) by {
        if s.recovery_root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.durable_txg);
            assert(false);
        }
    };
    assert(!s.durable_on_disk.deadlist_union().contains(b)) by {
        if s.durable_on_disk.deadlist_union().contains(b) {
            lemma_map_set_union_contains_iff(s.durable_on_disk.deadlists, b);
            let k = choose|k: u64|
                #[trigger] s.durable_on_disk.deadlists.contains_key(k)
                    && s.durable_on_disk.deadlists[k].contains(b);
            let j = choose|j: int|
                0 <= j < s.durable_on_disk.snapshots.len()
                    && (#[trigger] s.durable_on_disk.snapshots[j]).snap_txg == k;
            assert(s.birth_txg[b] <= k && k <= s.durable_txg);
            assert(false);
        }
    };
    assert forall|j: int| 0 <= j < s.snapshots.len()
        implies !(#[trigger] s.snapshots[j]).root_blocks.contains(b)
    by {
        if s.snapshots[j].root_blocks.contains(b) {
            assert(s.birth_txg[b] <= s.snapshots[j].snap_txg);
            assert(s.snapshots[j].snap_txg <= s.durable_txg);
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
    assert(s2.deadlist_union() =~= s.deadlist_union());
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(!s.free_alloc_tree.contains(b));
    assert(!s.deadlist_union().contains(b));
    assert(s2.staged_partition().wf(s2.layout)) by {
        let dead = s.deadlist_union();
        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).insert(b));
    };
    assert(s2.snapshots_wf()) by {
        assert forall|j: int| 0 <= j < s2.snapshots.len()
            implies (#[trigger] s2.snapshots[j]).root_blocks.subset_of(
                s2.live_reachable.union(deadlist_union_from(s2.deadlists, s2.snapshots, j))
            )
        by {
            assert(s.snapshots[j].root_blocks.subset_of(
                s.live_reachable.union(deadlist_union_from(s.deadlists, s.snapshots, j))
            ));
            assert(!s.snapshots[j].root_blocks.contains(b));
        };
    };
}

/// Rule 1 overwrite: dataset block with `birth_txg <= latest_snap_txg` moves
/// from `LiveCurrent` to `Deadlist[S_latest]`.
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
        s.latest_snap_txg() == Some(snap_txg),
        s.birth_txg[b] <= snap_txg,
    ensures
        step_overwrite_to_deadlist(s, b, snap_txg).wf(),
        step_overwrite_to_deadlist(s, b, snap_txg).allocatable == s.allocatable,
        step_overwrite_to_deadlist(s, b, snap_txg).deadlists[snap_txg].contains(b),
{
    let s2 = step_overwrite_to_deadlist(s, b, snap_txg);
    let old_dead = s.deadlist_union();
    assert(!old_dead.contains(b));
    assert(!s.free_alloc_tree.contains(b));
    let last_idx = s.snapshots.len() - 1;
    assert(s.snapshots[last_idx].snap_txg == snap_txg);
    assert(s.deadlists.contains_key(snap_txg));
    lemma_map_set_insert_union(s.deadlists, snap_txg, b);
    lemma_map_set_insert_pairwise_disjoint(s.deadlists, snap_txg, b);
    assert(s2.deadlist_union() =~= old_dead.insert(b));
    assert(s2.deferred_union() =~= s.deferred_union());
    assert(s2.held_union() =~= s.held_union());
    assert(s2.staged_partition().wf(s2.layout)) by {
        assert(s2.live_reachable.union(old_dead.insert(b)).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(old_dead).union(s.free_alloc_tree));
    };
    assert(s2.snapshots_wf()) by {
        assert forall|j: int| 0 <= j < s2.snapshots.len()
            implies (#[trigger] s2.snapshots[j]).root_blocks.subset_of(
                s2.live_reachable.union(deadlist_union_from(s2.deadlists, s2.snapshots, j))
            )
        by {
            assert(s.snapshots[j].root_blocks.subset_of(
                s.live_reachable.union(deadlist_union_from(s.deadlists, s.snapshots, j))
            ));
            assert forall|x: BlockId| #[trigger] s2.snapshots[j].root_blocks.contains(x)
                implies s2.live_reachable.union(
                    deadlist_union_from(s2.deadlists, s2.snapshots, j)
                ).contains(x)
            by {
                lemma_deadlist_union_from_contains_iff(s.deadlists, s.snapshots, j, x);
                lemma_deadlist_union_from_contains_iff(s2.deadlists, s2.snapshots, j, x);
                if x == b {
                    assert(j <= last_idx && last_idx < s2.snapshots.len());
                    assert(s2.deadlists[s2.snapshots[last_idx].snap_txg].contains(b));
                } else if !s.live_reachable.contains(x) {
                    let m = choose|m: int|
                        j <= m && m < s.snapshots.len()
                            && s.deadlists.contains_key(#[trigger] s.snapshots[m].snap_txg)
                            && s.deadlists[s.snapshots[m].snap_txg].contains(x);
                    assert(s2.deadlists.contains_key(s2.snapshots[m].snap_txg));
                    assert(s2.deadlists[s2.snapshots[m].snap_txg].contains(x));
                }
            };
        };
    };
}

/// Unified release path (`release(b, freeing_txg)`) for a prior-TXG block in
/// `LiveCurrent` (matching `ReleaseTracker::release_inner` in `FS12`/`FS20`).
/// When `snap_gated == true`, checks `snapshot_protects` first (Rule 1).
/// Otherwise checks `newest_covering_hold` (`birth <= hold.txg < freeing_txg`),
/// falling through to `DeferredFree[freeing_txg]` (when `freeing_txg > durable_txg`)
/// or immediate reuse (when `freeing_txg <= durable_txg`).
pub open spec fn step_release_live_block(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
    snap_gated: bool,
) -> PoolState {
    let bt = s.birth_txg[b];
    if bt == s.curr_txg {
        step_same_txg_free(s, b)
    } else if snap_gated && s.snapshot_protects(bt) {
        match s.latest_snap_txg() {
            Some(snap_txg) => step_overwrite_to_deadlist(s, b, snap_txg),
            None => s,
        }
    } else {
        match s.newest_covering_hold(bt, freeing_txg) {
            Some(hid) => PoolState {
                live_reachable: s.live_reachable.remove(b),
                free_alloc_tree: s.free_alloc_tree.insert(b),
                held_for_send: map_set_insert(s.held_for_send, hid, b),
                held_freeing_txg: s.held_freeing_txg.insert(b, freeing_txg),
                ..s
            },
            None => if freeing_txg <= s.durable_txg {
                step_same_txg_free(s, b)
            } else {
                PoolState {
                    live_reachable: s.live_reachable.remove(b),
                    free_alloc_tree: s.free_alloc_tree.insert(b),
                    deferred_free: map_set_insert(s.deferred_free, freeing_txg, b),
                    ..s
                }
            },
        }
    }
}

pub proof fn lemma_step_release_live_block_preserves(
    s: PoolState,
    b: BlockId,
    freeing_txg: Txg,
    snap_gated: bool,
)
    requires
        s.wf(),
        s.live_reachable.contains(b),
        s.birth_txg[b] <= freeing_txg,
        freeing_txg <= s.curr_txg,
        // For pool-global metadata (`snap_gated == false`), caller guarantees no
        // surviving snapshot root references `b` (or `birth_txg[b] > latest_snap_txg`).
        !snap_gated ==> forall|j: int|
            0 <= j < s.snapshots.len() ==> !(#[trigger] s.snapshots[j]).root_blocks.contains(b),
        // Real `Pool` calls always pass `freeing_txg == curr_txg > durable_txg`.
        freeing_txg <= s.durable_txg ==> !s.recovery_root_blocks.contains(b)
            && !s.durable_on_disk.deadlist_union().contains(b),
        // Upper-bound soundness for active holds with `hold_txg >= freeing_txg`.
        forall|h2: u64|
            #[trigger] s.send_holds.contains_key(h2) && s.send_holds[h2].hold_txg >= freeing_txg ==>
                !s.send_holds[h2].root_blocks.contains(b),
    ensures
        step_release_live_block(s, b, freeing_txg, snap_gated).wf(),
        (s.birth_txg[b] < s.curr_txg
            && (!snap_gated || !s.snapshot_protects(s.birth_txg[b]))
            && (s.has_covering_hold(s.birth_txg[b], freeing_txg) || freeing_txg > s.durable_txg))
        ==> step_release_live_block(s, b, freeing_txg, snap_gated).allocatable == s.allocatable,
{
    let bt = s.birth_txg[b];
    lemma_newest_covering_hold_iff(s.send_holds, bt, freeing_txg);
    if bt == s.curr_txg {
        lemma_step_same_txg_free_preserves(s, b);
    } else if snap_gated && s.snapshot_protects(bt) {
        match s.latest_snap_txg() {
            Some(snap_txg) => lemma_step_overwrite_to_deadlist_preserves(s, b, snap_txg),
            None => {},
        }
    } else {
        // Prove no surviving snapshot root contains `b`.
        assert forall|j: int| 0 <= j < s.snapshots.len()
            implies !(#[trigger] s.snapshots[j]).root_blocks.contains(b)
        by {
            if snap_gated {
                assert(!s.snapshot_protects(bt));
                let last_idx = s.snapshots.len() - 1;
                assert(bt > s.snapshots[last_idx].snap_txg);
                if j < last_idx {
                    assert(s.snapshots[j].snap_txg < s.snapshots[last_idx].snap_txg);
                }
                if s.snapshots[j].root_blocks.contains(b) {
                    assert(bt <= s.snapshots[j].snap_txg);
                    assert(false);
                }
            }
        };
        let s2 = step_release_live_block(s, b, freeing_txg, snap_gated);
        assert(!s.free_alloc_tree.contains(b));
        assert(!s.deadlist_union().contains(b));
        assert(!s.allocatable.contains(b));
        assert(!s.deferred_union().contains(b));
        assert(!s.held_union().contains(b));
        match s.newest_covering_hold(bt, freeing_txg) {
            Some(hid) => {
                lemma_map_set_insert_union(s.held_for_send, hid, b);
                lemma_map_set_insert_pairwise_disjoint(s.held_for_send, hid, b);
                assert(s2.held_union() =~= s.held_union().insert(b));
                assert(s2.deferred_union() =~= s.deferred_union());
                assert(s2.deadlist_union() =~= s.deadlist_union());
                assert(s2.staged_partition().wf(s2.layout)) by {
                    let dead = s.deadlist_union();
                    assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
                        =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
                };
                assert(s2.free_split_wf()) by {
                    assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
                        =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).insert(b));
                };
                assert(s2.snapshots_wf()) by {
                    assert forall|j: int| 0 <= j < s2.snapshots.len()
                        implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
                            && s2.snapshots[j].root_blocks.subset_of(
                                s2.live_reachable.union(
                                    deadlist_union_from(s2.deadlists, s2.snapshots, j)
                                )
                            )
                    by {
                        assert(!s.snapshots[j].root_blocks.contains(b));
                        assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
                        assert(s.snapshots[j].root_blocks.subset_of(
                            s.live_reachable.union(
                                deadlist_union_from(s.deadlists, s.snapshots, j)
                            )
                        ));
                    };
                };
            },
            None => {
                assert forall|hid: u64| #[trigger] s.send_holds.contains_key(hid)
                    implies !s.send_holds[hid].root_blocks.contains(b)
                by {
                    if s.send_holds[hid].root_blocks.contains(b) {
                        assert(bt <= s.send_holds[hid].hold_txg);
                        assert(s.send_holds[hid].hold_txg < freeing_txg);
                        assert(s.has_covering_hold(bt, freeing_txg));
                        assert(false);
                    }
                };
                if freeing_txg <= s.durable_txg {
                    assert(!s.recovery_root_blocks.contains(b));
                    assert(s2.deadlist_union() =~= s.deadlist_union());
                    assert(s2.deferred_union() =~= s.deferred_union());
                    assert(s2.held_union() =~= s.held_union());
                    assert(s2.staged_partition().wf(s2.layout)) by {
                        let dead = s.deadlist_union();
                        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
                            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
                    };
                    assert(s2.free_split_wf()) by {
                        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
                            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).insert(b));
                    };
                    assert(s2.snapshots_wf()) by {
                        assert forall|j: int| 0 <= j < s2.snapshots.len()
                            implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
                                && s2.snapshots[j].root_blocks.subset_of(
                                    s2.live_reachable.union(
                                        deadlist_union_from(s2.deadlists, s2.snapshots, j)
                                    )
                                )
                        by {
                            assert(!s.snapshots[j].root_blocks.contains(b));
                            assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
                            assert(s.snapshots[j].root_blocks.subset_of(
                                s.live_reachable.union(
                                    deadlist_union_from(s.deadlists, s.snapshots, j)
                                )
                            ));
                        };
                    };
                } else {
                    lemma_map_set_insert_union(s.deferred_free, freeing_txg, b);
                    lemma_map_set_insert_pairwise_disjoint(s.deferred_free, freeing_txg, b);
                    assert(s2.deferred_union() =~= s.deferred_union().insert(b));
                    assert(s2.held_union() =~= s.held_union());
                    assert(s2.deadlist_union() =~= s.deadlist_union());
                    assert(s2.staged_partition().wf(s2.layout)) by {
                        let dead = s.deadlist_union();
                        assert(s2.live_reachable.union(dead).union(s2.free_alloc_tree)
                            =~= s.live_reachable.union(dead).union(s.free_alloc_tree));
                    };
                    assert(s2.free_split_wf()) by {
                        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
                            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).insert(b));
                    };
                    assert(s2.snapshots_wf()) by {
                        assert forall|j: int| 0 <= j < s2.snapshots.len()
                            implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
                                && s2.snapshots[j].root_blocks.subset_of(
                                    s2.live_reachable.union(
                                        deadlist_union_from(s2.deadlists, s2.snapshots, j)
                                    )
                                )
                        by {
                            assert(!s.snapshots[j].root_blocks.contains(b));
                            assert(s.snapshots[j].root_blocks.disjoint(s.free_alloc_tree));
                            assert(s.snapshots[j].root_blocks.subset_of(
                                s.live_reachable.union(
                                    deadlist_union_from(s.deadlists, s.snapshots, j)
                                )
                            ));
                        };
                    };
                }
            },
        }
    }
}

/// Snapshot deletion Rule 2 (`FS16` / `Pool::delete_snapshot` at `deleting_txg = curr_txg`).
///
/// - Removes `snapshots[target_idx]` (`S_k`) and `deadlists[S_k.snap_txg]`.
/// - If `target_idx > 0`, merges `to_merge` (`birth_txg <= S_{k-1}.snap_txg`) into
///   `Deadlist[S_{k-1}]`.
/// - Routes `to_release` (all remaining blocks of `Deadlist[S_k]`) through the
///   unified release path with `freeing_txg = curr_txg`:
///   - Covered by any active send hold `H` (`birth_txg <= H.hold_txg < curr_txg`)
///     → `HeldForSend[newest covering hold]` with `held_freeing_txg[b] = curr_txg`
///     (even if `H.hold_txg < S_k.snap_txg` — the exact §6.2 Draft v4 fix!).
///   - Otherwise → `DeferredFree[curr_txg]` (since `curr_txg > durable_txg`).
pub open spec fn held_ft_value(
    old_ft: Map<BlockId, Txg>,
    to_hold: Set<BlockId>,
    new_ft: Txg,
    b: BlockId,
) -> Txg {
    if to_hold.contains(b) { new_ft } else { old_ft[b] }
}

pub open spec fn map_bucket_or_empty(
    m: Map<u64, Set<BlockId>>,
    hid: u64,
) -> Set<BlockId> {
    if m.contains_key(hid) { m[hid] } else { Set::empty() }
}

pub open spec fn step_delete_snapshot(s: PoolState, target_idx: int) -> PoolState
    recommends
        0 <= target_idx < s.snapshots.len(),
{
    let del_txg = s.snapshots[target_idx].snap_txg;
    let del_entries = s.deadlists[del_txg];
    let pred_txg_opt: Option<Txg> = if target_idx > 0 {
        Some(s.snapshots[target_idx - 1].snap_txg)
    } else {
        None
    };
    let to_merge = match pred_txg_opt {
        Some(pt) => del_entries.filter(|b: BlockId| s.birth_txg[b] <= pt),
        None => Set::empty(),
    };
    let to_release = del_entries.difference(to_merge);
    let new_snaps = s.snapshots.remove(target_idx);
    let dl_removed = s.deadlists.remove(del_txg);
    let new_deadlists = match pred_txg_opt {
        Some(pt) => map_set_union_bucket(dl_removed, pt, to_merge),
        None => dl_removed,
    };
    let to_defer = to_release.filter(|b: BlockId|
        !s.has_covering_hold(s.birth_txg[b], s.curr_txg));
    let to_hold = to_release.difference(to_defer);
    let new_held_ft = Map::new(
        s.held_freeing_txg.dom().union(to_hold),
        |b: BlockId| held_ft_value(s.held_freeing_txg, to_hold, s.curr_txg, b),
    );
    let new_held_for_send = held_insert_by_newest(
        s.held_for_send, s.send_holds, s.birth_txg, to_hold, new_held_ft,
    );
    PoolState {
        snapshots: new_snaps,
        deadlists: new_deadlists,
        free_alloc_tree: s.free_alloc_tree.union(to_release),
        deferred_free: map_set_union_bucket(s.deferred_free, s.curr_txg, to_defer),
        held_for_send: new_held_for_send,
        held_freeing_txg: new_held_ft,
        ..s
    }
}

pub open spec fn held_bucket_with_extra(
    old_held: Map<u64, Set<BlockId>>,
    holds: Map<u64, HoldInfo>,
    birth_txg: Map<BlockId, Txg>,
    to_hold: Set<BlockId>,
    ft_map: Map<BlockId, Txg>,
    hid: u64,
) -> Set<BlockId> {
    map_bucket_or_empty(old_held, hid).union(to_hold.filter(|b: BlockId|
        newest_covering_hold_in(holds, birth_txg[b], ft_map[b]) == Some(hid)))
}

pub open spec fn held_insert_by_newest(
    old_held: Map<u64, Set<BlockId>>,
    holds: Map<u64, HoldInfo>,
    birth_txg: Map<BlockId, Txg>,
    to_hold: Set<BlockId>,
    ft_map: Map<BlockId, Txg>,
) -> Map<u64, Set<BlockId>> {
    Map::new(
        old_held.dom().union(holds.dom()),
        |hid: u64| held_bucket_with_extra(old_held, holds, birth_txg, to_hold, ft_map, hid),
    )
}

proof fn lemma_held_insert_by_newest_props(
    old_held: Map<u64, Set<BlockId>>,
    holds: Map<u64, HoldInfo>,
    birth_txg: Map<BlockId, Txg>,
    to_hold: Set<BlockId>,
    ft_map: Map<BlockId, Txg>,
)
    requires
        map_sets_pairwise_disjoint(old_held),
        map_set_union(old_held).disjoint(to_hold),
        forall|hid: u64| #[trigger] old_held.contains_key(hid) ==> holds.contains_key(hid),
        forall|b: BlockId| #[trigger] to_hold.contains(b) ==>
            birth_txg.contains_key(b)
                && ft_map.contains_key(b)
                && has_covering_hold_in(holds, birth_txg[b], ft_map[b]),
    ensures
        ({
            let new_m = held_insert_by_newest(old_held, holds, birth_txg, to_hold, ft_map);
            map_set_union(new_m) =~= map_set_union(old_held).union(to_hold)
                && map_sets_pairwise_disjoint(new_m)
                && (forall|hid: u64| #[trigger] new_m.contains_key(hid) ==> holds.contains_key(hid))
                && (forall|hid: u64, b: BlockId|
                    new_m.contains_key(hid) && #[trigger] new_m[hid].contains(b)
                    ==> (old_held.contains_key(hid) && old_held[hid].contains(b))
                        || (to_hold.contains(b)
                            && newest_covering_hold_in(holds, birth_txg[b], ft_map[b]) == Some(hid)))
        }),
{
    let new_m = held_insert_by_newest(old_held, holds, birth_txg, to_hold, ft_map);
    assert forall|x: BlockId|
        #![trigger map_set_union(new_m).contains(x)]
        map_set_union(new_m).contains(x) == map_set_union(old_held).union(to_hold).contains(x)
    by {
        lemma_map_set_union_contains_iff(new_m, x);
        lemma_map_set_union_contains_iff(old_held, x);
        if map_set_union(new_m).contains(x) {
            let hid = choose|hid: u64| #[trigger] new_m.contains_key(hid) && new_m[hid].contains(x);
            if to_hold.contains(x) {
            } else {
                assert(old_held.contains_key(hid) && old_held[hid].contains(x));
            }
        }
        if map_set_union(old_held).union(to_hold).contains(x) {
            if to_hold.contains(x) {
                lemma_newest_covering_hold_iff(holds, birth_txg[x], ft_map[x]);
                let best = newest_covering_hold_in(holds, birth_txg[x], ft_map[x]).unwrap();
                assert(holds.contains_key(best));
                assert(new_m.contains_key(best) && new_m[best].contains(x));
            } else {
                let hid = choose|hid: u64|
                    #[trigger] old_held.contains_key(hid) && old_held[hid].contains(x);
                assert(new_m.contains_key(hid) && new_m[hid].contains(x));
            }
        }
    };
    assert forall|k1: u64, k2: u64, x: BlockId|
        k1 != k2 && new_m.contains_key(k1) && new_m.contains_key(k2)
        implies !(#[trigger] new_m[k1].contains(x) && #[trigger] new_m[k2].contains(x))
    by {
        if new_m[k1].contains(x) && new_m[k2].contains(x) {
            if to_hold.contains(x) {
                lemma_map_set_union_contains_iff(old_held, x);
                assert(!old_held.contains_key(k1) || !old_held[k1].contains(x));
                assert(!old_held.contains_key(k2) || !old_held[k2].contains(x));
                assert(newest_covering_hold_in(holds, birth_txg[x], ft_map[x]) == Some(k1));
                assert(newest_covering_hold_in(holds, birth_txg[x], ft_map[x]) == Some(k2));
                assert(false);
            } else {
                assert(old_held.contains_key(k1) && old_held[k1].contains(x));
                assert(old_held.contains_key(k2) && old_held[k2].contains(x));
            }
        }
    };
}

#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
proof fn lemma_delete_snapshot_one_surviving(
    s: PoolState,
    target_idx: int,
    new_snaps: Seq<SnapshotInfo>,
    new_deadlists: Map<u64, Set<BlockId>>,
    to_merge: Set<BlockId>,
    to_release: Set<BlockId>,
    j: int,
)
    requires
        s.wf(),
        0 <= target_idx < s.snapshots.len(),
        new_snaps == s.snapshots.remove(target_idx),
        0 <= j < new_snaps.len(),
        ({
            let del_txg = s.snapshots[target_idx].snap_txg;
            let del_entries = s.deadlists[del_txg];
            let pred_txg_opt: Option<Txg> = if target_idx > 0 {
                Some(s.snapshots[target_idx - 1].snap_txg)
            } else {
                None
            };
            to_merge == match pred_txg_opt {
                Some(pt) => del_entries.filter(|b: BlockId| s.birth_txg[b] <= pt),
                None => Set::empty(),
            }
                && to_release == del_entries.difference(to_merge)
                && new_deadlists == match pred_txg_opt {
                    Some(pt) => map_set_union_bucket(s.deadlists.remove(del_txg), pt, to_merge),
                    None => s.deadlists.remove(del_txg),
                }
        }),
    ensures
        new_snaps[j].root_blocks.disjoint(s.free_alloc_tree.union(to_release)),
        new_snaps[j].root_blocks.subset_of(
            s.live_reachable.union(deadlist_union_from(new_deadlists, new_snaps, j))
        ),
{
    let del_txg = s.snapshots[target_idx].snap_txg;
    let del_entries = s.deadlists[del_txg];
    let orig_j = if j < target_idx { j } else { j + 1 };
    assert(new_snaps[j] == s.snapshots[orig_j]);
    assert(s.snapshots[orig_j].root_blocks.disjoint(s.free_alloc_tree));
    assert(s.snapshots[orig_j].root_blocks.subset_of(
        s.live_reachable.union(deadlist_union_from(s.deadlists, s.snapshots, orig_j))
    ));
    assert forall|x: BlockId|
        #[trigger] new_snaps[j].root_blocks.contains(x)
        implies !to_release.contains(x)
            && s.live_reachable.union(
                deadlist_union_from(new_deadlists, new_snaps, j)
            ).contains(x)
    by {
        if orig_j < target_idx {
            if to_release.contains(x) {
                assert(target_idx > 0);
                assert(orig_j <= target_idx - 1);
                assert(s.snapshots[orig_j].snap_txg <= s.snapshots[target_idx - 1].snap_txg);
                assert(s.birth_txg[x] <= s.snapshots[orig_j].snap_txg);
                assert(false);
            }
            lemma_deadlist_union_from_contains_iff(s.deadlists, s.snapshots, orig_j, x);
            lemma_deadlist_union_from_contains_iff(new_deadlists, new_snaps, j, x);
            if !s.live_reachable.contains(x) {
                let m = choose|m: int|
                    orig_j <= m && m < s.snapshots.len()
                        && s.deadlists.contains_key(#[trigger] s.snapshots[m].snap_txg)
                        && s.deadlists[s.snapshots[m].snap_txg].contains(x);
                if m == target_idx {
                    assert(to_merge.contains(x));
                    let pm = target_idx - 1;
                    assert(j <= pm && pm < new_snaps.len());
                    assert(new_deadlists.contains_key(new_snaps[pm].snap_txg));
                    assert(new_deadlists[new_snaps[pm].snap_txg].contains(x));
                } else if m < target_idx {
                    assert(j <= m && m < new_snaps.len());
                    assert(new_deadlists.contains_key(new_snaps[m].snap_txg));
                    assert(new_deadlists[new_snaps[m].snap_txg].contains(x));
                } else {
                    assert(j <= m - 1 && m - 1 < new_snaps.len());
                    assert(new_deadlists.contains_key(new_snaps[m - 1].snap_txg));
                    assert(new_deadlists[new_snaps[m - 1].snap_txg].contains(x));
                }
            }
        } else {
            if to_release.contains(x) {
                assert(del_entries.contains(x));
                assert(s.deadlists.contains_key(del_txg) && s.deadlists[del_txg].contains(x));
                assert(s.deadlist_union().contains(x)) by {
                    lemma_map_set_union_contains_iff(s.deadlists, x);
                };
                assert(!s.live_reachable.contains(x));
                lemma_deadlist_union_from_contains_iff(s.deadlists, s.snapshots, orig_j, x);
                let m = choose|m: int|
                    orig_j <= m && m < s.snapshots.len()
                        && s.deadlists.contains_key(#[trigger] s.snapshots[m].snap_txg)
                        && s.deadlists[s.snapshots[m].snap_txg].contains(x);
                assert(s.snapshots[m].snap_txg != del_txg);
                assert(false);
            }
            lemma_deadlist_union_from_contains_iff(s.deadlists, s.snapshots, orig_j, x);
            lemma_deadlist_union_from_contains_iff(new_deadlists, new_snaps, j, x);
            if !s.live_reachable.contains(x) {
                let m = choose|m: int|
                    orig_j <= m && m < s.snapshots.len()
                        && s.deadlists.contains_key(#[trigger] s.snapshots[m].snap_txg)
                        && s.deadlists[s.snapshots[m].snap_txg].contains(x);
                assert(m >= orig_j && orig_j > target_idx);
                assert(j <= m - 1 && m - 1 < new_snaps.len());
                assert(new_deadlists.contains_key(new_snaps[m - 1].snap_txg));
                assert(new_deadlists[new_snaps[m - 1].snap_txg].contains(x));
            }
        }
    };
}

#[verifier::spinoff_prover]
proof fn lemma_delete_snapshot_snapshots_wf(s: PoolState, target_idx: int)
    requires
        s.wf(),
        0 <= target_idx < s.snapshots.len(),
    ensures
        step_delete_snapshot(s, target_idx).snapshots_wf(),
{
    let s2 = step_delete_snapshot(s, target_idx);
    let del_txg = s.snapshots[target_idx].snap_txg;
    let del_entries = s.deadlists[del_txg];
    let pred_txg_opt: Option<Txg> = if target_idx > 0 {
        Some(s.snapshots[target_idx - 1].snap_txg)
    } else {
        None
    };
    let to_merge = match pred_txg_opt {
        Some(pt) => del_entries.filter(|b: BlockId| s.birth_txg[b] <= pt),
        None => Set::empty(),
    };
    let to_release = del_entries.difference(to_merge);
    assert(s.deadlists.contains_key(del_txg));
    assert forall|k: u64| #[trigger] s2.deadlists.contains_key(k)
        implies exists|j: int| 0 <= j < s2.snapshots.len()
            && (#[trigger] s2.snapshots[j]).snap_txg == k
    by {
        assert(k != del_txg);
        assert(s.deadlists.contains_key(k));
        let j0 = choose|j: int| 0 <= j < s.snapshots.len()
            && (#[trigger] s.snapshots[j]).snap_txg == k;
        assert(j0 != target_idx);
        if j0 < target_idx {
            assert(s2.snapshots[j0].snap_txg == k);
        } else {
            assert(s2.snapshots[j0 - 1].snap_txg == k);
        }
    };
    assert forall|j: int| 0 <= j < s2.snapshots.len()
        implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
            && s2.snapshots[j].root_blocks.subset_of(
                s2.live_reachable.union(deadlist_union_from(s2.deadlists, s2.snapshots, j))
            )
    by {
        lemma_delete_snapshot_one_surviving(
            s, target_idx, s2.snapshots, s2.deadlists, to_merge, to_release, j,
        );
    };
    assert(s2.snapshots_wf());
}

#[verifier::spinoff_prover]
pub proof fn lemma_step_delete_snapshot_preserves(s: PoolState, target_idx: int)
    requires
        s.wf(),
        0 <= target_idx < s.snapshots.len(),
    ensures
        ({
            let s2 = step_delete_snapshot(s, target_idx);
            let del_txg = s.snapshots[target_idx].snap_txg;
            let del_entries = s.deadlists[del_txg];
            s2.wf()
                && s2.allocatable == s.allocatable
                && s2.live_reachable == s.live_reachable
                && s2.snapshots.len() == s.snapshots.len() - 1
                && !s2.deadlists.contains_key(del_txg)
                // Every released block covered by ANY active hold enters HeldForSend
                // (never Allocatable, never DeferredFree) — §6.2 Draft v4 fix!
                && (forall|b: BlockId|
                    #[trigger] del_entries.contains(b)
                        && (target_idx == 0
                            || s.birth_txg[b] > s.snapshots[target_idx - 1].snap_txg)
                        && s.has_covering_hold(s.birth_txg[b], s.curr_txg)
                    ==> s2.held_union().contains(b)
                        && !s2.allocatable.contains(b)
                        && !s2.deferred_union().contains(b))
                // Every released block without a covering hold enters DeferredFree[curr_txg]
                && (forall|b: BlockId|
                    #[trigger] del_entries.contains(b)
                        && (target_idx == 0
                            || s.birth_txg[b] > s.snapshots[target_idx - 1].snap_txg)
                        && !s.has_covering_hold(s.birth_txg[b], s.curr_txg)
                    ==> s2.deferred_free[s.curr_txg].contains(b)
                        && !s2.allocatable.contains(b))
        }),
{
    let s2 = step_delete_snapshot(s, target_idx);
    let del_txg = s.snapshots[target_idx].snap_txg;
    let del_entries = s.deadlists[del_txg];
    let pred_txg_opt: Option<Txg> = if target_idx > 0 {
        Some(s.snapshots[target_idx - 1].snap_txg)
    } else {
        None
    };
    let to_merge = match pred_txg_opt {
        Some(pt) => del_entries.filter(|b: BlockId| s.birth_txg[b] <= pt),
        None => Set::empty(),
    };
    let to_release = del_entries.difference(to_merge);
    let dl_removed = s.deadlists.remove(del_txg);
    let to_defer = to_release.filter(|b: BlockId|
        !s.has_covering_hold(s.birth_txg[b], s.curr_txg));
    let to_hold = to_release.difference(to_defer);

    assert(s.deadlists.contains_key(del_txg));
    assert(del_entries.subset_of(s.deadlist_union())) by {
        assert forall|x: BlockId| #[trigger] del_entries.contains(x) implies s.deadlist_union().contains(x) by {
            lemma_map_set_union_contains_iff(s.deadlists, x);
        };
    };
    assert(to_merge.subset_of(del_entries));
    assert(to_release.subset_of(del_entries));
    assert(to_merge.union(to_release) =~= del_entries);
    assert(to_merge.disjoint(to_release));
    assert(to_defer.union(to_hold) =~= to_release);
    assert(to_defer.disjoint(to_hold));

    // Deadlist union shrinks by exactly `to_release`
    lemma_map_set_remove_key_union(s.deadlists, del_txg);
    assert(map_set_union(dl_removed) =~= s.deadlist_union().difference(del_entries));
    assert(map_set_union(dl_removed).disjoint(to_merge));
    match pred_txg_opt {
        Some(pt) => {
            lemma_map_set_union_bucket_union(dl_removed, pt, to_merge);
            lemma_map_set_union_bucket_pairwise_disjoint(dl_removed, pt, to_merge);
            assert(s2.deadlist_union() =~= s.deadlist_union().difference(to_release));
        },
        None => {
            assert(to_merge =~= Set::empty());
            assert(s2.deadlist_union() =~= s.deadlist_union().difference(to_release));
        },
    }

    // Deferred & held unions grow by `to_defer` and `to_hold`
    assert(to_release.disjoint(s.free_alloc_tree));
    assert(s.deferred_union().disjoint(to_defer));
    lemma_map_set_union_bucket_union(s.deferred_free, s.curr_txg, to_defer);
    lemma_map_set_union_bucket_pairwise_disjoint(s.deferred_free, s.curr_txg, to_defer);
    assert(s2.deferred_union() =~= s.deferred_union().union(to_defer));

    assert(s.held_union().disjoint(to_hold));
    let new_held_ft = Map::new(
        s.held_freeing_txg.dom().union(to_hold),
        |b: BlockId| held_ft_value(s.held_freeing_txg, to_hold, s.curr_txg, b),
    );
    assert forall|b: BlockId| #[trigger] to_hold.contains(b) implies
        s.birth_txg.contains_key(b)
            && new_held_ft.contains_key(b)
            && has_covering_hold_in(s.send_holds, s.birth_txg[b], new_held_ft[b])
    by {
        assert(del_entries.contains(b));
        assert(new_held_ft[b] == s.curr_txg);
    };
    lemma_held_insert_by_newest_props(
        s.held_for_send, s.send_holds, s.birth_txg, to_hold, new_held_ft,
    );
    assert(s2.held_for_send == held_insert_by_newest(
        s.held_for_send, s.send_holds, s.birth_txg, to_hold, new_held_ft,
    ));
    assert(s2.held_union() =~= s.held_union().union(to_hold));

    assert(s2.staged_partition().wf(s2.layout)) by {
        assert(s2.live_reachable.union(s2.deadlist_union()).union(s2.free_alloc_tree)
            =~= s.live_reachable.union(s.deadlist_union()).union(s.free_alloc_tree));
    };
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()).union(to_release));
    };

    lemma_delete_snapshot_snapshots_wf(s, target_idx);

    // Root safety for recovery root and all active send holds
    assert(s2.roots_safe_wf()) by {
        assert forall|hid: u64| #[trigger] s2.send_holds.contains_key(hid)
            implies s2.send_holds[hid].root_blocks.disjoint(s2.deferred_union())
        by {
            assert(s.send_holds[hid].root_blocks.disjoint(s.deferred_union()));
            assert forall|x: BlockId|
                !(s2.send_holds[hid].root_blocks.contains(x) && #[trigger] to_defer.contains(x))
            by {
                if s2.send_holds[hid].root_blocks.contains(x) && to_defer.contains(x) {
                    assert(s.birth_txg[x] <= s.send_holds[hid].hold_txg);
                    assert(s.send_holds[hid].hold_txg <= s.durable_txg);
                    assert(s.send_holds[hid].hold_txg < s.curr_txg);
                    assert(s.has_covering_hold(s.birth_txg[x], s.curr_txg));
                    assert(false);
                }
            };
        };
        assert forall|hid: u64, b: BlockId|
            s2.held_for_send.contains_key(hid) && #[trigger] s2.held_for_send[hid].contains(b)
            implies s2.birth_txg.contains_key(b)
                && s2.held_freeing_txg.contains_key(b)
                && s2.birth_txg[b] <= s2.held_freeing_txg[b]
                && s2.held_freeing_txg[b] <= s2.curr_txg
                && (s2.held_freeing_txg[b] <= s2.durable_txg ==> !s2.recovery_root_blocks.contains(b))
                && (forall|h2: u64|
                    #[trigger] s2.send_holds.contains_key(h2)
                        && s2.send_holds[h2].hold_txg >= s2.held_freeing_txg[b]
                    ==> !s2.send_holds[h2].root_blocks.contains(b))
        by {
            if to_hold.contains(b) {
                assert(s2.held_freeing_txg[b] == s.curr_txg);
                assert(s.birth_txg[b] <= del_txg && del_txg <= s.durable_txg && s.durable_txg < s.curr_txg);
            } else {
                assert(s.held_for_send.contains_key(hid) && s.held_for_send[hid].contains(b));
            }
        };
    };
}

/// Complete atomic hold release (`SendHoldTable::release_hold`, `FS20` / `FS21`).
///
/// Removes `hold_id` from `send_holds` and `held_for_send`, and re-enters the
/// unified release path for every block `b ∈ held_for_send[hold_id]` using its
/// **original** `held_freeing_txg[b]`:
/// - `birth_txg[b] == curr_txg` → `Allocatable` (`ImmediateReuse`).
/// - Covered by a remaining active hold `h2` (`birth_txg[b] <= h2.hold_txg < ft`)
///   → demoted into `HeldForSend[newest covering hold]` keeping `held_freeing_txg[b] = ft`
///   (never jumps forward into a newer hold with `h2.hold_txg >= ft`!).
/// - Otherwise if `ft <= durable_txg` → `Allocatable` (`DrainedImmediately`).
/// - Otherwise (`ft > durable_txg`) → `DeferredFree[ft]` (`Deferred`).
pub open spec fn step_release_hold_complete(s: PoolState, hold_id: u64) -> PoolState {
    let rem_holds = s.send_holds.remove(hold_id);
    let old_bucket = if s.held_for_send.contains_key(hold_id) {
        s.held_for_send[hold_id]
    } else {
        Set::empty()
    };
    let h_removed = s.held_for_send.remove(hold_id);
    let to_demote = old_bucket.filter(|b: BlockId|
        s.birth_txg[b] != s.curr_txg
            && has_covering_hold_in(rem_holds, s.birth_txg[b], s.held_freeing_txg[b]));
    let not_demoted = old_bucket.difference(to_demote);
    let to_alloc = not_demoted.filter(|b: BlockId|
        s.birth_txg[b] == s.curr_txg || s.held_freeing_txg[b] <= s.durable_txg);
    let to_defer = not_demoted.difference(to_alloc);
    let new_held = held_insert_by_newest(
        h_removed, rem_holds, s.birth_txg, to_demote, s.held_freeing_txg,
    );
    let new_deferred = map_set_insert_by_key(s.deferred_free, to_defer, s.held_freeing_txg);
    PoolState {
        allocatable: s.allocatable.union(to_alloc),
        deferred_free: new_deferred,
        held_for_send: new_held,
        send_holds: rem_holds,
        ..s
    }
}

#[verifier::spinoff_prover]
pub proof fn lemma_step_release_hold_complete_preserves(s: PoolState, hold_id: u64)
    requires
        s.wf(),
        s.send_holds.contains_key(hold_id),
    ensures
        ({
            let s2 = step_release_hold_complete(s, hold_id);
            let old_bucket = if s.held_for_send.contains_key(hold_id) {
                s.held_for_send[hold_id]
            } else {
                Set::empty()
            };
            s2.wf()
                && !s2.send_holds.contains_key(hold_id)
                && !s2.held_for_send.contains_key(hold_id)
                // On-disk partition untouched!
                && s2.live_reachable == s.live_reachable
                && s2.deadlists == s.deadlists
                && s2.free_alloc_tree == s.free_alloc_tree
                // Zero-leak routing of every block formerly in `old_bucket`:
                && (forall|b: BlockId|
                    #[trigger] old_bucket.contains(b)
                        && s.birth_txg[b] != s.curr_txg
                        && has_covering_hold_in(
                            s.send_holds.remove(hold_id),
                            s.birth_txg[b],
                            s.held_freeing_txg[b],
                        )
                    ==> s2.held_union().contains(b) && !s2.allocatable.contains(b))
                && (forall|b: BlockId|
                    #[trigger] old_bucket.contains(b)
                        && !has_covering_hold_in(
                            s.send_holds.remove(hold_id),
                            s.birth_txg[b],
                            s.held_freeing_txg[b],
                        )
                        && (s.birth_txg[b] == s.curr_txg || s.held_freeing_txg[b] <= s.durable_txg)
                    ==> s2.allocatable.contains(b) && !s2.held_union().contains(b))
                && (forall|b: BlockId|
                    #[trigger] old_bucket.contains(b)
                        && s.birth_txg[b] != s.curr_txg
                        && !has_covering_hold_in(
                            s.send_holds.remove(hold_id),
                            s.birth_txg[b],
                            s.held_freeing_txg[b],
                        )
                        && s.held_freeing_txg[b] > s.durable_txg
                    ==> s2.deferred_free[s.held_freeing_txg[b]].contains(b)
                        && !s2.allocatable.contains(b)
                        && !s2.held_union().contains(b))
        }),
{
    let s2 = step_release_hold_complete(s, hold_id);
    let rem_holds = s.send_holds.remove(hold_id);
    let old_bucket = if s.held_for_send.contains_key(hold_id) {
        s.held_for_send[hold_id]
    } else {
        Set::empty()
    };
    let h_removed = s.held_for_send.remove(hold_id);
    let to_demote = old_bucket.filter(|b: BlockId|
        s.birth_txg[b] != s.curr_txg
            && has_covering_hold_in(rem_holds, s.birth_txg[b], s.held_freeing_txg[b]));
    let not_demoted = old_bucket.difference(to_demote);
    let to_alloc = not_demoted.filter(|b: BlockId|
        s.birth_txg[b] == s.curr_txg || s.held_freeing_txg[b] <= s.durable_txg);
    let to_defer = not_demoted.difference(to_alloc);

    assert(to_demote.union(to_alloc).union(to_defer) =~= old_bucket);
    assert(to_demote.disjoint(to_alloc));
    assert(to_demote.disjoint(to_defer));
    assert(to_alloc.disjoint(to_defer));

    assert(old_bucket.subset_of(s.held_union())) by {
        if s.held_for_send.contains_key(hold_id) {
            assert forall|x: BlockId| #[trigger] old_bucket.contains(x) implies s.held_union().contains(x) by {
                lemma_map_set_union_contains_iff(s.held_for_send, x);
            };
        }
    };
    if s.held_for_send.contains_key(hold_id) {
        lemma_map_set_remove_key_union(s.held_for_send, hold_id);
    } else {
        assert(h_removed =~= s.held_for_send);
        assert(map_set_union(h_removed) =~= s.held_union().difference(old_bucket));
    }
    assert(map_set_union(h_removed) =~= s.held_union().difference(old_bucket));
    assert(map_set_union(h_removed).disjoint(old_bucket));

    // Demoted blocks re-enter `held_for_send` under remaining covering holds
    assert forall|hid: u64| #[trigger] h_removed.contains_key(hid) implies rem_holds.contains_key(hid) by {
        assert(hid != hold_id);
        assert(s.held_for_send.contains_key(hid));
    };
    assert forall|b: BlockId| #[trigger] to_demote.contains(b) implies
        s.birth_txg.contains_key(b) && has_covering_hold_in(rem_holds, s.birth_txg[b], s.held_freeing_txg[b])
    by {
        assert(old_bucket.contains(b));
        assert(s.held_for_send.contains_key(hold_id) && s.held_for_send[hold_id].contains(b));
    };
    lemma_held_insert_by_newest_props(
        h_removed, rem_holds, s.birth_txg, to_demote, s.held_freeing_txg,
    );
    assert(s2.held_union() =~= map_set_union(h_removed).union(to_demote));

    // Deferred blocks re-enter `deferred_free` at their original `held_freeing_txg[b]`
    assert forall|b: BlockId| #[trigger] to_defer.contains(b) implies s.held_freeing_txg.contains_key(b) by {
        assert(old_bucket.contains(b));
        assert(s.held_for_send.contains_key(hold_id) && s.held_for_send[hold_id].contains(b));
    };
    lemma_map_set_insert_by_key_props(s.deferred_free, to_defer, s.held_freeing_txg);
    assert(s2.deferred_union() =~= s.deferred_union().union(to_defer));
    assert forall|b: BlockId| #[trigger] to_defer.contains(b)
        implies s2.deferred_free.contains_key(s.held_freeing_txg[b])
            && s2.deferred_free[s.held_freeing_txg[b]].contains(b)
    by {
        lemma_key_image_contains_iff(to_defer, s.held_freeing_txg, s.held_freeing_txg[b]);
        assert(key_image(to_defer, s.held_freeing_txg).contains(s.held_freeing_txg[b]));
    };

    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(s2.deferred_union()).union(s2.held_union())
            =~= s.allocatable.union(s.deferred_union()).union(s.held_union()));
    };
    assert(s2.send_holds.dom().len() <= s.send_holds.dom().len()) by {
        vstd::set_lib::lemma_len_subset(s2.send_holds.dom(), s.send_holds.dom());
    };
    assert(s2.roots_safe_wf()) by {
        // Recovery root and durable deadlists disjoint from to_alloc.
        // Note: the real `ReleaseTracker` compares `freeing_txg` against its own
        // possibly stale `durable_txg` (`release.rs:729`), which is strictly more
        // conservative than using the pool's `durable_txg` here.
        assert forall|b: BlockId|
            !((s2.durable_on_disk.live_reachable.contains(b)
                || s2.durable_on_disk.deadlist_union().contains(b))
                && #[trigger] to_alloc.contains(b))
        by {
            if (s2.durable_on_disk.live_reachable.contains(b)
                || s2.durable_on_disk.deadlist_union().contains(b))
                && to_alloc.contains(b)
            {
                assert(old_bucket.contains(b));
                assert(s.held_for_send.contains_key(hold_id) && s.held_for_send[hold_id].contains(b));
                if s.birth_txg[b] == s.curr_txg {
                    if s.durable_on_disk.live_reachable.contains(b) {
                        assert(s.birth_txg[b] <= s.durable_txg);
                    } else {
                        lemma_map_set_union_contains_iff(s.durable_on_disk.deadlists, b);
                        let k = choose|k: u64|
                            #[trigger] s.durable_on_disk.deadlists.contains_key(k)
                                && s.durable_on_disk.deadlists[k].contains(b);
                        let j = choose|j: int|
                            0 <= j < s.durable_on_disk.snapshots.len()
                                && (#[trigger] s.durable_on_disk.snapshots[j]).snap_txg == k;
                        assert(s.birth_txg[b] <= k && k <= s.durable_txg);
                    }
                } else {
                    assert(s.held_freeing_txg[b] <= s.durable_txg);
                }
                assert(false);
            }
        };
        // Surviving send holds disjoint from to_alloc and to_defer
        assert forall|h2: u64| #[trigger] s2.send_holds.contains_key(h2)
            implies s2.send_holds[h2].root_blocks.disjoint(s2.allocatable)
                && s2.send_holds[h2].root_blocks.disjoint(s2.deferred_union())
        by {
            assert(s.send_holds[h2].root_blocks.disjoint(s.allocatable));
            assert(s.send_holds[h2].root_blocks.disjoint(s.deferred_union()));
            assert forall|b: BlockId|
                !(s2.send_holds[h2].root_blocks.contains(b) && #[trigger] not_demoted.contains(b))
            by {
                if s2.send_holds[h2].root_blocks.contains(b) && not_demoted.contains(b) {
                    assert(old_bucket.contains(b));
                    assert(s.held_for_send.contains_key(hold_id) && s.held_for_send[hold_id].contains(b));
                    assert(s.birth_txg[b] <= s.send_holds[h2].hold_txg);
                    assert(s.send_holds[h2].hold_txg < s.held_freeing_txg[b]);
                    if s.birth_txg[b] == s.curr_txg {
                        assert(s.send_holds[h2].hold_txg <= s.durable_txg);
                        assert(false);
                    } else {
                        assert(has_covering_hold_in(rem_holds, s.birth_txg[b], s.held_freeing_txg[b]));
                        assert(to_demote.contains(b));
                        assert(false);
                    }
                }
            };
        };
    };
    assert forall|k: u64, b: BlockId|
        s2.deferred_free.contains_key(k) && #[trigger] s2.deferred_free[k].contains(b)
        implies s2.birth_txg.contains_key(b) && s2.birth_txg[b] <= k && k <= s2.curr_txg
    by {
        if to_defer.contains(b) {
            assert(old_bucket.contains(b));
            assert(s.held_for_send.contains_key(hold_id) && s.held_for_send[hold_id].contains(b));
            if s.deferred_free.contains_key(k) && s.deferred_free[k].contains(b) {
                lemma_map_set_union_contains_iff(s.deferred_free, b);
                assert(false);
            }
            assert(s.held_freeing_txg[b] == k);
        } else {
            assert(s.deferred_free.contains_key(k) && s.deferred_free[k].contains(b));
        }
    };
}

/// Oldest-to-newest revocation step (`FS21` `ReserveExceeded` / `AllocatorPressure`).
pub open spec fn step_revoke_oldest(s: PoolState) -> PoolState {
    match oldest_hold_id(s.send_holds) {
        Some(hid) => step_release_hold_complete(s, hid),
        None => s,
    }
}

pub proof fn lemma_step_revoke_oldest_preserves(s: PoolState)
    requires
        s.wf(),
    ensures
        step_revoke_oldest(s).wf(),
        s.send_holds.dom().len() > 0 ==>
            step_revoke_oldest(s).send_holds.dom().len() == s.send_holds.dom().len() - 1,
        s.send_holds.dom().len() == 0 ==> step_revoke_oldest(s) == s,
        // On-disk partition unchanged; deferred non-durable blocks never drain prematurely!
        step_revoke_oldest(s).free_alloc_tree == s.free_alloc_tree,
        step_revoke_oldest(s).live_reachable == s.live_reachable,
        step_revoke_oldest(s).deadlists == s.deadlists,
{
    lemma_oldest_hold_id_spec(s.send_holds);
    match oldest_hold_id(s.send_holds) {
        Some(hid) => {
            lemma_step_release_hold_complete_preserves(s, hid);
            assert(s.send_holds.remove(hid).dom() =~= s.send_holds.dom().remove(hid));
        },
        None => {},
    }
}

/// Revoking all holds oldest-to-newest (up to `MAX_SEND_HOLDS = 2`) empties
/// `send_holds` and `held_for_send` completely with zero leaked blocks.
pub open spec fn step_revoke_all_oldest_first(s: PoolState) -> PoolState {
    step_revoke_oldest(step_revoke_oldest(s))
}

pub proof fn theorem_revoke_all_oldest_first_empties_holds(s: PoolState)
    requires
        s.wf(),
    ensures
        ({
            let s2 = step_revoke_all_oldest_first(s);
            s2.wf()
                && s2.send_holds.dom().len() == 0
                && s2.held_union() =~= Set::empty()
                && s2.allocatable.union(s2.deferred_union()) =~= s2.free_alloc_tree
                && s2.free_alloc_tree == s.free_alloc_tree
        }),
{
    let s1 = step_revoke_oldest(s);
    lemma_step_revoke_oldest_preserves(s);
    let s2 = step_revoke_oldest(s1);
    lemma_step_revoke_oldest_preserves(s1);
    assert(s2.send_holds.dom().len() == 0);
    assert(s2.held_union() =~= Set::empty()) by {
        assert forall|b: BlockId| !s2.held_union().contains(b) by {
            lemma_map_set_union_contains_iff(s2.held_for_send, b);
            if s2.held_union().contains(b) {
                let hid = choose|hid: u64|
                    #[trigger] s2.held_for_send.contains_key(hid) && s2.held_for_send[hid].contains(b);
                assert(s2.send_holds.contains_key(hid));
                assert(s2.send_holds.dom().contains(hid));
                assert(false);
            }
        };
    };
}

/// Advances durable TXG boundary (modeling successful four-phase `commit_txg`).
pub open spec fn step_commit_txg(s: PoolState) -> PoolState {
    let committed = OnDiskPartition {
        tx_id: s.curr_txg,
        snapshots: s.snapshots,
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
    assert(s2.deadlist_union() =~= s.deadlist_union());
    assert(s2.staged_partition().wf(s2.layout));
    assert(s2.durable_on_disk.wf(s2.layout));
    assert(s2.durable_snapshots_wf());
    assert(s2.roots_safe_wf()) by {
        assert(s2.allocatable.subset_of(s2.free_alloc_tree));
        assert forall|k: u64, b: BlockId|
            s2.deferred_free.contains_key(k) && k <= s2.durable_txg
                && #[trigger] s2.deferred_free[k].contains(b)
            implies !s2.durable_on_disk.live_reachable.contains(b)
                && !s2.durable_on_disk.deadlist_union().contains(b)
        by {
            lemma_map_set_union_contains_iff(s2.deferred_free, b);
            assert(s2.deferred_union().contains(b));
            assert(s2.free_alloc_tree.contains(b));
        };
        assert forall|hid: u64, b: BlockId|
            s2.held_for_send.contains_key(hid) && #[trigger] s2.held_for_send[hid].contains(b)
            implies !s2.durable_on_disk.live_reachable.contains(b)
                && !s2.durable_on_disk.deadlist_union().contains(b)
        by {
            lemma_map_set_union_contains_iff(s2.held_for_send, b);
            assert(s2.held_union().contains(b));
            assert(s2.free_alloc_tree.contains(b));
        };
    };
}

/// Drains every `DeferredFree[k]` bucket with `k <= durable_limit` into `Allocatable`.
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
                && s2.allocatable =~= s.allocatable.union(
                    map_set_union_le(s.deferred_free, durable_limit))
                && (forall|k: u64|
                    #[trigger] s2.deferred_free.contains_key(k) ==> k > durable_limit)
                // Durable live root and deadlists remain unallocatable even after draining!
                && s2.recovery_root_blocks.disjoint(s2.allocatable)
                && s2.durable_on_disk.deadlist_union().disjoint(s2.allocatable)
        }),
{
    let s2 = step_drain_durable(s, durable_limit);
    let drained_blocks = map_set_union_le(s.deferred_free, durable_limit);
    let kept_blocks = map_set_union_gt(s.deferred_free, durable_limit);
    lemma_map_set_drain_le_partition(s.deferred_free, durable_limit);
    assert(s2.deferred_union() =~= kept_blocks);
    assert(s.deferred_union() =~= drained_blocks.union(kept_blocks));
    assert(s2.free_split_wf()) by {
        assert(s2.allocatable.union(kept_blocks).union(s.held_union())
            =~= s.allocatable.union(drained_blocks.union(kept_blocks)).union(s.held_union()));
    };
    assert(s2.roots_safe_wf()) by {
        assert(s.durable_on_disk.live_reachable.disjoint(drained_blocks)
            && s.durable_on_disk.deadlist_union().disjoint(drained_blocks)) by {
            assert forall|b: BlockId|
                !((s.durable_on_disk.live_reachable.contains(b)
                    || s.durable_on_disk.deadlist_union().contains(b))
                    && #[trigger] drained_blocks.contains(b))
            by {
                lemma_map_set_union_le_contains_iff(s.deferred_free, durable_limit, b);
                if (s.durable_on_disk.live_reachable.contains(b)
                    || s.durable_on_disk.deadlist_union().contains(b))
                    && drained_blocks.contains(b)
                {
                    let k = choose|k: u64|
                        #[trigger] s.deferred_free.contains_key(k)
                            && k <= durable_limit
                            && s.deferred_free[k].contains(b);
                    assert(k <= s.durable_txg);
                    assert(false);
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
}

/// Creates a new user snapshot at `durable_txg` pinning `recovery_root_blocks`.
///
/// Scope note: unlike `Pool::create_snapshot` (`txg.rs:643`), which stages the
/// slot until the next commit and permits a dirty open TXG, this abstract step
/// commits the snapshot metadata directly from `at_commit_boundary()`.
pub open spec fn step_create_snapshot(s: PoolState) -> PoolState {
    let snap_txg = s.durable_txg;
    let new_deadlists = s.deadlists.insert(snap_txg, Set::empty());
    let new_snaps = s.snapshots.push(SnapshotInfo {
        snap_txg,
        root_blocks: s.recovery_root_blocks,
    });
    PoolState {
        snapshots: new_snaps,
        durable_on_disk: OnDiskPartition {
            snapshots: new_snaps,
            deadlists: new_deadlists,
            ..s.durable_on_disk
        },
        deadlists: new_deadlists,
        ..s
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
pub proof fn lemma_step_create_snapshot_preserves(s: PoolState)
    requires
        s.at_commit_boundary(),
        s.durable_txg >= 1,
        s.snapshots.len() < MAX_SNAPSHOTS,
        s.snapshots.len() == 0 || s.snapshots[s.snapshots.len() - 1].snap_txg < s.durable_txg,
    ensures
        step_create_snapshot(s).at_commit_boundary(),
        step_create_snapshot(s).latest_snap_txg() == Some(s.durable_txg),
{
    let s2 = step_create_snapshot(s);
    let snap_txg = s.durable_txg;
    assert(!s.deadlists.contains_key(snap_txg)) by {
        if s.deadlists.contains_key(snap_txg) {
            let j = choose|j: int| 0 <= j < s.snapshots.len()
                && (#[trigger] s.snapshots[j]).snap_txg == snap_txg;
            let last = s.snapshots.len() - 1;
            if j < last {
                assert(s.snapshots[j].snap_txg < s.snapshots[last].snap_txg);
            }
            assert(false);
        }
    };
    assert(s2.deadlist_union() =~= s.deadlist_union()) by {
        assert forall|x: BlockId|
            #![trigger s2.deadlist_union().contains(x)]
            s2.deadlist_union().contains(x) == s.deadlist_union().contains(x)
        by {
            lemma_map_set_union_contains_iff(s2.deadlists, x);
            lemma_map_set_union_contains_iff(s.deadlists, x);
            if s2.deadlist_union().contains(x) {
                let k = choose|k: u64| #[trigger] s2.deadlists.contains_key(k) && s2.deadlists[k].contains(x);
                assert(k != snap_txg);
                assert(s.deadlists.contains_key(k) && s.deadlists[k].contains(x));
            }
            if s.deadlist_union().contains(x) {
                let k = choose|k: u64| #[trigger] s.deadlists.contains_key(k) && s.deadlists[k].contains(x);
                assert(k != snap_txg);
                assert(s2.deadlists.contains_key(k) && s2.deadlists[k].contains(x));
            }
        };
    };
    assert(s2.durable_on_disk.deadlist_union() =~= s.durable_on_disk.deadlist_union());
    assert(map_sets_pairwise_disjoint(s2.deadlists));
    assert(s2.snapshots_wf()) by {
        assert forall|i: int, j: int|
            0 <= i && i < j && j < s2.snapshots.len()
            implies (#[trigger] s2.snapshots[i]).snap_txg
                < (#[trigger] s2.snapshots[j]).snap_txg
        by {
            if j == s.snapshots.len() {
                let last = s.snapshots.len() - 1;
                if i < last {
                    assert(s.snapshots[i].snap_txg < s.snapshots[last].snap_txg);
                }
            } else {
                assert(s2.snapshots[i] == s.snapshots[i]);
                assert(s2.snapshots[j] == s.snapshots[j]);
            }
        };
        assert forall|k: u64| #[trigger] s2.deadlists.contains_key(k)
            implies exists|j: int| 0 <= j < s2.snapshots.len()
                && (#[trigger] s2.snapshots[j]).snap_txg == k
        by {
            if k == snap_txg {
                assert(s2.snapshots[s.snapshots.len() as int].snap_txg == snap_txg);
            } else {
                assert(s.deadlists.contains_key(k));
                let j = choose|j: int| 0 <= j < s.snapshots.len()
                    && (#[trigger] s.snapshots[j]).snap_txg == k;
                assert(s2.snapshots[j].snap_txg == k);
            }
        };
        assert forall|j: int| 0 <= j < s2.snapshots.len()
            implies (#[trigger] s2.snapshots[j]).root_blocks.disjoint(s2.free_alloc_tree)
                && s2.snapshots[j].root_blocks.subset_of(
                    s2.live_reachable.union(deadlist_union_from(s2.deadlists, s2.snapshots, j))
                )
        by {
            if j == s.snapshots.len() {
                assert(s2.snapshots[j].root_blocks =~= s.live_reachable);
                assert(s.live_reachable.disjoint(s.free_alloc_tree));
            } else {
                assert(s2.snapshots[j] == s.snapshots[j]);
                assert(s.snapshots[j].root_blocks.subset_of(
                    s.live_reachable.union(deadlist_union_from(s.deadlists, s.snapshots, j))
                ));
                assert forall|x: BlockId| #[trigger] s2.snapshots[j].root_blocks.contains(x)
                    implies s2.live_reachable.union(
                        deadlist_union_from(s2.deadlists, s2.snapshots, j)
                    ).contains(x)
                by {
                    lemma_deadlist_union_from_contains_iff(s.deadlists, s.snapshots, j, x);
                    lemma_deadlist_union_from_contains_iff(s2.deadlists, s2.snapshots, j, x);
                    if !s.live_reachable.contains(x) {
                        let m = choose|m: int|
                            j <= m && m < s.snapshots.len()
                                && s.deadlists.contains_key(#[trigger] s.snapshots[m].snap_txg)
                                && s.deadlists[s.snapshots[m].snap_txg].contains(x);
                        assert(j <= m && m < s2.snapshots.len());
                        assert(s2.deadlists[s2.snapshots[m].snap_txg].contains(x));
                    }
                };
            }
        };
    };
    assert(s2.durable_snapshots_wf()) by {
        assert(s2.durable_on_disk.snapshots == s2.snapshots);
        assert(s2.durable_on_disk.deadlists == s2.deadlists);
        assert(s2.durable_on_disk.live_reachable =~= s2.live_reachable);
        assert(s2.durable_on_disk.free_alloc_tree =~= s2.free_alloc_tree);
    };
}

/// Registers an active volatile send hold `hold_id` pinning `recovery_root_blocks` at `durable_txg`.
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
        s.durable_txg >= 1,
        !s.send_holds.contains_key(hold_id),
        s.send_holds.dom().len() < MAX_SEND_HOLDS,
    ensures
        step_create_send_hold(s, hold_id).wf(),
        step_create_send_hold(s, hold_id).send_holds.contains_key(hold_id),
{
    let s2 = step_create_send_hold(s, hold_id);
    assert(s2.send_holds.dom() =~= s.send_holds.dom().insert(hold_id));
    assert(s2.roots_safe_wf()) by {
        assert(s.recovery_root_blocks.disjoint(s.free_alloc_tree));
        assert(s.deferred_union().subset_of(s.free_alloc_tree));
        assert forall|hid: u64, b: BlockId|
            s2.held_for_send.contains_key(hid) && #[trigger] s2.held_for_send[hid].contains(b)
            implies !s2.send_holds[hold_id].root_blocks.contains(b)
        by {
            lemma_map_set_union_contains_iff(s.held_for_send, b);
            assert(s.held_union().contains(b));
            assert(s.free_alloc_tree.contains(b));
        };
    };
}

/// Stutter / rollback identity step modeling failed commit or snapshot deletion
/// rollback on the abstract state (`txg.rs:1390`).
pub open spec fn step_rollback_all(s: PoolState) -> PoolState {
    s
}

/// Guest restart / reopen (`SendHoldTable::drop_all` + `PoolAllocator::load_from_disk`, §6.3 step 5).
///
/// Reverts any staged uncommitted open-TXG changes (including uncommitted
/// snapshot deletions!) to `durable_on_disk`, drops all volatile `send_holds`,
/// `held_for_send`, and `deferred_free`, and returns **100%** of durable
/// `free_alloc_tree` blocks into `Allocatable` with zero permanent leaks.
pub open spec fn step_restart(s: PoolState) -> PoolState {
    PoolState {
        layout: s.layout,
        durable_txg: s.durable_txg,
        curr_txg: (s.durable_txg + 1) as u64,
        snapshots: s.durable_on_disk.snapshots,
        durable_on_disk: s.durable_on_disk,
        live_reachable: s.durable_on_disk.live_reachable,
        deadlists: s.durable_on_disk.deadlists,
        free_alloc_tree: s.durable_on_disk.free_alloc_tree,
        allocatable: s.durable_on_disk.free_alloc_tree,
        deferred_free: Map::empty(),
        held_for_send: Map::empty(),
        held_freeing_txg: Map::empty(),
        birth_txg: s.birth_txg,
        recovery_root_blocks: s.durable_on_disk.live_reachable,
        send_holds: Map::empty(),
    }
}

/// Theorem 3: Restart from **ANY** `wf()` state (including mid-TXG with dirty
/// writes, uncommitted snapshot deletions, live holds, and deferred queues)
/// recovers `durable_on_disk` (including its durable snapshot table and
/// deadlists), drops all volatile holds & deferred queues, and returns 100% of
/// durable `on_disk_free` blocks into `Allocatable` (zero permanent leaks).
pub proof fn theorem_restart_reclaims_all_free_zero_leaks(s: PoolState)
    requires
        s.wf(),
    ensures
        ({
            let s2 = step_restart(s);
            s2.at_commit_boundary()
                && s2.snapshots == s.durable_on_disk.snapshots
                && s2.deadlists == s.durable_on_disk.deadlists
                && s2.send_holds.dom().len() == 0
                && s2.held_union() =~= Set::empty()
                && s2.deferred_union() =~= Set::empty()
                && s2.allocatable =~= s2.free_alloc_tree
                && s2.live_reachable.len() + s2.deadlist_union().len() + s2.allocatable.len()
                    == s2.layout.data_blocks_count()
        }),
{
    let s2 = step_restart(s);
    assert(s2.deferred_union() =~= Set::empty());
    assert(s2.held_union() =~= Set::empty());
    assert(s2.snapshots_wf()) by {
        assert(s.durable_snapshots_wf());
    };
    assert(s2.durable_snapshots_wf());
    assert(s2.roots_safe_wf());
    assert(s2.at_commit_boundary());
    theorem_exact_block_conservation(s2);
}

// ---------------------------------------------------------------------------
// Order-sensitive hold demotion theorem (P2-5)
// ---------------------------------------------------------------------------

/// Theorem 4 (order-sensitive demotion): when `old_hold` is released, any block
/// `b ∈ held_for_send[old_hold]` that demotes to a remaining active hold `h2`
/// satisfies the cover window `birth_txg[b] <= h2.hold_txg < held_freeing_txg[b]`.
/// Moreover, whenever `old_hold` was the newest covering hold for `b` (as
/// maintained by `step_release_live_block` and `step_delete_snapshot`), `h2` is
/// **strictly older** than `old_hold` — blocks can never jump forward!
pub proof fn theorem_demotion_strictly_older_hold(
    s: PoolState,
    old_hold: u64,
    h2: u64,
    b: BlockId,
)
    requires
        s.wf(),
        s.send_holds.contains_key(old_hold),
        s.held_for_send.contains_key(old_hold),
        s.held_for_send[old_hold].contains(b),
        s.newest_covering_hold(s.birth_txg[b], s.held_freeing_txg[b]) == Some(old_hold),
        step_release_hold_complete(s, old_hold).held_for_send.contains_key(h2),
        step_release_hold_complete(s, old_hold).held_for_send[h2].contains(b),
    ensures
        s.send_holds.contains_key(h2),
        h2 != old_hold,
        s.birth_txg[b] <= s.send_holds[h2].hold_txg,
        s.send_holds[h2].hold_txg < s.held_freeing_txg[b],
        hold_is_newer(s.send_holds, old_hold, h2),
{
    lemma_step_release_hold_complete_preserves(s, old_hold);
    let s2 = step_release_hold_complete(s, old_hold);
    let rem_holds = s.send_holds.remove(old_hold);
    let h_removed = s.held_for_send.remove(old_hold);
    let to_demote = s.held_for_send[old_hold].filter(|x: BlockId|
        s.birth_txg[x] != s.curr_txg
            && has_covering_hold_in(rem_holds, s.birth_txg[x], s.held_freeing_txg[x]));
    assert(s.send_holds.contains_key(h2) && h2 != old_hold);
    assert(s2.held_for_send == held_insert_by_newest(
        h_removed, rem_holds, s.birth_txg, to_demote, s.held_freeing_txg,
    ));
    // Because `s.held_for_send` is pairwise disjoint and `old_hold` holds `b`,
    // `h_removed` cannot already contain `b`.
    assert(!h_removed.contains_key(h2) || !h_removed[h2].contains(b));
    assert(to_demote.contains(b));
    assert(newest_covering_hold_in(rem_holds, s.birth_txg[b], s.held_freeing_txg[b]) == Some(h2));
    lemma_newest_covering_hold_iff(rem_holds, s.birth_txg[b], s.held_freeing_txg[b]);
    assert(s.birth_txg[b] <= s.send_holds[h2].hold_txg);
    assert(s.send_holds[h2].hold_txg < s.held_freeing_txg[b]);
    lemma_newest_covering_hold_iff(s.send_holds, s.birth_txg[b], s.held_freeing_txg[b]);
    assert(hold_is_newer(s.send_holds, old_hold, h2));
}

// ---------------------------------------------------------------------------
// Unified state machine (`Step`, `next`, `reachable`) & inductive closure
// ---------------------------------------------------------------------------

pub enum Step {
    Alloc(BlockId),
    SameTxgFree(BlockId),
    OverwriteToDeadlist { b: BlockId, snap_txg: Txg },
    ReleaseLiveBlock { b: BlockId, freeing_txg: Txg, snap_gated: bool },
    DeleteSnapshot(int),
    ReleaseHold(u64),
    RevokeOldest,
    CommitTxg,
    DrainDurable(Txg),
    CreateSnapshot,
    CreateSendHold(u64),
    Restart,
    RollbackAll,
}

pub open spec fn step_enabled(s: PoolState, step: Step) -> bool {
    match step {
        Step::Alloc(b) => s.allocatable.contains(b),
        Step::SameTxgFree(b) => s.live_reachable.contains(b) && s.birth_txg[b] == s.curr_txg,
        Step::OverwriteToDeadlist { b, snap_txg } =>
            s.live_reachable.contains(b)
                && s.latest_snap_txg() == Some(snap_txg)
                && s.birth_txg[b] <= snap_txg,
        Step::ReleaseLiveBlock { b, freeing_txg, snap_gated } =>
            s.live_reachable.contains(b)
                && s.birth_txg[b] <= freeing_txg
                && freeing_txg <= s.curr_txg
                && (!snap_gated ==> forall|j: int|
                    0 <= j < s.snapshots.len()
                        ==> !(#[trigger] s.snapshots[j]).root_blocks.contains(b))
                && (freeing_txg <= s.durable_txg ==> !s.recovery_root_blocks.contains(b)
                    && !s.durable_on_disk.deadlist_union().contains(b))
                && (forall|h2: u64|
                    #[trigger] s.send_holds.contains_key(h2)
                        && s.send_holds[h2].hold_txg >= freeing_txg
                    ==> !s.send_holds[h2].root_blocks.contains(b)),
        Step::DeleteSnapshot(idx) => 0 <= idx < s.snapshots.len(),
        Step::ReleaseHold(hid) => s.send_holds.contains_key(hid),
        Step::RevokeOldest => true,
        Step::CommitTxg => s.curr_txg < u64::MAX,
        Step::DrainDurable(limit) => limit <= s.durable_txg,
        Step::CreateSnapshot =>
            s.at_commit_boundary()
                && s.durable_txg >= 1
                && s.snapshots.len() < MAX_SNAPSHOTS
                && (s.snapshots.len() == 0
                    || s.snapshots[s.snapshots.len() - 1].snap_txg < s.durable_txg),
        Step::CreateSendHold(hid) =>
            s.at_commit_boundary()
                && s.durable_txg >= 1
                && !s.send_holds.contains_key(hid)
                && s.send_holds.dom().len() < MAX_SEND_HOLDS,
        Step::Restart => true,
        Step::RollbackAll => true,
    }
}

pub open spec fn step_apply(s: PoolState, step: Step) -> PoolState {
    match step {
        Step::Alloc(b) => step_alloc(s, b),
        Step::SameTxgFree(b) => step_same_txg_free(s, b),
        Step::OverwriteToDeadlist { b, snap_txg } => step_overwrite_to_deadlist(s, b, snap_txg),
        Step::ReleaseLiveBlock { b, freeing_txg, snap_gated } =>
            step_release_live_block(s, b, freeing_txg, snap_gated),
        Step::DeleteSnapshot(idx) => step_delete_snapshot(s, idx),
        Step::ReleaseHold(hid) => step_release_hold_complete(s, hid),
        Step::RevokeOldest => step_revoke_oldest(s),
        Step::CommitTxg => step_commit_txg(s),
        Step::DrainDurable(limit) => step_drain_durable(s, limit),
        Step::CreateSnapshot => step_create_snapshot(s),
        Step::CreateSendHold(hid) => step_create_send_hold(s, hid),
        Step::Restart => step_restart(s),
        Step::RollbackAll => step_rollback_all(s),
    }
}

pub open spec fn next(s: PoolState, s2: PoolState) -> bool {
    exists|step: Step| #[trigger] step_enabled(s, step) && s2 == step_apply(s, step)
}

pub open spec fn reachable_in(layout: PoolLayout, s: PoolState, n: nat) -> bool
    decreases n,
{
    if n == 0 {
        s == step_init_empty(layout)
    } else {
        exists|prev: PoolState|
            reachable_in(layout, prev, (n - 1) as nat) && #[trigger] next(prev, s)
    }
}

pub open spec fn reachable(layout: PoolLayout, s: PoolState) -> bool {
    exists|n: nat| #[trigger] reachable_in(layout, s, n)
}

pub proof fn lemma_step_preserves_wf(s: PoolState, step: Step)
    requires
        s.wf(),
        step_enabled(s, step),
    ensures
        step_apply(s, step).wf(),
        step_apply(s, step).layout == s.layout,
{
    match step {
        Step::Alloc(b) => lemma_step_alloc_preserves(s, b),
        Step::SameTxgFree(b) => lemma_step_same_txg_free_preserves(s, b),
        Step::OverwriteToDeadlist { b, snap_txg } =>
            lemma_step_overwrite_to_deadlist_preserves(s, b, snap_txg),
        Step::ReleaseLiveBlock { b, freeing_txg, snap_gated } =>
            lemma_step_release_live_block_preserves(s, b, freeing_txg, snap_gated),
        Step::DeleteSnapshot(idx) => lemma_step_delete_snapshot_preserves(s, idx),
        Step::ReleaseHold(hid) => lemma_step_release_hold_complete_preserves(s, hid),
        Step::RevokeOldest => lemma_step_revoke_oldest_preserves(s),
        Step::CommitTxg => lemma_step_commit_txg_preserves(s),
        Step::DrainDurable(limit) => lemma_step_drain_durable_preserves(s, limit),
        Step::CreateSnapshot => lemma_step_create_snapshot_preserves(s),
        Step::CreateSendHold(hid) => lemma_step_create_send_hold_preserves(s, hid),
        Step::Restart => theorem_restart_reclaims_all_free_zero_leaks(s),
        Step::RollbackAll => {},
    }
}

pub proof fn lemma_next_preserves_wf(s: PoolState, s2: PoolState)
    requires
        s.wf(),
        next(s, s2),
    ensures
        s2.wf(),
        s2.layout == s.layout,
{
    let step = choose|step: Step| #[trigger] step_enabled(s, step) && s2 == step_apply(s, step);
    lemma_step_preserves_wf(s, step);
}

pub proof fn lemma_reachable_in_step(layout: PoolLayout, s: PoolState, n: nat, step: Step)
    requires
        reachable_in(layout, s, n),
        step_enabled(s, step),
    ensures
        reachable_in(layout, step_apply(s, step), n + 1),
{
    let s2 = step_apply(s, step);
    assert(next(s, s2));
    assert(reachable_in(layout, s, ((n + 1) - 1) as nat));
    assert(reachable_in(layout, s2, n + 1));
}

pub proof fn lemma_reachable_step(layout: PoolLayout, s: PoolState, step: Step)
    requires
        reachable(layout, s),
        step_enabled(s, step),
    ensures
        reachable(layout, step_apply(s, step)),
{
    let n = choose|n: nat| #[trigger] reachable_in(layout, s, n);
    lemma_reachable_in_step(layout, s, n, step);
    assert(reachable_in(layout, step_apply(s, step), n + 1));
}

pub proof fn lemma_reachable_in_wf(layout: PoolLayout, s: PoolState, n: nat)
    requires
        layout.wf(),
        reachable_in(layout, s, n),
    ensures
        s.wf(),
        s.layout == layout,
    decreases n,
{
    if n == 0 {
        lemma_init_empty_wf(layout);
    } else {
        let prev = choose|prev: PoolState|
            reachable_in(layout, prev, (n - 1) as nat) && #[trigger] next(prev, s);
        lemma_reachable_in_wf(layout, prev, (n - 1) as nat);
        lemma_next_preserves_wf(prev, s);
    }
}

pub proof fn lemma_reachable_wf(layout: PoolLayout, s: PoolState)
    requires
        layout.wf(),
        reachable(layout, s),
    ensures
        s.wf(),
        s.layout == layout,
{
    let n = choose|n: nat| #[trigger] reachable_in(layout, s, n);
    lemma_reachable_in_wf(layout, s, n);
}

/// Reachable-state conservation corollary.
pub proof fn theorem_reachable_exact_conservation(layout: PoolLayout, s: PoolState)
    requires
        layout.wf(),
        reachable(layout, s),
    ensures
        s.live_reachable.len() + s.deadlist_union().len()
            + s.allocatable.len() + s.deferred_union().len() + s.held_union().len()
            == layout.data_blocks_count(),
{
    lemma_reachable_wf(layout, s);
    theorem_exact_block_conservation(s);
}

/// Reachable-state non-reuse corollary (durable live, durable deadlists,
/// durable snapshots, working snapshots, and active send holds).
pub proof fn theorem_reachable_no_premature_reuse(layout: PoolLayout, s: PoolState, b: BlockId)
    requires
        layout.wf(),
        reachable(layout, s),
    ensures
        s.recovery_root_blocks.contains(b) ==> !s.allocatable.contains(b),
        s.durable_on_disk.deadlist_union().contains(b) ==> !s.allocatable.contains(b),
        forall|j: int|
            0 <= j && j < s.durable_on_disk.snapshots.len()
                && (#[trigger] s.durable_on_disk.snapshots[j]).root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
        forall|j: int|
            0 <= j && j < s.snapshots.len()
                && (#[trigger] s.snapshots[j]).root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
        forall|hid: u64|
            #[trigger] s.send_holds.contains_key(hid)
                && s.send_holds[hid].root_blocks.contains(b)
            ==> !s.allocatable.contains(b),
{
    lemma_reachable_wf(layout, s);
    theorem_no_premature_reuse(s, b);
}

// ---------------------------------------------------------------------------
// Iterated `Step::CommitTxg` helper (keeps witnesses purely inside `Step`)
// ---------------------------------------------------------------------------

pub open spec fn iterate_commit(s: PoolState, n: nat) -> PoolState
    decreases n,
{
    if n == 0 {
        s
    } else {
        step_commit_txg(iterate_commit(s, (n - 1) as nat))
    }
}

pub proof fn lemma_iterate_commit_reachable(layout: PoolLayout, s: PoolState, n: nat)
    requires
        layout.wf(),
        reachable(layout, s),
        s.curr_txg as nat + n <= u64::MAX as nat,
    ensures
        ({
            let s2 = iterate_commit(s, n);
            reachable(layout, s2)
                && s2.wf()
                && (n > 0 ==> s2.at_commit_boundary())
                && s2.durable_txg == (if n == 0 { s.durable_txg } else { (s.curr_txg as nat + n - 1) as u64 })
                && s2.curr_txg == (s.curr_txg as nat + n) as u64
                && s2.layout == s.layout
                && s2.snapshots == s.snapshots
                && s2.live_reachable == s.live_reachable
                && s2.deadlists == s.deadlists
                && s2.free_alloc_tree == s.free_alloc_tree
                && s2.allocatable == s.allocatable
                && s2.deferred_free == s.deferred_free
                && s2.held_for_send == s.held_for_send
                && s2.held_freeing_txg == s.held_freeing_txg
                && s2.birth_txg == s.birth_txg
                && s2.send_holds == s.send_holds
        }),
    decreases n,
{
    if n == 0 {
        lemma_reachable_wf(layout, s);
    } else {
        lemma_iterate_commit_reachable(layout, s, (n - 1) as nat);
        let prev = iterate_commit(s, (n - 1) as nat);
        assert(step_enabled(prev, Step::CommitTxg));
        lemma_reachable_step(layout, prev, Step::CommitTxg);
        lemma_step_commit_txg_preserves(prev);
    }
}

// ---------------------------------------------------------------------------
// Non-vacuity witnesses
// ---------------------------------------------------------------------------

/// Witness (a): Exact §6.2 Draft v4 counterexample TXG `90 -> 95 -> 100 -> 105 -> 106`.
#[verifier::spinoff_prover]
pub proof fn witness_draft_v4_counterexample_90_95_100_105_106()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_del: PoolState, s_rel: PoolState|
                #[trigger] reachable(layout, s_del)
                    && s_del.at_commit_boundary()
                    && s_del.held_for_send[1u64].contains(2080u64)
                    && s_del.send_holds[1u64].root_blocks.contains(2080u64)
                    && !s_del.allocatable.contains(2080u64)
                    && !s_del.deferred_union().contains(2080u64)
                    && #[trigger] reachable(layout, s_rel)
                    && s_rel.wf()
                    && s_rel.allocatable.contains(2080u64)
                    && s_rel.held_union() =~= Set::empty()
                    && s_rel.allocatable =~= s_rel.layout.data_region()
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let bp_90: BlockId = 2080;
    lemma_data_region_contains_iff(layout, bp_90);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);

    // Advance via iterated Step::CommitTxg to durable 89 / curr 90, allocate bp_90, commit TXG 90.
    let s1 = iterate_commit(s0, 89);
    lemma_iterate_commit_reachable(layout, s0, 89);
    let s2 = step_alloc(s1, bp_90);
    assert(step_enabled(s1, Step::Alloc(bp_90)));
    lemma_reachable_step(layout, s1, Step::Alloc(bp_90));
    lemma_step_alloc_preserves(s1, bp_90);
    let s3 = step_commit_txg(s2);
    assert(step_enabled(s2, Step::CommitTxg));
    lemma_reachable_step(layout, s2, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s2);

    // TXG 95: create send hold H_95 (hold_id = 1).
    let s4 = iterate_commit(s3, 5);
    lemma_iterate_commit_reachable(layout, s3, 5);
    let s5 = step_create_send_hold(s4, 1);
    assert(step_enabled(s4, Step::CreateSendHold(1)));
    lemma_reachable_step(layout, s4, Step::CreateSendHold(1));
    lemma_step_create_send_hold_preserves(s4, 1);

    // TXG 100: create snapshot S_100.
    let s6 = iterate_commit(s5, 5);
    lemma_iterate_commit_reachable(layout, s5, 5);
    let s7 = step_create_snapshot(s6);
    assert(step_enabled(s6, Step::CreateSnapshot));
    lemma_reachable_step(layout, s6, Step::CreateSnapshot);
    lemma_step_create_snapshot_preserves(s6);

    // TXG 105: overwrite bp_90 (Rule 1 -> Deadlist[S_100]), commit TXG 105.
    let s8 = iterate_commit(s7, 4);
    lemma_iterate_commit_reachable(layout, s7, 4);
    let s9 = step_release_live_block(s8, bp_90, 105, true);
    assert(step_enabled(s8, Step::ReleaseLiveBlock { b: bp_90, freeing_txg: 105, snap_gated: true }));
    lemma_reachable_step(layout, s8, Step::ReleaseLiveBlock { b: bp_90, freeing_txg: 105, snap_gated: true });
    lemma_step_release_live_block_preserves(s8, bp_90, 105, true);
    let s10 = step_commit_txg(s9);
    assert(step_enabled(s9, Step::CommitTxg));
    lemma_reachable_step(layout, s9, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s9);
    assert(s10.deadlists[100u64].contains(bp_90));
    assert(s10.durable_txg == 105 && s10.curr_txg == 106);

    // TXG 106: delete S_100 (Rule 2 -> HeldForSend[H_95] because 90 <= 95 < 106!).
    assert(s10.has_covering_hold(s10.birth_txg[bp_90], 106)) by {
        assert(s10.send_holds.contains_key(1u64));
        assert(s10.send_holds[1u64].hold_txg == 95);
    };
    let s11 = step_delete_snapshot(s10, 0);
    assert(step_enabled(s10, Step::DeleteSnapshot(0)));
    lemma_reachable_step(layout, s10, Step::DeleteSnapshot(0));
    lemma_step_delete_snapshot_preserves(s10, 0);
    let s12 = step_commit_txg(s11);
    assert(step_enabled(s11, Step::CommitTxg));
    lemma_reachable_step(layout, s11, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s11);
    let s_del = step_drain_durable(s12, 106);
    assert(step_enabled(s12, Step::DrainDurable(106)));
    lemma_reachable_step(layout, s12, Step::DrainDurable(106));
    lemma_step_drain_durable_preserves(s12, 106);

    theorem_exact_block_conservation(s_del);
    theorem_no_premature_reuse(s_del, bp_90);
    assert(s_del.held_union().contains(bp_90));
    lemma_map_set_union_contains_iff(s_del.held_for_send, bp_90);
    assert(s_del.send_holds.contains_key(1u64));
    assert(s_del.held_for_send.contains_key(1u64)) by {
        let hid = choose|hid: u64|
            #[trigger] s_del.held_for_send.contains_key(hid) && s_del.held_for_send[hid].contains(bp_90);
        assert(s_del.send_holds.contains_key(hid));
        assert(hid == 1u64);
    };
    assert(s_del.held_for_send[1u64].contains(bp_90));
    assert(s_del.send_holds[1u64].root_blocks.contains(bp_90));
    assert(!s_del.allocatable.contains(bp_90));
    assert(!s_del.deferred_union().contains(bp_90));

    // Release H_95: since freeing_txg == 106 <= durable_txg == 106, bp_90 drains immediately!
    let s_rel = step_release_hold_complete(s_del, 1);
    assert(step_enabled(s_del, Step::ReleaseHold(1)));
    lemma_reachable_step(layout, s_del, Step::ReleaseHold(1));
    lemma_step_release_hold_complete_preserves(s_del, 1);
    assert(s_rel.allocatable.contains(bp_90));
    assert(s_rel.held_union() =~= Set::empty());
    assert(s_rel.live_reachable =~= Set::empty());
    assert(s_rel.deadlist_union() =~= Set::empty());
    assert(s_rel.deferred_union() =~= Set::empty());
    assert(s_rel.allocatable =~= s_rel.layout.data_region());
}

/// Witness (b1): Draft v5 §6.2 line 616 overlapping hold skip-forward check.
#[verifier::spinoff_prover]
pub proof fn witness_overlapping_hold_skips_newer_hold()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_rel: PoolState|
                #[trigger] reachable(layout, s_rel)
                    && s_rel.wf()
                    && s_rel.send_holds.contains_key(2u64)
                    && s_rel.allocatable.contains(2080u64)
                    && !s_rel.held_union().contains(2080u64)
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let bp_90: BlockId = 2080;
    lemma_data_region_contains_iff(layout, bp_90);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);
    let s1 = iterate_commit(s0, 89);
    lemma_iterate_commit_reachable(layout, s0, 89);
    let s2 = step_alloc(s1, bp_90);
    assert(step_enabled(s1, Step::Alloc(bp_90)));
    lemma_reachable_step(layout, s1, Step::Alloc(bp_90));
    lemma_step_alloc_preserves(s1, bp_90);
    let s3 = step_commit_txg(s2);
    assert(step_enabled(s2, Step::CommitTxg));
    lemma_reachable_step(layout, s2, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s2);

    // H_95 (hold_id = 1)
    let s4 = iterate_commit(s3, 5);
    lemma_iterate_commit_reachable(layout, s3, 5);
    let s5 = step_create_send_hold(s4, 1);
    assert(step_enabled(s4, Step::CreateSendHold(1)));
    lemma_reachable_step(layout, s4, Step::CreateSendHold(1));
    lemma_step_create_send_hold_preserves(s4, 1);

    // Overwrite bp_90 at TXG 105 -> HeldForSend[H_95] with freeing_txg = 105
    let s6 = iterate_commit(s5, 9);
    lemma_iterate_commit_reachable(layout, s5, 9);
    let s7 = step_release_live_block(s6, bp_90, 105, true);
    assert(step_enabled(s6, Step::ReleaseLiveBlock { b: bp_90, freeing_txg: 105, snap_gated: true }));
    lemma_reachable_step(layout, s6, Step::ReleaseLiveBlock { b: bp_90, freeing_txg: 105, snap_gated: true });
    lemma_step_release_live_block_preserves(s6, bp_90, 105, true);
    let s8 = step_commit_txg(s7);
    assert(step_enabled(s7, Step::CommitTxg));
    lemma_reachable_step(layout, s7, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s7);
    assert(s8.held_for_send.contains_key(1u64) && s8.held_for_send[1u64].contains(bp_90));
    assert(s8.held_freeing_txg[bp_90] == 105);

    // H_106 (hold_id = 2) created at TXG 106
    let s9 = iterate_commit(s8, 1);
    lemma_iterate_commit_reachable(layout, s8, 1);
    let s10 = step_create_send_hold(s9, 2);
    assert(step_enabled(s9, Step::CreateSendHold(2)));
    lemma_reachable_step(layout, s9, Step::CreateSendHold(2));
    lemma_step_create_send_hold_preserves(s9, 2);

    // Release H_95: H_106 does NOT cover (90, 105) because 106 >= 105!
    assert(!has_covering_hold_in(s10.send_holds.remove(1), s10.birth_txg[bp_90], 105)) by {
        assert forall|hid: u64| #[trigger] s10.send_holds.remove(1).contains_key(hid)
            implies !(s10.birth_txg[bp_90] <= s10.send_holds.remove(1)[hid].hold_txg
                && s10.send_holds.remove(1)[hid].hold_txg < 105)
        by {
            assert(hid == 2u64);
            assert(s10.send_holds.remove(1)[2u64].hold_txg == 106);
        };
    };
    let s_rel = step_release_hold_complete(s10, 1);
    assert(step_enabled(s10, Step::ReleaseHold(1)));
    lemma_reachable_step(layout, s10, Step::ReleaseHold(1));
    lemma_step_release_hold_complete_preserves(s10, 1);
    assert(s_rel.allocatable.contains(bp_90));
    assert(!s_rel.held_union().contains(bp_90));
}

/// Witness (b2): Overlapping hold release + demotion (two active holds `H_90` + `H_95`).
#[verifier::spinoff_prover]
pub proof fn witness_overlapping_hold_demotion_and_revoke()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_mid: PoolState, s_end: PoolState|
                #[trigger] reachable(layout, s_mid)
                    && s_mid.wf()
                    && s_mid.held_for_send[1u64].contains(2080u64)
                    && !s_mid.allocatable.contains(2080u64)
                    && #[trigger] reachable(layout, s_end)
                    && s_end.wf()
                    && s_end.allocatable.contains(2080u64)
                    && s_end.held_union() =~= Set::empty()
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let bp_80: BlockId = 2080;
    lemma_data_region_contains_iff(layout, bp_80);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);
    let s1 = iterate_commit(s0, 79);
    lemma_iterate_commit_reachable(layout, s0, 79);
    let s2 = step_alloc(s1, bp_80);
    assert(step_enabled(s1, Step::Alloc(bp_80)));
    lemma_reachable_step(layout, s1, Step::Alloc(bp_80));
    lemma_step_alloc_preserves(s1, bp_80);
    let s3 = step_commit_txg(s2);
    assert(step_enabled(s2, Step::CommitTxg));
    lemma_reachable_step(layout, s2, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s2);

    // H_90 (id 1) and H_95 (id 2)
    let s4 = iterate_commit(s3, 10);
    lemma_iterate_commit_reachable(layout, s3, 10);
    let s5 = step_create_send_hold(s4, 1);
    assert(step_enabled(s4, Step::CreateSendHold(1)));
    lemma_reachable_step(layout, s4, Step::CreateSendHold(1));
    lemma_step_create_send_hold_preserves(s4, 1);
    let s6 = iterate_commit(s5, 5);
    lemma_iterate_commit_reachable(layout, s5, 5);
    let s7 = step_create_send_hold(s6, 2);
    assert(step_enabled(s6, Step::CreateSendHold(2)));
    lemma_reachable_step(layout, s6, Step::CreateSendHold(2));
    lemma_step_create_send_hold_preserves(s6, 2);

    // Overwrite at TXG 100 -> goes to newest covering hold H_95 (id 2)
    let s8 = iterate_commit(s7, 4);
    lemma_iterate_commit_reachable(layout, s7, 4);
    assert(s8.send_holds.contains_key(1u64) && s8.send_holds[1u64].hold_txg == 90);
    assert(s8.send_holds.contains_key(2u64) && s8.send_holds[2u64].hold_txg == 95);
    assert(has_covering_hold_in(s8.send_holds, s8.birth_txg[bp_80], 100));
    lemma_newest_covering_hold_iff(s8.send_holds, s8.birth_txg[bp_80], 100);
    let best = newest_covering_hold_in(s8.send_holds, s8.birth_txg[bp_80], 100).unwrap();
    assert(best == 2u64) by {
        assert(s8.send_holds.contains_key(best));
        assert(best == 1u64 || best == 2u64);
        if best == 1u64 {
            assert(hold_is_newer(s8.send_holds, 1u64, 2u64));
            assert(false);
        }
    };
    let s9 = step_release_live_block(s8, bp_80, 100, true);
    assert(step_enabled(s8, Step::ReleaseLiveBlock { b: bp_80, freeing_txg: 100, snap_gated: true }));
    lemma_reachable_step(layout, s8, Step::ReleaseLiveBlock { b: bp_80, freeing_txg: 100, snap_gated: true });
    lemma_step_release_live_block_preserves(s8, bp_80, 100, true);
    let s10 = step_commit_txg(s9);
    assert(step_enabled(s9, Step::CommitTxg));
    lemma_reachable_step(layout, s9, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s9);
    assert(s10.held_for_send.contains_key(2u64) && s10.held_for_send[2u64].contains(bp_80));

    // Release H_95 (id 2): strictly demotes bp_80 to older hold H_90 (id 1)!
    assert(has_covering_hold_in(s10.send_holds.remove(2), s10.birth_txg[bp_80], 100)) by {
        assert(s10.send_holds.remove(2).contains_key(1u64));
    };
    let s_mid = step_release_hold_complete(s10, 2);
    assert(step_enabled(s10, Step::ReleaseHold(2)));
    lemma_reachable_step(layout, s10, Step::ReleaseHold(2));
    lemma_step_release_hold_complete_preserves(s10, 2);
    assert(s_mid.held_union().contains(bp_80));
    lemma_map_set_union_contains_iff(s_mid.held_for_send, bp_80);
    assert(s_mid.held_for_send.contains_key(1u64) && s_mid.held_for_send[1u64].contains(bp_80)) by {
        let hid = choose|hid: u64|
            #[trigger] s_mid.held_for_send.contains_key(hid) && s_mid.held_for_send[hid].contains(bp_80);
        assert(s_mid.send_holds.contains_key(hid));
        assert(hid == 1u64);
    };
    assert(!s_mid.allocatable.contains(bp_80));

    // Revoke remaining hold H_90 oldest-to-newest -> drains straight to Allocatable!
    let s_rev1 = step_revoke_oldest(s_mid);
    assert(step_enabled(s_mid, Step::RevokeOldest));
    lemma_reachable_step(layout, s_mid, Step::RevokeOldest);
    let s_end = step_revoke_oldest(s_rev1);
    assert(step_enabled(s_rev1, Step::RevokeOldest));
    lemma_reachable_step(layout, s_rev1, Step::RevokeOldest);
    theorem_revoke_all_oldest_first_empties_holds(s_mid);
    assert(s_end.allocatable.contains(bp_80));
    assert(s_end.held_union() =~= Set::empty());
}

pub open spec fn cleanup_stage1_state() -> PoolState {
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let b1: BlockId = 2080;
    let b2: BlockId = 2081;
    let b3: BlockId = 2082;
    let s0 = step_init_empty(layout);
    let s1 = step_alloc(s0, b1);
    let s2 = step_commit_txg(s1);
    let s3 = step_create_snapshot(s2);
    let s4 = step_create_send_hold(s3, 1);
    let s5 = step_alloc(s4, b2);
    let s6 = step_release_live_block(s5, b1, 2, true);
    let s7 = step_commit_txg(s6);
    let s8 = step_create_snapshot(s7);
    let s9 = step_create_send_hold(s8, 2);
    let s10 = step_alloc(s9, b3);
    let s11 = step_release_live_block(s10, b2, 3, true);
    step_commit_txg(s11)
}

#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
proof fn lemma_cleanup_stage1_wf()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            let s12 = cleanup_stage1_state();
            let b1: BlockId = 2080;
            let b2: BlockId = 2081;
            let b3: BlockId = 2082;
            reachable(layout, s12)
                && s12.at_commit_boundary()
                && s12.durable_txg == 3
                && s12.curr_txg == 4
                && s12.snapshots.len() == 2
                && s12.snapshots[0].snap_txg == 1
                && s12.snapshots[1].snap_txg == 2
                && s12.live_reachable =~= Set::empty().insert(b3)
                && s12.deadlists.contains_key(1u64)
                && s12.deadlists[1u64] =~= Set::empty().insert(b1)
                && s12.deadlists.contains_key(2u64)
                && s12.deadlists[2u64] =~= Set::empty().insert(b2)
                && s12.deferred_union() =~= Set::empty()
                && s12.held_union() =~= Set::empty()
                && s12.birth_txg[b1] == 1
                && s12.birth_txg[b2] == 2
                && s12.birth_txg[b3] == 3
                && s12.send_holds.contains_key(1u64)
                && s12.send_holds[1u64].hold_txg == 1
                && s12.send_holds.contains_key(2u64)
                && s12.send_holds[2u64].hold_txg == 2
                && s12.send_holds.dom() =~= Set::empty().insert(1u64).insert(2u64)
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let b1: BlockId = 2080;
    let b2: BlockId = 2081;
    let b3: BlockId = 2082;
    lemma_data_region_contains_iff(layout, b1);
    lemma_data_region_contains_iff(layout, b2);
    lemma_data_region_contains_iff(layout, b3);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);
    let s1 = step_alloc(s0, b1);
    assert(step_enabled(s0, Step::Alloc(b1)));
    lemma_reachable_step(layout, s0, Step::Alloc(b1));
    lemma_step_alloc_preserves(s0, b1);
    let s2 = step_commit_txg(s1);
    assert(step_enabled(s1, Step::CommitTxg));
    lemma_reachable_step(layout, s1, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s1);
    let s3 = step_create_snapshot(s2);
    assert(step_enabled(s2, Step::CreateSnapshot));
    lemma_reachable_step(layout, s2, Step::CreateSnapshot);
    lemma_step_create_snapshot_preserves(s2);
    let s4 = step_create_send_hold(s3, 1);
    assert(step_enabled(s3, Step::CreateSendHold(1)));
    lemma_reachable_step(layout, s3, Step::CreateSendHold(1));
    lemma_step_create_send_hold_preserves(s3, 1);

    let s5 = step_alloc(s4, b2);
    assert(step_enabled(s4, Step::Alloc(b2)));
    lemma_reachable_step(layout, s4, Step::Alloc(b2));
    lemma_step_alloc_preserves(s4, b2);
    let s6 = step_release_live_block(s5, b1, 2, true);
    assert(step_enabled(s5, Step::ReleaseLiveBlock { b: b1, freeing_txg: 2, snap_gated: true }));
    lemma_reachable_step(layout, s5, Step::ReleaseLiveBlock { b: b1, freeing_txg: 2, snap_gated: true });
    lemma_step_release_live_block_preserves(s5, b1, 2, true);
    let s7 = step_commit_txg(s6);
    assert(step_enabled(s6, Step::CommitTxg));
    lemma_reachable_step(layout, s6, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s6);
    let s8 = step_create_snapshot(s7);
    assert(step_enabled(s7, Step::CreateSnapshot));
    lemma_reachable_step(layout, s7, Step::CreateSnapshot);
    lemma_step_create_snapshot_preserves(s7);
    let s9 = step_create_send_hold(s8, 2);
    assert(step_enabled(s8, Step::CreateSendHold(2)));
    lemma_reachable_step(layout, s8, Step::CreateSendHold(2));
    lemma_step_create_send_hold_preserves(s8, 2);

    let s10 = step_alloc(s9, b3);
    assert(step_enabled(s9, Step::Alloc(b3)));
    lemma_reachable_step(layout, s9, Step::Alloc(b3));
    lemma_step_alloc_preserves(s9, b3);
    let s11 = step_release_live_block(s10, b2, 3, true);
    assert(step_enabled(s10, Step::ReleaseLiveBlock { b: b2, freeing_txg: 3, snap_gated: true }));
    lemma_reachable_step(layout, s10, Step::ReleaseLiveBlock { b: b2, freeing_txg: 3, snap_gated: true });
    lemma_step_release_live_block_preserves(s10, b2, 3, true);
    let s12 = step_commit_txg(s11);
    assert(step_enabled(s11, Step::CommitTxg));
    lemma_reachable_step(layout, s11, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s11);
    assert(s12.deadlists[1u64] =~= Set::empty().insert(b1));
    assert(s12.deadlists[2u64] =~= Set::empty().insert(b2));
    assert(s12.live_reachable =~= Set::empty().insert(b3));
    assert(s12.deferred_union() =~= Set::empty());
    assert(s12.held_union() =~= Set::empty());
    assert(s12.send_holds.dom() =~= Set::empty().insert(1u64).insert(2u64));
}

/// Witness (c): Full cleanup draining `used` back to base with zero leaks,
/// plus restart recovery reclaiming all volatile holds and deferred frees.
#[verifier::spinoff_prover]
pub proof fn witness_full_cleanup_zero_leaks_and_restart()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_clean: PoolState, s_restarted: PoolState|
                #[trigger] reachable(layout, s_clean)
                    && s_clean.at_commit_boundary()
                    && s_clean.allocatable =~= s_clean.layout.data_region()
                    && s_clean.allocatable.len() == s_clean.layout.data_blocks_count()
                    && s_clean.live_reachable =~= Set::empty()
                    && s_clean.deadlist_union() =~= Set::empty()
                    && s_clean.deferred_union() =~= Set::empty()
                    && s_clean.held_union() =~= Set::empty()
                    && #[trigger] reachable(layout, s_restarted)
                    && s_restarted.at_commit_boundary()
                    && s_restarted.allocatable =~= s_restarted.free_alloc_tree
                    && s_restarted.send_holds.dom().len() == 0
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let b3: BlockId = 2082;

    let s12 = cleanup_stage1_state();
    lemma_cleanup_stage1_wf();

    let s13 = step_delete_snapshot(s12, 1);
    assert(step_enabled(s12, Step::DeleteSnapshot(1)));
    lemma_reachable_step(layout, s12, Step::DeleteSnapshot(1));
    lemma_step_delete_snapshot_preserves(s12, 1);
    let s14 = step_delete_snapshot(s13, 0);
    assert(step_enabled(s13, Step::DeleteSnapshot(0)));
    lemma_reachable_step(layout, s13, Step::DeleteSnapshot(0));
    lemma_step_delete_snapshot_preserves(s13, 0);
    let s15 = step_release_live_block(s14, b3, 4, true);
    assert(step_enabled(s14, Step::ReleaseLiveBlock { b: b3, freeing_txg: 4, snap_gated: true }));
    lemma_reachable_step(layout, s14, Step::ReleaseLiveBlock { b: b3, freeing_txg: 4, snap_gated: true });
    lemma_step_release_live_block_preserves(s14, b3, 4, true);
    let s16 = step_commit_txg(s15);
    assert(step_enabled(s15, Step::CommitTxg));
    lemma_reachable_step(layout, s15, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s15);

    // Test restart path directly from s16
    let s_restarted = step_restart(s16);
    assert(step_enabled(s16, Step::Restart));
    lemma_reachable_step(layout, s16, Step::Restart);
    theorem_restart_reclaims_all_free_zero_leaks(s16);

    // Clean revoke + drain path: revoke all holds oldest-to-newest, drain durable(4)
    let s_r1 = step_revoke_oldest(s16);
    assert(step_enabled(s16, Step::RevokeOldest));
    lemma_reachable_step(layout, s16, Step::RevokeOldest);
    let s17 = step_revoke_oldest(s_r1);
    assert(step_enabled(s_r1, Step::RevokeOldest));
    lemma_reachable_step(layout, s_r1, Step::RevokeOldest);
    theorem_revoke_all_oldest_first_empties_holds(s16);
    let s_clean = step_drain_durable(s17, 4);
    assert(step_enabled(s17, Step::DrainDurable(4)));
    lemma_reachable_step(layout, s17, Step::DrainDurable(4));
    lemma_step_drain_durable_preserves(s17, 4);

    theorem_exact_block_conservation(s_clean);
    assert(s_clean.live_reachable =~= Set::empty());
    assert(s_clean.deadlist_union() =~= Set::empty());
    assert(s_clean.deferred_union() =~= Set::empty());
    assert(s_clean.held_union() =~= Set::empty());
    assert(s_clean.allocatable =~= s_clean.free_alloc_tree);
    assert(s_clean.allocatable =~= s_clean.layout.data_region());
}

/// Witness (d): §6.2 line 618 deferred-reuse crash safety (`100 -> 101 -> 102`).
#[verifier::spinoff_prover]
pub proof fn witness_deferred_reuse_recovery_root_100_101_102()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_open: PoolState, s_rec: PoolState|
                #[trigger] reachable(layout, s_open)
                    && s_open.wf()
                    && s_open.recovery_root_blocks.contains(2080u64)
                    && s_open.deferred_free[102u64].contains(2080u64)
                    && !s_open.allocatable.contains(2080u64)
                    && #[trigger] reachable(layout, s_rec)
                    && s_rec.at_commit_boundary()
                    && s_rec.recovery_root_blocks.contains(2080u64)
                    && !s_rec.allocatable.contains(2080u64)
                    && s_rec.allocatable =~= s_rec.free_alloc_tree
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let b_101: BlockId = 2080;
    lemma_data_region_contains_iff(layout, b_101);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);

    // TXG 100: create empty snapshot S_100.
    let s1 = iterate_commit(s0, 100);
    lemma_iterate_commit_reachable(layout, s0, 100);
    let s2 = step_create_snapshot(s1);
    assert(step_enabled(s1, Step::CreateSnapshot));
    lemma_reachable_step(layout, s1, Step::CreateSnapshot);
    lemma_step_create_snapshot_preserves(s1);

    // TXG 101: allocate b_101 (birth_txg = 101) and commit R_101.
    let s3 = step_alloc(s2, b_101);
    assert(step_enabled(s2, Step::Alloc(b_101)));
    lemma_reachable_step(layout, s2, Step::Alloc(b_101));
    lemma_step_alloc_preserves(s2, b_101);
    let s4 = step_commit_txg(s3);
    assert(step_enabled(s3, Step::CommitTxg));
    lemma_reachable_step(layout, s3, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s3);
    assert(s4.durable_txg == 101 && s4.curr_txg == 102);
    assert(s4.recovery_root_blocks.contains(b_101));

    // TXG 102 (uncommitted): overwrite b_101 -> DeferredFree[102]; drain_durable(101).
    let s5 = step_release_live_block(s4, b_101, 102, true);
    assert(step_enabled(s4, Step::ReleaseLiveBlock { b: b_101, freeing_txg: 102, snap_gated: true }));
    lemma_reachable_step(layout, s4, Step::ReleaseLiveBlock { b: b_101, freeing_txg: 102, snap_gated: true });
    lemma_step_release_live_block_preserves(s4, b_101, 102, true);
    let s_open = step_drain_durable(s5, 101);
    assert(step_enabled(s5, Step::DrainDurable(101)));
    lemma_reachable_step(layout, s5, Step::DrainDurable(101));
    lemma_step_drain_durable_preserves(s5, 101);
    theorem_no_premature_reuse(s_open, b_101);
    assert(s_open.deferred_free.contains_key(102u64) && s_open.deferred_free[102u64].contains(b_101));
    assert(!s_open.allocatable.contains(b_101));

    // Crash before uberblock 102 is durable: restart recovers R_101 intact!
    let s_rec = step_restart(s_open);
    assert(step_enabled(s_open, Step::Restart));
    lemma_reachable_step(layout, s_open, Step::Restart);
    theorem_restart_reclaims_all_free_zero_leaks(s_open);
    assert(s_rec.recovery_root_blocks.contains(b_101));
    assert(!s_rec.allocatable.contains(b_101));
    assert(s_rec.allocatable =~= s_rec.free_alloc_tree);
}

/// Witness (e) (P1): Delete a snapshot mid-TXG, crash BEFORE commit —
/// the durable snapshot, its deadlist entry, and its root block all survive
/// intact and disjoint from `allocatable`, with zero leaks.
#[verifier::spinoff_prover]
pub proof fn witness_delete_snapshot_crash_before_commit_recovers_snapshot()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s_mid: PoolState, s_rec: PoolState|
                #[trigger] reachable(layout, s_mid)
                    && s_mid.wf()
                    && s_mid.snapshots.len() == 0
                    && s_mid.durable_on_disk.snapshots.len() == 1
                    && s_mid.durable_on_disk.deadlists[100u64].contains(2080u64)
                    && s_mid.deferred_free[106u64].contains(2080u64)
                    && !s_mid.allocatable.contains(2080u64)
                    && #[trigger] reachable(layout, s_rec)
                    && s_rec.at_commit_boundary()
                    && s_rec.snapshots.len() == 1
                    && s_rec.snapshots[0].snap_txg == 100
                    && s_rec.snapshots[0].root_blocks.contains(2080u64)
                    && s_rec.deadlists[100u64].contains(2080u64)
                    && !s_rec.allocatable.contains(2080u64)
                    && s_rec.allocatable =~= s_rec.free_alloc_tree
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let b1: BlockId = 2080;
    lemma_data_region_contains_iff(layout, b1);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);

    // TXG 90: allocate b1 and commit; TXG 100: snapshot S_100 (contains b1).
    let s1 = iterate_commit(s0, 89);
    lemma_iterate_commit_reachable(layout, s0, 89);
    let s2 = step_alloc(s1, b1);
    assert(step_enabled(s1, Step::Alloc(b1)));
    lemma_reachable_step(layout, s1, Step::Alloc(b1));
    lemma_step_alloc_preserves(s1, b1);
    let s3 = iterate_commit(s2, 11);
    lemma_iterate_commit_reachable(layout, s2, 11);
    let s4 = step_create_snapshot(s3);
    assert(step_enabled(s3, Step::CreateSnapshot));
    lemma_reachable_step(layout, s3, Step::CreateSnapshot);
    lemma_step_create_snapshot_preserves(s3);

    // TXG 105: overwrite b1 -> Deadlist[S_100], commit TXG 105.
    let s5 = iterate_commit(s4, 4);
    lemma_iterate_commit_reachable(layout, s4, 4);
    let s6 = step_release_live_block(s5, b1, 105, true);
    assert(step_enabled(s5, Step::ReleaseLiveBlock { b: b1, freeing_txg: 105, snap_gated: true }));
    lemma_reachable_step(layout, s5, Step::ReleaseLiveBlock { b: b1, freeing_txg: 105, snap_gated: true });
    lemma_step_release_live_block_preserves(s5, b1, 105, true);
    let s7 = step_commit_txg(s6);
    assert(step_enabled(s6, Step::CommitTxg));
    lemma_reachable_step(layout, s6, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s6);

    // TXG 106 (uncommitted): delete S_100 -> b1 enters DeferredFree[106], stays
    // in durable_on_disk.deadlists[100], and stays disjoint from allocatable!
    let s_mid = step_delete_snapshot(s7, 0);
    assert(step_enabled(s7, Step::DeleteSnapshot(0)));
    lemma_reachable_step(layout, s7, Step::DeleteSnapshot(0));
    lemma_step_delete_snapshot_preserves(s7, 0);
    theorem_no_premature_reuse(s_mid, b1);
    assert(s_mid.snapshots.len() == 0);
    assert(s_mid.durable_on_disk.snapshots.len() == 1);
    assert(s_mid.durable_on_disk.deadlists[100u64].contains(b1));
    assert(s_mid.deferred_free[106u64].contains(b1));
    assert(!s_mid.allocatable.contains(b1));

    // Crash BEFORE TXG 106 commits: restart restores S_100 and its deadlist intact!
    let s_rec = step_restart(s_mid);
    assert(step_enabled(s_mid, Step::Restart));
    lemma_reachable_step(layout, s_mid, Step::Restart);
    theorem_restart_reclaims_all_free_zero_leaks(s_mid);
    assert(s_rec.snapshots.len() == 1);
    assert(s_rec.snapshots[0].snap_txg == 100);
    assert(s_rec.snapshots[0].root_blocks.contains(b1));
    assert(s_rec.deadlists[100u64].contains(b1));
    assert(!s_rec.allocatable.contains(b1));
    assert(s_rec.allocatable =~= s_rec.free_alloc_tree);
}

/// Witness (f) (P2-5, order-sensitive): revoking the oldest hold alone (`H_90`)
/// frees **zero** blocks when `bp_80` sits in the newer hold `H_95`; revoking
/// the next hold (`H_95`) then drains `bp_80` to `allocatable`.
#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
pub proof fn witness_revoke_oldest_alone_frees_zero()
    ensures
        ({
            let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
            exists|s0_h: PoolState, s1_h: PoolState, s2_h: PoolState|
                #[trigger] reachable(layout, s0_h)
                    && s0_h.send_holds.dom().len() == 2
                    && oldest_hold_id(s0_h.send_holds) == Some(1u64)
                    && s0_h.held_for_send[2u64].contains(2080u64)
                    && !s0_h.allocatable.contains(2080u64)
                    && #[trigger] reachable(layout, s1_h)
                    && s1_h == step_revoke_oldest(s0_h)
                    && s1_h.allocatable == s0_h.allocatable
                    && s1_h.held_union() =~= s0_h.held_union()
                    && !s1_h.allocatable.contains(2080u64)
                    && #[trigger] reachable(layout, s2_h)
                    && s2_h == step_revoke_oldest(s1_h)
                    && s2_h.allocatable.contains(2080u64)
                    && s2_h.held_union() =~= Set::empty()
        }),
{
    let layout = PoolLayout { total_blocks: 2176, log_blocks: DEFAULT_LOG_BLOCKS };
    let bp_80: BlockId = 2080;
    lemma_data_region_contains_iff(layout, bp_80);

    let s0 = step_init_empty(layout);
    assert(reachable_in(layout, s0, 0));
    assert(reachable(layout, s0));
    lemma_init_empty_wf(layout);
    let s1 = iterate_commit(s0, 79);
    lemma_iterate_commit_reachable(layout, s0, 79);
    let s2 = step_alloc(s1, bp_80);
    assert(step_enabled(s1, Step::Alloc(bp_80)));
    lemma_reachable_step(layout, s1, Step::Alloc(bp_80));
    lemma_step_alloc_preserves(s1, bp_80);
    let s3 = iterate_commit(s2, 11);
    lemma_iterate_commit_reachable(layout, s2, 11);
    let s4 = step_create_send_hold(s3, 1);
    assert(step_enabled(s3, Step::CreateSendHold(1)));
    lemma_reachable_step(layout, s3, Step::CreateSendHold(1));
    lemma_step_create_send_hold_preserves(s3, 1);
    let s5 = iterate_commit(s4, 5);
    lemma_iterate_commit_reachable(layout, s4, 5);
    let s6 = step_create_send_hold(s5, 2);
    assert(step_enabled(s5, Step::CreateSendHold(2)));
    lemma_reachable_step(layout, s5, Step::CreateSendHold(2));
    lemma_step_create_send_hold_preserves(s5, 2);
    let s7 = iterate_commit(s6, 4);
    lemma_iterate_commit_reachable(layout, s6, 4);
    assert(s7.send_holds.contains_key(1u64) && s7.send_holds[1u64].hold_txg == 90);
    assert(s7.send_holds.contains_key(2u64) && s7.send_holds[2u64].hold_txg == 95);
    assert(has_covering_hold_in(s7.send_holds, s7.birth_txg[bp_80], 100));
    lemma_newest_covering_hold_iff(s7.send_holds, s7.birth_txg[bp_80], 100);
    let best = newest_covering_hold_in(s7.send_holds, s7.birth_txg[bp_80], 100).unwrap();
    assert(best == 2u64) by {
        assert(s7.send_holds.contains_key(best));
        assert(best == 1u64 || best == 2u64);
        if best == 1u64 {
            assert(hold_is_newer(s7.send_holds, 1u64, 2u64));
            assert(false);
        }
    };
    let s8 = step_release_live_block(s7, bp_80, 100, true);
    assert(step_enabled(s7, Step::ReleaseLiveBlock { b: bp_80, freeing_txg: 100, snap_gated: true }));
    lemma_reachable_step(layout, s7, Step::ReleaseLiveBlock { b: bp_80, freeing_txg: 100, snap_gated: true });
    lemma_step_release_live_block_preserves(s7, bp_80, 100, true);
    let s0_h = step_commit_txg(s8);
    assert(step_enabled(s8, Step::CommitTxg));
    lemma_reachable_step(layout, s8, Step::CommitTxg);
    lemma_step_commit_txg_preserves(s8);

    // Confirm oldest_hold_id == Some(1u64) (H_90), while bp_80 sits in H_95 (id 2).
    assert(s0_h.send_holds.contains_key(1u64) && s0_h.send_holds[1u64].hold_txg == 90);
    assert(s0_h.send_holds.contains_key(2u64) && s0_h.send_holds[2u64].hold_txg == 95);
    assert(s0_h.send_holds.dom() =~= Set::empty().insert(1u64).insert(2u64));
    assert(s0_h.send_holds.dom().len() == 2);
    lemma_oldest_hold_id_spec(s0_h.send_holds);
    let oldest = oldest_hold_id(s0_h.send_holds).unwrap();
    assert(oldest == 1u64) by {
        assert(s0_h.send_holds.contains_key(oldest));
        assert(oldest == 1u64 || oldest == 2u64);
        if oldest == 2u64 {
            assert(hold_is_newer(s0_h.send_holds, 1u64, 2u64));
            assert(false);
        }
    };
    assert(s0_h.held_for_send.contains_key(2u64) && s0_h.held_for_send[2u64].contains(bp_80));
    assert(!s0_h.held_for_send.contains_key(1u64) || s0_h.held_for_send[1u64] =~= Set::empty());

    // Revoking oldest (H_90) frees ZERO blocks!
    let s1_h = step_revoke_oldest(s0_h);
    assert(step_enabled(s0_h, Step::RevokeOldest));
    lemma_reachable_step(layout, s0_h, Step::RevokeOldest);
    lemma_step_revoke_oldest_preserves(s0_h);
    assert(s1_h.allocatable == s0_h.allocatable);
    assert(s1_h.held_union() =~= s0_h.held_union());
    assert(!s1_h.allocatable.contains(bp_80));

    // Revoking next (H_95) drains bp_80 cleanly to allocatable!
    let s2_h = step_revoke_oldest(s1_h);
    assert(step_enabled(s1_h, Step::RevokeOldest));
    lemma_reachable_step(layout, s1_h, Step::RevokeOldest);
    theorem_revoke_all_oldest_first_empties_holds(s0_h);
    assert(s2_h.allocatable.contains(bp_80));
    assert(s2_h.held_union() =~= Set::empty());
}

} // verus!

fn main() {}
