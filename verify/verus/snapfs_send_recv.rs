//! Verus ghost model and formal proofs for SnapFS `send`/`recv` logical
//! equivalence, ancestry preconditions, framed-stream integrity rejections, and
//! canonical CoW tree height (`FS43-proof-send-recv`).
//!
//! # Mirrored source & exact commit
//!
//! Mirrored from repository commit `d696299`:
//! - `crates/snapfs-core/src/types.rs` (`BLOCK_SIZE = 4096`, `ObjectId::META_DNODE = 0`)
//! - `crates/snapfs-core/src/blkptr.rs` (`BLKPTRS_PER_INDIRECT = 64`)
//! - `crates/snapfs-core/src/dnode.rs` (`DNODES_PER_BLOCK = 16`, `MAX_NLEVELS = 5`,
//!   `max_blocks_for_nlevels`, logical digest exclusion of `generation`/`used_blocks`)
//! - `crates/snapfs-core/src/objset.rs` (`MAX_META_DNODE_BLOCKS = 16_777_216`,
//!   `MAX_OBJECT_COUNT = 268_435_456`)
//! - `crates/snapfs-core/src/cow.rs` (`canonical_nlevels`)
//! - `crates/snapfs-core/src/stream.rs` (`STREAM_MAGIC = *b"SKYUST01"`,
//!   `STREAM_VERSION = 1`, `RECORD_TAG_OBJECT = 1`, `RECORD_TAG_FREE_OBJECTS = 2`,
//!   `RECORD_TAG_WRITE = 3`, `RECORD_TAG_FREE = 4`, `RECORD_TAG_END = 5`)
//! - `crates/snapfs-core/src/send.rs` (`send_full`)
//! - `crates/snapfs-core/src/send_inc.rs` (`send_incremental`, birth-TXG pruning,
//!   replace-by-generation, `FREEOBJECTS`, explicit `FREE` on root collapse)
//! - `crates/snapfs-core/src/recv.rs` (`recv_stream`, base manifest & digest checks,
//!   `replace`, `size` truncation, `nlevels` span pruning, atomic single-TXG rollback)
//! - `docs/skyuos-design.md` §6.1, §6.3, and §9
//!
//! # Relationship to `snapfs_pool_model.rs`
//!
//! This file is a standalone Verus module verified independently by
//! `scripts/run-verus.sh`. It **duplicates** (rather than imports or extends)
//! shared architectural constants (`BLKPTRS_PER_INDIRECT = 64`, `MAX_NLEVELS = 5`,
//! `HOLE_BLOCK = 0`, `BlockId`/`Txg` aliases) from `verify/verus/snapfs_pool_model.rs`
//! so both files stay self-contained without cross-file module wiring.
//!
//! # Explicit scope limits
//!
//! - **Model-level correspondence:** Correspondence to Rust code in
//!   `crates/snapfs-core` is by inspection at commit `d696299` (no Rust
//!   `exec`-code extraction or Kani cross-check in this task).
//! - **Cryptographic digests & chunk MACs:** Logical digests (`LogicalDigest`)
//!   and chunk integrity flags (`mac_ok`) are modeled symbolically without
//!   axioms (`LogicalDigest::Of(l)` compares `LogicalDataset` structurally;
//!   `LogicalDigest::Forged` models an unmatching/tampered digest). Real 128-bit
//!   `BLAKE3` collision resistance is assumed outside the proof.
//! - **Framing layer above `stream.rs`:** In `snapfs-core/src/stream.rs`, wire
//!   records omit per-record checksums and sequence numbers; end-to-end
//!   integrity relies on `target_root_logical` and external packfile AEAD
//!   sealing (`CK05`, §6.5, §7.1). `StreamChunk { seq, record, mac_ok }` models
//!   that framed transport envelope so out-of-order, missing, duplicated, and
//!   corrupted chunks are explicitly checked and rejected.
//! - **Abstract record framing:** `send_full` / `send_incremental` emit
//!   per-object `Object` (carrying `SETATTR` attrs, `size`, `nlevels`, `replace`),
//!   `Free` (single-block hole punch / `PUNCH`), `FreeObjects` (single-slot
//!   unlink), `Write`, and `End { record_count }`. Coalesced multi-block `FREE`
//!   / `FREEOBJECTS` runs, byte-level little-endian wire encoding/decoding, and
//!   `ObjectId` ordering are abstracted away (`DeltaPlan` supplies explicit
//!   duplicate-free covering lists of changed objects and blocks).
//! - **Logical dataset projection:** `BlockData` models a 4 KiB block as an
//!   opaque `nat` (`0` = all-zero sparse hole sentinel, nonzero = live data).
//!   Directory entry syntax, symlink target formatting, partial-block tail
//!   zeroing during truncate, on-disk `PoolAllocator` free-space invariants
//!   (`FS40`/`FS41`), crash durability barriers (`FS42`), and `ReleaseTracker`
//!   / send-hold revocation are outside this file's scope.
//! - **Atomic staging:** `RecvAccept` / `RecvRejectHostile` model atomic
//!   single-TXG commit-or-rollback directly as a state transition; I/O-error
//!   volume poisoning (`VolumeState::Failed`) is not modeled.
//!
//! All proofs are discharged by Verus with zero `assume`, `admit`,
//! `external_body`, or `axiom`.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Architectural constants (duplicated from `snapfs_pool_model.rs` and
// mirrored from `crates/snapfs-core` at commit `d696299`)
// ---------------------------------------------------------------------------

/// Logical block size in bytes (`crates/snapfs-core/src/types.rs`).
pub const BLOCK_SIZE: u64 = 4096;

/// Fan-out per 4 KiB indirect block (`crates/snapfs-core/src/blkptr.rs`).
pub const BLKPTRS_PER_INDIRECT: u64 = 64;

/// Number of 256-byte dnodes per 4 KiB dnode block (`crates/snapfs-core/src/dnode.rs`).
pub const DNODES_PER_BLOCK: u64 = 16;

/// Maximum supported tree height (`nlevels`) for a non-free dnode (`dnode.rs`).
pub const MAX_NLEVELS: u8 = 5;

/// Exclusive upper bound on logical block index (`64^4 = 16,777,216`, `objset.rs`).
pub const MAX_WRITE_BLOCK_COUNT: u64 = 16_777_216;

/// Exclusive upper bound on object IDs (`64^4 * 16 = 268,435,456`, `objset.rs`).
pub const MAX_OBJECT_COUNT: u64 = 268_435_456;

/// Reserved meta-dnode object ID (`types.rs`: `ObjectId::META_DNODE`).
pub const META_DNODE_ID: u64 = 0;

/// Canonical sparse hole sentinel (`types.rs`: `BlockId::HOLE`).
pub const HOLE_BLOCK: u64 = 0;

/// Canonical send/recv stream format version (`stream.rs`: `STREAM_VERSION`).
pub const STREAM_VERSION: u32 = 1;

/// Wire record tags (`crates/snapfs-core/src/stream.rs`).
pub const RECORD_TAG_OBJECT: u8 = 1;
pub const RECORD_TAG_FREE_OBJECTS: u8 = 2;
pub const RECORD_TAG_WRITE: u8 = 3;
pub const RECORD_TAG_FREE: u8 = 4;
pub const RECORD_TAG_END: u8 = 5;

/// Ghost alias for a dataset object identifier (`snapfs_core::ObjectId`).
pub type ObjectId = u64;

/// Ghost alias for a logical 4 KiB block index within an object.
pub type BlockIdx = u64;

/// Ghost alias for a pool-local transaction group number (`snapfs_core::Txg`).
pub type Txg = u64;

/// Ghost alias for a checkpoint manifest identifier (`ckpt_types::ManifestId`).
pub type ManifestId = u64;

/// Ghost alias for a single-writer lineage identifier (`[u8; 16]`).
pub type LineageId = u64;

/// Ghost alias for a 4 KiB logical block payload (`0` = all-zero hole sentinel).
pub type BlockData = nat;

// ---------------------------------------------------------------------------
// Core dataset types & logical projection L(S)
// ---------------------------------------------------------------------------

/// Dataset user object whitelist (matching `is_user_object_type` in `send.rs`/`recv.rs`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    FileData,
    Directory,
    Symlink,
}

/// Logical inode/dnode attributes (excluding pool-local `generation` and `used_blocks`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attrs {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub flags: u32,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

impl Attrs {
    pub open spec fn zero() -> Attrs {
        Attrs {
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }
}

/// Logical view of a single user object (free of physical placement,
/// `generation`, `birth_txg`, `used_blocks`, and `nlevels`).
pub struct LogicalObject {
    pub obj_type: ObjectKind,
    pub size: u64,
    pub attrs: Attrs,
    pub blocks: Map<BlockIdx, BlockData>,
}

/// Logical dataset state `L(S)` (matching `ObjSetRoot::logical_blake3` scope §6.1, §6.3).
pub struct LogicalDataset {
    pub root_dir_id: ObjectId,
    pub meta_attrs: Attrs,
    pub objects: Map<ObjectId, LogicalObject>,
}

/// `ceil(size / 4096)` as a `nat` (exact block span implied by logical byte size).
pub open spec fn size_block_span(size: u64) -> nat {
    if size == 0 {
        0
    } else {
        ((((size - 1) as nat) / (BLOCK_SIZE as nat)) + 1) as nat
    }
}

/// Well-formedness of a logical object: all live blocks are nonzero, within
/// `MAX_WRITE_BLOCK_COUNT`, and strictly below `ceil(size / BLOCK_SIZE)`.
pub open spec fn wf_logical_object(obj: LogicalObject) -> bool {
    forall|b: BlockIdx| #[trigger] obj.blocks.contains_key(b) ==> {
            b < MAX_WRITE_BLOCK_COUNT
                && (b as nat) < size_block_span(obj.size)
                && obj.blocks[b] != 0
        }
}

/// Well-formedness of a logical dataset `L(S)`.
pub open spec fn wf_logical_dataset(l: LogicalDataset) -> bool {
    (l.root_dir_id == META_DNODE_ID || l.objects.contains_key(l.root_dir_id))
        && forall|id: ObjectId| #[trigger] l.objects.contains_key(id) ==> {
            1 <= id && id < MAX_OBJECT_COUNT
                && wf_logical_object(l.objects[id])
        }
}

/// Empty logical dataset (`L(empty)`).
pub open spec fn empty_logical_dataset() -> LogicalDataset {
    LogicalDataset {
        root_dir_id: META_DNODE_ID,
        meta_attrs: Attrs::zero(),
        objects: Map::empty(),
    }
}

// ---------------------------------------------------------------------------
// Canonical tree height (`cow.rs::canonical_nlevels`, `dnode.rs::max_blocks_for_nlevels`)
// ---------------------------------------------------------------------------

/// Maximum number of 4 KiB blocks addressable by height `nlevels` (`64^(n - 1)`).
pub open spec fn max_blocks_for_nlevels(nlevels: u8) -> nat {
    if nlevels == 1 {
        1
    } else if nlevels == 2 {
        64
    } else if nlevels == 3 {
        4096
    } else if nlevels == 4 {
        262144
    } else if nlevels == 5 {
        16777216
    } else {
        0
    }
}

/// True iff `blocks` contains at least one index `>= k`.
pub open spec fn has_block_at_least(blocks: Set<BlockIdx>, k: nat) -> bool {
    exists|b: BlockIdx| #[trigger] blocks.contains(b) && (b as nat) >= k
}

/// Canonical tree height determined by the highest non-hole logical block index
/// (`crates/snapfs-core/src/cow.rs::canonical_nlevels`).
///
/// - Empty / all-hole (`blocks == ∅`) or highest `== 0` maps to `1`.
/// - Highest in `1..=63` maps to `2`.
/// - Highest in `64..=4095` maps to `3`.
/// - Highest in `4096..=262143` maps to `4`.
/// - Highest `>= 262144` maps to `5`.
pub open spec fn canonical_nlevels_of(blocks: Set<BlockIdx>) -> u8 {
    if has_block_at_least(blocks, 262144) {
        5
    } else if has_block_at_least(blocks, 4096) {
        4
    } else if has_block_at_least(blocks, 64) {
        3
    } else if has_block_at_least(blocks, 1) {
        2
    } else {
        1
    }
}

/// True iff `ids` contains at least one object ID whose dnode block index
/// (`id / DNODES_PER_BLOCK`) is `>= k`.
pub open spec fn has_meta_block_at_least(ids: Set<ObjectId>, k: nat) -> bool {
    exists|id: ObjectId| #[trigger] ids.contains(id) && ((id as nat) / (DNODES_PER_BLOCK as nat)) >= k
}

/// Canonical tree height of the object set's meta-dnode (`ObjectId::META_DNODE`).
pub open spec fn canonical_meta_nlevels(ids: Set<ObjectId>) -> u8 {
    if has_meta_block_at_least(ids, 262144) {
        5
    } else if has_meta_block_at_least(ids, 4096) {
        4
    } else if has_meta_block_at_least(ids, 64) {
        3
    } else if has_meta_block_at_least(ids, 1) {
        2
    } else {
        1
    }
}

/// True iff `meta_size` covers the dnode block of every live object ID in `ids`.
pub open spec fn meta_size_covers(ids: Set<ObjectId>, meta_size: u64) -> bool {
    forall|id: ObjectId| #[trigger] ids.contains(id) ==>
        ((id as nat) / (DNODES_PER_BLOCK as nat)) < size_block_span(meta_size)
}

/// `canonical_nlevels_of` always lies in `1..=MAX_NLEVELS`, covers every block
/// below `MAX_WRITE_BLOCK_COUNT`, and is minimal (for `n >= 2`, a live block
/// exists at or above `max_blocks_for_nlevels(n - 1)`).
pub proof fn lemma_canonical_nlevels_sound_and_minimal(blocks: Set<BlockIdx>)
    ensures
        1 <= canonical_nlevels_of(blocks) && canonical_nlevels_of(blocks) <= MAX_NLEVELS,
        forall|b: BlockIdx| #[trigger] blocks.contains(b) && b < MAX_WRITE_BLOCK_COUNT ==>
            (b as nat) < max_blocks_for_nlevels(canonical_nlevels_of(blocks)),
        canonical_nlevels_of(blocks) >= 2 ==>
            has_block_at_least(blocks, max_blocks_for_nlevels((canonical_nlevels_of(blocks) - 1) as u8)),
{
    let n = canonical_nlevels_of(blocks);
    if has_block_at_least(blocks, 262144) {
        assert(n == 5);
        assert(max_blocks_for_nlevels(5) == 16777216);
        assert(max_blocks_for_nlevels(4) == 262144);
    } else if has_block_at_least(blocks, 4096) {
        assert(n == 4);
        assert(max_blocks_for_nlevels(4) == 262144);
        assert(max_blocks_for_nlevels(3) == 4096);
    } else if has_block_at_least(blocks, 64) {
        assert(n == 3);
        assert(max_blocks_for_nlevels(3) == 4096);
        assert(max_blocks_for_nlevels(2) == 64);
    } else if has_block_at_least(blocks, 1) {
        assert(n == 2);
        assert(max_blocks_for_nlevels(2) == 64);
        assert(max_blocks_for_nlevels(1) == 1);
    } else {
        assert(n == 1);
        assert(max_blocks_for_nlevels(1) == 1);
    }
}

/// Canonical height is unique for a fixed block set (no sparse-height divergence).
pub proof fn lemma_canonical_nlevels_unique(blocks: Set<BlockIdx>, n: u8)
    requires
        1 <= n && n <= MAX_NLEVELS,
        forall|b: BlockIdx| #[trigger] blocks.contains(b) ==>
            (b as nat) < max_blocks_for_nlevels(n),
        n >= 2 ==> has_block_at_least(blocks, max_blocks_for_nlevels((n - 1) as u8)),
    ensures
        n == canonical_nlevels_of(blocks),
{
    lemma_canonical_nlevels_sound_and_minimal(blocks);
    let c = canonical_nlevels_of(blocks);
    if n < c {
        let w = choose|b: BlockIdx| #[trigger] blocks.contains(b) && (b as nat) >= max_blocks_for_nlevels((c - 1) as u8);
        assert((w as nat) < max_blocks_for_nlevels(n));
        assert(false);
    } else if n > c {
        let w = choose|b: BlockIdx| #[trigger] blocks.contains(b) && (b as nat) >= max_blocks_for_nlevels((n - 1) as u8);
        assert((w as nat) < max_blocks_for_nlevels(n));
        assert(w < MAX_WRITE_BLOCK_COUNT);
        assert((w as nat) < max_blocks_for_nlevels(c));
        assert(false);
    }
}

/// Canonical height matches `crates/snapfs-core/src/cow.rs` boundary tests.
pub proof fn lemma_canonical_nlevels_boundaries()
    ensures
        canonical_nlevels_of(Set::empty()) == 1,
        canonical_nlevels_of(Set::empty().insert(0u64)) == 1,
        canonical_nlevels_of(Set::empty().insert(1u64)) == 2,
        canonical_nlevels_of(Set::empty().insert(63u64)) == 2,
        canonical_nlevels_of(Set::empty().insert(64u64)) == 3,
        canonical_nlevels_of(Set::empty().insert(4095u64)) == 3,
        canonical_nlevels_of(Set::empty().insert(4096u64)) == 4,
        canonical_nlevels_of(Set::empty().insert(262143u64)) == 4,
        canonical_nlevels_of(Set::empty().insert(262144u64)) == 5,
        canonical_nlevels_of(Set::empty().insert(16777215u64)) == 5,
{
    let s0 = Set::empty().insert(0u64);
    assert(!has_block_at_least(s0, 1));
    let s1 = Set::empty().insert(1u64);
    assert(s1.contains(1u64) && (1u64 as nat) >= 1);
    assert(!has_block_at_least(s1, 64));
    let s63 = Set::empty().insert(63u64);
    assert(s63.contains(63u64) && (63u64 as nat) >= 1);
    assert(!has_block_at_least(s63, 64));
    let s64 = Set::empty().insert(64u64);
    assert(s64.contains(64u64) && (64u64 as nat) >= 64);
    assert(!has_block_at_least(s64, 4096));
    let s4095 = Set::empty().insert(4095u64);
    assert(s4095.contains(4095u64) && (4095u64 as nat) >= 64);
    assert(!has_block_at_least(s4095, 4096));
    let s4096 = Set::empty().insert(4096u64);
    assert(s4096.contains(4096u64) && (4096u64 as nat) >= 4096);
    assert(!has_block_at_least(s4096, 262144));
    let s262143 = Set::empty().insert(262143u64);
    assert(s262143.contains(262143u64) && (262143u64 as nat) >= 4096);
    assert(!has_block_at_least(s262143, 262144));
    let s262144 = Set::empty().insert(262144u64);
    assert(s262144.contains(262144u64) && (262144u64 as nat) >= 262144);
    let smax = Set::empty().insert(16777215u64);
    assert(smax.contains(16777215u64) && (16777215u64 as nat) >= 262144);
}

/// Canonical height is monotone under set inclusion.
pub proof fn lemma_canonical_nlevels_monotone(a: Set<BlockIdx>, b: Set<BlockIdx>)
    requires
        a.subset_of(b),
    ensures
        canonical_nlevels_of(a) <= canonical_nlevels_of(b),
{
    if has_block_at_least(a, 262144) {
        let w = choose|x: BlockIdx| #[trigger] a.contains(x) && (x as nat) >= 262144;
        assert(b.contains(w));
    } else if has_block_at_least(a, 4096) {
        let w = choose|x: BlockIdx| #[trigger] a.contains(x) && (x as nat) >= 4096;
        assert(b.contains(w));
    } else if has_block_at_least(a, 64) {
        let w = choose|x: BlockIdx| #[trigger] a.contains(x) && (x as nat) >= 64;
        assert(b.contains(w));
    } else if has_block_at_least(a, 1) {
        let w = choose|x: BlockIdx| #[trigger] a.contains(x) && (x as nat) >= 1;
        assert(b.contains(w));
    }
}

/// Meta-dnode canonical height covers every live object ID.
pub proof fn lemma_canonical_meta_nlevels_covers(ids: Set<ObjectId>)
    ensures
        1 <= canonical_meta_nlevels(ids) && canonical_meta_nlevels(ids) <= MAX_NLEVELS,
        forall|id: ObjectId| #[trigger] ids.contains(id) && id < MAX_OBJECT_COUNT ==>
            ((id as nat) / (DNODES_PER_BLOCK as nat)) < max_blocks_for_nlevels(canonical_meta_nlevels(ids)),
{
    if has_meta_block_at_least(ids, 262144) {
        assert(canonical_meta_nlevels(ids) == 5);
        assert(max_blocks_for_nlevels(5) == 16777216);
    } else if has_meta_block_at_least(ids, 4096) {
        assert(canonical_meta_nlevels(ids) == 4);
    } else if has_meta_block_at_least(ids, 64) {
        assert(canonical_meta_nlevels(ids) == 3);
    } else if has_meta_block_at_least(ids, 1) {
        assert(canonical_meta_nlevels(ids) == 2);
    } else {
        assert(canonical_meta_nlevels(ids) == 1);
    }
}

// ---------------------------------------------------------------------------
// Physical pool dataset state & projection L(S)
// ---------------------------------------------------------------------------

/// Physical/CoW representation of a single object, adding pool-local fields
/// excluded from `L(S)`: `nlevels`, `generation`, `birth_txg`s, and `phys_tag`.
pub struct PhysicalObject {
    pub logical: LogicalObject,
    pub nlevels: u8,
    pub generation: Txg,
    pub root_birth_txg: Txg,
    pub block_birth_txg: Map<BlockIdx, Txg>,
    pub phys_tag: nat,
}

/// Physical/CoW representation of a SnapFS dataset.
pub struct PhysicalDataset {
    pub root_dir_id: ObjectId,
    pub meta_attrs: Attrs,
    pub meta_nlevels: u8,
    pub meta_size: u64,
    pub root_birth_txg: Txg,
    pub objects: Map<ObjectId, PhysicalObject>,
    pub phys_root_tag: nat,
}

/// Well-formedness of a physical object, enforcing canonical tree height and
/// `1 <= generation <= root_birth_txg` plus `1 <= block_birth_txg[b] <= root_birth_txg`.
pub open spec fn wf_physical_object(obj: PhysicalObject, parent_max_txg: Txg) -> bool {
    wf_logical_object(obj.logical)
        && obj.nlevels == canonical_nlevels_of(obj.logical.blocks.dom())
        && 1 <= obj.nlevels && obj.nlevels <= MAX_NLEVELS
        && 1 <= obj.generation && obj.generation <= obj.root_birth_txg
        && obj.root_birth_txg <= parent_max_txg
        && obj.block_birth_txg.dom() == obj.logical.blocks.dom()
        && forall|b: BlockIdx| #[trigger] obj.block_birth_txg.contains_key(b) ==>
            1 <= obj.block_birth_txg[b] && obj.block_birth_txg[b] <= obj.root_birth_txg
}

/// Well-formedness of a physical dataset, enforcing canonical heights on every
/// user object and on the meta-dnode.
pub open spec fn wf_physical_dataset(ds: PhysicalDataset, max_txg: Txg) -> bool {
    (ds.root_dir_id == META_DNODE_ID || ds.objects.contains_key(ds.root_dir_id))
        && ds.root_birth_txg <= max_txg
        && ds.meta_nlevels == canonical_meta_nlevels(ds.objects.dom())
        && 1 <= ds.meta_nlevels && ds.meta_nlevels <= MAX_NLEVELS
        && meta_size_covers(ds.objects.dom(), ds.meta_size)
        && forall|id: ObjectId| #[trigger] ds.objects.contains_key(id) ==> {
            1 <= id && id < MAX_OBJECT_COUNT
                && wf_physical_object(ds.objects[id], ds.root_birth_txg)
        }
}

/// Named value projector hoisted to avoid closure-in-pattern Z3 warnings.
pub open spec fn obj_logical_at(ds: PhysicalDataset, id: ObjectId) -> LogicalObject {
    ds.objects[id].logical
}

/// Projection `L(ds)`: strips all pool-local physical metadata (`nlevels`,
/// `generation`, `birth_txg`, `phys_tag`, `meta_nlevels`, `meta_size`, `phys_root_tag`).
pub open spec fn project_logical(ds: PhysicalDataset) -> LogicalDataset {
    LogicalDataset {
        root_dir_id: ds.root_dir_id,
        meta_attrs: ds.meta_attrs,
        objects: Map::new(
            ds.objects.dom(),
            |id: ObjectId| obj_logical_at(ds, id),
        ),
    }
}

/// Initial empty physical dataset.
pub open spec fn empty_physical_dataset(phys_tag: nat) -> PhysicalDataset {
    PhysicalDataset {
        root_dir_id: META_DNODE_ID,
        meta_attrs: Attrs::zero(),
        meta_nlevels: 1,
        meta_size: 0,
        root_birth_txg: 0,
        objects: Map::empty(),
        phys_root_tag: phys_tag,
    }
}

/// Projection preserves well-formedness.
pub proof fn lemma_project_logical_wf(ds: PhysicalDataset, max_txg: Txg)
    requires
        wf_physical_dataset(ds, max_txg),
    ensures
        wf_logical_dataset(project_logical(ds)),
{
    let l = project_logical(ds);
    assert(l.objects.dom() == ds.objects.dom());
}

/// `L(empty_physical_dataset(_)) == empty_logical_dataset()`.
pub proof fn lemma_project_empty(phys_tag: nat)
    ensures
        project_logical(empty_physical_dataset(phys_tag)) == empty_logical_dataset(),
        wf_physical_dataset(empty_physical_dataset(phys_tag), 0),
{
    let l = project_logical(empty_physical_dataset(phys_tag));
    assert(l.objects =~= empty_logical_dataset().objects);
}

// ---------------------------------------------------------------------------
// Symbolic logical digest (axiom-free) & snapshot ancestry (A ⪯ B)
// ---------------------------------------------------------------------------

/// Symbolic 128-bit `logical_blake3` digest.
/// `Of(l)` models the honest digest of logical state `l`; `Forged(n)` models a
/// tampered/mismatched digest that must be rejected.
pub enum LogicalDigest {
    Of(LogicalDataset),
    Forged(nat),
}

/// A pinned snapshot on the sending pool.
pub struct Snapshot {
    pub manifest_id: ManifestId,
    pub lineage_id: LineageId,
    pub snap_txg: Txg,
    pub parent_manifest: Option<ManifestId>,
    pub dataset: PhysicalDataset,
    pub root_logical: LogicalDataset,
}

/// The §6.3 CoW birth-TXG soundness relation between `parent` (at `parent_txg`)
/// and `child`.
///
/// Matches the exact pruning rules in `crates/snapfs-core/src/send_inc.rs`:
/// 1. Any object with `generation <= parent_txg` existed in `parent` with the
///    same `(obj_type, generation)`.
/// 2. Any object with `root_birth_txg <= parent_txg` is completely identical to
///    `parent`'s copy (so O(1) root pruning is sound).
/// 3. For any surviving object with matching `(obj_type, generation)`, every
///    block with `block_birth_txg[b] <= parent_txg` existed in `parent` with
///    the exact same content and `block_birth_txg` (so O(1) subtree pruning is sound).
pub open spec fn cow_lineage_sound(
    parent: PhysicalDataset,
    child: PhysicalDataset,
    parent_txg: Txg,
) -> bool {
    parent.root_birth_txg <= parent_txg
        && (forall|id: ObjectId| #[trigger] child.objects.contains_key(id)
            && child.objects[id].generation <= parent_txg ==> {
            parent.objects.contains_key(id)
                && parent.objects[id].logical.obj_type == child.objects[id].logical.obj_type
                && parent.objects[id].generation == child.objects[id].generation
        })
        && (forall|id: ObjectId| #[trigger] child.objects.contains_key(id)
            && child.objects[id].root_birth_txg <= parent_txg ==> {
            parent.objects.contains_key(id)
                && parent.objects[id].logical == child.objects[id].logical
                && parent.objects[id].nlevels == child.objects[id].nlevels
                && parent.objects[id].generation == child.objects[id].generation
                && parent.objects[id].root_birth_txg == child.objects[id].root_birth_txg
                && parent.objects[id].block_birth_txg == child.objects[id].block_birth_txg
        })
        && (forall|id: ObjectId, b: BlockIdx|
            #[trigger] child.objects.contains_key(id)
                && parent.objects.contains_key(id)
                && child.objects[id].generation == parent.objects[id].generation
                && child.objects[id].logical.obj_type == parent.objects[id].logical.obj_type
                && #[trigger] child.objects[id].logical.blocks.contains_key(b)
                && child.objects[id].block_birth_txg[b] <= parent_txg ==> {
            parent.objects[id].logical.blocks.contains_key(b)
                && parent.objects[id].logical.blocks[b] == child.objects[id].logical.blocks[b]
                && parent.objects[id].block_birth_txg[b] == child.objects[id].block_birth_txg[b]
        })
}

/// Reflexivity of `cow_lineage_sound`.
pub proof fn lemma_cow_lineage_sound_refl(ds: PhysicalDataset, txg: Txg)
    requires
        ds.root_birth_txg <= txg,
    ensures
        cow_lineage_sound(ds, ds, txg),
{
}

/// Transitivity of `cow_lineage_sound` across multi-snapshot CoW chains.
pub proof fn lemma_cow_lineage_sound_trans(
    a: PhysicalDataset,
    b: PhysicalDataset,
    c: PhysicalDataset,
    ta: Txg,
    tb: Txg,
)
    requires
        cow_lineage_sound(a, b, ta),
        cow_lineage_sound(b, c, tb),
        ta <= tb,
        wf_physical_dataset(a, ta),
    ensures
        cow_lineage_sound(a, c, ta),
{
    assert forall|id: ObjectId, blk: BlockIdx|
        #[trigger] c.objects.contains_key(id)
            && a.objects.contains_key(id)
            && c.objects[id].generation == a.objects[id].generation
            && c.objects[id].logical.obj_type == a.objects[id].logical.obj_type
            && #[trigger] c.objects[id].logical.blocks.contains_key(blk)
            && c.objects[id].block_birth_txg[blk] <= ta
        implies
            a.objects[id].logical.blocks.contains_key(blk)
                && a.objects[id].logical.blocks[blk] == c.objects[id].logical.blocks[blk]
                && a.objects[id].block_birth_txg[blk] == c.objects[id].block_birth_txg[blk]
    by {
        assert(wf_physical_object(a.objects[id], a.root_birth_txg));
        assert(a.objects[id].generation <= a.root_birth_txg);
        assert(c.objects[id].generation <= tb);
        assert(b.objects.contains_key(id));
        assert(b.objects[id].generation == c.objects[id].generation);
        assert(b.objects[id].logical.obj_type == c.objects[id].logical.obj_type);
        assert(c.objects[id].block_birth_txg[blk] <= tb);
        assert(b.objects[id].logical.blocks.contains_key(blk));
        assert(b.objects[id].logical.blocks[blk] == c.objects[id].logical.blocks[blk]);
        assert(b.objects[id].block_birth_txg[blk] == c.objects[id].block_birth_txg[blk]);
    };
}

/// Inductive ancestry relation `A ⪯ B` within `snaps`, bounded by `fuel`.
pub open spec fn is_ancestor_in(
    snaps: Map<ManifestId, Snapshot>,
    base: ManifestId,
    target: ManifestId,
    fuel: nat,
) -> bool
    decreases fuel,
{
    if !snaps.contains_key(base) || !snaps.contains_key(target) {
        false
    } else if base == target {
        true
    } else if fuel == 0 {
        false
    } else {
        match snaps[target].parent_manifest {
            None => false,
            Some(p) =>
                snaps.contains_key(p)
                    && snaps[p].lineage_id == snaps[target].lineage_id
                    && snaps[p].snap_txg <= snaps[target].snap_txg
                    && is_ancestor_in(snaps, base, p, (fuel - 1) as nat),
        }
    }
}

/// Unbounded ancestry relation `A ⪯ B` in snapshot map `snaps`.
pub open spec fn is_ancestor(
    snaps: Map<ManifestId, Snapshot>,
    base: ManifestId,
    target: ManifestId,
) -> bool {
    exists|fuel: nat| is_ancestor_in(snaps, base, target, fuel)
}

/// Snapshot-graph well-formedness ensuring every parent link satisfies
/// `cow_lineage_sound` and monotone TXG/lineage order.
pub open spec fn wf_snapshot_graph(snaps: Map<ManifestId, Snapshot>, max_txg: Txg) -> bool {
    forall|mid: ManifestId| #[trigger] snaps.contains_key(mid) ==> {
            let s = snaps[mid];
            s.manifest_id == mid
                && wf_physical_dataset(s.dataset, s.snap_txg)
                && s.root_logical == project_logical(s.dataset)
                && s.dataset.root_birth_txg <= s.snap_txg
                && s.snap_txg <= max_txg
                && match s.parent_manifest {
                    None => true,
                    Some(p) =>
                        snaps.contains_key(p)
                            && p != mid
                            && snaps[p].lineage_id == s.lineage_id
                            && snaps[p].snap_txg <= s.snap_txg
                            && cow_lineage_sound(snaps[p].dataset, s.dataset, snaps[p].snap_txg),
                }
        }
}

/// Along any verified ancestor path `A ⪯ B` in a well-formed snapshot graph,
/// `cow_lineage_sound(A, B, A.snap_txg)` holds unconditionally.
pub proof fn lemma_ancestor_implies_cow_sound(
    snaps: Map<ManifestId, Snapshot>,
    base: ManifestId,
    target: ManifestId,
    max_txg: Txg,
    fuel: nat,
)
    requires
        wf_snapshot_graph(snaps, max_txg),
        is_ancestor_in(snaps, base, target, fuel),
    ensures
        snaps.contains_key(base) && snaps.contains_key(target),
        snaps[base].lineage_id == snaps[target].lineage_id,
        snaps[base].snap_txg <= snaps[target].snap_txg,
        cow_lineage_sound(snaps[base].dataset, snaps[target].dataset, snaps[base].snap_txg),
    decreases fuel,
{
    if base == target {
        lemma_cow_lineage_sound_refl(snaps[base].dataset, snaps[base].snap_txg);
    } else {
        let p = snaps[target].parent_manifest.unwrap();
        lemma_ancestor_implies_cow_sound(snaps, base, p, max_txg, (fuel - 1) as nat);
        lemma_cow_lineage_sound_trans(
            snaps[base].dataset,
            snaps[p].dataset,
            snaps[target].dataset,
            snaps[base].snap_txg,
            snaps[p].snap_txg,
        );
    }
}

/// Monotonicity of `is_ancestor_in` in fuel.
pub proof fn lemma_ancestor_in_weaken(
    snaps: Map<ManifestId, Snapshot>,
    a: ManifestId,
    b: ManifestId,
    f1: nat,
    f2: nat,
)
    requires
        is_ancestor_in(snaps, a, b, f1),
        f1 <= f2,
    ensures
        is_ancestor_in(snaps, a, b, f2),
    decreases f1,
{
    if a != b {
        let p = snaps[b].parent_manifest.unwrap();
        lemma_ancestor_in_weaken(snaps, a, p, (f1 - 1) as nat, (f2 - 1) as nat);
    }
}

/// Transitivity of `is_ancestor_in`.
pub proof fn lemma_ancestor_in_trans(
    snaps: Map<ManifestId, Snapshot>,
    a: ManifestId,
    b: ManifestId,
    c: ManifestId,
    f1: nat,
    f2: nat,
)
    requires
        is_ancestor_in(snaps, a, b, f1),
        is_ancestor_in(snaps, b, c, f2),
    ensures
        is_ancestor_in(snaps, a, c, f1 + f2),
    decreases f2,
{
    if b == c {
        lemma_ancestor_in_weaken(snaps, a, b, f1, f1 + f2);
    } else {
        let p = snaps[c].parent_manifest.unwrap();
        lemma_ancestor_in_trans(snaps, a, b, p, f1, (f2 - 1) as nat);
    }
}

/// Adding a new snapshot key preserves existing `is_ancestor_in` relations.
pub proof fn lemma_ancestor_in_insert_fresh(
    snaps: Map<ManifestId, Snapshot>,
    fresh_id: ManifestId,
    fresh_snap: Snapshot,
    a: ManifestId,
    b: ManifestId,
    fuel: nat,
)
    requires
        !snaps.contains_key(fresh_id),
        is_ancestor_in(snaps, a, b, fuel),
    ensures
        is_ancestor_in(snaps.insert(fresh_id, fresh_snap), a, b, fuel),
    decreases fuel,
{
    if a != b {
        let p = snaps[b].parent_manifest.unwrap();
        lemma_ancestor_in_insert_fresh(snaps, fresh_id, fresh_snap, a, p, (fuel - 1) as nat);
    }
}

// ---------------------------------------------------------------------------
// Stream framing, records, headers, and rejection reasons
// ---------------------------------------------------------------------------

/// Base reference carried in an incremental `StreamHeader`.
pub struct StreamBase {
    pub manifest_id: ManifestId,
    pub root_logical: LogicalDigest,
}

/// Canonical stream header (`crates/snapfs-core/src/stream.rs`).
pub struct StreamHeader {
    pub magic_ok: bool,
    pub version: u32,
    pub lineage_id: LineageId,
    pub target_root_phys: nat,
    pub target_root_logical: LogicalDigest,
    pub root_dir_id: ObjectId,
    pub base: Option<StreamBase>,
}

/// Stream payload and terminator records.
///
/// Matches `crates/snapfs-core/src/stream.rs`:
/// - `MetaObject` = `StreamRecord::Object` with `id == ObjectId::META_DNODE`
/// - `Object` = create / replace / truncate / height-span prune / `SETATTR`
/// - `FreeObjects` = unlink object slot(s)
/// - `Write` = non-zero 4 KiB block write
/// - `Free` = hole punch (`PUNCH`)
/// - `End` = explicit stream terminator counting preceding payload records
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StreamRecord {
    MetaObject {
        nlevels: u8,
        size: u64,
        attrs: Attrs,
    },
    Object {
        id: ObjectId,
        obj_type: ObjectKind,
        replace: bool,
        nlevels: u8,
        size: u64,
        attrs: Attrs,
    },
    FreeObjects {
        first: ObjectId,
        count: u64,
    },
    Write {
        id: ObjectId,
        block_idx: BlockIdx,
        data: BlockData,
    },
    Free {
        id: ObjectId,
        first_block: BlockIdx,
        count: u64,
    },
    End {
        record_count: u64,
    },
}

/// Framed stream chunk carrying sequence number and integrity check flag.
/// (Models the transport framing layer above `snapfs-core::stream.rs`.)
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StreamChunk {
    pub seq: u64,
    pub record: StreamRecord,
    pub mac_ok: bool,
}

/// Complete framed SnapFS send/recv stream.
pub struct Stream {
    pub header: StreamHeader,
    pub chunks: Seq<StreamChunk>,
}

/// Explicit rejection reasons returned by `send`/`recv`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    BadHeader,
    BaseManifestMismatch,
    BaseDigestMismatch,
    NonAncestorBase,
    ChunkCorrupted,
    ChunkOutOfOrder,
    MissingEnd,
    UnexpectedEnd,
    RecordCountMismatch,
    InvalidRecord,
    NonCanonicalHeight,
    ObjectNotFound,
    ObjectTypeMismatch,
    TargetDigestMismatch,
}

/// Outcome recorded on the receiver after attempting a `recv`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RecvOutcome {
    Accepted {
        stream_id: u64,
        local_commit_txg: Txg,
        is_incremental: bool,
    },
    Rejected {
        reason: RejectReason,
    },
}

/// Result helper for pure spec replay transitions.
pub enum SpecResult<T> {
    Ok(T),
    Err(RejectReason),
}

// ---------------------------------------------------------------------------
// Per-record framing & stream validation
// ---------------------------------------------------------------------------

/// Validate header magic and version.
pub open spec fn validate_header(h: StreamHeader) -> Option<RejectReason> {
    if !h.magic_ok || h.version != STREAM_VERSION {
        Some(RejectReason::BadHeader)
    } else {
        None
    }
}

/// Validate header base manifest and live root logical digest.
pub open spec fn validate_header_base(
    recv_live: PhysicalDataset,
    recv_base: Option<ManifestId>,
    h: StreamHeader,
) -> Option<RejectReason> {
    match h.base {
        None => None,
        Some(b) => {
            if recv_base != Some(b.manifest_id) {
                Some(RejectReason::BaseManifestMismatch)
            } else if b.root_logical != LogicalDigest::Of(project_logical(recv_live)) {
                Some(RejectReason::BaseDigestMismatch)
            } else {
                None
            }
        }
    }
}

/// Per-record validity rules matching `StreamRecord::validate` and `recv.rs`.
pub open spec fn validate_payload_record(r: StreamRecord) -> Option<RejectReason> {
    match r {
        StreamRecord::MetaObject { nlevels, .. } => {
            if nlevels == 0 || nlevels > MAX_NLEVELS {
                Some(RejectReason::NonCanonicalHeight)
            } else {
                None
            }
        }
        StreamRecord::Object { id, nlevels, .. } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT {
                Some(RejectReason::InvalidRecord)
            } else if nlevels == 0 || nlevels > MAX_NLEVELS {
                Some(RejectReason::NonCanonicalHeight)
            } else {
                None
            }
        }
        StreamRecord::FreeObjects { first, count } => {
            if count == 0 || (first as nat) + (count as nat) > (u64::MAX as nat) + 1 {
                Some(RejectReason::InvalidRecord)
            } else {
                None
            }
        }
        StreamRecord::Write { id, block_idx, data } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT || block_idx >= MAX_WRITE_BLOCK_COUNT || data == 0 {
                Some(RejectReason::InvalidRecord)
            } else {
                None
            }
        }
        StreamRecord::Free { id, first_block, count } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT || count == 0
                || (first_block as nat) + (count as nat) > (u64::MAX as nat) + 1
            {
                Some(RejectReason::InvalidRecord)
            } else {
                None
            }
        }
        StreamRecord::End { .. } => Some(RejectReason::UnexpectedEnd),
    }
}

/// Check payload chunks `i..chunks.len()-1` sequentially with MAC verification.
pub open spec fn validate_payload_prefix(
    chunks: Seq<StreamChunk>,
    i: nat,
) -> Option<RejectReason>
    decreases (chunks.len() - i) as int,
{
    if chunks.len() == 0 || i >= (chunks.len() - 1) as nat {
        None
    } else {
        let c = chunks[i as int];
        if !c.mac_ok {
            Some(RejectReason::ChunkCorrupted)
        } else if c.seq as nat != i {
            Some(RejectReason::ChunkOutOfOrder)
        } else {
            match validate_payload_record(c.record) {
                Some(err) => Some(err),
                None => validate_payload_prefix(chunks, i + 1),
            }
        }
    }
}

/// Extract payload `StreamRecord`s from the validated prefix `0..len-1`.
pub open spec fn extract_payload_records(chunks: Seq<StreamChunk>) -> Seq<StreamRecord> {
    if chunks.len() == 0 {
        Seq::empty()
    } else {
        Seq::new((chunks.len() - 1) as nat, |i: int| chunks[i].record)
    }
}

/// Validate chunk sequence numbering (`0..len`), MAC integrity, no premature
/// `End`, mandatory final `End { record_count }`, and extract payload records.
pub open spec fn validate_chunks(chunks: Seq<StreamChunk>) -> SpecResult<Seq<StreamRecord>> {
    if chunks.len() == 0 {
        SpecResult::Err(RejectReason::MissingEnd)
    } else {
        match validate_payload_prefix(chunks, 0) {
            Some(err) => SpecResult::Err(err),
            None => {
                let last_idx = (chunks.len() - 1) as int;
                let last = chunks[last_idx];
                if !last.mac_ok {
                    SpecResult::Err(RejectReason::ChunkCorrupted)
                } else if last.seq as nat != last_idx as nat {
                    SpecResult::Err(RejectReason::ChunkOutOfOrder)
                } else {
                    match last.record {
                        StreamRecord::End { record_count } => {
                            if record_count as nat != last_idx as nat {
                                SpecResult::Err(RejectReason::RecordCountMismatch)
                            } else {
                                SpecResult::Ok(extract_payload_records(chunks))
                            }
                        }
                        _ => SpecResult::Err(RejectReason::MissingEnd),
                    }
                }
            }
        }
    }
}

/// Named helper building the `i`-th framed chunk (hoisted to avoid closure-in-pattern warnings).
pub open spec fn frame_chunk_at(payload: Seq<StreamRecord>, i: int) -> StreamChunk {
    if i < payload.len() {
        StreamChunk {
            seq: i as u64,
            record: payload[i],
            mac_ok: true,
        }
    } else {
        StreamChunk {
            seq: i as u64,
            record: StreamRecord::End { record_count: payload.len() as u64 },
            mac_ok: true,
        }
    }
}

/// Wrap payload records into sequential MAC-valid chunks with terminating `End`.
pub open spec fn frame_stream(header: StreamHeader, payload: Seq<StreamRecord>) -> Stream {
    Stream {
        header,
        chunks: Seq::new(payload.len() + 1, |i: int| frame_chunk_at(payload, i)),
    }
}

proof fn lemma_validate_payload_prefix_framed(
    payload: Seq<StreamRecord>,
    chunks: Seq<StreamChunk>,
    i: nat,
)
    requires
        payload.len() < u64::MAX as nat,
        chunks.len() == payload.len() + 1,
        forall|j: int| 0 <= j && j < payload.len() ==>
            chunks[j] == frame_chunk_at(payload, j)
                && validate_payload_record(#[trigger] payload[j]) == None,
        i <= payload.len(),
    ensures
        validate_payload_prefix(chunks, i) == None,
    decreases payload.len() - i,
{
    if i < payload.len() {
        assert(chunks[i as int] == StreamChunk { seq: i as u64, record: payload[i as int], mac_ok: true });
        lemma_validate_payload_prefix_framed(payload, chunks, i + 1);
    }
}

/// Framing preserves every valid payload record and passes `validate_chunks`.
pub proof fn lemma_validate_framed_stream(payload: Seq<StreamRecord>)
    requires
        payload.len() < u64::MAX as nat,
        forall|i: int| 0 <= i && i < payload.len() ==>
            validate_payload_record(#[trigger] payload[i]) == None,
    ensures
        validate_chunks(Seq::new(payload.len() + 1, |i: int| frame_chunk_at(payload, i)))
            == SpecResult::Ok(payload),
{
    let chunks = Seq::new(payload.len() + 1, |i: int| frame_chunk_at(payload, i));
    lemma_validate_payload_prefix_framed(payload, chunks, 0);
    assert(extract_payload_records(chunks) =~= payload);
}

// ---------------------------------------------------------------------------
// Record application semantics (mirroring `crates/snapfs-core/src/recv.rs`)
// ---------------------------------------------------------------------------

/// Named predicate: block survives `size` truncation AND `nlevels` span pruning.
pub open spec fn block_within_size_and_span(b: BlockIdx, size: u64, nlevels: u8) -> bool {
    (b as nat) < size_block_span(size) && (b as nat) < max_blocks_for_nlevels(nlevels)
}

/// Remove all blocks at/beyond `ceil(size / 4096)` OR `64^(nlevels - 1)`.
pub open spec fn prune_blocks_past_size_and_span(
    blocks: Map<BlockIdx, BlockData>,
    size: u64,
    nlevels: u8,
) -> Map<BlockIdx, BlockData> {
    Map::new(
        blocks.dom().filter(|b: BlockIdx| block_within_size_and_span(b, size, nlevels)),
        |b: BlockIdx| blocks[b],
    )
}

pub open spec fn prune_births_past_size_and_span(
    births: Map<BlockIdx, Txg>,
    size: u64,
    nlevels: u8,
) -> Map<BlockIdx, Txg> {
    Map::new(
        births.dom().filter(|b: BlockIdx| block_within_size_and_span(b, size, nlevels)),
        |b: BlockIdx| births[b],
    )
}

/// Remove a half-open range `[first, first + count)` of blocks.
pub open spec fn punch_blocks(
    blocks: Map<BlockIdx, BlockData>,
    first: BlockIdx,
    count: u64,
) -> Map<BlockIdx, BlockData> {
    Map::new(
        blocks.dom().filter(|b: BlockIdx| !((first as nat) <= (b as nat) && (b as nat) < (first as nat) + (count as nat))),
        |b: BlockIdx| blocks[b],
    )
}

pub open spec fn punch_births(
    births: Map<BlockIdx, Txg>,
    first: BlockIdx,
    count: u64,
) -> Map<BlockIdx, Txg> {
    Map::new(
        births.dom().filter(|b: BlockIdx| !((first as nat) <= (b as nat) && (b as nat) < (first as nat) + (count as nat))),
        |b: BlockIdx| births[b],
    )
}

/// Remove objects whose ID lies in `[start, end_excl)`.
pub open spec fn remove_objects_in_range(
    objects: Map<ObjectId, PhysicalObject>,
    start: nat,
    end_excl: nat,
) -> Map<ObjectId, PhysicalObject> {
    Map::new(
        objects.dom().filter(|id: ObjectId| !(start <= (id as nat) && (id as nat) < end_excl)),
        |id: ObjectId| objects[id],
    )
}

/// Minimal `meta_size` covering `ids` without overflowing `u64`.
pub open spec fn compute_meta_size(ids: Set<ObjectId>) -> u64 {
    if has_meta_block_at_least(ids, 262144) {
        68_719_476_736u64
    } else if has_meta_block_at_least(ids, 4096) {
        1_073_741_824u64
    } else if has_meta_block_at_least(ids, 64) {
        16_777_216u64
    } else if has_meta_block_at_least(ids, 1) {
        262_144u64
    } else if ids.len() > 0 {
        BLOCK_SIZE
    } else {
        0
    }
}

/// `compute_meta_size(ids)` always covers every `id ∈ ids` below `MAX_OBJECT_COUNT`.
pub proof fn lemma_compute_meta_size_covers(ids: Set<ObjectId>)
    requires
        forall|id: ObjectId| #[trigger] ids.contains(id) ==> id < MAX_OBJECT_COUNT,
    ensures
        meta_size_covers(ids, compute_meta_size(ids)),
{
    assert forall|id: ObjectId| #[trigger] ids.contains(id)
        implies ((id as nat) / (DNODES_PER_BLOCK as nat)) < size_block_span(compute_meta_size(ids))
    by {
        assert(((id as nat) / (DNODES_PER_BLOCK as nat)) < 16_777_216);
        assert(ids.len() > 0) by {
            if ids.len() == 0 {
                assert(ids == Set::<ObjectId>::empty());
            }
        };
    };
}

/// Rebuild `meta_nlevels`, `meta_size`, and sanitized `root_dir_id` after mutating `objects`.
pub open spec fn normalize_meta(
    ds: PhysicalDataset,
    objects: Map<ObjectId, PhysicalObject>,
    new_root_dir: ObjectId,
    local_txg: Txg,
    phys_tag: nat,
) -> PhysicalDataset {
    PhysicalDataset {
        root_dir_id: if objects.contains_key(new_root_dir) { new_root_dir } else { META_DNODE_ID },
        meta_attrs: ds.meta_attrs,
        meta_nlevels: canonical_meta_nlevels(objects.dom()),
        meta_size: compute_meta_size(objects.dom()),
        root_birth_txg: local_txg,
        objects,
        phys_root_tag: phys_tag,
    }
}

/// Apply one validated `StreamRecord` to the receiver's staged `PhysicalDataset`.
pub open spec fn apply_record(
    ds: PhysicalDataset,
    rec: StreamRecord,
    local_txg: Txg,
    phys_tag: nat,
) -> SpecResult<PhysicalDataset> {
    match rec {
        StreamRecord::MetaObject { nlevels, size, attrs } => {
            if nlevels == 0 || nlevels > MAX_NLEVELS {
                SpecResult::Err(RejectReason::NonCanonicalHeight)
            } else {
                let span_objs = max_blocks_for_nlevels(nlevels) * (DNODES_PER_BLOCK as nat);
                let size_objs = size_block_span(size) * (DNODES_PER_BLOCK as nat);
                let lim = if span_objs < size_objs { span_objs } else { size_objs };
                let start = if lim < 1 { 1 } else { lim };
                let new_objs = remove_objects_in_range(ds.objects, start, MAX_OBJECT_COUNT as nat);
                let norm = normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag);
                SpecResult::Ok(PhysicalDataset { meta_attrs: attrs, ..norm })
            }
        }
        StreamRecord::Object { id, obj_type, replace, nlevels, size, attrs } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT {
                SpecResult::Err(RejectReason::InvalidRecord)
            } else if nlevels == 0 || nlevels > MAX_NLEVELS {
                SpecResult::Err(RejectReason::NonCanonicalHeight)
            } else if replace {
                let fresh = PhysicalObject {
                    logical: LogicalObject {
                        obj_type,
                        size,
                        attrs,
                        blocks: Map::empty(),
                    },
                    nlevels: 1,
                    generation: local_txg,
                    root_birth_txg: local_txg,
                    block_birth_txg: Map::empty(),
                    phys_tag,
                };
                let new_objs = ds.objects.insert(id, fresh);
                SpecResult::Ok(normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag))
            } else if !ds.objects.contains_key(id) {
                SpecResult::Err(RejectReason::ObjectNotFound)
            } else if ds.objects[id].logical.obj_type != obj_type {
                SpecResult::Err(RejectReason::ObjectTypeMismatch)
            } else {
                let old = ds.objects[id];
                let pruned_blks = prune_blocks_past_size_and_span(old.logical.blocks, size, nlevels);
                let pruned_births = prune_births_past_size_and_span(old.block_birth_txg, size, nlevels);
                let updated = PhysicalObject {
                    logical: LogicalObject {
                        obj_type,
                        size,
                        attrs,
                        blocks: pruned_blks,
                    },
                    nlevels: canonical_nlevels_of(pruned_blks.dom()),
                    generation: old.generation,
                    root_birth_txg: local_txg,
                    block_birth_txg: pruned_births,
                    phys_tag,
                };
                let new_objs = ds.objects.insert(id, updated);
                SpecResult::Ok(normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag))
            }
        }
        StreamRecord::FreeObjects { first, count } => {
            if count == 0 || (first as nat) + (count as nat) > (u64::MAX as nat) + 1 {
                SpecResult::Err(RejectReason::InvalidRecord)
            } else {
                let start = if first < 1 { 1 } else { first as nat };
                let end = (first as nat) + (count as nat);
                let new_objs = remove_objects_in_range(ds.objects, start, end);
                SpecResult::Ok(normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag))
            }
        }
        StreamRecord::Write { id, block_idx, data } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT || block_idx >= MAX_WRITE_BLOCK_COUNT || data == 0 {
                SpecResult::Err(RejectReason::InvalidRecord)
            } else if !ds.objects.contains_key(id) {
                SpecResult::Err(RejectReason::ObjectNotFound)
            } else {
                let old = ds.objects[id];
                if (block_idx as nat) >= size_block_span(old.logical.size) {
                    SpecResult::Err(RejectReason::InvalidRecord)
                } else {
                    let new_blks = old.logical.blocks.insert(block_idx, data);
                    let new_births = old.block_birth_txg.insert(block_idx, local_txg);
                    let updated = PhysicalObject {
                        logical: LogicalObject {
                            blocks: new_blks,
                            ..old.logical
                        },
                        nlevels: canonical_nlevels_of(new_blks.dom()),
                        generation: old.generation,
                        root_birth_txg: local_txg,
                        block_birth_txg: new_births,
                        phys_tag,
                    };
                    let new_objs = ds.objects.insert(id, updated);
                    SpecResult::Ok(normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag))
                }
            }
        }
        StreamRecord::Free { id, first_block, count } => {
            if id == META_DNODE_ID || id >= MAX_OBJECT_COUNT || count == 0
                || (first_block as nat) + (count as nat) > (u64::MAX as nat) + 1
            {
                SpecResult::Err(RejectReason::InvalidRecord)
            } else if !ds.objects.contains_key(id) {
                SpecResult::Err(RejectReason::ObjectNotFound)
            } else {
                let old = ds.objects[id];
                let new_blks = punch_blocks(old.logical.blocks, first_block, count);
                let new_births = punch_births(old.block_birth_txg, first_block, count);
                let updated = PhysicalObject {
                    logical: LogicalObject {
                        blocks: new_blks,
                        ..old.logical
                    },
                    nlevels: canonical_nlevels_of(new_blks.dom()),
                    generation: old.generation,
                    root_birth_txg: local_txg,
                    block_birth_txg: new_births,
                    phys_tag,
                };
                let new_objs = ds.objects.insert(id, updated);
                SpecResult::Ok(normalize_meta(ds, new_objs, ds.root_dir_id, local_txg, phys_tag))
            }
        }
        StreamRecord::End { .. } => SpecResult::Err(RejectReason::UnexpectedEnd),
    }
}

/// Apply a sequence of payload records left-to-right.
pub open spec fn apply_records(
    ds: PhysicalDataset,
    recs: Seq<StreamRecord>,
    local_txg: Txg,
    phys_tag: nat,
) -> SpecResult<PhysicalDataset>
    decreases recs.len(),
{
    if recs.len() == 0 {
        SpecResult::Ok(ds)
    } else {
        match apply_record(ds, recs[0], local_txg, phys_tag) {
            SpecResult::Err(e) => SpecResult::Err(e),
            SpecResult::Ok(ds1) => apply_records(ds1, recs.subrange(1, recs.len() as int), local_txg, phys_tag),
        }
    }
}

/// Applying a valid record preserves `wf_physical_dataset` (including canonical
/// height on every object and the meta-dnode).
pub proof fn lemma_apply_record_preserves_wf(
    ds: PhysicalDataset,
    rec: StreamRecord,
    local_txg: Txg,
    phys_tag: nat,
    ds1: PhysicalDataset,
)
    requires
        wf_physical_dataset(ds, local_txg),
        1 <= local_txg,
        apply_record(ds, rec, local_txg, phys_tag) == SpecResult::Ok(ds1),
    ensures
        wf_physical_dataset(ds1, local_txg),
{
    match rec {
        StreamRecord::MetaObject { .. }
        | StreamRecord::FreeObjects { .. } => {
            assert(ds1.objects.dom().subset_of(ds.objects.dom()));
            lemma_compute_meta_size_covers(ds1.objects.dom());
            lemma_canonical_meta_nlevels_covers(ds1.objects.dom());
        }
        StreamRecord::Object { id, replace, .. } => {
            assert(ds1.objects.dom() == ds.objects.dom().insert(id));
            lemma_compute_meta_size_covers(ds1.objects.dom());
            lemma_canonical_meta_nlevels_covers(ds1.objects.dom());
            if !replace {
                let old = ds.objects[id];
                let new_obj = ds1.objects[id];
                assert(new_obj.logical.blocks.dom().subset_of(old.logical.blocks.dom()));
                lemma_canonical_nlevels_sound_and_minimal(new_obj.logical.blocks.dom());
            } else {
                lemma_canonical_nlevels_sound_and_minimal(Set::empty());
                assert(canonical_nlevels_of(Set::empty()) == 1);
            }
        }
        StreamRecord::Write { id, block_idx, .. } => {
            assert(ds1.objects.dom() == ds.objects.dom());
            lemma_compute_meta_size_covers(ds1.objects.dom());
            lemma_canonical_meta_nlevels_covers(ds1.objects.dom());
            let old = ds.objects[id];
            let new_obj = ds1.objects[id];
            assert(new_obj.logical.blocks.dom() == old.logical.blocks.dom().insert(block_idx));
            lemma_canonical_nlevels_sound_and_minimal(new_obj.logical.blocks.dom());
        }
        StreamRecord::Free { id, .. } => {
            assert(ds1.objects.dom() == ds.objects.dom());
            lemma_compute_meta_size_covers(ds1.objects.dom());
            lemma_canonical_meta_nlevels_covers(ds1.objects.dom());
            let old = ds.objects[id];
            let new_obj = ds1.objects[id];
            assert(new_obj.logical.blocks.dom().subset_of(old.logical.blocks.dom()));
            lemma_canonical_nlevels_sound_and_minimal(new_obj.logical.blocks.dom());
        }
        StreamRecord::End { .. } => {
            assert(false);
        }
    }
}

/// Applying any sequence of records preserves `wf_physical_dataset`.
pub proof fn lemma_apply_records_preserves_wf(
    ds: PhysicalDataset,
    recs: Seq<StreamRecord>,
    local_txg: Txg,
    phys_tag: nat,
    ds_out: PhysicalDataset,
)
    requires
        wf_physical_dataset(ds, local_txg),
        1 <= local_txg,
        apply_records(ds, recs, local_txg, phys_tag) == SpecResult::Ok(ds_out),
    ensures
        wf_physical_dataset(ds_out, local_txg),
    decreases recs.len(),
{
    if recs.len() > 0 {
        match apply_record(ds, recs[0], local_txg, phys_tag) {
            SpecResult::Ok(ds1) => {
                lemma_apply_record_preserves_wf(ds, recs[0], local_txg, phys_tag, ds1);
                lemma_apply_records_preserves_wf(
                    ds1,
                    recs.subrange(1, recs.len() as int),
                    local_txg,
                    phys_tag,
                    ds_out,
                );
            }
            SpecResult::Err(_) => {
                assert(false);
            }
        }
    }
}

/// Concatenation law for `apply_records`.
pub proof fn lemma_apply_records_append(
    ds: PhysicalDataset,
    r1: Seq<StreamRecord>,
    r2: Seq<StreamRecord>,
    local_txg: Txg,
    phys_tag: nat,
    ds_mid: PhysicalDataset,
)
    requires
        apply_records(ds, r1, local_txg, phys_tag) == SpecResult::Ok(ds_mid),
    ensures
        apply_records(ds, r1 + r2, local_txg, phys_tag)
            == apply_records(ds_mid, r2, local_txg, phys_tag),
    decreases r1.len(),
{
    if r1.len() == 0 {
        assert(r1 + r2 =~= r2);
    } else {
        assert((r1 + r2)[0] == r1[0]);
        assert((r1 + r2).subrange(1, (r1 + r2).len() as int) =~= r1.subrange(1, r1.len() as int) + r2);
        match apply_record(ds, r1[0], local_txg, phys_tag) {
            SpecResult::Ok(ds1) => {
                lemma_apply_records_append(
                    ds1,
                    r1.subrange(1, r1.len() as int),
                    r2,
                    local_txg,
                    phys_tag,
                    ds_mid,
                );
            }
            SpecResult::Err(_) => {
                assert(false);
            }
        }
    }
}


/// Single-record evaluation law for `apply_records`.
proof fn lemma_apply_records_single(
    ds: PhysicalDataset,
    rec: StreamRecord,
    local_txg: Txg,
    phys_tag: nat,
    ds1: PhysicalDataset,
)
    requires
        apply_record(ds, rec, local_txg, phys_tag) == SpecResult::Ok(ds1),
    ensures
        apply_records(ds, seq![rec], local_txg, phys_tag) == SpecResult::Ok(ds1),
{
    let s = seq![rec];
    reveal_with_fuel(apply_records, 2);
    assert(s.len() == 1);
    assert(s[0] == rec);
    assert(s.subrange(1, 1) =~= Seq::empty());
}

/// Full `recv` execution (atomic single-TXG commit-or-rollback).
pub open spec fn recv_stream(
    recv_live: PhysicalDataset,
    recv_base: Option<ManifestId>,
    stream: Stream,
    local_txg: Txg,
    phys_tag: nat,
) -> SpecResult<PhysicalDataset> {
    match validate_header(stream.header) {
        Some(err) => SpecResult::Err(err),
        None => match validate_header_base(recv_live, recv_base, stream.header) {
            Some(err) => SpecResult::Err(err),
            None => match validate_chunks(stream.chunks) {
                SpecResult::Err(err) => SpecResult::Err(err),
                SpecResult::Ok(payload) => {
                    let start_ds = match stream.header.base {
                        None => empty_physical_dataset(phys_tag),
                        Some(_) => recv_live,
                    };
                    match apply_records(start_ds, payload, local_txg, phys_tag) {
                        SpecResult::Err(err) => SpecResult::Err(err),
                        SpecResult::Ok(applied) => {
                            let final_ds = normalize_meta(
                                applied,
                                applied.objects,
                                stream.header.root_dir_id,
                                local_txg,
                                phys_tag,
                            );
                            if LogicalDigest::Of(project_logical(final_ds)) != stream.header.target_root_logical {
                                SpecResult::Err(RejectReason::TargetDigestMismatch)
                            } else {
                                SpecResult::Ok(final_ds)
                            }
                        }
                    }
                }
            },
        },
    }
}

/// Any accepted `recv_stream` produces a well-formed physical dataset (canonical
/// heights everywhere) whose logical projection matches `target_root_logical`.
pub proof fn lemma_recv_stream_sound(
    recv_live: PhysicalDataset,
    recv_base: Option<ManifestId>,
    stream: Stream,
    local_txg: Txg,
    phys_tag: nat,
    out_ds: PhysicalDataset,
)
    requires
        wf_physical_dataset(recv_live, local_txg),
        1 <= local_txg,
        recv_stream(recv_live, recv_base, stream, local_txg, phys_tag) == SpecResult::Ok(out_ds),
    ensures
        wf_physical_dataset(out_ds, local_txg),
        LogicalDigest::Of(project_logical(out_ds)) == stream.header.target_root_logical,
{
    match validate_chunks(stream.chunks) {
        SpecResult::Ok(payload) => {
            let start_ds = match stream.header.base {
                None => empty_physical_dataset(phys_tag),
                Some(_) => recv_live,
            };
            assert(wf_physical_dataset(start_ds, local_txg)) by {
                if stream.header.base.is_none() {
                    lemma_project_empty(phys_tag);
                }
            };
            match apply_records(start_ds, payload, local_txg, phys_tag) {
                SpecResult::Ok(applied) => {
                    lemma_apply_records_preserves_wf(start_ds, payload, local_txg, phys_tag, applied);
                    lemma_compute_meta_size_covers(applied.objects.dom());
                    lemma_canonical_meta_nlevels_covers(applied.objects.dom());
                }
                SpecResult::Err(_) => assert(false),
            }
        }
        SpecResult::Err(_) => assert(false),
    }
}

// ---------------------------------------------------------------------------
// Sender record encoding (`send_full` and `send_incremental`) & exactness proofs
// ---------------------------------------------------------------------------

/// `Write` record sequence emitted for a list of block indices `blk_order`.
pub open spec fn emit_writes_for(
    id: ObjectId,
    obj: LogicalObject,
    blk_order: Seq<BlockIdx>,
) -> Seq<StreamRecord> {
    Seq::new(
        blk_order.len(),
        |i: int| StreamRecord::Write {
            id,
            block_idx: blk_order[i],
            data: obj.blocks[blk_order[i]],
        },
    )
}

/// `Free` record sequence emitted for a list of hole block indices `free_order`.
pub open spec fn emit_frees_for(
    id: ObjectId,
    free_order: Seq<BlockIdx>,
) -> Seq<StreamRecord> {
    Seq::new(
        free_order.len(),
        |i: int| StreamRecord::Free {
            id,
            first_block: free_order[i],
            count: 1,
        },
    )
}

/// Witness predicate: `free_order` covers every removed block in `base \ target`
/// that is NOT already dropped by `size` truncation or `nlevels` span pruning.
///
/// Crucially, blocks `>= max_blocks_for_nlevels(target.nlevels)` (such as block 10
/// in the §6.3 height-collapse counterexample) do **not** need a `Free` record.
pub open spec fn free_order_valid(
    base_obj: PhysicalObject,
    target_obj: PhysicalObject,
    free_order: Seq<BlockIdx>,
) -> bool {
    let size_lim = size_block_span(target_obj.logical.size);
    let span_lim = max_blocks_for_nlevels(target_obj.nlevels);
    (forall|i: int| 0 <= i && i < free_order.len() ==> {
        let b = #[trigger] free_order[i];
        b < MAX_WRITE_BLOCK_COUNT && !target_obj.logical.blocks.contains_key(b)
    })
        && (forall|b: BlockIdx| #[trigger] base_obj.logical.blocks.contains_key(b)
            && !target_obj.logical.blocks.contains_key(b)
            && (b as nat) < size_lim
            && (b as nat) < span_lim ==> free_order.contains(b))
}

/// Witness predicate: `write_order` covers every block in `target` whose
/// `block_birth_txg > base_txg` (and never writes a block absent from `target`).
pub open spec fn write_order_valid_inc(
    target_obj: PhysicalObject,
    base_txg: Txg,
    write_order: Seq<BlockIdx>,
) -> bool {
    (forall|i: int| 0 <= i && i < write_order.len() ==>
        target_obj.logical.blocks.contains_key(#[trigger] write_order[i]))
        && (forall|b: BlockIdx| #[trigger] target_obj.logical.blocks.contains_key(b)
            && target_obj.block_birth_txg[b] > base_txg ==> write_order.contains(b))
}

/// Witness predicate: `write_order` covers every live block in `target`.
pub open spec fn write_order_valid_full(
    target_obj: PhysicalObject,
    write_order: Seq<BlockIdx>,
) -> bool {
    (forall|i: int| 0 <= i && i < write_order.len() ==>
        target_obj.logical.blocks.contains_key(#[trigger] write_order[i]))
        && (forall|b: BlockIdx| #[trigger] target_obj.logical.blocks.contains_key(b)
            ==> write_order.contains(b))
}

/// Apply a sequence of `Write` records emitted from `target_obj` to `ds[id]`.
/// Allows pre-existing blocks to differ if they are overwritten by `blk_order`.
proof fn lemma_apply_emit_writes(
    ds: PhysicalDataset,
    id: ObjectId,
    target_obj: LogicalObject,
    blk_order: Seq<BlockIdx>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_logical_object(target_obj),
        1 <= id && id < MAX_OBJECT_COUNT,
        ds.objects.contains_key(id),
        ds.objects[id].logical.obj_type == target_obj.obj_type,
        ds.objects[id].logical.size == target_obj.size,
        ds.objects[id].logical.attrs == target_obj.attrs,
        forall|i: int| 0 <= i && i < blk_order.len() ==>
            target_obj.blocks.contains_key(#[trigger] blk_order[i]),
        forall|b: BlockIdx| #[trigger] ds.objects[id].logical.blocks.contains_key(b) ==>
            target_obj.blocks.contains_key(b)
                && (!blk_order.contains(b) ==> ds.objects[id].logical.blocks[b] == target_obj.blocks[b]),
    ensures
        exists|ds_out: PhysicalDataset| {
            apply_records(ds, emit_writes_for(id, target_obj, blk_order), local_txg, phys_tag)
                == SpecResult::Ok(ds_out)
            && ds_out.objects.dom() == ds.objects.dom()
            && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                ds_out.objects[other] == ds.objects[other])
            && ds_out.meta_attrs == ds.meta_attrs
            && ds_out.objects[id].logical.obj_type == target_obj.obj_type
            && ds_out.objects[id].logical.size == target_obj.size
            && ds_out.objects[id].logical.attrs == target_obj.attrs
            && (forall|b: BlockIdx| #[trigger] ds_out.objects[id].logical.blocks.contains_key(b) <==>
                (ds.objects[id].logical.blocks.contains_key(b) || blk_order.contains(b)))
            && (forall|b: BlockIdx| #[trigger] ds_out.objects[id].logical.blocks.contains_key(b) ==>
                ds_out.objects[id].logical.blocks[b] == target_obj.blocks[b])
        },
    decreases blk_order.len(),
{
    let recs = emit_writes_for(id, target_obj, blk_order);
    if blk_order.len() == 0 {
        assert(recs.len() == 0);
        assert(apply_records(ds, recs, local_txg, phys_tag) == SpecResult::Ok(ds));
    } else {
        let b0 = blk_order[0];
        let tail = blk_order.subrange(1, blk_order.len() as int);
        assert(recs.subrange(1, recs.len() as int) =~= emit_writes_for(id, target_obj, tail));
        assert(target_obj.blocks.contains_key(b0));
        match apply_record(ds, recs[0], local_txg, phys_tag) {
            SpecResult::Ok(ds1) => {
                assert forall|b: BlockIdx| #[trigger] ds1.objects[id].logical.blocks.contains_key(b)
                    implies target_obj.blocks.contains_key(b)
                        && (!tail.contains(b) ==> ds1.objects[id].logical.blocks[b] == target_obj.blocks[b])
                by {
                    if b == b0 {
                        assert(ds1.objects[id].logical.blocks[b0] == target_obj.blocks[b0]);
                    } else {
                        assert(ds.objects[id].logical.blocks.contains_key(b));
                        if !tail.contains(b) {
                            assert(!blk_order.contains(b)) by {
                                if blk_order.contains(b) {
                                    let idx = choose|k: int| 0 <= k && k < blk_order.len() && blk_order[k] == b;
                                    assert(idx >= 1);
                                    assert(tail[idx - 1] == b);
                                }
                            };
                        }
                    }
                };
                lemma_apply_emit_writes(ds1, id, target_obj, tail, local_txg, phys_tag);
                let ds_out = choose|d: PhysicalDataset| {
                    apply_records(ds1, emit_writes_for(id, target_obj, tail), local_txg, phys_tag)
                        == SpecResult::Ok(d)
                    && d.objects.dom() == ds1.objects.dom()
                    && (forall|other: ObjectId| other != id && ds1.objects.contains_key(other) ==>
                        d.objects[other] == ds1.objects[other])
                    && d.meta_attrs == ds1.meta_attrs
                    && d.objects[id].logical.obj_type == target_obj.obj_type
                    && d.objects[id].logical.size == target_obj.size
                    && d.objects[id].logical.attrs == target_obj.attrs
                    && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) <==>
                        (ds1.objects[id].logical.blocks.contains_key(b) || tail.contains(b)))
                    && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) ==>
                        d.objects[id].logical.blocks[b] == target_obj.blocks[b])
                };
                assert forall|b: BlockIdx|
                    (ds.objects[id].logical.blocks.contains_key(b) || blk_order.contains(b))
                        <==> (ds1.objects[id].logical.blocks.contains_key(b) || tail.contains(b))
                by {
                    if blk_order.contains(b) {
                        let idx = choose|k: int| 0 <= k && k < blk_order.len() && blk_order[k] == b;
                        if idx == 0 {
                            assert(b == b0);
                        } else {
                            assert(tail[idx - 1] == b);
                        }
                    }
                    if tail.contains(b) {
                        let idx = choose|k: int| 0 <= k && k < tail.len() && tail[k] == b;
                        assert(blk_order[idx + 1] == b);
                    }
                };
                assert(apply_records(ds, recs, local_txg, phys_tag) == SpecResult::Ok(ds_out));
            }
            SpecResult::Err(_) => {
                assert(false);
            }
        }
    }
}

/// Apply a sequence of single-block `Free` records to `ds[id]`.
proof fn lemma_apply_emit_frees(
    ds: PhysicalDataset,
    id: ObjectId,
    free_order: Seq<BlockIdx>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        1 <= id && id < MAX_OBJECT_COUNT,
        ds.objects.contains_key(id),
        forall|i: int| 0 <= i && i < free_order.len() ==>
            (#[trigger] free_order[i]) < MAX_WRITE_BLOCK_COUNT,
    ensures
        exists|ds_out: PhysicalDataset| {
            apply_records(ds, emit_frees_for(id, free_order), local_txg, phys_tag)
                == SpecResult::Ok(ds_out)
            && ds_out.objects.dom() == ds.objects.dom()
            && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                ds_out.objects[other] == ds.objects[other])
            && ds_out.meta_attrs == ds.meta_attrs
            && ds_out.objects[id].logical.obj_type == ds.objects[id].logical.obj_type
            && ds_out.objects[id].logical.size == ds.objects[id].logical.size
            && ds_out.objects[id].logical.attrs == ds.objects[id].logical.attrs
            && (forall|b: BlockIdx| #[trigger] ds_out.objects[id].logical.blocks.contains_key(b) <==>
                (ds.objects[id].logical.blocks.contains_key(b) && !free_order.contains(b)))
            && (forall|b: BlockIdx| #[trigger] ds_out.objects[id].logical.blocks.contains_key(b) ==>
                ds_out.objects[id].logical.blocks[b] == ds.objects[id].logical.blocks[b])
        },
    decreases free_order.len(),
{
    let recs = emit_frees_for(id, free_order);
    if free_order.len() == 0 {
        assert(recs.len() == 0);
        assert(apply_records(ds, recs, local_txg, phys_tag) == SpecResult::Ok(ds));
    } else {
        let b0 = free_order[0];
        let tail = free_order.subrange(1, free_order.len() as int);
        assert(recs.subrange(1, recs.len() as int) =~= emit_frees_for(id, tail));
        match apply_record(ds, recs[0], local_txg, phys_tag) {
            SpecResult::Ok(ds1) => {
                lemma_apply_emit_frees(ds1, id, tail, local_txg, phys_tag);
                let ds_out = choose|d: PhysicalDataset| {
                    apply_records(ds1, emit_frees_for(id, tail), local_txg, phys_tag)
                        == SpecResult::Ok(d)
                    && d.objects.dom() == ds1.objects.dom()
                    && (forall|other: ObjectId| other != id && ds1.objects.contains_key(other) ==>
                        d.objects[other] == ds1.objects[other])
                    && d.meta_attrs == ds1.meta_attrs
                    && d.objects[id].logical.obj_type == ds1.objects[id].logical.obj_type
                    && d.objects[id].logical.size == ds1.objects[id].logical.size
                    && d.objects[id].logical.attrs == ds1.objects[id].logical.attrs
                    && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) <==>
                        (ds1.objects[id].logical.blocks.contains_key(b) && !tail.contains(b)))
                    && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) ==>
                        d.objects[id].logical.blocks[b] == ds1.objects[id].logical.blocks[b])
                };
                assert forall|b: BlockIdx|
                    (ds.objects[id].logical.blocks.contains_key(b) && !free_order.contains(b))
                        <==> (ds1.objects[id].logical.blocks.contains_key(b) && !tail.contains(b))
                by {
                    if b == b0 {
                        assert(free_order[0] == b);
                    }
                    if free_order.contains(b) && b != b0 {
                        let idx = choose|k: int| 0 <= k && k < free_order.len() && free_order[k] == b;
                        assert(idx >= 1);
                        assert(tail[idx - 1] == b);
                    }
                    if tail.contains(b) {
                        let idx = choose|k: int| 0 <= k && k < tail.len() && tail[k] == b;
                        assert(free_order[idx + 1] == b);
                    }
                };
                assert(apply_records(ds, recs, local_txg, phys_tag) == SpecResult::Ok(ds_out));
            }
            SpecResult::Err(_) => {
                assert(false);
            }
        }
    }
}

/// Full per-object record sequence (`Object { replace: true }` + all `Write`s).
pub open spec fn encode_object_full(
    id: ObjectId,
    target_obj: PhysicalObject,
    write_order: Seq<BlockIdx>,
) -> Seq<StreamRecord> {
    seq![StreamRecord::Object {
        id,
        obj_type: target_obj.logical.obj_type,
        replace: true,
        nlevels: target_obj.nlevels,
        size: target_obj.logical.size,
        attrs: target_obj.logical.attrs,
    }] + emit_writes_for(id, target_obj.logical, write_order)
}

/// Incremental per-object record sequence (`Object { replace: false }` + `Free`s + `Write`s).
pub open spec fn encode_object_inc(
    id: ObjectId,
    target_obj: PhysicalObject,
    free_order: Seq<BlockIdx>,
    write_order: Seq<BlockIdx>,
) -> Seq<StreamRecord> {
    seq![StreamRecord::Object {
        id,
        obj_type: target_obj.logical.obj_type,
        replace: false,
        nlevels: target_obj.nlevels,
        size: target_obj.logical.size,
        attrs: target_obj.logical.attrs,
    }] + emit_frees_for(id, free_order) + emit_writes_for(id, target_obj.logical, write_order)
}

/// All records in `encode_object_full` pass `validate_payload_record`.
pub proof fn lemma_encode_object_full_valid(
    id: ObjectId,
    target_obj: PhysicalObject,
    write_order: Seq<BlockIdx>,
)
    requires
        1 <= id && id < MAX_OBJECT_COUNT,
        wf_physical_object(target_obj, target_obj.root_birth_txg),
        write_order_valid_full(target_obj, write_order),
    ensures
        forall|i: int| 0 <= i && i < encode_object_full(id, target_obj, write_order).len() ==>
            validate_payload_record(#[trigger] encode_object_full(id, target_obj, write_order)[i]) == None,
{
    let recs = encode_object_full(id, target_obj, write_order);
    assert forall|i: int| 0 <= i && i < recs.len()
        implies validate_payload_record(#[trigger] recs[i]) == None
    by {
        if i >= 1 {
            assert(target_obj.logical.blocks.contains_key(write_order[i - 1]));
        }
    };
}

/// All records in `encode_object_inc` pass `validate_payload_record`.
pub proof fn lemma_encode_object_inc_valid(
    id: ObjectId,
    base_obj: PhysicalObject,
    target_obj: PhysicalObject,
    base_txg: Txg,
    free_order: Seq<BlockIdx>,
    write_order: Seq<BlockIdx>,
)
    requires
        1 <= id && id < MAX_OBJECT_COUNT,
        wf_physical_object(target_obj, target_obj.root_birth_txg),
        free_order_valid(base_obj, target_obj, free_order),
        write_order_valid_inc(target_obj, base_txg, write_order),
    ensures
        forall|i: int| 0 <= i && i < encode_object_inc(id, target_obj, free_order, write_order).len() ==>
            validate_payload_record(#[trigger] encode_object_inc(id, target_obj, free_order, write_order)[i]) == None,
{
    let recs = encode_object_inc(id, target_obj, free_order, write_order);
    let flen = free_order.len();
    assert forall|i: int| 0 <= i && i < recs.len()
        implies validate_payload_record(#[trigger] recs[i]) == None
    by {
        if i >= 1 && i < 1 + flen {
            assert(free_order[i - 1] < MAX_WRITE_BLOCK_COUNT);
        } else if i >= 1 + flen {
            assert(target_obj.logical.blocks.contains_key(write_order[i - 1 - flen]));
        }
    };
}

/// Exactness lemma for replacing/creating a single object via `encode_object_full`.
pub proof fn lemma_apply_object_full_exact(
    ds: PhysicalDataset,
    id: ObjectId,
    target_obj: PhysicalObject,
    write_order: Seq<BlockIdx>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_physical_dataset(ds, local_txg),
        1 <= local_txg,
        1 <= id && id < MAX_OBJECT_COUNT,
        wf_physical_object(target_obj, target_obj.root_birth_txg),
        write_order_valid_full(target_obj, write_order),
    ensures
        exists|ds_out: PhysicalDataset| {
            apply_records(ds, encode_object_full(id, target_obj, write_order), local_txg, phys_tag)
                == SpecResult::Ok(ds_out)
            && wf_physical_dataset(ds_out, local_txg)
            && ds_out.objects.dom() == ds.objects.dom().insert(id)
            && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                ds_out.objects[other] == ds.objects[other])
            && ds_out.meta_attrs == ds.meta_attrs
            && ds_out.objects[id].logical == target_obj.logical
            && ds_out.objects[id].nlevels == target_obj.nlevels
        },
{
    let obj_rec = StreamRecord::Object {
        id,
        obj_type: target_obj.logical.obj_type,
        replace: true,
        nlevels: target_obj.nlevels,
        size: target_obj.logical.size,
        attrs: target_obj.logical.attrs,
    };
    let head = seq![obj_rec];
    let writes = emit_writes_for(id, target_obj.logical, write_order);
    let ds1 = match apply_record(ds, obj_rec, local_txg, phys_tag) {
        SpecResult::Ok(d) => d,
        SpecResult::Err(_) => ds,
    };
    assert(apply_record(ds, obj_rec, local_txg, phys_tag) == SpecResult::Ok(ds1));
    lemma_apply_records_single(ds, obj_rec, local_txg, phys_tag, ds1);
    lemma_apply_records_append(ds, head, writes, local_txg, phys_tag, ds1);
    lemma_apply_emit_writes(ds1, id, target_obj.logical, write_order, local_txg, phys_tag);
    let ds_out = choose|d: PhysicalDataset| {
        apply_records(ds1, writes, local_txg, phys_tag) == SpecResult::Ok(d)
        && d.objects.dom() == ds1.objects.dom()
        && (forall|other: ObjectId| other != id && ds1.objects.contains_key(other) ==>
            d.objects[other] == ds1.objects[other])
        && d.meta_attrs == ds1.meta_attrs
        && d.objects[id].logical.obj_type == target_obj.logical.obj_type
        && d.objects[id].logical.size == target_obj.logical.size
        && d.objects[id].logical.attrs == target_obj.logical.attrs
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) <==>
            (ds1.objects[id].logical.blocks.contains_key(b) || write_order.contains(b)))
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) ==>
            d.objects[id].logical.blocks[b] == target_obj.logical.blocks[b])
    };
    assert(ds_out.objects[id].logical.blocks =~= target_obj.logical.blocks) by {
        assert forall|b: BlockIdx| ds_out.objects[id].logical.blocks.contains_key(b)
            <==> target_obj.logical.blocks.contains_key(b)
        by {
            if target_obj.logical.blocks.contains_key(b) {
                assert(write_order.contains(b));
            } else {
                assert(!ds1.objects[id].logical.blocks.contains_key(b));
                if write_order.contains(b) {
                    let k = choose|k: int| 0 <= k && k < write_order.len() && write_order[k] == b;
                    assert(target_obj.logical.blocks.contains_key(write_order[k]));
                    assert(false);
                }
            }
        };
    };
    assert(ds_out.objects[id].logical == target_obj.logical);
    lemma_apply_records_preserves_wf(ds, head + writes, local_txg, phys_tag, ds_out);
    assert(ds_out.objects[id].nlevels == target_obj.nlevels);
}

/// Core exactness lemma for updating a single object in place via
/// `encode_object_inc` under `cow_lineage_sound` — handles overwrite, hole
/// punch, truncate, `SETATTR`, AND the §6.3 height-collapse case with no `Free`
/// emitted for blocks beyond `64^(target.nlevels - 1)`.
pub proof fn lemma_apply_object_inc_exact(
    ds: PhysicalDataset,
    base_ds: PhysicalDataset,
    target_ds: PhysicalDataset,
    base_txg: Txg,
    id: ObjectId,
    free_order: Seq<BlockIdx>,
    write_order: Seq<BlockIdx>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_physical_dataset(ds, local_txg),
        1 <= local_txg,
        1 <= id && id < MAX_OBJECT_COUNT,
        cow_lineage_sound(base_ds, target_ds, base_txg),
        base_ds.objects.contains_key(id),
        target_ds.objects.contains_key(id),
        ds.objects.contains_key(id),
        ds.objects[id].logical == base_ds.objects[id].logical,
        base_ds.objects[id].generation == target_ds.objects[id].generation,
        base_ds.objects[id].logical.obj_type == target_ds.objects[id].logical.obj_type,
        wf_physical_object(target_ds.objects[id], target_ds.root_birth_txg),
        free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order),
        write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
    ensures
        exists|ds_out: PhysicalDataset| {
            apply_records(
                ds,
                encode_object_inc(id, target_ds.objects[id], free_order, write_order),
                local_txg,
                phys_tag,
            ) == SpecResult::Ok(ds_out)
            && wf_physical_dataset(ds_out, local_txg)
            && ds_out.objects.dom() == ds.objects.dom()
            && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                ds_out.objects[other] == ds.objects[other])
            && ds_out.meta_attrs == ds.meta_attrs
            && ds_out.objects[id].logical == target_ds.objects[id].logical
            && ds_out.objects[id].nlevels == target_ds.objects[id].nlevels
        },
{
    let target_obj = target_ds.objects[id];
    let base_obj = base_ds.objects[id];
    let obj_rec = StreamRecord::Object {
        id,
        obj_type: target_obj.logical.obj_type,
        replace: false,
        nlevels: target_obj.nlevels,
        size: target_obj.logical.size,
        attrs: target_obj.logical.attrs,
    };
    let head = seq![obj_rec];
    let frees = emit_frees_for(id, free_order);
    let writes = emit_writes_for(id, target_obj.logical, write_order);
    let ds1 = match apply_record(ds, obj_rec, local_txg, phys_tag) {
        SpecResult::Ok(d) => d,
        SpecResult::Err(_) => ds,
    };
    assert(apply_record(ds, obj_rec, local_txg, phys_tag) == SpecResult::Ok(ds1));
    lemma_apply_records_single(ds, obj_rec, local_txg, phys_tag, ds1);
    lemma_apply_records_append(ds, head, frees, local_txg, phys_tag, ds1);
    lemma_apply_emit_frees(ds1, id, free_order, local_txg, phys_tag);
    let ds2 = choose|d: PhysicalDataset| {
        apply_records(ds1, frees, local_txg, phys_tag) == SpecResult::Ok(d)
        && d.objects.dom() == ds1.objects.dom()
        && (forall|other: ObjectId| other != id && ds1.objects.contains_key(other) ==>
            d.objects[other] == ds1.objects[other])
        && d.meta_attrs == ds1.meta_attrs
        && d.objects[id].logical.obj_type == ds1.objects[id].logical.obj_type
        && d.objects[id].logical.size == ds1.objects[id].logical.size
        && d.objects[id].logical.attrs == ds1.objects[id].logical.attrs
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) <==>
            (ds1.objects[id].logical.blocks.contains_key(b) && !free_order.contains(b)))
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) ==>
            d.objects[id].logical.blocks[b] == ds1.objects[id].logical.blocks[b])
    };
    assert(apply_records(ds, head + frees, local_txg, phys_tag) == SpecResult::Ok(ds2));
    lemma_apply_records_append(ds, head + frees, writes, local_txg, phys_tag, ds2);

    assert forall|b: BlockIdx| #[trigger] ds2.objects[id].logical.blocks.contains_key(b)
        implies target_obj.logical.blocks.contains_key(b)
            && (!write_order.contains(b) ==> ds2.objects[id].logical.blocks[b] == target_obj.logical.blocks[b])
    by {
        assert(ds1.objects[id].logical.blocks.contains_key(b));
        assert(base_obj.logical.blocks.contains_key(b));
        assert((b as nat) < size_block_span(target_obj.logical.size));
        assert((b as nat) < max_blocks_for_nlevels(target_obj.nlevels));
        if !target_obj.logical.blocks.contains_key(b) {
            assert(free_order.contains(b));
            assert(false);
        }
        if !write_order.contains(b) {
            assert(target_obj.block_birth_txg[b] <= base_txg);
            assert(base_obj.logical.blocks[b] == target_obj.logical.blocks[b]);
        }
    };
    lemma_apply_emit_writes(ds2, id, target_obj.logical, write_order, local_txg, phys_tag);
    let ds_out = choose|d: PhysicalDataset| {
        apply_records(ds2, writes, local_txg, phys_tag) == SpecResult::Ok(d)
        && d.objects.dom() == ds2.objects.dom()
        && (forall|other: ObjectId| other != id && ds2.objects.contains_key(other) ==>
            d.objects[other] == ds2.objects[other])
        && d.meta_attrs == ds2.meta_attrs
        && d.objects[id].logical.obj_type == target_obj.logical.obj_type
        && d.objects[id].logical.size == target_obj.logical.size
        && d.objects[id].logical.attrs == target_obj.logical.attrs
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) <==>
            (ds2.objects[id].logical.blocks.contains_key(b) || write_order.contains(b)))
        && (forall|b: BlockIdx| #[trigger] d.objects[id].logical.blocks.contains_key(b) ==>
            d.objects[id].logical.blocks[b] == target_obj.logical.blocks[b])
    };
    assert(ds_out.objects[id].logical.blocks =~= target_obj.logical.blocks) by {
        assert forall|b: BlockIdx| ds_out.objects[id].logical.blocks.contains_key(b)
            <==> target_obj.logical.blocks.contains_key(b)
        by {
            if target_obj.logical.blocks.contains_key(b) {
                if target_obj.block_birth_txg[b] > base_txg {
                    assert(write_order.contains(b));
                } else {
                    assert(base_obj.logical.blocks.contains_key(b));
                    assert((b as nat) < size_block_span(target_obj.logical.size));
                    lemma_canonical_nlevels_sound_and_minimal(target_obj.logical.blocks.dom());
                    assert((b as nat) < max_blocks_for_nlevels(target_obj.nlevels));
                    assert(ds1.objects[id].logical.blocks.contains_key(b));
                    if free_order.contains(b) {
                        let k = choose|k: int| 0 <= k && k < free_order.len() && free_order[k] == b;
                        assert(!target_obj.logical.blocks.contains_key(free_order[k]));
                        assert(false);
                    }
                    assert(ds2.objects[id].logical.blocks.contains_key(b));
                }
            } else {
                if write_order.contains(b) {
                    let k = choose|k: int| 0 <= k && k < write_order.len() && write_order[k] == b;
                    assert(target_obj.logical.blocks.contains_key(write_order[k]));
                    assert(false);
                }
                if ds2.objects[id].logical.blocks.contains_key(b) {
                    assert(target_obj.logical.blocks.contains_key(b));
                    assert(false);
                }
            }
        };
    };
    assert(ds_out.objects[id].logical == target_obj.logical);
    lemma_apply_records_preserves_wf(ds, head + frees + writes, local_txg, phys_tag, ds_out);
    assert(ds_out.objects[id].nlevels == target_obj.nlevels);
}

// ---------------------------------------------------------------------------
// Dataset-level `send_full` / `send_incremental` plans & exactness theorems
// ---------------------------------------------------------------------------

/// Per-object delta entry emitted by `send_full` / `send_incremental`.
pub enum DeltaEntry {
    /// Emit `FreeObjects { first: id, count: 1 }` (unlinked object).
    FreeObj { id: ObjectId },
    /// Emit `Object { replace: true }` + all `Write`s in `write_order`.
    ReplaceObj { id: ObjectId, write_order: Seq<BlockIdx> },
    /// Emit `Object { replace: false }` + `free_order` `Free`s + `write_order` `Write`s.
    UpdateObj { id: ObjectId, free_order: Seq<BlockIdx>, write_order: Seq<BlockIdx> },
}

impl DeltaEntry {
    pub open spec fn obj_id(self) -> ObjectId {
        match self {
            DeltaEntry::FreeObj { id } => id,
            DeltaEntry::ReplaceObj { id, .. } => id,
            DeltaEntry::UpdateObj { id, .. } => id,
        }
    }
}

/// Encode one `DeltaEntry` against `target_ds`.
pub open spec fn encode_entry(entry: DeltaEntry, target_ds: PhysicalDataset) -> Seq<StreamRecord> {
    match entry {
        DeltaEntry::FreeObj { id } => seq![StreamRecord::FreeObjects { first: id, count: 1 }],
        DeltaEntry::ReplaceObj { id, write_order } =>
            if target_ds.objects.contains_key(id) {
                encode_object_full(id, target_ds.objects[id], write_order)
            } else {
                Seq::empty()
            },
        DeltaEntry::UpdateObj { id, free_order, write_order } =>
            if target_ds.objects.contains_key(id) {
                encode_object_inc(id, target_ds.objects[id], free_order, write_order)
            } else {
                Seq::empty()
            },
    }
}

/// Encode a sequence of `DeltaEntry` items into a flat record stream.
pub open spec fn encode_entries(entries: Seq<DeltaEntry>, target_ds: PhysicalDataset) -> Seq<StreamRecord>
    decreases entries.len(),
{
    if entries.len() == 0 {
        Seq::empty()
    } else {
        encode_entry(entries[0], target_ds)
            + encode_entries(entries.subrange(1, entries.len() as int), target_ds)
    }
}

/// True iff `entries` has pairwise distinct object IDs.
pub open spec fn entries_unique_ids(entries: Seq<DeltaEntry>) -> bool {
    forall|i: int, j: int|
        0 <= i && i < entries.len() && 0 <= j && j < entries.len() && i != j ==>
            entries[i].obj_id() != entries[j].obj_id()
}

/// True iff `id` appears as the target of some entry in `entries`.
pub open spec fn entries_cover_id(entries: Seq<DeltaEntry>, id: ObjectId) -> bool {
    exists|i: int| 0 <= i && i < entries.len() && (#[trigger] entries[i]).obj_id() == id
}

/// Valid full-send plan covering every live object in `target_ds`.
pub open spec fn valid_full_entries(
    target_ds: PhysicalDataset,
    entries: Seq<DeltaEntry>,
) -> bool {
    entries_unique_ids(entries)
        && (forall|i: int| 0 <= i && i < entries.len() ==> {
            match #[trigger] entries[i] {
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                _ => false,
            }
        })
        && (forall|id: ObjectId| #[trigger] target_ds.objects.contains_key(id) ==>
            entries_cover_id(entries, id))
}

/// Valid incremental-send plan from `base_ds` (at `base_txg`) to `target_ds`.
///
/// Mirrors `crates/snapfs-core/src/send_inc.rs` exactly:
/// - Unchanged objects with `root_birth_txg <= base_txg` may be omitted (O(1) skip).
/// - Objects present in `base` and absent in `target` are freed (`FreeObj`) OR
///   dropped by `MetaObject` span pruning (beyond `meta_nlevels`/`meta_size`).
/// - New objects or objects with changed `(generation, obj_type)` use `ReplaceObj`.
/// - Surviving objects with matching `(generation, obj_type)` use `UpdateObj`
///   (and omit `Free` records for blocks dropped by `size`/`nlevels` collapse!).
pub open spec fn valid_inc_entries(
    base_ds: PhysicalDataset,
    target_ds: PhysicalDataset,
    base_txg: Txg,
    entries: Seq<DeltaEntry>,
) -> bool {
    entries_unique_ids(entries)
        && (forall|i: int| 0 <= i && i < entries.len() ==> {
            match #[trigger] entries[i] {
                DeltaEntry::FreeObj { id } =>
                    1 <= id && id < MAX_OBJECT_COUNT
                        && base_ds.objects.contains_key(id)
                        && !target_ds.objects.contains_key(id),
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && (!base_ds.objects.contains_key(id)
                            || base_ds.objects[id].generation != target_ds.objects[id].generation
                            || base_ds.objects[id].logical.obj_type != target_ds.objects[id].logical.obj_type)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                DeltaEntry::UpdateObj { id, free_order, write_order } =>
                    base_ds.objects.contains_key(id)
                        && target_ds.objects.contains_key(id)
                        && base_ds.objects[id].generation == target_ds.objects[id].generation
                        && base_ds.objects[id].logical.obj_type == target_ds.objects[id].logical.obj_type
                        && free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order)
                        && write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
            }
        })
        && (forall|id: ObjectId| #[trigger] base_ds.objects.contains_key(id)
            && !target_ds.objects.contains_key(id)
            && ((id as nat) < max_blocks_for_nlevels(target_ds.meta_nlevels) * (DNODES_PER_BLOCK as nat))
            && ((id as nat) < size_block_span(target_ds.meta_size) * (DNODES_PER_BLOCK as nat))
            ==> entries_cover_id(entries, id))
        && (forall|id: ObjectId| #[trigger] target_ds.objects.contains_key(id)
            && (!base_ds.objects.contains_key(id)
                || base_ds.objects[id].logical != target_ds.objects[id].logical
                || base_ds.objects[id].generation != target_ds.objects[id].generation)
            ==> entries_cover_id(entries, id))
}

/// Complete payload records for `send_full(B)`.
pub open spec fn build_full_payload(
    target_ds: PhysicalDataset,
    entries: Seq<DeltaEntry>,
) -> Seq<StreamRecord> {
    seq![StreamRecord::MetaObject {
        nlevels: target_ds.meta_nlevels,
        size: target_ds.meta_size,
        attrs: target_ds.meta_attrs,
    }] + encode_entries(entries, target_ds)
}

/// Complete payload records for `send_incremental(A, B)`.
pub open spec fn build_inc_payload(
    target_ds: PhysicalDataset,
    entries: Seq<DeltaEntry>,
) -> Seq<StreamRecord> {
    seq![StreamRecord::MetaObject {
        nlevels: target_ds.meta_nlevels,
        size: target_ds.meta_size,
        attrs: target_ds.meta_attrs,
    }] + encode_entries(entries, target_ds)
}

/// Build a framed full stream from snapshot `target`.
pub open spec fn build_full_stream(
    target: Snapshot,
    entries: Seq<DeltaEntry>,
) -> Stream {
    let header = StreamHeader {
        magic_ok: true,
        version: STREAM_VERSION,
        lineage_id: target.lineage_id,
        target_root_phys: target.dataset.phys_root_tag,
        target_root_logical: LogicalDigest::Of(project_logical(target.dataset)),
        root_dir_id: target.dataset.root_dir_id,
        base: None,
    };
    frame_stream(header, build_full_payload(target.dataset, entries))
}

/// Build a framed incremental stream from `base` to `target`.
pub open spec fn build_inc_stream(
    base: Snapshot,
    target: Snapshot,
    entries: Seq<DeltaEntry>,
) -> Stream {
    let header = StreamHeader {
        magic_ok: true,
        version: STREAM_VERSION,
        lineage_id: target.lineage_id,
        target_root_phys: target.dataset.phys_root_tag,
        target_root_logical: LogicalDigest::Of(project_logical(target.dataset)),
        root_dir_id: target.dataset.root_dir_id,
        base: Some(StreamBase {
            manifest_id: base.manifest_id,
            root_logical: LogicalDigest::Of(project_logical(base.dataset)),
        }),
    };
    frame_stream(header, build_inc_payload(target.dataset, entries))
}

proof fn lemma_entries_payload_valid_inc(
    base_ds: PhysicalDataset,
    target_ds: PhysicalDataset,
    base_txg: Txg,
    entries: Seq<DeltaEntry>,
)
    requires
        wf_physical_dataset(target_ds, target_ds.root_birth_txg),
        forall|i: int| 0 <= i && i < entries.len() ==> {
            match #[trigger] entries[i] {
                DeltaEntry::FreeObj { id } =>
                    1 <= id && id < MAX_OBJECT_COUNT
                        && base_ds.objects.contains_key(id)
                        && !target_ds.objects.contains_key(id),
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                DeltaEntry::UpdateObj { id, free_order, write_order } =>
                    base_ds.objects.contains_key(id)
                        && target_ds.objects.contains_key(id)
                        && free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order)
                        && write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
            }
        },
    ensures
        forall|i: int| 0 <= i && i < encode_entries(entries, target_ds).len() ==>
            validate_payload_record(#[trigger] encode_entries(entries, target_ds)[i]) == None,
    decreases entries.len(),
{
    if entries.len() > 0 {
        let e0 = entries[0];
        let tail = entries.subrange(1, entries.len() as int);
        let head = encode_entry(e0, target_ds);
        let rest = encode_entries(tail, target_ds);
        match e0 {
            DeltaEntry::FreeObj { .. } => {
                assert(validate_payload_record(head[0]) == None);
            }
            DeltaEntry::ReplaceObj { id, write_order } => {
                lemma_encode_object_full_valid(id, target_ds.objects[id], write_order);
            }
            DeltaEntry::UpdateObj { id, free_order, write_order } => {
                lemma_encode_object_inc_valid(
                    id,
                    base_ds.objects[id],
                    target_ds.objects[id],
                    base_txg,
                    free_order,
                    write_order,
                );
            }
        }
        assert forall|i: int| 0 <= i && i < tail.len()
            implies match #[trigger] tail[i] {
                DeltaEntry::FreeObj { id } =>
                    1 <= id && id < MAX_OBJECT_COUNT
                        && base_ds.objects.contains_key(id)
                        && !target_ds.objects.contains_key(id),
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                DeltaEntry::UpdateObj { id, free_order, write_order } =>
                    base_ds.objects.contains_key(id)
                        && target_ds.objects.contains_key(id)
                        && free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order)
                        && write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
            }
        by {
            assert(tail[i] == entries[i + 1]);
        };
        lemma_entries_payload_valid_inc(base_ds, target_ds, base_txg, tail);
        assert forall|i: int| 0 <= i && i < (head + rest).len()
            implies validate_payload_record(#[trigger] (head + rest)[i]) == None
        by {
            if i < head.len() {
                assert((head + rest)[i] == head[i]);
            } else {
                assert((head + rest)[i] == rest[i - head.len()]);
            }
        };
    }
}

/// Inductive lemma replaying a list of unique `DeltaEntry` records against a
/// dataset whose objects match `base_ds` on all uncovered and pending IDs.
proof fn lemma_apply_entries_inc(
    ds: PhysicalDataset,
    base_ds: PhysicalDataset,
    target_ds: PhysicalDataset,
    base_txg: Txg,
    entries: Seq<DeltaEntry>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_physical_dataset(ds, local_txg),
        wf_physical_dataset(target_ds, target_ds.root_birth_txg),
        1 <= local_txg,
        cow_lineage_sound(base_ds, target_ds, base_txg),
        entries_unique_ids(entries),
        forall|i: int| 0 <= i && i < entries.len() ==> {
            match #[trigger] entries[i] {
                DeltaEntry::FreeObj { id } =>
                    1 <= id && id < MAX_OBJECT_COUNT
                        && base_ds.objects.contains_key(id)
                        && !target_ds.objects.contains_key(id),
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && (!base_ds.objects.contains_key(id)
                            || base_ds.objects[id].generation != target_ds.objects[id].generation
                            || base_ds.objects[id].logical.obj_type != target_ds.objects[id].logical.obj_type)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                DeltaEntry::UpdateObj { id, free_order, write_order } =>
                    base_ds.objects.contains_key(id)
                        && target_ds.objects.contains_key(id)
                        && base_ds.objects[id].generation == target_ds.objects[id].generation
                        && base_ds.objects[id].logical.obj_type == target_ds.objects[id].logical.obj_type
                        && free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order)
                        && write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
            }
        },
        forall|id: ObjectId| #[trigger] ds.objects.contains_key(id) ==>
            (target_ds.objects.contains_key(id)
                || (base_ds.objects.contains_key(id) && entries_cover_id(entries, id))),
        forall|id: ObjectId| #[trigger] target_ds.objects.contains_key(id)
            && !entries_cover_id(entries, id) ==>
            (ds.objects.contains_key(id) && ds.objects[id].logical == target_ds.objects[id].logical),
        forall|i: int| 0 <= i && i < entries.len() ==> {
            match #[trigger] entries[i] {
                DeltaEntry::UpdateObj { id, .. } =>
                    ds.objects.contains_key(id)
                        && ds.objects[id].logical == base_ds.objects[id].logical,
                _ => true,
            }
        },
    ensures
        exists|ds_out: PhysicalDataset| {
            apply_records(ds, encode_entries(entries, target_ds), local_txg, phys_tag)
                == SpecResult::Ok(ds_out)
            && wf_physical_dataset(ds_out, local_txg)
            && ds_out.meta_attrs == ds.meta_attrs
            && ds_out.objects.dom() == target_ds.objects.dom()
            && (forall|id: ObjectId| #[trigger] target_ds.objects.contains_key(id) ==>
                ds_out.objects[id].logical == target_ds.objects[id].logical)
        },
    decreases entries.len(),
{
    if entries.len() == 0 {
        assert(ds.objects.dom() =~= target_ds.objects.dom()) by {
            assert forall|id: ObjectId| ds.objects.contains_key(id)
                <==> target_ds.objects.contains_key(id)
            by {
                if ds.objects.contains_key(id) && !target_ds.objects.contains_key(id) {
                    assert(entries_cover_id(entries, id));
                    assert(false);
                }
                if target_ds.objects.contains_key(id) && !entries_cover_id(entries, id) {
                    assert(ds.objects.contains_key(id));
                }
            };
        };
        assert(apply_records(ds, encode_entries(entries, target_ds), local_txg, phys_tag)
            == SpecResult::Ok(ds));
    } else {
        let e0 = entries[0];
        let id0 = e0.obj_id();
        let tail = entries.subrange(1, entries.len() as int);
        let head = encode_entry(e0, target_ds);
        let rest = encode_entries(tail, target_ds);

        // Apply `e0` to obtain intermediate `ds1`.
        let ds1: PhysicalDataset;
        match e0 {
            DeltaEntry::FreeObj { id } => {
                match apply_record(ds, head[0], local_txg, phys_tag) {
                    SpecResult::Ok(d) => {
                        lemma_apply_record_preserves_wf(ds, head[0], local_txg, phys_tag, d);
                        ds1 = d;
                    }
                    SpecResult::Err(_) => {
                        assert(false);
                        ds1 = ds;
                    }
                }
                lemma_apply_records_single(ds, head[0], local_txg, phys_tag, ds1);
                assert(!ds1.objects.contains_key(id0));
                assert(forall|other: ObjectId| other != id0 && ds.objects.contains_key(other) ==>
                    ds1.objects.contains_key(other) && ds1.objects[other] == ds.objects[other]);
                assert(forall|other: ObjectId| other != id0 && !ds.objects.contains_key(other) ==>
                    !ds1.objects.contains_key(other));
            }
            DeltaEntry::ReplaceObj { id, write_order } => {
                lemma_apply_object_full_exact(ds, id, target_ds.objects[id], write_order, local_txg, phys_tag);
                ds1 = choose|d: PhysicalDataset| {
                    apply_records(ds, head, local_txg, phys_tag) == SpecResult::Ok(d)
                    && wf_physical_dataset(d, local_txg)
                    && d.objects.dom() == ds.objects.dom().insert(id)
                    && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                        d.objects[other] == ds.objects[other])
                    && d.meta_attrs == ds.meta_attrs
                    && d.objects[id].logical == target_ds.objects[id].logical
                    && d.objects[id].nlevels == target_ds.objects[id].nlevels
                };
            }
            DeltaEntry::UpdateObj { id, free_order, write_order } => {
                lemma_apply_object_inc_exact(
                    ds, base_ds, target_ds, base_txg, id, free_order, write_order, local_txg, phys_tag,
                );
                ds1 = choose|d: PhysicalDataset| {
                    apply_records(ds, head, local_txg, phys_tag) == SpecResult::Ok(d)
                    && wf_physical_dataset(d, local_txg)
                    && d.objects.dom() == ds.objects.dom()
                    && (forall|other: ObjectId| other != id && ds.objects.contains_key(other) ==>
                        d.objects[other] == ds.objects[other])
                    && d.meta_attrs == ds.meta_attrs
                    && d.objects[id].logical == target_ds.objects[id].logical
                    && d.objects[id].nlevels == target_ds.objects[id].nlevels
                };
            }
        }
        lemma_apply_records_append(ds, head, rest, local_txg, phys_tag, ds1);

        // Verify inductive preconditions for `tail` on `ds1`.
        assert(!entries_cover_id(tail, id0)) by {
            if entries_cover_id(tail, id0) {
                let k = choose|k: int| 0 <= k && k < tail.len() && tail[k].obj_id() == id0;
                assert(entries[k + 1].obj_id() == entries[0].obj_id());
                assert(false);
            }
        };
        assert(entries_unique_ids(tail)) by {
            assert forall|i: int, j: int|
                0 <= i && i < tail.len() && 0 <= j && j < tail.len() && i != j
                implies tail[i].obj_id() != tail[j].obj_id()
            by {
                assert(tail[i] == entries[i + 1]);
                assert(tail[j] == entries[j + 1]);
            };
        };
        assert forall|i: int| 0 <= i && i < tail.len()
            implies match #[trigger] tail[i] {
                DeltaEntry::FreeObj { id } =>
                    1 <= id && id < MAX_OBJECT_COUNT
                        && base_ds.objects.contains_key(id)
                        && !target_ds.objects.contains_key(id),
                DeltaEntry::ReplaceObj { id, write_order } =>
                    target_ds.objects.contains_key(id)
                        && (!base_ds.objects.contains_key(id)
                            || base_ds.objects[id].generation != target_ds.objects[id].generation
                            || base_ds.objects[id].logical.obj_type != target_ds.objects[id].logical.obj_type)
                        && write_order_valid_full(target_ds.objects[id], write_order),
                DeltaEntry::UpdateObj { id, free_order, write_order } =>
                    base_ds.objects.contains_key(id)
                        && target_ds.objects.contains_key(id)
                        && base_ds.objects[id].generation == target_ds.objects[id].generation
                        && base_ds.objects[id].logical.obj_type == target_ds.objects[id].logical.obj_type
                        && free_order_valid(base_ds.objects[id], target_ds.objects[id], free_order)
                        && write_order_valid_inc(target_ds.objects[id], base_txg, write_order),
            }
        by {
            assert(tail[i] == entries[i + 1]);
        };
        assert forall|id: ObjectId| #[trigger] ds1.objects.contains_key(id)
            implies (target_ds.objects.contains_key(id)
                || (base_ds.objects.contains_key(id) && entries_cover_id(tail, id)))
        by {
            if id == id0 {
                assert(target_ds.objects.contains_key(id0));
            } else {
                assert(ds.objects.contains_key(id));
                if !target_ds.objects.contains_key(id) {
                    let k = choose|k: int| 0 <= k && k < entries.len() && entries[k].obj_id() == id;
                    assert(k >= 1);
                    assert(tail[k - 1].obj_id() == id);
                }
            }
        };
        assert forall|id: ObjectId| #[trigger] target_ds.objects.contains_key(id)
            && !entries_cover_id(tail, id)
            implies (ds1.objects.contains_key(id) && ds1.objects[id].logical == target_ds.objects[id].logical)
        by {
            if id != id0 {
                assert(!entries_cover_id(entries, id)) by {
                    if entries_cover_id(entries, id) {
                        let k = choose|k: int| 0 <= k && k < entries.len() && entries[k].obj_id() == id;
                        assert(k >= 1);
                        assert(tail[k - 1].obj_id() == id);
                    }
                };
                assert(ds.objects.contains_key(id));
                assert(ds1.objects[id] == ds.objects[id]);
            }
        };
        assert forall|i: int| 0 <= i && i < tail.len()
            implies match #[trigger] tail[i] {
                DeltaEntry::UpdateObj { id, .. } =>
                    ds1.objects.contains_key(id)
                        && ds1.objects[id].logical == base_ds.objects[id].logical,
                _ => true,
            }
        by {
            match tail[i] {
                DeltaEntry::UpdateObj { id, .. } => {
                    assert(tail[i] == entries[i + 1]);
                    assert(id != id0);
                    assert(ds.objects.contains_key(id));
                    assert(ds1.objects[id] == ds.objects[id]);
                }
                _ => {}
            }
        };

        lemma_apply_entries_inc(ds1, base_ds, target_ds, base_txg, tail, local_txg, phys_tag);
    }
}

/// **Full send/recv exactness theorem:**
/// `L(recv(R, send_full(B))) == L(B)` with canonical tree height preserved
/// (independent of `R`'s prior contents, receiver `local_txg`, or `phys_tag`).
pub proof fn theorem_full_send_recv_exact(
    recv_live: PhysicalDataset,
    recv_base: Option<ManifestId>,
    target: Snapshot,
    entries: Seq<DeltaEntry>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_physical_dataset(target.dataset, target.snap_txg),
        target.root_logical == project_logical(target.dataset),
        1 <= local_txg,
        valid_full_entries(target.dataset, entries),
        build_full_payload(target.dataset, entries).len() < u64::MAX as nat,
    ensures
        exists|out_ds: PhysicalDataset| {
            recv_stream(recv_live, recv_base, build_full_stream(target, entries), local_txg, phys_tag)
                == SpecResult::Ok(out_ds)
            && project_logical(out_ds) == project_logical(target.dataset)
            && wf_physical_dataset(out_ds, local_txg)
        },
{
    let stream = build_full_stream(target, entries);
    let payload = build_full_payload(target.dataset, entries);
    let empty_ds = empty_physical_dataset(phys_tag);
    lemma_project_empty(phys_tag);
    lemma_cow_lineage_sound_refl(empty_ds, 0);

    // Payload validity & chunk framing.
    assert forall|i: int| 0 <= i && i < entries.len()
        implies match #[trigger] entries[i] {
            DeltaEntry::FreeObj { id } =>
                1 <= id && id < MAX_OBJECT_COUNT
                    && empty_ds.objects.contains_key(id)
                    && !target.dataset.objects.contains_key(id),
            DeltaEntry::ReplaceObj { id, write_order } =>
                target.dataset.objects.contains_key(id)
                    && write_order_valid_full(target.dataset.objects[id], write_order),
            DeltaEntry::UpdateObj { id, free_order, write_order } =>
                empty_ds.objects.contains_key(id)
                    && target.dataset.objects.contains_key(id)
                    && free_order_valid(empty_ds.objects[id], target.dataset.objects[id], free_order)
                    && write_order_valid_inc(target.dataset.objects[id], 0, write_order),
        }
    by {
        match entries[i] {
            DeltaEntry::ReplaceObj { .. } => {}
            _ => assert(false),
        }
    };
    lemma_entries_payload_valid_inc(empty_ds, target.dataset, 0, entries);
    assert forall|i: int| 0 <= i && i < payload.len()
        implies validate_payload_record(#[trigger] payload[i]) == None
    by {
        if i >= 1 {
            assert(payload[i] == encode_entries(entries, target.dataset)[i - 1]);
        }
    };
    lemma_validate_framed_stream(payload);

    // Apply MetaObject then entries.
    let meta_rec = seq![StreamRecord::MetaObject {
        nlevels: target.dataset.meta_nlevels,
        size: target.dataset.meta_size,
        attrs: target.dataset.meta_attrs,
    }];
    let ds_meta = match apply_record(empty_ds, meta_rec[0], local_txg, phys_tag) {
        SpecResult::Ok(d) => d,
        SpecResult::Err(_) => empty_ds,
    };
    assert(apply_record(empty_ds, meta_rec[0], local_txg, phys_tag) == SpecResult::Ok(ds_meta));
    lemma_apply_records_single(empty_ds, meta_rec[0], local_txg, phys_tag, ds_meta);
    lemma_apply_record_preserves_wf(empty_ds, meta_rec[0], local_txg, phys_tag, ds_meta);
    assert(ds_meta.meta_attrs == target.dataset.meta_attrs);
    assert(ds_meta.objects.dom() == Set::<ObjectId>::empty());
    lemma_apply_records_append(
        empty_ds, meta_rec, encode_entries(entries, target.dataset), local_txg, phys_tag, ds_meta,
    );
    lemma_apply_entries_inc(
        ds_meta, empty_ds, target.dataset, 0, entries, local_txg, phys_tag,
    );
    let applied = choose|d: PhysicalDataset| {
        apply_records(ds_meta, encode_entries(entries, target.dataset), local_txg, phys_tag)
            == SpecResult::Ok(d)
        && wf_physical_dataset(d, local_txg)
        && d.meta_attrs == ds_meta.meta_attrs
        && d.objects.dom() == target.dataset.objects.dom()
        && (forall|id: ObjectId| #[trigger] target.dataset.objects.contains_key(id) ==>
            d.objects[id].logical == target.dataset.objects[id].logical)
    };
    let final_ds = normalize_meta(applied, applied.objects, target.dataset.root_dir_id, local_txg, phys_tag);
    lemma_compute_meta_size_covers(applied.objects.dom());
    lemma_canonical_meta_nlevels_covers(applied.objects.dom());
    assert(final_ds.root_dir_id == target.dataset.root_dir_id);
    assert(final_ds.meta_attrs == target.dataset.meta_attrs);
    assert(project_logical(final_ds).objects =~= project_logical(target.dataset).objects) by {
        assert(project_logical(final_ds).objects.dom() == project_logical(target.dataset).objects.dom());
        assert forall|id: ObjectId| project_logical(target.dataset).objects.contains_key(id)
            implies project_logical(final_ds).objects[id] == project_logical(target.dataset).objects[id]
        by {
            assert(obj_logical_at(final_ds, id) == obj_logical_at(target.dataset, id));
        };
    };
    assert(project_logical(final_ds) == project_logical(target.dataset));
    assert(LogicalDigest::Of(project_logical(final_ds)) == stream.header.target_root_logical);
    assert(validate_header(stream.header) == None);
    assert(validate_header_base(recv_live, recv_base, stream.header) == None);
    assert(recv_stream(recv_live, recv_base, stream, local_txg, phys_tag) == SpecResult::Ok(final_ds));
    assert(wf_physical_dataset(final_ds, local_txg));
}

/// **Incremental send/recv exactness theorem (§6.3, §9):**
/// When `L(R) == L(A)`, `R` is anchored at `A.manifest_id`, and `A` is a verified
/// ancestor of `B` (`is_ancestor_in(snaps, A, B, fuel)`), then:
/// `L(recv(R, send_incremental(A, B))) == L(B)` with canonical tree height preserved
/// (and independent of receiver-local TXG and physical block placement).
pub proof fn theorem_incremental_send_recv_exact(
    snaps: Map<ManifestId, Snapshot>,
    max_txg: Txg,
    base_id: ManifestId,
    target_id: ManifestId,
    fuel: nat,
    recv_live: PhysicalDataset,
    entries: Seq<DeltaEntry>,
    local_txg: Txg,
    phys_tag: nat,
)
    requires
        wf_snapshot_graph(snaps, max_txg),
        is_ancestor_in(snaps, base_id, target_id, fuel),
        wf_physical_dataset(recv_live, local_txg),
        1 <= local_txg,
        project_logical(recv_live) == project_logical(snaps[base_id].dataset),
        valid_inc_entries(snaps[base_id].dataset, snaps[target_id].dataset, snaps[base_id].snap_txg, entries),
        build_inc_payload(snaps[target_id].dataset, entries).len() < u64::MAX as nat,
    ensures
        exists|out_ds: PhysicalDataset| {
            recv_stream(
                recv_live,
                Some(base_id),
                build_inc_stream(snaps[base_id], snaps[target_id], entries),
                local_txg,
                phys_tag,
            ) == SpecResult::Ok(out_ds)
            && project_logical(out_ds) == project_logical(snaps[target_id].dataset)
            && wf_physical_dataset(out_ds, local_txg)
        },
{
    let base = snaps[base_id];
    let target = snaps[target_id];
    lemma_ancestor_implies_cow_sound(snaps, base_id, target_id, max_txg, fuel);

    let stream = build_inc_stream(base, target, entries);
    let payload = build_inc_payload(target.dataset, entries);

    // Payload validity & chunk framing.
    assert forall|i: int| 0 <= i && i < entries.len()
        implies match #[trigger] entries[i] {
            DeltaEntry::FreeObj { id } =>
                1 <= id && id < MAX_OBJECT_COUNT
                    && base.dataset.objects.contains_key(id)
                    && !target.dataset.objects.contains_key(id),
            DeltaEntry::ReplaceObj { id, write_order } =>
                target.dataset.objects.contains_key(id)
                    && write_order_valid_full(target.dataset.objects[id], write_order),
            DeltaEntry::UpdateObj { id, free_order, write_order } =>
                base.dataset.objects.contains_key(id)
                    && target.dataset.objects.contains_key(id)
                    && free_order_valid(base.dataset.objects[id], target.dataset.objects[id], free_order)
                    && write_order_valid_inc(target.dataset.objects[id], base.snap_txg, write_order),
        }
    by {
        assert(true);
    };
    lemma_entries_payload_valid_inc(base.dataset, target.dataset, base.snap_txg, entries);
    assert forall|i: int| 0 <= i && i < payload.len()
        implies validate_payload_record(#[trigger] payload[i]) == None
    by {
        if i >= 1 {
            assert(payload[i] == encode_entries(entries, target.dataset)[i - 1]);
        }
    };
    lemma_validate_framed_stream(payload);

    // Receiver's live logical state equals base's logical state.
    assert(recv_live.objects.dom() == base.dataset.objects.dom()) by {
        assert(project_logical(recv_live).objects.dom() == project_logical(base.dataset).objects.dom());
    };
    assert forall|id: ObjectId| #[trigger] base.dataset.objects.contains_key(id)
        implies recv_live.objects.contains_key(id)
            && recv_live.objects[id].logical == base.dataset.objects[id].logical
    by {
        assert(project_logical(recv_live).objects[id] == project_logical(base.dataset).objects[id]);
    };

    // Apply MetaObject (drops objects beyond meta_nlevels / meta_size span).
    let meta_rec = seq![StreamRecord::MetaObject {
        nlevels: target.dataset.meta_nlevels,
        size: target.dataset.meta_size,
        attrs: target.dataset.meta_attrs,
    }];
    let ds_meta = match apply_record(recv_live, meta_rec[0], local_txg, phys_tag) {
        SpecResult::Ok(d) => d,
        SpecResult::Err(_) => recv_live,
    };
    assert(apply_record(recv_live, meta_rec[0], local_txg, phys_tag) == SpecResult::Ok(ds_meta));
    lemma_apply_records_single(recv_live, meta_rec[0], local_txg, phys_tag, ds_meta);
    lemma_apply_record_preserves_wf(recv_live, meta_rec[0], local_txg, phys_tag, ds_meta);
    assert(ds_meta.meta_attrs == target.dataset.meta_attrs);

    // Every object in target.dataset survives the MetaObject span check.
    lemma_canonical_meta_nlevels_covers(target.dataset.objects.dom());
    assert forall|id: ObjectId| #[trigger] target.dataset.objects.contains_key(id)
        && base.dataset.objects.contains_key(id)
        implies ds_meta.objects.contains_key(id)
            && ds_meta.objects[id].logical == base.dataset.objects[id].logical
    by {
        let span_objs = max_blocks_for_nlevels(target.dataset.meta_nlevels) * (DNODES_PER_BLOCK as nat);
        let size_objs = size_block_span(target.dataset.meta_size) * (DNODES_PER_BLOCK as nat);
        let mb = (id as nat) / (DNODES_PER_BLOCK as nat);
        assert(mb < max_blocks_for_nlevels(target.dataset.meta_nlevels));
        assert(mb < size_block_span(target.dataset.meta_size));
        assert((id as nat) < span_objs);
        assert((id as nat) < size_objs);
    };

    assert forall|id: ObjectId| #[trigger] ds_meta.objects.contains_key(id)
        implies (target.dataset.objects.contains_key(id)
            || (base.dataset.objects.contains_key(id) && entries_cover_id(entries, id)))
    by {
        assert(base.dataset.objects.contains_key(id));
        if !target.dataset.objects.contains_key(id) {
            let span_objs = max_blocks_for_nlevels(target.dataset.meta_nlevels) * (DNODES_PER_BLOCK as nat);
            let size_objs = size_block_span(target.dataset.meta_size) * (DNODES_PER_BLOCK as nat);
            let lim = if span_objs < size_objs { span_objs } else { size_objs };
            let start = if lim < 1 { 1 } else { lim };
            assert((id as nat) < start);
            assert((id as nat) < span_objs);
            assert((id as nat) < size_objs);
        }
    };
    assert forall|id: ObjectId| #[trigger] target.dataset.objects.contains_key(id)
        && !entries_cover_id(entries, id)
        implies (ds_meta.objects.contains_key(id)
            && ds_meta.objects[id].logical == target.dataset.objects[id].logical)
    by {
        assert(base.dataset.objects.contains_key(id));
        assert(base.dataset.objects[id].logical == target.dataset.objects[id].logical);
        assert(ds_meta.objects.contains_key(id));
    };
    assert forall|i: int| 0 <= i && i < entries.len()
        implies match #[trigger] entries[i] {
            DeltaEntry::UpdateObj { id, .. } =>
                ds_meta.objects.contains_key(id)
                    && ds_meta.objects[id].logical == base.dataset.objects[id].logical,
            _ => true,
        }
    by {
        match entries[i] {
            DeltaEntry::UpdateObj { id, .. } => {
                assert(ds_meta.objects.contains_key(id));
            }
            _ => {}
        }
    };

    lemma_apply_records_append(
        recv_live, meta_rec, encode_entries(entries, target.dataset), local_txg, phys_tag, ds_meta,
    );
    lemma_apply_entries_inc(
        ds_meta, base.dataset, target.dataset, base.snap_txg, entries, local_txg, phys_tag,
    );
    let applied = choose|d: PhysicalDataset| {
        apply_records(ds_meta, encode_entries(entries, target.dataset), local_txg, phys_tag)
            == SpecResult::Ok(d)
        && wf_physical_dataset(d, local_txg)
        && d.meta_attrs == ds_meta.meta_attrs
        && d.objects.dom() == target.dataset.objects.dom()
        && (forall|id: ObjectId| #[trigger] target.dataset.objects.contains_key(id) ==>
            d.objects[id].logical == target.dataset.objects[id].logical)
    };
    let final_ds = normalize_meta(applied, applied.objects, target.dataset.root_dir_id, local_txg, phys_tag);
    lemma_compute_meta_size_covers(applied.objects.dom());
    lemma_canonical_meta_nlevels_covers(applied.objects.dom());
    assert(final_ds.root_dir_id == target.dataset.root_dir_id);
    assert(final_ds.meta_attrs == target.dataset.meta_attrs);
    assert(project_logical(final_ds).objects =~= project_logical(target.dataset).objects) by {
        assert(project_logical(final_ds).objects.dom() == project_logical(target.dataset).objects.dom());
        assert forall|id: ObjectId| project_logical(target.dataset).objects.contains_key(id)
            implies project_logical(final_ds).objects[id] == project_logical(target.dataset).objects[id]
        by {
            assert(obj_logical_at(final_ds, id) == obj_logical_at(target.dataset, id));
        };
    };
    assert(project_logical(final_ds) == project_logical(target.dataset));
    assert(LogicalDigest::Of(project_logical(final_ds)) == stream.header.target_root_logical);
    assert(validate_header(stream.header) == None);
    assert(validate_header_base(recv_live, Some(base_id), stream.header) == None);
    assert(recv_stream(recv_live, Some(base_id), stream, local_txg, phys_tag) == SpecResult::Ok(final_ds));
    assert(wf_physical_dataset(final_ds, local_txg)) by {
        lemma_recv_stream_sound(recv_live, Some(base_id), stream, local_txg, phys_tag, final_ds);
    };
}

// ---------------------------------------------------------------------------
// Unified state machine (`enum Step`, `next`, `reachable`, `lemma_next_preserves_wf`)
// ---------------------------------------------------------------------------

/// Provenance record for an in-flight stream emitted by the sender.
pub struct StreamProvenance {
    pub target_manifest: ManifestId,
    pub base_manifest: Option<ManifestId>,
}

/// Complete sender + transport + receiver model state.
pub struct SystemState {
    pub sender_snaps: Map<ManifestId, Snapshot>,
    pub sender_last_snap: Option<ManifestId>,
    pub sender_live: PhysicalDataset,
    pub sender_txg: Txg,
    pub sender_lineage: LineageId,
    pub recv_live: PhysicalDataset,
    pub recv_txg: Txg,
    pub recv_base: Option<ManifestId>,
    pub last_recv_outcome: Option<RecvOutcome>,
    pub last_send_error: Option<RejectReason>,
    pub streams: Map<u64, Stream>,
    pub stream_prov: Map<u64, StreamProvenance>,
    pub next_stream_id: u64,
    pub next_manifest_id: ManifestId,
}

impl SystemState {
    /// Full inductive invariant holding across every reachable state.
    pub open spec fn wf(self) -> bool {
        wf_physical_dataset(self.sender_live, self.sender_txg)
            && wf_physical_dataset(self.recv_live, self.recv_txg)
            && wf_snapshot_graph(self.sender_snaps, self.sender_txg)
            && (match self.sender_last_snap {
                None => true,
                Some(p) =>
                    self.sender_snaps.contains_key(p)
                        && self.sender_snaps[p].lineage_id == self.sender_lineage
                        && self.sender_snaps[p].snap_txg <= self.sender_txg
                        && cow_lineage_sound(
                            self.sender_snaps[p].dataset,
                            self.sender_live,
                            self.sender_snaps[p].snap_txg,
                        ),
            })
            && self.streams.dom() == self.stream_prov.dom()
            && (forall|sid: u64| #[trigger] self.streams.contains_key(sid) ==> {
                sid < self.next_stream_id
                    && self.sender_snaps.contains_key(self.stream_prov[sid].target_manifest)
                    && self.streams[sid].header.target_root_logical
                        == LogicalDigest::Of(project_logical(self.sender_snaps[self.stream_prov[sid].target_manifest].dataset))
                    && match self.stream_prov[sid].base_manifest {
                        None => self.streams[sid].header.base.is_none(),
                        Some(b) =>
                            self.sender_snaps.contains_key(b)
                                && is_ancestor(self.sender_snaps, b, self.stream_prov[sid].target_manifest)
                                && self.streams[sid].header.base == Some(StreamBase {
                                    manifest_id: b,
                                    root_logical: LogicalDigest::Of(project_logical(self.sender_snaps[b].dataset)),
                                }),
                    }
            })
            && (forall|mid: ManifestId| #[trigger] self.sender_snaps.contains_key(mid) ==>
                mid < self.next_manifest_id)
    }
}

/// Initial clean sender + empty receiver state.
pub open spec fn init(lineage_id: LineageId) -> SystemState {
    SystemState {
        sender_snaps: Map::empty(),
        sender_last_snap: None,
        sender_live: empty_physical_dataset(0),
        sender_txg: 0,
        sender_lineage: lineage_id,
        recv_live: empty_physical_dataset(0),
        recv_txg: 0,
        recv_base: None,
        last_recv_outcome: None,
        last_send_error: None,
        streams: Map::empty(),
        stream_prov: Map::empty(),
        next_stream_id: 0,
        next_manifest_id: 1,
    }
}

/// Helper: update `sender_live` after creating/replacing a user object.
pub open spec fn sender_apply_create(
    ds: PhysicalDataset,
    id: ObjectId,
    obj_type: ObjectKind,
    size: u64,
    attrs: Attrs,
    txg: Txg,
) -> PhysicalDataset {
    let obj = PhysicalObject {
        logical: LogicalObject { obj_type, size, attrs, blocks: Map::empty() },
        nlevels: 1,
        generation: txg,
        root_birth_txg: txg,
        block_birth_txg: Map::empty(),
        phys_tag: txg as nat,
    };
    normalize_meta(ds, ds.objects.insert(id, obj), ds.root_dir_id, txg, txg as nat)
}

/// Helper: update `sender_live` after writing a nonzero block (optionally growing `size`).
pub open spec fn sender_apply_write(
    ds: PhysicalDataset,
    id: ObjectId,
    block_idx: BlockIdx,
    data: BlockData,
    new_size: u64,
    txg: Txg,
) -> PhysicalDataset {
    let old = ds.objects[id];
    let new_blks = old.logical.blocks.insert(block_idx, data);
    let new_births = old.block_birth_txg.insert(block_idx, txg);
    let updated = PhysicalObject {
        logical: LogicalObject {
            size: new_size,
            blocks: new_blks,
            ..old.logical
        },
        nlevels: canonical_nlevels_of(new_blks.dom()),
        generation: old.generation,
        root_birth_txg: txg,
        block_birth_txg: new_births,
        phys_tag: txg as nat,
    };
    normalize_meta(ds, ds.objects.insert(id, updated), ds.root_dir_id, txg, txg as nat)
}

/// Helper: update `sender_live` after punching a hole range `[first, first + count)`.
pub open spec fn sender_apply_punch(
    ds: PhysicalDataset,
    id: ObjectId,
    first: BlockIdx,
    count: u64,
    txg: Txg,
) -> PhysicalDataset {
    let old = ds.objects[id];
    let new_blks = punch_blocks(old.logical.blocks, first, count);
    let new_births = punch_births(old.block_birth_txg, first, count);
    let updated = PhysicalObject {
        logical: LogicalObject {
            blocks: new_blks,
            ..old.logical
        },
        nlevels: canonical_nlevels_of(new_blks.dom()),
        generation: old.generation,
        root_birth_txg: txg,
        block_birth_txg: new_births,
        phys_tag: txg as nat,
    };
    normalize_meta(ds, ds.objects.insert(id, updated), ds.root_dir_id, txg, txg as nat)
}

/// Helper: update `sender_live` after truncating an object to `new_size`.
pub open spec fn sender_apply_truncate(
    ds: PhysicalDataset,
    id: ObjectId,
    new_size: u64,
    txg: Txg,
) -> PhysicalDataset {
    let old = ds.objects[id];
    let new_blks = prune_blocks_past_size_and_span(old.logical.blocks, new_size, MAX_NLEVELS);
    let new_births = prune_births_past_size_and_span(old.block_birth_txg, new_size, MAX_NLEVELS);
    let updated = PhysicalObject {
        logical: LogicalObject {
            size: new_size,
            blocks: new_blks,
            ..old.logical
        },
        nlevels: canonical_nlevels_of(new_blks.dom()),
        generation: old.generation,
        root_birth_txg: txg,
        block_birth_txg: new_births,
        phys_tag: txg as nat,
    };
    normalize_meta(ds, ds.objects.insert(id, updated), ds.root_dir_id, txg, txg as nat)
}

/// Helper: update `sender_live` after `SETATTR` on an object.
pub open spec fn sender_apply_setattr(
    ds: PhysicalDataset,
    id: ObjectId,
    attrs: Attrs,
    txg: Txg,
) -> PhysicalDataset {
    let old = ds.objects[id];
    let updated = PhysicalObject {
        logical: LogicalObject {
            attrs,
            ..old.logical
        },
        root_birth_txg: txg,
        phys_tag: txg as nat,
        ..old
    };
    normalize_meta(ds, ds.objects.insert(id, updated), ds.root_dir_id, txg, txg as nat)
}

/// Helper: update `sender_live` after deleting an object.
pub open spec fn sender_apply_delete(
    ds: PhysicalDataset,
    id: ObjectId,
    txg: Txg,
) -> PhysicalDataset {
    normalize_meta(ds, ds.objects.remove(id), ds.root_dir_id, txg, txg as nat)
}

/// Single unified transition alphabet for the entire SnapFS send/recv model.
pub enum Step {
    SenderCreateObject {
        id: ObjectId,
        obj_type: ObjectKind,
        size: u64,
        attrs: Attrs,
    },
    SenderWriteBlock {
        id: ObjectId,
        block_idx: BlockIdx,
        data: BlockData,
        new_size: u64,
    },
    SenderPunchHole {
        id: ObjectId,
        first_block: BlockIdx,
        count: u64,
    },
    SenderTruncate {
        id: ObjectId,
        new_size: u64,
    },
    SenderSetAttr {
        id: ObjectId,
        attrs: Attrs,
    },
    SenderDeleteObject {
        id: ObjectId,
    },
    SenderTakeSnapshot,
    SendFull {
        target: ManifestId,
        entries: Seq<DeltaEntry>,
    },
    SendIncremental {
        base: ManifestId,
        target: ManifestId,
        entries: Seq<DeltaEntry>,
    },
    SendRejectNonAncestor {
        base: ManifestId,
        target: ManifestId,
    },
    RecvAccept {
        stream_id: u64,
        local_phys_tag: nat,
    },
    RecvRejectHostile {
        stream: Stream,
        local_phys_tag: nat,
    },
    RecvResetEmpty,
}

/// Single transition relation `next(s, step, s')`.
pub open spec fn next(s: SystemState, step: Step, s2: SystemState) -> bool {
    match step {
        Step::SenderCreateObject { id, obj_type, size, attrs } =>
            s.sender_txg < u64::MAX
                && 1 <= id && id < MAX_OBJECT_COUNT
                && s2 == SystemState {
                    sender_live: sender_apply_create(s.sender_live, id, obj_type, size, attrs, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderWriteBlock { id, block_idx, data, new_size } =>
            s.sender_txg < u64::MAX
                && s.sender_live.objects.contains_key(id)
                && block_idx < MAX_WRITE_BLOCK_COUNT
                && data != 0
                && new_size >= s.sender_live.objects[id].logical.size
                && (block_idx as nat) < size_block_span(new_size)
                && s2 == SystemState {
                    sender_live: sender_apply_write(s.sender_live, id, block_idx, data, new_size, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderPunchHole { id, first_block, count } =>
            s.sender_txg < u64::MAX
                && s.sender_live.objects.contains_key(id)
                && count >= 1
                && (first_block as nat) + (count as nat) <= (u64::MAX as nat) + 1
                && s2 == SystemState {
                    sender_live: sender_apply_punch(s.sender_live, id, first_block, count, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderTruncate { id, new_size } =>
            s.sender_txg < u64::MAX
                && s.sender_live.objects.contains_key(id)
                && s2 == SystemState {
                    sender_live: sender_apply_truncate(s.sender_live, id, new_size, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderSetAttr { id, attrs } =>
            s.sender_txg < u64::MAX
                && s.sender_live.objects.contains_key(id)
                && s2 == SystemState {
                    sender_live: sender_apply_setattr(s.sender_live, id, attrs, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderDeleteObject { id } =>
            s.sender_txg < u64::MAX
                && s.sender_live.objects.contains_key(id)
                && s2 == SystemState {
                    sender_live: sender_apply_delete(s.sender_live, id, (s.sender_txg + 1) as u64),
                    sender_txg: (s.sender_txg + 1) as u64,
                    ..s
                },
        Step::SenderTakeSnapshot => {
            let mid = s.next_manifest_id;
            let snap = Snapshot {
                manifest_id: mid,
                lineage_id: s.sender_lineage,
                snap_txg: s.sender_txg,
                parent_manifest: s.sender_last_snap,
                dataset: s.sender_live,
                root_logical: project_logical(s.sender_live),
            };
            s.next_manifest_id < u64::MAX
                && !s.sender_snaps.contains_key(mid)
                && s2 == SystemState {
                    sender_snaps: s.sender_snaps.insert(mid, snap),
                    sender_last_snap: Some(mid),
                    next_manifest_id: (mid + 1) as u64,
                    ..s
                }
        }
        Step::SendFull { target, entries } => {
            let sid = s.next_stream_id;
            s.next_stream_id < u64::MAX
                && s.sender_snaps.contains_key(target)
                && valid_full_entries(s.sender_snaps[target].dataset, entries)
                && build_full_payload(s.sender_snaps[target].dataset, entries).len() < u64::MAX as nat
                && s2 == SystemState {
                    streams: s.streams.insert(sid, build_full_stream(s.sender_snaps[target], entries)),
                    stream_prov: s.stream_prov.insert(sid, StreamProvenance {
                        target_manifest: target,
                        base_manifest: None,
                    }),
                    next_stream_id: (sid + 1) as u64,
                    last_send_error: None,
                    ..s
                }
        }
        Step::SendIncremental { base, target, entries } => {
            let sid = s.next_stream_id;
            s.next_stream_id < u64::MAX
                && s.sender_snaps.contains_key(base)
                && s.sender_snaps.contains_key(target)
                && is_ancestor(s.sender_snaps, base, target)
                && valid_inc_entries(
                    s.sender_snaps[base].dataset,
                    s.sender_snaps[target].dataset,
                    s.sender_snaps[base].snap_txg,
                    entries,
                )
                && build_inc_payload(s.sender_snaps[target].dataset, entries).len() < u64::MAX as nat
                && s2 == SystemState {
                    streams: s.streams.insert(sid, build_inc_stream(s.sender_snaps[base], s.sender_snaps[target], entries)),
                    stream_prov: s.stream_prov.insert(sid, StreamProvenance {
                        target_manifest: target,
                        base_manifest: Some(base),
                    }),
                    next_stream_id: (sid + 1) as u64,
                    last_send_error: None,
                    ..s
                }
        }
        Step::SendRejectNonAncestor { base, target } =>
            !is_ancestor(s.sender_snaps, base, target)
                && s2 == SystemState {
                    last_send_error: Some(RejectReason::NonAncestorBase),
                    ..s
                },
        Step::RecvAccept { stream_id, local_phys_tag } =>
            s.recv_txg < u64::MAX
                && s.streams.contains_key(stream_id)
                && match recv_stream(s.recv_live, s.recv_base, s.streams[stream_id], (s.recv_txg + 1) as u64, local_phys_tag) {
                    SpecResult::Ok(new_ds) =>
                        s2 == SystemState {
                            recv_live: new_ds,
                            recv_txg: (s.recv_txg + 1) as u64,
                            recv_base: Some(s.stream_prov[stream_id].target_manifest),
                            last_recv_outcome: Some(RecvOutcome::Accepted {
                                stream_id,
                                local_commit_txg: (s.recv_txg + 1) as u64,
                                is_incremental: s.streams[stream_id].header.base.is_some(),
                            }),
                            ..s
                        },
                    SpecResult::Err(_) => false,
                },
        Step::RecvRejectHostile { stream, local_phys_tag } =>
            s.recv_txg < u64::MAX
                && match recv_stream(s.recv_live, s.recv_base, stream, (s.recv_txg + 1) as u64, local_phys_tag) {
                    SpecResult::Err(reason) =>
                        s2 == SystemState {
                            last_recv_outcome: Some(RecvOutcome::Rejected { reason }),
                            ..s
                        },
                    SpecResult::Ok(_) => false,
                },
        Step::RecvResetEmpty =>
            s2 == SystemState {
                recv_live: empty_physical_dataset(0),
                recv_base: None,
                last_recv_outcome: None,
                ..s
            },
    }
}

/// Inductive reachability from `init(lineage_id)`.
pub open spec fn reachable_in(lineage_id: LineageId, s: SystemState, steps: nat) -> bool
    decreases steps,
{
    if steps == 0 {
        s == init(lineage_id)
    } else {
        exists|s_prev: SystemState, step: Step|
            reachable_in(lineage_id, s_prev, (steps - 1) as nat) && next(s_prev, step, s)
    }
}

pub open spec fn reachable(lineage_id: LineageId, s: SystemState) -> bool {
    exists|steps: nat| reachable_in(lineage_id, s, steps)
}

/// Initial state satisfies `wf`.
pub proof fn lemma_init_wf(lineage_id: LineageId)
    ensures
        init(lineage_id).wf(),
{
    lemma_project_empty(0);
}

/// Helper: mutating `sender_live` for a single object while bumping `root_birth_txg`
/// preserves `cow_lineage_sound` against `sender_last_snap`.
proof fn lemma_cow_sound_after_obj_update(
    parent: PhysicalDataset,
    old_ds: PhysicalDataset,
    new_ds: PhysicalDataset,
    parent_txg: Txg,
    new_txg: Txg,
    id: ObjectId,
)
    requires
        wf_physical_dataset(parent, parent_txg),
        cow_lineage_sound(parent, old_ds, parent_txg),
        parent_txg < new_txg,
        old_ds.root_birth_txg < new_txg,
        new_ds.root_birth_txg == new_txg,
        forall|other: ObjectId| other != id && #[trigger] new_ds.objects.contains_key(other) ==>
            old_ds.objects.contains_key(other) && new_ds.objects[other] == old_ds.objects[other],
        new_ds.objects.contains_key(id) ==> {
            let nobj = new_ds.objects[id];
            nobj.root_birth_txg == new_txg
                && (nobj.generation == new_txg
                    || (old_ds.objects.contains_key(id)
                        && nobj.generation == old_ds.objects[id].generation
                        && nobj.logical.obj_type == old_ds.objects[id].logical.obj_type
                        && nobj.block_birth_txg.dom() == nobj.logical.blocks.dom()
                        && old_ds.objects[id].block_birth_txg.dom() == old_ds.objects[id].logical.blocks.dom()
                        && forall|b: BlockIdx| #[trigger] nobj.logical.blocks.contains_key(b)
                            && nobj.block_birth_txg[b] <= parent_txg ==> {
                            old_ds.objects[id].logical.blocks.contains_key(b)
                                && old_ds.objects[id].logical.blocks[b] == nobj.logical.blocks[b]
                                && old_ds.objects[id].block_birth_txg[b] == nobj.block_birth_txg[b]
                        }))
        },
    ensures
        cow_lineage_sound(parent, new_ds, parent_txg),
{
    assert forall|k: ObjectId| #[trigger] new_ds.objects.contains_key(k)
        && new_ds.objects[k].generation <= parent_txg
        implies parent.objects.contains_key(k)
            && parent.objects[k].logical.obj_type == new_ds.objects[k].logical.obj_type
            && parent.objects[k].generation == new_ds.objects[k].generation
    by {
        if k == id {
            assert(new_ds.objects[id].generation != new_txg);
            assert(old_ds.objects.contains_key(id));
        }
    };
    assert forall|k: ObjectId| #[trigger] new_ds.objects.contains_key(k)
        && new_ds.objects[k].root_birth_txg <= parent_txg
        implies parent.objects.contains_key(k)
            && parent.objects[k].logical == new_ds.objects[k].logical
            && parent.objects[k].nlevels == new_ds.objects[k].nlevels
            && parent.objects[k].generation == new_ds.objects[k].generation
            && parent.objects[k].root_birth_txg == new_ds.objects[k].root_birth_txg
            && parent.objects[k].block_birth_txg == new_ds.objects[k].block_birth_txg
    by {
        if k == id {
            assert(new_ds.objects[id].root_birth_txg == new_txg);
            assert(false);
        }
    };
    assert forall|k: ObjectId, blk: BlockIdx|
        #[trigger] new_ds.objects.contains_key(k)
            && parent.objects.contains_key(k)
            && new_ds.objects[k].generation == parent.objects[k].generation
            && new_ds.objects[k].logical.obj_type == parent.objects[k].logical.obj_type
            && #[trigger] new_ds.objects[k].logical.blocks.contains_key(blk)
            && new_ds.objects[k].block_birth_txg[blk] <= parent_txg
        implies parent.objects[k].logical.blocks.contains_key(blk)
            && parent.objects[k].logical.blocks[blk] == new_ds.objects[k].logical.blocks[blk]
            && parent.objects[k].block_birth_txg[blk] == new_ds.objects[k].block_birth_txg[blk]
    by {
        if k == id {
            assert(old_ds.objects.contains_key(id) || new_ds.objects[id].generation == new_txg);
            if new_ds.objects[id].generation == new_txg {
                assert(parent.objects[id].generation <= parent_txg);
                assert(false);
            } else {
                assert(old_ds.objects[id].logical.blocks.contains_key(blk));
                assert(old_ds.objects[id].block_birth_txg[blk] <= parent_txg);
            }
        }
    };
}

/// Composed preservation lemma: every `Step` preserves `SystemState::wf()`.
pub proof fn lemma_next_preserves_wf(s: SystemState, step: Step, s2: SystemState)
    requires
        s.wf(),
        next(s, step, s2),
    ensures
        s2.wf(),
{
    match step {
        Step::SenderCreateObject { id, obj_type, size, attrs } => {
            let txg = (s.sender_txg + 1) as u64;
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            lemma_canonical_nlevels_sound_and_minimal(Set::empty());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderWriteBlock { id, block_idx, data, new_size } => {
            let txg = (s.sender_txg + 1) as u64;
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            lemma_canonical_nlevels_sound_and_minimal(s2.sender_live.objects[id].logical.blocks.dom());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderPunchHole { id, first_block, count } => {
            let txg = (s.sender_txg + 1) as u64;
            assert(s2.sender_live.objects[id].logical.blocks.dom().subset_of(s.sender_live.objects[id].logical.blocks.dom()));
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            lemma_canonical_nlevels_sound_and_minimal(s2.sender_live.objects[id].logical.blocks.dom());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderTruncate { id, new_size } => {
            let txg = (s.sender_txg + 1) as u64;
            assert(s2.sender_live.objects[id].logical.blocks.dom().subset_of(s.sender_live.objects[id].logical.blocks.dom()));
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            lemma_canonical_nlevels_sound_and_minimal(s2.sender_live.objects[id].logical.blocks.dom());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderSetAttr { id, attrs } => {
            let txg = (s.sender_txg + 1) as u64;
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderDeleteObject { id } => {
            let txg = (s.sender_txg + 1) as u64;
            assert(s2.sender_live.objects.dom().subset_of(s.sender_live.objects.dom()));
            lemma_compute_meta_size_covers(s2.sender_live.objects.dom());
            lemma_canonical_meta_nlevels_covers(s2.sender_live.objects.dom());
            if let Some(p) = s.sender_last_snap {
                lemma_cow_sound_after_obj_update(
                    s.sender_snaps[p].dataset, s.sender_live, s2.sender_live, s.sender_snaps[p].snap_txg, txg, id,
                );
            }
        }
        Step::SenderTakeSnapshot => {
            let mid = s.next_manifest_id;
            let snap = s2.sender_snaps[mid];
            lemma_cow_lineage_sound_refl(s.sender_live, s.sender_txg);
            assert(s2.sender_snaps.dom() == s.sender_snaps.dom().insert(mid));
            assert forall|m: ManifestId| #[trigger] s2.sender_snaps.contains_key(m)
                implies {
                    let sn = s2.sender_snaps[m];
                    sn.manifest_id == m
                        && wf_physical_dataset(sn.dataset, sn.snap_txg)
                        && sn.root_logical == project_logical(sn.dataset)
                        && sn.dataset.root_birth_txg <= sn.snap_txg
                        && sn.snap_txg <= s2.sender_txg
                        && match sn.parent_manifest {
                            None => true,
                            Some(p) =>
                                s2.sender_snaps.contains_key(p)
                                    && p != m
                                    && s2.sender_snaps[p].lineage_id == sn.lineage_id
                                    && s2.sender_snaps[p].snap_txg <= sn.snap_txg
                                    && cow_lineage_sound(s2.sender_snaps[p].dataset, sn.dataset, s2.sender_snaps[p].snap_txg),
                        }
                }
            by {
                if m == mid {
                    if let Some(p) = snap.parent_manifest {
                        assert(s.sender_snaps.contains_key(p));
                        assert(p < mid);
                        assert(s2.sender_snaps[p] == s.sender_snaps[p]);
                    }
                } else {
                    assert(s2.sender_snaps[m] == s.sender_snaps[m]);
                    if let Some(p) = s.sender_snaps[m].parent_manifest {
                        assert(s.sender_snaps.contains_key(p));
                        assert(p < mid);
                        assert(s2.sender_snaps[p] == s.sender_snaps[p]);
                    }
                }
            };
            assert forall|sid: u64| #[trigger] s2.streams.contains_key(sid)
                implies {
                    sid < s2.next_stream_id
                        && s2.sender_snaps.contains_key(s2.stream_prov[sid].target_manifest)
                        && s2.streams[sid].header.target_root_logical
                            == LogicalDigest::Of(project_logical(s2.sender_snaps[s2.stream_prov[sid].target_manifest].dataset))
                        && match s2.stream_prov[sid].base_manifest {
                            None => s2.streams[sid].header.base.is_none(),
                            Some(b) =>
                                s2.sender_snaps.contains_key(b)
                                    && is_ancestor(s2.sender_snaps, b, s2.stream_prov[sid].target_manifest)
                                    && s2.streams[sid].header.base == Some(StreamBase {
                                        manifest_id: b,
                                        root_logical: LogicalDigest::Of(project_logical(s2.sender_snaps[b].dataset)),
                                    }),
                        }
                }
            by {
                let t = s2.stream_prov[sid].target_manifest;
                assert(s.sender_snaps.contains_key(t));
                assert(s2.sender_snaps[t] == s.sender_snaps[t]);
                if let Some(b) = s2.stream_prov[sid].base_manifest {
                    assert(s.sender_snaps.contains_key(b));
                    assert(s2.sender_snaps[b] == s.sender_snaps[b]);
                    let f = choose|f: nat| is_ancestor_in(s.sender_snaps, b, t, f);
                    lemma_ancestor_in_insert_fresh(s.sender_snaps, mid, snap, b, t, f);
                    assert(is_ancestor_in(s2.sender_snaps, b, t, f));
                }
            };
        }
        Step::SendFull { .. }
        | Step::SendIncremental { .. }
        | Step::SendRejectNonAncestor { .. } => {}
        Step::RecvAccept { stream_id, local_phys_tag } => {
            lemma_recv_stream_sound(
                s.recv_live,
                s.recv_base,
                s.streams[stream_id],
                (s.recv_txg + 1) as u64,
                local_phys_tag,
                s2.recv_live,
            );
        }
        Step::RecvRejectHostile { .. } => {}
        Step::RecvResetEmpty => {
            lemma_project_empty(0);
        }
    }
}

/// Trace-level invariant theorem: every reachable state satisfies `wf()`.
pub proof fn theorem_reachable_wf(lineage_id: LineageId, s: SystemState, steps: nat)
    requires
        reachable_in(lineage_id, s, steps),
    ensures
        s.wf(),
    decreases steps,
{
    if steps == 0 {
        lemma_init_wf(lineage_id);
    } else {
        let (s_prev, step) = choose|s_prev: SystemState, step: Step|
            reachable_in(lineage_id, s_prev, (steps - 1) as nat) && next(s_prev, step, s);
        theorem_reachable_wf(lineage_id, s_prev, (steps - 1) as nat);
        lemma_next_preserves_wf(s_prev, step, s);
    }
}

/// Trace-level **canonical tree height invariant**: in every reachable state,
/// every live object in `sender_live`, `recv_live`, and every pinned snapshot
/// has `nlevels == canonical_nlevels_of(blocks)` (and canonical `meta_nlevels`).
pub proof fn theorem_canonical_height_invariant(lineage_id: LineageId, s: SystemState)
    requires
        reachable(lineage_id, s),
    ensures
        s.sender_live.meta_nlevels == canonical_meta_nlevels(s.sender_live.objects.dom()),
        s.recv_live.meta_nlevels == canonical_meta_nlevels(s.recv_live.objects.dom()),
        forall|id: ObjectId| #[trigger] s.sender_live.objects.contains_key(id) ==>
            s.sender_live.objects[id].nlevels == canonical_nlevels_of(s.sender_live.objects[id].logical.blocks.dom()),
        forall|id: ObjectId| #[trigger] s.recv_live.objects.contains_key(id) ==>
            s.recv_live.objects[id].nlevels == canonical_nlevels_of(s.recv_live.objects[id].logical.blocks.dom()),
        forall|mid: ManifestId, id: ObjectId|
            #[trigger] s.sender_snaps.contains_key(mid)
                && #[trigger] s.sender_snaps[mid].dataset.objects.contains_key(id) ==>
            s.sender_snaps[mid].dataset.objects[id].nlevels
                == canonical_nlevels_of(s.sender_snaps[mid].dataset.objects[id].logical.blocks.dom()),
{
    let steps = choose|steps: nat| reachable_in(lineage_id, s, steps);
    theorem_reachable_wf(lineage_id, s, steps);
}

/// Trace-level **atomic hostile-rejection theorem**: any rejected stream leaves
/// `recv_live`, `recv_txg`, and `recv_base` completely untouched.
pub proof fn theorem_hostile_rejection_atomic(
    s: SystemState,
    stream: Stream,
    local_phys_tag: nat,
    s2: SystemState,
)
    requires
        s.wf(),
        next(s, Step::RecvRejectHostile { stream, local_phys_tag }, s2),
    ensures
        s2.wf(),
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        exists|r: RejectReason| s2.last_recv_outcome == Some(RecvOutcome::Rejected { reason: r }),
{
    lemma_next_preserves_wf(s, Step::RecvRejectHostile { stream, local_phys_tag }, s2);
}

/// Helper: step-level witness combinator for building `reachable_in` traces.
proof fn lemma_step_reachable(
    lineage_id: LineageId,
    s: SystemState,
    steps: nat,
    step: Step,
    s2: SystemState,
)
    requires
        reachable_in(lineage_id, s, steps),
        next(s, step, s2),
    ensures
        reachable_in(lineage_id, s2, steps + 1),
        reachable(lineage_id, s2),
{
    assert(reachable_in(lineage_id, s2, steps + 1));
}

// ---------------------------------------------------------------------------
// Concrete `reachable(s)` non-vacuity witnesses (isolated 1-step helpers)
// ---------------------------------------------------------------------------

#[verifier::spinoff_prover]
proof fn lemma_nlevels_of_insert_1(blks: Map<BlockIdx, BlockData>)
    requires blks == Map::<BlockIdx, BlockData>::empty()
    ensures canonical_nlevels_of(blks.dom()) == 1
{
    assert(!has_block_at_least(blks.dom(), 1));
}

#[verifier::spinoff_prover]
proof fn lemma_nlevels_of_blocks_exact(blks: Map<BlockIdx, BlockData>, expected: u8)
    requires
        expected == canonical_nlevels_of(blks.dom()),
    ensures
        canonical_nlevels_of(blks.dom()) == expected,
{}

#[verifier::spinoff_prover]
proof fn w_create(
    lin: LineageId, s: SystemState, steps: nat,
    id: ObjectId, obj_type: ObjectKind, size: u64, attrs: Attrs,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.sender_txg < u64::MAX,
        1 <= id && id < MAX_OBJECT_COUNT,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects.contains_key(id),
        s2.sender_live.objects[id].logical == (LogicalObject { obj_type, size, attrs, blocks: Map::empty() }),
        s2.sender_live.objects[id].nlevels == 1,
        s2.sender_live.objects[id].generation == (s.sender_txg + 1) as u64,
        s2.sender_live.objects[id].root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects[id].block_birth_txg == Map::<BlockIdx, Txg>::empty(),
        s2.sender_live.root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.phys_root_tag == ((s.sender_txg + 1) as u64) as nat,
        s2.sender_live.objects.dom() == s.sender_live.objects.dom().insert(id),
        forall|k: ObjectId| k != id && #[trigger] s.sender_live.objects.contains_key(k) ==>
            s2.sender_live.objects.contains_key(k) && s2.sender_live.objects[k] == s.sender_live.objects[k],
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
        s2.sender_lineage == s.sender_lineage,
{
    let txg = (s.sender_txg + 1) as u64;
    let st = Step::SenderCreateObject { id, obj_type, size, attrs };
    let s2 = SystemState {
        sender_live: sender_apply_create(s.sender_live, id, obj_type, size, attrs, txg),
        sender_txg: txg,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_write(
    lin: LineageId, s: SystemState, steps: nat,
    id: ObjectId, block_idx: BlockIdx, data: BlockData, new_size: u64,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.sender_txg < u64::MAX,
        s.sender_live.objects.contains_key(id),
        block_idx < MAX_WRITE_BLOCK_COUNT,
        data != 0,
        new_size >= s.sender_live.objects[id].logical.size,
        (block_idx as nat) < size_block_span(new_size),
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects.dom() == s.sender_live.objects.dom(),
        s2.sender_live.objects[id].logical.obj_type == s.sender_live.objects[id].logical.obj_type,
        s2.sender_live.objects[id].logical.size == new_size,
        s2.sender_live.objects[id].logical.attrs == s.sender_live.objects[id].logical.attrs,
        s2.sender_live.objects[id].logical.blocks == s.sender_live.objects[id].logical.blocks.insert(block_idx, data),
        s2.sender_live.objects[id].block_birth_txg == s.sender_live.objects[id].block_birth_txg.insert(block_idx, (s.sender_txg + 1) as u64),
        s2.sender_live.objects[id].generation == s.sender_live.objects[id].generation,
        s2.sender_live.objects[id].root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects[id].nlevels == canonical_nlevels_of(s2.sender_live.objects[id].logical.blocks.dom()),
        s2.sender_live.root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.phys_root_tag == ((s.sender_txg + 1) as u64) as nat,
        forall|k: ObjectId| k != id && #[trigger] s.sender_live.objects.contains_key(k) ==>
            s2.sender_live.objects.contains_key(k) && s2.sender_live.objects[k] == s.sender_live.objects[k],
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
        s2.sender_lineage == s.sender_lineage,
{
    let txg = (s.sender_txg + 1) as u64;
    let st = Step::SenderWriteBlock { id, block_idx, data, new_size };
    let s2 = SystemState {
        sender_live: sender_apply_write(s.sender_live, id, block_idx, data, new_size, txg),
        sender_txg: txg,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_punch(
    lin: LineageId, s: SystemState, steps: nat,
    id: ObjectId, first_block: BlockIdx, count: u64,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.sender_txg < u64::MAX,
        s.sender_live.objects.contains_key(id),
        count >= 1,
        (first_block as nat) + (count as nat) <= (u64::MAX as nat) + 1,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects.dom() == s.sender_live.objects.dom(),
        s2.sender_live.objects[id].logical.obj_type == s.sender_live.objects[id].logical.obj_type,
        s2.sender_live.objects[id].logical.size == s.sender_live.objects[id].logical.size,
        s2.sender_live.objects[id].logical.attrs == s.sender_live.objects[id].logical.attrs,
        s2.sender_live.objects[id].logical.blocks == punch_blocks(s.sender_live.objects[id].logical.blocks, first_block, count),
        s2.sender_live.objects[id].block_birth_txg == punch_births(s.sender_live.objects[id].block_birth_txg, first_block, count),
        s2.sender_live.objects[id].generation == s.sender_live.objects[id].generation,
        s2.sender_live.objects[id].root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects[id].nlevels == canonical_nlevels_of(s2.sender_live.objects[id].logical.blocks.dom()),
        s2.sender_live.root_birth_txg == (s.sender_txg + 1) as u64,
        forall|k: ObjectId| k != id && #[trigger] s.sender_live.objects.contains_key(k) ==>
            s2.sender_live.objects.contains_key(k) && s2.sender_live.objects[k] == s.sender_live.objects[k],
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
        s2.sender_lineage == s.sender_lineage,
{
    let txg = (s.sender_txg + 1) as u64;
    let st = Step::SenderPunchHole { id, first_block, count };
    let s2 = SystemState {
        sender_live: sender_apply_punch(s.sender_live, id, first_block, count, txg),
        sender_txg: txg,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_truncate(
    lin: LineageId, s: SystemState, steps: nat,
    id: ObjectId, new_size: u64,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.sender_txg < u64::MAX,
        s.sender_live.objects.contains_key(id),
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects.dom() == s.sender_live.objects.dom(),
        s2.sender_live.objects[id].logical.obj_type == s.sender_live.objects[id].logical.obj_type,
        s2.sender_live.objects[id].logical.size == new_size,
        s2.sender_live.objects[id].logical.attrs == s.sender_live.objects[id].logical.attrs,
        s2.sender_live.objects[id].logical.blocks == prune_blocks_past_size_and_span(s.sender_live.objects[id].logical.blocks, new_size, MAX_NLEVELS),
        s2.sender_live.objects[id].block_birth_txg == prune_births_past_size_and_span(s.sender_live.objects[id].block_birth_txg, new_size, MAX_NLEVELS),
        s2.sender_live.objects[id].generation == s.sender_live.objects[id].generation,
        s2.sender_live.objects[id].root_birth_txg == (s.sender_txg + 1) as u64,
        s2.sender_live.objects[id].nlevels == canonical_nlevels_of(s2.sender_live.objects[id].logical.blocks.dom()),
        s2.sender_live.root_birth_txg == (s.sender_txg + 1) as u64,
        forall|k: ObjectId| k != id && #[trigger] s.sender_live.objects.contains_key(k) ==>
            s2.sender_live.objects.contains_key(k) && s2.sender_live.objects[k] == s.sender_live.objects[k],
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
        s2.sender_lineage == s.sender_lineage,
{
    let txg = (s.sender_txg + 1) as u64;
    let st = Step::SenderTruncate { id, new_size };
    let s2 = SystemState {
        sender_live: sender_apply_truncate(s.sender_live, id, new_size, txg),
        sender_txg: txg,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_snap(lin: LineageId, s: SystemState, steps: nat) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.next_manifest_id < u64::MAX,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_txg == s.sender_txg,
        s2.sender_live == s.sender_live,
        s2.sender_last_snap == Some(s.next_manifest_id),
        s2.next_manifest_id == (s.next_manifest_id + 1) as u64,
        s2.sender_snaps.contains_key(s.next_manifest_id),
        s2.sender_snaps[s.next_manifest_id].dataset == s.sender_live,
        s2.sender_snaps[s.next_manifest_id].snap_txg == s.sender_txg,
        s2.sender_snaps[s.next_manifest_id].parent_manifest == s.sender_last_snap,
        s2.sender_snaps[s.next_manifest_id].manifest_id == s.next_manifest_id,
        s2.sender_snaps[s.next_manifest_id].lineage_id == s.sender_lineage,
        s2.sender_snaps[s.next_manifest_id].root_logical == project_logical(s.sender_live),
        forall|m: ManifestId| m != s.next_manifest_id && #[trigger] s.sender_snaps.contains_key(m) ==>
            s2.sender_snaps.contains_key(m) && s2.sender_snaps[m] == s.sender_snaps[m],
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.sender_lineage == s.sender_lineage,
{
    let mid = s.next_manifest_id;
    let snap = Snapshot {
        manifest_id: mid,
        lineage_id: s.sender_lineage,
        snap_txg: s.sender_txg,
        parent_manifest: s.sender_last_snap,
        dataset: s.sender_live,
        root_logical: project_logical(s.sender_live),
    };
    let s2 = SystemState {
        sender_snaps: s.sender_snaps.insert(mid, snap),
        sender_last_snap: Some(mid),
        next_manifest_id: (mid + 1) as u64,
        ..s
    };
    assert(next(s, Step::SenderTakeSnapshot, s2));
    lemma_step_reachable(lin, s, steps, Step::SenderTakeSnapshot, s2);
    lemma_next_preserves_wf(s, Step::SenderTakeSnapshot, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_send_full(
    lin: LineageId, s: SystemState, steps: nat,
    target: ManifestId, entries: Seq<DeltaEntry>,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.next_stream_id < u64::MAX,
        s.sender_snaps.contains_key(target),
        valid_full_entries(s.sender_snaps[target].dataset, entries),
        build_full_payload(s.sender_snaps[target].dataset, entries).len() < u64::MAX as nat,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.sender_live == s.sender_live,
        s2.sender_txg == s.sender_txg,
        s2.sender_lineage == s.sender_lineage,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams.contains_key(s.next_stream_id),
        s2.streams[s.next_stream_id] == build_full_stream(s.sender_snaps[target], entries),
        s2.stream_prov[s.next_stream_id] == (StreamProvenance { target_manifest: target, base_manifest: None }),
        s2.next_stream_id == (s.next_stream_id + 1) as u64,
        s2.next_manifest_id == s.next_manifest_id,
{
    let sid = s.next_stream_id;
    let st = Step::SendFull { target, entries };
    let s2 = SystemState {
        streams: s.streams.insert(sid, build_full_stream(s.sender_snaps[target], entries)),
        stream_prov: s.stream_prov.insert(sid, StreamProvenance { target_manifest: target, base_manifest: None }),
        next_stream_id: (sid + 1) as u64,
        last_send_error: None,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_send_inc(
    lin: LineageId, s: SystemState, steps: nat,
    base: ManifestId, target: ManifestId, entries: Seq<DeltaEntry>,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.next_stream_id < u64::MAX,
        s.sender_snaps.contains_key(base),
        s.sender_snaps.contains_key(target),
        is_ancestor(s.sender_snaps, base, target),
        valid_inc_entries(s.sender_snaps[base].dataset, s.sender_snaps[target].dataset, s.sender_snaps[base].snap_txg, entries),
        build_inc_payload(s.sender_snaps[target].dataset, entries).len() < u64::MAX as nat,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.sender_live == s.sender_live,
        s2.sender_txg == s.sender_txg,
        s2.sender_lineage == s.sender_lineage,
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.streams.contains_key(s.next_stream_id),
        s2.streams[s.next_stream_id] == build_inc_stream(s.sender_snaps[base], s.sender_snaps[target], entries),
        s2.stream_prov[s.next_stream_id] == (StreamProvenance { target_manifest: target, base_manifest: Some(base) }),
        s2.next_stream_id == (s.next_stream_id + 1) as u64,
        s2.next_manifest_id == s.next_manifest_id,
{
    let sid = s.next_stream_id;
    let st = Step::SendIncremental { base, target, entries };
    let s2 = SystemState {
        streams: s.streams.insert(sid, build_inc_stream(s.sender_snaps[base], s.sender_snaps[target], entries)),
        stream_prov: s.stream_prov.insert(sid, StreamProvenance { target_manifest: target, base_manifest: Some(base) }),
        next_stream_id: (sid + 1) as u64,
        last_send_error: None,
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_recv_accept_full(
    lin: LineageId, s: SystemState, steps: nat,
    stream_id: u64, target: Snapshot, entries: Seq<DeltaEntry>, local_phys_tag: nat,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.recv_txg < u64::MAX,
        s.streams.contains_key(stream_id),
        s.streams[stream_id] == build_full_stream(target, entries),
        s.stream_prov[stream_id].base_manifest.is_none(),
        wf_physical_dataset(target.dataset, target.snap_txg),
        target.root_logical == project_logical(target.dataset),
        valid_full_entries(target.dataset, entries),
        build_full_payload(target.dataset, entries).len() < u64::MAX as nat,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.sender_live == s.sender_live,
        s2.sender_txg == s.sender_txg,
        s2.sender_lineage == s.sender_lineage,
        s2.recv_txg == (s.recv_txg + 1) as u64,
        s2.recv_base == Some(s.stream_prov[stream_id].target_manifest),
        s2.recv_live.phys_root_tag == local_phys_tag,
        project_logical(s2.recv_live) == project_logical(target.dataset),
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
{
    let ltxg = (s.recv_txg + 1) as u64;
    theorem_full_send_recv_exact(s.recv_live, s.recv_base, target, entries, ltxg, local_phys_tag);
    let out_ds = choose|d: PhysicalDataset| {
        recv_stream(s.recv_live, s.recv_base, s.streams[stream_id], ltxg, local_phys_tag) == SpecResult::Ok(d)
        && project_logical(d) == project_logical(target.dataset)
        && wf_physical_dataset(d, ltxg)
    };
    let st = Step::RecvAccept { stream_id, local_phys_tag };
    let s2 = SystemState {
        recv_live: out_ds,
        recv_txg: ltxg,
        recv_base: Some(s.stream_prov[stream_id].target_manifest),
        last_recv_outcome: Some(RecvOutcome::Accepted { stream_id, local_commit_txg: ltxg, is_incremental: false }),
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_recv_accept_inc(
    lin: LineageId, s: SystemState, steps: nat,
    stream_id: u64, base_id: ManifestId, target_id: ManifestId, fuel: nat,
    entries: Seq<DeltaEntry>, local_phys_tag: nat,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.recv_txg < u64::MAX,
        s.streams.contains_key(stream_id),
        is_ancestor_in(s.sender_snaps, base_id, target_id, fuel),
        s.recv_base == Some(base_id),
        project_logical(s.recv_live) == project_logical(s.sender_snaps[base_id].dataset),
        s.streams[stream_id] == build_inc_stream(s.sender_snaps[base_id], s.sender_snaps[target_id], entries),
        s.stream_prov[stream_id].base_manifest == Some(base_id),
        s.stream_prov[stream_id].target_manifest == target_id,
        valid_inc_entries(s.sender_snaps[base_id].dataset, s.sender_snaps[target_id].dataset, s.sender_snaps[base_id].snap_txg, entries),
        build_inc_payload(s.sender_snaps[target_id].dataset, entries).len() < u64::MAX as nat,
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.sender_snaps == s.sender_snaps,
        s2.sender_last_snap == s.sender_last_snap,
        s2.sender_live == s.sender_live,
        s2.sender_txg == s.sender_txg,
        s2.sender_lineage == s.sender_lineage,
        s2.recv_txg == (s.recv_txg + 1) as u64,
        s2.recv_base == Some(target_id),
        s2.recv_live.phys_root_tag == local_phys_tag,
        project_logical(s2.recv_live) == project_logical(s.sender_snaps[target_id].dataset),
        s2.streams == s.streams,
        s2.stream_prov == s.stream_prov,
        s2.next_stream_id == s.next_stream_id,
        s2.next_manifest_id == s.next_manifest_id,
{
    let ltxg = (s.recv_txg + 1) as u64;
    theorem_incremental_send_recv_exact(
        s.sender_snaps, s.sender_txg, base_id, target_id, fuel, s.recv_live, entries, ltxg, local_phys_tag,
    );
    let out_ds = choose|d: PhysicalDataset| {
        recv_stream(s.recv_live, Some(base_id), s.streams[stream_id], ltxg, local_phys_tag) == SpecResult::Ok(d)
        && project_logical(d) == project_logical(s.sender_snaps[target_id].dataset)
        && wf_physical_dataset(d, ltxg)
    };
    let st = Step::RecvAccept { stream_id, local_phys_tag };
    let s2 = SystemState {
        recv_live: out_ds,
        recv_txg: ltxg,
        recv_base: Some(target_id),
        last_recv_outcome: Some(RecvOutcome::Accepted { stream_id, local_commit_txg: ltxg, is_incremental: true }),
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn w_recv_reject(
    lin: LineageId, s: SystemState, steps: nat,
    stream: Stream, expected_reason: RejectReason,
) -> (s2: SystemState)
    requires
        reachable_in(lin, s, steps),
        s.wf(),
        s.recv_txg < u64::MAX,
        recv_stream(s.recv_live, s.recv_base, stream, (s.recv_txg + 1) as u64, 1) == SpecResult::Err(expected_reason),
    ensures
        reachable_in(lin, s2, steps + 1),
        reachable(lin, s2),
        s2.wf(),
        s2.recv_live == s.recv_live,
        s2.recv_txg == s.recv_txg,
        s2.recv_base == s.recv_base,
        s2.last_recv_outcome == Some(RecvOutcome::Rejected { reason: expected_reason }),
{
    let st = Step::RecvRejectHostile { stream, local_phys_tag: 1 };
    let s2 = SystemState {
        last_recv_outcome: Some(RecvOutcome::Rejected { reason: expected_reason }),
        ..s
    };
    assert(next(s, st, s2));
    lemma_step_reachable(lin, s, steps, st, s2);
    lemma_next_preserves_wf(s, st, s2);
    s2
}

#[verifier::spinoff_prover]
proof fn check_reject_case(
    recv_live: PhysicalDataset, recv_base: Option<ManifestId>,
    stream: Stream, expected: RejectReason,
)
    requires
        validate_header(stream.header) == None,
        validate_header_base(recv_live, recv_base, stream.header) == None,
        validate_chunks(stream.chunks) == SpecResult::<Seq<StreamRecord>>::Err(expected),
    ensures
        recv_stream(recv_live, recv_base, stream, 1, 1) == SpecResult::Err(expected),
{}

#[verifier::spinoff_prover]
proof fn check_reject_mac(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
        let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
        let end_rec = StreamRecord::End { record_count: 1 };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: false }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::ChunkCorrupted)
    })
{
    reveal_with_fuel(validate_payload_prefix, 2);
}

#[verifier::spinoff_prover]
proof fn check_reject_ord(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
        let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
        let end_rec = StreamRecord::End { record_count: 1 };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 1, record: meta_rec, mac_ok: true }, StreamChunk { seq: 0, record: end_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::ChunkOutOfOrder)
    })
{
    reveal_with_fuel(validate_payload_prefix, 2);
}

#[verifier::spinoff_prover]
proof fn check_reject_dup(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
        let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
        let end_rec = StreamRecord::End { record_count: 1 };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }, StreamChunk { seq: 0, record: end_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::ChunkOutOfOrder)
    })
{
    reveal_with_fuel(validate_payload_prefix, 3);
}

#[verifier::spinoff_prover]
proof fn check_reject_trunc(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
        let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::MissingEnd)
    })
{
    reveal_with_fuel(validate_payload_prefix, 2);
}

#[verifier::spinoff_prover]
proof fn check_reject_dig(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Forged(1337), root_dir_id: 0, base: None };
        let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
        let end_rec = StreamRecord::End { record_count: 1 };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::TargetDigestMismatch)
    })
{
    let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
    reveal_with_fuel(validate_payload_prefix, 3);
    reveal_with_fuel(apply_records, 2);
    lemma_validate_framed_stream(seq![meta_rec]);
}

#[verifier::spinoff_prover]
proof fn check_reject_lvl(lin: LineageId, attrs: Attrs, ds: PhysicalDataset)
    ensures ({
        let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: lin, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
        let bad_rec = StreamRecord::Object { id: 1, obj_type: ObjectKind::FileData, replace: true, nlevels: 6, size: 0, attrs };
        let end_rec = StreamRecord::End { record_count: 1 };
        let bad = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: bad_rec, mac_ok: true }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
        recv_stream(ds, None, bad, 1, 1) == SpecResult::Err(RejectReason::NonCanonicalHeight)
    })
{
    reveal_with_fuel(validate_payload_prefix, 2);
}

#[verifier::spinoff_prover]
proof fn lemma_nlevels_eq_for_blks_1_and_2(ds: PhysicalDataset)
    requires
        ds.objects.contains_key(1u64),
        ds.objects.contains_key(2u64),
        ds.objects[1u64].nlevels == canonical_nlevels_of(ds.objects[1u64].logical.blocks.dom()),
        ds.objects[2u64].nlevels == canonical_nlevels_of(ds.objects[2u64].logical.blocks.dom()),
        ds.objects[1u64].logical.blocks.dom().contains(10u64),
        !has_block_at_least(ds.objects[1u64].logical.blocks.dom(), 64),
        !has_block_at_least(ds.objects[2u64].logical.blocks.dom(), 1),
    ensures
        ds.objects[1u64].nlevels == 2,
        ds.objects[2u64].nlevels == 1,
{}


#[verifier::spinoff_prover]
proof fn check_full_1_2(ds: PhysicalDataset, entries: Seq<DeltaEntry>)
    requires
        ds.objects.dom() == Set::<ObjectId>::empty().insert(1u64).insert(2u64),
        ds.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64),
        ds.objects[2u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64),
        entries == seq![
            DeltaEntry::ReplaceObj { id: 1u64, write_order: seq![0u64, 10u64] },
            DeltaEntry::ReplaceObj { id: 2u64, write_order: seq![0u64] },
        ],
    ensures
        valid_full_entries(ds, entries),
        build_full_payload(ds, entries).len() < u64::MAX as nat,
{
    assert forall|i: int, j: int|
        0 <= i && i < entries.len() && 0 <= j && j < entries.len() && i != j
        implies entries[i].obj_id() != entries[j].obj_id()
    by {};
    assert forall|id: ObjectId| #[trigger] ds.objects.contains_key(id)
        implies entries_cover_id(entries, id)
    by {
        if id == 1u64 { assert(entries[0].obj_id() == 1u64); }
        else { assert(entries[1].obj_id() == 2u64); }
    };
    assert forall|b: BlockIdx| #[trigger] ds.objects[1u64].logical.blocks.contains_key(b)
        implies seq![0u64, 10u64].contains(b)
    by {
        if b == 0u64 { assert(seq![0u64, 10u64][0] == 0u64); }
        else { assert(seq![0u64, 10u64][1] == 10u64); }
    };
    assert forall|b: BlockIdx| #[trigger] ds.objects[2u64].logical.blocks.contains_key(b)
        implies seq![0u64].contains(b)
    by { assert(seq![0u64][0] == 0u64); };
    reveal_with_fuel(encode_entries, 4);
}

#[verifier::spinoff_prover]
proof fn lemma_proj_eq_obj(a: PhysicalDataset, b: PhysicalDataset, id: ObjectId)
    requires
        project_logical(a) == project_logical(b),
        b.objects.contains_key(id),
    ensures
        a.objects.contains_key(id),
        a.objects[id].logical == b.objects[id].logical,
{
    assert(a.objects.dom() == project_logical(a).objects.dom());
    assert(b.objects.dom() == project_logical(b).objects.dom());
    assert(a.objects.dom().contains(id));
    assert(b.objects.dom().contains(id));
    assert(project_logical(a).objects.index(id) == obj_logical_at(a, id));
    assert(project_logical(b).objects.index(id) == obj_logical_at(b, id));
    assert(project_logical(a).objects.index(id) == project_logical(b).objects.index(id));
}

#[verifier::spinoff_prover]
proof fn lemma_nlevels_1_if_no_ge_1(ds: PhysicalDataset, id: ObjectId)
    requires
        ds.objects.contains_key(id),
        ds.objects[id].nlevels == canonical_nlevels_of(ds.objects[id].logical.blocks.dom()),
        forall|b: BlockIdx| #[trigger] ds.objects[id].logical.blocks.contains_key(b) ==> b == 0,
    ensures
        ds.objects[id].nlevels == 1,
{
    assert(!has_block_at_least(ds.objects[id].logical.blocks.dom(), 1));
}



#[verifier::spinoff_prover]
proof fn check_full_1_3blks(ds: PhysicalDataset, entries: Seq<DeltaEntry>)
    requires
        ds.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        ds.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64).insert(64u64),
        entries == seq![DeltaEntry::ReplaceObj { id: 1u64, write_order: seq![0u64, 10u64, 64u64] }],
    ensures
        valid_full_entries(ds, entries),
        build_full_payload(ds, entries).len() < u64::MAX as nat,
{
    let w = seq![0u64, 10u64, 64u64];
    assert forall|k: ObjectId| #[trigger] ds.objects.contains_key(k) implies entries_cover_id(entries, k)
        by { assert(entries[0].obj_id() == 1u64); };
    assert forall|b: BlockIdx| #[trigger] ds.objects[1u64].logical.blocks.contains_key(b) implies w.contains(b)
        by {
            if b == 0u64 { assert(w[0] == 0u64); }
            else if b == 10u64 { assert(w[1] == 10u64); }
            else { assert(w[2] == 64u64); }
        };
    reveal_with_fuel(encode_entries, 3);
}

#[verifier::spinoff_prover]
proof fn check_full_5_2blks(ds: PhysicalDataset, entries: Seq<DeltaEntry>)
    requires
        ds.objects.dom() == Set::<ObjectId>::empty().insert(5u64),
        ds.objects[5u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64),
        entries == seq![DeltaEntry::ReplaceObj { id: 5u64, write_order: seq![0u64, 10u64] }],
    ensures
        valid_full_entries(ds, entries),
        build_full_payload(ds, entries).len() < u64::MAX as nat,
{
    let w = seq![0u64, 10u64];
    assert forall|k: ObjectId| #[trigger] ds.objects.contains_key(k) implies entries_cover_id(entries, k)
        by { assert(entries[0].obj_id() == 5u64); };
    assert forall|b: BlockIdx| #[trigger] ds.objects[5u64].logical.blocks.contains_key(b) implies w.contains(b)
        by {
            if b == 0u64 { assert(w[0] == 0u64); }
            else { assert(w[1] == 10u64); }
        };
    reveal_with_fuel(encode_entries, 3);
}

#[verifier::spinoff_prover]
proof fn check_inc_w2(
    base_ds: PhysicalDataset, target_ds: PhysicalDataset, entries: Seq<DeltaEntry>,
)
    requires
        base_ds.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        target_ds.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        base_ds.objects[1u64].generation == target_ds.objects[1u64].generation,
        base_ds.objects[1u64].logical.obj_type == target_ds.objects[1u64].logical.obj_type,
        target_ds.objects[1u64].nlevels == 1,
        target_ds.objects[1u64].logical.size == 8192,
        target_ds.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64),
        target_ds.objects[1u64].block_birth_txg.dom() == target_ds.objects[1u64].logical.blocks.dom(),
        entries == seq![DeltaEntry::UpdateObj { id: 1u64, free_order: seq![], write_order: seq![0u64] }],
    ensures
        valid_inc_entries(base_ds, target_ds, 4, entries),
        build_inc_payload(target_ds, entries).len() < u64::MAX as nat,
{
    let w = seq![0u64];
    assert(free_order_valid(base_ds.objects[1u64], target_ds.objects[1u64], seq![]));
    assert forall|b: BlockIdx| #[trigger] target_ds.objects[1u64].logical.blocks.contains_key(b)
        && target_ds.objects[1u64].block_birth_txg[b] > 4 implies w.contains(b)
        by { assert(w[0] == 0u64); };
    assert(write_order_valid_inc(target_ds.objects[1u64], 4, w));
    assert forall|k: ObjectId| #[trigger] target_ds.objects.contains_key(k) implies entries_cover_id(entries, k)
        by { assert(entries[0].obj_id() == 1u64); };
    reveal_with_fuel(encode_entries, 3);
}

#[verifier::spinoff_prover]
proof fn check_inc_w3(
    base_ds: PhysicalDataset, target_ds: PhysicalDataset, entries: Seq<DeltaEntry>,
)
    requires
        base_ds.objects.dom() == Set::<ObjectId>::empty().insert(5u64),
        target_ds.objects.dom() == Set::<ObjectId>::empty().insert(5u64),
        base_ds.objects[5u64].generation == target_ds.objects[5u64].generation,
        base_ds.objects[5u64].logical.obj_type == target_ds.objects[5u64].logical.obj_type,
        target_ds.objects[5u64].nlevels == 1,
        target_ds.objects[5u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64),
        target_ds.objects[5u64].block_birth_txg.dom() == target_ds.objects[5u64].logical.blocks.dom(),
        target_ds.objects[5u64].block_birth_txg[0u64] == 2,
        entries == seq![DeltaEntry::UpdateObj { id: 5u64, free_order: seq![], write_order: seq![] }],
    ensures
        valid_inc_entries(base_ds, target_ds, 3, entries),
        build_inc_payload(target_ds, entries).len() < u64::MAX as nat,
{
    assert(free_order_valid(base_ds.objects[5u64], target_ds.objects[5u64], seq![]));
    assert(write_order_valid_inc(target_ds.objects[5u64], 3, seq![]));
    assert forall|k: ObjectId| #[trigger] target_ds.objects.contains_key(k) implies entries_cover_id(entries, k)
        by { assert(entries[0].obj_id() == 5u64); };
    reveal_with_fuel(encode_entries, 3);
}

/// Witness 1: Full send/recv from `init()` across two files (heights `2` and `1`)
/// onto an empty receiver with a different physical root tag and local TXG.
#[verifier::spinoff_prover]
pub proof fn witness_full_send_recv() -> (s_end: SystemState)
    ensures
        reachable(42, s_end),
        s_end.sender_snaps.contains_key(1),
        project_logical(s_end.recv_live) == project_logical(s_end.sender_snaps[1].dataset),
        s_end.recv_live.objects[1].nlevels == 2,
        s_end.recv_live.objects[2].nlevels == 1,
        s_end.recv_live.phys_root_tag != s_end.sender_snaps[1].dataset.phys_root_tag,
        s_end.recv_txg != s_end.sender_snaps[1].dataset.root_birth_txg,
{
    let attrs = Attrs::zero();
    let s0 = init(42);
    lemma_init_wf(42);
    let s1 = w_create(42, s0, 0, 1, ObjectKind::FileData, 65536, attrs);
    let s2 = w_write(42, s1, 1, 1, 0, 11, 65536);
    let s3 = w_write(42, s2, 2, 1, 10, 22, 65536);
    let s4 = w_create(42, s3, 3, 2, ObjectKind::FileData, 4096, attrs);
    let s5 = w_write(42, s4, 4, 2, 0, 33, 4096);
    let s6 = w_snap(42, s5, 5);
    let snap_b = s6.sender_snaps[1];

    let entries = seq![
        DeltaEntry::ReplaceObj { id: 1, write_order: seq![0u64, 10u64] },
        DeltaEntry::ReplaceObj { id: 2, write_order: seq![0u64] },
    ];
    assert(snap_b.dataset.objects.dom() =~= Set::<ObjectId>::empty().insert(1u64).insert(2u64));
    assert(snap_b.dataset.objects[1u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64).insert(10u64));
    assert(snap_b.dataset.objects[2u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64));
    check_full_1_2(snap_b.dataset, entries);
    let s7 = w_send_full(42, s6, 6, 1, entries);
    let s8 = w_recv_accept_full(42, s7, 7, 0, snap_b, entries, 999);
    lemma_proj_eq_obj(s8.recv_live, snap_b.dataset, 1u64);
    lemma_proj_eq_obj(s8.recv_live, snap_b.dataset, 2u64);
    assert(s8.recv_live.objects[1].logical.blocks.dom().contains(10u64));
    assert(!has_block_at_least(s8.recv_live.objects[1].logical.blocks.dom(), 64));
    assert(!has_block_at_least(s8.recv_live.objects[2].logical.blocks.dom(), 1));
    lemma_nlevels_eq_for_blks_1_and_2(s8.recv_live);
    s8
}

#[verifier::spinoff_prover]
proof fn w2_setup_base_a() -> (s7: SystemState)
    ensures
        reachable_in(7, s7, 7),
        s7.wf(),
        s7.sender_txg == 4,
        s7.recv_txg == 1,
        s7.recv_base == Some(1u64),
        s7.next_manifest_id == 2u64,
        s7.next_stream_id == 1u64,
        s7.sender_last_snap == Some(1u64),
        s7.sender_snaps.contains_key(1u64),
        s7.sender_snaps[1u64].snap_txg == 4,
        s7.sender_live == s7.sender_snaps[1u64].dataset,
        s7.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s7.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64).insert(64u64),
        s7.sender_live.objects[1u64].logical.size == 307200,
        project_logical(s7.recv_live) == project_logical(s7.sender_snaps[1u64].dataset),
{
    let attrs = Attrs::zero();
    let s0 = init(7);
    lemma_init_wf(7);
    let s1 = w_create(7, s0, 0, 1, ObjectKind::FileData, 307200, attrs);
    let s2 = w_write(7, s1, 1, 1, 0, 11, 307200);
    let s3 = w_write(7, s2, 2, 1, 10, 22, 307200);
    let s4 = w_write(7, s3, 3, 1, 64, 33, 307200);
    let s5 = w_snap(7, s4, 4);
    let snap_a = s5.sender_snaps[1];

    let w_a = seq![0u64, 10u64, 64u64];
    let full_entries = seq![DeltaEntry::ReplaceObj { id: 1, write_order: w_a }];
    assert(snap_a.dataset.objects.dom() =~= Set::<ObjectId>::empty().insert(1u64));
    assert(snap_a.dataset.objects[1u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64).insert(10u64).insert(64u64));
    check_full_1_3blks(snap_a.dataset, full_entries);
    let s6 = w_send_full(7, s5, 5, 1, full_entries);
    let s7 = w_recv_accept_full(7, s6, 6, 0, snap_a, full_entries, 50);
    s7
}

#[verifier::spinoff_prover]
proof fn w2_write_punch(s7: SystemState) -> (s9: SystemState)
    requires
        reachable_in(7, s7, 7),
        s7.wf(),
        s7.sender_txg == 4,
        s7.recv_txg == 1,
        s7.recv_base == Some(1u64),
        s7.next_manifest_id == 2u64,
        s7.next_stream_id == 1u64,
        s7.sender_last_snap == Some(1u64),
        s7.sender_snaps.contains_key(1u64),
        s7.sender_snaps[1u64].snap_txg == 4,
        s7.sender_live == s7.sender_snaps[1u64].dataset,
        s7.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s7.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64).insert(64u64),
        s7.sender_live.objects[1u64].logical.size == 307200,
        project_logical(s7.recv_live) == project_logical(s7.sender_snaps[1u64].dataset),
    ensures
        reachable_in(7, s9, 9),
        s9.wf(),
        s9.sender_txg == 6,
        s9.recv_txg == 1,
        s9.recv_base == Some(1u64),
        s9.next_manifest_id == 2u64,
        s9.next_stream_id == 1u64,
        s9.sender_last_snap == Some(1u64),
        s9.sender_snaps.contains_key(1u64),
        s9.sender_snaps == s7.sender_snaps,
        s9.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s9.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64),
        s9.sender_live.objects[1u64].logical.blocks[0u64] == 99,
        s9.sender_live.objects[1u64].logical.size == 307200,
        s9.sender_live.objects[1u64].generation == s9.sender_snaps[1u64].dataset.objects[1u64].generation,
        s9.sender_live.objects[1u64].logical.obj_type == s9.sender_snaps[1u64].dataset.objects[1u64].logical.obj_type,
        project_logical(s9.recv_live) == project_logical(s9.sender_snaps[1u64].dataset),
{
    let s8 = w_write(7, s7, 7, 1, 0, 99, 307200);
    let s9 = w_punch(7, s8, 8, 1, 64, 1);
    assert(s9.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64)) by {
        assert(s9.sender_live.objects[1u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64).insert(10u64));
    };
    assert(s9.sender_live.objects[1u64].logical.blocks[0u64] == 99);
    s9
}

#[verifier::spinoff_prover]
proof fn w2_truncate(s9: SystemState) -> (s10: SystemState)
    requires
        reachable_in(7, s9, 9),
        s9.wf(),
        s9.sender_txg == 6,
        s9.recv_txg == 1,
        s9.recv_base == Some(1u64),
        s9.next_manifest_id == 2u64,
        s9.next_stream_id == 1u64,
        s9.sender_last_snap == Some(1u64),
        s9.sender_snaps.contains_key(1u64),
        s9.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s9.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64),
        s9.sender_live.objects[1u64].logical.blocks[0u64] == 99,
        s9.sender_live.objects[1u64].generation == s9.sender_snaps[1u64].dataset.objects[1u64].generation,
        s9.sender_live.objects[1u64].logical.obj_type == s9.sender_snaps[1u64].dataset.objects[1u64].logical.obj_type,
        project_logical(s9.recv_live) == project_logical(s9.sender_snaps[1u64].dataset),
    ensures
        reachable_in(7, s10, 10),
        s10.wf(),
        s10.sender_txg == 7,
        s10.recv_txg == 1,
        s10.recv_base == Some(1u64),
        s10.next_manifest_id == 2u64,
        s10.next_stream_id == 1u64,
        s10.sender_last_snap == Some(1u64),
        s10.sender_snaps.contains_key(1u64),
        s10.sender_snaps == s9.sender_snaps,
        s10.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s10.sender_live.objects[1u64].logical.size == 8192,
        s10.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64),
        s10.sender_live.objects[1u64].logical.blocks[0u64] == 99,
        s10.sender_live.objects[1u64].generation == s10.sender_snaps[1u64].dataset.objects[1u64].generation,
        s10.sender_live.objects[1u64].logical.obj_type == s10.sender_snaps[1u64].dataset.objects[1u64].logical.obj_type,
        project_logical(s10.recv_live) == project_logical(s10.sender_snaps[1u64].dataset),
{
    let s10 = w_truncate(7, s9, 9, 1, 8192);
    assert(size_block_span(8192) == 2);
    assert(max_blocks_for_nlevels(MAX_NLEVELS) == 16777216);
    assert(s10.sender_live.objects[1u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64));
    assert(s10.sender_live.objects[1u64].logical.blocks[0u64] == 99);
    s10
}

#[verifier::spinoff_prover]
proof fn w2_mutate_to_b(s7: SystemState) -> (s11: SystemState)
    requires
        reachable_in(7, s7, 7),
        s7.wf(),
        s7.sender_txg == 4,
        s7.recv_txg == 1,
        s7.recv_base == Some(1u64),
        s7.next_manifest_id == 2u64,
        s7.next_stream_id == 1u64,
        s7.sender_last_snap == Some(1u64),
        s7.sender_snaps.contains_key(1u64),
        s7.sender_snaps[1u64].snap_txg == 4,
        s7.sender_live == s7.sender_snaps[1u64].dataset,
        s7.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s7.sender_live.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64).insert(64u64),
        s7.sender_live.objects[1u64].logical.size == 307200,
        project_logical(s7.recv_live) == project_logical(s7.sender_snaps[1u64].dataset),
    ensures
        reachable_in(7, s11, 11),
        s11.wf(),
        s11.sender_txg == 7,
        s11.recv_txg == 1,
        s11.recv_base == Some(1u64),
        s11.next_stream_id == 1u64,
        s11.sender_snaps.contains_key(1u64),
        s11.sender_snaps.contains_key(2u64),
        s11.sender_snaps[1u64] == s7.sender_snaps[1u64],
        s11.sender_snaps[2u64].dataset.objects.dom() == Set::<ObjectId>::empty().insert(1u64),
        s11.sender_snaps[2u64].dataset.objects[1u64].logical.size == 8192,
        s11.sender_snaps[2u64].dataset.objects[1u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64),
        s11.sender_snaps[2u64].dataset.objects[1u64].logical.blocks[0u64] == 99,
        s11.sender_snaps[2u64].dataset.objects[1u64].generation == s11.sender_snaps[1u64].dataset.objects[1u64].generation,
        s11.sender_snaps[2u64].dataset.objects[1u64].logical.obj_type == s11.sender_snaps[1u64].dataset.objects[1u64].logical.obj_type,
        is_ancestor_in(s11.sender_snaps, 1, 2, 1),
        is_ancestor(s11.sender_snaps, 1, 2),
        project_logical(s11.recv_live) == project_logical(s11.sender_snaps[1u64].dataset),
{
    let s9 = w2_write_punch(s7);
    let s10 = w2_truncate(s9);
    let s11 = w_snap(7, s10, 10);
    assert(is_ancestor_in(s11.sender_snaps, 1, 2, 1)) by { reveal_with_fuel(is_ancestor_in, 2); };
    s11
}

/// Witness 2: Incremental send/recv across overwrite + hole punch + truncate.
#[verifier::spinoff_prover]
pub proof fn witness_inc_send_recv_overwrite_punch_truncate() -> (s_end: SystemState)
    ensures
        reachable(7, s_end),
        s_end.sender_snaps.contains_key(2),
        project_logical(s_end.recv_live) == project_logical(s_end.sender_snaps[2].dataset),
        s_end.recv_live.objects[1].nlevels == 1,
        s_end.recv_live.objects[1].logical.size == 8192,
        s_end.recv_live.objects[1].logical.blocks[0] == 99,
{
    let s7 = w2_setup_base_a();
    let s11 = w2_mutate_to_b(s7);
    let snap_a = s11.sender_snaps[1];
    let snap_b = s11.sender_snaps[2];

    let inc_entries = seq![DeltaEntry::UpdateObj { id: 1u64, free_order: seq![], write_order: seq![0u64] }];
    assert(forall|b: BlockIdx| #[trigger] snap_b.dataset.objects[1u64].logical.blocks.contains_key(b) ==> b == 0u64);
    lemma_nlevels_1_if_no_ge_1(snap_b.dataset, 1u64);
    check_inc_w2(snap_a.dataset, snap_b.dataset, inc_entries);
    let s12 = w_send_inc(7, s11, 11, 1, 2, inc_entries);
    let s13 = w_recv_accept_inc(7, s12, 12, 1, 1, 2, 1, inc_entries, 77);
    lemma_proj_eq_obj(s13.recv_live, snap_b.dataset, 1u64);
    assert(forall|b: BlockIdx| #[trigger] s13.recv_live.objects[1u64].logical.blocks.contains_key(b) ==> b == 0u64);
    lemma_nlevels_1_if_no_ge_1(s13.recv_live, 1u64);
    s13
}

#[verifier::spinoff_prover]
proof fn w3_setup_base_a() -> (s6: SystemState)
    ensures
        reachable_in(63, s6, 6),
        s6.wf(),
        s6.sender_txg == 3,
        s6.recv_txg == 1,
        s6.recv_base == Some(1u64),
        s6.next_manifest_id == 2u64,
        s6.next_stream_id == 1u64,
        s6.sender_last_snap == Some(1u64),
        s6.sender_snaps.contains_key(1u64),
        s6.sender_snaps[1u64].snap_txg == 3,
        s6.sender_live == s6.sender_snaps[1u64].dataset,
        s6.sender_live.objects.dom() == Set::<ObjectId>::empty().insert(5u64),
        s6.sender_live.objects[5u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64).insert(10u64),
        s6.sender_live.objects[5u64].logical.blocks[0u64] == 0xAA,
        s6.sender_live.objects[5u64].block_birth_txg[0u64] == 2,
        s6.sender_live.objects[5u64].logical.size == 262144,
        project_logical(s6.recv_live) == project_logical(s6.sender_snaps[1u64].dataset),
{
    let attrs = Attrs::zero();
    let s0 = init(63);
    lemma_init_wf(63);
    let s1 = w_create(63, s0, 0, 5, ObjectKind::FileData, 262144, attrs);
    let s2 = w_write(63, s1, 1, 5, 0, 0xAA, 262144);
    let s3 = w_write(63, s2, 2, 5, 10, 0xBB, 262144);
    let s4 = w_snap(63, s3, 3);
    let snap_a = s4.sender_snaps[1];

    let w_a = seq![0u64, 10u64];
    let full_entries = seq![DeltaEntry::ReplaceObj { id: 5, write_order: w_a }];
    assert(snap_a.dataset.objects.dom() =~= Set::<ObjectId>::empty().insert(5u64));
    assert(snap_a.dataset.objects[5u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64).insert(10u64));
    check_full_5_2blks(snap_a.dataset, full_entries);
    let s5 = w_send_full(63, s4, 4, 1, full_entries);
    let s6 = w_recv_accept_full(63, s5, 5, 0, snap_a, full_entries, 10);
    s6
}

/// Witness 3: Exact `docs/skyuos-design.md` §6.3 height-collapse counterexample!
#[verifier::spinoff_prover]
pub proof fn witness_height_collapse_no_free_counterexample() -> (s_end: SystemState)
    ensures
        reachable(63, s_end),
        s_end.sender_snaps.contains_key(2),
        project_logical(s_end.recv_live) == project_logical(s_end.sender_snaps[2].dataset),
        s_end.recv_live.objects[5].nlevels == 1,
        s_end.recv_live.objects[5].logical.size == 262144,
        s_end.recv_live.objects[5].logical.blocks.contains_key(0),
        s_end.recv_live.objects[5].logical.blocks[0] == 0xAA,
        !s_end.recv_live.objects[5].logical.blocks.contains_key(10),
{
    let s6 = w3_setup_base_a();
    let snap_a = s6.sender_snaps[1];

    let s7 = w_punch(63, s6, 6, 5, 10, 1);
    let s8 = w_snap(63, s7, 7);
    let snap_b = s8.sender_snaps[2];
    assert(is_ancestor_in(s8.sender_snaps, 1, 2, 1)) by { reveal_with_fuel(is_ancestor_in, 2); };
    assert(is_ancestor(s8.sender_snaps, 1, 2));

    let inc_entries = seq![DeltaEntry::UpdateObj { id: 5u64, free_order: seq![], write_order: seq![] }];
    assert(snap_b.dataset.objects.dom() == Set::<ObjectId>::empty().insert(5u64)) by {
        assert(snap_b.dataset.objects.dom() =~= Set::<ObjectId>::empty().insert(5u64));
    };
    assert(snap_b.dataset.objects[5u64].logical.blocks.dom() == Set::<BlockIdx>::empty().insert(0u64)) by {
        assert(snap_b.dataset.objects[5u64].logical.blocks.dom() =~= Set::<BlockIdx>::empty().insert(0u64));
    };
    assert(forall|b: BlockIdx| #[trigger] snap_b.dataset.objects[5u64].logical.blocks.contains_key(b) ==> b == 0u64);
    lemma_nlevels_1_if_no_ge_1(snap_b.dataset, 5u64);
    check_inc_w3(snap_a.dataset, snap_b.dataset, inc_entries);
    let s9 = w_send_inc(63, s8, 8, 1, 2, inc_entries);
    let s10 = w_recv_accept_inc(63, s9, 9, 1, 1, 2, 1, inc_entries, 20);
    lemma_proj_eq_obj(s10.recv_live, snap_b.dataset, 5u64);
    assert(forall|b: BlockIdx| #[trigger] s10.recv_live.objects[5u64].logical.blocks.contains_key(b) ==> b == 0u64);
    lemma_nlevels_1_if_no_ge_1(s10.recv_live, 5u64);
    s10
}

/// Witness 4: Mismatched base (`BaseManifestMismatch`) + non-ancestor rejection
/// (`SendRejectNonAncestor`), plus the §6.3 fork counterexample `!cow_lineage_sound`.
#[verifier::spinoff_prover]
pub proof fn witness_ancestor_mismatch_and_non_ancestor_rejected() -> (res: (SystemState, SystemState, PhysicalDataset, PhysicalDataset))
    ensures
        reachable(9, res.0),
        reachable(9, res.1),
        res.0.last_send_error == Some(RejectReason::NonAncestorBase),
        res.1.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::BaseManifestMismatch }),
        res.1.recv_live == init(9).recv_live,
        !cow_lineage_sound(res.2, res.3, 110),
{
    let attrs = Attrs::zero();
    let s0 = init(9);
    lemma_init_wf(9);
    assert(reachable_in(9, s0, 0));

    let s1 = SystemState { last_send_error: Some(RejectReason::NonAncestorBase), ..s0 };
    assert(!is_ancestor(s0.sender_snaps, 99, 1));
    assert(next(s0, Step::SendRejectNonAncestor { base: 99, target: 1 }, s1));
    lemma_step_reachable(9, s0, 0, Step::SendRejectNonAncestor { base: 99, target: 1 }, s1);
    lemma_next_preserves_wf(s0, Step::SendRejectNonAncestor { base: 99, target: 1 }, s1);

    let bad_stream = Stream {
        header: StreamHeader {
            magic_ok: true,
            version: STREAM_VERSION,
            lineage_id: 9,
            target_root_phys: 1,
            target_root_logical: LogicalDigest::Of(empty_logical_dataset()),
            root_dir_id: 0,
            base: Some(StreamBase { manifest_id: 42, root_logical: LogicalDigest::Of(empty_logical_dataset()) }),
        },
        chunks: seq![StreamChunk { seq: 0, record: StreamRecord::End { record_count: 0 }, mac_ok: true }],
    };
    assert(recv_stream(s1.recv_live, s1.recv_base, bad_stream, 1, 1) == SpecResult::Err(RejectReason::BaseManifestMismatch));
    let s2 = w_recv_reject(9, s1, 1, bad_stream, RejectReason::BaseManifestMismatch);

    let base_obj_a = PhysicalObject {
        logical: LogicalObject { obj_type: ObjectKind::FileData, size: 4096, attrs, blocks: Map::empty().insert(0u64, 1u32 as nat) },
        nlevels: 1, generation: 100, root_birth_txg: 100, block_birth_txg: Map::empty().insert(0u64, 100u64), phys_tag: 100,
    };
    let base_obj_b = PhysicalObject {
        logical: LogicalObject { obj_type: ObjectKind::FileData, size: 4096, attrs, blocks: Map::empty().insert(0u64, 2u32 as nat) },
        nlevels: 1, generation: 100, root_birth_txg: 105, block_birth_txg: Map::empty().insert(0u64, 105u64), phys_tag: 105,
    };
    let fork_a = PhysicalDataset {
        root_dir_id: 0, meta_attrs: attrs, meta_nlevels: 1, meta_size: 4096, root_birth_txg: 110,
        objects: Map::empty().insert(1u64, base_obj_a), phys_root_tag: 110,
    };
    let fork_b = PhysicalDataset {
        root_dir_id: 0, meta_attrs: attrs, meta_nlevels: 1, meta_size: 4096, root_birth_txg: 120,
        objects: Map::empty().insert(1u64, base_obj_b), phys_root_tag: 120,
    };
    assert(fork_b.objects.contains_key(1u64) && fork_a.objects.contains_key(1u64));
    assert(fork_b.objects[1u64].generation == fork_a.objects[1u64].generation);
    assert(fork_b.objects[1u64].logical.obj_type == fork_a.objects[1u64].logical.obj_type);
    assert(fork_b.objects[1u64].logical.blocks.contains_key(0u64));
    assert(fork_b.objects[1u64].block_birth_txg[0u64] == 105);
    assert(fork_a.objects[1u64].logical.blocks[0u64] == 1);
    assert(fork_b.objects[1u64].logical.blocks[0u64] == 2);
    assert(!cow_lineage_sound(fork_a, fork_b, 110));
    (s1, s2, fork_a, fork_b)
}

/// Witness 5: Corrupted MAC, reordered/duplicated sequence numbers, truncated
/// stream (missing `End`), forged target digest, and non-canonical `nlevels`
/// are ALL strictly rejected leaving `R` untouched.
#[verifier::spinoff_prover]
pub proof fn witness_corrupted_reordered_truncated_noncanonical_rejected() -> (res: (SystemState, SystemState, SystemState, SystemState, SystemState, SystemState))
    ensures
        reachable(15, res.0),
        reachable(15, res.1),
        reachable(15, res.2),
        reachable(15, res.3),
        reachable(15, res.4),
        reachable(15, res.5),
        res.0.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::ChunkCorrupted }),
        res.1.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::ChunkOutOfOrder }),
        res.2.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::ChunkOutOfOrder }),
        res.3.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::MissingEnd }),
        res.4.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::TargetDigestMismatch }),
        res.5.last_recv_outcome == Some(RecvOutcome::Rejected { reason: RejectReason::NonCanonicalHeight }),
        res.5.recv_live == init(15).recv_live,
{
    let attrs = Attrs::zero();
    let s0 = init(15);
    lemma_init_wf(15);
    assert(reachable_in(15, s0, 0));

    let good_hdr = StreamHeader { magic_ok: true, version: STREAM_VERSION, lineage_id: 15, target_root_phys: 1, target_root_logical: LogicalDigest::Of(empty_logical_dataset()), root_dir_id: 0, base: None };
    let meta_rec = StreamRecord::MetaObject { nlevels: 1, size: 0, attrs };
    let end_rec = StreamRecord::End { record_count: 1 };

    let bad_mac = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: false }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
    check_reject_mac(15, attrs, s0.recv_live);
    let s_mac = w_recv_reject(15, s0, 0, bad_mac, RejectReason::ChunkCorrupted);

    let bad_ord = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 1, record: meta_rec, mac_ok: true }, StreamChunk { seq: 0, record: end_rec, mac_ok: true }] };
    check_reject_ord(15, attrs, s_mac.recv_live);
    let s_ord = w_recv_reject(15, s_mac, 1, bad_ord, RejectReason::ChunkOutOfOrder);

    let bad_dup = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }, StreamChunk { seq: 0, record: end_rec, mac_ok: true }] };
    check_reject_dup(15, attrs, s_ord.recv_live);
    let s_dup = w_recv_reject(15, s_ord, 2, bad_dup, RejectReason::ChunkOutOfOrder);

    let bad_trunc = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }] };
    check_reject_trunc(15, attrs, s_dup.recv_live);
    let s_trunc = w_recv_reject(15, s_dup, 3, bad_trunc, RejectReason::MissingEnd);

    let bad_dig = Stream { header: StreamHeader { target_root_logical: LogicalDigest::Forged(1337), ..good_hdr }, chunks: seq![StreamChunk { seq: 0, record: meta_rec, mac_ok: true }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
    check_reject_dig(15, attrs, s_trunc.recv_live);
    let s_dig = w_recv_reject(15, s_trunc, 4, bad_dig, RejectReason::TargetDigestMismatch);

    let bad_lvl = Stream { header: good_hdr, chunks: seq![StreamChunk { seq: 0, record: StreamRecord::Object { id: 1, obj_type: ObjectKind::FileData, replace: true, nlevels: 6, size: 0, attrs }, mac_ok: true }, StreamChunk { seq: 1, record: end_rec, mac_ok: true }] };
    check_reject_lvl(15, attrs, s_dig.recv_live);
    let s_lvl = w_recv_reject(15, s_dig, 5, bad_lvl, RejectReason::NonCanonicalHeight);
    (s_mac, s_ord, s_dup, s_trunc, s_dig, s_lvl)
}

/// Witness 6: Canonical tree-height transition `1 -> 2 -> 3 -> 4 -> 5 -> 1`
/// along a single `reachable(s)` trace from `init()`.
#[verifier::spinoff_prover]
pub proof fn witness_canonical_height_transition() -> (res: (SystemState, SystemState, SystemState, SystemState, SystemState, SystemState))
    ensures
        reachable(99, res.0),
        reachable(99, res.1),
        reachable(99, res.2),
        reachable(99, res.3),
        reachable(99, res.4),
        reachable(99, res.5),
        res.0.sender_live.objects[1].nlevels == 1,
        res.1.sender_live.objects[1].nlevels == 2,
        res.2.sender_live.objects[1].nlevels == 3,
        res.3.sender_live.objects[1].nlevels == 4,
        res.4.sender_live.objects[1].nlevels == 5,
        res.5.sender_live.objects[1].nlevels == 1,
{
    let attrs = Attrs::zero();
    let max_sz: u64 = 68_719_476_736u64;
    let s0 = init(99);
    lemma_init_wf(99);
    assert(reachable_in(99, s0, 0));

    let s1 = w_create(99, s0, 0, 1, ObjectKind::FileData, max_sz, attrs);
    let s2 = w_write(99, s1, 1, 1, 1, 1, max_sz);
    assert(s2.sender_live.objects[1].logical.blocks.dom().contains(1u64));
    assert(!has_block_at_least(s2.sender_live.objects[1].logical.blocks.dom(), 64));
    assert(s2.sender_live.objects[1].nlevels == 2);

    let s3 = w_write(99, s2, 2, 1, 64, 2, max_sz);
    assert(s3.sender_live.objects[1].logical.blocks.dom().contains(64u64));
    assert(!has_block_at_least(s3.sender_live.objects[1].logical.blocks.dom(), 4096));
    assert(s3.sender_live.objects[1].nlevels == 3);

    let s4 = w_write(99, s3, 3, 1, 4096, 3, max_sz);
    assert(s4.sender_live.objects[1].logical.blocks.dom().contains(4096u64));
    assert(!has_block_at_least(s4.sender_live.objects[1].logical.blocks.dom(), 262144));
    assert(s4.sender_live.objects[1].nlevels == 4);

    let s5 = w_write(99, s4, 4, 1, 262144, 4, max_sz);
    assert(s5.sender_live.objects[1].logical.blocks.dom().contains(262144u64));
    assert(s5.sender_live.objects[1].nlevels == 5);

    let s6 = w_punch(99, s5, 5, 1, 0, MAX_WRITE_BLOCK_COUNT);
    assert(!has_block_at_least(s6.sender_live.objects[1].logical.blocks.dom(), 1));
    assert(s6.sender_live.objects[1].nlevels == 1);
    (s1, s2, s3, s4, s5, s6)
}

} // verus!

fn main() {}
