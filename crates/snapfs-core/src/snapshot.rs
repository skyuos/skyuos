//! User snapshot helpers and canonical on-disk deadlist (`SKYUDL01`) CoW Merkle
//! tree codec (`docs/skyuos-design.md` §6.2).
//!
//! ## On-Disk Representation
//!
//! Each [`SnapshotSlot::deadlist_bp`] roots a fan-out-64 CoW Merkle tree
//! (`ObjectType::Deadlist`, `level = 0..=4`) storing `Deadlist[S_k]`: the
//! prior-TXG dataset blocks born at or before `S_k.txg` that were later
//! overwritten (Overwrite Rule 1) or merged from a newer deleted snapshot
//! (`FS16`, Rule 2). A sparse hole root ([`BlkPtr::hole`]) represents an empty
//! deadlist.
//!
//! Each 4,096-byte leaf block (`level = 0`, little-endian) uses the `SKYUDL01`
//! format:
//!
//! | Offset | Size | Field | Encoding |
//! | :--- | :--- | :--- | :--- |
//! | `0` | `8` | `magic` | `*b"SKYUDL01"` |
//! | `8` | `4` | `version` | `u32` LE (`1`) |
//! | `12` | `4` | `entry_count` | `u32` LE (`0..=63` raw; `1..=63` in non-hole trees) |
//! | `16` | `48` | `reserved` | zero |
//! | `64` | `4032` | `entries` | `entry_count` encoded 64-byte `BlkPtr`s; trailing slots zero |
//!
//! Entries are strictly sorted by `offset_blocks` ascending
//! (`prev.offset_blocks < next.offset_blocks`) both within each leaf and across
//! leaf boundaries. Every entry is a valid non-hole `BlkPtr` pointing inside
//! `[data_start, data_end)` with `1 <= entry.birth_txg <= S_k.txg`.
//!
//! Because deadlist tree nodes are allocated outside the deadlist entries
//! themselves, writers pack leaves maximally left-to-right (up to 63 entries
//! per leaf, 64 children per indirect block) with no threshold-cliff
//! convergence loop. Leaf and indirect blocks reuse [`crate::codec`] with full
//! `phys_blake3` verification on load; writers emit uncompressed blocks
//! (`Compression::None`, `phys_len_sectors = 8`) while loaders accept both
//! `Compression::None` and `Compression::Lz4`.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use crate::alloc_tree::{AllocError, PoolAllocator};
use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::codec::{
    decode_from_io_block, encode_data_block, encode_indirect_block, CodecError, EncodedBlock,
};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout, SnapshotError, SnapshotSlot};

/// Magic header bytes identifying a SnapFS deadlist leaf block.
pub const DEADLIST_LEAF_MAGIC: [u8; 8] = *b"SKYUDL01";

/// On-disk deadlist leaf format version.
pub const DEADLIST_LEAF_VERSION: u32 = 1;

/// Size in bytes of the `SKYUDL01` leaf block header (`64` bytes).
pub const DEADLIST_LEAF_HEADER_LEN: usize = 64;

/// Encoded size in bytes of one deadlist [`BlkPtr`] entry (`64` bytes).
pub const DEADLIST_ENTRY_LEN: usize = BLKPTR_LEN;

/// Maximum number of [`BlkPtr`] entries stored in a single 4 KiB `SKYUDL01` leaf (`63`).
pub const MAX_DEADLIST_ENTRIES_PER_LEAF: usize =
    (BLOCK_SIZE - DEADLIST_LEAF_HEADER_LEN) / DEADLIST_ENTRY_LEN;

/// Maximum supported deadlist tree root level (`0` = leaf, `4` = four indirect levels).
pub const MAX_DEADLIST_TREE_LEVEL: u8 = 4;

/// Maximum number of leaf blocks addressable by a deadlist tree (`64^4 = 16,777,216`).
pub const MAX_DEADLIST_LEAVES: usize = 1usize << (6 * MAX_DEADLIST_TREE_LEVEL as u32);

/// Maximum number of deadlist entries addressable by a deadlist tree.
pub const MAX_DEADLIST_ENTRIES: usize = MAX_DEADLIST_LEAVES * MAX_DEADLIST_ENTRIES_PER_LEAF;

const LEAF_MAGIC_RANGE: Range<usize> = 0..8;
const LEAF_VERSION_RANGE: Range<usize> = 8..12;
const LEAF_ENTRY_COUNT_RANGE: Range<usize> = 12..16;
const LEAF_RESERVED_RANGE: Range<usize> = 16..64;

/// Errors produced when encoding, decoding, loading, persisting, appending, or
/// managing user snapshots and their on-disk deadlists.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeadlistError {
    /// Leaf block magic did not equal [`DEADLIST_LEAF_MAGIC`].
    BadMagic([u8; 8]),
    /// Leaf block version did not equal [`DEADLIST_LEAF_VERSION`].
    UnsupportedVersion(u32),
    /// One or more reserved header bytes (`[16..64]`) were nonzero.
    InvalidReservedBytes,
    /// Leaf or tree entry count exceeded the supported maximum.
    TooManyEntries(usize),
    /// Unused trailing entry slots (`entry_count..63`) contained nonzero bytes.
    NonZeroTrailingBytes,
    /// Deadlist contained a sparse hole [`BlkPtr`] entry.
    HoleEntry,
    /// Deadlist entry pointed outside `[data_start, data_end)`.
    EntryOutOfDataRegion {
        /// Offending block offset from the entry `BlkPtr`.
        block: BlockId,
    },
    /// Deadlist entry had `birth_txg == 0` (invalid for a dataset block).
    InvalidBirthTxg {
        /// Block offset of the offending pointer.
        block: BlockId,
        /// Invalid birth TXG (`0`).
        birth_txg: Txg,
    },
    /// Deadlist entry had `birth_txg > snap_txg`.
    EntryBirthAfterSnapshot {
        /// Block offset of the offending entry.
        block: BlockId,
        /// Birth TXG recorded in the entry.
        birth_txg: Txg,
        /// Owning snapshot's TXG.
        snap_txg: Txg,
    },
    /// Deadlist entries were not strictly sorted by `offset_blocks` ascending.
    EntriesNotStrictlySorted {
        /// Previous entry's physical block offset.
        prev_offset: BlockId,
        /// Offending entry's physical block offset.
        next_offset: BlockId,
    },
    /// Duplicate physical block offset detected in a deadlist.
    DuplicateEntry {
        /// Duplicated block offset.
        block: BlockId,
    },
    /// Non-hole tree node pointer had an invalid or unexpected `level`.
    InvalidTreeLevel {
        /// Expected level for this traversal position, if fixed.
        expected: Option<u8>,
        /// Actual level stored in the `BlkPtr`.
        actual: u8,
    },
    /// Non-hole tree node pointer had an `obj_type` other than [`ObjectType::Deadlist`].
    UnexpectedObjectType(u8),
    /// Sparse hole `BlkPtr` contained nonzero fields.
    NonCanonicalHole,
    /// Non-hole indirect block contained only sparse hole pointers.
    EmptyIndirectBlock,
    /// Non-hole deadlist tree referenced a leaf block with `entry_count == 0`.
    EmptyLeafBlock,
    /// Indirect block contained a non-hole child pointer after a sparse hole.
    ChildAfterHole {
        /// Child block offset appearing after a hole.
        block: BlockId,
        /// Indirect slot index containing the offending child.
        slot: usize,
    },
    /// Non-final leaf or indirect node was not filled to capacity.
    UnderfilledNonFinalNode {
        /// Offending node block offset.
        block: BlockId,
        /// Tree level of the offending node (`0` = leaf).
        level: u8,
        /// Actual entry or child count.
        count: usize,
        /// Required full capacity (`63` for leaves, `64` for indirects).
        expected: usize,
    },
    /// Root indirect block had only one child (non-minimal tree height).
    NonMinimalTreeHeight {
        /// Actual root level stored in `BlkPtr`.
        root_level: u8,
        /// Minimum required root level for this entry count.
        min_level: u8,
    },
    /// Two deadlist tree pointer slots referenced the same physical block offset.
    DuplicateTreeNode {
        /// Duplicated tree-node block offset.
        block: BlockId,
    },
    /// A deadlist tree-node block also appeared inside the deadlist's own entries.
    TreeNodeInDeadlist {
        /// Tree-node block offset improperly listed as dead.
        block: BlockId,
    },
    /// Non-hole tree-node pointer targeted a block outside `[data_start, data_end)`.
    NodeOutOfDataRegion {
        /// Out-of-range block offset from the node `BlkPtr`.
        block: BlockId,
    },
    /// Deadlist tree-node pointer had `birth_txg > max_txg`.
    NodeBirthAfterMaxTxg {
        /// Tree-node block offset.
        block: BlockId,
        /// Birth TXG recorded in the node pointer.
        birth_txg: Txg,
        /// Allowed upper bound TXG.
        max_txg: Txg,
    },
    /// Child tree-node pointer had `birth_txg > parent.birth_txg`.
    ChildBirthAfterParent {
        /// Child node block offset.
        block: BlockId,
        /// Child node's `birth_txg`.
        child_birth: Txg,
        /// Parent node's `birth_txg`.
        parent_birth: Txg,
    },
    /// Snapshot TXG exceeded the current writing TXG (`snap_txg > curr_txg`).
    SnapshotAfterCurrentTxg {
        /// Snapshot TXG.
        snap_txg: Txg,
        /// Writing TXG.
        curr_txg: Txg,
    },
    /// [`PoolLayout`] did not match `BlockIo::num_blocks()`.
    LayoutMismatch,
    /// Snapshot table already contains [`crate::uberblock::MAX_SNAPSHOTS`] entries.
    SnapshotTableFull,
    /// Requested snapshot was not found.
    SnapshotNotFound,
    /// Another active snapshot already uses the requested name.
    DuplicateSnapshotName,
    /// Snapshot TXG did not strictly exceed the latest existing snapshot TXG.
    SnapshotTxgNotAscending {
        /// Existing latest snapshot TXG.
        prev: Txg,
        /// Attempted snapshot TXG.
        current: Txg,
    },
    /// Cannot create a snapshot before TXG 1 has durably committed.
    NoCommittedState,
    /// Snapshot identifier counter overflowed `u64`.
    SnapIdOverflow,
    /// Embedded [`BlkPtr`] failed validation or encoding.
    BlkPtr(BlkPtrError),
    /// Block verification or decoding failed.
    Codec(CodecError),
    /// Underlying [`PoolAllocator`] failed.
    Alloc(AllocError),
    /// [`SnapshotSlot`] validation failed.
    Snapshot(SnapshotError),
    /// Underlying [`BlockIo`] operation failed.
    Io(BlockIoError),
}

impl DeadlistError {
    /// Returns `true` if this error wraps a [`BlockIoError`] from the underlying device.
    #[inline]
    pub const fn is_io_error(&self) -> bool {
        matches!(self, Self::Io(_) | Self::Alloc(AllocError::Io(_)))
    }
}

impl fmt::Display for DeadlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(magic) => write!(f, "bad deadlist leaf magic: {magic:?}"),
            Self::UnsupportedVersion(ver) => write!(f, "unsupported deadlist leaf version: {ver}"),
            Self::InvalidReservedBytes => f.write_str("nonzero reserved bytes in deadlist leaf"),
            Self::TooManyEntries(count) => write!(f, "too many deadlist entries: {count}"),
            Self::NonZeroTrailingBytes => {
                f.write_str("nonzero trailing bytes in deadlist leaf block")
            }
            Self::HoleEntry => f.write_str("deadlist cannot contain a sparse hole entry"),
            Self::EntryOutOfDataRegion { block } => {
                write!(
                    f,
                    "deadlist entry block {} is outside data region",
                    block.get()
                )
            }
            Self::InvalidBirthTxg { block, birth_txg } => write!(
                f,
                "invalid deadlist birth_txg {} for block {}",
                birth_txg.get(),
                block.get()
            ),
            Self::EntryBirthAfterSnapshot {
                block,
                birth_txg,
                snap_txg,
            } => write!(
                f,
                "deadlist entry block {} birth_txg {} exceeds snapshot txg {}",
                block.get(),
                birth_txg.get(),
                snap_txg.get()
            ),
            Self::EntriesNotStrictlySorted {
                prev_offset,
                next_offset,
            } => write!(
                f,
                "deadlist entries not strictly sorted: {} >= {}",
                prev_offset.get(),
                next_offset.get()
            ),
            Self::DuplicateEntry { block } => {
                write!(f, "duplicate deadlist entry for block {}", block.get())
            }
            Self::InvalidTreeLevel { expected, actual } => match expected {
                Some(exp) => write!(
                    f,
                    "invalid deadlist tree level: expected {exp}, got {actual}"
                ),
                None => write!(f, "invalid deadlist tree level: {actual}"),
            },
            Self::UnexpectedObjectType(ty) => {
                write!(f, "unexpected deadlist node object type: {ty}")
            }
            Self::NonCanonicalHole => f.write_str("non-canonical hole BlkPtr in deadlist tree"),
            Self::EmptyIndirectBlock => f.write_str("deadlist indirect block contains only holes"),
            Self::EmptyLeafBlock => f.write_str("non-hole deadlist tree contains an empty leaf"),
            Self::ChildAfterHole { block, slot } => write!(
                f,
                "deadlist indirect slot {slot} contains non-hole block {} after a hole",
                block.get()
            ),
            Self::UnderfilledNonFinalNode {
                block,
                level,
                count,
                expected,
            } => write!(
                f,
                "non-final deadlist node block {} (level {level}) has {count} entries/children (expected {expected})",
                block.get()
            ),
            Self::NonMinimalTreeHeight {
                root_level,
                min_level,
            } => write!(
                f,
                "deadlist root level {root_level} exceeds minimal required height {min_level}"
            ),
            Self::DuplicateTreeNode { block } => {
                write!(f, "duplicate deadlist tree node block {}", block.get())
            }
            Self::TreeNodeInDeadlist { block } => write!(
                f,
                "deadlist tree node block {} appears in its own entries",
                block.get()
            ),
            Self::NodeOutOfDataRegion { block } => {
                write!(
                    f,
                    "deadlist tree node block {} is outside data region",
                    block.get()
                )
            }
            Self::NodeBirthAfterMaxTxg {
                block,
                birth_txg,
                max_txg,
            } => write!(
                f,
                "deadlist tree node block {} birth_txg {} exceeds max txg {}",
                block.get(),
                birth_txg.get(),
                max_txg.get()
            ),
            Self::ChildBirthAfterParent {
                block,
                child_birth,
                parent_birth,
            } => write!(
                f,
                "deadlist child node block {} birth_txg {} exceeds parent {}",
                block.get(),
                child_birth.get(),
                parent_birth.get()
            ),
            Self::SnapshotAfterCurrentTxg { snap_txg, curr_txg } => write!(
                f,
                "snapshot txg {} exceeds current txg {}",
                snap_txg.get(),
                curr_txg.get()
            ),
            Self::LayoutMismatch => f.write_str("deadlist device capacity does not match layout"),
            Self::SnapshotTableFull => f.write_str("uberblock snapshot table is full"),
            Self::SnapshotNotFound => f.write_str("snapshot not found"),
            Self::DuplicateSnapshotName => f.write_str("duplicate snapshot name"),
            Self::SnapshotTxgNotAscending { prev, current } => write!(
                f,
                "snapshot txg {} must strictly exceed previous snapshot txg {}",
                current.get(),
                prev.get()
            ),
            Self::NoCommittedState => {
                f.write_str("cannot create snapshot before first committed TXG")
            }
            Self::SnapIdOverflow => f.write_str("snapshot id counter overflowed u64"),
            Self::BlkPtr(err) => write!(f, "deadlist BlkPtr error: {err}"),
            Self::Codec(err) => write!(f, "deadlist codec error: {err}"),
            Self::Alloc(err) => write!(f, "deadlist allocator error: {err}"),
            Self::Snapshot(err) => write!(f, "snapshot slot error: {err}"),
            Self::Io(err) => write!(f, "deadlist block I/O error: {err}"),
        }
    }
}

impl core::error::Error for DeadlistError {}

impl From<BlkPtrError> for DeadlistError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<CodecError> for DeadlistError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<AllocError> for DeadlistError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl From<SnapshotError> for DeadlistError {
    #[inline]
    fn from(err: SnapshotError) -> Self {
        Self::Snapshot(err)
    }
}

impl From<BlockIoError> for DeadlistError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

/// Result of loading a deadlist tree together with its tree-node block pointers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedDeadlist {
    /// Strictly sorted dead [`BlkPtr`] entries recorded in the deadlist.
    pub entries: Vec<BlkPtr>,
    /// All non-hole `ObjectType::Deadlist` tree-node pointers (leaves and indirects).
    pub node_bps: Vec<BlkPtr>,
}

/// Result of writing a new deadlist CoW tree to disk (without flushing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistDeadlistResult {
    /// Root pointer of the newly written deadlist tree (`BlkPtr::hole()` if empty).
    pub root_bp: BlkPtr,
    /// Newly allocated non-hole `ObjectType::Deadlist` tree-node pointers.
    pub node_bps: Vec<BlkPtr>,
}

/// Result of appending entries to an existing deadlist via CoW (without flushing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendDeadlistResult {
    /// Root pointer of the updated deadlist tree.
    pub root_bp: BlkPtr,
    /// Newly allocated tree-node pointers for the updated deadlist.
    pub new_node_bps: Vec<BlkPtr>,
    /// Superseded prior-TXG tree-node pointers to be freed as pool-global
    /// metadata via `on_disk_free` -> `DeferredFree[curr_txg]` (never placed
    /// into any deadlist).
    pub old_node_bps: Vec<BlkPtr>,
    /// Total entry count stored in the updated deadlist.
    pub entry_count: usize,
}

/// Encodes up to [`MAX_DEADLIST_ENTRIES_PER_LEAF`] (`63`) non-hole, strictly
/// sorted [`BlkPtr`] entries into a canonical 4,096-byte `SKYUDL01` leaf block.
///
/// On error, `out` is left unmodified.
pub fn encode_deadlist_leaf(
    entries: &[BlkPtr],
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), DeadlistError> {
    if entries.len() > MAX_DEADLIST_ENTRIES_PER_LEAF {
        return Err(DeadlistError::TooManyEntries(entries.len()));
    }

    let mut encoded = [[0u8; BLKPTR_LEN]; MAX_DEADLIST_ENTRIES_PER_LEAF];
    let mut prev_offset: Option<BlockId> = None;
    for (i, &bp) in entries.iter().enumerate() {
        if bp.is_hole() {
            return Err(DeadlistError::HoleEntry);
        }
        if bp.birth_txg.get() == 0 {
            return Err(DeadlistError::InvalidBirthTxg {
                block: bp.offset_blocks,
                birth_txg: bp.birth_txg,
            });
        }
        if let Some(prev) = prev_offset {
            if bp.offset_blocks <= prev {
                return Err(DeadlistError::EntriesNotStrictlySorted {
                    prev_offset: prev,
                    next_offset: bp.offset_blocks,
                });
            }
        }
        bp.encode(&mut encoded[i])?;
        prev_offset = Some(bp.offset_blocks);
    }

    out[LEAF_MAGIC_RANGE].copy_from_slice(&DEADLIST_LEAF_MAGIC);
    out[LEAF_VERSION_RANGE].copy_from_slice(&DEADLIST_LEAF_VERSION.to_le_bytes());
    out[LEAF_ENTRY_COUNT_RANGE].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    out[LEAF_RESERVED_RANGE].fill(0);

    let mut off = DEADLIST_LEAF_HEADER_LEN;
    for raw in &encoded[..entries.len()] {
        out[off..off + DEADLIST_ENTRY_LEN].copy_from_slice(raw);
        off += DEADLIST_ENTRY_LEN;
    }
    out[off..].fill(0);
    Ok(())
}

/// Strictly decodes a 4,096-byte `SKYUDL01` deadlist leaf block.
///
/// Rejects bad magic, unsupported version, nonzero reserved header bytes,
/// `entry_count > 63`, nonzero trailing bytes, hole or invalid `BlkPtr`
/// entries, `birth_txg == 0`, and unsorted or duplicate block offsets.
pub fn decode_deadlist_leaf(block: &[u8; BLOCK_SIZE]) -> Result<Vec<BlkPtr>, DeadlistError> {
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&block[LEAF_MAGIC_RANGE]);
    if magic != DEADLIST_LEAF_MAGIC {
        return Err(DeadlistError::BadMagic(magic));
    }

    let version = read_u32_le(block, LEAF_VERSION_RANGE.start);
    if version != DEADLIST_LEAF_VERSION {
        return Err(DeadlistError::UnsupportedVersion(version));
    }

    let entry_count = read_u32_le(block, LEAF_ENTRY_COUNT_RANGE.start) as usize;
    if entry_count > MAX_DEADLIST_ENTRIES_PER_LEAF {
        return Err(DeadlistError::TooManyEntries(entry_count));
    }

    if block[LEAF_RESERVED_RANGE].iter().any(|&b| b != 0) {
        return Err(DeadlistError::InvalidReservedBytes);
    }

    let used_end = DEADLIST_LEAF_HEADER_LEN + entry_count * DEADLIST_ENTRY_LEN;
    if block[used_end..].iter().any(|&b| b != 0) {
        return Err(DeadlistError::NonZeroTrailingBytes);
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_offset: Option<BlockId> = None;
    for i in 0..entry_count {
        let start = DEADLIST_LEAF_HEADER_LEN + i * DEADLIST_ENTRY_LEN;
        let bp = BlkPtr::decode_from_slice(&block[start..start + DEADLIST_ENTRY_LEN])?;
        if bp.is_hole() {
            return Err(DeadlistError::HoleEntry);
        }
        if bp.birth_txg.get() == 0 {
            return Err(DeadlistError::InvalidBirthTxg {
                block: bp.offset_blocks,
                birth_txg: bp.birth_txg,
            });
        }
        if let Some(prev) = prev_offset {
            if bp.offset_blocks <= prev {
                return Err(DeadlistError::EntriesNotStrictlySorted {
                    prev_offset: prev,
                    next_offset: bp.offset_blocks,
                });
            }
        }
        prev_offset = Some(bp.offset_blocks);
        entries.push(bp);
    }
    Ok(entries)
}

/// Loads and strictly verifies all entries of a snapshot deadlist rooted at
/// `root_bp`.
pub fn load_deadlist(
    layout: &PoolLayout,
    root_bp: BlkPtr,
    snap_txg: Txg,
    max_txg: Txg,
    io: &mut impl BlockIo,
) -> Result<Vec<BlkPtr>, DeadlistError> {
    load_deadlist_with_nodes(layout, root_bp, snap_txg, max_txg, io).map(|d| d.entries)
}

/// Loads and strictly verifies a snapshot deadlist together with all of its
/// `ObjectType::Deadlist` tree-node pointers (leaves and indirects).
pub fn load_deadlist_with_nodes(
    layout: &PoolLayout,
    root_bp: BlkPtr,
    snap_txg: Txg,
    max_txg: Txg,
    io: &mut impl BlockIo,
) -> Result<LoadedDeadlist, DeadlistError> {
    if io.num_blocks() != layout.total_blocks() {
        return Err(DeadlistError::LayoutMismatch);
    }
    if root_bp.is_hole() {
        if root_bp != BlkPtr::hole() {
            return Err(DeadlistError::NonCanonicalHole);
        }
        return Ok(LoadedDeadlist {
            entries: Vec::new(),
            node_bps: Vec::new(),
        });
    }
    if root_bp.level > MAX_DEADLIST_TREE_LEVEL {
        return Err(DeadlistError::InvalidTreeLevel {
            expected: None,
            actual: root_bp.level,
        });
    }

    let mut entries = Vec::new();
    let mut prev_offset: Option<BlockId> = None;
    let mut visited_nodes = BTreeSet::new();
    let mut node_bps = Vec::new();

    load_deadlist_node(
        layout,
        &root_bp,
        root_bp.level,
        true,
        true,
        snap_txg,
        max_txg,
        io,
        &mut entries,
        &mut prev_offset,
        &mut visited_nodes,
        &mut node_bps,
    )?;

    let min_level = minimal_deadlist_level(entries.len());
    if root_bp.level != min_level {
        return Err(DeadlistError::NonMinimalTreeHeight {
            root_level: root_bp.level,
            min_level,
        });
    }

    for bp in &entries {
        if visited_nodes.contains(&bp.offset_blocks) {
            return Err(DeadlistError::TreeNodeInDeadlist {
                block: bp.offset_blocks,
            });
        }
    }

    Ok(LoadedDeadlist { entries, node_bps })
}

/// Allocates blocks from `allocator` and writes a canonical CoW deadlist tree
/// covering `entries` without calling [`BlockIo::flush`].
///
/// Entries must be non-hole, valid, strictly sorted by `offset_blocks`
/// ascending, lie within `[data_start, data_end)`, and satisfy
/// `1 <= entry.birth_txg <= snap_txg`. On any non-I/O error, `allocator` is
/// restored to its pre-call state so no blocks leak.
pub fn persist_deadlist(
    layout: &PoolLayout,
    entries: &[BlkPtr],
    snap_txg: Txg,
    curr_txg: Txg,
    allocator: &mut PoolAllocator,
    io: &mut impl BlockIo,
) -> Result<PersistDeadlistResult, DeadlistError> {
    if io.num_blocks() != layout.total_blocks() {
        return Err(DeadlistError::LayoutMismatch);
    }
    if entries.is_empty() {
        return Ok(PersistDeadlistResult {
            root_bp: BlkPtr::hole(),
            node_bps: Vec::new(),
        });
    }
    if curr_txg.get() == 0 {
        return Err(DeadlistError::InvalidBirthTxg {
            block: BlockId::HOLE,
            birth_txg: curr_txg,
        });
    }
    if snap_txg > curr_txg {
        return Err(DeadlistError::SnapshotAfterCurrentTxg { snap_txg, curr_txg });
    }
    if entries.len() > MAX_DEADLIST_ENTRIES {
        return Err(DeadlistError::TooManyEntries(entries.len()));
    }

    validate_deadlist_entries_sorted(layout, entries, snap_txg)?;

    let leaf_count = entries.len().div_ceil(MAX_DEADLIST_ENTRIES_PER_LEAF);
    if leaf_count > MAX_DEADLIST_LEAVES {
        return Err(DeadlistError::TooManyEntries(entries.len()));
    }

    let saved_allocator = allocator.clone();
    let result = persist_deadlist_inner(entries, curr_txg, allocator, io);
    match result {
        Ok(res) => Ok(res),
        Err(err) => {
            if !err.is_io_error() {
                *allocator = saved_allocator;
            }
            Err(err)
        }
    }
}

/// Appends `new_entries` to an existing deadlist rooted at `existing_root`,
/// writing a new CoW deadlist tree without flushing.
///
/// Validates both the existing deadlist (with full `phys_blake3` checks) and
/// all new entries, rejects duplicate block offsets or `birth_txg > snap_txg`,
/// and returns [`AppendDeadlistResult::old_node_bps`] so the caller frees
/// superseded deadlist tree-node blocks as pool-global metadata (never adding
/// them to any deadlist). On any non-I/O error, `allocator` is rolled back.
pub fn append_to_deadlist(
    layout: &PoolLayout,
    existing_root: BlkPtr,
    snap_txg: Txg,
    curr_txg: Txg,
    new_entries: &[BlkPtr],
    allocator: &mut PoolAllocator,
    io: &mut impl BlockIo,
) -> Result<AppendDeadlistResult, DeadlistError> {
    if io.num_blocks() != layout.total_blocks() {
        return Err(DeadlistError::LayoutMismatch);
    }
    if new_entries.is_empty() {
        return Ok(AppendDeadlistResult {
            root_bp: existing_root,
            new_node_bps: Vec::new(),
            old_node_bps: Vec::new(),
            entry_count: 0,
        });
    }
    if snap_txg > curr_txg {
        return Err(DeadlistError::SnapshotAfterCurrentTxg { snap_txg, curr_txg });
    }

    for &bp in new_entries {
        validate_deadlist_entry(layout, bp, snap_txg)?;
    }

    let existing = load_deadlist_with_nodes(layout, existing_root, snap_txg, curr_txg, io)?;

    let existing_node_ids: BTreeSet<BlockId> = existing
        .node_bps
        .iter()
        .map(|bp| bp.offset_blocks)
        .collect();
    for &bp in new_entries {
        if existing_node_ids.contains(&bp.offset_blocks) {
            return Err(DeadlistError::TreeNodeInDeadlist {
                block: bp.offset_blocks,
            });
        }
    }

    let mut merged = Vec::with_capacity(existing.entries.len().saturating_add(new_entries.len()));
    merged.extend_from_slice(&existing.entries);
    merged.extend_from_slice(new_entries);
    merged.sort_unstable_by_key(|bp| bp.offset_blocks);

    for pair in merged.windows(2) {
        if pair[0].offset_blocks == pair[1].offset_blocks {
            return Err(DeadlistError::DuplicateEntry {
                block: pair[1].offset_blocks,
            });
        }
    }

    let persisted = persist_deadlist(layout, &merged, snap_txg, curr_txg, allocator, io)?;
    Ok(AppendDeadlistResult {
        root_bp: persisted.root_bp,
        new_node_bps: persisted.node_bps,
        old_node_bps: existing.node_bps,
        entry_count: merged.len(),
    })
}

/// Returns the index of the active snapshot with the highest `txg`, if any.
pub fn latest_snapshot_index(snapshots: &[SnapshotSlot]) -> Option<usize> {
    snapshots
        .iter()
        .enumerate()
        .max_by_key(|(_, slot)| slot.txg)
        .map(|(idx, _)| idx)
}

/// Finds an active snapshot slot by its unique `snap_id`.
pub fn find_snapshot_by_id(
    snapshots: &[SnapshotSlot],
    snap_id: u64,
) -> Option<(usize, &SnapshotSlot)> {
    snapshots
        .iter()
        .enumerate()
        .find(|(_, slot)| slot.snap_id == snap_id)
}

/// Finds an active snapshot slot by its exact UTF-8 name.
pub fn find_snapshot_by_name<'a>(
    snapshots: &'a [SnapshotSlot],
    name: &str,
) -> Option<(usize, &'a SnapshotSlot)> {
    snapshots
        .iter()
        .enumerate()
        .find(|(_, slot)| slot.name_str().ok() == Some(name))
}

/// Validates a single deadlist entry pointer against `layout` and `snap_txg`.
fn validate_deadlist_entry(
    layout: &PoolLayout,
    bp: BlkPtr,
    snap_txg: Txg,
) -> Result<(), DeadlistError> {
    if bp.is_hole() {
        return Err(DeadlistError::HoleEntry);
    }
    let mut tmp = [0u8; BLKPTR_LEN];
    bp.encode(&mut tmp)?;
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(DeadlistError::EntryOutOfDataRegion {
            block: bp.offset_blocks,
        });
    }
    if bp.birth_txg.get() == 0 {
        return Err(DeadlistError::InvalidBirthTxg {
            block: bp.offset_blocks,
            birth_txg: bp.birth_txg,
        });
    }
    if bp.birth_txg > snap_txg {
        return Err(DeadlistError::EntryBirthAfterSnapshot {
            block: bp.offset_blocks,
            birth_txg: bp.birth_txg,
            snap_txg,
        });
    }
    Ok(())
}

fn validate_deadlist_entries_sorted(
    layout: &PoolLayout,
    entries: &[BlkPtr],
    snap_txg: Txg,
) -> Result<(), DeadlistError> {
    let mut prev_offset: Option<BlockId> = None;
    for &bp in entries {
        validate_deadlist_entry(layout, bp, snap_txg)?;
        if let Some(prev) = prev_offset {
            if bp.offset_blocks <= prev {
                return Err(DeadlistError::EntriesNotStrictlySorted {
                    prev_offset: prev,
                    next_offset: bp.offset_blocks,
                });
            }
        }
        prev_offset = Some(bp.offset_blocks);
    }
    Ok(())
}

/// Returns the minimal tree root level required to store `entry_count` deadlist
/// entries under maximal left-to-right packing (`63` per leaf, `64` per indirect).
fn minimal_deadlist_level(entry_count: usize) -> u8 {
    let mut nodes = entry_count.div_ceil(MAX_DEADLIST_ENTRIES_PER_LEAF);
    let mut level: u8 = 0;
    while nodes > 1 {
        nodes = nodes.div_ceil(BLKPTRS_PER_INDIRECT);
        level = level.saturating_add(1);
    }
    level
}

#[allow(clippy::too_many_arguments)]
fn load_deadlist_node(
    layout: &PoolLayout,
    bp: &BlkPtr,
    expected_level: u8,
    is_root: bool,
    is_trailing: bool,
    snap_txg: Txg,
    max_txg: Txg,
    io: &mut impl BlockIo,
    entries_out: &mut Vec<BlkPtr>,
    prev_offset: &mut Option<BlockId>,
    visited_nodes: &mut BTreeSet<BlockId>,
    node_bps: &mut Vec<BlkPtr>,
) -> Result<(), DeadlistError> {
    if bp.is_hole() {
        return Err(DeadlistError::NonCanonicalHole);
    }
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(DeadlistError::NodeOutOfDataRegion {
            block: bp.offset_blocks,
        });
    }
    if bp.obj_type != ObjectType::Deadlist.as_u8() {
        return Err(DeadlistError::UnexpectedObjectType(bp.obj_type));
    }
    if bp.level != expected_level {
        return Err(DeadlistError::InvalidTreeLevel {
            expected: Some(expected_level),
            actual: bp.level,
        });
    }
    if bp.birth_txg.get() == 0 {
        return Err(DeadlistError::InvalidBirthTxg {
            block: bp.offset_blocks,
            birth_txg: bp.birth_txg,
        });
    }
    if bp.birth_txg > max_txg {
        return Err(DeadlistError::NodeBirthAfterMaxTxg {
            block: bp.offset_blocks,
            birth_txg: bp.birth_txg,
            max_txg,
        });
    }
    if !visited_nodes.insert(bp.offset_blocks) {
        return Err(DeadlistError::DuplicateTreeNode {
            block: bp.offset_blocks,
        });
    }
    node_bps.push(*bp);

    let mut raw = [0u8; BLOCK_SIZE];
    io.read_blocks(bp.offset_blocks, &mut raw)?;

    let mut plain = [0u8; BLOCK_SIZE];
    decode_from_io_block(&raw, bp, &mut plain)?;

    if expected_level == 0 {
        let leaf_entries = decode_deadlist_leaf(&plain)?;
        if leaf_entries.is_empty() {
            return Err(DeadlistError::EmptyLeafBlock);
        }
        if !is_trailing && leaf_entries.len() < MAX_DEADLIST_ENTRIES_PER_LEAF {
            return Err(DeadlistError::UnderfilledNonFinalNode {
                block: bp.offset_blocks,
                level: 0,
                count: leaf_entries.len(),
                expected: MAX_DEADLIST_ENTRIES_PER_LEAF,
            });
        }
        for entry in leaf_entries {
            if !layout.is_data_block(entry.offset_blocks) {
                return Err(DeadlistError::EntryOutOfDataRegion {
                    block: entry.offset_blocks,
                });
            }
            if entry.birth_txg > snap_txg {
                return Err(DeadlistError::EntryBirthAfterSnapshot {
                    block: entry.offset_blocks,
                    birth_txg: entry.birth_txg,
                    snap_txg,
                });
            }
            if let Some(prev) = *prev_offset {
                if entry.offset_blocks <= prev {
                    return Err(DeadlistError::EntriesNotStrictlySorted {
                        prev_offset: prev,
                        next_offset: entry.offset_blocks,
                    });
                }
            }
            *prev_offset = Some(entry.offset_blocks);
            entries_out.push(entry);
        }
        return Ok(());
    }

    let mut children = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
    let mut non_hole_count = 0usize;
    let mut saw_hole = false;
    for (slot, child_out) in children.iter_mut().enumerate() {
        let start = slot * BLKPTR_LEN;
        let child = BlkPtr::decode_from_slice(&plain[start..start + BLKPTR_LEN])?;
        if child.is_hole() {
            if child != BlkPtr::hole() {
                return Err(DeadlistError::NonCanonicalHole);
            }
            saw_hole = true;
            continue;
        }
        if saw_hole {
            return Err(DeadlistError::ChildAfterHole {
                block: child.offset_blocks,
                slot,
            });
        }
        if child.birth_txg > bp.birth_txg {
            return Err(DeadlistError::ChildBirthAfterParent {
                block: child.offset_blocks,
                child_birth: child.birth_txg,
                parent_birth: bp.birth_txg,
            });
        }
        *child_out = child;
        non_hole_count += 1;
    }
    if non_hole_count == 0 {
        return Err(DeadlistError::EmptyIndirectBlock);
    }
    if is_root && non_hole_count == 1 {
        return Err(DeadlistError::NonMinimalTreeHeight {
            root_level: bp.level,
            min_level: expected_level - 1,
        });
    }
    if !is_trailing && non_hole_count < BLKPTRS_PER_INDIRECT {
        return Err(DeadlistError::UnderfilledNonFinalNode {
            block: bp.offset_blocks,
            level: expected_level,
            count: non_hole_count,
            expected: BLKPTRS_PER_INDIRECT,
        });
    }
    for (slot, child) in children.iter().enumerate().take(non_hole_count) {
        let child_is_trailing = is_trailing && (slot + 1 == non_hole_count);
        load_deadlist_node(
            layout,
            child,
            expected_level - 1,
            false,
            child_is_trailing,
            snap_txg,
            max_txg,
            io,
            entries_out,
            prev_offset,
            visited_nodes,
            node_bps,
        )?;
    }
    Ok(())
}

fn persist_deadlist_inner(
    entries: &[BlkPtr],
    curr_txg: Txg,
    allocator: &mut PoolAllocator,
    io: &mut impl BlockIo,
) -> Result<PersistDeadlistResult, DeadlistError> {
    let mut node_bps = Vec::new();
    let mut current_level_bps = Vec::new();

    for chunk in entries.chunks(MAX_DEADLIST_ENTRIES_PER_LEAF) {
        let mut plain = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(chunk, &mut plain)?;
        let encoded = encode_data_block(&plain, false);
        let blk = allocator.allocate_one()?;
        let bp = finalize_deadlist_node(encoded, blk, curr_txg, 0, io)?;
        node_bps.push(bp);
        current_level_bps.push(bp);
    }

    let mut level: u8 = 0;
    while current_level_bps.len() > 1 {
        level = level
            .checked_add(1)
            .ok_or(DeadlistError::InvalidTreeLevel {
                expected: None,
                actual: u8::MAX,
            })?;
        if level > MAX_DEADLIST_TREE_LEVEL {
            return Err(DeadlistError::InvalidTreeLevel {
                expected: None,
                actual: level,
            });
        }
        let mut next_level_bps =
            Vec::with_capacity(current_level_bps.len().div_ceil(BLKPTRS_PER_INDIRECT));
        for chunk in current_level_bps.chunks(BLKPTRS_PER_INDIRECT) {
            let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
            ptrs[..chunk.len()].copy_from_slice(chunk);
            let encoded = encode_indirect_block(&ptrs, false)?;
            let blk = allocator.allocate_one()?;
            let bp = finalize_deadlist_node(encoded, blk, curr_txg, level, io)?;
            node_bps.push(bp);
            next_level_bps.push(bp);
        }
        current_level_bps = next_level_bps;
    }

    let root_bp = current_level_bps[0];
    let node_ids: BTreeSet<BlockId> = node_bps.iter().map(|bp| bp.offset_blocks).collect();
    for &entry in entries {
        if node_ids.contains(&entry.offset_blocks) {
            return Err(DeadlistError::TreeNodeInDeadlist {
                block: entry.offset_blocks,
            });
        }
    }

    Ok(PersistDeadlistResult { root_bp, node_bps })
}

fn finalize_deadlist_node(
    encoded: EncodedBlock,
    block: BlockId,
    birth_txg: Txg,
    level: u8,
    io: &mut impl BlockIo,
) -> Result<BlkPtr, DeadlistError> {
    let EncodedBlock::Stored {
        compression,
        phys_len_sectors,
        phys_bytes,
        phys_blake3,
        logical_blake3,
    } = encoded
    else {
        return Err(DeadlistError::NonCanonicalHole);
    };

    io.write_blocks(block, &phys_bytes)?;

    Ok(BlkPtr {
        offset_blocks: block,
        birth_txg,
        phys_len_sectors,
        compression,
        level,
        obj_type: ObjectType::Deadlist.as_u8(),
        phys_blake3,
        logical_blake3,
    })
}

#[inline]
fn read_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Compression;
    use crate::block_io::validate_block_range;
    use crate::tree::read_object_block;
    use crate::txg::{Pool, TxgError, VolumeState};
    use crate::uberblock::MAX_SNAPSHOTS;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    struct TestIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(BlockId, [u8; BLOCK_SIZE])>,
        write_count: usize,
        fail_read_block: Option<BlockId>,
        fail_write_at: Option<usize>,
        fail_flush: bool,
    }

    impl TestIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                durable: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                pending: Vec::new(),
                write_count: 0,
                fail_read_block: None,
                fail_write_at: None,
                fail_flush: false,
            }
        }

        fn clear_faults(&mut self) {
            self.write_count = 0;
            self.fail_read_block = None;
            self.fail_write_at = None;
            self.fail_flush = false;
        }

        fn simulate_power_loss(&mut self) {
            self.pending.clear();
        }

        fn read_visible(&self, block: BlockId) -> [u8; BLOCK_SIZE] {
            for &(b, ref data) in self.pending.iter().rev() {
                if b == block {
                    return *data;
                }
            }
            self.durable[block.get() as usize]
        }

        fn corrupt_byte(&mut self, block: BlockId, off: usize) {
            let mut data = self.read_visible(block);
            data[off] ^= 0xFF;
            self.durable[block.get() as usize] = data;
            self.pending.retain(|(b, _)| *b != block);
        }

        fn write_raw_block(&mut self, block: BlockId, data: &[u8; BLOCK_SIZE]) {
            self.durable[block.get() as usize] = *data;
            self.pending.retain(|(b, _)| *b != block);
        }
    }

    impl BlockIo for TestIo {
        fn num_blocks(&self) -> u64 {
            self.durable.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let blk = BlockId::new(start.get() + i as u64);
                if self.fail_read_block == Some(blk) {
                    return Err(BlockIoError::IoError);
                }
                let data = self.read_visible(blk);
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&data);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let idx = self.write_count;
            self.write_count += 1;
            if self.fail_write_at == Some(idx) {
                return Err(BlockIoError::IoError);
            }
            for i in 0..count {
                let blk = BlockId::new(start.get() + i as u64);
                let mut data = [0u8; BLOCK_SIZE];
                data.copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
                self.pending.push((blk, data));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            if self.fail_flush {
                return Err(BlockIoError::IoError);
            }
            for (blk, data) in self.pending.drain(..) {
                self.durable[blk.get() as usize] = data;
            }
            Ok(())
        }
    }

    fn small_layout() -> PoolLayout {
        // 32 primary + 8 log + 128 data + 32 mirror = 200 blocks.
        PoolLayout::new(200, 8).unwrap()
    }

    fn large_layout() -> PoolLayout {
        // Enough blocks for a level-2 deadlist tree (4033 entries -> 65 leaves + 2 L1 + 1 L2).
        PoolLayout::new(5000, 8).unwrap()
    }

    fn sample_entry(offset: u64, birth_txg: u64, seed: u8) -> BlkPtr {
        BlkPtr {
            offset_blocks: BlockId::new(offset),
            birth_txg: Txg::new(birth_txg),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: ObjectType::FileData.as_u8(),
            phys_blake3: [seed; 16],
            logical_blake3: [seed.wrapping_add(1); 16],
        }
    }

    fn pattern_block(seed: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(29));
        }
        buf
    }

    fn write_encoded_node(
        io: &mut TestIo,
        blk: BlockId,
        encoded: EncodedBlock,
        birth_txg: Txg,
        level: u8,
        obj_type: ObjectType,
    ) -> BlkPtr {
        let EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            logical_blake3,
        } = encoded
        else {
            panic!("expected stored block");
        };
        io.write_raw_block(blk, &phys_bytes);
        BlkPtr {
            offset_blocks: blk,
            birth_txg,
            phys_len_sectors,
            compression,
            level,
            obj_type: obj_type.as_u8(),
            phys_blake3,
            logical_blake3,
        }
    }

    #[test]
    fn leaf_codec_round_trip_and_layout() {
        let mut empty = [0xAAu8; BLOCK_SIZE];
        encode_deadlist_leaf(&[], &mut empty).unwrap();
        assert_eq!(&empty[0..8], &DEADLIST_LEAF_MAGIC);
        assert_eq!(&empty[8..12], &1u32.to_le_bytes());
        assert_eq!(&empty[12..16], &0u32.to_le_bytes());
        assert!(empty[16..].iter().all(|&b| b == 0));
        assert_eq!(decode_deadlist_leaf(&empty).unwrap(), Vec::new());

        let base = 100u64;
        let full_entries: Vec<BlkPtr> = (0..MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(base + i as u64 * 2, 1 + (i % 5) as u64, i as u8))
            .collect();
        let mut buf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&full_entries, &mut buf).unwrap();
        assert_eq!(
            u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            MAX_DEADLIST_ENTRIES_PER_LEAF as u32
        );
        let decoded = decode_deadlist_leaf(&buf).unwrap();
        assert_eq!(decoded, full_entries);
    }

    #[test]
    fn leaf_codec_rejects_all_invalid_inputs() {
        let valid = vec![sample_entry(50, 1, 0x10), sample_entry(60, 2, 0x20)];
        let mut buf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&valid, &mut buf).unwrap();

        // Bad magic.
        let mut bad = buf;
        bad[0] ^= 1;
        assert!(matches!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::BadMagic(_))
        ));

        // Unsupported version.
        let mut bad = buf;
        bad[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::UnsupportedVersion(2))
        );

        // Entry count > 63.
        let mut bad = buf;
        bad[12..16].copy_from_slice(&((MAX_DEADLIST_ENTRIES_PER_LEAF + 1) as u32).to_le_bytes());
        assert_eq!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::TooManyEntries(
                MAX_DEADLIST_ENTRIES_PER_LEAF + 1
            ))
        );

        // Nonzero reserved header bytes across [16..64].
        for off in 16..64 {
            let mut bad = buf;
            bad[off] = 1;
            assert_eq!(
                decode_deadlist_leaf(&bad),
                Err(DeadlistError::InvalidReservedBytes)
            );
        }

        // Nonzero trailing byte after entry_count.
        let mut bad = buf;
        bad[DEADLIST_LEAF_HEADER_LEN + 2 * DEADLIST_ENTRY_LEN] = 0x42;
        assert_eq!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::NonZeroTrailingBytes)
        );

        // Hole entry on encode and decode.
        let mut untouched = [0x5Au8; BLOCK_SIZE];
        assert_eq!(
            encode_deadlist_leaf(&[BlkPtr::hole()], &mut untouched),
            Err(DeadlistError::HoleEntry)
        );
        assert!(untouched.iter().all(|&b| b == 0x5A));
        let mut bad = buf;
        bad[DEADLIST_LEAF_HEADER_LEN..DEADLIST_LEAF_HEADER_LEN + BLKPTR_LEN].fill(0);
        assert_eq!(decode_deadlist_leaf(&bad), Err(DeadlistError::HoleEntry));

        // birth_txg == 0 on encode and decode.
        let zero_birth = sample_entry(50, 0, 1);
        assert_eq!(
            encode_deadlist_leaf(&[zero_birth], &mut untouched),
            Err(DeadlistError::InvalidBirthTxg {
                block: BlockId::new(50),
                birth_txg: Txg::ZERO
            })
        );
        let mut bad_bp = [0u8; BLKPTR_LEN];
        zero_birth.encode(&mut bad_bp).unwrap();
        let mut bad = buf;
        bad[DEADLIST_LEAF_HEADER_LEN..DEADLIST_LEAF_HEADER_LEN + BLKPTR_LEN]
            .copy_from_slice(&bad_bp);
        assert_eq!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::InvalidBirthTxg {
                block: BlockId::new(50),
                birth_txg: Txg::ZERO
            })
        );

        // Unsorted and duplicate entries on encode and decode.
        let dup = vec![sample_entry(50, 1, 1), sample_entry(50, 1, 2)];
        assert!(matches!(
            encode_deadlist_leaf(&dup, &mut untouched),
            Err(DeadlistError::EntriesNotStrictlySorted { .. })
        ));
        let mut bad = buf;
        let mut raw_dup = [0u8; BLKPTR_LEN];
        sample_entry(50, 1, 2).encode(&mut raw_dup).unwrap();
        bad[DEADLIST_LEAF_HEADER_LEN + BLKPTR_LEN..DEADLIST_LEAF_HEADER_LEN + 2 * BLKPTR_LEN]
            .copy_from_slice(&raw_dup);
        assert!(matches!(
            decode_deadlist_leaf(&bad),
            Err(DeadlistError::EntriesNotStrictlySorted { .. })
        ));

        // Too many entries on encode leaves out untouched.
        let too_many: Vec<BlkPtr> = (0..=MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(100 + i as u64, 1, i as u8))
            .collect();
        assert_eq!(
            encode_deadlist_leaf(&too_many, &mut untouched),
            Err(DeadlistError::TooManyEntries(
                MAX_DEADLIST_ENTRIES_PER_LEAF + 1
            ))
        );
        assert!(untouched.iter().all(|&b| b == 0x5A));
    }

    #[test]
    fn multilevel_tree_round_trip_and_lz4_load() {
        let layout = large_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let base = layout.data_start().get() + 200;

        // 0 entries -> hole root, no writes.
        let empty =
            persist_deadlist(&layout, &[], Txg::new(5), Txg::new(6), &mut alloc, &mut io).unwrap();
        assert_eq!(empty.root_bp, BlkPtr::hole());
        assert!(empty.node_bps.is_empty());
        assert_eq!(
            load_deadlist(&layout, BlkPtr::hole(), Txg::new(5), Txg::new(6), &mut io).unwrap(),
            Vec::new()
        );

        // 63 entries -> level 0 (1 leaf).
        let e63: Vec<BlkPtr> = (0..MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(base + i as u64, 1 + (i % 5) as u64, i as u8))
            .collect();
        let p63 =
            persist_deadlist(&layout, &e63, Txg::new(5), Txg::new(6), &mut alloc, &mut io).unwrap();
        assert_eq!(p63.root_bp.level, 0);
        assert_eq!(p63.node_bps.len(), 1);
        assert_eq!(
            load_deadlist(&layout, p63.root_bp, Txg::new(5), Txg::new(6), &mut io).unwrap(),
            e63
        );

        // 64 entries -> level 1 (2 leaves + 1 indirect).
        let e64: Vec<BlkPtr> = (0..=MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(base + i as u64, 1 + (i % 5) as u64, i as u8))
            .collect();
        let p64 =
            persist_deadlist(&layout, &e64, Txg::new(5), Txg::new(6), &mut alloc, &mut io).unwrap();
        assert_eq!(p64.root_bp.level, 1);
        assert_eq!(p64.node_bps.len(), 3);
        assert_eq!(
            load_deadlist(&layout, p64.root_bp, Txg::new(5), Txg::new(6), &mut io).unwrap(),
            e64
        );

        // 63 * 64 + 1 = 4033 entries -> level 2 (65 leaves + 2 L1 + 1 L2 = 68 nodes).
        let count_l2 = MAX_DEADLIST_ENTRIES_PER_LEAF * BLKPTRS_PER_INDIRECT + 1;
        let e_l2: Vec<BlkPtr> = (0..count_l2)
            .map(|i| sample_entry(base + i as u64, 1 + (i % 5) as u64, (i & 0xFF) as u8))
            .collect();
        let p_l2 = persist_deadlist(
            &layout,
            &e_l2,
            Txg::new(5),
            Txg::new(6),
            &mut alloc,
            &mut io,
        )
        .unwrap();
        assert_eq!(p_l2.root_bp.level, 2);
        assert_eq!(p_l2.node_bps.len(), 65 + 2 + 1);
        let loaded =
            load_deadlist_with_nodes(&layout, p_l2.root_bp, Txg::new(5), Txg::new(6), &mut io)
                .unwrap();
        assert_eq!(loaded.entries, e_l2);
        assert_eq!(loaded.node_bps.len(), 68);

        // Loader accepts LZ4-compressed deadlist leaf blocks.
        let mut leaf_plain = [0u8; BLOCK_SIZE];
        let small = vec![sample_entry(base, 2, 0x33)];
        encode_deadlist_leaf(&small, &mut leaf_plain).unwrap();
        let enc_lz4 = encode_data_block(&leaf_plain, true);
        let lz4_blk = alloc.allocate_one().unwrap();
        let lz4_bp = write_encoded_node(
            &mut io,
            lz4_blk,
            enc_lz4,
            Txg::new(6),
            0,
            ObjectType::Deadlist,
        );
        assert_eq!(lz4_bp.compression, Compression::Lz4);
        assert_eq!(
            load_deadlist(&layout, lz4_bp, Txg::new(5), Txg::new(6), &mut io).unwrap(),
            small
        );
    }

    #[test]
    fn tree_loader_strict_rejections() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let d0 = layout.data_start();
        let b = |off: u64| BlockId::new(d0.get() + off);

        // Layout mismatch.
        let wrong_layout = PoolLayout::new(256, 8).unwrap();
        assert_eq!(
            load_deadlist(
                &wrong_layout,
                BlkPtr::hole(),
                Txg::new(1),
                Txg::new(1),
                &mut io
            ),
            Err(DeadlistError::LayoutMismatch)
        );

        // Non-canonical hole root.
        let mut bad_hole = BlkPtr::hole();
        bad_hole.birth_txg = Txg::new(1);
        assert_eq!(
            load_deadlist(&layout, bad_hole, Txg::new(1), Txg::new(1), &mut io),
            Err(DeadlistError::NonCanonicalHole)
        );

        // Root level > MAX_DEADLIST_TREE_LEVEL.
        let mut too_deep = sample_entry(d0.get(), 1, 1);
        too_deep.obj_type = ObjectType::Deadlist.as_u8();
        too_deep.level = MAX_DEADLIST_TREE_LEVEL + 1;
        assert_eq!(
            load_deadlist(&layout, too_deep, Txg::new(1), Txg::new(1), &mut io),
            Err(DeadlistError::InvalidTreeLevel {
                expected: None,
                actual: MAX_DEADLIST_TREE_LEVEL + 1
            })
        );

        // Out-of-data-region node.
        let mut oob_node = sample_entry(5, 1, 1);
        oob_node.obj_type = ObjectType::Deadlist.as_u8();
        assert_eq!(
            load_deadlist(&layout, oob_node, Txg::new(1), Txg::new(1), &mut io),
            Err(DeadlistError::NodeOutOfDataRegion {
                block: BlockId::new(5)
            })
        );

        // Unexpected object type.
        let wrong_ty = sample_entry(d0.get(), 1, 1);
        assert_eq!(
            load_deadlist(&layout, wrong_ty, Txg::new(1), Txg::new(1), &mut io),
            Err(DeadlistError::UnexpectedObjectType(
                ObjectType::FileData.as_u8()
            ))
        );

        // Node birth_txg == 0 and > max_txg.
        let mut zero_birth_node = sample_entry(d0.get(), 0, 1);
        zero_birth_node.obj_type = ObjectType::Deadlist.as_u8();
        assert_eq!(
            load_deadlist(&layout, zero_birth_node, Txg::new(1), Txg::new(1), &mut io),
            Err(DeadlistError::InvalidBirthTxg {
                block: d0,
                birth_txg: Txg::ZERO
            })
        );
        let mut future_node = sample_entry(d0.get(), 5, 1);
        future_node.obj_type = ObjectType::Deadlist.as_u8();
        assert_eq!(
            load_deadlist(&layout, future_node, Txg::new(2), Txg::new(4), &mut io),
            Err(DeadlistError::NodeBirthAfterMaxTxg {
                block: d0,
                birth_txg: Txg::new(5),
                max_txg: Txg::new(4)
            })
        );

        // Empty leaf in non-hole tree.
        let mut empty_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[], &mut empty_leaf).unwrap();
        let empty_bp = write_encoded_node(
            &mut io,
            b(0),
            encode_data_block(&empty_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, empty_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::EmptyLeafBlock)
        );

        // Entry birth_txg > snap_txg.
        let mut leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(b(20).get(), 3, 7)], &mut leaf).unwrap();
        let leaf_bp = write_encoded_node(
            &mut io,
            b(1),
            encode_data_block(&leaf, false),
            Txg::new(3),
            0,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, leaf_bp, Txg::new(2), Txg::new(3), &mut io),
            Err(DeadlistError::EntryBirthAfterSnapshot {
                block: b(20),
                birth_txg: Txg::new(3),
                snap_txg: Txg::new(2)
            })
        );

        // Entry out of data region.
        let mut oob_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(10, 1, 7)], &mut oob_leaf).unwrap();
        let oob_leaf_bp = write_encoded_node(
            &mut io,
            b(2),
            encode_data_block(&oob_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, oob_leaf_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::EntryOutOfDataRegion {
                block: BlockId::new(10)
            })
        );

        // Tree node appearing inside its own deadlist entries.
        let mut self_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(b(3).get(), 1, 7)], &mut self_leaf).unwrap();
        let self_bp = write_encoded_node(
            &mut io,
            b(3),
            encode_data_block(&self_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, self_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::TreeNodeInDeadlist { block: b(3) })
        );

        // Corrupt leaf triggers DigestMismatch.
        io.corrupt_byte(b(1), 80);
        assert_eq!(
            load_deadlist(&layout, leaf_bp, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::Codec(CodecError::DigestMismatch))
        );

        // Indirect node checks: child birth > parent birth, duplicate node, cross-leaf unsorted, empty indirect.
        // Use full 63-entry leaves so duplicate/unsorted checks are not masked by UnderfilledNonFinalNode.
        let c0_entries: Vec<BlkPtr> = (0..MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(b(60 + i as u64).get(), 2, i as u8))
            .collect();
        let mut c0 = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&c0_entries, &mut c0).unwrap();
        let c0_bp = write_encoded_node(
            &mut io,
            b(4),
            encode_data_block(&c0, false),
            Txg::new(3),
            0,
            ObjectType::Deadlist,
        );
        let c1_entries: Vec<BlkPtr> = (0..MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(b(20 + i as u64).get(), 2, i as u8))
            .collect();
        let mut c1 = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&c1_entries, &mut c1).unwrap();
        let c1_bp = write_encoded_node(
            &mut io,
            b(5),
            encode_data_block(&c1, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );

        // Child birth > parent birth.
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = c0_bp;
        let bad_parent = write_encoded_node(
            &mut io,
            b(6),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, bad_parent, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::ChildBirthAfterParent {
                block: b(4),
                child_birth: Txg::new(3),
                parent_birth: Txg::new(2)
            })
        );

        // Duplicate tree node.
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = c1_bp;
        ptrs[1] = c1_bp;
        let dup_parent = write_encoded_node(
            &mut io,
            b(7),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(3),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, dup_parent, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::DuplicateTreeNode { block: b(5) })
        );

        // Cross-leaf unsorted (c0 ends at b(122), c1 starts at b(20)).
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = c0_bp;
        ptrs[1] = c1_bp;
        let unsorted_parent = write_encoded_node(
            &mut io,
            b(8),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(3),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, unsorted_parent, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::EntriesNotStrictlySorted {
                prev_offset: b(122),
                next_offset: b(20)
            })
        );

        // All-hole indirect block encoded raw.
        let all_hole_raw = [0u8; BLOCK_SIZE];
        io.write_raw_block(b(9), &all_hole_raw);
        let all_hole_bp = BlkPtr {
            offset_blocks: b(9),
            birth_txg: Txg::new(3),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 1,
            obj_type: ObjectType::Deadlist.as_u8(),
            phys_blake3: crate::codec::phys_blake3_128(&all_hole_raw),
            logical_blake3: [0u8; 16],
        };
        assert_eq!(
            load_deadlist(&layout, all_hole_bp, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::EmptyIndirectBlock)
        );

        // Non-canonical hole child inside indirect block.
        let mut nc_raw = [0u8; BLOCK_SIZE];
        let mut nc_hole = BlkPtr::hole();
        nc_hole.birth_txg = Txg::new(1);
        let mut nc_buf = [0u8; BLKPTR_LEN];
        nc_hole.encode(&mut nc_buf).unwrap();
        nc_raw[..BLKPTR_LEN].copy_from_slice(&nc_buf);
        let nc_bp = write_encoded_node(
            &mut io,
            b(10),
            encode_data_block(&nc_raw, false),
            Txg::new(3),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, nc_bp, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::NonCanonicalHole)
        );

        // Corrupt indirect block triggers DigestMismatch.
        io.corrupt_byte(b(8), 4);
        assert_eq!(
            load_deadlist(&layout, unsorted_parent, Txg::new(3), Txg::new(3), &mut io),
            Err(DeadlistError::Codec(CodecError::DigestMismatch))
        );
    }

    #[test]
    fn append_and_nospace_rollback() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let d0 = layout.data_start().get();

        // Append empty is a no-op.
        let noop = append_to_deadlist(
            &layout,
            BlkPtr::hole(),
            Txg::new(5),
            Txg::new(6),
            &[],
            &mut alloc,
            &mut io,
        )
        .unwrap();
        assert_eq!(noop.root_bp, BlkPtr::hole());
        assert!(noop.new_node_bps.is_empty());
        assert!(noop.old_node_bps.is_empty());

        // First append from hole creates 1 leaf.
        let first = vec![sample_entry(d0 + 100, 1, 1), sample_entry(d0 + 80, 2, 2)];
        let a1 = append_to_deadlist(
            &layout,
            BlkPtr::hole(),
            Txg::new(5),
            Txg::new(6),
            &first,
            &mut alloc,
            &mut io,
        )
        .unwrap();
        assert_eq!(a1.entry_count, 2);
        assert!(a1.old_node_bps.is_empty());
        assert_eq!(a1.new_node_bps.len(), 1);
        let loaded = load_deadlist(&layout, a1.root_bp, Txg::new(5), Txg::new(6), &mut io).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].offset_blocks < loaded[1].offset_blocks);

        // Second append duplicates an existing entry -> rejected without mutating allocator.
        let before = alloc.clone();
        assert_eq!(
            append_to_deadlist(
                &layout,
                a1.root_bp,
                Txg::new(5),
                Txg::new(7),
                &[sample_entry(d0 + 80, 2, 9)],
                &mut alloc,
                &mut io,
            ),
            Err(DeadlistError::DuplicateEntry {
                block: BlockId::new(d0 + 80)
            })
        );
        assert_eq!(alloc, before);

        // Reject entry born after snap_txg.
        assert_eq!(
            append_to_deadlist(
                &layout,
                a1.root_bp,
                Txg::new(5),
                Txg::new(7),
                &[sample_entry(d0 + 90, 6, 9)],
                &mut alloc,
                &mut io,
            ),
            Err(DeadlistError::EntryBirthAfterSnapshot {
                block: BlockId::new(d0 + 90),
                birth_txg: Txg::new(6),
                snap_txg: Txg::new(5)
            })
        );

        // Valid second append crosses 63 -> 64 (level 0 -> level 1).
        let extra: Vec<BlkPtr> = (0..62)
            .map(|i| sample_entry(d0 + 10 + i as u64, 3, i as u8))
            .collect();
        let a2 = append_to_deadlist(
            &layout,
            a1.root_bp,
            Txg::new(5),
            Txg::new(7),
            &extra,
            &mut alloc,
            &mut io,
        )
        .unwrap();
        assert_eq!(a2.entry_count, 64);
        assert_eq!(a2.root_bp.level, 1);
        assert_eq!(a2.old_node_bps, a1.new_node_bps);
        assert!(a2.new_node_bps.iter().all(|nb| a2
            .old_node_bps
            .iter()
            .all(|ob| ob.offset_blocks != nb.offset_blocks)));

        // Exhaust allocator to 1 free block, then try appending enough entries to need 3 blocks.
        let avail = alloc.allocatable_blocks();
        let _ = alloc.allocate(avail - 1).unwrap();
        let snap_alloc = alloc.clone();
        let overflow_err = persist_deadlist(
            &layout,
            &extra,
            Txg::new(5),
            Txg::new(8),
            &mut alloc,
            &mut io,
        );
        // 62 entries fit in 1 block; let's force 64 entries which needs 3 blocks.
        assert!(overflow_err.is_ok());
        let mut tiny_alloc = snap_alloc;
        let entries_64: Vec<BlkPtr> = (0..64)
            .map(|i| sample_entry(d0 + 10 + i as u64, 3, i as u8))
            .collect();
        let saved = tiny_alloc.clone();
        let err = persist_deadlist(
            &layout,
            &entries_64,
            Txg::new(5),
            Txg::new(8),
            &mut tiny_alloc,
            &mut io,
        );
        assert!(matches!(
            err,
            Err(DeadlistError::Alloc(AllocError::NoSpace { .. }))
        ));
        assert_eq!(
            tiny_alloc, saved,
            "allocator must roll back cleanly on NoSpace"
        );
    }

    #[test]
    fn pool_snapshot_table_limits_and_readonly_lookup() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x55; 32], 16).unwrap();

        // Cannot snapshot before TXG 1 commits.
        assert_eq!(
            pool.create_snapshot("early"),
            Err(TxgError::Deadlist(DeadlistError::NoCommittedState))
        );

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        let v1 = pattern_block(0x11);
        pool.write_object_block(&mut io, file, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let ub1 = c1.uberblock.unwrap();

        let s1 = pool.create_snapshot("snap1").unwrap();
        assert_eq!(s1.snap_id, 1);
        assert_eq!(s1.txg, Txg::new(1));
        assert_eq!(s1.root_bp, ub1.root_bp);
        assert_eq!(s1.deadlist_bp, BlkPtr::hole());
        assert_eq!(pool.snapshot_root("snap1"), Some(ub1.root_bp));
        assert_eq!(
            pool.find_snapshot_by_id(1).unwrap().name_str().unwrap(),
            "snap1"
        );

        // Duplicate name and non-ascending TXG rejected.
        assert_eq!(
            pool.create_snapshot("snap1"),
            Err(TxgError::Deadlist(DeadlistError::DuplicateSnapshotName))
        );
        assert_eq!(
            pool.create_snapshot("same-txg"),
            Err(TxgError::Deadlist(DeadlistError::SnapshotTxgNotAscending {
                prev: Txg::new(1),
                current: Txg::new(1),
            }))
        );

        // Overwrite file in TXG 2 and verify snapshot still reads v1!
        let v2 = pattern_block(0x22);
        pool.write_object_block(&mut io, file, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let _c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();

        let snap_objset = pool.open_snapshot_objset("snap1", &mut io).unwrap();
        let snap_dnode = snap_objset
            .get_dnode_checked(file, &mut io, pool.cache_mut(), &layout)
            .unwrap();
        let mut snap_buf = [0u8; BLOCK_SIZE];
        read_object_block(
            &mut io,
            pool.cache_mut(),
            &layout,
            &snap_dnode,
            0,
            &mut snap_buf,
        )
        .unwrap();
        assert_eq!(snap_buf, v1);

        // Fill table up to MAX_SNAPSHOTS (16); 17th rejected.
        for i in 2..=MAX_SNAPSHOTS {
            let name = format!("snap{i}");
            let slot = pool.create_snapshot(&name).unwrap();
            assert_eq!(slot.snap_id, i as u64);
            pool.commit_txg(&mut io, 200 + i as u64, false, true)
                .unwrap();
        }
        assert_eq!(pool.snapshots().len(), MAX_SNAPSHOTS);
        assert_eq!(
            pool.create_snapshot("overflow"),
            Err(TxgError::Deadlist(DeadlistError::SnapshotTableFull))
        );
    }

    #[test]
    fn overwrite_rule_1_deadlist_persistence_and_multi_snapshot_chain() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x77; 32], 16).unwrap();

        // TXG 1: create file v1.
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        let v1 = pattern_block(0xA1);
        pool.write_object_block(&mut io, file, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let ub1 = c1.uberblock.unwrap();
        let v1_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;

        // Snapshot S1 @ TXG 1.
        pool.create_snapshot("s1").unwrap();

        // TXG 2: overwrite v1 -> v2 (v1_blk birth=1 <= S1.txg=1 -> Deadlist[S1]).
        let v2 = pattern_block(0xB2);
        pool.write_object_block(&mut io, file, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        let ub2 = c2.uberblock.unwrap();
        let v2_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        let s1_dl_root_v1 = ub2.snapshots[0].deadlist_bp;
        assert!(!s1_dl_root_v1.is_hole());
        assert_eq!(s1_dl_root_v1.obj_type, ObjectType::Deadlist.as_u8());

        // Verify v1_blk & ub1.root_bp are in Deadlist[S1] and excluded from FreeAllocTree.
        let dl_s1 = pool.read_snapshot_deadlist("s1", &mut io).unwrap();
        assert!(dl_s1.iter().any(|bp| bp.offset_blocks == v1_blk));
        assert!(dl_s1
            .iter()
            .any(|bp| bp.offset_blocks == ub1.root_bp.offset_blocks));
        for bp in &dl_s1 {
            assert!(!pool.allocator().is_on_disk_free(bp.offset_blocks));
            assert!(!pool.allocator().is_allocatable(bp.offset_blocks));
            assert!(c2.freed.iter().all(|f| f.offset_blocks != bp.offset_blocks));
        }

        // Reopen from disk and confirm deadlist persisted and matches.
        let mut reopened = Pool::open(&mut io, layout, Some(Txg::new(2)), 16)
            .unwrap()
            .unwrap();
        assert_eq!(
            reopened.read_snapshot_deadlist("s1", &mut io).unwrap(),
            dl_s1
        );
        assert_eq!(
            reopened.read_snapshot_deadlist_by_id(1, &mut io).unwrap(),
            dl_s1
        );

        // TXG 3: overwrite v2 -> v3
        // (v2_blk birth=2 > S1.txg=1 -> FreeAllocTree / c3.freed, NOT Deadlist[S1]).
        let v3 = pattern_block(0xC3);
        reopened
            .write_object_block(&mut io, file, 0, &v3, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c3 = reopened.commit_txg(&mut io, 300, false, false).unwrap();
        assert!(c3.freed.iter().any(|bp| bp.offset_blocks == v2_blk));
        assert!(reopened.allocator().is_on_disk_free(v2_blk));
        assert_eq!(
            reopened.read_snapshot_deadlist("s1", &mut io).unwrap(),
            dl_s1
        );

        // Multi-snapshot chain: create file f_old in TXG 3, commit, then S2 @ TXG 3!
        let f_old = reopened
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 3)
            .unwrap();
        let old_data = pattern_block(0xD4);
        reopened
            .write_object_block(&mut io, f_old, 0, &old_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let _c4 = reopened.commit_txg(&mut io, 400, false, false).unwrap();
        let f_old_blk = reopened
            .get_dnode_checked(&mut io, f_old)
            .unwrap()
            .root_bp
            .offset_blocks;
        reopened.create_snapshot("s2").unwrap(); // S2 @ TXG 4

        // TXG 5: overwrite f_old (birth=4 <= S2.txg=4) -> must append to S2 ONLY,
        // leaving S1's deadlist untouched!
        let new_data = pattern_block(0xE5);
        reopened
            .write_object_block(&mut io, f_old, 0, &new_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c5 = reopened.commit_txg(&mut io, 500, false, false).unwrap();
        let dl_s1_after = reopened.read_snapshot_deadlist("s1", &mut io).unwrap();
        let dl_s2_after = reopened.read_snapshot_deadlist("s2", &mut io).unwrap();
        assert_eq!(
            dl_s1_after, dl_s1,
            "Rule 1 must NOT touch older snapshot S1"
        );
        assert!(dl_s2_after.iter().any(|bp| bp.offset_blocks == f_old_blk));
        let s2_dl_node_v1 = c5.uberblock.as_ref().unwrap().snapshots[1].deadlist_bp;

        // TXG 6: append a second time to S2 -> superseded deadlist node block
        // must be freed as pool-global `on_disk_free` (NOT added to Deadlist[S2]).
        reopened.drain_deferred_frees(&c5.freed).unwrap();
        reopened
            .write_object_block(
                &mut io,
                file,
                0,
                &pattern_block(0xF6),
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        let c6 = reopened.commit_txg(&mut io, 600, false, false).unwrap();
        assert!(c6
            .freed
            .iter()
            .any(|bp| bp.offset_blocks == s2_dl_node_v1.offset_blocks));
        assert!(reopened
            .allocator()
            .is_on_disk_free(s2_dl_node_v1.offset_blocks));
        let dl_s2_v2 = reopened.read_snapshot_deadlist("s2", &mut io).unwrap();
        assert!(dl_s2_v2
            .iter()
            .all(|bp| bp.offset_blocks != s2_dl_node_v1.offset_blocks));

        // Verify strict disjointness between FreeAllocTree and every Deadlist[S_k].
        for bp in dl_s1_after.iter().chain(dl_s2_v2.iter()) {
            assert!(!reopened.allocator().is_on_disk_free(bp.offset_blocks));
            assert!(!reopened.allocator().is_allocatable(bp.offset_blocks));
        }
    }

    #[test]
    fn commit_deadlist_corruption_rollback_and_io_poisoning() {
        // Part 1: Corrupt deadlist during Rule 1 append keeps Pool Clean and rolls back.
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x99; 32], 16).unwrap();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x11),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let ub1 = c1.uberblock.unwrap();
        pool.create_snapshot("s1").unwrap();

        // Corrupting the deadlist on disk after TXG 2 causes Rule 1 append to fail
        // cleanly (non-I/O error) and roll back snapshot state & allocator.
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x22),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        let ub2 = c2.uberblock.unwrap();
        let dl_blk = ub2.snapshots[0].deadlist_bp.offset_blocks;
        assert!(!ub2.snapshots[0].deadlist_bp.is_hole());

        // Write a second block belonging to TXG 1? Commit TXG 2 already bumped s1's
        // deadlist. Add another file in TXG 2, snapshot s2 @ TXG 2, commit TXG 3
        // writing deadlist v1 for s2, then corrupt s2's deadlist and overwrite again.
        let f2 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 2)
            .unwrap();
        pool.write_object_block(
            &mut io,
            f2,
            0,
            &pattern_block(0x31),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut io,
            f2,
            1,
            &pattern_block(0x32),
            Some(2 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let _c3 = pool.commit_txg(&mut io, 300, false, false).unwrap();
        pool.create_snapshot("s2").unwrap();

        // First overwrite of f2 block 0 creates s2's deadlist on TXG 4.
        pool.write_object_block(
            &mut io,
            f2,
            0,
            &pattern_block(0x41),
            Some(2 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c4 = pool.commit_txg(&mut io, 400, false, false).unwrap();
        let s2_dl_bp = c4.uberblock.unwrap().snapshots[1].deadlist_bp;
        assert!(!s2_dl_bp.is_hole());

        // Corrupt s2's deadlist block and overwrite f2 block 1 (also born TXG 3 <= 3).
        io.corrupt_byte(s2_dl_bp.offset_blocks, 70);
        pool.write_object_block(
            &mut io,
            f2,
            1,
            &pattern_block(0x52),
            Some(2 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let err = pool.commit_txg(&mut io, 500, false, false);
        assert!(matches!(
            err,
            Err(TxgError::Deadlist(DeadlistError::Codec(
                CodecError::DigestMismatch
            )))
        ));
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(pool.committed_txg(), Txg::new(4));
        assert_eq!(pool.find_snapshot("s2").unwrap().deadlist_bp, s2_dl_bp);
        assert_eq!(pool.find_snapshot("s1").unwrap().root_bp, ub1.root_bp);
        assert_eq!(dl_blk, ub2.snapshots[0].deadlist_bp.offset_blocks);

        // Part 2: I/O error reading s2's deadlist poisons volume to Failed.
        io.clear_faults();
        io.fail_read_block = Some(s2_dl_bp.offset_blocks);
        let io_err = pool.commit_txg(&mut io, 500, false, false);
        assert!(matches!(
            io_err,
            Err(TxgError::Deadlist(DeadlistError::Io(BlockIoError::IoError)))
        ));
        assert_eq!(pool.state(), VolumeState::Failed);
        assert_eq!(pool.committed_txg(), Txg::new(4));
        assert_eq!(pool.find_snapshot("s2").unwrap().deadlist_bp, s2_dl_bp);
        assert_eq!(
            pool.commit_txg(&mut io, 600, false, true),
            Err(TxgError::VolumeFailed)
        );
        io.clear_faults();
        io.simulate_power_loss();
        let recovered = Pool::open(&mut io, layout, Some(Txg::new(4)), 16)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.committed_txg(), Txg::new(4));
        assert_eq!(recovered.find_snapshot("s2").unwrap().deadlist_bp, s2_dl_bp);
    }

    #[test]
    fn commit_deadlist_write_io_error_poisons_volume() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x44; 32], 16).unwrap();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x11),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let _c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        pool.create_snapshot("s1").unwrap();

        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x22),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();

        // Fail write #3 (ObjSet writes meta-dnode + ObjSetRoot first, then deadlist leaf).
        // Any write error in commit_txg must permanently poison VolumeState::Failed
        // and leave TXG 1 intact on power-loss recovery.
        io.clear_faults();
        io.fail_write_at = Some(2);
        let err = pool.commit_txg(&mut io, 200, false, false).unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(pool.state(), VolumeState::Failed);
        assert_eq!(pool.committed_txg(), Txg::new(1));
        assert_eq!(
            pool.find_snapshot("s1").unwrap().deadlist_bp,
            BlkPtr::hole()
        );

        io.clear_faults();
        io.simulate_power_loss();
        let recovered = Pool::open(&mut io, layout, Some(Txg::new(1)), 16)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.committed_txg(), Txg::new(1));
        assert!(recovered.snapshots().is_empty());
    }

    #[test]
    fn commit_deadlist_real_nospace_rollback() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x66; 32], 16).unwrap();

        // TXG 1: allocate a file and commit initial block.
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x01),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let _c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        pool.create_snapshot("s1").unwrap();

        // TXG 2: overwrite block 0 (birth=1 <= 1 -> queued for Deadlist[s1]) and
        // allocate filler blocks until exactly 2 allocatable blocks remain:
        // ObjSet::flush consumes both (meta-dnode + ObjSetRoot), leaving 0 blocks
        // for Phase 1b' deadlist persistence!
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x02),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let file_blocks: Vec<[u8; BLOCK_SIZE]> = (1u64..64)
            .map(|idx| pattern_block((idx & 0xFF) as u8))
            .collect();
        let file_writes: Vec<(u64, &[u8; BLOCK_SIZE])> = file_blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (1 + i as u64, b))
            .collect();
        pool.write_object_blocks(
            &mut io,
            file,
            &file_writes,
            Some(64 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();

        let filler = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 2)
            .unwrap();
        let avail_after_file = pool.allocator().allocatable_blocks();
        // Need 1 L1 indirect + N data blocks to leave exactly 2 allocatable blocks.
        let filler_count = avail_after_file - 3;
        let filler_blocks: Vec<[u8; BLOCK_SIZE]> = (0..filler_count)
            .map(|i| pattern_block(0x80u8.wrapping_add((i & 0x7F) as u8)))
            .collect();
        let filler_writes: Vec<(u64, &[u8; BLOCK_SIZE])> = filler_blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (i as u64, b))
            .collect();
        pool.write_object_blocks(
            &mut io,
            filler,
            &filler_writes,
            Some(filler_count * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        assert_eq!(pool.allocator().allocatable_blocks(), 2);
        let alloc_before = pool.allocator().clone();

        let err = pool.commit_txg(&mut io, 200, false, false);
        assert!(matches!(
            err,
            Err(TxgError::Deadlist(DeadlistError::Alloc(
                AllocError::NoSpace { .. }
            )))
        ));
        assert_eq!(pool.state(), VolumeState::Clean);
        assert_eq!(pool.committed_txg(), Txg::new(1));
        assert_eq!(
            pool.find_snapshot("s1").unwrap().deadlist_bp,
            BlkPtr::hole()
        );
        assert_eq!(pool.allocator(), &alloc_before);
    }

    #[test]
    fn canonical_tree_shape_rejections() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let d0 = layout.data_start();
        let b = |off: u64| BlockId::new(d0.get() + off);

        let full_entries: Vec<BlkPtr> = (0..MAX_DEADLIST_ENTRIES_PER_LEAF)
            .map(|i| sample_entry(b(20 + i as u64).get(), 2, i as u8))
            .collect();
        let mut full_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&full_entries, &mut full_leaf).unwrap();
        let full_bp = write_encoded_node(
            &mut io,
            b(0),
            encode_data_block(&full_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );

        let mut short_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(b(15).get(), 2, 0xAA)], &mut short_leaf).unwrap();
        let short_bp = write_encoded_node(
            &mut io,
            b(1),
            encode_data_block(&short_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );

        let mut tail_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(b(90).get(), 2, 0xBB)], &mut tail_leaf).unwrap();
        let tail_bp = write_encoded_node(
            &mut io,
            b(2),
            encode_data_block(&tail_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );

        // (1) Non-hole child after a sparse hole at indirect level 1.
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[1] = full_bp;
        let hole_first_bp = write_encoded_node(
            &mut io,
            b(3),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, hole_first_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::ChildAfterHole {
                block: b(0),
                slot: 1
            })
        );

        // Also reject non-hole after hole following a valid leading child.
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = full_bp;
        ptrs[2] = tail_bp;
        let gapped_bp = write_encoded_node(
            &mut io,
            b(4),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, gapped_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::ChildAfterHole {
                block: b(2),
                slot: 2
            })
        );

        // (2) Underfilled non-final leaf (1 entry < 63, followed by trailing leaf).
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = short_bp;
        ptrs[1] = tail_bp;
        let underfilled_parent = write_encoded_node(
            &mut io,
            b(5),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(
                &layout,
                underfilled_parent,
                Txg::new(2),
                Txg::new(2),
                &mut io
            ),
            Err(DeadlistError::UnderfilledNonFinalNode {
                block: b(1),
                level: 0,
                count: 1,
                expected: MAX_DEADLIST_ENTRIES_PER_LEAF
            })
        );

        // (3) Over-tall root: single leaf wrapped in a level-1 indirect root.
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = short_bp;
        let overtall_bp = write_encoded_node(
            &mut io,
            b(6),
            encode_indirect_block(&ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, overtall_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::NonMinimalTreeHeight {
                root_level: 1,
                min_level: 0
            })
        );

        // (4) Underfilled non-final indirect block (level 1 with only 2 children under level-2 root).
        let mut l1_a_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_a_ptrs[0] = full_bp;
        l1_a_ptrs[1] = tail_bp;
        let l1_a_bp = write_encoded_node(
            &mut io,
            b(7),
            encode_indirect_block(&l1_a_ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        let mut extra_leaf = [0u8; BLOCK_SIZE];
        encode_deadlist_leaf(&[sample_entry(b(100).get(), 2, 0xCC)], &mut extra_leaf).unwrap();
        let extra_bp = write_encoded_node(
            &mut io,
            b(8),
            encode_data_block(&extra_leaf, false),
            Txg::new(2),
            0,
            ObjectType::Deadlist,
        );
        let mut l1_b_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_b_ptrs[0] = extra_bp;
        let l1_b_bp = write_encoded_node(
            &mut io,
            b(9),
            encode_indirect_block(&l1_b_ptrs, false).unwrap(),
            Txg::new(2),
            1,
            ObjectType::Deadlist,
        );
        let mut l2_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l2_ptrs[0] = l1_a_bp;
        l2_ptrs[1] = l1_b_bp;
        let l2_bp = write_encoded_node(
            &mut io,
            b(10),
            encode_indirect_block(&l2_ptrs, false).unwrap(),
            Txg::new(2),
            2,
            ObjectType::Deadlist,
        );
        assert_eq!(
            load_deadlist(&layout, l2_bp, Txg::new(2), Txg::new(2), &mut io),
            Err(DeadlistError::UnderfilledNonFinalNode {
                block: b(7),
                level: 1,
                count: 2,
                expected: BLKPTRS_PER_INDIRECT
            })
        );
    }

    #[test]
    fn reused_ephemeral_block_for_deadlist_node_stays_in_allocated() {
        let layout = small_layout();
        let mut io = TestIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0xAB; 32], 16).unwrap();

        // TXG 1: write initial file block v1 and commit.
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x11),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let _c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let v1_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        pool.create_snapshot("s1").unwrap();

        // TXG 2: overwrite v1 twice in the same TXG.
        // Overwrite #1 allocates lowest-LBA block `ephem_blk` and marks `v1_blk`
        // (birth 1 <= snap 1) for Deadlist[s1].
        // Overwrite #2 allocates a higher block and puts `ephem_blk` (birth 2 == curr_txg)
        // in pending_freed, so Phase 1b returns `ephem_blk` via free_immediate right
        // before Phase 1b' allocates the Deadlist[s1] leaf node at lowest LBA (`ephem_blk`).
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x22),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let ephem_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(0x33),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let v3_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        assert_ne!(ephem_blk, v3_blk);

        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        let ub2 = c2.uberblock.unwrap();
        let dl_root = ub2.snapshots[0].deadlist_bp;
        assert_eq!(
            dl_root.offset_blocks, ephem_blk,
            "expected Phase 1b' to reuse the lowest-LBA ephemeral block"
        );
        assert!(
            c2.allocated.iter().any(|bp| {
                bp.offset_blocks == ephem_blk && bp.obj_type == ObjectType::Deadlist.as_u8()
            }),
            "reused deadlist node block must remain in TxgCommitResult::allocated"
        );
        let dl = pool.read_snapshot_deadlist("s1", &mut io).unwrap();
        assert!(dl.iter().any(|bp| bp.offset_blocks == v1_blk));
    }

    #[test]
    fn deadlist_error_display_and_error_trait() {
        let errs = [
            DeadlistError::BadMagic(*b"BADMAGIC"),
            DeadlistError::UnsupportedVersion(9),
            DeadlistError::InvalidReservedBytes,
            DeadlistError::TooManyEntries(64),
            DeadlistError::NonZeroTrailingBytes,
            DeadlistError::HoleEntry,
            DeadlistError::EntryOutOfDataRegion {
                block: BlockId::new(1),
            },
            DeadlistError::InvalidBirthTxg {
                block: BlockId::new(1),
                birth_txg: Txg::ZERO,
            },
            DeadlistError::EntryBirthAfterSnapshot {
                block: BlockId::new(2),
                birth_txg: Txg::new(5),
                snap_txg: Txg::new(3),
            },
            DeadlistError::EntriesNotStrictlySorted {
                prev_offset: BlockId::new(5),
                next_offset: BlockId::new(4),
            },
            DeadlistError::DuplicateEntry {
                block: BlockId::new(5),
            },
            DeadlistError::InvalidTreeLevel {
                expected: Some(0),
                actual: 2,
            },
            DeadlistError::InvalidTreeLevel {
                expected: None,
                actual: 5,
            },
            DeadlistError::UnexpectedObjectType(2),
            DeadlistError::NonCanonicalHole,
            DeadlistError::EmptyIndirectBlock,
            DeadlistError::EmptyLeafBlock,
            DeadlistError::ChildAfterHole {
                block: BlockId::new(9),
                slot: 1,
            },
            DeadlistError::UnderfilledNonFinalNode {
                block: BlockId::new(9),
                level: 0,
                count: 1,
                expected: 63,
            },
            DeadlistError::NonMinimalTreeHeight {
                root_level: 1,
                min_level: 0,
            },
            DeadlistError::DuplicateTreeNode {
                block: BlockId::new(9),
            },
            DeadlistError::TreeNodeInDeadlist {
                block: BlockId::new(9),
            },
            DeadlistError::NodeOutOfDataRegion {
                block: BlockId::new(1),
            },
            DeadlistError::NodeBirthAfterMaxTxg {
                block: BlockId::new(9),
                birth_txg: Txg::new(8),
                max_txg: Txg::new(7),
            },
            DeadlistError::ChildBirthAfterParent {
                block: BlockId::new(9),
                child_birth: Txg::new(8),
                parent_birth: Txg::new(7),
            },
            DeadlistError::SnapshotAfterCurrentTxg {
                snap_txg: Txg::new(9),
                curr_txg: Txg::new(8),
            },
            DeadlistError::LayoutMismatch,
            DeadlistError::SnapshotTableFull,
            DeadlistError::SnapshotNotFound,
            DeadlistError::DuplicateSnapshotName,
            DeadlistError::SnapshotTxgNotAscending {
                prev: Txg::new(3),
                current: Txg::new(3),
            },
            DeadlistError::NoCommittedState,
            DeadlistError::SnapIdOverflow,
            DeadlistError::Io(BlockIoError::IoError),
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
            let _: &dyn core::error::Error = &err;
        }
        assert!(DeadlistError::Io(BlockIoError::IoError).is_io_error());
        assert!(DeadlistError::Alloc(AllocError::Io(BlockIoError::IoError)).is_io_error());
        assert!(!DeadlistError::SnapshotNotFound.is_io_error());
    }
}
