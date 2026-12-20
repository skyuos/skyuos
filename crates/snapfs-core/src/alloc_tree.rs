//! On-disk `alloc_tree` (`SKYUEX01`) codec and in-memory [`PoolAllocator`]
//! (`docs/skyuos-design.md` §6.2).
//!
//! ## On-Disk Representation
//!
//! `alloc_tree` is a fan-out-64 CoW Merkle tree (`ObjectType::AllocTree`,
//! `level = 0..=4`) rooted at `Uberblock::alloc_tree_bp`. A sparse hole root
//! ([`BlkPtr::hole`]) represents an empty free list (pool 100% allocated).
//!
//! Each leaf block (`level = 0`, 4,096 bytes, little-endian) stores `1..=254`
//! (`entry_count` in `0..=254` at the raw codec level; non-empty in any
//! non-hole on-disk tree) sorted, non-overlapping, non-adjacent free extents:
//!
//! | Offset | Size | Field | Encoding |
//! | :--- | :--- | :--- | :--- |
//! | `0` | `8` | `magic` | `*b"SKYUEX01"` |
//! | `8` | `4` | `version` | `u32` LE (`1`) |
//! | `12` | `4` | `entry_count` | `u32` LE (`0..=254`; `>= 1` in non-hole trees) |
//! | `16` | `16` | `reserved` | zero |
//! | `32` | `4064` | `extents` | `entry_count` pairs of `(start_block: u64, len_blocks: u64)` LE; trailing slots zero |
//!
//! Multi-leaf trees permit non-full leaves (`1 <= entry_count <= 254`) so
//! [`PoolAllocator::persist`] eliminates threshold cliffs across fan-out
//! boundaries when enough allocatable blocks exist (for example, `256` or
//! `16,322` isolated 1-block extents). Residual shape gaps (`r = 2, 66, 67`,
//! and analogous gaps at higher levels) remain unsolvable if deferred/held
//! blocks prevent both coalescing and stepping across the gap; in that case
//! `persist` returns [`AllocError::NoSpace`] and rolls back cleanly.
//!
//! Both leaf and indirect blocks are encoded via [`crate::codec`] and verified
//! with full `phys_blake3` checking via [`decode_from_io_block`] on load.
//! [`PoolAllocator::persist`] encodes with `Compression::None` (`phys_len_sectors = 8`)
//! because SnapFS allocates whole 4 KiB blocks and avoiding per-call LZ4 scratch
//! allocation keeps commits lean in `no_std`; loaders accept both
//! `Compression::None` and `Compression::Lz4`.
//! TXG commit (`FS11`) owns flush ordering (`tree blocks -> FLUSH -> uberblock -> FLUSH`)
//! and headroom/block reservation policy so commits keep enough allocatable
//! blocks to persist `alloc_tree` without saturating on deferred-free sets or
//! residual shape gaps.
//!
//! ## Two-Set Invariant
//!
//! [`PoolAllocator`] tracks two distinct sorted, coalesced extent sets:
//!
//! ```text
//! allocatable ⊆ on_disk_free ⊆ [data_start, data_end)
//! ```
//!
//! Blocks in `on_disk_free \ allocatable` are freed in the on-disk `alloc_tree`
//! (e.g., `DeferredFree` or `HeldForSend` per §6.2) but must not be reused until
//! released via [`PoolAllocator::make_allocatable`].

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::codec::{
    decode_from_io_block, encode_data_block, encode_indirect_block, CodecError, EncodedBlock,
};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::{ObjectType, PoolLayout};

/// Magic header bytes identifying a SnapFS `alloc_tree` leaf block.
pub const ALLOC_LEAF_MAGIC: [u8; 8] = *b"SKYUEX01";

/// On-disk `alloc_tree` leaf format version.
pub const ALLOC_LEAF_VERSION: u32 = 1;

/// Size in bytes of the `SKYUEX01` leaf block header.
pub const ALLOC_LEAF_HEADER_LEN: usize = 32;

/// Encoded size in bytes of one `(start_block: u64, len_blocks: u64)` extent entry.
pub const EXTENT_ENTRY_LEN: usize = 16;

/// Maximum number of free extents stored in a single 4 KiB `SKYUEX01` leaf (`254`).
pub const MAX_EXTENTS_PER_LEAF: usize = (BLOCK_SIZE - ALLOC_LEAF_HEADER_LEN) / EXTENT_ENTRY_LEN;

/// Maximum supported `alloc_tree` root level (`0` = leaf, `4` = four indirect levels).
pub const MAX_ALLOC_TREE_LEVEL: u8 = 4;

const LEAF_MAGIC_RANGE: core::ops::Range<usize> = 0..8;
const LEAF_VERSION_RANGE: core::ops::Range<usize> = 8..12;
const LEAF_ENTRY_COUNT_RANGE: core::ops::Range<usize> = 12..16;
const LEAF_RESERVED_RANGE: core::ops::Range<usize> = 16..32;

/// A contiguous half-open range `[start_block, start_block + len_blocks)` of 4 KiB blocks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extent {
    /// Inclusive first 4 KiB block of the extent.
    pub start_block: BlockId,
    /// Number of contiguous 4 KiB blocks (`>= 1`).
    pub len_blocks: u64,
}

impl Extent {
    /// Constructs a validated non-empty extent, rejecting `len_blocks == 0` and
    /// `u64` overflow of `start_block + len_blocks`.
    pub const fn new(start_block: BlockId, len_blocks: u64) -> Result<Self, AllocError> {
        if len_blocks == 0 {
            return Err(AllocError::ZeroLength);
        }
        if start_block.get().checked_add(len_blocks).is_none() {
            return Err(AllocError::ExtentOverflow {
                start: start_block,
                len: len_blocks,
            });
        }
        Ok(Self {
            start_block,
            len_blocks,
        })
    }

    /// Returns the exclusive end block offset (`start_block + len_blocks`), or
    /// `None` if it overflows `u64`.
    #[inline]
    pub const fn checked_end(self) -> Option<u64> {
        self.start_block.get().checked_add(self.len_blocks)
    }

    /// Returns the exclusive end [`BlockId`], or `None` if it overflows `u64`.
    #[inline]
    pub const fn end_block(self) -> Option<BlockId> {
        match self.checked_end() {
            Some(end) => Some(BlockId::new(end)),
            None => None,
        }
    }

    /// Returns `true` if `block` lies within `[start_block, start_block + len_blocks)`.
    #[inline]
    pub const fn contains_block(self, block: BlockId) -> bool {
        match self.checked_end() {
            Some(end) => block.get() >= self.start_block.get() && block.get() < end,
            None => false,
        }
    }

    /// Validates that this extent is non-empty, does not overflow, and lies
    /// within `[data_start, data_end)`.
    pub const fn validate_in_bounds(
        self,
        data_start: BlockId,
        data_end: BlockId,
    ) -> Result<u64, AllocError> {
        if self.len_blocks == 0 {
            return Err(AllocError::ZeroLength);
        }
        let end = match self.start_block.get().checked_add(self.len_blocks) {
            Some(e) => e,
            None => {
                return Err(AllocError::ExtentOverflow {
                    start: self.start_block,
                    len: self.len_blocks,
                });
            }
        };
        if self.start_block.get() < data_start.get() || end > data_end.get() {
            return Err(AllocError::OutOfDataRegion {
                extent: self,
                data_start,
                data_end,
            });
        }
        Ok(end)
    }
}

/// Errors produced when encoding, decoding, loading, persisting, or mutating
/// the `alloc_tree` or [`PoolAllocator`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AllocError {
    /// Leaf block magic did not equal [`ALLOC_LEAF_MAGIC`].
    BadMagic([u8; 8]),
    /// Leaf block version did not equal [`ALLOC_LEAF_VERSION`].
    UnsupportedVersion(u32),
    /// One or more reserved header bytes (`[16..32]`) were nonzero.
    InvalidReservedBytes,
    /// Extent count exceeded [`MAX_EXTENTS_PER_LEAF`] (`254`).
    TooManyExtents(usize),
    /// Extent or allocation request had length `0`.
    ZeroLength,
    /// `start_block + len_blocks` overflowed `u64`.
    ExtentOverflow {
        /// Starting block of the offending extent.
        start: BlockId,
        /// Requested length in blocks.
        len: u64,
    },
    /// Extents were unsorted, overlapping, or adjacent (`prev_end >= next_start`).
    ExtentsNotStrictlySorted {
        /// Exclusive end of the preceding extent.
        prev_end: u64,
        /// Inclusive start of the offending extent.
        next_start: BlockId,
    },
    /// Unused trailing extent slots (`entry_count..254`) contained nonzero bytes.
    NonZeroTrailingBytes,
    /// Extent lay outside `[data_start, data_end)`.
    OutOfDataRegion {
        /// Offending extent.
        extent: Extent,
        /// Inclusive pool data-region start.
        data_start: BlockId,
        /// Exclusive pool data-region end.
        data_end: BlockId,
    },
    /// Non-hole tree block pointer targeted a block outside `[data_start, data_end)`.
    BlockPtrOutOfDataRegion {
        /// Out-of-range block offset from the `BlkPtr`.
        block: BlockId,
    },
    /// Non-hole tree block pointer had an `obj_type` other than [`ObjectType::AllocTree`].
    UnexpectedObjectType(u8),
    /// Non-hole tree block pointer had an invalid or unexpected `level`.
    InvalidTreeLevel {
        /// Expected level for this traversal position, if fixed.
        expected: Option<u8>,
        /// Actual level stored in the `BlkPtr`.
        actual: u8,
    },
    /// Non-hole indirect block contained only sparse hole pointers.
    EmptyIndirectBlock,
    /// Non-hole tree referenced a leaf block with `entry_count == 0`.
    EmptyLeafBlock,
    /// Two tree pointer slots referenced the same physical block offset.
    DuplicateTreeNode {
        /// Duplicated block offset.
        block: BlockId,
    },
    /// A live `alloc_tree` node block also appeared inside the loaded free extents.
    TreeNodeMarkedFree {
        /// Tree node block offset incorrectly listed as free.
        block: BlockId,
    },
    /// Sparse hole `BlkPtr` contained nonzero fields.
    NonCanonicalHole,
    /// [`PoolLayout`] did not match the allocator's bounds or `BlockIo::num_blocks()`.
    LayoutMismatch,
    /// Allocator could not satisfy an allocation or `persist` could not converge.
    NoSpace {
        /// Requested number of blocks.
        requested: u64,
        /// Number of blocks currently available in `allocatable`.
        available: u64,
    },
    /// Attempted to free blocks that overlap `on_disk_free`.
    DoubleFree(Extent),
    /// Attempted to make blocks allocatable that are not fully in `on_disk_free`.
    NotOnDiskFree(Extent),
    /// Attempted to make blocks allocatable that overlap `allocatable`.
    AlreadyAllocatable(Extent),
    /// Tree height exceeded [`MAX_ALLOC_TREE_LEVEL`] or block count overflowed `usize`.
    TreeTooDeep,
    /// Embedded `BlkPtr` encoding or decoding failed.
    BlkPtr(BlkPtrError),
    /// Block decoding or `phys_blake3` verification failed.
    Codec(CodecError),
    /// Underlying [`BlockIo`] operation failed.
    Io(BlockIoError),
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(magic) => write!(f, "bad alloc_tree leaf magic: {magic:?}"),
            Self::UnsupportedVersion(ver) => {
                write!(f, "unsupported alloc_tree leaf version: {ver}")
            }
            Self::InvalidReservedBytes => {
                f.write_str("nonzero reserved bytes in alloc_tree leaf header")
            }
            Self::TooManyExtents(count) => write!(
                f,
                "alloc_tree leaf extent count {count} exceeds maximum {MAX_EXTENTS_PER_LEAF}"
            ),
            Self::ZeroLength => f.write_str("extent or allocation length must be nonzero"),
            Self::ExtentOverflow { start, len } => {
                write!(f, "extent overflow at block {} + {len}", start.get())
            }
            Self::ExtentsNotStrictlySorted {
                prev_end,
                next_start,
            } => write!(
                f,
                "extents not strictly sorted and non-adjacent: prev_end={prev_end}, next_start={}",
                next_start.get()
            ),
            Self::NonZeroTrailingBytes => {
                f.write_str("nonzero trailing bytes in alloc_tree leaf block")
            }
            Self::OutOfDataRegion {
                extent,
                data_start,
                data_end,
            } => write!(
                f,
                "extent [{}, +{}) outside data region [{}, {})",
                extent.start_block.get(),
                extent.len_blocks,
                data_start.get(),
                data_end.get()
            ),
            Self::BlockPtrOutOfDataRegion { block } => write!(
                f,
                "alloc_tree BlkPtr offset {} outside data region",
                block.get()
            ),
            Self::UnexpectedObjectType(ty) => {
                write!(f, "unexpected alloc_tree BlkPtr obj_type: {ty}")
            }
            Self::InvalidTreeLevel { expected, actual } => match expected {
                Some(exp) => write!(
                    f,
                    "invalid alloc_tree BlkPtr level: expected {exp}, got {actual}"
                ),
                None => write!(
                    f,
                    "alloc_tree BlkPtr level {actual} exceeds maximum {MAX_ALLOC_TREE_LEVEL}"
                ),
            },
            Self::EmptyIndirectBlock => {
                f.write_str("non-canonical alloc_tree indirect block contains only holes")
            }
            Self::EmptyLeafBlock => {
                f.write_str("non-canonical alloc_tree leaf block contains zero extents")
            }
            Self::DuplicateTreeNode { block } => {
                write!(f, "duplicate alloc_tree node block {}", block.get())
            }
            Self::TreeNodeMarkedFree { block } => write!(
                f,
                "live alloc_tree node block {} overlaps free extents",
                block.get()
            ),
            Self::NonCanonicalHole => {
                f.write_str("sparse hole BlkPtr in alloc_tree contains nonzero fields")
            }
            Self::LayoutMismatch => {
                f.write_str("pool layout does not match allocator bounds or device capacity")
            }
            Self::NoSpace {
                requested,
                available,
            } => write!(
                f,
                "insufficient free space: requested {requested} blocks, available {available}"
            ),
            Self::DoubleFree(ext) => write!(
                f,
                "double-free of extent [{}, +{})",
                ext.start_block.get(),
                ext.len_blocks
            ),
            Self::NotOnDiskFree(ext) => write!(
                f,
                "extent [{}, +{}) is not fully in on_disk_free",
                ext.start_block.get(),
                ext.len_blocks
            ),
            Self::AlreadyAllocatable(ext) => write!(
                f,
                "extent [{}, +{}) overlaps allocatable",
                ext.start_block.get(),
                ext.len_blocks
            ),
            Self::TreeTooDeep => {
                write!(
                    f,
                    "alloc_tree height exceeds maximum level {MAX_ALLOC_TREE_LEVEL}"
                )
            }
            Self::BlkPtr(err) => write!(f, "alloc_tree BlkPtr error: {err}"),
            Self::Codec(err) => write!(f, "alloc_tree codec error: {err}"),
            Self::Io(err) => write!(f, "alloc_tree block I/O error: {err}"),
        }
    }
}

impl core::error::Error for AllocError {}

impl From<BlkPtrError> for AllocError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<CodecError> for AllocError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<BlockIoError> for AllocError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

/// Encodes up to [`MAX_EXTENTS_PER_LEAF`] strictly sorted, non-overlapping,
/// non-adjacent extents into a canonical 4,096-byte `SKYUEX01` leaf block.
pub fn encode_alloc_leaf(extents: &[Extent]) -> Result<[u8; BLOCK_SIZE], AllocError> {
    if extents.len() > MAX_EXTENTS_PER_LEAF {
        return Err(AllocError::TooManyExtents(extents.len()));
    }

    let mut prev_end: Option<u64> = None;
    let mut out = [0u8; BLOCK_SIZE];
    out[LEAF_MAGIC_RANGE].copy_from_slice(&ALLOC_LEAF_MAGIC);
    out[LEAF_VERSION_RANGE].copy_from_slice(&ALLOC_LEAF_VERSION.to_le_bytes());
    out[LEAF_ENTRY_COUNT_RANGE].copy_from_slice(&(extents.len() as u32).to_le_bytes());
    // LEAF_RESERVED_RANGE and trailing slots are already zeroed.

    for (idx, ext) in extents.iter().enumerate() {
        if ext.len_blocks == 0 {
            return Err(AllocError::ZeroLength);
        }
        let end = ext.start_block.get().checked_add(ext.len_blocks).ok_or(
            AllocError::ExtentOverflow {
                start: ext.start_block,
                len: ext.len_blocks,
            },
        )?;
        if let Some(prev) = prev_end {
            if prev >= ext.start_block.get() {
                return Err(AllocError::ExtentsNotStrictlySorted {
                    prev_end: prev,
                    next_start: ext.start_block,
                });
            }
        }
        prev_end = Some(end);

        let off = ALLOC_LEAF_HEADER_LEN + idx * EXTENT_ENTRY_LEN;
        out[off..off + 8].copy_from_slice(&ext.start_block.get().to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&ext.len_blocks.to_le_bytes());
    }

    Ok(out)
}

/// Strictly decodes a 4,096-byte `SKYUEX01` leaf block.
///
/// Rejects bad magic, unsupported version, nonzero reserved bytes,
/// `entry_count > 254`, zero-length extents, `u64` overflow, unsorted,
/// overlapping, or adjacent extents, and nonzero trailing slots.
pub fn decode_alloc_leaf(block: &[u8; BLOCK_SIZE]) -> Result<Vec<Extent>, AllocError> {
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&block[LEAF_MAGIC_RANGE]);
    if magic != ALLOC_LEAF_MAGIC {
        return Err(AllocError::BadMagic(magic));
    }

    let version = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
    if version != ALLOC_LEAF_VERSION {
        return Err(AllocError::UnsupportedVersion(version));
    }

    let entry_count = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as usize;
    if entry_count > MAX_EXTENTS_PER_LEAF {
        return Err(AllocError::TooManyExtents(entry_count));
    }

    if block[LEAF_RESERVED_RANGE].iter().any(|&b| b != 0) {
        return Err(AllocError::InvalidReservedBytes);
    }

    let trailing_start = ALLOC_LEAF_HEADER_LEN + entry_count * EXTENT_ENTRY_LEN;
    if block[trailing_start..].iter().any(|&b| b != 0) {
        return Err(AllocError::NonZeroTrailingBytes);
    }

    let mut extents = Vec::with_capacity(entry_count);
    let mut prev_end: Option<u64> = None;

    for idx in 0..entry_count {
        let off = ALLOC_LEAF_HEADER_LEN + idx * EXTENT_ENTRY_LEN;
        let start = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
        let len = u64::from_le_bytes([
            block[off + 8],
            block[off + 9],
            block[off + 10],
            block[off + 11],
            block[off + 12],
            block[off + 13],
            block[off + 14],
            block[off + 15],
        ]);
        let ext = Extent::new(BlockId::new(start), len)?;
        let end = start + len;
        if let Some(prev) = prev_end {
            if prev >= start {
                return Err(AllocError::ExtentsNotStrictlySorted {
                    prev_end: prev,
                    next_start: ext.start_block,
                });
            }
        }
        prev_end = Some(end);
        extents.push(ext);
    }

    Ok(extents)
}

/// Maximum number of leaves addressable by a level-[`MAX_ALLOC_TREE_LEVEL`]
/// fan-out-64 `alloc_tree` (`64^4 = 16,777,216`).
const MAX_ALLOC_TREE_LEAVES: usize = BLKPTRS_PER_INDIRECT.pow(MAX_ALLOC_TREE_LEVEL as u32);

/// Computes the exact number of 4 KiB blocks (leaves + indirect nodes) required
/// for a fan-out-64 `alloc_tree` with `leaf_count` non-empty leaves.
fn tree_blocks_for_leaves(leaf_count: usize) -> Result<usize, AllocError> {
    if leaf_count == 0 {
        return Ok(0);
    }
    let mut level_nodes = leaf_count;
    let mut total = leaf_count;
    let mut level: u8 = 0;

    while level_nodes > 1 {
        level = level.checked_add(1).ok_or(AllocError::TreeTooDeep)?;
        if level > MAX_ALLOC_TREE_LEVEL {
            return Err(AllocError::TreeTooDeep);
        }
        level_nodes = level_nodes.div_ceil(BLKPTRS_PER_INDIRECT);
        total = total
            .checked_add(level_nodes)
            .ok_or(AllocError::TreeTooDeep)?;
    }

    Ok(total)
}

/// Computes the minimum number of 4 KiB blocks (leaves + indirect nodes)
/// required to persist `extent_count` extents in a fan-out-64 `alloc_tree`.
pub fn total_tree_blocks(extent_count: usize) -> Result<usize, AllocError> {
    if extent_count == 0 {
        return Ok(0);
    }
    tree_blocks_for_leaves(extent_count.div_ceil(MAX_EXTENTS_PER_LEAF))
}

/// Finds the unique non-empty leaf count `L` in
/// `[ceil(extent_count / 254), extent_count]` whose fan-out-64 tree uses
/// exactly `reserved_blocks` blocks, or `Ok(None)` if no such `L` exists.
fn find_leaf_count_for_blocks(
    extent_count: usize,
    reserved_blocks: usize,
) -> Result<Option<usize>, AllocError> {
    if extent_count == 0 {
        return Ok((reserved_blocks == 0).then_some(0));
    }
    let min_leaves = extent_count.div_ceil(MAX_EXTENTS_PER_LEAF);
    let min_blocks = tree_blocks_for_leaves(min_leaves)?;
    if reserved_blocks < min_blocks {
        return Ok(None);
    }
    if reserved_blocks == min_blocks {
        return Ok(Some(min_leaves));
    }

    // `tree_blocks_for_leaves(l)` is strictly increasing in `l` and always >= `l`.
    let mut lo = min_leaves;
    let mut hi = extent_count.min(reserved_blocks).min(MAX_ALLOC_TREE_LEAVES);
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let blocks = tree_blocks_for_leaves(mid)?;
        match blocks.cmp(&reserved_blocks) {
            core::cmp::Ordering::Equal => return Ok(Some(mid)),
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
    }
    Ok(None)
}

/// Returns the maximum number of 4 KiB blocks reachable by placing 1 extent per
/// leaf (capped at [`MAX_ALLOC_TREE_LEAVES`]).
fn max_tree_blocks_for_extents(extent_count: usize) -> Result<usize, AllocError> {
    tree_blocks_for_leaves(extent_count.min(MAX_ALLOC_TREE_LEAVES))
}

/// Partitions `extents` evenly across `leaf_count` non-empty slices, each of
/// length `1..=MAX_EXTENTS_PER_LEAF`.
fn partition_extents_across_leaves(extents: &[Extent], leaf_count: usize) -> Vec<&[Extent]> {
    debug_assert!(leaf_count >= 1);
    debug_assert!(leaf_count <= extents.len());
    let base = extents.len() / leaf_count;
    let rem = extents.len() % leaf_count;
    let mut leaves = Vec::with_capacity(leaf_count);
    let mut offset = 0usize;
    for i in 0..leaf_count {
        let len = base + usize::from(i < rem);
        debug_assert!((1..=MAX_EXTENTS_PER_LEAF).contains(&len));
        leaves.push(&extents[offset..offset + len]);
        offset += len;
    }
    debug_assert_eq!(offset, extents.len());
    leaves
}

/// In-memory SnapFS pool block allocator maintaining the two-set invariant
/// `allocatable ⊆ on_disk_free ⊆ [data_start, data_end)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolAllocator {
    data_start: BlockId,
    data_end: BlockId,
    on_disk_free: Vec<Extent>,
    allocatable: Vec<Extent>,
}

impl PoolAllocator {
    /// Creates an allocator for a freshly formatted pool where every block in
    /// `[layout.data_start(), layout.data_end())` is both `on_disk_free` and
    /// `allocatable`.
    pub fn new_empty_pool(layout: &PoolLayout) -> Self {
        let initial = alloc::vec![Extent {
            start_block: layout.data_start(),
            len_blocks: layout.data_blocks(),
        }];
        Self {
            data_start: layout.data_start(),
            data_end: layout.data_end(),
            on_disk_free: initial.clone(),
            allocatable: initial,
        }
    }

    /// Loads the free-extent list from an on-disk `alloc_tree` rooted at
    /// `alloc_tree_bp`, verifying `phys_blake3` on every block, data-region
    /// bounds, non-empty leaves, absence of duplicate node blocks or tree nodes
    /// overlapping the loaded free extents, and strict
    /// sorted/non-overlapping/non-adjacent ordering across all leaves.
    ///
    /// On success, initializes `allocatable = on_disk_free`.
    pub fn load_from_disk(
        layout: &PoolLayout,
        alloc_tree_bp: BlkPtr,
        io: &mut impl BlockIo,
    ) -> Result<Self, AllocError> {
        Self::load_from_disk_with_nodes(layout, alloc_tree_bp, io).map(|(alloc, _)| alloc)
    }

    /// Like [`Self::load_from_disk`], also returning all non-hole `BlkPtr`s
    /// comprising the loaded `alloc_tree` so TXG commit can free them cleanly
    /// on the next overwrite without re-reading the tree.
    pub(crate) fn load_from_disk_with_nodes(
        layout: &PoolLayout,
        alloc_tree_bp: BlkPtr,
        io: &mut impl BlockIo,
    ) -> Result<(Self, Vec<BlkPtr>), AllocError> {
        if io.num_blocks() != layout.total_blocks() {
            return Err(AllocError::LayoutMismatch);
        }

        if alloc_tree_bp.is_hole() {
            if alloc_tree_bp != BlkPtr::hole() {
                return Err(AllocError::NonCanonicalHole);
            }
            return Ok((
                Self {
                    data_start: layout.data_start(),
                    data_end: layout.data_end(),
                    on_disk_free: Vec::new(),
                    allocatable: Vec::new(),
                },
                Vec::new(),
            ));
        }

        if alloc_tree_bp.level > MAX_ALLOC_TREE_LEVEL {
            return Err(AllocError::InvalidTreeLevel {
                expected: None,
                actual: alloc_tree_bp.level,
            });
        }

        let mut extents = Vec::new();
        let mut prev_end: Option<u64> = None;
        let mut visited_nodes = BTreeSet::new();
        let mut node_bps = Vec::new();
        load_tree_node(
            layout,
            &alloc_tree_bp,
            alloc_tree_bp.level,
            io,
            &mut extents,
            &mut prev_end,
            &mut visited_nodes,
            &mut node_bps,
        )?;

        for &node_blk in &visited_nodes {
            if set_contains_block(&extents, node_blk) {
                return Err(AllocError::TreeNodeMarkedFree { block: node_blk });
            }
        }

        Ok((
            Self {
                data_start: layout.data_start(),
                data_end: layout.data_end(),
                on_disk_free: extents.clone(),
                allocatable: extents,
            },
            node_bps,
        ))
    }

    /// Returns the inclusive start of the pool's data region.
    #[inline]
    pub const fn data_start(&self) -> BlockId {
        self.data_start
    }

    /// Returns the exclusive end of the pool's data region.
    #[inline]
    pub const fn data_end(&self) -> BlockId {
        self.data_end
    }

    /// Returns the sorted, coalesced `on_disk_free` extents.
    #[inline]
    pub fn on_disk_free_extents(&self) -> &[Extent] {
        &self.on_disk_free
    }

    /// Returns the sorted, coalesced `allocatable` extents.
    #[inline]
    pub fn allocatable_extents(&self) -> &[Extent] {
        &self.allocatable
    }

    /// Returns the total number of blocks in `on_disk_free`.
    #[inline]
    pub fn on_disk_free_blocks(&self) -> u64 {
        self.on_disk_free.iter().map(|e| e.len_blocks).sum()
    }

    /// Returns the total number of blocks in `allocatable`.
    #[inline]
    pub fn allocatable_blocks(&self) -> u64 {
        self.allocatable.iter().map(|e| e.len_blocks).sum()
    }

    /// Returns `true` if `block` is currently in `on_disk_free`.
    pub fn is_on_disk_free(&self, block: BlockId) -> bool {
        set_contains_block(&self.on_disk_free, block)
    }

    /// Returns `true` if `block` is currently in `allocatable`.
    pub fn is_allocatable(&self, block: BlockId) -> bool {
        set_contains_block(&self.allocatable, block)
    }

    /// Allocates `count` contiguous blocks using deterministic lowest-LBA
    /// first-fit, removing them from **both** `allocatable` and `on_disk_free`.
    pub fn allocate(&mut self, count: u64) -> Result<Extent, AllocError> {
        if count == 0 {
            return Err(AllocError::ZeroLength);
        }

        let Some(pos) = self.allocatable.iter().position(|e| e.len_blocks >= count) else {
            return Err(AllocError::NoSpace {
                requested: count,
                available: self.allocatable_blocks(),
            });
        };

        let start = self.allocatable[pos].start_block;
        let allocated = Extent {
            start_block: start,
            len_blocks: count,
        };
        remove_from_set(&mut self.allocatable, allocated);
        remove_from_set(&mut self.on_disk_free, allocated);
        Ok(allocated)
    }

    /// Allocates a single 4 KiB block using deterministic lowest-LBA first-fit.
    pub fn allocate_one(&mut self) -> Result<BlockId, AllocError> {
        self.allocate(1).map(|ext| ext.start_block)
    }

    /// Records `extent` as free in `on_disk_free` **only** (leaving it out of
    /// `allocatable` until [`Self::make_allocatable`] is called).
    ///
    /// Used by `FS11`/`FS12` for `DeferredFree` and `HeldForSend` blocks.
    /// Rejects out-of-range extents, zero-length/overflowing extents, and any
    /// overlap with `on_disk_free` (double-free).
    pub fn mark_on_disk_free(&mut self, extent: Extent) -> Result<(), AllocError> {
        extent.validate_in_bounds(self.data_start, self.data_end)?;
        if set_overlaps_extent(&self.on_disk_free, extent) {
            return Err(AllocError::DoubleFree(extent));
        }
        insert_and_coalesce(&mut self.on_disk_free, extent);
        Ok(())
    }

    /// Moves an already-`on_disk_free` extent into `allocatable`.
    ///
    /// Rejects out-of-range extents, blocks not fully contained in
    /// `on_disk_free`, and blocks already (partially or wholly) in `allocatable`.
    pub fn make_allocatable(&mut self, extent: Extent) -> Result<(), AllocError> {
        extent.validate_in_bounds(self.data_start, self.data_end)?;
        if !set_contains_extent(&self.on_disk_free, extent) {
            return Err(AllocError::NotOnDiskFree(extent));
        }
        if set_overlaps_extent(&self.allocatable, extent) {
            return Err(AllocError::AlreadyAllocatable(extent));
        }
        insert_and_coalesce(&mut self.allocatable, extent);
        Ok(())
    }

    /// Frees `extent` into **both** `on_disk_free` and `allocatable`
    /// atomically.
    ///
    /// Rejects out-of-range extents, zero-length/overflowing extents, and any
    /// overlap with `on_disk_free` (double-free).
    pub fn free_immediate(&mut self, extent: Extent) -> Result<(), AllocError> {
        extent.validate_in_bounds(self.data_start, self.data_end)?;
        if set_overlaps_extent(&self.on_disk_free, extent) {
            return Err(AllocError::DoubleFree(extent));
        }
        insert_and_coalesce(&mut self.on_disk_free, extent);
        insert_and_coalesce(&mut self.allocatable, extent);
        Ok(())
    }

    /// Allocates blocks for a new `alloc_tree` covering the current
    /// `on_disk_free` set, encodes and writes all leaves and indirect blocks,
    /// and returns `(new_root_bp, allocated_bps)`.
    ///
    /// Because allocating blocks removes them from `on_disk_free` (and may split
    /// an extent by at most `+1` when `allocatable ⊂ on_disk_free`), block
    /// reservation runs a bounded convergence loop until some non-empty leaf
    /// count `L` in `[ceil(E / 254), E]` has exact tree block count
    /// `reserved.len()` (balancing extents across non-full leaves across
    /// threshold cliffs such as `256` or `16,322` isolated extents). Residual
    /// shape gaps (`r = 2, 66, 67`, and analogous gaps at higher levels) remain
    /// if deferred/held blocks prevent both coalescing and stepping across the
    /// gap. On any `NoSpace`, encoding, or I/O error, both `on_disk_free` and
    /// `allocatable` are rolled back cleanly to their pre-call state.
    ///
    /// None of the returned `allocated_bps` remain in `on_disk_free` or
    /// `allocatable`. This function writes tree blocks via
    /// [`BlockIo::write_blocks`] without flushing; TXG commit (`FS11`) owns
    /// flush ordering (`tree blocks -> FLUSH -> uberblock -> FLUSH`) and
    /// block-reservation headroom policy.
    pub fn persist(
        &mut self,
        layout: &PoolLayout,
        txg: Txg,
        io: &mut impl BlockIo,
    ) -> Result<(BlkPtr, Vec<BlkPtr>), AllocError> {
        if layout.data_start() != self.data_start
            || layout.data_end() != self.data_end
            || io.num_blocks() != layout.total_blocks()
        {
            return Err(AllocError::LayoutMismatch);
        }

        let saved_on_disk_free = self.on_disk_free.clone();
        let saved_allocatable = self.allocatable.clone();

        match self.persist_inner(txg, io, &saved_on_disk_free, &saved_allocatable) {
            Ok(res) => Ok(res),
            Err(err) => {
                self.on_disk_free = saved_on_disk_free;
                self.allocatable = saved_allocatable;
                Err(err)
            }
        }
    }

    fn persist_inner(
        &mut self,
        txg: Txg,
        io: &mut impl BlockIo,
        saved_on_disk_free: &[Extent],
        saved_allocatable: &[Extent],
    ) -> Result<(BlkPtr, Vec<BlkPtr>), AllocError> {
        let (mut reserved, leaf_count) =
            self.allocate_for_persist(saved_on_disk_free, saved_allocatable)?;
        if self.on_disk_free.is_empty() {
            debug_assert!(reserved.is_empty());
            debug_assert_eq!(leaf_count, 0);
            return Ok((BlkPtr::hole(), Vec::new()));
        }

        // Assign lower LBAs to leaves and higher LBAs to indirect nodes.
        reserved.sort_unstable();
        let mut next_idx = 0usize;
        let mut writes: Vec<(BlockId, [u8; BLOCK_SIZE])> = Vec::with_capacity(reserved.len());
        let mut allocated_bps: Vec<BlkPtr> = Vec::with_capacity(reserved.len());
        let mut current_level_bps: Vec<BlkPtr> = Vec::with_capacity(leaf_count);

        for chunk in partition_extents_across_leaves(&self.on_disk_free, leaf_count) {
            let plain = encode_alloc_leaf(chunk)?;
            let encoded = encode_data_block(&plain, false);
            let blk = reserved[next_idx];
            next_idx += 1;
            let (bp, buf) = finalize_encoded_node(encoded, blk, txg, 0)?;
            writes.push((blk, buf));
            allocated_bps.push(bp);
            current_level_bps.push(bp);
        }

        let mut level: u8 = 0;
        while current_level_bps.len() > 1 {
            level = level.checked_add(1).ok_or(AllocError::TreeTooDeep)?;
            if level > MAX_ALLOC_TREE_LEVEL {
                return Err(AllocError::TreeTooDeep);
            }
            let mut next_level_bps =
                Vec::with_capacity(current_level_bps.len().div_ceil(BLKPTRS_PER_INDIRECT));
            for chunk in current_level_bps.chunks(BLKPTRS_PER_INDIRECT) {
                let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
                ptrs[..chunk.len()].copy_from_slice(chunk);
                let encoded = encode_indirect_block(&ptrs, false)?;
                let blk = reserved[next_idx];
                next_idx += 1;
                let (bp, buf) = finalize_encoded_node(encoded, blk, txg, level)?;
                writes.push((blk, buf));
                allocated_bps.push(bp);
                next_level_bps.push(bp);
            }
            current_level_bps = next_level_bps;
        }

        debug_assert_eq!(next_idx, reserved.len());
        let root_bp = current_level_bps[0];

        // Sanity invariant: none of the newly allocated tree blocks remain free.
        for bp in &allocated_bps {
            debug_assert!(!self.is_on_disk_free(bp.offset_blocks));
            debug_assert!(!self.is_allocatable(bp.offset_blocks));
        }

        for (blk, buf) in &writes {
            io.write_blocks(*blk, buf)?;
        }

        Ok((root_bp, allocated_bps))
    }

    fn allocate_for_persist(
        &mut self,
        saved_on_disk_free: &[Extent],
        saved_allocatable: &[Extent],
    ) -> Result<(Vec<BlockId>, usize), AllocError> {
        // Fast path: batched O(N) lowest-LBA cursor loop with single-pass
        // compaction (plus balanced leaf distribution across threshold cliffs).
        match self.converge_lowest_lba_batched() {
            Ok(res) => return Ok(res),
            Err(AllocError::NoSpace { .. }) => {}
            Err(err) => return Err(err),
        }

        // Boundary fallback 1: prefer allocations that preserve or increase the
        // extent count (delta_E >= 0) so we do not drop below a 254 / 254*64^k
        // leaf-count threshold after reserving multiple blocks.
        restore_from_slice(&mut self.on_disk_free, saved_on_disk_free);
        restore_from_slice(&mut self.allocatable, saved_allocatable);
        match self.converge_loop(ConvergeMode::PreferPreserve) {
            Ok(res) => return Ok(res),
            Err(AllocError::NoSpace { .. }) => {}
            Err(err) => return Err(err),
        }

        // Boundary fallback 2: prefer consuming exact 1-block free extents
        // (delta_E == -1) so we step below the threshold cleanly.
        restore_from_slice(&mut self.on_disk_free, saved_on_disk_free);
        restore_from_slice(&mut self.allocatable, saved_allocatable);
        match self.converge_loop(ConvergeMode::PreferCollapse) {
            Ok(res) => return Ok(res),
            Err(AllocError::NoSpace { .. }) => {}
            Err(err) => return Err(err),
        }

        restore_from_slice(&mut self.on_disk_free, saved_on_disk_free);
        restore_from_slice(&mut self.allocatable, saved_allocatable);
        let requested = total_tree_blocks(self.on_disk_free.len())? as u64;
        Err(AllocError::NoSpace {
            requested,
            available: self.allocatable_blocks(),
        })
    }

    /// Selects lowest-LBA blocks using monotone cursors into `self.allocatable`
    /// and `self.on_disk_free`, avoiding repeated O(N) `Vec::remove(0)` shifts
    /// on heavily fragmented pools, and compacts both vectors once at the end.
    fn converge_lowest_lba_batched(&mut self) -> Result<(Vec<BlockId>, usize), AllocError> {
        let e0 = self.on_disk_free.len();
        let mut e_delta: isize = 0;
        let mut reserved: Vec<BlockId> = Vec::new();
        let max_iters = total_tree_blocks(e0)?.saturating_mul(2).saturating_add(256);

        let mut alloc_idx = 0usize;
        let mut alloc_off = 0u64;
        let mut free_idx = 0usize;
        // Unconsumed tail [rem_start, rem_end) of `self.on_disk_free[free_idx]`
        // when `cur_loaded` is true. Because `reserved` is strictly ascending,
        // earlier blocks in the same extent have already been accounted for.
        let mut cur_loaded = false;
        let mut rem_start = 0u64;
        let mut rem_end = 0u64;

        let mut take_next =
            |allocatable: &[Extent], on_disk_free: &[Extent]| -> Option<(BlockId, isize)> {
                while alloc_idx < allocatable.len() {
                    let ext = allocatable[alloc_idx];
                    if alloc_off < ext.len_blocks {
                        let blk = ext.start_block.get() + alloc_off;
                        alloc_off += 1;
                        if alloc_off == ext.len_blocks {
                            alloc_idx += 1;
                            alloc_off = 0;
                        }

                        // Advance free_idx to the unique extent containing `blk`.
                        if !cur_loaded || blk >= rem_end {
                            while free_idx < on_disk_free.len() {
                                let f = on_disk_free[free_idx];
                                let f_start = f.start_block.get();
                                let f_end = f_start + f.len_blocks;
                                if blk < f_end {
                                    rem_start = f_start;
                                    rem_end = f_end;
                                    cur_loaded = true;
                                    break;
                                }
                                free_idx += 1;
                            }
                        }
                        debug_assert!(cur_loaded && rem_start <= blk && blk < rem_end);

                        let delta = if rem_start == blk && rem_end == blk + 1 {
                            rem_start = rem_end;
                            -1
                        } else if rem_start == blk {
                            rem_start = blk + 1;
                            0
                        } else if rem_end == blk + 1 {
                            rem_end = blk;
                            0
                        } else {
                            // Interior split: left half [rem_start, blk) stays behind;
                            // right half [blk + 1, rem_end) remains for later blocks.
                            rem_start = blk + 1;
                            1
                        };
                        return Some((BlockId::new(blk), delta));
                    }
                    alloc_idx += 1;
                    alloc_off = 0;
                }
                None
            };

        for _ in 0..max_iters {
            let e = (e0 as isize + e_delta) as usize;
            if let Some(leaf_count) = find_leaf_count_for_blocks(e, reserved.len())? {
                compact_remove_sorted_blocks(&mut self.allocatable, &reserved);
                compact_remove_sorted_blocks(&mut self.on_disk_free, &reserved);
                return Ok((reserved, leaf_count));
            }

            let min_blocks = total_tree_blocks(e)?;
            if reserved.len() < min_blocks {
                let Some((blk, delta)) = take_next(&self.allocatable, &self.on_disk_free) else {
                    return Err(AllocError::NoSpace {
                        requested: min_blocks as u64,
                        available: self.allocatable_blocks(),
                    });
                };
                reserved.push(blk);
                e_delta += delta;
                continue;
            }

            // Overshoot past `min_blocks`: compact once and delegate immediately
            // to the rare exact-shrink / gap-stepping loop on the real vectors
            // so exact-shrink priority is preserved.
            compact_remove_sorted_blocks(&mut self.allocatable, &reserved);
            compact_remove_sorted_blocks(&mut self.on_disk_free, &reserved);
            return self.finish_overshoot_loop(reserved, ConvergeMode::LowestLba);
        }

        Err(AllocError::NoSpace {
            requested: total_tree_blocks((e0 as isize + e_delta) as usize)? as u64,
            available: self.allocatable_blocks(),
        })
    }

    fn converge_loop(&mut self, mode: ConvergeMode) -> Result<(Vec<BlockId>, usize), AllocError> {
        self.finish_overshoot_loop(Vec::new(), mode)
    }

    fn finish_overshoot_loop(
        &mut self,
        mut reserved: Vec<BlockId>,
        mode: ConvergeMode,
    ) -> Result<(Vec<BlockId>, usize), AllocError> {
        let max_iters = total_tree_blocks(self.on_disk_free.len())?
            .saturating_mul(2)
            .saturating_add(256);

        for _ in 0..max_iters {
            let e = self.on_disk_free.len();
            if let Some(leaf_count) = find_leaf_count_for_blocks(e, reserved.len())? {
                return Ok((reserved, leaf_count));
            }

            let min_blocks = total_tree_blocks(e)?;
            if reserved.len() < min_blocks {
                let blk = self.allocate_step(mode)?;
                reserved.push(blk);
                continue;
            }

            // Overshoot: first check if returning one coalescing block
            // (delta_E <= 0) immediately lands on a valid tree block count.
            if let Some(pos) = self.find_exact_shrink_reserved(&reserved)? {
                let blk = reserved.remove(pos);
                self.free_immediate(Extent {
                    start_block: blk,
                    len_blocks: 1,
                })?;
                continue;
            }

            // Otherwise, if `reserved.len()` fell inside a fan-out gap (e.g.,
            // 2 between 1 and 3, or 66..=67 between 65 and 68), allocate one
            // more block so extents can be balanced across non-empty leaves.
            let max_blocks = max_tree_blocks_for_extents(e)?;
            if reserved.len() < max_blocks {
                let blk = self.allocate_step(mode)?;
                reserved.push(blk);
            } else if let Some(pos) = self.find_coalescing_reserved(&reserved) {
                let blk = reserved.remove(pos);
                self.free_immediate(Extent {
                    start_block: blk,
                    len_blocks: 1,
                })?;
            } else {
                return Err(AllocError::NoSpace {
                    requested: min_blocks as u64,
                    available: self.allocatable_blocks(),
                });
            }
        }

        Err(AllocError::NoSpace {
            requested: total_tree_blocks(self.on_disk_free.len())? as u64,
            available: self.allocatable_blocks(),
        })
    }

    fn allocate_step(&mut self, mode: ConvergeMode) -> Result<BlockId, AllocError> {
        match mode {
            ConvergeMode::LowestLba => self.allocate_one(),
            ConvergeMode::PreferPreserve => self.allocate_preferred(true),
            ConvergeMode::PreferCollapse => self.allocate_preferred(false),
        }
    }

    fn find_exact_shrink_reserved(
        &self,
        reserved: &[BlockId],
    ) -> Result<Option<usize>, AllocError> {
        let e = self.on_disk_free.len();
        let target_blocks = reserved.len().saturating_sub(1);
        for (idx, &blk) in reserved.iter().enumerate() {
            let delta = insertion_extent_delta(&self.on_disk_free, blk);
            if delta <= 0 {
                let e_after = (e as isize + delta as isize) as usize;
                if find_leaf_count_for_blocks(e_after, target_blocks)?.is_some() {
                    return Ok(Some(idx));
                }
            }
        }
        Ok(None)
    }

    fn allocate_preferred(&mut self, prefer_preserve: bool) -> Result<BlockId, AllocError> {
        let mut best: Option<(u8, BlockId)> = None;

        for ext in &self.allocatable {
            let start = ext.start_block;
            let last = BlockId::new(start.get() + ext.len_blocks - 1);
            let mut candidates = [start, last, start];
            let count = if ext.len_blocks == 1 {
                1
            } else if ext.len_blocks == 2 {
                2
            } else {
                candidates[2] = BlockId::new(start.get() + 1);
                3
            };

            for &blk in &candidates[..count] {
                let delta = removal_extent_delta(&self.on_disk_free, blk);
                let rank = if prefer_preserve {
                    match delta {
                        0 => 0,
                        1 => 1,
                        _ => 2,
                    }
                } else {
                    match delta {
                        -1 => 0,
                        0 => 1,
                        _ => 2,
                    }
                };
                let key = (rank, blk);
                if best.is_none_or(|cur| key < cur) {
                    best = Some(key);
                }
                if rank == 0 {
                    break;
                }
            }
            if matches!(best, Some((0, _))) {
                break;
            }
        }

        let Some((_, blk)) = best else {
            return Err(AllocError::NoSpace {
                requested: 1,
                available: 0,
            });
        };
        let target = Extent {
            start_block: blk,
            len_blocks: 1,
        };
        remove_from_set(&mut self.allocatable, target);
        remove_from_set(&mut self.on_disk_free, target);
        Ok(blk)
    }

    fn find_coalescing_reserved(&self, reserved: &[BlockId]) -> Option<usize> {
        let mut best: Option<(i8, usize)> = None;
        for (idx, &blk) in reserved.iter().enumerate() {
            let delta = insertion_extent_delta(&self.on_disk_free, blk);
            if delta <= 0 && best.is_none_or(|(d, _)| delta < d) {
                best = Some((delta, idx));
                if delta == -1 {
                    break;
                }
            }
        }
        best.map(|(_, idx)| idx)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ConvergeMode {
    LowestLba,
    PreferPreserve,
    PreferCollapse,
}

fn finalize_encoded_node(
    encoded: EncodedBlock,
    blk: BlockId,
    txg: Txg,
    level: u8,
) -> Result<(BlkPtr, [u8; BLOCK_SIZE]), AllocError> {
    match encoded {
        EncodedBlock::Hole => Err(AllocError::EmptyIndirectBlock),
        EncodedBlock::Stored {
            compression,
            phys_len_sectors,
            phys_bytes,
            phys_blake3,
            logical_blake3,
        } => {
            let bp = BlkPtr {
                offset_blocks: blk,
                birth_txg: txg,
                phys_len_sectors,
                compression,
                level,
                obj_type: ObjectType::AllocTree.as_u8(),
                phys_blake3,
                logical_blake3,
            };
            // Confirm canonical BlkPtr encoding.
            let mut tmp = [0u8; BLKPTR_LEN];
            bp.encode(&mut tmp)?;
            Ok((bp, phys_bytes))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn load_tree_node(
    layout: &PoolLayout,
    bp: &BlkPtr,
    expected_level: u8,
    io: &mut impl BlockIo,
    out_extents: &mut Vec<Extent>,
    prev_end: &mut Option<u64>,
    visited_nodes: &mut BTreeSet<BlockId>,
    node_bps: &mut Vec<BlkPtr>,
) -> Result<(), AllocError> {
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(AllocError::BlockPtrOutOfDataRegion {
            block: bp.offset_blocks,
        });
    }
    if bp.obj_type != ObjectType::AllocTree.as_u8() {
        return Err(AllocError::UnexpectedObjectType(bp.obj_type));
    }
    if bp.level != expected_level {
        return Err(AllocError::InvalidTreeLevel {
            expected: Some(expected_level),
            actual: bp.level,
        });
    }
    if !visited_nodes.insert(bp.offset_blocks) {
        return Err(AllocError::DuplicateTreeNode {
            block: bp.offset_blocks,
        });
    }
    node_bps.push(*bp);

    let mut raw = [0u8; BLOCK_SIZE];
    io.read_blocks(bp.offset_blocks, &mut raw)?;

    let mut plain = [0u8; BLOCK_SIZE];
    decode_from_io_block(&raw, bp, &mut plain)?;

    if expected_level == 0 {
        let leaf_extents = decode_alloc_leaf(&plain)?;
        if leaf_extents.is_empty() {
            return Err(AllocError::EmptyLeafBlock);
        }
        for ext in leaf_extents {
            let end = ext.validate_in_bounds(layout.data_start(), layout.data_end())?;
            if let Some(prev) = *prev_end {
                if prev >= ext.start_block.get() {
                    return Err(AllocError::ExtentsNotStrictlySorted {
                        prev_end: prev,
                        next_start: ext.start_block,
                    });
                }
            }
            *prev_end = Some(end);
            out_extents.push(ext);
        }
        return Ok(());
    }

    let mut any_child = false;
    for i in 0..BLKPTRS_PER_INDIRECT {
        let start = i * BLKPTR_LEN;
        let child = BlkPtr::decode_from_slice(&plain[start..start + BLKPTR_LEN])?;
        if child.is_hole() {
            if child != BlkPtr::hole() {
                return Err(AllocError::NonCanonicalHole);
            }
            continue;
        }
        any_child = true;
        load_tree_node(
            layout,
            &child,
            expected_level - 1,
            io,
            out_extents,
            prev_end,
            visited_nodes,
            node_bps,
        )?;
    }

    if !any_child {
        return Err(AllocError::EmptyIndirectBlock);
    }

    Ok(())
}

/// Returns the change in extent count caused by removing `block` (assumed
/// present in `set`).
fn removal_extent_delta(set: &[Extent], block: BlockId) -> i8 {
    let idx = set.partition_point(|e| e.start_block <= block);
    debug_assert!(idx > 0);
    let ext = set[idx - 1];
    debug_assert!(ext.contains_block(block));
    if ext.len_blocks == 1 {
        -1
    } else if block == ext.start_block || block.get() + 1 == ext.start_block.get() + ext.len_blocks
    {
        0
    } else {
        1
    }
}

/// Returns the change in extent count caused by inserting `block` (assumed
/// absent from `set`).
fn insertion_extent_delta(set: &[Extent], block: BlockId) -> i8 {
    let idx = set.partition_point(|e| e.start_block < block);
    let left_adj = idx > 0
        && set[idx - 1]
            .checked_end()
            .is_some_and(|end| end == block.get());
    let right_adj = idx < set.len()
        && block
            .get()
            .checked_add(1)
            .is_some_and(|next| next == set[idx].start_block.get());
    match (left_adj, right_adj) {
        (true, true) => -1,
        (true, false) | (false, true) => 0,
        (false, false) => 1,
    }
}

fn set_contains_block(set: &[Extent], block: BlockId) -> bool {
    let idx = set.partition_point(|e| e.start_block <= block);
    if idx == 0 {
        return false;
    }
    set[idx - 1].contains_block(block)
}

fn set_contains_extent(set: &[Extent], target: Extent) -> bool {
    let Some(target_end) = target.checked_end() else {
        return false;
    };
    let idx = set.partition_point(|e| e.start_block <= target.start_block);
    if idx == 0 {
        return false;
    }
    let ext = set[idx - 1];
    ext.checked_end().is_some_and(|end| end >= target_end)
}

fn set_overlaps_extent(set: &[Extent], target: Extent) -> bool {
    let Some(target_end) = target.checked_end() else {
        return false;
    };
    let idx = set.partition_point(|e| e.start_block < target.start_block);
    if idx > 0 {
        if let Some(prev_end) = set[idx - 1].checked_end() {
            if prev_end > target.start_block.get() {
                return true;
            }
        }
    }
    idx < set.len() && set[idx].start_block.get() < target_end
}

/// Inserts a validated non-overlapping extent into a sorted, coalesced set and
/// merges with adjacent neighbors on either or both sides.
fn insert_and_coalesce(set: &mut Vec<Extent>, target: Extent) {
    let target_start = target.start_block.get();
    let target_end = target_start + target.len_blocks;
    let idx = set.partition_point(|e| e.start_block.get() < target_start);

    let merge_left =
        idx > 0 && set[idx - 1].start_block.get() + set[idx - 1].len_blocks == target_start;
    let merge_right = idx < set.len() && set[idx].start_block.get() == target_end;

    match (merge_left, merge_right) {
        (true, true) => {
            let right_len = set.remove(idx).len_blocks;
            set[idx - 1].len_blocks += target.len_blocks + right_len;
        }
        (true, false) => {
            set[idx - 1].len_blocks += target.len_blocks;
        }
        (false, true) => {
            set[idx].start_block = target.start_block;
            set[idx].len_blocks += target.len_blocks;
        }
        (false, false) => {
            set.insert(idx, target);
        }
    }
}

/// Removes `target` (assumed fully contained in `set`) while maintaining sorted,
/// non-overlapping, non-adjacent invariants.
fn remove_from_set(set: &mut Vec<Extent>, target: Extent) {
    let target_start = target.start_block.get();
    let target_end = target_start + target.len_blocks;
    let idx = set.partition_point(|e| e.start_block.get() <= target_start);
    debug_assert!(idx > 0);
    let pos = idx - 1;
    let ext = set[pos];
    let ext_start = ext.start_block.get();
    let ext_end = ext_start + ext.len_blocks;
    debug_assert!(ext_start <= target_start && target_end <= ext_end);

    if ext_start == target_start && ext_end == target_end {
        set.remove(pos);
    } else if ext_start == target_start {
        set[pos] = Extent {
            start_block: BlockId::new(target_end),
            len_blocks: ext_end - target_end,
        };
    } else if ext_end == target_end {
        set[pos].len_blocks = target_start - ext_start;
    } else {
        set[pos].len_blocks = target_start - ext_start;
        set.insert(
            pos + 1,
            Extent {
                start_block: BlockId::new(target_end),
                len_blocks: ext_end - target_end,
            },
        );
    }
}

/// Restores `dst` from `src` while reusing `dst`'s existing allocation.
#[inline]
fn restore_from_slice(dst: &mut Vec<Extent>, src: &[Extent]) {
    dst.clear();
    dst.extend_from_slice(src);
}

/// Removes a strictly sorted slice of single blocks (all assumed present in
/// `set`) in a single O(set.len() + removed.len()) pass while preserving
/// sorted, non-overlapping, non-adjacent invariants.
fn compact_remove_sorted_blocks(set: &mut Vec<Extent>, removed: &[BlockId]) {
    if removed.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(set.len());
    let mut r_idx = 0usize;
    for &ext in set.iter() {
        let mut cur = ext.start_block.get();
        let end = cur + ext.len_blocks;
        while r_idx < removed.len() {
            let b = removed[r_idx].get();
            if b >= end {
                break;
            }
            debug_assert!(b >= cur);
            if b > cur {
                out.push(Extent {
                    start_block: BlockId::new(cur),
                    len_blocks: b - cur,
                });
            }
            cur = b + 1;
            r_idx += 1;
        }
        if cur < end {
            out.push(Extent {
                start_block: BlockId::new(cur),
                len_blocks: end - cur,
            });
        }
    }
    debug_assert_eq!(r_idx, removed.len());
    *set = out;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Compression;
    use alloc::vec;

    struct MemBlockDev {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        fail_write_at: Option<usize>,
        writes: usize,
    }

    impl MemBlockDev {
        fn new(total_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                fail_write_at: None,
                writes: 0,
            }
        }
    }

    impl BlockIo for MemBlockDev {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = crate::block_io::validate_block_range(self.num_blocks(), start, buf.len())?;
            for i in 0..count as usize {
                let off = i * BLOCK_SIZE;
                buf[off..off + BLOCK_SIZE].copy_from_slice(&self.blocks[start.get() as usize + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = crate::block_io::validate_block_range(self.num_blocks(), start, buf.len())?;
            if self.fail_write_at == Some(self.writes) {
                self.writes += 1;
                return Err(BlockIoError::IoError);
            }
            self.writes += 1;
            for i in 0..count as usize {
                let off = i * BLOCK_SIZE;
                self.blocks[start.get() as usize + i].copy_from_slice(&buf[off..off + BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    fn test_layout(data_blocks: u64) -> PoolLayout {
        let log_blocks = 8u64;
        let total = 32 + log_blocks + data_blocks + 32;
        PoolLayout::new(total, log_blocks).unwrap()
    }

    fn assert_invariants(alloc: &PoolAllocator) {
        let ds = alloc.data_start().get();
        let de = alloc.data_end().get();

        for set in [alloc.on_disk_free_extents(), alloc.allocatable_extents()] {
            let mut prev_end: Option<u64> = None;
            for ext in set {
                assert!(ext.len_blocks >= 1);
                let start = ext.start_block.get();
                let end = ext.checked_end().unwrap();
                assert!(start >= ds && end <= de);
                if let Some(p) = prev_end {
                    assert!(
                        p < start,
                        "not strictly sorted/non-adjacent: {p} >= {start}"
                    );
                }
                prev_end = Some(end);
            }
        }

        // allocatable ⊆ on_disk_free
        for ext in alloc.allocatable_extents() {
            assert!(set_contains_extent(alloc.on_disk_free_extents(), *ext));
        }
    }

    #[test]
    fn leaf_round_trip_empty_and_full() {
        let empty = encode_alloc_leaf(&[]).unwrap();
        assert_eq!(&empty[0..8], b"SKYUEX01");
        assert_eq!(decode_alloc_leaf(&empty).unwrap(), vec![]);

        let full: Vec<Extent> = (0..MAX_EXTENTS_PER_LEAF)
            .map(|i| Extent::new(BlockId::new(100 + (i as u64) * 3), 2).unwrap())
            .collect();
        let encoded = encode_alloc_leaf(&full).unwrap();
        assert_eq!(decode_alloc_leaf(&encoded).unwrap(), full);

        let mut too_many = full;
        too_many.push(Extent::new(BlockId::new(5000), 1).unwrap());
        assert_eq!(
            encode_alloc_leaf(&too_many),
            Err(AllocError::TooManyExtents(MAX_EXTENTS_PER_LEAF + 1))
        );
    }

    #[test]
    fn leaf_rejects_invalid_headers_and_extents() {
        let base = [Extent::new(BlockId::new(40), 5).unwrap()];
        let valid = encode_alloc_leaf(&base).unwrap();

        // Bad magic
        let mut bad = valid;
        bad[0] = b'X';
        assert_eq!(
            decode_alloc_leaf(&bad),
            Err(AllocError::BadMagic(*b"XKYUEX01"))
        );

        // Bad version
        let mut bad = valid;
        bad[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            decode_alloc_leaf(&bad),
            Err(AllocError::UnsupportedVersion(2))
        );

        // entry_count > 254
        let mut bad = valid;
        bad[12..16].copy_from_slice(&255u32.to_le_bytes());
        assert_eq!(
            decode_alloc_leaf(&bad),
            Err(AllocError::TooManyExtents(255))
        );

        // Nonzero reserved byte (every offset in 16..32)
        for off in 16..32 {
            let mut bad = valid;
            bad[off] = 1;
            assert_eq!(
                decode_alloc_leaf(&bad),
                Err(AllocError::InvalidReservedBytes)
            );
        }

        // Nonzero trailing slot byte
        let mut bad = valid;
        bad[ALLOC_LEAF_HEADER_LEN + EXTENT_ENTRY_LEN] = 0x42;
        assert_eq!(
            decode_alloc_leaf(&bad),
            Err(AllocError::NonZeroTrailingBytes)
        );

        // Zero-length extent (decode & encode)
        let mut bad = valid;
        bad[ALLOC_LEAF_HEADER_LEN + 8..ALLOC_LEAF_HEADER_LEN + 16]
            .copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_alloc_leaf(&bad), Err(AllocError::ZeroLength));
        assert_eq!(
            encode_alloc_leaf(&[Extent {
                start_block: BlockId::new(40),
                len_blocks: 0
            }]),
            Err(AllocError::ZeroLength)
        );

        // Overflowing extent (decode & encode)
        let mut bad = valid;
        bad[ALLOC_LEAF_HEADER_LEN..ALLOC_LEAF_HEADER_LEN + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        bad[ALLOC_LEAF_HEADER_LEN + 8..ALLOC_LEAF_HEADER_LEN + 16]
            .copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            decode_alloc_leaf(&bad),
            Err(AllocError::ExtentOverflow {
                start: BlockId::new(u64::MAX),
                len: 2
            })
        );
        assert_eq!(
            encode_alloc_leaf(&[Extent {
                start_block: BlockId::new(u64::MAX),
                len_blocks: 2
            }]),
            Err(AllocError::ExtentOverflow {
                start: BlockId::new(u64::MAX),
                len: 2
            })
        );

        // Unsorted, overlapping, and adjacent extents (encode & decode)
        let invalid_pairs = [
            // Unsorted
            (
                Extent::new(BlockId::new(100), 2).unwrap(),
                Extent::new(BlockId::new(50), 2).unwrap(),
                102,
                50,
            ),
            // Overlapping
            (
                Extent::new(BlockId::new(50), 10).unwrap(),
                Extent::new(BlockId::new(55), 5).unwrap(),
                60,
                55,
            ),
            // Adjacent
            (
                Extent::new(BlockId::new(50), 10).unwrap(),
                Extent::new(BlockId::new(60), 5).unwrap(),
                60,
                60,
            ),
        ];
        for (a, b, prev_end, next_start) in invalid_pairs {
            assert_eq!(
                encode_alloc_leaf(&[a, b]),
                Err(AllocError::ExtentsNotStrictlySorted {
                    prev_end,
                    next_start: BlockId::new(next_start),
                })
            );
            let mut raw = [0u8; BLOCK_SIZE];
            raw[0..8].copy_from_slice(&ALLOC_LEAF_MAGIC);
            raw[8..12].copy_from_slice(&ALLOC_LEAF_VERSION.to_le_bytes());
            raw[12..16].copy_from_slice(&2u32.to_le_bytes());
            raw[32..40].copy_from_slice(&a.start_block.get().to_le_bytes());
            raw[40..48].copy_from_slice(&a.len_blocks.to_le_bytes());
            raw[48..56].copy_from_slice(&b.start_block.get().to_le_bytes());
            raw[56..64].copy_from_slice(&b.len_blocks.to_le_bytes());
            assert_eq!(
                decode_alloc_leaf(&raw),
                Err(AllocError::ExtentsNotStrictlySorted {
                    prev_end,
                    next_start: BlockId::new(next_start),
                })
            );
        }
    }

    #[test]
    fn two_set_invariants_mark_make_and_free() {
        let layout = test_layout(64);
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        assert_invariants(&alloc);
        assert_eq!(alloc.on_disk_free_blocks(), 64);
        assert_eq!(alloc.allocatable_blocks(), 64);

        // Allocate first 4 blocks (lowest-LBA first-fit).
        let e1 = alloc.allocate(4).unwrap();
        assert_eq!(e1, Extent::new(ds, 4).unwrap());
        let b4 = alloc.allocate_one().unwrap();
        assert_eq!(b4, ds.checked_add(4).unwrap());
        assert_eq!(alloc.on_disk_free_blocks(), 59);
        assert_eq!(alloc.allocatable_blocks(), 59);

        // Mark [ds+1, ds+3) on_disk_free ONLY (deferred-free semantics).
        let deferred = Extent::new(ds.checked_add(1).unwrap(), 2).unwrap();
        alloc.mark_on_disk_free(deferred).unwrap();
        assert_invariants(&alloc);
        assert_eq!(alloc.on_disk_free_blocks(), 61);
        assert_eq!(alloc.allocatable_blocks(), 59);
        assert!(alloc.is_on_disk_free(ds.checked_add(1).unwrap()));
        assert!(!alloc.is_allocatable(ds.checked_add(1).unwrap()));

        // Double-free into on_disk_free rejected.
        assert_eq!(
            alloc.mark_on_disk_free(deferred),
            Err(AllocError::DoubleFree(deferred))
        );
        assert_eq!(
            alloc.free_immediate(Extent::new(ds.checked_add(2).unwrap(), 1).unwrap()),
            Err(AllocError::DoubleFree(
                Extent::new(ds.checked_add(2).unwrap(), 1).unwrap()
            ))
        );

        // Out-of-range rejected.
        let before_data = Extent::new(BlockId::new(ds.get() - 1), 1).unwrap();
        assert!(matches!(
            alloc.mark_on_disk_free(before_data),
            Err(AllocError::OutOfDataRegion { .. })
        ));
        let past_data = Extent::new(layout.data_end(), 1).unwrap();
        assert!(matches!(
            alloc.free_immediate(past_data),
            Err(AllocError::OutOfDataRegion { .. })
        ));

        // make_allocatable rejects blocks not in on_disk_free or already allocatable.
        let live_ext = Extent::new(ds, 1).unwrap();
        assert_eq!(
            alloc.make_allocatable(live_ext),
            Err(AllocError::NotOnDiskFree(live_ext))
        );
        let already_alloc = Extent::new(ds.checked_add(10).unwrap(), 2).unwrap();
        assert_eq!(
            alloc.make_allocatable(already_alloc),
            Err(AllocError::AlreadyAllocatable(already_alloc))
        );
        // Partially live range [ds, ds+2) rejected as NotOnDiskFree.
        let partial = Extent::new(ds, 2).unwrap();
        assert_eq!(
            alloc.make_allocatable(partial),
            Err(AllocError::NotOnDiskFree(partial))
        );

        // Move deferred range into allocatable.
        alloc.make_allocatable(deferred).unwrap();
        assert_invariants(&alloc);
        assert_eq!(alloc.allocatable_blocks(), 61);
        assert!(alloc.is_allocatable(ds.checked_add(1).unwrap()));

        // Next allocate picks lowest LBA (ds+1).
        let reused = alloc.allocate(2).unwrap();
        assert_eq!(reused, deferred);

        // free_immediate restores both sets and coalesces.
        alloc.free_immediate(Extent::new(ds, 5).unwrap()).unwrap();
        assert_invariants(&alloc);
        assert_eq!(alloc.on_disk_free_extents().len(), 1);
        assert_eq!(alloc.allocatable_extents().len(), 1);
        assert_eq!(alloc.on_disk_free_blocks(), 64);
        assert_eq!(alloc.allocatable_blocks(), 64);
    }

    #[test]
    fn allocate_splits_on_disk_free_when_allocatable_is_subset() {
        let layout = test_layout(64);
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        // Drain all blocks, mark [ds, ds+10) on_disk_free, make [ds+3, ds+6) allocatable.
        alloc.allocate(64).unwrap();
        alloc
            .mark_on_disk_free(Extent::new(ds, 10).unwrap())
            .unwrap();
        alloc
            .make_allocatable(Extent::new(ds.checked_add(3).unwrap(), 3).unwrap())
            .unwrap();
        assert_eq!(alloc.on_disk_free_extents().len(), 1);

        // Allocating ds+4 via 2 blocks leaves [ds, ds+3) and [ds+5, ds+10) in on_disk_free.
        let got = alloc.allocate(2).unwrap();
        assert_eq!(got, Extent::new(ds.checked_add(3).unwrap(), 2).unwrap());
        assert_invariants(&alloc);
        assert_eq!(
            alloc.on_disk_free_extents(),
            &[
                Extent::new(ds, 3).unwrap(),
                Extent::new(ds.checked_add(5).unwrap(), 5).unwrap(),
            ]
        );
    }

    #[test]
    fn multilevel_persist_and_load_fragmented_checkerboard() {
        // 800 blocks in checkerboard -> 400 free 1-block extents -> 2 leaves + 1 indirect (level 1).
        let layout = test_layout(800);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        // Allocate everything, then free every even block to form 400 isolated extents.
        alloc.allocate(800).unwrap();
        for i in (0..800u64).step_by(2) {
            alloc
                .free_immediate(Extent::new(ds.checked_add(i).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), 400);
        assert_eq!(total_tree_blocks(400).unwrap(), 3);

        let (root_bp, allocated_bps) = alloc.persist(&layout, Txg::new(7), &mut dev).unwrap();
        assert_eq!(root_bp.level, 1);
        assert_eq!(root_bp.obj_type, ObjectType::AllocTree.as_u8());
        assert_eq!(root_bp.birth_txg, Txg::new(7));
        assert_eq!(
            allocated_bps.len(),
            total_tree_blocks(alloc.on_disk_free_extents().len()).unwrap()
        );
        assert_invariants(&alloc);

        // None of allocated_bps may remain in on_disk_free or allocatable.
        for bp in &allocated_bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        // Round-trip from disk.
        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
        assert_eq!(loaded.allocatable_extents(), alloc.on_disk_free_extents());
        assert_invariants(&loaded);
    }

    #[test]
    fn persist_converges_on_255_extent_boundary() {
        // Case 1: [ds, ds+2) + 254 isolated 1-block extents -> 255 extents total.
        let layout = test_layout(600);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(600).unwrap();
        alloc.free_immediate(Extent::new(ds, 2).unwrap()).unwrap();
        for i in 0..254u64 {
            alloc
                .free_immediate(Extent::new(ds.checked_add(4 + i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), 255);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(1), &mut dev).unwrap();
        assert!(
            find_leaf_count_for_blocks(alloc.on_disk_free_extents().len(), bps.len())
                .unwrap()
                .is_some()
        );
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }
        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());

        // Case 2: 255 extents all of length 2.
        let layout2 = test_layout(800);
        let mut alloc2 = PoolAllocator::new_empty_pool(&layout2);
        let mut dev2 = MemBlockDev::new(layout2.total_blocks());
        let ds2 = layout2.data_start();
        alloc2.allocate(800).unwrap();
        for i in 0..255u64 {
            alloc2
                .free_immediate(Extent::new(ds2.checked_add(i * 3).unwrap(), 2).unwrap())
                .unwrap();
        }
        assert_eq!(alloc2.on_disk_free_extents().len(), 255);
        let (root2, bps2) = alloc2.persist(&layout2, Txg::new(2), &mut dev2).unwrap();
        assert!(
            find_leaf_count_for_blocks(alloc2.on_disk_free_extents().len(), bps2.len())
                .unwrap()
                .is_some()
        );
        assert_eq!(bps2.len(), 3);
        let loaded2 = PoolAllocator::load_from_disk(&layout2, root2, &mut dev2).unwrap();
        assert_eq!(
            loaded2.on_disk_free_extents(),
            alloc2.on_disk_free_extents()
        );
    }

    #[test]
    fn persist_empty_free_list_returns_hole() {
        let layout = test_layout(64);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        alloc.allocate(64).unwrap();

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(3), &mut dev).unwrap();
        assert_eq!(root_bp, BlkPtr::hole());
        assert!(bps.is_empty());
        assert_eq!(dev.writes, 0);

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_blocks(), 0);
        assert_eq!(loaded.allocatable_blocks(), 0);
    }

    #[test]
    fn persist_rolls_back_on_nospace_and_write_error() {
        // NoSpace rollback: 10 deferred-free blocks, 0 allocatable.
        let layout = test_layout(64);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();
        alloc.allocate(64).unwrap();
        alloc
            .mark_on_disk_free(Extent::new(ds, 10).unwrap())
            .unwrap();
        let before = alloc.clone();

        assert!(matches!(
            alloc.persist(&layout, Txg::new(4), &mut dev),
            Err(AllocError::NoSpace { .. })
        ));
        assert_eq!(alloc, before);
        assert_eq!(dev.writes, 0);

        // Unsolvable 255-extent boundary with only 2 allocatable blocks rolls back.
        let layout_b = test_layout(600);
        let mut dev_b = MemBlockDev::new(layout_b.total_blocks());
        let mut alloc_b = PoolAllocator::new_empty_pool(&layout_b);
        let ds_b = layout_b.data_start();
        alloc_b.allocate(600).unwrap();
        alloc_b
            .free_immediate(Extent::new(ds_b, 2).unwrap())
            .unwrap();
        for i in 0..254u64 {
            alloc_b
                .mark_on_disk_free(Extent::new(ds_b.checked_add(4 + i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        let before_b = alloc_b.clone();
        assert!(matches!(
            alloc_b.persist(&layout_b, Txg::new(5), &mut dev_b),
            Err(AllocError::NoSpace { .. })
        ));
        assert_eq!(alloc_b, before_b);

        // Write error rollback on multi-level tree (fail on 2nd write).
        let layout_w = test_layout(800);
        let mut dev_w = MemBlockDev::new(layout_w.total_blocks());
        let mut alloc_w = PoolAllocator::new_empty_pool(&layout_w);
        let ds_w = layout_w.data_start();
        alloc_w.allocate(800).unwrap();
        for i in (0..800u64).step_by(2) {
            alloc_w
                .free_immediate(Extent::new(ds_w.checked_add(i).unwrap(), 1).unwrap())
                .unwrap();
        }
        let before_w = alloc_w.clone();
        dev_w.fail_write_at = Some(1);
        assert_eq!(
            alloc_w.persist(&layout_w, Txg::new(6), &mut dev_w),
            Err(AllocError::Io(BlockIoError::IoError))
        );
        assert_eq!(alloc_w, before_w);
    }

    #[test]
    fn load_rejects_corrupt_out_of_range_and_cross_leaf_invalid_trees() {
        let layout = test_layout(128);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let ds = layout.data_start();

        // Corrupt phys_blake3
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let (root_bp, _) = alloc.persist(&layout, Txg::new(1), &mut dev).unwrap();
        dev.blocks[root_bp.offset_blocks.get() as usize][0] ^= 0xFF;
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, root_bp, &mut dev),
            Err(AllocError::Codec(CodecError::DigestMismatch))
        );

        // Non-canonical hole root
        let bad_hole = BlkPtr {
            birth_txg: Txg::new(1),
            ..BlkPtr::hole()
        };
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, bad_hole, &mut dev),
            Err(AllocError::NonCanonicalHole)
        );

        // Out-of-region extent inside a validly checksummed leaf
        let leaf_blk = ds.checked_add(10).unwrap();
        let bad_leaf = encode_alloc_leaf(&[Extent::new(layout.data_end(), 1).unwrap()]).unwrap();
        let enc = encode_data_block(&bad_leaf, true); // also exercises LZ4 decode path
        let (bad_bp, raw) = finalize_encoded_node(enc, leaf_blk, Txg::new(1), 0).unwrap();
        assert_eq!(bad_bp.compression, Compression::Lz4);
        dev.write_blocks(leaf_blk, &raw).unwrap();
        assert!(matches!(
            PoolAllocator::load_from_disk(&layout, bad_bp, &mut dev),
            Err(AllocError::OutOfDataRegion { .. })
        ));

        // Cross-leaf adjacent extents rejected
        let l0_blk = ds.checked_add(20).unwrap();
        let l1_blk = ds.checked_add(21).unwrap();
        let root_blk = ds.checked_add(22).unwrap();
        let leaf0 = encode_alloc_leaf(&[Extent::new(ds, 5).unwrap()]).unwrap();
        let leaf1 =
            encode_alloc_leaf(&[Extent::new(ds.checked_add(5).unwrap(), 5).unwrap()]).unwrap();
        let (bp0, buf0) =
            finalize_encoded_node(encode_data_block(&leaf0, false), l0_blk, Txg::new(1), 0)
                .unwrap();
        let (bp1, buf1) =
            finalize_encoded_node(encode_data_block(&leaf1, false), l1_blk, Txg::new(1), 0)
                .unwrap();
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = bp0;
        ptrs[1] = bp1;
        let (rbp, rbuf) = finalize_encoded_node(
            encode_indirect_block(&ptrs, false).unwrap(),
            root_blk,
            Txg::new(1),
            1,
        )
        .unwrap();
        dev.write_blocks(l0_blk, &buf0).unwrap();
        dev.write_blocks(l1_blk, &buf1).unwrap();
        dev.write_blocks(root_blk, &rbuf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, rbp, &mut dev),
            Err(AllocError::ExtentsNotStrictlySorted {
                prev_end: ds.get() + 5,
                next_start: ds.checked_add(5).unwrap(),
            })
        );

        // Wrong obj_type rejected
        let wrong_type = BlkPtr {
            obj_type: ObjectType::FileData.as_u8(),
            ..bad_bp
        };
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, wrong_type, &mut dev),
            Err(AllocError::UnexpectedObjectType(
                ObjectType::FileData.as_u8()
            ))
        );

        // BlkPtr outside data region rejected
        let oob_bp = BlkPtr {
            offset_blocks: BlockId::new(1),
            ..bad_bp
        };
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, oob_bp, &mut dev),
            Err(AllocError::BlockPtrOutOfDataRegion {
                block: BlockId::new(1)
            })
        );

        // Level > MAX_ALLOC_TREE_LEVEL rejected
        let too_deep = BlkPtr {
            level: MAX_ALLOC_TREE_LEVEL + 1,
            ..bad_bp
        };
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, too_deep, &mut dev),
            Err(AllocError::InvalidTreeLevel {
                expected: None,
                actual: MAX_ALLOC_TREE_LEVEL + 1
            })
        );
    }

    #[test]
    fn alloc_error_display_is_non_empty() {
        let errs = [
            AllocError::BadMagic(*b"XXXXXXXX"),
            AllocError::UnsupportedVersion(9),
            AllocError::InvalidReservedBytes,
            AllocError::TooManyExtents(300),
            AllocError::ZeroLength,
            AllocError::ExtentOverflow {
                start: BlockId::new(u64::MAX),
                len: 2,
            },
            AllocError::ExtentsNotStrictlySorted {
                prev_end: 10,
                next_start: BlockId::new(10),
            },
            AllocError::NonZeroTrailingBytes,
            AllocError::OutOfDataRegion {
                extent: Extent {
                    start_block: BlockId::new(1),
                    len_blocks: 2,
                },
                data_start: BlockId::new(40),
                data_end: BlockId::new(100),
            },
            AllocError::BlockPtrOutOfDataRegion {
                block: BlockId::new(5),
            },
            AllocError::UnexpectedObjectType(2),
            AllocError::InvalidTreeLevel {
                expected: Some(0),
                actual: 1,
            },
            AllocError::InvalidTreeLevel {
                expected: None,
                actual: 5,
            },
            AllocError::EmptyIndirectBlock,
            AllocError::EmptyLeafBlock,
            AllocError::DuplicateTreeNode {
                block: BlockId::new(42),
            },
            AllocError::TreeNodeMarkedFree {
                block: BlockId::new(43),
            },
            AllocError::NonCanonicalHole,
            AllocError::LayoutMismatch,
            AllocError::NoSpace {
                requested: 10,
                available: 2,
            },
            AllocError::DoubleFree(Extent {
                start_block: BlockId::new(40),
                len_blocks: 1,
            }),
            AllocError::NotOnDiskFree(Extent {
                start_block: BlockId::new(40),
                len_blocks: 1,
            }),
            AllocError::AlreadyAllocatable(Extent {
                start_block: BlockId::new(40),
                len_blocks: 1,
            }),
            AllocError::TreeTooDeep,
            AllocError::BlkPtr(BlkPtrError::InvalidReservedBytes),
            AllocError::Codec(CodecError::DigestMismatch),
            AllocError::Io(BlockIoError::IoError),
        ];
        for err in errs {
            let msg = alloc::format!("{err}");
            assert!(!msg.is_empty());
        }
    }

    struct SparseBlockDev {
        total_blocks: u64,
        blocks: alloc::collections::BTreeMap<u64, [u8; BLOCK_SIZE]>,
        fail_write_at: Option<usize>,
        writes: usize,
    }

    impl SparseBlockDev {
        fn new(total_blocks: u64) -> Self {
            Self {
                total_blocks,
                blocks: alloc::collections::BTreeMap::new(),
                fail_write_at: None,
                writes: 0,
            }
        }
    }

    impl BlockIo for SparseBlockDev {
        fn num_blocks(&self) -> u64 {
            self.total_blocks
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = crate::block_io::validate_block_range(self.num_blocks(), start, buf.len())?;
            for i in 0..count as usize {
                let off = i * BLOCK_SIZE;
                let key = start.get() + i as u64;
                match self.blocks.get(&key) {
                    Some(blk) => buf[off..off + BLOCK_SIZE].copy_from_slice(blk),
                    None => buf[off..off + BLOCK_SIZE].fill(0),
                }
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = crate::block_io::validate_block_range(self.num_blocks(), start, buf.len())?;
            if self.fail_write_at == Some(self.writes) {
                self.writes += 1;
                return Err(BlockIoError::IoError);
            }
            self.writes += 1;
            for i in 0..count as usize {
                let off = i * BLOCK_SIZE;
                let mut blk = [0u8; BLOCK_SIZE];
                blk.copy_from_slice(&buf[off..off + BLOCK_SIZE]);
                self.blocks.insert(start.get() + i as u64, blk);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    #[test]
    fn persist_converges_on_256_isolated_single_block_extents() {
        // 256 isolated 1-block extents have NO fixed point under maximal 254-extent
        // leaf packing: k=0,1 -> 3 blocks; k=2..=255 -> 1 block; k=256 -> 0 blocks.
        let layout = test_layout(600);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(600).unwrap();
        for i in 0..256u64 {
            alloc
                .free_immediate(Extent::new(ds.checked_add(i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), 256);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(9), &mut dev).unwrap();
        assert_eq!(root_bp.level, 1);
        assert_eq!(bps.len(), 3);
        // k=3 blocks allocated -> 253 extents remain, balanced as 127 + 126 across 2 leaves.
        assert_eq!(alloc.on_disk_free_extents().len(), 253);
        assert_invariants(&alloc);
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
        assert_eq!(loaded.allocatable_extents(), alloc.on_disk_free_extents());
    }

    #[test]
    fn balanced_leaf_partition_handles_fanout_boundary_16258() {
        let boundary = MAX_EXTENTS_PER_LEAF * BLKPTRS_PER_INDIRECT + 2; // 16,258
        assert_eq!(boundary, 16_258);

        // Gap values between L=64 (65 blocks) and L=65 (68 blocks) return None,
        // while 68 returns L=65 and balances 16,258 extents into non-empty leaves.
        assert_eq!(find_leaf_count_for_blocks(254, 2).unwrap(), None);
        assert_eq!(find_leaf_count_for_blocks(253, 3).unwrap(), Some(2));
        assert_eq!(find_leaf_count_for_blocks(boundary - 2, 66).unwrap(), None);
        assert_eq!(find_leaf_count_for_blocks(boundary - 2, 67).unwrap(), None);
        assert_eq!(
            find_leaf_count_for_blocks(boundary - 2, 68).unwrap(),
            Some(65)
        );
        assert_eq!(find_leaf_count_for_blocks(boundary, 68).unwrap(), Some(65));

        let synth: Vec<Extent> = (0..boundary)
            .map(|i| Extent::new(BlockId::new(100 + (i as u64) * 2), 1).unwrap())
            .collect();
        let leaves = partition_extents_across_leaves(&synth, 65);
        assert_eq!(leaves.len(), 65);
        let mut total = 0usize;
        for leaf in &leaves {
            assert!((1..=MAX_EXTENTS_PER_LEAF).contains(&leaf.len()));
            total += leaf.len();
        }
        assert_eq!(total, boundary);

        // End-to-end level-2 persist + load_from_disk on 16,258 isolated 1-block extents.
        let data_blocks = (boundary as u64) * 2 + 16;
        let layout = test_layout(data_blocks);
        let mut dev = SparseBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();
        alloc.allocate(data_blocks).unwrap();
        for i in 0..boundary as u64 {
            alloc
                .free_immediate(Extent::new(ds.checked_add(i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), boundary);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(11), &mut dev).unwrap();
        assert_eq!(root_bp.level, 1);
        assert_eq!(bps.len(), 65);
        assert_eq!(alloc.on_disk_free_extents().len(), boundary - 65);
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());

        // Also exercise an actual level-2 cliff where 65 leaves + 2 level-1 + 1 level-2 = 68 blocks.
        // Give the first extent 100 blocks so allocating 68 blocks keeps E == 16,258.
        let data_blocks_l2 = 101 + (boundary as u64 - 1) * 2 + 16;
        let layout_l2 = test_layout(data_blocks_l2);
        let mut dev_l2 = SparseBlockDev::new(layout_l2.total_blocks());
        let mut alloc_l2 = PoolAllocator::new_empty_pool(&layout_l2);
        let ds_l2 = layout_l2.data_start();
        alloc_l2.allocate(data_blocks_l2).unwrap();
        alloc_l2
            .free_immediate(Extent::new(ds_l2, 100).unwrap())
            .unwrap();
        for i in 0..(boundary as u64 - 1) {
            alloc_l2
                .free_immediate(Extent::new(ds_l2.checked_add(101 + i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc_l2.on_disk_free_extents().len(), boundary);
        let (root_l2, bps_l2) = alloc_l2
            .persist(&layout_l2, Txg::new(12), &mut dev_l2)
            .unwrap();
        assert_eq!(root_l2.level, 2);
        assert_eq!(bps_l2.len(), 68);
        assert_eq!(alloc_l2.on_disk_free_extents().len(), boundary);
        let loaded_l2 = PoolAllocator::load_from_disk(&layout_l2, root_l2, &mut dev_l2).unwrap();
        assert_eq!(
            loaded_l2.on_disk_free_extents(),
            alloc_l2.on_disk_free_extents()
        );
    }

    #[test]
    fn load_rejects_empty_leaf_self_overlap_and_duplicate_node() {
        let layout = test_layout(128);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let ds = layout.data_start();

        // (a) Non-hole root pointing to an empty SKYUEX01 leaf block.
        let empty_leaf_blk = ds.checked_add(1).unwrap();
        let empty_leaf = encode_alloc_leaf(&[]).unwrap();
        let (empty_bp, empty_buf) = finalize_encoded_node(
            encode_data_block(&empty_leaf, false),
            empty_leaf_blk,
            Txg::new(1),
            0,
        )
        .unwrap();
        dev.write_blocks(empty_leaf_blk, &empty_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, empty_bp, &mut dev),
            Err(AllocError::EmptyLeafBlock)
        );

        // (b) Leaf block marked free in its own extent list.
        let self_leaf_blk = ds.checked_add(5).unwrap();
        let self_leaf = encode_alloc_leaf(&[Extent::new(self_leaf_blk, 2).unwrap()]).unwrap();
        let (self_leaf_bp, self_leaf_buf) = finalize_encoded_node(
            encode_data_block(&self_leaf, false),
            self_leaf_blk,
            Txg::new(1),
            0,
        )
        .unwrap();
        dev.write_blocks(self_leaf_blk, &self_leaf_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, self_leaf_bp, &mut dev),
            Err(AllocError::TreeNodeMarkedFree {
                block: self_leaf_blk
            })
        );

        // (c) Indirect block marked free in a child leaf's extent list.
        let child_blk = ds.checked_add(10).unwrap();
        let ind_blk = ds.checked_add(11).unwrap();
        let child_leaf = encode_alloc_leaf(&[Extent::new(ind_blk, 1).unwrap()]).unwrap();
        let (child_bp, child_buf) = finalize_encoded_node(
            encode_data_block(&child_leaf, false),
            child_blk,
            Txg::new(1),
            0,
        )
        .unwrap();
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = child_bp;
        let (ind_bp, ind_buf) = finalize_encoded_node(
            encode_indirect_block(&ptrs, false).unwrap(),
            ind_blk,
            Txg::new(1),
            1,
        )
        .unwrap();
        dev.write_blocks(child_blk, &child_buf).unwrap();
        dev.write_blocks(ind_blk, &ind_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, ind_bp, &mut dev),
            Err(AllocError::TreeNodeMarkedFree { block: ind_blk })
        );

        // (d) Duplicate leaf pointer inside an indirect block.
        let dup_leaf_blk = ds.checked_add(20).unwrap();
        let dup_ind_blk = ds.checked_add(21).unwrap();
        let dup_leaf =
            encode_alloc_leaf(&[Extent::new(ds.checked_add(30).unwrap(), 1).unwrap()]).unwrap();
        let (dup_leaf_bp, dup_leaf_buf) = finalize_encoded_node(
            encode_data_block(&dup_leaf, false),
            dup_leaf_blk,
            Txg::new(1),
            0,
        )
        .unwrap();
        let mut dup_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        dup_ptrs[0] = dup_leaf_bp;
        dup_ptrs[1] = dup_leaf_bp;
        let (dup_ind_bp, dup_ind_buf) = finalize_encoded_node(
            encode_indirect_block(&dup_ptrs, false).unwrap(),
            dup_ind_blk,
            Txg::new(1),
            1,
        )
        .unwrap();
        dev.write_blocks(dup_leaf_blk, &dup_leaf_buf).unwrap();
        dev.write_blocks(dup_ind_blk, &dup_ind_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, dup_ind_bp, &mut dev),
            Err(AllocError::DuplicateTreeNode {
                block: dup_leaf_blk
            })
        );

        // (e) Duplicate indirect pointer inside a level-2 root block.
        let dup_l1_blk = ds.checked_add(25).unwrap();
        let dup_l2_blk = ds.checked_add(26).unwrap();
        let mut l1_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_ptrs[0] = dup_leaf_bp;
        let (l1_bp, l1_buf) = finalize_encoded_node(
            encode_indirect_block(&l1_ptrs, false).unwrap(),
            dup_l1_blk,
            Txg::new(1),
            1,
        )
        .unwrap();
        let mut l2_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l2_ptrs[0] = l1_bp;
        l2_ptrs[1] = l1_bp;
        let (l2_bp, l2_buf) = finalize_encoded_node(
            encode_indirect_block(&l2_ptrs, false).unwrap(),
            dup_l2_blk,
            Txg::new(1),
            2,
        )
        .unwrap();
        dev.write_blocks(dup_l1_blk, &l1_buf).unwrap();
        dev.write_blocks(dup_l2_blk, &l2_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, l2_bp, &mut dev),
            Err(AllocError::DuplicateTreeNode { block: dup_l1_blk })
        );
    }

    #[test]
    fn persist_converges_on_16322_isolated_singles() {
        // 16,322 = 254 * 64 + 66: k=0..=65 -> min 68 blocks; k=66 -> E=16,256
        // hits the 66..=67 gap, stepping to k=68 (E=16,254, L=65, level 2).
        let count = MAX_EXTENTS_PER_LEAF * BLKPTRS_PER_INDIRECT + 66;
        assert_eq!(count, 16_322);
        let data_blocks = (count as u64) * 2 + 16;
        let layout = test_layout(data_blocks);
        let mut dev = SparseBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(data_blocks).unwrap();
        for i in 0..count as u64 {
            alloc
                .free_immediate(Extent::new(ds.checked_add(i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), count);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(13), &mut dev).unwrap();
        assert_eq!(root_bp.level, 2);
        assert_eq!(bps.len(), 68);
        assert_eq!(alloc.on_disk_free_extents().len(), count - 68);
        assert!(
            find_leaf_count_for_blocks(alloc.on_disk_free_extents().len(), bps.len())
                .unwrap()
                .is_some()
        );
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
    }

    #[test]
    fn persist_converges_on_254_deferred_plus_3_singles() {
        let layout = test_layout(600);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(600).unwrap();
        for i in 0..254u64 {
            alloc
                .mark_on_disk_free(Extent::new(ds.checked_add(i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        for i in 0..3u64 {
            alloc
                .free_immediate(Extent::new(ds.checked_add(520 + i * 2).unwrap(), 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), 257);
        assert_eq!(alloc.allocatable_blocks(), 3);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(14), &mut dev).unwrap();
        assert_eq!(root_bp.level, 1);
        assert_eq!(bps.len(), 3);
        assert_eq!(alloc.on_disk_free_extents().len(), 254);
        assert_eq!(alloc.allocatable_blocks(), 0);
        assert_invariants(&alloc);
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
    }

    #[test]
    fn load_and_persist_reject_invalid_children_and_layout_mismatch() {
        let layout = test_layout(128);
        let other_layout = test_layout(192);
        let mut dev = MemBlockDev::new(layout.total_blocks());
        let ds = layout.data_start();

        // LayoutMismatch on persist and load_from_disk.
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let before = alloc.clone();
        assert_eq!(
            alloc.persist(&other_layout, Txg::new(1), &mut dev),
            Err(AllocError::LayoutMismatch)
        );
        assert_eq!(alloc, before);
        assert_eq!(
            PoolAllocator::load_from_disk(&other_layout, BlkPtr::hole(), &mut dev),
            Err(AllocError::LayoutMismatch)
        );

        // Wrong child level (level-2 indirect pointing to a level-0 leaf).
        let leaf_blk = ds.checked_add(1).unwrap();
        let bad_parent_blk = ds.checked_add(2).unwrap();
        let leaf_plain =
            encode_alloc_leaf(&[Extent::new(ds.checked_add(10).unwrap(), 1).unwrap()]).unwrap();
        let (leaf_bp, leaf_buf) = finalize_encoded_node(
            encode_data_block(&leaf_plain, false),
            leaf_blk,
            Txg::new(1),
            0,
        )
        .unwrap();
        let mut bad_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        bad_ptrs[0] = leaf_bp;
        let (bad_parent_bp, bad_parent_buf) = finalize_encoded_node(
            encode_indirect_block(&bad_ptrs, false).unwrap(),
            bad_parent_blk,
            Txg::new(1),
            2,
        )
        .unwrap();
        dev.write_blocks(leaf_blk, &leaf_buf).unwrap();
        dev.write_blocks(bad_parent_blk, &bad_parent_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, bad_parent_bp, &mut dev),
            Err(AllocError::InvalidTreeLevel {
                expected: Some(1),
                actual: 0,
            })
        );

        // Non-canonical hole child inside an indirect block.
        let hole_parent_blk = ds.checked_add(3).unwrap();
        let bad_hole_child = BlkPtr {
            birth_txg: Txg::new(1),
            ..BlkPtr::hole()
        };
        let mut hole_parent_buf = [0u8; BLOCK_SIZE];
        hole_parent_buf[..BLKPTR_LEN].copy_from_slice(&bad_hole_child.to_bytes().unwrap());
        let hole_parent_bp = BlkPtr {
            offset_blocks: hole_parent_blk,
            birth_txg: Txg::new(1),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 1,
            obj_type: ObjectType::AllocTree.as_u8(),
            phys_blake3: crate::codec::phys_blake3_128(&hole_parent_buf),
            logical_blake3: [0u8; 16],
        };
        dev.write_blocks(hole_parent_blk, &hole_parent_buf).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, hole_parent_bp, &mut dev),
            Err(AllocError::NonCanonicalHole)
        );

        // All-hole indirect block encoded directly as raw zero bytes.
        let empty_ind_blk = ds.checked_add(4).unwrap();
        let all_zero = [0u8; BLOCK_SIZE];
        let empty_ind_bp = BlkPtr {
            offset_blocks: empty_ind_blk,
            birth_txg: Txg::new(1),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 1,
            obj_type: ObjectType::AllocTree.as_u8(),
            phys_blake3: crate::codec::phys_blake3_128(&all_zero),
            logical_blake3: [0u8; 16],
        };
        dev.write_blocks(empty_ind_blk, &all_zero).unwrap();
        assert_eq!(
            PoolAllocator::load_from_disk(&layout, empty_ind_bp, &mut dev),
            Err(AllocError::EmptyIndirectBlock)
        );
    }

    #[test]
    fn persist_50k_isolated_singles_scales_and_rolls_back() {
        const COUNT: usize = 50_000;
        let data_blocks = (COUNT as u64) * 2 + 16;
        let layout = test_layout(data_blocks);
        let mut dev = SparseBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(data_blocks).unwrap();
        // Build the 50k checkerboard directly in O(N) via ordered free_immediate
        // calls (appending at the end avoids O(N^2) test setup shifts).
        alloc.on_disk_free.reserve(COUNT);
        alloc.allocatable.reserve(COUNT);
        for i in 0..COUNT as u64 {
            let ext = Extent::new(ds.checked_add(i * 2).unwrap(), 1).unwrap();
            alloc.on_disk_free.push(ext);
            alloc.allocatable.push(ext);
        }
        assert_eq!(alloc.on_disk_free_extents().len(), COUNT);

        // Forced mid-write error must roll back all 50k extents exactly.
        let before = alloc.clone();
        dev.fail_write_at = Some(10);
        assert_eq!(
            alloc.persist(&layout, Txg::new(15), &mut dev),
            Err(AllocError::Io(BlockIoError::IoError))
        );
        assert_eq!(alloc.on_disk_free_extents(), before.on_disk_free_extents());
        assert_eq!(alloc.allocatable_extents(), before.allocatable_extents());

        // Succeed cleanly and round-trip from disk.
        dev.fail_write_at = None;
        let (root_bp, bps) = alloc.persist(&layout, Txg::new(16), &mut dev).unwrap();
        assert_eq!(root_bp.level, 2);
        assert!(
            find_leaf_count_for_blocks(alloc.on_disk_free_extents().len(), bps.len())
                .unwrap()
                .is_some()
        );
        for bp in &bps {
            assert!(!alloc.is_on_disk_free(bp.offset_blocks));
            assert!(!alloc.is_allocatable(bp.offset_blocks));
        }

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
        assert_eq!(loaded.allocatable_extents(), alloc.on_disk_free_extents());
    }

    #[test]
    fn persist_overshoot_prefers_exact_shrink_over_gap_step() {
        // Construct 255 free extents using allocatable ⊂ on_disk_free:
        //   ext[0] = [ds, ds+2)         (ds allocatable, ds+1 deferred -> taking ds gives delta = 0, returning ds gives delta = 0)
        //   ext[1] = [ds+3, ds+4)       (1 block, allocatable -> taking ds+3 drops E from 255 -> 254)
        //   ext[2] = [ds+5, ds+7)       (ds+5 allocatable, ds+6 deferred -> available if gap-stepping ran first)
        //   ext[3..255] = isolated 1-block on_disk_free (deferred, non-allocatable)
        // Taking [ds, ds+3] overshoots into reserved=2, E=254 (gap between 1 and 3 blocks).
        // Exact-shrink must return ds (leaving reserved=[ds+3], E=254 -> 1 single leaf block)
        // instead of allocating ds+5 to step across the gap to a 3-block level-1 tree.
        let data_blocks = 600u64;
        let layout = test_layout(data_blocks);
        let mut dev = SparseBlockDev::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let ds = layout.data_start();

        alloc.allocate(data_blocks).unwrap();
        // ext[0]: ds allocatable, ds+1 deferred
        alloc.free_immediate(Extent::new(ds, 1).unwrap()).unwrap();
        alloc
            .mark_on_disk_free(Extent::new(ds.checked_add(1).unwrap(), 1).unwrap())
            .unwrap();
        // ext[1]: ds+3 isolated allocatable
        alloc
            .free_immediate(Extent::new(ds.checked_add(3).unwrap(), 1).unwrap())
            .unwrap();
        // ext[2]: ds+5 allocatable, ds+6 deferred
        alloc
            .free_immediate(Extent::new(ds.checked_add(5).unwrap(), 1).unwrap())
            .unwrap();
        alloc
            .mark_on_disk_free(Extent::new(ds.checked_add(6).unwrap(), 1).unwrap())
            .unwrap();
        // ext[3..255]: isolated deferred 1-block extents
        for i in 3..255u64 {
            let start = ds.checked_add(8 + (i - 3) * 2).unwrap();
            alloc
                .mark_on_disk_free(Extent::new(start, 1).unwrap())
                .unwrap();
        }
        assert_eq!(alloc.on_disk_free_extents().len(), 255);
        assert_eq!(alloc.allocatable_blocks(), 3);

        let (root_bp, bps) = alloc.persist(&layout, Txg::new(1), &mut dev).unwrap();
        assert_eq!(bps.len(), 1, "expected exact shrink to a single leaf block");
        assert_eq!(root_bp.level, 0);
        assert_eq!(alloc.on_disk_free_extents().len(), 254);

        let loaded = PoolAllocator::load_from_disk(&layout, root_bp, &mut dev).unwrap();
        assert_eq!(loaded.on_disk_free_extents(), alloc.on_disk_free_extents());
    }
}
