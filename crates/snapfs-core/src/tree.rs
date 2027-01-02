//! Verified fan-out-64 object tree traversal (`docs/skyuos-design.md` §6.1).
//!
//! Every non-hole indirect and leaf block read through this module validates its
//! `BlkPtr` encoding, checks that `offset_blocks` lies inside the pool's CoW
//! data region, enforces expected tree `level` and `obj_type`, and verifies
//! `phys_blake3` on cache misses via [`decode_from_io_block`].
//!
//! ## Cache Coherency Invariant
//!
//! [`BlockCache`] binds every verified entry inserted by
//! [`read_verified_block`] to its [`BlockProvenance`] (`phys_blake3`,
//! `phys_len_sectors`, `compression`). Lookups with mismatched or missing
//! provenance are treated as cache misses and re-verified from disk, and
//! callers should still invalidate freed or reused blocks to reclaim cache
//! capacity promptly and avoid serving obsolete pointers that were not
//! invalidated after revocation.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::{BlockIo, ReadRequest};
use crate::cache::{BlockCache, BlockProvenance, CacheError};
use crate::codec::{decode_from_io_block, CodecError};
use crate::dnode::{max_blocks_for_nlevels, Dnode, DnodeError};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::PoolLayout;

/// Errors returned by verified tree traversal and block reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TreeError {
    /// Underlying [`BlockIo`] error.
    Io(BlockIoError),
    /// Block verification or decompression error.
    Codec(CodecError),
    /// Embedded or root [`BlkPtr`] validation/decode error.
    BlkPtr(BlkPtrError),
    /// [`Dnode`] validation error.
    Dnode(DnodeError),
    /// [`BlockCache`] error.
    Cache(CacheError),
    /// Encountered a non-hole block pointer with an unexpected tree level.
    UnexpectedLevel {
        /// Level required by the traversal depth.
        expected: u8,
        /// Actual level recorded in `bp.level`.
        found: u8,
    },
    /// Encountered a non-hole block pointer with an unexpected object type tag.
    UnexpectedObjectType {
        /// Object type tag required by the owning dnode.
        expected: u8,
        /// Actual tag recorded in `bp.obj_type`.
        found: u8,
    },
    /// Encountered a non-hole child block pointer whose `birth_txg` exceeded its parent's.
    ChildBirthTxgAfterParent {
        /// Parent block pointer's `birth_txg`.
        parent: Txg,
        /// Child block pointer's `birth_txg`.
        child: Txg,
    },
    /// Non-hole block pointer addressed a block outside `[data_start, data_end)`.
    OutOfDataRegion(BlockId),
    /// Attempted to traverse a free (`ObjectType::None`) dnode.
    FreeDnode,
    /// Internal traversal error indicating an invalid block index.
    InvalidBlockIndex,
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "tree block I/O error: {err}"),
            Self::Codec(err) => write!(f, "tree block decode error: {err}"),
            Self::BlkPtr(err) => write!(f, "tree BlkPtr error: {err}"),
            Self::Dnode(err) => write!(f, "tree dnode error: {err}"),
            Self::Cache(err) => write!(f, "tree block cache error: {err}"),
            Self::UnexpectedLevel { expected, found } => write!(
                f,
                "unexpected BlkPtr level: expected {expected}, found {found}"
            ),
            Self::UnexpectedObjectType { expected, found } => write!(
                f,
                "unexpected BlkPtr obj_type: expected {expected}, found {found}"
            ),
            Self::ChildBirthTxgAfterParent { parent, child } => write!(
                f,
                "child BlkPtr birth_txg {} exceeds parent birth_txg {}",
                child.get(),
                parent.get()
            ),
            Self::OutOfDataRegion(block) => {
                write!(f, "BlkPtr offset {} is outside data region", block.get())
            }
            Self::FreeDnode => f.write_str("cannot read from a free dnode"),
            Self::InvalidBlockIndex => f.write_str("invalid object block index"),
        }
    }
}

impl core::error::Error for TreeError {}

impl From<BlockIoError> for TreeError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<CodecError> for TreeError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<BlkPtrError> for TreeError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<DnodeError> for TreeError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<CacheError> for TreeError {
    #[inline]
    fn from(err: CacheError) -> Self {
        Self::Cache(err)
    }
}

/// Reads and verifies the 4 KiB logical block addressed by `bp` into `out`.
///
/// - Sparse hole pointers (`bp.is_hole()`) zero `out` without touching `io` or
///   `cache`.
/// - Validates `bp` encoding constraints and checks
///   `layout.is_data_block(bp.offset_blocks)` before any cache lookup or I/O.
/// - On a [`BlockCache`] hit matching [`BlockProvenance::from_blkptr`]`(bp)`,
///   copies the cached logical block into `out` without performing disk I/O.
///   Mismatched or missing provenance is treated as a cache miss.
/// - On a cache miss, reads from `io` into `scratch`, verifies `phys_blake3`
///   and decodes via [`decode_from_io_block`], and performs a best-effort clean
///   verified cache insert (`NeedsWriteback` and
///   `CacheFullAllPinned` are skipped so dirty blocks are never overwritten or
///   dropped).
pub fn read_verified_block<D: BlockIo>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    bp: &BlkPtr,
    out: &mut [u8; BLOCK_SIZE],
    scratch: &mut [u8; BLOCK_SIZE],
) -> Result<(), TreeError> {
    if bp.is_hole() {
        out.fill(0);
        return Ok(());
    }

    let mut bp_bytes = [0u8; BLKPTR_LEN];
    bp.encode(&mut bp_bytes)?;

    if !layout.is_data_block(bp.offset_blocks) {
        return Err(TreeError::OutOfDataRegion(bp.offset_blocks));
    }

    let provenance = BlockProvenance::from_blkptr(bp);
    if let Some(cached) = cache.get_verified(bp.offset_blocks, provenance) {
        out.copy_from_slice(cached);
        return Ok(());
    }

    io.read_blocks(bp.offset_blocks, scratch)?;
    decode_from_io_block(scratch, bp, out)?;

    match cache.insert_verified(bp.offset_blocks, out, provenance, None) {
        Ok(_) | Err(CacheError::NeedsWriteback(_)) | Err(CacheError::CacheFullAllPinned) => {}
        Err(err) => return Err(TreeError::Cache(err)),
    }

    Ok(())
}

/// Reads and verifies logical block `block_idx` from the object described by
/// `dnode` into `out`.
///
/// - Rejects free (`ObjectType::None`) and invalid dnodes.
/// - Returns all zeros if `dnode.root_bp.is_hole()`, if
///   `block_idx >= max_blocks_for_nlevels(dnode.nlevels)?`, or if any indirect
///   or leaf pointer along the path is a sparse hole.
/// - Traverses the fan-out-64 tree from `level = dnode.nlevels - 1` down to
///   `0`. For each indirect level (`level >= 1`), the child slot index is
///   `(block_idx >> (6 * (level - 1))) & 0x3F` (so `level = 1` indexes leaf
///   blocks `0..64` directly with shift `0`, `level = 2` shifts by `6`, etc.).
/// - Verifies `bp.level`, `bp.obj_type`, data-region membership, and
///   `phys_blake3` on every indirect and leaf block along the path.
pub fn read_object_block<D: BlockIo>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    block_idx: u64,
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), TreeError> {
    if dnode.is_free() {
        return Err(TreeError::FreeDnode);
    }
    dnode.validate()?;

    if dnode.root_bp.is_hole() {
        out.fill(0);
        return Ok(());
    }

    let span = max_blocks_for_nlevels(dnode.nlevels)?;
    if block_idx >= span {
        out.fill(0);
        return Ok(());
    }

    let expected_type = dnode.obj_type.as_u8();
    let mut bp = dnode.root_bp;
    let mut scratch = [0u8; BLOCK_SIZE];
    let mut indirect = [0u8; BLOCK_SIZE];

    for level in (0..dnode.nlevels).rev() {
        if bp.is_hole() {
            out.fill(0);
            return Ok(());
        }
        check_position(&bp, level, expected_type)?;

        if level == 0 {
            return read_verified_block(io, cache, layout, &bp, out, &mut scratch);
        }

        let parent_txg = bp.birth_txg;
        read_verified_block(io, cache, layout, &bp, &mut indirect, &mut scratch)?;
        let slot_idx = ((block_idx >> (6 * (level - 1) as u32)) & 0x3F) as usize;
        bp = child_pointer(&indirect, slot_idx, parent_txg)?;
    }

    Err(TreeError::InvalidBlockIndex)
}

/// Most blocks that [`prefetch_object_blocks`] reads from the device at once.
pub const MAX_PREFETCH_BLOCKS: usize = 32;

/// Reads blocks of an object into `cache`, with as few requests to the device as possible.
///
/// Takes just the first [`MAX_PREFETCH_BLOCKS`] of `blocks`, or fewer if the cache is small, and
/// returns the first block that it left out. Skips blocks that the cache has.
///
/// This is only a hint, so it reports no errors: a block that it could not read or verify is not in
/// the cache, and [`read_object_block`] then finds out why.
pub fn prefetch_object_blocks<D: BlockIo>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    blocks: Range<u64>,
) -> u64 {
    let limit = MAX_PREFETCH_BLOCKS.min(cache.capacity().div_ceil(4));
    let end = (blocks.end).min(blocks.start.saturating_add(limit as u64));
    // One block needs no batch.
    if end.saturating_sub(blocks.start) < 2 {
        return end;
    }
    let Ok(mut missing) = leaf_pointers(io, cache, layout, dnode, blocks.start..end) else {
        return end;
    };
    missing
        .retain(|bp| layout.is_data_block(bp.offset_blocks) && !cache.contains(bp.offset_blocks));
    missing.sort_unstable_by_key(|bp| bp.offset_blocks);
    if missing.len() < 2 {
        return end;
    }

    let mut data = Vec::new();
    if data.try_reserve_exact(missing.len() * BLOCK_SIZE).is_err() {
        return end;
    }
    data.resize(missing.len() * BLOCK_SIZE, 0);

    // Blocks that follow each other on the device need just one request.
    let mut reqs = Vec::new();
    let mut rest = data.as_mut_slice();
    for run in missing.chunk_by(|a, b| a.offset_blocks.get() + 1 == b.offset_blocks.get()) {
        let (buf, after) = rest.split_at_mut(run.len() * BLOCK_SIZE);
        rest = after;
        let start = run[0].offset_blocks;
        reqs.push(ReadRequest { start, buf });
    }
    if io.read_batch(&mut reqs).is_err() {
        return end;
    }

    let mut out = Box::new([0u8; BLOCK_SIZE]);
    let (stored, _) = data.as_chunks::<BLOCK_SIZE>();
    for (bp, stored) in missing.iter().zip(stored) {
        if decode_from_io_block(stored, bp, &mut out).is_ok() {
            let provenance = BlockProvenance::from_blkptr(bp);
            let _ = cache.insert_verified(bp.offset_blocks, &out, provenance, None);
        }
    }
    end
}

/// Returns the pointers to the blocks that [`read_object_block`] would have to read from the
/// device for `blocks`. Each of them is there once, in the order of the device.
///
/// What is below an indirect block that is missing too can't be known yet.
pub(crate) fn missing_blocks(
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    blocks: Range<u64>,
) -> Result<Vec<BlkPtr>, TreeError> {
    let mut missing = Vec::new();
    if dnode.is_free() {
        return Ok(missing);
    }
    dnode.validate()?;
    let expected_type = dnode.obj_type.as_u8();
    let end = (blocks.end).min(max_blocks_for_nlevels(dnode.nlevels)?);
    for block_idx in blocks.start..end {
        let mut bp = dnode.root_bp;
        for level in (0..dnode.nlevels).rev() {
            if bp.is_hole() {
                break;
            }
            check_position(&bp, level, expected_type)?;
            if !layout.is_data_block(bp.offset_blocks) {
                return Err(TreeError::OutOfDataRegion(bp.offset_blocks));
            }
            let provenance = BlockProvenance::from_blkptr(&bp);
            let Some(cached) = cache.get_verified(bp.offset_blocks, provenance) else {
                missing.push(bp);
                break;
            };
            if level > 0 {
                let slot_idx = ((block_idx >> (6 * u32::from(level - 1))) & 0x3F) as usize;
                bp = child_pointer(cached, slot_idx, bp.birth_txg)?;
            }
        }
    }
    missing.sort_unstable_by_key(|bp| bp.offset_blocks);
    missing.dedup_by_key(|bp| bp.offset_blocks);
    Ok(missing)
}

/// Returns the pointers to the data blocks among `blocks`, without holes.
fn leaf_pointers<D: BlockIo>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    blocks: Range<u64>,
) -> Result<Vec<BlkPtr>, TreeError> {
    dnode.validate()?;
    let expected_type = dnode.obj_type.as_u8();
    let end = (blocks.end).min(max_blocks_for_nlevels(dnode.nlevels)?);
    let mut pointers = Vec::new();
    // A tree of one level has just one data block.
    if dnode.is_free() || dnode.nlevels < 2 {
        return Ok(pointers);
    }

    let mut scratch = [0u8; BLOCK_SIZE];
    let mut indirect = [0u8; BLOCK_SIZE];
    let mut next = blocks.start;
    while next < end {
        // Blocks up to here have the same parent.
        let siblings_end = end.min((next | 0x3F) + 1);
        let mut bp = dnode.root_bp;
        for level in (1..dnode.nlevels).rev() {
            if bp.is_hole() {
                break;
            }
            check_position(&bp, level, expected_type)?;
            let parent_txg = bp.birth_txg;
            read_verified_block(io, cache, layout, &bp, &mut indirect, &mut scratch)?;
            if level > 1 {
                let slot_idx = ((next >> (6 * u32::from(level - 1))) & 0x3F) as usize;
                bp = child_pointer(&indirect, slot_idx, parent_txg)?;
                continue;
            }
            for block_idx in next..siblings_end {
                let leaf = child_pointer(&indirect, (block_idx & 0x3F) as usize, parent_txg)?;
                if !leaf.is_hole() {
                    check_position(&leaf, 0, expected_type)?;
                    pointers.push(leaf);
                }
            }
        }
        next = siblings_end;
    }
    Ok(pointers)
}

/// Returns the logical block index from which on an object has `max_blocks`
/// allocated blocks, or `0` if it does not have more than that.
///
/// Counts indirect blocks too, except that cutting the object there also
/// rewrites the ones above the cut. Holes cost nothing, however many there are.
/// `max_blocks` must be at least the height of a tree, or the result may be the
/// end of the object.
pub fn find_tail<D: BlockIo>(
    io: &mut D,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    max_blocks: u64,
) -> Result<u64, TreeError> {
    if dnode.is_free() {
        return Err(TreeError::FreeDnode);
    }
    dnode.validate()?;

    let expected_type = dnode.obj_type.as_u8();
    let mut scratch = [0u8; BLOCK_SIZE];
    let mut indirect = [0u8; BLOCK_SIZE];
    let mut left = max_blocks;
    // Subtrees that are still to be counted, the last one of the object on top.
    let mut todo = vec![(dnode.root_bp, dnode.nlevels - 1, 0u64)];
    while let Some((bp, level, first_block)) = todo.pop() {
        if bp.is_hole() {
            continue;
        }
        if left == 0 {
            return Ok(first_block + (1 << (6 * u32::from(level))));
        }
        left -= 1;
        check_position(&bp, level, expected_type)?;
        if level == 0 {
            continue;
        }
        read_verified_block(io, cache, layout, &bp, &mut indirect, &mut scratch)?;
        let child_span = 1u64 << (6 * u32::from(level - 1));
        for slot in 0..BLKPTRS_PER_INDIRECT {
            let child = child_pointer(&indirect, slot, bp.birth_txg)?;
            if !child.is_hole() {
                todo.push((child, level - 1, first_block + slot as u64 * child_span));
            }
        }
    }
    Ok(0)
}

fn check_position(bp: &BlkPtr, level: u8, expected_type: u8) -> Result<(), TreeError> {
    if bp.level != level {
        return Err(TreeError::UnexpectedLevel {
            expected: level,
            found: bp.level,
        });
    }
    if bp.obj_type != expected_type {
        return Err(TreeError::UnexpectedObjectType {
            expected: expected_type,
            found: bp.obj_type,
        });
    }
    Ok(())
}

/// Decodes one slot of an indirect block that was written in `parent_txg`.
fn child_pointer(
    indirect: &[u8; BLOCK_SIZE],
    slot: usize,
    parent_txg: Txg,
) -> Result<BlkPtr, TreeError> {
    let off = slot * BLKPTR_LEN;
    let slot_bytes: &[u8; BLKPTR_LEN] = indirect[off..off + BLKPTR_LEN]
        .try_into()
        .expect("BLOCK_SIZE is an exact multiple of BLKPTR_LEN");
    let bp = BlkPtr::decode(slot_bytes)?;
    if !bp.is_hole() && bp.birth_txg > parent_txg {
        return Err(TreeError::ChildBirthTxgAfterParent {
            parent: parent_txg,
            child: bp.birth_txg,
        });
    }
    Ok(bp)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::mem;

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::codec::{encode_data_block, encode_indirect_block, EncodedBlock};
    use crate::types::Txg;
    use crate::uberblock::{ObjectType, DEFAULT_LOG_BLOCKS};

    struct MemBlockIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        reads: u64,
        /// First block and number of blocks of every request.
        requests: Vec<(u64, u64)>,
    }

    impl MemBlockIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                reads: 0,
                requests: Vec::new(),
            }
        }

        fn write_stored(&mut self, block: BlockId, encoded: &EncodedBlock) {
            let io_blk = encoded.io_block().expect("expected stored block");
            self.blocks[block.get() as usize].copy_from_slice(io_blk);
        }
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            self.reads += count as u64;
            self.requests.push((start.get(), count as u64));
            let base = start.get() as usize;
            for i in 0..count {
                let dst = &mut buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                dst.copy_from_slice(&self.blocks[base + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                let src = &buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                self.blocks[base + i].copy_from_slice(src);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    fn make_layout() -> PoolLayout {
        PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 128 + 32, DEFAULT_LOG_BLOCKS).unwrap()
    }

    fn pattern_block(tag: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [tag; BLOCK_SIZE];
        buf[0] = tag.wrapping_add(1);
        buf[BLOCK_SIZE - 1] = tag.wrapping_add(2);
        buf
    }

    fn store_leaf(
        io: &mut MemBlockIo,
        block: BlockId,
        obj_type: ObjectType,
        plain: &[u8; BLOCK_SIZE],
        try_lz4: bool,
    ) -> BlkPtr {
        let encoded = encode_data_block(plain, try_lz4);
        match encoded {
            EncodedBlock::Hole => BlkPtr::hole(),
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } => {
                io.write_stored(block, &encoded);
                BlkPtr {
                    offset_blocks: block,
                    birth_txg: Txg::new(10),
                    phys_len_sectors,
                    compression,
                    level: 0,
                    obj_type: obj_type.as_u8(),
                    phys_blake3,
                    logical_blake3,
                }
            }
        }
    }

    fn store_indirect(
        io: &mut MemBlockIo,
        block: BlockId,
        level: u8,
        obj_type: ObjectType,
        ptrs: &[BlkPtr; BLKPTRS_PER_INDIRECT],
        try_lz4: bool,
    ) -> BlkPtr {
        let encoded = encode_indirect_block(ptrs, try_lz4).unwrap();
        match encoded {
            EncodedBlock::Hole => BlkPtr::hole(),
            EncodedBlock::Stored {
                compression,
                phys_len_sectors,
                phys_blake3,
                logical_blake3,
                ..
            } => {
                io.write_stored(block, &encoded);
                BlkPtr {
                    offset_blocks: block,
                    birth_txg: Txg::new(10),
                    phys_len_sectors,
                    compression,
                    level,
                    obj_type: obj_type.as_u8(),
                    phys_blake3,
                    logical_blake3,
                }
            }
        }
    }

    fn make_dnode(obj_type: ObjectType, nlevels: u8, root_bp: BlkPtr) -> Dnode {
        Dnode {
            obj_type,
            nlevels,
            mode: 0o100_644,
            size: 0,
            generation: 1,
            uid: 0,
            gid: 0,
            nlink: 1,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            root_bp,
            used_blocks: 0,
        }
    }

    #[test]
    fn rejects_free_dnode_and_returns_zeros_for_hole_root() {
        let layout = make_layout();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();
        let mut out = [0xAAu8; BLOCK_SIZE];

        assert_eq!(
            read_object_block(&mut io, &mut cache, &layout, &Dnode::free(), 0, &mut out),
            Err(TreeError::FreeDnode)
        );
        assert_eq!(io.reads, 0);

        let empty = make_dnode(ObjectType::FileData, 1, BlkPtr::hole());
        read_object_block(&mut io, &mut cache, &layout, &empty, 0, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
        assert_eq!(io.reads, 0);
    }

    #[test]
    fn nlevels_1_2_3_traversal_with_compression_holes_and_span_bounds() {
        let layout = make_layout();
        let base = layout.data_start().get();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();

        // Level 1 (direct leaf, LZ4-compressed).
        let leaf0 = pattern_block(0x10);
        let bp_leaf0 = store_leaf(
            &mut io,
            BlockId::new(base),
            ObjectType::FileData,
            &leaf0,
            true,
        );
        let d1 = make_dnode(ObjectType::FileData, 1, bp_leaf0);

        let mut out = [0xFFu8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &d1, 0, &mut out).unwrap();
        assert_eq!(out, leaf0);
        assert_eq!(io.reads, 1);

        // Cache hit must skip BlockIo read.
        out = [0u8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &d1, 0, &mut out).unwrap();
        assert_eq!(out, leaf0);
        assert_eq!(io.reads, 1);

        // Out-of-span block_idx returns zeros without I/O.
        out = [0xAAu8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &d1, 1, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
        assert_eq!(io.reads, 1);

        // Level 2 (1 indirect block holding 64 leaves, mostly sparse holes).
        let leaf63 = pattern_block(0x63);
        let bp_leaf63 = store_leaf(
            &mut io,
            BlockId::new(base + 1),
            ObjectType::FileData,
            &leaf63,
            false,
        );
        let mut l1_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_ptrs[0] = bp_leaf0;
        l1_ptrs[63] = bp_leaf63;
        let bp_ind1 = store_indirect(
            &mut io,
            BlockId::new(base + 2),
            1,
            ObjectType::FileData,
            &l1_ptrs,
            true,
        );
        let d2 = make_dnode(ObjectType::FileData, 2, bp_ind1);

        // Hit slot 0 (cached), slot 63 (disk read), slot 17 (leaf hole), slot 64 (out of span).
        read_object_block(&mut io, &mut cache, &layout, &d2, 63, &mut out).unwrap();
        assert_eq!(out, leaf63);
        read_object_block(&mut io, &mut cache, &layout, &d2, 17, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
        let reads_before_oos = io.reads;
        read_object_block(&mut io, &mut cache, &layout, &d2, 64, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
        assert_eq!(io.reads, reads_before_oos);

        // Level 3 (root level=2 -> child level=1 -> leaf level=0).
        let leaf_130 = pattern_block(0x7A); // slot 2 in l1_b (index = 2 * 64 + 2 = 130)
        let bp_leaf_130 = store_leaf(
            &mut io,
            BlockId::new(base + 3),
            ObjectType::FileData,
            &leaf_130,
            true,
        );
        let mut l1_b_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_b_ptrs[2] = bp_leaf_130;
        let bp_ind1_b = store_indirect(
            &mut io,
            BlockId::new(base + 4),
            1,
            ObjectType::FileData,
            &l1_b_ptrs,
            true,
        );

        let mut l2_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l2_ptrs[0] = bp_ind1;
        l2_ptrs[2] = bp_ind1_b;
        // l2_ptrs[1] is a hole at the indirect level.
        let bp_ind2 = store_indirect(
            &mut io,
            BlockId::new(base + 5),
            2,
            ObjectType::FileData,
            &l2_ptrs,
            true,
        );
        let d3 = make_dnode(ObjectType::FileData, 3, bp_ind2);

        read_object_block(&mut io, &mut cache, &layout, &d3, 63, &mut out).unwrap();
        assert_eq!(out, leaf63);
        read_object_block(&mut io, &mut cache, &layout, &d3, 130, &mut out).unwrap();
        assert_eq!(out, leaf_130);
        // Indirect-level hole at slot 1 (indices 64..128) returns zeros.
        read_object_block(&mut io, &mut cache, &layout, &d3, 100, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
        // Beyond span (4096) returns zeros.
        read_object_block(&mut io, &mut cache, &layout, &d3, 4096, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
    }

    /// A file whose block `i` is on the device at `data_start + places[i]`, or is a hole. Its
    /// indirect blocks start at `data_start + 99`.
    fn file_at(
        io: &mut MemBlockIo,
        layout: &PoolLayout,
        places: &[Option<u64>],
    ) -> (Dnode, Vec<[u8; BLOCK_SIZE]>) {
        let base = layout.data_start().get();
        let mut root = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        let mut contents = Vec::new();
        for (i, places) in places.chunks(BLKPTRS_PER_INDIRECT).enumerate() {
            let mut leaves = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
            for (leaf, place) in leaves.iter_mut().zip(places) {
                let plain = match place {
                    Some(_) => pattern_block(contents.len() as u8 | 1),
                    None => [0; BLOCK_SIZE],
                };
                if let Some(place) = place {
                    let block = BlockId::new(base + place);
                    *leaf = store_leaf(io, block, ObjectType::FileData, &plain, false);
                }
                contents.push(plain);
            }
            let block = BlockId::new(base + 100 + i as u64);
            root[i] = store_indirect(io, block, 1, ObjectType::FileData, &leaves, false);
        }
        let block = BlockId::new(base + 99);
        let root_bp = store_indirect(io, block, 2, ObjectType::FileData, &root, false);
        (make_dnode(ObjectType::FileData, 3, root_bp), contents)
    }

    /// The requests for data blocks since the last call, relative to `data_start`.
    fn take_data_requests(io: &mut MemBlockIo, layout: &PoolLayout) -> Vec<(u64, u64)> {
        let base = layout.data_start().get();
        let requests = mem::take(&mut io.requests).into_iter();
        let relative = requests.map(|(start, count)| (start - base, count));
        relative.filter(|&(start, _)| start < 99).collect()
    }

    #[test]
    fn prefetch_joins_neighbors_and_skips_holes_and_cached_blocks() {
        let layout = make_layout();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        // Blocks 2 and 3 are in reverse order on the device, 4 is a hole, 5 and 6 are elsewhere.
        let places = [10, 11, 13, 12, 0, 40, 41, 50].map(|p| (p != 0).then_some(p));
        let (dnode, contents) = file_at(&mut io, &layout, &places);
        let mut out = [0u8; BLOCK_SIZE];

        // Block 6 is in the cache already.
        read_object_block(&mut io, &mut cache, &layout, &dnode, 6, &mut out).unwrap();
        take_data_requests(&mut io, &layout);

        let next = prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, 0..7);
        assert_eq!(next, 7);
        assert_eq!(take_data_requests(&mut io, &layout), [(10, 4), (40, 1)]);

        for (i, plain) in contents.iter().enumerate() {
            read_object_block(&mut io, &mut cache, &layout, &dnode, i as u64, &mut out).unwrap();
            assert_eq!(out, *plain, "block {i}");
        }
        // Only the last block was not asked for before.
        assert_eq!(take_data_requests(&mut io, &layout), [(50, 1)]);
    }

    #[test]
    fn prefetch_crosses_indirect_blocks_and_stops_at_its_limit() {
        let layout = make_layout();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(256).unwrap();
        let places: Vec<_> = (0..90).map(Some).collect();
        let (dnode, _) = file_at(&mut io, &layout, &places);

        let next = prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, 50..90);
        assert_eq!(next, 50 + MAX_PREFETCH_BLOCKS as u64);
        assert_eq!(take_data_requests(&mut io, &layout), [(50, 32)]);

        // A small cache must not lose the first blocks to the last ones.
        let mut small = BlockCache::new(16).unwrap();
        let next = prefetch_object_blocks(&mut io, &mut small, &layout, &dnode, 0..90);
        assert_eq!(next, 4);
        assert_eq!(take_data_requests(&mut io, &layout), [(0, 4)]);

        // Nothing is left to read past the end of the tree, and an empty range reads nothing.
        prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, 4096..5000);
        prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, u64::MAX..u64::MAX);
        prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, 7..7);
        assert_eq!(take_data_requests(&mut io, &layout), []);

        // For a single block, it doesn't even look for the block.
        let mut empty = BlockCache::new(256).unwrap();
        prefetch_object_blocks(&mut io, &mut empty, &layout, &dnode, 7..8);
        assert_eq!(io.requests, []);
    }

    #[test]
    fn prefetch_leaves_a_corrupt_block_to_the_read() {
        let layout = make_layout();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(64).unwrap();
        let places: Vec<_> = (0..6).map(Some).collect();
        let (dnode, contents) = file_at(&mut io, &layout, &places);
        io.blocks[layout.data_start().get() as usize + 3][7] ^= 1;

        prefetch_object_blocks(&mut io, &mut cache, &layout, &dnode, 0..6);
        assert_eq!(take_data_requests(&mut io, &layout), [(0, 6)]);

        let mut out = [0u8; BLOCK_SIZE];
        for (i, plain) in contents.iter().enumerate() {
            let read = read_object_block(&mut io, &mut cache, &layout, &dnode, i as u64, &mut out);
            if i == 3 {
                assert!(matches!(read, Err(TreeError::Codec(_))), "{read:?}");
            } else {
                read.unwrap();
                assert_eq!(out, *plain, "block {i}");
            }
        }
        assert_eq!(take_data_requests(&mut io, &layout), [(3, 1)]);
    }

    #[test]
    fn tamper_and_invalid_pointer_checks_fail_closed() {
        let layout = make_layout();
        let base = layout.data_start().get();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();

        let leaf = pattern_block(0x42);
        let bp_leaf = store_leaf(
            &mut io,
            BlockId::new(base),
            ObjectType::FileData,
            &leaf,
            false,
        );
        let mut l1_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_ptrs[5] = bp_leaf;
        let bp_ind = store_indirect(
            &mut io,
            BlockId::new(base + 1),
            1,
            ObjectType::FileData,
            &l1_ptrs,
            false,
        );
        let d2 = make_dnode(ObjectType::FileData, 2, bp_ind);

        // 1. Corrupt 1 bit in the leaf block.
        io.blocks[base as usize][100] ^= 0x01;
        let mut out = [0u8; BLOCK_SIZE];
        assert_eq!(
            read_object_block(&mut io, &mut cache, &layout, &d2, 5, &mut out),
            Err(TreeError::Codec(CodecError::DigestMismatch))
        );
        // Restore leaf and invalidate cached indirect block? Indirect block was cached cleanly.
        io.blocks[base as usize][100] ^= 0x01;

        // 2. Corrupt 1 bit in the indirect block with a fresh cache.
        let mut fresh_cache = BlockCache::new(8).unwrap();
        io.blocks[(base + 1) as usize][200] ^= 0x01;
        assert_eq!(
            read_object_block(&mut io, &mut fresh_cache, &layout, &d2, 5, &mut out),
            Err(TreeError::Codec(CodecError::DigestMismatch))
        );
        io.blocks[(base + 1) as usize][200] ^= 0x01;

        // 3. Wrong child level in indirect block.
        let mut bad_lvl_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        let mut wrong_lvl_leaf = bp_leaf;
        wrong_lvl_leaf.level = 1;
        bad_lvl_ptrs[0] = wrong_lvl_leaf;
        let bp_bad_lvl = store_indirect(
            &mut io,
            BlockId::new(base + 2),
            1,
            ObjectType::FileData,
            &bad_lvl_ptrs,
            false,
        );
        let d_bad_lvl = make_dnode(ObjectType::FileData, 2, bp_bad_lvl);
        assert_eq!(
            read_object_block(&mut io, &mut fresh_cache, &layout, &d_bad_lvl, 0, &mut out),
            Err(TreeError::UnexpectedLevel {
                expected: 0,
                found: 1
            })
        );

        // 4. Wrong child obj_type in indirect block.
        let mut bad_type_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        let mut wrong_type_leaf = bp_leaf;
        wrong_type_leaf.obj_type = ObjectType::Directory.as_u8();
        bad_type_ptrs[0] = wrong_type_leaf;
        let bp_bad_type = store_indirect(
            &mut io,
            BlockId::new(base + 3),
            1,
            ObjectType::FileData,
            &bad_type_ptrs,
            false,
        );
        let d_bad_type = make_dnode(ObjectType::FileData, 2, bp_bad_type);
        assert_eq!(
            read_object_block(&mut io, &mut fresh_cache, &layout, &d_bad_type, 0, &mut out),
            Err(TreeError::UnexpectedObjectType {
                expected: ObjectType::FileData.as_u8(),
                found: ObjectType::Directory.as_u8(),
            })
        );

        // 5. Out-of-data-region offset_blocks rejected before I/O (uberblock ring, log, mirror, OOB).
        let bad_offsets = [
            BlockId::new(1),
            layout.log_start(),
            layout.mirror_ub_start(),
            BlockId::new(layout.total_blocks()),
        ];
        for bad_off in bad_offsets {
            let mut bad_bp = bp_leaf;
            bad_bp.offset_blocks = bad_off;
            let reads_before = io.reads;
            let mut scratch = [0u8; BLOCK_SIZE];
            assert_eq!(
                read_verified_block(
                    &mut io,
                    &mut fresh_cache,
                    &layout,
                    &bad_bp,
                    &mut out,
                    &mut scratch
                ),
                Err(TreeError::OutOfDataRegion(bad_off))
            );
            assert_eq!(io.reads, reads_before);
        }
    }

    #[test]
    fn dirty_cache_eviction_is_skipped_without_losing_dirty_block() {
        let layout = make_layout();
        let base = layout.data_start().get();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(1).unwrap();

        let dirty_key = BlockId::new(base + 10);
        let dirty_data = pattern_block(0xD1);
        cache.insert(dirty_key, &dirty_data, true, None).unwrap();

        let leaf = pattern_block(0x22);
        let bp_leaf = store_leaf(
            &mut io,
            BlockId::new(base),
            ObjectType::FileData,
            &leaf,
            false,
        );
        let mut out = [0u8; BLOCK_SIZE];
        let mut scratch = [0u8; BLOCK_SIZE];
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        // Dirty block must remain intact and un-evicted.
        assert!(cache.is_dirty(dirty_key));
        assert_eq!(cache.get(dirty_key), Some(&dirty_data));
    }

    #[test]
    fn warm_cache_rejects_mismatched_provenance_and_preserves_dirty_entries() {
        use crate::blkptr::Compression;

        let layout = make_layout();
        let base = layout.data_start().get();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();

        let leaf = pattern_block(0x55);
        let bp_leaf = store_leaf(
            &mut io,
            BlockId::new(base),
            ObjectType::FileData,
            &leaf,
            true,
        );
        assert_eq!(bp_leaf.compression, Compression::Lz4);
        assert!(bp_leaf.phys_len_sectors < 8);

        let mut out = [0u8; BLOCK_SIZE];
        let mut scratch = [0u8; BLOCK_SIZE];

        // 1. Cold read populates cache with verified provenance.
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        assert_eq!(io.reads, 1);

        // 2. Identical BlkPtr hits warm cache with zero disk I/O.
        out.fill(0);
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        assert_eq!(io.reads, 1);

        // 3. Flipped phys_blake3 misses warm cache and fails with DigestMismatch.
        let mut bad_digest = bp_leaf;
        bad_digest.phys_blake3[0] ^= 0x01;
        assert_eq!(
            read_verified_block(
                &mut io,
                &mut cache,
                &layout,
                &bad_digest,
                &mut out,
                &mut scratch
            ),
            Err(TreeError::Codec(CodecError::DigestMismatch))
        );
        assert_eq!(io.reads, 2);

        // 4. Changed phys_len_sectors misses warm cache and fails verification.
        let mut bad_len = bp_leaf;
        bad_len.phys_len_sectors += 1;
        assert_eq!(
            read_verified_block(
                &mut io,
                &mut cache,
                &layout,
                &bad_len,
                &mut out,
                &mut scratch
            ),
            Err(TreeError::Codec(CodecError::DigestMismatch))
        );
        assert_eq!(io.reads, 3);

        // 5. Changed compression misses warm cache and fails verification.
        let mut bad_comp = bp_leaf;
        bad_comp.compression = Compression::None;
        // Recompute digest over the stored sector prefix so this specifically
        // verifies compression mismatch triggers a miss and decode failure
        // (InvalidStoredLength for sub-4 KiB Compression::None payload).
        let stored_len = bad_comp.phys_len_sectors as usize * crate::types::SECTOR_SIZE;
        bad_comp.phys_blake3 =
            crate::codec::phys_blake3_128(&io.blocks[base as usize][..stored_len]);
        assert_eq!(
            read_verified_block(
                &mut io,
                &mut cache,
                &layout,
                &bad_comp,
                &mut out,
                &mut scratch
            ),
            Err(TreeError::Codec(CodecError::InvalidStoredLength {
                expected: BLOCK_SIZE,
                actual: stored_len,
            }))
        );
        assert_eq!(io.reads, 4);

        // 6. Original bp still hits the untouched warm verified entry with zero I/O.
        out.fill(0);
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        assert_eq!(io.reads, 4);

        // 7. Unverified clean entry inserted via cache.insert is treated as a miss.
        let fake_clean = pattern_block(0xEE);
        cache
            .insert(bp_leaf.offset_blocks, &fake_clean, false, None)
            .unwrap();
        out.fill(0);
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        assert_eq!(io.reads, 5);

        // 8. Dirty entry at the exact same offset_blocks is never overwritten.
        let dirty_data = pattern_block(0xDD);
        cache
            .insert(bp_leaf.offset_blocks, &dirty_data, true, None)
            .unwrap();
        out.fill(0);
        read_verified_block(
            &mut io,
            &mut cache,
            &layout,
            &bp_leaf,
            &mut out,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(out, leaf);
        assert_eq!(io.reads, 6);
        assert!(cache.is_dirty(bp_leaf.offset_blocks));
        assert_eq!(cache.get(bp_leaf.offset_blocks), Some(&dirty_data));
    }

    #[test]
    fn rejects_child_birth_txg_greater_than_parent() {
        let layout = make_layout();
        let base = layout.data_start().get();
        let mut io = MemBlockIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();

        let leaf = pattern_block(0x77);
        let mut bp_leaf = store_leaf(
            &mut io,
            BlockId::new(base),
            ObjectType::FileData,
            &leaf,
            false,
        );
        // Child claims birth_txg 11 while parent indirect block has birth_txg 10.
        bp_leaf.birth_txg = Txg::new(11);

        let mut l1_ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        l1_ptrs[0] = bp_leaf;
        let bp_ind = store_indirect(
            &mut io,
            BlockId::new(base + 1),
            1,
            ObjectType::FileData,
            &l1_ptrs,
            false,
        );
        assert_eq!(bp_ind.birth_txg, Txg::new(10));

        let d2 = make_dnode(ObjectType::FileData, 2, bp_ind);
        let mut out = [0u8; BLOCK_SIZE];
        let reads_before = io.reads;
        assert_eq!(
            read_object_block(&mut io, &mut cache, &layout, &d2, 0, &mut out),
            Err(TreeError::ChildBirthTxgAfterParent {
                parent: Txg::new(10),
                child: Txg::new(11),
            })
        );
        // Only the indirect block was read; the offending child leaf must not be read.
        assert_eq!(io.reads, reads_before + 1);
    }
}
