//! Copy-on-Write object tree mutations with canonical tree height and dual
//! physical/logical BLAKE3-128 digests (`docs/skyuos-design.md` §§6.1, 6.3).
//!
//! ## Core Invariants
//!
//! - **Canonical height:** [`canonical_nlevels`] maps `None` (empty tree) to
//!   `1` and any highest non-hole block index `h` to the smallest `n` in
//!   `1..=MAX_NLEVELS` such that `h < 64^(n - 1)`. Trees grow when a non-zero
//!   write lands past the current span and collapse whenever the highest
//!   non-hole block drops — on truncate, hole punch, **or** all-zero overwrite
//!   even when `dnode.size` is unchanged (§6.3 counterexample).
//! - **Zero-hole canon:** all-zero leaf blocks are always stored as
//!   [`BlkPtr::hole()`], and indirect blocks whose 64 children are all holes
//!   collapse to [`BlkPtr::hole()`] (their old non-hole pointer is appended to
//!   [`CowCommit::freed`]).
//! - **Bottom-up digests without reading untouched siblings:** every rewritten
//!   parent computes both `phys_blake3` and `logical_blake3` solely from its
//!   in-memory child [`BlkPtr`] entries. Unmodified sibling blocks are never
//!   read from disk.
//! - **Monotonic `birth_txg`:** every newly written leaf or indirect block is
//!   stamped with `curr_txg`, which must satisfy `curr_txg >= root_bp.birth_txg`
//!   for non-hole trees.
//! - **No wasted collapse allocations:** height collapse runs top-down along a
//!   `slot == 0` chain when all slots `1..64` are holes, so collapsing indirect
//!   blocks are freed without allocating throwaway intermediate nodes.

use alloc::vec::Vec;
use core::fmt;

use crate::blkptr::{BlkPtr, BlkPtrError, BLKPTRS_PER_INDIRECT, BLKPTR_LEN};
use crate::block_io::BlockIo;
use crate::cache::{BlockCache, BlockProvenance, CacheError};
use crate::codec::{
    encode_data_block, encode_indirect_block, is_all_zero_block, CodecError, EncodedBlock,
};
use crate::dnode::{max_blocks_for_nlevels, Dnode, DnodeError, MAX_NLEVELS};
use crate::tree::{read_object_block, read_verified_block, TreeError};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::PoolLayout;

/// Maximum number of 4 KiB logical blocks addressable at [`MAX_NLEVELS`].
const MAX_ADDRESSABLE_BLOCKS: u64 = 1u64 << (6 * (MAX_NLEVELS - 1) as u32);

/// Maximum addressable logical file size in bytes at [`MAX_NLEVELS`] (64 GiB).
const MAX_ADDRESSABLE_BYTES: u64 = MAX_ADDRESSABLE_BLOCKS * BLOCK_SIZE as u64;

/// Decoupled physical block allocator interface used by CoW tree rewrites.
///
/// `FS08` depends only on this trait so it compiles and tests independently of
/// the on-disk `alloc_tree` (`FS10`). `PoolAllocator` implements this trait in
/// `FS11`.
///
/// Returning [`BlockId::HOLE`] (`0`) or a block outside the pool's CoW data
/// region is rejected with [`CowError::InvalidAllocation`].
pub trait BlockAllocator {
    /// Allocates one free 4 KiB block in the pool's CoW data region.
    fn alloc_block(&mut self) -> Result<BlockId, BlockIoError>;
}

/// Execution context shared by CoW mutations within a single transaction group.
pub struct CowCtx<'a, D: BlockIo, A: BlockAllocator> {
    /// Volume layout bounds used to validate data-region offsets.
    pub layout: &'a PoolLayout,
    /// Active transaction group stamped onto every newly written block.
    pub curr_txg: Txg,
    /// Whether to attempt LZ4 compression on newly written leaf and indirect blocks.
    pub try_lz4: bool,
    /// Underlying 4 KiB block device.
    pub io: &'a mut D,
    /// Verified direct block cache updated on writes.
    pub cache: &'a mut BlockCache,
    /// Free-block allocator supplying fresh data-region blocks.
    pub alloc: &'a mut A,
}

impl<'a, D: BlockIo, A: BlockAllocator> CowCtx<'a, D, A> {
    /// Creates a new CoW execution context for `curr_txg`.
    #[inline]
    pub fn new(
        layout: &'a PoolLayout,
        curr_txg: Txg,
        try_lz4: bool,
        io: &'a mut D,
        cache: &'a mut BlockCache,
        alloc: &'a mut A,
    ) -> Self {
        Self {
            layout,
            curr_txg,
            try_lz4,
            io,
            cache,
            alloc,
        }
    }
}

/// Outcome of a Copy-on-Write mutation on a [`Dnode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CowCommit {
    /// Updated dnode with canonical `nlevels`, updated `root_bp`, updated `size`,
    /// and adjusted `used_blocks`.
    pub dnode: Dnode,
    /// Old non-hole [`BlkPtr`]s (leaves and indirect blocks) replaced or
    /// collapsed by this mutation, to be passed to `release` (`FS12`).
    pub freed: Vec<BlkPtr>,
    /// Newly allocated and written non-hole [`BlkPtr`]s created by this
    /// mutation, enabling caller tracking or rollback if a later step in the
    /// same TXG fails.
    pub allocated: Vec<BlkPtr>,
}

/// Errors returned by Copy-on-Write object tree operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CowError {
    /// Underlying [`BlockIo`] error.
    Io(BlockIoError),
    /// Block encoding, decoding, or digest verification error.
    Codec(CodecError),
    /// Block pointer validation or codec error.
    BlkPtr(BlkPtrError),
    /// Dnode validation or height calculation error.
    Dnode(DnodeError),
    /// Block cache error.
    Cache(CacheError),
    /// Verified tree traversal error (including level, type, region, and
    /// `child.birth_txg > parent.birth_txg` checks).
    Tree(TreeError),
    /// Allocator returned [`BlockId::HOLE`] or a block outside `[data_start, data_end)`.
    InvalidAllocation(BlockId),
    /// Attempted to mutate a free (`ObjectType::None`) dnode.
    FreeDnode,
    /// Logical block index exceeded the maximum span for [`MAX_NLEVELS`].
    BlockIndexOutOfRange(u64),
    /// Logical byte size exceeded the maximum file size for [`MAX_NLEVELS`].
    SizeOutOfRange(u64),
    /// Caller-supplied `curr_txg` was strictly less than an existing block's `birth_txg`.
    BirthTxgRegression {
        /// Existing tree root `birth_txg`.
        existing: Txg,
        /// Caller-supplied `curr_txg`.
        curr_txg: Txg,
    },
}

impl fmt::Display for CowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "CoW block I/O error: {err}"),
            Self::Codec(err) => write!(f, "CoW block codec error: {err}"),
            Self::BlkPtr(err) => write!(f, "CoW BlkPtr error: {err}"),
            Self::Dnode(err) => write!(f, "CoW dnode error: {err}"),
            Self::Cache(err) => write!(f, "CoW block cache error: {err}"),
            Self::Tree(err) => write!(f, "CoW tree error: {err}"),
            Self::InvalidAllocation(block) => {
                write!(f, "allocator returned invalid data block: {}", block.get())
            }
            Self::FreeDnode => f.write_str("cannot mutate a free dnode"),
            Self::BlockIndexOutOfRange(idx) => {
                write!(f, "logical block index out of range for MAX_NLEVELS: {idx}")
            }
            Self::SizeOutOfRange(size) => {
                write!(f, "object size out of range for MAX_NLEVELS: {size}")
            }
            Self::BirthTxgRegression { existing, curr_txg } => write!(
                f,
                "curr_txg {} is older than existing root birth_txg {}",
                curr_txg.get(),
                existing.get()
            ),
        }
    }
}

impl core::error::Error for CowError {}

impl From<BlockIoError> for CowError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<CodecError> for CowError {
    #[inline]
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<BlkPtrError> for CowError {
    #[inline]
    fn from(err: BlkPtrError) -> Self {
        Self::BlkPtr(err)
    }
}

impl From<DnodeError> for CowError {
    #[inline]
    fn from(err: DnodeError) -> Self {
        Self::Dnode(err)
    }
}

impl From<CacheError> for CowError {
    #[inline]
    fn from(err: CacheError) -> Self {
        Self::Cache(err)
    }
}

impl From<TreeError> for CowError {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

/// Returns the canonical tree height (`nlevels`) for an object whose highest
/// non-hole logical block index is `highest_non_hole_block`.
///
/// - `None` (empty / all-hole object) maps to `1`.
/// - `Some(highest)` maps to the smallest `n` in `1..=MAX_NLEVELS` such that
///   `highest < 64^(n - 1)` (clamped to [`MAX_NLEVELS`] if `highest` exceeds
///   the maximum addressable block index; CoW write paths reject out-of-range
///   indices with [`CowError::BlockIndexOutOfRange`]).
#[inline]
pub const fn canonical_nlevels(highest_non_hole_block: Option<u64>) -> u8 {
    let Some(highest) = highest_non_hole_block else {
        return 1;
    };
    let mut n = 1u8;
    while n < MAX_NLEVELS {
        let span = 1u64 << (6 * (n - 1) as u32);
        if highest < span {
            return n;
        }
        n += 1;
    }
    MAX_NLEVELS
}

/// Writes (or overwrites) a single 4 KiB logical block at `block_idx` in `dnode`.
///
/// - All-zero `data` is stored as a sparse hole per §6.1, freeing any previous
///   non-hole block and collapsing tree height even when `new_size` is `None`.
/// - If `new_size` is `Some(sz)`, sets `dnode.size = sz`; if `None`, preserves
///   `dnode.size` (needed for in-place hole overwrites like the §6.3
///   counterexample).
pub fn cow_write_block<D: BlockIo, A: BlockAllocator>(
    dnode: &Dnode,
    block_idx: u64,
    data: &[u8; BLOCK_SIZE],
    new_size: Option<u64>,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<CowCommit, CowError> {
    cow_write_blocks(dnode, &[(block_idx, data)], new_size, ctx)
}

/// Writes (or overwrites) a batch of 4 KiB logical blocks in a single CoW pass.
///
/// Shared ancestors are rewritten at most once, untouched sibling blocks are
/// never read, duplicate `block_idx` entries resolve to the last entry in
/// `writes`, all-zero blocks become sparse holes, and the resulting tree is
/// collapsed to canonical height.
pub fn cow_write_blocks<D: BlockIo, A: BlockAllocator>(
    dnode: &Dnode,
    writes: &[(u64, &[u8; BLOCK_SIZE])],
    new_size: Option<u64>,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<CowCommit, CowError> {
    validate_dnode_for_cow(dnode, ctx.curr_txg, ctx.layout)?;
    if let Some(sz) = new_size {
        if sz > MAX_ADDRESSABLE_BYTES {
            return Err(CowError::SizeOutOfRange(sz));
        }
    }

    for &(idx, _) in writes {
        if idx >= MAX_ADDRESSABLE_BLOCKS {
            return Err(CowError::BlockIndexOutOfRange(idx));
        }
    }

    let mut sorted: Vec<(u64, &[u8; BLOCK_SIZE])> = writes.to_vec();
    sorted.sort_by_key(|&(idx, _)| idx);
    dedup_keep_last(&mut sorted);

    let current_span = max_blocks_for_nlevels(dnode.nlevels)?;
    // Out-of-span all-zero writes are no-ops and must not grow the tree.
    sorted.retain(|&(idx, data)| idx < current_span || !is_all_zero_block(data));

    cow_apply(dnode, &sorted, None, new_size, ctx)
}

/// Clears logical block range `[first_block, first_block + count)` to sparse
/// holes, collecting every freed non-hole leaf and indirect [`BlkPtr`] and
/// collapsing the tree to canonical height.
///
/// `first_block + count` saturates at `u64::MAX` and clamps to the tree's
/// addressable span. `dnode.size` is preserved.
pub fn cow_punch_hole<D: BlockIo, A: BlockAllocator>(
    dnode: &Dnode,
    first_block: u64,
    count: u64,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<CowCommit, CowError> {
    validate_dnode_for_cow(dnode, ctx.curr_txg, ctx.layout)?;

    if count == 0 || dnode.root_bp.is_hole() {
        return Ok(CowCommit {
            dnode: *dnode,
            freed: Vec::new(),
            allocated: Vec::new(),
        });
    }

    let span = max_blocks_for_nlevels(dnode.nlevels)?;
    if first_block >= span {
        return Ok(CowCommit {
            dnode: *dnode,
            freed: Vec::new(),
            allocated: Vec::new(),
        });
    }

    let end_block = first_block.saturating_add(count).min(span);
    cow_apply(dnode, &[], Some((first_block, end_block)), None, ctx)
}

/// Truncates or extends `dnode.size` to `new_size`.
///
/// - When shrinking or keeping `new_size <= dnode.size`:
///   - Zeroes bytes `[new_size % BLOCK_SIZE .. BLOCK_SIZE]` in the partial tail
///     block if it contains any nonzero byte past `new_size` (turning an
///     all-zero tail block into a sparse hole).
///   - Frees every non-hole leaf and indirect block covering logical block
///     indices `>= ceil(new_size / BLOCK_SIZE)`.
///   - Performs the tail rewrite and tail-range clearing in a single CoW pass,
///     collapsing the tree to canonical height.
/// - When extending (`new_size > dnode.size`): updates `dnode.size = new_size`
///   without allocating blocks (new bytes are sparse holes).
pub fn cow_truncate<D: BlockIo, A: BlockAllocator>(
    dnode: &Dnode,
    new_size: u64,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<CowCommit, CowError> {
    validate_dnode_for_cow(dnode, ctx.curr_txg, ctx.layout)?;
    if new_size > MAX_ADDRESSABLE_BYTES {
        return Err(CowError::SizeOutOfRange(new_size));
    }

    if new_size > dnode.size || dnode.root_bp.is_hole() {
        let mut updated = *dnode;
        updated.size = new_size;
        return Ok(CowCommit {
            dnode: updated,
            freed: Vec::new(),
            allocated: Vec::new(),
        });
    }

    let keep_blocks = new_size.div_ceil(BLOCK_SIZE as u64);
    let tail_off = (new_size % BLOCK_SIZE as u64) as usize;

    let mut tail_buf = [0u8; BLOCK_SIZE];
    let mut tail_write: Option<(u64, &[u8; BLOCK_SIZE])> = None;

    if tail_off != 0 {
        let tail_idx = keep_blocks - 1;
        read_object_block(
            ctx.io,
            ctx.cache,
            ctx.layout,
            dnode,
            tail_idx,
            &mut tail_buf,
        )?;
        if tail_buf[tail_off..].iter().any(|&b| b != 0) {
            tail_buf[tail_off..].fill(0);
            tail_write = Some((tail_idx, &tail_buf));
        }
    }

    let span = max_blocks_for_nlevels(dnode.nlevels)?;
    let clear_range = if keep_blocks < span {
        Some((keep_blocks, span))
    } else {
        None
    };

    let write_slice = match tail_write {
        Some(ref w) => core::slice::from_ref(w),
        None => &[],
    };

    cow_apply(dnode, write_slice, clear_range, Some(new_size), ctx)
}

fn validate_dnode_for_cow(
    dnode: &Dnode,
    curr_txg: Txg,
    layout: &PoolLayout,
) -> Result<(), CowError> {
    if dnode.is_free() {
        return Err(CowError::FreeDnode);
    }
    dnode.validate()?;
    if !dnode.root_bp.is_hole() {
        if !layout.is_data_block(dnode.root_bp.offset_blocks) {
            return Err(CowError::Tree(TreeError::OutOfDataRegion(
                dnode.root_bp.offset_blocks,
            )));
        }
        if curr_txg < dnode.root_bp.birth_txg {
            return Err(CowError::BirthTxgRegression {
                existing: dnode.root_bp.birth_txg,
                curr_txg,
            });
        }
    }
    Ok(())
}

/// Deduplicates a slice sorted by `block_idx`, keeping the **last** entry for
/// each distinct index so later writes in a batch override earlier ones.
fn dedup_keep_last(sorted: &mut Vec<(u64, &[u8; BLOCK_SIZE])>) {
    if sorted.len() <= 1 {
        return;
    }
    let mut write_pos = 0usize;
    for read_pos in 1..sorted.len() {
        if sorted[read_pos].0 == sorted[write_pos].0 {
            sorted[write_pos] = sorted[read_pos];
        } else {
            write_pos += 1;
            sorted[write_pos] = sorted[read_pos];
        }
    }
    sorted.truncate(write_pos + 1);
}

#[derive(Copy, Clone)]
enum NodeSource {
    /// No on-disk block exists here (hole or empty growth branch).
    Empty,
    /// Existing on-disk block whose `level` matches the current traversal depth.
    OnDisk(BlkPtr),
    /// Synthetic growth wrapper around an existing non-hole root `bp` with
    /// `bp.level < level`. Lives at slot `0` with holes in slots `1..64`.
    Wrapped(BlkPtr),
}

enum NodeResult {
    /// Subtree was unchanged; caller retains `bp`.
    Unchanged(BlkPtr),
    /// Subtree was rewritten on disk to `bp` (replaced old block already freed).
    Written(BlkPtr),
    /// Subtree is now all holes (all old blocks already freed).
    Cleared,
}

impl NodeResult {
    #[inline]
    fn changed(&self) -> bool {
        !matches!(self, Self::Unchanged(_))
    }

    #[inline]
    fn to_bp(&self) -> BlkPtr {
        match *self {
            Self::Unchanged(bp) | Self::Written(bp) => bp,
            Self::Cleared => BlkPtr::hole(),
        }
    }
}

/// Unified CoW pass executing sorted `writes` and an optional disjoint
/// `clear_range` in a single bottom-up traversal with canonical height collapse.
fn cow_apply<D: BlockIo, A: BlockAllocator>(
    dnode: &Dnode,
    writes: &[(u64, &[u8; BLOCK_SIZE])],
    clear_range: Option<(u64, u64)>,
    new_size: Option<u64>,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<CowCommit, CowError> {
    let mut freed = Vec::new();
    let mut allocated = Vec::new();

    let mut updated = *dnode;
    if let Some(sz) = new_size {
        updated.size = sz;
    }

    if writes.is_empty() && clear_range.is_none() {
        return Ok(CowCommit {
            dnode: updated,
            freed,
            allocated,
        });
    }

    let highest_write = writes.last().map(|&(idx, _)| idx);
    let work_nlevels = dnode.nlevels.max(canonical_nlevels(highest_write));
    let root_level = work_nlevels - 1;
    let obj_type = dnode.obj_type.as_u8();

    let root_source = if dnode.root_bp.is_hole() {
        NodeSource::Empty
    } else if dnode.root_bp.level < root_level {
        NodeSource::Wrapped(dnode.root_bp)
    } else {
        NodeSource::OnDisk(dnode.root_bp)
    };

    let result = cow_mutate_node(
        root_level,
        0,
        root_source,
        writes,
        clear_range,
        obj_type,
        true,
        ctx,
        &mut freed,
        &mut allocated,
    )?;

    let (new_root, new_nlevels) = finalize_root(result, obj_type, ctx, &mut freed)?;
    updated.root_bp = new_root;
    updated.nlevels = new_nlevels;
    updated.used_blocks = updated
        .used_blocks
        .saturating_add(allocated.len() as u64)
        .saturating_sub(freed.len() as u64);

    Ok(CowCommit {
        dnode: updated,
        freed,
        allocated,
    })
}

#[allow(clippy::too_many_arguments)]
fn cow_mutate_node<D: BlockIo, A: BlockAllocator>(
    level: u8,
    base: u64,
    source: NodeSource,
    writes: &[(u64, &[u8; BLOCK_SIZE])],
    clear_range: Option<(u64, u64)>,
    obj_type: u8,
    can_collapse: bool,
    ctx: &mut CowCtx<'_, D, A>,
    freed: &mut Vec<BlkPtr>,
    allocated: &mut Vec<BlkPtr>,
) -> Result<NodeResult, CowError> {
    let node_span = 1u64 << (6 * level as u32);
    let node_end = base.saturating_add(node_span);

    let local_clear = clear_range.and_then(|(s, e)| {
        let cs = s.max(base);
        let ce = e.min(node_end);
        (cs < ce).then_some((cs, ce))
    });

    // Fast path: nothing in this subtree is written or cleared.
    if writes.is_empty() && local_clear.is_none() {
        return Ok(match source {
            NodeSource::Empty => NodeResult::Unchanged(BlkPtr::hole()),
            NodeSource::OnDisk(bp) | NodeSource::Wrapped(bp) => NodeResult::Unchanged(bp),
        });
    }

    // Full-subtree clear: collect all old non-hole pointers without reading leaves.
    if let Some((cs, ce)) = local_clear {
        if cs == base && ce == node_end && writes.is_empty() {
            return match source {
                NodeSource::Empty => Ok(NodeResult::Unchanged(BlkPtr::hole())),
                NodeSource::OnDisk(bp) | NodeSource::Wrapped(bp) => {
                    collect_subtree_blocks(&bp, bp.level, obj_type, ctx, freed)?;
                    Ok(NodeResult::Cleared)
                }
            };
        }
    }

    // Leaf level (level == 0).
    if level == 0 {
        let old_bp = match source {
            NodeSource::Empty => None,
            NodeSource::OnDisk(bp) => {
                validate_ptr(&bp, 0, obj_type, ctx.layout)?;
                Some(bp)
            }
            NodeSource::Wrapped(_) => {
                unreachable!("Wrapped source always has inner.level < level, impossible at level 0")
            }
        };

        // `writes` and `clear_range` are disjoint, and `local_clear` full-span was handled above.
        debug_assert_eq!(writes.len(), 1);
        let (_, data) = writes[0];
        let encoded = encode_data_block(data, ctx.try_lz4);
        return match encoded {
            EncodedBlock::Hole => match old_bp {
                Some(old) => {
                    freed.push(old);
                    Ok(NodeResult::Cleared)
                }
                None => Ok(NodeResult::Unchanged(BlkPtr::hole())),
            },
            EncodedBlock::Stored { .. } => {
                let new_bp = write_encoded_block(encoded, data, 0, obj_type, ctx, allocated)?;
                if let Some(old) = old_bp {
                    freed.push(old);
                }
                Ok(NodeResult::Written(new_bp))
            }
        };
    }

    // Indirect level (level >= 1).
    let child_level = level - 1;
    let child_span = 1u64 << (6 * child_level as u32);

    let (old_bp, mut ptrs, wrapped_inner) = match source {
        NodeSource::Empty => (None, [BlkPtr::hole(); BLKPTRS_PER_INDIRECT], None),
        NodeSource::OnDisk(bp) => {
            let loaded = read_indirect_ptrs(&bp, level, obj_type, ctx)?;
            (Some(bp), loaded, None)
        }
        NodeSource::Wrapped(inner) => {
            let mut arr = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
            arr[0] = inner;
            (None, arr, Some(inner))
        }
    };

    let slot0_end = base.saturating_add(child_span);
    let slot0_write_end = writes.partition_point(|&(idx, _)| idx < slot0_end);
    let slot0_writes = &writes[..slot0_write_end];
    let mut write_cursor = slot0_write_end;
    let mut any_changed = false;

    // Process upper slots 1..64 first with `can_collapse = false` so every
    // upper child stays at exact level `child_level`.
    for (slot, ptr) in ptrs.iter_mut().enumerate().skip(1) {
        let child_base = base + (slot as u64) * child_span;
        let child_end = child_base.saturating_add(child_span);

        let w_start = write_cursor;
        while write_cursor < writes.len() && writes[write_cursor].0 < child_end {
            write_cursor += 1;
        }
        let child_writes = &writes[w_start..write_cursor];

        let child_clear = local_clear.and_then(|(s, e)| {
            let cs = s.max(child_base);
            let ce = e.min(child_end);
            (cs < ce).then_some((cs, ce))
        });

        if child_writes.is_empty() && child_clear.is_none() {
            continue;
        }

        let child_source = if ptr.is_hole() {
            NodeSource::Empty
        } else {
            NodeSource::OnDisk(*ptr)
        };

        let child_res = cow_mutate_node(
            child_level,
            child_base,
            child_source,
            child_writes,
            child_clear,
            obj_type,
            false,
            ctx,
            freed,
            allocated,
        )?;

        if child_res.changed() {
            *ptr = child_res.to_bp();
            any_changed = true;
        }
    }

    let upper_non_hole = ptrs[1..].iter().any(|bp| !bp.is_hole());
    let slot0_can_collapse = can_collapse && !upper_non_hole;

    let slot0_clear = local_clear.and_then(|(s, e)| {
        let cs = s.max(base);
        let ce = e.min(slot0_end);
        (cs < ce).then_some((cs, ce))
    });

    let slot0_source = match wrapped_inner {
        Some(inner) if inner.level < child_level => NodeSource::Wrapped(inner),
        Some(inner) => NodeSource::OnDisk(inner),
        None if ptrs[0].is_hole() => NodeSource::Empty,
        None => NodeSource::OnDisk(ptrs[0]),
    };

    let slot0_res = if !slot0_writes.is_empty() || slot0_clear.is_some() {
        cow_mutate_node(
            child_level,
            base,
            slot0_source,
            slot0_writes,
            slot0_clear,
            obj_type,
            slot0_can_collapse,
            ctx,
            freed,
            allocated,
        )?
    } else {
        match slot0_source {
            NodeSource::Empty => NodeResult::Unchanged(BlkPtr::hole()),
            NodeSource::OnDisk(bp) | NodeSource::Wrapped(bp) => NodeResult::Unchanged(bp),
        }
    };

    if slot0_res.changed() {
        any_changed = true;
    }

    // All 64 children are empty -> collapse this entire indirect node to a hole.
    if !upper_non_hole && slot0_res.to_bp().is_hole() {
        if let Some(old) = old_bp {
            freed.push(old);
        }
        return Ok(if any_changed || old_bp.is_some() {
            NodeResult::Cleared
        } else {
            NodeResult::Unchanged(BlkPtr::hole())
        });
    }

    // Upper slots 1..64 are all holes and caller allows height collapse:
    // drop this indirect level completely without allocating a replacement.
    if slot0_can_collapse {
        if let Some(old) = old_bp {
            freed.push(old);
        }
        return Ok(slot0_res);
    }

    // Non-collapsing path: preserve exact `level`.
    if !any_changed {
        if let Some(old) = old_bp {
            return Ok(NodeResult::Unchanged(old));
        }
    }

    // Ensure slot 0 is at exact `child_level` when materializing a growth wrapper.
    let mut slot0_bp = slot0_res.to_bp();
    if !slot0_bp.is_hole() && slot0_bp.level < child_level {
        slot0_bp = materialize_wrapped(child_level, slot0_bp, obj_type, ctx, allocated)?;
    }
    ptrs[0] = slot0_bp;

    let new_bp = write_indirect(level, obj_type, &ptrs, ctx, allocated)?;
    if let Some(old) = old_bp {
        freed.push(old);
    }
    Ok(NodeResult::Written(new_bp))
}

/// Wraps a non-hole pointer `bp` in slot-0-only indirect blocks up to
/// `target_level` without reading `bp` from disk.
fn materialize_wrapped<D: BlockIo, A: BlockAllocator>(
    target_level: u8,
    mut bp: BlkPtr,
    obj_type: u8,
    ctx: &mut CowCtx<'_, D, A>,
    allocated: &mut Vec<BlkPtr>,
) -> Result<BlkPtr, CowError> {
    while bp.level < target_level {
        let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
        ptrs[0] = bp;
        bp = write_indirect(bp.level + 1, obj_type, &ptrs, ctx, allocated)?;
    }
    Ok(bp)
}

/// Ensures the returned root satisfies canonical tree height, freeing any
/// redundant slot-0-only indirect root blocks if an input tree was non-canonical.
fn finalize_root<D: BlockIo, A: BlockAllocator>(
    result: NodeResult,
    obj_type: u8,
    ctx: &mut CowCtx<'_, D, A>,
    freed: &mut Vec<BlkPtr>,
) -> Result<(BlkPtr, u8), CowError> {
    if let NodeResult::Written(bp) = result {
        return Ok((bp, bp.level + 1));
    }
    let mut bp = result.to_bp();
    loop {
        if bp.is_hole() {
            return Ok((BlkPtr::hole(), 1));
        }
        if bp.level == 0 {
            return Ok((bp, 1));
        }
        let ptrs = read_indirect_ptrs(&bp, bp.level, obj_type, ctx)?;
        if ptrs[1..].iter().all(BlkPtr::is_hole) {
            freed.push(bp);
            bp = ptrs[0];
            continue;
        }
        return Ok((bp, bp.level + 1));
    }
}

/// Collects every non-hole [`BlkPtr`] (leaves and indirect blocks) inside the
/// subtree rooted at `bp` into `freed`. Leaf blocks are never read from disk.
fn collect_subtree_blocks<D: BlockIo, A: BlockAllocator>(
    bp: &BlkPtr,
    expected_level: u8,
    obj_type: u8,
    ctx: &mut CowCtx<'_, D, A>,
    freed: &mut Vec<BlkPtr>,
) -> Result<(), CowError> {
    if bp.is_hole() {
        return Ok(());
    }
    validate_ptr(bp, expected_level, obj_type, ctx.layout)?;
    if expected_level > 0 {
        let ptrs = read_indirect_ptrs(bp, expected_level, obj_type, ctx)?;
        for child in &ptrs {
            if !child.is_hole() {
                collect_subtree_blocks(child, expected_level - 1, obj_type, ctx, freed)?;
            }
        }
    }
    freed.push(*bp);
    Ok(())
}

fn validate_ptr(
    bp: &BlkPtr,
    expected_level: u8,
    expected_obj_type: u8,
    layout: &PoolLayout,
) -> Result<(), CowError> {
    let mut tmp = [0u8; BLKPTR_LEN];
    bp.encode(&mut tmp)?;
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(CowError::Tree(TreeError::OutOfDataRegion(bp.offset_blocks)));
    }
    if bp.level != expected_level {
        return Err(CowError::Tree(TreeError::UnexpectedLevel {
            expected: expected_level,
            found: bp.level,
        }));
    }
    if bp.obj_type != expected_obj_type {
        return Err(CowError::Tree(TreeError::UnexpectedObjectType {
            expected: expected_obj_type,
            found: bp.obj_type,
        }));
    }
    Ok(())
}

fn read_indirect_ptrs<D: BlockIo, A: BlockAllocator>(
    bp: &BlkPtr,
    expected_level: u8,
    expected_obj_type: u8,
    ctx: &mut CowCtx<'_, D, A>,
) -> Result<[BlkPtr; BLKPTRS_PER_INDIRECT], CowError> {
    if bp.is_hole() {
        return Ok([BlkPtr::hole(); BLKPTRS_PER_INDIRECT]);
    }
    validate_ptr(bp, expected_level, expected_obj_type, ctx.layout)?;

    let mut plain = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];
    read_verified_block(ctx.io, ctx.cache, ctx.layout, bp, &mut plain, &mut scratch)?;

    let (slots, _) = plain.as_chunks::<BLKPTR_LEN>();
    let mut ptrs = [BlkPtr::hole(); BLKPTRS_PER_INDIRECT];
    for (slot_bytes, dst) in slots.iter().zip(ptrs.iter_mut()) {
        let child = BlkPtr::decode(slot_bytes)?;
        if !child.is_hole() {
            validate_ptr(&child, expected_level - 1, expected_obj_type, ctx.layout)?;
            if child.birth_txg > bp.birth_txg {
                return Err(CowError::Tree(TreeError::ChildBirthTxgAfterParent {
                    parent: bp.birth_txg,
                    child: child.birth_txg,
                }));
            }
        }
        *dst = child;
    }
    Ok(ptrs)
}

fn write_indirect<D: BlockIo, A: BlockAllocator>(
    level: u8,
    obj_type: u8,
    ptrs: &[BlkPtr; BLKPTRS_PER_INDIRECT],
    ctx: &mut CowCtx<'_, D, A>,
    allocated: &mut Vec<BlkPtr>,
) -> Result<BlkPtr, CowError> {
    let encoded = encode_indirect_block(ptrs, ctx.try_lz4)?;
    if matches!(encoded, EncodedBlock::Hole) {
        return Ok(BlkPtr::hole());
    }
    let mut plain = [0u8; BLOCK_SIZE];
    let (slots, _) = plain.as_chunks_mut::<BLKPTR_LEN>();
    for (bp, dst) in ptrs.iter().zip(slots.iter_mut()) {
        bp.encode(dst)?;
    }
    write_encoded_block(encoded, &plain, level, obj_type, ctx, allocated)
}

fn write_encoded_block<D: BlockIo, A: BlockAllocator>(
    encoded: EncodedBlock,
    plain: &[u8; BLOCK_SIZE],
    level: u8,
    obj_type: u8,
    ctx: &mut CowCtx<'_, D, A>,
    allocated: &mut Vec<BlkPtr>,
) -> Result<BlkPtr, CowError> {
    let EncodedBlock::Stored {
        compression,
        phys_len_sectors,
        phys_bytes,
        phys_blake3,
        logical_blake3,
    } = encoded
    else {
        return Ok(BlkPtr::hole());
    };

    let block_id = ctx.alloc.alloc_block()?;
    if block_id.is_hole() || !ctx.layout.is_data_block(block_id) {
        return Err(CowError::InvalidAllocation(block_id));
    }

    let bp = BlkPtr {
        offset_blocks: block_id,
        birth_txg: ctx.curr_txg,
        phys_len_sectors,
        compression,
        level,
        obj_type,
        phys_blake3,
        logical_blake3,
    };
    let mut tmp = [0u8; BLKPTR_LEN];
    bp.encode(&mut tmp)?;

    ctx.io.write_blocks(block_id, &phys_bytes)?;
    allocated.push(bp);

    let provenance = BlockProvenance::from_blkptr(&bp);
    match ctx.cache.insert_verified(block_id, plain, provenance, None) {
        Ok(_) | Err(CacheError::NeedsWriteback(_)) | Err(CacheError::CacheFullAllPinned) => {}
        Err(err) => return Err(CowError::Cache(err)),
    }

    Ok(bp)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec;

    use super::*;
    use crate::block_io::validate_block_range;
    use crate::uberblock::{ObjectType, DEFAULT_LOG_BLOCKS};

    struct CountingMemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
        reads: Vec<BlockId>,
        writes: Vec<BlockId>,
    }

    impl CountingMemIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
                reads: Vec::new(),
                writes: Vec::new(),
            }
        }

        fn clear_counts(&mut self) {
            self.reads.clear();
            self.writes.clear();
        }
    }

    impl BlockIo for CountingMemIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                self.reads.push(BlockId::new(start.get() + i as u64));
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&self.blocks[base + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            let base = start.get() as usize;
            for i in 0..count {
                self.writes.push(BlockId::new(start.get() + i as u64));
                self.blocks[base + i].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    struct BumpAllocator {
        next: u64,
        end: u64,
        step: u64,
    }

    impl BumpAllocator {
        fn new(start: BlockId, end: BlockId) -> Self {
            Self {
                next: start.get(),
                end: end.get(),
                step: 1,
            }
        }

        fn with_step(start: BlockId, end: BlockId, step: u64) -> Self {
            Self {
                next: start.get(),
                end: end.get(),
                step,
            }
        }
    }

    impl BlockAllocator for BumpAllocator {
        fn alloc_block(&mut self) -> Result<BlockId, BlockIoError> {
            if self.next >= self.end {
                return Err(BlockIoError::OutOfBounds);
            }
            let id = BlockId::new(self.next);
            self.next += self.step;
            Ok(id)
        }
    }

    fn make_layout(data_blocks: u64) -> PoolLayout {
        PoolLayout::new(
            32 + DEFAULT_LOG_BLOCKS + data_blocks + 32,
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap()
    }

    fn empty_file_dnode(size: u64) -> Dnode {
        Dnode {
            obj_type: ObjectType::FileData,
            nlevels: 1,
            mode: 0o100_644,
            size,
            generation: 1,
            uid: 0,
            gid: 0,
            nlink: 1,
            flags: 0,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            root_bp: BlkPtr::hole(),
            used_blocks: 0,
        }
    }

    fn tagged_block(tag: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [tag; BLOCK_SIZE];
        buf[0] = tag.wrapping_add(1);
        buf[BLOCK_SIZE - 1] = tag.wrapping_add(3);
        buf
    }

    #[test]
    fn canonical_nlevels_boundaries() {
        assert_eq!(canonical_nlevels(None), 1);
        assert_eq!(canonical_nlevels(Some(0)), 1);
        assert_eq!(canonical_nlevels(Some(1)), 2);
        assert_eq!(canonical_nlevels(Some(63)), 2);
        assert_eq!(canonical_nlevels(Some(64)), 3);
        assert_eq!(canonical_nlevels(Some(4_095)), 3);
        assert_eq!(canonical_nlevels(Some(4_096)), 4);
        assert_eq!(canonical_nlevels(Some(262_143)), 4);
        assert_eq!(canonical_nlevels(Some(262_144)), 5);
        assert_eq!(canonical_nlevels(Some(16_777_215)), 5);
    }

    #[test]
    fn height_growth_1_to_2_to_3_across_fanout_64_boundaries() {
        let layout = make_layout(256);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(32).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());
        let mut dnode = empty_file_dnode(0);

        // Block 0 -> nlevels = 1 (direct leaf).
        let b0 = tagged_block(0x10);
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            let c = cow_write_block(&dnode, 0, &b0, Some(BLOCK_SIZE as u64), &mut ctx).unwrap();
            assert_eq!(c.dnode.nlevels, 1);
            assert_eq!(c.dnode.root_bp.level, 0);
            assert_eq!(c.dnode.root_bp.birth_txg, Txg::new(1));
            assert_eq!(c.freed.len(), 0);
            assert_eq!(c.allocated.len(), 1);
            assert_eq!(c.dnode.used_blocks, 1);
            dnode = c.dnode;
        }

        // Block 63 -> grows to nlevels = 2.
        let b63 = tagged_block(0x63);
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
            let c =
                cow_write_block(&dnode, 63, &b63, Some(64 * BLOCK_SIZE as u64), &mut ctx).unwrap();
            assert_eq!(c.dnode.nlevels, 2);
            assert_eq!(c.dnode.root_bp.level, 1);
            assert_eq!(c.dnode.root_bp.birth_txg, Txg::new(2));
            assert_eq!(c.freed.len(), 0);
            assert_eq!(c.allocated.len(), 2); // leaf 63 + indirect level 1
            assert_eq!(c.dnode.used_blocks, 3);
            dnode = c.dnode;
        }

        // Block 64 -> grows to nlevels = 3.
        let b64 = tagged_block(0x64);
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(3), true, &mut io, &mut cache, &mut alloc);
            let c =
                cow_write_block(&dnode, 64, &b64, Some(65 * BLOCK_SIZE as u64), &mut ctx).unwrap();
            assert_eq!(c.dnode.nlevels, 3);
            assert_eq!(c.dnode.root_bp.level, 2);
            assert_eq!(c.dnode.root_bp.birth_txg, Txg::new(3));
            assert_eq!(c.freed.len(), 0);
            assert_eq!(c.allocated.len(), 3); // leaf 64 + ind1_b + ind2
            assert_eq!(c.dnode.used_blocks, 6);
            dnode = c.dnode;
        }

        // Block 4095 -> stays at nlevels = 3.
        let b4095 = tagged_block(0xF5);
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(4), true, &mut io, &mut cache, &mut alloc);
            let c = cow_write_block(
                &dnode,
                4_095,
                &b4095,
                Some(4_096 * BLOCK_SIZE as u64),
                &mut ctx,
            )
            .unwrap();
            assert_eq!(c.dnode.nlevels, 3);
            assert_eq!(c.dnode.root_bp.level, 2);
            assert_eq!(c.freed.len(), 1); // old ind2
            dnode = c.dnode;
        }

        // Block 4096 -> grows to nlevels = 4 (materializing wrapped slot 0 without reading it).
        let b4096 = tagged_block(0x46);
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(5), true, &mut io, &mut cache, &mut alloc);
            let c = cow_write_block(
                &dnode,
                4_096,
                &b4096,
                Some(4_097 * BLOCK_SIZE as u64),
                &mut ctx,
            )
            .unwrap();
            assert_eq!(c.dnode.nlevels, 4);
            assert_eq!(c.dnode.root_bp.level, 3);
            assert_eq!(c.dnode.root_bp.birth_txg, Txg::new(5));
            dnode = c.dnode;
        }

        // Verify all written blocks and sparse holes read back identically.
        let mut out = [0u8; BLOCK_SIZE];
        for (idx, expected) in [
            (0, b0),
            (63, b63),
            (64, b64),
            (4_095, b4095),
            (4_096, b4096),
        ] {
            read_object_block(&mut io, &mut cache, &layout, &dnode, idx, &mut out).unwrap();
            assert_eq!(out, expected, "mismatch at block {idx}");
        }
        read_object_block(&mut io, &mut cache, &layout, &dnode, 17, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);
    }

    #[test]
    fn untouched_sibling_is_never_read_on_overwrite() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());
        let dnode = empty_file_dnode(2 * BLOCK_SIZE as u64);

        let b0 = tagged_block(0x11);
        let b1 = tagged_block(0x22);
        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(&dnode, &[(0, &b0), (1, &b1)], None, &mut ctx).unwrap()
        };
        assert_eq!(c1.dnode.nlevels, 2);
        // Allocated: leaf 0, leaf 1, indirect level 1.
        let leaf1_block = c1.allocated[1].offset_blocks;
        assert_ne!(leaf1_block, c1.allocated[0].offset_blocks);

        // Cold cache so any read of leaf 1 would definitely hit CountingMemIo.
        cache.clear_unpinned();
        io.clear_counts();

        let b0_new = tagged_block(0x99);
        let c2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
            cow_write_block(&c1.dnode, 0, &b0_new, None, &mut ctx).unwrap()
        };

        // Only the indirect block may be read; neither old leaf 0 nor sibling leaf 1 is read.
        assert_eq!(io.reads, vec![c1.dnode.root_bp.offset_blocks]);
        assert!(!io.reads.contains(&leaf1_block));
        assert_eq!(c2.dnode.nlevels, 2);
        assert_eq!(c2.freed.len(), 2); // old leaf 0 + old indirect

        let mut out = [0u8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 0, &mut out).unwrap();
        assert_eq!(out, b0_new);
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 1, &mut out).unwrap();
        assert_eq!(out, b1);
    }

    #[test]
    fn section_6_3_counterexample_zero_overwrite_collapses_without_size_change() {
        // Object with size = 256 KiB, block 0 = "a", block 10 = "b" (nlevels = 2).
        // Overwriting block 10 with all zeros WITHOUT changing `size` must collapse
        // to nlevels = 1 with root_bp pointing straight at unchanged block 0, and
        // old indirect + old block 10 in `freed`.
        let size_256k = 256 * 1024;
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());

        let mut block_a = [0u8; BLOCK_SIZE];
        block_a[0] = b'a';
        let mut block_b = [0u8; BLOCK_SIZE];
        block_b[0] = b'b';

        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(10), true, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(
                &empty_file_dnode(size_256k),
                &[(0, &block_a), (10, &block_b)],
                Some(size_256k),
                &mut ctx,
            )
            .unwrap()
        };
        assert_eq!(c1.dnode.nlevels, 2);
        assert_eq!(c1.dnode.size, size_256k);
        let old_ind = c1.dnode.root_bp;
        let old_leaf0 = c1
            .allocated
            .iter()
            .copied()
            .find(|bp| {
                bp.level == 0 && bp.logical_blake3 == crate::codec::logical_blake3_leaf(&block_a)
            })
            .unwrap();
        let old_leaf10 = c1
            .allocated
            .iter()
            .copied()
            .find(|bp| {
                bp.level == 0 && bp.logical_blake3 == crate::codec::logical_blake3_leaf(&block_b)
            })
            .unwrap();

        io.clear_counts();
        let zeros = [0u8; BLOCK_SIZE];
        let c2 = {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(105),
                true,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            cow_write_block(&c1.dnode, 10, &zeros, None, &mut ctx).unwrap()
        };

        assert_eq!(c2.dnode.size, size_256k);
        assert_eq!(c2.dnode.nlevels, 1);
        assert_eq!(c2.dnode.root_bp, old_leaf0);
        assert_eq!(c2.allocated.len(), 0);
        assert!(io.writes.is_empty());
        assert_eq!(c2.dnode.used_blocks, 1);

        let freed_set: BTreeSet<BlockId> = c2.freed.iter().map(|bp| bp.offset_blocks).collect();
        let expected_freed: BTreeSet<BlockId> = [old_ind.offset_blocks, old_leaf10.offset_blocks]
            .into_iter()
            .collect();
        assert_eq!(freed_set, expected_freed);

        let mut out = [0u8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 0, &mut out).unwrap();
        assert_eq!(out, block_a);
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 10, &mut out).unwrap();
        assert_eq!(out, zeros);
    }

    #[test]
    fn truncate_partial_tail_zeroing_all_zero_tail_hole_and_collapse() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());

        let b0 = tagged_block(0x31);
        let mut b1 = [0u8; BLOCK_SIZE];
        b1[100] = 0xAA;
        b1[2000] = 0xBB; // Past partial tail cutoff of 512 bytes.
        let b130 = tagged_block(0x82); // nlevels = 3

        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(
                &empty_file_dnode(0),
                &[(0, &b0), (1, &b1), (130, &b130)],
                Some(131 * BLOCK_SIZE as u64),
                &mut ctx,
            )
            .unwrap()
        };
        assert_eq!(c1.dnode.nlevels, 3);
        let used_initial = c1.dnode.used_blocks;

        // 1. Truncate into middle of block 1 (4096 + 512): zeroes bytes 512..4096 of block 1,
        //    frees block 130 + its indirects, collapses 3 -> 2.
        let c2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
            cow_truncate(&c1.dnode, BLOCK_SIZE as u64 + 512, &mut ctx).unwrap()
        };
        assert_eq!(c2.dnode.size, BLOCK_SIZE as u64 + 512);
        assert_eq!(c2.dnode.nlevels, 2);

        let mut out = [0u8; BLOCK_SIZE];
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 1, &mut out).unwrap();
        assert_eq!(&out[..512], &b1[..512]);
        assert!(out[512..].iter().all(|&b| b == 0));
        read_object_block(&mut io, &mut cache, &layout, &c2.dnode, 130, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);

        // 2. Truncate to 4096 + 50: bytes 0..50 of block 1 are all zero, so block 1 becomes
        //    a hole and the tree collapses 2 -> 1!
        let c3 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(3), false, &mut io, &mut cache, &mut alloc);
            cow_truncate(&c2.dnode, BLOCK_SIZE as u64 + 50, &mut ctx).unwrap()
        };
        assert_eq!(c3.dnode.size, BLOCK_SIZE as u64 + 50);
        assert_eq!(c3.dnode.nlevels, 1);
        assert_eq!(c3.dnode.used_blocks, 1);
        read_object_block(&mut io, &mut cache, &layout, &c3.dnode, 0, &mut out).unwrap();
        assert_eq!(out, b0);
        read_object_block(&mut io, &mut cache, &layout, &c3.dnode, 1, &mut out).unwrap();
        assert_eq!(out, [0u8; BLOCK_SIZE]);

        // 3. Truncate to 0: frees remaining leaf, root_bp becomes hole, used_blocks == 0.
        let c4 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(4), false, &mut io, &mut cache, &mut alloc);
            cow_truncate(&c3.dnode, 0, &mut ctx).unwrap()
        };
        assert_eq!(c4.dnode.size, 0);
        assert_eq!(c4.dnode.nlevels, 1);
        assert!(c4.dnode.root_bp.is_hole());
        assert_eq!(c4.dnode.used_blocks, 0);
        assert_eq!(c4.freed.len(), 1);
        assert!(used_initial >= 4);
    }

    #[test]
    fn hole_punch_spanning_multiple_subtrees_frees_every_block() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(32).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());

        let b0 = tagged_block(0x01);
        let b10 = tagged_block(0x0A);
        let b64 = tagged_block(0x40);
        let b129 = tagged_block(0x81);
        let b192 = tagged_block(0xC0);

        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), true, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(
                &empty_file_dnode(200 * BLOCK_SIZE as u64),
                &[(0, &b0), (10, &b10), (64, &b64), (129, &b129), (192, &b192)],
                None,
                &mut ctx,
            )
            .unwrap()
        };
        assert_eq!(c1.dnode.nlevels, 3);
        // 5 leaves + 4 level-1 indirects (slots 0, 1, 2, 3) + 1 level-2 indirect = 10 blocks.
        assert_eq!(c1.allocated.len(), 10);
        assert_eq!(c1.dnode.used_blocks, 10);

        // Punch [10, 193): clears b10, entire slot 1 (b64 + ind1_1), entire slot 2 (b129 + ind1_2),
        // entire slot 3 (b192 + ind1_3), plus ind1_0 and ind2 -> collapses straight to nlevels = 1 (b0)!
        let c2 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(2), true, &mut io, &mut cache, &mut alloc);
            cow_punch_hole(&c1.dnode, 10, 183, &mut ctx).unwrap()
        };
        assert_eq!(c2.dnode.nlevels, 1);
        assert_eq!(c2.dnode.size, 200 * BLOCK_SIZE as u64);
        assert_eq!(c2.allocated.len(), 0);
        assert_eq!(c2.freed.len(), 9);
        assert_eq!(c2.dnode.used_blocks, 1);

        let mut all_freed: BTreeSet<BlockId> = c2.freed.iter().map(|bp| bp.offset_blocks).collect();
        all_freed.insert(c2.dnode.root_bp.offset_blocks);
        let all_alloc: BTreeSet<BlockId> = c1.allocated.iter().map(|bp| bp.offset_blocks).collect();
        assert_eq!(all_freed, all_alloc);

        // Punching an already-hole range is a zero-write no-op.
        io.clear_counts();
        let c3 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(3), true, &mut io, &mut cache, &mut alloc);
            cow_punch_hole(&c2.dnode, 10, u64::MAX, &mut ctx).unwrap()
        };
        assert_eq!(c3.dnode, c2.dnode);
        assert!(c3.freed.is_empty());
        assert!(c3.allocated.is_empty());
        assert!(io.writes.is_empty());
    }

    #[test]
    fn logical_blake3_is_placement_and_txg_independent() {
        let layout = make_layout(256);
        let b0 = tagged_block(0x12);
        let b5 = tagged_block(0x34);
        let b70 = tagged_block(0x56);

        let mut io_a = CountingMemIo::new(layout.total_blocks());
        let mut cache_a = BlockCache::new(16).unwrap();
        let mut alloc_a = BumpAllocator::new(layout.data_start(), layout.data_end());
        let ca = {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(10),
                true,
                &mut io_a,
                &mut cache_a,
                &mut alloc_a,
            );
            cow_write_blocks(
                &empty_file_dnode(80 * BLOCK_SIZE as u64),
                &[(0, &b0), (5, &b5), (70, &b70)],
                None,
                &mut ctx,
            )
            .unwrap()
        };

        let mut io_b = CountingMemIo::new(layout.total_blocks());
        let mut cache_b = BlockCache::new(16).unwrap();
        let start_b = layout.data_start().checked_add(50).unwrap();
        let mut alloc_b = BumpAllocator::with_step(start_b, layout.data_end(), 3);
        let cb = {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(777),
                false,
                &mut io_b,
                &mut cache_b,
                &mut alloc_b,
            );
            cow_write_blocks(
                &empty_file_dnode(80 * BLOCK_SIZE as u64),
                &[(0, &b0), (5, &b5), (70, &b70)],
                None,
                &mut ctx,
            )
            .unwrap()
        };

        assert_eq!(ca.dnode.nlevels, cb.dnode.nlevels);
        assert_eq!(ca.dnode.root_bp.level, cb.dnode.root_bp.level);
        assert_eq!(
            ca.dnode.root_bp.logical_blake3,
            cb.dnode.root_bp.logical_blake3
        );
        assert_ne!(ca.dnode.root_bp.phys_blake3, cb.dnode.root_bp.phys_blake3);
        assert_ne!(
            ca.dnode.root_bp.offset_blocks,
            cb.dnode.root_bp.offset_blocks
        );
        assert_ne!(ca.dnode.root_bp.birth_txg, cb.dnode.root_bp.birth_txg);
    }

    #[test]
    fn batch_duplicate_indices_use_last_entry_and_error_checks() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(16).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());

        // Duplicate writes: last entry wins (non-zero -> zero -> hole).
        let b5 = tagged_block(0x55);
        let zeros = [0u8; BLOCK_SIZE];
        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(5), false, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(
                &empty_file_dnode(6 * BLOCK_SIZE as u64),
                &[(5, &b5), (5, &zeros)],
                None,
                &mut ctx,
            )
            .unwrap()
        };
        assert!(c1.dnode.root_bp.is_hole());
        assert_eq!(c1.dnode.nlevels, 1);
        assert!(c1.allocated.is_empty());

        // Out-of-range block index rejected.
        {
            let mut ctx = CowCtx::new(&layout, Txg::new(5), false, &mut io, &mut cache, &mut alloc);
            assert_eq!(
                cow_write_block(&c1.dnode, MAX_ADDRESSABLE_BLOCKS, &b5, None, &mut ctx),
                Err(CowError::BlockIndexOutOfRange(MAX_ADDRESSABLE_BLOCKS))
            );
            assert_eq!(
                cow_write_block(&Dnode::free(), 0, &b5, None, &mut ctx),
                Err(CowError::FreeDnode)
            );
        }

        // Birth-TXG regression rejected when existing root is newer than curr_txg.
        let c2 = {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(20),
                false,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            cow_write_block(&c1.dnode, 0, &b5, None, &mut ctx).unwrap()
        };
        {
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(19),
                false,
                &mut io,
                &mut cache,
                &mut alloc,
            );
            assert_eq!(
                cow_write_block(&c2.dnode, 0, &zeros, None, &mut ctx),
                Err(CowError::BirthTxgRegression {
                    existing: Txg::new(20),
                    curr_txg: Txg::new(19),
                })
            );
        }

        // Allocator returning BlockId::HOLE or out-of-data-region block is rejected.
        struct BadAlloc(BlockId);
        impl BlockAllocator for BadAlloc {
            fn alloc_block(&mut self) -> Result<BlockId, BlockIoError> {
                Ok(self.0)
            }
        }
        for bad in [BlockId::HOLE, BlockId::new(1), layout.mirror_ub_start()] {
            let mut bad_alloc = BadAlloc(bad);
            let mut ctx = CowCtx::new(
                &layout,
                Txg::new(21),
                false,
                &mut io,
                &mut cache,
                &mut bad_alloc,
            );
            assert_eq!(
                cow_write_block(&c2.dnode, 0, &b5, None, &mut ctx),
                Err(CowError::InvalidAllocation(bad))
            );
        }
    }

    #[test]
    fn rejects_out_of_data_region_root_on_grow() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(8).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());
        let b0 = tagged_block(0x11);
        let b1 = tagged_block(0x22);

        let c1 = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            cow_write_block(&empty_file_dnode(BLOCK_SIZE as u64), 0, &b0, None, &mut ctx).unwrap()
        };

        for bad_off in [
            BlockId::new(1),
            layout.log_start(),
            layout.mirror_ub_start(),
        ] {
            let mut bad_dnode = c1.dnode;
            bad_dnode.root_bp.offset_blocks = bad_off;
            io.clear_counts();
            let mut ctx = CowCtx::new(&layout, Txg::new(2), false, &mut io, &mut cache, &mut alloc);
            // Writing block 1 would wrap root_bp into NodeSource::Wrapped; must fail before any I/O.
            assert_eq!(
                cow_write_block(&bad_dnode, 1, &b1, None, &mut ctx),
                Err(CowError::Tree(TreeError::OutOfDataRegion(bad_off)))
            );
            assert!(io.reads.is_empty());
            assert!(io.writes.is_empty());
        }
    }

    #[test]
    fn finalize_root_does_not_reread_written_root_when_cache_pinned() {
        let layout = make_layout(128);
        let mut io = CountingMemIo::new(layout.total_blocks());
        let mut cache = BlockCache::new(1).unwrap();
        let mut alloc = BumpAllocator::new(layout.data_start(), layout.data_end());

        // Fill and pin the single cache slot so insert_verified skips caching newly written blocks.
        let pinned_key = layout.data_start().checked_add(120).unwrap();
        cache
            .insert(pinned_key, &[0xAA; BLOCK_SIZE], false, None)
            .unwrap();
        cache.pin(pinned_key).unwrap();

        let b0 = tagged_block(0x10);
        let b1 = tagged_block(0x20);
        io.clear_counts();
        let c = {
            let mut ctx = CowCtx::new(&layout, Txg::new(1), false, &mut io, &mut cache, &mut alloc);
            cow_write_blocks(
                &empty_file_dnode(2 * BLOCK_SIZE as u64),
                &[(0, &b0), (1, &b1)],
                None,
                &mut ctx,
            )
            .unwrap()
        };
        assert_eq!(c.dnode.nlevels, 2);
        // Fresh tree write with pinned cache must perform zero reads (no re-read of written root).
        assert!(io.reads.is_empty());
    }
}
