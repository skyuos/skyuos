//! Transaction-group (TXG) dirty tracking, four-phase durability barrier
//! commit, and sticky fail-volume-on-error semantics (`docs/skyuos-design.md`
//! §§6.2, 7.1).
//!
//! ## Commit Durability Order
//!
//! Every dirty [`Pool::commit_txg`] strictly enforces the four-phase CoW commit
//! barrier:
//!
//! 1. **Tree blocks (CoW):** flush dirty [`ObjSet`] metadata (meta-dnode +
//!    `ObjSetRoot`) and persist the updated [`PoolAllocator`] free-extent tree
//!    (`alloc_tree`) into newly allocated blocks without overwriting any
//!    previously committed block. Freed blocks from prior TXGs
//!    (`birth_txg < curr_txg`) are recorded in `on_disk_free` **only** (never
//!    `allocatable`), so Phase 1 cannot overwrite them.
//! 2. **Barrier #1 (`FLUSH`):** call [`BlockIo::flush`] so every tree block is
//!    durable before any uberblock references it.
//! 3. **Uberblock (primary & mirror):** write the new [`Uberblock`] to slot
//!    `curr_txg % 32` in both the primary and mirror rings via
//!    [`write_uberblock_slot`].
//! 4. **Barrier #2 (`FLUSH`):** call [`BlockIo::flush`] so the new uberblock is
//!    durable before `committed_txg` advances or deferred frees can drain
//!    (`FS12`).
//!
//! ## Fail-Volume-On-Error Invariant
//!
//! If **any** write or `flush()` fails during Phases 1–4 (or any write fails
//! during an open TXG), the pool permanently transitions to
//! [`VolumeState::Failed`]. Subsequent mutations, commits, and deferred-free
//! drains return [`TxgError::VolumeFailed`], `committed_txg` never advances,
//! and no blocks are reused until the volume is reopened from disk.
//!
//! ## `FS12` Release-Path Integration
//!
//! [`Pool::commit_txg`] returns [`TxgCommitResult::freed`], containing all
//! non-hole `BlkPtr`s from prior TXGs (`birth_txg < committed_txg`) that were
//! recorded as free in the newly durable `alloc_tree` and remain in
//! `on_disk_free \ allocatable`. `FS12` routes each pointer through
//! `HeldForSend` / `DeferredFree` or calls [`Pool::drain_deferred_frees`] once
//! no snapshot or send hold references it. Blocks born and freed inside the
//! same uncommitted TXG (`birth_txg == curr_txg`) are returned directly to
//! `allocatable` during commit and excluded from [`TxgCommitResult::freed`].

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use crate::alloc_tree::{total_tree_blocks, AllocError, Extent, PoolAllocator};
use crate::blkptr::BlkPtr;
use crate::block_io::BlockIo;
use crate::cache::{BlockCache, CacheError};
use crate::cow::{
    cow_punch_hole, cow_truncate, cow_write_block, cow_write_blocks, BlockAllocError,
    BlockAllocator, CowCtx, CowError,
};
use crate::dnode::Dnode;
use crate::holds::{HoldError, HoldReleaseSummary, SendHoldTable};
use crate::objset::{ObjHandle, ObjSet, ObjSetError};
use crate::release::{HoldHook, NoHoldHook, ReleaseError, ReleaseOutcome, ReleaseTracker};
use crate::snapshot::{
    append_to_deadlist, append_to_loaded_deadlist, find_snapshot_by_id, find_snapshot_by_name,
    latest_snapshot_index, load_deadlist, prepare_snapshot_delete, DeadlistError,
    DeleteSnapshotResult,
};
use crate::tree::{read_object_block as tree_read_object_block, TreeError};
use crate::types::{BlockId, BlockIoError, Txg, BLOCK_SIZE};
use crate::uberblock::{
    open_newest_uberblock, write_uberblock_slot, ObjectType, PoolLayout, SnapshotSlot, Uberblock,
    UberblockError, MAX_SNAPSHOTS,
};

impl BlockAllocator for PoolAllocator {
    fn alloc_block(&mut self) -> Result<BlockId, BlockAllocError> {
        self.allocate_one().map_err(|err| match err {
            AllocError::NoSpace { .. } => BlockAllocError::NoSpace,
            AllocError::Io(io) => BlockAllocError::Io(io),
            // `allocate_one` always passes count = 1, so no other variant is expected.
            _ => BlockAllocError::NoSpace,
        })
    }
}

/// Health state of a mounted SnapFS [`Pool`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum VolumeState {
    /// Volume is healthy and accepts mutations, commits, and deferred-free drains.
    Clean,
    /// Volume encountered a write or flush failure and permanently refuses
    /// further mutations, commits, and block reuse until reopened from disk.
    Failed,
}

/// Errors produced by [`Pool`] and TXG commit operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TxgError {
    /// Volume permanently entered [`VolumeState::Failed`] after a prior write or flush error.
    VolumeFailed,
    /// Transaction group counter reached `u64::MAX` and cannot be incremented.
    TxgOverflow,
    /// Attempted TXG did not strictly exceed `committed_txg`.
    TxgRegression {
        /// Last durably committed transaction group.
        committed: Txg,
        /// Attempted transaction group.
        curr_txg: Txg,
    },
    /// Supplied [`PoolLayout`] did not match the pool or `BlockIo::num_blocks()`.
    LayoutMismatch,
    /// `log_head_block` was not strictly less than `layout.log_blocks()`.
    InvalidLogHeadBlock {
        /// Ring-relative log head offset.
        head: u64,
        /// Configured intent log length in blocks.
        log_blocks: u64,
    },
    /// `snapshot_count` exceeded [`MAX_SNAPSHOTS`].
    InvalidSnapshotCount(u32),
    /// Non-hole `BlkPtr` pointed outside `[data_start, data_end)`.
    OutOfDataRegion(BlockId),
    /// Allocator or `alloc_tree` error.
    Alloc(AllocError),
    /// Object-set error.
    ObjSet(ObjSetError),
    /// Uberblock validation, encoding, write, or open error.
    Uberblock(UberblockError),
    /// Underlying [`BlockIo`] error during write or flush barrier.
    Io(BlockIoError),
    /// Block cache error.
    Cache(CacheError),
    /// Verified tree traversal error.
    Tree(TreeError),
    /// Copy-on-Write error.
    Cow(CowError),
    /// Release path / `DeferredFree` tracker error (`FS12`).
    Release(ReleaseError),
    /// User snapshot or on-disk deadlist error (`FS15`/`FS16`).
    Deadlist(DeadlistError),
    /// Send-hold management error (`FS20`).
    Hold(HoldError),
}

impl TxgError {
    /// Returns `true` if this error wraps a [`BlockIoError`] from the underlying device.
    pub const fn is_io_error(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::Alloc(AllocError::Io(_))
                | Self::Release(ReleaseError::Alloc(AllocError::Io(_)))
                | Self::Deadlist(
                    DeadlistError::Io(_)
                        | DeadlistError::Alloc(AllocError::Io(_))
                        | DeadlistError::Release(ReleaseError::Alloc(AllocError::Io(_)))
                )
                | Self::Hold(HoldError::Release(ReleaseError::Alloc(AllocError::Io(_))))
                | Self::ObjSet(
                    ObjSetError::Io(_)
                        | ObjSetError::Cow(CowError::Io(_) | CowError::Tree(TreeError::Io(_)))
                        | ObjSetError::Tree(TreeError::Io(_))
                )
                | Self::Uberblock(UberblockError::Io(_))
                | Self::Tree(TreeError::Io(_))
                | Self::Cow(CowError::Io(_) | CowError::Tree(TreeError::Io(_)))
        )
    }

    /// Returns `true` if this error represents an out-of-space condition that
    /// may succeed after revoking volatile send holds (`FS21` / §6.3 step 4).
    pub const fn is_no_space(&self) -> bool {
        matches!(
            self,
            Self::Alloc(AllocError::NoSpace { .. })
                | Self::Release(ReleaseError::Alloc(AllocError::NoSpace { .. }))
                | Self::Deadlist(DeadlistError::Alloc(AllocError::NoSpace { .. }))
                | Self::ObjSet(ObjSetError::NoSpace | ObjSetError::Cow(CowError::NoSpace))
                | Self::Cow(CowError::NoSpace)
        )
    }
}

impl fmt::Display for TxgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VolumeFailed => f.write_str("volume is permanently failed"),
            Self::TxgOverflow => f.write_str("transaction group counter overflowed u64"),
            Self::TxgRegression {
                committed,
                curr_txg,
            } => write!(
                f,
                "curr_txg {} does not strictly exceed committed_txg {}",
                curr_txg.get(),
                committed.get()
            ),
            Self::LayoutMismatch => {
                f.write_str("pool layout does not match device capacity or pool bounds")
            }
            Self::InvalidLogHeadBlock { head, log_blocks } => write!(
                f,
                "log_head_block {head} out of range for log_num_blocks {log_blocks}"
            ),
            Self::InvalidSnapshotCount(count) => {
                write!(f, "snapshot_count {count} exceeds maximum {MAX_SNAPSHOTS}")
            }
            Self::OutOfDataRegion(block) => {
                write!(f, "BlkPtr offset {} is outside data region", block.get())
            }
            Self::Alloc(err) => write!(f, "TXG allocator error: {err}"),
            Self::ObjSet(err) => write!(f, "TXG object-set error: {err}"),
            Self::Uberblock(err) => write!(f, "TXG uberblock error: {err}"),
            Self::Io(err) => write!(f, "TXG block I/O error: {err}"),
            Self::Cache(err) => write!(f, "TXG block cache error: {err}"),
            Self::Tree(err) => write!(f, "TXG tree error: {err}"),
            Self::Cow(err) => write!(f, "TXG CoW error: {err}"),
            Self::Release(err) => write!(f, "TXG release error: {err}"),
            Self::Deadlist(err) => write!(f, "TXG snapshot/deadlist error: {err}"),
            Self::Hold(err) => write!(f, "TXG send-hold error: {err}"),
        }
    }
}

impl core::error::Error for TxgError {}

impl From<AllocError> for TxgError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl From<ObjSetError> for TxgError {
    #[inline]
    fn from(err: ObjSetError) -> Self {
        Self::ObjSet(err)
    }
}

impl From<UberblockError> for TxgError {
    #[inline]
    fn from(err: UberblockError) -> Self {
        Self::Uberblock(err)
    }
}

impl From<BlockIoError> for TxgError {
    #[inline]
    fn from(err: BlockIoError) -> Self {
        Self::Io(err)
    }
}

impl From<CacheError> for TxgError {
    #[inline]
    fn from(err: CacheError) -> Self {
        Self::Cache(err)
    }
}

impl From<TreeError> for TxgError {
    #[inline]
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl From<CowError> for TxgError {
    #[inline]
    fn from(err: CowError) -> Self {
        Self::Cow(err)
    }
}

impl From<ReleaseError> for TxgError {
    #[inline]
    fn from(err: ReleaseError) -> Self {
        Self::Release(err)
    }
}

impl From<DeadlistError> for TxgError {
    #[inline]
    fn from(err: DeadlistError) -> Self {
        Self::Deadlist(err)
    }
}

impl From<HoldError> for TxgError {
    #[inline]
    fn from(err: HoldError) -> Self {
        Self::Hold(err)
    }
}

/// Outcome of a successful [`Pool::commit_txg`] call, designed to be consumed
/// directly by `FS12` (`release`) and `FS15` (deadlists).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxgCommitResult {
    /// Durably committed TXG (or existing `committed_txg` on a clean no-op).
    pub committed_txg: Txg,
    /// Durable [`Uberblock`] matching `committed_txg` (`None` only on a no-op
    /// before TXG 1 has ever been committed).
    pub uberblock: Option<Uberblock>,
    /// All live non-hole [`BlkPtr`]s newly allocated during this TXG (data,
    /// meta-dnode, `ObjSetRoot`, and `alloc_tree` blocks), excluding any
    /// same-TXG ephemeral allocations that were freed before commit (unless
    /// subsequently reallocated into the new `alloc_tree`).
    pub allocated: Vec<BlkPtr>,
    /// All non-hole [`BlkPtr`]s from **prior** TXGs (`birth_txg < committed_txg`)
    /// freed during this TXG and recorded in `on_disk_free \ allocatable`.
    ///
    /// When snapshots exist (`snapshot_count > 0`), dataset blocks with
    /// `birth_txg <= latest_snap_txg` are excluded here and placed in
    /// [`Self::snapshot_deadlist_candidates`] instead. Pool-global `alloc_tree`
    /// blocks are always routed here. Same-TXG ephemeral frees
    /// (`birth_txg == curr_txg`) are already returned to `allocatable` during
    /// commit and excluded from both lists.
    pub freed: Vec<BlkPtr>,
    /// Non-hole dataset [`BlkPtr`]s freed during this TXG with
    /// `birth_txg <= latest_snap_txg` (§6.2 Rule 1 / Invariant 3).
    ///
    /// These blocks are **not** marked `on_disk_free` or `allocatable` in
    /// `alloc_tree`; [`Pool::commit_txg`] appends them to `Deadlist[S_latest]`
    /// during Phase 1b' (`FS15`).
    pub snapshot_deadlist_candidates: Vec<BlkPtr>,
    /// Total live (non-free) 4 KiB blocks in the data region after commit
    /// (including blocks retained in [`Self::snapshot_deadlist_candidates`]).
    pub used_blocks: u64,
    /// `true` if the four-phase commit barrier ran; `false` on a clean no-op.
    pub wrote_uberblock: bool,
}

/// Single-device SnapFS pool combining dirty tracking, [`ObjSet`],
/// [`PoolAllocator`], verified [`BlockCache`], and the four-phase TXG commit
/// barrier (`tree blocks -> FLUSH -> uberblock -> FLUSH`).
pub struct Pool {
    layout: PoolLayout,
    state: VolumeState,
    committed_txg: Txg,
    curr_txg: Txg,
    objset: ObjSet,
    allocator: PoolAllocator,
    cache: BlockCache,
    last_uberblock: Option<Uberblock>,
    /// Non-hole `BlkPtr`s making up the currently committed `alloc_tree`.
    alloc_tree_bps: Vec<BlkPtr>,
    /// Newly allocated non-hole `BlkPtr`s accumulated during `curr_txg`.
    pending_allocated: Vec<BlkPtr>,
    /// Freed non-hole `BlkPtr`s accumulated during `curr_txg` awaiting commit.
    pending_freed: FreedList,
    log_key: [u8; 32],
    log_replay_from: u64,
    log_head_block: u64,
    snapshot_count: u32,
    snapshots: [SnapshotSlot; MAX_SNAPSHOTS],
    metadata_dirty: bool,
}

/// [`Pool::headroom`] may return less than there is only from this many blocks on.
const EXACT_HEADROOM_BELOW: i64 = 256;

/// Freed `BlkPtr`s in the order they were freed, each block at most once.
#[derive(Clone, Default)]
struct FreedList {
    list: Vec<BlkPtr>,
    blocks: BTreeSet<BlockId>,
}

impl FreedList {
    /// Appends `bp`, or returns `false` if its block is in the list already.
    fn push(&mut self, bp: BlkPtr) -> bool {
        let is_new = self.blocks.insert(bp.offset_blocks);
        if is_new {
            self.list.push(bp);
        }
        is_new
    }

    /// Drops all but the first `len` entries.
    fn truncate(&mut self, len: usize) {
        for bp in self.list.drain(len.min(self.list.len())..) {
            self.blocks.remove(&bp.offset_blocks);
        }
    }

    /// Returns how many runs of adjacent blocks the list consists of.
    fn runs(&self) -> usize {
        let mut next = None;
        let is_new = |block: &&BlockId| next.replace(block.get() + 1) != Some(block.get());
        self.blocks.iter().filter(is_new).count()
    }
}

pub(crate) struct PoolTxnSnapshot {
    objset: ObjSet,
    allocator: PoolAllocator,
    pending_allocated_len: usize,
    pending_freed_len: usize,
    metadata_dirty: bool,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("layout", &self.layout)
            .field("state", &self.state)
            .field("committed_txg", &self.committed_txg)
            .field("curr_txg", &self.curr_txg)
            .field("objset", &self.objset)
            .field("allocator", &self.allocator)
            .field("cache_len", &self.cache.len())
            .field("cache_capacity", &self.cache.capacity())
            .field("last_uberblock", &self.last_uberblock)
            .field("alloc_tree_bps_len", &self.alloc_tree_bps.len())
            .field("pending_allocated_len", &self.pending_allocated.len())
            .field("pending_freed_len", &self.pending_freed.list.len())
            .field("log_replay_from", &self.log_replay_from)
            .field("log_head_block", &self.log_head_block)
            .field("snapshot_count", &self.snapshot_count)
            .field("metadata_dirty", &self.metadata_dirty)
            .finish()
    }
}

impl Pool {
    /// Creates a fresh uncommitted in-memory pool over `layout` with
    /// `committed_txg == Txg::ZERO` and `curr_txg == Txg::new(1)`.
    ///
    /// The first [`Self::commit_txg`] persists TXG 1 (initial `ObjSetRoot`,
    /// `alloc_tree`, and primary/mirror uberblock slots).
    pub fn new_empty(
        layout: PoolLayout,
        log_key: [u8; 32],
        cache_capacity: usize,
    ) -> Result<Self, TxgError> {
        let cache = BlockCache::new(cache_capacity)?;
        Ok(Self {
            allocator: PoolAllocator::new_empty_pool(&layout),
            layout,
            state: VolumeState::Clean,
            committed_txg: Txg::ZERO,
            curr_txg: Txg::new(1),
            objset: ObjSet::empty(),
            cache,
            last_uberblock: None,
            alloc_tree_bps: Vec::new(),
            pending_allocated: Vec::new(),
            pending_freed: FreedList::default(),
            log_key,
            log_replay_from: 0,
            log_head_block: 0,
            snapshot_count: 0,
            snapshots: [SnapshotSlot::empty(); MAX_SNAPSHOTS],
            metadata_dirty: true,
        })
    }

    /// Opens an existing pool from the newest valid uberblock across the
    /// primary and mirror rings.
    ///
    /// Returns `Ok(None)` if no valid uberblock exists and `min_txg` allows it.
    pub fn open(
        io: &mut impl BlockIo,
        layout: PoolLayout,
        min_txg: Option<Txg>,
        cache_capacity: usize,
    ) -> Result<Option<Self>, TxgError> {
        let Some((ub, _slot_blk)) = open_newest_uberblock(io, layout, min_txg)? else {
            return Ok(None);
        };
        let mut cache = BlockCache::new(cache_capacity)?;
        let objset = ObjSet::open(&ub.root_bp, io, &mut cache, &layout)?;
        let (allocator, alloc_tree_bps) =
            PoolAllocator::load_from_disk_with_nodes(&layout, ub.alloc_tree_bp, io)?;
        let curr_txg = ub.txg.next().unwrap_or(ub.txg);

        Ok(Some(Self {
            layout,
            state: VolumeState::Clean,
            committed_txg: ub.txg,
            curr_txg,
            objset,
            allocator,
            cache,
            log_key: ub.log_key,
            log_replay_from: ub.log_replay_from,
            log_head_block: ub.log_head_block,
            snapshot_count: ub.snapshot_count,
            snapshots: ub.snapshots,
            last_uberblock: Some(ub),
            alloc_tree_bps,
            pending_allocated: Vec::new(),
            pending_freed: FreedList::default(),
            metadata_dirty: false,
        }))
    }

    /// Returns the volume's current health state ([`VolumeState::Clean`] or
    /// [`VolumeState::Failed`]).
    #[inline]
    pub const fn state(&self) -> VolumeState {
        self.state
    }

    /// Permanently transitions the volume into [`VolumeState::Failed`].
    #[inline]
    pub fn fail_volume(&mut self) {
        self.state = VolumeState::Failed;
    }

    /// Returns the pool's physical region layout.
    #[inline]
    pub const fn layout(&self) -> &PoolLayout {
        &self.layout
    }

    /// Returns the last durably committed TXG (`Txg::ZERO` before TXG 1 commits).
    #[inline]
    pub const fn committed_txg(&self) -> Txg {
        self.committed_txg
    }

    /// Returns the currently open TXG to be assigned on the next commit.
    #[inline]
    pub const fn curr_txg(&self) -> Txg {
        self.curr_txg
    }

    /// Returns the last durably committed [`Uberblock`], if any.
    #[inline]
    pub const fn last_uberblock(&self) -> Option<&Uberblock> {
        self.last_uberblock.as_ref()
    }

    /// Returns an immutable reference to the active [`ObjSet`].
    #[inline]
    pub const fn objset(&self) -> &ObjSet {
        &self.objset
    }

    /// Returns an immutable reference to the pool [`PoolAllocator`].
    #[inline]
    pub const fn allocator(&self) -> &PoolAllocator {
        &self.allocator
    }

    /// Returns an immutable reference to the verified [`BlockCache`].
    #[inline]
    pub const fn cache(&self) -> &BlockCache {
        &self.cache
    }

    /// Returns a mutable reference to the verified [`BlockCache`].
    #[inline]
    pub fn cache_mut(&mut self) -> &mut BlockCache {
        &mut self.cache
    }

    /// Returns newly allocated `BlkPtr`s accumulated in the current open TXG.
    #[inline]
    pub fn pending_allocated(&self) -> &[BlkPtr] {
        &self.pending_allocated
    }

    /// Returns freed `BlkPtr`s accumulated in the current open TXG.
    #[inline]
    pub fn pending_freed(&self) -> &[BlkPtr] {
        &self.pending_freed.list
    }

    /// Returns `true` if any uncommitted change awaits [`Self::commit_txg`].
    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.last_uberblock.is_none()
            || self.objset.has_dirty()
            || !self.pending_allocated.is_empty()
            || !self.pending_freed.list.is_empty()
            || self.metadata_dirty
    }

    /// Returns the heap bytes of per-block and per-object state that the open TXG
    /// holds until [`Self::commit_txg`] releases it.
    #[inline]
    pub fn uncommitted_bytes(&self) -> usize {
        (self.pending_allocated.len() + self.pending_freed.list.len()) * size_of::<BlkPtr>()
            + self.objset.dirty_count() * size_of::<Dnode>()
    }

    /// Returns how many blocks can be allocated on top of what the next commit
    /// needs for itself. Negative if that commit may run out of space.
    ///
    /// The need is an upper bound, except that the list of blocks which a user
    /// snapshot still holds is not counted.
    pub fn headroom(&self) -> i64 {
        let free = i64::try_from(self.allocator.allocatable_blocks()).unwrap_or(i64::MAX);
        let flushed = self.objset.flush_blocks();
        let after = free.saturating_sub_unsigned(flushed);
        // The commit also frees the old copies of the blocks it writes for the object set
        // and for the allocation tree. Allocating those of the tree can split one extent.
        let extents = self.allocator.on_disk_free_extents().len()
            + flushed as usize
            + self.alloc_tree_bps.len()
            + 1;
        let tree_blocks = |freed| total_tree_blocks(extents + freed).unwrap_or(usize::MAX) as u64;
        // Counting the runs takes longer, and matters only if there is little space.
        let freed = self.pending_freed.list.len();
        if after >= EXACT_HEADROOM_BELOW.saturating_add_unsigned(tree_blocks(freed)) {
            return after.saturating_sub_unsigned(tree_blocks(freed));
        }
        after.saturating_sub_unsigned(tree_blocks(self.pending_freed.runs()))
    }

    /// Returns the number of live (non-free) 4 KiB blocks in the CoW data region.
    #[inline]
    pub fn used_blocks(&self) -> u64 {
        self.layout
            .data_blocks()
            .saturating_sub(self.allocator.on_disk_free_blocks())
    }

    /// Marks uberblock metadata dirty so the next [`Self::commit_txg`] writes
    /// a new uberblock even if no object-set slots changed.
    #[inline]
    pub fn mark_metadata_dirty(&mut self) {
        self.metadata_dirty = true;
    }

    /// Updates intent-log replay cursor fields to be persisted in the next uberblock.
    pub fn set_log_state(
        &mut self,
        log_replay_from: u64,
        log_head_block: u64,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if log_head_block >= self.layout.log_blocks() {
            return Err(TxgError::InvalidLogHeadBlock {
                head: log_head_block,
                log_blocks: self.layout.log_blocks(),
            });
        }
        if self.log_replay_from != log_replay_from || self.log_head_block != log_head_block {
            self.log_replay_from = log_replay_from;
            self.log_head_block = log_head_block;
            self.metadata_dirty = true;
        }
        Ok(())
    }

    /// Updates the per-session intent-log MAC key to be persisted in the next uberblock.
    pub fn set_log_key(&mut self, log_key: [u8; 32]) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if self.log_key != log_key {
            self.log_key = log_key;
            self.metadata_dirty = true;
        }
        Ok(())
    }

    /// Replaces the durable snapshot table to be persisted in the next uberblock.
    pub fn set_snapshots(
        &mut self,
        snapshot_count: u32,
        snapshots: [SnapshotSlot; MAX_SNAPSHOTS],
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if (snapshot_count as usize) > MAX_SNAPSHOTS {
            return Err(TxgError::InvalidSnapshotCount(snapshot_count));
        }
        self.snapshot_count = snapshot_count;
        self.snapshots = snapshots;
        self.metadata_dirty = true;
        Ok(())
    }

    /// Returns the active snapshot slots (`&self.snapshots[..self.snapshot_count]`).
    #[inline]
    pub fn snapshots(&self) -> &[SnapshotSlot] {
        let count = (self.snapshot_count as usize).min(MAX_SNAPSHOTS);
        &self.snapshots[..count]
    }

    /// Returns the active snapshot with the highest `txg`, if any.
    #[inline]
    pub fn latest_snapshot(&self) -> Option<&SnapshotSlot> {
        let snaps = self.snapshots();
        latest_snapshot_index(snaps).map(|idx| &snaps[idx])
    }

    /// Finds an active snapshot by its exact UTF-8 name.
    #[inline]
    pub fn find_snapshot(&self, name: &str) -> Option<&SnapshotSlot> {
        find_snapshot_by_name(self.snapshots(), name).map(|(_, slot)| slot)
    }

    /// Finds an active snapshot by its unique `snap_id`.
    #[inline]
    pub fn find_snapshot_by_id(&self, snap_id: u64) -> Option<&SnapshotSlot> {
        find_snapshot_by_id(self.snapshots(), snap_id).map(|(_, slot)| slot)
    }

    /// Returns the read-only object-set root [`BlkPtr`] of the named snapshot.
    #[inline]
    pub fn snapshot_root(&self, name: &str) -> Option<BlkPtr> {
        self.find_snapshot(name).map(|slot| slot.root_bp)
    }

    /// Opens the named snapshot's immutable [`ObjSet`] for read-only inspection.
    pub fn open_snapshot_objset(
        &mut self,
        name: &str,
        io: &mut impl BlockIo,
    ) -> Result<ObjSet, TxgError> {
        self.ensure_clean()?;
        let root_bp = self
            .snapshot_root(name)
            .ok_or(DeadlistError::SnapshotNotFound)?;
        Ok(ObjSet::open(&root_bp, io, &mut self.cache, &self.layout)?)
    }

    /// Creates a new user snapshot referencing the last durably committed
    /// uberblock (`committed_txg`, `root_bp`) with an empty deadlist
    /// (`BlkPtr::hole()`), staging it for persistence on the next
    /// [`Self::commit_txg`].
    pub fn create_snapshot(&mut self, name: &str) -> Result<SnapshotSlot, TxgError> {
        self.ensure_clean()?;
        let last_ub = self
            .last_uberblock
            .as_ref()
            .ok_or(DeadlistError::NoCommittedState)?;
        let count = self.snapshot_count as usize;
        if count >= MAX_SNAPSHOTS {
            return Err(TxgError::Deadlist(DeadlistError::SnapshotTableFull));
        }
        let active = &self.snapshots[..count];
        if find_snapshot_by_name(active, name).is_some() {
            return Err(TxgError::Deadlist(DeadlistError::DuplicateSnapshotName));
        }
        if let Some(latest_idx) = latest_snapshot_index(active) {
            let prev = active[latest_idx].txg;
            if last_ub.txg <= prev {
                return Err(TxgError::Deadlist(DeadlistError::SnapshotTxgNotAscending {
                    prev,
                    current: last_ub.txg,
                }));
            }
        }
        let next_id = active
            .iter()
            .map(|s| s.snap_id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(DeadlistError::SnapIdOverflow)?;
        let slot = SnapshotSlot::new(next_id, last_ub.txg, name, last_ub.root_bp, BlkPtr::hole())
            .map_err(DeadlistError::Snapshot)?;
        self.snapshots[count] = slot;
        self.snapshot_count = (count + 1) as u32;
        self.metadata_dirty = true;
        Ok(slot)
    }

    /// Deletes the named user snapshot under §6.2 Rule 2 and commits the
    /// resulting state atomically at `curr_txg` (`deleting_txg`).
    ///
    /// - Never waits on active send holds; every released block (entries with
    ///   `birth_txg > S_{k-1}.txg`, all entries if `S_k` is the oldest snapshot,
    ///   plus deleted `Deadlist[S_k]` and superseded `Deadlist[S_{k-1}]` node
    ///   blocks) passes through `tracker` and `hold_hook` with
    ///   `freeing_txg = deleting_txg` strictly after Barrier #2 succeeds.
    /// - Entries with `birth_txg <= S_{k-1}.txg` merge into `Deadlist[S_{k-1}]`
    ///   (strictly sorted, duplicate-free).
    /// - Non-I/O errors (including `SnapshotNotFound`, corrupt deadlists,
    ///   `NoSpace`, and `ReleaseError`) roll back pool state cleanly without
    ///   mutating `tracker` or `hold_hook`.
    /// - Any I/O error permanently latches [`VolumeState::Failed`].
    pub fn delete_snapshot<H: HoldHook>(
        &mut self,
        name: &str,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        tracker: &mut ReleaseTracker,
        hold_hook: &mut H,
    ) -> Result<DeleteSnapshotResult, TxgError> {
        self.ensure_clean()?;
        let snap_id = self
            .find_snapshot(name)
            .ok_or(DeadlistError::SnapshotNotFound)?
            .snap_id;
        self.delete_snapshot_by_id(snap_id, io, timestamp_ns, tracker, hold_hook)
    }

    /// Deletes the user snapshot identified by `snap_id` under §6.2 Rule 2 and
    /// commits the resulting state atomically at `curr_txg` (`deleting_txg`).
    pub fn delete_snapshot_by_id<H: HoldHook>(
        &mut self,
        snap_id: u64,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        tracker: &mut ReleaseTracker,
        hold_hook: &mut H,
    ) -> Result<DeleteSnapshotResult, TxgError> {
        match self.commit_txg_internal(
            io,
            timestamp_ns,
            false,
            true,
            None,
            Some(tracker),
            Some(snap_id),
            Some(hold_hook),
            None,
            true,
        )? {
            (CommitCheckOutcome::Committed(_), Some(delete_res)) => Ok(*delete_res),
            (CommitCheckOutcome::Committed(_), None) => {
                unreachable!("delete_snap_id was Some, expected DeleteSnapshotResult")
            }
            (CommitCheckOutcome::RootDigestMismatch { .. }, _) => {
                unreachable!("root digest check is skipped when expected_root_logical is None")
            }
        }
    }

    /// Releases (or revokes) an active volatile send hold against this pool's
    /// allocator and `tracker` (`FS20`), refusing mutation if the pool has
    /// entered [`VolumeState::Failed`].
    pub fn release_hold(
        &mut self,
        holds: &mut SendHoldTable,
        hold_id: u64,
        tracker: &mut ReleaseTracker,
    ) -> Result<HoldReleaseSummary, TxgError> {
        self.ensure_clean()?;
        Ok(holds.release_hold(hold_id, self.curr_txg, tracker, &mut self.allocator)?)
    }

    /// Loads and strictly verifies the deadlist entries for the named snapshot.
    pub fn read_snapshot_deadlist(
        &self,
        name: &str,
        io: &mut impl BlockIo,
    ) -> Result<Vec<BlkPtr>, TxgError> {
        let slot = self
            .find_snapshot(name)
            .ok_or(DeadlistError::SnapshotNotFound)?;
        let max_txg = self.committed_txg.max(slot.txg);
        Ok(load_deadlist(
            &self.layout,
            slot.deadlist_bp,
            slot.txg,
            max_txg,
            io,
        )?)
    }

    /// Loads and strictly verifies the deadlist entries for the snapshot with `snap_id`.
    pub fn read_snapshot_deadlist_by_id(
        &self,
        snap_id: u64,
        io: &mut impl BlockIo,
    ) -> Result<Vec<BlkPtr>, TxgError> {
        let slot = self
            .find_snapshot_by_id(snap_id)
            .ok_or(DeadlistError::SnapshotNotFound)?;
        let max_txg = self.committed_txg.max(slot.txg);
        Ok(load_deadlist(
            &self.layout,
            slot.deadlist_bp,
            slot.txg,
            max_txg,
            io,
        )?)
    }

    /// Records a newly allocated non-hole `BlkPtr` in the current open TXG.
    pub fn record_allocated(&mut self, bp: BlkPtr) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if bp.is_hole() {
            return Ok(());
        }
        if !self.layout.is_data_block(bp.offset_blocks) {
            return Err(TxgError::OutOfDataRegion(bp.offset_blocks));
        }
        self.pending_allocated.push(bp);
        Ok(())
    }

    /// Records a freed non-hole `BlkPtr` in the current open TXG.
    ///
    /// Rejects duplicate entries for the same physical block offset with
    /// [`AllocError::DoubleFree`].
    pub fn record_freed(&mut self, bp: BlkPtr) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if bp.is_hole() {
            return Ok(());
        }
        if !self.layout.is_data_block(bp.offset_blocks) {
            return Err(TxgError::OutOfDataRegion(bp.offset_blocks));
        }
        if !self.pending_freed.push(bp) {
            return Err(TxgError::Alloc(AllocError::DoubleFree(Extent {
                start_block: bp.offset_blocks,
                len_blocks: 1,
            })));
        }
        Ok(())
    }

    /// Allocates a new user object in the active [`ObjSet`].
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_object(
        &mut self,
        io: &mut impl BlockIo,
        obj_type: ObjectType,
        mode: u32,
        uid: u32,
        gid: u32,
        now_ns: u64,
    ) -> Result<ObjHandle, TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let handle = self.objset.alloc_object(
            obj_type,
            mode,
            uid,
            gid,
            now_ns,
            io,
            &mut self.cache,
            &self.layout,
        )?;
        Ok(handle)
    }

    /// Allocates a new user object at the exact `expected` [`ObjHandle`] for
    /// deterministic intent-log `Create` replay (`FS30`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn alloc_object_at(
        &mut self,
        io: &mut impl BlockIo,
        expected: ObjHandle,
        obj_type: ObjectType,
        mode: u32,
        uid: u32,
        gid: u32,
        now_ns: u64,
    ) -> Result<ObjHandle, TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let handle = self.objset.alloc_object_at(
            expected,
            obj_type,
            mode,
            uid,
            gid,
            now_ns,
            io,
            &mut self.cache,
            &self.layout,
        )?;
        Ok(handle)
    }

    /// Sets the dataset root directory ID to a live directory handle.
    pub fn set_root_dir(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.objset
            .set_root_dir(handle, io, &mut self.cache, &self.layout)?;
        Ok(())
    }

    /// Reads the live [`Dnode`] identified by `handle`, rejecting stale generations.
    pub fn get_dnode_checked(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
    ) -> Result<Dnode, TxgError> {
        Ok(self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?)
    }

    /// Reads a single 4 KiB logical block from `handle` into `out`, verifying
    /// `phys_blake3` at every level.
    pub fn read_object_block(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        block_idx: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), TxgError> {
        let dnode = self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?;
        tree_read_object_block(io, &mut self.cache, &self.layout, &dnode, block_idx, out)?;
        Ok(())
    }

    /// Writes a single 4 KiB logical block to `handle` via CoW, tracking all
    /// newly allocated and freed `BlkPtr`s for the current TXG.
    pub fn write_object_block(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        block_idx: u64,
        data: &[u8; BLOCK_SIZE],
        new_size: Option<u64>,
        try_lz4: bool,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let dnode = self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?;
        let commit = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match cow_write_block(&dnode, block_idx, data, new_size, &mut ctx) {
                Ok(c) => c,
                Err(failure) => {
                    let err = TxgError::Cow(failure.error);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    } else {
                        self.rollback_same_txg_allocations(&failure.allocated);
                    }
                    return Err(err);
                }
            }
        };
        self.apply_cow_commit(io, handle, commit)
    }

    /// Writes a batch of 4 KiB logical blocks to `handle` in a single CoW pass.
    pub fn write_object_blocks(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        writes: &[(u64, &[u8; BLOCK_SIZE])],
        new_size: Option<u64>,
        try_lz4: bool,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let dnode = self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?;
        let commit = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match cow_write_blocks(&dnode, writes, new_size, &mut ctx) {
                Ok(c) => c,
                Err(failure) => {
                    let err = TxgError::Cow(failure.error);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    } else {
                        self.rollback_same_txg_allocations(&failure.allocated);
                    }
                    return Err(err);
                }
            }
        };
        self.apply_cow_commit(io, handle, commit)
    }

    /// Punches a sparse hole across `[first_block, first_block + count)` in `handle`.
    pub fn punch_hole(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        first_block: u64,
        count: u64,
        try_lz4: bool,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let dnode = self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?;
        let commit = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match cow_punch_hole(&dnode, first_block, count, &mut ctx) {
                Ok(c) => c,
                Err(failure) => {
                    let err = TxgError::Cow(failure.error);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    } else {
                        self.rollback_same_txg_allocations(&failure.allocated);
                    }
                    return Err(err);
                }
            }
        };
        self.apply_cow_commit(io, handle, commit)
    }

    /// Truncates or extends `handle` to `new_size` bytes via CoW.
    pub fn truncate_object(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        new_size: u64,
        try_lz4: bool,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let dnode = self
            .objset
            .get_dnode_checked(handle, io, &mut self.cache, &self.layout)?;
        let commit = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match cow_truncate(&dnode, new_size, &mut ctx) {
                Ok(c) => c,
                Err(failure) => {
                    let err = TxgError::Cow(failure.error);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    } else {
                        self.rollback_same_txg_allocations(&failure.allocated);
                    }
                    return Err(err);
                }
            }
        };
        self.apply_cow_commit(io, handle, commit)
    }

    /// Frees `handle` and queues all of its non-hole subtree `BlkPtr`s in
    /// `pending_freed` for the current TXG commit.
    pub fn free_object(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        let freed = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                false,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match self.objset.free_object(handle, &mut ctx) {
                Ok(f) => f,
                Err(obj_err) => {
                    let err = TxgError::ObjSet(obj_err);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    }
                    return Err(err);
                }
            }
        };
        for bp in freed {
            self.record_freed(bp)?;
        }
        Ok(())
    }

    /// Moves a single freed `BlkPtr` from `on_disk_free` into `allocatable`.
    ///
    /// Callers (`FS12`) must only invoke this once the freeing TXG is durable
    /// and no snapshot or send hold references `bp`.
    pub fn drain_deferred_free(&mut self, bp: BlkPtr) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if bp.is_hole() {
            return Ok(());
        }
        let ext = Extent::new(bp.offset_blocks, 1)?;
        self.allocator.make_allocatable(ext)?;
        Ok(())
    }

    /// Moves a slice of freed `BlkPtr`s from `on_disk_free` into `allocatable`.
    pub fn drain_deferred_frees(&mut self, bps: &[BlkPtr]) -> Result<(), TxgError> {
        self.ensure_clean()?;
        for &bp in bps {
            self.drain_deferred_free(bp)?;
        }
        Ok(())
    }

    /// Drains all entries in `tracker` whose `freeing_txg <= self.committed_txg`
    /// into this pool's `allocatable` set (`FS12`).
    ///
    /// Because `committed_txg` advances strictly after Phase 4 (barrier #2
    /// `FLUSH`), this can never drain an uncommitted or failed TXG. Returns
    /// [`TxgError::VolumeFailed`] without touching `tracker` when the pool is
    /// in [`VolumeState::Failed`].
    pub fn drain_deferred_tracker(
        &mut self,
        tracker: &mut ReleaseTracker,
    ) -> Result<Vec<BlkPtr>, TxgError> {
        self.ensure_clean()?;
        Ok(tracker.drain_durable(self.committed_txg, &mut self.allocator)?)
    }

    /// Commits the current open TXG using the strict four-phase durability
    /// barrier:
    ///
    /// 1. Write dirty tree blocks (`ObjSet` meta-dnode + `ObjSetRoot`, then
    ///    `alloc_tree`).
    /// 2. `io.flush()` (barrier #1).
    /// 3. Write the new `Uberblock` to slot `curr_txg % 32` in both primary and
    ///    mirror rings.
    /// 4. `io.flush()` (barrier #2).
    ///
    /// When `!force && !self.is_dirty()`, returns a clean no-op
    /// [`TxgCommitResult`] (`wrote_uberblock == false`) without writing or
    /// flushing. Any write or flush failure transitions the pool permanently to
    /// [`VolumeState::Failed`] without advancing `committed_txg`.
    pub fn commit_txg(
        &mut self,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
    ) -> Result<TxgCommitResult, TxgError> {
        match self.commit_txg_checked(io, timestamp_ns, try_lz4, force, None, None)? {
            CommitCheckOutcome::Committed(res) => Ok(*res),
            CommitCheckOutcome::RootDigestMismatch { .. } => {
                unreachable!("root digest check is skipped when expected_root_logical is None")
            }
        }
    }

    #[inline]
    pub(crate) fn has_uncommitted_dataset_changes(&self) -> bool {
        self.objset.has_dirty()
            || !self.pending_allocated.is_empty()
            || !self.pending_freed.list.is_empty()
    }

    #[inline]
    pub(crate) fn objset_mut(&mut self) -> &mut ObjSet {
        &mut self.objset
    }

    #[inline]
    pub(crate) fn objset_and_cache_mut(&mut self) -> (&mut ObjSet, &mut BlockCache) {
        (&mut self.objset, &mut self.cache)
    }

    #[inline]
    pub(crate) fn check_txg_ready(&self, io: &impl BlockIo) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if io.num_blocks() != self.layout.total_blocks() {
            return Err(TxgError::LayoutMismatch);
        }
        self.ensure_txg_writable()?;
        if self.curr_txg <= self.committed_txg {
            return Err(TxgError::TxgRegression {
                committed: self.committed_txg,
                curr_txg: self.curr_txg,
            });
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn snapshot_tx(&self) -> PoolTxSnapshot {
        PoolTxSnapshot {
            objset: self.objset.clone(),
            allocator: self.allocator.clone(),
            pending_allocated: self.pending_allocated.clone(),
            pending_freed: self.pending_freed.clone(),
            metadata_dirty: self.metadata_dirty,
        }
    }

    /// Restores uncommitted in-memory state after a non-I/O failure or digest
    /// mismatch and invalidates cached entries for blocks allocated since `snap`.
    pub(crate) fn restore_tx(&mut self, snap: PoolTxSnapshot) {
        let base_alloc_len = snap.pending_allocated.len();
        if self.pending_allocated.len() > base_alloc_len {
            for bp in &self.pending_allocated[base_alloc_len..] {
                if !bp.is_hole() {
                    let _ = self.cache.invalidate(bp.offset_blocks);
                }
            }
        }
        self.objset = snap.objset;
        self.allocator = snap.allocator;
        self.pending_allocated = snap.pending_allocated;
        self.pending_freed = snap.pending_freed;
        self.metadata_dirty = snap.metadata_dirty;
    }

    /// Pre-validates `tracker` (and optionally `held_check`) before Barrier #1
    /// and uberblock publish, returning `TxgCommitResult` without enqueueing
    /// `prior_freed` directly into `DeferredFree` so `checkpoint` can route
    /// them through `SendHoldTable` infallibly after creating the new hold.
    pub(crate) fn commit_txg_for_checkpoint(
        &mut self,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
        tracker: &mut ReleaseTracker,
        held_check: Option<&crate::holds::SendHoldTable>,
    ) -> Result<TxgCommitResult, TxgError> {
        match self
            .commit_txg_internal::<NoHoldHook>(
                io,
                timestamp_ns,
                try_lz4,
                force,
                None,
                Some(tracker),
                None,
                None,
                held_check,
                false,
            )?
            .0
        {
            CommitCheckOutcome::Committed(res) => Ok(*res),
            CommitCheckOutcome::RootDigestMismatch { .. } => {
                unreachable!("root digest check is skipped when expected_root_logical is None")
            }
        }
    }

    /// Runs the four-phase commit barrier, optionally verifying
    /// `objset_commit.root.logical_blake3()` against `expected_root_logical`
    /// and pre-validating `tracker` admission **before** persisting
    /// `alloc_tree`, issuing Barrier #1 `FLUSH`, or writing the uberblock ring.
    ///
    /// On digest mismatch or tracker rejection, restores `self.objset` and
    /// `self.allocator`, invalidates newly written `ObjSet` cache entries, and
    /// returns without touching durable state or `tracker`. When Barrier #2
    /// succeeds, enqueues `prior_freed` into `tracker` infallibly.
    pub(crate) fn commit_txg_checked(
        &mut self,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
        expected_root_logical: Option<[u8; 16]>,
        tracker: Option<&mut ReleaseTracker>,
    ) -> Result<CommitCheckOutcome, TxgError> {
        self.commit_txg_internal::<NoHoldHook>(
            io,
            timestamp_ns,
            try_lz4,
            force,
            expected_root_logical,
            tracker,
            None,
            None,
            None,
            true,
        )
        .map(|(outcome, _)| outcome)
    }

    /// Computes the pending root's `logical_blake3` without persisting or
    /// mutating `self.objset` / `self.allocator` (used by `recv` to reject
    /// `TargetDigestMismatch` strictly before inspecting directory objects).
    pub(crate) fn verify_pending_logical_digest(
        &mut self,
        io: &mut impl BlockIo,
        try_lz4: bool,
        expected: [u8; 16],
    ) -> Result<Option<[u8; 16]>, TxgError> {
        self.check_txg_ready(io)?;
        if !self.objset.has_dirty() {
            let actual = self.objset.root().logical_blake3()?;
            return Ok((actual != expected).then_some(actual));
        }
        let saved_objset = self.objset.clone();
        let saved_allocator = self.allocator.clone();
        let res = {
            let mut ctx = CowCtx::new(
                &self.layout,
                self.curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            self.objset.flush(&mut ctx)
        };
        // Always roll back preview allocations and ObjSet state.
        let committed = match res {
            Ok(c) => {
                for bp in &c.allocated {
                    if !bp.is_hole() {
                        let _ = self.cache.invalidate(bp.offset_blocks);
                    }
                }
                c
            }
            Err(failure) => {
                for bp in &failure.allocated {
                    if !bp.is_hole() {
                        let _ = self.cache.invalidate(bp.offset_blocks);
                    }
                }
                self.objset = saved_objset;
                self.allocator = saved_allocator;
                return Err(TxgError::ObjSet(failure.error));
            }
        };
        self.objset = saved_objset;
        self.allocator = saved_allocator;
        let actual = committed.root.logical_blake3()?;
        Ok((actual != expected).then_some(actual))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_txg_internal<H: HoldHook>(
        &mut self,
        io: &mut impl BlockIo,
        timestamp_ns: u64,
        try_lz4: bool,
        force: bool,
        expected_root_logical: Option<[u8; 16]>,
        tracker: Option<&mut ReleaseTracker>,
        delete_snap_id: Option<u64>,
        hold_hook: Option<&mut H>,
        held_check: Option<&crate::holds::SendHoldTable>,
        enqueue_tracker: bool,
    ) -> Result<
        (
            CommitCheckOutcome,
            Option<alloc::boxed::Box<DeleteSnapshotResult>>,
        ),
        TxgError,
    > {
        // Phase 0: Pre-flight checks (zero I/O issued).
        self.ensure_clean()?;
        if io.num_blocks() != self.layout.total_blocks() {
            return Err(TxgError::LayoutMismatch);
        }
        self.ensure_txg_writable()?;
        if self.curr_txg <= self.committed_txg {
            return Err(TxgError::TxgRegression {
                committed: self.committed_txg,
                curr_txg: self.curr_txg,
            });
        }
        if self.log_head_block >= self.layout.log_blocks() {
            return Err(TxgError::InvalidLogHeadBlock {
                head: self.log_head_block,
                log_blocks: self.layout.log_blocks(),
            });
        }

        if delete_snap_id.is_none() && !force && !self.is_dirty() {
            if let Some(expected) = expected_root_logical {
                let actual = self.objset.root().logical_blake3()?;
                if actual != expected {
                    return Ok((
                        CommitCheckOutcome::RootDigestMismatch { expected, actual },
                        None,
                    ));
                }
            }
            return Ok((
                CommitCheckOutcome::Committed(alloc::boxed::Box::new(TxgCommitResult {
                    committed_txg: self.committed_txg,
                    uberblock: self.last_uberblock.clone(),
                    allocated: Vec::new(),
                    freed: Vec::new(),
                    snapshot_deadlist_candidates: Vec::new(),
                    used_blocks: self.used_blocks(),
                    wrote_uberblock: false,
                })),
                None,
            ));
        }

        let curr_txg = self.curr_txg;
        let saved_objset = self.objset.clone();
        let saved_allocator = self.allocator.clone();
        let saved_snapshots = self.snapshots;
        let saved_snapshot_count = self.snapshot_count;

        // Phase 0b: When deleting a snapshot (Rule 2), load and strictly verify
        // `Deadlist[S_k]` before any mutations so missing/corrupt deadlists fail
        // cleanly and read I/O errors poison the volume immediately.
        let delete_prep = if let Some(snap_id) = delete_snap_id {
            let active_count = (self.snapshot_count as usize).min(MAX_SNAPSHOTS);
            let Some((target_idx, slot)) =
                find_snapshot_by_id(&self.snapshots[..active_count], snap_id)
            else {
                return Err(TxgError::Deadlist(DeadlistError::SnapshotNotFound));
            };
            let max_txg = self.committed_txg.max(slot.txg);
            let prep = match prepare_snapshot_delete(
                &self.layout,
                &self.snapshots[..active_count],
                target_idx,
                curr_txg,
                max_txg,
                io,
            ) {
                Ok(p) => p,
                Err(dl_err) => {
                    let err = TxgError::Deadlist(dl_err);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                    }
                    return Err(err);
                }
            };
            // Remove `S_k` from the working snapshot table before Phase 1b so
            // any uncommitted dataset frees check the remaining `S_latest`.
            for i in target_idx..(active_count - 1) {
                self.snapshots[i] = self.snapshots[i + 1];
            }
            self.snapshots[active_count - 1] = SnapshotSlot::empty();
            self.snapshot_count = (active_count - 1) as u32;
            Some(prep)
        } else {
            None
        };

        // Phase 1a: Flush dirty ObjSet (meta-dnode + ObjSetRoot) without flushing device.
        let objset_commit = {
            let mut ctx = CowCtx::new(
                &self.layout,
                curr_txg,
                try_lz4,
                io,
                &mut self.cache,
                &mut self.allocator,
            );
            match self.objset.flush(&mut ctx) {
                Ok(c) => c,
                Err(failure) => {
                    let err = TxgError::ObjSet(failure.error);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                        self.objset = saved_objset;
                        self.snapshots = saved_snapshots;
                        self.snapshot_count = saved_snapshot_count;
                    } else {
                        for bp in &failure.allocated {
                            if !bp.is_hole() {
                                let _ = self.cache.invalidate(bp.offset_blocks);
                            }
                        }
                        self.objset = saved_objset;
                        self.allocator = saved_allocator;
                        self.snapshots = saved_snapshots;
                        self.snapshot_count = saved_snapshot_count;
                    }
                    return Err(err);
                }
            }
        };

        let rollback_all = |pool: &mut Self,
                            objset_allocs: &[BlkPtr],
                            saved_objset: ObjSet,
                            saved_allocator: PoolAllocator,
                            saved_snapshots: [SnapshotSlot; MAX_SNAPSHOTS],
                            saved_snapshot_count: u32| {
            for bp in objset_allocs {
                if !bp.is_hole() {
                    let _ = pool.cache.invalidate(bp.offset_blocks);
                }
            }
            pool.objset = saved_objset;
            pool.allocator = saved_allocator;
            pool.snapshots = saved_snapshots;
            pool.snapshot_count = saved_snapshot_count;
        };

        // Pre-durability logical digest check (FS26): reject and roll back
        // before persisting alloc_tree, flushing, or writing any uberblock.
        if let Some(expected) = expected_root_logical {
            let actual = match objset_commit.root.logical_blake3() {
                Ok(digest) => digest,
                Err(obj_err) => {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::ObjSet(obj_err));
                }
            };
            if actual != expected {
                rollback_all(
                    self,
                    &objset_commit.allocated,
                    saved_objset,
                    saved_allocator,
                    saved_snapshots,
                    saved_snapshot_count,
                );
                return Ok((
                    CommitCheckOutcome::RootDigestMismatch { expected, actual },
                    None,
                ));
            }
        }

        let mut tx_allocated =
            Vec::with_capacity(self.pending_allocated.len() + objset_commit.allocated.len());
        tx_allocated.extend_from_slice(&self.pending_allocated);
        tx_allocated.extend_from_slice(&objset_commit.allocated);

        // Phase 1b: Partition freed blocks into:
        // - same-TXG ephemeral frees (`birth_txg == curr_txg`), returned directly
        //   to `allocatable` and filtered out of `tx_allocated`;
        // - snapshot-protected dataset frees (`birth_txg <= latest_snap_txg`),
        //   kept out of `FreeAllocTree`, appended to `Deadlist[S_latest]` in
        //   Phase 1b', and returned as `snapshot_deadlist_candidates`
        //   (§6.2 Rule 1 / Invariant 3);
        // - prior-TXG frees (`alloc_tree_bps` always, plus dataset frees with
        //   `birth_txg > latest_snap_txg`), marked `on_disk_free` ONLY so
        //   `alloc_tree::persist` cannot overwrite them.
        let active_snaps = (self.snapshot_count as usize).min(MAX_SNAPSHOTS);
        let latest_snap_idx = latest_snapshot_index(&self.snapshots[..active_snaps]);
        let latest_snap_txg = latest_snap_idx.map(|idx| self.snapshots[idx].txg);

        // Sized up front, because growing a list this long would need two copies of it.
        let mut prior_freed = Vec::with_capacity(
            self.pending_freed.list.len() + objset_commit.freed.len() + self.alloc_tree_bps.len(),
        );
        let mut prior_dataset_freed = Vec::new();
        let mut deadlist_freed = Vec::new();
        let mut same_txg_freed: BTreeSet<BlockId> = BTreeSet::new();
        let mut seen_freed: BTreeSet<BlockId> = BTreeSet::new();

        let all_freed = self
            .pending_freed
            .list
            .iter()
            .chain(objset_commit.freed.iter())
            .map(|&bp| (bp, true))
            .chain(self.alloc_tree_bps.iter().map(|&bp| (bp, false)));

        for (bp, is_dataset) in all_freed {
            if bp.is_hole() {
                continue;
            }
            if bp.birth_txg > curr_txg {
                rollback_all(
                    self,
                    &objset_commit.allocated,
                    saved_objset,
                    saved_allocator,
                    saved_snapshots,
                    saved_snapshot_count,
                );
                return Err(TxgError::Cow(CowError::BirthTxgRegression {
                    existing: bp.birth_txg,
                    curr_txg,
                }));
            }
            let ext = match Extent::new(bp.offset_blocks, 1) {
                Ok(e) => e,
                Err(alloc_err) => {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(alloc_err));
                }
            };
            if !seen_freed.insert(bp.offset_blocks) {
                rollback_all(
                    self,
                    &objset_commit.allocated,
                    saved_objset,
                    saved_allocator,
                    saved_snapshots,
                    saved_snapshot_count,
                );
                return Err(TxgError::Alloc(AllocError::DoubleFree(ext)));
            }
            if bp.birth_txg == curr_txg {
                if let Err(alloc_err) = self.allocator.free_immediate(ext) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(alloc_err));
                }
                same_txg_freed.insert(bp.offset_blocks);
            } else if is_dataset && latest_snap_txg.is_some_and(|snap_txg| bp.birth_txg <= snap_txg)
            {
                deadlist_freed.push(bp);
            } else {
                if let Err(alloc_err) = self.allocator.mark_on_disk_free(ext) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(alloc_err));
                }
                if is_dataset && hold_hook.is_some() {
                    prior_dataset_freed.push(bp);
                } else {
                    prior_freed.push(bp);
                }
            }
        }

        // Drop ephemeral same-TXG allocations freed in Phase 1b *before* Phase 1b'
        // allocates deadlist nodes, so a deadlist node reusing a just-freed block
        // is never stripped from `TxgCommitResult::allocated`.
        tx_allocated.retain(|bp| !same_txg_freed.contains(&bp.offset_blocks));

        // Phase 1b' (Rule 1) & Phase 1b'' (Rule 2 snapshot deletion merge/release).
        let mut rule2_freed = Vec::new();
        let mut delete_meta = None;

        if let Some(prep) = delete_prep {
            let mut updated_pred_slot = prep.pred_slot;
            let mut new_pred_node_bps = Vec::new();
            let mut old_pred_node_bps = Vec::new();

            // When deleting the newest snapshot (`pred_idx == latest_snap_idx`),
            // coalesce Rule 2 predecessor merges with any uncommitted Rule 1 frees
            // in a single `append_to_deadlist` pass so we do not allocate throwaway
            // intermediate deadlist nodes.
            let mut merge_entries = prep.to_merge.clone();
            if prep.pred_idx.is_some() && prep.pred_idx == latest_snap_idx {
                merge_entries.extend_from_slice(&deadlist_freed);
                deadlist_freed.clear();
            }

            if !merge_entries.is_empty() {
                let (Some(pred_idx), Some(pred)) = (prep.pred_idx, prep.pred_slot) else {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Deadlist(DeadlistError::SnapshotNotFound));
                };
                let dl_res = match prep.pred_loaded {
                    Some(existing) => append_to_loaded_deadlist(
                        &self.layout,
                        pred.deadlist_bp,
                        existing,
                        pred.txg,
                        curr_txg,
                        &merge_entries,
                        &mut self.allocator,
                        io,
                    ),
                    None => append_to_deadlist(
                        &self.layout,
                        pred.deadlist_bp,
                        pred.txg,
                        curr_txg,
                        &merge_entries,
                        &mut self.allocator,
                        io,
                    ),
                };
                let dl_res = match dl_res {
                    Ok(res) => res,
                    Err(dl_err) => {
                        let err = TxgError::Deadlist(dl_err);
                        if err.is_io_error() {
                            self.state = VolumeState::Failed;
                            self.objset = saved_objset;
                            self.snapshots = saved_snapshots;
                            self.snapshot_count = saved_snapshot_count;
                        } else {
                            rollback_all(
                                self,
                                &objset_commit.allocated,
                                saved_objset,
                                saved_allocator,
                                saved_snapshots,
                                saved_snapshot_count,
                            );
                        }
                        return Err(err);
                    }
                };
                if let Some(slot_mut) = updated_pred_slot.as_mut() {
                    slot_mut.deadlist_bp = dl_res.root_bp;
                }
                self.snapshots[pred_idx].deadlist_bp = dl_res.root_bp;
                tx_allocated.extend_from_slice(&dl_res.new_node_bps);
                new_pred_node_bps = dl_res.new_node_bps;
                old_pred_node_bps = dl_res.old_node_bps;
            }

            let mut freed_node_bps = Vec::with_capacity(
                prep.deleted_node_bps
                    .len()
                    .saturating_add(old_pred_node_bps.len()),
            );
            freed_node_bps.extend_from_slice(&prep.deleted_node_bps);
            freed_node_bps.extend_from_slice(&old_pred_node_bps);

            // Mark all Rule 2 released entries and deadlist tree-node blocks as
            // `on_disk_free` ONLY before persisting `alloc_tree`. They route
            // through `ReleaseTracker` / `HoldHook` strictly after Barrier #2.
            for &bp in prep.to_release.iter().chain(freed_node_bps.iter()) {
                if bp.birth_txg >= curr_txg {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Cow(CowError::BirthTxgRegression {
                        existing: bp.birth_txg,
                        curr_txg,
                    }));
                }
                let ext = match Extent::new(bp.offset_blocks, 1) {
                    Ok(e) => e,
                    Err(alloc_err) => {
                        rollback_all(
                            self,
                            &objset_commit.allocated,
                            saved_objset,
                            saved_allocator,
                            saved_snapshots,
                            saved_snapshot_count,
                        );
                        return Err(TxgError::Alloc(alloc_err));
                    }
                };
                if !seen_freed.insert(bp.offset_blocks) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(AllocError::DoubleFree(ext)));
                }
                if let Err(alloc_err) = self.allocator.mark_on_disk_free(ext) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(alloc_err));
                }
                rule2_freed.push(bp);
            }

            delete_meta = Some((
                prep.deleted_slot,
                updated_pred_slot,
                prep.to_release,
                prep.to_merge,
                freed_node_bps,
                new_pred_node_bps,
            ));
        }

        // Phase 1b': Overwrite Rule 1 — append remaining snapshot-protected dataset
        // frees to `Deadlist[S_latest]` via CoW (without flushing). Superseded
        // prior-TXG deadlist tree-node blocks are pool-global metadata freed via
        // `on_disk_free` -> `DeferredFree[curr_txg]`.
        if !deadlist_freed.is_empty() {
            let Some(snap_idx) = latest_snap_idx else {
                rollback_all(
                    self,
                    &objset_commit.allocated,
                    saved_objset,
                    saved_allocator,
                    saved_snapshots,
                    saved_snapshot_count,
                );
                return Err(TxgError::Deadlist(DeadlistError::SnapshotNotFound));
            };
            let snap_txg = self.snapshots[snap_idx].txg;
            let existing_deadlist_bp = self.snapshots[snap_idx].deadlist_bp;
            let dl_res = match append_to_deadlist(
                &self.layout,
                existing_deadlist_bp,
                snap_txg,
                curr_txg,
                &deadlist_freed,
                &mut self.allocator,
                io,
            ) {
                Ok(res) => res,
                Err(dl_err) => {
                    let err = TxgError::Deadlist(dl_err);
                    if err.is_io_error() {
                        self.state = VolumeState::Failed;
                        self.objset = saved_objset;
                        self.snapshots = saved_snapshots;
                        self.snapshot_count = saved_snapshot_count;
                    } else {
                        rollback_all(
                            self,
                            &objset_commit.allocated,
                            saved_objset,
                            saved_allocator,
                            saved_snapshots,
                            saved_snapshot_count,
                        );
                    }
                    return Err(err);
                }
            };

            for old_bp in dl_res.old_node_bps {
                if old_bp.birth_txg >= curr_txg {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Cow(CowError::BirthTxgRegression {
                        existing: old_bp.birth_txg,
                        curr_txg,
                    }));
                }
                let ext = match Extent::new(old_bp.offset_blocks, 1) {
                    Ok(e) => e,
                    Err(alloc_err) => {
                        rollback_all(
                            self,
                            &objset_commit.allocated,
                            saved_objset,
                            saved_allocator,
                            saved_snapshots,
                            saved_snapshot_count,
                        );
                        return Err(TxgError::Alloc(alloc_err));
                    }
                };
                if !seen_freed.insert(old_bp.offset_blocks) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(AllocError::DoubleFree(ext)));
                }
                if let Err(alloc_err) = self.allocator.mark_on_disk_free(ext) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Alloc(alloc_err));
                }
                prior_freed.push(old_bp);
            }

            tx_allocated.extend_from_slice(&dl_res.new_node_bps);
            self.snapshots[snap_idx].deadlist_bp = dl_res.root_bp;
        }

        // Pre-durability ReleaseTracker admission check (FS26 / FS16): reject a
        // stale or conflicting tracker before persisting alloc_tree, issuing
        // Barrier #1, or writing any uberblock so post-commit release is infallible.
        if let Some(tracker_ref) = tracker.as_deref() {
            for slice in [
                prior_freed.as_slice(),
                prior_dataset_freed.as_slice(),
                rule2_freed.as_slice(),
            ] {
                if let Err(release_err) =
                    tracker_ref.validate_prior_freed(slice, curr_txg, &self.layout)
                {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Release(release_err));
                }
            }
        }

        if let Some(holds_ref) = held_check {
            for &bp in prior_freed
                .iter()
                .chain(prior_dataset_freed.iter())
                .chain(rule2_freed.iter())
            {
                if let Some((_, existing_txg)) = holds_ref.held_in(bp.offset_blocks) {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                    return Err(TxgError::Release(ReleaseError::DoubleRelease {
                        block: bp.offset_blocks,
                        existing_txg,
                    }));
                }
            }
        }

        // Phase 1c: Persist alloc_tree covering on_disk_free without flushing device.
        let (alloc_tree_bp, alloc_bps) = match self.allocator.persist(&self.layout, curr_txg, io) {
            Ok(res) => res,
            Err(alloc_err) => {
                let err = TxgError::Alloc(alloc_err);
                if err.is_io_error() {
                    self.state = VolumeState::Failed;
                    self.objset = saved_objset;
                    self.snapshots = saved_snapshots;
                    self.snapshot_count = saved_snapshot_count;
                } else {
                    rollback_all(
                        self,
                        &objset_commit.allocated,
                        saved_objset,
                        saved_allocator,
                        saved_snapshots,
                        saved_snapshot_count,
                    );
                }
                return Err(err);
            }
        };
        tx_allocated.extend_from_slice(&alloc_bps);

        // Assemble and validate the candidate uberblock before Barrier #1.
        let mut ub = Uberblock::new(
            curr_txg,
            timestamp_ns,
            self.layout,
            self.log_key,
            objset_commit.root_bp,
            alloc_tree_bp,
        );
        ub.log_replay_from = self.log_replay_from;
        ub.log_head_block = self.log_head_block;
        ub.snapshot_count = self.snapshot_count;
        ub.snapshots = self.snapshots;
        if let Err(ub_err) = ub.validate() {
            rollback_all(
                self,
                &objset_commit.allocated,
                saved_objset,
                saved_allocator,
                saved_snapshots,
                saved_snapshot_count,
            );
            return Err(TxgError::Uberblock(ub_err));
        }

        // Phase 2: Durability Barrier #1 — all tree blocks durable BEFORE uberblock.
        if let Err(io_err) = io.flush() {
            self.state = VolumeState::Failed;
            self.objset = saved_objset;
            self.snapshots = saved_snapshots;
            self.snapshot_count = saved_snapshot_count;
            return Err(TxgError::Io(io_err));
        }

        // Phase 3: Write new Uberblock to alternating primary & mirror ring slots.
        if let Err(ub_err) = write_uberblock_slot(io, self.layout, &ub) {
            self.state = VolumeState::Failed;
            self.objset = saved_objset;
            self.snapshots = saved_snapshots;
            self.snapshot_count = saved_snapshot_count;
            return Err(TxgError::Uberblock(ub_err));
        }

        // Phase 4: Durability Barrier #2 — uberblock durable before advancing committed_txg.
        if let Err(io_err) = io.flush() {
            self.state = VolumeState::Failed;
            self.objset = saved_objset;
            self.snapshots = saved_snapshots;
            self.snapshot_count = saved_snapshot_count;
            return Err(TxgError::Io(io_err));
        }

        // Commit succeeded: route all pre-validated frees infallibly now that
        // Barrier #2 has completed (skipped when `checkpoint` owns routing).
        let mut held_count = 0usize;
        let mut deferred_count = 0usize;
        let mut drained_immediately_count = 0usize;
        let mut immediate_reuse_count = 0usize;

        if enqueue_tracker {
            if let Some(tracker_mut) = tracker {
                let _ = tracker_mut.enqueue_validated_freed(&prior_freed, curr_txg);
                if let Some(hook) = hold_hook {
                    let mut route_post_commit = |bp: BlkPtr, count_rule2: bool| match tracker_mut
                        .release_already_marked_with_hook(
                            bp,
                            curr_txg,
                            curr_txg,
                            &mut self.allocator,
                            hook,
                        ) {
                        Ok(ReleaseOutcome::HeldForSend { .. }) => {
                            if count_rule2 {
                                held_count += 1;
                            }
                        }
                        Ok(ReleaseOutcome::Deferred { .. }) => {
                            if count_rule2 {
                                deferred_count += 1;
                            }
                        }
                        Ok(ReleaseOutcome::DrainedImmediately { .. }) => {
                            if count_rule2 {
                                drained_immediately_count += 1;
                            }
                        }
                        Ok(ReleaseOutcome::ImmediateReuse) => {
                            if count_rule2 {
                                immediate_reuse_count += 1;
                            }
                        }
                        Ok(ReleaseOutcome::SnapshotProtected) | Err(_) => {
                            debug_assert!(
                                false,
                                "pre-validated release_already_marked_with_hook unexpectedly fell back for block {}",
                                bp.offset_blocks.get()
                            );
                            if !tracker_mut.is_deferred(bp.offset_blocks) {
                                let _ = tracker_mut.enqueue_validated_freed(&[bp], curr_txg);
                            }
                            if count_rule2 {
                                deferred_count += 1;
                            }
                        }
                    };
                    for &bp in &prior_dataset_freed {
                        route_post_commit(bp, false);
                    }
                    for &bp in &rule2_freed {
                        route_post_commit(bp, true);
                    }
                }
            }
        }

        let mut all_commit_freed = prior_freed;
        all_commit_freed.extend_from_slice(&prior_dataset_freed);
        all_commit_freed.extend_from_slice(&rule2_freed);

        let delete_result = delete_meta.map(
            |(
                deleted_slot,
                predecessor_slot,
                released_entries,
                merged_entries,
                freed_node_bps,
                new_pred_node_bps,
            )| {
                alloc::boxed::Box::new(DeleteSnapshotResult {
                    deleted_slot,
                    predecessor_slot,
                    released_entries,
                    merged_entries,
                    freed_node_bps,
                    new_pred_node_bps,
                    deleting_txg: curr_txg,
                    held_count,
                    deferred_count,
                    drained_immediately_count,
                    immediate_reuse_count,
                })
            },
        );

        self.committed_txg = curr_txg;
        self.curr_txg = curr_txg.next().unwrap_or(curr_txg);
        self.last_uberblock = Some(ub.clone());
        self.alloc_tree_bps = alloc_bps;
        // Not `clear`, which would keep the memory: after a large TXG, that is a good part of the
        // agent kernel's heap.
        self.pending_allocated = Vec::new();
        self.pending_freed = FreedList::default();
        self.metadata_dirty = false;

        Ok((
            CommitCheckOutcome::Committed(alloc::boxed::Box::new(TxgCommitResult {
                committed_txg: curr_txg,
                uberblock: Some(ub),
                allocated: tx_allocated,
                freed: all_commit_freed,
                snapshot_deadlist_candidates: deadlist_freed,
                used_blocks: self.used_blocks(),
                wrote_uberblock: true,
            })),
            delete_result,
        ))
    }

    pub(crate) fn update_dnode_checked(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        dnode: Dnode,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        if let Err(obj_err) =
            self.objset
                .update_dnode(handle, dnode, io, &mut self.cache, &self.layout)
        {
            let err = TxgError::ObjSet(obj_err);
            if err.is_io_error() {
                self.state = VolumeState::Failed;
            }
            return Err(err);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn ensure_clean(&self) -> Result<(), TxgError> {
        if self.state == VolumeState::Failed {
            Err(TxgError::VolumeFailed)
        } else {
            Ok(())
        }
    }

    #[inline]
    pub(crate) fn ensure_txg_writable(&self) -> Result<(), TxgError> {
        if self.committed_txg.get() == u64::MAX {
            Err(TxgError::TxgOverflow)
        } else {
            Ok(())
        }
    }

    pub(crate) fn read_dnode_unchecked(
        &mut self,
        io: &mut impl BlockIo,
        id: crate::types::ObjectId,
    ) -> Result<Dnode, TxgError> {
        Ok(self
            .objset
            .get_dnode(id, io, &mut self.cache, &self.layout)?)
    }

    pub(crate) fn update_dnode(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        dnode: Dnode,
    ) -> Result<(), TxgError> {
        self.ensure_clean()?;
        self.ensure_txg_writable()?;
        if let Err(obj_err) =
            self.objset
                .update_dnode(handle, dnode, io, &mut self.cache, &self.layout)
        {
            let err = TxgError::ObjSet(obj_err);
            if err.is_io_error() {
                self.state = VolumeState::Failed;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Returns the live objects that no directory names any more.
    pub(crate) fn find_unlinked(
        &mut self,
        io: &mut impl BlockIo,
    ) -> Result<Vec<ObjHandle>, TxgError> {
        Ok(self
            .objset
            .find_unlinked(io, &mut self.cache, &self.layout)?)
    }

    pub(crate) fn split_dir_read(&mut self) -> (&ObjSet, &mut BlockCache, &PoolLayout) {
        (&self.objset, &mut self.cache, &self.layout)
    }

    pub(crate) fn split_cow_mut<'a, D: BlockIo>(
        &'a mut self,
        io: &'a mut D,
        try_lz4: bool,
    ) -> (&'a mut ObjSet, CowCtx<'a, D, PoolAllocator>) {
        let ctx = CowCtx::new(
            &self.layout,
            self.curr_txg,
            try_lz4,
            io,
            &mut self.cache,
            &mut self.allocator,
        );
        (&mut self.objset, ctx)
    }

    pub(crate) fn record_cow_deltas(
        &mut self,
        allocated: Vec<BlkPtr>,
        freed: Vec<BlkPtr>,
    ) -> Result<(), TxgError> {
        self.pending_allocated.extend(allocated);
        for bp in freed {
            self.record_freed(bp)?;
        }
        Ok(())
    }

    pub(crate) fn txn_snapshot(&self) -> PoolTxnSnapshot {
        PoolTxnSnapshot {
            objset: self.objset.clone(),
            allocator: self.allocator.clone(),
            pending_allocated_len: self.pending_allocated.len(),
            pending_freed_len: self.pending_freed.list.len(),
            metadata_dirty: self.metadata_dirty,
        }
    }

    pub(crate) fn restore_txn_snapshot(&mut self, snap: PoolTxnSnapshot) {
        self.objset = snap.objset;
        self.allocator = snap.allocator;
        self.pending_allocated.truncate(snap.pending_allocated_len);
        self.pending_freed.truncate(snap.pending_freed_len);
        self.metadata_dirty = snap.metadata_dirty;
    }

    fn apply_cow_commit(
        &mut self,
        io: &mut impl BlockIo,
        handle: ObjHandle,
        commit: crate::cow::CowCommit,
    ) -> Result<(), TxgError> {
        if let Err(obj_err) =
            self.objset
                .update_dnode(handle, commit.dnode, io, &mut self.cache, &self.layout)
        {
            let err = TxgError::ObjSet(obj_err);
            if err.is_io_error() {
                self.state = VolumeState::Failed;
            } else {
                self.rollback_same_txg_allocations(&commit.allocated);
            }
            return Err(err);
        }
        self.pending_allocated.extend(commit.allocated);
        for bp in commit.freed {
            self.record_freed(bp)?;
        }
        Ok(())
    }

    fn rollback_same_txg_allocations(&mut self, allocated: &[BlkPtr]) {
        for bp in allocated {
            if !bp.is_hole() {
                if let Ok(ext) = Extent::new(bp.offset_blocks, 1) {
                    let _ = self.allocator.free_immediate(ext);
                }
            }
        }
    }

    /// Takes all allocatable blocks but `leave` out of the free lists, past any
    /// reserve, and returns them.
    #[cfg(test)]
    pub(crate) fn take_space(&mut self, leave: u64) -> Vec<Extent> {
        let take = self.allocator.allocatable_blocks().saturating_sub(leave);
        (0..take)
            .map(|_| self.allocator.allocate(1).unwrap())
            .collect()
    }

    pub(crate) fn with_allocator_mut<R>(
        &mut self,
        f: impl FnOnce(&mut PoolAllocator) -> R,
    ) -> Result<R, TxgError> {
        self.ensure_clean()?;
        Ok(f(&mut self.allocator))
    }
}

pub(crate) enum CommitCheckOutcome {
    Committed(alloc::boxed::Box<TxgCommitResult>),
    RootDigestMismatch {
        expected: [u8; 16],
        actual: [u8; 16],
    },
}

pub(crate) struct PoolTxSnapshot {
    objset: ObjSet,
    allocator: PoolAllocator,
    pending_allocated: Vec<BlkPtr>,
    pending_freed: FreedList,
    metadata_dirty: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_io::validate_block_range;
    use crate::uberblock::UBERBLOCK_RING_SLOTS;
    use alloc::vec;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum IoOp {
        Write(BlockId),
        Flush,
    }

    /// Recording and fault-injecting `BlockIo` that separates volatile pending
    /// writes from durable storage (flushed only when `flush()` succeeds),
    /// matching `snapfs-sim`'s crash model while keeping `snapfs-core`
    /// self-contained.
    struct RecordingFaultIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(BlockId, [u8; BLOCK_SIZE])>,
        ops: Vec<IoOp>,
        write_count: usize,
        flush_count: usize,
        fail_write_at: Option<usize>,
        fail_flush_at: Option<usize>,
        fail_read_block: Option<BlockId>,
    }

    impl RecordingFaultIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                durable: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
                pending: Vec::new(),
                ops: Vec::new(),
                write_count: 0,
                flush_count: 0,
                fail_write_at: None,
                fail_flush_at: None,
                fail_read_block: None,
            }
        }

        fn clear_log(&mut self) {
            self.ops.clear();
            self.write_count = 0;
            self.flush_count = 0;
            self.fail_write_at = None;
            self.fail_flush_at = None;
            self.fail_read_block = None;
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
    }

    impl BlockIo for RecordingFaultIo {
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
            self.ops.push(IoOp::Write(start));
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
            let idx = self.flush_count;
            self.flush_count += 1;
            self.ops.push(IoOp::Flush);
            if self.fail_flush_at == Some(idx) {
                return Err(BlockIoError::IoError);
            }
            for (blk, data) in self.pending.drain(..) {
                self.durable[blk.get() as usize] = data;
            }
            Ok(())
        }
    }

    fn test_layout() -> PoolLayout {
        // 32 primary + 8 log + 128 data + 32 mirror = 200 blocks.
        PoolLayout::new(200, 8).unwrap()
    }

    fn pattern_block(seed: u8) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(31));
        }
        buf
    }

    #[test]
    fn commit_emits_exact_tree_flush_uberblock_flush_order() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x11; 32], 16).unwrap();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 100)
            .unwrap();
        let data = pattern_block(0xA5);
        pool.write_object_block(&mut io, file, 0, &data, Some(BLOCK_SIZE as u64), false)
            .unwrap();

        io.clear_log();
        let res = pool.commit_txg(&mut io, 1_000, false, false).unwrap();
        assert!(res.wrote_uberblock);
        assert_eq!(res.committed_txg, Txg::new(1));
        assert_eq!(pool.committed_txg(), Txg::new(1));
        assert_eq!(pool.curr_txg(), Txg::new(2));
        assert_eq!(pool.state(), VolumeState::Clean);

        let primary_ub = layout.primary_ub_block(Txg::new(1));
        let mirror_ub = layout.mirror_ub_block(Txg::new(1));

        // Exact tail: [..., Flush, Write(primary_ub), Write(mirror_ub), Flush].
        let flush_positions: Vec<usize> = io
            .ops
            .iter()
            .enumerate()
            .filter_map(|(i, op)| (*op == IoOp::Flush).then_some(i))
            .collect();
        assert_eq!(
            flush_positions.len(),
            2,
            "expected exactly two flush barriers"
        );
        let first_flush = flush_positions[0];
        let second_flush = flush_positions[1];

        // Every op before Barrier #1 must be a write inside the data region.
        assert!(first_flush >= 1);
        for op in &io.ops[..first_flush] {
            match *op {
                IoOp::Write(blk) => assert!(layout.is_data_block(blk)),
                IoOp::Flush => panic!("unexpected extra flush before barrier #1"),
            }
        }
        // Exactly primary + mirror uberblock writes between Barrier #1 and Barrier #2.
        assert_eq!(
            &io.ops[first_flush + 1..second_flush],
            &[IoOp::Write(primary_ub), IoOp::Write(mirror_ub)]
        );
        assert_eq!(second_flush, io.ops.len() - 1);

        // Verify live block accounting matches reopen from disk.
        let mut reopened = Pool::open(&mut io, layout, None, 16).unwrap().unwrap();
        assert_eq!(reopened.committed_txg(), Txg::new(1));
        assert_eq!(reopened.used_blocks(), res.used_blocks);
        let mut got = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut io, file, 0, &mut got)
            .unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn fault_at_every_commit_phase_fails_volume_and_preserves_prior_txg() {
        #[derive(Copy, Clone, Debug)]
        enum FaultCase {
            TreeWrite(usize),
            Barrier1Flush,
            PrimaryUberblockWrite,
            MirrorUberblockWrite,
            Barrier2Flush,
        }

        // First discover how many writes TXG 2 performs so we inject accurately.
        let layout = test_layout();
        let mut probe_io = RecordingFaultIo::new(layout.total_blocks());
        let mut probe_pool = Pool::new_empty(layout, [0x22; 32], 16).unwrap();
        let probe_file = probe_pool
            .alloc_object(&mut probe_io, ObjectType::FileData, 0o644, 0, 0, 10)
            .unwrap();
        probe_pool
            .write_object_block(
                &mut probe_io,
                probe_file,
                0,
                &pattern_block(1),
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        probe_pool
            .commit_txg(&mut probe_io, 100, false, false)
            .unwrap();
        probe_pool
            .write_object_block(
                &mut probe_io,
                probe_file,
                0,
                &pattern_block(2),
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        probe_io.clear_log();
        probe_pool
            .commit_txg(&mut probe_io, 200, false, false)
            .unwrap();
        let total_writes = probe_io.write_count;
        let first_flush_pos = probe_io
            .ops
            .iter()
            .position(|op| *op == IoOp::Flush)
            .unwrap();
        let tree_writes = first_flush_pos;
        assert_eq!(total_writes, tree_writes + 2);

        let mut cases = Vec::new();
        for i in 0..tree_writes {
            cases.push(FaultCase::TreeWrite(i));
        }
        cases.push(FaultCase::Barrier1Flush);
        cases.push(FaultCase::PrimaryUberblockWrite);
        cases.push(FaultCase::MirrorUberblockWrite);
        cases.push(FaultCase::Barrier2Flush);

        for case in cases {
            let mut io = RecordingFaultIo::new(layout.total_blocks());
            let mut pool = Pool::new_empty(layout, [0x22; 32], 16).unwrap();
            let file = pool
                .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 10)
                .unwrap();
            let v1 = pattern_block(0x10);
            let v2 = pattern_block(0x20);
            pool.write_object_block(&mut io, file, 0, &v1, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
            assert_eq!(c1.committed_txg, Txg::new(1));

            // Mutate in TXG 2 (CoW overwrite).
            pool.write_object_block(&mut io, file, 0, &v2, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            io.clear_log();

            match case {
                FaultCase::TreeWrite(idx) => io.fail_write_at = Some(idx),
                FaultCase::Barrier1Flush => io.fail_flush_at = Some(0),
                FaultCase::PrimaryUberblockWrite => io.fail_write_at = Some(tree_writes),
                FaultCase::MirrorUberblockWrite => io.fail_write_at = Some(tree_writes + 1),
                FaultCase::Barrier2Flush => io.fail_flush_at = Some(1),
            }

            let err = pool.commit_txg(&mut io, 200, false, false).unwrap_err();
            assert!(
                err.is_io_error(),
                "expected I/O error for {case:?}, got {err}"
            );
            assert_eq!(pool.state(), VolumeState::Failed, "case {case:?}");
            assert_eq!(pool.committed_txg(), Txg::new(1), "case {case:?}");

            // Every subsequent mutating operation must return VolumeFailed.
            assert_eq!(
                pool.commit_txg(&mut io, 300, false, true),
                Err(TxgError::VolumeFailed),
                "case {case:?}"
            );
            assert_eq!(
                pool.alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 300),
                Err(TxgError::VolumeFailed),
                "case {case:?}"
            );
            assert_eq!(
                pool.write_object_block(&mut io, file, 0, &v1, Some(BLOCK_SIZE as u64), false),
                Err(TxgError::VolumeFailed),
                "case {case:?}"
            );
            assert_eq!(
                pool.drain_deferred_frees(&c1.allocated),
                Err(TxgError::VolumeFailed),
                "case {case:?}"
            );

            // Simulate power loss (drop unflushed writes) and verify TXG 1 is intact.
            io.simulate_power_loss();
            let mut reopened = Pool::open(&mut io, layout, None, 16).unwrap().unwrap();
            assert_eq!(reopened.committed_txg(), Txg::new(1), "case {case:?}");
            assert_eq!(reopened.used_blocks(), c1.used_blocks, "case {case:?}");
            let mut got = [0u8; BLOCK_SIZE];
            reopened
                .read_object_block(&mut io, file, 0, &mut got)
                .unwrap();
            assert_eq!(got, v1, "case {case:?}");
        }
    }

    #[test]
    fn clean_noop_commit_skips_writes_and_flushes() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x33; 32], 16).unwrap();

        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        assert!(c1.wrote_uberblock);
        assert_eq!(c1.committed_txg, Txg::new(1));

        io.clear_log();
        let noop = pool.commit_txg(&mut io, 200, false, false).unwrap();
        assert!(!noop.wrote_uberblock);
        assert_eq!(noop.committed_txg, Txg::new(1));
        assert!(noop.allocated.is_empty());
        assert!(noop.freed.is_empty());
        assert!(io.ops.is_empty());
        assert_eq!(pool.curr_txg(), Txg::new(2));

        // Explicit `force = true` forces a new TXG commit with both flush barriers.
        let forced = pool.commit_txg(&mut io, 300, false, true).unwrap();
        assert!(forced.wrote_uberblock);
        assert_eq!(forced.committed_txg, Txg::new(2));
        assert_eq!(io.flush_count, 2);
        assert_eq!(forced.uberblock.unwrap().txg, Txg::new(2));
    }

    #[test]
    fn multi_txg_lifecycle_reopen_and_block_conservation() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x44; 32], 32).unwrap();

        // TXG 1: create directory + file a.
        let dir = pool
            .alloc_object(&mut io, ObjectType::Directory, 0o755, 0, 0, 1)
            .unwrap();
        pool.set_root_dir(&mut io, dir).unwrap();
        let file_a = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        let a_v1 = pattern_block(0x01);
        pool.write_object_block(&mut io, file_a, 0, &a_v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let assert_allocated_live_and_unique = |res: &TxgCommitResult, pool: &Pool| {
            let mut seen = BTreeSet::new();
            for bp in &res.allocated {
                assert!(
                    seen.insert(bp.offset_blocks),
                    "duplicate offset {} in allocated for txg {}",
                    bp.offset_blocks.get(),
                    res.committed_txg.get()
                );
                assert!(
                    !pool.allocator().is_on_disk_free(bp.offset_blocks),
                    "allocated offset {} is marked on_disk_free in txg {}",
                    bp.offset_blocks.get(),
                    res.committed_txg.get()
                );
            }
        };

        let c1 = pool.commit_txg(&mut io, 10, false, false).unwrap();
        assert_eq!(c1.committed_txg, Txg::new(1));
        assert!(c1.freed.is_empty());
        assert!(c1.snapshot_deadlist_candidates.is_empty());
        assert_allocated_live_and_unique(&c1, &pool);
        pool.drain_deferred_frees(&c1.freed).unwrap();

        // TXG 2: overwrite file a twice (same-TXG free is immediately reclaimed) + create file b.
        let a_tmp = pattern_block(0x77);
        let a_v2 = pattern_block(0x02);
        let b_v1 = pattern_block(0xB1);
        pool.write_object_block(&mut io, file_a, 0, &a_tmp, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        pool.write_object_block(&mut io, file_a, 0, &a_v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let file_b = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 2)
            .unwrap();
        pool.write_object_block(&mut io, file_b, 0, &b_v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = pool.commit_txg(&mut io, 20, false, false).unwrap();
        assert_eq!(c2.committed_txg, Txg::new(2));
        assert!(c2.snapshot_deadlist_candidates.is_empty());
        assert_allocated_live_and_unique(&c2, &pool);
        // Every freed block reported by commit_txg must be born before TXG 2
        // and sit strictly in on_disk_free \ allocatable.
        for bp in &c2.freed {
            assert!(bp.birth_txg < Txg::new(2));
            assert!(pool.allocator().is_on_disk_free(bp.offset_blocks));
            assert!(!pool.allocator().is_allocatable(bp.offset_blocks));
        }
        pool.drain_deferred_frees(&c2.freed).unwrap();
        for bp in &c2.freed {
            assert!(pool.allocator().is_allocatable(bp.offset_blocks));
        }

        // TXG 3: truncate / free file b and verify no overlap with TXG 2 blocks during commit.
        pool.free_object(&mut io, file_b).unwrap();
        let c3 = pool.commit_txg(&mut io, 30, false, false).unwrap();
        assert_eq!(c3.committed_txg, Txg::new(3));
        assert!(c3.snapshot_deadlist_candidates.is_empty());
        assert_allocated_live_and_unique(&c3, &pool);
        for bp in &c3.allocated {
            assert!(c3.freed.iter().all(|f| f.offset_blocks != bp.offset_blocks));
        }
        pool.drain_deferred_frees(&c3.freed).unwrap();

        // Reopen from disk and verify exact contents, objset, and allocator consistency.
        let mut reopened = Pool::open(&mut io, layout, Some(Txg::new(3)), 32)
            .unwrap()
            .unwrap();
        assert_eq!(reopened.committed_txg(), Txg::new(3));
        assert_eq!(reopened.objset().root_dir_id(), dir.id);
        assert_eq!(reopened.objset().object_count(), 2);
        assert_eq!(reopened.used_blocks(), c3.used_blocks);
        assert_eq!(
            reopened.allocator().on_disk_free_extents(),
            pool.allocator().on_disk_free_extents()
        );
        let mut got_a = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut io, file_a, 0, &mut got_a)
            .unwrap();
        assert_eq!(got_a, a_v2);
        assert!(matches!(
            reopened.get_dnode_checked(&mut io, file_b),
            Err(TxgError::ObjSet(ObjSetError::ObjectNotFound(_)))
        ));
    }

    #[test]
    fn txg_regression_overflow_and_ring_wrap() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x55; 32], 16).unwrap();

        // Commit past all 32 ring slots.
        for txg in 1..=(UBERBLOCK_RING_SLOTS + 4) {
            let res = pool.commit_txg(&mut io, txg * 10, false, true).unwrap();
            assert_eq!(res.committed_txg, Txg::new(txg));
        }
        let expected_txg = Txg::new(UBERBLOCK_RING_SLOTS + 4);
        let reopened = Pool::open(&mut io, layout, None, 16).unwrap().unwrap();
        assert_eq!(reopened.committed_txg(), expected_txg);

        // Simulated TXG regression must be rejected without I/O.
        io.clear_log();
        pool.curr_txg = pool.committed_txg;
        assert_eq!(
            pool.commit_txg(&mut io, 999, false, true),
            Err(TxgError::TxgRegression {
                committed: expected_txg,
                curr_txg: expected_txg,
            })
        );
        assert!(io.ops.is_empty());

        // Reaching u64::MAX must reject further commits cleanly with TxgOverflow.
        pool.committed_txg = Txg::new(u64::MAX);
        pool.curr_txg = Txg::new(u64::MAX);
        assert_eq!(
            pool.commit_txg(&mut io, 1000, false, true),
            Err(TxgError::TxgOverflow)
        );
        assert!(io.ops.is_empty());
    }

    #[test]
    fn rejects_layout_mismatch_invalid_log_head_and_double_free() {
        let layout = test_layout();
        let mut short_io = RecordingFaultIo::new(layout.total_blocks() - 1);
        let mut pool = Pool::new_empty(layout, [0x66; 32], 16).unwrap();
        assert_eq!(
            pool.commit_txg(&mut short_io, 1, false, true),
            Err(TxgError::LayoutMismatch)
        );

        assert!(matches!(
            pool.set_log_state(0, layout.log_blocks()),
            Err(TxgError::InvalidLogHeadBlock { .. })
        ));

        let bp = BlkPtr {
            offset_blocks: layout.data_start(),
            birth_txg: Txg::new(1),
            phys_len_sectors: 8,
            compression: crate::blkptr::Compression::None,
            level: 0,
            obj_type: ObjectType::FileData.as_u8(),
            phys_blake3: [0xAB; 16],
            logical_blake3: [0xCD; 16],
        };
        pool.record_freed(bp).unwrap();
        assert!(matches!(
            pool.record_freed(bp),
            Err(TxgError::Alloc(AllocError::DoubleFree(_)))
        ));
    }

    #[test]
    fn txg_error_display_and_std_error() {
        let errs = [
            TxgError::VolumeFailed,
            TxgError::TxgOverflow,
            TxgError::TxgRegression {
                committed: Txg::new(5),
                curr_txg: Txg::new(4),
            },
            TxgError::LayoutMismatch,
            TxgError::InvalidLogHeadBlock {
                head: 8,
                log_blocks: 8,
            },
            TxgError::InvalidSnapshotCount(17),
            TxgError::OutOfDataRegion(BlockId::new(1)),
            TxgError::Io(BlockIoError::IoError),
        ];
        for err in errs {
            let msg = alloc::format!("{err}");
            assert!(!msg.is_empty());
            let _: &dyn core::error::Error = &err;
        }
    }

    #[test]
    fn is_io_error_detects_nested_objset_cow_tree_io_error() {
        let nested = TxgError::ObjSet(ObjSetError::Cow(CowError::Tree(TreeError::Io(
            BlockIoError::IoError,
        ))));
        assert!(nested.is_io_error());

        // Exercise the real path end-to-end: force an indirect-block read I/O error
        // inside `ObjSet::free_object` -> `cow_punch_hole` -> `TreeError::Io`
        // and verify the pool permanently latches `VolumeState::Failed`.
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x77; 32], 16).unwrap();
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        // Write at block_idx = 64 so the file grows to nlevels = 2 (indirect root).
        let data = pattern_block(0x5A);
        pool.write_object_block(
            &mut io,
            file,
            64,
            &data,
            Some(65 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.commit_txg(&mut io, 10, false, false).unwrap();

        let indirect_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        // Evict cached indirect block so `cow_punch_hole` must read it from `BlockIo`.
        pool.cache_mut().invalidate(indirect_blk).unwrap();
        io.fail_read_block = Some(indirect_blk);

        let err = pool.free_object(&mut io, file).unwrap_err();
        assert!(err.is_io_error(), "expected nested I/O error, got {err}");
        assert_eq!(pool.state(), VolumeState::Failed);
        assert_eq!(
            pool.commit_txg(&mut io, 20, false, true),
            Err(TxgError::VolumeFailed)
        );
    }

    #[test]
    fn snapshot_protects_dataset_blocks_from_alloc_tree_free() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x88; 32], 16).unwrap();

        // TXG 1: create file and commit initial state (snap_txg = 1).
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        let v1 = pattern_block(0x11);
        pool.write_object_block(&mut io, file, 0, &v1, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let ub1 = c1.uberblock.unwrap();
        let data_v1_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;
        let alloc_v1_blk = ub1.alloc_tree_bp.offset_blocks;

        // Record snapshot S1 at TXG 1 pointing to ub1.root_bp.
        let mut snaps = [SnapshotSlot::empty(); MAX_SNAPSHOTS];
        snaps[0] = SnapshotSlot::new(1, Txg::new(1), "snap1", ub1.root_bp, BlkPtr::hole()).unwrap();
        pool.set_snapshots(1, snaps).unwrap();

        // TXG 2: overwrite file (freeing data_v1_blk with birth_txg == 1 <= snap1.txg).
        let v2 = pattern_block(0x22);
        pool.write_object_block(&mut io, file, 0, &v2, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        let data_v2_blk = pool
            .get_dnode_checked(&mut io, file)
            .unwrap()
            .root_bp
            .offset_blocks;

        // Dataset blocks born <= TXG 1 must go to snapshot_deadlist_candidates
        // and MUST NOT be marked on_disk_free or allocatable in alloc_tree.
        assert!(c2
            .snapshot_deadlist_candidates
            .iter()
            .any(|bp| bp.offset_blocks == data_v1_blk));
        assert!(c2
            .snapshot_deadlist_candidates
            .iter()
            .any(|bp| bp.offset_blocks == ub1.root_bp.offset_blocks));
        for bp in &c2.snapshot_deadlist_candidates {
            assert!(c2.freed.iter().all(|f| f.offset_blocks != bp.offset_blocks));
            assert!(!pool.allocator().is_on_disk_free(bp.offset_blocks));
            assert!(!pool.allocator().is_allocatable(bp.offset_blocks));
        }

        // Pool-global alloc_tree block from TXG 1 MUST still enter on_disk_free.
        assert!(c2.freed.iter().any(|bp| bp.offset_blocks == alloc_v1_blk));
        assert!(pool.allocator().is_on_disk_free(alloc_v1_blk));
        assert!(!pool.allocator().is_allocatable(alloc_v1_blk));

        // Reopen from disk and confirm alloc_tree matches (protected blocks still excluded).
        let reopened = Pool::open(&mut io, layout, Some(Txg::new(2)), 16)
            .unwrap()
            .unwrap();
        for bp in &c2.snapshot_deadlist_candidates {
            assert!(!reopened.allocator().is_on_disk_free(bp.offset_blocks));
        }
        assert!(reopened.allocator().is_on_disk_free(alloc_v1_blk));

        // TXG 3: overwrite file again (freeing data_v2_blk with birth_txg == 2 > snap1.txg).
        // That block IS newer than snap1 and MUST enter `freed` (`on_disk_free \ allocatable`).
        let v3 = pattern_block(0x33);
        pool.write_object_block(&mut io, file, 0, &v3, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c3 = pool.commit_txg(&mut io, 300, false, false).unwrap();
        assert!(c3
            .snapshot_deadlist_candidates
            .iter()
            .all(|bp| bp.offset_blocks != data_v2_blk));
        assert!(c3.freed.iter().any(|bp| bp.offset_blocks == data_v2_blk));
        assert!(pool.allocator().is_on_disk_free(data_v2_blk));
        assert!(!pool.allocator().is_allocatable(data_v2_blk));
    }
}
