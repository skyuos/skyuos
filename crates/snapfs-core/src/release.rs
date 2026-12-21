//! Unified block release path, `DeferredFree[txg]` queue, and send-hold hook
//! (`docs/skyuos-design.md` §6.2).
//!
//! ## Release Path Invariant
//!
//! Every non-hole block leaving on-disk use passes through [`ReleaseTracker`]:
//!
//! 1. **Same-TXG ephemeral block** (`bp.birth_txg == curr_txg`): no durable
//!    uberblock or send hold can reference it, so it returns straight to
//!    `allocatable` via [`PoolAllocator::free_immediate`].
//! 2. **Snapshot-protected dataset block** (`bp.birth_txg <= latest_snap_txg`
//!    per [`SnapshotGate`]): stays out of both `DeferredFree` and
//!    `FreeAllocTree` so `FS15` records it in `Deadlist[S_latest]`.
//! 3. **Send-hold hook** (`FS20`): any active hold satisfying
//!    `bp.birth_txg <= hold.txg < freeing_txg` intercepts the block via
//!    [`HoldHook`] and keeps it in `HeldForSend[hold_id]` alongside
//!    `freeing_txg` (`on_disk_free \ allocatable`).
//! 4. **Deferred free** (`DeferredFree[freeing_txg]`): otherwise the block is
//!    queued in `DeferredFree[freeing_txg]` and remains out of `allocatable`
//!    until [`ReleaseTracker::drain_durable`] runs strictly **after**
//!    `freeing_txg`'s uberblock and barrier #2 `FLUSH` are durable. If
//!    `freeing_txg <= durable_txg` already (for instance, when a send hold is
//!    released after the freeing TXG committed), it becomes `allocatable`
//!    immediately.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use crate::alloc_tree::{AllocError, Extent, PoolAllocator};
use crate::blkptr::BlkPtr;
use crate::txg::TxgCommitResult;
use crate::types::{BlockId, Txg};
use crate::uberblock::PoolLayout;

/// Errors produced by [`ReleaseTracker`] validation, queuing, or draining.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseError {
    /// Sparse hole `BlkPtr` (`offset_blocks == 0`) cannot be released.
    HoleBlkPtr,
    /// Non-hole `BlkPtr` targeted a block outside `[data_start, data_end)`.
    OutOfDataRegion {
        /// Offending block offset from `BlkPtr`.
        block: BlockId,
        /// Inclusive start of the pool data region.
        data_start: BlockId,
        /// Exclusive end of the pool data region.
        data_end: BlockId,
    },
    /// Block birth TXG exceeded its freeing TXG (`bp.birth_txg > freeing_txg`).
    BirthAfterFreeing {
        /// Block offset.
        block: BlockId,
        /// Birth TXG recorded in `bp`.
        birth_txg: Txg,
        /// TXG attempting to free `bp`.
        freeing_txg: Txg,
    },
    /// Freeing TXG exceeded the currently open TXG (`freeing_txg > curr_txg`).
    FreeingAfterCurrent {
        /// Block offset.
        block: BlockId,
        /// Freeing TXG supplied by the caller.
        freeing_txg: Txg,
        /// Currently open TXG.
        curr_txg: Txg,
    },
    /// `drain_durable` was called with a TXG lower than the tracker's recorded
    /// `durable_txg`.
    DurableTxgRegression {
        /// Highest durable TXG already drained.
        current: Txg,
        /// Requested durable TXG.
        requested: Txg,
    },
    /// Block is already present in `DeferredFree` (duplicate release).
    DoubleRelease {
        /// Duplicated block offset.
        block: BlockId,
        /// TXG bucket already tracking `block`.
        existing_txg: Txg,
    },
    /// Underlying [`PoolAllocator`] error.
    Alloc(AllocError),
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HoleBlkPtr => f.write_str("cannot release sparse hole BlkPtr"),
            Self::OutOfDataRegion {
                block,
                data_start,
                data_end,
            } => write!(
                f,
                "release BlkPtr offset {} outside data region [{}, {})",
                block.get(),
                data_start.get(),
                data_end.get()
            ),
            Self::BirthAfterFreeing {
                block,
                birth_txg,
                freeing_txg,
            } => write!(
                f,
                "block {} birth_txg {} exceeds freeing_txg {}",
                block.get(),
                birth_txg.get(),
                freeing_txg.get()
            ),
            Self::FreeingAfterCurrent {
                block,
                freeing_txg,
                curr_txg,
            } => write!(
                f,
                "block {} freeing_txg {} exceeds curr_txg {}",
                block.get(),
                freeing_txg.get(),
                curr_txg.get()
            ),
            Self::DurableTxgRegression { current, requested } => write!(
                f,
                "durable_txg {} regressed below {}",
                requested.get(),
                current.get()
            ),
            Self::DoubleRelease {
                block,
                existing_txg,
            } => write!(
                f,
                "double release of block {} (already deferred for txg {})",
                block.get(),
                existing_txg.get()
            ),
            Self::Alloc(err) => write!(f, "release allocator error: {err}"),
        }
    }
}

impl core::error::Error for ReleaseError {}

impl From<AllocError> for ReleaseError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

/// Snapshot protection gate consulted during [`ReleaseTracker::release`].
///
/// Per §6.2 Rule 1, a dataset block with `bp.birth_txg <= latest_snap_txg` must
/// remain out of `DeferredFree` and out of `FreeAllocTree` so `FS15` records it
/// in `Deadlist[S_latest]`. Pass [`SnapshotGate::none`] for pool-global
/// metadata such as `alloc_tree` blocks.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SnapshotGate {
    latest_snap_txg: Option<Txg>,
}

impl SnapshotGate {
    /// Returns a gate with no snapshot protection.
    #[inline]
    pub const fn none() -> Self {
        Self {
            latest_snap_txg: None,
        }
    }

    /// Constructs a gate from an optional latest snapshot TXG.
    #[inline]
    pub const fn new(latest_snap_txg: Option<Txg>) -> Self {
        Self { latest_snap_txg }
    }

    /// Constructs a gate protecting blocks born at or before `latest_snap_txg`.
    #[inline]
    pub const fn at(latest_snap_txg: Txg) -> Self {
        Self {
            latest_snap_txg: Some(latest_snap_txg),
        }
    }

    /// Returns the configured latest snapshot TXG, if any.
    #[inline]
    pub const fn latest_snap_txg(self) -> Option<Txg> {
        self.latest_snap_txg
    }

    /// Returns `true` if a dataset block born at `birth_txg` is retained by the
    /// latest snapshot (`birth_txg <= latest_snap_txg`).
    #[inline]
    pub const fn protects(self, birth_txg: Txg) -> bool {
        match self.latest_snap_txg {
            Some(snap_txg) => birth_txg.get() <= snap_txg.get(),
            None => false,
        }
    }
}

/// Decision returned by a [`HoldHook`] for a block entering the release path.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HoldDecision {
    /// No active send hold covers `bp`; proceed to `DeferredFree[freeing_txg]`.
    NotHeld,
    /// An active send hold satisfying `bp.birth_txg <= hold.txg < freeing_txg`
    /// retains `bp` in `HeldForSend[hold_id]` alongside `freeing_txg`.
    Held {
        /// Identifier of the newest covering send hold.
        hold_id: u64,
    },
}

/// Extension point allowing `FS20-send-holds` to plug the
/// `bp.birth_txg <= hold.txg < freeing_txg` check directly into the single
/// release path.
pub trait HoldHook {
    /// Checks whether any active send hold retains `bp` freed in `freeing_txg`.
    ///
    /// Implementations should match `bp.birth_txg <= hold.txg < freeing_txg`
    /// against the newest covering active hold, record `(bp, freeing_txg)` in
    /// `HeldForSend[hold_id]`, and return [`HoldDecision::Held`].
    fn check_and_hold(&mut self, bp: BlkPtr, freeing_txg: Txg) -> HoldDecision;
}

/// Default no-op [`HoldHook`] used when no send holds are active.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NoHoldHook;

impl HoldHook for NoHoldHook {
    #[inline]
    fn check_and_hold(&mut self, _bp: BlkPtr, _freeing_txg: Txg) -> HoldDecision {
        HoldDecision::NotHeld
    }
}

/// Action performed by [`ReleaseTracker::release`] or its hook variants.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseOutcome {
    /// `bp.birth_txg == curr_txg`; returned straight to `allocatable`.
    ImmediateReuse,
    /// `bp.birth_txg <= latest_snap_txg`; kept out of `DeferredFree` and
    /// `FreeAllocTree` for `Deadlist[S_latest]` (`FS15`).
    SnapshotProtected,
    /// Intercepted by an active send hold (`FS20`); kept out of `DeferredFree`
    /// and `allocatable`.
    HeldForSend {
        /// Identifier of the newest covering send hold.
        hold_id: u64,
    },
    /// Enqueued into `DeferredFree[freeing_txg]` and kept out of `allocatable`
    /// until `drain_durable(txg)` runs with `txg >= freeing_txg`.
    Deferred {
        /// Transaction group whose durability allows reuse.
        freeing_txg: Txg,
    },
    /// `freeing_txg <= durable_txg` already and no hold covered `bp`, so `bp`
    /// was returned directly to `allocatable` (§6.2).
    DrainedImmediately {
        /// Already-durable transaction group that freed `bp`.
        freeing_txg: Txg,
    },
}

/// Ordered, duplicate-free `DeferredFree[txg]` queue implementing the §6.2
/// release path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseTracker {
    /// Freed block pointers awaiting durability of their `freeing_txg` key.
    deferred: BTreeMap<u64, Vec<BlkPtr>>,
    /// Reverse index preventing double-release across all TXG buckets.
    tracked_blocks: BTreeMap<BlockId, Txg>,
    /// Highest TXG confirmed durable via [`Self::drain_durable`].
    durable_txg: Txg,
}

impl ReleaseTracker {
    /// Creates an empty tracker with `durable_txg == Txg::ZERO`.
    pub fn new() -> Self {
        Self {
            deferred: BTreeMap::new(),
            tracked_blocks: BTreeMap::new(),
            durable_txg: Txg::ZERO,
        }
    }

    /// Creates an empty tracker initialized to an already-durable TXG (for
    /// example, after [`crate::txg::Pool::open`] recovers a committed uberblock).
    pub fn with_durable_txg(durable_txg: Txg) -> Self {
        Self {
            deferred: BTreeMap::new(),
            tracked_blocks: BTreeMap::new(),
            durable_txg,
        }
    }

    /// Returns the highest TXG confirmed durable via [`Self::drain_durable`].
    #[inline]
    pub const fn durable_txg(&self) -> Txg {
        self.durable_txg
    }

    /// Returns the total number of blocks currently waiting in `DeferredFree`.
    #[inline]
    pub fn pending_count(&self) -> usize {
        self.tracked_blocks.len()
    }

    /// Returns the number of non-empty `DeferredFree[txg]` buckets.
    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.deferred.len()
    }

    /// Returns `true` if no blocks are currently waiting in `DeferredFree`.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tracked_blocks.is_empty()
    }

    /// Returns `true` if `block` is currently tracked in any `DeferredFree` bucket.
    #[inline]
    pub fn is_deferred(&self, block: BlockId) -> bool {
        self.tracked_blocks.contains_key(&block)
    }

    /// Returns the `freeing_txg` bucket holding `block`, if any.
    #[inline]
    pub fn deferred_txg(&self, block: BlockId) -> Option<Txg> {
        self.tracked_blocks.get(&block).copied()
    }

    /// Returns the queued block pointers waiting on `txg`.
    pub fn bucket(&self, txg: Txg) -> &[BlkPtr] {
        self.deferred
            .get(&txg.get())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Iterates over pending `DeferredFree` TXGs in strictly ascending order.
    pub fn pending_txgs(&self) -> impl Iterator<Item = Txg> + '_ {
        self.deferred.keys().copied().map(Txg::new)
    }

    /// Runs the §6.2 release path for `bp` with no active send holds.
    ///
    /// - Rejects hole pointers, out-of-data-region pointers,
    ///   `bp.birth_txg > freeing_txg`, `freeing_txg > curr_txg`, and duplicate
    ///   releases of blocks already in `DeferredFree`.
    /// - If `bp.birth_txg == curr_txg`, frees `bp` immediately via
    ///   [`PoolAllocator::free_immediate`].
    /// - If `snapshot_gate.protects(bp.birth_txg)`, returns
    ///   [`ReleaseOutcome::SnapshotProtected`] without modifying `allocator` or
    ///   `DeferredFree`.
    /// - Otherwise marks `bp` `on_disk_free` (unless `freeing_txg <= durable_txg`,
    ///   in which case it is immediately allocatable) and enqueues it in
    ///   `DeferredFree[freeing_txg]`.
    pub fn release(
        &mut self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &mut PoolAllocator,
        snapshot_gate: SnapshotGate,
    ) -> Result<ReleaseOutcome, ReleaseError> {
        self.release_inner(
            bp,
            freeing_txg,
            curr_txg,
            allocator,
            snapshot_gate,
            &mut NoHoldHook,
            false,
        )
    }

    /// Runs the §6.2 release path with a caller-supplied [`HoldHook`] (`FS20`),
    /// assuming `bp` is not yet marked `on_disk_free` in `allocator`.
    pub fn release_with_hook<H: HoldHook>(
        &mut self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &mut PoolAllocator,
        snapshot_gate: SnapshotGate,
        hold_hook: &mut H,
    ) -> Result<ReleaseOutcome, ReleaseError> {
        self.release_inner(
            bp,
            freeing_txg,
            curr_txg,
            allocator,
            snapshot_gate,
            hold_hook,
            false,
        )
    }

    /// Re-enters the §6.2 release path for a block that is **already** recorded
    /// in `on_disk_free \ allocatable` (for example, when `FS20` releases or
    /// revokes a send hold and re-releases each entry with its original
    /// `freeing_txg` and the released hold excluded).
    ///
    /// Always passes [`SnapshotGate::none`] internally: per the §6.2
    /// set-partition invariant, a block already in `on_disk_free \ allocatable`
    /// (`FreeAllocTree`) has already left on-disk use and is disjoint from
    /// `Deadlist[S_k]`, so a newer snapshot gate must never falsely return
    /// [`ReleaseOutcome::SnapshotProtected`] and strand it.
    pub fn release_already_marked_with_hook<H: HoldHook>(
        &mut self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &mut PoolAllocator,
        hold_hook: &mut H,
    ) -> Result<ReleaseOutcome, ReleaseError> {
        self.release_inner(
            bp,
            freeing_txg,
            curr_txg,
            allocator,
            SnapshotGate::none(),
            hold_hook,
            true,
        )
    }

    /// Enqueues prior-TXG freed blocks reported by [`crate::txg::Pool::commit_txg`]
    /// into `DeferredFree[result.committed_txg]` without mutating `PoolAllocator`.
    ///
    /// `Pool::commit_txg` has already:
    /// - returned same-TXG ephemeral frees (`birth_txg == curr_txg`) directly
    ///   to `allocatable`;
    /// - excluded snapshot-protected dataset blocks (`birth_txg <= latest_snap_txg`)
    ///   into [`TxgCommitResult::snapshot_deadlist_candidates`];
    /// - marked every block in [`TxgCommitResult::freed`] as `on_disk_free` only.
    ///
    /// All entries are validated before mutating this queue, so any error leaves
    /// `DeferredFree` unchanged. Call [`crate::txg::Pool::drain_deferred_tracker`]
    /// (or [`Self::drain_durable`]) strictly after barrier #2 succeeds to move
    /// these blocks into `allocatable`.
    pub fn enqueue_commit_result(
        &mut self,
        result: &TxgCommitResult,
        layout: &PoolLayout,
    ) -> Result<usize, ReleaseError> {
        if !result.wrote_uberblock && result.freed.is_empty() {
            return Ok(0);
        }
        let freeing_txg = result.committed_txg;
        self.validate_prior_freed(&result.freed, freeing_txg, layout)?;
        Ok(self.enqueue_validated_freed(&result.freed, freeing_txg))
    }

    /// Pre-validates that every prior-TXG block in `freed` can be enqueued
    /// into `DeferredFree[freeing_txg]` without bounds, `birth_txg`, or
    /// `DoubleRelease` errors.
    ///
    /// Called before Barrier #1 / uberblock publish so a conflicting or stale
    /// [`ReleaseTracker`] rejects cleanly without publishing an un-tracked
    /// commit.
    pub(crate) fn validate_prior_freed(
        &self,
        freed: &[BlkPtr],
        freeing_txg: Txg,
        layout: &PoolLayout,
    ) -> Result<(), ReleaseError> {
        let data_start = layout.data_start();
        let data_end = layout.data_end();

        let mut seen = BTreeSet::new();
        for &bp in freed {
            validate_blkptr_bounds(bp, data_start, data_end)?;
            if bp.birth_txg >= freeing_txg {
                return Err(ReleaseError::BirthAfterFreeing {
                    block: bp.offset_blocks,
                    birth_txg: bp.birth_txg,
                    freeing_txg,
                });
            }
            if let Some(&existing_txg) = self.tracked_blocks.get(&bp.offset_blocks) {
                return Err(ReleaseError::DoubleRelease {
                    block: bp.offset_blocks,
                    existing_txg,
                });
            }
            if !seen.insert(bp.offset_blocks) {
                return Err(ReleaseError::DoubleRelease {
                    block: bp.offset_blocks,
                    existing_txg: freeing_txg,
                });
            }
        }
        Ok(())
    }

    /// Infallibly enqueues a slice previously approved by
    /// [`Self::validate_prior_freed`] into `DeferredFree[freeing_txg]`.
    pub(crate) fn enqueue_validated_freed(&mut self, freed: &[BlkPtr], freeing_txg: Txg) -> usize {
        if freed.is_empty() {
            return 0;
        }
        let bucket = self.deferred.entry(freeing_txg.get()).or_default();
        bucket.reserve(freed.len());
        for &bp in freed {
            bucket.push(bp);
            self.tracked_blocks.insert(bp.offset_blocks, freeing_txg);
        }
        freed.len()
    }

    /// Drains every `DeferredFree[txg]` bucket with `txg <= durable_txg` into
    /// `allocator`'s `allocatable` set in ascending TXG order.
    ///
    /// Callers must invoke this **strictly after** `durable_txg`'s uberblock
    /// and barrier #2 `FLUSH` succeed, and never when the pool is in
    /// [`crate::txg::VolumeState::Failed`]. Pre-validates every eligible entry
    /// before mutating `allocator` or removing buckets from the queue.
    pub fn drain_durable(
        &mut self,
        durable_txg: Txg,
        allocator: &mut PoolAllocator,
    ) -> Result<Vec<BlkPtr>, ReleaseError> {
        if durable_txg < self.durable_txg {
            return Err(ReleaseError::DurableTxgRegression {
                current: self.durable_txg,
                requested: durable_txg,
            });
        }

        let data_start = allocator.data_start();
        let data_end = allocator.data_end();

        let eligible_keys: Vec<u64> = self
            .deferred
            .range(..=durable_txg.get())
            .map(|(&txg, _)| txg)
            .collect();

        // Pre-validate all eligible blocks before mutating allocator or queue.
        let mut total = 0usize;
        for &txg in &eligible_keys {
            if let Some(entries) = self.deferred.get(&txg) {
                total = total.saturating_add(entries.len());
                for &bp in entries {
                    let ext = validate_blkptr_bounds(bp, data_start, data_end)?;
                    if !allocator.is_on_disk_free(bp.offset_blocks) {
                        return Err(ReleaseError::Alloc(AllocError::NotOnDiskFree(ext)));
                    }
                    if allocator.is_allocatable(bp.offset_blocks) {
                        return Err(ReleaseError::Alloc(AllocError::AlreadyAllocatable(ext)));
                    }
                }
            }
        }

        let mut drained = Vec::with_capacity(total);
        for txg in eligible_keys {
            if let Some(entries) = self.deferred.remove(&txg) {
                for bp in entries {
                    let ext = Extent::new(bp.offset_blocks, 1)?;
                    allocator.make_allocatable(ext)?;
                    self.tracked_blocks.remove(&bp.offset_blocks);
                    drained.push(bp);
                }
            }
        }

        self.durable_txg = durable_txg;
        Ok(drained)
    }

    /// Validates all preconditions for [`Self::release_already_marked_with_hook`]
    /// without mutating `self` or `allocator`, enabling atomic multi-block hold
    /// release in `crate::holds`.
    pub(crate) fn validate_already_marked(
        &self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &PoolAllocator,
    ) -> Result<(), ReleaseError> {
        let ext = validate_blkptr_bounds(bp, allocator.data_start(), allocator.data_end())?;
        if bp.birth_txg > freeing_txg {
            return Err(ReleaseError::BirthAfterFreeing {
                block: bp.offset_blocks,
                birth_txg: bp.birth_txg,
                freeing_txg,
            });
        }
        if freeing_txg > curr_txg {
            return Err(ReleaseError::FreeingAfterCurrent {
                block: bp.offset_blocks,
                freeing_txg,
                curr_txg,
            });
        }
        if let Some(&existing_txg) = self.tracked_blocks.get(&bp.offset_blocks) {
            return Err(ReleaseError::DoubleRelease {
                block: bp.offset_blocks,
                existing_txg,
            });
        }
        if !allocator.is_on_disk_free(bp.offset_blocks) {
            return Err(ReleaseError::Alloc(AllocError::NotOnDiskFree(ext)));
        }
        if allocator.is_allocatable(bp.offset_blocks) {
            return Err(ReleaseError::Alloc(AllocError::AlreadyAllocatable(ext)));
        }
        Ok(())
    }

    /// Validates all preconditions for [`Self::release_with_hook`] (with
    /// `SnapshotGate::none()`) without mutating `self` or `allocator`, enabling
    /// atomic multi-block release in test-only `crate::snapshot::delete_snapshot`.
    #[cfg(test)]
    pub(crate) fn validate_unmarked(
        &self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &PoolAllocator,
    ) -> Result<(), ReleaseError> {
        let ext = validate_blkptr_bounds(bp, allocator.data_start(), allocator.data_end())?;
        if bp.birth_txg > freeing_txg {
            return Err(ReleaseError::BirthAfterFreeing {
                block: bp.offset_blocks,
                birth_txg: bp.birth_txg,
                freeing_txg,
            });
        }
        if freeing_txg > curr_txg {
            return Err(ReleaseError::FreeingAfterCurrent {
                block: bp.offset_blocks,
                freeing_txg,
                curr_txg,
            });
        }
        if let Some(&existing_txg) = self.tracked_blocks.get(&bp.offset_blocks) {
            return Err(ReleaseError::DoubleRelease {
                block: bp.offset_blocks,
                existing_txg,
            });
        }
        if allocator.is_on_disk_free(bp.offset_blocks) {
            return Err(ReleaseError::Alloc(AllocError::DoubleFree(ext)));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn release_inner<H: HoldHook>(
        &mut self,
        bp: BlkPtr,
        freeing_txg: Txg,
        curr_txg: Txg,
        allocator: &mut PoolAllocator,
        snapshot_gate: SnapshotGate,
        hold_hook: &mut H,
        already_marked: bool,
    ) -> Result<ReleaseOutcome, ReleaseError> {
        let ext = validate_blkptr_bounds(bp, allocator.data_start(), allocator.data_end())?;

        if bp.birth_txg > freeing_txg {
            return Err(ReleaseError::BirthAfterFreeing {
                block: bp.offset_blocks,
                birth_txg: bp.birth_txg,
                freeing_txg,
            });
        }
        if freeing_txg > curr_txg {
            return Err(ReleaseError::FreeingAfterCurrent {
                block: bp.offset_blocks,
                freeing_txg,
                curr_txg,
            });
        }
        if let Some(&existing_txg) = self.tracked_blocks.get(&bp.offset_blocks) {
            return Err(ReleaseError::DoubleRelease {
                block: bp.offset_blocks,
                existing_txg,
            });
        }

        // Rule: block born in the currently open TXG is never referenced by any
        // durable uberblock or send hold; return it immediately to allocatable.
        if bp.birth_txg == curr_txg {
            if already_marked {
                allocator.make_allocatable(ext)?;
            } else {
                allocator.free_immediate(ext)?;
            }
            return Ok(ReleaseOutcome::ImmediateReuse);
        }

        // Rule 1 (§6.2): dataset blocks born at or before latest snapshot stay
        // out of DeferredFree and FreeAllocTree (for Deadlist[S_latest]).
        if snapshot_gate.protects(bp.birth_txg) {
            return Ok(ReleaseOutcome::SnapshotProtected);
        }

        // Validate allocator state BEFORE invoking `hold_hook` so a failing
        // allocator transition cannot leave a dangling entry in `HeldForSend`.
        if already_marked {
            if !allocator.is_on_disk_free(bp.offset_blocks) {
                return Err(ReleaseError::Alloc(AllocError::NotOnDiskFree(ext)));
            }
            if allocator.is_allocatable(bp.offset_blocks) {
                return Err(ReleaseError::Alloc(AllocError::AlreadyAllocatable(ext)));
            }
        } else if allocator.is_on_disk_free(bp.offset_blocks) {
            return Err(ReleaseError::Alloc(AllocError::DoubleFree(ext)));
        }

        // Send-hold hook (FS20): `bp.birth_txg <= hold.txg < freeing_txg`.
        // Per §6.2 (`FreeAllocTree = Allocatable ⊎ DeferredFree ⊎ HeldForSend`)
        // and §6.3 step 5 ("Holds are volatile. A guest restart drops them all
        // (their blocks are already free on disk)..."), held blocks MUST stay in
        // `on_disk_free \ allocatable` so a restart drops the volatile hold
        // cleanly without leaking the block.
        if let HoldDecision::Held { hold_id } = hold_hook.check_and_hold(bp, freeing_txg) {
            if !already_marked {
                allocator.mark_on_disk_free(ext)?;
            }
            return Ok(ReleaseOutcome::HeldForSend { hold_id });
        }

        // §6.2: If `freeing_txg` is already durable, return to allocatable immediately.
        if freeing_txg <= self.durable_txg {
            if already_marked {
                allocator.make_allocatable(ext)?;
            } else {
                allocator.free_immediate(ext)?;
            }
            return Ok(ReleaseOutcome::DrainedImmediately { freeing_txg });
        }

        // Otherwise defer until `drain_durable(txg)` runs with `txg >= freeing_txg`.
        if !already_marked {
            allocator.mark_on_disk_free(ext)?;
        }
        self.deferred.entry(freeing_txg.get()).or_default().push(bp);
        self.tracked_blocks.insert(bp.offset_blocks, freeing_txg);
        Ok(ReleaseOutcome::Deferred { freeing_txg })
    }
}

fn validate_blkptr_bounds(
    bp: BlkPtr,
    data_start: BlockId,
    data_end: BlockId,
) -> Result<Extent, ReleaseError> {
    if bp.is_hole() {
        return Err(ReleaseError::HoleBlkPtr);
    }
    let block = bp.offset_blocks;
    if block.get() < data_start.get() || block.get() >= data_end.get() {
        return Err(ReleaseError::OutOfDataRegion {
            block,
            data_start,
            data_end,
        });
    }
    Extent::new(block, 1).map_err(ReleaseError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Compression;
    use crate::block_io::{validate_block_range, BlockIo};
    use crate::txg::{Pool, TxgError, VolumeState};
    use crate::types::{BlockIoError, BLOCK_SIZE};
    use crate::uberblock::{ObjectType, SnapshotSlot, MAX_SNAPSHOTS};
    use alloc::vec;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum IoOp {
        Write(BlockId),
        Flush,
    }

    #[derive(Clone)]
    struct RecordingFaultIo {
        durable: Vec<[u8; BLOCK_SIZE]>,
        pending: Vec<(BlockId, [u8; BLOCK_SIZE])>,
        ops: Vec<IoOp>,
        write_count: usize,
        flush_count: usize,
        fail_write_at: Option<usize>,
        fail_flush_at: Option<usize>,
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
            }
        }

        fn clear_log(&mut self) {
            self.ops.clear();
            self.write_count = 0;
            self.flush_count = 0;
            self.fail_write_at = None;
            self.fail_flush_at = None;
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
            *b = seed.wrapping_add((i as u8).wrapping_mul(37));
        }
        buf
    }

    fn make_bp(block: BlockId, birth_txg: u64) -> BlkPtr {
        BlkPtr {
            offset_blocks: block,
            birth_txg: Txg::new(birth_txg),
            phys_len_sectors: 8,
            compression: Compression::None,
            level: 0,
            obj_type: ObjectType::FileData.as_u8(),
            phys_blake3: [0x11; 16],
            logical_blake3: [0x22; 16],
        }
    }

    fn advance_pool_to_txg_100(
        layout: PoolLayout,
    ) -> (
        Pool,
        RecordingFaultIo,
        ReleaseTracker,
        crate::objset::ObjHandle,
        BlkPtr,
        [u8; BLOCK_SIZE],
    ) {
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x42; 32], 32).unwrap();
        let mut tracker = ReleaseTracker::new();

        for txg in 1..100 {
            let res = pool.commit_txg(&mut io, txg * 10, false, true).unwrap();
            assert_eq!(res.committed_txg, Txg::new(txg));
            tracker.enqueue_commit_result(&res, &layout).unwrap();
            pool.drain_deferred_tracker(&mut tracker).unwrap();
        }
        assert_eq!(pool.committed_txg(), Txg::new(99));
        assert_eq!(pool.curr_txg(), Txg::new(100));

        // TXG 100: create file and write block B durably.
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1000)
            .unwrap();
        let b_data = pattern_block(0xB0);
        pool.write_object_block(&mut io, file, 0, &b_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let b_bp = pool.get_dnode_checked(&mut io, file).unwrap().root_bp;
        assert_eq!(b_bp.birth_txg, Txg::new(100));

        let c100 = pool.commit_txg(&mut io, 1000, false, false).unwrap();
        assert_eq!(c100.committed_txg, Txg::new(100));
        assert!(c100.wrote_uberblock);
        tracker.enqueue_commit_result(&c100, &layout).unwrap();
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert_eq!(tracker.durable_txg(), Txg::new(100));

        (pool, io, tracker, file, b_bp, b_data)
    }

    #[test]
    fn deferred_reuse_crash_sequence_txg_100_101_102_pool() {
        let layout = test_layout();
        let (base_pool, base_io, base_tracker, file, b_bp, b_data) =
            advance_pool_to_txg_100(layout);
        let b_blk = b_bp.offset_blocks;

        // Discover how many writes TXG 101 performs so we can inject faults at
        // every commit boundary (every tree write, barrier #1, primary UB,
        // mirror UB, barrier #2).
        let (tree_writes, total_writes) = {
            let mut io = base_io.clone();
            let mut pool = Pool::open(&mut io, layout, Some(Txg::new(100)), 32)
                .unwrap()
                .unwrap();
            let c_data = pattern_block(0xC0);
            pool.write_object_block(&mut io, file, 0, &c_data, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            io.clear_log();
            pool.commit_txg(&mut io, 1010, false, false).unwrap();
            let first_flush = io.ops.iter().position(|op| *op == IoOp::Flush).unwrap();
            (first_flush, io.write_count)
        };
        assert_eq!(total_writes, tree_writes + 2);

        // --- Crash branches: fail BEFORE uberblock 101 is durable ---
        enum FaultCase {
            TreeWrite(usize),
            Barrier1Flush,
            PrimaryUbWrite,
            MirrorUbWrite,
            Barrier2Flush,
        }
        let mut cases = Vec::new();
        for i in 0..tree_writes {
            cases.push(FaultCase::TreeWrite(i));
        }
        cases.push(FaultCase::Barrier1Flush);
        cases.push(FaultCase::PrimaryUbWrite);
        cases.push(FaultCase::MirrorUbWrite);
        cases.push(FaultCase::Barrier2Flush);

        for case in cases {
            let mut io = base_io.clone();
            let mut pool = Pool::open(&mut io, layout, Some(Txg::new(100)), 32)
                .unwrap()
                .unwrap();
            let mut tracker = base_tracker.clone();

            // TXG 101: overwrite block B with C; C MUST != B.
            let c_data = pattern_block(0xC1);
            pool.write_object_block(&mut io, file, 0, &c_data, Some(BLOCK_SIZE as u64), false)
                .unwrap();
            let c_bp = pool.get_dnode_checked(&mut io, file).unwrap().root_bp;
            assert_ne!(
                c_bp.offset_blocks, b_blk,
                "TXG 101 must not reuse B before uberblock 101 is durable"
            );
            assert!(pool.pending_freed().contains(&b_bp));

            // Track B in DeferredFree[101] (pure queue check via fake commit view
            // before commit finishes, ensuring drain_durable(100) won't drain it).
            let pending_101 = TxgCommitResult {
                committed_txg: Txg::new(101),
                uberblock: None,
                allocated: Vec::new(),
                freed: vec![b_bp],
                snapshot_deadlist_candidates: Vec::new(),
                used_blocks: pool.used_blocks(),
                wrote_uberblock: true,
            };
            tracker
                .enqueue_commit_result(&pending_101, &layout)
                .unwrap();
            assert_eq!(tracker.deferred_txg(b_blk), Some(Txg::new(101)));

            io.clear_log();
            match case {
                FaultCase::TreeWrite(i) => io.fail_write_at = Some(i),
                FaultCase::Barrier1Flush => io.fail_flush_at = Some(0),
                FaultCase::PrimaryUbWrite => io.fail_write_at = Some(tree_writes),
                FaultCase::MirrorUbWrite => io.fail_write_at = Some(tree_writes + 1),
                FaultCase::Barrier2Flush => io.fail_flush_at = Some(1),
            }

            let err = pool.commit_txg(&mut io, 1010, false, false).unwrap_err();
            assert!(err.is_io_error());
            assert_eq!(pool.state(), VolumeState::Failed);
            assert_eq!(pool.committed_txg(), Txg::new(100));

            // Failed pool MUST refuse to drain DeferredFree[101].
            assert_eq!(
                pool.drain_deferred_tracker(&mut tracker),
                Err(TxgError::VolumeFailed)
            );
            assert_eq!(tracker.deferred_txg(b_blk), Some(Txg::new(101)));

            // Power loss -> reopen from uberblock 100 -> B is intact and readable!
            io.simulate_power_loss();
            let mut reopened = Pool::open(&mut io, layout, None, 32).unwrap().unwrap();
            assert_eq!(reopened.committed_txg(), Txg::new(100));
            let mut got = [0u8; BLOCK_SIZE];
            reopened
                .read_object_block(&mut io, file, 0, &mut got)
                .unwrap();
            assert_eq!(got, b_data);
        }

        // --- Durable branch: TXG 101 commits both FLUSHes, then TXG 102 reuses B ---
        let _ = base_pool;
        let mut io = base_io;
        let mut pool = Pool::open(&mut io, layout, Some(Txg::new(100)), 32)
            .unwrap()
            .unwrap();
        let mut tracker = base_tracker;

        let c_data = pattern_block(0xC2);
        pool.write_object_block(&mut io, file, 0, &c_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let c_bp = pool.get_dnode_checked(&mut io, file).unwrap().root_bp;
        assert_ne!(c_bp.offset_blocks, b_blk);
        assert!(!pool.allocator().is_allocatable(b_blk));

        let c101 = pool.commit_txg(&mut io, 1010, false, false).unwrap();
        assert_eq!(c101.committed_txg, Txg::new(101));
        assert!(c101.freed.iter().any(|bp| bp.offset_blocks == b_blk));
        assert!(pool.allocator().is_on_disk_free(b_blk));
        assert!(!pool.allocator().is_allocatable(b_blk));

        // Enqueue TXG 101 freed blocks into DeferredFree[101] (still not allocatable).
        tracker.enqueue_commit_result(&c101, &layout).unwrap();
        assert_eq!(tracker.deferred_txg(b_blk), Some(Txg::new(101)));
        assert!(!pool.allocator().is_allocatable(b_blk));

        // Drain now that uberblock 101 and barrier #2 FLUSH succeeded.
        let drained = pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert!(drained.iter().any(|bp| bp.offset_blocks == b_blk));
        assert!(pool.allocator().is_allocatable(b_blk));
        assert!(!tracker.is_deferred(b_blk));
        assert_eq!(tracker.durable_txg(), Txg::new(101));

        // TXG 102: allocate new block D; with B now allocatable and lowest-LBA
        // first-fit, B may be safely reused without corrupting TXG 101's data.
        let file2 = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1020)
            .unwrap();
        let d_data = pattern_block(0xD2);
        pool.write_object_block(&mut io, file2, 0, &d_data, Some(BLOCK_SIZE as u64), false)
            .unwrap();
        let d_bp = pool.get_dnode_checked(&mut io, file2).unwrap().root_bp;
        assert_eq!(d_bp.birth_txg, Txg::new(102));
        assert_ne!(d_bp.offset_blocks, c_bp.offset_blocks);

        // Verify TXG 102 commits cleanly and both C and D read back intact.
        let c102 = pool.commit_txg(&mut io, 1020, false, false).unwrap();
        assert_eq!(c102.committed_txg, Txg::new(102));
        tracker.enqueue_commit_result(&c102, &layout).unwrap();
        pool.drain_deferred_tracker(&mut tracker).unwrap();

        let mut reopened = Pool::open(&mut io, layout, Some(Txg::new(102)), 32)
            .unwrap()
            .unwrap();
        let mut got_c = [0u8; BLOCK_SIZE];
        let mut got_d = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut io, file, 0, &mut got_c)
            .unwrap();
        reopened
            .read_object_block(&mut io, file2, 0, &mut got_d)
            .unwrap();
        assert_eq!(got_c, c_data);
        assert_eq!(got_d, d_data);
    }

    #[test]
    fn deferred_reuse_crash_sequence_standalone_allocator_reuses_b_in_txg_102() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(100));

        // TXG 100 allocated block B (lowest LBA).
        let b_blk = alloc.allocate_one().unwrap();
        let b_bp = make_bp(b_blk, 100);

        // TXG 101 frees B via release() -> DeferredFree[101], NOT allocatable.
        let outcome = tracker
            .release(
                b_bp,
                Txg::new(101),
                Txg::new(101),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        assert_eq!(
            outcome,
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(101)
            }
        );
        assert!(alloc.is_on_disk_free(b_blk));
        assert!(!alloc.is_allocatable(b_blk));

        // New block C allocated in TXG 101 MUST != B.
        let c_blk = alloc.allocate_one().unwrap();
        assert_ne!(c_blk, b_blk);

        // Before UB 101 is durable, draining 100 MUST NOT drain B.
        assert!(tracker
            .drain_durable(Txg::new(100), &mut alloc)
            .unwrap()
            .is_empty());
        assert!(!alloc.is_allocatable(b_blk));

        // Once UB 101 + barrier #2 FLUSH succeed, drain_durable(101) releases B.
        let drained = tracker.drain_durable(Txg::new(101), &mut alloc).unwrap();
        assert_eq!(drained, vec![b_bp]);
        assert!(alloc.is_allocatable(b_blk));

        // TXG 102 allocates D -> reuses B safely (lowest-LBA first-fit).
        let d_blk = alloc.allocate_one().unwrap();
        assert_eq!(d_blk, b_blk);
    }

    #[test]
    fn design_doc_snapshot_100_durable_101_overwrite_102_sequence() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(101));

        let x_blk = alloc.allocate_one().unwrap();
        let x_bp = make_bp(x_blk, 101);
        let snap_gate = SnapshotGate::at(Txg::new(100));

        // Block born at 101 (> snap 100) overwritten in 102 -> DeferredFree[102].
        let outcome = tracker
            .release(x_bp, Txg::new(102), Txg::new(102), &mut alloc, snap_gate)
            .unwrap();
        assert_eq!(
            outcome,
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(102)
            }
        );
        assert!(alloc.is_on_disk_free(x_blk));
        assert!(!alloc.is_allocatable(x_blk));
        assert!(tracker
            .drain_durable(Txg::new(101), &mut alloc)
            .unwrap()
            .is_empty());
        assert_eq!(
            tracker.drain_durable(Txg::new(102), &mut alloc).unwrap(),
            vec![x_bp]
        );
        assert!(alloc.is_allocatable(x_blk));
    }

    #[test]
    fn immediate_reuse_when_born_in_curr_txg() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::new();

        let blk = alloc.allocate_one().unwrap();
        let bp = make_bp(blk, 7);
        let outcome = tracker
            .release(
                bp,
                Txg::new(7),
                Txg::new(7),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        assert_eq!(outcome, ReleaseOutcome::ImmediateReuse);
        assert!(tracker.is_empty());
        assert!(alloc.is_on_disk_free(blk));
        assert!(alloc.is_allocatable(blk));

        // Re-allocating within the same TXG immediately returns the same block.
        assert_eq!(alloc.allocate_one().unwrap(), blk);
    }

    #[test]
    fn multi_txg_delayed_drain_and_regression_rejection() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::new();

        let b1 = make_bp(alloc.allocate_one().unwrap(), 100);
        let b2 = make_bp(alloc.allocate_one().unwrap(), 100);
        let b3 = make_bp(alloc.allocate_one().unwrap(), 101);

        tracker
            .release(
                b1,
                Txg::new(101),
                Txg::new(101),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        tracker
            .release(
                b2,
                Txg::new(102),
                Txg::new(102),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        tracker
            .release(
                b3,
                Txg::new(103),
                Txg::new(103),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        assert_eq!(tracker.pending_count(), 3);
        assert_eq!(tracker.bucket_count(), 3);
        let txgs: Vec<Txg> = tracker.pending_txgs().collect();
        assert_eq!(txgs, vec![Txg::new(101), Txg::new(102), Txg::new(103)]);

        assert!(tracker
            .drain_durable(Txg::new(100), &mut alloc)
            .unwrap()
            .is_empty());
        assert!(!alloc.is_allocatable(b1.offset_blocks));
        assert!(!alloc.is_allocatable(b2.offset_blocks));
        assert!(!alloc.is_allocatable(b3.offset_blocks));

        // Drain 101 only.
        assert_eq!(
            tracker.drain_durable(Txg::new(101), &mut alloc).unwrap(),
            vec![b1]
        );
        assert!(alloc.is_allocatable(b1.offset_blocks));
        assert!(!alloc.is_allocatable(b2.offset_blocks));
        assert!(!alloc.is_allocatable(b3.offset_blocks));

        // Draining same TXG again is an idempotent no-op.
        assert!(tracker
            .drain_durable(Txg::new(101), &mut alloc)
            .unwrap()
            .is_empty());

        // Drain through 103 in ascending TXG order.
        assert_eq!(
            tracker.drain_durable(Txg::new(103), &mut alloc).unwrap(),
            vec![b2, b3]
        );
        assert!(tracker.is_empty());
        assert!(alloc.is_allocatable(b2.offset_blocks));
        assert!(alloc.is_allocatable(b3.offset_blocks));

        // Regressing durable_txg below 103 is rejected.
        assert_eq!(
            tracker.drain_durable(Txg::new(102), &mut alloc),
            Err(ReleaseError::DurableTxgRegression {
                current: Txg::new(103),
                requested: Txg::new(102),
            })
        );
    }

    #[test]
    fn failed_volume_refuses_to_drain_tracker() {
        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x77; 32], 16).unwrap();
        let mut tracker = ReleaseTracker::new();

        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(1),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c1 = pool.commit_txg(&mut io, 10, false, false).unwrap();
        tracker.enqueue_commit_result(&c1, &layout).unwrap();
        pool.drain_deferred_tracker(&mut tracker).unwrap();

        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(2),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c2 = pool.commit_txg(&mut io, 20, false, false).unwrap();
        tracker.enqueue_commit_result(&c2, &layout).unwrap();
        assert!(!tracker.is_empty());

        pool.fail_volume();
        assert_eq!(
            pool.drain_deferred_tracker(&mut tracker),
            Err(TxgError::VolumeFailed)
        );
        // Deferred entries remain untouched after refusal.
        assert_eq!(tracker.pending_count(), c2.freed.len());
    }

    #[test]
    fn rejects_invalid_inputs_and_double_release_atomically() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::new();

        // Hole BlkPtr.
        assert_eq!(
            tracker.release(
                BlkPtr::hole(),
                Txg::new(1),
                Txg::new(1),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::HoleBlkPtr)
        );

        // Out-of-data-region (below data_start and at data_end).
        let below = BlockId::new(layout.data_start().get() - 1);
        let at_end = layout.data_end();
        assert_eq!(
            tracker.release(
                make_bp(below, 1),
                Txg::new(2),
                Txg::new(2),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::OutOfDataRegion {
                block: below,
                data_start: layout.data_start(),
                data_end: layout.data_end(),
            })
        );
        assert_eq!(
            tracker.release(
                make_bp(at_end, 1),
                Txg::new(2),
                Txg::new(2),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::OutOfDataRegion {
                block: at_end,
                data_start: layout.data_start(),
                data_end: layout.data_end(),
            })
        );

        let b1 = make_bp(alloc.allocate_one().unwrap(), 5);
        // birth_txg > freeing_txg.
        assert_eq!(
            tracker.release(
                b1,
                Txg::new(4),
                Txg::new(5),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::BirthAfterFreeing {
                block: b1.offset_blocks,
                birth_txg: Txg::new(5),
                freeing_txg: Txg::new(4),
            })
        );
        // freeing_txg > curr_txg.
        assert_eq!(
            tracker.release(
                b1,
                Txg::new(7),
                Txg::new(6),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::FreeingAfterCurrent {
                block: b1.offset_blocks,
                freeing_txg: Txg::new(7),
                curr_txg: Txg::new(6),
            })
        );

        // Enqueue b1 in DeferredFree[6], then reject double release in same TXG,
        // different TXG, and via immediate-reuse path.
        tracker
            .release(
                b1,
                Txg::new(6),
                Txg::new(6),
                &mut alloc,
                SnapshotGate::none(),
            )
            .unwrap();
        assert_eq!(
            tracker.release(
                b1,
                Txg::new(6),
                Txg::new(6),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::DoubleRelease {
                block: b1.offset_blocks,
                existing_txg: Txg::new(6),
            })
        );
        assert_eq!(
            tracker.release(
                b1,
                Txg::new(7),
                Txg::new(7),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::DoubleRelease {
                block: b1.offset_blocks,
                existing_txg: Txg::new(6),
            })
        );
        let b1_same_txg = make_bp(b1.offset_blocks, 7);
        assert_eq!(
            tracker.release(
                b1_same_txg,
                Txg::new(7),
                Txg::new(7),
                &mut alloc,
                SnapshotGate::none()
            ),
            Err(ReleaseError::DoubleRelease {
                block: b1.offset_blocks,
                existing_txg: Txg::new(6),
            })
        );

        // Atomic enqueue_commit_result rejects duplicate without partial insert.
        let b2 = make_bp(alloc.allocate_one().unwrap(), 5);
        let bad_res = TxgCommitResult {
            committed_txg: Txg::new(8),
            uberblock: None,
            allocated: Vec::new(),
            freed: vec![b2, b2],
            snapshot_deadlist_candidates: Vec::new(),
            used_blocks: 0,
            wrote_uberblock: true,
        };
        assert_eq!(
            tracker.enqueue_commit_result(&bad_res, &layout),
            Err(ReleaseError::DoubleRelease {
                block: b2.offset_blocks,
                existing_txg: Txg::new(8),
            })
        );
        assert!(!tracker.is_deferred(b2.offset_blocks));
        assert_eq!(tracker.pending_count(), 1);

        // Atomic drain_durable fails cleanly if a queued block is not on_disk_free.
        let b3 = make_bp(alloc.allocate_one().unwrap(), 5);
        let missing_res = TxgCommitResult {
            committed_txg: Txg::new(9),
            uberblock: None,
            allocated: Vec::new(),
            freed: vec![b3],
            snapshot_deadlist_candidates: Vec::new(),
            used_blocks: 0,
            wrote_uberblock: true,
        };
        tracker
            .enqueue_commit_result(&missing_res, &layout)
            .unwrap();
        let err = tracker.drain_durable(Txg::new(9), &mut alloc).unwrap_err();
        assert!(matches!(
            err,
            ReleaseError::Alloc(AllocError::NotOnDiskFree(_))
        ));
        // Neither b1 nor b3 was removed or made allocatable.
        assert!(tracker.is_deferred(b1.offset_blocks));
        assert!(tracker.is_deferred(b3.offset_blocks));
        assert!(!alloc.is_allocatable(b1.offset_blocks));
        assert_eq!(tracker.durable_txg(), Txg::ZERO);
    }

    #[test]
    fn snapshot_protected_blocks_stay_out_of_deferred_and_alloc_tree() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::new();

        let b_old = make_bp(alloc.allocate_one().unwrap(), 99);
        let b_eq = make_bp(alloc.allocate_one().unwrap(), 100);
        let b_new = make_bp(alloc.allocate_one().unwrap(), 101);
        let gate = SnapshotGate::at(Txg::new(100));

        assert_eq!(
            tracker
                .release(b_old, Txg::new(102), Txg::new(102), &mut alloc, gate)
                .unwrap(),
            ReleaseOutcome::SnapshotProtected
        );
        assert_eq!(
            tracker
                .release(b_eq, Txg::new(102), Txg::new(102), &mut alloc, gate)
                .unwrap(),
            ReleaseOutcome::SnapshotProtected
        );
        assert_eq!(
            tracker
                .release(b_new, Txg::new(102), Txg::new(102), &mut alloc, gate)
                .unwrap(),
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(102)
            }
        );

        for protected in [b_old, b_eq] {
            assert!(!tracker.is_deferred(protected.offset_blocks));
            assert!(!alloc.is_on_disk_free(protected.offset_blocks));
            assert!(!alloc.is_allocatable(protected.offset_blocks));
        }
        assert!(tracker.is_deferred(b_new.offset_blocks));
        assert!(alloc.is_on_disk_free(b_new.offset_blocks));
        assert!(!alloc.is_allocatable(b_new.offset_blocks));

        // Pool integration: snapshot_deadlist_candidates never enter ReleaseTracker.
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0x99; 32], 16).unwrap();
        let mut pool_tracker = ReleaseTracker::new();
        let file = pool
            .alloc_object(&mut io, ObjectType::FileData, 0o644, 0, 0, 1)
            .unwrap();
        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(1),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c1 = pool.commit_txg(&mut io, 100, false, false).unwrap();
        let ub1 = c1.uberblock.clone().unwrap();
        pool_tracker.enqueue_commit_result(&c1, &layout).unwrap();
        pool.drain_deferred_tracker(&mut pool_tracker).unwrap();

        let mut snaps = [SnapshotSlot::empty(); MAX_SNAPSHOTS];
        snaps[0] = SnapshotSlot::new(1, Txg::new(1), "s1", ub1.root_bp, BlkPtr::hole()).unwrap();
        pool.set_snapshots(1, snaps).unwrap();

        pool.write_object_block(
            &mut io,
            file,
            0,
            &pattern_block(2),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let c2 = pool.commit_txg(&mut io, 200, false, false).unwrap();
        assert!(!c2.snapshot_deadlist_candidates.is_empty());
        pool_tracker.enqueue_commit_result(&c2, &layout).unwrap();
        for cand in &c2.snapshot_deadlist_candidates {
            assert!(!pool_tracker.is_deferred(cand.offset_blocks));
            assert!(!pool.allocator().is_on_disk_free(cand.offset_blocks));
            assert!(!pool.allocator().is_allocatable(cand.offset_blocks));
        }
        pool.drain_deferred_tracker(&mut pool_tracker).unwrap();
        for cand in &c2.snapshot_deadlist_candidates {
            assert!(!pool.allocator().is_allocatable(cand.offset_blocks));
        }
    }

    #[test]
    fn hold_hook_bounds_and_already_durable_drain_after_hold_release() {
        struct MockHolds {
            holds: Vec<(u64, Txg)>, // (hold_id, hold_txg)
            recorded: Vec<(u64, BlkPtr, Txg)>,
            calls: usize,
        }

        impl HoldHook for MockHolds {
            fn check_and_hold(&mut self, bp: BlkPtr, freeing_txg: Txg) -> HoldDecision {
                self.calls += 1;
                // §6.2: `bp.birth_txg <= hold.txg < freeing_txg`, pick newest.
                let matching = self
                    .holds
                    .iter()
                    .filter(|&&(_, htxg)| bp.birth_txg <= htxg && htxg < freeing_txg)
                    .max_by_key(|&&(_, htxg)| htxg)
                    .copied();
                if let Some((hold_id, _)) = matching {
                    self.recorded.push((hold_id, bp, freeing_txg));
                    HoldDecision::Held { hold_id }
                } else {
                    HoldDecision::NotHeld
                }
            }
        }

        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(104));
        let mut hooks = MockHolds {
            holds: vec![(95, Txg::new(95)), (106, Txg::new(106))],
            recorded: Vec::new(),
            calls: 0,
        };

        let bp = make_bp(alloc.allocate_one().unwrap(), 90);
        // Same-TXG and snapshot-protected blocks never call the hold hook.
        assert_eq!(
            tracker
                .release_with_hook(
                    bp,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::at(Txg::new(95)),
                    &mut hooks
                )
                .unwrap(),
            ReleaseOutcome::SnapshotProtected
        );
        assert_eq!(hooks.calls, 0);

        // Overwrite at TXG 105: H_95 matches (90 <= 95 < 105); H_106 does not (106 >= 105).
        let out = tracker
            .release_with_hook(
                bp,
                Txg::new(105),
                Txg::new(105),
                &mut alloc,
                SnapshotGate::none(),
                &mut hooks,
            )
            .unwrap();
        assert_eq!(out, ReleaseOutcome::HeldForSend { hold_id: 95 });
        assert!(alloc.is_on_disk_free(bp.offset_blocks));
        assert!(!alloc.is_allocatable(bp.offset_blocks));
        assert!(!tracker.is_deferred(bp.offset_blocks));
        assert_eq!(hooks.recorded, vec![(95, bp, Txg::new(105))]);

        // Advance durable_txg past 105 while H_95 is held.
        tracker.drain_durable(Txg::new(109), &mut alloc).unwrap();
        assert!(!alloc.is_allocatable(bp.offset_blocks));

        // Release H_95 at TXG 110: H_106 must be skipped (106 >= 105), and since
        // freeing_txg 105 <= durable_txg 109, bp becomes allocatable immediately!
        hooks.holds.retain(|&(id, _)| id != 95);
        let released = tracker
            .release_already_marked_with_hook(
                bp,
                Txg::new(105),
                Txg::new(110),
                &mut alloc,
                &mut hooks,
            )
            .unwrap();
        assert_eq!(
            released,
            ReleaseOutcome::DrainedImmediately {
                freeing_txg: Txg::new(105)
            }
        );
        assert!(alloc.is_allocatable(bp.offset_blocks));
    }

    #[test]
    fn volatile_hold_persists_in_on_disk_free_and_drops_on_restart() {
        struct SingleHold {
            hold_id: u64,
            hold_txg: Txg,
        }

        impl HoldHook for SingleHold {
            fn check_and_hold(&mut self, bp: BlkPtr, freeing_txg: Txg) -> HoldDecision {
                if bp.birth_txg <= self.hold_txg && self.hold_txg < freeing_txg {
                    HoldDecision::Held {
                        hold_id: self.hold_id,
                    }
                } else {
                    HoldDecision::NotHeld
                }
            }
        }

        let layout = test_layout();
        let mut io = RecordingFaultIo::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(100));
        let mut hold = SingleHold {
            hold_id: 7,
            hold_txg: Txg::new(95),
        };

        let held_bp = make_bp(alloc.allocate_one().unwrap(), 90);
        let out = tracker
            .release_with_hook(
                held_bp,
                Txg::new(101),
                Txg::new(101),
                &mut alloc,
                SnapshotGate::none(),
                &mut hold,
            )
            .unwrap();
        assert_eq!(out, ReleaseOutcome::HeldForSend { hold_id: 7 });
        assert!(alloc.is_on_disk_free(held_bp.offset_blocks));
        assert!(!alloc.is_allocatable(held_bp.offset_blocks));
        assert!(!tracker.is_deferred(held_bp.offset_blocks));

        // Persist alloc_tree and flush (simulating durable TXG 101 while hold is active).
        let (root_bp, _bps) = alloc.persist(&layout, Txg::new(101), &mut io).unwrap();
        io.flush().unwrap();

        // Simulate guest restart: volatile hold state is dropped, and load_from_disk
        // recovers the held block cleanly as allocatable (no leak, §6.3 step 5).
        let recovered = PoolAllocator::load_from_disk(&layout, root_bp, &mut io).unwrap();
        assert!(recovered.is_on_disk_free(held_bp.offset_blocks));
        assert!(recovered.is_allocatable(held_bp.offset_blocks));
    }

    #[test]
    fn release_already_marked_drains_without_snapshot_stranding() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(100));

        // Simulate a block already recorded in `on_disk_free \ allocatable`
        // (e.g., freed while held under `FS20`).
        let blk = alloc.allocate_one().unwrap();
        let bp = make_bp(blk, 90);
        alloc
            .mark_on_disk_free(Extent::new(blk, 1).unwrap())
            .unwrap();
        assert!(alloc.is_on_disk_free(blk));
        assert!(!alloc.is_allocatable(blk));

        // Re-release with freeing_txg = 105 (> durable_txg = 100): must enter
        // DeferredFree[105] and NOT be stranded as SnapshotProtected.
        let out = tracker
            .release_already_marked_with_hook(
                bp,
                Txg::new(105),
                Txg::new(105),
                &mut alloc,
                &mut NoHoldHook,
            )
            .unwrap();
        assert_eq!(
            out,
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(105)
            }
        );
        assert_eq!(tracker.deferred_txg(blk), Some(Txg::new(105)));
        assert!(!alloc.is_allocatable(blk));

        // Draining 105 moves the block cleanly into allocatable.
        let drained = tracker.drain_durable(Txg::new(105), &mut alloc).unwrap();
        assert_eq!(drained, vec![bp]);
        assert!(alloc.is_allocatable(blk));
        assert!(!tracker.is_deferred(blk));
    }

    #[test]
    fn release_error_display_and_core_error() {
        let layout = test_layout();
        let errs = [
            ReleaseError::HoleBlkPtr,
            ReleaseError::OutOfDataRegion {
                block: BlockId::new(1),
                data_start: layout.data_start(),
                data_end: layout.data_end(),
            },
            ReleaseError::BirthAfterFreeing {
                block: layout.data_start(),
                birth_txg: Txg::new(10),
                freeing_txg: Txg::new(9),
            },
            ReleaseError::FreeingAfterCurrent {
                block: layout.data_start(),
                freeing_txg: Txg::new(11),
                curr_txg: Txg::new(10),
            },
            ReleaseError::DurableTxgRegression {
                current: Txg::new(10),
                requested: Txg::new(9),
            },
            ReleaseError::DoubleRelease {
                block: layout.data_start(),
                existing_txg: Txg::new(10),
            },
            ReleaseError::Alloc(AllocError::ZeroLength),
        ];
        for err in errs {
            let msg = alloc::format!("{err}");
            assert!(!msg.is_empty());
            let _: &dyn core::error::Error = &err;
        }
    }
}
