//! Volatile send holds (`HeldForSend`) and `HoldHook` implementation
//! (`docs/skyuos-design.md` §§6.2–6.3).
//!
//! ## Lifetime & Ordering Invariants
//!
//! * At most [`MAX_SEND_HOLDS`] (`2`) holds may be active concurrently per pool;
//!   checkpoint ticks arriving while full are skipped by `FS22`.
//! * Each created hold receives a strictly monotonic non-zero `hold_id` (starting
//!   at `1` so `0` remains reserved for `SnapAck::Skipped` per §6.3).
//! * Active holds are stored in ascending `(hold_txg, hold_id)` order so
//!   [`SendHoldTable::holds`] yields oldest-to-newest directly for `FS21`
//!   revocation and [`HoldHook::check_and_hold`] scans in reverse to pick the
//!   newest covering hold.
//! * The hold test is `bp.birth_txg <= hold.txg < freeing_txg`. Each held entry
//!   retains its original `freeing_txg`. When a hold is released or revoked, its
//!   entries re-enter [`ReleaseTracker::release_already_marked_with_hook`] with
//!   that original `freeing_txg` and the released hold excluded, so a block can
//!   only demote into an *older* covering hold or drain via `DeferredFree` /
//!   `allocatable` — never jumping forward into a hold with
//!   `hold.txg >= freeing_txg`.
//! * Holds are volatile: [`SendHoldTable::drop_all`] discards all in-memory
//!   holds on restart. Held blocks already reside in `on_disk_free \ allocatable`
//!   in the on-disk `alloc_tree`, so reopening recovers them as `allocatable`
//!   without leaking space (§6.3 step 5).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use crate::alloc_tree::PoolAllocator;
use crate::blkptr::BlkPtr;
use crate::release::{HoldDecision, HoldHook, ReleaseError, ReleaseOutcome, ReleaseTracker};
use crate::types::{BlockId, Txg};

/// Maximum number of concurrently active send holds per guest pool (§6.3 step 3).
pub const MAX_SEND_HOLDS: usize = 2;

/// Errors produced by [`SendHoldTable`] creation or release operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HoldError {
    /// Attempted to create a hold while [`MAX_SEND_HOLDS`] holds are active.
    TooManyHolds {
        /// Configured concurrent hold cap ([`MAX_SEND_HOLDS`]).
        max: usize,
    },
    /// Referenced `hold_id` does not correspond to any currently active hold.
    UnknownHold {
        /// Requested hold identifier.
        hold_id: u64,
    },
    /// `hold_txg` was zero or preceded `root_bp.birth_txg`.
    InvalidHoldTxg {
        /// Requested hold transaction group.
        hold_txg: Txg,
        /// Birth TXG recorded in the pinned `root_bp`.
        root_birth_txg: Txg,
    },
    /// Supplied sparse hole `root_bp` contained nonzero fields.
    NonCanonicalHole,
    /// Monotonic `hold_id` counter reached `u64::MAX` and cannot wrap.
    IdOverflow,
    /// Duplicate block offset detected inside a single hold during release
    /// pre-validation.
    DuplicateHeldBlock {
        /// Duplicated physical block offset.
        block: BlockId,
        /// Hold containing the duplicate entry.
        hold_id: u64,
    },
    /// Underlying [`ReleaseTracker`] error while releasing a hold's blocks.
    Release(ReleaseError),
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyHolds { max } => {
                write!(f, "cannot create send hold: maximum {max} holds active")
            }
            Self::UnknownHold { hold_id } => {
                write!(f, "unknown send hold id {hold_id}")
            }
            Self::InvalidHoldTxg {
                hold_txg,
                root_birth_txg,
            } => write!(
                f,
                "invalid hold_txg {} for root birth_txg {}",
                hold_txg.get(),
                root_birth_txg.get()
            ),
            Self::NonCanonicalHole => {
                f.write_str("send hold root hole BlkPtr contains nonzero fields")
            }
            Self::IdOverflow => f.write_str("send hold id counter overflowed u64"),
            Self::DuplicateHeldBlock { block, hold_id } => {
                write!(f, "duplicate block {} in send hold {hold_id}", block.get())
            }
            Self::Release(err) => write!(f, "send hold release error: {err}"),
        }
    }
}

impl core::error::Error for HoldError {}

impl From<ReleaseError> for HoldError {
    #[inline]
    fn from(err: ReleaseError) -> Self {
        Self::Release(err)
    }
}

/// A single active volatile send hold pinning a committed checkpoint root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendHold {
    hold_id: u64,
    hold_txg: Txg,
    root_bp: BlkPtr,
    /// Freed block pointers retained by this hold paired with their original
    /// `freeing_txg`.
    held_blocks: Vec<(BlkPtr, Txg)>,
}

impl SendHold {
    /// Returns the hold's unique non-zero identifier.
    #[inline]
    pub const fn hold_id(&self) -> u64 {
        self.hold_id
    }

    /// Returns the committed checkpoint TXG pinned by this hold.
    #[inline]
    pub const fn hold_txg(&self) -> Txg {
        self.hold_txg
    }

    /// Returns the pinned `ObjSetRoot` block pointer (or canonical hole for an
    /// empty dataset).
    #[inline]
    pub const fn root_bp(&self) -> BlkPtr {
        self.root_bp
    }

    /// Returns the `(bp, freeing_txg)` entries retained by this hold.
    #[inline]
    pub fn held_blocks(&self) -> &[(BlkPtr, Txg)] {
        &self.held_blocks
    }

    /// Returns the number of blocks currently retained solely by this hold.
    #[inline]
    pub fn retained_blocks(&self) -> usize {
        self.held_blocks.len()
    }

    /// Returns `true` if no freed blocks are currently retained by this hold.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.held_blocks.is_empty()
    }
}

/// Breakdown of where a released hold's blocks transitioned.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct HoldReleaseSummary {
    /// Identifier of the released hold.
    pub hold_id: u64,
    /// Checkpoint TXG of the released hold.
    pub hold_txg: Txg,
    /// Total number of blocks removed from the released hold.
    pub released_blocks: usize,
    /// Blocks demoted into an older active hold still covering them.
    pub demoted_to_hold: usize,
    /// Blocks moved into `DeferredFree[freeing_txg]` awaiting durability.
    pub deferred: usize,
    /// Blocks whose `freeing_txg <= durable_txg` and returned straight to
    /// `allocatable`.
    pub drained_immediately: usize,
    /// Blocks returned immediately via same-TXG reuse.
    pub immediate_reuse: usize,
}

/// Volatile table managing at most [`MAX_SEND_HOLDS`] active send holds and
/// implementing [`HoldHook`] for [`ReleaseTracker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendHoldTable {
    /// Monotonic identifier assigned to the next created hold (starts at `1`).
    next_hold_id: u64,
    /// Active holds kept sorted ascending by `(hold_txg, hold_id)`.
    holds: Vec<SendHold>,
}

impl Default for SendHoldTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SendHoldTable {
    /// Creates an empty send-hold table with `next_hold_id` initialized to `1`
    /// so real hold identifiers never collide with `SnapAck::Skipped`'s `0`.
    pub const fn new() -> Self {
        Self {
            next_hold_id: 1,
            holds: Vec::new(),
        }
    }

    /// Returns the number of currently active send holds (`0..=MAX_SEND_HOLDS`).
    #[inline]
    pub fn active_hold_count(&self) -> usize {
        self.holds.len()
    }

    /// Returns `true` if no send holds are active.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.holds.is_empty()
    }

    /// Returns `true` if [`MAX_SEND_HOLDS`] holds are already active (new
    /// checkpoint ticks should be acknowledged as `skipped`).
    #[inline]
    pub fn is_full(&self) -> bool {
        self.holds.len() >= MAX_SEND_HOLDS
    }

    /// Returns all active holds ordered oldest-to-newest by
    /// `(hold_txg, hold_id)` (the revocation order required by `FS21`).
    #[inline]
    pub fn holds(&self) -> &[SendHold] {
        &self.holds
    }

    /// Returns the identifier of the oldest active hold, if any.
    #[inline]
    pub fn oldest_hold_id(&self) -> Option<u64> {
        self.holds.first().map(SendHold::hold_id)
    }

    /// Looks up an active hold by `hold_id`.
    pub fn get_hold(&self, hold_id: u64) -> Option<&SendHold> {
        self.holds.iter().find(|h| h.hold_id == hold_id)
    }

    /// Returns the total number of blocks retained across all active holds.
    ///
    /// Used by `FS21` to enforce the `hold_reserve_blocks` cap and drive
    /// oldest-to-newest revocation.
    pub fn retained_blocks(&self) -> usize {
        self.holds.iter().map(SendHold::retained_blocks).sum()
    }

    /// Returns the number of blocks retained by `hold_id`, or `None` if it is
    /// not active.
    pub fn hold_retained_blocks(&self, hold_id: u64) -> Option<usize> {
        self.get_hold(hold_id).map(SendHold::retained_blocks)
    }

    /// Returns `true` if `block` is currently held in any active send hold.
    pub fn is_held(&self, block: BlockId) -> bool {
        self.held_in(block).is_some()
    }

    /// Returns `(hold_id, freeing_txg)` for the active hold retaining `block`,
    /// if any.
    pub fn held_in(&self, block: BlockId) -> Option<(u64, Txg)> {
        for hold in &self.holds {
            if let Some(&(_, freeing_txg)) = hold
                .held_blocks
                .iter()
                .find(|(bp, _)| bp.offset_blocks == block)
            {
                return Some((hold.hold_id, freeing_txg));
            }
        }
        None
    }

    /// Creates a new volatile send hold pinning `root_bp` at `hold_txg`.
    ///
    /// Rejects creating a hold when [`MAX_SEND_HOLDS`] are already active
    /// ([`HoldError::TooManyHolds`]), when `hold_txg == Txg::ZERO` or
    /// `root_bp.birth_txg > hold_txg`, or when `root_bp` is a non-canonical
    /// hole pointer.
    pub fn create_hold(&mut self, hold_txg: Txg, root_bp: BlkPtr) -> Result<u64, HoldError> {
        if self.holds.len() >= MAX_SEND_HOLDS {
            return Err(HoldError::TooManyHolds {
                max: MAX_SEND_HOLDS,
            });
        }
        if root_bp.is_hole() && root_bp != BlkPtr::hole() {
            return Err(HoldError::NonCanonicalHole);
        }
        if hold_txg == Txg::ZERO || root_bp.birth_txg > hold_txg {
            return Err(HoldError::InvalidHoldTxg {
                hold_txg,
                root_birth_txg: root_bp.birth_txg,
            });
        }

        let hold_id = self.next_hold_id;
        let next_id = hold_id.checked_add(1).ok_or(HoldError::IdOverflow)?;
        self.next_hold_id = next_id;

        let pos = self
            .holds
            .partition_point(|h| (h.hold_txg, h.hold_id) <= (hold_txg, hold_id));
        self.holds.insert(
            pos,
            SendHold {
                hold_id,
                hold_txg,
                root_bp,
                held_blocks: Vec::new(),
            },
        );
        Ok(hold_id)
    }

    /// Releases (or revokes) `hold_id` and re-enters
    /// [`ReleaseTracker::release_already_marked_with_hook`] for every held
    /// block using its original `freeing_txg` and with `hold_id` excluded.
    ///
    /// Pre-validates every entry before removing the hold or mutating
    /// `tracker` or `allocator`, so any validation error leaves all state
    /// unchanged.
    pub fn release_hold(
        &mut self,
        hold_id: u64,
        curr_txg: Txg,
        tracker: &mut ReleaseTracker,
        allocator: &mut PoolAllocator,
    ) -> Result<HoldReleaseSummary, HoldError> {
        let Some(pos) = self.holds.iter().position(|h| h.hold_id == hold_id) else {
            return Err(HoldError::UnknownHold { hold_id });
        };

        // Pre-validate all entries before mutating `self`, `tracker`, or `allocator`.
        let mut seen = BTreeSet::new();
        for &(bp, freeing_txg) in &self.holds[pos].held_blocks {
            if !seen.insert(bp.offset_blocks) {
                return Err(HoldError::DuplicateHeldBlock {
                    block: bp.offset_blocks,
                    hold_id,
                });
            }
            tracker.validate_already_marked(bp, freeing_txg, curr_txg, allocator)?;
        }

        let removed = self.holds.remove(pos);
        let released_blocks = removed.held_blocks.len();
        let mut summary = HoldReleaseSummary {
            hold_id: removed.hold_id,
            hold_txg: removed.hold_txg,
            released_blocks,
            demoted_to_hold: 0,
            deferred: 0,
            drained_immediately: 0,
            immediate_reuse: 0,
        };

        for (bp, freeing_txg) in removed.held_blocks {
            match tracker.release_already_marked_with_hook(
                bp,
                freeing_txg,
                curr_txg,
                allocator,
                self,
            )? {
                ReleaseOutcome::HeldForSend { .. } => summary.demoted_to_hold += 1,
                ReleaseOutcome::Deferred { .. } => summary.deferred += 1,
                ReleaseOutcome::DrainedImmediately { .. } => summary.drained_immediately += 1,
                ReleaseOutcome::ImmediateReuse => summary.immediate_reuse += 1,
                ReleaseOutcome::SnapshotProtected => {
                    unreachable!("release_already_marked_with_hook passes SnapshotGate::none()")
                }
            }
        }

        Ok(summary)
    }

    /// Drops all volatile send holds (e.g., on guest restart per §6.3 step 5),
    /// returning the dropped `hold_id`s in oldest-to-newest order.
    ///
    /// Held blocks are already recorded in `on_disk_free \ allocatable` on
    /// disk and are recovered cleanly as `allocatable` by
    /// [`PoolAllocator::load_from_disk`]. `next_hold_id` stays monotonic so
    /// stale release messages cannot match future holds created in the same
    /// instance.
    pub fn drop_all(&mut self) -> Vec<u64> {
        let dropped = self.holds.iter().map(SendHold::hold_id).collect();
        self.holds.clear();
        dropped
    }
}

impl HoldHook for SendHoldTable {
    fn check_and_hold(&mut self, bp: BlkPtr, freeing_txg: Txg) -> HoldDecision {
        // Guard against duplicate recording if called directly outside ReleaseTracker.
        if let Some((hold_id, _)) = self.held_in(bp.offset_blocks) {
            return HoldDecision::Held { hold_id };
        }
        // `self.holds` is maintained ascending by `(hold_txg, hold_id)`, so
        // reverse scan selects the newest active hold matching
        // `bp.birth_txg <= hold.txg < freeing_txg`.
        if let Some(hold) = self
            .holds
            .iter_mut()
            .rev()
            .find(|h| bp.birth_txg <= h.hold_txg && h.hold_txg < freeing_txg)
        {
            hold.held_blocks.push((bp, freeing_txg));
            HoldDecision::Held {
                hold_id: hold.hold_id,
            }
        } else {
            HoldDecision::NotHeld
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_tree::Extent;
    use crate::blkptr::Compression;
    use crate::block_io::{validate_block_range, BlockIo};
    use crate::release::SnapshotGate;
    use crate::types::{BlockIoError, BLOCK_SIZE};
    use crate::uberblock::{ObjectType, PoolLayout};
    use alloc::vec;

    struct MemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
    }

    impl MemIo {
        fn new(total_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; total_blocks as usize],
            }
        }
    }

    impl BlockIo for MemIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let idx = start.get() as usize + i;
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(&self.blocks[idx]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                let idx = start.get() as usize + i;
                self.blocks[idx].copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    fn test_layout() -> PoolLayout {
        // 32 primary + 8 log + 128 data + 32 mirror = 200 blocks.
        PoolLayout::new(200, 8).unwrap()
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

    fn make_root_bp(block: BlockId, birth_txg: u64) -> BlkPtr {
        BlkPtr {
            obj_type: ObjectType::ObjSetRoot.as_u8(),
            ..make_bp(block, birth_txg)
        }
    }

    #[test]
    fn create_hold_monotonic_ids_and_max_two_limit() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(20));
        let mut holds = SendHoldTable::default();

        assert!(holds.is_empty());
        assert!(!holds.is_full());
        assert_eq!(holds.active_hold_count(), 0);
        assert_eq!(holds.oldest_hold_id(), None);
        assert_eq!(holds.retained_blocks(), 0);

        let root1 = make_root_bp(layout.data_start(), 10);
        // Reject zero hold_txg and hold_txg < root.birth_txg.
        assert_eq!(
            holds.create_hold(Txg::ZERO, BlkPtr::hole()),
            Err(HoldError::InvalidHoldTxg {
                hold_txg: Txg::ZERO,
                root_birth_txg: Txg::ZERO,
            })
        );
        assert_eq!(
            holds.create_hold(Txg::new(9), root1),
            Err(HoldError::InvalidHoldTxg {
                hold_txg: Txg::new(9),
                root_birth_txg: Txg::new(10),
            })
        );
        let bad_hole = BlkPtr {
            birth_txg: Txg::new(1),
            ..BlkPtr::hole()
        };
        assert_eq!(
            holds.create_hold(Txg::new(10), bad_hole),
            Err(HoldError::NonCanonicalHole)
        );

        // First hold gets id 1 (0 is reserved for SnapAck::Skipped).
        let h1 = holds.create_hold(Txg::new(10), BlkPtr::hole()).unwrap();
        assert_eq!(h1, 1);
        assert_eq!(holds.active_hold_count(), 1);
        assert!(!holds.is_full());
        assert_eq!(holds.oldest_hold_id(), Some(h1));

        // Second hold gets id 2; table is now full.
        let h2 = holds.create_hold(Txg::new(12), root1).unwrap();
        assert_eq!(h2, 2);
        assert_eq!(holds.active_hold_count(), 2);
        assert!(holds.is_full());
        assert_eq!(holds.oldest_hold_id(), Some(h1));

        // Third hold is rejected without mutating state or burning an ID.
        assert_eq!(
            holds.create_hold(Txg::new(15), root1),
            Err(HoldError::TooManyHolds { max: 2 })
        );
        assert_eq!(holds.active_hold_count(), 2);

        // Releasing h1 frees one slot; next hold gets monotonic id 3.
        let summary = holds
            .release_hold(h1, Txg::new(20), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(summary.hold_id, h1);
        assert_eq!(summary.released_blocks, 0);
        assert!(!holds.is_full());
        assert_eq!(holds.oldest_hold_id(), Some(h2));

        let h3 = holds.create_hold(Txg::new(15), root1).unwrap();
        assert_eq!(h3, 3);
        assert_eq!(holds.get_hold(h3).unwrap().root_bp(), root1);
        assert_eq!(holds.get_hold(h3).unwrap().hold_txg(), Txg::new(15));
        assert!(holds.get_hold(h3).unwrap().is_empty());
        assert!(holds.get_hold(h1).is_none());

        // Exhaustion at u64::MAX returns IdOverflow instead of wrapping to 0.
        let mut max_holds = SendHoldTable::new();
        max_holds.next_hold_id = u64::MAX;
        assert_eq!(
            max_holds.create_hold(Txg::new(1), BlkPtr::hole()),
            Err(HoldError::IdOverflow)
        );
        assert!(max_holds.is_empty());
    }

    #[test]
    fn hold_test_birth_hold_freeing_boundaries() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(80));
        let mut holds = SendHoldTable::new();

        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();

        // 1. birth == hold < freeing (95 <= 95 < 105) -> HELD.
        let bp_birth_eq_hold = make_bp(alloc.allocate_one().unwrap(), 95);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_birth_eq_hold,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );

        // 2. birth < hold < freeing (90 < 95 < 105) -> HELD.
        let bp_strict = make_bp(alloc.allocate_one().unwrap(), 90);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_strict,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );

        // 3. hold < birth < freeing (95 < 96 < 105) -> NOT HELD.
        let bp_born_after_hold = make_bp(alloc.allocate_one().unwrap(), 96);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_born_after_hold,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(105)
            }
        );

        // 4. birth < hold == freeing (90 <= 95 < 95 is FALSE) -> NOT HELD.
        let bp_free_eq_hold = make_bp(alloc.allocate_one().unwrap(), 90);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_free_eq_hold,
                    Txg::new(95),
                    Txg::new(95),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(95)
            }
        );

        // 5. birth == hold == freeing (95, 95, 95) -> ImmediateReuse (NOT HELD).
        let bp_same_txg = make_bp(alloc.allocate_one().unwrap(), 95);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_same_txg,
                    Txg::new(95),
                    Txg::new(95),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::ImmediateReuse
        );
        assert!(alloc.is_allocatable(bp_same_txg.offset_blocks));

        // 6. birth < freeing < hold (90, 94, 95) -> NOT HELD.
        let bp_free_before_hold = make_bp(alloc.allocate_one().unwrap(), 90);
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_free_before_hold,
                    Txg::new(94),
                    Txg::new(94),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::Deferred {
                freeing_txg: Txg::new(94)
            }
        );

        assert_eq!(holds.retained_blocks(), 2);
        assert_eq!(holds.hold_retained_blocks(h95), Some(2));
        assert!(holds.is_held(bp_birth_eq_hold.offset_blocks));
        assert!(holds.is_held(bp_strict.offset_blocks));
        assert_eq!(
            holds.held_in(bp_birth_eq_hold.offset_blocks),
            Some((h95, Txg::new(105)))
        );
        assert!(!holds.is_held(bp_born_after_hold.offset_blocks));
        assert!(!holds.is_held(bp_free_eq_hold.offset_blocks));
        assert!(!holds.is_held(bp_free_before_hold.offset_blocks));
        assert!(!alloc.is_allocatable(bp_birth_eq_hold.offset_blocks));
        assert!(alloc.is_on_disk_free(bp_birth_eq_hold.offset_blocks));
    }

    #[test]
    fn draft_v5_counterexample_release_skips_newer_hold() {
        // Subcase A: TXG 105 already durable when H_95 releases -> immediate drain.
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(104));
        let mut holds = SendHoldTable::new();

        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let bp = make_bp(alloc.allocate_one().unwrap(), 90);

        // Overwrite bp at TXG 105 -> HeldForSend[H_95] keeping freeing_txg = 105.
        assert_eq!(
            tracker
                .release_with_hook(
                    bp,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );

        // Create H_106 at TXG 106.
        let h106 = holds.create_hold(Txg::new(106), BlkPtr::hole()).unwrap();
        assert_eq!(holds.retained_blocks(), 1);

        // TXG 105 becomes durable while H_95 is active; bp remains non-allocatable.
        tracker.drain_durable(Txg::new(105), &mut alloc).unwrap();
        assert!(!alloc.is_allocatable(bp.offset_blocks));

        // Release H_95: skips H_106 (106 >= 105) and drains immediately since 105 <= 105.
        let summary = holds
            .release_hold(h95, Txg::new(110), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(
            summary,
            HoldReleaseSummary {
                hold_id: h95,
                hold_txg: Txg::new(95),
                released_blocks: 1,
                demoted_to_hold: 0,
                deferred: 0,
                drained_immediately: 1,
                immediate_reuse: 0,
            }
        );
        assert!(alloc.is_allocatable(bp.offset_blocks));
        assert_eq!(holds.hold_retained_blocks(h106), Some(0));
        assert_eq!(holds.retained_blocks(), 0);

        // Subcase B: TXG 105 NOT yet durable when H_95 releases -> DeferredFree[105].
        let mut alloc2 = PoolAllocator::new_empty_pool(&layout);
        let mut tracker2 = ReleaseTracker::with_durable_txg(Txg::new(104));
        let mut holds2 = SendHoldTable::new();

        let h95_b = holds2.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let bp2 = make_bp(alloc2.allocate_one().unwrap(), 90);
        assert_eq!(
            tracker2
                .release_with_hook(
                    bp2,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc2,
                    SnapshotGate::none(),
                    &mut holds2,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95_b }
        );
        let h106_b = holds2.create_hold(Txg::new(106), BlkPtr::hole()).unwrap();

        let summary2 = holds2
            .release_hold(h95_b, Txg::new(107), &mut tracker2, &mut alloc2)
            .unwrap();
        assert_eq!(summary2.demoted_to_hold, 0);
        assert_eq!(summary2.deferred, 1);
        assert_eq!(summary2.drained_immediately, 0);
        assert_eq!(holds2.hold_retained_blocks(h106_b), Some(0));
        assert_eq!(
            tracker2.deferred_txg(bp2.offset_blocks),
            Some(Txg::new(105))
        );
        assert!(!alloc2.is_allocatable(bp2.offset_blocks));

        let drained = tracker2.drain_durable(Txg::new(105), &mut alloc2).unwrap();
        assert_eq!(drained, vec![bp2]);
        assert!(alloc2.is_allocatable(bp2.offset_blocks));
    }

    #[test]
    fn overlapping_holds_release_demotes_to_older_hold_only() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(99));
        let mut holds = SendHoldTable::new();

        // Insert out of TXG order to verify holds() stays sorted oldest-to-newest.
        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let h90 = holds.create_hold(Txg::new(90), BlkPtr::hole()).unwrap();
        assert_eq!(holds.oldest_hold_id(), Some(h90));
        assert_eq!(
            holds
                .holds()
                .iter()
                .map(SendHold::hold_id)
                .collect::<Vec<_>>(),
            vec![h90, h95]
        );

        // bp_both (birth=85, free=100): covered by both H_90 and H_95 -> newest H_95.
        let bp_both = make_bp(alloc.allocate_one().unwrap(), 85);
        // bp_only_95 (birth=92, free=100): covered only by H_95.
        let bp_only_95 = make_bp(alloc.allocate_one().unwrap(), 92);
        // bp_only_90 (birth=85, free=94): H_95 excluded (95 >= 94) -> H_90.
        let bp_only_90 = make_bp(alloc.allocate_one().unwrap(), 85);

        assert_eq!(
            tracker
                .release_with_hook(
                    bp_both,
                    Txg::new(100),
                    Txg::new(100),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_only_95,
                    Txg::new(100),
                    Txg::new(100),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );
        assert_eq!(
            tracker
                .release_with_hook(
                    bp_only_90,
                    Txg::new(94),
                    Txg::new(100),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h90 }
        );

        assert_eq!(holds.retained_blocks(), 3);
        assert_eq!(holds.hold_retained_blocks(h90), Some(1));
        assert_eq!(holds.hold_retained_blocks(h95), Some(2));

        // Release H_95: bp_both demotes to H_90 keeping freeing_txg=100; bp_only_95
        // falls through to DeferredFree[100] (durable_txg is still 99).
        let s95 = holds
            .release_hold(h95, Txg::new(101), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(
            s95,
            HoldReleaseSummary {
                hold_id: h95,
                hold_txg: Txg::new(95),
                released_blocks: 2,
                demoted_to_hold: 1,
                deferred: 1,
                drained_immediately: 0,
                immediate_reuse: 0,
            }
        );
        assert_eq!(
            holds.held_in(bp_both.offset_blocks),
            Some((h90, Txg::new(100)))
        );
        assert_eq!(
            tracker.deferred_txg(bp_only_95.offset_blocks),
            Some(Txg::new(100))
        );
        assert_eq!(holds.retained_blocks(), 2);
        assert_eq!(holds.hold_retained_blocks(h90), Some(2));

        // Draining TXG 100 frees bp_only_95, while H_90 still protects both of its blocks.
        let drained = tracker.drain_durable(Txg::new(100), &mut alloc).unwrap();
        assert_eq!(drained, vec![bp_only_95]);
        assert!(alloc.is_allocatable(bp_only_95.offset_blocks));
        assert!(!alloc.is_allocatable(bp_both.offset_blocks));
        assert!(!alloc.is_allocatable(bp_only_90.offset_blocks));

        // Releasing H_90 drains both blocks immediately (freeing_txg 94 and 100 <= 100).
        let s90 = holds
            .release_hold(h90, Txg::new(102), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(s90.drained_immediately, 2);
        assert_eq!(s90.demoted_to_hold, 0);
        assert_eq!(s90.deferred, 0);
        assert_eq!(holds.retained_blocks(), 0);
        assert!(alloc.is_allocatable(bp_both.offset_blocks));
        assert!(alloc.is_allocatable(bp_only_90.offset_blocks));
    }

    #[test]
    fn revoking_oldest_hold_alone_may_free_nothing_until_newer_hold_revoked() {
        // §6.3 step 4: blocks overwritten after H_95 was created sit in H_95,
        // so revoking only the oldest hold (H_90) frees 0 blocks.
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(105));
        let mut holds = SendHoldTable::new();

        let h90 = holds.create_hold(Txg::new(90), BlkPtr::hole()).unwrap();
        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let b1 = make_bp(alloc.allocate_one().unwrap(), 92);
        let b2 = make_bp(alloc.allocate_one().unwrap(), 93);

        for bp in [b1, b2] {
            assert_eq!(
                tracker
                    .release_with_hook(
                        bp,
                        Txg::new(100),
                        Txg::new(100),
                        &mut alloc,
                        SnapshotGate::none(),
                        &mut holds,
                    )
                    .unwrap(),
                ReleaseOutcome::HeldForSend { hold_id: h95 }
            );
        }
        assert_eq!(holds.retained_blocks(), 2);

        // Revoke oldest first (H_90): retained count stays 2.
        let oldest = holds.oldest_hold_id().unwrap();
        assert_eq!(oldest, h90);
        let s90 = holds
            .release_hold(oldest, Txg::new(106), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(s90.released_blocks, 0);
        assert_eq!(holds.retained_blocks(), 2);

        // Revoke next hold (H_95): retained count drops to 0.
        let next = holds.oldest_hold_id().unwrap();
        assert_eq!(next, h95);
        let s95 = holds
            .release_hold(next, Txg::new(106), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(s95.drained_immediately, 2);
        assert_eq!(holds.retained_blocks(), 0);
        assert!(alloc.is_allocatable(b1.offset_blocks));
        assert!(alloc.is_allocatable(b2.offset_blocks));
    }

    #[test]
    fn draft_v4_snapshot_delete_protected_by_older_hold_without_stranding() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(104));
        let mut holds = SendHoldTable::new();

        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let bp = make_bp(alloc.allocate_one().unwrap(), 90);

        // TXG 105: overwrite under snapshot S_100 -> SnapshotProtected (Deadlist[S_100]).
        assert_eq!(
            tracker
                .release_with_hook(
                    bp,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::at(Txg::new(100)),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::SnapshotProtected
        );
        assert_eq!(holds.retained_blocks(), 0);

        // TXG 106: delete S_100 -> re-enter release path with deleting TXG 106.
        // H_95 satisfies 90 <= 95 < 106, so bp is retained instead of freed!
        assert_eq!(
            tracker
                .release_with_hook(
                    bp,
                    Txg::new(106),
                    Txg::new(106),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h95 }
        );
        tracker.drain_durable(Txg::new(108), &mut alloc).unwrap();
        assert!(!alloc.is_allocatable(bp.offset_blocks));

        // Release H_95 at TXG 110 (after a newer snapshot S_108 would exist):
        // release_already_marked_with_hook uses SnapshotGate::none(), so bp drains cleanly.
        let s = holds
            .release_hold(h95, Txg::new(110), &mut tracker, &mut alloc)
            .unwrap();
        assert_eq!(s.drained_immediately, 1);
        assert!(alloc.is_allocatable(bp.offset_blocks));
    }

    #[test]
    fn restart_drop_all_keeps_blocks_free_on_disk_and_recovers_on_load() {
        let layout = test_layout();
        let mut io = MemIo::new(layout.total_blocks());
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(100));
        let mut holds = SendHoldTable::new();

        let h1 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let h2 = holds.create_hold(Txg::new(100), BlkPtr::hole()).unwrap();
        let bp1 = make_bp(alloc.allocate_one().unwrap(), 90);
        let bp2 = make_bp(alloc.allocate_one().unwrap(), 98);

        assert_eq!(
            tracker
                .release_with_hook(
                    bp1,
                    Txg::new(99),
                    Txg::new(101),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h1 }
        );
        assert_eq!(
            tracker
                .release_with_hook(
                    bp2,
                    Txg::new(101),
                    Txg::new(101),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap(),
            ReleaseOutcome::HeldForSend { hold_id: h2 }
        );
        assert_eq!(holds.retained_blocks(), 2);

        // Persist alloc_tree while holds are active.
        let (root_bp, _bps) = alloc.persist(&layout, Txg::new(101), &mut io).unwrap();
        io.flush().unwrap();

        // Simulate restart: drop all volatile holds (returns IDs oldest-to-newest).
        let dropped = holds.drop_all();
        assert_eq!(dropped, vec![h1, h2]);
        assert!(holds.is_empty());
        assert_eq!(holds.retained_blocks(), 0);

        // Monotonic IDs continue past dropped holds.
        let h3 = holds.create_hold(Txg::new(102), BlkPtr::hole()).unwrap();
        assert_eq!(h3, 3);

        // On-disk alloc_tree recovers both held blocks cleanly as allocatable (§6.3 step 5).
        let recovered = PoolAllocator::load_from_disk(&layout, root_bp, &mut io).unwrap();
        assert!(recovered.is_on_disk_free(bp1.offset_blocks));
        assert!(recovered.is_allocatable(bp1.offset_blocks));
        assert!(recovered.is_on_disk_free(bp2.offset_blocks));
        assert!(recovered.is_allocatable(bp2.offset_blocks));
    }

    #[test]
    fn release_hold_is_atomic_on_validation_error() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut tracker = ReleaseTracker::with_durable_txg(Txg::new(100));
        let mut holds = SendHoldTable::new();

        assert_eq!(
            holds.release_hold(99, Txg::new(105), &mut tracker, &mut alloc),
            Err(HoldError::UnknownHold { hold_id: 99 })
        );

        let h90 = holds.create_hold(Txg::new(90), BlkPtr::hole()).unwrap();
        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let b1 = make_bp(alloc.allocate_one().unwrap(), 85);
        let b2 = make_bp(alloc.allocate_one().unwrap(), 86);

        for bp in [b1, b2] {
            tracker
                .release_with_hook(
                    bp,
                    Txg::new(105),
                    Txg::new(105),
                    &mut alloc,
                    SnapshotGate::none(),
                    &mut holds,
                )
                .unwrap();
        }

        // Passing curr_txg = 104 (< freeing_txg = 105) must fail without modifying holds.
        let err = holds
            .release_hold(h95, Txg::new(104), &mut tracker, &mut alloc)
            .unwrap_err();
        assert!(matches!(
            err,
            HoldError::Release(ReleaseError::FreeingAfterCurrent { .. })
        ));
        assert_eq!(holds.hold_retained_blocks(h95), Some(2));
        assert_eq!(holds.hold_retained_blocks(h90), Some(0));

        // Corrupt b2 into allocatable: release_hold must fail atomically before demoting b1.
        alloc
            .make_allocatable(Extent::new(b2.offset_blocks, 1).unwrap())
            .unwrap();
        let err2 = holds
            .release_hold(h95, Txg::new(106), &mut tracker, &mut alloc)
            .unwrap_err();
        assert!(matches!(err2, HoldError::Release(ReleaseError::Alloc(_))));
        assert_eq!(holds.hold_retained_blocks(h95), Some(2));
        assert_eq!(holds.hold_retained_blocks(h90), Some(0));
        assert!(holds.is_held(b1.offset_blocks));
        assert_eq!(holds.held_in(b1.offset_blocks), Some((h95, Txg::new(105))));

        // Duplicate entry inside a hold is rejected before mutating state.
        let mut dup_holds = SendHoldTable::new();
        let hd = dup_holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let b3 = make_bp(alloc.allocate_one().unwrap(), 90);
        alloc
            .mark_on_disk_free(Extent::new(b3.offset_blocks, 1).unwrap())
            .unwrap();
        dup_holds.holds[0].held_blocks.push((b3, Txg::new(105)));
        dup_holds.holds[0].held_blocks.push((b3, Txg::new(105)));
        assert_eq!(
            dup_holds.release_hold(hd, Txg::new(105), &mut tracker, &mut alloc),
            Err(HoldError::DuplicateHeldBlock {
                block: b3.offset_blocks,
                hold_id: hd,
            })
        );
        assert_eq!(dup_holds.hold_retained_blocks(hd), Some(2));
    }

    #[test]
    fn duplicate_check_and_hold_does_not_double_count() {
        let layout = test_layout();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);
        let mut holds = SendHoldTable::new();

        let h95 = holds.create_hold(Txg::new(95), BlkPtr::hole()).unwrap();
        let bp = make_bp(alloc.allocate_one().unwrap(), 90);

        assert_eq!(
            holds.check_and_hold(bp, Txg::new(105)),
            HoldDecision::Held { hold_id: h95 }
        );
        assert_eq!(
            holds.check_and_hold(bp, Txg::new(106)),
            HoldDecision::Held { hold_id: h95 }
        );
        assert_eq!(holds.retained_blocks(), 1);
        assert_eq!(holds.held_in(bp.offset_blocks), Some((h95, Txg::new(105))));
    }

    #[test]
    fn hold_error_display_and_core_error() {
        let errs = [
            HoldError::TooManyHolds { max: 2 },
            HoldError::UnknownHold { hold_id: 7 },
            HoldError::InvalidHoldTxg {
                hold_txg: Txg::new(5),
                root_birth_txg: Txg::new(10),
            },
            HoldError::NonCanonicalHole,
            HoldError::IdOverflow,
            HoldError::DuplicateHeldBlock {
                block: BlockId::new(42),
                hold_id: 1,
            },
            HoldError::Release(ReleaseError::HoleBlkPtr),
        ];
        for err in errs {
            let msg = alloc::format!("{err}");
            assert!(!msg.is_empty());
            let _: &dyn core::error::Error = &err;
        }
    }
}
