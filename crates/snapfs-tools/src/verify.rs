//! Read-only verifying tree walk and host-directory comparison (`verify`).
//!
//! ## Scope Notes
//!
//! - Verification inspects the **committed uberblock snapshot** and reports
//!   whether any valid un-synced intent-log records follow it via
//!   [`VerifyReport::pending_log_records`] and
//!   [`VerifyReport::intent_log_clean`]. It does not replay intent-log
//!   operations onto the verified tree.
//! - Active user snapshots (if present) are verified for block integrity
//!   (checksums, canonical heights, `used_blocks`, `birth_txg`, memoized DAG
//!   traversal) and deadlist exclusivity/bounds; only the active dataset is
//!   full-namespace walked.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use snapfs_core::{
    canonical_nlevels, decode_alloc_leaf, decode_deadlist_leaf, decode_dnode_block,
    dir::{self, DirEntryKind},
    open_newest_uberblock, read_object_block, read_verified_block, replay_intent_log, BlkPtr,
    BlockCache, BlockId, BlockIo, Dnode, ObjHandle, ObjSet, ObjectId, ObjectType, PoolAllocator,
    PoolLayout, SnapshotSlot, Txg, Uberblock, BLKPTRS_PER_INDIRECT, BLKPTR_LEN, BLOCK_SIZE,
    DNODES_PER_BLOCK, MAX_FILE_SIZE, MAX_META_DNODE_BYTES, MAX_NLEVELS, MIN_DATA_BLOCKS,
    MIN_LOG_BLOCKS, UBERBLOCK_RING_SLOTS,
};

use crate::build_image::{canonical_mode, os_str_bytes, special_file_kind};
use crate::digest::{digest_bytes, format_digest_hex, ContentDigest, TreeDigest};
use crate::error::ToolsError;
use crate::file_dev::FileBlockDev;
use crate::mkfs::DEFAULT_CACHE_CAPACITY;

/// Maximum logical byte size buffered in memory when decoding a directory object.
const MAX_VERIFY_DIR_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum logical byte size buffered in memory when reading a symlink target.
const MAX_VERIFY_SYMLINK_BYTES: u64 = 1024 * 1024;

/// POSIX mode mask for recognized `S_IFMT | 0o7777` bits.
const MODE_ALL_VALID_BITS: u32 = 0o177_777;
const MODE_FILE_TYPE_MASK: u32 = 0o170_000;
const MODE_S_IFREG: u32 = 0o100_000;
const MODE_S_IFDIR: u32 = 0o040_000;
const MODE_S_IFLNK: u32 = 0o120_000;

/// Configuration options for [`verify_image`] and [`compare_image_to_dir`].
#[derive(Clone, Debug)]
pub struct VerifyOptions {
    /// If specified, require the image uberblock's `log_num_blocks` to match.
    pub expected_log_blocks: Option<u64>,
    /// Verified block-cache capacity in 4 KiB blocks.
    pub cache_capacity: usize,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            expected_log_blocks: None,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
        }
    }
}

/// Summary of a verified SnapFS image returned by [`verify_image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Path to the verified image file.
    pub image_path: PathBuf,
    /// Total 4 KiB blocks in the image.
    pub total_blocks: u64,
    /// Intent-log ring length in 4 KiB blocks.
    pub log_blocks: u64,
    /// CoW data region length in 4 KiB blocks.
    pub data_blocks: u64,
    /// Highest valid committed TXG discovered in the uberblock rings.
    pub committed_txg: Txg,
    /// Distinct live blocks accounted across dataset, snapshots, deadlists, and `alloc_tree`.
    pub used_blocks: u64,
    /// Total free blocks recorded in `alloc_tree`.
    pub free_blocks: u64,
    /// Number of physical blocks occupied by `alloc_tree`.
    pub alloc_tree_blocks: u64,
    /// Number of physical blocks occupied by the active dataset (`ObjSetRoot` + meta-dnode + objects).
    pub dataset_blocks: u64,
    /// Number of active user snapshots recorded in the uberblock.
    pub snapshot_count: u32,
    /// Number of valid un-synced intent-log records following the committed uberblock.
    pub pending_log_records: usize,
    /// Whether intent-log scanning terminated cleanly (`EndOfLog` or `RingExhausted`).
    pub intent_log_clean: bool,
    /// Number of reachable regular files.
    pub files: u64,
    /// Number of reachable directories (including root).
    pub dirs: u64,
    /// Number of reachable symbolic links.
    pub symlinks: u64,
    /// Sum of logical byte lengths across all reachable regular files.
    pub total_bytes: u64,
    /// Deterministic logical tree `BLAKE3-128` digest computed during walk.
    pub logical_digest: [u8; 16],
    /// `ObjSetRoot::logical_blake3()` digest of the active dataset.
    pub objset_logical_digest: [u8; 16],
    /// Whether the primary uberblock slot for `committed_txg` was valid.
    pub primary_ub_valid: bool,
    /// Whether the mirror uberblock slot for `committed_txg` was valid.
    pub mirror_ub_valid: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BlockOwnerKind {
    ObjSetRoot,
    MetaDnode,
    FileData,
    Directory,
    Symlink,
}

/// Compact per-block ownership record avoiding per-block heap `String` allocations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct BlockOwner {
    kind: BlockOwnerKind,
    id: ObjectId,
    level: u8,
}

impl BlockOwner {
    fn format(self) -> String {
        match self.kind {
            BlockOwnerKind::ObjSetRoot => "ObjSetRoot".to_string(),
            BlockOwnerKind::MetaDnode => format!("meta_dnode:l{}", self.level),
            BlockOwnerKind::FileData => format!("file:{}:l{}", self.id.get(), self.level),
            BlockOwnerKind::Directory => format!("dir:{}:l{}", self.id.get(), self.level),
            BlockOwnerKind::Symlink => format!("symlink:{}:l{}", self.id.get(), self.level),
        }
    }
}

/// Discovers and validates the newest uberblock across both primary and mirror
/// rings without modifying the device.
fn scan_uberblock_rings(
    dev: &mut FileBlockDev,
    expected_log_blocks: Option<u64>,
) -> Result<(Uberblock, PoolLayout, bool, bool), ToolsError> {
    let total_blocks = dev.num_blocks();
    let min_blocks = UBERBLOCK_RING_SLOTS * 2 + MIN_LOG_BLOCKS + MIN_DATA_BLOCKS;
    if total_blocks < min_blocks {
        return Err(ToolsError::ImageTooSmall {
            path: dev.path().to_path_buf(),
            len: total_blocks * BLOCK_SIZE as u64,
            min_bytes: min_blocks * BLOCK_SIZE as u64,
        });
    }

    let mut raw = [0u8; BLOCK_SIZE];
    let mut best: Option<(Uberblock, PoolLayout)> = None;
    let mut primary_by_slot: [Option<Uberblock>; UBERBLOCK_RING_SLOTS as usize] =
        std::array::from_fn(|_| None);
    let mut mirror_by_slot: [Option<Uberblock>; UBERBLOCK_RING_SLOTS as usize] =
        std::array::from_fn(|_| None);

    for slot in 0..UBERBLOCK_RING_SLOTS {
        // Primary ring: block `slot`.
        dev.read_blocks(BlockId::new(slot), &mut raw)?;
        if let Ok(ub) = Uberblock::decode(&raw) {
            if ub.txg.get() % UBERBLOCK_RING_SLOTS == slot && ub.total_blocks == total_blocks {
                if let Ok(layout) = ub.layout() {
                    if expected_log_blocks.is_none_or(|exp| layout.log_blocks() == exp) {
                        if best.as_ref().is_none_or(|(cur, _)| ub.txg > cur.txg) {
                            best = Some((ub.clone(), layout));
                        }
                        primary_by_slot[slot as usize] = Some(ub);
                    }
                }
            }
        }

        // Mirror ring: block `total_blocks - 32 + slot`.
        let mirror_blk = total_blocks - UBERBLOCK_RING_SLOTS + slot;
        dev.read_blocks(BlockId::new(mirror_blk), &mut raw)?;
        if let Ok(ub) = Uberblock::decode(&raw) {
            if ub.txg.get() % UBERBLOCK_RING_SLOTS == slot && ub.total_blocks == total_blocks {
                if let Ok(layout) = ub.layout() {
                    if expected_log_blocks.is_none_or(|exp| layout.log_blocks() == exp) {
                        if best.as_ref().is_none_or(|(cur, _)| ub.txg > cur.txg) {
                            best = Some((ub.clone(), layout));
                        }
                        mirror_by_slot[slot as usize] = Some(ub);
                    }
                }
            }
        }
    }

    let (ub, layout) = best.ok_or(ToolsError::NoValidUberblock)?;
    let slot_idx = (ub.txg.get() % UBERBLOCK_RING_SLOTS) as usize;
    let primary_ub = primary_by_slot[slot_idx]
        .as_ref()
        .filter(|p| p.txg == ub.txg);
    let mirror_ub = mirror_by_slot[slot_idx]
        .as_ref()
        .filter(|m| m.txg == ub.txg);

    if let (Some(p), Some(m)) = (primary_ub, mirror_ub) {
        if p != m {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "primary and mirror uberblocks disagree for txg {}",
                    ub.txg.get()
                ),
            });
        }
    }

    // Cross-check with `snapfs-core`'s canonical uberblock scanner.
    let (core_ub, _slot_blk) =
        open_newest_uberblock(dev, layout, None)?.ok_or(ToolsError::NoValidUberblock)?;
    if core_ub.txg != ub.txg || core_ub != ub {
        return Err(ToolsError::UberblockLayoutMismatch {
            reason: format!(
                "uberblock scan mismatch: expected txg {}, core returned {}",
                ub.txg.get(),
                core_ub.txg.get()
            ),
        });
    }

    let primary_ok = primary_ub == Some(&core_ub);
    let mirror_ok = mirror_ub == Some(&core_ub);

    Ok((core_ub, layout, primary_ok, mirror_ok))
}

struct BlockAccountant {
    dataset_blocks: BTreeMap<BlockId, BlockOwner>,
    snapshot_blocks: BTreeSet<BlockId>,
    deadlist_blocks: BTreeSet<BlockId>,
    alloc_tree_blocks: BTreeSet<BlockId>,
}

impl BlockAccountant {
    fn new() -> Self {
        Self {
            dataset_blocks: BTreeMap::new(),
            snapshot_blocks: BTreeSet::new(),
            deadlist_blocks: BTreeSet::new(),
            alloc_tree_blocks: BTreeSet::new(),
        }
    }

    fn record_dataset(&mut self, block: BlockId, owner: BlockOwner) -> Result<(), ToolsError> {
        if let Some(existing) = self.dataset_blocks.get(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: existing.format(),
                found: owner.format(),
            });
        }
        self.dataset_blocks.insert(block, owner);
        Ok(())
    }

    fn record_snapshot_block(&mut self, block: BlockId) -> Result<(), ToolsError> {
        if self.deadlist_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "deadlist".to_string(),
                found: "snapshot".to_string(),
            });
        }
        if self.alloc_tree_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "alloc_tree".to_string(),
                found: "snapshot".to_string(),
            });
        }
        self.snapshot_blocks.insert(block);
        Ok(())
    }

    fn record_deadlist(&mut self, block: BlockId) -> Result<(), ToolsError> {
        if let Some(existing) = self.dataset_blocks.get(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: existing.format(),
                found: "deadlist".to_string(),
            });
        }
        if self.snapshot_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "snapshot".to_string(),
                found: "deadlist".to_string(),
            });
        }
        if self.alloc_tree_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "alloc_tree".to_string(),
                found: "deadlist".to_string(),
            });
        }
        if !self.deadlist_blocks.insert(block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "deadlist".to_string(),
                found: "deadlist".to_string(),
            });
        }
        Ok(())
    }

    fn record_alloc_tree(&mut self, block: BlockId) -> Result<(), ToolsError> {
        if let Some(existing) = self.dataset_blocks.get(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: existing.format(),
                found: "alloc_tree".to_string(),
            });
        }
        if self.snapshot_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "snapshot".to_string(),
                found: "alloc_tree".to_string(),
            });
        }
        if self.deadlist_blocks.contains(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "deadlist".to_string(),
                found: "alloc_tree".to_string(),
            });
        }
        if !self.alloc_tree_blocks.insert(block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: "alloc_tree".to_string(),
                found: "alloc_tree".to_string(),
            });
        }
        Ok(())
    }

    fn verify_conservation(
        &self,
        layout: &PoolLayout,
        allocator: &PoolAllocator,
    ) -> Result<u64, ToolsError> {
        let mut all_live = BTreeSet::new();
        for (&blk, owner) in &self.dataset_blocks {
            if allocator.is_on_disk_free(blk) {
                return Err(ToolsError::BlockOverlapWithFree {
                    block: blk,
                    owner: owner.format(),
                });
            }
            all_live.insert(blk);
        }
        for &blk in &self.snapshot_blocks {
            if allocator.is_on_disk_free(blk) {
                return Err(ToolsError::BlockOverlapWithFree {
                    block: blk,
                    owner: "snapshot".to_string(),
                });
            }
            all_live.insert(blk);
        }
        for &blk in &self.deadlist_blocks {
            if allocator.is_on_disk_free(blk) {
                return Err(ToolsError::BlockOverlapWithFree {
                    block: blk,
                    owner: "deadlist".to_string(),
                });
            }
            all_live.insert(blk);
        }
        for &blk in &self.alloc_tree_blocks {
            if allocator.is_on_disk_free(blk) {
                return Err(ToolsError::BlockOverlapWithFree {
                    block: blk,
                    owner: "alloc_tree".to_string(),
                });
            }
            all_live.insert(blk);
        }

        let live_count = all_live.len() as u64;
        let free_count = allocator.on_disk_free_blocks();
        let data_blocks = layout.data_blocks();
        if live_count.saturating_add(free_count) != data_blocks {
            return Err(ToolsError::BlockConservationMismatch {
                data_blocks,
                live_blocks: live_count,
                free_blocks: free_count,
            });
        }
        Ok(live_count)
    }
}

fn validate_dnode_mode(id: ObjectId, dnode: &Dnode) -> Result<(), ToolsError> {
    if dnode.obj_type == ObjectType::MetaDnode {
        return Ok(());
    }
    if dnode.mode & !MODE_ALL_VALID_BITS != 0 {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!("mode {:#o} has invalid bits outside 0o177777", dnode.mode),
        });
    }
    let expected_type = match dnode.obj_type {
        ObjectType::FileData => MODE_S_IFREG,
        ObjectType::Directory => MODE_S_IFDIR,
        ObjectType::Symlink => MODE_S_IFLNK,
        other => {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!("unexpected user object type {other:?}"),
            });
        }
    };
    if dnode.mode & MODE_FILE_TYPE_MASK != expected_type {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!(
                "mode {:#o} file type does not match {:?}",
                dnode.mode, dnode.obj_type
            ),
        });
    }
    Ok(())
}

/// Validates object `size`, `mode`, tree checksums, `obj_type`, `level`,
/// data-region bounds, `birth_txg` monotonicity, absence of all-hole indirects,
/// leaf indices within EOF, canonical tree height, and `used_blocks`.
///
/// When `memo` is provided (for shared CoW snapshot trees), already-verified
/// `(block_id, phys_blake3)` subtrees are skipped to prevent exponential DAG
/// re-traversal.
#[allow(clippy::too_many_arguments)]
fn verify_object_tree(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    id: ObjectId,
    dnode: &Dnode,
    max_birth_txg: Txg,
    owner_kind: BlockOwnerKind,
    memo: Option<&mut BTreeSet<(BlockId, [u8; 16])>>,
    record_block: &mut impl FnMut(BlockId, BlockOwner) -> Result<(), ToolsError>,
) -> Result<u64, ToolsError> {
    dnode.validate()?;
    validate_dnode_mode(id, dnode)?;
    if dnode.nlevels == 0 || dnode.nlevels > MAX_NLEVELS {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!("invalid nlevels {}", dnode.nlevels),
        });
    }
    let max_size = if dnode.obj_type == ObjectType::MetaDnode {
        MAX_META_DNODE_BYTES
    } else {
        MAX_FILE_SIZE
    };
    if dnode.size > max_size {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!("object size {} exceeds maximum {max_size}", dnode.size),
        });
    }

    if dnode.root_bp.is_hole() {
        if dnode.nlevels != 1 {
            return Err(ToolsError::NonCanonicalHeight {
                id,
                nlevels: dnode.nlevels,
                expected: 1,
            });
        }
        if dnode.used_blocks != 0 {
            return Err(ToolsError::UsedBlocksMismatch {
                id,
                dnode_used: dnode.used_blocks,
                actual_used: 0,
            });
        }
        return Ok(0);
    }

    if dnode.size == 0 {
        return Err(ToolsError::InvalidObject {
            id,
            reason: "non-hole root_bp on zero-size object".to_string(),
        });
    }

    if dnode.root_bp.birth_txg > max_birth_txg {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!(
                "root_bp birth_txg {} exceeds max {}",
                dnode.root_bp.birth_txg.get(),
                max_birth_txg.get()
            ),
        });
    }

    let mut actual_blocks: u64 = 0;
    let mut highest_leaf: Option<u64> = None;

    // Track whether memoization skipped any subtree; when a subtree is skipped,
    // `actual_blocks` and `highest_leaf` only cover newly visited nodes, so the
    // caller relies on the prior pass having verified the skipped subtree's
    // height/counts (snapshot trees always check canonical height when unshared).
    let mut skipped_memo = false;

    struct TreeFrame {
        bp: BlkPtr,
        expected_level: u8,
        parent_birth: Txg,
        base_block_idx: u64,
    }

    let mut stack = vec![TreeFrame {
        bp: dnode.root_bp,
        expected_level: dnode.nlevels - 1,
        parent_birth: max_birth_txg,
        base_block_idx: 0,
    }];
    let mut buf = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];
    let mut memo = memo;

    while let Some(frame) = stack.pop() {
        let bp = &frame.bp;
        if bp.is_hole() {
            continue;
        }
        if !layout.is_data_block(bp.offset_blocks) {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!("block {} outside data region", bp.offset_blocks.get()),
            });
        }
        if bp.level != frame.expected_level {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "block {} level mismatch: expected {}, found {}",
                    bp.offset_blocks.get(),
                    frame.expected_level,
                    bp.level
                ),
            });
        }
        if bp.obj_type != dnode.obj_type.as_u8() {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "block {} obj_type mismatch: expected {:?}, found {}",
                    bp.offset_blocks.get(),
                    dnode.obj_type,
                    bp.obj_type
                ),
            });
        }
        if bp.birth_txg > frame.parent_birth {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "child block {} birth_txg {} > parent {}",
                    bp.offset_blocks.get(),
                    bp.birth_txg.get(),
                    frame.parent_birth.get()
                ),
            });
        }

        if let Some(ref mut seen) = memo {
            if !seen.insert((bp.offset_blocks, bp.phys_blake3)) {
                skipped_memo = true;
                continue;
            }
        }

        read_verified_block(dev, cache, layout, bp, &mut buf, &mut scratch)?;
        record_block(
            bp.offset_blocks,
            BlockOwner {
                kind: owner_kind,
                id,
                level: frame.expected_level,
            },
        )?;
        actual_blocks += 1;

        if frame.expected_level == 0 {
            highest_leaf =
                Some(highest_leaf.map_or(frame.base_block_idx, |h| h.max(frame.base_block_idx)));
            let max_logical_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
            if frame.base_block_idx >= max_logical_blocks {
                return Err(ToolsError::InvalidObject {
                    id,
                    reason: format!(
                        "non-hole leaf block {} exceeds object size {} ({max_logical_blocks} blocks)",
                        frame.base_block_idx, dnode.size
                    ),
                });
            }
            continue;
        }

        let child_span = 1u64 << (6 * (frame.expected_level - 1) as u32);
        let mut any_non_hole = false;
        for slot in (0..BLKPTRS_PER_INDIRECT).rev() {
            let off = slot * BLKPTR_LEN;
            let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
                .try_into()
                .expect("exact BlkPtr slice");
            let child_bp = BlkPtr::decode(raw_ptr)?;
            if !child_bp.is_hole() {
                any_non_hole = true;
                let child_base = frame.base_block_idx + (slot as u64) * child_span;
                stack.push(TreeFrame {
                    bp: child_bp,
                    expected_level: frame.expected_level - 1,
                    parent_birth: bp.birth_txg,
                    base_block_idx: child_base,
                });
            }
        }
        if !any_non_hole {
            return Err(ToolsError::AllHoleIndirect {
                id,
                block: bp.offset_blocks,
                level: frame.expected_level,
            });
        }
    }

    if !skipped_memo {
        let expected_nlevels = canonical_nlevels(highest_leaf);
        if dnode.nlevels != expected_nlevels {
            return Err(ToolsError::NonCanonicalHeight {
                id,
                nlevels: dnode.nlevels,
                expected: expected_nlevels,
            });
        }
        if dnode.used_blocks != actual_blocks {
            return Err(ToolsError::UsedBlocksMismatch {
                id,
                dnode_used: dnode.used_blocks,
                actual_used: actual_blocks,
            });
        }
    }
    Ok(actual_blocks)
}

/// Walks an `alloc_tree` or `deadlist` tree collecting all physical node blocks,
/// validating checksums, levels, object types, and leaf encodings, and optionally
/// collecting decoded deadlist target `BlkPtr` entries.
#[allow(clippy::too_many_arguments)]
fn walk_aux_tree(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    bp: &BlkPtr,
    expected_type: ObjectType,
    parent_birth: Txg,
    mut deadlist_entries: Option<&mut Vec<BlkPtr>>,
    record: &mut impl FnMut(BlockId) -> Result<(), ToolsError>,
) -> Result<(), ToolsError> {
    if bp.is_hole() {
        return Ok(());
    }

    let mut stack = vec![(*bp, bp.level, parent_birth)];
    let mut buf = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];

    while let Some((cur, expected_level, max_birth)) = stack.pop() {
        if cur.is_hole() {
            continue;
        }
        if !layout.is_data_block(cur.offset_blocks) {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "{expected_type:?} block {} outside data region",
                    cur.offset_blocks.get()
                ),
            });
        }
        if cur.obj_type != expected_type.as_u8() {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "{expected_type:?} block {} has wrong obj_type {}",
                    cur.offset_blocks.get(),
                    cur.obj_type
                ),
            });
        }
        if cur.level != expected_level {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "{expected_type:?} block {} level mismatch: expected {expected_level}, found {}",
                    cur.offset_blocks.get(),
                    cur.level
                ),
            });
        }
        if cur.birth_txg > max_birth {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "{expected_type:?} block {} birth_txg {} > parent {}",
                    cur.offset_blocks.get(),
                    cur.birth_txg.get(),
                    max_birth.get()
                ),
            });
        }

        read_verified_block(dev, cache, layout, &cur, &mut buf, &mut scratch)?;
        record(cur.offset_blocks)?;

        if cur.level == 0 {
            match expected_type {
                ObjectType::AllocTree => {
                    let _ = decode_alloc_leaf(&buf)?;
                }
                ObjectType::Deadlist => {
                    let entries = decode_deadlist_leaf(&buf)?;
                    if let Some(ref mut out) = deadlist_entries {
                        out.extend(entries);
                    }
                }
                _ => {}
            }
            continue;
        }

        let mut any_non_hole = false;
        for slot in (0..BLKPTRS_PER_INDIRECT).rev() {
            let off = slot * BLKPTR_LEN;
            let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
                .try_into()
                .expect("exact BlkPtr slice");
            let child_bp = BlkPtr::decode(raw_ptr)?;
            if !child_bp.is_hole() {
                any_non_hole = true;
                stack.push((child_bp, cur.level - 1, cur.birth_txg));
            }
        }
        if !any_non_hole {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "{expected_type:?} indirect block {} at level {} contains only holes",
                    cur.offset_blocks.get(),
                    cur.level
                ),
            });
        }
    }
    Ok(())
}

/// Collects all non-free object IDs present in `meta_dnode`'s non-hole leaf blocks
/// and checks that `ObjectId(0)` is canonical free.
fn collect_live_object_ids(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    meta_dnode: &Dnode,
) -> Result<BTreeSet<ObjectId>, ToolsError> {
    let mut live_ids = BTreeSet::new();
    if meta_dnode.root_bp.is_hole() {
        return Ok(live_ids);
    }

    let mut stack = vec![(meta_dnode.root_bp, 0u64)];
    let mut buf = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];

    while let Some((bp, base_block_idx)) = stack.pop() {
        if bp.is_hole() {
            continue;
        }
        read_verified_block(dev, cache, layout, &bp, &mut buf, &mut scratch)?;
        if bp.level == 0 {
            let dnodes = decode_dnode_block(&buf)?;
            for (slot, dnode) in dnodes.iter().enumerate() {
                let obj_id = ObjectId::new(base_block_idx * DNODES_PER_BLOCK as u64 + slot as u64);
                if obj_id.is_meta_dnode() {
                    if !dnode.is_free() {
                        return Err(ToolsError::InvalidObject {
                            id: obj_id,
                            reason: "reserved ObjectId(0) slot in meta_dnode is not free"
                                .to_string(),
                        });
                    }
                    continue;
                }
                if !dnode.is_free() {
                    live_ids.insert(obj_id);
                }
            }
            continue;
        }
        let child_span = 1u64 << (6 * (bp.level - 1) as u32);
        for slot in (0..BLKPTRS_PER_INDIRECT).rev() {
            let off = slot * BLKPTR_LEN;
            let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
                .try_into()
                .expect("exact BlkPtr slice");
            let child_bp = BlkPtr::decode(raw_ptr)?;
            if !child_bp.is_hole() {
                let child_base = base_block_idx + (slot as u64) * child_span;
                stack.push((child_bp, child_base));
            }
        }
    }

    Ok(live_ids)
}

/// Reads an object's logical byte stream verifying tail padding is zeroed and
/// computing its streaming [`ContentDigest`].
fn read_and_digest_object(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    id: ObjectId,
    dnode: &Dnode,
) -> Result<[u8; 16], ToolsError> {
    let mut hasher = ContentDigest::new();
    let mut blk = [0u8; BLOCK_SIZE];
    let zero_blk = [0u8; BLOCK_SIZE];
    let mut remaining = dnode.size;
    let mut block_idx: u64 = 0;

    if dnode.root_bp.is_hole() {
        while remaining > 0 {
            let take = remaining.min(BLOCK_SIZE as u64) as usize;
            hasher.update_block(&zero_blk[..take]);
            remaining -= take as u64;
        }
        return Ok(hasher.finalize());
    }

    while remaining > 0 {
        read_object_block(dev, cache, layout, dnode, block_idx, &mut blk)?;
        let take = remaining.min(BLOCK_SIZE as u64) as usize;
        if take < BLOCK_SIZE && blk[take..].iter().any(|&b| b != 0) {
            return Err(ToolsError::NonZeroTailPadding { id, block_idx });
        }
        hasher.update_block(&blk[..take]);
        remaining -= take as u64;
        block_idx += 1;
    }

    Ok(hasher.finalize())
}

/// Reads the full logical byte stream of a bounded metadata/link object
/// (used for directories and symlinks).
fn read_object_all_bytes(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    id: ObjectId,
    dnode: &Dnode,
    max_bytes: u64,
) -> Result<Vec<u8>, ToolsError> {
    if dnode.size > max_bytes {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!(
                "{:?} size {} exceeds maximum allowed {max_bytes} bytes",
                dnode.obj_type, dnode.size
            ),
        });
    }
    let required_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
    if required_blocks > dnode.used_blocks {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!(
                "sparse {:?} object: size {} requires {required_blocks} blocks but used_blocks is {}",
                dnode.obj_type, dnode.size, dnode.used_blocks
            ),
        });
    }
    let len = usize::try_from(dnode.size).map_err(|_| ToolsError::InvalidObject {
        id,
        reason: format!("object size {} exceeds host usize", dnode.size),
    })?;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|err| ToolsError::InvalidObject {
            id,
            reason: format!(
                "failed to allocate {len} bytes for {:?}: {err}",
                dnode.obj_type
            ),
        })?;
    let mut blk = [0u8; BLOCK_SIZE];
    let mut remaining = dnode.size;
    let mut block_idx: u64 = 0;

    while remaining > 0 {
        read_object_block(dev, cache, layout, dnode, block_idx, &mut blk)?;
        let take = remaining.min(BLOCK_SIZE as u64) as usize;
        if take < BLOCK_SIZE && blk[take..].iter().any(|&b| b != 0) {
            return Err(ToolsError::NonZeroTailPadding { id, block_idx });
        }
        out.extend_from_slice(&blk[..take]);
        remaining -= take as u64;
        block_idx += 1;
    }
    Ok(out)
}

struct NamespaceWalkSummary {
    files: u64,
    dirs: u64,
    symlinks: u64,
    total_bytes: u64,
    logical_digest: [u8; 16],
    visited: BTreeSet<ObjectId>,
}

/// Iteratively walks the active dataset namespace in strict raw-byte DFS
/// pre-order lexicographical order (matching `build-image` byte-for-byte with
/// zero call-stack recursion).
#[allow(clippy::too_many_arguments)]
fn walk_namespace_iterative(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    objset: &ObjSet,
    root_handle: ObjHandle,
    max_birth_txg: Txg,
    accountant: &mut BlockAccountant,
) -> Result<NamespaceWalkSummary, ToolsError> {
    enum WalkItem {
        Dir {
            handle: ObjHandle,
            rel_path: Vec<u8>,
        },
        File {
            handle: ObjHandle,
            rel_path: Vec<u8>,
        },
        Symlink {
            handle: ObjHandle,
            rel_path: Vec<u8>,
        },
    }

    let mut stack = vec![WalkItem::Dir {
        handle: root_handle,
        rel_path: b"/".to_vec(),
    }];
    let mut visited = BTreeSet::new();
    let mut files: u64 = 0;
    let mut dirs: u64 = 0;
    let mut symlinks: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut tree_digest = TreeDigest::new();

    while let Some(item) = stack.pop() {
        match item {
            WalkItem::Dir { handle, rel_path } => {
                let path_str = String::from_utf8_lossy(&rel_path).into_owned();
                if !visited.insert(handle.id) {
                    return Err(ToolsError::InvalidObject {
                        id: handle.id,
                        reason: format!(
                            "object referenced more than once (second path: {path_str})"
                        ),
                    });
                }
                let dnode = objset.get_dnode_checked(handle, dev, cache, layout)?;
                if dnode.obj_type != ObjectType::Directory {
                    return Err(ToolsError::InvalidObject {
                        id: handle.id,
                        reason: format!(
                            "expected Directory at {path_str}, found {:?}",
                            dnode.obj_type
                        ),
                    });
                }

                verify_object_tree(
                    dev,
                    cache,
                    layout,
                    handle.id,
                    &dnode,
                    max_birth_txg,
                    BlockOwnerKind::Directory,
                    None,
                    &mut |blk, owner| accountant.record_dataset(blk, owner),
                )?;

                let dir_bytes = read_object_all_bytes(
                    dev,
                    cache,
                    layout,
                    handle.id,
                    &dnode,
                    MAX_VERIFY_DIR_BYTES,
                )?;
                let entries = dir::decode_dir_entries(&dir_bytes)?;

                let child_dir_count = entries
                    .iter()
                    .filter(|e| e.kind == DirEntryKind::Directory)
                    .count() as u32;
                let expected_nlink =
                    2u32.checked_add(child_dir_count)
                        .ok_or_else(|| ToolsError::InvalidObject {
                            id: handle.id,
                            reason: "expected directory nlink overflows u32".to_string(),
                        })?;
                if dnode.nlink != expected_nlink {
                    return Err(ToolsError::LinkCountMismatch {
                        path: path_str,
                        expected: expected_nlink,
                        found: dnode.nlink,
                    });
                }

                dirs += 1;
                tree_digest.push_node(&rel_path, ObjectType::Directory, dnode.mode, 0, [0u8; 16]);

                for entry in entries.into_iter().rev() {
                    let mut child_rel = Vec::with_capacity(rel_path.len() + 1 + entry.name.len());
                    child_rel.extend_from_slice(&rel_path);
                    if rel_path != b"/" {
                        child_rel.push(b'/');
                    }
                    child_rel.extend_from_slice(&entry.name);
                    let child_path_str = String::from_utf8_lossy(&child_rel).into_owned();

                    let child_dnode = objset.get_dnode_checked(entry.handle, dev, cache, layout)?;
                    if child_dnode.obj_type != entry.kind.to_object_type() {
                        return Err(ToolsError::InvalidObject {
                            id: entry.handle.id,
                            reason: format!(
                                "directory entry kind {:?} disagrees with dnode type {:?} at {child_path_str}",
                                entry.kind, child_dnode.obj_type
                            ),
                        });
                    }

                    match entry.kind {
                        DirEntryKind::Directory => stack.push(WalkItem::Dir {
                            handle: entry.handle,
                            rel_path: child_rel,
                        }),
                        DirEntryKind::FileData => stack.push(WalkItem::File {
                            handle: entry.handle,
                            rel_path: child_rel,
                        }),
                        DirEntryKind::Symlink => stack.push(WalkItem::Symlink {
                            handle: entry.handle,
                            rel_path: child_rel,
                        }),
                    }
                }
            }
            WalkItem::File { handle, rel_path } => {
                let child_path_str = String::from_utf8_lossy(&rel_path).into_owned();
                if !visited.insert(handle.id) {
                    return Err(ToolsError::InvalidObject {
                        id: handle.id,
                        reason: format!(
                            "file referenced more than once (second path: {child_path_str})"
                        ),
                    });
                }
                let child_dnode = objset.get_dnode_checked(handle, dev, cache, layout)?;
                if child_dnode.nlink != 1 {
                    return Err(ToolsError::LinkCountMismatch {
                        path: child_path_str,
                        expected: 1,
                        found: child_dnode.nlink,
                    });
                }
                verify_object_tree(
                    dev,
                    cache,
                    layout,
                    handle.id,
                    &child_dnode,
                    max_birth_txg,
                    BlockOwnerKind::FileData,
                    None,
                    &mut |blk, owner| accountant.record_dataset(blk, owner),
                )?;
                let content_digest =
                    read_and_digest_object(dev, cache, layout, handle.id, &child_dnode)?;
                files += 1;
                total_bytes = total_bytes.saturating_add(child_dnode.size);
                tree_digest.push_node(
                    &rel_path,
                    ObjectType::FileData,
                    child_dnode.mode,
                    child_dnode.size,
                    content_digest,
                );
            }
            WalkItem::Symlink { handle, rel_path } => {
                let child_path_str = String::from_utf8_lossy(&rel_path).into_owned();
                if !visited.insert(handle.id) {
                    return Err(ToolsError::InvalidObject {
                        id: handle.id,
                        reason: format!(
                            "symlink referenced more than once (second path: {child_path_str})"
                        ),
                    });
                }
                let child_dnode = objset.get_dnode_checked(handle, dev, cache, layout)?;
                if child_dnode.nlink != 1 {
                    return Err(ToolsError::LinkCountMismatch {
                        path: child_path_str,
                        expected: 1,
                        found: child_dnode.nlink,
                    });
                }
                if child_dnode.size == 0 {
                    return Err(ToolsError::InvalidObject {
                        id: handle.id,
                        reason: format!("empty symlink target at {child_path_str}"),
                    });
                }
                verify_object_tree(
                    dev,
                    cache,
                    layout,
                    handle.id,
                    &child_dnode,
                    max_birth_txg,
                    BlockOwnerKind::Symlink,
                    None,
                    &mut |blk, owner| accountant.record_dataset(blk, owner),
                )?;
                let target = read_object_all_bytes(
                    dev,
                    cache,
                    layout,
                    handle.id,
                    &child_dnode,
                    MAX_VERIFY_SYMLINK_BYTES,
                )?;
                let content_digest = digest_bytes(&target, BLOCK_SIZE);
                symlinks += 1;
                tree_digest.push_node(
                    &rel_path,
                    ObjectType::Symlink,
                    child_dnode.mode,
                    child_dnode.size,
                    content_digest,
                );
            }
        }
    }

    Ok(NamespaceWalkSummary {
        files,
        dirs,
        symlinks,
        total_bytes,
        logical_digest: tree_digest.finalize(),
        visited,
    })
}

/// Validates a snapshot object set's reachable blocks (allowing CoW sharing
/// with the active dataset and other snapshots, with memoization against
/// diamond DAG re-traversal).
fn verify_snapshot_blocks(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    snap: &SnapshotSlot,
    memo: &mut BTreeSet<(BlockId, [u8; 16])>,
    accountant: &mut BlockAccountant,
) -> Result<(), ToolsError> {
    if snap.root_bp.is_hole() {
        return Ok(());
    }
    accountant.record_snapshot_block(snap.root_bp.offset_blocks)?;
    let snap_objset = ObjSet::open(&snap.root_bp, dev, cache, layout)?;
    verify_object_tree(
        dev,
        cache,
        layout,
        ObjectId::META_DNODE,
        snap_objset.meta_dnode(),
        snap.txg,
        BlockOwnerKind::MetaDnode,
        Some(memo),
        &mut |blk, _owner| accountant.record_snapshot_block(blk),
    )?;
    let live_ids = collect_live_object_ids(dev, cache, layout, snap_objset.meta_dnode())?;
    for id in live_ids {
        let dnode = snap_objset.get_dnode(id, dev, cache, layout)?;
        let kind = match dnode.obj_type {
            ObjectType::FileData => BlockOwnerKind::FileData,
            ObjectType::Directory => BlockOwnerKind::Directory,
            ObjectType::Symlink => BlockOwnerKind::Symlink,
            other => {
                return Err(ToolsError::InvalidObject {
                    id,
                    reason: format!("unexpected snapshot object type {other:?}"),
                });
            }
        };
        verify_object_tree(
            dev,
            cache,
            layout,
            id,
            &dnode,
            snap.txg,
            kind,
            Some(memo),
            &mut |blk, _owner| accountant.record_snapshot_block(blk),
        )?;
    }
    Ok(())
}

/// Validates a snapshot deadlist tree, records its node blocks exclusively, and
/// validates that every deadlist entry points inside the data region and is not
/// marked free in `alloc_tree`.
fn verify_snapshot_deadlist(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    snap: &SnapshotSlot,
    ub_txg: Txg,
    allocator: &PoolAllocator,
    accountant: &mut BlockAccountant,
) -> Result<(), ToolsError> {
    let mut entries = Vec::new();
    walk_aux_tree(
        dev,
        cache,
        layout,
        &snap.deadlist_bp,
        ObjectType::Deadlist,
        ub_txg,
        Some(&mut entries),
        &mut |blk| accountant.record_deadlist(blk),
    )?;
    for bp in entries {
        if bp.is_hole() {
            continue;
        }
        if !layout.is_data_block(bp.offset_blocks) {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "deadlist entry block {} outside data region",
                    bp.offset_blocks.get()
                ),
            });
        }
        if bp.birth_txg > ub_txg {
            return Err(ToolsError::UberblockLayoutMismatch {
                reason: format!(
                    "deadlist entry block {} birth_txg {} > uberblock txg {}",
                    bp.offset_blocks.get(),
                    bp.birth_txg.get(),
                    ub_txg.get()
                ),
            });
        }
        if allocator.is_on_disk_free(bp.offset_blocks) {
            return Err(ToolsError::BlockOverlapWithFree {
                block: bp.offset_blocks,
                owner: "deadlist_entry".to_string(),
            });
        }
    }
    Ok(())
}

fn verify_open_dev(
    dev: &mut FileBlockDev,
    image_path: &Path,
    opts: &VerifyOptions,
) -> Result<(VerifyReport, Uberblock, PoolLayout), ToolsError> {
    let (ub, layout, primary_ub_valid, mirror_ub_valid) =
        scan_uberblock_rings(dev, opts.expected_log_blocks)?;
    let mut cache = BlockCache::new(opts.cache_capacity)
        .map_err(|e| ToolsError::Cli(format!("invalid cache capacity: {e}")))?;

    // Inspect intent-log status read-only (does not replay onto the verified snapshot).
    let (pending_log_records, intent_log_clean) = match replay_intent_log(dev, &layout, &ub) {
        Ok(replay) => (replay.records.len(), replay.stop_reason.is_clean()),
        Err(_) => (0, false),
    };

    let mut accountant = BlockAccountant::new();
    let objset = ObjSet::open(&ub.root_bp, dev, &mut cache, &layout)?;
    let objset_logical_digest = objset.root().logical_blake3()?;
    if !ub.root_bp.is_hole() {
        accountant.record_dataset(
            ub.root_bp.offset_blocks,
            BlockOwner {
                kind: BlockOwnerKind::ObjSetRoot,
                id: ObjectId::META_DNODE,
                level: 0,
            },
        )?;
    }

    // Verify meta-dnode tree structure, checksums, canonical height, and used_blocks.
    verify_object_tree(
        dev,
        &mut cache,
        &layout,
        ObjectId::META_DNODE,
        objset.meta_dnode(),
        ub.txg,
        BlockOwnerKind::MetaDnode,
        None,
        &mut |blk, owner| accountant.record_dataset(blk, owner),
    )?;

    let live_ids = collect_live_object_ids(dev, &mut cache, &layout, objset.meta_dnode())?;

    // Resolve and walk the entire reachable namespace from root_dir_id.
    let root_id = objset.root_dir_id();
    if root_id.is_meta_dnode() {
        return Err(ToolsError::InvalidObject {
            id: root_id,
            reason: "ObjSetRoot root_dir_id is META_DNODE (0)".to_string(),
        });
    }
    let root_dnode = objset.get_dnode(root_id, dev, &mut cache, &layout)?;
    if root_dnode.is_free() || root_dnode.obj_type != ObjectType::Directory {
        return Err(ToolsError::InvalidObject {
            id: root_id,
            reason: format!(
                "root_dir_id does not reference a live directory (found {:?})",
                root_dnode.obj_type
            ),
        });
    }
    let root_handle = ObjHandle::new(root_id, root_dnode.generation);

    let walk = walk_namespace_iterative(
        dev,
        &mut cache,
        &layout,
        &objset,
        root_handle,
        ub.txg,
        &mut accountant,
    )?;

    let reachable_count = walk.visited.len() as u64;
    if objset.object_count() != reachable_count {
        return Err(ToolsError::ObjectCountMismatch {
            header: objset.object_count(),
            reachable: reachable_count,
        });
    }

    let mut orphans = live_ids.difference(&walk.visited);
    if let Some(&first_id) = orphans.next() {
        let count = 1 + orphans.count();
        return Err(ToolsError::UnreachableObjects { count, first_id });
    }

    // Verify all active snapshot trees first (memoized DAG traversal allowing
    // CoW sharing with the active dataset and across snapshots).
    let mut snap_memo = BTreeSet::new();
    for snap in ub.active_snapshots() {
        verify_snapshot_blocks(
            dev,
            &mut cache,
            &layout,
            snap,
            &mut snap_memo,
            &mut accountant,
        )?;
    }

    // Load alloc_tree free extents before validating deadlist entries and conservation.
    let allocator = PoolAllocator::load_from_disk(&layout, ub.alloc_tree_bp, dev)?;
    walk_aux_tree(
        dev,
        &mut cache,
        &layout,
        &ub.alloc_tree_bp,
        ObjectType::AllocTree,
        ub.txg,
        None,
        &mut |blk| accountant.record_alloc_tree(blk),
    )?;

    // Verify all deadlist trees exclusively and validate deadlist entries.
    for snap in ub.active_snapshots() {
        verify_snapshot_deadlist(
            dev,
            &mut cache,
            &layout,
            snap,
            ub.txg,
            &allocator,
            &mut accountant,
        )?;
    }

    let used_blocks = accountant.verify_conservation(&layout, &allocator)?;
    let free_blocks = allocator.on_disk_free_blocks();

    let report = VerifyReport {
        image_path: image_path.to_path_buf(),
        total_blocks: dev.num_blocks(),
        log_blocks: layout.log_blocks(),
        data_blocks: layout.data_blocks(),
        committed_txg: ub.txg,
        used_blocks,
        free_blocks,
        alloc_tree_blocks: accountant.alloc_tree_blocks.len() as u64,
        dataset_blocks: accountant.dataset_blocks.len() as u64,
        snapshot_count: ub.snapshot_count,
        pending_log_records,
        intent_log_clean,
        files: walk.files,
        dirs: walk.dirs,
        symlinks: walk.symlinks,
        total_bytes: walk.total_bytes,
        logical_digest: walk.logical_digest,
        objset_logical_digest,
        primary_ub_valid,
        mirror_ub_valid,
    };

    Ok((report, ub, layout))
}

/// Opens `image_path` strictly read-only and performs full structural,
/// checksum, canonical-height, mode, link-count, reachability, and
/// block-conservation verification across the committed uberblock snapshot.
pub fn verify_image(
    image_path: impl AsRef<Path>,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ToolsError> {
    let image_path = image_path.as_ref();
    let mut dev = FileBlockDev::open_read_only(image_path)?;
    let (report, _ub, _layout) = verify_open_dev(&mut dev, image_path, opts)?;
    Ok(report)
}

/// Runs [`verify_image`] and additionally verifies exact structural, content,
/// mode, and raw symlink-target equivalence against host directory `src_dir`
/// without reopening the image file.
///
/// Uses `std::fs::symlink_metadata` strictly so host symlinks are never followed.
pub fn compare_image_to_dir(
    image_path: impl AsRef<Path>,
    src_dir: impl AsRef<Path>,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ToolsError> {
    let image_path = image_path.as_ref();
    let src_dir = src_dir.as_ref();
    let mut dev = FileBlockDev::open_read_only(image_path)?;
    let (report, ub, layout) = verify_open_dev(&mut dev, image_path, opts)?;

    let host_root_meta = fs::metadata(src_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ToolsError::NotADirectory(src_dir.to_path_buf())
        } else {
            ToolsError::IoWithPath {
                path: src_dir.to_path_buf(),
                error: err,
            }
        }
    })?;
    if !host_root_meta.is_dir() {
        return Err(ToolsError::NotADirectory(src_dir.to_path_buf()));
    }

    let mut cache = BlockCache::new(opts.cache_capacity)
        .map_err(|e| ToolsError::Cli(format!("invalid cache capacity: {e}")))?;
    let objset = ObjSet::open(&ub.root_bp, &mut dev, &mut cache, &layout)?;
    let root_id = objset.root_dir_id();
    let root_dnode = objset.get_dnode(root_id, &mut dev, &mut cache, &layout)?;
    let root_handle = ObjHandle::new(root_id, root_dnode.generation);

    compare_dirs_iterative(
        &mut dev,
        &mut cache,
        &layout,
        &objset,
        root_handle,
        src_dir,
        &host_root_meta,
    )?;

    Ok(report)
}

fn compare_dirs_iterative(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    objset: &ObjSet,
    root_handle: ObjHandle,
    src_dir: &Path,
    host_root_meta: &fs::Metadata,
) -> Result<(), ToolsError> {
    struct CmpFrame {
        img_dir: ObjHandle,
        host_dir: PathBuf,
        host_meta: fs::Metadata,
        rel_path: Vec<u8>,
    }

    let mut stack = vec![CmpFrame {
        img_dir: root_handle,
        host_dir: src_dir.to_path_buf(),
        host_meta: host_root_meta.clone(),
        rel_path: b"/".to_vec(),
    }];

    while let Some(frame) = stack.pop() {
        let path_str = String::from_utf8_lossy(&frame.rel_path).into_owned();
        let img_dnode = objset.get_dnode_checked(frame.img_dir, dev, cache, layout)?;
        let expected_mode = canonical_mode(&frame.host_meta, ObjectType::Directory);
        if img_dnode.mode != expected_mode {
            return Err(ToolsError::CompareMismatch(format!(
                "directory mode mismatch at {path_str}: image={:#o}, host={:#o}",
                img_dnode.mode, expected_mode
            )));
        }

        let img_bytes = read_object_all_bytes(
            dev,
            cache,
            layout,
            frame.img_dir.id,
            &img_dnode,
            MAX_VERIFY_DIR_BYTES,
        )?;
        let img_entries = dir::decode_dir_entries(&img_bytes)?;

        let mut host_entries: Vec<(Vec<u8>, PathBuf, fs::Metadata)> = Vec::new();
        for res in fs::read_dir(&frame.host_dir)? {
            let entry = res?;
            let child_path = entry.path();
            let name_bytes = os_str_bytes(entry.file_name().as_os_str());
            dir::validate_entry_name(&name_bytes).map_err(|reason| {
                ToolsError::InvalidEntryName {
                    path: child_path.clone(),
                    reason,
                }
            })?;
            let meta = fs::symlink_metadata(&child_path)?;
            host_entries.push((name_bytes, child_path, meta));
        }
        host_entries.sort_by(|a, b| a.0.cmp(&b.0));

        if img_entries.len() != host_entries.len() {
            return Err(ToolsError::CompareMismatch(format!(
                "entry count mismatch at {path_str}: image={}, host={}",
                img_entries.len(),
                host_entries.len()
            )));
        }

        let mut subdirs = Vec::new();
        for (img_ent, (host_name, host_path, child_meta)) in
            img_entries.iter().zip(host_entries.iter())
        {
            let mut child_rel = Vec::with_capacity(frame.rel_path.len() + 1 + host_name.len());
            child_rel.extend_from_slice(&frame.rel_path);
            if frame.rel_path != b"/" {
                child_rel.push(b'/');
            }
            child_rel.extend_from_slice(host_name);
            let child_str = String::from_utf8_lossy(&child_rel).into_owned();

            if img_ent.name != *host_name {
                return Err(ToolsError::CompareMismatch(format!(
                    "entry name mismatch in {path_str}: image={:?}, host={:?}",
                    String::from_utf8_lossy(&img_ent.name),
                    String::from_utf8_lossy(host_name)
                )));
            }

            let ft = child_meta.file_type();
            let child_dnode = objset.get_dnode_checked(img_ent.handle, dev, cache, layout)?;

            if ft.is_dir() {
                if img_ent.kind != DirEntryKind::Directory {
                    return Err(ToolsError::CompareMismatch(format!(
                        "type mismatch at {child_str}: image={:?}, host=Directory",
                        img_ent.kind
                    )));
                }
                subdirs.push(CmpFrame {
                    img_dir: img_ent.handle,
                    host_dir: host_path.clone(),
                    host_meta: child_meta.clone(),
                    rel_path: child_rel,
                });
            } else if ft.is_file() {
                if img_ent.kind != DirEntryKind::FileData {
                    return Err(ToolsError::CompareMismatch(format!(
                        "type mismatch at {child_str}: image={:?}, host=FileData",
                        img_ent.kind
                    )));
                }
                let expected_mode = canonical_mode(child_meta, ObjectType::FileData);
                if child_dnode.mode != expected_mode {
                    return Err(ToolsError::CompareMismatch(format!(
                        "file mode mismatch at {child_str}: image={:#o}, host={:#o}",
                        child_dnode.mode, expected_mode
                    )));
                }
                if child_dnode.size != child_meta.len() {
                    return Err(ToolsError::CompareMismatch(format!(
                        "file size mismatch at {child_str}: image={}, host={}",
                        child_dnode.size,
                        child_meta.len()
                    )));
                }
                compare_file_contents(dev, cache, layout, &child_dnode, host_path, &child_str)?;
            } else if ft.is_symlink() {
                if img_ent.kind != DirEntryKind::Symlink {
                    return Err(ToolsError::CompareMismatch(format!(
                        "type mismatch at {child_str}: image={:?}, host=Symlink",
                        img_ent.kind
                    )));
                }
                let expected_mode = canonical_mode(child_meta, ObjectType::Symlink);
                if child_dnode.mode != expected_mode {
                    return Err(ToolsError::CompareMismatch(format!(
                        "symlink mode mismatch at {child_str}: image={:#o}, host={:#o}",
                        child_dnode.mode, expected_mode
                    )));
                }
                let img_target = read_object_all_bytes(
                    dev,
                    cache,
                    layout,
                    img_ent.handle.id,
                    &child_dnode,
                    MAX_VERIFY_SYMLINK_BYTES,
                )?;
                let host_target = os_str_bytes(fs::read_link(host_path)?.as_os_str());
                if img_target != host_target {
                    return Err(ToolsError::CompareMismatch(format!(
                        "symlink target mismatch at {child_str}: image={:?}, host={:?}",
                        String::from_utf8_lossy(&img_target),
                        String::from_utf8_lossy(&host_target)
                    )));
                }
            } else {
                return Err(ToolsError::SpecialFile {
                    path: host_path.clone(),
                    kind: special_file_kind(child_meta),
                });
            }
        }

        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    Ok(())
}

fn compare_file_contents(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    dnode: &Dnode,
    host_path: &Path,
    rel_path_str: &str,
) -> Result<(), ToolsError> {
    let mut host_file = File::open(host_path).map_err(|error| ToolsError::IoWithPath {
        path: host_path.to_path_buf(),
        error,
    })?;
    let mut img_blk = [0u8; BLOCK_SIZE];
    let mut host_blk = [0u8; BLOCK_SIZE];
    let mut remaining = dnode.size;
    let mut block_idx: u64 = 0;

    while remaining > 0 {
        read_object_block(dev, cache, layout, dnode, block_idx, &mut img_blk)?;
        let take = remaining.min(BLOCK_SIZE as u64) as usize;
        let mut filled = 0usize;
        while filled < take {
            match host_file.read(&mut host_blk[filled..take]) {
                Ok(0) => {
                    return Err(ToolsError::CompareMismatch(format!(
                        "host file truncated while comparing {rel_path_str} at block {block_idx}"
                    )));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(ToolsError::IoWithPath {
                        path: host_path.to_path_buf(),
                        error,
                    });
                }
            }
        }
        if img_blk[..take] != host_blk[..take] {
            return Err(ToolsError::CompareMismatch(format!(
                "file content mismatch at {rel_path_str} in block {block_idx}"
            )));
        }
        remaining -= take as u64;
        block_idx += 1;
    }

    // Ensure host file has no trailing bytes past `dnode.size`.
    let mut extra = [0u8; 1];
    if host_file.read(&mut extra)? != 0 {
        return Err(ToolsError::CompareMismatch(format!(
            "host file longer than image file at {rel_path_str}"
        )));
    }
    Ok(())
}

impl VerifyReport {
    /// Returns the lowercase hex representation of [`Self::logical_digest`].
    pub fn logical_digest_hex(&self) -> String {
        format_digest_hex(&self.logical_digest)
    }

    /// Returns the lowercase hex representation of [`Self::objset_logical_digest`].
    pub fn objset_logical_digest_hex(&self) -> String {
        format_digest_hex(&self.objset_logical_digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_accountant_rejects_deadlist_duplicates_and_aliasing() {
        let mut acc = BlockAccountant::new();
        let b_ds = BlockId::new(100);
        let b_snap = BlockId::new(101);
        let b_dl = BlockId::new(102);
        let b_alloc = BlockId::new(103);

        acc.record_dataset(
            b_ds,
            BlockOwner {
                kind: BlockOwnerKind::FileData,
                id: ObjectId::new(2),
                level: 0,
            },
        )
        .unwrap();
        acc.record_snapshot_block(b_snap).unwrap();
        acc.record_deadlist(b_dl).unwrap();
        acc.record_alloc_tree(b_alloc).unwrap();

        // CoW sharing between dataset and snapshots is allowed.
        acc.record_snapshot_block(b_ds).unwrap();

        // Deadlist blocks must be unique and disjoint from all other classes.
        assert!(matches!(
            acc.record_deadlist(b_dl),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
        assert!(matches!(
            acc.record_deadlist(b_ds),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
        assert!(matches!(
            acc.record_deadlist(b_snap),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
        assert!(matches!(
            acc.record_deadlist(b_alloc),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
        assert!(matches!(
            acc.record_snapshot_block(b_dl),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
        assert!(matches!(
            acc.record_alloc_tree(b_dl),
            Err(ToolsError::DoubleAllocatedBlock { .. })
        ));
    }

    #[test]
    fn verify_conservation_reports_overlap_and_mismatch() {
        let layout = PoolLayout::new(UBERBLOCK_RING_SLOTS * 2 + 8 + 64, 8).unwrap();
        let mut alloc = PoolAllocator::new_empty_pool(&layout);

        // Allocate 1 block without accounting it in BlockAccountant -> 0 + 63 != 64.
        let leaked = alloc.allocate_one().unwrap();
        let acc = BlockAccountant::new();
        assert!(matches!(
            acc.verify_conservation(&layout, &alloc),
            Err(ToolsError::BlockConservationMismatch {
                data_blocks: 64,
                live_blocks: 0,
                free_blocks: 63,
            })
        ));

        // Dataset block overlapping an on_disk_free block fails BlockOverlapWithFree.
        alloc
            .free_immediate(snapfs_core::Extent::new(leaked, 1).unwrap())
            .unwrap();
        let mut acc2 = BlockAccountant::new();
        acc2.record_dataset(
            leaked,
            BlockOwner {
                kind: BlockOwnerKind::FileData,
                id: ObjectId::new(2),
                level: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            acc2.verify_conservation(&layout, &alloc),
            Err(ToolsError::BlockOverlapWithFree { .. })
        ));
    }
}
