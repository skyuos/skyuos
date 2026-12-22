//! Read-only verifying tree walk and host-directory comparison (`verify`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use snapfs_core::{
    canonical_nlevels, decode_alloc_leaf, decode_deadlist_leaf, decode_dnode_block,
    dir::{self, DirEntryKind},
    open_newest_uberblock, read_object_block, read_verified_block, BlkPtr, BlockCache, BlockId,
    BlockIo, Dnode, ObjHandle, ObjSet, ObjectId, ObjectType, PoolAllocator, PoolLayout, Txg,
    Uberblock, BLKPTRS_PER_INDIRECT, BLKPTR_LEN, BLOCK_SIZE, DNODES_PER_BLOCK, MAX_NLEVELS,
    MIN_DATA_BLOCKS, MIN_LOG_BLOCKS, UBERBLOCK_RING_SLOTS,
};

use crate::build_image::{canonical_mode, os_str_bytes, special_file_kind};
use crate::digest::{digest_bytes, format_digest_hex, ContentDigest, TreeDigest};
use crate::error::ToolsError;
use crate::file_dev::FileBlockDev;
use crate::mkfs::DEFAULT_CACHE_CAPACITY;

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

/// Maximum logical byte size buffered in memory when decoding a directory object.
const MAX_VERIFY_DIR_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum logical byte size buffered in memory when reading a symlink target.
const MAX_VERIFY_SYMLINK_BYTES: u64 = 1024 * 1024;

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
    dataset_blocks: BTreeMap<BlockId, String>,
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

    fn record_dataset(&mut self, block: BlockId, owner: String) -> Result<(), ToolsError> {
        if let Some(existing) = self.dataset_blocks.get(&block) {
            return Err(ToolsError::DoubleAllocatedBlock {
                block,
                existing: existing.clone(),
                found: owner,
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
                existing: existing.clone(),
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
                existing: existing.clone(),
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
                    owner: owner.clone(),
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

/// Walks an object's fan-out-64 tree validating every block's checksum,
/// `obj_type`, `level`, data-region bounds, `birth_txg` monotonicity,
/// absence of all-hole indirects, canonical tree height, and `used_blocks`.
#[allow(clippy::too_many_arguments)]
fn verify_object_tree(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    id: ObjectId,
    dnode: &Dnode,
    max_birth_txg: Txg,
    owner_prefix: &str,
    record_block: &mut impl FnMut(BlockId, String) -> Result<(), ToolsError>,
) -> Result<u64, ToolsError> {
    dnode.validate()?;
    if dnode.nlevels == 0 || dnode.nlevels > MAX_NLEVELS {
        return Err(ToolsError::InvalidObject {
            id,
            reason: format!("invalid nlevels {}", dnode.nlevels),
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

    fn recurse(
        dev: &mut FileBlockDev,
        cache: &mut BlockCache,
        layout: &PoolLayout,
        id: ObjectId,
        expected_type: ObjectType,
        bp: &BlkPtr,
        expected_level: u8,
        parent_birth: Txg,
        base_block_idx: u64,
        owner_prefix: &str,
        record_block: &mut impl FnMut(BlockId, String) -> Result<(), ToolsError>,
        actual_blocks: &mut u64,
        highest_leaf: &mut Option<u64>,
    ) -> Result<(), ToolsError> {
        if bp.is_hole() {
            return Ok(());
        }
        if !layout.is_data_block(bp.offset_blocks) {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!("block {} outside data region", bp.offset_blocks.get()),
            });
        }
        if bp.level != expected_level {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "block {} level mismatch: expected {expected_level}, found {}",
                    bp.offset_blocks.get(),
                    bp.level
                ),
            });
        }
        if bp.obj_type != expected_type.as_u8() {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "block {} obj_type mismatch: expected {expected_type:?}, found {}",
                    bp.offset_blocks.get(),
                    bp.obj_type
                ),
            });
        }
        if bp.birth_txg > parent_birth {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "child block {} birth_txg {} > parent {}",
                    bp.offset_blocks.get(),
                    bp.birth_txg.get(),
                    parent_birth.get()
                ),
            });
        }

        let mut buf = [0u8; BLOCK_SIZE];
        let mut scratch = [0u8; BLOCK_SIZE];
        read_verified_block(dev, cache, layout, bp, &mut buf, &mut scratch)?;
        record_block(
            bp.offset_blocks,
            format!("{owner_prefix}:l{expected_level}:b{base_block_idx}"),
        )?;
        *actual_blocks += 1;

        if expected_level == 0 {
            *highest_leaf = Some((*highest_leaf).map_or(base_block_idx, |h| h.max(base_block_idx)));
            return Ok(());
        }

        let child_span = 1u64 << (6 * (expected_level - 1) as u32);
        let mut any_non_hole = false;
        for slot in 0..BLKPTRS_PER_INDIRECT {
            let off = slot * BLKPTR_LEN;
            let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
                .try_into()
                .expect("exact BlkPtr slice");
            let child_bp = BlkPtr::decode(raw_ptr)?;
            if !child_bp.is_hole() {
                any_non_hole = true;
                let child_base = base_block_idx + (slot as u64) * child_span;
                recurse(
                    dev,
                    cache,
                    layout,
                    id,
                    expected_type,
                    &child_bp,
                    expected_level - 1,
                    bp.birth_txg,
                    child_base,
                    owner_prefix,
                    record_block,
                    actual_blocks,
                    highest_leaf,
                )?;
            }
        }
        if !any_non_hole {
            return Err(ToolsError::AllHoleIndirect {
                id,
                block: bp.offset_blocks,
                level: expected_level,
            });
        }
        Ok(())
    }

    recurse(
        dev,
        cache,
        layout,
        id,
        dnode.obj_type,
        &dnode.root_bp,
        dnode.nlevels - 1,
        max_birth_txg,
        0,
        owner_prefix,
        record_block,
        &mut actual_blocks,
        &mut highest_leaf,
    )?;

    let max_logical_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
    if let Some(last_blk) = highest_leaf {
        if last_blk >= max_logical_blocks {
            return Err(ToolsError::InvalidObject {
                id,
                reason: format!(
                    "non-hole leaf block {last_blk} exceeds object size {} ({max_logical_blocks} blocks)",
                    dnode.size
                ),
            });
        }
    }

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
    Ok(actual_blocks)
}

/// Walks an `alloc_tree` or `deadlist` tree collecting all physical node blocks
/// and validating checksums, levels, object types, and leaf encodings.
fn walk_aux_tree(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    bp: &BlkPtr,
    expected_type: ObjectType,
    parent_birth: Txg,
    record: &mut impl FnMut(BlockId) -> Result<(), ToolsError>,
) -> Result<(), ToolsError> {
    if bp.is_hole() {
        return Ok(());
    }
    if !layout.is_data_block(bp.offset_blocks) {
        return Err(ToolsError::UberblockLayoutMismatch {
            reason: format!(
                "{expected_type:?} block {} outside data region",
                bp.offset_blocks.get()
            ),
        });
    }
    if bp.obj_type != expected_type.as_u8() {
        return Err(ToolsError::UberblockLayoutMismatch {
            reason: format!(
                "{expected_type:?} block {} has wrong obj_type {}",
                bp.offset_blocks.get(),
                bp.obj_type
            ),
        });
    }
    if bp.birth_txg > parent_birth {
        return Err(ToolsError::UberblockLayoutMismatch {
            reason: format!(
                "{expected_type:?} block {} birth_txg {} > parent {}",
                bp.offset_blocks.get(),
                bp.birth_txg.get(),
                parent_birth.get()
            ),
        });
    }

    let mut buf = [0u8; BLOCK_SIZE];
    let mut scratch = [0u8; BLOCK_SIZE];
    read_verified_block(dev, cache, layout, bp, &mut buf, &mut scratch)?;
    record(bp.offset_blocks)?;

    if bp.level == 0 {
        match expected_type {
            ObjectType::AllocTree => {
                let _ = decode_alloc_leaf(&buf)?;
            }
            ObjectType::Deadlist => {
                let _ = decode_deadlist_leaf(&buf)?;
            }
            _ => {}
        }
        return Ok(());
    }

    let mut any_non_hole = false;
    for slot in 0..BLKPTRS_PER_INDIRECT {
        let off = slot * BLKPTR_LEN;
        let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
            .try_into()
            .expect("exact BlkPtr slice");
        let child_bp = BlkPtr::decode(raw_ptr)?;
        if !child_bp.is_hole() {
            any_non_hole = true;
            if child_bp.level != bp.level - 1 {
                return Err(ToolsError::UberblockLayoutMismatch {
                    reason: format!(
                        "{expected_type:?} child block {} level mismatch: expected {}, found {}",
                        child_bp.offset_blocks.get(),
                        bp.level - 1,
                        child_bp.level
                    ),
                });
            }
            walk_aux_tree(
                dev,
                cache,
                layout,
                &child_bp,
                expected_type,
                bp.birth_txg,
                record,
            )?;
        }
    }
    if !any_non_hole {
        return Err(ToolsError::UberblockLayoutMismatch {
            reason: format!(
                "{expected_type:?} indirect block {} at level {} contains only holes",
                bp.offset_blocks.get(),
                bp.level
            ),
        });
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

    fn scan_meta(
        dev: &mut FileBlockDev,
        cache: &mut BlockCache,
        layout: &PoolLayout,
        bp: &BlkPtr,
        base_block_idx: u64,
        live_ids: &mut BTreeSet<ObjectId>,
    ) -> Result<(), ToolsError> {
        if bp.is_hole() {
            return Ok(());
        }
        let mut buf = [0u8; BLOCK_SIZE];
        let mut scratch = [0u8; BLOCK_SIZE];
        read_verified_block(dev, cache, layout, bp, &mut buf, &mut scratch)?;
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
            return Ok(());
        }
        let child_span = 1u64 << (6 * (bp.level - 1) as u32);
        for slot in 0..BLKPTRS_PER_INDIRECT {
            let off = slot * BLKPTR_LEN;
            let raw_ptr: &[u8; BLKPTR_LEN] = buf[off..off + BLKPTR_LEN]
                .try_into()
                .expect("exact BlkPtr slice");
            let child_bp = BlkPtr::decode(raw_ptr)?;
            if !child_bp.is_hole() {
                let child_base = base_block_idx + (slot as u64) * child_span;
                scan_meta(dev, cache, layout, &child_bp, child_base, live_ids)?;
            }
        }
        Ok(())
    }

    scan_meta(dev, cache, layout, &meta_dnode.root_bp, 0, &mut live_ids)?;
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
    let mut remaining = dnode.size;
    let mut block_idx: u64 = 0;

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

struct WalkCtx<'a> {
    dev: &'a mut FileBlockDev,
    cache: &'a mut BlockCache,
    layout: PoolLayout,
    objset: &'a ObjSet,
    max_birth_txg: Txg,
    visited: BTreeSet<ObjectId>,
    accountant: &'a mut BlockAccountant,
    files: u64,
    dirs: u64,
    symlinks: u64,
    total_bytes: u64,
    tree_digest: TreeDigest,
}

impl WalkCtx<'_> {
    fn walk_dir(&mut self, handle: ObjHandle, rel_path: &[u8]) -> Result<(), ToolsError> {
        let path_str = String::from_utf8_lossy(rel_path).into_owned();
        if !self.visited.insert(handle.id) {
            return Err(ToolsError::InvalidObject {
                id: handle.id,
                reason: format!("object referenced more than once (second path: {path_str})"),
            });
        }
        let dnode = self
            .objset
            .get_dnode_checked(handle, self.dev, self.cache, &self.layout)?;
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
            self.dev,
            self.cache,
            &self.layout,
            handle.id,
            &dnode,
            self.max_birth_txg,
            &format!("dir:{path_str}"),
            &mut |blk, owner| self.accountant.record_dataset(blk, owner),
        )?;

        let dir_bytes = read_object_all_bytes(
            self.dev,
            self.cache,
            &self.layout,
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

        self.dirs += 1;
        self.tree_digest
            .push_node(rel_path, ObjectType::Directory, dnode.mode, 0, [0u8; 16]);

        for entry in entries {
            let mut child_rel = Vec::with_capacity(rel_path.len() + 1 + entry.name.len());
            child_rel.extend_from_slice(rel_path);
            if rel_path != b"/" {
                child_rel.push(b'/');
            }
            child_rel.extend_from_slice(&entry.name);
            let child_path_str = String::from_utf8_lossy(&child_rel).into_owned();

            let child_dnode =
                self.objset
                    .get_dnode_checked(entry.handle, self.dev, self.cache, &self.layout)?;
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
                DirEntryKind::Directory => {
                    self.walk_dir(entry.handle, &child_rel)?;
                }
                DirEntryKind::FileData => {
                    if !self.visited.insert(entry.handle.id) {
                        return Err(ToolsError::InvalidObject {
                            id: entry.handle.id,
                            reason: format!(
                                "file referenced more than once (second path: {child_path_str})"
                            ),
                        });
                    }
                    if child_dnode.nlink != 1 {
                        return Err(ToolsError::LinkCountMismatch {
                            path: child_path_str,
                            expected: 1,
                            found: child_dnode.nlink,
                        });
                    }
                    verify_object_tree(
                        self.dev,
                        self.cache,
                        &self.layout,
                        entry.handle.id,
                        &child_dnode,
                        self.max_birth_txg,
                        &format!("file:{child_path_str}"),
                        &mut |blk, owner| self.accountant.record_dataset(blk, owner),
                    )?;
                    let content_digest = read_and_digest_object(
                        self.dev,
                        self.cache,
                        &self.layout,
                        entry.handle.id,
                        &child_dnode,
                    )?;
                    self.files += 1;
                    self.total_bytes = self.total_bytes.saturating_add(child_dnode.size);
                    self.tree_digest.push_node(
                        &child_rel,
                        ObjectType::FileData,
                        child_dnode.mode,
                        child_dnode.size,
                        content_digest,
                    );
                }
                DirEntryKind::Symlink => {
                    if !self.visited.insert(entry.handle.id) {
                        return Err(ToolsError::InvalidObject {
                            id: entry.handle.id,
                            reason: format!(
                                "symlink referenced more than once (second path: {child_path_str})"
                            ),
                        });
                    }
                    if child_dnode.nlink != 1 {
                        return Err(ToolsError::LinkCountMismatch {
                            path: child_path_str,
                            expected: 1,
                            found: child_dnode.nlink,
                        });
                    }
                    verify_object_tree(
                        self.dev,
                        self.cache,
                        &self.layout,
                        entry.handle.id,
                        &child_dnode,
                        self.max_birth_txg,
                        &format!("symlink:{child_path_str}"),
                        &mut |blk, owner| self.accountant.record_dataset(blk, owner),
                    )?;
                    let target = read_object_all_bytes(
                        self.dev,
                        self.cache,
                        &self.layout,
                        entry.handle.id,
                        &child_dnode,
                        MAX_VERIFY_SYMLINK_BYTES,
                    )?;
                    let content_digest = digest_bytes(&target, BLOCK_SIZE);
                    self.symlinks += 1;
                    self.tree_digest.push_node(
                        &child_rel,
                        ObjectType::Symlink,
                        child_dnode.mode,
                        child_dnode.size,
                        content_digest,
                    );
                }
            }
        }

        Ok(())
    }
}

/// Validates a snapshot object set's reachable blocks (allowing CoW sharing
/// with the active dataset and other snapshots).
fn verify_snapshot_blocks(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    snap: &snapfs_core::SnapshotSlot,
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
        "snap:meta_dnode",
        &mut |blk, _owner| accountant.record_snapshot_block(blk),
    )?;
    let live_ids = collect_live_object_ids(dev, cache, layout, snap_objset.meta_dnode())?;
    for id in live_ids {
        let dnode = snap_objset.get_dnode(id, dev, cache, layout)?;
        verify_object_tree(
            dev,
            cache,
            layout,
            id,
            &dnode,
            snap.txg,
            "snap:obj",
            &mut |blk, _owner| accountant.record_snapshot_block(blk),
        )?;
    }
    Ok(())
}

/// Validates a snapshot deadlist tree and records its blocks exclusively.
fn verify_snapshot_deadlist(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    snap: &snapfs_core::SnapshotSlot,
    ub_txg: Txg,
    accountant: &mut BlockAccountant,
) -> Result<(), ToolsError> {
    walk_aux_tree(
        dev,
        cache,
        layout,
        &snap.deadlist_bp,
        ObjectType::Deadlist,
        ub_txg,
        &mut |blk| accountant.record_deadlist(blk),
    )
}

/// Opens `image_path` strictly read-only and performs full structural,
/// checksum, canonical-height, link-count, reachability, and block-conservation
/// verification across the entire image.
pub fn verify_image(
    image_path: impl AsRef<Path>,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ToolsError> {
    let image_path = image_path.as_ref();
    let mut dev = FileBlockDev::open_read_only(image_path)?;
    let (ub, layout, primary_ub_valid, mirror_ub_valid) =
        scan_uberblock_rings(&mut dev, opts.expected_log_blocks)?;
    let mut cache = BlockCache::new(opts.cache_capacity)
        .map_err(|e| ToolsError::Cli(format!("invalid cache capacity: {e}")))?;

    let mut accountant = BlockAccountant::new();
    let objset = ObjSet::open(&ub.root_bp, &mut dev, &mut cache, &layout)?;
    let objset_logical_digest = objset.root().logical_blake3()?;
    if !ub.root_bp.is_hole() {
        accountant.record_dataset(ub.root_bp.offset_blocks, "ObjSetRoot".to_string())?;
    }

    // Verify meta-dnode tree structure, checksums, canonical height, and used_blocks.
    verify_object_tree(
        &mut dev,
        &mut cache,
        &layout,
        ObjectId::META_DNODE,
        objset.meta_dnode(),
        ub.txg,
        "meta_dnode",
        &mut |blk, owner| accountant.record_dataset(blk, owner),
    )?;

    let live_ids = collect_live_object_ids(&mut dev, &mut cache, &layout, objset.meta_dnode())?;

    // Resolve and walk the entire reachable namespace from root_dir_id.
    let root_id = objset.root_dir_id();
    if root_id.is_meta_dnode() {
        return Err(ToolsError::InvalidObject {
            id: root_id,
            reason: "ObjSetRoot root_dir_id is META_DNODE (0)".to_string(),
        });
    }
    let root_dnode = objset.get_dnode(root_id, &mut dev, &mut cache, &layout)?;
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

    let mut walk = WalkCtx {
        dev: &mut dev,
        cache: &mut cache,
        layout,
        objset: &objset,
        max_birth_txg: ub.txg,
        visited: BTreeSet::new(),
        accountant: &mut accountant,
        files: 0,
        dirs: 0,
        symlinks: 0,
        total_bytes: 0,
        tree_digest: TreeDigest::new(),
    };
    walk.walk_dir(root_handle, b"/")?;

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

    let files = walk.files;
    let dirs = walk.dirs;
    let symlinks = walk.symlinks;
    let total_bytes = walk.total_bytes;
    let logical_digest = walk.tree_digest.finalize();

    // Verify all active snapshot trees first (allowing CoW sharing with the active
    // dataset and across snapshots), then verify all deadlists exclusively.
    for snap in ub.active_snapshots() {
        verify_snapshot_blocks(&mut dev, &mut cache, &layout, snap, &mut accountant)?;
    }
    for snap in ub.active_snapshots() {
        verify_snapshot_deadlist(&mut dev, &mut cache, &layout, snap, ub.txg, &mut accountant)?;
    }

    // Verify alloc_tree blocks and load free extents.
    let allocator = PoolAllocator::load_from_disk(&layout, ub.alloc_tree_bp, &mut dev)?;
    walk_aux_tree(
        &mut dev,
        &mut cache,
        &layout,
        &ub.alloc_tree_bp,
        ObjectType::AllocTree,
        ub.txg,
        &mut |blk| accountant.record_alloc_tree(blk),
    )?;

    let used_blocks = accountant.verify_conservation(&layout, &allocator)?;
    let free_blocks = allocator.on_disk_free_blocks();

    Ok(VerifyReport {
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
        files,
        dirs,
        symlinks,
        total_bytes,
        logical_digest,
        objset_logical_digest,
        primary_ub_valid,
        mirror_ub_valid,
    })
}

/// Runs [`verify_image`] and additionally verifies exact structural, content,
/// mode, and raw symlink-target equivalence against host directory `src_dir`.
///
/// Uses `std::fs::symlink_metadata` strictly so host symlinks are never followed.
pub fn compare_image_to_dir(
    image_path: impl AsRef<Path>,
    src_dir: impl AsRef<Path>,
    opts: &VerifyOptions,
) -> Result<VerifyReport, ToolsError> {
    let image_path = image_path.as_ref();
    let src_dir = src_dir.as_ref();
    let report = verify_image(image_path, opts)?;

    let host_root_meta = fs::metadata(src_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ToolsError::NotADirectory(src_dir.to_path_buf())
        } else {
            ToolsError::Io(err)
        }
    })?;
    if !host_root_meta.is_dir() {
        return Err(ToolsError::NotADirectory(src_dir.to_path_buf()));
    }

    let mut dev = FileBlockDev::open_read_only(image_path)?;
    let (ub, layout, _, _) = scan_uberblock_rings(&mut dev, opts.expected_log_blocks)?;
    let mut cache = BlockCache::new(opts.cache_capacity)
        .map_err(|e| ToolsError::Cli(format!("invalid cache capacity: {e}")))?;
    let objset = ObjSet::open(&ub.root_bp, &mut dev, &mut cache, &layout)?;
    let root_id = objset.root_dir_id();
    let root_dnode = objset.get_dnode(root_id, &mut dev, &mut cache, &layout)?;
    let root_handle = ObjHandle::new(root_id, root_dnode.generation);

    compare_dir_recursive(
        &mut dev,
        &mut cache,
        &layout,
        &objset,
        root_handle,
        src_dir,
        &host_root_meta,
        b"/",
    )?;

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn compare_dir_recursive(
    dev: &mut FileBlockDev,
    cache: &mut BlockCache,
    layout: &PoolLayout,
    objset: &ObjSet,
    img_dir: ObjHandle,
    host_dir: &Path,
    host_meta: &fs::Metadata,
    rel_path: &[u8],
) -> Result<(), ToolsError> {
    let path_str = String::from_utf8_lossy(rel_path).into_owned();
    let img_dnode = objset.get_dnode_checked(img_dir, dev, cache, layout)?;
    let expected_mode = canonical_mode(host_meta, ObjectType::Directory);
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
        img_dir.id,
        &img_dnode,
        MAX_VERIFY_DIR_BYTES,
    )?;
    let img_entries = dir::decode_dir_entries(&img_bytes)?;

    let mut host_entries: Vec<(Vec<u8>, PathBuf, fs::Metadata)> = Vec::new();
    for res in fs::read_dir(host_dir)? {
        let entry = res?;
        let child_path = entry.path();
        let name_bytes = os_str_bytes(entry.file_name().as_os_str());
        dir::validate_entry_name(&name_bytes).map_err(|reason| ToolsError::InvalidEntryName {
            path: child_path.clone(),
            reason,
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

    for (img_ent, (host_name, host_path, child_meta)) in img_entries.iter().zip(host_entries.iter())
    {
        let mut child_rel = Vec::with_capacity(rel_path.len() + 1 + host_name.len());
        child_rel.extend_from_slice(rel_path);
        if rel_path != b"/" {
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
            compare_dir_recursive(
                dev,
                cache,
                layout,
                objset,
                img_ent.handle,
                host_path,
                child_meta,
                &child_rel,
            )?;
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
    let mut host_file = File::open(host_path)?;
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
                Err(e) => return Err(ToolsError::Io(e)),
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

        acc.record_dataset(b_ds, "file:/a".to_string()).unwrap();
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
}
