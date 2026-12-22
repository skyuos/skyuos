//! Fixed hold, snapshot-deletion, revocation, and overlapping-drain test suite (`FS32`).
//!
//! Milestone M1 gate covering `docs/skyuos-design.md` §§6.2, 6.3, and 9 against
//! `snapfs-core` + `SimBlockDev` (Rule 2 `Pool::delete_snapshot`,
//! `Pool::release_hold`, `send_full`, `recv_bytes`, `drain_deferred_tracker`,
//! and `Pool::open` run directly at the `Pool` level; ordinary `commit_txg`
//! under active holds and `enforce_hold_reserve`/`reclaim_for_allocation`/
//! `prepare_write` route through a shadow `PoolAllocator` pending `FS22` #104):
//!
//! 1. Older send hold against Rule 2 snapshot deletion (`90 -> 95 -> 100 -> 105 -> 106`),
//!    including a lower-bound witness born at TXG 97 (must not enter `H_95`),
//!    a 32-slot uberblock ring wrap with subsequent overwrites/drains,
//!    fresh-cache `send_full` verification (plus `recv_bytes` round-trip) from the
//!    held root `BlkPtr`, and clean drain on hold release.
//! 2. Older send hold against middle snapshot deletion (`s85`, `H_95`, `s100`, `s110`),
//!    verifying Rule 2 predecessor merge into `Deadlist[s85]`, hold pinning in
//!    `HeldForSend[H_95]`, untouched `s110`, and verified `send_full`.
//! 3. Two-hold revocation (`hold_reserve_blocks` + `AllocatorPressure` + `prepare_write`):
//!    strictly oldest-to-newest order (`H1` before `H2`), empty-older-hold loop,
//!    wire-compatible 32-byte `SnapRevoke` encoding, non-durable `DeferredFree`
//!    safety, and leaving blocks still matching `H2` pinned without premature reuse.
//! 4. Overlapping hold release (both orders: `H1` first with the §6.2 Draft v5
//!    `H3` skip-forward check, and `H2` first verifying demotion into `H1`),
//!    `send_full` verification on whichever hold remains, and zero-leak drain.
//! 5. Continuous 10-generation chain of overlapping holds verifying prompt drain
//!    (no starvation/permanent pinning), plus `SimBlockDev::crash_power_loss()`
//!    with an uncommitted pending write dropping volatile holds with
//!    `SnapRevokeReason::Restart` and recovering 100% of `on_disk_free` blocks.
//! 6. Lag-one steady-state chain keeping two holds (`H_k` and `H_{k+1}`)
//!    simultaneously active at every overwrite, asserting constant-bounded
//!    `retained_blocks()` and draining to `0` at the end.
//! 7. Post-delete `SendHoldTable::enforce_hold_reserve` catching reserve overflow
//!    caused by newly held Rule 2 blocks (single-hold and two-hold cases,
//!    reconciling the `FS16` handoff note).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use snapfs_core::{
    decode_stream, recv_bytes, send_full, AllocRequirement, BlkPtr, BlockCache, BlockId, BlockIo,
    BlockIoError, EncodedStreamSink, NoHoldHook, ObjectId, ObjectType, Pool, PoolAllocator,
    PoolLayout, RecvOptions, ReleaseTracker, SendHoldTable, SnapRevoke, SnapRevokeReason,
    StreamRecord, Txg, TxgCommitResult, BLOCK_SIZE, DEFAULT_LOG_BLOCKS, MAX_SEND_HOLDS,
    SNAP_REVOKE_LEN, SNAP_REVOKE_TAG, UBERBLOCK_RING_SLOTS,
};
use snapfs_sim::SimBlockDev;

const LINEAGE_ID: [u8; 16] = [
    0x32, 0xF5, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
];

fn test_layout(data_blocks: u64) -> PoolLayout {
    let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
    PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid pool layout")
}

/// Deterministic non-zero, incompressible-ish 4 KiB block pattern keyed by
/// `(seed, tag)`.
fn pattern_block(seed: u8, tag: u8) -> Box<[u8; BLOCK_SIZE]> {
    let mut buf = Box::new([0u8; BLOCK_SIZE]);
    for (i, b) in buf.iter_mut().enumerate() {
        let mix = (i as u32)
            .wrapping_mul(37)
            .wrapping_add((seed as u32).wrapping_mul(131))
            .wrapping_add((tag as u32).wrapping_mul(17));
        *b = ((mix ^ (mix >> 8)) as u8).max(1);
    }
    buf
}

/// Wrapper around `BlockIo` that panics if `send_full` ever attempts to read
/// the primary/mirror uberblock rings or the intent log.
struct RingGuardIo<'a, D: BlockIo> {
    inner: &'a mut D,
    layout: PoolLayout,
}

impl<'a, D: BlockIo> RingGuardIo<'a, D> {
    fn new(inner: &'a mut D, layout: PoolLayout) -> Self {
        Self { inner, layout }
    }
}

impl<D: BlockIo> BlockIo for RingGuardIo<'_, D> {
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    fn read_blocks(&mut self, start_block: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        assert!(
            buf.len().is_multiple_of(BLOCK_SIZE),
            "unaligned read length {}",
            buf.len()
        );
        let count = (buf.len() / BLOCK_SIZE) as u64;
        for offset in 0..count {
            let blk = start_block.get() + offset;
            assert!(
                blk >= self.layout.data_start().get() && blk < self.layout.data_end().get(),
                "send_full read outside data region: block {blk} not in [{}, {})",
                self.layout.data_start().get(),
                self.layout.data_end().get()
            );
        }
        self.inner.read_blocks(start_block, buf)
    }

    fn write_blocks(&mut self, start_block: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        self.inner.write_blocks(start_block, buf)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.inner.flush()
    }
}

/// Asserts exact physical block conservation and `allocatable ⊆ on_disk_free`.
fn assert_block_conservation(pool: &Pool, layout: &PoolLayout) {
    let used = pool.used_blocks();
    let on_disk_free = pool.allocator().on_disk_free_blocks();
    let allocatable = pool.allocator().allocatable_blocks();
    assert!(
        allocatable <= on_disk_free,
        "allocatable {allocatable} exceeded on_disk_free {on_disk_free}"
    );
    assert_eq!(
        used + on_disk_free,
        layout.data_blocks(),
        "block conservation violated: used={used} + on_disk_free={on_disk_free} != data_blocks={}",
        layout.data_blocks()
    );
}

/// Replays any blocks that transitioned to `allocatable` in `shadow` back onto
/// `pool` and asserts exact allocator equality.
fn sync_shadow_alloc(pool: &mut Pool, shadow: &PoolAllocator) {
    let mut to_drain = Vec::new();
    for ext in pool.allocator().on_disk_free_extents() {
        for offset in 0..ext.len_blocks {
            let blk = ext.start_block.checked_add(offset).unwrap();
            if shadow.is_allocatable(blk) && !pool.allocator().is_allocatable(blk) {
                let mut bp = BlkPtr::hole();
                bp.offset_blocks = blk;
                bp.birth_txg = Txg::new(1);
                bp.phys_len_sectors = 8;
                to_drain.push(bp);
            }
        }
    }
    if !to_drain.is_empty() {
        pool.drain_deferred_frees(&to_drain).unwrap();
    }
    assert_eq!(
        pool.allocator(),
        shadow,
        "pool allocator diverged from shadow allocator"
    );
}

/// Routes `TxgCommitResult::freed` through `ReleaseTracker` and
/// `SendHoldTable` using a shadow copy of `pool.allocator()`, matching
/// `Pool::delete_snapshot`'s routing rules (`AllocTree`/`Deadlist` node blocks
/// bypass `HoldHook`; dataset blocks pass through `holds`).
fn route_commit_freed_through_holds(
    pool: &mut Pool,
    tracker: &mut ReleaseTracker,
    holds: &mut SendHoldTable,
    res: &TxgCommitResult,
) {
    if !res.wrote_uberblock || res.freed.is_empty() {
        return;
    }
    let mut shadow = pool.allocator().clone();
    for &bp in &res.freed {
        if bp.is_hole() {
            continue;
        }
        let is_pool_global = bp.obj_type == ObjectType::AllocTree.as_u8()
            || bp.obj_type == ObjectType::Deadlist.as_u8();
        if is_pool_global {
            tracker
                .release_already_marked_with_hook(
                    bp,
                    res.committed_txg,
                    pool.curr_txg(),
                    &mut shadow,
                    &mut NoHoldHook,
                )
                .unwrap();
        } else {
            tracker
                .release_already_marked_with_hook(
                    bp,
                    res.committed_txg,
                    pool.curr_txg(),
                    &mut shadow,
                    holds,
                )
                .unwrap();
        }
    }
    sync_shadow_alloc(pool, &shadow);
}

/// Commits the current open TXG and routes prior-TXG frees through `tracker`
/// and `holds`.
fn commit_with_holds(
    pool: &mut Pool,
    dev: &mut SimBlockDev,
    tracker: &mut ReleaseTracker,
    holds: &mut SendHoldTable,
    ts: u64,
    force: bool,
) -> TxgCommitResult {
    let res = pool.commit_txg(dev, ts, false, force).unwrap();
    route_commit_freed_through_holds(pool, tracker, holds, &res);
    res
}

/// Counts exact dataset blocks in `res.freed` whose `birth_txg <= hold_txg < res.committed_txg`.
fn expected_held_in_commit(res: &TxgCommitResult, hold_txg: Txg) -> usize {
    res.freed
        .iter()
        .filter(|bp| {
            !bp.is_hole()
                && bp.obj_type != ObjectType::AllocTree.as_u8()
                && bp.obj_type != ObjectType::Deadlist.as_u8()
                && bp.birth_txg <= hold_txg
                && hold_txg < res.committed_txg
        })
        .count()
}

/// Advances `pool` with forced no-op commits until `committed_txg == target_txg`,
/// routing and draining frees after every TXG.
fn advance_to_txg(
    pool: &mut Pool,
    dev: &mut SimBlockDev,
    tracker: &mut ReleaseTracker,
    holds: &mut SendHoldTable,
    target_txg: u64,
    ts: &mut u64,
) {
    while pool.committed_txg().get() < target_txg {
        *ts += 10;
        let res = commit_with_holds(pool, dev, tracker, holds, *ts, true);
        pool.drain_deferred_tracker(tracker).unwrap();
        assert!(res.wrote_uberblock);
    }
    assert_eq!(pool.committed_txg(), Txg::new(target_txg));
}

/// Validates a `SnapRevoke` record's exact 32-byte §6.3 wire encoding.
fn assert_snap_revoke_wire(
    revoke: SnapRevoke,
    expected_reason: SnapRevokeReason,
    expected_id: u64,
) {
    assert_eq!(revoke.reason, expected_reason);
    assert_eq!(revoke.hold_id, expected_id);
    let raw = revoke.encode();
    assert_eq!(raw.len(), SNAP_REVOKE_LEN);
    assert_eq!(raw[0], SNAP_REVOKE_TAG);
    assert_eq!(raw[1], expected_reason.as_u8());
    assert_eq!(SnapRevokeReason::from_u8(raw[1]), Some(expected_reason));
    assert!(raw[2..8].iter().all(|&b| b == 0), "reserved [2..8] nonzero");
    assert_eq!(
        u64::from_le_bytes(raw[8..16].try_into().unwrap()),
        expected_id
    );
    assert!(
        raw[16..32].iter().all(|&b| b == 0),
        "reserved [16..32] nonzero"
    );
}

/// Runs `FS24` `send_full` strictly from `root_bp` using a **fresh empty
/// `BlockCache`** and `RingGuardIo`, verifies every `phys_blake3` and
/// `logical_blake3`, decodes the wire stream, verifies every expected object's
/// blocks match byte-for-byte, and returns the encoded wire bytes.
fn verify_send_full_matches(
    dev: &mut SimBlockDev,
    layout: &PoolLayout,
    root_bp: &BlkPtr,
    expected_logical: [u8; 16],
    expected_blocks: &BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>>,
) -> Vec<u8> {
    let mut fresh_cache = BlockCache::new(32).unwrap();
    let mut wire = Vec::new();
    let summary = {
        let mut guarded = RingGuardIo::new(dev, *layout);
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
            wire.extend_from_slice(chunk);
            Ok(())
        });
        send_full(
            &mut guarded,
            &mut fresh_cache,
            layout,
            root_bp,
            LINEAGE_ID,
            &mut sink,
        )
        .expect("send_full must verify every phys_blake3 and succeed from held root")
    };

    assert!(summary.header.base.is_none());
    assert_eq!(summary.header.lineage_id, LINEAGE_ID);
    assert_eq!(summary.header.target_root_phys, root_bp.phys_blake3);
    assert_eq!(summary.header.target_root_logical, expected_logical);
    assert_eq!(summary.sender_txg, root_bp.birth_txg);

    let (decoded_header, records) = decode_stream(&wire).expect("encoded stream must decode");
    assert_eq!(decoded_header, summary.header);

    let mut actual_blocks: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> =
        BTreeMap::new();
    for rec in &records {
        match rec {
            StreamRecord::Object { id, obj_type, .. } => {
                if *obj_type == ObjectType::FileData {
                    actual_blocks.entry(*id).or_default();
                }
            }
            StreamRecord::Write {
                id,
                block_idx,
                data,
            } => {
                actual_blocks
                    .entry(*id)
                    .or_default()
                    .insert(*block_idx, data.clone());
            }
            StreamRecord::End { .. } => {}
            other => panic!("unexpected record in full send stream: {other:?}"),
        }
    }

    assert_eq!(
        actual_blocks.len(),
        expected_blocks.len(),
        "object count mismatch in decoded full send"
    );
    for (oid, exp_map) in expected_blocks {
        let act_map = actual_blocks
            .get(oid)
            .unwrap_or_else(|| panic!("missing object {} in full send", oid.get()));
        assert_eq!(
            act_map.len(),
            exp_map.len(),
            "block count mismatch for object {}",
            oid.get()
        );
        for (blk_idx, exp_data) in exp_map {
            let act_data = act_map
                .get(blk_idx)
                .unwrap_or_else(|| panic!("missing block {blk_idx} for object {}", oid.get()));
            assert_eq!(
                act_data.as_slice(),
                exp_data.as_slice(),
                "content mismatch for object {} block {blk_idx}",
                oid.get()
            );
        }
    }

    wire
}

/// Calls `holds.enforce_hold_reserve` against a shadow clone of
/// `pool.allocator()`, syncs any drained blocks back onto `pool`, and asserts
/// exact allocator equality.
fn enforce_reserve_on_pool(
    pool: &mut Pool,
    holds: &mut SendHoldTable,
    tracker: &mut ReleaseTracker,
    additional_held_blocks: u64,
) -> snapfs_core::RevokeReport {
    let mut shadow = pool.allocator().clone();
    let report = holds
        .enforce_hold_reserve(
            additional_held_blocks,
            pool.curr_txg(),
            tracker,
            &mut shadow,
        )
        .unwrap();
    sync_shadow_alloc(pool, &shadow);
    report
}

/// Calls `holds.reclaim_for_allocation` against a shadow clone of
/// `pool.allocator()`, syncs any drained blocks back onto `pool`, and asserts
/// exact allocator equality.
fn reclaim_for_alloc_on_pool(
    pool: &mut Pool,
    holds: &mut SendHoldTable,
    tracker: &mut ReleaseTracker,
    requirement: AllocRequirement,
) -> snapfs_core::RevokeReport {
    let mut shadow = pool.allocator().clone();
    let report = holds
        .reclaim_for_allocation(requirement, pool.curr_txg(), tracker, &mut shadow)
        .unwrap();
    sync_shadow_alloc(pool, &shadow);
    report
}

/// Calls `holds.prepare_write` against a shadow clone of `pool.allocator()`,
/// syncs any drained blocks back onto `pool`, and asserts exact allocator
/// equality.
fn prepare_write_on_pool(
    pool: &mut Pool,
    holds: &mut SendHoldTable,
    tracker: &mut ReleaseTracker,
    additional_held_blocks: u64,
    requirement: AllocRequirement,
) -> snapfs_core::RevokeReport {
    let mut shadow = pool.allocator().clone();
    let report = holds
        .prepare_write(
            additional_held_blocks,
            requirement,
            pool.curr_txg(),
            tracker,
            &mut shadow,
        )
        .unwrap();
    sync_shadow_alloc(pool, &shadow);
    report
}

#[test]
fn older_hold_against_snapshot_deletion_and_full_send_verifies() {
    // Exact §6.2 / §9 sequence:
    //   TXG 90  -> write original multi-block data (`bp_90`s)
    //   TXG 95  -> commit R_95, place older send hold H_95
    //   TXG 100 -> create user snapshot S_100
    //   TXG 105 -> overwrite data (`bp_90`s enter Deadlist[S_100])
    //   TXG 106 -> delete S_100 (`bp_90`s MUST stay in HeldForSend[H_95])
    //   TXG 107..=142 -> wrap 32-slot uberblock ring with overwrites & drains
    //   send_full(H_95) -> verifies every phys_blake3 & exact pre-overwrite bytes
    //   recv_bytes -> round-trips into fresh destination pool
    //   release_hold(H_95) -> drains all held blocks cleanly with zero leaks
    let layout = test_layout(256);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xA1; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::new();
    let mut ts = 0u64;

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 89, &mut ts);

    // TXG 90: create a 4-block file and a 1-block file.
    let f1 = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 90)
        .unwrap();
    let f2 = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 90)
        .unwrap();
    let mut expected_95: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
    for blk_idx in 0u64..4 {
        let data = pattern_block(0x90, blk_idx as u8);
        pool.write_object_block(
            &mut dev,
            f1,
            blk_idx,
            &data,
            Some((blk_idx + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        expected_95.entry(f1.id).or_default().insert(blk_idx, data);
    }
    let f2_v90 = pattern_block(0x91, 7);
    pool.write_object_block(&mut dev, f2, 0, &f2_v90, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    expected_95.entry(f2.id).or_default().insert(0, f2_v90);

    ts += 10;
    let c90 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c90.committed_txg, Txg::new(90));
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    // Capture physical pointers of original TXG-90 blocks (4 blocks of f1 via
    // indirect/leaf tree + f2's direct root_bp).
    let f2_bp90 = pool.get_dnode_checked(&mut dev, f2).unwrap().root_bp;
    let f1_root_bp90 = pool.get_dnode_checked(&mut dev, f1).unwrap().root_bp;
    assert_eq!(f2_bp90.birth_txg, Txg::new(90));
    assert_eq!(f1_root_bp90.birth_txg, Txg::new(90));
    let mut pinned_blocks = vec![f2_bp90.offset_blocks, f1_root_bp90.offset_blocks];
    // Extract leaf block offsets from f1's level-1 indirect block.
    {
        let mut ind_raw = [0u8; BLOCK_SIZE];
        dev.read_blocks(f1_root_bp90.offset_blocks, &mut ind_raw)
            .unwrap();
        for slot in 0..4 {
            let start = slot * 64;
            let bp = BlkPtr::decode(&ind_raw[start..start + 64].try_into().unwrap()).unwrap();
            assert!(!bp.is_hole());
            assert_eq!(bp.birth_txg, Txg::new(90));
            pinned_blocks.push(bp.offset_blocks);
        }
    }

    // TXG 95: commit R_95 and place send hold H_95 (older than snapshot & deletion).
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 95, &mut ts);
    let ub95 = pool.last_uberblock().unwrap().clone();
    let expected_logical_95 = pool.objset().root().logical_blake3().unwrap();
    let h95 = holds.create_hold(ub95.txg, ub95.root_bp).unwrap();
    assert_eq!(ub95.txg, Txg::new(95));

    // TXG 97: lower-bound witness born AFTER H_95 (must NOT enter H_95 on delete).
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 96, &mut ts);
    let f_after_hold = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 97)
        .unwrap();
    pool.write_object_block(
        &mut dev,
        f_after_hold,
        0,
        &pattern_block(0x97, 9),
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    ts += 10;
    let c97 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c97.committed_txg, Txg::new(97));
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let after_hold_bp97 = pool
        .get_dnode_checked(&mut dev, f_after_hold)
        .unwrap()
        .root_bp;
    assert_eq!(after_hold_bp97.birth_txg, Txg::new(97));

    // TXG 100: create user snapshot S_100.
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 100, &mut ts);
    pool.create_snapshot("s100").unwrap();
    ts += 10;
    let c101 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c101.committed_txg, Txg::new(101));
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    // TXG 105: overwrite all blocks of f1, f2, and f_after_hold -> all enter Deadlist[s100].
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 104, &mut ts);
    for blk_idx in 0u64..4 {
        let new_data = pattern_block(0xA5, blk_idx as u8);
        pool.write_object_block(&mut dev, f1, blk_idx, &new_data, None, false)
            .unwrap();
    }
    pool.write_object_block(
        &mut dev,
        f2,
        0,
        &pattern_block(0xA6, 7),
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    pool.write_object_block(
        &mut dev,
        f_after_hold,
        0,
        &pattern_block(0xA7, 9),
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    ts += 10;
    let c105 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c105.committed_txg, Txg::new(105));
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let dl100 = pool.read_snapshot_deadlist("s100", &mut dev).unwrap();
    for blk in &pinned_blocks {
        assert!(
            dl100.iter().any(|bp| bp.offset_blocks == *blk),
            "expected TXG-90 block {} in Deadlist[s100]",
            blk.get()
        );
    }
    assert!(dl100
        .iter()
        .any(|bp| bp.offset_blocks == after_hold_bp97.offset_blocks));

    // TXG 106: delete S_100 while H_95 is active (Rule 2).
    let pre_del_h95 = holds.hold_retained_blocks(h95).unwrap();
    ts += 10;
    let del = pool
        .delete_snapshot("s100", &mut dev, ts, &mut tracker, &mut holds)
        .unwrap();
    assert_eq!(del.deleting_txg, Txg::new(106));
    assert!(pool.find_snapshot("s100").is_none());
    let expected_rule2_held = dl100
        .iter()
        .chain(del.freed_node_bps.iter())
        .filter(|bp| bp.birth_txg <= Txg::new(95))
        .count();
    assert_eq!(del.held_count, expected_rule2_held);
    assert_eq!(
        holds.hold_retained_blocks(h95).unwrap(),
        pre_del_h95 + expected_rule2_held
    );

    // Every TXG-90 block covered by `90 <= 95 < 106` MUST be in HeldForSend[H_95]
    // (on_disk_free \ allocatable), never in DeferredFree or allocatable.
    for blk in &pinned_blocks {
        assert_eq!(holds.held_in(*blk), Some((h95, Txg::new(106))));
        assert!(pool.allocator().is_on_disk_free(*blk));
        assert!(!pool.allocator().is_allocatable(*blk));
        assert!(!tracker.is_deferred(*blk));
    }
    // Lower-bound witness: TXG-97 block (`97 > 95`) MUST NOT enter H_95; it goes
    // straight to DeferredFree[106] and drains cleanly on drain_deferred_tracker.
    assert!(!holds.is_held(after_hold_bp97.offset_blocks));
    assert_eq!(
        tracker.deferred_txg(after_hold_bp97.offset_blocks),
        Some(Txg::new(106))
    );
    assert!(!pool
        .allocator()
        .is_allocatable(after_hold_bp97.offset_blocks));

    // Drain DeferredFree[106]: drains TXG-97 block, must NOT drain any held TXG-90 block.
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    assert!(pool
        .allocator()
        .is_allocatable(after_hold_bp97.offset_blocks));
    for blk in &pinned_blocks {
        assert!(!pool.allocator().is_allocatable(*blk));
        assert_eq!(holds.held_in(*blk), Some((h95, Txg::new(106))));
    }

    // Drive subsequent overwrites across a full 32-slot uberblock ring wrap
    // (TXG 107..=142) and verify NONE of the pinned blocks are ever reused.
    let target_wrap_txg = 106 + UBERBLOCK_RING_SLOTS + 4;
    for t in 107..=target_wrap_txg {
        let blk_idx = t % 4;
        pool.write_object_block(
            &mut dev,
            f1,
            blk_idx,
            &pattern_block(0xC0, (t & 0xFF) as u8),
            None,
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f2,
            0,
            &pattern_block(0xD0, (t & 0xFF) as u8),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        ts += 10;
        let res = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        assert_eq!(res.committed_txg, Txg::new(t));
        for bp in &res.allocated {
            assert!(
                !pinned_blocks.contains(&bp.offset_blocks),
                "TXG {t} prematurely reused held block {}",
                bp.offset_blocks.get()
            );
        }
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        for blk in &pinned_blocks {
            assert!(!pool.allocator().is_allocatable(*blk));
            assert!(pool.allocator().is_on_disk_free(*blk));
            assert_eq!(holds.held_in(*blk), Some((h95, Txg::new(106))));
        }
        assert_block_conservation(&pool, &layout);
    }

    // Run FS24 send_full strictly from H_95's held root_bp using a fresh cache
    // and RingGuardIo, verifying every phys_blake3 and exact pre-overwrite data.
    let held_root_bp = holds.get_hold(h95).unwrap().root_bp();
    let wire = verify_send_full_matches(
        &mut dev,
        &layout,
        &held_root_bp,
        expected_logical_95,
        &expected_95,
    );

    // Also round-trip the sent stream via recv_bytes into a fresh destination pool.
    let mut dst_dev = SimBlockDev::new(layout.total_blocks());
    let mut dst_pool = Pool::new_empty(layout, [0xB2; 32], 32).unwrap();
    let recv_sum = recv_bytes(
        &mut dst_pool,
        &mut dst_dev,
        &wire,
        RecvOptions::full(None, false, 999),
    )
    .unwrap();
    assert_eq!(recv_sum.root_logical_blake3, expected_logical_95);
    for (oid, blocks) in &expected_95 {
        let mut read_cache = BlockCache::new(16).unwrap();
        let dnode = dst_pool
            .objset()
            .get_dnode(*oid, &mut dst_dev, &mut read_cache, &layout)
            .unwrap();
        let h = snapfs_core::ObjHandle {
            id: *oid,
            generation: dnode.generation,
        };
        for (blk_idx, exp_data) in blocks {
            let mut got = [0u8; BLOCK_SIZE];
            dst_pool
                .read_object_block(&mut dst_dev, h, *blk_idx, &mut got)
                .unwrap();
            assert_eq!(&got, exp_data.as_slice());
        }
    }

    // Now release H_95: every held block drains immediately to allocatable.
    let summary = pool.release_hold(&mut holds, h95, &mut tracker).unwrap();
    assert_eq!(summary.hold_id, h95);
    assert_eq!(summary.drained_immediately, summary.released_blocks);
    assert_eq!(summary.deferred, 0);
    assert_eq!(summary.demoted_to_hold, 0);
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    for blk in &pinned_blocks {
        assert!(pool.allocator().is_allocatable(*blk));
        assert!(!holds.is_held(*blk));
    }
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);

    // Final commit + reopen preserves exact block conservation.
    ts += 10;
    let c_final = pool.commit_txg(&mut dev, ts, false, true).unwrap();
    tracker.enqueue_commit_result(&c_final, &layout).unwrap();
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let reopened = Pool::open(&mut dev, layout, None, 32)
        .unwrap()
        .expect("reopen valid uberblock");
    assert_eq!(
        reopened.allocator().on_disk_free_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_eq!(
        reopened.allocator().allocatable_blocks(),
        reopened.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&reopened, &layout);
}

#[test]
fn older_hold_against_middle_snapshot_deletion_merges_and_sends() {
    // Multi-snapshot predecessor merge under an older send hold:
    //   TXG 80  -> write file A (born 80)
    //   TXG 85  -> snapshot s85
    //   TXG 90  -> write file B (born 90)
    //   TXG 95  -> hold H_95
    //   TXG 100 -> snapshot s100
    //   TXG 105 -> overwrite A & B -> both enter Deadlist[s100]
    //   TXG 110 -> snapshot s110 (newer surviving snapshot)
    //   TXG 111 -> delete middle s100: A merges into Deadlist[s85],
    //              B enters HeldForSend[H_95], s110 stays untouched.
    let layout = test_layout(256);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xA2; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::new();
    let mut ts = 0u64;

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 79, &mut ts);
    let fa = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 80)
        .unwrap();
    let a_v80 = pattern_block(0x80, 1);
    pool.write_object_block(&mut dev, fa, 0, &a_v80, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let a_bp80 = pool.get_dnode_checked(&mut dev, fa).unwrap().root_bp;
    assert_eq!(a_bp80.birth_txg, Txg::new(80));

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 85, &mut ts);
    pool.create_snapshot("s85").unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 89, &mut ts);
    let fb = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 90)
        .unwrap();
    let b_v90 = pattern_block(0x90, 2);
    pool.write_object_block(&mut dev, fb, 0, &b_v90, Some(BLOCK_SIZE as u64), false)
        .unwrap();
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let b_bp90 = pool.get_dnode_checked(&mut dev, fb).unwrap().root_bp;
    assert_eq!(b_bp90.birth_txg, Txg::new(90));

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 95, &mut ts);
    let ub95 = pool.last_uberblock().unwrap().clone();
    let expected_logical_95 = pool.objset().root().logical_blake3().unwrap();
    let mut expected_95: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
    expected_95.entry(fa.id).or_default().insert(0, a_v80);
    expected_95.entry(fb.id).or_default().insert(0, b_v90);
    let h95 = holds.create_hold(ub95.txg, ub95.root_bp).unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 100, &mut ts);
    pool.create_snapshot("s100").unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 104, &mut ts);
    pool.write_object_block(
        &mut dev,
        fa,
        0,
        &pattern_block(0xA5, 1),
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    pool.write_object_block(
        &mut dev,
        fb,
        0,
        &pattern_block(0xA5, 2),
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 110, &mut ts);
    pool.create_snapshot("s110").unwrap();
    let s110_before = *pool.find_snapshot("s110").unwrap();

    // Delete middle snapshot s100 at TXG 111.
    ts += 10;
    let del = pool
        .delete_snapshot("s100", &mut dev, ts, &mut tracker, &mut holds)
        .unwrap();
    assert_eq!(del.deleting_txg, Txg::new(111));
    assert_eq!(del.predecessor_slot.unwrap().name_str().unwrap(), "s85");
    assert_eq!(pool.find_snapshot("s110"), Some(&s110_before));
    assert!(pool.find_snapshot("s100").is_none());

    // `a_bp80` (80 <= 85) merged into Deadlist[s85] (not in FreeAllocTree / holds).
    let dl85 = pool.read_snapshot_deadlist("s85", &mut dev).unwrap();
    assert!(dl85
        .iter()
        .any(|bp| bp.offset_blocks == a_bp80.offset_blocks));
    assert!(!pool.allocator().is_on_disk_free(a_bp80.offset_blocks));
    assert!(!holds.is_held(a_bp80.offset_blocks));

    // `b_bp90` (85 < 90 <= 95 < 111) released from s100 into HeldForSend[H_95].
    assert_eq!(
        holds.held_in(b_bp90.offset_blocks),
        Some((h95, Txg::new(111)))
    );
    assert!(pool.allocator().is_on_disk_free(b_bp90.offset_blocks));
    assert!(!pool.allocator().is_allocatable(b_bp90.offset_blocks));

    pool.drain_deferred_tracker(&mut tracker).unwrap();
    assert!(!pool.allocator().is_allocatable(b_bp90.offset_blocks));

    // Full send from H_95 verifies both A (merged into s85) and B (held in H_95).
    verify_send_full_matches(
        &mut dev,
        &layout,
        &ub95.root_bp,
        expected_logical_95,
        &expected_95,
    );

    // Releasing H_95 drains B cleanly while A stays pinned by s85.
    let summary = pool.release_hold(&mut holds, h95, &mut tracker).unwrap();
    assert_eq!(summary.drained_immediately, summary.released_blocks);
    assert!(pool.allocator().is_allocatable(b_bp90.offset_blocks));
    assert!(!pool.allocator().is_on_disk_free(a_bp80.offset_blocks));
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_block_conservation(&pool, &layout);
}

#[test]
fn two_hold_revocation_reserve_and_allocator_pressure() {
    // Subcase A: ReserveExceeded with two populated holds (H1 oldest, H2 newer).
    // Revoking H1 alone satisfies reserve -> H2 stays pinned & readable via send_full.
    let layout = test_layout(128);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xB1; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::new();
    let mut ts = 0u64;

    // TXG 1: create f_old (3 blocks) and f_mid (3 blocks), both born at TXG 1.
    let f_old = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let f_mid = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_old,
            i,
            &pattern_block(0x11, i as u8),
            Some((i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f_mid,
            i,
            &pattern_block(0x22, i as u8),
            Some((i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    // TXG 2: create oldest hold H1 pinning R_2.
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 2, &mut ts);
    let ub2 = pool.last_uberblock().unwrap().clone();
    let h1 = holds.create_hold(ub2.txg, ub2.root_bp).unwrap();

    // TXG 3: overwrite f_old -> those blocks enter HeldForSend[H1] (freeing_txg = 3).
    // Rewrite f_mid blocks with new data born at TXG 3 too.
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_old,
            i,
            &pattern_block(0x33, i as u8),
            None,
            false,
        )
        .unwrap();
    }
    ts += 10;
    let c3 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c3.committed_txg, Txg::new(3));
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let h1_retained_before = holds.hold_retained_blocks(h1).unwrap();
    assert_eq!(h1_retained_before, expected_held_in_commit(&c3, ub2.txg));
    assert!(h1_retained_before >= 3);

    // TXG 4: create newer hold H2 pinning R_4.
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 4, &mut ts);
    let ub4 = pool.last_uberblock().unwrap().clone();
    let expected_logical_4 = pool.objset().root().logical_blake3().unwrap();
    let mut expected_4: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
    for i in 0u64..3 {
        expected_4
            .entry(f_old.id)
            .or_default()
            .insert(i, pattern_block(0x33, i as u8));
        expected_4
            .entry(f_mid.id)
            .or_default()
            .insert(i, pattern_block(0x22, i as u8));
    }
    let h2 = holds.create_hold(ub4.txg, ub4.root_bp).unwrap();
    assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

    // TXG 5: overwrite f_old (born 3) and f_mid (born 1) -> both enter H2 (freeing_txg = 5).
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_old,
            i,
            &pattern_block(0x55, i as u8),
            None,
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f_mid,
            i,
            &pattern_block(0x66, i as u8),
            None,
            false,
        )
        .unwrap();
    }
    ts += 10;
    let c5 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c5.committed_txg, Txg::new(5));
    // Intentionally drain TXG 5 first so H1 & H2 revocations drain immediately.
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let h2_retained_before = holds.hold_retained_blocks(h2).unwrap();
    assert_eq!(h2_retained_before, expected_held_in_commit(&c5, ub4.txg));
    assert!(h2_retained_before >= 6);
    assert_eq!(
        holds.retained_blocks(),
        h1_retained_before + h2_retained_before
    );
    let h1_blocks: Vec<_> = holds
        .get_hold(h1)
        .unwrap()
        .held_blocks()
        .iter()
        .map(|(bp, _)| bp.offset_blocks)
        .collect();
    let h2_blocks: Vec<_> = holds
        .get_hold(h2)
        .unwrap()
        .held_blocks()
        .iter()
        .map(|(bp, _)| bp.offset_blocks)
        .collect();

    // Set reserve cap equal to H2's retained blocks so revoking H1 alone satisfies it.
    holds.set_hold_reserve_blocks(h2_retained_before as u64);
    assert!(holds.would_exceed_reserve(0, pool.allocator()));

    let rep1 = enforce_reserve_on_pool(&mut pool, &mut holds, &mut tracker, 0);
    assert!(rep1.satisfied);
    assert_eq!(rep1.revoked_count(), 1);
    assert_snap_revoke_wire(rep1.revocations[0], SnapRevokeReason::ReserveExceeded, h1);
    assert_eq!(rep1.drained_immediately(), h1_retained_before);
    assert_eq!(rep1.deferred(), 0);
    assert!(holds.get_hold(h1).is_none());
    assert_eq!(holds.hold_retained_blocks(h2), Some(h2_retained_before));
    for blk in &h1_blocks {
        assert!(pool.allocator().is_allocatable(*blk));
    }
    for blk in &h2_blocks {
        assert!(!pool.allocator().is_allocatable(*blk));
        assert!(pool.allocator().is_on_disk_free(*blk));
    }

    // Second enforce check is a no-op (no double-revoke).
    let noop = enforce_reserve_on_pool(&mut pool, &mut holds, &mut tracker, 0);
    assert!(noop.is_empty());
    assert!(noop.satisfied);

    // H2's held root still passes full send verification!
    verify_send_full_matches(
        &mut dev,
        &layout,
        &ub4.root_bp,
        expected_logical_4,
        &expected_4,
    );

    // Exceeding reserve further revokes H2 cleanly.
    let rep2 = enforce_reserve_on_pool(&mut pool, &mut holds, &mut tracker, 1);
    assert!(rep2.satisfied);
    assert_eq!(rep2.revoked_count(), 1);
    assert_snap_revoke_wire(rep2.revocations[0], SnapRevokeReason::ReserveExceeded, h2);
    assert_eq!(rep2.drained_immediately(), h2_retained_before);
    assert!(holds.is_empty());
    for blk in &h2_blocks {
        assert!(pool.allocator().is_allocatable(*blk));
    }
    assert_block_conservation(&pool, &layout);

    // Subcase B: Empty older hold + prepare_write switching ReserveExceeded -> AllocatorPressure,
    // plus non-durable DeferredFree safety under AllocatorPressure.
    let ub5 = pool.last_uberblock().unwrap().clone();
    let h3 = holds.create_hold(ub5.txg, ub5.root_bp).unwrap();
    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 6, &mut ts);
    let ub6 = pool.last_uberblock().unwrap().clone();
    let h4 = holds.create_hold(ub6.txg, ub6.root_bp).unwrap();

    // TXG 7: overwrite f_old & f_mid (both born at 5 <= 6 < 7) -> all land in H4; H3 stays EMPTY.
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_old,
            i,
            &pattern_block(0x77, i as u8),
            None,
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f_mid,
            i,
            &pattern_block(0x88, i as u8),
            None,
            false,
        )
        .unwrap();
    }
    ts += 10;
    let c7 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    assert_eq!(c7.committed_txg, Txg::new(7));
    assert_eq!(holds.hold_retained_blocks(h3), Some(0));
    let h4_count = holds.hold_retained_blocks(h4).unwrap();
    assert_eq!(h4_count, expected_held_in_commit(&c7, ub6.txg));
    assert!(h4_count >= 6);

    // Before draining TXG 7 (durable_txg == 6 < 7): AllocatorPressure revokes
    // H3 then H4, moves H4's blocks to DeferredFree[7] (NOT allocatable!), and
    // returns `satisfied = false` without premature reuse.
    holds.set_hold_reserve_blocks(1000);
    let h4_blocks: Vec<_> = holds
        .get_hold(h4)
        .unwrap()
        .held_blocks()
        .iter()
        .map(|(bp, _)| bp.offset_blocks)
        .collect();
    let need_more = pool.allocator().allocatable_blocks() + 1;
    let press_rep = reclaim_for_alloc_on_pool(
        &mut pool,
        &mut holds,
        &mut tracker,
        AllocRequirement::Blocks(need_more),
    );
    assert!(!press_rep.satisfied);
    assert_eq!(press_rep.revoked_count(), 2);
    assert_snap_revoke_wire(
        press_rep.revocations[0],
        SnapRevokeReason::AllocatorPressure,
        h3,
    );
    assert_snap_revoke_wire(
        press_rep.revocations[1],
        SnapRevokeReason::AllocatorPressure,
        h4,
    );
    assert_eq!(press_rep.deferred(), h4_count);
    assert_eq!(press_rep.drained_immediately(), 0);
    for blk in &h4_blocks {
        assert!(!pool.allocator().is_allocatable(*blk));
        assert_eq!(tracker.deferred_txg(*blk), Some(Txg::new(7)));
    }
    // Now drain TXG 7 -> everything returns cleanly to allocatable.
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    for blk in &h4_blocks {
        assert!(pool.allocator().is_allocatable(*blk));
    }

    // Subcase C: prepare_write switches reason from ReserveExceeded (H5) to AllocatorPressure (H6).
    let ub7 = pool.last_uberblock().unwrap().clone();
    let h5 = holds.create_hold(ub7.txg, ub7.root_bp).unwrap();
    // TXG 8: overwrite f_old -> H5 retains >= 3 blocks.
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_old,
            i,
            &pattern_block(0x99, i as u8),
            None,
            false,
        )
        .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let h5_count = holds.hold_retained_blocks(h5).unwrap();

    let ub8 = pool.last_uberblock().unwrap().clone();
    let h6 = holds.create_hold(ub8.txg, ub8.root_bp).unwrap();
    // TXG 9: overwrite f_mid -> H6 retains >= 3 blocks.
    for i in 0u64..3 {
        pool.write_object_block(
            &mut dev,
            f_mid,
            i,
            &pattern_block(0xAA, i as u8),
            None,
            false,
        )
        .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let h6_count = holds.hold_retained_blocks(h6).unwrap();

    holds.set_hold_reserve_blocks(h6_count as u64);
    let target_avail = pool.allocator().allocatable_blocks() + (h5_count as u64) + 1;
    let pw = prepare_write_on_pool(
        &mut pool,
        &mut holds,
        &mut tracker,
        0,
        AllocRequirement::Blocks(target_avail),
    );
    assert!(pw.satisfied);
    assert_eq!(pw.revoked_count(), 2);
    assert_snap_revoke_wire(pw.revocations[0], SnapRevokeReason::ReserveExceeded, h5);
    assert_snap_revoke_wire(pw.revocations[1], SnapRevokeReason::AllocatorPressure, h6);
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);
}

#[test]
fn overlapping_hold_release_both_orders_and_full_send() {
    // Runs the exact overlapping-hold setup twice:
    //   - Variant A: release H1 first, then verify H2 send_full, create H3 at
    //     TXG 6 (>= freeing_txg 5), release H2 and verify blocks skip H3 (§6.2
    //     Draft v5 counterexample), then release H3.
    //   - Variant B: release H2 first, verify shared block demotes into H1
    //     while H2-only block drains immediately, verify H1 send_full, then
    //     release H1.
    for release_h1_first in [true, false] {
        let layout = test_layout(128);
        let mut dev = SimBlockDev::new(layout.total_blocks());
        let mut pool = Pool::new_empty(layout, [0xC1; 32], 32).unwrap();
        let mut tracker = ReleaseTracker::new();
        let mut holds = SendHoldTable::new();
        let mut ts = 0u64;

        // TXG 1: create f_h1_only and f_shared (both born TXG 1).
        let f_h1_only = pool
            .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let f_shared = pool
            .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
            .unwrap();
        let h1_only_v1 = pattern_block(0x10, 1);
        let shared_v1 = pattern_block(0x10, 2);
        pool.write_object_block(
            &mut dev,
            f_h1_only,
            0,
            &h1_only_v1,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f_shared,
            0,
            &shared_v1,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        ts += 10;
        commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        let blk_h1_only = pool
            .get_dnode_checked(&mut dev, f_h1_only)
            .unwrap()
            .root_bp
            .offset_blocks;
        let blk_shared = pool
            .get_dnode_checked(&mut dev, f_shared)
            .unwrap()
            .root_bp
            .offset_blocks;

        // TXG 2: create H1 pinning R_2.
        advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 2, &mut ts);
        let ub2 = pool.last_uberblock().unwrap().clone();
        let logical_2 = pool.objset().root().logical_blake3().unwrap();
        let mut expected_2: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> =
            BTreeMap::new();
        expected_2
            .entry(f_h1_only.id)
            .or_default()
            .insert(0, h1_only_v1);
        expected_2
            .entry(f_shared.id)
            .or_default()
            .insert(0, shared_v1.clone());
        let h1 = holds.create_hold(ub2.txg, ub2.root_bp).unwrap();

        // TXG 3: overwrite f_h1_only (lands in H1 with freeing_txg = 3) and
        // create f_h2_only (born TXG 3, outside H1!).
        let h1_only_v3 = pattern_block(0x30, 1);
        pool.write_object_block(
            &mut dev,
            f_h1_only,
            0,
            &h1_only_v3,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        let f_h2_only = pool
            .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 3)
            .unwrap();
        let h2_only_v3 = pattern_block(0x30, 3);
        pool.write_object_block(
            &mut dev,
            f_h2_only,
            0,
            &h2_only_v3,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        ts += 10;
        commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        let blk_h2_only = pool
            .get_dnode_checked(&mut dev, f_h2_only)
            .unwrap()
            .root_bp
            .offset_blocks;
        assert_eq!(holds.held_in(blk_h1_only), Some((h1, Txg::new(3))));

        // TXG 4: create H2 pinning R_4.
        advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 4, &mut ts);
        let ub4 = pool.last_uberblock().unwrap().clone();
        let logical_4 = pool.objset().root().logical_blake3().unwrap();
        let mut expected_4: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> =
            BTreeMap::new();
        expected_4
            .entry(f_h1_only.id)
            .or_default()
            .insert(0, h1_only_v3);
        expected_4
            .entry(f_shared.id)
            .or_default()
            .insert(0, shared_v1);
        expected_4
            .entry(f_h2_only.id)
            .or_default()
            .insert(0, h2_only_v3);
        let h2 = holds.create_hold(ub4.txg, ub4.root_bp).unwrap();

        // TXG 5: overwrite f_shared (born 1, matches H1 & H2 -> newest H2) and
        // f_h2_only (born 3, matches ONLY H2 -> H2).
        pool.write_object_block(
            &mut dev,
            f_shared,
            0,
            &pattern_block(0x50, 2),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        pool.write_object_block(
            &mut dev,
            f_h2_only,
            0,
            &pattern_block(0x50, 3),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        ts += 10;
        commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert_eq!(holds.held_in(blk_h1_only), Some((h1, Txg::new(3))));
        assert_eq!(holds.held_in(blk_shared), Some((h2, Txg::new(5))));
        assert_eq!(holds.held_in(blk_h2_only), Some((h2, Txg::new(5))));

        if release_h1_first {
            // Release H1 first: `blk_h1_only` drains; `blk_shared` & `blk_h2_only` stay in H2.
            let sum_h1 = pool.release_hold(&mut holds, h1, &mut tracker).unwrap();
            assert_eq!(sum_h1.demoted_to_hold, 0);
            assert_eq!(sum_h1.drained_immediately, sum_h1.released_blocks);
            assert!(pool.allocator().is_allocatable(blk_h1_only));
            assert!(!pool.allocator().is_allocatable(blk_shared));
            assert!(!pool.allocator().is_allocatable(blk_h2_only));
            assert_eq!(holds.held_in(blk_shared), Some((h2, Txg::new(5))));
            assert_eq!(holds.held_in(blk_h2_only), Some((h2, Txg::new(5))));

            verify_send_full_matches(&mut dev, &layout, &ub4.root_bp, logical_4, &expected_4);

            // Draft v5 §6.2 counterexample: create H3 at TXG 6 (>= freeing_txg 5).
            // Releasing H2 MUST skip H3 and drain immediately!
            advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 6, &mut ts);
            let ub6 = pool.last_uberblock().unwrap().clone();
            let h3 = holds.create_hold(ub6.txg, ub6.root_bp).unwrap();
            let sum_h2 = pool.release_hold(&mut holds, h2, &mut tracker).unwrap();
            assert_eq!(sum_h2.demoted_to_hold, 0);
            assert_eq!(sum_h2.drained_immediately, sum_h2.released_blocks);
            assert!(pool.allocator().is_allocatable(blk_shared));
            assert!(pool.allocator().is_allocatable(blk_h2_only));
            assert_eq!(holds.hold_retained_blocks(h3), Some(0));

            pool.release_hold(&mut holds, h3, &mut tracker).unwrap();
        } else {
            // Release H2 first: `blk_shared` demotes into H1 (retaining freeing_txg = 5);
            // `blk_h2_only` drains immediately; `blk_h1_only` stays pinned in H1.
            let (expected_demoted, expected_drained) =
                holds.get_hold(h2).unwrap().held_blocks().iter().fold(
                    (0usize, 0usize),
                    |(dem, drn), (bp, freeing_txg)| {
                        if bp.birth_txg <= ub2.txg && ub2.txg < *freeing_txg {
                            (dem + 1, drn)
                        } else {
                            (dem, drn + 1)
                        }
                    },
                );
            let sum_h2 = pool.release_hold(&mut holds, h2, &mut tracker).unwrap();
            assert_eq!(sum_h2.demoted_to_hold, expected_demoted);
            assert_eq!(sum_h2.drained_immediately, expected_drained);
            assert_eq!(expected_demoted + expected_drained, sum_h2.released_blocks);
            assert!(expected_demoted >= 1);
            assert!(expected_drained >= 1);
            assert_eq!(holds.held_in(blk_shared), Some((h1, Txg::new(5))));
            assert_eq!(holds.held_in(blk_h1_only), Some((h1, Txg::new(3))));
            assert!(!pool.allocator().is_allocatable(blk_shared));
            assert!(!pool.allocator().is_allocatable(blk_h1_only));
            assert!(pool.allocator().is_allocatable(blk_h2_only));

            verify_send_full_matches(&mut dev, &layout, &ub2.root_bp, logical_2, &expected_2);

            let sum_h1 = pool.release_hold(&mut holds, h1, &mut tracker).unwrap();
            assert_eq!(sum_h1.demoted_to_hold, 0);
            assert_eq!(sum_h1.drained_immediately, sum_h1.released_blocks);
            assert!(pool.allocator().is_allocatable(blk_shared));
            assert!(pool.allocator().is_allocatable(blk_h1_only));
        }

        assert!(holds.is_empty());
        assert!(tracker.is_empty());
        assert_eq!(
            pool.allocator().allocatable_blocks(),
            pool.allocator().on_disk_free_blocks()
        );
        assert_block_conservation(&pool, &layout);
    }
}

#[test]
fn drain_under_chain_of_overlapping_holds_and_crash_restart() {
    // Part A: 10-generation chain of overlapping holds (H_0 -> ow -> H_1 ->
    // release H_0 -> drain -> ow -> H_2 -> release H_1 -> drain -> ...).
    let layout = test_layout(192);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xD1; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::new();
    let mut ts = 0u64;

    let file = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    for i in 0u64..2 {
        pool.write_object_block(
            &mut dev,
            file,
            i,
            &pattern_block(0x01, i as u8),
            Some((i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let mut cur_ub = pool.last_uberblock().unwrap().clone();
    let mut cur_logical = pool.objset().root().logical_blake3().unwrap();
    let mut cur_expected: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> =
        BTreeMap::new();
    for i in 0u64..2 {
        cur_expected
            .entry(file.id)
            .or_default()
            .insert(i, pattern_block(0x01, i as u8));
    }
    let mut cur_hold = holds.create_hold(cur_ub.txg, cur_ub.root_bp).unwrap();

    for gen in 1u8..=10 {
        let mut next_expected: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> =
            BTreeMap::new();
        for i in 0u64..2 {
            let data = pattern_block(gen.wrapping_add(1), i as u8);
            pool.write_object_block(&mut dev, file, i, &data, None, false)
                .unwrap();
            next_expected.entry(file.id).or_default().insert(i, data);
        }
        ts += 10;
        let c = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        pool.drain_deferred_tracker(&mut tracker).unwrap();
        assert_eq!(
            holds.retained_blocks(),
            expected_held_in_commit(&c, cur_ub.txg)
        );
        assert!(holds.retained_blocks() >= 2);

        // Create overlapping next hold H_{gen} before releasing H_{gen-1}.
        let next_ub = c.uberblock.unwrap();
        let next_logical = pool.objset().root().logical_blake3().unwrap();
        let next_hold = holds.create_hold(next_ub.txg, next_ub.root_bp).unwrap();
        assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

        // Release H_{gen-1}: every block pinned by it MUST drain immediately
        // instead of jumping forward into H_{gen}!
        let rel = pool
            .release_hold(&mut holds, cur_hold, &mut tracker)
            .unwrap();
        assert_eq!(rel.demoted_to_hold, 0);
        assert_eq!(rel.drained_immediately, rel.released_blocks);
        assert_eq!(holds.retained_blocks(), 0);
        assert_eq!(
            pool.allocator().allocatable_blocks(),
            pool.allocator().on_disk_free_blocks()
        );

        // Verify the surviving hold still streams intact.
        verify_send_full_matches(
            &mut dev,
            &layout,
            &next_ub.root_bp,
            next_logical,
            &next_expected,
        );

        cur_hold = next_hold;
        cur_ub = next_ub;
        cur_logical = next_logical;
        cur_expected = next_expected;
        assert_block_conservation(&pool, &layout);
    }
    // Final hold verification & release drains everything.
    verify_send_full_matches(
        &mut dev,
        &layout,
        &cur_ub.root_bp,
        cur_logical,
        &cur_expected,
    );
    pool.release_hold(&mut holds, cur_hold, &mut tracker)
        .unwrap();
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);

    // Part B: Power-loss crash with an uncommitted/unflushed TXG pending drops
    // volatile holds and unflushed writes, recovering 100% of `on_disk_free`
    // blocks into `allocatable` (exact conservation).
    let ub_a = pool.last_uberblock().unwrap().clone();
    let ha = holds.create_hold(ub_a.txg, ub_a.root_bp).unwrap();
    pool.create_snapshot("snap_restart").unwrap();
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    // Record the exact pre-overwrite physical offsets of `file` (indirect + leaves).
    let snap_root_bp = pool.get_dnode_checked(&mut dev, file).unwrap().root_bp;
    let mut pre_snap_blocks = vec![snap_root_bp.offset_blocks];
    {
        let mut ind_raw = [0u8; BLOCK_SIZE];
        dev.read_blocks(snap_root_bp.offset_blocks, &mut ind_raw)
            .unwrap();
        for slot in 0..2 {
            let start = slot * 64;
            let bp = BlkPtr::decode(&ind_raw[start..start + 64].try_into().unwrap()).unwrap();
            assert!(!bp.is_hole());
            pre_snap_blocks.push(bp.offset_blocks);
        }
    }

    // Overwrite file -> old blocks enter Deadlist[snap_restart].
    let mut final_blocks = Vec::new();
    for i in 0u64..2 {
        let data = pattern_block(0xEE, i as u8);
        pool.write_object_block(&mut dev, file, i, &data, None, false)
            .unwrap();
        final_blocks.push(data);
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let dl_restart = pool
        .read_snapshot_deadlist("snap_restart", &mut dev)
        .unwrap();

    // Create second overlapping hold hb, then delete snap_restart (Rule 2 pushes
    // freed blocks into HeldForSend[hb] -> persisted in on_disk_free \ allocatable).
    let ub_b = pool.last_uberblock().unwrap().clone();
    let hb = holds.create_hold(ub_b.txg, ub_b.root_bp).unwrap();
    let pre_del_hb = holds.hold_retained_blocks(hb).unwrap();
    ts += 10;
    let del = pool
        .delete_snapshot("snap_restart", &mut dev, ts, &mut tracker, &mut holds)
        .unwrap();
    let expected_rule2_hb = dl_restart
        .iter()
        .chain(del.freed_node_bps.iter())
        .filter(|bp| bp.birth_txg <= ub_b.txg && ub_b.txg < del.deleting_txg)
        .count();
    assert_eq!(del.held_count, expected_rule2_hb);
    assert_eq!(
        holds.hold_retained_blocks(hb).unwrap(),
        pre_del_hb + expected_rule2_hb
    );
    for blk in &pre_snap_blocks {
        assert_eq!(holds.held_in(*blk), Some((hb, del.deleting_txg)));
    }
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let on_disk_free_before = pool.allocator().on_disk_free_blocks();
    let allocatable_before = pool.allocator().allocatable_blocks();
    assert!(holds.retained_blocks() > 0);
    assert!(allocatable_before < on_disk_free_before);

    // Stage an uncommitted/unflushed TXG write so crash_power_loss() discards
    // real pending device writes alongside dropping volatile holds.
    pool.write_object_block(&mut dev, file, 0, &pattern_block(0xFF, 0xFF), None, false)
        .unwrap();
    dev.crash_power_loss();
    let restart_revokes = holds.drop_all_with_revokes();
    assert_eq!(restart_revokes.len(), 2);
    assert_snap_revoke_wire(restart_revokes[0], SnapRevokeReason::Restart, ha);
    assert_snap_revoke_wire(restart_revokes[1], SnapRevokeReason::Restart, hb);
    assert!(holds.is_empty());

    // Monotonic hold IDs in this table never reset after drop_all_with_revokes.
    let post_id = holds.create_hold(ub_b.txg, ub_b.root_bp).unwrap();
    assert!(post_id > hb);

    // Reopen discards the uncommitted write, drops volatile holds, and recovers
    // 100% of on_disk_free into allocatable with `final_blocks` intact.
    let mut reopened = Pool::open(&mut dev, layout, None, 32)
        .unwrap()
        .expect("reopen after crash");
    assert_eq!(reopened.committed_txg(), del.deleting_txg);
    assert_eq!(
        reopened.allocator().on_disk_free_blocks(),
        on_disk_free_before
    );
    assert_eq!(
        reopened.allocator().allocatable_blocks(),
        reopened.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&reopened, &layout);
    for (i, exp) in final_blocks.iter().enumerate() {
        let mut got = [0u8; BLOCK_SIZE];
        reopened
            .read_object_block(&mut dev, file, i as u64, &mut got)
            .unwrap();
        assert_eq!(&got, exp.as_slice());
    }
}

#[test]
fn drain_under_lag_one_overlapping_two_hold_chain() {
    // Realistic lagging-streamer steady state (P2-2):
    //   Both H_k and H_{k+1} remain simultaneously active at EVERY overwrite!
    //   Loop invariant at iteration start:
    //     - Active holds: [H_k, H_{k+1}] (count == MAX_SEND_HOLDS == 2)
    //     - Overwrite file to G_{k+2} (lands in newest covering hold H_{k+1})
    //     - Verify both H_k (G_k) and H_{k+1} (G_{k+1}) still send_full intact
    //     - Release H_k (drains G_k's blocks immediately, leaves H_{k+1} intact)
    //     - Create H_{k+2} (restores two active holds [H_{k+1}, H_{k+2}])
    //   Asserts retained_blocks() stays strictly bounded by a constant across
    //   all generations and reaches 0 once the final two holds release.
    let layout = test_layout(192);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xD2; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::new();
    let mut ts = 0u64;

    let file = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let gen_expected = |g: u8| -> BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> {
        let mut map: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
        for i in 0u64..2 {
            map.entry(file.id)
                .or_default()
                .insert(i, pattern_block(g.wrapping_add(0x40), i as u8));
        }
        map
    };

    // Generation 0: write G_0, commit, create H_0.
    let mut prev_exp = gen_expected(0);
    for (i, data) in &prev_exp[&file.id] {
        pool.write_object_block(
            &mut dev,
            file,
            *i,
            data,
            Some((*i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    }
    ts += 10;
    let c0 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let mut prev_ub = c0.uberblock.unwrap();
    let mut prev_logical = pool.objset().root().logical_blake3().unwrap();
    let mut prev_hold = holds.create_hold(prev_ub.txg, prev_ub.root_bp).unwrap();

    // Generation 1: overwrite to G_1 (under H_0), commit, create H_1.
    let mut curr_exp = gen_expected(1);
    for (i, data) in &curr_exp[&file.id] {
        pool.write_object_block(&mut dev, file, *i, data, None, false)
            .unwrap();
    }
    ts += 10;
    let c1 = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    let c1_expected_held = expected_held_in_commit(&c1, prev_ub.txg);
    let mut curr_ub = c1.uberblock.unwrap();
    let mut curr_logical = pool.objset().root().logical_blake3().unwrap();
    let mut curr_hold = holds.create_hold(curr_ub.txg, curr_ub.root_bp).unwrap();
    assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

    // Steady-state bound: at most 2 generations' worth of dataset blocks
    // (2 data + 1 indirect + meta-dnode + ObjSetRoot = 5 per gen -> 10 total).
    let steady_state_bound = 10usize;
    let mut observed_prev_held = holds.hold_retained_blocks(prev_hold).unwrap();
    assert_eq!(observed_prev_held, c1_expected_held);

    for g in 2u8..=9 {
        assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

        // Overwrite with BOTH `prev_hold` (H_k) and `curr_hold` (H_{k+1}) active.
        let next_exp = gen_expected(g);
        for (i, data) in &next_exp[&file.id] {
            pool.write_object_block(&mut dev, file, *i, data, None, false)
                .unwrap();
        }
        ts += 10;
        let cg = commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
        pool.drain_deferred_tracker(&mut tracker).unwrap();

        let expected_curr_added = expected_held_in_commit(&cg, curr_ub.txg);
        assert_eq!(
            holds.hold_retained_blocks(prev_hold),
            Some(observed_prev_held)
        );
        assert_eq!(
            holds.hold_retained_blocks(curr_hold),
            Some(expected_curr_added)
        );
        assert!(
            holds.retained_blocks() <= steady_state_bound,
            "gen {g}: retained_blocks {} exceeded steady-state bound {steady_state_bound}",
            holds.retained_blocks()
        );

        // Both active holds must still stream and verify cleanly.
        verify_send_full_matches(&mut dev, &layout, &prev_ub.root_bp, prev_logical, &prev_exp);
        verify_send_full_matches(&mut dev, &layout, &curr_ub.root_bp, curr_logical, &curr_exp);

        // Release oldest H_k: drains H_k's blocks immediately, leaves H_{k+1} pinned.
        let rel = pool
            .release_hold(&mut holds, prev_hold, &mut tracker)
            .unwrap();
        assert_eq!(rel.demoted_to_hold, 0);
        assert_eq!(rel.released_blocks, observed_prev_held);
        assert_eq!(rel.drained_immediately, observed_prev_held);
        assert_eq!(holds.retained_blocks(), expected_curr_added);
        assert_eq!(
            holds.hold_retained_blocks(curr_hold),
            Some(expected_curr_added)
        );

        // Create H_{k+2} so two holds remain active entering the next iteration.
        let next_ub = cg.uberblock.unwrap();
        let next_logical = pool.objset().root().logical_blake3().unwrap();
        let next_hold = holds.create_hold(next_ub.txg, next_ub.root_bp).unwrap();
        assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

        prev_hold = curr_hold;
        prev_ub = curr_ub;
        prev_logical = curr_logical;
        prev_exp = curr_exp;
        observed_prev_held = expected_curr_added;

        curr_hold = next_hold;
        curr_ub = next_ub;
        curr_logical = next_logical;
        curr_exp = next_exp;

        assert_block_conservation(&pool, &layout);
    }

    // Drain final two active holds (oldest then newest) and verify zero leaks.
    let rel_prev = pool
        .release_hold(&mut holds, prev_hold, &mut tracker)
        .unwrap();
    assert_eq!(rel_prev.drained_immediately, observed_prev_held);
    assert_eq!(holds.retained_blocks(), 0);
    verify_send_full_matches(&mut dev, &layout, &curr_ub.root_bp, curr_logical, &curr_exp);
    let rel_curr = pool
        .release_hold(&mut holds, curr_hold, &mut tracker)
        .unwrap();
    assert_eq!(rel_curr.released_blocks, 0);
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);
}

#[test]
fn post_delete_hold_reserve_check_catches_rule2_overflow() {
    // Reconciles the FS16 handoff note: Pool::delete_snapshot is generic over
    // H: HoldHook, so callers call SendHoldTable::enforce_hold_reserve after
    // Rule 2 deletion to enforce hold_reserve_blocks on newly held blocks.
    let layout = test_layout(192);
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, [0xE1; 32], 32).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::with_hold_reserve_blocks(4);
    let mut ts = 0u64;

    // Case 1: Single hold H_2 holds 0 blocks before delete, then Rule 2 deletion
    // of s3 moves 6+ blocks into HeldForSend[H_2] -> post-delete reserve check
    // catches overflow and revokes H_2 cleanly.
    let f1 = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let mut expected_2: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
    for i in 0u64..6 {
        let data = pattern_block(0x41, i as u8);
        pool.write_object_block(
            &mut dev,
            f1,
            i,
            &data,
            Some((i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        expected_2.entry(f1.id).or_default().insert(i, data);
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 2, &mut ts);
    let ub2 = pool.last_uberblock().unwrap().clone();
    let logical_2 = pool.objset().root().logical_blake3().unwrap();
    let h2 = holds.create_hold(ub2.txg, ub2.root_bp).unwrap();

    advance_to_txg(&mut pool, &mut dev, &mut tracker, &mut holds, 3, &mut ts);
    pool.create_snapshot("s3").unwrap();

    // Overwrite all 6 blocks -> Deadlist[s3] (H_2 still retains 0 <= 4).
    for i in 0u64..6 {
        pool.write_object_block(&mut dev, f1, i, &pattern_block(0x42, i as u8), None, false)
            .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    assert_eq!(holds.retained_blocks(), 0);
    assert!(!holds.would_exceed_reserve(0, pool.allocator()));

    // Delete s3: Rule 2 moves >= 6 blocks into HeldForSend[H_2] (exceeding cap 4!).
    ts += 10;
    let del = pool
        .delete_snapshot("s3", &mut dev, ts, &mut tracker, &mut holds)
        .unwrap();
    assert!(del.held_count >= 6);
    assert!(holds.retained_blocks() > 4);
    assert!(holds.would_exceed_reserve(0, pool.allocator()));
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    // Held root still verifies before reserve enforcement revokes it.
    verify_send_full_matches(&mut dev, &layout, &ub2.root_bp, logical_2, &expected_2);

    // Post-delete enforce_hold_reserve catches the overflow and revokes H_2.
    let rep = enforce_reserve_on_pool(&mut pool, &mut holds, &mut tracker, 0);
    assert!(rep.satisfied);
    assert_eq!(rep.revoked_count(), 1);
    assert_snap_revoke_wire(rep.revocations[0], SnapRevokeReason::ReserveExceeded, h2);
    assert_eq!(rep.drained_immediately(), rep.released_blocks());
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);

    // Case 2: Two-hold post-delete overflow revokes strictly oldest H_a first
    // and keeps newer H_b (holding Rule 2 blocks) intact and readable.
    let ub_a = pool.last_uberblock().unwrap().clone();
    let ha = holds.create_hold(ub_a.txg, ub_a.root_bp).unwrap();
    for i in 0u64..2 {
        pool.write_object_block(&mut dev, f1, i, &pattern_block(0x51, i as u8), None, false)
            .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    assert!(holds.hold_retained_blocks(ha).unwrap() >= 2);

    // Newer hold H_b + file f2 born after H_a so Rule 2 lands strictly in H_b.
    let f2 = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 9)
        .unwrap();
    let mut expected_b: BTreeMap<ObjectId, BTreeMap<u64, Box<[u8; BLOCK_SIZE]>>> = BTreeMap::new();
    for i in 0u64..6 {
        let val = if i < 2 {
            pattern_block(0x51, i as u8)
        } else {
            pattern_block(0x42, i as u8)
        };
        expected_b.entry(f1.id).or_default().insert(i, val);
    }
    for i in 0u64..4 {
        let data = pattern_block(0x61, i as u8);
        pool.write_object_block(
            &mut dev,
            f2,
            i,
            &data,
            Some((i + 1) * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
        expected_b.entry(f2.id).or_default().insert(i, data);
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let ub_b = pool.last_uberblock().unwrap().clone();
    let logical_b = pool.objset().root().logical_blake3().unwrap();
    let hb = holds.create_hold(ub_b.txg, ub_b.root_bp).unwrap();

    pool.create_snapshot("s_post").unwrap();
    for i in 0u64..4 {
        pool.write_object_block(&mut dev, f2, i, &pattern_block(0x62, i as u8), None, false)
            .unwrap();
    }
    ts += 10;
    commit_with_holds(&mut pool, &mut dev, &mut tracker, &mut holds, ts, false);
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    ts += 10;
    pool.delete_snapshot("s_post", &mut dev, ts, &mut tracker, &mut holds)
        .unwrap();
    pool.drain_deferred_tracker(&mut tracker).unwrap();

    let hb_retained = holds.hold_retained_blocks(hb).unwrap();
    assert!(hb_retained >= 4);
    holds.set_hold_reserve_blocks(hb_retained as u64);
    assert!(holds.would_exceed_reserve(0, pool.allocator()));

    let rep2 = enforce_reserve_on_pool(&mut pool, &mut holds, &mut tracker, 0);
    assert!(rep2.satisfied);
    assert_eq!(rep2.revoked_count(), 1);
    assert_snap_revoke_wire(rep2.revocations[0], SnapRevokeReason::ReserveExceeded, ha);
    assert_eq!(holds.hold_retained_blocks(hb), Some(hb_retained));
    verify_send_full_matches(&mut dev, &layout, &ub_b.root_bp, logical_b, &expected_b);

    pool.release_hold(&mut holds, hb, &mut tracker).unwrap();
    assert!(holds.is_empty());
    assert!(tracker.is_empty());
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks()
    );
    assert_block_conservation(&pool, &layout);
}
