//! Comprehensive integration test suite for SnapFS `send`/`recv` (`FS33`).
//!
//! Covers all five required Milestone M1 gate scenarios plus crash recovery
//! during incremental `recv` with `SimBlockDev`:
//!
//! 1. Object-lifecycle incrementals (create file/dir/symlink, append,
//!    overwrite, truncate-down, truncate-up, hole punch, canonical height
//!    growth & collapse (`1 -> 3 -> 4 -> 3 -> 1`, `2 -> 1`), §6.3 height-collapse counterexample,
//!    delete file/dir, meta-dnode growth/collapse & full collapse to empty,
//!    object-slot reuse with incremented generation number, `FREEOBJECTS`,
//!    `FREE` for rewritten pointer blocks and dnode root-pointer holes, empty
//!    incremental, `root_dir_id` preservation, `ReleaseTracker` conservation,
//!    and full byte-for-byte + `logical_blake3` equality).
//! 2. Large `sender_txg` (`1_000_000_000` and `u64::MAX - 16`) never adopted by
//!    a destination pool's local `BaseRecord::local_txg`, chained incrementals,
//!    and subsequent local writes from the restored destination pool.
//! 3. Placement independence across distinct pool sizes, compression settings,
//!    interleaved scratch allocations/frees, and write orders, proving
//!    identical `logical_blake3` with distinct physical `BlkPtr` / `phys_blake3`
//!    and multi-step incremental `recv` from pool A onto pool B.
//! 4. Base-mismatch and corruption rejection (wrong `lineage_id`, wrong
//!    `manifest_id`, wrong `base_logical_digest`, missing base, stale
//!    `base_state.local_txg > pool.committed_txg()`, corrupted `StreamHeader`,
//!    corrupted record payloads, and final `logical_blake3` mismatch) with zero
//!    destination mutation (`committed_txg`, `root_bp`, `logical_blake3`,
//!    allocator counters, `BaseRecord`, and `SimBlockDev` flush/write counters).
//! 5. Sibling fallback (common base `B`, diverged siblings `S1`/`S2`),
//!    `clear_on_rollback`, `clear_on_branch_switch`, full-send fallback, and
//!    common-ancestor `B -> S2` fallback.
//! 6. Crash during incremental `recv_bytes_with_base_and_tracker` using
//!    `SimBlockDev` (fault injection at writes/flushes and full `DropAll` /
//!    `KeepAll` boundary enumeration), verifying intact old/new roots and
//!    unchanged `BaseRecord` on failure.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use snapfs_core::{
    decode_header, decode_stream, encode_stream, read_object_block, recv_bytes_with_base,
    recv_bytes_with_base_and_tracker, recv_stream_with_base_and_tracker, send_full,
    send_incremental, send_incremental_with_base, write_uberblock_slot, AgentBaseState,
    BaseRecordError, BaseRecvError, BaseSendError, BlkPtr, BlockCache, BlockIo, BlockIoError,
    CowError, Dnode, EncodedStreamSink, ObjectId, ObjectType, Pool, PoolLayout, RecvError,
    ReleaseTracker, SendError, SendSummary, StreamError, StreamRecord, Txg, TxgError, VolumeState,
    BLOCK_SIZE, DEFAULT_LOG_BLOCKS, RECORD_LEN_END, STREAM_INC_HEADER_LEN, STREAM_MAGIC,
    STREAM_VERSION,
};
use snapfs_sim::{FaultPlan, FaultTarget, SimBlockDev, SubsetPolicy};

/// Constructs an opaque `ckpt_types::ManifestId` by decoding a synthetic
/// incremental stream header so `snapfs-sim/Cargo.toml` needs no extra deps.
macro_rules! manifest_id {
    ($bytes:expr) => {{
        let mut raw = [0u8; STREAM_INC_HEADER_LEN];
        raw[0..8].copy_from_slice(&STREAM_MAGIC);
        raw[8..12].copy_from_slice(&STREAM_VERSION.to_le_bytes());
        raw[60] = 1; // BASE_TAG_INCREMENTAL
        raw[61..93].copy_from_slice(&($bytes));
        decode_header(&raw)
            .expect("synthetic incremental header must decode")
            .base
            .expect("incremental header must carry base")
            .manifest_id
    }};
}

fn mid_from_seed(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_mul(31).wrapping_add(i as u8);
    }
    out
}

fn test_layout(data_blocks: u64) -> PoolLayout {
    // PoolLayout layout: 32 primary UB + log + data + 32 mirror UB.
    let total = 32 + DEFAULT_LOG_BLOCKS + data_blocks + 32;
    PoolLayout::new(total, DEFAULT_LOG_BLOCKS).expect("valid pool layout")
}

/// Generates a deterministic non-zero 4 KiB block with a repeating compressible
/// pattern when `compressible` is true, or high-entropy pseudo-random bytes
/// when false.
fn make_block(seed: u64, compressible: bool) -> Box<[u8; BLOCK_SIZE]> {
    let mut buf = Box::new([0u8; BLOCK_SIZE]);
    if compressible {
        let pat = ((seed & 0xFE) as u8).max(1);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = if i < 64 {
                pat.wrapping_add((i as u8) & 0x0F).max(1)
            } else {
                pat
            };
        }
    } else {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x as u8).max(1);
        }
    }
    buf
}

fn send_full_bytes(
    pool: &mut Pool,
    dev: &mut SimBlockDev,
    lineage_id: [u8; 16],
) -> (SendSummary, Vec<u8>) {
    let layout = *pool.layout();
    let root_bp = *pool.objset().root_bp();
    let mut wire = Vec::new();
    let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
        wire.extend_from_slice(chunk);
        Ok(())
    });
    let summary = send_full(
        dev,
        pool.cache_mut(),
        &layout,
        &root_bp,
        lineage_id,
        &mut sink,
    )
    .expect("send_full must succeed");
    (summary, wire)
}

#[allow(clippy::too_many_arguments)]
fn send_inc_bytes(
    pool: &mut Pool,
    dev: &mut SimBlockDev,
    base_state: &AgentBaseState,
    base_root_bp: &BlkPtr,
    target_lineage: [u8; 16],
) -> (SendSummary, Vec<u8>) {
    let layout = *pool.layout();
    let target_root_bp = *pool.objset().root_bp();
    let mut wire = Vec::new();
    let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
        wire.extend_from_slice(chunk);
        Ok(())
    });
    let summary = send_incremental_with_base(
        dev,
        pool.cache_mut(),
        &layout,
        base_state,
        base_root_bp,
        &target_root_bp,
        target_lineage,
        &mut sink,
    )
    .expect("send_incremental_with_base must succeed");
    (summary, wire)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogicalObject {
    obj_type: ObjectType,
    nlevels: u8,
    mode: u32,
    size: u64,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    /// Map of `block_idx -> 4 KiB bytes` for every non-zero (non-hole) block.
    blocks: BTreeMap<u64, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogicalDataset {
    logical_digest: [u8; 16],
    root_dir_id: ObjectId,
    meta_nlevels: u8,
    meta_size: u64,
    objects: BTreeMap<u64, LogicalObject>,
}

/// Reads the committed logical dataset state (metadata + every live object's
/// non-hole blocks across indices `0..min(ceil(size / 4096), 132)` plus any
/// caller-specified sparse high indices in `extra_block_indices`) using a
/// temporary cache so the pool's cache is unaffected.
fn snapshot_logical_dataset(
    pool: &mut Pool,
    dev: &mut SimBlockDev,
    max_obj_id_scan: u64,
    extra_block_indices: &BTreeMap<u64, Vec<u64>>,
) -> LogicalDataset {
    let layout = *pool.layout();
    let root = *pool.objset().root();
    let logical_digest = root.logical_blake3().expect("root logical_blake3");
    let mut cache = BlockCache::new(64).expect("tmp cache");
    let mut objects = BTreeMap::new();
    let scan_end = root.next_object_id.max(max_obj_id_scan + 1);

    for raw_id in 1..scan_end {
        let id = ObjectId::new(raw_id);
        let Some(dnode) = pool
            .objset()
            .read_dnode(id, dev, &mut cache, &layout)
            .expect("read_dnode")
        else {
            continue;
        };
        let mut indices: Vec<u64> = Vec::new();
        let size_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
        // Always scan low indices densely; include any caller-specified sparse high indices.
        for idx in 0..size_blocks.min(132) {
            indices.push(idx);
        }
        if let Some(extras) = extra_block_indices.get(&raw_id) {
            for &idx in extras {
                if !indices.contains(&idx) {
                    indices.push(idx);
                }
            }
        }
        indices.sort_unstable();

        let mut blocks = BTreeMap::new();
        let mut buf = [0u8; BLOCK_SIZE];
        for idx in indices {
            read_object_block(dev, &mut cache, &layout, &dnode, idx, &mut buf)
                .expect("read_object_block");
            if buf.iter().any(|&b| b != 0) {
                blocks.insert(idx, buf.to_vec());
            }
        }

        objects.insert(
            raw_id,
            LogicalObject {
                obj_type: dnode.obj_type,
                nlevels: dnode.nlevels,
                mode: dnode.mode,
                size: dnode.size,
                uid: dnode.uid,
                gid: dnode.gid,
                nlink: dnode.nlink,
                flags: dnode.flags,
                atime_ns: dnode.atime_ns,
                mtime_ns: dnode.mtime_ns,
                ctime_ns: dnode.ctime_ns,
                blocks,
            },
        );
    }

    LogicalDataset {
        logical_digest,
        root_dir_id: root.root_dir_id,
        meta_nlevels: root.meta_dnode.nlevels,
        meta_size: root.meta_dnode.size,
        objects,
    }
}

fn assert_datasets_equal(
    sender: &mut Pool,
    sender_dev: &mut SimBlockDev,
    recv: &mut Pool,
    recv_dev: &mut SimBlockDev,
    max_obj_id_scan: u64,
    extra_block_indices: &BTreeMap<u64, Vec<u64>>,
) {
    let s = snapshot_logical_dataset(sender, sender_dev, max_obj_id_scan, extra_block_indices);
    let r = snapshot_logical_dataset(recv, recv_dev, max_obj_id_scan, extra_block_indices);
    assert_eq!(
        r.logical_digest, s.logical_digest,
        "logical_blake3 mismatch"
    );
    assert_eq!(r.root_dir_id, s.root_dir_id, "root_dir_id mismatch");
    assert_eq!(
        r.meta_nlevels, s.meta_nlevels,
        "meta_dnode nlevels mismatch"
    );
    assert_eq!(r.meta_size, s.meta_size, "meta_dnode size mismatch");
    assert_eq!(r.objects, s.objects, "object-set contents mismatch");
}

fn assert_tracker_drains_cleanly(pool: &mut Pool, tracker: &mut ReleaseTracker) {
    pool.drain_deferred_tracker(tracker)
        .expect("drain_deferred_tracker must succeed");
    assert_eq!(
        pool.allocator().on_disk_free_blocks(),
        pool.allocator().allocatable_blocks(),
        "after draining committed TXG deferred frees, all on-disk free blocks must be allocatable"
    );
}

fn read_dnode_unchecked(pool: &Pool, dev: &mut SimBlockDev, id: ObjectId) -> Option<Dnode> {
    let mut tmp = BlockCache::new(32).expect("tmp cache");
    pool.objset()
        .read_dnode(id, dev, &mut tmp, pool.layout())
        .expect("read_dnode")
}

/// Captures a complete immutable snapshot of destination state for zero-mutation
/// assertions on rejected `recv` calls.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PoolSnapshot {
    committed_txg: Txg,
    root_bp: BlkPtr,
    logical_digest: [u8; 16],
    root_dir_id: ObjectId,
    used_blocks: u64,
    on_disk_free_blocks: u64,
    allocatable_blocks: u64,
    base_state: AgentBaseState,
    write_ops: usize,
    flush_ops: usize,
}

impl PoolSnapshot {
    fn capture(pool: &Pool, dev: &SimBlockDev, base_state: &AgentBaseState) -> Self {
        Self {
            committed_txg: pool.committed_txg(),
            root_bp: *pool.objset().root_bp(),
            logical_digest: pool
                .objset()
                .root()
                .logical_blake3()
                .expect("root logical_blake3"),
            root_dir_id: pool.objset().root().root_dir_id,
            used_blocks: pool.used_blocks(),
            on_disk_free_blocks: pool.allocator().on_disk_free_blocks(),
            allocatable_blocks: pool.allocator().allocatable_blocks(),
            base_state: *base_state,
            write_ops: dev.write_ops(),
            flush_ops: dev.flush_ops(),
        }
    }

    fn assert_unchanged_inner(
        &self,
        pool: &Pool,
        dev: &SimBlockDev,
        base_state: &AgentBaseState,
        ctx: &str,
        check_write_ops: bool,
    ) {
        assert_eq!(
            pool.committed_txg(),
            self.committed_txg,
            "{ctx}: committed_txg mutated"
        );
        assert_eq!(
            *pool.objset().root_bp(),
            self.root_bp,
            "{ctx}: root_bp mutated"
        );
        assert_eq!(
            pool.objset().root().logical_blake3().unwrap(),
            self.logical_digest,
            "{ctx}: logical_blake3 mutated"
        );
        assert_eq!(
            pool.objset().root().root_dir_id,
            self.root_dir_id,
            "{ctx}: root_dir_id mutated"
        );
        assert_eq!(
            pool.used_blocks(),
            self.used_blocks,
            "{ctx}: used_blocks mutated"
        );
        assert_eq!(
            pool.allocator().on_disk_free_blocks(),
            self.on_disk_free_blocks,
            "{ctx}: on_disk_free_blocks mutated"
        );
        assert_eq!(
            pool.allocator().allocatable_blocks(),
            self.allocatable_blocks,
            "{ctx}: allocatable_blocks mutated"
        );
        assert_eq!(*base_state, self.base_state, "{ctx}: base_state mutated");
        if check_write_ops {
            assert_eq!(dev.write_ops(), self.write_ops, "{ctx}: write_ops mutated");
        }
        assert_eq!(dev.flush_ops(), self.flush_ops, "{ctx}: flush_ops mutated");
    }

    fn assert_unchanged(
        &self,
        pool: &Pool,
        dev: &SimBlockDev,
        base_state: &AgentBaseState,
        ctx: &str,
    ) {
        self.assert_unchanged_inner(pool, dev, base_state, ctx, true);
    }

    fn assert_unchanged_allowing_unflushed_writes(
        &self,
        pool: &Pool,
        dev: &SimBlockDev,
        base_state: &AgentBaseState,
        ctx: &str,
    ) {
        self.assert_unchanged_inner(pool, dev, base_state, ctx, false);
    }
}

/// Promotes a freshly committed pool to a large TXG by rewriting its uberblock
/// slot, flushing, and reopening via `Pool::open`.
fn reopen_at_large_txg(
    layout: PoolLayout,
    large_txg: u64,
    log_key: [u8; 32],
) -> (Pool, SimBlockDev) {
    let mut dev = SimBlockDev::new(layout.total_blocks());
    let mut pool = Pool::new_empty(layout, log_key, 64).expect("new_empty");
    pool.commit_txg(&mut dev, 1, false, true)
        .expect("initial TXG 1 commit");
    let mut ub = pool
        .last_uberblock()
        .expect("uberblock after commit")
        .clone();
    ub.txg = Txg::new(large_txg);
    write_uberblock_slot(&mut dev, layout, &ub).expect("write large-txg uberblock");
    dev.flush().expect("flush large-txg uberblock");
    drop(pool);

    let reopened = Pool::open(&mut dev, layout, None, 64)
        .expect("open large-txg pool")
        .expect("uberblock present");
    assert_eq!(reopened.committed_txg().get(), large_txg);
    assert_eq!(reopened.curr_txg().get(), large_txg + 1);
    (reopened, dev)
}

// ===========================================================================
// 1. Object-lifecycle incrementals
// ===========================================================================

#[test]
fn lifecycle_incrementals_cover_all_mutations_and_collapses() {
    let layout = test_layout(1024);
    let lineage = [0xA1; 16];

    let mut s_dev = SimBlockDev::new(layout.total_blocks());
    let mut s_pool = Pool::new_empty(layout, [0x11; 32], 64).unwrap();
    let mut s_base = AgentBaseState::with_lineage(lineage);

    let mut r_dev = SimBlockDev::new(layout.total_blocks());
    let mut r_pool = Pool::new_empty(layout, [0x22; 32], 64).unwrap();
    let mut r_base = AgentBaseState::with_lineage(lineage);
    let mut r_tracker = ReleaseTracker::new();

    let mut extra_blocks: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut seen_free_objects = false;
    let mut seen_free_data = false;
    let mut seen_root_hole_free = false;
    let mut seen_replace_after_reuse = false;

    // Step 1: Create root dir (nonzero root_dir_id!), subdir, symlink, and files.
    let root_dir = s_pool
        .alloc_object(&mut s_dev, ObjectType::Directory, 0o040_755, 0, 0, 10)
        .unwrap();
    assert_ne!(root_dir.id, ObjectId::META_DNODE);
    s_pool.set_root_dir(&mut s_dev, root_dir).unwrap();
    let dir_data = make_block(101, true);
    s_pool
        .write_object_block(
            &mut s_dev,
            root_dir,
            0,
            &dir_data,
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();

    let sub_dir = s_pool
        .alloc_object(&mut s_dev, ObjectType::Directory, 0o040_700, 1000, 1000, 11)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            sub_dir,
            0,
            &make_block(102, true),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();

    let sym = s_pool
        .alloc_object(&mut s_dev, ObjectType::Symlink, 0o120_777, 0, 0, 12)
        .unwrap();
    s_pool
        .write_object_block(&mut s_dev, sym, 0, &make_block(103, true), Some(128), true)
        .unwrap();

    let file_a = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 1000, 1000, 13)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            file_a,
            0,
            &make_block(200, false),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();

    // Object for §6.3 height-collapse counterexample: size = 256 KiB (64 blocks),
    // block 0 = non-zero, block 10 = non-zero -> nlevels = 2.
    let file_collapse = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 14)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            file_collapse,
            0,
            &make_block(300, false),
            Some(64 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            file_collapse,
            10,
            &make_block(310, false),
            Some(64 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    assert_eq!(
        s_pool
            .get_dnode_checked(&mut s_dev, file_collapse)
            .unwrap()
            .nlevels,
        2
    );

    s_pool.commit_txg(&mut s_dev, 100, true, false).unwrap();
    let mut base_bp = *s_pool.objset().root_bp();
    let mut base_digest = s_pool.objset().root().logical_blake3().unwrap();
    let mut mid_seq = 1u8;
    let m1 = manifest_id!(mid_from_seed(mid_seq));
    let (sum1, wire1) = send_full_bytes(&mut s_pool, &mut s_dev, lineage);
    assert_eq!(sum1.root_dir_id, root_dir.id);
    s_base
        .set_from_pin(m1, base_digest, s_pool.committed_txg(), lineage)
        .unwrap();

    let rsum1 = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m1,
        &wire1,
        Some(sum1.root_dir_id),
        true,
        200,
    )
    .expect("full recv step 1");
    assert_eq!(rsum1.root_dir_id, root_dir.id);
    assert_eq!(rsum1.root_logical_blake3, base_digest);
    assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);
    assert_datasets_equal(
        &mut s_pool,
        &mut s_dev,
        &mut r_pool,
        &mut r_dev,
        32,
        &extra_blocks,
    );

    // Helper closure to send incremental, assert records, recv, drain, and verify full equality.
    let step_sync = |s_pool: &mut Pool,
                     s_dev: &mut SimBlockDev,
                     s_base: &mut AgentBaseState,
                     r_pool: &mut Pool,
                     r_dev: &mut SimBlockDev,
                     r_base: &mut AgentBaseState,
                     r_tracker: &mut ReleaseTracker,
                     base_bp: &mut BlkPtr,
                     base_digest: &mut [u8; 16],
                     mid_seq: &mut u8,
                     extra_blocks: &BTreeMap<u64, Vec<u64>>,
                     max_scan: u64|
     -> (SendSummary, Vec<StreamRecord>) {
        let (sum, wire) = send_inc_bytes(s_pool, s_dev, s_base, base_bp, lineage);
        let (_hdr, recs) = decode_stream(&wire).expect("incremental wire must decode");
        *mid_seq += 1;
        let next_mid = manifest_id!(mid_from_seed(*mid_seq));
        let next_digest = s_pool.objset().root().logical_blake3().unwrap();
        let next_bp = *s_pool.objset().root_bp();

        let rsum = recv_bytes_with_base_and_tracker(
            r_pool,
            r_dev,
            r_tracker,
            r_base,
            next_mid,
            &wire,
            Some(sum.root_dir_id),
            true,
            200 + u64::from(*mid_seq) * 10,
        )
        .expect("incremental recv must succeed");
        assert_eq!(rsum.root_logical_blake3, next_digest);
        assert_eq!(rsum.root_dir_id, sum.root_dir_id);
        assert_eq!(r_base.current().unwrap().manifest_id, next_mid);
        assert_eq!(r_base.current().unwrap().local_txg, rsum.local_commit_txg);

        assert_tracker_drains_cleanly(r_pool, r_tracker);
        assert_datasets_equal(s_pool, s_dev, r_pool, r_dev, max_scan, extra_blocks);

        s_base
            .set_from_pin(next_mid, next_digest, s_pool.committed_txg(), lineage)
            .unwrap();
        *base_bp = next_bp;
        *base_digest = next_digest;
        (sum, recs)
    };

    // Step 2: Empty incremental (no changes between base and target).
    let (sum2, recs2) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    assert_eq!(sum2.write_count, 0);
    assert_eq!(recs2.len(), 1, "empty incremental emits only META_DNODE");
    assert!(matches!(
        recs2[0],
        StreamRecord::Object {
            id,
            replace: false,
            ..
        } if id == ObjectId::META_DNODE
    ));

    // Step 3: Append, overwrite, truncate-up, and grow file_a from nlevels=1 -> 2 -> 3.
    s_pool
        .write_object_block(
            &mut s_dev,
            file_a,
            0,
            &make_block(201, false),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            file_a,
            1,
            &make_block(202, true),
            Some(2 * BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    // Grow to nlevels = 3 (block 64 exceeds 64^1 = 64 blocks).
    s_pool
        .write_object_block(
            &mut s_dev,
            file_a,
            64,
            &make_block(264, true),
            Some(65 * BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    // Truncate-up leaving sparse hole past block 64.
    s_pool
        .truncate_object(&mut s_dev, file_a, 70 * BLOCK_SIZE as u64, true)
        .unwrap();
    assert_eq!(
        s_pool
            .get_dnode_checked(&mut s_dev, file_a)
            .unwrap()
            .nlevels,
        3
    );
    s_pool.commit_txg(&mut s_dev, 110, true, false).unwrap();
    step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );

    // Step 4: Grow file_a to nlevels = 4 (block 4096 exceeds 64^2 = 4096 blocks) and verify exact equality.
    extra_blocks.insert(file_a.id.get(), vec![4096, 4097]);
    s_pool
        .write_object_block(
            &mut s_dev,
            file_a,
            4096,
            &make_block(4096, false),
            Some(4097 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    assert_eq!(
        s_pool
            .get_dnode_checked(&mut s_dev, file_a)
            .unwrap()
            .nlevels,
        4
    );
    s_pool.commit_txg(&mut s_dev, 120, true, false).unwrap();
    step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );

    // Step 5: Hole punch block 4096 (collapses file_a 4 -> 3) and punch block 1
    // (emits FREE in rewritten pointer block), plus §6.3 height-collapse
    // counterexample on file_collapse (overwrite block 10 with zeros, unchanged size!).
    let zero_block = [0u8; BLOCK_SIZE];
    s_pool
        .punch_hole(&mut s_dev, file_a, 4096, 1, true)
        .unwrap();
    s_pool.punch_hole(&mut s_dev, file_a, 1, 1, true).unwrap();
    assert_eq!(
        s_pool
            .get_dnode_checked(&mut s_dev, file_a)
            .unwrap()
            .nlevels,
        3
    );
    s_pool
        .write_object_block(&mut s_dev, file_collapse, 10, &zero_block, None, false)
        .unwrap();
    let collapsed_dn = s_pool.get_dnode_checked(&mut s_dev, file_collapse).unwrap();
    assert_eq!(collapsed_dn.nlevels, 1);
    assert_eq!(collapsed_dn.size, 64 * BLOCK_SIZE as u64);

    s_pool.commit_txg(&mut s_dev, 130, true, false).unwrap();
    let (_sum5, recs5) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    for rec in &recs5 {
        if let StreamRecord::Free {
            id, first_block, ..
        } = *rec
        {
            if id == file_a.id && first_block == 1 {
                seen_free_data = true;
            }
        }
    }
    assert!(
        seen_free_data,
        "expected FREE record for punched block 1 of file_a"
    );
    // Double-check receiver actually collapsed file_collapse and dropped block 10.
    let r_collapsed = read_dnode_unchecked(&r_pool, &mut r_dev, file_collapse.id).unwrap();
    assert_eq!(r_collapsed.nlevels, 1);
    assert_eq!(r_collapsed.size, 64 * BLOCK_SIZE as u64);

    // Step 6: Truncate-down file_a (partial-tail zeroing inside block 0,
    // collapses 3 -> 1), and punch block 0 of file_collapse so its root pointer
    // becomes a hole (must emit FREE { id, first_block: 0, count: 1 }!).
    s_pool
        .truncate_object(&mut s_dev, file_a, 1500, true)
        .unwrap();
    assert_eq!(
        s_pool
            .get_dnode_checked(&mut s_dev, file_a)
            .unwrap()
            .nlevels,
        1
    );
    s_pool
        .punch_hole(&mut s_dev, file_collapse, 0, 1, false)
        .unwrap();
    assert!(s_pool
        .get_dnode_checked(&mut s_dev, file_collapse)
        .unwrap()
        .root_bp
        .is_hole());
    s_pool.commit_txg(&mut s_dev, 140, true, false).unwrap();
    let (_sum6, recs6) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    for rec in &recs6 {
        if let StreamRecord::Free {
            id,
            first_block: 0,
            count: 1,
        } = *rec
        {
            if id == file_collapse.id {
                seen_root_hole_free = true;
            }
        }
    }
    assert!(
        seen_root_hole_free,
        "expected FREE {{ id: file_collapse, first_block: 0, count: 1 }} on root-pointer hole"
    );

    // Step 7: Delete sub_dir and sym (emits FREEOBJECTS).
    s_pool.free_object(&mut s_dev, sub_dir).unwrap();
    s_pool.free_object(&mut s_dev, sym).unwrap();
    s_pool.commit_txg(&mut s_dev, 150, true, false).unwrap();
    let (_sum7, recs7) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    if recs7
        .iter()
        .any(|r| matches!(r, StreamRecord::FreeObjects { first, count } if first.get() <= sub_dir.id.get() && first.get() + count > sym.id.get()))
    {
        seen_free_objects = true;
    }
    assert!(
        seen_free_objects,
        "expected FREEOBJECTS for deleted sub_dir & sym"
    );

    // Step 8: Object-slot reuse with incremented generation number (free-in-base -> live-in-target).
    let reused_handle = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_600, 42, 42, 160)
        .unwrap();
    assert_eq!(
        reused_handle.id, sub_dir.id,
        "lowest free slot should be reused"
    );
    assert!(
        reused_handle.generation > sub_dir.generation,
        "reused slot must carry strictly incremented generation"
    );
    s_pool
        .write_object_block(
            &mut s_dev,
            reused_handle,
            0,
            &make_block(555, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 160, true, false).unwrap();
    let (_sum8, recs8) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    assert!(
        recs8.iter().any(|r| matches!(
            r,
            StreamRecord::Object {
                id,
                obj_type: ObjectType::FileData,
                replace: true,
                ..
            } if *id == reused_handle.id
        )),
        "reused slot must emit OBJECT with replace: true"
    );

    // Step 8b: Live-in-base -> live-in-target reuse changing BOTH obj_type
    // (FileData -> Symlink) and generation.
    let gen_before = reused_handle.generation;
    s_pool.free_object(&mut s_dev, reused_handle).unwrap();
    let reused_again = s_pool
        .alloc_object(&mut s_dev, ObjectType::Symlink, 0o120_777, 7, 7, 165)
        .unwrap();
    assert_eq!(reused_again.id, reused_handle.id);
    assert!(reused_again.generation > gen_before);
    s_pool
        .write_object_block(
            &mut s_dev,
            reused_again,
            0,
            &make_block(556, true),
            Some(200),
            true,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 165, true, false).unwrap();
    let r_gen_before = read_dnode_unchecked(&r_pool, &mut r_dev, reused_again.id)
        .unwrap()
        .generation;
    let (_sum8b, recs8b) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    if recs8b.iter().any(|r| {
        matches!(
            r,
            StreamRecord::Object {
                id,
                obj_type: ObjectType::Symlink,
                replace: true,
                ..
            } if *id == reused_again.id
        )
    }) {
        seen_replace_after_reuse = true;
    }
    assert!(
        seen_replace_after_reuse,
        "slot reuse with changed obj_type and generation must emit OBJECT with replace: true"
    );
    let r_gen_after = read_dnode_unchecked(&r_pool, &mut r_dev, reused_again.id)
        .unwrap()
        .generation;
    assert!(
        r_gen_after > r_gen_before,
        "receiver generation must strictly advance on replace"
    );

    // Step 8c: Pure replace-by-generation (live-in-base FileData -> live-in-target
    // FileData in the exact same slot, same obj_type, incremented generation).
    // First populate the slot as FileData with blocks 0 and 3 (size = 4 blocks).
    s_pool.free_object(&mut s_dev, reused_again).unwrap();
    let same_type_old = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 9, 9, 166)
        .unwrap();
    assert_eq!(same_type_old.id, reused_again.id);
    s_pool
        .write_object_block(
            &mut s_dev,
            same_type_old,
            0,
            &make_block(560, false),
            Some(4 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            same_type_old,
            3,
            &make_block(563, false),
            Some(4 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 166, false, false).unwrap();
    step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );

    // Now free & reuse that exact slot as FileData (same obj_type!) with only block 0
    // and size = BLOCK_SIZE so stale block 3 must be dropped via replace-by-generation.
    let gen_same_before = same_type_old.generation;
    s_pool.free_object(&mut s_dev, same_type_old).unwrap();
    let same_type_new = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 9, 9, 167)
        .unwrap();
    assert_eq!(same_type_new.id, same_type_old.id);
    assert!(same_type_new.generation > gen_same_before);
    s_pool
        .write_object_block(
            &mut s_dev,
            same_type_new,
            0,
            &make_block(570, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 167, false, false).unwrap();
    let r_same_gen_before = read_dnode_unchecked(&r_pool, &mut r_dev, same_type_new.id)
        .unwrap()
        .generation;
    let (_sum8c, recs8c) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        32,
    );
    assert!(
        recs8c.iter().any(|r| matches!(
            r,
            StreamRecord::Object {
                id,
                obj_type: ObjectType::FileData,
                replace: true,
                ..
            } if *id == same_type_new.id
        )),
        "same-type FileData->FileData reuse with bumped generation must emit OBJECT with replace: true"
    );
    let r_same_dn = read_dnode_unchecked(&r_pool, &mut r_dev, same_type_new.id).unwrap();
    assert!(
        r_same_dn.generation > r_same_gen_before,
        "receiver generation must advance on same-type replace-by-generation"
    );
    assert_eq!(r_same_dn.size, BLOCK_SIZE as u64);
    let mut stale_buf = [0xAAu8; BLOCK_SIZE];
    read_object_block(
        &mut r_dev,
        &mut BlockCache::new(8).unwrap(),
        &layout,
        &r_same_dn,
        3,
        &mut stale_buf,
    )
    .unwrap();
    assert_eq!(
        stale_buf, [0u8; BLOCK_SIZE],
        "stale block 3 from replaced FileData generation must read back zero"
    );

    // Step 9: Grow meta_dnode to nlevels = 2 (allocate through ID >= 16).
    let mut high_handles = Vec::new();
    for i in 0..20u64 {
        let h = s_pool
            .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 170 + i)
            .unwrap();
        s_pool
            .write_object_block(
                &mut s_dev,
                h,
                0,
                &make_block(700 + i, true),
                Some(BLOCK_SIZE as u64),
                true,
            )
            .unwrap();
        high_handles.push(h);
    }
    s_pool.commit_txg(&mut s_dev, 190, true, false).unwrap();
    assert_eq!(
        s_pool.objset().root().meta_dnode.nlevels,
        2,
        "meta_dnode should grow to nlevels == 2 after commit"
    );
    step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        40,
    );

    // Step 10: Delete all high-numbered objects (>= 16) so meta_dnode collapses
    // back to nlevels = 1!
    for h in high_handles {
        s_pool.free_object(&mut s_dev, h).unwrap();
    }
    assert_eq!(s_pool.objset().root().meta_dnode.nlevels, 2); // collapses on flush
    s_pool.commit_txg(&mut s_dev, 200, true, false).unwrap();
    assert_eq!(s_pool.objset().root().meta_dnode.nlevels, 1);
    step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        40,
    );

    // Step 11: Delete remaining objects so meta_dnode collapses completely to hole!
    for id_raw in [
        root_dir.id.get(),
        file_a.id.get(),
        file_collapse.id.get(),
        reused_again.id.get(),
    ] {
        let dn = read_dnode_unchecked(&s_pool, &mut s_dev, ObjectId::new(id_raw)).unwrap();
        s_pool
            .free_object(
                &mut s_dev,
                snapfs_core::ObjHandle {
                    id: ObjectId::new(id_raw),
                    generation: dn.generation,
                },
            )
            .unwrap();
    }
    s_pool.commit_txg(&mut s_dev, 210, true, false).unwrap();
    assert!(s_pool.objset().root().meta_dnode.root_bp.is_hole());
    let (_sum11, recs11) = step_sync(
        &mut s_pool,
        &mut s_dev,
        &mut s_base,
        &mut r_pool,
        &mut r_dev,
        &mut r_base,
        &mut r_tracker,
        &mut base_bp,
        &mut base_digest,
        &mut mid_seq,
        &extra_blocks,
        40,
    );
    assert!(
        recs11
            .iter()
            .any(|r| matches!(r, StreamRecord::FreeObjects { .. })),
        "meta_dnode collapse to empty must emit FREEOBJECTS"
    );
    assert!(r_pool.objset().root().meta_dnode.root_bp.is_hole());
    assert_eq!(r_pool.objset().root().object_count, 0);
}

// ===========================================================================
// 2. Large sender_txg (never adopted by destination BaseRecord::local_txg)
// ===========================================================================

#[test]
fn large_sender_txg_never_adopted_by_receiver() {
    for &start_txg in &[1_000_000_000u64, u64::MAX - 16] {
        let layout = test_layout(256);
        let lineage = [0xB2; 16];
        let (mut s_pool, mut s_dev) = reopen_at_large_txg(layout, start_txg, [0x31; 32]);
        let mut s_base = AgentBaseState::with_lineage(lineage);

        let mut r_dev = SimBlockDev::new(layout.total_blocks());
        let mut r_pool = Pool::new_empty(layout, [0x32; 32], 64).unwrap();
        let mut r_base = AgentBaseState::with_lineage(lineage);
        let mut r_tracker = ReleaseTracker::new();

        // Sender writes file 1 at start_txg + 1.
        let f1 = s_pool
            .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 10)
            .unwrap();
        s_pool
            .write_object_block(
                &mut s_dev,
                f1,
                0,
                &make_block(start_txg, false),
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        s_pool.commit_txg(&mut s_dev, 20, false, false).unwrap();
        let s_txg1 = s_pool.committed_txg();
        assert_eq!(s_txg1.get(), start_txg + 1);

        let (sum1, wire1) = send_full_bytes(&mut s_pool, &mut s_dev, lineage);
        assert_eq!(sum1.sender_txg, s_txg1);
        let m1 = manifest_id!(mid_from_seed(11));
        s_base
            .set_from_pin(m1, sum1.header.target_root_logical, s_txg1, lineage)
            .unwrap();
        let mut s_base_bp = *s_pool.objset().root_bp();

        // Receiver starts fresh -> local commit TXG MUST be 1, NOT sender_txg.
        let rsum1 = recv_bytes_with_base_and_tracker(
            &mut r_pool,
            &mut r_dev,
            &mut r_tracker,
            &mut r_base,
            m1,
            &wire1,
            Some(sum1.root_dir_id),
            false,
            100,
        )
        .expect("recv full from large sender_txg");
        assert_eq!(rsum1.local_commit_txg, Txg::new(1));
        assert_eq!(r_base.current().unwrap().local_txg, Txg::new(1));
        assert_ne!(r_base.current().unwrap().local_txg, sum1.sender_txg);
        assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);
        assert_datasets_equal(
            &mut s_pool,
            &mut s_dev,
            &mut r_pool,
            &mut r_dev,
            8,
            &BTreeMap::new(),
        );

        // Chained incrementals from sender (start_txg + 2, +3, +4) -> dest local TXGs 2, 3, 4.
        for step in 2u64..=4 {
            let f_extra = s_pool
                .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 20 + step)
                .unwrap();
            s_pool
                .write_object_block(
                    &mut s_dev,
                    f_extra,
                    0,
                    &make_block(start_txg.wrapping_add(step), true),
                    Some(BLOCK_SIZE as u64),
                    true,
                )
                .unwrap();
            s_pool
                .write_object_block(
                    &mut s_dev,
                    f1,
                    0,
                    &make_block(start_txg.wrapping_add(100 + step), false),
                    Some(BLOCK_SIZE as u64),
                    false,
                )
                .unwrap();
            s_pool
                .commit_txg(&mut s_dev, 30 + step, true, false)
                .unwrap();
            assert_eq!(s_pool.committed_txg().get(), start_txg + step);

            let (sum, wire) = send_inc_bytes(&mut s_pool, &mut s_dev, &s_base, &s_base_bp, lineage);
            assert_eq!(sum.sender_txg.get(), start_txg + step);
            let m_next = manifest_id!(mid_from_seed(11 + step as u8));

            let rsum = recv_bytes_with_base_and_tracker(
                &mut r_pool,
                &mut r_dev,
                &mut r_tracker,
                &mut r_base,
                m_next,
                &wire,
                Some(sum.root_dir_id),
                true,
                100 + step * 10,
            )
            .expect("chained incremental recv");
            assert_eq!(rsum.local_commit_txg, Txg::new(step));
            assert_eq!(r_base.current().unwrap().local_txg, Txg::new(step));
            assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);
            assert_datasets_equal(
                &mut s_pool,
                &mut s_dev,
                &mut r_pool,
                &mut r_dev,
                12,
                &BTreeMap::new(),
            );

            s_base_bp = *s_pool.objset().root_bp();
            s_base
                .set_from_pin(
                    m_next,
                    sum.header.target_root_logical,
                    s_pool.committed_txg(),
                    lineage,
                )
                .unwrap();
        }

        // Now verify destination's OWN subsequent local write at TXG 5 is NOT
        // pruned when destination sends incrementally using its local BaseRecord,
        // whereas mistakenly passing sender_txg fails with BirthTxgRegression.
        let r_base_bp = *r_pool.objset().root_bp();
        let r_f1_dn = read_dnode_unchecked(&r_pool, &mut r_dev, f1.id).unwrap();
        let r_f1_handle = snapfs_core::ObjHandle {
            id: f1.id,
            generation: r_f1_dn.generation,
        };
        let local_overwrite = make_block(999_999, false);
        r_pool
            .write_object_block(
                &mut r_dev,
                r_f1_handle,
                0,
                &local_overwrite,
                Some(BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
        r_pool.commit_txg(&mut r_dev, 500, false, false).unwrap();
        assert_eq!(r_pool.committed_txg(), Txg::new(5));

        let mut sink_buf = Vec::new();
        let mut sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
            sink_buf.extend_from_slice(chunk);
            Ok(())
        });
        let r_target_bp = *r_pool.objset().root_bp();
        let local_sum = send_incremental_with_base(
            &mut r_dev,
            r_pool.cache_mut(),
            &layout,
            &r_base,
            &r_base_bp,
            &r_target_bp,
            lineage,
            &mut sink,
        )
        .expect("destination incremental send using local_txg=4 must succeed");
        assert_eq!(local_sum.sender_txg, Txg::new(5));
        assert_eq!(
            local_sum.write_count, 1,
            "local TXG 5 write must NOT be pruned"
        );
        let (_h, recs) = decode_stream(&sink_buf).unwrap();
        assert!(recs.iter().any(|r| matches!(
            r,
            StreamRecord::Write { id, block_idx: 0, data }
                if *id == f1.id && **data == *local_overwrite
        )));

        // Mistakenly supplying sender_txg MUST fail with BirthTxgRegression.
        let mut bad_sink = EncodedStreamSink::new(|_c: &[u8]| -> Result<(), ()> { Ok(()) });
        let target_bp = *r_pool.objset().root_bp();
        let err = send_incremental(
            &mut r_dev,
            r_pool.cache_mut(),
            &layout,
            &r_base_bp,
            r_base.manifest_id().unwrap(),
            Txg::new(start_txg),
            &target_bp,
            lineage,
            &mut bad_sink,
        )
        .unwrap_err();
        assert!(matches!(err, SendError::BirthTxgRegression { .. }));
    }
}

// ===========================================================================
// 3. Placement independence across layouts, fragmentation & compression
// ===========================================================================

#[test]
fn placement_independence_incremental_across_distinct_layouts() {
    let layout_a = test_layout(256);
    let layout_b = test_layout(512);
    let lineage = [0xC3; 16];

    let mut a_dev = SimBlockDev::new(layout_a.total_blocks());
    let mut a_pool = Pool::new_empty(layout_a, [0x41; 32], 64).unwrap();
    let mut b_dev = SimBlockDev::new(layout_b.total_blocks());
    let mut b_pool = Pool::new_empty(layout_b, [0x42; 32], 64).unwrap();

    // Deliberately fragment Pool B and advance its next_generation by
    // allocating, writing, committing, deleting, and draining scratch files.
    let mut scratch = Vec::new();
    for i in 0..8u64 {
        let h = b_pool
            .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_644, 0, 0, i + 1)
            .unwrap();
        b_pool
            .write_object_block(
                &mut b_dev,
                h,
                0,
                &make_block(5000 + i, i % 2 == 0),
                Some(BLOCK_SIZE as u64),
                true,
            )
            .unwrap();
        scratch.push(h);
    }
    b_pool.commit_txg(&mut b_dev, 10, true, false).unwrap();
    for h in scratch.into_iter().step_by(2) {
        b_pool.free_object(&mut b_dev, h).unwrap();
    }
    let c_b2 = b_pool.commit_txg(&mut b_dev, 20, true, false).unwrap();
    b_pool.drain_deferred_frees(&c_b2.freed).unwrap();
    for id_raw in [2u64, 4, 6, 8] {
        let dn = read_dnode_unchecked(&b_pool, &mut b_dev, ObjectId::new(id_raw)).unwrap();
        b_pool
            .free_object(
                &mut b_dev,
                snapfs_core::ObjHandle {
                    id: ObjectId::new(id_raw),
                    generation: dn.generation,
                },
            )
            .unwrap();
    }
    let c_b3 = b_pool.commit_txg(&mut b_dev, 30, true, false).unwrap();
    b_pool.drain_deferred_frees(&c_b3.freed).unwrap();
    // Leave one scratch allocation block offset gap so Pool B allocates at different LBAs.
    let anchor_a_blk0 = make_block(10, true);
    let anchor_a_blk65 = make_block(11, false);
    let anchor_b_blk0 = make_block(12, true);

    // Build identical logical trees on Pool A (256 data blocks, LZ4 off) and
    // Pool B (512 data blocks, LZ4 on, written in reverse order across extra TXGs).
    let a1 = a_pool
        .alloc_object(&mut a_dev, ObjectType::FileData, 0o100_644, 0, 0, 100)
        .unwrap();
    let a2 = a_pool
        .alloc_object(&mut a_dev, ObjectType::FileData, 0o100_600, 10, 20, 101)
        .unwrap();
    a_pool
        .write_object_block(
            &mut a_dev,
            a1,
            0,
            &anchor_a_blk0,
            Some(66 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    a_pool
        .write_object_block(
            &mut a_dev,
            a1,
            65,
            &anchor_a_blk65,
            Some(66 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    a_pool
        .write_object_block(
            &mut a_dev,
            a2,
            0,
            &anchor_b_blk0,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    a_pool.commit_txg(&mut a_dev, 100, false, false).unwrap();

    // Write Pool B in reverse order and with LZ4 enabled across two TXGs.
    let b1 = b_pool
        .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_644, 0, 0, 100)
        .unwrap();
    let b2 = b_pool
        .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_600, 10, 20, 101)
        .unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            b2,
            0,
            &anchor_b_blk0,
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    let c_b4 = b_pool.commit_txg(&mut b_dev, 40, true, false).unwrap();
    b_pool.drain_deferred_frees(&c_b4.freed).unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            b1,
            65,
            &anchor_a_blk65,
            Some(66 * BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            b1,
            0,
            &anchor_a_blk0,
            Some(66 * BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    let c_b5 = b_pool.commit_txg(&mut b_dev, 50, true, false).unwrap();
    b_pool.drain_deferred_frees(&c_b5.freed).unwrap();

    // Verify logical_blake3 matches identically while physical layout & phys_blake3 differ!
    let root_a_bp = *a_pool.objset().root_bp();
    let root_b_bp = *b_pool.objset().root_bp();
    let logical_a = a_pool.objset().root().logical_blake3().unwrap();
    let logical_b = b_pool.objset().root().logical_blake3().unwrap();
    assert_eq!(
        logical_a, logical_b,
        "identical logical trees must share logical_blake3"
    );
    assert_ne!(
        root_a_bp.phys_blake3, root_b_bp.phys_blake3,
        "physical digests must differ across distinct layouts/compression"
    );
    let dn_a1 = read_dnode_unchecked(&a_pool, &mut a_dev, a1.id).unwrap();
    let dn_b1 = read_dnode_unchecked(&b_pool, &mut b_dev, b1.id).unwrap();
    assert_ne!(dn_a1.root_bp.offset_blocks, dn_b1.root_bp.offset_blocks);
    assert_ne!(dn_a1.generation, dn_b1.generation);

    // Anchor both pools at manifest m1 (each keeping its OWN local TXG!).
    let m1 = manifest_id!(mid_from_seed(30));
    let mut a_base = AgentBaseState::with_lineage(lineage);
    a_base
        .set_from_pin(m1, logical_a, a_pool.committed_txg(), lineage)
        .unwrap();
    let mut b_base = AgentBaseState::with_lineage(lineage);
    b_base
        .set_from_pin(m1, logical_b, b_pool.committed_txg(), lineage)
        .unwrap();
    let mut b_tracker = ReleaseTracker::new();
    let mut a_base_bp = root_a_bp;

    // Incremental 1: Pool A -> A2 (modify a1, punch a1 block 65 collapsing 3->1, add a3).
    a_pool
        .write_object_block(&mut a_dev, a1, 0, &make_block(13, false), None, false)
        .unwrap();
    a_pool.punch_hole(&mut a_dev, a1, 65, 1, false).unwrap();
    let a3 = a_pool
        .alloc_object(&mut a_dev, ObjectType::FileData, 0o100_644, 0, 0, 120)
        .unwrap();
    a_pool
        .write_object_block(
            &mut a_dev,
            a3,
            0,
            &make_block(14, true),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    a_pool.commit_txg(&mut a_dev, 110, false, false).unwrap();
    let (sum_a2, wire_a2) = send_inc_bytes(&mut a_pool, &mut a_dev, &a_base, &a_base_bp, lineage);
    let m2 = manifest_id!(mid_from_seed(31));

    let rsum_b2 = recv_bytes_with_base_and_tracker(
        &mut b_pool,
        &mut b_dev,
        &mut b_tracker,
        &mut b_base,
        m2,
        &wire_a2,
        Some(sum_a2.root_dir_id),
        true,
        60,
    )
    .expect("Pool B must accept incremental built against Pool A");
    assert_eq!(
        rsum_b2.root_logical_blake3,
        sum_a2.header.target_root_logical
    );
    assert_ne!(
        b_pool.objset().root_bp().phys_blake3,
        a_pool.objset().root_bp().phys_blake3
    );
    assert_tracker_drains_cleanly(&mut b_pool, &mut b_tracker);
    assert_datasets_equal(
        &mut a_pool,
        &mut a_dev,
        &mut b_pool,
        &mut b_dev,
        16,
        &BTreeMap::new(),
    );

    // Chain Incremental 2: Pool A2 -> A3 onto Pool B!
    a_base_bp = *a_pool.objset().root_bp();
    a_base
        .set_from_pin(
            m2,
            sum_a2.header.target_root_logical,
            a_pool.committed_txg(),
            lineage,
        )
        .unwrap();
    a_pool.free_object(&mut a_dev, a2).unwrap();
    a_pool
        .write_object_block(
            &mut a_dev,
            a3,
            1,
            &make_block(15, true),
            Some(2 * BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    a_pool.commit_txg(&mut a_dev, 120, false, false).unwrap();
    let (sum_a3, wire_a3) = send_inc_bytes(&mut a_pool, &mut a_dev, &a_base, &a_base_bp, lineage);
    let m3 = manifest_id!(mid_from_seed(32));

    let rsum_b3 = recv_bytes_with_base_and_tracker(
        &mut b_pool,
        &mut b_dev,
        &mut b_tracker,
        &mut b_base,
        m3,
        &wire_a3,
        Some(sum_a3.root_dir_id),
        true,
        70,
    )
    .expect("Pool B must accept chained second incremental from Pool A");
    assert_eq!(
        rsum_b3.root_logical_blake3,
        sum_a3.header.target_root_logical
    );
    assert_tracker_drains_cleanly(&mut b_pool, &mut b_tracker);
    assert_datasets_equal(
        &mut a_pool,
        &mut a_dev,
        &mut b_pool,
        &mut b_dev,
        16,
        &BTreeMap::new(),
    );
}

// ===========================================================================
// 4. Base-mismatch and corruption rejection (zero destination mutation)
// ===========================================================================

#[test]
fn base_mismatch_and_corruption_reject_with_zero_mutation() {
    let layout = test_layout(256);
    let lineage = [0xD4; 16];
    let wrong_lineage = [0xD5; 16];

    // Build sender base S1 and next state S2.
    let mut s_dev = SimBlockDev::new(layout.total_blocks());
    let mut s_pool = Pool::new_empty(layout, [0x51; 32], 64).unwrap();
    let f1 = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            f1,
            0,
            &make_block(1, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 10, false, false).unwrap();
    let s1_bp = *s_pool.objset().root_bp();
    let s1_logical = s_pool.objset().root().logical_blake3().unwrap();
    let m1 = manifest_id!(mid_from_seed(41));
    let (sum1, wire1) = send_full_bytes(&mut s_pool, &mut s_dev, lineage);

    let mut s_base = AgentBaseState::with_lineage(lineage);
    s_base
        .set_from_pin(m1, s1_logical, s_pool.committed_txg(), lineage)
        .unwrap();

    // Advance sender to S2 and produce a valid incremental wire S1 -> S2.
    s_pool
        .write_object_block(
            &mut s_dev,
            f1,
            0,
            &make_block(2, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 20, false, false).unwrap();
    let (_sum2, valid_inc_wire) = send_inc_bytes(&mut s_pool, &mut s_dev, &s_base, &s1_bp, lineage);
    let (valid_inc_hdr, valid_inc_recs) = decode_stream(&valid_inc_wire).unwrap();
    let m2 = manifest_id!(mid_from_seed(42));
    let m_wrong = manifest_id!(mid_from_seed(99));

    // Receive S1 onto destination cleanly.
    let mut r_dev = SimBlockDev::new(layout.total_blocks());
    let mut r_pool = Pool::new_empty(layout, [0x52; 32], 64).unwrap();
    let mut r_base = AgentBaseState::with_lineage(lineage);
    let mut r_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m1,
        &wire1,
        Some(sum1.root_dir_id),
        false,
        100,
    )
    .unwrap();
    assert_eq!(r_pool.committed_txg(), Txg::new(1));
    let snap = PoolSnapshot::capture(&r_pool, &r_dev, &r_base);

    // (a) Wrong lineage_id.
    let mut bad_hdr = valid_inc_hdr;
    bad_hdr.lineage_id = wrong_lineage;
    let bad_wire = encode_stream(&bad_hdr, &valid_inc_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &bad_wire,
        None,
        false,
        110,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::LineageMismatch { .. })
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "wrong lineage_id");

    // (b) Wrong manifest_id.
    let mut bad_hdr = valid_inc_hdr;
    bad_hdr.base.as_mut().unwrap().manifest_id = m_wrong;
    let bad_wire = encode_stream(&bad_hdr, &valid_inc_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &bad_wire,
        None,
        false,
        111,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::BaseManifestMismatch { .. })
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "wrong manifest_id");

    // (c1) Wrong base_logical_digest in header vs base_state.
    let mut bad_hdr = valid_inc_hdr;
    bad_hdr.base.as_mut().unwrap().root_logical[0] ^= 0xFF;
    let bad_wire = encode_stream(&bad_hdr, &valid_inc_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &bad_wire,
        None,
        false,
        112,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::BaseDigestMismatch { .. })
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "wrong header base_logical_digest");

    // (c2) Forged base_state matching header's wrong digest while live pool root differs.
    let mut forged_base = r_base;
    let mut forged_digest = s1_logical;
    forged_digest[0] ^= 0xAA;
    forged_base
        .set_from_pin(m1, forged_digest, Txg::new(1), lineage)
        .unwrap();
    let mut bad_hdr = valid_inc_hdr;
    bad_hdr.base.as_mut().unwrap().root_logical = forged_digest;
    let forged_snap = PoolSnapshot::capture(&r_pool, &r_dev, &forged_base);
    let err = recv_stream_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut forged_base,
        m2,
        &bad_hdr,
        &valid_inc_recs,
        None,
        false,
        113,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Recv(RecvError::BaseDigestMismatch { .. })
    ));
    forged_snap.assert_unchanged(
        &r_pool,
        &r_dev,
        &forged_base,
        "live pool BaseDigestMismatch",
    );

    // (d) Missing base record on incremental stream.
    let mut empty_base = AgentBaseState::with_lineage(lineage);
    let empty_snap = PoolSnapshot::capture(&r_pool, &r_dev, &empty_base);
    let err = recv_bytes_with_base(
        &mut r_pool,
        &mut r_dev,
        &mut empty_base,
        m2,
        &valid_inc_wire,
        None,
        false,
        114,
    )
    .unwrap_err();
    assert!(matches!(err, BaseRecvError::Base(BaseRecordError::NoBase)));
    empty_snap.assert_unchanged(&r_pool, &r_dev, &empty_base, "missing base");

    // (e) Stale base_state.local_txg > pool.committed_txg() (LocalTxgRegression).
    let mut stale_base = r_base;
    stale_base
        .set_from_pin(m1, s1_logical, Txg::new(50), lineage)
        .unwrap();
    let stale_snap = PoolSnapshot::capture(&r_pool, &r_dev, &stale_base);
    let err = recv_stream_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut stale_base,
        m2,
        &valid_inc_hdr,
        &valid_inc_recs,
        None,
        false,
        115,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::LocalTxgRegression {
            recorded_txg,
            provided_txg,
        }) if recorded_txg == Txg::new(50) && provided_txg == Txg::new(1)
    ));
    stale_snap.assert_unchanged(&r_pool, &r_dev, &stale_base, "stale local_txg stream");

    let err = recv_bytes_with_base(
        &mut r_pool,
        &mut r_dev,
        &mut stale_base,
        m2,
        &valid_inc_wire,
        None,
        false,
        116,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::LocalTxgRegression { .. })
    ));
    stale_snap.assert_unchanged(&r_pool, &r_dev, &stale_base, "stale local_txg bytes");

    // (f) Corrupted StreamHeader bytes (bad magic, bad version, bad base tag, truncated).
    let mut bad_magic = valid_inc_wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &bad_magic,
            None,
            false,
            117
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::InvalidMagic
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "bad magic");

    let mut bad_ver = valid_inc_wire.clone();
    bad_ver[8] = 99;
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &bad_ver,
            None,
            false,
            118
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::UnsupportedVersion(99)
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "bad version");

    let mut bad_base_tag = valid_inc_wire.clone();
    bad_base_tag[60] = 7;
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &bad_base_tag,
            None,
            false,
            119
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::InvalidBaseTag(7)
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "bad base tag");

    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &valid_inc_wire[..20],
            None,
            false,
            120
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::Truncated
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "truncated header");

    // (g) Corrupted record payloads (invalid tag, truncated, missing End, bad record_count, trailing bytes, all-zero Write).
    let mut bad_tag = valid_inc_wire.clone();
    bad_tag[STREAM_INC_HEADER_LEN] = 0xEE;
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &bad_tag,
            None,
            false,
            121
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::InvalidRecordTag(0xEE)
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "bad record tag");

    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &valid_inc_wire[..valid_inc_wire.len() - RECORD_LEN_END],
            None,
            false,
            122
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::MissingEndRecord
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "missing End");

    // Truncation mid-record (inside the first payload record).
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &valid_inc_wire[..STREAM_INC_HEADER_LEN + 5],
            None,
            false,
            122
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::Truncated
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "truncated mid-record");

    let mut bad_count = valid_inc_wire.clone();
    let last = bad_count.len() - 1;
    bad_count[last] ^= 1;
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &bad_count,
            None,
            false,
            123
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::RecordCountMismatch { .. }
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "record_count mismatch");

    let mut trailing = valid_inc_wire.clone();
    trailing.push(0x42);
    assert!(matches!(
        recv_bytes_with_base(
            &mut r_pool,
            &mut r_dev,
            &mut r_base,
            m2,
            &trailing,
            None,
            false,
            124
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::TrailingBytes
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "trailing bytes");

    let mut zeroed_write = valid_inc_recs.clone();
    for rec in &mut zeroed_write {
        if let StreamRecord::Write { data, .. } = rec {
            data.fill(0);
        }
    }
    assert!(matches!(
        recv_stream_with_base_and_tracker(
            &mut r_pool,
            &mut r_dev,
            &mut r_tracker,
            &mut r_base,
            m2,
            &valid_inc_hdr,
            &zeroed_write,
            None,
            false,
            125
        ),
        Err(BaseRecvError::Recv(RecvError::Stream(
            StreamError::AllZeroWrite
        )))
    ));
    snap.assert_unchanged(&r_pool, &r_dev, &r_base, "all-zero Write payload");

    // (h) Final logical_blake3 mismatch (header target_root_logical flipped;
    // valid wire records mutate file in-TXG then roll back with zero flushes).
    let mut bad_target_hdr = valid_inc_hdr;
    bad_target_hdr.target_root_logical[0] ^= 0x55;
    let bad_target_wire = encode_stream(&bad_target_hdr, &valid_inc_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &bad_target_wire,
        None,
        false,
        126,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
    ));
    snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "target logical_blake3 mismatch",
    );

    // (i) Payload bit-flip inside Write data (header untouched) -> TargetDigestMismatch.
    let mut flipped_recs = valid_inc_recs.clone();
    for rec in &mut flipped_recs {
        if let StreamRecord::Write { data, .. } = rec {
            data[17] ^= 0x01;
        }
    }
    let flipped_wire = encode_stream(&valid_inc_hdr, &flipped_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &flipped_wire,
        None,
        false,
        127,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
    ));
    snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "payload bit-flip inside Write",
    );

    // (j) Dropped Write record (re-encoded with matching End.record_count) -> TargetDigestMismatch.
    let dropped_recs: Vec<StreamRecord> = valid_inc_recs
        .iter()
        .filter(|r| !matches!(r, StreamRecord::Write { .. }))
        .cloned()
        .collect();
    assert_eq!(dropped_recs.len() + 1, valid_inc_recs.len());
    let dropped_wire = encode_stream(&valid_inc_hdr, &dropped_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &dropped_wire,
        None,
        false,
        128,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
    ));
    snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "dropped Write record",
    );

    // (k) Reordered records: Write for a new object before its Object record -> ObjectNotFound.
    let unalloc_id = ObjectId::new(2);
    let mut reordered_recs = valid_inc_recs.clone();
    reordered_recs.push(StreamRecord::Write {
        id: unalloc_id,
        block_idx: 0,
        data: make_block(99, false),
    });
    reordered_recs.push(StreamRecord::Object {
        id: unalloc_id,
        obj_type: ObjectType::FileData,
        replace: true,
        nlevels: 1,
        mode: 0o100_644,
        size: BLOCK_SIZE as u64,
        uid: 0,
        gid: 0,
        nlink: 1,
        flags: 0,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
    });
    let reordered_wire = encode_stream(&valid_inc_hdr, &reordered_recs).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &reordered_wire,
        None,
        false,
        129,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Recv(RecvError::ObjectNotFound(id)) if id == unalloc_id
    ));
    snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "reordered Write before Object",
    );

    // (l) Duplicated identical Write record (pinned current behavior on a separate
    // pool: write_object_blocks deduplicates last-write-wins so digest matches).
    let mut dup_dev = SimBlockDev::new(layout.total_blocks());
    let mut dup_pool = Pool::new_empty(layout, [0x53; 32], 64).unwrap();
    let mut dup_base = AgentBaseState::with_lineage(lineage);
    let mut dup_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut dup_pool,
        &mut dup_dev,
        &mut dup_tracker,
        &mut dup_base,
        m1,
        &wire1,
        Some(sum1.root_dir_id),
        false,
        100,
    )
    .unwrap();
    let mut dup_recs = valid_inc_recs.clone();
    let dup_write = valid_inc_recs
        .iter()
        .find(|r| matches!(r, StreamRecord::Write { .. }))
        .cloned()
        .expect("incremental stream has a Write record");
    dup_recs.push(dup_write);
    let dup_wire = encode_stream(&valid_inc_hdr, &dup_recs).unwrap();
    let dup_sum = recv_bytes_with_base_and_tracker(
        &mut dup_pool,
        &mut dup_dev,
        &mut dup_tracker,
        &mut dup_base,
        m2,
        &dup_wire,
        None,
        false,
        130,
    )
    .expect("duplicated identical Write currently deduplicates cleanly");
    assert_eq!(
        dup_sum.root_logical_blake3,
        valid_inc_hdr.target_root_logical
    );
    assert_datasets_equal(
        &mut s_pool,
        &mut s_dev,
        &mut dup_pool,
        &mut dup_dev,
        8,
        &BTreeMap::new(),
    );

    // Power-loss reopen on r_pool must still read back original S1 byte-for-byte
    // after all rejected attempts.
    let mut check_dev = SimBlockDev::open_from_image(r_dev.durable_bytes().to_vec()).unwrap();
    let reopened = Pool::open(&mut check_dev, layout, None, 64)
        .unwrap()
        .unwrap();
    assert_eq!(reopened.committed_txg(), Txg::new(1));
    assert_eq!(
        reopened.objset().root().logical_blake3().unwrap(),
        s1_logical
    );
    let r_f1 = read_dnode_unchecked(&reopened, &mut check_dev, f1.id).unwrap();
    let mut got = [0u8; BLOCK_SIZE];
    read_object_block(
        &mut check_dev,
        &mut BlockCache::new(8).unwrap(),
        &layout,
        &r_f1,
        0,
        &mut got,
    )
    .unwrap();
    assert_eq!(got, *make_block(1, false));

    // Positive control: applying the unmodified valid_inc_wire to r_pool after
    // all rejections succeeds cleanly and matches S2 byte-for-byte.
    let pos_sum = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &valid_inc_wire,
        None,
        false,
        131,
    )
    .expect("positive control valid_inc_wire must succeed after rejections");
    assert_eq!(
        pos_sum.root_logical_blake3,
        valid_inc_hdr.target_root_logical
    );
    assert_eq!(r_base.current().unwrap().manifest_id, m2);
    assert_eq!(r_base.current().unwrap().local_txg, Txg::new(2));
    assert_datasets_equal(
        &mut s_pool,
        &mut s_dev,
        &mut r_pool,
        &mut r_dev,
        8,
        &BTreeMap::new(),
    );
}

#[test]
fn enospc_mid_recv_rolls_back_cleanly() {
    let sender_layout = test_layout(256);
    let small_layout = test_layout(64); // minimum data blocks
    let lineage = [0xD6; 16];

    let mut s_dev = SimBlockDev::new(sender_layout.total_blocks());
    let mut s_pool = Pool::new_empty(sender_layout, [0x54; 32], 64).unwrap();
    let f1 = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            f1,
            0,
            &make_block(1, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 10, false, false).unwrap();
    let s1_bp = *s_pool.objset().root_bp();
    let s1_logical = s_pool.objset().root().logical_blake3().unwrap();
    let m1 = manifest_id!(mid_from_seed(71));
    let (sum1, wire1) = send_full_bytes(&mut s_pool, &mut s_dev, lineage);
    let mut s_base = AgentBaseState::with_lineage(lineage);
    s_base
        .set_from_pin(m1, s1_logical, s_pool.committed_txg(), lineage)
        .unwrap();

    // Write 62 incompressible blocks so a 64-data-block destination runs out of space mid-recv.
    for idx in 1..=62u64 {
        s_pool
            .write_object_block(
                &mut s_dev,
                f1,
                idx,
                &make_block(100 + idx, false),
                Some((idx + 1) * BLOCK_SIZE as u64),
                false,
            )
            .unwrap();
    }
    s_pool.commit_txg(&mut s_dev, 20, false, false).unwrap();
    let (_sum2, big_inc_wire) = send_inc_bytes(&mut s_pool, &mut s_dev, &s_base, &s1_bp, lineage);
    let m2 = manifest_id!(mid_from_seed(72));

    let mut r_dev = SimBlockDev::new(small_layout.total_blocks());
    let mut r_pool = Pool::new_empty(small_layout, [0x55; 32], 64).unwrap();
    let mut r_base = AgentBaseState::with_lineage(lineage);
    let mut r_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m1,
        &wire1,
        Some(sum1.root_dir_id),
        false,
        100,
    )
    .unwrap();
    let snap = PoolSnapshot::capture(&r_pool, &r_dev, &r_base);

    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &big_inc_wire,
        None,
        false,
        110,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            BaseRecvError::Recv(RecvError::Txg(TxgError::Cow(CowError::NoSpace)))
        ),
        "expected ENOSPC (NoSpace), got {err:?}"
    );
    assert_eq!(r_pool.state(), VolumeState::Clean);
    snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "ENOSPC mid-recv rollback",
    );

    r_dev.crash_power_loss();
    let reopened = Pool::open(&mut r_dev, small_layout, None, 64)
        .unwrap()
        .unwrap();
    assert_eq!(reopened.committed_txg(), Txg::new(1));
    assert_eq!(
        reopened.objset().root().logical_blake3().unwrap(),
        s1_logical
    );
    let dn = read_dnode_unchecked(&reopened, &mut r_dev, f1.id).unwrap();
    let mut got = [0u8; BLOCK_SIZE];
    read_object_block(
        &mut r_dev,
        &mut BlockCache::new(8).unwrap(),
        &small_layout,
        &dn,
        0,
        &mut got,
    )
    .unwrap();
    assert_eq!(got, *make_block(1, false));
}

// ===========================================================================
// 5. Sibling fallback, rollback, and branch switch
// ===========================================================================

#[test]
fn sibling_fallback_rollback_and_branch_switch() {
    let layout = test_layout(256);
    let lineage_1 = [0xE1; 16];
    let lineage_2 = [0xE2; 16];

    // Build common base B at TXG 1.
    let mut b_dev = SimBlockDev::new(layout.total_blocks());
    let mut b_pool = Pool::new_empty(layout, [0x61; 32], 64).unwrap();
    let f1 = b_pool
        .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let f2 = b_pool
        .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_644, 0, 0, 2)
        .unwrap();
    let f3 = b_pool
        .alloc_object(&mut b_dev, ObjectType::FileData, 0o100_644, 0, 0, 3)
        .unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            f1,
            0,
            &make_block(10, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            f2,
            0,
            &make_block(20, true),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    b_pool
        .write_object_block(
            &mut b_dev,
            f3,
            0,
            &make_block(30, false),
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    b_pool.commit_txg(&mut b_dev, 10, true, false).unwrap();
    let base_b_bp = *b_pool.objset().root_bp();
    let base_b_logical = b_pool.objset().root().logical_blake3().unwrap();
    let m_b = manifest_id!(mid_from_seed(50));
    let (sum_b, wire_b) = send_full_bytes(&mut b_pool, &mut b_dev, lineage_1);
    let b_image = b_dev.durable_bytes().to_vec();

    // Fork sibling S1 (lineage_1) from B's disk image.
    let mut s1_dev = SimBlockDev::open_from_image(b_image.clone()).unwrap();
    let mut s1_pool = Pool::open(&mut s1_dev, layout, None, 64).unwrap().unwrap();
    let mut s1_base = AgentBaseState::with_lineage(lineage_1);
    s1_base
        .set_from_pin(m_b, base_b_logical, s1_pool.committed_txg(), lineage_1)
        .unwrap();
    s1_pool
        .write_object_block(&mut s1_dev, f1, 0, &make_block(111, false), None, false)
        .unwrap();
    // Overwrite f3 block 0 (an object completely untouched by B -> S2) so forging
    // the entire header in 5b2 passes base checks and must be caught by TargetDigestMismatch.
    s1_pool
        .write_object_block(&mut s1_dev, f3, 0, &make_block(112, false), None, false)
        .unwrap();
    s1_pool.commit_txg(&mut s1_dev, 20, true, false).unwrap();
    let (sum_s1, wire_s1) =
        send_inc_bytes(&mut s1_pool, &mut s1_dev, &s1_base, &base_b_bp, lineage_1);
    let m_s1 = manifest_id!(mid_from_seed(51));
    s1_base
        .set_from_pin(
            m_s1,
            sum_s1.header.target_root_logical,
            s1_pool.committed_txg(),
            lineage_1,
        )
        .unwrap();

    // Fork sibling S2 (lineage_2) from B's disk image with diverging writes at TXG 2 and TXG 3.
    let mut s2_dev = SimBlockDev::open_from_image(b_image).unwrap();
    let mut s2_pool = Pool::open(&mut s2_dev, layout, None, 64).unwrap().unwrap();
    let mut s2_base = AgentBaseState::with_lineage(lineage_2);
    s2_base
        .set_from_pin(m_b, base_b_logical, s2_pool.committed_txg(), lineage_2)
        .unwrap();
    s2_pool
        .write_object_block(&mut s2_dev, f1, 0, &make_block(222, false), None, false)
        .unwrap();
    s2_pool
        .write_object_block(&mut s2_dev, f2, 0, &make_block(223, true), None, true)
        .unwrap();
    s2_pool.commit_txg(&mut s2_dev, 21, true, false).unwrap();
    let (sum_b_to_s2, wire_b_to_s2) =
        send_inc_bytes(&mut s2_pool, &mut s2_dev, &s2_base, &base_b_bp, lineage_2);
    let m_s2 = manifest_id!(mid_from_seed(52));
    s2_base
        .set_from_pin(
            m_s2,
            sum_b_to_s2.header.target_root_logical,
            s2_pool.committed_txg(),
            lineage_2,
        )
        .unwrap();
    let s2_bp = *s2_pool.objset().root_bp();

    // Advance S2 -> S3 on lineage_2 so we can verify incrementals resume cleanly after fallback.
    s2_pool
        .write_object_block(
            &mut s2_dev,
            f2,
            1,
            &make_block(224, true),
            Some(2 * BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    s2_pool.commit_txg(&mut s2_dev, 30, true, false).unwrap();
    let (sum_s3, wire_s3) = send_inc_bytes(&mut s2_pool, &mut s2_dev, &s2_base, &s2_bp, lineage_2);
    let m_s3 = manifest_id!(mid_from_seed(53));

    // Destination receives B, then S1 (on lineage_1).
    let mut r_dev = SimBlockDev::new(layout.total_blocks());
    let mut r_pool = Pool::new_empty(layout, [0x62; 32], 64).unwrap();
    let mut r_base = AgentBaseState::with_lineage(lineage_1);
    let mut r_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_b,
        &wire_b,
        Some(sum_b.root_dir_id),
        true,
        100,
    )
    .unwrap();
    recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s1,
        &wire_s1,
        Some(sum_s1.root_dir_id),
        true,
        110,
    )
    .unwrap();
    assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);
    let r_snap = PoolSnapshot::capture(&r_pool, &r_dev, &r_base);

    // 5a: Sibling incremental B -> S2 sent onto destination sitting on S1 MUST be rejected!
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s2,
        &wire_b_to_s2,
        None,
        true,
        120,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::LineageMismatch { .. })
    ));
    r_snap.assert_unchanged(&r_pool, &r_dev, &r_base, "sibling B->S2 onto S1");

    // 5b: Even forging lineage_id = lineage_1 on incremental B -> S2 is rejected!
    let (hdr_b_to_s2, recs_b_to_s2) = decode_stream(&wire_b_to_s2).unwrap();
    let mut forged_hdr = hdr_b_to_s2;
    forged_hdr.lineage_id = lineage_1;
    let forged_wire = encode_stream(&forged_hdr, &recs_b_to_s2).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s2,
        &forged_wire,
        None,
        true,
        121,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BaseRecvError::Base(BaseRecordError::BaseManifestMismatch { .. })
    ));
    r_snap.assert_unchanged(
        &r_pool,
        &r_dev,
        &r_base,
        "forged-lineage sibling incremental",
    );

    // 5b2: Last line of defense — forge the ENTIRE header (lineage, base manifest_id,
    // and base root_logical) to match S1 on incremental B -> S2. Because S1 modified
    // f3 block 0 (an object untouched by B -> S2), TargetDigestMismatch catches it and rolls back.
    let mut full_forged_hdr = hdr_b_to_s2;
    full_forged_hdr.lineage_id = lineage_1;
    let forged_base = full_forged_hdr.base.as_mut().unwrap();
    forged_base.manifest_id = m_s1;
    forged_base.root_logical = sum_s1.header.target_root_logical;
    let full_forged_wire = encode_stream(&full_forged_hdr, &recs_b_to_s2).unwrap();
    let err = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s2,
        &full_forged_wire,
        None,
        true,
        122,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            BaseRecvError::Recv(RecvError::TargetDigestMismatch { .. })
        ),
        "expected TargetDigestMismatch on full-header forge, got {err:?}"
    );
    r_snap.assert_unchanged_allowing_unflushed_writes(
        &r_pool,
        &r_dev,
        &r_base,
        "full-header-forged sibling incremental",
    );

    // 5c: Sender side rejects cross-lineage send_incremental_with_base with zero I/O
    // and signals should_fallback_to_full() == true.
    let s1_reads_before = s1_dev.read_ops();
    let mut sink = EncodedStreamSink::new(|_c: &[u8]| -> Result<(), ()> { Ok(()) });
    let s1_target_bp = *s1_pool.objset().root_bp();
    let send_err = send_incremental_with_base(
        &mut s1_dev,
        s1_pool.cache_mut(),
        &layout,
        &s1_base,
        &base_b_bp,
        &s1_target_bp,
        lineage_2,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(
        send_err,
        BaseSendError::Base(BaseRecordError::LineageMismatch { .. })
    ));
    assert!(send_err.should_fallback_to_full());
    assert_eq!(
        s1_dev.read_ops(),
        s1_reads_before,
        "rejected send must do zero I/O"
    );

    // 5d: Cross-lineage set_from_pin rejected until clear_on_branch_switch.
    assert!(matches!(
        r_base.set_from_pin(
            m_s2,
            sum_b_to_s2.header.target_root_logical,
            Txg::new(2),
            lineage_2
        ),
        Err(BaseRecordError::LineageMismatch { .. })
    ));

    // 5e: clear_on_rollback clears base while retaining active_lineage; forces full send.
    let mut rb_base = r_base;
    rb_base.clear_on_rollback();
    assert_eq!(rb_base.active_lineage(), Some(lineage_1));
    assert!(rb_base.current().is_none());
    let mut sink = EncodedStreamSink::new(|_c: &[u8]| -> Result<(), ()> { Ok(()) });
    let rb_err = send_incremental_with_base(
        &mut s1_dev,
        s1_pool.cache_mut(),
        &layout,
        &rb_base,
        &base_b_bp,
        &s1_target_bp,
        lineage_1,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(
        rb_err,
        BaseSendError::Base(BaseRecordError::NoBase)
    ));
    assert!(rb_err.should_fallback_to_full());
    assert_eq!(s1_dev.read_ops(), s1_reads_before);
    // After clear_on_rollback, pinning an earlier local TXG on the same lineage succeeds.
    rb_base
        .set_from_pin(m_b, base_b_logical, Txg::new(1), lineage_1)
        .unwrap();

    // 5f: clear_on_branch_switch(lineage_2) clears base (even if same lineage) and
    // sets active_lineage = lineage_2; full-send fallback succeeds and re-establishes
    // BaseRecord so S2 -> S3 incremental works!
    let mut same_lineage_switch = r_base;
    same_lineage_switch.clear_on_branch_switch(lineage_1);
    assert!(same_lineage_switch.current().is_none());
    assert_eq!(same_lineage_switch.active_lineage(), Some(lineage_1));

    r_base.clear_on_branch_switch(lineage_2);
    assert!(r_base.current().is_none());
    assert_eq!(r_base.active_lineage(), Some(lineage_2));

    // Full send of S2 (from s2_bp) onto destination -> succeeds, switches to lineage_2!
    let mut full_s2_wire = Vec::new();
    let mut full_sink = EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
        full_s2_wire.extend_from_slice(chunk);
        Ok(())
    });
    let full_s2_sum = send_full(
        &mut s2_dev,
        s2_pool.cache_mut(),
        &layout,
        &s2_bp,
        lineage_2,
        &mut full_sink,
    )
    .unwrap();
    let rsum_full_s2 = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s2,
        &full_s2_wire,
        Some(full_s2_sum.root_dir_id),
        true,
        130,
    )
    .expect("full-send fallback to sibling S2 must succeed");
    assert_eq!(
        rsum_full_s2.root_logical_blake3,
        sum_b_to_s2.header.target_root_logical
    );
    assert_eq!(r_base.active_lineage(), Some(lineage_2));
    assert_eq!(r_base.current().unwrap().manifest_id, m_s2);
    assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);

    // Chained incremental S2 -> S3 now succeeds on destination!
    let rsum_s3 = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m_s3,
        &wire_s3,
        Some(sum_s3.root_dir_id),
        true,
        140,
    )
    .expect("incremental S2 -> S3 after full fallback must succeed");
    assert_eq!(
        rsum_s3.root_logical_blake3,
        sum_s3.header.target_root_logical
    );
    assert_tracker_drains_cleanly(&mut r_pool, &mut r_tracker);
    assert_datasets_equal(
        &mut s2_pool,
        &mut s2_dev,
        &mut r_pool,
        &mut r_dev,
        8,
        &BTreeMap::new(),
    );

    // 5g: Common-ancestor fallback (B -> S2) onto a destination restored at B!
    let mut anc_dev = SimBlockDev::new(layout.total_blocks());
    let mut anc_pool = Pool::new_empty(layout, [0x63; 32], 64).unwrap();
    let mut anc_base = AgentBaseState::with_lineage(lineage_1);
    let mut anc_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut anc_pool,
        &mut anc_dev,
        &mut anc_tracker,
        &mut anc_base,
        m_b,
        &wire_b,
        Some(sum_b.root_dir_id),
        true,
        150,
    )
    .unwrap();
    anc_base.clear_on_branch_switch(lineage_2);
    anc_base
        .set_from_pin(m_b, base_b_logical, anc_pool.committed_txg(), lineage_2)
        .unwrap();
    let rsum_anc = recv_bytes_with_base_and_tracker(
        &mut anc_pool,
        &mut anc_dev,
        &mut anc_tracker,
        &mut anc_base,
        m_s2,
        &wire_b_to_s2,
        Some(sum_b_to_s2.root_dir_id),
        true,
        160,
    )
    .expect("common-ancestor B -> S2 fallback must succeed");
    assert_eq!(
        rsum_anc.root_logical_blake3,
        sum_b_to_s2.header.target_root_logical
    );
    assert_eq!(anc_base.current().unwrap().manifest_id, m_s2);
    assert_tracker_drains_cleanly(&mut anc_pool, &mut anc_tracker);
    // And verify S3 incremental chains directly after common-ancestor fallback!
    let rsum_anc_s3 = recv_bytes_with_base_and_tracker(
        &mut anc_pool,
        &mut anc_dev,
        &mut anc_tracker,
        &mut anc_base,
        m_s3,
        &wire_s3,
        Some(sum_s3.root_dir_id),
        true,
        170,
    )
    .unwrap();
    assert_eq!(
        rsum_anc_s3.root_logical_blake3,
        sum_s3.header.target_root_logical
    );
    assert_tracker_drains_cleanly(&mut anc_pool, &mut anc_tracker);
    assert_datasets_equal(
        &mut s2_pool,
        &mut s2_dev,
        &mut anc_pool,
        &mut anc_dev,
        8,
        &BTreeMap::new(),
    );
}

// ===========================================================================
// 6. Crash during incremental recv leaves old root & BaseRecord intact
// ===========================================================================

#[test]
fn crash_during_incremental_recv_preserves_old_root_and_base_record() {
    let layout = test_layout(256);
    let lineage = [0xF5; 16];

    let mut s_dev = SimBlockDev::new(layout.total_blocks());
    let mut s_pool = Pool::new_empty(layout, [0x71; 32], 64).unwrap();
    let f1 = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let old_bytes = make_block(1001, false);
    let new_bytes = make_block(1002, false);
    s_pool
        .write_object_block(
            &mut s_dev,
            f1,
            0,
            &old_bytes,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 10, false, false).unwrap();
    let base_bp = *s_pool.objset().root_bp();
    let old_logical = s_pool.objset().root().logical_blake3().unwrap();
    let m1 = manifest_id!(mid_from_seed(61));
    let (sum1, wire1) = send_full_bytes(&mut s_pool, &mut s_dev, lineage);
    let mut s_base = AgentBaseState::with_lineage(lineage);
    s_base
        .set_from_pin(m1, old_logical, s_pool.committed_txg(), lineage)
        .unwrap();

    s_pool
        .write_object_block(
            &mut s_dev,
            f1,
            0,
            &new_bytes,
            Some(BLOCK_SIZE as u64),
            false,
        )
        .unwrap();
    let f2 = s_pool
        .alloc_object(&mut s_dev, ObjectType::FileData, 0o100_644, 0, 0, 2)
        .unwrap();
    s_pool
        .write_object_block(
            &mut s_dev,
            f2,
            0,
            &make_block(1003, true),
            Some(BLOCK_SIZE as u64),
            true,
        )
        .unwrap();
    s_pool.commit_txg(&mut s_dev, 20, true, false).unwrap();
    let new_logical = s_pool.objset().root().logical_blake3().unwrap();
    let (sum2, wire2) = send_inc_bytes(&mut s_pool, &mut s_dev, &s_base, &base_bp, lineage);
    let m2 = manifest_id!(mid_from_seed(62));

    // Part B (run first so we measure the exact write/flush op counts for Part A):
    // Record every write & flush boundary during a succeeding incremental recv and
    // deep-read every DropAll, KeepAll, and fixed-seed RandomSubset image against
    // the full old or new LogicalDataset snapshot.
    let mut r_dev = SimBlockDev::new(layout.total_blocks()).with_recording(false);
    let mut r_pool = Pool::new_empty(layout, [0x73; 32], 64).unwrap();
    let mut r_base = AgentBaseState::with_lineage(lineage);
    let mut r_tracker = ReleaseTracker::new();
    recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m1,
        &wire1,
        Some(sum1.root_dir_id),
        false,
        100,
    )
    .unwrap();
    let empty_extras = BTreeMap::new();
    let old_dataset = snapshot_logical_dataset(&mut r_pool, &mut r_dev, 8, &empty_extras);

    let writes_before = r_dev.write_ops();
    let flushes_before = r_dev.flush_ops();
    r_dev.clear_recorder();
    r_dev.set_recording(true);
    let rsum = recv_bytes_with_base_and_tracker(
        &mut r_pool,
        &mut r_dev,
        &mut r_tracker,
        &mut r_base,
        m2,
        &wire2,
        Some(sum2.root_dir_id),
        true,
        110,
    )
    .unwrap();
    assert_eq!(rsum.root_logical_blake3, new_logical);
    let inc_write_count = r_dev.write_ops() - writes_before;
    let inc_flush_count = r_dev.flush_ops() - flushes_before;
    assert!(inc_write_count > 0);
    assert!(inc_flush_count >= 2);
    let new_dataset = snapshot_logical_dataset(&mut r_pool, &mut r_dev, 8, &empty_extras);

    let mut images = r_dev.enumerate_boundary_images(SubsetPolicy::DropAll);
    images.extend(r_dev.enumerate_write_boundary_images());
    for seed in [0x1111_2222u64, 0x3333_4444, 0x5555_6666, 0x7777_8888] {
        images.extend(r_dev.enumerate_boundary_images(SubsetPolicy::RandomSubset { seed }));
    }

    let mut saw_old = false;
    let mut saw_new = false;
    for img in images {
        let mut cdev = SimBlockDev::open_from_image(img).unwrap();
        let mut reopened = Pool::open(&mut cdev, layout, None, 64).unwrap().unwrap();
        let recovered = snapshot_logical_dataset(&mut reopened, &mut cdev, 8, &empty_extras);
        if recovered.logical_digest == old_logical {
            assert_eq!(reopened.committed_txg(), Txg::new(1));
            assert_eq!(
                recovered, old_dataset,
                "recovered old image must match full old dataset"
            );
            saw_old = true;
        } else {
            assert_eq!(recovered.logical_digest, new_logical);
            assert_eq!(reopened.committed_txg(), Txg::new(2));
            assert_eq!(
                recovered, new_dataset,
                "recovered new image must match full new dataset"
            );
            saw_new = true;
        }
    }
    assert!(saw_old && saw_new);

    // Part A: Inject faults on EVERY flush (Barrier #1 & #2) and EVERY write index
    // during incremental recv; verify BaseRecord stays strictly unchanged and
    // power-loss reopen recovers the full intact old dataset (TXG 1).
    let mut fault_cases = Vec::new();
    for offset in 0..inc_flush_count {
        fault_cases.push((FaultTarget::Flush, offset));
    }
    for offset in 0..inc_write_count {
        fault_cases.push((FaultTarget::Write, offset));
    }

    for (target, offset) in fault_cases {
        let mut r_dev = SimBlockDev::new(layout.total_blocks());
        let mut r_pool = Pool::new_empty(layout, [0x72; 32], 64).unwrap();
        let mut r_base = AgentBaseState::with_lineage(lineage);
        let mut r_tracker = ReleaseTracker::new();
        recv_bytes_with_base_and_tracker(
            &mut r_pool,
            &mut r_dev,
            &mut r_tracker,
            &mut r_base,
            m1,
            &wire1,
            Some(sum1.root_dir_id),
            false,
            100,
        )
        .unwrap();
        let expected_base = r_base;
        let op_idx = match target {
            FaultTarget::Flush => r_dev.flush_ops() + offset,
            FaultTarget::Write => r_dev.write_ops() + offset,
            FaultTarget::Read => unreachable!(),
        };
        r_dev.set_fault_plan(FaultPlan::none().with_rule(target, op_idx, BlockIoError::IoError));

        let err = recv_bytes_with_base_and_tracker(
            &mut r_pool,
            &mut r_dev,
            &mut r_tracker,
            &mut r_base,
            m2,
            &wire2,
            Some(sum2.root_dir_id),
            true,
            110,
        )
        .unwrap_err();
        assert!(err.is_io_error());
        assert_eq!(r_pool.state(), VolumeState::Failed);
        assert_eq!(
            r_base, expected_base,
            "failed incremental recv must never mutate BaseRecord ({target:?} +{offset})"
        );

        r_dev.crash_power_loss();
        r_dev.reset_faults();
        let mut reopened = Pool::open(&mut r_dev, layout, None, 64).unwrap().unwrap();
        assert_eq!(reopened.committed_txg(), Txg::new(1));
        let recovered = snapshot_logical_dataset(&mut reopened, &mut r_dev, 8, &empty_extras);
        assert_eq!(
            recovered, old_dataset,
            "reopen after {target:?} +{offset} fault must recover intact old dataset"
        );
    }
}
