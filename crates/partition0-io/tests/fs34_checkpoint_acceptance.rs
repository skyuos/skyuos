//! End-to-end Milestone M1 final acceptance suite (`FS34`).
//!
//! Exercises the full checkpoint pipeline across `snapfs-core` (`SnapFs`,
//! `CheckpointStep`, `Pool`, `SendHoldTable`, `ReleaseTracker`, `send_full`,
//! `send_incremental_with_base`, `recv_bytes_with_base_and_tracker`) and
//! `partition0-io` (`CheckpointStreamer`, `CheckpointPublisher`,
//! `MockObjectStore`, `PackfileReader`, `PackIndex`, `CheckpointManifest`):
//!
//! 1. Pause `send` mid-stream (full and chained incremental checkpoint sends)
//!    while mutating and overwriting the live dataset aggressively enough to
//!    wrap the 32-slot uberblock ring (> 32–45 TXGs, asserting slot `0` wrap
//!    and overwrite of the checkpoint's original uberblock slot), resume
//!    `send`, publish to `MockObjectStore`, drain `SnapRelease`, and restore
//!    every published checkpoint onto a fresh destination pool with a distinct
//!    layout while asserting exact `logical_blake3` and deep byte-for-byte +
//!    metadata equality.
//! 2. Rule 2 `Pool::delete_snapshot` while a paused `send` hold protects
//!    freed blocks across a 32-slot ring wrap, plus overlapping two-hold
//!    lag-one streaming (`MAX_SEND_HOLDS == 2`) with both checkpoints
//!    published to and restored from `MockObjectStore`.
//! 3. Crash injection at every boundary using a local crash-capturing
//!    `CrashBlockDev` (`DropAll`, `KeepAll`, `RandomSubset`, and per-write /
//!    per-flush `FaultPlan`) around pre-hold, checkpoint hold, mid-send-paused
//!    mutations, post-ring-wrap commit, Rule 2 deletion while held,
//!    pre-release, and post-release, plus `drop_all_on_restart` /
//!    `drop_all_with_revokes` stale-hold recovery and zero block leaks.
//! 4. Partial object-store uploads (`inject_partial_upload` on packfile, index,
//!    and manifest), corrupted confirmation checksum detection, mid-stream
//!    `CancelSignal::Restart` and live `SnapRevoke` aborts keeping the old
//!    published head intact, idempotent publish retry, and full-send fallback
//!    after rollback.
//! 5. Mid-`recv` crash boundaries (Barrier #1 / #2, per-write / per-flush
//!    enumeration and fault injection) when restoring published checkpoints
//!    from `MockObjectStore`.
//! 6. `FS22` `CheckpointStep` + `SnapFs` contract: `SnapAck::decode`, two-hold
//!    `Skipped`, `ReserveExceeded` and `AllocatorPressure` (`NoSpace`)
//!    revocations on write and commit paths, crash-after-doorbell reopen, and
//!    stale-release rejection.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use ckpt_types::{CheckpointManifest, ManifestId, ObjectRef, DIGEST_128_LEN};
use frame_api::UntypedSliceOps;
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapAckStatus,
    SnapCommitAckNotice, SnapRelease, SnapReleaseOutcome, SnapRevoke, SnapRevokeReason,
    EV_SNAP_DOORBELL, SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_DATA,
    SNAP_CTRL_P2G_RING, SNAP_RELEASE_LEN,
};
use p0_frame::mock::{MockArenaView, MockP0Frame};
use p0_frame::P0Frame;
use partition0_io::{
    manifest_object_key, AgentId, AgentStreamConfig, CancelSignal, CheckpointPublisher,
    CheckpointStreamer, EntropySource, FallbackReason, IdentityError, MockObjectStore, ObjectStore,
    ObjectStoreError, P0FrameEventInjector, PackIndex, PackfileReader, PublishMetadata,
    PublishPhase, PublishedCheckpoint, PublisherConfig, PublisherError, SendMode, StagedCheckpoint,
    StreamerError, TenantId, VolumeBlockReader, PACKFILE_DEK_LEN,
};
use snapfs_core::{
    encode_g2p_revoke_slot, read_object_block, recv_bytes_with_base_and_tracker,
    validate_block_range, AgentBaseState, BlkPtr, BlockCache, BlockId, BlockIo, BlockIoError,
    CheckpointAck, CheckpointStep, CreateAttrs, FsOps, NoHoldHook, ObjHandle, ObjectId, ObjectType,
    Pool, PoolLayout, ReleaseTracker, SendHoldTable, SnapFs, SnapReleaseApplied, Txg, Uberblock,
    VolumeState, BLOCK_SIZE, DEFAULT_LOG_BLOCKS, MAX_SEND_HOLDS, UBERBLOCK_RING_SLOTS,
};

// ============================================================================
// Deterministic RNG for CK04/CK05 packfile and index sealing
// ============================================================================

struct TestRng(u64);

impl EntropySource for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

struct LocalRng(u64);

impl LocalRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn gen_range_usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() as usize) % bound
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

// ============================================================================
// Self-contained crash-capturing BlockDevice (mirrors snapfs-sim::SimBlockDev)
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OpKind {
    Write { start: BlockId, block_count: usize },
    Flush,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum FaultTarget {
    Read,
    Write,
    Flush,
}

#[derive(Clone, Debug, Default)]
struct FaultPlan {
    fail_read_at: Option<usize>,
    fail_write_at: Option<usize>,
    fail_flush_at: Option<usize>,
    partial_on_write_error: bool,
}

impl FaultPlan {
    fn none() -> Self {
        Self::default()
    }

    fn check(&self, target: FaultTarget, op_index: usize) -> Option<BlockIoError> {
        let hit = match target {
            FaultTarget::Read => self.fail_read_at == Some(op_index),
            FaultTarget::Write => self.fail_write_at == Some(op_index),
            FaultTarget::Flush => self.fail_flush_at == Some(op_index),
        };
        hit.then_some(BlockIoError::IoError)
    }
}

#[derive(Clone, Debug)]
struct PendingWrite {
    block: BlockId,
    data: Vec<u8>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SubsetPolicy {
    DropAll,
    KeepAll,
    RandomSubset { seed: u64 },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct CrashPoint {
    op_index: usize,
    kind: OpKind,
}

#[derive(Clone, Debug)]
struct PendingEpoch {
    durable_epoch: usize,
    writes: Vec<PendingWrite>,
}

#[derive(Copy, Clone, Debug)]
struct RecordedState {
    point: CrashPoint,
    pending_epoch: usize,
    pending_len: usize,
}

#[derive(Clone, Debug, Default)]
struct CrashRecorder {
    durable_epochs: Vec<Vec<u8>>,
    pending_epochs: Vec<PendingEpoch>,
    states: Vec<RecordedState>,
}

impl CrashRecorder {
    fn new(durable: &[u8], pending: &[PendingWrite]) -> Self {
        let mut r = Self::default();
        r.sync_baseline(durable, pending);
        r
    }

    fn sync_baseline(&mut self, durable: &[u8], pending: &[PendingWrite]) {
        let durable_epoch = self.durable_epochs.len();
        self.durable_epochs.push(durable.to_vec());
        self.pending_epochs.push(PendingEpoch {
            durable_epoch,
            writes: pending.to_vec(),
        });
    }

    fn push_pending(&mut self, write: &PendingWrite) {
        if let Some(ep) = self.pending_epochs.last_mut() {
            ep.writes.push(write.clone());
        }
    }

    fn record_flush(&mut self, durable: &[u8]) {
        let durable_epoch = self.durable_epochs.len();
        self.durable_epochs.push(durable.to_vec());
        self.pending_epochs.push(PendingEpoch {
            durable_epoch,
            writes: Vec::new(),
        });
    }

    fn record_power_loss(&mut self) {
        if let Some(curr) = self.pending_epochs.last() {
            let durable_epoch = curr.durable_epoch;
            self.pending_epochs.push(PendingEpoch {
                durable_epoch,
                writes: Vec::new(),
            });
        }
    }

    fn record_point(&mut self, kind: OpKind) {
        let Some(ep) = self.pending_epochs.last() else {
            return;
        };
        let point = CrashPoint {
            op_index: self.states.len(),
            kind,
        };
        self.states.push(RecordedState {
            point,
            pending_epoch: self.pending_epochs.len() - 1,
            pending_len: ep.writes.len(),
        });
    }

    fn len(&self) -> usize {
        self.states.len()
    }

    fn point(&self, idx: usize) -> Option<CrashPoint> {
        self.states.get(idx).map(|s| s.point)
    }

    fn image_at(&self, idx: usize, policy: SubsetPolicy) -> Option<Vec<u8>> {
        let state = self.states.get(idx)?;
        let pe = &self.pending_epochs[state.pending_epoch];
        let durable = &self.durable_epochs[pe.durable_epoch];
        let pending = &pe.writes[..state.pending_len];
        Some(apply_subset(durable, pending, policy))
    }
}

fn apply_subset(durable: &[u8], pending: &[PendingWrite], policy: SubsetPolicy) -> Vec<u8> {
    let mut img = durable.to_vec();
    match policy {
        SubsetPolicy::DropAll => {}
        SubsetPolicy::KeepAll => {
            for pw in pending {
                let off = pw.block.get() as usize * BLOCK_SIZE;
                img[off..off + pw.data.len()].copy_from_slice(&pw.data);
            }
        }
        SubsetPolicy::RandomSubset { seed } => {
            let mut rng = LocalRng(seed);
            let mut indices: Vec<usize> = (0..pending.len()).filter(|_| rng.next_bool()).collect();
            rng.shuffle(&mut indices);
            for i in indices {
                let pw = &pending[i];
                let off = pw.block.get() as usize * BLOCK_SIZE;
                img[off..off + pw.data.len()].copy_from_slice(&pw.data);
            }
        }
    }
    img
}

#[derive(Clone, Debug)]
struct CrashBlockDev {
    durable: Vec<u8>,
    pending: Vec<PendingWrite>,
    faults: FaultPlan,
    read_ops: usize,
    write_ops: usize,
    flush_ops: usize,
    recording: bool,
    recorder: CrashRecorder,
}

impl CrashBlockDev {
    fn new(num_blocks: u64) -> Self {
        let len = (num_blocks as usize) * BLOCK_SIZE;
        Self {
            durable: vec![0u8; len],
            pending: Vec::new(),
            faults: FaultPlan::none(),
            read_ops: 0,
            write_ops: 0,
            flush_ops: 0,
            recording: false,
            recorder: CrashRecorder::default(),
        }
    }

    fn from_image(image: Vec<u8>) -> Self {
        assert!(image.len().is_multiple_of(BLOCK_SIZE));
        Self {
            durable: image,
            pending: Vec::new(),
            faults: FaultPlan::none(),
            read_ops: 0,
            write_ops: 0,
            flush_ops: 0,
            recording: false,
            recorder: CrashRecorder::default(),
        }
    }

    fn start_recording(&mut self) {
        self.recording = true;
        self.recorder = CrashRecorder::new(&self.durable, &self.pending);
    }

    fn reset_counters(&mut self) {
        self.read_ops = 0;
        self.write_ops = 0;
        self.flush_ops = 0;
    }

    fn set_faults(&mut self, faults: FaultPlan) {
        self.faults = faults;
    }

    fn clear_faults(&mut self) {
        self.faults = FaultPlan::none();
    }

    fn crash_power_loss(&mut self) {
        self.pending.clear();
        if self.recording {
            self.recorder.record_power_loss();
        }
    }

    fn snapshot_image(&self, policy: SubsetPolicy) -> Vec<u8> {
        apply_subset(&self.durable, &self.pending, policy)
    }

    fn durable_image(&self) -> Vec<u8> {
        self.durable.clone()
    }

    fn read_primary_ub_txg(&self, layout: &PoolLayout, slot: u64) -> Option<Txg> {
        let blk = layout.primary_ub_block(Txg::new(slot));
        let img = self.snapshot_image(SubsetPolicy::KeepAll);
        let off = blk.get() as usize * BLOCK_SIZE;
        let raw: &[u8; BLOCK_SIZE] = img[off..off + BLOCK_SIZE].try_into().ok()?;
        Uberblock::decode(raw).ok().map(|ub| ub.txg)
    }
}

impl BlockIo for CrashBlockDev {
    fn num_blocks(&self) -> u64 {
        (self.durable.len() / BLOCK_SIZE) as u64
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        let op_idx = self.read_ops;
        self.read_ops += 1;
        if let Some(err) = self.faults.check(FaultTarget::Read, op_idx) {
            return Err(err);
        }
        for i in 0..count {
            let blk = BlockId::new(start.get() + i as u64);
            let off = blk.get() as usize * BLOCK_SIZE;
            let dst = &mut buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
            dst.copy_from_slice(&self.durable[off..off + BLOCK_SIZE]);
            for pw in &self.pending {
                if pw.block == blk {
                    dst[..pw.data.len()].copy_from_slice(&pw.data);
                }
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
        let op_idx = self.write_ops;
        self.write_ops += 1;
        if let Some(err) = self.faults.check(FaultTarget::Write, op_idx) {
            if self.faults.partial_on_write_error && count > 0 {
                let half = (BLOCK_SIZE / 2).min(buf.len());
                let pw = PendingWrite {
                    block: start,
                    data: buf[..half].to_vec(),
                };
                self.pending.push(pw.clone());
                if self.recording {
                    self.recorder.push_pending(&pw);
                    self.recorder.record_point(OpKind::Write {
                        start,
                        block_count: count,
                    });
                }
            }
            return Err(err);
        }
        for i in 0..count {
            let blk = BlockId::new(start.get() + i as u64);
            let data = buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].to_vec();
            let pw = PendingWrite { block: blk, data };
            self.pending.push(pw.clone());
            if self.recording {
                self.recorder.push_pending(&pw);
            }
        }
        if self.recording {
            self.recorder.record_point(OpKind::Write {
                start,
                block_count: count,
            });
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let op_idx = self.flush_ops;
        self.flush_ops += 1;
        if let Some(err) = self.faults.check(FaultTarget::Flush, op_idx) {
            return Err(err);
        }
        for pw in self.pending.drain(..) {
            let off = pw.block.get() as usize * BLOCK_SIZE;
            self.durable[off..off + pw.data.len()].copy_from_slice(&pw.data);
        }
        if self.recording {
            self.recorder.record_flush(&self.durable);
            self.recorder.record_point(OpKind::Flush);
        }
        Ok(())
    }
}

/// Cloneable handle to a shared [`CrashBlockDev`] so `SnapFs` and a paused
/// `CheckpointStreamer` reader share the exact same simulated disk image.
#[derive(Clone)]
struct SharedDev(Rc<RefCell<CrashBlockDev>>);

impl SharedDev {
    fn new(dev: CrashBlockDev) -> Self {
        Self(Rc::new(RefCell::new(dev)))
    }

    fn from_image(image: Vec<u8>) -> Self {
        Self::new(CrashBlockDev::from_image(image))
    }

    fn borrow(&self) -> std::cell::Ref<'_, CrashBlockDev> {
        self.0.borrow()
    }

    fn borrow_mut(&self) -> std::cell::RefMut<'_, CrashBlockDev> {
        self.0.borrow_mut()
    }
}

impl BlockIo for SharedDev {
    fn num_blocks(&self) -> u64 {
        self.0.borrow().num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.0.borrow_mut().read_blocks(start, buf)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        self.0.borrow_mut().write_blocks(start, buf)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        self.0.borrow_mut().flush()
    }
}

/// Strictly data-region-guarded [`VolumeBlockReader`] matching `FS32`'s
/// `RingGuardIo`: panics if `send` ever reads either uberblock ring or the
/// intent log.
struct RingGuardReader {
    dev: SharedDev,
    layout: PoolLayout,
    reads: Rc<RefCell<u64>>,
}

impl RingGuardReader {
    fn new(dev: SharedDev, layout: PoolLayout, reads: Rc<RefCell<u64>>) -> Self {
        Self { dev, layout, reads }
    }
}

impl VolumeBlockReader for RingGuardReader {
    fn num_blocks(&self) -> u64 {
        self.dev.borrow().num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let count = validate_block_range(self.num_blocks(), start, buf.len())?;
        for off in 0..count {
            let blk = start.get() + off;
            assert!(
                blk >= self.layout.data_start().get() && blk < self.layout.data_end().get(),
                "send read outside data region: block {blk} not in [{}, {})",
                self.layout.data_start().get(),
                self.layout.data_end().get()
            );
        }
        *self.reads.borrow_mut() += count;
        self.dev.borrow_mut().read_blocks(start, buf)
    }
}

// ============================================================================
// Ground-truth logical dataset snapshot & deep comparison
// ============================================================================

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
    blocks: BTreeMap<u64, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogicalDataset {
    logical_digest: [u8; DIGEST_128_LEN],
    root_dir_id: ObjectId,
    meta_nlevels: u8,
    meta_size: u64,
    objects: BTreeMap<u64, LogicalObject>,
}

fn snapshot_logical_dataset(pool: &mut Pool, dev: &mut impl BlockIo) -> LogicalDataset {
    let layout = *pool.layout();
    let root = *pool.objset().root();
    let logical_digest = root.logical_blake3().expect("root logical_blake3");
    let mut cache = BlockCache::new(64).expect("tmp cache");
    let mut objects = BTreeMap::new();

    for raw_id in 1..root.next_object_id {
        let id = ObjectId::new(raw_id);
        let Some(dnode) = pool
            .objset()
            .read_dnode(id, dev, &mut cache, &layout)
            .expect("read_dnode")
        else {
            continue;
        };
        let size_blocks = dnode.size.div_ceil(BLOCK_SIZE as u64);
        assert!(
            size_blocks <= 256,
            "test fixture unexpectedly large: obj {raw_id} has {size_blocks} blocks"
        );
        let mut blocks = BTreeMap::new();
        let mut buf = [0u8; BLOCK_SIZE];
        for idx in 0..size_blocks {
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

fn assert_datasets_equal(actual: &LogicalDataset, expected: &LogicalDataset, label: &str) {
    assert_eq!(
        actual.logical_digest, expected.logical_digest,
        "{label}: logical_blake3 mismatch"
    );
    assert_eq!(
        actual.root_dir_id, expected.root_dir_id,
        "{label}: root_dir_id mismatch"
    );
    assert_eq!(
        actual.meta_nlevels, expected.meta_nlevels,
        "{label}: meta_nlevels mismatch"
    );
    assert_eq!(
        actual.meta_size, expected.meta_size,
        "{label}: meta_size mismatch"
    );
    assert_eq!(
        actual.objects.keys().collect::<Vec<_>>(),
        expected.objects.keys().collect::<Vec<_>>(),
        "{label}: live object ID set mismatch"
    );
    for (id, exp_obj) in &expected.objects {
        let act_obj = actual.objects.get(id).expect("checked keys");
        assert_eq!(act_obj.obj_type, exp_obj.obj_type, "{label}: obj {id} type");
        assert_eq!(
            act_obj.nlevels, exp_obj.nlevels,
            "{label}: obj {id} nlevels"
        );
        assert_eq!(act_obj.mode, exp_obj.mode, "{label}: obj {id} mode");
        assert_eq!(act_obj.size, exp_obj.size, "{label}: obj {id} size");
        assert_eq!(act_obj.uid, exp_obj.uid, "{label}: obj {id} uid");
        assert_eq!(act_obj.gid, exp_obj.gid, "{label}: obj {id} gid");
        assert_eq!(act_obj.nlink, exp_obj.nlink, "{label}: obj {id} nlink");
        assert_eq!(act_obj.flags, exp_obj.flags, "{label}: obj {id} flags");
        assert_eq!(
            act_obj.atime_ns, exp_obj.atime_ns,
            "{label}: obj {id} atime"
        );
        assert_eq!(
            act_obj.mtime_ns, exp_obj.mtime_ns,
            "{label}: obj {id} mtime"
        );
        assert_eq!(
            act_obj.ctime_ns, exp_obj.ctime_ns,
            "{label}: obj {id} ctime"
        );
        assert_eq!(
            act_obj.blocks, exp_obj.blocks,
            "{label}: obj {id} block contents differ"
        );
    }
}

fn assert_block_conservation(pool: &Pool, layout: &PoolLayout, label: &str) {
    let used = pool.used_blocks();
    let on_disk_free = pool.allocator().on_disk_free_blocks();
    let allocatable = pool.allocator().allocatable_blocks();
    assert!(
        allocatable <= on_disk_free,
        "{label}: allocatable {allocatable} > on_disk_free {on_disk_free}"
    );
    assert_eq!(
        used + on_disk_free,
        layout.data_blocks(),
        "{label}: used {used} + on_disk_free {on_disk_free} != data_blocks {}",
        layout.data_blocks()
    );
}

fn assert_reopened_conservation(pool: &Pool, layout: &PoolLayout, label: &str) {
    assert_block_conservation(pool, layout, label);
    assert_eq!(
        pool.allocator().allocatable_blocks(),
        pool.allocator().on_disk_free_blocks(),
        "{label}: reopened pool leaked volatile held/deferred blocks"
    );
}

// ============================================================================
// Pattern / layout / ring-helper utilities
// ============================================================================

fn test_layout(data_blocks: u64, log_blocks: u64) -> PoolLayout {
    let total = 32 + log_blocks + data_blocks + 32;
    PoolLayout::new(total, log_blocks).expect("valid pool layout")
}

fn pattern_bytes(len: usize, seed: u64, compressible: bool) -> Vec<u8> {
    if compressible {
        let pat = ((seed & 0xFE) as u8).max(1);
        (0..len)
            .map(|i| {
                if i % 64 < 8 {
                    pat.wrapping_add((i & 0x0F) as u8).max(1)
                } else {
                    pat
                }
            })
            .collect()
    } else {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
        let mut out = vec![0u8; len];
        for b in &mut out {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x as u8).max(1);
        }
        out
    }
}

fn pattern_block(seed: u64, compressible: bool) -> Box<[u8; BLOCK_SIZE]> {
    let bytes = pattern_bytes(BLOCK_SIZE, seed, compressible);
    let mut out = Box::new([0u8; BLOCK_SIZE]);
    out.copy_from_slice(&bytes);
    out
}

fn file_attrs(now_ns: u64) -> CreateAttrs {
    CreateAttrs {
        mode: 0o100_644,
        uid: 1000,
        gid: 1000,
        now_ns,
    }
}

fn dir_attrs(now_ns: u64) -> CreateAttrs {
    CreateAttrs {
        mode: 0o040_755,
        uid: 1000,
        gid: 1000,
        now_ns,
    }
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

fn read_p2g_release(arena: &MockArenaView, slot_idx: u32) -> SnapRelease {
    let off = snap_ctrl_p2g_slot_offset(slot_idx);
    let mut raw = [0u8; SNAP_RELEASE_LEN];
    arena.read_bytes(off, &mut raw).unwrap();
    SnapRelease::decode(&raw).unwrap()
}

fn drain_p2g_up_to(
    fs: &mut SnapFs<SharedDev>,
    arena: &MockArenaView,
    p2g_head: u32,
    p2g_tail: &mut u32,
    now_ns: u64,
) -> usize {
    let mut p2g_copy = vec![0u8; SNAP_CTRL_P2G_DATA.len];
    arena
        .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
        .unwrap();
    let report = fs
        .handle_snap_doorbell(&p2g_copy, p2g_head, p2g_tail, false, now_ns, false)
        .expect("drain p2g releases");
    report.releases.len()
}

fn drain_p2g_into_snapfs(
    fs: &mut SnapFs<SharedDev>,
    arena: &MockArenaView,
    p2g_tail: &mut u32,
    now_ns: u64,
) -> usize {
    let p2g_head = arena.load_u32_acquire(SNAP_CTRL_P2G_RING.offset).unwrap();
    drain_p2g_up_to(fs, arena, p2g_head, p2g_tail, now_ns)
}

fn route_commit_freed_through_holds(
    pool: &mut Pool,
    tracker: &mut ReleaseTracker,
    holds: &mut SendHoldTable,
    res: &snapfs_core::TxgCommitResult,
) {
    if !res.wrote_uberblock || res.freed.is_empty() {
        return;
    }
    let mut shadow = pool.allocator().clone();
    for &bp in &res.freed {
        if bp.is_hole() {
            continue;
        }
        let is_global = bp.obj_type == ObjectType::AllocTree.as_u8()
            || bp.obj_type == ObjectType::Deadlist.as_u8();
        if is_global {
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
    tracker
        .drain_durable(res.committed_txg, &mut shadow)
        .unwrap();
    let mut to_drain = Vec::new();
    for ext in pool.allocator().on_disk_free_extents() {
        for off in 0..ext.len_blocks {
            let blk = ext.start_block.checked_add(off).unwrap();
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
    assert_eq!(pool.allocator(), &shadow);
}

/// Restores a published checkpoint directly from `store` using its manifest key,
/// verifying the manifest ID (`BLAKE3-256`), length, `PackIndex`, and every
/// referenced encrypted `CK04` packfile before reassembling the canonical stream.
fn restore_stream_from_store(
    store: &mut MockObjectStore,
    manifest_prefix: &str,
    manifest_id: ManifestId,
    expected_manifest_ref: &ObjectRef,
    tenant_id: &TenantId,
    dek: &[u8; PACKFILE_DEK_LEN],
) -> (CheckpointManifest, Vec<u8>) {
    let manifest_key = manifest_object_key(manifest_prefix, &manifest_id).expect("manifest key");
    assert_eq!(manifest_key, expected_manifest_ref.key);

    let head = store.head_object(&manifest_key).expect("manifest head");
    assert_eq!(&head, expected_manifest_ref);

    let manifest_bytes = store.get_object(&manifest_key).expect("manifest bytes");
    assert_eq!(manifest_bytes.len() as u64, expected_manifest_ref.len);
    assert_eq!(
        *blake3::hash(&manifest_bytes).as_bytes(),
        *manifest_id.as_bytes()
    );
    let manifest = CheckpointManifest::decode(&manifest_bytes).expect("decode manifest");
    assert_eq!(manifest.manifest_id().expect("manifest id"), manifest_id);

    let index_bytes = store.get_object(&manifest.index.key).expect("index bytes");
    let index = PackIndex::decode_verified(&index_bytes, dek, tenant_id, &manifest.index)
        .expect("verify pack index");

    let mut pack_payloads = Vec::with_capacity(manifest.packs.len());
    for pack_ref in &manifest.packs {
        let pack_bytes = store.get_object(&pack_ref.key).expect("pack bytes");
        pack_payloads.push((pack_ref, pack_bytes));
    }

    let mut readers = BTreeMap::new();
    for (pack_ref, pack_bytes) in &pack_payloads {
        let reader = PackfileReader::open_verified(pack_bytes, tenant_id, dek, pack_ref)
            .expect("verify packfile");
        let idx_pack = index
            .get_pack(&reader.pack_id())
            .expect("pack referenced by index");
        reader
            .verify_against_index_pack(idx_pack)
            .expect("pack matches index");
        readers.insert(reader.pack_id(), reader);
    }

    let mut stream_bytes = Vec::new();
    for entry in index.entries().values() {
        let reader = readers.get(&entry.pack_id).expect("pack reader");
        stream_bytes.extend_from_slice(&reader.read_extent(entry).expect("read verified extent"));
    }

    (manifest, stream_bytes)
}

#[derive(Clone)]
struct PublishedRecord {
    published: PublishedCheckpoint,
    root_dir_id: ObjectId,
    expected_dataset: LogicalDataset,
    sender_txg: Txg,
}

#[allow(clippy::too_many_arguments)]
fn stream_with_mid_pause_and_publish<F>(
    streamer: &mut CheckpointStreamer,
    publisher: &mut CheckpointPublisher,
    store: &mut MockObjectStore,
    agent_id: AgentId,
    arena: &MockArenaView,
    ack: &SnapAck,
    g2p_slot: u32,
    volume: RingGuardReader,
    dek: &[u8; PACKFILE_DEK_LEN],
    rng: &mut TestRng,
    frame: &mut MockP0Frame,
    meta: &PublishMetadata,
    pause_after_polls: usize,
    mut on_pause: F,
) -> (StagedCheckpoint, PublishedCheckpoint, usize)
where
    F: FnMut(),
{
    let ack_off = write_g2p_ack(arena, g2p_slot, ack);
    let validated = streamer
        .consume_snap_ack_notice(
            agent_id,
            &SnapCommitAckNotice {
                partition_id: agent_id.0,
                reserved: 0,
                ack_dma_off: ack_off,
            },
            arena,
        )
        .expect("consume snap ack");

    let mut polls = 0usize;
    let mut paused = false;
    let staged = {
        let mut inj = P0FrameEventInjector(frame);
        streamer
            .stream_committed_ack(
                agent_id,
                &validated,
                arena,
                volume,
                dek,
                rng,
                &mut inj,
                || {
                    polls += 1;
                    if !paused && polls >= pause_after_polls {
                        paused = true;
                        on_pause();
                    }
                    None
                },
            )
            .expect("stream_committed_ack succeeds after pause")
    };
    assert!(
        paused,
        "send never reached pause threshold {pause_after_polls} (only {polls} polls)"
    );

    let published = publisher
        .publish_staged(store, &staged, meta)
        .expect("publish_staged succeeds");
    (staged, published, polls)
}

/// Drives > 32 TXG commits on `fs` overwriting `target_file` repeatedly so the
/// 32-slot uberblock ring wraps past slot `0` and overwrites `ckpt_txg`'s slot.
fn wrap_uberblock_ring_snapfs(
    fs: &mut SnapFs<SharedDev>,
    dev: &SharedDev,
    target_file: ObjHandle,
    ckpt_txg: Txg,
    txgs_to_commit: u64,
    now_ns: &mut u64,
    seed_base: u64,
) -> (Txg, bool) {
    let layout = *fs.pool_mut().layout();
    let ckpt_slot = ckpt_txg.get() % UBERBLOCK_RING_SLOTS;
    let mut saw_slot_zero = false;
    let mut start_txg = fs.pool_mut().committed_txg();
    if start_txg == Txg::ZERO {
        start_txg = ckpt_txg;
    }

    for i in 0..txgs_to_commit {
        *now_ns += 1;
        let payload = pattern_bytes(BLOCK_SIZE * 2, seed_base + i * 17, i.is_multiple_of(3));
        fs.write(target_file, 0, &payload, *now_ns)
            .expect("overwrite during ring wrap");
        let res = fs.sync(*now_ns).expect("sync during ring wrap");
        assert!(res.wrote_uberblock, "expected TXG commit on wrap iter {i}");
        if res.committed_txg.get().is_multiple_of(UBERBLOCK_RING_SLOTS) {
            saw_slot_zero = true;
        }
    }

    let final_txg = fs.pool_mut().committed_txg();
    assert!(
        final_txg.get() >= start_txg.get() + txgs_to_commit,
        "ring wrap did not advance TXG as expected"
    );
    assert!(
        final_txg.get() >= ckpt_txg.get() + UBERBLOCK_RING_SLOTS,
        "expected full 32-slot wrap past checkpoint TXG {} (got {})",
        ckpt_txg.get(),
        final_txg.get()
    );
    assert!(saw_slot_zero, "uberblock ring never wrapped past slot 0");

    let slot_txg = dev
        .borrow()
        .read_primary_ub_txg(&layout, ckpt_slot)
        .expect("primary uberblock slot readable");
    assert!(
        slot_txg > ckpt_txg,
        "checkpoint uberblock slot {ckpt_slot} was not overwritten (slot_txg={slot_txg:?}, ckpt_txg={ckpt_txg:?})"
    );
    (final_txg, saw_slot_zero)
}

// ============================================================================
// Test 1: Pause full & incremental send mid-stream, wrap 32-slot ring, restore
// ============================================================================

#[test]
fn full_and_incremental_send_paused_across_32_slot_ring_wrap_and_restore() {
    let src_layout = test_layout(640, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(896, DEFAULT_LOG_BLOCKS); // Distinct layout!
    let lineage = [0x34; 16];
    let tenant = TenantId::new("tenant-fs34").unwrap();
    let agent = AgentId(1);
    let dek = [0xD4; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-fs34/a1/manifests";
    let mut rng = TestRng(0x3400_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), src_layout, [0x11; 32], 64, 1, true)
        .expect("format source SnapFs");
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), true);
    fs.attach_checkpoint_step(step);

    // Populate a diverse dataset: subdir, symlink, multi-block compressible and
    // incompressible files, plus a sparse file.
    let root = fs.root();
    let sub = fs.mkdir(root, b"sub", dir_attrs(10)).unwrap();
    let f_comp = fs.create(root, b"comp.bin", file_attrs(11)).unwrap();
    let f_rand = fs.create(sub, b"rand.bin", file_attrs(12)).unwrap();
    let f_sparse = fs.create(sub, b"sparse.bin", file_attrs(13)).unwrap();
    let f_churn = fs.create(root, b"churn.bin", file_attrs(14)).unwrap();

    let comp_v1 = pattern_bytes(BLOCK_SIZE * 5, 101, true);
    let rand_v1 = pattern_bytes(BLOCK_SIZE * 4, 202, false);
    let sparse_v1 = pattern_bytes(BLOCK_SIZE, 303, false);
    let churn_v1 = pattern_bytes(BLOCK_SIZE * 2, 404, false);
    fs.write(f_comp, 0, &comp_v1, 15).unwrap();
    fs.write(f_rand, 0, &rand_v1, 16).unwrap();
    fs.write(f_sparse, (BLOCK_SIZE * 8) as u64, &sparse_v1, 17)
        .unwrap();
    fs.write(f_churn, 0, &churn_v1, 18).unwrap();

    let mut streamer = CheckpointStreamer::new();
    let mut cfg =
        AgentStreamConfig::new(agent, tenant.clone(), lineage, src_layout, "tenant-fs34/a1")
            .unwrap();
    cfg.extent_target_bytes = BLOCK_SIZE; // Force multi-extent packfiles.
    streamer.register_agent(cfg).unwrap();

    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x8000).unwrap();
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut p2g_tail = 0u32;
    let mut now_ns = 100u64;

    let mut published_chain: Vec<PublishedRecord> = Vec::new();

    // ---- Checkpoint 1 (FULL): pause mid-stream, wrap 32-slot ring 40 TXGs ----
    let CheckpointAck::Committed {
        ack: ack1,
        hold_id: hold1,
        ..
    } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack1");
    };
    let c1_txg = Txg::new(ack1.txg);
    let c1_dataset = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 1);

    let reads1 = Rc::new(RefCell::new(0u64));
    let mut wrapped_c1 = false;
    let (staged1, pub1, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack1,
        0,
        RingGuardReader::new(shared_dev.clone(), src_layout, reads1.clone()),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        2,
        || {
            // While C1 send is paused mid-stream, aggressively overwrite live
            // files and wrap the 32-slot uberblock ring.
            now_ns += 1;
            fs.write(
                f_comp,
                0,
                &pattern_bytes(BLOCK_SIZE * 5, 1111, false),
                now_ns,
            )
            .unwrap();
            fs.write(
                f_rand,
                0,
                &pattern_bytes(BLOCK_SIZE * 4, 2222, true),
                now_ns,
            )
            .unwrap();
            wrap_uberblock_ring_snapfs(
                &mut fs,
                &shared_dev,
                f_churn,
                c1_txg,
                40,
                &mut now_ns,
                5000,
            );
            assert!(
                fs.checkpoint_step().unwrap().holds().retained_blocks() > 0,
                "active hold must retain overwritten C1 blocks across ring wrap"
            );
            assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 1);
            assert_block_conservation(fs.pool_mut(), &src_layout, "c1-paused-after-wrap");
            wrapped_c1 = true;
        },
    );
    assert!(wrapped_c1);
    assert!(*reads1.borrow() > 0);
    assert_eq!(staged1.mode, SendMode::Full);
    assert_eq!(staged1.hold_id, hold1);
    assert!(staged1.packs[0].extent_count >= 2);
    assert_eq!(
        read_p2g_release(&arena, 0).outcome,
        SnapReleaseOutcome::Staged
    );
    // Keep hold1 active across C2 (lag-one two-hold streaming) so C1's
    // base_root_bp blocks remain protected while C2 diffs and wraps!
    streamer
        .confirm_staged_pin(&staged1, pub1.manifest_id)
        .unwrap();
    published_chain.push(PublishedRecord {
        published: pub1,
        root_dir_id: staged1.send_summary.root_dir_id,
        expected_dataset: c1_dataset,
        sender_txg: c1_txg,
    });

    // ---- Checkpoint 2 (INCREMENTAL): truncate, delete, create, pause, wrap 38 TXGs ----
    now_ns += 10;
    let f_new = fs.create(sub, b"added.bin", file_attrs(now_ns)).unwrap();
    fs.write(f_new, 0, &pattern_bytes(BLOCK_SIZE * 3, 606, false), now_ns)
        .unwrap();
    fs.truncate(f_sparse, BLOCK_SIZE as u64, now_ns).unwrap();
    fs.write(
        f_comp,
        BLOCK_SIZE as u64,
        &pattern_bytes(BLOCK_SIZE * 2, 707, false),
        now_ns,
    )
    .unwrap();
    let CheckpointAck::Committed {
        ack: ack2,
        hold_id: hold2,
        ..
    } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack2");
    };
    let c2_txg = Txg::new(ack2.txg);
    let c2_dataset = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    assert_eq!(
        fs.checkpoint_step().unwrap().holds().active_hold_count(),
        MAX_SEND_HOLDS
    );

    let reads2 = Rc::new(RefCell::new(0u64));
    let (staged2, pub2, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack2,
        1,
        RingGuardReader::new(shared_dev.clone(), src_layout, reads2.clone()),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(1, 1, manifest_prefix).unwrap(),
        2,
        || {
            now_ns += 1;
            fs.write(f_new, 0, &pattern_bytes(BLOCK_SIZE * 3, 6161, true), now_ns)
                .unwrap();
            fs.unlink(sub, b"rand.bin", now_ns).unwrap();
            wrap_uberblock_ring_snapfs(
                &mut fs,
                &shared_dev,
                f_churn,
                c2_txg,
                38,
                &mut now_ns,
                9000,
            );
            assert!(
                fs.checkpoint_step().unwrap().holds().retained_blocks() > 0,
                "active incremental hold must retain freed C2 blocks across ring wrap"
            );
        },
    );
    assert!(matches!(staged2.mode, SendMode::Incremental { .. }));
    assert_eq!(staged2.base, Some(published_chain[0].published.manifest_id));
    assert_eq!(staged2.hold_id, hold2);
    // Drain only hold1 (slot 0), leaving hold2 active for C3 lag-one streaming.
    assert_eq!(
        drain_p2g_up_to(&mut fs, &arena, 1, &mut p2g_tail, now_ns),
        1
    );
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 1);
    streamer
        .confirm_staged_pin(&staged2, pub2.manifest_id)
        .unwrap();
    published_chain.push(PublishedRecord {
        published: pub2,
        root_dir_id: staged2.send_summary.root_dir_id,
        expected_dataset: c2_dataset,
        sender_txg: c2_txg,
    });

    // ---- Checkpoint 3 (INCREMENTAL): slot reuse + pause + wrap 36 TXGs ----
    now_ns += 10;
    let f_reuse = fs.create(root, b"reused.bin", file_attrs(now_ns)).unwrap();
    fs.write(
        f_reuse,
        0,
        &pattern_bytes(BLOCK_SIZE * 2, 808, true),
        now_ns,
    )
    .unwrap();
    let CheckpointAck::Committed { ack: ack3, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack3");
    };
    let c3_txg = Txg::new(ack3.txg);
    let c3_dataset = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    assert_eq!(
        fs.checkpoint_step().unwrap().holds().active_hold_count(),
        MAX_SEND_HOLDS
    );

    let reads3 = Rc::new(RefCell::new(0u64));
    let (staged3, pub3, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack3,
        2,
        RingGuardReader::new(shared_dev.clone(), src_layout, reads3.clone()),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(2, 1, manifest_prefix).unwrap(),
        2,
        || {
            now_ns += 1;
            fs.write(
                f_reuse,
                0,
                &pattern_bytes(BLOCK_SIZE * 2, 8888, false),
                now_ns,
            )
            .unwrap();
            wrap_uberblock_ring_snapfs(
                &mut fs,
                &shared_dev,
                f_churn,
                c3_txg,
                36,
                &mut now_ns,
                12_000,
            );
            assert!(fs.checkpoint_step().unwrap().holds().retained_blocks() > 0);
        },
    );
    assert!(matches!(staged3.mode, SendMode::Incremental { .. }));
    // Drain both remaining releases (hold2 + hold3).
    assert_eq!(
        drain_p2g_into_snapfs(&mut fs, &arena, &mut p2g_tail, now_ns),
        2
    );
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 0);
    assert_eq!(fs.checkpoint_step().unwrap().holds().retained_blocks(), 0);
    assert_block_conservation(fs.pool_mut(), &src_layout, "source-after-c3-release");
    streamer
        .confirm_staged_pin(&staged3, pub3.manifest_id)
        .unwrap();
    published_chain.push(PublishedRecord {
        published: pub3,
        root_dir_id: staged3.send_summary.root_dir_id,
        expected_dataset: c3_dataset,
        sender_txg: c3_txg,
    });

    // ---- Restore EVERY published checkpoint sequentially onto a fresh pool ----
    let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut dst_pool = Pool::new_empty(dst_layout, [0x99; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();

    for (idx, rec) in published_chain.iter().enumerate() {
        let (manifest, stream_bytes) = restore_stream_from_store(
            &mut store,
            manifest_prefix,
            rec.published.manifest_id,
            &rec.published.manifest_ref,
            &tenant,
            &dek,
        );
        assert_eq!(manifest.lineage_id, lineage);
        assert_eq!(manifest.sender_txg, rec.sender_txg.get());
        assert_eq!(
            manifest.root_logical_blake3,
            rec.expected_dataset.logical_digest
        );

        let summary = recv_bytes_with_base_and_tracker(
            &mut dst_pool,
            &mut dst_io,
            &mut dst_tracker,
            &mut dst_base,
            rec.published.manifest_id,
            &stream_bytes,
            Some(rec.root_dir_id),
            true,
            1000 + idx as u64,
        )
        .expect("recv published checkpoint");
        assert_eq!(
            summary.root_logical_blake3,
            rec.expected_dataset.logical_digest
        );
        // Receiver MUST use its own local TXG, never sender_txg.
        assert_ne!(summary.local_commit_txg, rec.sender_txg);
        assert_eq!(summary.local_commit_txg, Txg::new((idx + 1) as u64));
        dst_pool
            .drain_deferred_tracker(&mut dst_tracker)
            .expect("drain destination tracker");
        assert_block_conservation(&dst_pool, &dst_layout, "dst-after-recv");

        let restored_ds = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
        assert_datasets_equal(
            &restored_ds,
            &rec.expected_dataset,
            &format!("sequential restore C{}", idx + 1),
        );
    }

    // ---- Also restore C1 alone onto a second fresh pool (single full restore) ----
    let c1 = &published_chain[0];
    let (_m1, stream1) = restore_stream_from_store(
        &mut store,
        manifest_prefix,
        c1.published.manifest_id,
        &c1.published.manifest_ref,
        &tenant,
        &dek,
    );
    let mut fresh_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut fresh_pool = Pool::new_empty(dst_layout, [0x77; 32], 64).unwrap();
    let mut fresh_tracker = ReleaseTracker::new();
    let mut fresh_base = AgentBaseState::new();
    let r1 = recv_bytes_with_base_and_tracker(
        &mut fresh_pool,
        &mut fresh_io,
        &mut fresh_tracker,
        &mut fresh_base,
        c1.published.manifest_id,
        &stream1,
        Some(c1.root_dir_id),
        false,
        2000,
    )
    .unwrap();
    assert_eq!(r1.root_logical_blake3, c1.expected_dataset.logical_digest);
    let fresh_ds = snapshot_logical_dataset(&mut fresh_pool, &mut fresh_io);
    assert_datasets_equal(
        &fresh_ds,
        &c1.expected_dataset,
        "standalone full restore C1",
    );

    // Every checkpoint emitted an EV_SNAP_DOORBELL event.
    assert_eq!(
        frame
            .injected_events
            .iter()
            .filter(|&&(id, mask)| id == 1 && mask == EV_SNAP_DOORBELL)
            .count(),
        3
    );
}

// ============================================================================
// Test 2: Rule 2 snapshot deletion while send is paused across ring wrap +
//         overlapping two-hold lag-one streaming
// ============================================================================

#[test]
fn rule2_snapshot_delete_while_send_paused_across_ring_wrap_and_lag_one_chain() {
    let src_layout = test_layout(320, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(448, DEFAULT_LOG_BLOCKS);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("tenant-r2").unwrap();
    let agent = AgentId(1);
    let dek = [0xE2; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-r2/a1/manifests";
    let mut rng = TestRng(0x4200_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut pool = Pool::new_empty(src_layout, [0x22; 32], 64).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::for_layout(&src_layout);

    // Create root dir (ObjectId 1), multi-block file A (4 blocks), file B (1 block),
    // and lower-bound witness file W (1 block).
    let root_dir = pool
        .alloc_object(
            &mut shared_dev.clone(),
            ObjectType::Directory,
            0o040_755,
            0,
            0,
            1,
        )
        .unwrap();
    pool.set_root_dir(&mut shared_dev.clone(), root_dir)
        .unwrap();
    let file_a = pool
        .alloc_object(
            &mut shared_dev.clone(),
            ObjectType::FileData,
            0o100_644,
            0,
            0,
            1,
        )
        .unwrap();
    let file_b = pool
        .alloc_object(
            &mut shared_dev.clone(),
            ObjectType::FileData,
            0o100_644,
            0,
            0,
            1,
        )
        .unwrap();
    let file_w = pool
        .alloc_object(
            &mut shared_dev.clone(),
            ObjectType::FileData,
            0o100_644,
            0,
            0,
            1,
        )
        .unwrap();
    let file_churn = pool
        .alloc_object(
            &mut shared_dev.clone(),
            ObjectType::FileData,
            0o100_644,
            0,
            0,
            1,
        )
        .unwrap();

    // Commit initial state for A (4 blocks) and B (1 block).
    let mut io = shared_dev.clone();
    pool.write_object_blocks(
        &mut io,
        file_a,
        &[
            (0, &pattern_block(10, false)),
            (1, &pattern_block(11, false)),
            (2, &pattern_block(12, false)),
            (3, &pattern_block(13, false)),
        ],
        Some((BLOCK_SIZE * 4) as u64),
        false,
    )
    .unwrap();
    pool.write_object_blocks(
        &mut io,
        file_b,
        &[(0, &pattern_block(20, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    pool.write_object_blocks(
        &mut io,
        file_churn,
        &[(0, &pattern_block(30, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    let c_h1 = pool.commit_txg(&mut io, 10, false, true).unwrap();
    let h1_txg = c_h1.committed_txg;
    let h1_root_bp = *pool.objset().root_bp();
    let h1_dataset = snapshot_logical_dataset(&mut pool, &mut io);
    let h1_id = holds.create_hold(h1_txg, h1_root_bp).unwrap();
    assert_eq!(holds.active_hold_count(), 1);

    // Lower-bound witness born strictly AFTER h1_txg.
    pool.write_object_blocks(
        &mut io,
        file_w,
        &[(0, &pattern_block(40, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    let c_witness = pool.commit_txg(&mut io, 11, false, true).unwrap();
    route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &c_witness);

    // Snapshot s100 after h1_txg, then overwrite A, B, and witness W.
    let _s100 = pool.create_snapshot("s100").unwrap();
    let c_s100 = pool.commit_txg(&mut io, 12, false, true).unwrap();
    route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &c_s100);

    pool.write_object_blocks(
        &mut io,
        file_a,
        &[
            (0, &pattern_block(110, false)),
            (1, &pattern_block(111, false)),
            (2, &pattern_block(112, false)),
            (3, &pattern_block(113, false)),
        ],
        Some((BLOCK_SIZE * 4) as u64),
        false,
    )
    .unwrap();
    pool.write_object_blocks(
        &mut io,
        file_b,
        &[(0, &pattern_block(120, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    pool.write_object_blocks(
        &mut io,
        file_w,
        &[(0, &pattern_block(140, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    let c_ow = pool.commit_txg(&mut io, 13, false, true).unwrap();
    assert!(c_ow.wrote_uberblock);
    // Snapshot-protected blocks must stay in Deadlist[s100].
    assert!(!c_ow.snapshot_deadlist_candidates.is_empty());
    route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &c_ow);

    // Rule 2: delete s100 while H1 is active! Old A & B blocks born <= h1_txg
    // MUST enter HeldForSend[H1] (on_disk_free \ allocatable).
    let del = pool
        .delete_snapshot("s100", &mut io, 14, &mut tracker, &mut holds)
        .expect("Rule 2 delete_snapshot succeeds");
    assert!(
        del.held_count > 0,
        "Rule 2 deletion must route pre-hold blocks into HeldForSend[H1]"
    );
    let held_before_wrap = holds.retained_blocks();
    assert!(held_before_wrap >= del.held_count);
    let h1_held_blocks: Vec<BlockId> = pool
        .allocator()
        .on_disk_free_extents()
        .iter()
        .flat_map(|e| (0..e.len_blocks).map(move |i| e.start_block.checked_add(i).unwrap()))
        .filter(|&blk| holds.is_held(blk))
        .collect();
    assert_eq!(h1_held_blocks.len(), held_before_wrap);
    for &blk in &h1_held_blocks {
        assert!(pool.allocator().is_on_disk_free(blk));
        assert!(!pool.allocator().is_allocatable(blk));
    }

    // Create a second overlapping hold H2 (lag-one: MAX_SEND_HOLDS == 2).
    let h2_txg = pool.committed_txg();
    let h2_root_bp = *pool.objset().root_bp();
    let h2_dataset = snapshot_logical_dataset(&mut pool, &mut io);
    let h2_id = holds.create_hold(h2_txg, h2_root_bp).unwrap();
    assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

    // Prepare CK05 streamer + CK06 publisher + MockObjectStore.
    let mut streamer = CheckpointStreamer::new();
    let mut cfg =
        AgentStreamConfig::new(agent, tenant.clone(), lineage, src_layout, "tenant-r2/a1").unwrap();
    cfg.extent_target_bytes = BLOCK_SIZE;
    streamer.register_agent(cfg).unwrap();
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x8000).unwrap();
    let arena = frame.agent_arena(1).unwrap().clone();

    let ack_h1 = SnapAck::committed(lineage, h1_txg.get(), h1_id, h1_root_bp.to_bytes().unwrap());
    let reads_h1 = Rc::new(RefCell::new(0u64));
    let (staged_h1, pub_h1, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack_h1,
        0,
        RingGuardReader::new(shared_dev.clone(), src_layout, reads_h1.clone()),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        2,
        || {
            // While H1 send is paused mid-stream AND H2 is also active, wrap
            // the 32-slot uberblock ring 38 TXGs and drain unheld frees every TXG.
            let h1_slot = h1_txg.get() % UBERBLOCK_RING_SLOTS;
            let mut saw_zero = false;
            for i in 0..38u64 {
                pool.write_object_blocks(
                    &mut io,
                    file_churn,
                    &[(0, &pattern_block(500 + i, false))],
                    Some(BLOCK_SIZE as u64),
                    false,
                )
                .unwrap();
                let res = pool.commit_txg(&mut io, 20 + i, false, true).unwrap();
                assert!(res.wrote_uberblock);
                if res.committed_txg.get().is_multiple_of(UBERBLOCK_RING_SLOTS) {
                    saw_zero = true;
                }
                route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &res);
                // Every H1 Rule 2 held block must stay untouched and unallocatable!
                for &blk in &h1_held_blocks {
                    assert!(holds.is_held(blk));
                    assert!(pool.allocator().is_on_disk_free(blk));
                    assert!(!pool.allocator().is_allocatable(blk));
                }
            }
            assert!(saw_zero, "ring never wrapped past slot 0");
            let slot_txg = shared_dev
                .borrow()
                .read_primary_ub_txg(&src_layout, h1_slot)
                .unwrap();
            assert!(slot_txg > h1_txg);
            assert_block_conservation(&pool, &src_layout, "rule2-paused-after-wrap");
        },
    );
    assert_eq!(staged_h1.mode, SendMode::Full);
    streamer
        .confirm_staged_pin(&staged_h1, pub_h1.manifest_id)
        .unwrap();

    // Stream H2 (incremental from H1) paused mid-stream while H1 is STILL held
    // (lag-one two-hold invariant), publish, then release H1 before H2.
    let ack_h2 = SnapAck::committed(lineage, h2_txg.get(), h2_id, h2_root_bp.to_bytes().unwrap());
    let reads_h2 = Rc::new(RefCell::new(0u64));
    let (staged_h2, pub_h2, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack_h2,
        1,
        RingGuardReader::new(shared_dev.clone(), src_layout, reads_h2.clone()),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(1, 1, manifest_prefix).unwrap(),
        2,
        || {
            // Confirm both H1 and H2 hold their blocks while paused.
            assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);
            assert!(holds.retained_blocks() > 0);
        },
    );
    assert!(matches!(staged_h2.mode, SendMode::Incremental { .. }));
    streamer
        .confirm_staged_pin(&staged_h2, pub_h2.manifest_id)
        .unwrap();

    // Release H1 while H2 is still active — H2 blocks must remain protected.
    let rel_h1 = pool
        .release_hold(&mut holds, h1_id, &mut tracker)
        .expect("release H1");
    assert!(rel_h1.drained_immediately > 0);
    assert_eq!(holds.active_hold_count(), 1);
    assert_block_conservation(&pool, &src_layout, "after-release-h1");

    let _rel_h2 = pool
        .release_hold(&mut holds, h2_id, &mut tracker)
        .expect("release H2");
    assert_eq!(holds.active_hold_count(), 0);
    assert_eq!(holds.retained_blocks(), 0);
    assert_block_conservation(&pool, &src_layout, "after-release-h2");

    // Restore both H1 and H2 from MockObjectStore onto a fresh destination pool.
    let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut dst_pool = Pool::new_empty(dst_layout, [0xAA; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();

    for (label, pub_ckpt, root_dir_id, exp_ds) in [
        (
            "H1 full",
            &pub_h1,
            staged_h1.send_summary.root_dir_id,
            &h1_dataset,
        ),
        (
            "H2 inc",
            &pub_h2,
            staged_h2.send_summary.root_dir_id,
            &h2_dataset,
        ),
    ] {
        let (_m, stream) = restore_stream_from_store(
            &mut store,
            manifest_prefix,
            pub_ckpt.manifest_id,
            &pub_ckpt.manifest_ref,
            &tenant,
            &dek,
        );
        let recv = recv_bytes_with_base_and_tracker(
            &mut dst_pool,
            &mut dst_io,
            &mut dst_tracker,
            &mut dst_base,
            pub_ckpt.manifest_id,
            &stream,
            Some(root_dir_id),
            false,
            900,
        )
        .unwrap();
        assert_eq!(recv.root_logical_blake3, exp_ds.logical_digest);
        dst_pool.drain_deferred_tracker(&mut dst_tracker).unwrap();
        let actual_ds = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
        assert_datasets_equal(&actual_ds, exp_ds, label);
    }
}

// ============================================================================
// Test 3: Crash at EVERY boundary (pre-hold, mid-send-paused, post-wrap,
//         Rule 2 delete while held, pre-release, post-release)
// ============================================================================

#[test]
fn crash_at_every_boundary_live_pool_recovery_and_drop_all_with_revokes() {
    let layout = test_layout(256, 8);
    let lineage = [0x33; 16];
    let dev = CrashBlockDev::new(layout.total_blocks());

    // ---- Phase A: SnapFs boundaries (pre-hold, hold, paused-wrap, pre/post-release) ----
    let shared_dev = SharedDev::new(dev);
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x55; 32], 64, 1, false).unwrap();
    shared_dev.borrow_mut().start_recording();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);
    let root = fs.root();
    let f1 = fs.create(root, b"alpha.bin", file_attrs(2)).unwrap();
    let f2 = fs.create(root, b"beta.bin", file_attrs(3)).unwrap();
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 2, 10, false), 4)
        .unwrap();
    fs.write(f2, 0, &pattern_bytes(BLOCK_SIZE, 20, true), 5)
        .unwrap();
    fs.fsync(f1, 6).unwrap();
    let b_pre_hold = shared_dev.borrow().recorder.len();

    let CheckpointAck::Committed { ack, hold_id, .. } = fs.checkpoint_for_send(10, true).unwrap()
    else {
        panic!("expected committed ack");
    };
    let b_post_hold = shared_dev.borrow().recorder.len();
    assert!(b_post_hold > b_pre_hold);

    // Mid-send-paused overwrites + ring wrap (35 TXGs).
    let mut now_ns = 10u64;
    wrap_uberblock_ring_snapfs(
        &mut fs,
        &shared_dev,
        f1,
        Txg::new(ack.txg),
        35,
        &mut now_ns,
        300,
    );
    let b_post_wrap = shared_dev.borrow().recorder.len();
    assert!(b_post_wrap > b_post_hold);

    // Pre-release uncommitted write staged in memory (must be discarded on crash).
    fs.write(f2, 0, &pattern_bytes(BLOCK_SIZE, 999, false), now_ns + 1)
        .unwrap();
    let pre_release_power_loss = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let pre_release_durable_txg = fs.pool_mut().committed_txg();

    // Commit and release hold (post-release boundary).
    fs.sync(now_ns + 2).unwrap();
    let b_pre_release = shared_dev.borrow().recorder.len();
    let rel = SnapRelease {
        outcome: SnapReleaseOutcome::Staged,
        hold_id,
    };
    let mut p2g_buf = [0u8; SNAP_CTRL_P2G_DATA.len];
    p2g_buf[..SNAP_RELEASE_LEN].copy_from_slice(&rel.encode());
    let mut p2g_tail = 0u32;
    fs.handle_snap_doorbell(&p2g_buf, 1, &mut p2g_tail, false, now_ns + 3, false)
        .unwrap();
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 0);
    assert_eq!(fs.checkpoint_step().unwrap().holds().retained_blocks(), 0);
    let b_post_release = shared_dev.borrow().recorder.len();

    // Reopen every boundary image across DropAll, KeepAll, and RandomSubset.
    // Sample densely around every phase transition so total runtime stays fast
    // while covering every write & flush of pre-hold, hold, pre-release, and
    // post-release plus stride samples across the 35-TXG wrap.
    let mut indices_to_check: Vec<usize> = Vec::new();
    for idx in 0..b_post_hold {
        indices_to_check.push(idx);
    }
    let wrap_len = b_post_wrap - b_post_hold;
    for idx in (b_post_hold..b_post_wrap).step_by((wrap_len / 20).max(1)) {
        indices_to_check.push(idx);
    }
    indices_to_check.push(b_post_wrap - 1);
    for idx in b_post_wrap..b_post_release {
        indices_to_check.push(idx);
    }
    indices_to_check.sort_unstable();
    indices_to_check.dedup();

    let policies = [
        SubsetPolicy::DropAll,
        SubsetPolicy::KeepAll,
        SubsetPolicy::RandomSubset { seed: 0x3400_C0DE },
    ];
    let mut prev_durable_txg = Txg::ZERO;
    for idx in indices_to_check {
        let point = shared_dev.borrow().recorder.point(idx).unwrap();
        for &policy in &policies {
            let img = shared_dev.borrow().recorder.image_at(idx, policy).unwrap();
            let mut reopened =
                SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
                    .expect("SnapFs::open must succeed at every crash boundary")
                    .expect("valid uberblock present after format");
            let ub_txg = reopened.pool_mut().committed_txg();
            assert!(ub_txg >= Txg::new(1));
            if policy == SubsetPolicy::DropAll {
                assert!(
                    ub_txg >= prev_durable_txg,
                    "durable TXG regressed at boundary {idx} ({point:?})"
                );
                prev_durable_txg = ub_txg;
            }
            assert_reopened_conservation(
                reopened.pool_mut(),
                &layout,
                &format!("snapfs boundary {idx} {policy:?}"),
            );
            // Deep-read live logical dataset to confirm zero corrupt blocks.
            let mut ro_dev = reopened.io_mut().clone();
            let _ds = snapshot_logical_dataset(reopened.pool_mut(), &mut ro_dev);
        }
    }

    // Confirm uncommitted write at pre-release was discarded by power loss.
    let mut pre_rel_fs = SnapFs::open(
        CrashBlockDev::from_image(pre_release_power_loss),
        layout,
        None,
        64,
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        pre_rel_fs.pool_mut().committed_txg(),
        pre_release_durable_txg
    );
    let mut buf = vec![0u8; BLOCK_SIZE];
    let n = pre_rel_fs.read(f2, 0, &mut buf).unwrap();
    assert_eq!(n, BLOCK_SIZE);
    assert_eq!(buf, pattern_bytes(BLOCK_SIZE, 20, true));
    assert_reopened_conservation(pre_rel_fs.pool_mut(), &layout, "pre-release-power-loss");

    // Verify in-process drop_all_on_restart emits Restart notice & recovers blocks.
    let mut step = fs.detach_checkpoint_step().unwrap();
    let restart_ack = fs
        .checkpoint_for_send_with_step(&mut step, now_ns + 10, true)
        .unwrap();
    assert!(matches!(restart_ack, CheckpointAck::Committed { .. }));
    let revokes = step.drop_all_on_restart(fs.pool_mut()).unwrap();
    assert_eq!(revokes.len(), 1);
    assert_eq!(revokes[0].reason, SnapRevokeReason::Restart);
    assert_eq!(step.holds().active_hold_count(), 0);
    assert_reopened_conservation(fs.pool_mut(), &layout, "after-drop-all-on-restart");

    // ---- Phase B: Rule 2 Pool::delete_snapshot crash boundaries + drop_all_with_revokes ----
    let mut r2_dev = CrashBlockDev::new(layout.total_blocks());
    let mut r2_pool = Pool::new_empty(layout, [0x66; 32], 64).unwrap();
    let mut r2_tracker = ReleaseTracker::new();
    let mut r2_holds = SendHoldTable::for_layout(&layout);
    let obj = r2_pool
        .alloc_object(&mut r2_dev, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    r2_pool
        .write_object_blocks(
            &mut r2_dev,
            obj,
            &[(0, &pattern_block(1, false)), (1, &pattern_block(2, false))],
            Some((BLOCK_SIZE * 2) as u64),
            false,
        )
        .unwrap();
    let c1 = r2_pool.commit_txg(&mut r2_dev, 1, false, true).unwrap();
    let c1_root_bp = *r2_pool.objset().root_bp();
    let h1 = r2_holds.create_hold(c1.committed_txg, c1_root_bp).unwrap();
    let _snap = r2_pool.create_snapshot("s1").unwrap();
    let c2 = r2_pool.commit_txg(&mut r2_dev, 2, false, true).unwrap();
    r2_tracker.enqueue_commit_result(&c2, &layout).unwrap();
    r2_pool.drain_deferred_tracker(&mut r2_tracker).unwrap();
    r2_pool
        .write_object_blocks(
            &mut r2_dev,
            obj,
            &[(0, &pattern_block(3, false)), (1, &pattern_block(4, false))],
            Some((BLOCK_SIZE * 2) as u64),
            false,
        )
        .unwrap();
    let c3 = r2_pool.commit_txg(&mut r2_dev, 3, false, true).unwrap();
    r2_tracker.enqueue_commit_result(&c3, &layout).unwrap();
    r2_pool.drain_deferred_tracker(&mut r2_tracker).unwrap();

    // Capture pre-delete image for write/flush fault injection.
    let pre_del_img = r2_dev.durable_image();
    let pre_del_txg = r2_pool.committed_txg();
    r2_dev.start_recording();
    let del = r2_pool
        .delete_snapshot("s1", &mut r2_dev, 4, &mut r2_tracker, &mut r2_holds)
        .unwrap();
    assert!(del.held_count > 0);
    assert!(r2_holds.retained_blocks() > 0);
    let r2_boundaries = r2_dev.recorder.len();
    assert!(r2_boundaries >= 2);
    for idx in 0..r2_boundaries {
        for &policy in &policies {
            let img = r2_dev.recorder.image_at(idx, policy).unwrap();
            let mut ro = CrashBlockDev::from_image(img);
            let reopened = Pool::open(&mut ro, layout, None, 64).unwrap().unwrap();
            assert_reopened_conservation(
                &reopened,
                &layout,
                &format!("rule2-del boundary {idx} {policy:?}"),
            );
            assert!(reopened.committed_txg() >= pre_del_txg);
            assert!(reopened.snapshots().len() <= 1);
            let _ds =
                snapshot_logical_dataset(&mut reopened.clone_for_read(&mut ro, layout), &mut ro);
        }
    }
    // Live restart emits Restart revocation oldest-to-newest for active hold.
    let r2_revokes = r2_holds.drop_all_with_revokes();
    assert_eq!(r2_revokes.len(), 1);
    assert_eq!(r2_revokes[0].hold_id, h1);
    assert_eq!(r2_revokes[0].reason, snapfs_core::SnapRevokeReason::Restart);

    // Fault injection at write 0 and flush 0/1 of Rule 2 delete latches VolumeFailed.
    for fault in [
        FaultPlan {
            fail_write_at: Some(0),
            ..FaultPlan::none()
        },
        FaultPlan {
            fail_flush_at: Some(0),
            ..FaultPlan::none()
        },
        FaultPlan {
            fail_flush_at: Some(1),
            ..FaultPlan::none()
        },
    ] {
        let mut f_dev = CrashBlockDev::from_image(pre_del_img.clone());
        let mut f_pool = Pool::open(&mut f_dev, layout, None, 64).unwrap().unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_holds = SendHoldTable::for_layout(&layout);
        f_holds.create_hold(c1.committed_txg, c1_root_bp).unwrap();
        f_dev.set_faults(fault);
        let err = f_pool.delete_snapshot("s1", &mut f_dev, 4, &mut f_tracker, &mut f_holds);
        assert!(err.is_err());
        assert_eq!(f_pool.state(), VolumeState::Failed);
        f_dev.clear_faults();
        f_dev.crash_power_loss();
        let recovered = Pool::open(&mut f_dev, layout, None, 64).unwrap().unwrap();
        assert_eq!(recovered.committed_txg(), pre_del_txg);
        assert_eq!(recovered.snapshots().len(), 1);
        assert_reopened_conservation(&recovered, &layout, "rule2-fault-recovered");
    }

    let _ = b_pre_release;
}

/// Helper trait so `Pool::open` verification can snapshot without mutating the
/// caller's reference.
trait PoolReadExt {
    fn clone_for_read(&self, io: &mut impl BlockIo, layout: PoolLayout) -> Pool;
}

impl PoolReadExt for Pool {
    fn clone_for_read(&self, io: &mut impl BlockIo, layout: PoolLayout) -> Pool {
        Pool::open(io, layout, None, 64).unwrap().unwrap()
    }
}

// ============================================================================
// Test 4: Partial store uploads, checksum corruption, mid-send abort/restart,
//         and full-send fallback keep the old published head intact
// ============================================================================

#[test]
fn partial_store_uploads_and_mid_send_crash_fallback_keep_old_head_intact() {
    let layout = test_layout(256, DEFAULT_LOG_BLOCKS);
    let lineage = [0x44; 16];
    let tenant = TenantId::new("tenant-fault").unwrap();
    let agent = AgentId(1);
    let dek = [0xF4; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-fault/a1/manifests";
    let mut rng = TestRng(0x4400_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x14; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 1, false);
    fs.attach_checkpoint_step(step);

    let root = fs.root();
    let f1 = fs.create(root, b"head.bin", file_attrs(10)).unwrap();
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 3, 1, false), 11)
        .unwrap();

    let mut streamer = CheckpointStreamer::new();
    let mut cfg =
        AgentStreamConfig::new(agent, tenant.clone(), lineage, layout, "tenant-fault/a1").unwrap();
    cfg.extent_target_bytes = BLOCK_SIZE;
    streamer.register_agent(cfg).unwrap();
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x8000).unwrap();
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut p2g_tail = 0u32;
    let mut now_ns = 100u64;

    // Publish C1 (initial valid head).
    let CheckpointAck::Committed { ack: ack1, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack1");
    };
    let c1_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    let (staged1, pub1, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack1,
        0,
        RingGuardReader::new(shared_dev.clone(), layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        1,
        || {},
    );
    streamer
        .confirm_staged_pin(&staged1, pub1.manifest_id)
        .unwrap();
    // Keep C1 hold active across C2 restart/wrap so C1's base_root_bp stays
    // intact on disk for C2b revoke & C3 incremental retry.
    let old_head_keys = store.keys();

    // (a) Abort C2 mid-stream with live SnapRevoke in G2P ring (C1 stays held).
    now_ns += 10;
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 3, 2, false), now_ns)
        .unwrap();
    let CheckpointAck::Committed {
        ack: ack2,
        hold_id: hold2,
        ..
    } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack2");
    };
    let ack2_off = write_g2p_ack(&arena, 1, &ack2);
    let val2 = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack2_off,
            },
            &arena,
        )
        .unwrap();
    let mut revoke_slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
    encode_g2p_revoke_slot(
        &SnapRevoke {
            reason: SnapRevokeReason::ReserveExceeded,
            hold_id: hold2,
        },
        &mut revoke_slot,
    );
    arena
        .write_bytes(snap_ctrl_g2p_slot_offset(0), &revoke_slot)
        .unwrap();
    arena
        .store_u32_release(SNAP_CTRL_G2P_RING.offset, 1)
        .unwrap();
    let res_rev = {
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer.stream_committed_ack(
            agent,
            &val2,
            &arena,
            RingGuardReader::new(shared_dev.clone(), layout, Rc::new(RefCell::new(0))),
            &dek,
            &mut rng,
            &mut inj,
            || None,
        )
    };
    assert_eq!(
        res_rev,
        Err(StreamerError::Revoked {
            hold_id: hold2,
            reason: SnapRevokeReason::ReserveExceeded
        })
    );
    assert_eq!(
        store.keys(),
        old_head_keys,
        "store untouched on revoke abort"
    );
    // Drain only C1 release (slot 0) and C2 cancelled release (slot 1) AFTER
    // staging C3 below so C1's base_root_bp remains held while C3 diffs.

    // (b) Stage C3 (incremental on C1) cleanly while C1 is still held!
    //     First release hold2 via direct apply_snap_release to free the 2nd hold slot.
    {
        let mut step = fs.detach_checkpoint_step().unwrap();
        let rel2 = read_p2g_release(&arena, 1);
        assert_eq!(rel2.hold_id, hold2);
        assert_eq!(rel2.outcome, SnapReleaseOutcome::Cancelled);
        step.apply_snap_release(rel2, fs.pool_mut()).unwrap();
        fs.attach_checkpoint_step(step);
    }
    now_ns += 10;
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 3, 4, true), now_ns)
        .unwrap();
    let CheckpointAck::Committed { ack: ack3, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack3");
    };
    let c3_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    let ack3_off = write_g2p_ack(&arena, 2, &ack3);
    let val3 = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack3_off,
            },
            &arena,
        )
        .unwrap();
    let staged3 = {
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_committed_ack(
                agent,
                &val3,
                &arena,
                RingGuardReader::new(shared_dev.clone(), layout, Rc::new(RefCell::new(0))),
                &dek,
                &mut rng,
                &mut inj,
                || None,
            )
            .unwrap()
    };
    assert!(matches!(staged3.mode, SendMode::Incremental { .. }));
    let meta3 = PublishMetadata::new(1, 1, manifest_prefix).unwrap();

    // (c) Inject partial uploads & corrupted reported checksum during publish_staged.
    let pack_key = staged3.packs[0].object_ref.key.clone();
    store.inject_partial_upload(&pack_key);
    let err_pack = publisher.publish_staged(&mut store, &staged3, &meta3);
    assert!(matches!(
        err_pack,
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Packfile,
            err: ObjectStoreError::PartialUpload
        })
    ));
    assert!(!store.contains_key(&pack_key));
    assert!(!store.contains_key(&staged3.index_ref.key));

    // Partial upload on index: manifest must not appear.
    store.inject_partial_upload(&staged3.index_ref.key);
    let err_idx = publisher.publish_staged(&mut store, &staged3, &meta3);
    assert!(matches!(
        err_idx,
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Index,
            err: ObjectStoreError::PartialUpload
        })
    ));
    assert!(!store.contains_key(&staged3.index_ref.key));

    // Corrupted confirmation checksum on manifest: publisher detects mismatch.
    let c3_manifest = CheckpointManifest {
        lineage_id: staged3.lineage_id,
        seq: meta3.seq,
        writer_epoch: meta3.writer_epoch,
        sender_txg: staged3.local_txg.get(),
        root_phys_blake3: staged3.root_phys_blake3,
        root_logical_blake3: staged3.root_logical_blake3,
        base: staged3.base,
        index: staged3.index_ref.clone(),
        packs: staged3.packs.iter().map(|p| p.object_ref.clone()).collect(),
    };
    let (_bytes, c3_mid) = c3_manifest.encode_with_id().unwrap();
    let c3_mkey = manifest_object_key(manifest_prefix, &c3_mid).unwrap();
    store.inject_corrupt_reported_checksum(&c3_mkey);
    let err_cksum = publisher.publish_staged(&mut store, &staged3, &meta3);
    assert!(err_cksum.is_err(), "corrupted reported checksum must fail");

    // Partial upload on manifest (using a fresh store copy seeded with C1).
    let mut store2 = MockObjectStore::new();
    let mut pub_fresh = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let _ = pub_fresh
        .publish_staged(
            &mut store2,
            &staged1,
            &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        )
        .unwrap();
    store2.inject_partial_upload(&c3_mkey);
    let err_man = pub_fresh.publish_staged(&mut store2, &staged3, &meta3);
    assert!(matches!(
        err_man,
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Manifest,
            err: ObjectStoreError::PartialUpload
        })
    ));
    assert!(
        !store2.contains_key(&c3_mkey),
        "partial manifest upload must not publish new head"
    );
    // Old head C1 must remain intact and restorable!
    let (_m1, s1_bytes) = restore_stream_from_store(
        &mut store2,
        manifest_prefix,
        pub1.manifest_id,
        &pub1.manifest_ref,
        &tenant,
        &dek,
    );
    let mut dst_io = CrashBlockDev::new(layout.total_blocks());
    let mut dst_pool = Pool::new_empty(layout, [0x88; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();
    recv_bytes_with_base_and_tracker(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_tracker,
        &mut dst_base,
        pub1.manifest_id,
        &s1_bytes,
        Some(staged1.send_summary.root_dir_id),
        false,
        500,
    )
    .unwrap();
    assert_datasets_equal(
        &snapshot_logical_dataset(&mut dst_pool, &mut dst_io),
        &c1_ds,
        "old head C1 after partial C3 upload",
    );

    // (d) Retry C3 publish cleanly after clearing faults -> succeeds idempotently!
    let pub3 = pub_fresh
        .publish_staged(&mut store2, &staged3, &meta3)
        .unwrap();
    assert_eq!(pub3.manifest_id, c3_mid);
    streamer
        .confirm_staged_pin(&staged3, pub3.manifest_id)
        .unwrap();
    drain_p2g_into_snapfs(&mut fs, &arena, &mut p2g_tail, now_ns);
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 0);

    // (e) Abort C4a mid-stream with CancelSignal::Restart after wrapping 34 TXGs,
    //     simulate guest power-loss reboot with fresh nonce, verify stale hold
    //     release is ignored, then clear_base_on_rollback -> full-send fallback C4!
    now_ns += 10;
    let CheckpointAck::Committed {
        ack: ack4a,
        hold_id: hold4a,
        ..
    } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack4a");
    };
    let ack4a_off = write_g2p_ack(&arena, 3, &ack4a);
    let val4a = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack4a_off,
            },
            &arena,
        )
        .unwrap();
    let mut wrapped = false;
    let keys_before_restart = store2.keys();
    let res_restart = {
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer.stream_committed_ack(
            agent,
            &val4a,
            &arena,
            RingGuardReader::new(shared_dev.clone(), layout, Rc::new(RefCell::new(0))),
            &dek,
            &mut rng,
            &mut inj,
            || {
                if !wrapped {
                    wrapped = true;
                    wrap_uberblock_ring_snapfs(
                        &mut fs,
                        &shared_dev,
                        f1,
                        Txg::new(ack4a.txg),
                        34,
                        &mut now_ns,
                        500,
                    );
                    return Some(CancelSignal::Restart);
                }
                None
            },
        )
    };
    assert_eq!(
        res_restart,
        Err(StreamerError::Restarted {
            agent_id: agent,
            hold_id: hold4a
        })
    );
    assert_eq!(streamer.agent_epoch(agent).unwrap(), 1);
    assert_eq!(
        store2.keys(),
        keys_before_restart,
        "store untouched on restart abort"
    );

    let reboot_img = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let shared_dev2 = SharedDev::from_image(reboot_img);
    let mut fs = SnapFs::open(shared_dev2.clone(), layout, None, 64, false)
        .unwrap()
        .unwrap();
    let mut step_reboot = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 99, false);
    let ignored = step_reboot
        .apply_snap_release(
            SnapRelease {
                outcome: SnapReleaseOutcome::Staged,
                hold_id: hold4a,
            },
            fs.pool_mut(),
        )
        .unwrap();
    assert_eq!(
        ignored,
        SnapReleaseApplied::IgnoredUnknownHold {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: hold4a
        }
    );
    fs.attach_checkpoint_step(step_reboot);

    streamer.clear_base_on_rollback(agent).unwrap();
    let CheckpointAck::Committed { ack: ack4, .. } =
        fs.checkpoint_for_send(now_ns + 5, true).unwrap()
    else {
        panic!("expected committed ack4");
    };
    let c4_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev2.clone());
    let (staged4, pub4, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut pub_fresh,
        &mut store2,
        agent,
        &arena,
        &ack4,
        4,
        RingGuardReader::new(shared_dev2.clone(), layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(2, 1, manifest_prefix).unwrap(),
        1,
        || {},
    );
    assert_eq!(staged4.mode, SendMode::Full);
    assert_eq!(staged4.fallback_reason, Some(FallbackReason::NoBaseRecord));
    assert_eq!(staged4.root_logical_blake3, c4_ds.logical_digest);

    // Restore C3 (incremental on C1) and C4 (full fallback) from store2.
    let (_m3, s3_bytes) = restore_stream_from_store(
        &mut store2,
        manifest_prefix,
        pub3.manifest_id,
        &pub3.manifest_ref,
        &tenant,
        &dek,
    );
    recv_bytes_with_base_and_tracker(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_tracker,
        &mut dst_base,
        pub3.manifest_id,
        &s3_bytes,
        Some(staged3.send_summary.root_dir_id),
        false,
        600,
    )
    .unwrap();
    assert_datasets_equal(
        &snapshot_logical_dataset(&mut dst_pool, &mut dst_io),
        &c3_ds,
        "retried incremental C3",
    );

    let (_m4, s4_bytes) = restore_stream_from_store(
        &mut store2,
        manifest_prefix,
        pub4.manifest_id,
        &pub4.manifest_ref,
        &tenant,
        &dek,
    );
    let mut fb_io = CrashBlockDev::new(layout.total_blocks());
    let mut fb_pool = Pool::new_empty(layout, [0x99; 32], 64).unwrap();
    let mut fb_tracker = ReleaseTracker::new();
    let mut fb_base = AgentBaseState::new();
    recv_bytes_with_base_and_tracker(
        &mut fb_pool,
        &mut fb_io,
        &mut fb_tracker,
        &mut fb_base,
        pub4.manifest_id,
        &s4_bytes,
        Some(staged4.send_summary.root_dir_id),
        false,
        700,
    )
    .unwrap();
    assert_datasets_equal(
        &snapshot_logical_dataset(&mut fb_pool, &mut fb_io),
        &c4_ds,
        "full-send fallback C4",
    );
}

// ============================================================================
// Test 5: Mid-recv crash boundaries (Barrier #1/#2 & per-write/per-flush
//         fault injection) when restoring published checkpoints from store
// ============================================================================

#[test]
fn mid_recv_crash_boundaries_from_mock_store_preserve_old_or_new_state() {
    let src_layout = test_layout(256, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(384, DEFAULT_LOG_BLOCKS);
    let lineage = [0x55; 16];
    let tenant = TenantId::new("tenant-recv").unwrap();
    let agent = AgentId(1);
    let dek = [0xC5; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-recv/a1/manifests";
    let mut rng = TestRng(0x5500_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), src_layout, [0x15; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);
    let root = fs.root();
    let f1 = fs.create(root, b"doc.bin", file_attrs(1)).unwrap();
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 3, 11, false), 2)
        .unwrap();

    let mut streamer = CheckpointStreamer::new();
    let mut cfg =
        AgentStreamConfig::new(agent, tenant.clone(), lineage, src_layout, "tenant-recv/a1")
            .unwrap();
    cfg.extent_target_bytes = BLOCK_SIZE;
    streamer.register_agent(cfg).unwrap();
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x8000).unwrap();
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut p2g_tail = 0u32;
    let mut now_ns = 10u64;

    // Publish C1 (full) and C2 (incremental) with paused sends + ring wrap.
    let CheckpointAck::Committed { ack: ack1, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected ack1");
    };
    let c1_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    let (staged1, pub1, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack1,
        0,
        RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        2,
        || {
            wrap_uberblock_ring_snapfs(
                &mut fs,
                &shared_dev,
                f1,
                Txg::new(ack1.txg),
                34,
                &mut now_ns,
                1000,
            );
        },
    );
    streamer
        .confirm_staged_pin(&staged1, pub1.manifest_id)
        .unwrap();
    // Keep C1's hold active while C2 streams incrementally (lag-one two-hold).

    now_ns += 10;
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 4, 22, false), now_ns)
        .unwrap();
    let CheckpointAck::Committed { ack: ack2, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected ack2");
    };
    let c2_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());
    let (staged2, pub2, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack2,
        1,
        RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(1, 1, manifest_prefix).unwrap(),
        2,
        || {},
    );
    assert!(matches!(staged2.mode, SendMode::Incremental { .. }));
    assert_eq!(
        drain_p2g_into_snapfs(&mut fs, &arena, &mut p2g_tail, now_ns),
        2
    );

    // Fetch verified streams from MockObjectStore.
    let (_m1, stream1) = restore_stream_from_store(
        &mut store,
        manifest_prefix,
        pub1.manifest_id,
        &pub1.manifest_ref,
        &tenant,
        &dek,
    );
    let (_m2, stream2) = restore_stream_from_store(
        &mut store,
        manifest_prefix,
        pub2.manifest_id,
        &pub2.manifest_ref,
        &tenant,
        &dek,
    );

    // Apply C1 cleanly onto destination pool and capture baseline disk image.
    let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut dst_pool = Pool::new_empty(dst_layout, [0xBB; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();
    let r1 = recv_bytes_with_base_and_tracker(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_tracker,
        &mut dst_base,
        pub1.manifest_id,
        &stream1,
        Some(staged1.send_summary.root_dir_id),
        false,
        100,
    )
    .unwrap();
    assert_eq!(r1.root_logical_blake3, c1_ds.logical_digest);
    let c1_img = dst_io.durable_image();
    let c1_base_record = *dst_base.current().unwrap();

    // Part A: enumerate EVERY write & flush boundary of incremental recv C2.
    dst_io.reset_counters();
    dst_io.start_recording();
    let r2 = recv_bytes_with_base_and_tracker(
        &mut dst_pool,
        &mut dst_io,
        &mut dst_tracker,
        &mut dst_base,
        pub2.manifest_id,
        &stream2,
        Some(staged2.send_summary.root_dir_id),
        false,
        101,
    )
    .unwrap();
    assert_eq!(r2.root_logical_blake3, c2_ds.logical_digest);
    let total_writes = dst_io.write_ops;
    let total_flushes = dst_io.flush_ops;
    assert!(
        total_flushes >= 2,
        "expected Barrier #1 and Barrier #2 flushes"
    );
    let total_points = dst_io.recorder.len();
    for idx in 0..total_points {
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 0xBEEF_0000 ^ idx as u64,
            },
        ] {
            let img = dst_io.recorder.image_at(idx, policy).unwrap();
            let mut ro = CrashBlockDev::from_image(img);
            let mut reopened = Pool::open(&mut ro, dst_layout, None, 64).unwrap().unwrap();
            assert_reopened_conservation(
                &reopened,
                &dst_layout,
                &format!("mid-recv boundary {idx} {policy:?}"),
            );
            let ds = snapshot_logical_dataset(&mut reopened, &mut ro);
            assert!(
                ds == c1_ds || ds == c2_ds,
                "mid-recv boundary {idx} ({policy:?}) produced neither C1 nor C2!"
            );
        }
    }

    // Part B: inject IoError at EVERY write and EVERY flush (including Barriers #1 & #2).
    for w_idx in 0..total_writes {
        let mut f_io = CrashBlockDev::from_image(c1_img.clone());
        let mut f_pool = Pool::open(&mut f_io, dst_layout, None, 64)
            .unwrap()
            .unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_base = AgentBaseState::new();
        f_base
            .set_from_pin(
                c1_base_record.manifest_id,
                c1_base_record.base_logical_digest,
                c1_base_record.local_txg,
                c1_base_record.lineage_id,
            )
            .unwrap();
        f_io.set_faults(FaultPlan {
            fail_write_at: Some(w_idx),
            ..FaultPlan::none()
        });
        let err = recv_bytes_with_base_and_tracker(
            &mut f_pool,
            &mut f_io,
            &mut f_tracker,
            &mut f_base,
            pub2.manifest_id,
            &stream2,
            Some(staged2.send_summary.root_dir_id),
            false,
            101,
        );
        assert!(err.is_err(), "write fault {w_idx} must fail recv");
        assert_eq!(
            f_pool.state(),
            VolumeState::Failed,
            "write fault {w_idx}/{total_writes} returned {err:?} and left pool state {:?}",
            f_pool.state()
        );
        assert_eq!(
            f_base.current(),
            Some(&c1_base_record),
            "BaseRecord must remain unchanged on failed recv write {w_idx}"
        );
        f_io.clear_faults();
        f_io.crash_power_loss();
        let mut rec_pool = Pool::open(&mut f_io, dst_layout, None, 64)
            .unwrap()
            .unwrap();
        assert_datasets_equal(
            &snapshot_logical_dataset(&mut rec_pool, &mut f_io),
            &c1_ds,
            &format!("mid-recv write fault {w_idx} recovery"),
        );
    }
    for fl_idx in 0..total_flushes {
        let mut f_io = CrashBlockDev::from_image(c1_img.clone());
        let mut f_pool = Pool::open(&mut f_io, dst_layout, None, 64)
            .unwrap()
            .unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_base = AgentBaseState::new();
        f_base
            .set_from_pin(
                c1_base_record.manifest_id,
                c1_base_record.base_logical_digest,
                c1_base_record.local_txg,
                c1_base_record.lineage_id,
            )
            .unwrap();
        f_io.set_faults(FaultPlan {
            fail_flush_at: Some(fl_idx),
            ..FaultPlan::none()
        });
        let err = recv_bytes_with_base_and_tracker(
            &mut f_pool,
            &mut f_io,
            &mut f_tracker,
            &mut f_base,
            pub2.manifest_id,
            &stream2,
            Some(staged2.send_summary.root_dir_id),
            false,
            101,
        );
        assert!(err.is_err(), "flush fault {fl_idx} must fail recv");
        assert_eq!(f_pool.state(), VolumeState::Failed);
        assert_eq!(
            f_base.current(),
            Some(&c1_base_record),
            "BaseRecord must remain unchanged on failed recv flush {fl_idx}"
        );
        f_io.clear_faults();
        f_io.crash_power_loss();
        let mut rec_pool = Pool::open(&mut f_io, dst_layout, None, 64)
            .unwrap()
            .unwrap();
        assert_datasets_equal(
            &snapshot_logical_dataset(&mut rec_pool, &mut f_io),
            &c1_ds,
            &format!("mid-recv flush fault {fl_idx} recovery"),
        );
    }
}

// ============================================================================
// Test 6: FS22 CheckpointStep contract (SnapAck::decode, two-hold Skipped,
//         ReserveExceeded & AllocatorPressure NoSpace reclaim, stale release)
// ============================================================================

#[test]
fn checkpoint_step_doorbell_reserve_nospace_reclaim_and_stale_release() {
    let layout = test_layout(64, DEFAULT_LOG_BLOCKS);
    let lineage = [0x66; 16];
    let shared_dev = SharedDev::new(CrashBlockDev::new(layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x16; 32], 64, 1, false).unwrap();
    // Tight hold reserve (4 blocks) so ReserveExceeded triggers deterministically.
    let step = CheckpointStep::with_hold_reserve(lineage, 4, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);

    let root = fs.root();
    let f1 = fs.create(root, b"tight.bin", file_attrs(1)).unwrap();
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 6, 1, false), 2)
        .unwrap();

    // Hold 1 via checkpoint_for_send, verify SnapAck::decode round-trip.
    let CheckpointAck::Committed {
        ack: ack1,
        wire: wire1,
        hold_id: h1,
        ..
    } = fs.checkpoint_for_send(10, true).unwrap()
    else {
        panic!("expected committed ack1");
    };
    assert_eq!(SnapAck::decode(&wire1).unwrap(), ack1);
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 1);

    // Hold 2 via handle_snap_doorbell.
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 6, 2, false), 11)
        .unwrap();
    let empty_p2g = [0u8; SNAP_CTRL_P2G_DATA.len];
    let mut p2g_tail = 0u32;
    let d2 = fs
        .handle_snap_doorbell(&empty_p2g, 0, &mut p2g_tail, true, 12, true)
        .unwrap();
    let Some(CheckpointAck::Committed {
        hold_id: h2,
        revocations: rev2,
        ..
    }) = d2.ack
    else {
        panic!("expected committed ack2");
    };
    // Overwriting 6 blocks while holding h1 exceeded the 4-block hold reserve,
    // so h1 must be revoked with ReserveExceeded.
    assert!(
        rev2.iter()
            .any(|r| r.hold_id == h1 && r.reason == SnapRevokeReason::ReserveExceeded),
        "expected ReserveExceeded revoke for h1, got {rev2:?}"
    );
    assert!(fs.checkpoint_step().unwrap().holds().get_hold(h2).is_some());

    // Raise a fresh hold (2 active holds) and verify 3rd doorbell emits Skipped.
    let mut step = fs.detach_checkpoint_step().unwrap();
    let _ = step.drop_all_on_restart(fs.pool_mut()).unwrap();
    drop(step);
    let big_reserve = CheckpointStep::with_hold_reserve(lineage, 64, fs.pool_mut(), false);
    fs.attach_checkpoint_step(big_reserve);
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 2, 3, false), 20)
        .unwrap();
    let CheckpointAck::Committed { hold_id: ha, .. } = fs.checkpoint_for_send(21, true).unwrap()
    else {
        panic!("expected ha");
    };
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 2, 4, false), 22)
        .unwrap();
    let CheckpointAck::Committed {
        ack: ack_b,
        hold_id: hb,
        ..
    } = fs.checkpoint_for_send(23, true).unwrap()
    else {
        panic!("expected hb");
    };
    assert_eq!(
        fs.checkpoint_step().unwrap().holds().active_hold_count(),
        MAX_SEND_HOLDS
    );
    let CheckpointAck::Skipped {
        wire: skip_wire, ..
    } = fs.checkpoint_for_send(24, true).unwrap()
    else {
        panic!("expected Skipped when 2 holds are already active");
    };
    assert_eq!(
        SnapAck::decode(&skip_wire).unwrap().status,
        SnapAckStatus::Skipped
    );

    // Verify write-path NoSpace reclaim revokes holds oldest-to-newest with AllocatorPressure.
    let f2 = fs.create(root, b"pressure.bin", file_attrs(25)).unwrap();
    let mut hit_reclaim = false;
    for i in 0..8u64 {
        let _ = fs.write(
            f2,
            (i as usize * BLOCK_SIZE * 6) as u64,
            &pattern_bytes(BLOCK_SIZE * 6, 100 + i, false),
            30 + i,
        );
        let revokes = fs.take_pending_revokes();
        if revokes
            .iter()
            .any(|r| r.reason == SnapRevokeReason::AllocatorPressure)
        {
            hit_reclaim = true;
            assert!(
                revokes[0].hold_id == ha || revokes[0].hold_id == hb,
                "unexpected hold_id revoked: {revokes:?}"
            );
            break;
        }
    }
    assert!(
        hit_reclaim,
        "expected AllocatorPressure reclaim under tight 64-block pool"
    );

    // Verify crash-after-doorbell reopen and stale-release rejection.
    let img = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let mut reopened = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    let mut reboot_step =
        CheckpointStep::for_pool_with_nonce(lineage, reopened.pool_mut(), 77, false);
    assert_eq!(
        reboot_step
            .apply_snap_release(
                SnapRelease {
                    outcome: SnapReleaseOutcome::Staged,
                    hold_id: ha,
                },
                reopened.pool_mut(),
            )
            .unwrap(),
        SnapReleaseApplied::IgnoredUnknownHold {
            outcome: SnapReleaseOutcome::Staged,
            hold_id: ha
        }
    );
    assert_reopened_conservation(reopened.pool_mut(), &layout, "fs22-reboot");

    let bp = BlkPtr::decode(&ack_b.root_blkptr).unwrap();
    assert!(!bp.is_hole());
}
