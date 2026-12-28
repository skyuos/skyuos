//! End-to-end Milestone M1 final acceptance suite (`FS34`).
//!
//! Exercises the checkpoint pipeline across `snapfs-core` (`SnapFs`,
//! `CheckpointStep`, `Pool`, `SendHoldTable`, `ReleaseTracker`,
//! `recv_bytes_with_base_and_tracker`) and `partition0-io`
//! (`CheckpointStreamer`, `CheckpointPublisher`, `MockObjectStore`,
//! `PackfileReader`, `PackIndex`, `CheckpointManifest`) using a
//! self-contained `CrashBlockDev` (kept local to avoid adding a
//! `Cargo.toml`/`Cargo.lock` dependency on `snapfs-sim` while `LX18` owns
//! the serialized `Cargo.lock` slot).
//!
//! Focused test matrix (11 tests):
//! 1. `full_and_incremental_send_paused_across_32_slot_ring_wrap_and_restore`
//!    — pauses full (`C1`) and chained incremental (`C2`, `C3`) sends
//!    mid-stream under lag-one two-hold (`MAX_SEND_HOLDS == 2`) protection
//!    across `UBERBLOCK_RING_SLOTS + {8, 6, 4}` TXGs, publishes to
//!    `MockObjectStore`, restores both sequentially and standalone onto
//!    distinct layouts, and checks `logical_blake3`, `LogicalDataset`, and
//!    **literal written byte arrays** (`comp_v1`, `rand_v1`, `sparse_v1`, etc.).
//! 2. `send_pause_parameterized_early_middle_and_last_record` — pauses
//!    `stream_committed_ack` at early (poll 2), middle, and last record before
//!    `End` while wrapping `UBERBLOCK_RING_SLOTS + 4` TXGs, verifying exact
//!    restore against literal file bytes at every pause position.
//! 3. `rule2_snapshot_delete_while_send_paused_and_hold_demotion` — Rule 2
//!    `Pool::delete_snapshot` under active hold `H1` across a
//!    `UBERBLOCK_RING_SLOTS + 6` ring wrap, verifying held blocks remain
//!    protected (`on_disk_free \ allocatable`) and verifying **hold demotion**
//!    when releasing `H1` while `H2` still pins overlapping blocks (so
//!    disabling demotion fails), plus restoring both `H1` and `H2` from
//!    `MockObjectStore` and checking literal bytes.
//! 4. `crash_at_every_boundary_with_durable_oracle_and_interleaved_fsyncs` —
//!    records **every** write & flush boundary across pre-hold `fsync`s, hold
//!    creation, interleaved `fsync` + `UBERBLOCK_RING_SLOTS + 2` TXG wraps
//!    inside a **real paused `stream_committed_ack`**, pre-release uncommitted
//!    writes, and **post-release** commit/drain; checks **100% of recorded
//!    indices (no stride sampling)** across `DropAll`, `KeepAll`, and 3
//!    `RandomSubset` seeds against a `DurableOracle` of literal expected file
//!    bytes (`last_durable` or `in_flight`), monotonic durable TXG, and zero
//!    block leaks.
//! 5. `crash_intent_log_fsync_append_mac_and_ring_zero_boundaries` — kills
//!    skip-replay, skip-MAC-check (`ReplayStopReason::MacMismatch`),
//!    skip-fsync-append-FLUSH, and skip-log-ring-zero-FLUSH mutants.
//! 6. `uberblock_ring_mirror_checksum_slot_and_torn_ub_checks` — tests
//!    primary-only, mirror-only, corrupt-checksum, valid-checksum-wrong-slot,
//!    and torn half-block uberblocks, killing skip-mirror-UB-write,
//!    skip-UB-checksum, and skip-UB-slot-check mutants.
//! 7. `crash_device_torn_writes_and_read_faults` — directly exercises
//!    `CrashBlockDev`'s `partial_on_write_error` and `fail_read_at` paths.
//! 8. `rule2_delete_crash_boundaries_and_fault_subsets` — checks **every**
//!    write and flush boundary of Rule 2 `Pool::delete_snapshot` under
//!    `DropAll`, `KeepAll`, and 3 `RandomSubset` seeds, plus write/flush fault
//!    injection asserting exact `TxgError` variants, `VolumeState::Failed`,
//!    and `DropAll`/`KeepAll`/`RandomSubset` recovery.
//! 9. `mid_stream_revoke_restart_and_partial_store_uploads_keep_old_head_intact`
//!    — aborts `SnapRevoke` and `CancelSignal::Restart` **after >= 3 records
//!    have been streamed** (not at `on_header`), asserts zero store leaks,
//!    verifies stale-release rejection against a **live post-reboot hold with a
//!    distinct boot-nonce `hold_id`**, asserts exact `PublisherError`
//!    variants (`ObjectStore { PartialUpload }`, `ConfirmationMismatch {
//!    ChecksumMismatch }`), retries `C3` idempotently, verifies rollback
//!    full-send fallback `C4`, and checks literal bytes for `C1`, `C3`, `C4`.
//! 10. `mid_recv_crash_boundaries_and_fault_subsets` — enumerates every write
//!     and flush boundary of incremental `recv` from `MockObjectStore` across
//!     `DropAll`, `KeepAll`, and 3 `RandomSubset` seeds (matching literal `C1`
//!     or `C2`), and injects `IoError` at every write & flush asserting exact
//!     `is_io_error()`, `VolumeState::Failed`, unchanged `BaseRecord`, and
//!     `DropAll`/`KeepAll`/`RandomSubset` recovery.
//! 11. `checkpoint_step_doorbell_reserve_nospace_drain_txg_and_stale_release`
//!     — covers `FS22` (`SnapAck::decode`, `handle_snap_doorbell`,
//!     `ReserveExceeded`, two-hold `Skipped`, write-path `NoSpace`
//!     `AllocatorPressure` revoking exact oldest hold `ha`, `drain_durable` TXG
//!     gating, and post-reboot stale release against a live hold).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use ckpt_types::{CheckpointManifest, ManifestId, ObjectRef, DIGEST_128_LEN};
use frame_api::P0Frame;
use frame_api::UntypedSliceOps;
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, snap_ctrl_p2g_slot_offset, SnapAck, SnapAckStatus,
    SnapCommitAckNotice, SnapRelease, SnapReleaseOutcome, SnapRevoke, SnapRevokeReason,
    EV_SNAP_DOORBELL, SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_DATA,
    SNAP_CTRL_P2G_RING, SNAP_RELEASE_LEN,
};
use partition0_io::{
    manifest_object_key, AgentId, AgentStreamConfig, CancelSignal, CheckpointPublisher,
    CheckpointStreamer, ConfirmationMismatchKind, EntropySource, FallbackReason, IdentityError,
    MockObjectStore, ObjectStore, ObjectStoreError, P0FrameEventInjector, PackIndex,
    PackfileReader, PublishMetadata, PublishPhase, PublishedCheckpoint, PublisherConfig,
    PublisherError, SendMode, StagedCheckpoint, StreamerError, TenantId, VolumeBlockReader,
    PACKFILE_DEK_LEN,
};
use snapfs_core::{
    encode_g2p_revoke_slot, read_object_block, recv_bytes_with_base_and_tracker,
    validate_block_range, AgentBaseState, BlkPtr, BlockCache, BlockId, BlockIo, BlockIoError,
    CheckpointAck, CheckpointStep, CreateAttrs, FsError, FsOps, NoHoldHook, ObjHandle, ObjectId,
    ObjectType, Pool, PoolAllocator, PoolLayout, ReleaseTracker, ReplayStopReason, SendHoldTable,
    SnapFs, SnapReleaseApplied, Txg, TxgCommitResult, TxgError, Uberblock, VolumeState, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS, MAX_SEND_HOLDS, UBERBLOCK_RING_SLOTS,
};

// ============================================================================
// Single deterministic SplitMix64 RNG (serves EntropySource & SubsetPolicy)
// ============================================================================

struct SplitMix64(u64);

impl SplitMix64 {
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

impl EntropySource for SplitMix64 {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

// ============================================================================
// Self-contained crash-capturing BlockDevice (local to avoid Cargo.lock churn)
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

#[derive(Clone, Debug)]
struct PendingEpoch {
    durable_epoch: usize,
    writes: Vec<PendingWrite>,
}

#[derive(Copy, Clone, Debug)]
struct RecordedState {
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

    fn record_point(&mut self, _kind: OpKind) {
        if let Some(ep) = self.pending_epochs.last() {
            self.states.push(RecordedState {
                pending_epoch: self.pending_epochs.len() - 1,
                pending_len: ep.writes.len(),
            });
        }
    }

    fn len(&self) -> usize {
        self.states.len()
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
            let mut rng = SplitMix64(seed);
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

/// Strictly data-region-guarded [`VolumeBlockReader`]: panics if `send` ever
/// reads either uberblock ring or the intent log.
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
// Ground-truth logical dataset & literal byte-level oracle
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

impl LogicalObject {
    /// Reads the logical byte range `[0..self.size]` assembled directly from
    /// `self.blocks` (holes become zeros).
    fn materialize_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.size as usize];
        for (&idx, data) in &self.blocks {
            let start = idx as usize * BLOCK_SIZE;
            if start >= out.len() {
                continue;
            }
            let copy_len = (out.len() - start).min(data.len());
            out[start..start + copy_len].copy_from_slice(&data[..copy_len]);
        }
        out
    }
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
        assert_eq!(act_obj, exp_obj, "{label}: obj {id} differs");
    }
}

/// Simple literal-bytes oracle tracking files by absolute path (`BTreeMap<String, Vec<u8>>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DurableOracle {
    files: BTreeMap<String, Vec<u8>>,
}

impl DurableOracle {
    fn set_file(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_owned(), bytes);
    }

    fn read_matches_snapfs(&self, fs: &mut SnapFs<CrashBlockDev>) -> Result<(), String> {
        let root = fs.root();
        let page = fs
            .readdir(root, None, 64)
            .map_err(|e| format!("readdir failed: {e:?}"))?;
        let mut actual_names: Vec<String> = page
            .entries
            .iter()
            .map(|e| String::from_utf8_lossy(&e.name).into_owned())
            .collect();
        actual_names.sort();
        let expected_names: Vec<String> = self
            .files
            .keys()
            .map(|k| k.trim_start_matches('/').to_owned())
            .collect();
        if actual_names != expected_names {
            return Err(format!(
                "root dir entries mismatch: actual={actual_names:?} expected={expected_names:?}"
            ));
        }
        for (path, exp_bytes) in &self.files {
            let entry = fs
                .lookup_path(path.as_bytes())
                .map_err(|e| format!("lookup {path} failed: {e:?}"))?;
            let attr = fs
                .getattr(entry.handle)
                .map_err(|e| format!("getattr {path} failed: {e:?}"))?;
            if attr.size as usize != exp_bytes.len() {
                return Err(format!(
                    "{path} size mismatch: actual={} expected={}",
                    attr.size,
                    exp_bytes.len()
                ));
            }
            let mut got = vec![0u8; exp_bytes.len()];
            if !exp_bytes.is_empty() {
                let n = fs
                    .read(entry.handle, 0, &mut got)
                    .map_err(|e| format!("read {path} failed: {e:?}"))?;
                if n != exp_bytes.len() {
                    return Err(format!(
                        "{path} short read: actual={n} expected={}",
                        exp_bytes.len()
                    ));
                }
            }
            if &got != exp_bytes {
                return Err(format!("{path} bytes mismatch"));
            }
        }
        Ok(())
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
// Pattern / layout / ring-helper / store-restore utilities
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
        let mut rng = SplitMix64(seed);
        let mut out = vec![0u8; len];
        for b in &mut out {
            *b = (rng.next_u64() as u8).max(1);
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

/// Routes `Pool::commit_txg`'s `freed` list through `ReleaseTracker` and
/// `SendHoldTable` using the real `BlkPtr`s returned by `res.freed` (raw
/// `Pool::commit_txg` internally passes `NoHoldHook`, so Rule 2 tests on raw
/// `Pool` route commits explicitly; `SnapFs` tests use `CheckpointStep`
/// directly).
fn route_commit_freed_through_holds(
    pool: &mut Pool,
    tracker: &mut ReleaseTracker,
    holds: &mut SendHoldTable,
    freed_bps: &mut BTreeMap<BlockId, BlkPtr>,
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
        freed_bps.insert(bp.offset_blocks, bp);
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
                let bp = *freed_bps
                    .get(&blk)
                    .expect("drained block must come from recorded real freed BlkPtr");
                to_drain.push(bp);
            }
        }
    }
    if !to_drain.is_empty() {
        pool.drain_deferred_frees(&to_drain).unwrap();
    }
    assert_eq!(pool.allocator(), &shadow);
}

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
    expected_literal_files: BTreeMap<ObjectId, Vec<u8>>,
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
    rng: &mut SplitMix64,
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

/// Drives `txgs_to_commit` TXG commits on `fs` overwriting `target_file` so the
/// 32-slot uberblock ring wraps past slot `0` and overwrites `ckpt_txg`'s slot.
fn wrap_uberblock_ring_snapfs(
    fs: &mut SnapFs<SharedDev>,
    dev: &SharedDev,
    target_file: ObjHandle,
    ckpt_txg: Txg,
    txgs_to_commit: u64,
    now_ns: &mut u64,
    seed_base: u64,
) {
    let layout = *fs.pool_mut().layout();
    let ckpt_slot = ckpt_txg.get() % UBERBLOCK_RING_SLOTS;
    let mut saw_slot_zero = false;
    let start_txg = fs.pool_mut().committed_txg().max(ckpt_txg);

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
    assert!(final_txg.get() >= start_txg.get() + txgs_to_commit);
    assert!(final_txg.get() >= ckpt_txg.get() + UBERBLOCK_RING_SLOTS);
    assert!(saw_slot_zero, "uberblock ring never wrapped past slot 0");

    let slot_txg = dev
        .borrow()
        .read_primary_ub_txg(&layout, ckpt_slot)
        .expect("primary uberblock slot readable");
    assert!(
        slot_txg > ckpt_txg,
        "checkpoint uberblock slot {ckpt_slot} not overwritten (slot={slot_txg:?}, ckpt={ckpt_txg:?})"
    );
}

fn assert_literal_objects(
    ds: &LogicalDataset,
    expected: &BTreeMap<ObjectId, Vec<u8>>,
    label: &str,
) {
    for (obj_id, exp_bytes) in expected {
        let obj = ds
            .objects
            .get(&obj_id.get())
            .unwrap_or_else(|| panic!("{label}: missing object {}", obj_id.get()));
        assert_eq!(
            &obj.materialize_bytes(),
            exp_bytes,
            "{label}: object {} literal bytes mismatch",
            obj_id.get()
        );
    }
}

fn make_streamer_and_arena(
    agent: AgentId,
    tenant: &TenantId,
    lineage: [u8; 16],
    layout: PoolLayout,
    prefix: &str,
) -> (CheckpointStreamer, MockP0Frame, MockArenaView) {
    let mut streamer = CheckpointStreamer::new();
    let mut cfg = AgentStreamConfig::new(agent, tenant.clone(), lineage, layout, prefix).unwrap();
    cfg.extent_target_bytes = BLOCK_SIZE;
    streamer.register_agent(cfg).unwrap();
    let frame = MockP0Frame::with_arena_size(0, 2, 0x8000).unwrap();
    let arena = frame.agent_arena(agent.0).unwrap().clone();
    (streamer, frame, arena)
}

// ============================================================================
// Test 1: Pause full & incremental send mid-stream, wrap 32-slot ring,
//         restore sequentially & standalone, compare literal bytes
// ============================================================================

#[test]
fn full_and_incremental_send_paused_across_32_slot_ring_wrap_and_restore() {
    let src_layout = test_layout(640, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(896, DEFAULT_LOG_BLOCKS);
    let lineage = [0x34; 16];
    let tenant = TenantId::new("tenant-fs34").unwrap();
    let agent = AgentId(1);
    let dek = [0xD4; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-fs34/a1/manifests";
    let mut rng = SplitMix64(0x3400_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), src_layout, [0x11; 32], 64, 1, true).unwrap();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), true);
    fs.attach_checkpoint_step(step);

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

    let mut sparse_full_v1 = vec![0u8; BLOCK_SIZE * 9];
    sparse_full_v1[BLOCK_SIZE * 8..].copy_from_slice(&sparse_v1);
    let mut c1_literals = BTreeMap::new();
    c1_literals.insert(f_comp.id, comp_v1.clone());
    c1_literals.insert(f_rand.id, rand_v1.clone());
    c1_literals.insert(f_sparse.id, sparse_full_v1);
    c1_literals.insert(f_churn.id, churn_v1);

    let (mut streamer, mut frame, arena) =
        make_streamer_and_arena(agent, &tenant, lineage, src_layout, "tenant-fs34/a1");
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut p2g_tail = 0u32;
    let mut now_ns = 100u64;
    let mut published_chain: Vec<PublishedRecord> = Vec::new();

    // ---- C1 (FULL): pause mid-stream, wrap UBERBLOCK_RING_SLOTS + 8 TXGs ----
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
    let reads1 = Rc::new(RefCell::new(0u64));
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
                UBERBLOCK_RING_SLOTS + 8,
                &mut now_ns,
                5000,
            );
            assert!(fs.checkpoint_step().unwrap().holds().retained_blocks() > 0);
            assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 1);
            assert_block_conservation(fs.pool_mut(), &src_layout, "c1-paused-after-wrap");
        },
    );
    assert!(*reads1.borrow() > 0);
    assert_eq!(staged1.mode, SendMode::Full);
    assert_eq!(staged1.hold_id, hold1);
    assert!(staged1.packs[0].extent_count >= 2);
    assert_eq!(
        read_p2g_release(&arena, 0).outcome,
        SnapReleaseOutcome::Staged
    );
    streamer
        .confirm_staged_pin(&staged1, pub1.manifest_id)
        .unwrap();
    published_chain.push(PublishedRecord {
        published: pub1,
        root_dir_id: staged1.send_summary.root_dir_id,
        expected_dataset: c1_dataset,
        expected_literal_files: c1_literals,
        sender_txg: c1_txg,
    });

    // ---- C2 (INCREMENTAL): lag-one two-hold across UBERBLOCK_RING_SLOTS + 6 TXGs ----
    now_ns += 10;
    let f_new = fs.create(sub, b"added.bin", file_attrs(now_ns)).unwrap();
    let added_v1 = pattern_bytes(BLOCK_SIZE * 3, 606, false);
    let comp_patch = pattern_bytes(BLOCK_SIZE * 2, 707, false);
    fs.write(f_new, 0, &added_v1, now_ns).unwrap();
    fs.truncate(f_sparse, BLOCK_SIZE as u64, now_ns).unwrap();
    fs.write(f_comp, BLOCK_SIZE as u64, &comp_patch, now_ns)
        .unwrap();
    let mut comp_v2 = pattern_bytes(BLOCK_SIZE * 5, 1111, false);
    comp_v2[BLOCK_SIZE..BLOCK_SIZE * 3].copy_from_slice(&comp_patch);
    let mut c2_literals = BTreeMap::new();
    c2_literals.insert(f_comp.id, comp_v2.clone());
    c2_literals.insert(f_new.id, added_v1);
    c2_literals.insert(f_sparse.id, vec![0u8; BLOCK_SIZE]);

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
                UBERBLOCK_RING_SLOTS + 6,
                &mut now_ns,
                9000,
            );
            assert!(fs.checkpoint_step().unwrap().holds().retained_blocks() > 0);
        },
    );
    assert!(matches!(staged2.mode, SendMode::Incremental { .. }));
    assert_eq!(staged2.base, Some(published_chain[0].published.manifest_id));
    assert_eq!(staged2.hold_id, hold2);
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
        expected_literal_files: c2_literals,
        sender_txg: c2_txg,
    });

    // ---- C3 (INCREMENTAL): pause across UBERBLOCK_RING_SLOTS + 4 TXGs ----
    now_ns += 10;
    let f_reuse = fs.create(root, b"reused.bin", file_attrs(now_ns)).unwrap();
    let reused_v1 = pattern_bytes(BLOCK_SIZE * 2, 808, true);
    fs.write(f_reuse, 0, &reused_v1, now_ns).unwrap();
    let mut c3_literals = BTreeMap::new();
    c3_literals.insert(f_comp.id, comp_v2);
    c3_literals.insert(f_reuse.id, reused_v1);

    let CheckpointAck::Committed { ack: ack3, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
    else {
        panic!("expected committed ack3");
    };
    let c3_txg = Txg::new(ack3.txg);
    let c3_dataset = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());

    let (staged3, pub3, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack3,
        2,
        RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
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
                UBERBLOCK_RING_SLOTS + 4,
                &mut now_ns,
                12_000,
            );
            assert!(fs.checkpoint_step().unwrap().holds().retained_blocks() > 0);
        },
    );
    assert!(matches!(staged3.mode, SendMode::Incremental { .. }));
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
        expected_literal_files: c3_literals,
        sender_txg: c3_txg,
    });

    // ---- Restore sequentially onto a distinct destination layout ----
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
        .unwrap();
        assert_eq!(
            summary.root_logical_blake3,
            rec.expected_dataset.logical_digest
        );
        assert_ne!(summary.local_commit_txg, rec.sender_txg);
        assert_eq!(summary.local_commit_txg, Txg::new((idx + 1) as u64));
        dst_pool.drain_deferred_tracker(&mut dst_tracker).unwrap();
        assert_block_conservation(&dst_pool, &dst_layout, "dst-after-recv");

        let restored_ds = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
        assert_datasets_equal(
            &restored_ds,
            &rec.expected_dataset,
            &format!("sequential restore C{}", idx + 1),
        );
        assert_literal_objects(
            &restored_ds,
            &rec.expected_literal_files,
            &format!("literal bytes C{}", idx + 1),
        );
    }

    // ---- Standalone full restore of C1 onto a second fresh pool ----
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
    assert_literal_objects(
        &fresh_ds,
        &c1.expected_literal_files,
        "standalone C1 literals",
    );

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
// Test 2: Parameterized pause points (early, middle, and last record before End)
// ============================================================================

#[test]
fn send_pause_parameterized_early_middle_and_last_record() {
    // Expected poll count for {root_dir, f1 (3 blocks), f2 (2 blocks), f_churn (2 blocks)}:
    // 1 header + 1 meta + 4 OBJECT + 7 WRITE + 1 End + 1 finalize check = 15 polls.
    for (label, pause_at) in [("early", 2usize), ("middle", 7), ("last_before_end", 14)] {
        let src_layout = test_layout(384, DEFAULT_LOG_BLOCKS);
        let dst_layout = test_layout(512, DEFAULT_LOG_BLOCKS);
        let lineage = [0x35; 16];
        let tenant = TenantId::new("tenant-pause").unwrap();
        let agent = AgentId(1);
        let dek = [0xD5; PACKFILE_DEK_LEN];
        let prefix = "tenant-pause/a1/manifests";
        let mut rng = SplitMix64(0x3500 + pause_at as u64);

        let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
        let mut fs =
            SnapFs::format(shared_dev.clone(), src_layout, [0x21; 32], 64, 1, false).unwrap();
        let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
        fs.attach_checkpoint_step(step);

        let root = fs.root();
        let f1 = fs.create(root, b"one.bin", file_attrs(1)).unwrap();
        let f2 = fs.create(root, b"two.bin", file_attrs(2)).unwrap();
        let f_churn = fs.create(root, b"churn.bin", file_attrs(3)).unwrap();
        let v1 = pattern_bytes(BLOCK_SIZE * 3, 10 + pause_at as u64, false);
        let v2 = pattern_bytes(BLOCK_SIZE * 2, 20 + pause_at as u64, true);
        fs.write(f1, 0, &v1, 4).unwrap();
        fs.write(f2, 0, &v2, 5).unwrap();
        fs.write(f_churn, 0, &pattern_bytes(BLOCK_SIZE * 2, 30, false), 6)
            .unwrap();

        let mut literals = BTreeMap::new();
        literals.insert(f1.id, v1);
        literals.insert(f2.id, v2);

        let (mut streamer, mut frame, arena) =
            make_streamer_and_arena(agent, &tenant, lineage, src_layout, "tenant-pause/a1");
        let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
        let mut store = MockObjectStore::new();
        let mut now_ns = 10u64;

        let CheckpointAck::Committed { ack, .. } = fs.checkpoint_for_send(now_ns, true).unwrap()
        else {
            panic!("{label}: expected committed ack");
        };
        let ckpt_txg = Txg::new(ack.txg);
        let exp_ds = snapshot_logical_dataset(fs.pool_mut(), &mut shared_dev.clone());

        let (staged, published, total_polls) = stream_with_mid_pause_and_publish(
            &mut streamer,
            &mut publisher,
            &mut store,
            agent,
            &arena,
            &ack,
            0,
            RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
            &dek,
            &mut rng,
            &mut frame,
            &PublishMetadata::new(0, 1, prefix).unwrap(),
            pause_at,
            || {
                now_ns += 1;
                fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 3, 999, false), now_ns)
                    .unwrap();
                fs.write(f2, 0, &pattern_bytes(BLOCK_SIZE * 2, 888, false), now_ns)
                    .unwrap();
                wrap_uberblock_ring_snapfs(
                    &mut fs,
                    &shared_dev,
                    f_churn,
                    ckpt_txg,
                    UBERBLOCK_RING_SLOTS + 4,
                    &mut now_ns,
                    700,
                );
            },
        );
        if label == "last_before_end" {
            assert_eq!(
                pause_at + 1,
                total_polls,
                "expected last_before_end pause immediately before final End poll"
            );
        }

        let (_m, bytes) = restore_stream_from_store(
            &mut store,
            prefix,
            published.manifest_id,
            &published.manifest_ref,
            &tenant,
            &dek,
        );
        let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
        let mut dst_pool = Pool::new_empty(dst_layout, [0x91; 32], 64).unwrap();
        let mut dst_tracker = ReleaseTracker::new();
        let mut dst_base = AgentBaseState::new();
        let recv = recv_bytes_with_base_and_tracker(
            &mut dst_pool,
            &mut dst_io,
            &mut dst_tracker,
            &mut dst_base,
            published.manifest_id,
            &bytes,
            Some(staged.send_summary.root_dir_id),
            false,
            100,
        )
        .unwrap();
        assert_eq!(recv.root_logical_blake3, exp_ds.logical_digest);
        let actual_ds = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
        assert_literal_objects(&actual_ds, &literals, label);
    }
}

// ============================================================================
// Test 3: Rule 2 snapshot deletion while send is paused + hold demotion
// ============================================================================

#[test]
fn rule2_snapshot_delete_while_send_paused_and_hold_demotion() {
    let src_layout = test_layout(320, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(448, DEFAULT_LOG_BLOCKS);
    let lineage = [0x42; 16];
    let tenant = TenantId::new("tenant-r2").unwrap();
    let agent = AgentId(1);
    let dek = [0xE2; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-r2/a1/manifests";
    let mut rng = SplitMix64(0x4200_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut pool = Pool::new_empty(src_layout, [0x22; 32], 64).unwrap();
    let mut tracker = ReleaseTracker::new();
    let mut holds = SendHoldTable::for_layout(&src_layout);
    let mut freed_bps: BTreeMap<BlockId, BlkPtr> = BTreeMap::new();

    let mut io = shared_dev.clone();
    let root_dir = pool
        .alloc_object(&mut io, ObjectType::Directory, 0o040_755, 0, 0, 1)
        .unwrap();
    pool.set_root_dir(&mut io, root_dir).unwrap();
    let file_a = pool
        .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let file_b = pool
        .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();
    let file_churn = pool
        .alloc_object(&mut io, ObjectType::FileData, 0o100_644, 0, 0, 1)
        .unwrap();

    let a_v1: Vec<u8> = (10..14u64)
        .flat_map(|s| pattern_bytes(BLOCK_SIZE, s, false))
        .collect();
    let b_v1 = pattern_bytes(BLOCK_SIZE, 20, false);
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

    // Create H2 at TXG 2 (same birth_txg as A_v1 & B_v1 blocks, so when H1 is
    // released after s100 is deleted, those blocks MUST demote from H1 -> H2!).
    let c_s100_base = pool.create_snapshot("s100").unwrap();
    let c_s100 = pool.commit_txg(&mut io, 11, false, true).unwrap();
    route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &mut freed_bps, &c_s100);
    let h2_txg = c_s100.committed_txg;
    let h2_root_bp = *pool.objset().root_bp();
    let h2_dataset = snapshot_logical_dataset(&mut pool, &mut io);
    let h2_id = holds.create_hold(h2_txg, h2_root_bp).unwrap();
    assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);

    // Overwrite A and B so their v1 blocks enter Deadlist[s100].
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
    let c_ow = pool.commit_txg(&mut io, 12, false, true).unwrap();
    assert!(!c_ow.snapshot_deadlist_candidates.is_empty());
    route_commit_freed_through_holds(&mut pool, &mut tracker, &mut holds, &mut freed_bps, &c_ow);

    // Rule 2 delete s100 while BOTH H1 and H2 are active -> SendHoldTable scans
    // newest-first so overlapping v1 blocks enter H2 (and must demote into H1
    // when H2 is released while H1 is still active!).
    let del = pool
        .delete_snapshot("s100", &mut io, 13, &mut tracker, &mut holds)
        .unwrap();
    pool.drain_deferred_tracker(&mut tracker).unwrap();
    assert_eq!(c_s100_base.name[..4], *b"s100");
    assert!(del.held_count > 0);
    let held_blocks: Vec<BlockId> = pool
        .allocator()
        .on_disk_free_extents()
        .iter()
        .flat_map(|e| (0..e.len_blocks).map(move |i| e.start_block.checked_add(i).unwrap()))
        .filter(|&blk| holds.held_in(blk).map(|(id, _)| id) == Some(h2_id))
        .collect();
    assert!(
        !held_blocks.is_empty(),
        "expected Rule 2 blocks placed in newest matching hold H2"
    );

    let (mut streamer, mut frame, arena) =
        make_streamer_and_arena(agent, &tenant, lineage, src_layout, "tenant-r2/a1");
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();

    // Pause H1 send mid-stream while wrapping UBERBLOCK_RING_SLOTS + 6 TXGs.
    let ack_h1 = SnapAck::committed(lineage, h1_txg.get(), h1_id, h1_root_bp.to_bytes().unwrap());
    let (staged_h1, pub_h1, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack_h1,
        0,
        RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        2,
        || {
            let h1_slot = h1_txg.get() % UBERBLOCK_RING_SLOTS;
            let mut saw_zero = false;
            for i in 0..(UBERBLOCK_RING_SLOTS + 6) {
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
                route_commit_freed_through_holds(
                    &mut pool,
                    &mut tracker,
                    &mut holds,
                    &mut freed_bps,
                    &res,
                );
                for &blk in &held_blocks {
                    assert!(holds.is_held(blk));
                    assert!(pool.allocator().is_on_disk_free(blk));
                    assert!(!pool.allocator().is_allocatable(blk));
                }
            }
            assert!(saw_zero);
            assert!(
                shared_dev
                    .borrow()
                    .read_primary_ub_txg(&src_layout, h1_slot)
                    .unwrap()
                    > h1_txg
            );
        },
    );
    streamer
        .confirm_staged_pin(&staged_h1, pub_h1.manifest_id)
        .unwrap();

    // Stream H2 (incremental from H1) while both H1 and H2 remain active.
    let ack_h2 = SnapAck::committed(lineage, h2_txg.get(), h2_id, h2_root_bp.to_bytes().unwrap());
    let (staged_h2, pub_h2, _) = stream_with_mid_pause_and_publish(
        &mut streamer,
        &mut publisher,
        &mut store,
        agent,
        &arena,
        &ack_h2,
        1,
        RingGuardReader::new(shared_dev.clone(), src_layout, Rc::new(RefCell::new(0))),
        &dek,
        &mut rng,
        &mut frame,
        &PublishMetadata::new(1, 1, manifest_prefix).unwrap(),
        2,
        || {
            assert_eq!(holds.active_hold_count(), MAX_SEND_HOLDS);
            assert!(holds.retained_blocks() > 0);
        },
    );
    assert!(matches!(staged_h2.mode, SendMode::Incremental { .. }));

    // Release H2 FIRST while H1 still needs v1 blocks -> MUST demote H2 -> H1!
    let h2_before_release: Vec<BlockId> = pool
        .allocator()
        .on_disk_free_extents()
        .iter()
        .flat_map(|e| (0..e.len_blocks).map(move |i| e.start_block.checked_add(i).unwrap()))
        .filter(|&blk| holds.held_in(blk).map(|(id, _)| id) == Some(h2_id))
        .collect();
    let rel_h2 = pool.release_hold(&mut holds, h2_id, &mut tracker).unwrap();
    assert!(
        rel_h2.demoted_to_hold > 0,
        "overlapping v1 blocks must demote from H2 into H1 (got {rel_h2:?})"
    );
    let mut demoted_count = 0usize;
    for &blk in &h2_before_release {
        if holds.is_held(blk) {
            assert_eq!(holds.held_in(blk).map(|(id, _)| id), Some(h1_id));
            assert!(!pool.allocator().is_allocatable(blk));
            demoted_count += 1;
        }
    }
    assert_eq!(demoted_count, rel_h2.demoted_to_hold);

    // Re-verify H1's demoted blocks are still readable via fresh full send after H2 release.
    let mut raw_h1_recheck = Vec::new();
    let mut sink = snapfs_core::EncodedStreamSink::new(|chunk: &[u8]| -> Result<(), ()> {
        raw_h1_recheck.extend_from_slice(chunk);
        Ok(())
    });
    let mut check_cache = BlockCache::new(64).unwrap();
    let recheck = snapfs_core::send_full(
        &mut io,
        &mut check_cache,
        &src_layout,
        &h1_root_bp,
        lineage,
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        recheck.header.target_root_logical,
        h1_dataset.logical_digest
    );

    let rel_h1 = pool.release_hold(&mut holds, h1_id, &mut tracker).unwrap();
    assert!(rel_h1.drained_immediately > 0);
    assert_eq!(holds.active_hold_count(), 0);
    assert_eq!(holds.retained_blocks(), 0);
    assert_block_conservation(&pool, &src_layout, "after-release-h1");

    // Restore both H1 and H2 from MockObjectStore and verify literal bytes.
    let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut dst_pool = Pool::new_empty(dst_layout, [0xAA; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();
    let mut exp_literals = BTreeMap::new();
    exp_literals.insert(file_a.id, a_v1);
    exp_literals.insert(file_b.id, b_v1);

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
        assert_literal_objects(&actual_ds, &exp_literals, label);
    }
}

// ============================================================================
// Test 4: Crash at EVERY boundary (ZERO stride sampling!) with real paused
//         stream_committed_ack, interleaved fsyncs, post-release boundaries,
//         and literal DurableOracle checks across multiple subset seeds
// ============================================================================

#[test]
fn crash_at_every_boundary_with_durable_oracle_and_interleaved_fsyncs() {
    let layout = test_layout(128, 8);
    let lineage = [0x33; 16];
    let tenant = TenantId::new("tenant-crash").unwrap();
    let agent = AgentId(1);
    let dek = [0xC3; PACKFILE_DEK_LEN];
    let shared_dev = SharedDev::new(CrashBlockDev::new(layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x55; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);
    shared_dev.borrow_mut().start_recording();

    // Track (range_end, pre_oracle, post_oracle) spans for EVERY boundary!
    let mut oracle = DurableOracle::default();
    let mut spans: Vec<(usize, usize, Vec<DurableOracle>)> = Vec::new();
    let mut rec_span = |start: usize, end: usize, states: Vec<DurableOracle>| {
        assert!(end > start, "empty crash span recorded");
        spans.push((start, end, states));
    };

    let root = fs.root();
    let f1 = fs.create(root, b"alpha.bin", file_attrs(2)).unwrap();
    let mut p_c1 = oracle.clone();
    p_c1.set_file("/alpha.bin", vec![]);
    let f2 = fs.create(root, b"beta.bin", file_attrs(3)).unwrap();
    let mut p_c2 = p_c1.clone();
    p_c2.set_file("/beta.bin", vec![]);
    let a0 = pattern_bytes(BLOCK_SIZE, 10, false);
    let b0 = pattern_bytes(BLOCK_SIZE, 20, true);
    fs.write(f1, 0, &a0, 4).unwrap();
    let mut p_w1 = p_c2.clone();
    p_w1.set_file("/alpha.bin", a0.clone());
    fs.write(f2, 0, &b0, 5).unwrap();
    let pre = oracle.clone();
    oracle.set_file("/alpha.bin", a0);
    oracle.set_file("/beta.bin", b0.clone());
    let _s0 = shared_dev.borrow().recorder.len();
    fs.fsync(f1, 6).unwrap();
    let s1 = shared_dev.borrow().recorder.len();
    rec_span(0, s1, vec![pre, p_c1, p_c2, p_w1, oracle.clone()]);

    // Hold creation.
    let pre = oracle.clone();
    let CheckpointAck::Committed { ack, hold_id, .. } = fs.checkpoint_for_send(10, true).unwrap()
    else {
        panic!("expected committed ack");
    };
    let s2 = shared_dev.borrow().recorder.len();
    if s2 > s1 {
        rec_span(s1, s2, vec![pre, oracle.clone()]);
    }

    // Real paused stream_committed_ack interleaving fsyncs + 32-slot ring wrap!
    let (mut streamer, mut frame, arena) =
        make_streamer_and_arena(agent, &tenant, lineage, layout, "tenant-crash/a1");
    let ack_off = write_g2p_ack(&arena, 0, &ack);
    let validated = streamer
        .consume_snap_ack_notice(
            agent,
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: ack_off,
            },
            &arena,
        )
        .unwrap();
    let mut rng = SplitMix64(0x3300_CAFE);
    let mut now_ns = 10u64;
    let mut paused = false;
    let mut polls = 0usize;
    let staged = {
        let mut inj = P0FrameEventInjector(&mut frame);
        streamer
            .stream_committed_ack(
                agent,
                &validated,
                &arena,
                RingGuardReader::new(shared_dev.clone(), layout, Rc::new(RefCell::new(0))),
                &dek,
                &mut rng,
                &mut inj,
                || {
                    polls += 1;
                    if !paused && polls >= 2 {
                        paused = true;
                        let target_txg = Txg::new(ack.txg).get() + UBERBLOCK_RING_SLOTS + 2;
                        let mut iter = 0u64;
                        while fs.pool_mut().committed_txg().get() < target_txg {
                            iter += 1;
                            now_ns += 1;
                            let patch =
                                pattern_bytes(BLOCK_SIZE, 300 + iter, iter.is_multiple_of(3));
                            let pre_i = oracle.clone();
                            let start_i = shared_dev.borrow().recorder.len();
                            fs.write(f1, 0, &patch, now_ns).unwrap();
                            oracle.set_file("/alpha.bin", patch);
                            if iter.is_multiple_of(4) {
                                // Interleaved fsync exercises intent log during wrap!
                                fs.fsync(f1, now_ns).unwrap();
                            } else {
                                let res = fs.sync(now_ns).unwrap();
                                assert!(res.wrote_uberblock);
                            }
                            let end_i = shared_dev.borrow().recorder.len();
                            if end_i > start_i {
                                rec_span(start_i, end_i, vec![pre_i, oracle.clone()]);
                            }
                        }
                    }
                    None
                },
            )
            .unwrap()
    };
    assert!(paused);
    assert_eq!(staged.hold_id, hold_id);

    // Pre-release uncommitted write (must NOT appear on DropAll, KeepAll, or any
    // subset because no uberblock or intent-log record references it).
    let b_uncomm_start = shared_dev.borrow().recorder.len();
    fs.write(f2, 0, &pattern_bytes(BLOCK_SIZE, 999, false), now_ns + 1)
        .unwrap();
    let b_uncomm_end = shared_dev.borrow().recorder.len();
    if b_uncomm_end > b_uncomm_start {
        rec_span(b_uncomm_start, b_uncomm_end, vec![oracle.clone()]);
    }
    let pre_rel_drop = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let mut pre_rel_fs = SnapFs::open(
        CrashBlockDev::from_image(pre_rel_drop),
        layout,
        None,
        64,
        false,
    )
    .unwrap()
    .unwrap();
    assert!(
        oracle.read_matches_snapfs(&mut pre_rel_fs).is_ok(),
        "uncommitted write leaked across DropAll power loss"
    );

    // Commit pending write, release hold, then perform a POST-RELEASE write+sync
    // so the post-release phase records and checks its own boundaries!
    let pre_c = oracle.clone();
    let b_sync_start = shared_dev.borrow().recorder.len();
    let b_patch = pattern_bytes(BLOCK_SIZE, 999, false);
    oracle.set_file("/beta.bin", b_patch.clone());
    fs.sync(now_ns + 2).unwrap();
    let b_sync_end = shared_dev.borrow().recorder.len();
    rec_span(b_sync_start, b_sync_end, vec![pre_c, oracle.clone()]);

    let mut p2g_tail = 0u32;
    assert_eq!(
        drain_p2g_into_snapfs(&mut fs, &arena, &mut p2g_tail, now_ns + 3),
        1
    );
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 0);
    assert_eq!(fs.checkpoint_step().unwrap().holds().retained_blocks(), 0);

    let pre_post = oracle.clone();
    let b_post_start = shared_dev.borrow().recorder.len();
    let b_final = pattern_bytes(BLOCK_SIZE, 1234, true);
    fs.write(f2, 0, &b_final, now_ns + 4).unwrap();
    oracle.set_file("/beta.bin", b_final);
    fs.sync(now_ns + 5).unwrap();
    let b_post_end = shared_dev.borrow().recorder.len();
    assert!(
        b_post_end > b_post_start,
        "post-release phase must record boundaries"
    );
    rec_span(b_post_start, b_post_end, vec![pre_post, oracle.clone()]);

    // Check 100% of recorded boundaries (ZERO stride sampling!) across DropAll,
    // KeepAll, and 3 distinct RandomSubset seeds!
    let total_recorded = shared_dev.borrow().recorder.len();
    let mut checked = 0usize;
    let mut prev_drop_txg = Txg::ZERO;
    for (start, end, valid_states) in &spans {
        let post_or = valid_states.last().unwrap();
        for idx in *start..*end {
            checked += 1;
            let policies = [
                SubsetPolicy::DropAll,
                SubsetPolicy::KeepAll,
                SubsetPolicy::RandomSubset {
                    seed: 0xA100_0000 ^ idx as u64,
                },
                SubsetPolicy::RandomSubset {
                    seed: 0xB200_0000 ^ idx as u64,
                },
                SubsetPolicy::RandomSubset {
                    seed: 0xC300_0000 ^ idx as u64,
                },
            ];
            for policy in policies {
                let img = shared_dev.borrow().recorder.image_at(idx, policy).unwrap();
                let mut reopened =
                    SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
                        .unwrap()
                        .unwrap();
                if policy == SubsetPolicy::DropAll {
                    let txg = reopened.pool_mut().committed_txg();
                    assert!(txg >= prev_drop_txg, "durable TXG regressed at idx {idx}");
                    prev_drop_txg = txg;
                }
                assert_reopened_conservation(
                    reopened.pool_mut(),
                    &layout,
                    &format!("span idx={idx} {policy:?}"),
                );
                if idx + 1 == *end && policy == SubsetPolicy::DropAll {
                    assert!(
                        post_or.read_matches_snapfs(&mut reopened).is_ok(),
                        "post-flush DropAll at boundary {idx} did not match final post oracle"
                    );
                } else {
                    let matched = valid_states
                        .iter()
                        .any(|st| st.read_matches_snapfs(&mut reopened).is_ok());
                    assert!(
                        matched,
                        "boundary {idx}/{total_recorded} ({policy:?}) matched no valid prefix/post oracle!"
                    );
                }
            }
        }
    }
    assert_eq!(
        checked, total_recorded,
        "every recorded boundary must be checked"
    );
    // Silence unused-variable note on b0 by confirming it differed from b_final.
    assert_ne!(b0, b_patch);
}

// ============================================================================
// Test 5: Intent-log fsync append flush, MAC check, replay, and ring-zero flush
// ============================================================================

#[test]
fn crash_intent_log_fsync_append_mac_and_ring_zero_boundaries() {
    let layout = test_layout(128, 8);
    let dev = CrashBlockDev::new(layout.total_blocks());
    let mut fs = SnapFs::format(dev, layout, [0x77; 32], 64, 1, false).unwrap();
    let root = fs.root();
    let f = fs.create(root, b"log.bin", file_attrs(1)).unwrap();
    let v1 = pattern_bytes(1024, 55, false);
    fs.write(f, 0, &v1, 2).unwrap();
    let fsync_res = fs.fsync(f, 3).unwrap();
    assert!(!fsync_res.wrote_uberblock, "expected intent-log fsync");

    // 1. Kills skip-fsync-append-FLUSH and skip-applying-replayed-ops!
    let img_after_fsync = fs.io_mut().snapshot_image(SubsetPolicy::DropAll);
    let mut reopened = SnapFs::open(
        CrashBlockDev::from_image(img_after_fsync.clone()),
        layout,
        None,
        64,
        false,
    )
    .unwrap()
    .unwrap();
    let rh = reopened.lookup_path(b"/log.bin").unwrap().handle;
    let mut got = vec![0u8; v1.len()];
    assert_eq!(reopened.read(rh, 0, &mut got).unwrap(), v1.len());
    assert_eq!(
        got, v1,
        "intent-log replay must recover exact fsynced bytes"
    );
    assert_eq!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog)
    );

    // 2. Kills skip-intent-log-MAC-check! Flip a payload byte in log slot 0.
    let mut tampered = img_after_fsync;
    let log_blk_off = layout.log_start().get() as usize * BLOCK_SIZE;
    tampered[log_blk_off + 96] ^= 0x5A;
    let mut reopened_bad =
        SnapFs::open(CrashBlockDev::from_image(tampered), layout, None, 64, false)
            .unwrap()
            .unwrap();
    assert!(
        matches!(
            reopened_bad.last_replay_stop_reason(),
            Some(ReplayStopReason::MacMismatch { .. })
        ),
        "tampered intent-log record must stop with MacMismatch, got {:?}",
        reopened_bad.last_replay_stop_reason()
    );
    assert_eq!(
        reopened_bad.lookup_path(b"/log.bin"),
        Err(FsError::NotFound),
        "tampered intent-log op must NOT be applied"
    );

    // 3. Force ring-full checkpoint & verify ring zeroing flush leaves clean EndOfLog.
    let mut oracle = DurableOracle::default();
    oracle.set_file("/log.bin", v1);
    let mut now_ns = 10u64;
    let mut saw_ring_full_txg = false;
    reopened.io_mut().start_recording();
    for i in 0..10u64 {
        now_ns += 1;
        let data = pattern_bytes(BLOCK_SIZE, 200 + i, false);
        let name = format!("f{i}.bin");
        let fh = reopened
            .create(reopened.root(), name.as_bytes(), file_attrs(now_ns))
            .unwrap();
        reopened.write(fh, 0, &data, now_ns).unwrap();
        oracle.set_file(&format!("/{name}"), data);
        let res = reopened.fsync(fh, now_ns).unwrap();
        if res.wrote_uberblock {
            saw_ring_full_txg = true;
        }
    }
    assert!(saw_ring_full_txg, "expected LogRingFull forced TXG commit");
    let post_img = reopened.io_mut().snapshot_image(SubsetPolicy::DropAll);
    let mut post_fs = SnapFs::open(CrashBlockDev::from_image(post_img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        post_fs.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog)
    );
    assert!(oracle.read_matches_snapfs(&mut post_fs).is_ok());
}

// ============================================================================
// Test 6: Primary-only, mirror-only, corrupt-checksum, bad-slot, and torn UB
// ============================================================================

#[test]
fn uberblock_ring_mirror_checksum_slot_and_torn_ub_checks() {
    let layout = test_layout(128, 8);
    let mut fs = SnapFs::format(
        CrashBlockDev::new(layout.total_blocks()),
        layout,
        [0x88; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let f = fs.create(fs.root(), b"ub.bin", file_attrs(1)).unwrap();
    fs.write(f, 0, &pattern_bytes(BLOCK_SIZE, 1, false), 2)
        .unwrap();
    let c2 = fs.sync(3).unwrap();
    let ub2_txg = c2.committed_txg;
    fs.write(f, 0, &pattern_bytes(BLOCK_SIZE, 2, false), 4)
        .unwrap();
    let c3 = fs.sync(5).unwrap();
    let ub3_txg = c3.committed_txg;
    assert!(ub3_txg > ub2_txg);

    let base_img = fs.io_mut().durable_image();
    let p3_off = layout.primary_ub_block(ub3_txg).get() as usize * BLOCK_SIZE;
    let m3_off = layout.mirror_ub_block(ub3_txg).get() as usize * BLOCK_SIZE;
    let p2_off = layout.primary_ub_block(ub2_txg).get() as usize * BLOCK_SIZE;

    // 1. Primary corrupt -> recovers ub3 from MIRROR (kills skip-mirror-UB-write!).
    let mut img = base_img.clone();
    img[p3_off..p3_off + BLOCK_SIZE].fill(0);
    let r = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(r.pool_mut_const_txg(), ub3_txg);

    // 2. Mirror corrupt -> recovers ub3 from PRIMARY.
    let mut img = base_img.clone();
    img[m3_off..m3_off + BLOCK_SIZE].fill(0);
    let r = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(r.pool_mut_const_txg(), ub3_txg);

    // 3. Payload bit-flip in BOTH primary & mirror -> falls back to ub2 (kills skip-UB-checksum!).
    let mut img = base_img.clone();
    img[p3_off + 24] ^= 0x01; // timestamp_ns byte
    img[m3_off + 24] ^= 0x01;
    let r = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(r.pool_mut_const_txg(), ub2_txg);

    // 4. Valid-checksum ub3 moved into WRONG slot -> falls back to ub2 (kills skip-UB-slot-check!).
    let mut img = base_img.clone();
    let ub3_bytes = img[p3_off..p3_off + BLOCK_SIZE].to_vec();
    let wrong_slot_txg = Txg::new(ub3_txg.get() + 1);
    let wp_off = layout.primary_ub_block(wrong_slot_txg).get() as usize * BLOCK_SIZE;
    let wm_off = layout.mirror_ub_block(wrong_slot_txg).get() as usize * BLOCK_SIZE;
    img[p3_off..p3_off + BLOCK_SIZE].fill(0);
    img[m3_off..m3_off + BLOCK_SIZE].fill(0);
    img[wp_off..wp_off + BLOCK_SIZE].copy_from_slice(&ub3_bytes);
    img[wm_off..wm_off + BLOCK_SIZE].copy_from_slice(&ub3_bytes);
    let r = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(r.pool_mut_const_txg(), ub2_txg);

    // 5. Torn half-block (first 2048 B of ub3, tail from ub2) -> falls back to ub2.
    let mut img = base_img;
    let ub2_tail = img[p2_off + 2048..p2_off + BLOCK_SIZE].to_vec();
    img[p3_off + 2048..p3_off + BLOCK_SIZE].copy_from_slice(&ub2_tail);
    img[m3_off + 2048..m3_off + BLOCK_SIZE].copy_from_slice(&ub2_tail);
    let r = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(r.pool_mut_const_txg(), ub2_txg);
}

trait SnapFsTxgExt {
    fn pool_mut_const_txg(self) -> Txg;
}

impl SnapFsTxgExt for SnapFs<CrashBlockDev> {
    fn pool_mut_const_txg(mut self) -> Txg {
        self.pool_mut().committed_txg()
    }
}

// ============================================================================
// Test 7: Directly exercise CrashBlockDev partial_on_write_error & fail_read_at
// ============================================================================

#[test]
fn crash_device_torn_writes_and_read_faults() {
    let layout = test_layout(128, 8);
    let mut fs = SnapFs::format(
        CrashBlockDev::new(layout.total_blocks()),
        layout,
        [0x89; 32],
        64,
        1,
        false,
    )
    .unwrap();
    let f = fs.create(fs.root(), b"tear.bin", file_attrs(1)).unwrap();
    let v1 = pattern_bytes(BLOCK_SIZE, 1, false);
    fs.write(f, 0, &v1, 2).unwrap();
    let durable_txg = fs.sync(3).unwrap().committed_txg;
    let base_img = fs.io_mut().durable_image();

    // partial_on_write_error leaves a half-block volatile tear before returning IoError.
    let mut dev = CrashBlockDev::from_image(base_img.clone());
    let mut pool = Pool::open(&mut dev, layout, None, 64).unwrap().unwrap();
    let obj = pool
        .alloc_object(&mut dev, ObjectType::FileData, 0o100_644, 0, 0, 4)
        .unwrap();
    pool.write_object_blocks(
        &mut dev,
        obj,
        &[(0, &pattern_block(9, false))],
        Some(BLOCK_SIZE as u64),
        false,
    )
    .unwrap();
    dev.reset_counters();
    dev.set_faults(FaultPlan {
        fail_write_at: Some(0),
        partial_on_write_error: true,
        ..FaultPlan::none()
    });
    let err = pool.commit_txg(&mut dev, 5, false, true);
    assert!(matches!(err, Err(ref e) if e.is_io_error()));
    assert_eq!(pool.state(), VolumeState::Failed);
    dev.clear_faults();
    for policy in [
        SubsetPolicy::DropAll,
        SubsetPolicy::KeepAll,
        SubsetPolicy::RandomSubset { seed: 77 },
    ] {
        let img = dev.snapshot_image(policy);
        let reopened = Pool::open(&mut CrashBlockDev::from_image(img), layout, None, 64)
            .unwrap()
            .unwrap();
        assert_eq!(reopened.committed_txg(), durable_txg);
        assert_reopened_conservation(&reopened, &layout, "torn-write-recovery");
    }

    // fail_read_at returns BlockIoError::IoError cleanly.
    let mut rdev = CrashBlockDev::from_image(base_img);
    rdev.set_faults(FaultPlan {
        fail_read_at: Some(0),
        ..FaultPlan::none()
    });
    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(
        rdev.read_blocks(BlockId::new(0), &mut buf),
        Err(BlockIoError::IoError)
    );
}

// ============================================================================
// Test 8: Rule 2 delete crash boundaries & subset recovery after faults
// ============================================================================

#[test]
fn rule2_delete_crash_boundaries_and_fault_subsets() {
    let layout = test_layout(128, 8);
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
    let _s1 = r2_pool.create_snapshot("s1").unwrap();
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

    let pre_del_img = r2_dev.durable_image();
    let pre_del_txg = r2_pool.committed_txg();
    let pre_del_ds = snapshot_logical_dataset(&mut r2_pool, &mut r2_dev);
    let expected_live: BTreeMap<ObjectId, Vec<u8>> = [(
        obj.id,
        [
            pattern_bytes(BLOCK_SIZE, 3, false),
            pattern_bytes(BLOCK_SIZE, 4, false),
        ]
        .concat(),
    )]
    .into_iter()
    .collect();

    r2_dev.reset_counters();
    r2_dev.start_recording();
    let del = r2_pool
        .delete_snapshot("s1", &mut r2_dev, 4, &mut r2_tracker, &mut r2_holds)
        .unwrap();
    assert!(del.held_count > 0);
    let total_writes = r2_dev.write_ops;
    let total_flushes = r2_dev.flush_ops;
    let boundaries = r2_dev.recorder.len();
    assert!(boundaries >= 2);
    for idx in 0..boundaries {
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 100 + idx as u64,
            },
            SubsetPolicy::RandomSubset {
                seed: 200 + idx as u64,
            },
            SubsetPolicy::RandomSubset {
                seed: 300 + idx as u64,
            },
        ] {
            let img = r2_dev.recorder.image_at(idx, policy).unwrap();
            let mut ro = CrashBlockDev::from_image(img);
            let mut reopened = Pool::open(&mut ro, layout, None, 64).unwrap().unwrap();
            assert_reopened_conservation(&reopened, &layout, "rule2-del-boundary");
            assert!(reopened.committed_txg() >= pre_del_txg);
            assert!(reopened.snapshots().len() <= 1);
            let ds = snapshot_logical_dataset(&mut reopened, &mut ro);
            assert_datasets_equal(&ds, &pre_del_ds, "rule2-del live dataset");
            assert_literal_objects(&ds, &expected_live, "rule2-del literal bytes");
        }
    }

    let r2_revokes = r2_holds.drop_all_with_revokes();
    assert_eq!(r2_revokes.len(), 1);
    assert_eq!(r2_revokes[0].hold_id, h1);
    assert_eq!(r2_revokes[0].reason, snapfs_core::SnapRevokeReason::Restart);

    // Fault injection at EVERY write and flush, checking DropAll, KeepAll, and RandomSubset.
    for w_idx in 0..total_writes {
        let mut f_dev = CrashBlockDev::from_image(pre_del_img.clone());
        let mut f_pool = Pool::open(&mut f_dev, layout, None, 64).unwrap().unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_holds = SendHoldTable::for_layout(&layout);
        f_holds.create_hold(c1.committed_txg, c1_root_bp).unwrap();
        f_dev.set_faults(FaultPlan {
            fail_write_at: Some(w_idx),
            ..FaultPlan::none()
        });
        let err = f_pool.delete_snapshot("s1", &mut f_dev, 4, &mut f_tracker, &mut f_holds);
        assert!(
            matches!(err, Err(ref e) if e.is_io_error()),
            "expected I/O TxgError on write {w_idx}, got {err:?}"
        );
        assert_eq!(f_pool.state(), VolumeState::Failed);
        f_dev.clear_faults();
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 400 + w_idx as u64,
            },
        ] {
            let mut ro = CrashBlockDev::from_image(f_dev.snapshot_image(policy));
            let mut rec = Pool::open(&mut ro, layout, None, 64).unwrap().unwrap();
            if policy == SubsetPolicy::DropAll {
                assert_eq!(rec.committed_txg(), pre_del_txg);
                assert_eq!(rec.snapshots().len(), 1);
            } else {
                assert!(
                    (rec.committed_txg() == pre_del_txg && rec.snapshots().len() == 1)
                        || (rec.committed_txg() == pre_del_txg.next().unwrap()
                            && rec.snapshots().is_empty()),
                    "unexpected post-write-fault state txg={:?} snaps={}",
                    rec.committed_txg(),
                    rec.snapshots().len()
                );
            }
            assert_reopened_conservation(&rec, &layout, "rule2-write-fault");
            assert_literal_objects(
                &snapshot_logical_dataset(&mut rec, &mut ro),
                &expected_live,
                "rule2-write-fault-literals",
            );
        }
    }
    for fl_idx in 0..total_flushes {
        let mut f_dev = CrashBlockDev::from_image(pre_del_img.clone());
        let mut f_pool = Pool::open(&mut f_dev, layout, None, 64).unwrap().unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_holds = SendHoldTable::for_layout(&layout);
        f_holds.create_hold(c1.committed_txg, c1_root_bp).unwrap();
        f_dev.set_faults(FaultPlan {
            fail_flush_at: Some(fl_idx),
            ..FaultPlan::none()
        });
        let err = f_pool.delete_snapshot("s1", &mut f_dev, 4, &mut f_tracker, &mut f_holds);
        assert!(
            matches!(err, Err(TxgError::Io(BlockIoError::IoError))),
            "expected TxgError::Io(IoError) on flush {fl_idx}, got {err:?}"
        );
        assert_eq!(f_pool.state(), VolumeState::Failed);
        f_dev.clear_faults();
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 500 + fl_idx as u64,
            },
        ] {
            let mut ro = CrashBlockDev::from_image(f_dev.snapshot_image(policy));
            let mut rec = Pool::open(&mut ro, layout, None, 64).unwrap().unwrap();
            assert!(rec.snapshots().len() <= 1);
            assert_reopened_conservation(&rec, &layout, "rule2-flush-fault");
            assert_literal_objects(
                &snapshot_logical_dataset(&mut rec, &mut ro),
                &expected_live,
                "rule2-flush-fault-literals",
            );
        }
    }
}

// ============================================================================
// Test 9: Mid-stream revoke/restart AFTER records streamed, partial store
//         uploads, exact PublisherError variants, stale-release vs live hold
// ============================================================================

#[test]
fn mid_stream_revoke_restart_and_partial_store_uploads_keep_old_head_intact() {
    let layout = test_layout(256, DEFAULT_LOG_BLOCKS);
    let lineage = [0x44; 16];
    let tenant = TenantId::new("tenant-fault").unwrap();
    let agent = AgentId(1);
    let dek = [0xF4; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-fault/a1/manifests";
    let mut rng = SplitMix64(0x4400_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x14; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 1, false);
    fs.attach_checkpoint_step(step);

    let root = fs.root();
    let f1 = fs.create(root, b"head.bin", file_attrs(10)).unwrap();
    let v1 = pattern_bytes(BLOCK_SIZE * 3, 1, false);
    fs.write(f1, 0, &v1, 11).unwrap();
    let c1_literals: BTreeMap<ObjectId, Vec<u8>> = [(f1.id, v1)].into_iter().collect();

    let (mut streamer, mut frame, arena) =
        make_streamer_and_arena(agent, &tenant, lineage, layout, "tenant-fault/a1");
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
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
    let old_head_keys = store.keys();

    // (a) Inject live SnapRevoke MID-STREAM (after 3 records have been emitted!).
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
    let mut polls_rev = 0usize;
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
            || {
                polls_rev += 1;
                if polls_rev == 3 {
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
                }
                None
            },
        )
    };
    assert!(
        polls_rev >= 3,
        "revoke must happen mid-stream, not at on_header"
    );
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
        "store untouched on mid-stream revoke"
    );
    {
        let mut step = fs.detach_checkpoint_step().unwrap();
        let rel2 = read_p2g_release(&arena, 1);
        assert_eq!(rel2.hold_id, hold2);
        assert_eq!(rel2.outcome, SnapReleaseOutcome::Cancelled);
        step.apply_snap_release(rel2, fs.pool_mut()).unwrap();
        fs.attach_checkpoint_step(step);
    }

    // (b) Stage C3 (incremental on C1) while C1 remains held, inject partial
    //     uploads & corrupt confirmation checksum with EXACT variant assertions.
    now_ns += 10;
    let v3 = pattern_bytes(BLOCK_SIZE * 3, 4, true);
    fs.write(f1, 0, &v3, now_ns).unwrap();
    let c3_literals: BTreeMap<ObjectId, Vec<u8>> = [(f1.id, v3)].into_iter().collect();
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

    let pack_key = staged3.packs[0].object_ref.key.clone();
    store.inject_partial_upload(&pack_key);
    assert!(matches!(
        publisher.publish_staged(&mut store, &staged3, &meta3),
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Packfile,
            err: ObjectStoreError::PartialUpload
        })
    ));
    assert!(!store.contains_key(&pack_key));
    assert!(!store.contains_key(&staged3.index_ref.key));

    store.inject_partial_upload(&staged3.index_ref.key);
    assert!(matches!(
        publisher.publish_staged(&mut store, &staged3, &meta3),
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Index,
            err: ObjectStoreError::PartialUpload
        })
    ));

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
    assert_eq!(
        publisher.publish_staged(&mut store, &staged3, &meta3),
        Err(PublisherError::ConfirmationMismatch {
            phase: PublishPhase::Manifest,
            kind: ConfirmationMismatchKind::ChecksumMismatch,
        })
    );

    let mut store2 = MockObjectStore::new();
    let mut pub_fresh = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    pub_fresh
        .publish_staged(
            &mut store2,
            &staged1,
            &PublishMetadata::new(0, 1, manifest_prefix).unwrap(),
        )
        .unwrap();
    store2.inject_partial_upload(&c3_mkey);
    assert!(matches!(
        pub_fresh.publish_staged(&mut store2, &staged3, &meta3),
        Err(PublisherError::ObjectStore {
            phase: PublishPhase::Manifest,
            err: ObjectStoreError::PartialUpload
        })
    ));
    assert!(!store2.contains_key(&c3_mkey));

    // Retry C3 cleanly after clearing faults -> succeeds idempotently.
    let pub3 = pub_fresh
        .publish_staged(&mut store2, &staged3, &meta3)
        .unwrap();
    assert_eq!(pub3.manifest_id, c3_mid);
    streamer
        .confirm_staged_pin(&staged3, pub3.manifest_id)
        .unwrap();
    drain_p2g_into_snapfs(&mut fs, &arena, &mut p2g_tail, now_ns);
    assert_eq!(fs.checkpoint_step().unwrap().holds().active_hold_count(), 0);

    // (c) Abort C4a MID-STREAM via CancelSignal::Restart after >= 3 records & ring wrap.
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
    let mut polls_rst = 0usize;
    let keys_before_rst = store2.keys();
    let res_rst = {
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
                polls_rst += 1;
                if polls_rst == 3 {
                    wrap_uberblock_ring_snapfs(
                        &mut fs,
                        &shared_dev,
                        f1,
                        Txg::new(ack4a.txg),
                        UBERBLOCK_RING_SLOTS + 2,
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
        polls_rst, 3,
        "restart must abort mid-stream after records emitted"
    );
    assert_eq!(
        res_rst,
        Err(StreamerError::Restarted {
            agent_id: agent,
            hold_id: hold4a
        })
    );
    assert_eq!(streamer.agent_epoch(agent).unwrap(), 1);
    assert_eq!(
        store2.keys(),
        keys_before_rst,
        "store untouched on restart abort"
    );

    // (d) Post-reboot stale-release check against a LIVE hold with distinct boot nonce!
    let reboot_img = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let shared_dev2 = SharedDev::from_image(reboot_img);
    let mut fs = SnapFs::open(shared_dev2.clone(), layout, None, 64, false)
        .unwrap()
        .unwrap();
    let step_reboot = CheckpointStep::for_pool_with_nonce(lineage, fs.pool_mut(), 99, false);
    fs.attach_checkpoint_step(step_reboot);

    streamer.clear_base_on_rollback(agent).unwrap();
    let CheckpointAck::Committed {
        ack: ack4,
        hold_id: hold4_new,
        ..
    } = fs.checkpoint_for_send(now_ns + 5, true).unwrap()
    else {
        panic!("expected committed ack4");
    };
    assert_ne!(
        hold4_new, hold4a,
        "boot nonce must produce distinct hold_id"
    );
    {
        let mut step = fs.detach_checkpoint_step().unwrap();
        let ignored = step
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
        assert!(
            step.holds().get_hold(hold4_new).is_some(),
            "stale pre-reboot release must leave live post-reboot hold intact"
        );
        fs.attach_checkpoint_step(step);
    }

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

    // Restore C1, C3, and C4 from store2 and verify literal bytes.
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
    let ds1 = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
    assert_datasets_equal(&ds1, &c1_ds, "C1 intact");
    assert_literal_objects(&ds1, &c1_literals, "C1 literals");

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
    let ds3 = snapshot_logical_dataset(&mut dst_pool, &mut dst_io);
    assert_datasets_equal(&ds3, &c3_ds, "retried incremental C3");
    assert_literal_objects(&ds3, &c3_literals, "C3 literals");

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
// Test 10: Mid-recv crash boundaries & multi-subset post-fault recovery
// ============================================================================

#[test]
fn mid_recv_crash_boundaries_and_fault_subsets() {
    let src_layout = test_layout(256, DEFAULT_LOG_BLOCKS);
    let dst_layout = test_layout(384, DEFAULT_LOG_BLOCKS);
    let lineage = [0x55; 16];
    let tenant = TenantId::new("tenant-recv").unwrap();
    let agent = AgentId(1);
    let dek = [0xC5; PACKFILE_DEK_LEN];
    let manifest_prefix = "tenant-recv/a1/manifests";
    let mut rng = SplitMix64(0x5500_0001);

    let shared_dev = SharedDev::new(CrashBlockDev::new(src_layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), src_layout, [0x15; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);
    let root = fs.root();
    let f1 = fs.create(root, b"doc.bin", file_attrs(1)).unwrap();
    let c1_bytes = pattern_bytes(BLOCK_SIZE * 3, 11, false);
    let c2_bytes = pattern_bytes(BLOCK_SIZE * 4, 22, false);
    fs.write(f1, 0, &c1_bytes, 2).unwrap();

    let (mut streamer, mut frame, arena) =
        make_streamer_and_arena(agent, &tenant, lineage, src_layout, "tenant-recv/a1");
    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    let mut store = MockObjectStore::new();
    let mut p2g_tail = 0u32;
    let mut now_ns = 10u64;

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
                UBERBLOCK_RING_SLOTS + 2,
                &mut now_ns,
                1000,
            );
        },
    );
    streamer
        .confirm_staged_pin(&staged1, pub1.manifest_id)
        .unwrap();

    now_ns += 10;
    fs.write(f1, 0, &c2_bytes, now_ns).unwrap();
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

    let mut dst_io = CrashBlockDev::new(dst_layout.total_blocks());
    let mut dst_pool = Pool::new_empty(dst_layout, [0xBB; 32], 64).unwrap();
    let mut dst_tracker = ReleaseTracker::new();
    let mut dst_base = AgentBaseState::new();
    recv_bytes_with_base_and_tracker(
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
    let c1_img = dst_io.durable_image();
    let c1_base_record = *dst_base.current().unwrap();

    // Part A: every write & flush boundary across DropAll, KeepAll, and 3 RandomSubsets.
    dst_io.reset_counters();
    dst_io.start_recording();
    recv_bytes_with_base_and_tracker(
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
    let total_writes = dst_io.write_ops;
    let total_flushes = dst_io.flush_ops;
    assert!(total_flushes >= 2);
    for idx in 0..dst_io.recorder.len() {
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset {
                seed: 0xBEEF ^ idx as u64,
            },
            SubsetPolicy::RandomSubset {
                seed: 0xCAFE ^ idx as u64,
            },
            SubsetPolicy::RandomSubset {
                seed: 0xDEAD ^ idx as u64,
            },
        ] {
            let img = dst_io.recorder.image_at(idx, policy).unwrap();
            let mut ro = CrashBlockDev::from_image(img);
            let mut reopened = Pool::open(&mut ro, dst_layout, None, 64).unwrap().unwrap();
            assert_reopened_conservation(&reopened, &dst_layout, "mid-recv boundary");
            let ds = snapshot_logical_dataset(&mut reopened, &mut ro);
            assert!(ds == c1_ds || ds == c2_ds);
            let doc_bytes = ds.objects.get(&f1.id.get()).unwrap().materialize_bytes();
            assert!(doc_bytes == c1_bytes || doc_bytes == c2_bytes);
        }
    }

    // Part B: fault injection at every write & flush, checking DropAll/KeepAll/RandomSubset!
    for (label, fault) in (0..total_writes)
        .map(|w| {
            (
                format!("write {w}"),
                FaultPlan {
                    fail_write_at: Some(w),
                    ..FaultPlan::none()
                },
            )
        })
        .chain((0..total_flushes).map(|fl| {
            (
                format!("flush {fl}"),
                FaultPlan {
                    fail_flush_at: Some(fl),
                    ..FaultPlan::none()
                },
            )
        }))
    {
        let mut f_io = CrashBlockDev::from_image(c1_img.clone());
        let mut f_pool = Pool::open(&mut f_io, dst_layout, None, 64)
            .unwrap()
            .unwrap();
        let mut f_tracker = ReleaseTracker::with_durable_txg(f_pool.committed_txg());
        let mut f_base = AgentBaseState::new();
        if let Some(next_gen) = c1_base_record.next_generation {
            f_base
                .set_from_pin_with_next_gen(
                    c1_base_record.manifest_id,
                    c1_base_record.base_logical_digest,
                    c1_base_record.local_txg,
                    c1_base_record.lineage_id,
                    next_gen,
                )
                .unwrap();
        } else {
            f_base
                .set_from_pin(
                    c1_base_record.manifest_id,
                    c1_base_record.base_logical_digest,
                    c1_base_record.local_txg,
                    c1_base_record.lineage_id,
                )
                .unwrap();
        }
        f_io.set_faults(fault);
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
        assert!(
            matches!(err, Err(ref e) if e.is_io_error()),
            "mid-recv {label} must return I/O error, got {err:?}"
        );
        assert_eq!(f_pool.state(), VolumeState::Failed);
        assert_eq!(f_base.current(), Some(&c1_base_record));
        f_io.clear_faults();
        for policy in [
            SubsetPolicy::DropAll,
            SubsetPolicy::KeepAll,
            SubsetPolicy::RandomSubset { seed: 0xF00D },
        ] {
            let mut ro = CrashBlockDev::from_image(f_io.snapshot_image(policy));
            let mut rec_pool = Pool::open(&mut ro, dst_layout, None, 64).unwrap().unwrap();
            let ds = snapshot_logical_dataset(&mut rec_pool, &mut ro);
            assert!(
                ds == c1_ds || ds == c2_ds,
                "post-fault {label} ({policy:?}) produced corrupt state"
            );
        }
    }
}

// ============================================================================
// Test 11: FS22 CheckpointStep contract, oldest-first reclaim, drain_durable
//          TXG gating, and post-reboot stale-release against a live hold
// ============================================================================

#[test]
fn checkpoint_step_doorbell_reserve_nospace_drain_txg_and_stale_release() {
    let layout = test_layout(64, DEFAULT_LOG_BLOCKS);
    let lineage = [0x66; 16];
    let shared_dev = SharedDev::new(CrashBlockDev::new(layout.total_blocks()));
    let mut fs = SnapFs::format(shared_dev.clone(), layout, [0x16; 32], 64, 1, false).unwrap();
    let step = CheckpointStep::with_hold_reserve(lineage, 4, fs.pool_mut(), false);
    fs.attach_checkpoint_step(step);

    let root = fs.root();
    let f1 = fs.create(root, b"tight.bin", file_attrs(1)).unwrap();
    fs.write(f1, 0, &pattern_bytes(BLOCK_SIZE * 6, 1, false), 2)
        .unwrap();

    // Hold 1 via checkpoint_for_send + SnapAck::decode round-trip.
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

    // Hold 2 via handle_snap_doorbell -> overwrote 6 blocks > 4-block reserve -> ReserveExceeded.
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
    assert!(rev2
        .iter()
        .any(|r| r.hold_id == h1 && r.reason == SnapRevokeReason::ReserveExceeded));
    assert!(fs.checkpoint_step().unwrap().holds().get_hold(h2).is_some());

    // Two active holds -> 3rd doorbell returns Skipped.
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
    let CheckpointAck::Committed { hold_id: hb, .. } = fs.checkpoint_for_send(23, true).unwrap()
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
        panic!("expected Skipped");
    };
    assert_eq!(
        SnapAck::decode(&skip_wire).unwrap().status,
        SnapAckStatus::Skipped
    );

    // Write-path NoSpace reclaim MUST revoke OLDEST hold `ha` first!
    let f2 = fs.create(root, b"pressure.bin", file_attrs(25)).unwrap();
    let mut hit_reclaim = false;
    for i in 0..8u64 {
        let write_res = fs.write(
            f2,
            (i as usize * BLOCK_SIZE * 6) as u64,
            &pattern_bytes(BLOCK_SIZE * 6, 100 + i, false),
            30 + i,
        );
        let revokes = fs.take_pending_revokes();
        if let Some(first) = revokes
            .iter()
            .find(|r| r.reason == SnapRevokeReason::AllocatorPressure)
        {
            assert_eq!(first.hold_id, ha, "oldest hold ha must be revoked first");
            hit_reclaim = true;
            break;
        }
        if let Err(err) = write_res {
            assert_eq!(err, FsError::NoSpace, "unexpected write error: {err:?}");
            break;
        }
    }
    assert!(hit_reclaim, "expected AllocatorPressure reclaim");
    assert_ne!(ha, hb);

    // drain_durable TXG gating check (kills mutant where drain_durable ignores TXG).
    let d_layout = test_layout(64, 8);
    let mut alloc = PoolAllocator::new_empty_pool(&d_layout);
    let blk = alloc.allocate_one().unwrap();
    alloc
        .mark_on_disk_free(snapfs_core::Extent::new(blk, 1).unwrap())
        .unwrap();
    let mut bp = BlkPtr::hole();
    bp.offset_blocks = blk;
    bp.birth_txg = Txg::new(1);
    bp.phys_len_sectors = 8;
    let mut tr = ReleaseTracker::with_durable_txg(Txg::new(2));
    tr.release_already_marked_with_hook(bp, Txg::new(5), Txg::new(6), &mut alloc, &mut NoHoldHook)
        .unwrap();
    assert!(!alloc.is_allocatable(blk));
    assert_eq!(tr.drain_durable(Txg::new(4), &mut alloc).unwrap().len(), 0);
    assert!(!alloc.is_allocatable(blk));
    assert_eq!(tr.drain_durable(Txg::new(5), &mut alloc).unwrap().len(), 1);
    assert!(alloc.is_allocatable(blk));

    // Post-reboot stale-release test against a LIVE new hold with distinct boot nonce!
    let img = shared_dev.borrow().snapshot_image(SubsetPolicy::DropAll);
    let mut reopened = SnapFs::open(CrashBlockDev::from_image(img), layout, None, 64, false)
        .unwrap()
        .unwrap();
    let reboot_step = CheckpointStep::for_pool_with_nonce(lineage, reopened.pool_mut(), 77, false);
    reopened.attach_checkpoint_step(reboot_step);
    let CheckpointAck::Committed {
        hold_id: live_hold, ..
    } = reopened.checkpoint_for_send(40, true).unwrap()
    else {
        panic!("expected live hold after reboot");
    };
    assert_ne!(live_hold, ha, "boot nonce must produce distinct hold_id");
    let mut step = reopened.detach_checkpoint_step().unwrap();
    assert_eq!(
        step.apply_snap_release(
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
    assert!(
        step.holds().get_hold(live_hold).is_some(),
        "stale release must not drop live post-reboot hold"
    );
    assert_reopened_conservation(reopened.pool_mut(), &layout, "fs22-reboot");
}
