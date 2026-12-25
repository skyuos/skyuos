//! IT05 end-to-end durability integration tests over the real storage pipeline.
//!
//! Pipeline under test (reusing the `IT02` encrypted volume convention:
//! `VolumeCrypto<FixedKeyTestProvider>`, `volume_id = 1`, volume-logical 4 KiB
//! LBA tweak `guest_sector / 8`):
//!
//! ```text
//! SnapFs (intent log enabled)
//!   -> virtio_guest::VirtioBlk (VIRTIO_BLK_F_FLUSH)
//!   -> shared frame_mock::p0_mock::MockArenaView ([STATIC_DMA_ARENA])
//!   -> BlkBackend + BlockHarvester<VolumeCrypto<FixedKeyTestProvider>>
//!                 + DeviceFlushGroup (IO09)
//!   -> UpstreamBlkDriver
//!   -> CrashModelDisk (volatile write-back cache + durable platter separated
//!                      strictly by upstream VIRTIO_BLK_T_FLUSH, with targeted
//!                      IOERR injection and instantaneous power-loss discard)
//! ```

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use frame_api::{P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus, EV_VIRTIO_BLK, STATIC_DMA_ARENA_SIZE,
    VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
};
use partition0_io::{
    BlkBackend, BlockHarvester, DeviceSplitRing, FixedKeyTestProvider, HarvesterConfig,
    UpstreamBlkConfig, UpstreamBlkDriver, VolumeCrypto, VolumeExtent, VolumeTable, WorkerContext,
    VIRTIO_BLK_F_CONFIG_WCE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_SECTORS_PER_BLOCK,
    VIRTIO_BLK_SECTOR_SIZE, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH,
    VIRTIO_BLK_T_OUT,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsError, FsOps, PoolLayout, ReadRequest,
    ReplayStopReason, SnapFs, Txg, VolumeState, WriteRequest, BLOCK_SIZE,
};
use virtio_guest::{
    BlkTransport, Desc, VirtioBlk, VirtioBlkReqHdr, REQUIRED_BLK_FEATURES,
    VIRTIO_BLK_META_AREA_SIZE, VIRTIO_BLK_REQ_HDR_SIZE, VIRTIO_BLK_STATUS_SIZE, VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
};

// Matches the public `IT02` encrypted root fixture convention (`crates/snapfs-tools/src/fixture.rs`).
const IT02_FIXTURE_DEK: [u8; 32] = [
    0x49, 0x54, 0x30, 0x32, 0x5f, 0x46, 0x49, 0x58, 0x54, 0x55, 0x52, 0x45, 0x5f, 0x44, 0x45, 0x4b,
    0x91, 0x73, 0x55, 0x37, 0x19, 0xfb, 0xdd, 0xbf, 0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e,
];
const IT02_FIXTURE_VOLUME_ID: u64 = 1;

// Secondary tenant DEK & volume ID for multi-agent isolation / group-commit tests.
const AGENT2_DEK: [u8; 32] = [
    0xA2, 0x5E, 0xC0, 0x11, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x10, 0x20, 0x30, 0x40,
    0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7, 0xC8, 0xD9, 0xEA, 0xFB, 0x0C, 0x1D, 0x2E, 0x3F, 0x49,
];
const AGENT2_VOLUME_ID: u64 = 2;

const UPSTREAM_DEV_ID: u16 = 3;
// Non-zero upstream offset proves guest->upstream translation and volume-logical XTS tweaks.
const EXTENT_START_SECTOR: u64 = 128;
const POOL_BLOCKS: u64 = 328;
const POOL_LOG_BLOCKS: u64 = 8;
const VOLUME_SECTORS: u64 = POOL_BLOCKS * VIRTIO_BLK_SECTORS_PER_BLOCK;
const SNAPFS_LOG_KEY: [u8; 32] = [0x5A; 32];
const SNAPFS_CACHE_CAP: usize = 32;
const MAX_HARVEST_ITERS: usize = 1024;

// --- Crash-model upstream block device ---

/// Snapshot captured at a write/flush boundary during workload execution.
#[derive(Clone)]
struct CrashSnapshot {
    label: String,
    /// Durable platter contents after discarding all unflushed volatile writes.
    platter: Vec<u8>,
    /// Files guaranteed durable by completed `fsync` calls strictly before this snapshot.
    /// `None` means the path must be absent.
    expected_files: BTreeMap<String, Option<Vec<u8>>>,
    /// If an `fsync`/`sync` is currently in progress, the exact post-commit file map
    /// (allowing atomic pre-commit OR post-commit state during that operation's own
    /// write/flush sequence, never a torn mix).
    pending_files: Option<BTreeMap<String, Option<Vec<u8>>>>,
    /// True if this snapshot was taken at a torn partial-flush boundary (prefix of
    /// volatile writes leaked to platter before power loss).
    torn_partial: bool,
}

/// Fault-injecting upstream block device with explicit volatile write-back cache
/// and durable platter separated strictly by upstream `BounceIoOp::Flush`.
struct CrashModelDisk {
    /// Bytes committed durably across power loss (updated strictly on successful `Flush`).
    durable_platter: Vec<u8>,
    /// Ordered unflushed writes buffered since the last successful upstream `Flush`.
    volatile_writes: Vec<(usize, Vec<u8>)>,
    /// Held descriptors when `defer_completions` is enabled (for multi-agent coalescing).
    deferred_descs: VecDeque<BounceIoDesc>,
    /// When true, `process_pending` queues descriptors into `deferred_descs` instead of completing.
    defer_completions: bool,
    /// 0-based upstream WRITE index counter.
    write_count: u64,
    /// 0-based upstream FLUSH index counter.
    flush_count: u64,
    /// Number of upstream FLUSH ops that completed with `HvStatus::Ok`.
    flush_ok_count: u64,
    /// Targeted upstream WRITE indices that return `HvStatus::Eio`.
    fail_write_indices: Vec<u64>,
    /// Targeted upstream FLUSH indices that return `HvStatus::Eio`.
    fail_flush_indices: Vec<u64>,
    /// Fail the very next upstream WRITE with `HvStatus::Eio`.
    fail_next_write: bool,
    /// Fail the very next upstream FLUSH with `HvStatus::Eio`.
    fail_next_flush: bool,
    /// When true, capture crash snapshots on every upstream WRITE and FLUSH boundary.
    record_snapshots: bool,
    /// Current expected durable file map (updated only after `fsync` returns `Ok`).
    expected_files: BTreeMap<String, Option<Vec<u8>>>,
    /// Optional target file map for the currently executing `fsync`/`sync`.
    pending_files: Option<BTreeMap<String, Option<Vec<u8>>>>,
    /// Current workload phase label attached to recorded snapshots.
    phase_label: String,
    /// Recorded crash snapshots (discard-all and torn partial-flush prefixes).
    snapshots: Vec<CrashSnapshot>,
}

impl CrashModelDisk {
    fn new(total_sectors: u64) -> Self {
        Self {
            durable_platter: vec![0u8; (total_sectors as usize) * VIRTIO_BLK_SECTOR_SIZE],
            volatile_writes: Vec::new(),
            deferred_descs: VecDeque::new(),
            defer_completions: false,
            write_count: 0,
            flush_count: 0,
            flush_ok_count: 0,
            fail_write_indices: Vec::new(),
            fail_flush_indices: Vec::new(),
            fail_next_write: false,
            fail_next_flush: false,
            record_snapshots: false,
            expected_files: BTreeMap::new(),
            pending_files: None,
            phase_label: String::new(),
            snapshots: Vec::new(),
        }
    }

    fn from_platter(platter: Vec<u8>) -> Self {
        let total_sectors = (platter.len() / VIRTIO_BLK_SECTOR_SIZE) as u64;
        let mut disk = Self::new(total_sectors);
        disk.durable_platter = platter;
        disk
    }

    fn total_sectors(&self) -> u64 {
        (self.durable_platter.len() / VIRTIO_BLK_SECTOR_SIZE) as u64
    }

    /// Reads visible disk bytes (durable platter overlaid with buffered volatile writes).
    fn read_visible(&self, offset: usize, len: usize) -> Vec<u8> {
        let mut out = self.durable_platter[offset..offset + len].to_vec();
        for (w_off, w_data) in &self.volatile_writes {
            let w_end = *w_off + w_data.len();
            let o_end = offset + len;
            let start = (*w_off).max(offset);
            let end = w_end.min(o_end);
            if start < end {
                let dst = start - offset;
                let src = start - *w_off;
                let n = end - start;
                out[dst..dst + n].copy_from_slice(&w_data[src..src + n]);
            }
        }
        out
    }

    /// Instantaneous power-loss crash: discards all unflushed volatile writes.
    fn power_loss_crash(&mut self) -> usize {
        let dropped = self.volatile_writes.len();
        self.volatile_writes.clear();
        self.deferred_descs.clear();
        dropped
    }

    /// Returns a cloned platter image reflecting a prefix `prefix_len` of volatile writes
    /// leaking to the durable platter before power loss (remaining writes discarded).
    fn platter_with_volatile_prefix(&self, prefix_len: usize) -> Vec<u8> {
        let mut img = self.durable_platter.clone();
        for (off, data) in self.volatile_writes.iter().take(prefix_len) {
            img[*off..*off + data.len()].copy_from_slice(data);
        }
        img
    }

    fn record_boundary_snapshot(&mut self, kind: &str, include_torn_prefix: bool) {
        if !self.record_snapshots {
            return;
        }
        self.snapshots.push(CrashSnapshot {
            label: format!("{} [{kind}]", self.phase_label),
            platter: self.durable_platter.clone(),
            expected_files: self.expected_files.clone(),
            pending_files: self.pending_files.clone(),
            torn_partial: false,
        });
        if include_torn_prefix && !self.volatile_writes.is_empty() {
            // Simulate a torn write-back cache where only the earliest half (rounded up)
            // of pending volatile writes reached the platter before power loss.
            let prefix_len = self.volatile_writes.len().div_ceil(2);
            self.snapshots.push(CrashSnapshot {
                label: format!(
                    "{} [{kind} torn {prefix_len}/{}]",
                    self.phase_label,
                    self.volatile_writes.len()
                ),
                platter: self.platter_with_volatile_prefix(prefix_len),
                expected_files: self.expected_files.clone(),
                pending_files: self.pending_files.clone(),
                torn_partial: true,
            });
        }
    }

    fn should_fail_write(&mut self, idx: u64) -> bool {
        if self.fail_next_write {
            self.fail_next_write = false;
            return true;
        }
        if let Some(pos) = self.fail_write_indices.iter().position(|&x| x == idx) {
            self.fail_write_indices.remove(pos);
            return true;
        }
        false
    }

    fn should_fail_flush(&mut self, idx: u64) -> bool {
        if self.fail_next_flush {
            self.fail_next_flush = false;
            return true;
        }
        if let Some(pos) = self.fail_flush_indices.iter().position(|&x| x == idx) {
            self.fail_flush_indices.remove(pos);
            return true;
        }
        false
    }

    /// Executes a single upstream descriptor against the volatile cache / durable platter.
    fn execute_desc(&mut self, frame: &mut MockP0Frame, desc: BounceIoDesc) -> BounceIoComp {
        let staging_base = frame.bounce_staging_range().base;
        let op = BounceIoOp::try_from(desc.op).expect("valid BounceIoOp");
        match op {
            BounceIoOp::Read => {
                let off = (desc.lba as usize) * VIRTIO_BLK_SECTOR_SIZE;
                let len = desc.len as usize;
                let data = self.read_visible(off, len);
                let staging_off = (desc.buf_gpa - staging_base) as usize;
                frame
                    .bounce_staging_view()
                    .write_bytes(staging_off, &data)
                    .expect("write bounce staging");
                BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: desc.len,
                }
            }
            BounceIoOp::Write => {
                let idx = self.write_count;
                self.write_count += 1;
                if self.should_fail_write(idx) {
                    return BounceIoComp {
                        req_id: desc.req_id,
                        status: HvStatus::Eio as u32,
                        bytes_done: 0,
                    };
                }
                let off = (desc.lba as usize) * VIRTIO_BLK_SECTOR_SIZE;
                let len = desc.len as usize;
                let staging_off = (desc.buf_gpa - staging_base) as usize;
                let mut data = vec![0u8; len];
                frame
                    .bounce_staging_view()
                    .read_bytes(staging_off, &mut data)
                    .expect("read bounce staging");
                // Write lands ONLY in volatile write-back cache until upstream FLUSH succeeds.
                self.volatile_writes.push((off, data));
                self.record_boundary_snapshot(&format!("after-write#{idx}"), true);
                BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: desc.len,
                }
            }
            BounceIoOp::Flush => {
                let idx = self.flush_count;
                self.flush_count += 1;
                // Crash strictly BEFORE upstream FLUSH completes.
                self.record_boundary_snapshot(&format!("before-flush#{idx}"), true);
                if self.should_fail_flush(idx) {
                    // Failed flush MUST NOT commit volatile writes to the durable platter.
                    return BounceIoComp {
                        req_id: desc.req_id,
                        status: HvStatus::Eio as u32,
                        bytes_done: 0,
                    };
                }
                // Commit all buffered volatile writes atomically to durable platter.
                for (off, data) in self.volatile_writes.drain(..) {
                    self.durable_platter[off..off + data.len()].copy_from_slice(&data);
                }
                self.flush_ok_count += 1;
                BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: 0,
                }
            }
            other => panic!("unexpected non-block BounceIoOp in IT05: {other:?}"),
        }
    }

    /// Drains `frame.submitted_bounce_io`. Completes immediately unless `defer_completions`
    /// is set, in which case descriptors are parked in `deferred_descs`.
    fn drain_submitted(&mut self, frame: &mut MockP0Frame) -> usize {
        let descs: Vec<BounceIoDesc> = std::mem::take(&mut frame.submitted_bounce_io);
        let count = descs.len();
        if self.defer_completions {
            self.deferred_descs.extend(descs);
        } else {
            for desc in descs {
                let comp = self.execute_desc(frame, desc);
                frame.bounce_completions.push_back(comp);
            }
        }
        count
    }

    /// Completes the next deferred descriptor matching `pred` (for deterministic coalescing tests).
    fn complete_next_matching<F>(&mut self, frame: &mut MockP0Frame, mut pred: F) -> bool
    where
        F: FnMut(&BounceIoDesc) -> bool,
    {
        if let Some(pos) = self.deferred_descs.iter().position(&mut pred) {
            let desc = self.deferred_descs.remove(pos).expect("pos valid");
            let comp = self.execute_desc(frame, desc);
            frame.bounce_completions.push_back(comp);
            true
        } else {
            false
        }
    }
}

// --- Shared end-to-end pipeline ---

struct Pipeline {
    ctx: WorkerContext,
    frame: MockP0Frame,
    backends: Vec<BlkBackend>,
    harvester: BlockHarvester<FixedKeyTestProvider>,
    disk: CrashModelDisk,
}

impl Pipeline {
    fn new_single_agent(disk: CrashModelDisk) -> (Self, MockArenaView) {
        Self::new_multi_agent(
            disk,
            &[(
                1,
                IT02_FIXTURE_VOLUME_ID,
                IT02_FIXTURE_DEK,
                EXTENT_START_SECTOR,
            )],
        )
        .pipe(|(p, arenas)| (p, arenas.into_iter().next().expect("agent 1 arena")))
    }

    fn new_multi_agent(
        disk: CrashModelDisk,
        agents: &[(u16, u64, [u8; 32], u64)],
    ) -> (Self, Vec<MockArenaView>) {
        let ids: Vec<u16> = agents.iter().map(|&(id, _, _, _)| id).collect();
        let frame =
            MockP0Frame::with_partition_ids(0, &ids, STATIC_DMA_ARENA_SIZE).expect("mock frame");
        let ctx = WorkerContext::new(0, ids).expect("worker ctx");

        let mut extents = Vec::with_capacity(agents.len());
        let mut keys = FixedKeyTestProvider::empty();
        let mut arenas = Vec::with_capacity(agents.len());
        let mut backends = Vec::with_capacity(agents.len());

        for &(partition_id, volume_id, dek, start_sector) in agents {
            let extent = VolumeExtent::new(UPSTREAM_DEV_ID, start_sector, VOLUME_SECTORS)
                .expect("valid extent");
            extents.push((partition_id, extent));
            keys.insert_volume(volume_id, dek).expect("insert dek");
            let arena = frame
                .clone_agent_arena(partition_id)
                .expect("agent arena exists");
            arenas.push(arena);
            let ring = DeviceSplitRing::new(
                partition_id,
                EV_VIRTIO_BLK,
                VIRTIO_BLK_RING.offset,
                VIRTIO_BLK_DATA,
            )
            .expect("device split ring");
            backends.push(BlkBackend::new(ring, extent).expect("blk backend"));
        }

        let volume_table = VolumeTable::new(extents).expect("volume table");
        let crypto = VolumeCrypto::new(keys);
        let mut harvester = BlockHarvester::new(volume_table, crypto, HarvesterConfig::default())
            .expect("harvester");
        let upstream = UpstreamBlkDriver::attach(UpstreamBlkConfig::new(
            UPSTREAM_DEV_ID,
            VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_CONFIG_WCE,
            disk.total_sectors(),
        ))
        .expect("upstream driver");
        harvester.add_device(upstream).expect("add upstream device");
        for &(partition_id, volume_id, _, _) in agents {
            harvester
                .bind_volume(partition_id, volume_id)
                .expect("bind volume");
        }

        let pipe = Self {
            ctx,
            frame,
            backends,
            harvester,
            disk,
        };
        (pipe, arenas)
    }

    fn sweep(&mut self) {
        let _ = self
            .harvester
            .harvest_sweep(&mut self.ctx, &mut self.frame, &mut self.backends)
            .expect("harvest_sweep");
    }

    /// Runs one pump iteration: harvest -> execute upstream bounce I/O -> harvest completions.
    fn pump_once(&mut self) -> bool {
        self.sweep();
        let drained = self.disk.drain_submitted(&mut self.frame);
        let has_comps = !self.frame.bounce_completions.is_empty();
        if drained > 0 || has_comps {
            self.sweep();
            true
        } else {
            false
        }
    }

    fn reset_and_reonline(&mut self) {
        let _ = self
            .harvester
            .reset_device(UPSTREAM_DEV_ID, &mut self.frame, &mut self.backends)
            .expect("reset_device");
        let staging = self.frame.clone_staging_view();
        let _ = self
            .harvester
            .mark_device_quiesced(UPSTREAM_DEV_ID, &staging);
        for backend in &mut self.backends {
            backend.reset();
        }
    }
}

trait PipeExt: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> PipeExt for T {}

/// Guest `BlkTransport` that synchronously drives the real `BlockHarvester` pipeline.
struct PipelineTransport {
    pipeline: Rc<RefCell<Pipeline>>,
    iters: usize,
}

impl PipelineTransport {
    fn new(pipeline: Rc<RefCell<Pipeline>>) -> Self {
        Self { pipeline, iters: 0 }
    }
}

impl BlkTransport for PipelineTransport {
    fn notify(&mut self, _dev_queue_mask: u32) {
        let mut p = self.pipeline.borrow_mut();
        p.pump_once();
    }

    fn wait(&mut self) {
        self.iters += 1;
        assert!(
            self.iters <= MAX_HARVEST_ITERS,
            "guest VirtioBlk wait exceeded {MAX_HARVEST_ITERS} iterations without completion"
        );
        let mut p = self.pipeline.borrow_mut();
        p.pump_once();
        // Reset counter once upstream has nothing left to process; next wait starts fresh.
        if p.frame.submitted_bounce_io.is_empty() && p.frame.bounce_completions.is_empty() {
            self.iters = 0;
        }
    }
}

/// Wrapper around `VirtioBlk` tracking the invariant that every guest `FLUSH`
/// returning `Ok` strictly followed at least one successful upstream `FLUSH`.
struct FlushCheckedBlk {
    inner: VirtioBlk<MockArenaView, PipelineTransport>,
    pipeline: Rc<RefCell<Pipeline>>,
    guest_flush_ok: u64,
    guest_flush_err: u64,
    guest_write_err: u64,
}

impl FlushCheckedBlk {
    fn new(arena: MockArenaView, pipeline: Rc<RefCell<Pipeline>>) -> Self {
        let transport = PipelineTransport::new(Rc::clone(&pipeline));
        let inner = VirtioBlk::new(arena, transport, REQUIRED_BLK_FEATURES, VOLUME_SECTORS)
            .expect("VirtioBlk::new");
        Self {
            inner,
            pipeline,
            guest_flush_ok: 0,
            guest_flush_err: 0,
            guest_write_err: 0,
        }
    }
}

impl BlockIo for FlushCheckedBlk {
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.inner.read_blocks(start, buf)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let res = self.inner.write_blocks(start, buf);
        if res.is_err() {
            self.guest_write_err += 1;
        }
        res
    }

    fn read_batch(&mut self, reqs: &mut [ReadRequest<'_>]) -> Result<(), BlockIoError> {
        self.inner.read_batch(reqs)
    }

    fn write_batch(&mut self, reqs: &[WriteRequest<'_>]) -> Result<(), BlockIoError> {
        let res = self.inner.write_batch(reqs);
        if res.is_err() {
            self.guest_write_err += 1;
        }
        res
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        let ok_before = self.pipeline.borrow().disk.flush_ok_count;
        let res = self.inner.flush();
        let ok_after = self.pipeline.borrow().disk.flush_ok_count;
        match res {
            Ok(()) => {
                assert!(
                    ok_after > ok_before,
                    "IO09 invariant violated: guest FLUSH returned OK without a covering successful upstream FLUSH"
                );
                self.guest_flush_ok += 1;
                Ok(())
            }
            Err(err) => {
                self.guest_flush_err += 1;
                Err(err)
            }
        }
    }
}

// --- Helper functions ---

fn test_layout() -> PoolLayout {
    PoolLayout::new(POOL_BLOCKS, POOL_LOG_BLOCKS).expect("valid pool layout")
}

fn file_meta(now_ns: u64) -> CreateAttrs {
    CreateAttrs::new(0o100644, 0, 0, now_ns)
}

fn dir_meta(now_ns: u64) -> CreateAttrs {
    CreateAttrs::new(0o040755, 0, 0, now_ns)
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 7) as u8))
        .collect()
}

fn mount_fresh(arena: MockArenaView, pipeline: Rc<RefCell<Pipeline>>) -> SnapFs<FlushCheckedBlk> {
    let io = FlushCheckedBlk::new(arena, pipeline);
    SnapFs::format(
        io,
        test_layout(),
        SNAPFS_LOG_KEY,
        SNAPFS_CACHE_CAP,
        1_000,
        false,
    )
    .expect("SnapFs::format")
}

fn remount_from_platter(
    platter: Vec<u8>,
    dek: [u8; 32],
    volume_id: u64,
    start_sector: u64,
) -> SnapFs<FlushCheckedBlk> {
    let disk = CrashModelDisk::from_platter(platter);
    let (pipe, arenas) = Pipeline::new_multi_agent(disk, &[(1, volume_id, dek, start_sector)]);
    let arena = arenas.into_iter().next().expect("agent 1 arena");
    let rc = Rc::new(RefCell::new(pipe));
    let io = FlushCheckedBlk::new(arena, rc);
    SnapFs::open(io, test_layout(), None, SNAPFS_CACHE_CAP, false)
        .expect("SnapFs::open must succeed cleanly")
        .expect("valid uberblock must exist")
}

fn read_file_exact(fs: &mut SnapFs<FlushCheckedBlk>, path: &[u8]) -> Vec<u8> {
    let entry = fs
        .lookup_path(path)
        .unwrap_or_else(|e| panic!("lookup {} failed: {e:?}", String::from_utf8_lossy(path)));
    let attr = fs.setattr(entry.handle, Default::default()).expect("attr");
    let mut buf = vec![0u8; attr.size as usize];
    let n = fs.read(entry.handle, 0, &mut buf).expect("read");
    assert_eq!(n, buf.len());
    buf
}

fn snapshot_matches_files(
    fs: &mut SnapFs<FlushCheckedBlk>,
    expected: &BTreeMap<String, Option<Vec<u8>>>,
) -> bool {
    for (path, want) in expected {
        match want {
            Some(bytes) => {
                let Ok(entry) = fs.lookup_path(path.as_bytes()) else {
                    return false;
                };
                let Ok(attr) = fs.setattr(entry.handle, Default::default()) else {
                    return false;
                };
                if attr.size as usize != bytes.len() {
                    return false;
                }
                let mut buf = vec![0u8; bytes.len()];
                if fs.read(entry.handle, 0, &mut buf).ok() != Some(bytes.len()) {
                    return false;
                }
                if &buf != bytes {
                    return false;
                }
            }
            None => {
                if fs.lookup_path(path.as_bytes()) != Err(FsError::NotFound) {
                    return false;
                }
            }
        }
    }
    true
}

fn verify_expected_files(
    fs: &mut SnapFs<FlushCheckedBlk>,
    expected: &BTreeMap<String, Option<Vec<u8>>>,
    ctx: &str,
) {
    for (path, want) in expected {
        match want {
            Some(bytes) => {
                let got = read_file_exact(fs, path.as_bytes());
                assert_eq!(&got, bytes, "{ctx}: content mismatch for {path}");
            }
            None => {
                assert_eq!(
                    fs.lookup_path(path.as_bytes()),
                    Err(FsError::NotFound),
                    "{ctx}: expected {path} to be absent"
                );
            }
        }
    }
}

fn find_block_offset_containing(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decrypt_block_with(
    dek: [u8; 32],
    volume_id: u64,
    tweak_lba: u64,
    ciphertext: &[u8; BLOCK_SIZE],
) -> [u8; BLOCK_SIZE] {
    let mut keys = FixedKeyTestProvider::empty();
    keys.insert_volume(volume_id, dek).expect("insert dek");
    let mut crypto = VolumeCrypto::new(keys);
    let mut buf = *ciphertext;
    let mut guard = crypto.open_volume(volume_id).expect("volume guard");
    guard
        .decrypt_blocks(tweak_lba, &mut buf)
        .expect("decrypt block");
    buf
}

/// Raw split-ring submission helper for testing simultaneous multi-agent
/// `DeviceFlushGroup` coalescing inside one `harvest_sweep`.
fn submit_raw_blk_req(
    arena: &MockArenaView,
    next_desc: &mut u16,
    avail_idx: &mut u16,
    slot_idx: usize,
    req_type: u32,
    sector: u64,
    data: Option<&[u8]>,
) -> usize {
    let hdr_off = VIRTIO_BLK_DATA.offset + slot_idx * 32;
    let status_off = hdr_off + VIRTIO_BLK_REQ_HDR_SIZE;
    let data_off = VIRTIO_BLK_DATA.offset + VIRTIO_BLK_META_AREA_SIZE + slot_idx * BLOCK_SIZE;

    let hdr = VirtioBlkReqHdr {
        req_type,
        reserved: 0,
        sector,
    };
    arena
        .write_bytes(hdr_off, &hdr.to_le_bytes())
        .expect("write hdr");
    arena
        .write_bytes(status_off, &[0xFF])
        .expect("poison status");

    let head = *next_desc;
    let ring_base = VIRTIO_BLK_RING.offset;

    if let Some(payload) = data {
        assert_eq!(payload.len(), BLOCK_SIZE);
        arena
            .write_bytes(data_off, payload)
            .expect("write data payload");
        let d0 = head;
        let d1 = head + 1;
        let d2 = head + 2;
        *next_desc = head + 3;

        write_raw_desc(
            arena,
            ring_base,
            d0,
            Desc {
                addr: hdr_off as u64,
                len: VIRTIO_BLK_REQ_HDR_SIZE as u32,
                flags: VRING_DESC_F_NEXT,
                next: d1,
            },
        );
        write_raw_desc(
            arena,
            ring_base,
            d1,
            Desc {
                addr: data_off as u64,
                len: BLOCK_SIZE as u32,
                flags: VRING_DESC_F_NEXT,
                next: d2,
            },
        );
        write_raw_desc(
            arena,
            ring_base,
            d2,
            Desc {
                addr: status_off as u64,
                len: VIRTIO_BLK_STATUS_SIZE as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
    } else {
        let d0 = head;
        let d1 = head + 1;
        *next_desc = head + 2;

        write_raw_desc(
            arena,
            ring_base,
            d0,
            Desc {
                addr: hdr_off as u64,
                len: VIRTIO_BLK_REQ_HDR_SIZE as u32,
                flags: VRING_DESC_F_NEXT,
                next: d1,
            },
        );
        write_raw_desc(
            arena,
            ring_base,
            d1,
            Desc {
                addr: status_off as u64,
                len: VIRTIO_BLK_STATUS_SIZE as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
    }

    let slot = (*avail_idx as usize) & (hv_abi::VRING_QUEUE_SIZE - 1);
    arena
        .write_bytes(
            ring_base + hv_abi::VRING_AVAIL_RING_OFFSET + slot * 2,
            &head.to_le_bytes(),
        )
        .expect("write avail entry");
    *avail_idx = avail_idx.wrapping_add(1);
    arena
        .write_bytes(
            ring_base + hv_abi::VRING_AVAIL_IDX_OFFSET,
            &avail_idx.to_le_bytes(),
        )
        .expect("write avail idx");
    status_off
}

fn write_raw_desc(arena: &MockArenaView, ring_base: usize, idx: u16, desc: Desc) {
    let mut raw = [0u8; hv_abi::VRING_DESC_SIZE];
    raw[0..8].copy_from_slice(&desc.addr.to_le_bytes());
    raw[8..12].copy_from_slice(&desc.len.to_le_bytes());
    raw[12..14].copy_from_slice(&desc.flags.to_le_bytes());
    raw[14..16].copy_from_slice(&desc.next.to_le_bytes());
    arena
        .write_bytes(ring_base + (idx as usize) * hv_abi::VRING_DESC_SIZE, &raw)
        .expect("write desc");
}

fn read_status(arena: &MockArenaView, status_off: usize) -> u8 {
    let mut b = [0u8; 1];
    arena.read_bytes(status_off, &mut b).expect("read status");
    b[0]
}

fn read_used_idx(arena: &MockArenaView) -> u16 {
    let mut b = [0u8; 2];
    arena
        .read_bytes(
            VIRTIO_BLK_RING.offset + hv_abi::VRING_USED_IDX_OFFSET,
            &mut b,
        )
        .expect("read used idx");
    u16::from_le_bytes(b)
}

// --- Tests ---

#[test]
fn it05_normal_encrypted_fsync_and_clean_remount() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS + 64;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    // Create directory + multiple files + multi-block write + overwrite + rename + delete.
    let _dir = fs.mkdir_path(b"/etc", dir_meta(2_000)).expect("mkdir");
    let secret_payload = pattern_bytes(0x3D, BLOCK_SIZE * 2);
    let f_secret = fs
        .create_path(b"/etc/secret.bin", file_meta(2_100))
        .expect("create secret");
    fs.write(f_secret, 0, &secret_payload, 2_101)
        .expect("write secret");
    let r1 = fs.fsync(f_secret, 2_200).expect("fsync secret");
    assert!(!r1.wrote_uberblock, "small fsync should use intent log");

    let f_old = fs
        .create_path(b"/old.txt", file_meta(2_300))
        .expect("create old");
    fs.write(f_old, 0, b"renamed-payload-v1", 2_301)
        .expect("write old");
    fs.rename_path(b"/old.txt", b"/new.txt", 2_302)
        .expect("rename");

    let f_del = fs
        .create_path(b"/ephemeral.txt", file_meta(2_310))
        .expect("create ephemeral");
    fs.write(f_del, 0, b"delete-me", 2_311)
        .expect("write ephemeral");
    fs.fsync(f_del, 2_320).expect("fsync ephemeral");
    fs.unlink_path(b"/ephemeral.txt", 2_330).expect("unlink");

    // Full TXG commit to flush data blocks into their final CoW locations for ciphertext check.
    let sync_res = fs.sync(2_400).expect("sync");
    assert!(sync_res.wrote_uberblock);
    assert!(fs.io().guest_flush_ok >= 2);
    assert_eq!(fs.io().guest_flush_err, 0);
    assert_eq!(fs.io().guest_write_err, 0);

    // Inspect raw upstream durable platter bytes.
    let platter = rc.borrow().disk.durable_platter.clone();
    assert!(
        rc.borrow().disk.volatile_writes.is_empty(),
        "sync must leave no unflushed volatile writes"
    );

    // Out-of-extent padding sectors must remain untouched zeroes.
    let prefix_pad = EXTENT_START_SECTOR as usize * VIRTIO_BLK_SECTOR_SIZE;
    let extent_end = (EXTENT_START_SECTOR + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    assert!(platter[..prefix_pad].iter().all(|&b| b == 0));
    assert!(platter[extent_end..].iter().all(|&b| b == 0));

    // Plaintext MUST NOT appear anywhere on the upstream encrypted platter.
    assert!(
        find_block_offset_containing(&platter, &secret_payload[..256]).is_none(),
        "plaintext leaked onto upstream disk!"
    );
    assert!(
        find_block_offset_containing(&platter, b"renamed-payload-v1").is_none(),
        "small plaintext leaked onto upstream disk!"
    );

    // Verify exact IT02 XTS tweak convention: guest_sector / 8 (volume-logical 4 KiB LBA),
    // NOT upstream sector / 8.
    let first_block: [u8; BLOCK_SIZE] = secret_payload[..BLOCK_SIZE].try_into().unwrap();
    let mut found_volume_lba = None;
    for guest_lba in 0..POOL_BLOCKS {
        let up_off = (EXTENT_START_SECTOR + guest_lba * VIRTIO_BLK_SECTORS_PER_BLOCK) as usize
            * VIRTIO_BLK_SECTOR_SIZE;
        let ct: [u8; BLOCK_SIZE] = platter[up_off..up_off + BLOCK_SIZE].try_into().unwrap();
        let pt = decrypt_block_with(IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID, guest_lba, &ct);
        if pt == first_block {
            // Confirm upstream-sector tweak does NOT produce plaintext (offset != 0).
            let wrong_lba = guest_lba + EXTENT_START_SECTOR / VIRTIO_BLK_SECTORS_PER_BLOCK;
            let wrong_pt =
                decrypt_block_with(IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID, wrong_lba, &ct);
            assert_ne!(wrong_pt, first_block, "tweak must be volume-logical");
            found_volume_lba = Some(guest_lba);
            break;
        }
    }
    assert!(
        found_volume_lba.is_some(),
        "expected encrypted data block decryptable with IT02 key & volume-logical LBA tweak"
    );

    drop(fs);

    // Clean remount through fresh MockP0Frame + BlockHarvester + VolumeCrypto + VirtioBlk + SnapFs.
    let mut reopened = remount_from_platter(
        platter,
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    assert_eq!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog)
    );
    assert_eq!(
        read_file_exact(&mut reopened, b"/etc/secret.bin"),
        secret_payload
    );
    assert_eq!(
        read_file_exact(&mut reopened, b"/new.txt"),
        b"renamed-payload-v1"
    );
    assert_eq!(reopened.lookup_path(b"/old.txt"), Err(FsError::NotFound));
    assert_eq!(
        reopened.lookup_path(b"/ephemeral.txt"),
        Err(FsError::NotFound)
    );
}

#[test]
fn it05_upstream_write_ioerr_propagates_and_recovers_after_reset() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    // Commit durable baseline v1.
    let f = fs
        .create_path(b"/state.txt", file_meta(100))
        .expect("create");
    fs.write(f, 0, b"durable-v1", 101).expect("write v1");
    fs.fsync(f, 102).expect("fsync v1");
    let baseline_flush_ok = rc.borrow().disk.flush_ok_count;

    // Inject upstream WRITE IOERR on the next write performed during fsync.
    fs.write(f, 0, b"failed-v2!!", 200).expect("buffer v2");
    rc.borrow_mut().disk.fail_next_write = true;
    let err = fs.fsync(f, 201).expect_err("write IOERR must fail fsync");
    assert!(matches!(err, FsError::Io(BlockIoError::IoError)));
    assert_eq!(fs.volume_state(), VolumeState::Failed);
    // No covering upstream FLUSH may have been falsely acknowledged for the failed write.
    assert_eq!(rc.borrow().disk.flush_ok_count, baseline_flush_ok);

    drop(fs);

    // Also verify directly through BlkBackend + DeviceFlushGroup + VirtioBlk that if a
    // guest WRITE fails with IOERR, a coalesced guest FLUSH covering that write fails closed!
    {
        let disk2 = CrashModelDisk::new(total_sectors);
        let (mut pipe2, arena2) = Pipeline::new_single_agent(disk2);
        pipe2.disk.defer_completions = true;
        pipe2.disk.fail_next_write = true;

        let mut next_desc = 0u16;
        let mut avail_idx = 0u16;
        let w_status = submit_raw_blk_req(
            &arena2,
            &mut next_desc,
            &mut avail_idx,
            0,
            VIRTIO_BLK_T_OUT,
            0,
            Some(&[0xEE; BLOCK_SIZE]),
        );
        let f_status = submit_raw_blk_req(
            &arena2,
            &mut next_desc,
            &mut avail_idx,
            1,
            VIRTIO_BLK_T_FLUSH,
            0,
            None,
        );
        pipe2.sweep();
        pipe2.disk.drain_submitted(&mut pipe2.frame);
        let flushes_before = pipe2.disk.flush_count;
        assert!(pipe2
            .disk
            .complete_next_matching(&mut pipe2.frame, |d| d.op == BounceIoOp::Write.as_u16()));
        pipe2.sweep();
        assert_eq!(read_status(&arena2, w_status), VIRTIO_BLK_S_IOERR);
        assert_eq!(read_status(&arena2, f_status), VIRTIO_BLK_S_IOERR);
        assert_eq!(
            pipe2.disk.flush_count, flushes_before,
            "failed covered write must fail flush waiters immediately without spurious upstream flush"
        );
    }

    // Device reset/re-online on the original pipeline + discard unflushed volatile writes.
    rc.borrow_mut().reset_and_reonline();
    rc.borrow_mut().disk.power_loss_crash();
    let platter_after_fault = rc.borrow().disk.durable_platter.clone();

    // Recover fresh SnapFs over the durable platter: v1 must survive intact, and new fsyncs work!
    let mut rec = remount_from_platter(
        platter_after_fault,
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    assert_eq!(read_file_exact(&mut rec, b"/state.txt"), b"durable-v1");
    let rf = rec.lookup_path(b"/state.txt").expect("lookup").handle;
    rec.write(rf, 0, b"recovered-v3", 300).expect("write v3");
    rec.fsync(rf, 301).expect("fsync v3");
    let (_pool, rec_io) = rec.into_parts();
    let platter_after_recovery = rec_io.pipeline.borrow().disk.durable_platter.clone();
    drop(rec_io);

    let mut final_fs = remount_from_platter(
        platter_after_recovery,
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    assert_eq!(
        read_file_exact(&mut final_fs, b"/state.txt"),
        b"recovered-v3"
    );
}

#[test]
fn it05_upstream_flush_ioerr_fails_closed_no_false_ack() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    // Committed baseline.
    let f = fs
        .create_path(b"/base.txt", file_meta(100))
        .expect("create");
    fs.write(f, 0, b"committed-baseline", 101).expect("write");
    fs.fsync(f, 102).expect("fsync baseline");

    let flush_ok_before = rc.borrow().disk.flush_ok_count;

    // Buffer new file & inject upstream FLUSH IOERR.
    let f_new = fs
        .create_path(b"/unflushed.txt", file_meta(200))
        .expect("create new");
    fs.write(f_new, 0, b"must-not-be-acked", 201)
        .expect("write new");
    rc.borrow_mut().disk.fail_next_flush = true;

    let err = fs
        .fsync(f_new, 202)
        .expect_err("flush IOERR must fail fsync");
    assert!(matches!(err, FsError::Io(BlockIoError::IoError)));
    assert_eq!(fs.volume_state(), VolumeState::Failed);
    assert_eq!(fs.io().guest_flush_err, 1);
    assert_eq!(
        rc.borrow().disk.flush_ok_count,
        flush_ok_before,
        "failed upstream flush must never increment flush_ok_count"
    );
    assert!(
        !rc.borrow().disk.volatile_writes.is_empty(),
        "volatile writes must NOT be committed to durable platter when upstream FLUSH fails"
    );

    drop(fs);

    // Power-loss crash discards all unflushed volatile writes; remount verifies baseline only.
    rc.borrow_mut().disk.power_loss_crash();
    let platter = rc.borrow().disk.durable_platter.clone();
    let mut rec = remount_from_platter(
        platter,
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    assert_eq!(
        read_file_exact(&mut rec, b"/base.txt"),
        b"committed-baseline"
    );
    assert_eq!(rec.lookup_path(b"/unflushed.txt"), Err(FsError::NotFound));
}

#[test]
fn it05_power_loss_between_every_write_and_flush_boundary() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    // Enable crash snapshot capture at EVERY upstream WRITE completion and before EVERY FLUSH.
    let begin_phase =
        |rc: &Rc<RefCell<Pipeline>>, label: &str, updates: Vec<(&str, Option<Vec<u8>>)>| {
            let mut p = rc.borrow_mut();
            p.disk.phase_label = label.to_string();
            let mut next = p.disk.expected_files.clone();
            for (k, v) in updates {
                next.insert(k.to_string(), v);
            }
            p.disk.pending_files = Some(next);
        };
    let commit_phase = |rc: &Rc<RefCell<Pipeline>>| {
        let mut p = rc.borrow_mut();
        let committed = p
            .disk
            .pending_files
            .take()
            .expect("pending phase must exist");
        p.disk.expected_files = committed.clone();
        // Record post-fsync snapshot: discarding all volatile writes right after fsync
        // returns Ok MUST strictly preserve the newly committed state.
        let label = format!("{} [after-fsync-ok]", p.disk.phase_label);
        let platter = p.disk.durable_platter.clone();
        p.disk.snapshots.push(CrashSnapshot {
            label,
            platter,
            expected_files: committed,
            pending_files: None,
            torn_partial: false,
        });
    };

    rc.borrow_mut().disk.record_snapshots = true;

    // fsync #1: create /a.txt + write v1 (intent log).
    let a = fs.create_path(b"/a.txt", file_meta(10)).expect("create a");
    let a_v1 = pattern_bytes(0x11, 200);
    fs.write(a, 0, &a_v1, 11).expect("write a v1");
    begin_phase(
        &rc,
        "fsync#1 create /a.txt",
        vec![("/a.txt", Some(a_v1.clone()))],
    );
    let r1 = fs.fsync(a, 12).expect("fsync a v1");
    assert!(!r1.wrote_uberblock);
    commit_phase(&rc);

    // fsync #2: create /b.txt + multi-block write (intent log).
    let b = fs.create_path(b"/b.txt", file_meta(20)).expect("create b");
    let b_v1 = pattern_bytes(0x22, BLOCK_SIZE + 512);
    fs.write(b, 0, &b_v1, 21).expect("write b");
    begin_phase(
        &rc,
        "fsync#2 create /b.txt",
        vec![("/b.txt", Some(b_v1.clone()))],
    );
    let r2 = fs.fsync(b, 22).expect("fsync b");
    assert!(!r2.wrote_uberblock);
    commit_phase(&rc);

    // fsync #3: overwrite /a.txt -> v2 + rename /b.txt -> /b_moved.txt.
    let a_v2 = pattern_bytes(0x33, 350);
    fs.write(a, 0, &a_v2, 30).expect("write a v2");
    fs.rename_path(b"/b.txt", b"/b_moved.txt", 31)
        .expect("rename b");
    begin_phase(
        &rc,
        "fsync#3 overwrite a + rename b",
        vec![
            ("/a.txt", Some(a_v2.clone())),
            ("/b.txt", None),
            ("/b_moved.txt", Some(b_v1.clone())),
        ],
    );
    fs.fsync(a, 32).expect("fsync #3");
    commit_phase(&rc);

    // fsync #4: create + fsync + delete + sync /c.txt.
    let c = fs.create_path(b"/c.txt", file_meta(40)).expect("create c");
    fs.write(c, 0, b"temp-c", 41).expect("write c");
    begin_phase(
        &rc,
        "fsync#4 create /c.txt",
        vec![("/c.txt", Some(b"temp-c".to_vec()))],
    );
    fs.fsync(c, 42).expect("fsync c");
    commit_phase(&rc);

    fs.unlink_path(b"/c.txt", 43).expect("unlink c");
    begin_phase(&rc, "fsync#4b unlink /c.txt", vec![("/c.txt", None)]);
    fs.sync(44).expect("sync unlink c");
    commit_phase(&rc);

    // fsync #5: push intent log past 8-block ring to force TXG wrap + ring zero + uberblock update.
    let mut wrap_files = Vec::new();
    for i in 0..5u64 {
        let path = format!("/wrap_{i}.txt");
        let h = fs
            .create_path(path.as_bytes(), file_meta(50 + i * 2))
            .expect("create wrap");
        let data = pattern_bytes(0x50 + i as u8, 128);
        fs.write(h, 0, &data, 51 + i * 2).expect("write wrap");
        begin_phase(
            &rc,
            &format!("fsync#5 wrap {i}"),
            vec![(&path, Some(data.clone()))],
        );
        let res = fs.fsync(h, 52 + i * 2).expect("fsync wrap");
        if i == 4 {
            assert!(
                res.wrote_uberblock || fs.pool().last_uberblock().unwrap().txg >= Txg::new(2),
                "wrap sequence must trigger TXG commit"
            );
        }
        commit_phase(&rc);
        wrap_files.push((path, data));
    }

    // fsync #6: post-wrap append (verifies clean ring restart with zero seq gaps).
    let w0 = fs.lookup_path(b"/wrap_0.txt").expect("lookup w0").handle;
    let post_wrap = pattern_bytes(0x77, 64);
    fs.write(w0, 128, &post_wrap, 80).expect("append w0");
    let mut combined = wrap_files[0].1.clone();
    combined.extend_from_slice(&post_wrap);
    begin_phase(
        &rc,
        "fsync#6 post-wrap append",
        vec![("/wrap_0.txt", Some(combined))],
    );
    let r6 = fs.fsync(w0, 81).expect("fsync post-wrap");
    assert!(
        !r6.wrote_uberblock,
        "post-wrap small append uses cleared ring"
    );
    commit_phase(&rc);

    // fsync #7: repeated large overwrites bypassing intent log to exercise CoW deferred reuse.
    let reuse = fs
        .create_path(b"/reuse.txt", file_meta(90))
        .expect("create reuse");
    for round in 0..4u64 {
        let payload = pattern_bytes(0xA0 + round as u8, BLOCK_SIZE * 4);
        fs.write(reuse, 0, &payload, 100 + round * 2)
            .expect("write reuse");
        begin_phase(
            &rc,
            &format!("fsync#7 deferred-reuse round {round}"),
            vec![("/reuse.txt", Some(payload))],
        );
        let c = fs.fsync(reuse, 101 + round * 2).expect("fsync reuse");
        assert!(c.wrote_uberblock, "large overwrite bypasses to TXG commit");
        commit_phase(&rc);
    }

    // Trailing un-fsynced writes MUST be lost on crash without harming prior fsyncs.
    {
        let mut p = rc.borrow_mut();
        p.disk.phase_label = "trailing un-fsynced writes".into();
        p.disk.pending_files = None;
    }
    fs.write(a, 0, b"DIRTY-TRAILING-V3", 200)
        .expect("dirty overwrite");
    fs.create_path(b"/dirty_lost.txt", file_meta(201))
        .expect("dirty create");
    let final_expected = rc.borrow().disk.expected_files.clone();
    let snapshots = std::mem::take(&mut rc.borrow_mut().disk.snapshots);
    assert!(
        snapshots.len() >= 40,
        "expected comprehensive write/flush crash coverage, got {} snapshots",
        snapshots.len()
    );

    drop(fs);

    // Remount a brand-new SnapFs + BlockHarvester + VolumeCrypto on EVERY captured boundary.
    let mut verified_clean = 0usize;
    let mut verified_stale_seqgap = 0usize;
    let mut verified_torn = 0usize;
    for snap in &snapshots {
        let mut rec = remount_from_platter(
            snap.platter.clone(),
            IT02_FIXTURE_DEK,
            IT02_FIXTURE_VOLUME_ID,
            EXTENT_START_SECTOR,
        );
        // Clean discard-all snapshots must end at EndOfLog / RingExhausted, or at a
        // stale pre-watermark record (found < expected) in the uberblock-committed /
        // ring-not-yet-zeroed crash window.
        if !snap.torn_partial {
            match rec.last_replay_stop_reason() {
                Some(ReplayStopReason::EndOfLog | ReplayStopReason::RingExhausted) => {}
                Some(ReplayStopReason::SeqGap {
                    expected, found, ..
                }) if found < expected => {
                    verified_stale_seqgap += 1;
                }
                other => panic!("unexpected replay stop {other:?} at {}", snap.label),
            }
            verified_clean += 1;
        } else {
            verified_torn += 1;
        }

        if let Some(ref after) = snap.pending_files {
            // During an in-progress fsync/sync, crash state MUST be strictly atomic:
            // either the full pre-operation durable state OR the full post-operation state.
            let pre_ok = snapshot_matches_files(&mut rec, &snap.expected_files);
            let post_ok = snapshot_matches_files(&mut rec, after);
            assert!(
                pre_ok || post_ok,
                "torn/corrupt intermediate state at {}",
                snap.label
            );
        } else {
            verify_expected_files(&mut rec, &snap.expected_files, &snap.label);
        }
    }
    eprintln!(
        "IT05 crash matrix verified: total={} clean={} (stale_pre_watermark_seqgap={}) torn={}",
        snapshots.len(),
        verified_clean,
        verified_stale_seqgap,
        verified_torn
    );
    assert!(verified_clean >= 25 && verified_torn >= 15);

    // Also verify immediate power loss after trailing un-fsynced writes.
    rc.borrow_mut().disk.power_loss_crash();
    let final_platter = rc.borrow().disk.durable_platter.clone();
    let mut final_rec = remount_from_platter(
        final_platter,
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    verify_expected_files(&mut final_rec, &final_expected, "final-crash");
    assert_eq!(
        final_rec.lookup_path(b"/dirty_lost.txt"),
        Err(FsError::NotFound)
    );
}

#[test]
fn it05_multi_agent_group_commit_isolation_and_fault_crash() {
    let agent1_start = EXTENT_START_SECTOR;
    let agent2_start = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let total_sectors = agent2_start + VOLUME_SECTORS;

    // --- Part A: Two real SnapFs agents sharing one upstream disk ---
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arenas) = Pipeline::new_multi_agent(
        disk,
        &[
            (1, IT02_FIXTURE_VOLUME_ID, IT02_FIXTURE_DEK, agent1_start),
            (2, AGENT2_VOLUME_ID, AGENT2_DEK, agent2_start),
        ],
    );
    let rc = Rc::new(RefCell::new(pipe));
    let mut arenas_it = arenas.into_iter();
    let arena1 = arenas_it.next().unwrap();
    let arena2 = arenas_it.next().unwrap();

    let mut fs1 = mount_fresh(arena1, Rc::clone(&rc));
    let mut fs2 = mount_fresh(arena2, Rc::clone(&rc));

    let shared_plaintext = pattern_bytes(0x7E, BLOCK_SIZE);
    let h1 = fs1
        .create_path(b"/shared.txt", file_meta(10))
        .expect("a1 create");
    fs1.write(h1, 0, &shared_plaintext, 11).expect("a1 write");
    fs1.fsync(h1, 12).expect("a1 fsync");

    let h2 = fs2
        .create_path(b"/shared.txt", file_meta(10))
        .expect("a2 create");
    fs2.write(h2, 0, &shared_plaintext, 11).expect("a2 write");
    fs2.fsync(h2, 12).expect("a2 fsync");

    // Agent 1 performs a synced overwrite; agent 2 fsyncs a private file.
    let agent1_v2 = b"agent1-synced-v2".to_vec();
    fs1.write(h1, 0, &agent1_v2, 20).expect("a1 write v2");
    let h2_priv = fs2
        .create_path(b"/agent2_only.txt", file_meta(21))
        .expect("a2 create priv");
    fs2.write(h2_priv, 0, b"agent2-durable", 22)
        .expect("a2 write priv");
    fs2.sync(23).expect("a2 sync");
    fs1.sync(24).expect("a1 sync");
    // Overwrite agent 1 again WITHOUT fsync to confirm crash drops only unflushed work.
    fs1.write(h1, 0, b"agent1-lost-after-sync", 30)
        .expect("a1 trailing dirty");

    drop(fs1);
    drop(fs2);

    rc.borrow_mut().disk.power_loss_crash();
    let platter = rc.borrow().disk.durable_platter.clone();

    // Disjoint extents encrypted with distinct keys must produce zero identical ciphertext blocks
    // for the same plaintext payload.
    let e1_off = agent1_start as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e1_end = (agent1_start + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e2_off = agent2_start as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e2_end = (agent2_start + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e1 = &platter[e1_off..e1_end];
    let e2 = &platter[e2_off..e2_end];
    assert!(find_block_offset_containing(e1, &shared_plaintext[..128]).is_none());
    assert!(find_block_offset_containing(e2, &shared_plaintext[..128]).is_none());
    assert_ne!(
        e1, e2,
        "two agents with identical plaintext must encrypt differently"
    );

    // Remount both independently with their own keys and verify zero cross-agent leakage.
    let mut rec1 = remount_from_platter(
        platter.clone(),
        IT02_FIXTURE_DEK,
        IT02_FIXTURE_VOLUME_ID,
        agent1_start,
    );
    let mut rec2 =
        remount_from_platter(platter.clone(), AGENT2_DEK, AGENT2_VOLUME_ID, agent2_start);
    let mut expected_a1 = shared_plaintext.clone();
    expected_a1[..agent1_v2.len()].copy_from_slice(&agent1_v2);
    assert_eq!(read_file_exact(&mut rec1, b"/shared.txt"), expected_a1);
    assert_eq!(
        rec1.lookup_path(b"/agent2_only.txt"),
        Err(FsError::NotFound)
    );
    assert_eq!(read_file_exact(&mut rec2, b"/shared.txt"), shared_plaintext);
    assert_eq!(
        read_file_exact(&mut rec2, b"/agent2_only.txt"),
        b"agent2-durable"
    );

    // Cross-key read must NOT yield the other agent's data (verify block-level key isolation).
    let mut found_a1_ct = None;
    for lba in 0..POOL_BLOCKS {
        let off = lba as usize * BLOCK_SIZE;
        let ct: [u8; BLOCK_SIZE] = e1[off..off + BLOCK_SIZE].try_into().unwrap();
        let pt1 = decrypt_block_with(IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID, lba, &ct);
        if pt1 == expected_a1.as_slice() {
            let pt_wrong = decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, lba, &ct);
            assert_ne!(pt_wrong, pt1, "agent 2 key must not decrypt agent 1 block");
            found_a1_ct = Some(ct);
            break;
        }
    }
    assert!(found_a1_ct.is_some());

    // --- Part B: Simultaneous multi-agent DeviceFlushGroup epoch coalescing + fault/crash ---
    let mut disk_b = CrashModelDisk::new(total_sectors);
    disk_b.defer_completions = true;
    let (mut pipe_b, arenas_b) = Pipeline::new_multi_agent(
        disk_b,
        &[
            (1, IT02_FIXTURE_VOLUME_ID, IT02_FIXTURE_DEK, agent1_start),
            (2, AGENT2_VOLUME_ID, AGENT2_DEK, agent2_start),
        ],
    );
    let arena_b1 = &arenas_b[0];
    let arena_b2 = &arenas_b[1];
    let mut d1 = 0u16;
    let mut a1 = 0u16;
    let mut d2 = 0u16;
    let mut a2 = 0u16;

    // Epoch 1: both agents submit WRITE + FLUSH simultaneously -> coalesced into 1 upstream FLUSH
    // that fails with EIO -> BOTH agents fail identically with VIRTIO_BLK_S_IOERR.
    let w1_data = [0xC1u8; BLOCK_SIZE];
    let w2_data = [0xC2u8; BLOCK_SIZE];
    let s_w1 = submit_raw_blk_req(
        arena_b1,
        &mut d1,
        &mut a1,
        0,
        VIRTIO_BLK_T_OUT,
        0,
        Some(&w1_data),
    );
    let s_f1 = submit_raw_blk_req(arena_b1, &mut d1, &mut a1, 1, VIRTIO_BLK_T_FLUSH, 0, None);
    let s_w2 = submit_raw_blk_req(
        arena_b2,
        &mut d2,
        &mut a2,
        0,
        VIRTIO_BLK_T_OUT,
        0,
        Some(&w2_data),
    );
    let s_f2 = submit_raw_blk_req(arena_b2, &mut d2, &mut a2, 1, VIRTIO_BLK_T_FLUSH, 0, None);

    pipe_b.sweep();
    pipe_b.disk.drain_submitted(&mut pipe_b.frame);
    {
        let fg = pipe_b
            .harvester
            .flush_group(UPSTREAM_DEV_ID)
            .expect("flush group");
        assert_eq!(fg.total_waiter_count(), 2, "both agents share one epoch");
    }

    // Complete both writes OK -> harvester must issue EXACTLY ONE upstream FLUSH.
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Write.as_u16()));
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Write.as_u16()));
    pipe_b.sweep();
    assert_eq!(read_status(arena_b1, s_w1), VIRTIO_BLK_S_OK);
    assert_eq!(read_status(arena_b2, s_w2), VIRTIO_BLK_S_OK);
    pipe_b.disk.drain_submitted(&mut pipe_b.frame);
    assert_eq!(
        pipe_b.disk.deferred_descs.len(),
        1,
        "coalesced epoch must issue exactly 1 upstream FLUSH"
    );
    assert_eq!(pipe_b.disk.deferred_descs[0].op, BounceIoOp::Flush.as_u16());

    // Fail the single covering upstream FLUSH -> BOTH agents fail with IOERR, platter untouched.
    pipe_b.disk.fail_next_flush = true;
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
    pipe_b.sweep();
    assert_eq!(read_status(arena_b1, s_f1), VIRTIO_BLK_S_IOERR);
    assert_eq!(read_status(arena_b2, s_f2), VIRTIO_BLK_S_IOERR);
    assert_eq!(read_used_idx(arena_b1), 2);
    assert_eq!(read_used_idx(arena_b2), 2);
    assert!(pipe_b.disk.durable_platter.iter().all(|&b| b == 0));

    // Crash discards epoch 1's buffered writes for BOTH agents identically.
    assert_eq!(pipe_b.disk.power_loss_crash(), 2);

    // Epoch 2: both agents write + flush, then upstream FLUSH succeeds -> BOTH become durable.
    let s_w1b = submit_raw_blk_req(
        arena_b1,
        &mut d1,
        &mut a1,
        2,
        VIRTIO_BLK_T_OUT,
        8,
        Some(&[0xD1; BLOCK_SIZE]),
    );
    let s_f1b = submit_raw_blk_req(arena_b1, &mut d1, &mut a1, 3, VIRTIO_BLK_T_FLUSH, 0, None);
    let s_w2b = submit_raw_blk_req(
        arena_b2,
        &mut d2,
        &mut a2,
        2,
        VIRTIO_BLK_T_OUT,
        8,
        Some(&[0xD2; BLOCK_SIZE]),
    );
    let s_f2b = submit_raw_blk_req(arena_b2, &mut d2, &mut a2, 3, VIRTIO_BLK_T_FLUSH, 0, None);

    pipe_b.sweep();
    pipe_b.disk.drain_submitted(&mut pipe_b.frame);
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Write.as_u16()));
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Write.as_u16()));
    pipe_b.sweep();
    pipe_b.disk.drain_submitted(&mut pipe_b.frame);
    assert_eq!(pipe_b.disk.deferred_descs.len(), 1);
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
    pipe_b.sweep();

    assert_eq!(read_status(arena_b1, s_w1b), VIRTIO_BLK_S_OK);
    assert_eq!(read_status(arena_b1, s_f1b), VIRTIO_BLK_S_OK);
    assert_eq!(read_status(arena_b2, s_w2b), VIRTIO_BLK_S_OK);
    assert_eq!(read_status(arena_b2, s_f2b), VIRTIO_BLK_S_OK);

    // Decrypting each agent's durable block at volume-logical LBA 1 yields its exact payload;
    // cross-key decryption does not.
    let off1 = (agent1_start + 8) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let off2 = (agent2_start + 8) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let ct1: [u8; BLOCK_SIZE] = pipe_b.disk.durable_platter[off1..off1 + BLOCK_SIZE]
        .try_into()
        .unwrap();
    let ct2: [u8; BLOCK_SIZE] = pipe_b.disk.durable_platter[off2..off2 + BLOCK_SIZE]
        .try_into()
        .unwrap();
    assert_eq!(
        decrypt_block_with(IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID, 1, &ct1),
        [0xD1; BLOCK_SIZE]
    );
    assert_eq!(
        decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, 1, &ct2),
        [0xD2; BLOCK_SIZE]
    );
    assert_ne!(
        decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, 1, &ct1),
        [0xD1; BLOCK_SIZE]
    );
    assert_ne!(
        decrypt_block_with(IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID, 1, &ct2),
        [0xD2; BLOCK_SIZE]
    );
}
