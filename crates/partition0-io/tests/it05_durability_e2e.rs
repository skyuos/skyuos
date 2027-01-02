//! IT05 host-side Partition 0 durability integration tests (`§7.1`, `§9` Phase 3).
//!
//! **Scope note (honest):** This is a **host-side single-process Partition 0
//! durability integration test** running on `frame_mock::p0_mock`. It does NOT
//! boot QEMU, `cvm-hv`, or an agent kernel, does NOT exercise the guest `fsync`
//! syscall path, and formats fresh encrypted volumes via `SnapFs::format` rather
//! than loading an `IT02` FS28 fixture image. The local test-only DEK constant
//! matches `snapfs-tools::fixture::IT02_FIXTURE_DEK` (`volume_id = 1`) by
//! convention without adding a cross-crate dependency.
//!
//! Real pipeline exercised:
//!
//! ```text
//! SnapFs (intent log enabled)
//!   -> virtio_guest::VirtioBlk (VIRTIO_BLK_F_FLUSH)
//!   -> shared frame_mock::p0_mock::MockArenaView ([STATIC_DMA_ARENA])
//!   -> BlkBackend + BlockHarvester<FixedKeyTestProvider>
//!                 + DeviceFlushGroup (IO09)
//!   -> UpstreamBlkDriver
//!   -> CrashModelDisk (volatile write-back cache + durable platter separated
//!                      strictly by upstream BounceIoOp::Flush, targeted Eio
//!                      injection, power-loss discard, and reordered/partial
//!                      write-back cache crash enumeration)
//! ```

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    BlockId, BlockIo, BlockIoError, CreateAttrs, DirEntryKind, FsError, FsOps, ObjHandle,
    PoolLayout, ReadRequest, ReplayStopReason, SnapFs, Txg, VolumeState, WriteRequest, BLOCK_SIZE,
};
use virtio_guest::{
    BlkTransport, Desc, VirtioBlk, VirtioBlkReqHdr, REQUIRED_BLK_FEATURES,
    VIRTIO_BLK_META_AREA_SIZE, VIRTIO_BLK_REQ_HDR_SIZE, VIRTIO_BLK_STATUS_SIZE, VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
};

// Local test-only DEK matching `crates/snapfs-tools/src/fixture.rs` (`IT02_FIXTURE_DEK`)
// by convention; `partition0-io` does not depend on `snapfs-tools`.
const IT02_CONVENTION_DEK: [u8; 32] = [
    0x49, 0x54, 0x30, 0x32, 0x5f, 0x46, 0x49, 0x58, 0x54, 0x55, 0x52, 0x45, 0x5f, 0x44, 0x45, 0x4b,
    0x91, 0x73, 0x55, 0x37, 0x19, 0xfb, 0xdd, 0xbf, 0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e,
];
const IT02_CONVENTION_VOLUME_ID: u64 = 1;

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

/// Expected namespace entry tracked by the independent oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExpectedEntry {
    File(Vec<u8>),
    Dir,
    Absent,
}

/// Deduplicated crash image captured at an upstream write/flush boundary.
#[derive(Clone)]
struct CrashSnapshot {
    label: String,
    platter: Vec<u8>,
    /// Guaranteed durable oracle state strictly before the current phase.
    pre_state: BTreeMap<String, ExpectedEntry>,
    /// If an `fsync`/`sync` is currently executing, its full post-commit oracle state.
    post_state: Option<BTreeMap<String, ExpectedEntry>>,
    /// `true` for partial/reordered volatile-cache subsets; `false` for clean discard-all (`prefix 0`).
    torn_partial: bool,
}

/// Fault-injecting upstream block device with explicit volatile write-back cache
/// and durable platter separated strictly by upstream `BounceIoOp::Flush`.
struct CrashModelDisk {
    durable_platter: Vec<u8>,
    volatile_writes: Vec<(usize, Vec<u8>)>,
    deferred_descs: VecDeque<BounceIoDesc>,
    defer_completions: bool,
    write_count: u64,
    flush_count: u64,
    flush_ok_count: u64,
    fail_write_indices: Vec<u64>,
    fail_flush_indices: Vec<u64>,
    fail_next_write: bool,
    fail_next_flush: bool,
    record_snapshots: bool,
    expected_state: BTreeMap<String, ExpectedEntry>,
    pending_state: Option<BTreeMap<String, ExpectedEntry>>,
    phase_label: String,
    seen_hashes: BTreeMap<[u8; 32], usize>,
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
            expected_state: BTreeMap::new(),
            pending_state: None,
            phase_label: String::new(),
            seen_hashes: BTreeMap::new(),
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

    fn power_loss_crash(&mut self) {
        self.volatile_writes.clear();
        self.deferred_descs.clear();
    }

    fn push_dedup_snapshot(&mut self, label: String, platter: Vec<u8>, torn_partial: bool) {
        let digest = *blake3::hash(&platter).as_bytes();
        if let Some(&idx) = self.seen_hashes.get(&digest) {
            // If an identical image was earlier seen as a torn prefix (e.g. `prefix n/n`)
            // and is now observed as a clean discard-all boundary (`prefix 0` / `after-fsync-ok`),
            // promote it so it receives the strictest clean replay-stop and atomicity checks.
            if !torn_partial && self.snapshots[idx].torn_partial {
                self.snapshots[idx].torn_partial = false;
                self.snapshots[idx].label = label;
                self.snapshots[idx].pre_state = self.expected_state.clone();
                self.snapshots[idx].post_state = self.pending_state.clone();
            }
            return;
        }
        let idx = self.snapshots.len();
        self.seen_hashes.insert(digest, idx);
        self.snapshots.push(CrashSnapshot {
            label,
            platter,
            pre_state: self.expected_state.clone(),
            post_state: self.pending_state.clone(),
            torn_partial,
        });
    }

    /// Applies an explicit index slice of `volatile_writes` onto a fresh clone of `durable_platter`.
    fn platter_with_subset(&self, indices: impl IntoIterator<Item = usize>) -> Vec<u8> {
        let mut img = self.durable_platter.clone();
        for idx in indices {
            let (off, ref data) = self.volatile_writes[idx];
            img[off..off + data.len()].copy_from_slice(data);
        }
        img
    }

    /// Records the clean discard-all snapshot (`prefix 0`). When `enumerate_reorderings` is
    /// `true`, also enumerates:
    /// - every partial prefix `1..=n` (all writes up through `k` persisted before crash),
    /// - "last write only" (`[n - 1]`) when `n >= 2`, and
    /// - every drop-one subset (`0..n` excluding `skip`) when `n >= 2`.
    fn record_boundary_snapshots(&mut self, kind: &str, enumerate_reorderings: bool) {
        if !self.record_snapshots {
            return;
        }
        let phase = self.phase_label.clone();
        // Clean discard-all image (prefix 0).
        self.push_dedup_snapshot(
            format!("{phase} [{kind} prefix 0]"),
            self.durable_platter.clone(),
            false,
        );

        if !enumerate_reorderings {
            return;
        }
        let n = self.volatile_writes.len();
        if n == 0 {
            return;
        }

        // All prefixes 1..=n.
        for k in 1..=n {
            let img = self.platter_with_subset(0..k);
            self.push_dedup_snapshot(format!("{phase} [{kind} prefix {k}/{n}]"), img, true);
        }

        if n >= 2 {
            // "Last write only" (e.g. uberblock or final log block lands without earlier writes).
            let last_only = self.platter_with_subset(std::iter::once(n - 1));
            self.push_dedup_snapshot(
                format!("{phase} [{kind} last-only {}/{n}]", n - 1),
                last_only,
                true,
            );

            // Drop-one subsets (every later write persists while one earlier write is dropped).
            for skip in 0..n {
                let img = self.platter_with_subset((0..n).filter(|&i| i != skip));
                self.push_dedup_snapshot(format!("{phase} [{kind} drop-{skip}/{n}]"), img, true);
            }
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
                self.volatile_writes.push((off, data));
                self.record_boundary_snapshots(&format!("after-write#{idx}"), false);
                BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: desc.len,
                }
            }
            BounceIoOp::Flush => {
                let idx = self.flush_count;
                self.flush_count += 1;
                // Enumerate all prefixes, last-write-only, and drop-one subsets strictly
                // before this upstream FLUSH commits the volatile write-back cache.
                self.record_boundary_snapshots(&format!("before-flush#{idx}"), true);
                if self.should_fail_flush(idx) {
                    return BounceIoComp {
                        req_id: desc.req_id,
                        status: HvStatus::Eio as u32,
                        bytes_done: 0,
                    };
                }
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
        Self::new_single_agent_with_max_in_flight(disk, partition0_io::DEFAULT_MAX_IN_FLIGHT_DESCS)
    }

    fn new_single_agent_with_max_in_flight(
        disk: CrashModelDisk,
        max_in_flight_descs: usize,
    ) -> (Self, MockArenaView) {
        let (p, arenas) = Self::new_multi_agent_with_config(
            disk,
            &[(
                1,
                IT02_CONVENTION_VOLUME_ID,
                IT02_CONVENTION_DEK,
                EXTENT_START_SECTOR,
            )],
            max_in_flight_descs,
        );
        let arena = arenas.into_iter().next().expect("agent 1 arena");
        (p, arena)
    }

    fn new_multi_agent(
        disk: CrashModelDisk,
        agents: &[(u16, u64, [u8; 32], u64)],
    ) -> (Self, Vec<MockArenaView>) {
        Self::new_multi_agent_with_config(disk, agents, partition0_io::DEFAULT_MAX_IN_FLIGHT_DESCS)
    }

    fn new_multi_agent_with_config(
        disk: CrashModelDisk,
        agents: &[(u16, u64, [u8; 32], u64)],
        max_in_flight_descs: usize,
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
        let mut up_cfg = UpstreamBlkConfig::new(
            UPSTREAM_DEV_ID,
            VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_CONFIG_WCE,
            disk.total_sectors(),
        );
        up_cfg.max_in_flight_descs = max_in_flight_descs;
        let upstream = UpstreamBlkDriver::attach(up_cfg).expect("upstream driver");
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

    /// Resets the upstream device, quiesces quarantined bounce staging, and resets
    /// guest backends while asserting both harvester calls succeed.
    fn reset_and_reonline(&mut self) -> (usize, usize) {
        let aborted = self
            .harvester
            .reset_device(UPSTREAM_DEV_ID, &mut self.frame, &mut self.backends)
            .expect("reset_device must succeed");
        let staging = self.frame.clone_staging_view();
        let released = self
            .harvester
            .mark_device_quiesced(UPSTREAM_DEV_ID, &staging);
        assert_eq!(
            self.harvester
                .quarantined_staging_bytes_for(UPSTREAM_DEV_ID),
            0,
            "mark_device_quiesced must release all quarantined staging"
        );
        for backend in &mut self.backends {
            backend.reset();
        }
        (aborted, released)
    }
}

/// Guest `BlkTransport` synchronously driving the real `BlockHarvester` pipeline.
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
        if p.frame.submitted_bounce_io.is_empty() && p.frame.bounce_completions.is_empty() {
            self.iters = 0;
        }
    }
}

/// Wrapper around `VirtioBlk` asserting that every guest `FLUSH` returning `Ok`
/// strictly followed at least one successful upstream `FLUSH`.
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

fn remount_on_pipeline(
    arena: MockArenaView,
    pipeline: Rc<RefCell<Pipeline>>,
) -> SnapFs<FlushCheckedBlk> {
    let io = FlushCheckedBlk::new(arena, pipeline);
    SnapFs::open(io, test_layout(), None, SNAPFS_CACHE_CAP, false)
        .expect("SnapFs::open must succeed cleanly")
        .expect("valid uberblock must exist")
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
    remount_on_pipeline(arena, Rc::new(RefCell::new(pipe)))
}

fn read_file_exact(fs: &mut SnapFs<FlushCheckedBlk>, path: &[u8]) -> Vec<u8> {
    let entry = fs
        .lookup_path(path)
        .unwrap_or_else(|e| panic!("lookup {} failed: {e:?}", String::from_utf8_lossy(path)));
    let attr = fs.getattr(entry.handle).expect("getattr");
    let mut buf = vec![0u8; attr.size as usize];
    let n = fs.read(entry.handle, 0, &mut buf).expect("read");
    assert_eq!(n, buf.len());
    buf
}

fn collect_tree_paths(
    fs: &mut SnapFs<FlushCheckedBlk>,
    dir: ObjHandle,
    prefix: &str,
    out: &mut BTreeSet<String>,
) -> Result<(), FsError> {
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = fs.readdir(dir, cursor.as_deref(), 64)?;
        if page.entries.is_empty() {
            break;
        }
        for entry in &page.entries {
            let name = String::from_utf8_lossy(&entry.name);
            let full = if prefix == "/" {
                format!("/{name}")
            } else {
                format!("{prefix}/{name}")
            };
            out.insert(full.clone());
            if entry.kind == DirEntryKind::Directory {
                collect_tree_paths(fs, entry.handle, &full, out)?;
            }
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(())
}

/// Checks exact namespace equality (no missing entries AND no unexpected/garbage entries)
/// plus exact byte-for-byte file contents.
fn snapshot_matches_state(
    fs: &mut SnapFs<FlushCheckedBlk>,
    expected: &BTreeMap<String, ExpectedEntry>,
) -> bool {
    let root = fs.root();
    let mut live_paths = BTreeSet::new();
    if collect_tree_paths(fs, root, "/", &mut live_paths).is_err() {
        return false;
    }

    let expected_live: BTreeSet<String> = expected
        .iter()
        .filter_map(|(k, v)| match v {
            ExpectedEntry::Absent => None,
            ExpectedEntry::File(_) | ExpectedEntry::Dir => Some(k.clone()),
        })
        .collect();
    if live_paths != expected_live {
        return false;
    }

    for (path, want) in expected {
        match want {
            ExpectedEntry::File(bytes) => {
                let Ok(entry) = fs.lookup_path(path.as_bytes()) else {
                    return false;
                };
                let Ok(attr) = fs.getattr(entry.handle) else {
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
            ExpectedEntry::Dir => {
                let Ok(entry) = fs.lookup_path(path.as_bytes()) else {
                    return false;
                };
                if entry.kind != DirEntryKind::Directory {
                    return false;
                }
            }
            ExpectedEntry::Absent => {
                if fs.lookup_path(path.as_bytes()) != Err(FsError::NotFound) {
                    return false;
                }
            }
        }
    }
    true
}

fn verify_exact_state(
    fs: &mut SnapFs<FlushCheckedBlk>,
    expected: &BTreeMap<String, ExpectedEntry>,
    ctx: &str,
) {
    let root = fs.root();
    let mut live_paths = BTreeSet::new();
    collect_tree_paths(fs, root, "/", &mut live_paths)
        .unwrap_or_else(|e| panic!("{ctx}: readdir failed: {e:?}"));
    let expected_live: BTreeSet<String> = expected
        .iter()
        .filter_map(|(k, v)| match v {
            ExpectedEntry::Absent => None,
            ExpectedEntry::File(_) | ExpectedEntry::Dir => Some(k.clone()),
        })
        .collect();
    assert_eq!(live_paths, expected_live, "{ctx}: namespace mismatch");

    for (path, want) in expected {
        match want {
            ExpectedEntry::File(bytes) => {
                let got = read_file_exact(fs, path.as_bytes());
                assert_eq!(&got, bytes, "{ctx}: content mismatch for {path}");
            }
            ExpectedEntry::Dir => {
                let entry = fs
                    .lookup_path(path.as_bytes())
                    .unwrap_or_else(|e| panic!("{ctx}: dir lookup {path} failed: {e:?}"));
                assert_eq!(
                    entry.kind,
                    DirEntryKind::Directory,
                    "{ctx}: expected directory at {path}"
                );
            }
            ExpectedEntry::Absent => {
                assert_eq!(
                    fs.lookup_path(path.as_bytes()),
                    Err(FsError::NotFound),
                    "{ctx}: expected {path} to be absent"
                );
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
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

fn check_replay_stop_reason(reason: Option<ReplayStopReason>, torn_partial: bool, label: &str) {
    if !torn_partial {
        match reason {
            Some(ReplayStopReason::EndOfLog | ReplayStopReason::RingExhausted) => {}
            // During a TXG commit when the new uberblock is flushed strictly before
            // the intent-log ring is zeroed, power loss observes a prior validly MAC'd
            // record with `found < expected` and cleanly stops replay at the watermark.
            Some(ReplayStopReason::SeqGap {
                expected, found, ..
            }) if found < expected => {}
            other => panic!("unexpected clean-snapshot replay stop {other:?} at {label}"),
        }
    } else {
        match reason {
            Some(
                ReplayStopReason::EndOfLog
                | ReplayStopReason::RingExhausted
                | ReplayStopReason::MacMismatch { .. }
                | ReplayStopReason::CorruptRecord { .. },
            ) => {}
            Some(ReplayStopReason::SeqGap {
                expected, found, ..
            }) if found < expected => {}
            other => panic!("unexpected torn-snapshot replay stop {other:?} at {label}"),
        }
    }
}

/// Raw split-ring submission helper for deterministic multi-agent coalescing,
/// late-flush, and flush-deferral tests.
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

    let etc = fs.mkdir_path(b"/etc", dir_meta(2_000)).expect("mkdir");
    fs.fsync(etc, 2_010).expect("dir fsync");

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

    let f_trunc = fs
        .create_path(b"/trunc.bin", file_meta(2_340))
        .expect("create trunc");
    let trunc_full = pattern_bytes(0x61, 1024);
    fs.write(f_trunc, 0, &trunc_full, 2_341)
        .expect("write trunc");
    fs.truncate(f_trunc, 300, 2_342).expect("truncate");

    let sync_res = fs.sync(2_400).expect("sync");
    assert!(sync_res.wrote_uberblock);
    assert!(fs.io().guest_flush_ok >= 3);
    assert_eq!(fs.io().guest_flush_err, 0);
    assert_eq!(fs.io().guest_write_err, 0);

    let platter = rc.borrow().disk.durable_platter.clone();

    // Out-of-extent padding sectors must remain untouched zeroes.
    let prefix_pad = EXTENT_START_SECTOR as usize * VIRTIO_BLK_SECTOR_SIZE;
    let extent_end = (EXTENT_START_SECTOR + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    assert!(platter[..prefix_pad].iter().all(|&b| b == 0));
    assert!(platter[extent_end..].iter().all(|&b| b == 0));

    // Plaintext MUST NOT appear anywhere on the upstream encrypted platter.
    assert!(find_bytes(&platter, &secret_payload[..256]).is_none());
    assert!(find_bytes(&platter, b"renamed-payload-v1").is_none());

    // Verify exact XTS tweak convention: guest_sector / 8 (volume-logical 4 KiB LBA),
    // NOT upstream sector / 8.
    let first_block: [u8; BLOCK_SIZE] = secret_payload[..BLOCK_SIZE].try_into().unwrap();
    let mut found_volume_lba = None;
    for guest_lba in 0..POOL_BLOCKS {
        let up_off = (EXTENT_START_SECTOR + guest_lba * VIRTIO_BLK_SECTORS_PER_BLOCK) as usize
            * VIRTIO_BLK_SECTOR_SIZE;
        let ct: [u8; BLOCK_SIZE] = platter[up_off..up_off + BLOCK_SIZE].try_into().unwrap();
        let pt = decrypt_block_with(
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            guest_lba,
            &ct,
        );
        if pt == first_block {
            let wrong_lba = guest_lba + EXTENT_START_SECTOR / VIRTIO_BLK_SECTORS_PER_BLOCK;
            let wrong_pt = decrypt_block_with(
                IT02_CONVENTION_DEK,
                IT02_CONVENTION_VOLUME_ID,
                wrong_lba,
                &ct,
            );
            assert_ne!(wrong_pt, first_block, "tweak must be volume-logical");
            found_volume_lba = Some(guest_lba);
            break;
        }
    }
    assert!(
        found_volume_lba.is_some(),
        "expected encrypted data block decryptable with IT02-convention key & volume-logical LBA tweak"
    );

    drop(fs);

    let mut reopened = remount_from_platter(
        platter,
        IT02_CONVENTION_DEK,
        IT02_CONVENTION_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    assert_eq!(
        reopened.last_replay_stop_reason(),
        Some(ReplayStopReason::EndOfLog)
    );
    let mut expected = BTreeMap::new();
    expected.insert("/etc".into(), ExpectedEntry::Dir);
    expected.insert(
        "/etc/secret.bin".into(),
        ExpectedEntry::File(secret_payload),
    );
    expected.insert(
        "/new.txt".into(),
        ExpectedEntry::File(b"renamed-payload-v1".to_vec()),
    );
    expected.insert(
        "/trunc.bin".into(),
        ExpectedEntry::File(trunc_full[..300].to_vec()),
    );
    expected.insert("/old.txt".into(), ExpectedEntry::Absent);
    expected.insert("/ephemeral.txt".into(), ExpectedEntry::Absent);
    verify_exact_state(&mut reopened, &expected, "clean-remount");
}

#[test]
fn it05_upstream_write_ioerr_propagates_and_recovers_through_reset_pipeline() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena.clone(), Rc::clone(&rc));

    // Commit durable baseline v1.
    let f = fs
        .create_path(b"/state.txt", file_meta(100))
        .expect("create");
    fs.write(f, 0, b"durable-v1", 101).expect("write v1");
    fs.fsync(f, 102).expect("fsync v1");

    // Inject upstream WRITE Eio on the next write performed during fsync.
    fs.write(f, 0, b"failed-v2!!", 200).expect("buffer v2");
    rc.borrow_mut().disk.fail_next_write = true;
    let err = fs.fsync(f, 201).expect_err("write IOERR must fail fsync");
    assert!(matches!(err, FsError::Io(BlockIoError::IoError)));
    assert_eq!(fs.volume_state(), VolumeState::Failed);
    // Retrying fsync on a Failed volume MUST remain an error.
    assert_eq!(fs.fsync(f, 202), Err(FsError::VolumeFailed));

    drop(fs);

    // Direct check: failed covered write immediately fails coalesced guest FLUSH without
    // emitting a spurious upstream FLUSH.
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

    // Reset/re-online the EXACT SAME pipeline and discard unflushed volatile writes.
    let (_aborted, _released) = rc.borrow_mut().reset_and_reonline();
    rc.borrow_mut().disk.power_loss_crash();

    // Remount through the reset pipeline itself: v1 survives intact and new fsyncs persist.
    let mut rec = remount_on_pipeline(arena.clone(), Rc::clone(&rc));
    assert_eq!(read_file_exact(&mut rec, b"/state.txt"), b"durable-v1");
    let rf = rec.lookup_path(b"/state.txt").expect("lookup").handle;
    rec.write(rf, 0, b"recovered-v3", 300).expect("write v3");
    rec.fsync(rf, 301).expect("fsync v3");
    drop(rec);

    // Repeated crash-recover-write-fsync-crash cycle over the reset pipeline.
    for round in 4u64..=6 {
        let dirty = format!("dirty-lost-{round}");
        let committed = format!("recovered-v{round}");
        rc.borrow_mut().reset_and_reonline();
        let mut r = remount_on_pipeline(arena.clone(), Rc::clone(&rc));
        let h = r.lookup_path(b"/state.txt").expect("lookup").handle;
        r.write(h, 0, committed.as_bytes(), 400 + round * 10)
            .expect("write committed");
        r.fsync(h, 401 + round * 10).expect("fsync committed");
        r.write(h, 0, dirty.as_bytes(), 402 + round * 10)
            .expect("write dirty");
        drop(r);

        rc.borrow_mut().reset_and_reonline();
        rc.borrow_mut().disk.power_loss_crash();
        let mut check = remount_on_pipeline(arena.clone(), Rc::clone(&rc));
        assert_eq!(
            read_file_exact(&mut check, b"/state.txt"),
            committed.as_bytes()
        );
    }
}

#[test]
fn it05_upstream_flush_ioerr_fails_closed_no_false_ack() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    let f = fs
        .create_path(b"/base.txt", file_meta(100))
        .expect("create");
    fs.write(f, 0, b"committed-baseline", 101).expect("write");
    fs.fsync(f, 102).expect("fsync baseline");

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
    assert_eq!(fs.fsync(f_new, 203), Err(FsError::VolumeFailed));

    drop(fs);

    rc.borrow_mut().disk.power_loss_crash();
    let platter = rc.borrow().disk.durable_platter.clone();
    let mut rec = remount_from_platter(
        platter,
        IT02_CONVENTION_DEK,
        IT02_CONVENTION_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    let mut expected = BTreeMap::new();
    expected.insert(
        "/base.txt".into(),
        ExpectedEntry::File(b"committed-baseline".to_vec()),
    );
    expected.insert("/unflushed.txt".into(), ExpectedEntry::Absent);
    verify_exact_state(&mut rec, &expected, "flush-ioerr-remount");
}

#[test]
fn it05_exhaustive_eio_every_write_and_flush_index() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;

    // Build a clean baseline disk containing /base.txt (committed via intent log) and
    // measure the exact write/flush counts of a forced 4-phase TXG commit + ring zero.
    let run_forced_txg_workload = |fail_write: Option<u64>, fail_flush: Option<u64>| {
        let disk = CrashModelDisk::new(total_sectors);
        let (pipe, arena) = Pipeline::new_single_agent(disk);
        let rc = Rc::new(RefCell::new(pipe));
        let mut fs = mount_fresh(arena, Rc::clone(&rc));

        let mut pre_state = BTreeMap::new();
        for i in 0..4u64 {
            let path = format!("/r{i}.txt");
            let h = fs
                .create_path(path.as_bytes(), file_meta(10 + i * 2))
                .expect("create ring filler");
            let data = pattern_bytes(0x20 + i as u8, 128);
            fs.write(h, 0, &data, 11 + i * 2)
                .expect("write ring filler");
            let r = fs.fsync(h, 12 + i * 2).expect("fsync ring filler");
            assert!(!r.wrote_uberblock, "filler {i} should fit in intent log");
            pre_state.insert(path, ExpectedEntry::File(data));
        }

        // Round 5 overflows the 8-block intent-log ring -> LogRingFull ->
        // checkpoint_and_sync(now_ns, true): tree/data writes -> Barrier #1 flush ->
        // uberblock write -> Barrier #2 flush -> zero_free_ring writes -> Barrier #3 flush.
        let overflow = fs
            .create_path(b"/overflow.txt", file_meta(30))
            .expect("create overflow");
        let overflow_data = pattern_bytes(0x9C, 128);
        fs.write(overflow, 0, &overflow_data, 31)
            .expect("write overflow");

        let mut post_state = pre_state.clone();
        post_state.insert("/overflow.txt".into(), ExpectedEntry::File(overflow_data));

        let base_w = rc.borrow().disk.write_count;
        let base_f = rc.borrow().disk.flush_count;
        if let Some(rel) = fail_write {
            rc.borrow_mut().disk.fail_write_indices.push(base_w + rel);
        }
        if let Some(rel) = fail_flush {
            rc.borrow_mut().disk.fail_flush_indices.push(base_f + rel);
        }

        let res = fs.fsync(overflow, 32);
        let end_w = rc.borrow().disk.write_count;
        let end_f = rc.borrow().disk.flush_count;
        let volume_state = fs.volume_state();
        let retry_res = fs.fsync(overflow, 33);

        drop(fs);
        rc.borrow_mut().disk.power_loss_crash();
        let platter = rc.borrow().disk.durable_platter.clone();
        (
            res,
            volume_state,
            retry_res,
            end_w - base_w,
            end_f - base_f,
            platter,
            pre_state,
            post_state,
        )
    };

    let (clean_res, clean_state, _, total_w, total_f, clean_platter, _pre, post) =
        run_forced_txg_workload(None, None);
    assert!(clean_res.expect("clean forced TXG commit").wrote_uberblock);
    assert_eq!(clean_state, VolumeState::Clean);
    // Two of the writes are those of `fs.write`, which are still in flight when `fsync` starts.
    assert_eq!(
        (total_w, total_f),
        (8, 3),
        "expected full 4-phase TXG commit + ring zero (3 barriers), got W={total_w} F={total_f}"
    );
    let mut clean_rec = remount_from_platter(
        clean_platter,
        IT02_CONVENTION_DEK,
        IT02_CONVENTION_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    verify_exact_state(&mut clean_rec, &post, "exhaustive-eio-clean");

    // Inject Eio at EVERY upstream WRITE index 0..W.
    for w_idx in 0..total_w {
        let (res, vol_state, retry_res, _, _, platter, pre_state, post_state) =
            run_forced_txg_workload(Some(w_idx), None);
        let err = res.expect_err("must fail with IO error");
        assert!(
            err.is_io_error(),
            "write_idx={w_idx}: expected IO error, got {err:?}"
        );
        assert_eq!(
            vol_state,
            VolumeState::Failed,
            "write_idx={w_idx}: volume must latch Failed"
        );
        assert_eq!(
            retry_res,
            Err(FsError::VolumeFailed),
            "write_idx={w_idx}: retrying fsync on Failed volume must stay Err(VolumeFailed)"
        );
        let mut rec = remount_from_platter(
            platter,
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            EXTENT_START_SECTOR,
        );
        let pre_ok = snapshot_matches_state(&mut rec, &pre_state);
        let post_ok = snapshot_matches_state(&mut rec, &post_state);
        assert!(
            pre_ok || post_ok,
            "write_idx={w_idx}: recovered state matched neither exact pre nor post oracle"
        );
    }

    // Inject Eio at EVERY upstream FLUSH index 0..F.
    for f_idx in 0..total_f {
        let (res, vol_state, retry_res, _, _, platter, pre_state, post_state) =
            run_forced_txg_workload(None, Some(f_idx));
        let err = res.expect_err("must fail with IO error");
        assert!(
            err.is_io_error(),
            "flush_idx={f_idx}: expected IO error, got {err:?}"
        );
        assert_eq!(
            vol_state,
            VolumeState::Failed,
            "flush_idx={f_idx}: volume must latch Failed"
        );
        assert_eq!(
            retry_res,
            Err(FsError::VolumeFailed),
            "flush_idx={f_idx}: retrying fsync on Failed volume must stay Err(VolumeFailed)"
        );
        let mut rec = remount_from_platter(
            platter,
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            EXTENT_START_SECTOR,
        );
        let pre_ok = snapshot_matches_state(&mut rec, &pre_state);
        let post_ok = snapshot_matches_state(&mut rec, &post_state);
        assert!(
            pre_ok || post_ok,
            "flush_idx={f_idx}: recovered state matched neither exact pre nor post oracle"
        );
    }

    eprintln!("IT05 exhaustive Eio matrix passed: W={total_w} writes, F={total_f} flushes");
}

#[test]
fn it05_power_loss_between_every_write_and_flush_boundary() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arena) = Pipeline::new_single_agent(disk);
    let rc = Rc::new(RefCell::new(pipe));

    let mut fs = mount_fresh(arena, Rc::clone(&rc));

    let begin_phase =
        |rc: &Rc<RefCell<Pipeline>>, label: &str, updates: Vec<(String, ExpectedEntry)>| {
            let mut p = rc.borrow_mut();
            p.disk.phase_label = label.to_string();
            let mut next = p.disk.expected_state.clone();
            for (k, v) in updates {
                // Explicitly mark newly created paths as Absent in pre_state so pre checks
                // stay strictly non-vacuous.
                if !p.disk.expected_state.contains_key(&k) && v != ExpectedEntry::Absent {
                    p.disk
                        .expected_state
                        .insert(k.clone(), ExpectedEntry::Absent);
                }
                next.insert(k, v);
            }
            p.disk.pending_state = Some(next);
        };
    let commit_phase = |rc: &Rc<RefCell<Pipeline>>| {
        let mut p = rc.borrow_mut();
        let committed = p
            .disk
            .pending_state
            .take()
            .expect("pending phase must exist");
        p.disk.expected_state = committed.clone();
        let label = format!("{} [after-fsync-ok]", p.disk.phase_label);
        let platter = p.disk.durable_platter.clone();
        p.disk.push_dedup_snapshot(label, platter, false);
    };

    rc.borrow_mut().disk.record_snapshots = true;

    // fsync #1: mkdir /sub + directory fsync.
    let sub = fs.mkdir_path(b"/sub", dir_meta(5)).expect("mkdir /sub");
    begin_phase(
        &rc,
        "fsync#1 mkdir /sub",
        vec![("/sub".into(), ExpectedEntry::Dir)],
    );
    fs.fsync(sub, 6).expect("fsync /sub");
    commit_phase(&rc);

    // fsync #2: create /a.txt + write v1 (intent log).
    let a = fs.create_path(b"/a.txt", file_meta(10)).expect("create a");
    let a_v1 = pattern_bytes(0x11, 200);
    fs.write(a, 0, &a_v1, 11).expect("write a v1");
    begin_phase(
        &rc,
        "fsync#2 create /a.txt",
        vec![("/a.txt".into(), ExpectedEntry::File(a_v1.clone()))],
    );
    let r1 = fs.fsync(a, 12).expect("fsync a v1");
    assert!(!r1.wrote_uberblock);
    commit_phase(&rc);

    // fsync #3: create /sub/b.txt + multi-block write + truncate.
    let b = fs
        .create_path(b"/sub/b.txt", file_meta(20))
        .expect("create b");
    let b_full = pattern_bytes(0x22, BLOCK_SIZE + 512);
    fs.write(b, 0, &b_full, 21).expect("write b");
    fs.truncate(b, BLOCK_SIZE as u64 + 128, 22)
        .expect("truncate b");
    let b_trunc = b_full[..BLOCK_SIZE + 128].to_vec();
    begin_phase(
        &rc,
        "fsync#3 create+trunc /sub/b.txt",
        vec![("/sub/b.txt".into(), ExpectedEntry::File(b_trunc.clone()))],
    );
    let r2 = fs.fsync(b, 23).expect("fsync b");
    assert!(!r2.wrote_uberblock);
    commit_phase(&rc);

    // fsync #4: overwrite /a.txt -> v2 + rename /sub/b.txt -> /b_moved.txt.
    let a_v2 = pattern_bytes(0x33, 350);
    fs.write(a, 0, &a_v2, 30).expect("write a v2");
    fs.rename_path(b"/sub/b.txt", b"/b_moved.txt", 31)
        .expect("rename b");
    begin_phase(
        &rc,
        "fsync#4 overwrite a + rename b",
        vec![
            ("/a.txt".into(), ExpectedEntry::File(a_v2.clone())),
            ("/sub/b.txt".into(), ExpectedEntry::Absent),
            ("/b_moved.txt".into(), ExpectedEntry::File(b_trunc)),
        ],
    );
    fs.fsync(a, 32).expect("fsync #4");
    commit_phase(&rc);

    // fsync #5: create + fsync + unlink + sync /c.txt.
    let c = fs.create_path(b"/c.txt", file_meta(40)).expect("create c");
    fs.write(c, 0, b"temp-c", 41).expect("write c");
    begin_phase(
        &rc,
        "fsync#5 create /c.txt",
        vec![("/c.txt".into(), ExpectedEntry::File(b"temp-c".to_vec()))],
    );
    fs.fsync(c, 42).expect("fsync c");
    commit_phase(&rc);

    fs.unlink_path(b"/c.txt", 43).expect("unlink c");
    begin_phase(
        &rc,
        "fsync#5b unlink /c.txt",
        vec![("/c.txt".into(), ExpectedEntry::Absent)],
    );
    fs.sync(44).expect("sync unlink c");
    commit_phase(&rc);

    // fsync #6: push intent log past 8-block ring to force TXG wrap + ring zero + uberblock update.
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
            &format!("fsync#6 wrap {i}"),
            vec![(path.clone(), ExpectedEntry::File(data.clone()))],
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

    // fsync #7: post-wrap append (zero seq gaps).
    let w0 = fs.lookup_path(b"/wrap_0.txt").expect("lookup w0").handle;
    let post_wrap = pattern_bytes(0x77, 64);
    fs.write(w0, 128, &post_wrap, 80).expect("append w0");
    let mut combined = wrap_files[0].1.clone();
    combined.extend_from_slice(&post_wrap);
    begin_phase(
        &rc,
        "fsync#7 post-wrap append",
        vec![("/wrap_0.txt".into(), ExpectedEntry::File(combined))],
    );
    let r6 = fs.fsync(w0, 81).expect("fsync post-wrap");
    assert!(!r6.wrote_uberblock);
    commit_phase(&rc);

    // fsync #8: large overwrites bypassing intent log (exercises TXG Barrier #1/#2/#3 and deferred reuse).
    let reuse = fs
        .create_path(b"/reuse.txt", file_meta(90))
        .expect("create reuse");
    for round in 0..3u64 {
        let payload = pattern_bytes(0xA0 + round as u8, BLOCK_SIZE * 4);
        fs.write(reuse, 0, &payload, 100 + round * 2)
            .expect("write reuse");
        begin_phase(
            &rc,
            &format!("fsync#8 deferred-reuse round {round}"),
            vec![("/reuse.txt".into(), ExpectedEntry::File(payload))],
        );
        let c = fs.fsync(reuse, 101 + round * 2).expect("fsync reuse");
        assert!(c.wrote_uberblock);
        commit_phase(&rc);
    }

    // Trailing un-fsynced writes MUST be discarded on crash without harming prior fsyncs.
    {
        let mut p = rc.borrow_mut();
        p.disk.phase_label = "trailing un-fsynced writes".into();
        p.disk.pending_state = None;
        p.disk
            .expected_state
            .insert("/dirty_lost.txt".into(), ExpectedEntry::Absent);
    }
    fs.write(a, 0, b"DIRTY-TRAILING-V3", 200)
        .expect("dirty overwrite");
    fs.create_path(b"/dirty_lost.txt", file_meta(201))
        .expect("dirty create");
    let final_expected = rc.borrow().disk.expected_state.clone();
    let snapshots = std::mem::take(&mut rc.borrow_mut().disk.snapshots);

    drop(fs);

    let mut distinct_clean = 0usize;
    let mut distinct_torn = 0usize;
    for snap in &snapshots {
        let mut rec = remount_from_platter(
            snap.platter.clone(),
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            EXTENT_START_SECTOR,
        );
        check_replay_stop_reason(
            rec.last_replay_stop_reason(),
            snap.torn_partial,
            &snap.label,
        );
        if snap.torn_partial {
            distinct_torn += 1;
        } else {
            distinct_clean += 1;
        }

        if let Some(ref after) = snap.post_state {
            let pre_ok = snapshot_matches_state(&mut rec, &snap.pre_state);
            let post_ok = snapshot_matches_state(&mut rec, after);
            let is_txg_phase = snap.label.contains("fsync#5b")
                || snap.label.contains("fsync#6 wrap 4")
                || snap.label.contains("fsync#8");
            if !snap.torn_partial || is_txg_phase {
                assert!(
                    pre_ok || post_ok,
                    "torn/corrupt intermediate state at {}",
                    snap.label
                );
            } else if !(pre_ok || post_ok) {
                // On a torn partial-flush of an unflushed intent-log append, SnapFs replays
                // valid MAC-authenticated records up to the torn record. Verify:
                // (1) zero garbage/unexpected paths,
                // (2) every untouched prior fsync survives byte-for-byte, and
                // (3) any newly created file touched by this fsync is strictly pre (Absent),
                //     post (full bytes), or empty (Create replayed before torn Write).
                let root = rec.root();
                let mut live = BTreeSet::new();
                collect_tree_paths(&mut rec, root, "/", &mut live).expect("readdir");
                let allowed_live: BTreeSet<String> = snap
                    .pre_state
                    .iter()
                    .chain(after.iter())
                    .filter_map(|(k, v)| match v {
                        ExpectedEntry::Absent => None,
                        ExpectedEntry::File(_) | ExpectedEntry::Dir => Some(k.clone()),
                    })
                    .collect();
                assert!(
                    live.is_subset(&allowed_live),
                    "unexpected garbage path(s) {:?} at {}",
                    live.difference(&allowed_live).collect::<Vec<_>>(),
                    snap.label
                );
                for (path, pre_val) in &snap.pre_state {
                    let post_val = after.get(path).unwrap_or(pre_val);
                    if pre_val == post_val {
                        match pre_val {
                            ExpectedEntry::File(bytes) => {
                                assert_eq!(
                                    &read_file_exact(&mut rec, path.as_bytes()),
                                    bytes,
                                    "untouched prior fsync corrupted for {path} at {}",
                                    snap.label
                                );
                            }
                            ExpectedEntry::Dir => {
                                let e = rec.lookup_path(path.as_bytes()).expect("dir intact");
                                assert_eq!(e.kind, DirEntryKind::Directory);
                            }
                            ExpectedEntry::Absent => {
                                assert_eq!(
                                    rec.lookup_path(path.as_bytes()),
                                    Err(FsError::NotFound),
                                    "absent path {path} resurrected at {}",
                                    snap.label
                                );
                            }
                        }
                    } else if matches!(pre_val, ExpectedEntry::Absent)
                        && matches!(post_val, ExpectedEntry::File(_))
                    {
                        match rec.lookup_path(path.as_bytes()) {
                            Err(FsError::NotFound) => {}
                            Ok(entry) => {
                                let attr = rec.getattr(entry.handle).expect("getattr");
                                let mut buf = vec![0u8; attr.size as usize];
                                let n = rec.read(entry.handle, 0, &mut buf).expect("read");
                                assert_eq!(n, buf.len());
                                let ok_empty = buf.is_empty();
                                let ok_post = matches!(
                                    post_val,
                                    ExpectedEntry::File(want) if &buf == want
                                );
                                assert!(
                                    ok_empty || ok_post,
                                    "unexpected partial content (len={}) for {path} at {}",
                                    buf.len(),
                                    snap.label
                                );
                            }
                            Err(e) => panic!("lookup {path} error {e:?} at {}", snap.label),
                        }
                    } else {
                        // Any other mutation (e.g. overwrite, rename, truncate) must show
                        // strictly either its pre value or its post value.
                        let ok_one =
                            |want: &ExpectedEntry, fs: &mut SnapFs<FlushCheckedBlk>| match want {
                                ExpectedEntry::File(bytes) => fs
                                    .lookup_path(path.as_bytes())
                                    .ok()
                                    .and_then(|e| {
                                        let a = fs.getattr(e.handle).ok()?;
                                        if a.size as usize != bytes.len() {
                                            return None;
                                        }
                                        let mut b = vec![0u8; bytes.len()];
                                        let n = fs.read(e.handle, 0, &mut b).ok()?;
                                        (n == bytes.len() && &b == bytes).then_some(())
                                    })
                                    .is_some(),
                                ExpectedEntry::Dir => fs
                                    .lookup_path(path.as_bytes())
                                    .is_ok_and(|e| e.kind == DirEntryKind::Directory),
                                ExpectedEntry::Absent => {
                                    fs.lookup_path(path.as_bytes()) == Err(FsError::NotFound)
                                }
                            };
                        assert!(
                            ok_one(pre_val, &mut rec) || ok_one(post_val, &mut rec),
                            "torn mutation for {path} matched neither pre nor post at {}",
                            snap.label
                        );
                    }
                }
            }
        } else {
            verify_exact_state(&mut rec, &snap.pre_state, &snap.label);
        }
    }

    eprintln!(
        "IT05 distinct crash images verified: total={} clean={} torn={}",
        snapshots.len(),
        distinct_clean,
        distinct_torn
    );
    // Pinned exact counts for this deterministic workload (deduplicated by BLAKE3 hash).
    assert_eq!(
        distinct_clean, 24,
        "update pinned clean count (actual={distinct_clean})"
    );
    assert_eq!(
        distinct_torn, 132,
        "update pinned torn count (actual={distinct_torn})"
    );

    rc.borrow_mut().disk.power_loss_crash();
    let final_platter = rc.borrow().disk.durable_platter.clone();
    let mut final_rec = remount_from_platter(
        final_platter,
        IT02_CONVENTION_DEK,
        IT02_CONVENTION_VOLUME_ID,
        EXTENT_START_SECTOR,
    );
    verify_exact_state(&mut final_rec, &final_expected, "final-crash");
}

#[test]
fn it05_late_flush_rule_and_flush_deferral_behind_pending_writes() {
    let total_sectors = EXTENT_START_SECTOR + VOLUME_SECTORS * 2;

    // Part A: §7.1 late-flush rule (kills piggyback onto in-flight upstream FLUSH).
    {
        let mut disk = CrashModelDisk::new(total_sectors);
        disk.defer_completions = true;
        let (mut pipe, arenas) = Pipeline::new_multi_agent(
            disk,
            &[
                (
                    1,
                    IT02_CONVENTION_VOLUME_ID,
                    IT02_CONVENTION_DEK,
                    EXTENT_START_SECTOR,
                ),
                (
                    2,
                    AGENT2_VOLUME_ID,
                    AGENT2_DEK,
                    EXTENT_START_SECTOR + VOLUME_SECTORS,
                ),
            ],
        );
        let a1 = &arenas[0];
        let a2 = &arenas[1];
        let (mut d1, mut av1, mut d2, mut av2) = (0u16, 0u16, 0u16, 0u16);

        let _s_w1 = submit_raw_blk_req(
            a1,
            &mut d1,
            &mut av1,
            0,
            VIRTIO_BLK_T_OUT,
            0,
            Some(&[0x11; BLOCK_SIZE]),
        );
        let s_f1 = submit_raw_blk_req(a1, &mut d1, &mut av1, 1, VIRTIO_BLK_T_FLUSH, 0, None);
        pipe.sweep();
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Write.as_u16()));
        pipe.sweep();
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert_eq!(pipe.disk.deferred_descs.len(), 1);
        assert_eq!(pipe.disk.deferred_descs[0].op, BounceIoOp::Flush.as_u16());

        // Agent 2 submits a late FLUSH *after* upstream FLUSH #1 is already in flight.
        let s_f2 = submit_raw_blk_req(a2, &mut d2, &mut av2, 0, VIRTIO_BLK_T_FLUSH, 0, None);
        pipe.sweep();
        // Complete upstream FLUSH #1: F1 MUST complete OK, while late F2 MUST stay pending!
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
        pipe.sweep();
        assert_eq!(read_status(a1, s_f1), VIRTIO_BLK_S_OK);
        assert_eq!(
            read_status(a2, s_f2),
            0xFF,
            "late guest FLUSH must NOT piggyback onto an already-issued upstream FLUSH"
        );
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert_eq!(
            pipe.disk.deferred_descs.len(),
            1,
            "late guest FLUSH must trigger a second upstream FLUSH"
        );
        assert_eq!(pipe.disk.deferred_descs[0].op, BounceIoOp::Flush.as_u16());

        // Complete upstream FLUSH #2: now late F2 completes OK.
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
        pipe.sweep();
        assert_eq!(read_status(a2, s_f2), VIRTIO_BLK_S_OK);
    }

    // Part B: Harvester flush deferral behind pending_device_ops writes.
    {
        let mut disk = CrashModelDisk::new(total_sectors);
        disk.defer_completions = true;
        // Single in-flight descriptor forces W2 to stay in pending_device_ops while W1 is in flight.
        let (mut pipe, arena) = Pipeline::new_single_agent_with_max_in_flight(disk, 1);
        let (mut d1, mut av1) = (0u16, 0u16);

        // Non-contiguous LBAs (0 and 16) prevent write coalescing.
        let s_w1 = submit_raw_blk_req(
            &arena,
            &mut d1,
            &mut av1,
            0,
            VIRTIO_BLK_T_OUT,
            0,
            Some(&[0x31; BLOCK_SIZE]),
        );
        let s_w2 = submit_raw_blk_req(
            &arena,
            &mut d1,
            &mut av1,
            1,
            VIRTIO_BLK_T_OUT,
            16,
            Some(&[0x32; BLOCK_SIZE]),
        );
        let s_f1 = submit_raw_blk_req(&arena, &mut d1, &mut av1, 2, VIRTIO_BLK_T_FLUSH, 0, None);

        pipe.sweep();
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert_eq!(pipe.disk.deferred_descs.len(), 1);
        assert_eq!(pipe.disk.deferred_descs[0].op, BounceIoOp::Write.as_u16());
        assert_eq!(
            pipe.harvester
                .flush_group(UPSTREAM_DEV_ID)
                .unwrap()
                .total_waiter_count(),
            0,
            "guest FLUSH must stay deferred while device has pending unsubmitted writes"
        );
        assert_eq!(read_status(&arena, s_f1), 0xFF);

        // Complete W1 -> W2 is admitted; still no upstream FLUSH yet.
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Write.as_u16()));
        pipe.sweep();
        assert_eq!(read_status(&arena, s_w1), VIRTIO_BLK_S_OK);
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert_eq!(pipe.disk.deferred_descs.len(), 1);
        assert_eq!(pipe.disk.deferred_descs[0].op, BounceIoOp::Write.as_u16());
        assert_eq!(read_status(&arena, s_f1), 0xFF);

        // Complete W2 -> now upstream FLUSH is issued.
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Write.as_u16()));
        pipe.sweep();
        assert_eq!(read_status(&arena, s_w2), VIRTIO_BLK_S_OK);
        pipe.disk.drain_submitted(&mut pipe.frame);
        assert_eq!(pipe.disk.deferred_descs.len(), 1);
        assert_eq!(pipe.disk.deferred_descs[0].op, BounceIoOp::Flush.as_u16());
        assert_eq!(read_status(&arena, s_f1), 0xFF);

        // Complete upstream FLUSH -> F1 completes OK.
        assert!(pipe
            .disk
            .complete_next_matching(&mut pipe.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
        pipe.sweep();
        assert_eq!(read_status(&arena, s_f1), VIRTIO_BLK_S_OK);
    }
}

#[test]
fn it05_multi_agent_group_commit_isolation_and_crash_matrix() {
    let agent1_start = EXTENT_START_SECTOR;
    let agent2_start = EXTENT_START_SECTOR + VOLUME_SECTORS;
    let total_sectors = agent2_start + VOLUME_SECTORS;

    // --- Part A: Two real SnapFs agents sharing one upstream disk ---
    let disk = CrashModelDisk::new(total_sectors);
    let (pipe, arenas) = Pipeline::new_multi_agent(
        disk,
        &[
            (
                1,
                IT02_CONVENTION_VOLUME_ID,
                IT02_CONVENTION_DEK,
                agent1_start,
            ),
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

    let agent1_v2 = b"agent1-synced-v2".to_vec();
    fs1.write(h1, 0, &agent1_v2, 20).expect("a1 write v2");
    let h2_priv = fs2
        .create_path(b"/agent2_only.txt", file_meta(21))
        .expect("a2 create priv");
    fs2.write(h2_priv, 0, b"agent2-durable", 22)
        .expect("a2 write priv");
    fs2.sync(23).expect("a2 sync");
    fs1.sync(24).expect("a1 sync");
    fs1.write(h1, 0, b"agent1-lost-after-sync", 30)
        .expect("a1 trailing dirty");

    drop(fs1);
    drop(fs2);

    rc.borrow_mut().disk.power_loss_crash();
    let platter = rc.borrow().disk.durable_platter.clone();

    let e1_off = agent1_start as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e1_end = (agent1_start + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e2_off = agent2_start as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e2_end = (agent2_start + VOLUME_SECTORS) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let e1 = &platter[e1_off..e1_end];
    let e2 = &platter[e2_off..e2_end];
    assert!(find_bytes(e1, &shared_plaintext[..128]).is_none());
    assert!(find_bytes(e2, &shared_plaintext[..128]).is_none());

    let mut rec1 = remount_from_platter(
        platter.clone(),
        IT02_CONVENTION_DEK,
        IT02_CONVENTION_VOLUME_ID,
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

    // Block-level cross-key isolation check.
    let mut found_a1_ct = false;
    for lba in 0..POOL_BLOCKS {
        let off = lba as usize * BLOCK_SIZE;
        let ct: [u8; BLOCK_SIZE] = e1[off..off + BLOCK_SIZE].try_into().unwrap();
        let pt1 = decrypt_block_with(IT02_CONVENTION_DEK, IT02_CONVENTION_VOLUME_ID, lba, &ct);
        if pt1 == expected_a1.as_slice() {
            let pt_wrong = decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, lba, &ct);
            assert_ne!(pt_wrong, pt1, "agent 2 key must not decrypt agent 1 block");
            found_a1_ct = true;
            break;
        }
    }
    assert!(found_a1_ct);

    // --- Part B: Simultaneous multi-agent DeviceFlushGroup coalescing + fault + crash matrix ---
    let mut disk_b = CrashModelDisk::new(total_sectors);
    disk_b.defer_completions = true;
    let (mut pipe_b, arenas_b) = Pipeline::new_multi_agent(
        disk_b,
        &[
            (
                1,
                IT02_CONVENTION_VOLUME_ID,
                IT02_CONVENTION_DEK,
                agent1_start,
            ),
            (2, AGENT2_VOLUME_ID, AGENT2_DEK, agent2_start),
        ],
    );
    let arena_b1 = &arenas_b[0];
    let arena_b2 = &arenas_b[1];
    let (mut d1, mut a1, mut d2, mut a2) = (0u16, 0u16, 0u16, 0u16);

    // Epoch 1: coalesced Eio fails both agents identically.
    let s_w1 = submit_raw_blk_req(
        arena_b1,
        &mut d1,
        &mut a1,
        0,
        VIRTIO_BLK_T_OUT,
        0,
        Some(&[0xC1; BLOCK_SIZE]),
    );
    let s_f1 = submit_raw_blk_req(arena_b1, &mut d1, &mut a1, 1, VIRTIO_BLK_T_FLUSH, 0, None);
    let s_w2 = submit_raw_blk_req(
        arena_b2,
        &mut d2,
        &mut a2,
        0,
        VIRTIO_BLK_T_OUT,
        0,
        Some(&[0xC2; BLOCK_SIZE]),
    );
    let s_f2 = submit_raw_blk_req(arena_b2, &mut d2, &mut a2, 1, VIRTIO_BLK_T_FLUSH, 0, None);

    pipe_b.sweep();
    pipe_b.disk.drain_submitted(&mut pipe_b.frame);
    assert_eq!(
        pipe_b
            .harvester
            .flush_group(UPSTREAM_DEV_ID)
            .expect("flush group")
            .total_waiter_count(),
        2
    );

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
    assert_eq!(pipe_b.disk.deferred_descs.len(), 1);
    assert_eq!(pipe_b.disk.deferred_descs[0].op, BounceIoOp::Flush.as_u16());

    pipe_b.disk.fail_next_flush = true;
    assert!(pipe_b
        .disk
        .complete_next_matching(&mut pipe_b.frame, |d| d.op == BounceIoOp::Flush.as_u16()));
    pipe_b.sweep();
    assert_eq!(read_status(arena_b1, s_f1), VIRTIO_BLK_S_IOERR);
    assert_eq!(read_status(arena_b2, s_f2), VIRTIO_BLK_S_IOERR);
    assert_eq!(read_used_idx(arena_b1), 2);
    assert_eq!(read_used_idx(arena_b2), 2);
    pipe_b.disk.power_loss_crash();

    // Epoch 2: capture crash matrix (prefix 0, prefixes 1..=2, last-only, drop-one) right
    // before the coalesced upstream FLUSH, then complete it OK and verify both durable blocks.
    pipe_b.disk.record_snapshots = true;
    pipe_b.disk.phase_label = "multi-agent-epoch2".into();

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

    // Every pre-flush snapshot in the two-agent coalesced epoch must keep each agent's
    // block strictly either unwritten (0x00) or its own encrypted payload (never cross-contaminated).
    let off1 = (agent1_start + 8) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let off2 = (agent2_start + 8) as usize * VIRTIO_BLK_SECTOR_SIZE;
    let ct1_final: [u8; BLOCK_SIZE] = pipe_b.disk.durable_platter[off1..off1 + BLOCK_SIZE]
        .try_into()
        .unwrap();
    let ct2_final: [u8; BLOCK_SIZE] = pipe_b.disk.durable_platter[off2..off2 + BLOCK_SIZE]
        .try_into()
        .unwrap();
    assert_eq!(
        decrypt_block_with(
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            1,
            &ct1_final
        ),
        [0xD1; BLOCK_SIZE]
    );
    assert_eq!(
        decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, 1, &ct2_final),
        [0xD2; BLOCK_SIZE]
    );
    assert_ne!(
        decrypt_block_with(AGENT2_DEK, AGENT2_VOLUME_ID, 1, &ct1_final),
        [0xD1; BLOCK_SIZE]
    );
    assert_ne!(
        decrypt_block_with(
            IT02_CONVENTION_DEK,
            IT02_CONVENTION_VOLUME_ID,
            1,
            &ct2_final
        ),
        [0xD2; BLOCK_SIZE]
    );

    assert!(!pipe_b.disk.snapshots.is_empty());
    for snap in &pipe_b.disk.snapshots {
        let b1 = &snap.platter[off1..off1 + BLOCK_SIZE];
        let b2 = &snap.platter[off2..off2 + BLOCK_SIZE];
        assert!(b1.iter().all(|&x| x == 0) || b1 == ct1_final.as_slice());
        assert!(b2.iter().all(|&x| x == 0) || b2 == ct2_final.as_slice());
    }
}
