//! `IT09a-benchmarks-plain-vm`: Partition 0 host component microbenchmarks
//! covering `docs/skyuos-design.md` §7.2 rows 4, 5, and 7 (owner approval A8):
//!
//! - **Row 4 (`it09a_row4_cloud_block_fsync_group_commit`):** 64 concurrent agents
//!   split across 2 independent `BlockHarvester` workers (`(pid - 1) % 2`, 32
//!   agents each, disjoint extents, stepped in turn on one host thread) with
//!   real `BlkBackend` rings + `DeviceFlushGroup` (`IO06`) + `VolumeCrypto`,
//!   reporting exact `32.00×` `fsync` coalescing per worker & aggregate.
//! - **Row 5 (`it09a_row5_volume_crypto_1_vs_2_workers`):** Cipher-only bulk
//!   4 KiB sequential XTS-AES-256 streams via `VolumeCrypto` across **1 vs 2
//!   workers** (ready barrier → `t0` → `Condvar` `go` signal → per-worker
//!   `(start_ns, end_ns)` overlap check → `t1` → full timed-buffer decrypt
//!   verify outside timer).
//! - **Row 7 (`it09a_row7_checkpoint_s3_tls_and_pin`):** Real `SnapFs` TXG commit
//!   (RAM disk, no-op flush), send hold, `SnapAck`, `CheckpointStreamer` (`send`
//!   full & incremental), `CheckpointPublisher` AEAD packfiles, real `CK10`
//!   `S3ObjectStore` (production default 5 MiB part size, real AWS SigV4 over
//!   live `rustls` TLS 1.3 loopback to an **in-process mock S3 server**), and
//!   `MockCoordinator` `PinRoots` (single full, single incremental, and 64-agent
//!   batched tick-only round). Reports **guest pause**, **mock S3 upload**,
//!   **`pin_tick_mock`**, and **`enqueue_tick_confirm_mock`** separately.
//!
//! Default debug-mode runs stay fast (`1` warmup + `3` samples); set
//! `SKYUOS_BENCH_FULL=1` (used by `scripts/run-benchmarks-it09a.sh` in
//! `--release`) for `1` warmup + `9` samples.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::Instant as WallInstant;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use frame_api::{P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, BounceIoComp, BounceIoOp, HvStatus, SnapAck, SnapCommitAckNotice,
    EV_VIRTIO_BLK, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
};
use partition0_io::{
    base64_encode, hex_encode, seeded_crypto_provider, sign_aws_sigv4, volume_crypto, AgentId,
    AgentStreamConfig, AwsCredentials, BlkBackend, BlockHarvester, BlockIoReader,
    CheckpointPublisher, CheckpointStreamer, ClientDriver, CoordinatorSession, DeviceSplitRing,
    Ed25519SigningKey, EntropySource, FixedKeyTestProvider, HarvesterConfig, InstanceKey,
    MockCoordinator, ObjectStore, P0FrameEventInjector, P0NetConfig, P0NetEndpoint, P0NetError,
    P0NetTransport, P0TimeProvider, P0TlsConfig, PinBatcher, PinBatcherConfig, PublishMetadata,
    PublishedCheckpoint, PublisherConfig, S3Config, S3ObjectStore, SigV4Request, TenantId,
    UpstreamBlkConfig, UpstreamBlkDriver, VolumeCrypto, VolumeExtent, VolumeTable, WorkerContext,
    PACKFILE_DEK_LEN, SUPPORTED_SIG_ALGS, TLS13_AES_128_GCM_SHA256, VIRTIO_BLK_F_FLUSH,
    VIRTIO_BLK_SECTOR_SIZE, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_OUT,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::UnbufferedServerConnection;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::unbuffered::ConnectionState;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr as SmolIpv4Cidr,
};
use snapfs_core::{
    BlkPtr, BlockId, BlockIo, BlockIoError, CheckpointAck, CheckpointStep, CreateAttrs, FsOps,
    PoolLayout, SnapFs, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
};
use virtio_guest::split_ring::{
    Desc, SplitRing, DESC_TABLE_OFFSET, QUEUE_SIZE, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};

const VIRTIO_BLK_BLOCK_SIZE: usize = BLOCK_SIZE;

fn full_bench_mode() -> bool {
    std::env::var("SKYUOS_BENCH_FULL")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn sample_counts(full: bool) -> (usize, usize) {
    if full {
        (1, 9) // 1 warmup + 9 measured samples
    } else {
        (1, 3) // fast debug CI
    }
}

fn median_p95(samples: &mut [f64]) -> (f64, f64) {
    assert!(!samples.is_empty());
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let median = if n % 2 == 1 {
        samples[n / 2]
    } else {
        0.5 * (samples[n / 2 - 1] + samples[n / 2])
    };
    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95 = samples[p95_idx.saturating_sub(1).min(n - 1)];
    (median, p95)
}

/// Returns `(median, min_worst_case)` for throughput (`MiB/s`) samples so
/// tail direction is unambiguously worst-case (lower is worse).
fn median_min(samples: &mut [f64]) -> (f64, f64) {
    assert!(!samples.is_empty());
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let median = if n % 2 == 1 {
        samples[n / 2]
    } else {
        0.5 * (samples[n / 2 - 1] + samples[n / 2])
    };
    (median, samples[0])
}

fn compute_overlap_ns(a: (u64, u64), b: (u64, u64)) -> u64 {
    a.1.min(b.1).saturating_sub(a.0.max(b.0))
}

// ============================================================================
// Row 4 — Cloud Networked Block I/O (64 concurrent agents, fsync group-commit)
// ============================================================================

const ROW4_AGENT_COUNT: usize = 64;
const ROW4_UPSTREAM_DEV_ID: u16 = 0;
const ROW4_VOLUME_BLOCKS: u64 = 128;
const ROW4_VOLUME_SECTORS: u64 = ROW4_VOLUME_BLOCKS * (VIRTIO_BLK_BLOCK_SIZE as u64 / 512);
// Only blk rings + VIRTIO_BLK_DATA are touched (ends at 0x0040_0000 = 4 MiB).
const ROW4_ARENA_LEN: usize = VIRTIO_BLK_DATA.offset + VIRTIO_BLK_DATA.len;
const ROW4_HDR_LEN: usize = 16;

struct GuestBlkRing {
    ring: SplitRing,
    arena: MockArenaView,
    next_data_off: usize,
    pending_heads: VecDeque<u16>,
}

impl GuestBlkRing {
    fn new(arena: MockArenaView) -> Self {
        let ring = SplitRing::new(VIRTIO_BLK_RING.offset).expect("SplitRing::new");
        Self {
            ring,
            arena,
            next_data_off: VIRTIO_BLK_DATA.offset,
            pending_heads: VecDeque::new(),
        }
    }

    fn alloc_data(&mut self, len: usize) -> usize {
        let aligned = (len + 511) & !511;
        let end = VIRTIO_BLK_DATA.offset + VIRTIO_BLK_DATA.len;
        if self.next_data_off + aligned > end {
            self.next_data_off = VIRTIO_BLK_DATA.offset;
        }
        let off = self.next_data_off;
        self.next_data_off += aligned;
        off
    }

    fn submit_write_4k(&mut self, guest_sector: u64, payload: &[u8]) -> u16 {
        assert_eq!(payload.len(), VIRTIO_BLK_BLOCK_SIZE);
        let hdr_off = self.alloc_data(ROW4_HDR_LEN);
        let data_off = self.alloc_data(payload.len());
        let status_off = self.alloc_data(1);

        let mut hdr = [0u8; ROW4_HDR_LEN];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&guest_sector.to_le_bytes());
        self.arena.write_bytes(hdr_off, &hdr).unwrap();
        self.arena.write_bytes(data_off, payload).unwrap();
        self.arena.write_bytes(status_off, &[0xFF]).unwrap();

        let mut chain = [0u16; 3];
        let d0 = self.ring.alloc_chain(&mut chain).expect("alloc_chain(3)");
        let [_, d1, d2] = chain;
        self.ring
            .write_desc(
                &self.arena,
                d0,
                Desc {
                    addr: hdr_off as u64,
                    len: ROW4_HDR_LEN as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: d1,
                },
            )
            .unwrap();
        self.ring
            .write_desc(
                &self.arena,
                d1,
                Desc {
                    addr: data_off as u64,
                    len: payload.len() as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: d2,
                },
            )
            .unwrap();
        self.ring
            .write_desc(
                &self.arena,
                d2,
                Desc {
                    addr: status_off as u64,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            )
            .unwrap();
        self.ring.push_avail(&self.arena, d0).unwrap();
        self.pending_heads.push_back(d0);
        d0
    }

    fn submit_flush(&mut self) -> u16 {
        let hdr_off = self.alloc_data(ROW4_HDR_LEN);
        let status_off = self.alloc_data(1);
        let mut hdr = [0u8; ROW4_HDR_LEN];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_FLUSH.to_le_bytes());
        self.arena.write_bytes(hdr_off, &hdr).unwrap();
        self.arena.write_bytes(status_off, &[0xFF]).unwrap();

        let mut chain = [0u16; 2];
        let d0 = self.ring.alloc_chain(&mut chain).expect("alloc_chain(2)");
        let [_, d1] = chain;
        self.ring
            .write_desc(
                &self.arena,
                d0,
                Desc {
                    addr: hdr_off as u64,
                    len: ROW4_HDR_LEN as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: d1,
                },
            )
            .unwrap();
        self.ring
            .write_desc(
                &self.arena,
                d1,
                Desc {
                    addr: status_off as u64,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            )
            .unwrap();
        self.ring.push_avail(&self.arena, d0).unwrap();
        self.pending_heads.push_back(d0);
        d0
    }

    fn drain_completions(&mut self) -> usize {
        let mut done = 0usize;
        while let Some(used) = self.ring.pop_used(&self.arena).expect("pop_used") {
            let head = used.id;
            // Read status byte from the tail descriptor of the chain.
            let mut idx = head;
            loop {
                let mut raw = [0u8; 16];
                self.arena
                    .read_bytes(
                        VIRTIO_BLK_RING.offset + DESC_TABLE_OFFSET + (idx as usize) * 16,
                        &mut raw,
                    )
                    .unwrap();
                let addr = u64::from_le_bytes(raw[0..8].try_into().unwrap()) as usize;
                let flags = u16::from_le_bytes(raw[12..14].try_into().unwrap());
                let next = u16::from_le_bytes(raw[14..16].try_into().unwrap());
                if (flags & VRING_DESC_F_NEXT) == 0 {
                    let mut st = [0xFFu8; 1];
                    self.arena.read_bytes(addr, &mut st).unwrap();
                    assert_eq!(
                        st[0], VIRTIO_BLK_S_OK,
                        "blk completion must be OK (head={head}, addr=0x{addr:x})"
                    );
                    break;
                }
                idx = next;
            }
            self.ring.free_chain(head).unwrap();
            let pos = self
                .pending_heads
                .iter()
                .position(|&h| h == head)
                .expect("head tracked");
            self.pending_heads.remove(pos);
            done += 1;
        }
        done
    }
}

struct Row4Worker {
    frame: MockP0Frame,
    ctx: WorkerContext,
    backends: Vec<BlkBackend>,
    guests: Vec<GuestBlkRing>,
    harvester: BlockHarvester<FixedKeyTestProvider>,
    staging: MockArenaView,
    staging_base: u64,
    platter: Vec<u8>,
    upstream_writes: usize,
    upstream_flushes: usize,
    guest_writes: usize,
    guest_flushes: usize,
    sweeps: usize,
    completed_total: usize,
}

impl Row4Worker {
    fn new(worker_id: u16, partition_ids: Vec<u16>, upstream_dev_id: u16) -> Self {
        let total_sectors = (partition_ids.len() as u64) * ROW4_VOLUME_SECTORS;
        let frame = MockP0Frame::with_partition_ids(worker_id, &partition_ids, ROW4_ARENA_LEN)
            .expect("worker MockP0Frame");
        let ctx = WorkerContext::new(worker_id, partition_ids.clone()).expect("WorkerContext");
        let mut dek = [0x5Au8; 32];
        dek[0] = worker_id as u8;
        let keys = FixedKeyTestProvider::new(dek).expect("FixedKeyTestProvider");
        let mut extents = Vec::with_capacity(partition_ids.len());
        let mut backends = Vec::with_capacity(partition_ids.len());
        let mut guests = Vec::with_capacity(partition_ids.len());

        for (i, &pid) in partition_ids.iter().enumerate() {
            let start_sector = (i as u64) * ROW4_VOLUME_SECTORS;
            let extent = VolumeExtent::new(upstream_dev_id, start_sector, ROW4_VOLUME_SECTORS)
                .expect("extent");
            extents.push((pid, extent));
            let arena = frame.clone_agent_arena(pid).expect("agent arena");
            let ring =
                DeviceSplitRing::new(pid, EV_VIRTIO_BLK, VIRTIO_BLK_RING.offset, VIRTIO_BLK_DATA)
                    .expect("device ring");
            backends.push(BlkBackend::new(ring, extent).expect("blk backend"));
            guests.push(GuestBlkRing::new(arena));
        }

        let volume_table = VolumeTable::new(extents).expect("volume table");
        let crypto = VolumeCrypto::new(keys);
        let harv_cfg = HarvesterConfig {
            per_agent_budget: 16,
            ..Default::default()
        };
        let mut harvester = BlockHarvester::new(volume_table, crypto, harv_cfg).expect("harvester");
        let mut up_cfg = UpstreamBlkConfig::new(upstream_dev_id, VIRTIO_BLK_F_FLUSH, total_sectors);
        up_cfg.max_in_flight_descs = QUEUE_SIZE;
        let upstream = UpstreamBlkDriver::attach(up_cfg).expect("upstream");
        harvester.add_device(upstream).expect("add device");
        for &pid in &partition_ids {
            harvester.bind_volume(pid, pid as u64).expect("bind");
        }
        let staging = frame.clone_staging_view();
        let staging_base = frame.bounce_staging_range().base;
        let platter = vec![0u8; (total_sectors as usize) * VIRTIO_BLK_SECTOR_SIZE];

        Self {
            frame,
            ctx,
            backends,
            guests,
            harvester,
            staging,
            staging_base,
            platter,
            upstream_writes: 0,
            upstream_flushes: 0,
            guest_writes: 0,
            guest_flushes: 0,
            sweeps: 0,
            completed_total: 0,
        }
    }

    fn drain_writes(&mut self) {
        loop {
            self.harvester
                .harvest_sweep(&mut self.ctx, &mut self.frame, &mut self.backends)
                .expect("harvest writes");
            self.sweeps += 1;
            let descs = std::mem::take(&mut self.frame.submitted_bounce_io);
            let mut progressed = !descs.is_empty();
            for desc in descs {
                match desc.op {
                    x if x == BounceIoOp::Write as u16 => {
                        self.upstream_writes += 1;
                        let off = (desc.lba as usize) * VIRTIO_BLK_SECTOR_SIZE;
                        let len = desc.len as usize;
                        self.staging
                            .read_bytes(
                                (desc.buf_gpa - self.staging_base) as usize,
                                &mut self.platter[off..off + len],
                            )
                            .unwrap();
                        self.frame.bounce_completions.push_back(BounceIoComp {
                            req_id: desc.req_id,
                            status: HvStatus::Ok as u32,
                            bytes_done: desc.len,
                        });
                    }
                    x if x == BounceIoOp::Flush as u16 => {
                        self.upstream_flushes += 1;
                        self.frame.bounce_completions.push_back(BounceIoComp {
                            req_id: desc.req_id,
                            status: HvStatus::Ok as u32,
                            bytes_done: 0,
                        });
                    }
                    other => panic!("unexpected bounce op {other}"),
                }
            }
            for guest in &mut self.guests {
                let d = guest.drain_completions();
                if d > 0 {
                    progressed = true;
                    self.completed_total += d;
                }
            }
            if !progressed && self.guests.iter().all(|g| g.pending_heads.is_empty()) {
                break;
            }
        }
    }

    fn drain_flushes(&mut self) {
        loop {
            self.harvester
                .harvest_sweep(&mut self.ctx, &mut self.frame, &mut self.backends)
                .expect("harvest flushes");
            self.sweeps += 1;
            let descs = std::mem::take(&mut self.frame.submitted_bounce_io);
            let mut progressed = !descs.is_empty();
            for desc in descs {
                assert_eq!(desc.op, BounceIoOp::Flush as u16);
                self.upstream_flushes += 1;
                self.frame.bounce_completions.push_back(BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: 0,
                });
            }
            for guest in &mut self.guests {
                let d = guest.drain_completions();
                if d > 0 {
                    progressed = true;
                    self.completed_total += d;
                }
            }
            if !progressed && self.guests.iter().all(|g| g.pending_heads.is_empty()) {
                break;
            }
        }
    }
}

fn run_row4_once(rounds: usize, writes_per_agent_per_round: usize) -> (f64, [Row4Worker; 2]) {
    // Follow StaticPartitionMap::reference_64_agent_layout assignment:
    // p0_worker_id = (partition_id - 1) % 2 (32 agents per independent worker, disjoint extents).
    let w0_pids: Vec<u16> = (1..=ROW4_AGENT_COUNT as u16)
        .filter(|pid| (pid - 1) % 2 == 0)
        .collect();
    let w1_pids: Vec<u16> = (1..=ROW4_AGENT_COUNT as u16)
        .filter(|pid| (pid - 1) % 2 == 1)
        .collect();
    assert_eq!(w0_pids.len(), 32);
    assert_eq!(w1_pids.len(), 32);

    let mut workers = [
        Row4Worker::new(0, w0_pids, ROW4_UPSTREAM_DEV_ID),
        Row4Worker::new(1, w1_pids, ROW4_UPSTREAM_DEV_ID + 1),
    ];
    let payload = vec![0xA5u8; VIRTIO_BLK_BLOCK_SIZE];

    let t0 = WallInstant::now();
    for r in 0..rounds {
        for (wi, worker) in workers.iter_mut().enumerate() {
            for (i, guest) in worker.guests.iter_mut().enumerate() {
                for w in 0..writes_per_agent_per_round {
                    let blk_lba =
                        ((r * writes_per_agent_per_round + w) as u64) % ROW4_VOLUME_BLOCKS;
                    let mut blk = payload.clone();
                    blk[0] = ((wi * 32 + i) as u8).wrapping_add(r as u8);
                    blk[1] = w as u8;
                    guest.submit_write_4k(blk_lba * 8, &blk);
                    worker.guest_writes += 1;
                }
            }
            worker.drain_writes();
        }
        for worker in &mut workers {
            for guest in &mut worker.guests {
                guest.submit_flush();
                worker.guest_flushes += 1;
            }
            worker.drain_flushes();
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
    (elapsed_ms, workers)
}

#[test]
fn it09a_row4_cloud_block_fsync_group_commit() {
    let full = full_bench_mode();
    let rounds = if full { 8usize } else { 2usize };
    let writes_per_agent_per_round = if full { 4usize } else { 2usize };
    let (warmups, repeats) = sample_counts(full);
    let expected_guest_writes_per_worker = 32 * rounds * writes_per_agent_per_round;
    let expected_guest_flushes_per_worker = 32 * rounds;
    let expected_upstream_flushes_per_worker = rounds;

    for _ in 0..warmups {
        let _ = run_row4_once(rounds, writes_per_agent_per_round);
    }

    let mut elapsed_samples = Vec::with_capacity(repeats);
    let mut last_workers = None;
    for _ in 0..repeats {
        let (ms, workers) = run_row4_once(rounds, writes_per_agent_per_round);
        for w in &workers {
            assert_eq!(w.guest_writes, expected_guest_writes_per_worker);
            assert_eq!(w.upstream_writes, expected_guest_writes_per_worker);
            assert_eq!(w.guest_flushes, expected_guest_flushes_per_worker);
            assert_eq!(
                w.upstream_flushes, expected_upstream_flushes_per_worker,
                "each independent worker must emit exactly 1 upstream flush per round"
            );
            assert_eq!(w.completed_total, w.guest_writes + w.guest_flushes);
        }
        elapsed_samples.push(ms);
        last_workers = Some(workers);
    }

    let workers = last_workers.unwrap();
    let (med_ms, p95_ms) = median_p95(&mut elapsed_samples);
    let agg_guest_writes: usize = workers.iter().map(|w| w.guest_writes).sum();
    let agg_guest_flushes: usize = workers.iter().map(|w| w.guest_flushes).sum();
    let agg_upstream_flushes: usize = workers.iter().map(|w| w.upstream_flushes).sum();
    let agg_sweeps: usize = workers.iter().map(|w| w.sweeps).sum();
    let max_worker_flushes = workers.iter().map(|w| w.upstream_flushes).max().unwrap();

    assert_eq!(agg_guest_writes, 64 * rounds * writes_per_agent_per_round);
    assert_eq!(agg_guest_flushes, 64 * rounds);
    assert_eq!(agg_upstream_flushes, 2 * rounds);

    let per_worker_ratio =
        expected_guest_flushes_per_worker as f64 / expected_upstream_flushes_per_worker as f64;
    let agg_ratio = agg_guest_flushes as f64 / agg_upstream_flushes as f64;
    assert!((per_worker_ratio - 32.0).abs() < f64::EPSILON);
    assert!((agg_ratio - 32.0).abs() < f64::EPSILON);

    let total_bytes = agg_guest_writes * VIRTIO_BLK_BLOCK_SIZE;
    let cpu_mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / (med_ms / 1e3);
    let cpu_us_per_write = (med_ms * 1e3) / agg_guest_writes as f64;

    println!("=== IT09a Row 4: Cloud Networked Block I/O (64 agents, 2 BlockHarvester workers × 32 stepped in turn on one host thread, §7.3 map) ===");
    println!(
        "samples={repeats} (warmup={warmups}) rounds={rounds} dual_check={} \
         per_worker: writes={} guest_flushes={} upstream_flushes={} ratio={per_worker_ratio:.2}x",
        volume_crypto::dual_check_enabled(),
        expected_guest_writes_per_worker,
        expected_guest_flushes_per_worker,
        expected_upstream_flushes_per_worker,
    );
    println!(
        "aggregate: guest_writes={agg_guest_writes} guest_flushes={agg_guest_flushes} \
         upstream_flushes={agg_upstream_flushes} sweeps={agg_sweeps} coalescing_ratio={agg_ratio:.2}x"
    );
    println!(
        "measured_cpu (no-op RAM backing): median_ms={med_ms:.3} p95_ms={p95_ms:.3} \
         cpu_mib_s={cpu_mib_s:.2} cpu_us_per_4k_write={cpu_us_per_write:.2}"
    );
    println!(
        "analytical_cloud_rtt_model (NOT measured; assumes sequential per-agent vs coalesced):"
    );
    for rtt_ms in [0.5_f64, 1.0, 2.0] {
        let uncoalesced_ms = (agg_guest_flushes as f64) * rtt_ms;
        let coalesced_overlapped_ms = (max_worker_flushes as f64) * rtt_ms + med_ms;
        let coalesced_serial_ms = (agg_upstream_flushes as f64) * rtt_ms + med_ms;
        println!(
            "  rtt={rtt_ms:.1}ms: uncoalesced={uncoalesced_ms:.1}ms \
             coalesced_2w_overlapped={coalesced_overlapped_ms:.1}ms ({:.2}x) \
             coalesced_2w_serial={coalesced_serial_ms:.1}ms ({:.2}x)",
            uncoalesced_ms / coalesced_overlapped_ms,
            uncoalesced_ms / coalesced_serial_ms
        );
    }
}

// ============================================================================
// Row 5 — Cipher-Only Microbenchmark (VolumeCrypto, symmetric 1 vs 2 workers)
// ============================================================================

struct Row5Run {
    total_bytes: usize,
    elapsed_ms: f64,
    max_worker_end_ns: u64,
    coordinator_wall_ms: f64,
    ready_count: usize,
    overlap_ns: u64,
}

/// Identical harness for 1-worker and 2-worker runs:
/// 1. All workers complete key/buffer setup and wait at `ready`.
/// 2. Coordinator records `t0 = Instant::now()` **strictly before** releasing
///    the separate `go` signal (`Mutex<Option<Instant>>` + `Condvar::notify_all()`).
/// 3. Each worker records `(start_ns, end_ns)` relative to `t0` strictly around
///    its encryption loop and waits at `done` so verification waits for all
///    encryption to complete.
/// 4. Every worker decrypts its **entire** timed ciphertext buffer back to
///    `original` strictly outside the measured span.
/// 5. After joining all workers, `elapsed_ms` is computed strictly from
///    `max(end_ns) / 1e6` (never from coordinator `t0.elapsed()` after `done.wait()`).
fn run_volume_crypto_symmetric_with_delay(
    num_workers: usize,
    blocks_per_worker: usize,
    post_done_delay: Option<std::time::Duration>,
) -> Row5Run {
    let chunk_blocks = 16usize.min(blocks_per_worker);
    let buf_len = blocks_per_worker * VIRTIO_BLK_BLOCK_SIZE;
    let ready = Arc::new(Barrier::new(num_workers + 1));
    let done = Arc::new(Barrier::new(num_workers + 1));
    let go = Arc::new((Mutex::new(None::<WallInstant>), Condvar::new()));

    let (coordinator_wall_ms, total_bytes, intervals) = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_workers);
        for w in 0..num_workers {
            let ready = Arc::clone(&ready);
            let done = Arc::clone(&done);
            let go = Arc::clone(&go);
            handles.push(s.spawn(move || {
                let seed = 0x11u8.wrapping_add((w as u8) * 0x11);
                let mut dek = [0u8; 32];
                dek[0] = seed;
                dek[1] = 0x3C;
                let vol_id = 100 + w as u64;
                let keys = FixedKeyTestProvider::new(dek).expect("FixedKeyTestProvider");
                let mut crypto = VolumeCrypto::new(keys);
                let mut guard = crypto.open_volume(vol_id).expect("open_volume");

                let mut timed_buf = vec![0x5Au8; buf_len];
                for (i, b) in timed_buf.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
                }
                let original = timed_buf.clone();

                // Setup complete; signal ready and wait for coordinator's t0 + go.
                ready.wait();
                let (lock, cv) = &*go;
                let t0 = {
                    let mut guard_go = lock.lock().unwrap();
                    while guard_go.is_none() {
                        guard_go = cv.wait(guard_go).unwrap();
                    }
                    guard_go.unwrap()
                };

                let start_ns = t0.elapsed().as_nanos() as u64;
                let mut offset = 0usize;
                let mut lba = 0u64;
                while offset < blocks_per_worker {
                    let n = (blocks_per_worker - offset).min(chunk_blocks);
                    let byte_off = offset * VIRTIO_BLK_BLOCK_SIZE;
                    let byte_len = n * VIRTIO_BLK_BLOCK_SIZE;
                    guard
                        .encrypt_blocks(lba, &mut timed_buf[byte_off..byte_off + byte_len])
                        .expect("encrypt_blocks");
                    lba += n as u64;
                    offset += n;
                }
                let end_ns = t0.elapsed().as_nanos() as u64;

                done.wait();

                // Verify the entire timed ciphertext buffer after all encryption finishes
                // so any skipped chunk causes an immediate failure.
                assert_ne!(timed_buf, original);
                let mut check_off = 0usize;
                let mut check_lba = 0u64;
                while check_off < blocks_per_worker {
                    let n = (blocks_per_worker - check_off).min(chunk_blocks);
                    let byte_off = check_off * VIRTIO_BLK_BLOCK_SIZE;
                    let byte_len = n * VIRTIO_BLK_BLOCK_SIZE;
                    guard
                        .decrypt_blocks(check_lba, &mut timed_buf[byte_off..byte_off + byte_len])
                        .expect("decrypt_blocks");
                    check_lba += n as u64;
                    check_off += n;
                }
                assert_eq!(timed_buf, original, "full timed buffer decrypt mismatch");
                (buf_len, (start_ns, end_ns))
            }));
        }

        ready.wait();
        let t0 = WallInstant::now();
        {
            let (lock, cv) = &*go;
            *lock.lock().unwrap() = Some(t0);
            cv.notify_all();
        }
        done.wait();
        if let Some(delay) = post_done_delay {
            std::thread::sleep(delay);
        }
        let coordinator_wall_ms = t0.elapsed().as_secs_f64() * 1e3;

        let mut bytes = 0usize;
        let mut intervals = Vec::with_capacity(num_workers);
        for h in handles {
            let (b, iv) = h.join().unwrap();
            bytes += b;
            intervals.push(iv);
        }
        (coordinator_wall_ms, bytes, intervals)
    });

    let max_worker_end_ns = intervals.iter().map(|&(_, end)| end).max().unwrap_or(0);
    let elapsed_ms = max_worker_end_ns as f64 / 1e6;
    let overlap_ns = if intervals.len() == 2 {
        compute_overlap_ns(intervals[0], intervals[1])
    } else {
        0
    };

    Row5Run {
        total_bytes,
        elapsed_ms,
        max_worker_end_ns,
        coordinator_wall_ms,
        ready_count: intervals.len(),
        overlap_ns,
    }
}

fn run_volume_crypto_symmetric(num_workers: usize, blocks_per_worker: usize) -> Row5Run {
    run_volume_crypto_symmetric_with_delay(num_workers, blocks_per_worker, None)
}

#[test]
fn it09a_row5_elapsed_excludes_coordinator_post_done_delay() {
    let delay = std::time::Duration::from_millis(100);
    let r = run_volume_crypto_symmetric_with_delay(2, 16, Some(delay));
    let expected_ms = r.max_worker_end_ns as f64 / 1e6;
    assert_eq!(r.ready_count, 2);
    assert!(
        (r.elapsed_ms - expected_ms).abs() < f64::EPSILON,
        "elapsed_ms ({}) must equal max_worker_end_ns / 1e6 ({expected_ms})",
        r.elapsed_ms
    );
    assert!(
        r.coordinator_wall_ms >= 100.0,
        "expected coordinator post-done delay >= 100 ms, got {}",
        r.coordinator_wall_ms
    );
    assert!(
        r.elapsed_ms + 50.0 < r.coordinator_wall_ms,
        "elapsed_ms ({:.3} ms) must not include 100 ms post-done coordinator delay (wall={:.3} ms)",
        r.elapsed_ms,
        r.coordinator_wall_ms
    );
}

#[test]
fn it09a_row5_volume_crypto_1_vs_2_workers() {
    // Unit-level overlap gate check: serialized intervals must report overlap_ns == 0.
    assert_eq!(compute_overlap_ns((0, 100), (100, 200)), 0);
    assert_eq!(compute_overlap_ns((0, 100), (120, 220)), 0);
    assert_eq!(compute_overlap_ns((0, 100), (40, 140)), 60);

    let full = full_bench_mode();
    let blocks_per_worker = if full { 4096usize } else { 128usize };
    let (warmups, repeats) = sample_counts(full);

    for _ in 0..warmups {
        let _ = run_volume_crypto_symmetric(1, blocks_per_worker);
        let _ = run_volume_crypto_symmetric(2, blocks_per_worker);
    }

    let mut mib_1w = Vec::with_capacity(repeats);
    let mut ms_1w = Vec::with_capacity(repeats);
    let mut mib_2w_all = Vec::with_capacity(repeats);
    let mut ms_2w_all = Vec::with_capacity(repeats);
    let mut mib_2w_ovl = Vec::with_capacity(repeats);
    let mut ms_2w_ovl = Vec::with_capacity(repeats);
    let mut overlapping_samples = 0usize;

    for _ in 0..repeats {
        let r1 = run_volume_crypto_symmetric(1, blocks_per_worker);
        assert_eq!(r1.ready_count, 1);
        let t1_mib = (r1.total_bytes as f64 / (1024.0 * 1024.0)) / (r1.elapsed_ms / 1e3);
        mib_1w.push(t1_mib);
        ms_1w.push(r1.elapsed_ms);

        let r2 = run_volume_crypto_symmetric(2, blocks_per_worker);
        assert_eq!(r2.ready_count, 2);
        assert_eq!(r2.total_bytes, 2 * r1.total_bytes);
        let t2_mib = (r2.total_bytes as f64 / (1024.0 * 1024.0)) / (r2.elapsed_ms / 1e3);
        mib_2w_all.push(t2_mib);
        ms_2w_all.push(r2.elapsed_ms);
        if r2.overlap_ns > 0 {
            overlapping_samples += 1;
            mib_2w_ovl.push(t2_mib);
            ms_2w_ovl.push(r2.elapsed_ms);
        }
    }

    let (med_mib_1w, min_mib_1w) = median_min(&mut mib_1w);
    let (med_ms_1w, p95_ms_1w) = median_p95(&mut ms_1w);
    let us_blk_1w = (med_ms_1w * 1e3) / blocks_per_worker as f64;

    // Scaling mode computes 2-worker scaling strictly from genuinely overlapping
    // samples (`overlap_ns > 0`), and reports N/A if fewer than half overlap.
    // Ordinary debug CI (`!full`) avoids single-CPU (`taskset -c 0`) flakes.
    let (use_mib_2w, use_ms_2w, scaling_label) = if full {
        if overlapping_samples * 2 >= repeats {
            let (m_mib, min_mib) = median_min(&mut mib_2w_ovl);
            let (m_ms, p_ms) = median_p95(&mut ms_2w_ovl);
            (
                (m_mib, min_mib),
                (m_ms, p_ms),
                format!("{:.2}x", m_mib / med_mib_1w),
            )
        } else {
            let (m_mib, min_mib) = median_min(&mut mib_2w_all);
            let (m_ms, p_ms) = median_p95(&mut ms_2w_all);
            (
                (m_mib, min_mib),
                (m_ms, p_ms),
                "N/A (insufficient overlapping pairs)".to_string(),
            )
        }
    } else {
        let (m_mib, min_mib) = median_min(&mut mib_2w_all);
        let (m_ms, p_ms) = median_p95(&mut ms_2w_all);
        (
            (m_mib, min_mib),
            (m_ms, p_ms),
            if overlapping_samples * 2 >= repeats {
                format!("{:.2}x", m_mib / med_mib_1w)
            } else {
                "N/A (insufficient overlapping pairs)".to_string()
            },
        )
    };
    let us_blk_2w = (use_ms_2w.0 * 1e3) / (2 * blocks_per_worker) as f64;

    println!(
        "=== IT09a Row 5: VolumeCrypto XTS-AES-256 cipher-only (dual_check={}, NOT NVMe I/O) ===",
        volume_crypto::dual_check_enabled()
    );
    println!(
        "samples={repeats} (warmup={warmups}) blocks_per_worker={blocks_per_worker} (4 KiB/blk, chunk=16, ready->t0->go) \
         overlapping_2w={overlapping_samples}/{repeats} \
         1w: med={med_mib_1w:.2} min={min_mib_1w:.2} MiB/s ({us_blk_1w:.2} us/blk, med={med_ms_1w:.2} p95={p95_ms_1w:.2} ms) | \
         2w: med={:.2} min={:.2} MiB/s ({us_blk_2w:.2} us/blk, med={:.2} p95={:.2} ms) | \
         scaling={scaling_label}",
        use_mib_2w.0, use_mib_2w.1, use_ms_2w.0, use_ms_2w.1
    );
}

// ============================================================================
// Row 7 — Sub-Minute Agent Checkpoint (SnapFS TXG + CK10 S3 TLS 1.3 + Pin)
// ============================================================================

const CK_CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
const CK_SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
const CK_CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const CK_SERVER_IP: [u8; 4] = [192, 0, 2, 1];
const CK_SERVER_PORT: u16 = 443;
const CK_NOW_UNIX: u64 = 1_781_481_600;
const CK_MIN_UNIX: u64 = 1_767_225_600;
const CK_S3_HOST: &str = "s3.us-east-1.internal";
const CK_S3_BUCKET: &str = "skyuos-it09a-ckpt";
const CK_S3_REGION: &str = "us-east-1";
const CK_S3_ACCESS: &str = "AKIAIOSFODNN7EXAMPLE";
const CK_S3_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const CK_SEED_BASE: [u8; 32] = [
    0x41, 0x52, 0x63, 0x74, 0x85, 0x96, 0xa7, 0xb8, 0xc9, 0xda, 0xeb, 0xfc, 0x0d, 0x1e, 0x2f, 0x30,
    0x55, 0xaa, 0x33, 0xcc, 0x77, 0x11, 0x99, 0xee, 0x22, 0x44, 0x66, 0x88, 0xca, 0xfe, 0xba, 0xbe,
];

fn ck_seed(tag: u8) -> [u8; 32] {
    let mut s = CK_SEED_BASE;
    s[0] ^= tag;
    s[31] ^= tag.wrapping_mul(41).wrapping_add(3);
    s
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}
fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}
fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}
fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}
fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}
fn der_int(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = raw[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}
fn der_bit_string(unused: u8, bits: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bits.len());
    body.push(unused);
    body.extend_from_slice(bits);
    der_tlv(0x03, &body)
}
fn der_utctime(year: u16, month: u8, day: u8) -> Vec<u8> {
    der_tlv(
        0x17,
        format!("{:02}{month:02}{day:02}000000Z", year % 100).as_bytes(),
    )
}
fn der_cn(cn: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn.as_bytes()),
    ])])])
}
fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid)];
    if critical {
        fields.push(der_tlv(0x01, &[0xff]));
    }
    fields.push(der_tlv(0x04, value));
    der_seq(&fields)
}

struct EdCertBundle {
    ca_cert: CertificateDer<'static>,
    leaf_cert: CertificateDer<'static>,
    leaf_key: Ed25519DalekSigningKey,
}

fn build_ed_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_sk: &Ed25519DalekSigningKey,
    issuer_sk: &Ed25519DalekSigningKey,
    is_ca: bool,
    san_dns: &[&str],
) -> CertificateDer<'static> {
    let alg = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let bc = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    let ku = if is_ca {
        der_bit_string(1, &[0x06])
    } else {
        der_bit_string(7, &[0x80])
    };
    let mut exts = vec![
        der_ext(&[0x55, 0x1d, 0x13], true, &bc),
        der_ext(&[0x55, 0x1d, 0x0f], true, &ku),
    ];
    if !is_ca {
        let eku = der_seq(&[der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
        exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &eku));
        let names: Vec<Vec<u8>> = san_dns
            .iter()
            .map(|d| der_tlv(0x82, d.as_bytes()))
            .collect();
        exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &der_seq(&names)));
    }
    let spki = Ed25519SigningKey::from_bytes(subject_sk.to_bytes())
        .spki_der()
        .as_ref()
        .to_vec();
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_int(2)),
        der_int(serial),
        alg.clone(),
        der_cn(issuer_cn),
        der_seq(&[der_utctime(2026, 1, 1), der_utctime(2027, 1, 1)]),
        der_cn(subject_cn),
        spki,
        der_tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig = issuer_sk.sign(&tbs).to_bytes();
    CertificateDer::from(der_seq(&[tbs, alg, der_bit_string(0, &sig)]))
}

fn make_s3_cert_bundle() -> EdCertBundle {
    let ca_key = Ed25519DalekSigningKey::from_bytes(&ck_seed(50));
    let leaf_key = Ed25519DalekSigningKey::from_bytes(&ck_seed(51));
    let ca_cert = build_ed_cert(1, "IT09a S3 CA", "IT09a S3 CA", &ca_key, &ca_key, true, &[]);
    let leaf_cert = build_ed_cert(
        2,
        "IT09a S3 CA",
        CK_S3_HOST,
        &leaf_key,
        &ca_key,
        false,
        &[CK_S3_HOST],
    );
    EdCertBundle {
        ca_cert,
        leaf_cert,
        leaf_key,
    }
}

struct LoopbackTransport {
    tx_to_server: VecDeque<Vec<u8>>,
    rx_from_server: VecDeque<Vec<u8>>,
}
impl P0NetTransport for LoopbackTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError> {
        self.tx_to_server.push_back(frame.to_vec());
        Ok(true)
    }
    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError> {
        Ok(self.rx_from_server.pop_front())
    }
}

struct MemEthDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct MemRx(Vec<u8>);
impl RxToken for MemRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
struct MemTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for MemTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}
impl Device for MemEthDevice {
    type RxToken<'a> = MemRx;
    type TxToken<'a> = MemTx<'a>;
    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((MemRx(frame), MemTx(&mut self.tx)))
    }
    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

struct ParsedHttpReq {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
impl ParsedHttpReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn query_param(&self, name: &str) -> Option<&str> {
        if self.query.is_empty() {
            return None;
        }
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return Some(v);
                }
            } else if pair == name {
                return Some("");
            }
        }
        None
    }
}

fn try_parse_http_request(buf: &[u8]) -> Option<ParsedHttpReq> {
    let hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_text = std::str::from_utf8(&buf[..hdr_end]).ok()?;
    let mut lines = hdr_text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let _version = parts.next()?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let lower = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if lower == "content-length" {
            content_length = val.parse().ok()?;
        }
        headers.push((lower, val));
    }
    let body_start = hdr_end + 4;
    if buf.len() < body_start + content_length {
        return None;
    }
    Some(ParsedHttpReq {
        method,
        path,
        query,
        headers,
        body: buf[body_start..body_start + content_length].to_vec(),
    })
}

fn build_http_resp(status: u16, reason: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    for &(k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_cl && status != 204 {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

struct StoredS3Obj {
    data: Vec<u8>,
    blake3_hex: Option<String>,
    checksum_sha256: Option<String>,
    etag: String,
}
#[derive(Default)]
struct MultipartS3 {
    blake3_hex: Option<String>,
    parts: BTreeMap<usize, (String, Vec<u8>, [u8; 32])>,
}
#[derive(Default)]
struct S3MockState {
    objects: BTreeMap<String, StoredS3Obj>,
    multiparts: BTreeMap<String, MultipartS3>,
    next_upload: u64,
    put_count: usize,
    multipart_initiates: usize,
    multipart_parts: usize,
    multipart_completes: usize,
    get_count: usize,
    head_count: usize,
    sigv4_verified: usize,
    bytes_uploaded: usize,
}

fn verify_sigv4(req: &ParsedHttpReq) -> bool {
    let (Some(auth), Some(amz_date), Some(payload_hash)) = (
        req.header("authorization"),
        req.header("x-amz-date"),
        req.header("x-amz-content-sha256"),
    ) else {
        return false;
    };
    if payload_hash != hex_encode(&Sha256::digest(&req.body)) {
        return false;
    }
    let Some(sh_start) = auth.find("SignedHeaders=") else {
        return false;
    };
    let sh_rest = &auth[sh_start + "SignedHeaders=".len()..];
    let Some(sh_end) = sh_rest.find(',') else {
        return false;
    };
    let mut hdrs = Vec::new();
    for name in sh_rest[..sh_end].split(';') {
        let Some(val) = req.header(name) else {
            return false;
        };
        hdrs.push((name, val));
    }
    let creds = AwsCredentials::new(CK_S3_ACCESS, CK_S3_SECRET).unwrap();
    let sig = sign_aws_sigv4(
        &creds,
        &SigV4Request {
            method: &req.method,
            canonical_uri: &req.path,
            canonical_query: &req.query,
            headers: &hdrs,
            payload_sha256_hex: payload_hash,
            amz_date,
            date_stamp: &amz_date[..8],
            region: CK_S3_REGION,
            service: "s3",
        },
    )
    .unwrap();
    auth == sig.authorization_header
}

fn handle_s3_req(state: &Arc<Mutex<S3MockState>>, req: ParsedHttpReq) -> Vec<u8> {
    let mut st = state.lock().unwrap();
    if !verify_sigv4(&req) {
        return build_http_resp(
            403,
            "Forbidden",
            &[("Content-Type", "application/xml")],
            b"<Error><Code>SignatureDoesNotMatch</Code></Error>",
        );
    }
    st.sigv4_verified += 1;
    let prefix = format!("/{CK_S3_BUCKET}/");
    let Some(key) = req.path.strip_prefix(&prefix).map(String::from) else {
        return build_http_resp(404, "Not Found", &[], b"");
    };
    match req.method.as_str() {
        "POST" if req.query_param("uploads").is_some() => {
            st.multipart_initiates += 1;
            st.next_upload += 1;
            let upload_id = format!("up-{}", st.next_upload);
            st.multiparts.insert(
                upload_id.clone(),
                MultipartS3 {
                    blake3_hex: req.header("x-amz-meta-skyuos-blake3").map(String::from),
                    parts: BTreeMap::new(),
                },
            );
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
            );
            build_http_resp(
                200,
                "OK",
                &[("Content-Type", "application/xml")],
                xml.as_bytes(),
            )
        }
        "PUT" if req.query_param("uploadId").is_some() => {
            st.multipart_parts += 1;
            let upload_id = req.query_param("uploadId").unwrap().to_string();
            let part_num: usize = req.query_param("partNumber").unwrap().parse().unwrap();
            let sha_digest = Sha256::digest(&req.body);
            let mut sha_raw = [0u8; 32];
            sha_raw.copy_from_slice(&sha_digest);
            let sha_b64 = base64_encode(&sha_raw);
            let etag = format!("\"etag-{part_num}\"");
            st.bytes_uploaded += req.body.len();
            if let Some(mp) = st.multiparts.get_mut(&upload_id) {
                mp.parts.insert(part_num, (etag.clone(), req.body, sha_raw));
            } else {
                return build_http_resp(404, "Not Found", &[], b"");
            }
            build_http_resp(
                200,
                "OK",
                &[("ETag", &etag), ("x-amz-checksum-sha256", &sha_b64)],
                b"",
            )
        }
        "POST" if req.query_param("uploadId").is_some() => {
            st.multipart_completes += 1;
            let upload_id = req.query_param("uploadId").unwrap().to_string();
            let Some(mp) = st.multiparts.remove(&upload_id) else {
                return build_http_resp(404, "Not Found", &[], b"");
            };
            let mut combined = Vec::new();
            let mut hasher = Sha256::new();
            for (_etag, data, sha_raw) in mp.parts.values() {
                combined.extend_from_slice(data);
                hasher.update(sha_raw);
            }
            let composite = format!("{}-{}", base64_encode(&hasher.finalize()), mp.parts.len());
            let etag = format!("\"{}\"", &hex_encode(&Sha256::digest(&combined))[..16]);
            st.objects.insert(
                key,
                StoredS3Obj {
                    data: combined,
                    blake3_hex: mp.blake3_hex,
                    checksum_sha256: Some(composite.clone()),
                    etag: etag.clone(),
                },
            );
            let xml = format!(
                "<CompleteMultipartUploadResult><ChecksumSHA256>{composite}</ChecksumSHA256><ETag>{etag}</ETag></CompleteMultipartUploadResult>"
            );
            build_http_resp(
                200,
                "OK",
                &[
                    ("Content-Type", "application/xml"),
                    ("x-amz-checksum-sha256", &composite),
                    ("ETag", &etag),
                ],
                xml.as_bytes(),
            )
        }
        "PUT" => {
            st.put_count += 1;
            let sha_b64 = base64_encode(&Sha256::digest(&req.body));
            let etag = format!("\"{}\"", &hex_encode(&Sha256::digest(&req.body))[..16]);
            let b3 = req.header("x-amz-meta-skyuos-blake3").map(String::from);
            st.bytes_uploaded += req.body.len();
            st.objects.insert(
                key,
                StoredS3Obj {
                    data: req.body,
                    blake3_hex: b3.clone(),
                    checksum_sha256: Some(sha_b64.clone()),
                    etag: etag.clone(),
                },
            );
            let mut hdrs = vec![
                ("ETag", etag.as_str()),
                ("x-amz-checksum-sha256", sha_b64.as_str()),
            ];
            if let Some(ref b) = b3 {
                hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
            }
            build_http_resp(200, "OK", &hdrs, b"")
        }
        "GET" => {
            st.get_count += 1;
            let Some(obj) = st.objects.get(&key) else {
                return build_http_resp(404, "Not Found", &[], b"");
            };
            let mut hdrs = vec![("ETag", obj.etag.as_str())];
            if let Some(ref b) = obj.blake3_hex {
                hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
            }
            if req.header("x-amz-checksum-mode") == Some("ENABLED") {
                if let Some(ref s) = obj.checksum_sha256 {
                    hdrs.push(("x-amz-checksum-sha256", s.as_str()));
                }
            }
            build_http_resp(200, "OK", &hdrs, &obj.data)
        }
        "HEAD" => {
            st.head_count += 1;
            let Some(obj) = st.objects.get(&key) else {
                return build_http_resp(404, "Not Found", &[], b"");
            };
            let cl = obj.data.len().to_string();
            let mut hdrs = vec![("Content-Length", cl.as_str()), ("ETag", obj.etag.as_str())];
            if let Some(ref b) = obj.blake3_hex {
                hdrs.push(("x-amz-meta-skyuos-blake3", b.as_str()));
            }
            if req.header("x-amz-checksum-mode") == Some("ENABLED") {
                if let Some(ref s) = obj.checksum_sha256 {
                    hdrs.push(("x-amz-checksum-sha256", s.as_str()));
                }
            }
            build_http_resp(200, "OK", &hdrs, b"")
        }
        _ => build_http_resp(405, "Method Not Allowed", &[], b""),
    }
}

struct TlsS3Server {
    device: MemEthDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    server_cfg: Arc<ServerConfig>,
    conn: Option<UnbufferedServerConnection>,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    rx_plaintext: Vec<u8>,
    tx_plaintext: VecDeque<u8>,
    tcp_was_established: bool,
    responded: bool,
    sent_close_notify: bool,
    state: Arc<Mutex<S3MockState>>,
}

impl TlsS3Server {
    fn new(bundle: &EdCertBundle, state: Arc<Mutex<S3MockState>>) -> Self {
        let seed = ck_seed(151);
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![TLS13_AES_128_GCM_SHA256],
            kx_groups: seeded_crypto_provider(&seed).unwrap().kx_groups.clone(),
            signature_verification_algorithms: SUPPORTED_SIG_ALGS,
            secure_random: &partition0_io::P0_SECURE_RANDOM,
            key_provider: partition0_io::P0_KEY_PROVIDER,
        });
        let time_provider = Arc::new(P0TimeProvider::from_unix_secs(CK_NOW_UNIX));
        let cert_key = CertifiedKey::new(
            vec![bundle.leaf_cert.clone()],
            Arc::new(Ed25519SigningKey::from_bytes(bundle.leaf_key.to_bytes())),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder_with_details(provider, time_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert_key))),
        );
        let mut device = MemEthDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(CK_SERVER_MAC)));
        icfg.random_seed = 0x1234_5678_9abc_def0;
        let mut iface = Interface::new(icfg, &mut device, SmolInstant::from_micros(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(SmolIpv4Cidr::new(
                    Ipv4Address::from_octets(CK_SERVER_IP),
                    24,
                )))
                .unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
        );
        sock.listen(CK_SERVER_PORT).unwrap();
        let tcp_handle = sockets.add(sock);
        let conn = UnbufferedServerConnection::new(server_cfg.clone()).unwrap();
        Self {
            device,
            iface,
            sockets,
            tcp_handle,
            server_cfg,
            conn: Some(conn),
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            rx_plaintext: Vec::new(),
            tx_plaintext: VecDeque::new(),
            tcp_was_established: false,
            responded: false,
            sent_close_notify: false,
            state,
        }
    }

    fn reset(&mut self) {
        self.incoming_tls.clear();
        self.outgoing_tls.clear();
        self.rx_plaintext.clear();
        self.tx_plaintext.clear();
        self.tcp_was_established = false;
        self.responded = false;
        self.sent_close_notify = false;
        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        sock.abort();
        sock.listen(CK_SERVER_PORT).unwrap();
        self.conn = Some(UnbufferedServerConnection::new(self.server_cfg.clone()).unwrap());
    }

    fn poll(&mut self, now_ns: u64) {
        let instant = SmolInstant::from_micros((now_ns / 1_000) as i64);
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);
        let st = self.sockets.get_mut::<TcpSocket>(self.tcp_handle).state();
        if matches!(
            st,
            tcp::State::Established | tcp::State::CloseWait | tcp::State::FinWait1
        ) {
            self.tcp_was_established = true;
        }
        if self.tcp_was_established && matches!(st, tcp::State::Closed | tcp::State::TimeWait) {
            self.reset();
            let _ = self
                .iface
                .poll(instant, &mut self.device, &mut self.sockets);
            return;
        }
        let sock = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if sock.can_recv() {
            let mut tmp = vec![0u8; 32 * 1024];
            if let Ok(n) = sock.recv_slice(&mut tmp) {
                self.incoming_tls.extend_from_slice(&tmp[..n]);
            }
        }
        if let Some(conn) = self.conn.as_mut() {
            for _ in 0..64 {
                let status = conn.process_tls_records(&mut self.incoming_tls[..]);
                let mut discard = status.discard;
                let mut keep = false;
                match status.state {
                    Ok(ConnectionState::ReadTraffic(mut rt)) => {
                        while let Some(Ok(rec)) = rt.next_record() {
                            discard += rec.discard;
                            self.rx_plaintext.extend_from_slice(rec.payload);
                            keep = true;
                        }
                        if !self.responded {
                            if let Some(req) = try_parse_http_request(&self.rx_plaintext) {
                                let resp = handle_s3_req(&self.state, req);
                                self.tx_plaintext.extend(resp);
                                self.responded = true;
                                keep = true;
                            }
                        }
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        let mut scratch = vec![0u8; 32 * 1024];
                        if let Ok(n) = enc.encode(&mut scratch) {
                            self.outgoing_tls.extend_from_slice(&scratch[..n]);
                            keep = true;
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(tx)) => {
                        tx.done();
                        keep = true;
                    }
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        if !self.tx_plaintext.is_empty() && self.outgoing_tls.len() < 32 * 1024 {
                            let n = self.tx_plaintext.len().min(16_384);
                            let chunk: Vec<u8> = self.tx_plaintext.drain(..n).collect();
                            let mut scratch = vec![0u8; n + 256];
                            if let Ok(enc_n) = wt.encrypt(&chunk, &mut scratch) {
                                self.outgoing_tls.extend_from_slice(&scratch[..enc_n]);
                                keep = !self.tx_plaintext.is_empty();
                            }
                        }
                        if self.tx_plaintext.is_empty() && self.responded && !self.sent_close_notify
                        {
                            let mut scratch = vec![0u8; 128];
                            if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                                self.outgoing_tls.extend_from_slice(&scratch[..n]);
                                self.sent_close_notify = true;
                            }
                        }
                    }
                    _ => {}
                }
                if discard > 0 {
                    let d = discard.min(self.incoming_tls.len());
                    self.incoming_tls.drain(..d);
                }
                if !keep {
                    break;
                }
            }
        }
        if !self.outgoing_tls.is_empty() && sock.can_send() {
            if let Ok(n) = sock.send_slice(&self.outgoing_tls) {
                self.outgoing_tls.drain(..n);
            }
        }
        if self.sent_close_notify && self.outgoing_tls.is_empty() && self.tx_plaintext.is_empty() {
            sock.close();
        }
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);
    }
}

struct LoopbackS3Driver {
    server: TlsS3Server,
    now_ns: u64,
}
impl ClientDriver<LoopbackTransport> for LoopbackS3Driver {
    fn now_ns(&mut self) -> u64 {
        self.now_ns += 5_000_000;
        self.now_ns
    }
    fn now_unix_secs(&mut self) -> u64 {
        CK_NOW_UNIX
    }
    fn step(&mut self, endpoint: &mut P0NetEndpoint<LoopbackTransport>, now_ns: u64, _unix: u64) {
        while let Some(frame) = endpoint.transport_mut().tx_to_server.pop_front() {
            self.server.device.rx.push_back(frame);
        }
        self.server.poll(now_ns);
        while let Some(frame) = self.server.device.tx.pop_front() {
            endpoint.transport_mut().rx_from_server.push_back(frame);
        }
    }
}

struct BenchRng(u64);
impl EntropySource for BenchRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), partition0_io::IdentityError> {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
        Ok(())
    }
}

struct MemIo(Vec<u8>);
impl MemIo {
    fn new(total_blocks: u64) -> Self {
        Self(vec![0u8; (total_blocks as usize) * BLOCK_SIZE])
    }
}
impl BlockIo for MemIo {
    fn num_blocks(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }
    fn read_blocks(&mut self, start: BlockId, out: &mut [u8]) -> Result<(), BlockIoError> {
        let off = (start.0 as usize) * BLOCK_SIZE;
        out.copy_from_slice(&self.0[off..off + out.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, start: BlockId, data: &[u8]) -> Result<(), BlockIoError> {
        let off = (start.0 as usize) * BLOCK_SIZE;
        self.0[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
    let off = snap_ctrl_g2p_slot_offset(slot_idx);
    arena.write_bytes(off, &ack.encode().unwrap()).unwrap();
    off as u32
}

fn fill_incompressible(buf: &mut [u8], mut seed: u64) {
    for b in buf {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *b = (seed >> 32) as u8;
    }
}

struct Row7Sample {
    full_pause_ms: f64,
    full_upload_ms: f64,
    full_pin_tick_ms: f64,
    full_enq_tick_confirm_ms: f64,
    inc_pause_ms: f64,
    inc_upload_ms: f64,
    inc_pin_tick_ms: f64,
    inc_enq_tick_confirm_ms: f64,
    pin64_tick_ms: f64,
    full_bytes_uploaded: usize,
    inc_bytes_uploaded: usize,
    puts: usize,
    multipart_init: usize,
    multipart_parts: usize,
    multipart_complete: usize,
    gets: usize,
    heads: usize,
    sigv4_verified: usize,
    total_bytes_uploaded: usize,
    multipart_threshold: usize,
    multipart_part_size: usize,
}

fn run_row7_once(
    bundle: &EdCertBundle,
    full_payload_bytes: usize,
    inc_payload_bytes: usize,
) -> Row7Sample {
    let s3_state = Arc::new(Mutex::new(S3MockState::default()));
    let server = TlsS3Server::new(bundle, Arc::clone(&s3_state));
    let mut roots = RootCertStore::empty();
    roots.add(bundle.ca_cert.clone()).unwrap();
    let seed = ck_seed(55);
    let net_cfg = P0NetConfig::new(CK_CLIENT_MAC, CK_CLIENT_IP, 24, CK_SERVER_IP, seed)
        .unwrap()
        .with_min_unix_secs(CK_MIN_UNIX)
        .with_plaintext_buffers(256 * 1024, 256 * 1024)
        .unwrap()
        .with_tcp_buffers(256 * 1024, 256 * 1024)
        .unwrap();
    let ep = P0NetEndpoint::new(
        net_cfg,
        LoopbackTransport {
            tx_to_server: VecDeque::new(),
            rx_from_server: VecDeque::new(),
        },
    )
    .unwrap();
    let tls_cfg = P0TlsConfig::new(roots, seeded_crypto_provider(&seed).unwrap()).unwrap();
    let creds = AwsCredentials::new(CK_S3_ACCESS, CK_S3_SECRET).unwrap();
    // Production default S3Config (5 MiB multipart threshold & 5 MiB part size,
    // allow_non_standard_part_sizes = false).
    let mut s3_cfg = S3Config::new(
        CK_S3_HOST,
        CK_SERVER_IP,
        CK_S3_BUCKET,
        CK_S3_REGION,
        creds,
        CK_MIN_UNIX,
    )
    .unwrap();
    s3_cfg.max_retries = 2;
    let multipart_threshold = s3_cfg.multipart_threshold;
    let multipart_part_size = s3_cfg.multipart_part_size;
    assert_eq!(
        multipart_threshold,
        partition0_io::DEFAULT_S3_MULTIPART_THRESHOLD
    );
    assert_eq!(multipart_part_size, partition0_io::DEFAULT_S3_PART_SIZE);
    assert!(!s3_cfg.allow_non_standard_part_sizes);

    let mut s3_store =
        S3ObjectStore::new(s3_cfg, ep, tls_cfg, LoopbackS3Driver { server, now_ns: 0 }).unwrap();

    // Shared SnapFS (RAM disk with no-op flush) + Streamer + Publisher + MockCoordinator.
    let layout = PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 256 + 32, DEFAULT_LOG_BLOCKS).unwrap();
    let tenant = TenantId::new("tenant-it09a").unwrap();
    let prefix = "ckpt/it09a";
    let dek = [0x77u8; PACKFILE_DEK_LEN];
    let mut rng = BenchRng(0xDEAD_BEEF_CAFE_BABE);
    let lineage = [0x42u8; 16];

    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x11; 32],
        128,
        1_000,
        false,
    )
    .unwrap();
    let attrs = CreateAttrs {
        mode: 0o100_644,
        uid: 0,
        gid: 0,
        now_ns: 2_000,
    };
    let h = fs.create(fs.root(), b"state.bin", attrs).unwrap();
    let mut payload = vec![0u8; full_payload_bytes];
    fill_incompressible(&mut payload, 0x9E37_79B9_7F4A_7C15);
    fs.write(h, 0, &payload, 2_500).unwrap();
    let _ = fs.fsync(h, 3_000).unwrap();

    let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).unwrap();
    let mut step = CheckpointStep::for_pool(lineage, fs.pool_mut(), false);
    let mut streamer = CheckpointStreamer::new();
    let mut stream_cfg =
        AgentStreamConfig::new(AgentId(1), tenant.clone(), lineage, layout, prefix).unwrap();
    stream_cfg.extent_target_bytes = 4096;
    streamer.register_agent(stream_cfg).unwrap();

    let mut publisher = CheckpointPublisher::with_config(PublisherConfig::default()).unwrap();
    publisher
        .register_tenant(tenant.clone(), prefix, dek)
        .unwrap();

    let mut coord = MockCoordinator::new();
    let inst_key = InstanceKey::new(&[0x33; 32]).unwrap();
    let session = CoordinatorSession::new(inst_key);
    coord.seed_lineage(lineage, None, 1, inst_key).unwrap();
    let mut batcher = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();

    // --- 7a: Single-agent FULL checkpoint (64 KiB incompressible) ---
    let t_pause_full = WallInstant::now();
    let CheckpointAck::Committed { ack: ack_full, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 4_000, true)
        .unwrap()
    else {
        panic!("expected committed full ack");
    };
    let off_full = write_g2p_ack(frame.agent_arena(1).unwrap(), 0, &ack_full);
    let full_pause_ms = t_pause_full.elapsed().as_secs_f64() * 1e3;

    let bytes_before_full = s3_state.lock().unwrap().bytes_uploaded;
    let t_upload_full = WallInstant::now();
    let arena = frame.agent_arena(1).unwrap().clone();
    let mut inj = P0FrameEventInjector(&mut frame);
    let staged_full = streamer
        .stream_checkpoint_from_notice(
            AgentId(1),
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off_full,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut inj,
        )
        .unwrap()
        .unwrap();
    let meta_full = PublishMetadata::new(0, 1, prefix).unwrap();
    let pub_full = publisher
        .publish_staged(&mut s3_store, &staged_full, &meta_full)
        .unwrap();
    let full_upload_ms = t_upload_full.elapsed().as_secs_f64() * 1e3;
    let full_bytes_uploaded = s3_state.lock().unwrap().bytes_uploaded - bytes_before_full;

    // Split pin stages cleanly: tick-only vs enqueue+tick+confirm.
    let t_enq_full = WallInstant::now();
    batcher.enqueue(&pub_full).unwrap();
    let t_tick_full = WallInstant::now();
    let tick_full = batcher.tick(&mut coord, &session, 100);
    let full_pin_tick_ms = t_tick_full.elapsed().as_secs_f64() * 1e3;
    assert!(tick_full.rpc_error.is_none(), "{:?}", tick_full.rpc_error);
    assert_eq!(tick_full.confirmed.len(), 1);
    streamer
        .confirm_staged_pin(&staged_full, pub_full.manifest_id)
        .unwrap();
    let full_enq_tick_confirm_ms = t_enq_full.elapsed().as_secs_f64() * 1e3;

    // Verify S3 GET/HEAD integrity headers through live TLS 1.3 SigV4.
    let manifest_key = pub_full.manifest_ref.key.clone();
    let head = s3_store.head_object(&manifest_key).unwrap();
    assert_eq!(head.len, pub_full.manifest_ref.len);
    let got = s3_store.get_object(&manifest_key).unwrap();
    assert!(!got.is_empty());

    // --- 7b: Single-agent INCREMENTAL checkpoint (incompressible 8 KiB delta) ---
    let mut delta = vec![0u8; inc_payload_bytes];
    fill_incompressible(&mut delta, 0xD1B5_4A32_D192_ED03);
    fs.write(h, 0, &delta, 5_000).unwrap();
    let _ = fs.fsync(h, 5_500).unwrap();

    let t_pause_inc = WallInstant::now();
    let CheckpointAck::Committed { ack: ack_inc, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 6_000, true)
        .unwrap()
    else {
        panic!("expected committed inc ack");
    };
    let off_inc = write_g2p_ack(frame.agent_arena(1).unwrap(), 1, &ack_inc);
    let inc_pause_ms = t_pause_inc.elapsed().as_secs_f64() * 1e3;

    let bytes_before_inc = s3_state.lock().unwrap().bytes_uploaded;
    let t_upload_inc = WallInstant::now();
    let mut inj2 = P0FrameEventInjector(&mut frame);
    let staged_inc = streamer
        .stream_checkpoint_from_notice(
            AgentId(1),
            &SnapCommitAckNotice {
                partition_id: 1,
                reserved: 0,
                ack_dma_off: off_inc,
            },
            &arena,
            BlockIoReader(fs.io_mut()),
            &dek,
            &mut rng,
            &mut inj2,
        )
        .unwrap()
        .unwrap();
    assert!(
        staged_inc.base.is_some(),
        "second checkpoint must use incremental base"
    );
    let meta_inc = PublishMetadata::new(1, 1, prefix).unwrap();
    let pub_inc = publisher
        .publish_staged(&mut s3_store, &staged_inc, &meta_inc)
        .unwrap();
    let inc_upload_ms = t_upload_inc.elapsed().as_secs_f64() * 1e3;
    let inc_bytes_uploaded = s3_state.lock().unwrap().bytes_uploaded - bytes_before_inc;
    assert!(
        inc_bytes_uploaded >= inc_payload_bytes,
        "incompressible incremental upload ({inc_bytes_uploaded}B) must carry full {inc_payload_bytes}B delta"
    );

    let t_enq_inc = WallInstant::now();
    batcher.enqueue(&pub_inc).unwrap();
    let t_tick_inc = WallInstant::now();
    let tick_inc = batcher.tick(&mut coord, &session, 200);
    let inc_pin_tick_ms = t_tick_inc.elapsed().as_secs_f64() * 1e3;
    assert!(tick_inc.rpc_error.is_none(), "{:?}", tick_inc.rpc_error);
    assert_eq!(tick_inc.confirmed.len(), 1);
    streamer
        .confirm_staged_pin(&staged_inc, pub_inc.manifest_id)
        .unwrap();
    let inc_enq_tick_confirm_ms = t_enq_inc.elapsed().as_secs_f64() * 1e3;

    // --- 7c: 64-agent batched PinRoots tick-only round (MockCoordinator) ---
    let mut coord64 = MockCoordinator::new();
    let mut batcher64 = PinBatcher::with_config(PinBatcherConfig::default()).unwrap();
    for i in 1..=64u16 {
        let mut lin = [0u8; 16];
        lin[0..2].copy_from_slice(&i.to_le_bytes());
        lin[15] = 0x99;
        coord64.seed_lineage(lin, None, 1, inst_key).unwrap();
        let mut manifest = pub_full.manifest.clone();
        manifest.lineage_id = lin;
        manifest.seq = 0;
        manifest.writer_epoch = 1;
        manifest.sender_txg = 1;
        manifest.root_phys_blake3 = [i as u8; 16];
        manifest.root_logical_blake3 = [i as u8; 16];
        manifest.base = None;
        let (encoded, mid) = manifest.encode_with_id().unwrap();
        let mut manifest_ref = pub_full.manifest_ref.clone();
        manifest_ref.len = encoded.len() as u64;
        manifest_ref.blake3_256 = *mid.as_bytes();
        let synthetic = PublishedCheckpoint {
            agent_id: AgentId(i),
            tenant_id: tenant.clone(),
            lineage_id: lin,
            seq: 0,
            writer_epoch: 1,
            local_txg: snapfs_core::Txg(1),
            root_bp: BlkPtr::hole(),
            root_phys_blake3: [i as u8; 16],
            root_logical_blake3: [i as u8; 16],
            base: None,
            manifest_id: mid,
            manifest_ref,
            manifest,
            index_ref: pub_full.index_ref.clone(),
            pack_refs: pub_full.pack_refs.clone(),
            epoch: 0,
            base_gen: 0,
            hold_id: u64::from(i),
            release_posted: true,
        };
        batcher64.enqueue(&synthetic).unwrap();
    }
    let t_pin64 = WallInstant::now();
    let tick64 = batcher64.tick(&mut coord64, &session, 300);
    let pin64_tick_ms = t_pin64.elapsed().as_secs_f64() * 1e3;
    assert!(tick64.rpc_error.is_none(), "{:?}", tick64.rpc_error);
    assert_eq!(tick64.confirmed.len(), 64);

    let s3_stats = s3_state.lock().unwrap();
    assert_eq!(pub_full.manifest.seq, 0);
    assert_eq!(pub_inc.manifest.seq, 1);
    assert_eq!(pub_full.pack_refs.len(), 1);
    assert_eq!(pub_inc.pack_refs.len(), 1);
    assert_eq!(s3_stats.put_count, 6);
    assert_eq!(s3_stats.multipart_initiates, 0);
    assert_eq!(s3_stats.multipart_parts, 0);
    assert_eq!(s3_stats.multipart_completes, 0);
    assert_eq!(s3_stats.get_count, 1);
    assert_eq!(s3_stats.head_count, 7);
    assert_eq!(s3_stats.sigv4_verified, 14);
    assert_eq!(
        s3_stats.bytes_uploaded,
        full_bytes_uploaded + inc_bytes_uploaded
    );
    if full_payload_bytes == 64 * 1024 && inc_payload_bytes == 8 * 1024 {
        // IT06b (PR #167) switched CheckpointStreamer to target-only
        // `send_incremental_from_base_record_with_next_gen`, emitting one extra
        // `StreamRecord::Object` (+64 B raw, +59 B zstd-compressed: 9,411 -> 9,470).
        assert_eq!(full_bytes_uploaded, 68_677);
        assert_eq!(inc_bytes_uploaded, 9_470);
        assert_eq!(s3_stats.bytes_uploaded, 78_147);
    }

    Row7Sample {
        full_pause_ms,
        full_upload_ms,
        full_pin_tick_ms,
        full_enq_tick_confirm_ms,
        inc_pause_ms,
        inc_upload_ms,
        inc_pin_tick_ms,
        inc_enq_tick_confirm_ms,
        pin64_tick_ms,
        full_bytes_uploaded,
        inc_bytes_uploaded,
        puts: s3_stats.put_count,
        multipart_init: s3_stats.multipart_initiates,
        multipart_parts: s3_stats.multipart_parts,
        multipart_complete: s3_stats.multipart_completes,
        gets: s3_stats.get_count,
        heads: s3_stats.head_count,
        sigv4_verified: s3_stats.sigv4_verified,
        total_bytes_uploaded: s3_stats.bytes_uploaded,
        multipart_threshold,
        multipart_part_size,
    }
}

#[test]
fn it09a_row7_checkpoint_s3_tls_and_pin() {
    let full = full_bench_mode();
    let full_payload_bytes = if full { 64 * 1024 } else { 12 * 1024 };
    let inc_payload_bytes = if full { 8 * 1024 } else { 4 * 1024 };
    let (warmups, repeats) = sample_counts(full);
    let bundle = make_s3_cert_bundle();

    for _ in 0..warmups {
        let _ = run_row7_once(&bundle, full_payload_bytes, inc_payload_bytes);
    }

    let mut fp = Vec::with_capacity(repeats);
    let mut fu = Vec::with_capacity(repeats);
    let mut fpt = Vec::with_capacity(repeats);
    let mut fetc = Vec::with_capacity(repeats);
    let mut ip = Vec::with_capacity(repeats);
    let mut iu = Vec::with_capacity(repeats);
    let mut ipt = Vec::with_capacity(repeats);
    let mut ietc = Vec::with_capacity(repeats);
    let mut p64 = Vec::with_capacity(repeats);
    let mut last = None;

    for _ in 0..repeats {
        let s = run_row7_once(&bundle, full_payload_bytes, inc_payload_bytes);
        fp.push(s.full_pause_ms);
        fu.push(s.full_upload_ms);
        fpt.push(s.full_pin_tick_ms);
        fetc.push(s.full_enq_tick_confirm_ms);
        ip.push(s.inc_pause_ms);
        iu.push(s.inc_upload_ms);
        ipt.push(s.inc_pin_tick_ms);
        ietc.push(s.inc_enq_tick_confirm_ms);
        p64.push(s.pin64_tick_ms);
        last = Some(s);
    }

    let last = last.unwrap();
    let (fp_m, fp_p) = median_p95(&mut fp);
    let (fu_m, fu_p) = median_p95(&mut fu);
    let (fpt_m, fpt_p) = median_p95(&mut fpt);
    let (fetc_m, fetc_p) = median_p95(&mut fetc);
    let (ip_m, ip_p) = median_p95(&mut ip);
    let (iu_m, iu_p) = median_p95(&mut iu);
    let (ipt_m, ipt_p) = median_p95(&mut ipt);
    let (ietc_m, ietc_p) = median_p95(&mut ietc);
    let (p64_m, p64_p) = median_p95(&mut p64);

    println!("=== IT09a Row 7: Sub-Minute Agent Checkpoint (RAM disk no-op flush + in-process mock S3 TLS 1.3 + MockCoordinator) ===");
    println!(
        "samples={repeats} (warmup={warmups}) s3_defaults: multipart_threshold={}B part_size={}B \
         puts={} multipart_init={} multipart_parts={} multipart_complete={} gets={} heads={} \
         sigv4_verified={} bytes_uploaded={} (full={}B, inc={}B)",
        last.multipart_threshold,
        last.multipart_part_size,
        last.puts,
        last.multipart_init,
        last.multipart_parts,
        last.multipart_complete,
        last.gets,
        last.heads,
        last.sigv4_verified,
        last.total_bytes_uploaded,
        last.full_bytes_uploaded,
        last.inc_bytes_uploaded
    );
    println!(
        "  full ({full_payload_bytes}B incompressible): \
         guest_pause med={fp_m:.3} p95={fp_p:.3}ms | \
         s3_upload_mock med={fu_m:.3} p95={fu_p:.3}ms | \
         pin_tick_mock med={fpt_m:.3} p95={fpt_p:.3}ms | \
         enqueue_tick_confirm_mock med={fetc_m:.3} p95={fetc_p:.3}ms"
    );
    println!(
        "  incremental ({inc_payload_bytes}B incompressible delta): \
         guest_pause med={ip_m:.3} p95={ip_p:.3}ms | \
         s3_upload_mock med={iu_m:.3} p95={iu_p:.3}ms | \
         pin_tick_mock med={ipt_m:.3} p95={ipt_p:.3}ms | \
         enqueue_tick_confirm_mock med={ietc_m:.3} p95={ietc_p:.3}ms"
    );
    println!(
        "  64-agent batched PinRoots (mock-coordinator, tick-only): \
         pin_tick_mock med={p64_m:.3} p95={p64_p:.3}ms (pinned=64)"
    );
}
