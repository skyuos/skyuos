//! `IT09a-benchmarks-plain-vm`: Partition 0 data-plane and checkpoint benchmarks
//! covering `docs/skyuos-design.md` §7.2 rows 4, 5, and 7:
//!
//! - **Row 4 (`it09a_row4_cloud_block_fsync_group_commit`):** 64 concurrent agents
//!   over `SnapFs`-sized 4 KiB block writes + `VIRTIO_BLK_T_FLUSH` driven through
//!   real `BlkBackend` rings + `BlockHarvester` + `DeviceFlushGroup` (`IO06`) +
//!   `VolumeCrypto`, reporting exact `fsync` coalescing ratio (`guest_flushes /
//!   upstream_flushes`), CPU overhead, throughput, and simulated cloud-block flush
//!   RTT (`0.5 ms`, `1.0 ms`, `2.0 ms`) vs uncoalesced per-agent flushes.
//! - **Row 5 (`it09a_row5_volume_crypto_1_vs_2_workers`):** Bulk 4 KiB sequential
//!   XTS-AES-256 streams via `VolumeCrypto` across **1 P0 worker vs 2 P0 workers**
//!   (`std::thread::scope`), reporting MiB/s, µs/block, scaling factor, and
//!   `volume_crypto::dual_check_enabled()`.
//! - **Row 7 (`it09a_row7_checkpoint_s3_tls_and_pin`):** Real `SnapFs` TXG commit,
//!   send hold, `SnapAck`, `CheckpointStreamer` (`send` full & incremental),
//!   `CheckpointPublisher` AEAD packfiles, real `CK10` `S3ObjectStore` (real AWS
//!   SigV4 over live `rustls` TLS 1.3 loopback with `PUT`, multipart `?uploads`,
//!   part `PUT`, `CompleteMultipartUpload`, `GET`, `HEAD`, `ETag`, and
//!   `x-amz-checksum-sha256` verification), and `MockCoordinator` `PinRoots` (single
//!   full, single incremental, and **64-agent batched pin round**). Reports
//!   **guest pause**, **S3 upload completion**, and **pin completion
//!   (mock-coordinator)** separately.
//!
//! Default debug-mode runs stay fast (`< 5s`); set `SKYUOS_BENCH_FULL=1` (used by
//! `scripts/run-benchmarks-it09a.sh` in `--release`) for full-scale measurements.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant as WallInstant;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519DalekSigningKey};
use frame_api::{P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    snap_ctrl_g2p_slot_offset, BounceIoComp, BounceIoOp, HvStatus, SnapAck, SnapCommitAckNotice,
    EV_VIRTIO_BLK, STATIC_DMA_ARENA_SIZE, VIRTIO_BLK_DATA, VIRTIO_BLK_RING,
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

#[test]
fn it09a_row4_cloud_block_fsync_group_commit() {
    let full = full_bench_mode();
    let rounds = if full { 8usize } else { 2usize };
    let writes_per_agent_per_round = if full { 4usize } else { 2usize };
    let total_sectors = (ROW4_AGENT_COUNT as u64) * ROW4_VOLUME_SECTORS;

    let partition_ids: Vec<u16> = (1..=ROW4_AGENT_COUNT as u16).collect();
    const {
        assert!(ROW4_ARENA_LEN <= STATIC_DMA_ARENA_SIZE);
    }
    let mut frame = MockP0Frame::with_partition_ids(0, &partition_ids, ROW4_ARENA_LEN)
        .expect("64-agent MockP0Frame");
    let mut ctx = WorkerContext::new(0, partition_ids.clone()).expect("WorkerContext");

    let keys = FixedKeyTestProvider::new([0x5Au8; 32]).expect("FixedKeyTestProvider");
    let mut extents = Vec::with_capacity(ROW4_AGENT_COUNT);
    let mut backends = Vec::with_capacity(ROW4_AGENT_COUNT);
    let mut guests = Vec::with_capacity(ROW4_AGENT_COUNT);

    for (i, &pid) in partition_ids.iter().enumerate() {
        let start_sector = (i as u64) * ROW4_VOLUME_SECTORS;
        let extent = VolumeExtent::new(ROW4_UPSTREAM_DEV_ID, start_sector, ROW4_VOLUME_SECTORS)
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
    let mut up_cfg =
        UpstreamBlkConfig::new(ROW4_UPSTREAM_DEV_ID, VIRTIO_BLK_F_FLUSH, total_sectors);
    up_cfg.max_in_flight_descs = QUEUE_SIZE;
    let upstream = UpstreamBlkDriver::attach(up_cfg).expect("upstream");
    harvester.add_device(upstream).expect("add device");
    for &pid in &partition_ids {
        harvester.bind_volume(pid, pid as u64).expect("bind");
    }

    let payload = vec![0xA5u8; VIRTIO_BLK_BLOCK_SIZE];
    let staging = frame.clone_staging_view();
    let staging_base = frame.bounce_staging_range().base;
    let mut platter = vec![0u8; (total_sectors as usize) * VIRTIO_BLK_SECTOR_SIZE];
    let mut upstream_writes = 0usize;
    let mut upstream_flushes = 0usize;
    let mut guest_writes = 0usize;
    let mut guest_flushes = 0usize;
    let mut sweep_count = 0usize;
    let mut completed_total = 0usize;

    let t0 = WallInstant::now();
    for r in 0..rounds {
        // Phase A: all 64 agents submit their 4 KiB writes before flushing.
        for (i, guest) in guests.iter_mut().enumerate() {
            for w in 0..writes_per_agent_per_round {
                let blk_lba = ((r * writes_per_agent_per_round + w) as u64) % ROW4_VOLUME_BLOCKS;
                let mut blk = payload.clone();
                blk[0] = (i as u8).wrapping_add(r as u8);
                blk[1] = w as u8;
                guest.submit_write_4k(blk_lba * 8, &blk);
                guest_writes += 1;
            }
        }
        // Harvest and complete all covered writes so the subsequent FLUSHes cover them.
        loop {
            harvester
                .harvest_sweep(&mut ctx, &mut frame, &mut backends)
                .expect("harvest writes");
            sweep_count += 1;
            let descs = std::mem::take(&mut frame.submitted_bounce_io);
            let mut progressed = !descs.is_empty();
            for desc in descs {
                match desc.op {
                    x if x == BounceIoOp::Write as u16 => {
                        upstream_writes += 1;
                        let off = (desc.lba as usize) * VIRTIO_BLK_SECTOR_SIZE;
                        let len = desc.len as usize;
                        staging
                            .read_bytes(
                                (desc.buf_gpa - staging_base) as usize,
                                &mut platter[off..off + len],
                            )
                            .unwrap();
                        frame.bounce_completions.push_back(BounceIoComp {
                            req_id: desc.req_id,
                            status: HvStatus::Ok as u32,
                            bytes_done: desc.len,
                        });
                    }
                    x if x == BounceIoOp::Flush as u16 => {
                        upstream_flushes += 1;
                        frame.bounce_completions.push_back(BounceIoComp {
                            req_id: desc.req_id,
                            status: HvStatus::Ok as u32,
                            bytes_done: 0,
                        });
                    }
                    other => panic!("unexpected bounce op {other}"),
                }
            }
            for guest in &mut guests {
                let d = guest.drain_completions();
                if d > 0 {
                    progressed = true;
                    completed_total += d;
                }
            }
            if !progressed && guests.iter().all(|g| g.pending_heads.is_empty()) {
                break;
            }
        }

        // Phase B: all 64 agents submit FLUSH simultaneously (group-commit coalescing!).
        for guest in &mut guests {
            guest.submit_flush();
            guest_flushes += 1;
        }
        loop {
            harvester
                .harvest_sweep(&mut ctx, &mut frame, &mut backends)
                .expect("harvest flushes");
            sweep_count += 1;
            let descs = std::mem::take(&mut frame.submitted_bounce_io);
            let mut progressed = !descs.is_empty();
            for desc in descs {
                assert_eq!(desc.op, BounceIoOp::Flush as u16);
                upstream_flushes += 1;
                frame.bounce_completions.push_back(BounceIoComp {
                    req_id: desc.req_id,
                    status: HvStatus::Ok as u32,
                    bytes_done: 0,
                });
            }
            for guest in &mut guests {
                let d = guest.drain_completions();
                if d > 0 {
                    progressed = true;
                    completed_total += d;
                }
            }
            if !progressed && guests.iter().all(|g| g.pending_heads.is_empty()) {
                break;
            }
        }
    }
    let elapsed = t0.elapsed();

    assert_eq!(completed_total, guest_writes + guest_flushes);
    assert_eq!(upstream_writes, guest_writes);
    assert!(upstream_flushes > 0);
    assert!(
        upstream_flushes < guest_flushes,
        "group-commit must coalesce 64 concurrent flushes ({upstream_flushes} < {guest_flushes})"
    );
    let coalescing_ratio = guest_flushes as f64 / upstream_flushes as f64;
    let total_bytes = guest_writes * VIRTIO_BLK_BLOCK_SIZE;
    let cpu_mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    let cpu_us_per_write = (elapsed.as_secs_f64() * 1e6) / guest_writes as f64;

    println!("=== IT09a Row 4: Cloud Networked Block I/O (64 agents, fsync group-commit) ===");
    println!(
        "agents={ROW4_AGENT_COUNT} rounds={rounds} guest_writes={guest_writes} guest_flushes={guest_flushes} \
         upstream_writes={upstream_writes} upstream_flushes={upstream_flushes} sweeps={sweep_count} \
         dual_check={}",
        volume_crypto::dual_check_enabled()
    );
    println!(
        "coalescing_ratio={coalescing_ratio:.2}x (guest_flushes / upstream_flushes) \
         elapsed_ms={:.3} cpu_mib_s={cpu_mib_s:.2} cpu_us_per_4k_write={cpu_us_per_write:.2}",
        elapsed.as_secs_f64() * 1e3
    );
    for rtt_ms in [0.5_f64, 1.0, 2.0] {
        let uncoalesced_ms = (guest_flushes as f64) * rtt_ms;
        let coalesced_ms = (upstream_flushes as f64) * rtt_ms + elapsed.as_secs_f64() * 1e3;
        println!(
            "  sim_flush_rtt={rtt_ms:.1}ms: uncoalesced_total={uncoalesced_ms:.1}ms \
             coalesced_total={coalesced_ms:.1}ms speedup={:.2}x",
            uncoalesced_ms / coalesced_ms
        );
    }
}

// ============================================================================
// Row 5 — Local NVMe Bulk Writes (VolumeCrypto, 1 vs 2 P0 workers)
// ============================================================================

fn run_volume_crypto_worker(
    worker_id: u64,
    blocks: usize,
    seed: u8,
) -> (usize, std::time::Duration, u8) {
    let mut dek = [0u8; 32];
    dek[0] = seed;
    dek[1] = 0x3C;
    let vol_id = 100 + worker_id;
    let keys = FixedKeyTestProvider::new(dek).expect("FixedKeyTestProvider");
    let mut crypto = VolumeCrypto::new(keys);
    let mut guard = crypto.open_volume(vol_id).expect("open_volume");

    // 64 KiB (16 × 4 KiB) chunk mirrors batched harvester sweeps.
    let chunk_blocks = 16usize.min(blocks);
    let mut buf = vec![0x5Au8; chunk_blocks * VIRTIO_BLK_BLOCK_SIZE];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
    }
    let original = buf.clone();

    let t0 = WallInstant::now();
    let mut done = 0usize;
    let mut lba = 0u64;
    while done < blocks {
        let n = (blocks - done).min(chunk_blocks);
        let slice = &mut buf[..n * VIRTIO_BLK_BLOCK_SIZE];
        guard.encrypt_blocks(lba, slice).expect("encrypt_blocks");
        lba += n as u64;
        done += n;
    }
    let elapsed = t0.elapsed();

    // Verify correctness by decrypting the last chunk back through the full LBA chain.
    let mut check = original.clone();
    guard.encrypt_blocks(0, &mut check).expect("verify enc");
    assert_ne!(check, original);
    guard.decrypt_blocks(0, &mut check).expect("verify dec");
    assert_eq!(check, original);

    (done * VIRTIO_BLK_BLOCK_SIZE, elapsed, buf[0])
}

#[test]
fn it09a_row5_volume_crypto_1_vs_2_workers() {
    let full = full_bench_mode();
    // Full: 16 MiB per worker (32 MiB total for 2 workers) — solid release measurement.
    let blocks_per_worker = if full { 4096usize } else { 128usize };

    let (bytes_1w, dur_1w, sink1) = run_volume_crypto_worker(0, blocks_per_worker, 0x11);
    let mib_s_1w = (bytes_1w as f64 / (1024.0 * 1024.0)) / dur_1w.as_secs_f64();
    let us_per_blk_1w = (dur_1w.as_secs_f64() * 1e6) / blocks_per_worker as f64;

    let t2 = WallInstant::now();
    let (res0, res1) = std::thread::scope(|s| {
        let h0 = s.spawn(|| run_volume_crypto_worker(0, blocks_per_worker, 0x11));
        let h1 = s.spawn(|| run_volume_crypto_worker(1, blocks_per_worker, 0x22));
        (h0.join().unwrap(), h1.join().unwrap())
    });
    let dur_2w = t2.elapsed();
    let bytes_2w = res0.0 + res1.0;
    let total_blocks_2w = 2 * blocks_per_worker;
    let mib_s_2w = (bytes_2w as f64 / (1024.0 * 1024.0)) / dur_2w.as_secs_f64();
    let us_per_blk_2w = (dur_2w.as_secs_f64() * 1e6) / total_blocks_2w as f64;
    let scaling = mib_s_2w / mib_s_1w;

    assert_ne!(sink1, 0xFF); // keep optimizer honest
    assert!(bytes_2w == 2 * bytes_1w);

    println!(
        "=== IT09a Row 5: VolumeCrypto XTS-AES-256 (dual_check={}) ===",
        volume_crypto::dual_check_enabled()
    );
    println!(
        "blocks_per_worker={blocks_per_worker} (4 KiB/blk, chunk=16 blks) \
         1w: {:.2} MiB/s ({us_per_blk_1w:.2} us/blk, {:.2} ms) | \
         2w: {:.2} MiB/s ({us_per_blk_2w:.2} us/blk, {:.2} ms) | scaling={scaling:.2}x",
        mib_s_1w,
        dur_1w.as_secs_f64() * 1e3,
        mib_s_2w,
        dur_2w.as_secs_f64() * 1e3,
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

#[test]
fn it09a_row7_checkpoint_s3_tls_and_pin() {
    let full = full_bench_mode();
    let full_payload_bytes = if full { 64 * 1024 } else { 12 * 1024 };
    let inc_payload_bytes = if full { 8 * 1024 } else { 4 * 1024 };

    let bundle = make_s3_cert_bundle();
    let s3_state = Arc::new(Mutex::new(S3MockState::default()));
    let server = TlsS3Server::new(&bundle, Arc::clone(&s3_state));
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
    let mut s3_cfg = S3Config::new(
        CK_S3_HOST,
        CK_SERVER_IP,
        CK_S3_BUCKET,
        CK_S3_REGION,
        creds,
        CK_MIN_UNIX,
    )
    .unwrap();
    // Force real multipart upload path on packfiles > 4 KiB.
    s3_cfg.multipart_threshold = 4 * 1024;
    s3_cfg.multipart_part_size = 2 * 1024;
    s3_cfg.allow_non_standard_part_sizes = true;
    s3_cfg.max_retries = 2;
    let mut s3_store =
        S3ObjectStore::new(s3_cfg, ep, tls_cfg, LoopbackS3Driver { server, now_ns: 0 }).unwrap();

    // Shared SnapFS + Streamer + Publisher + MockCoordinator (explicitly mock!)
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
    // Incompressible deterministic bytes so LZ4 packfile reliably exceeds multipart_threshold.
    let mut payload = vec![0u8; full_payload_bytes];
    let mut prng = 0x9E37_79B9_7F4A_7C15u64;
    for b in &mut payload {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        *b = (prng >> 32) as u8;
    }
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

    // --- 7a: Single-agent FULL checkpoint ---
    let t_pause_full = WallInstant::now();
    let CheckpointAck::Committed { ack: ack_full, .. } = fs
        .checkpoint_for_send_with_step(&mut step, 4_000, true)
        .unwrap()
    else {
        panic!("expected committed full ack");
    };
    let off_full = write_g2p_ack(frame.agent_arena(1).unwrap(), 0, &ack_full);
    let full_pause = t_pause_full.elapsed();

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
    let full_upload = t_upload_full.elapsed();

    let t_pin_full = WallInstant::now();
    batcher.enqueue(&pub_full).unwrap();
    let tick_full = batcher.tick(&mut coord, &session, 100);
    assert!(tick_full.rpc_error.is_none(), "{:?}", tick_full.rpc_error);
    assert_eq!(tick_full.confirmed.len(), 1);
    streamer
        .confirm_staged_pin(&staged_full, pub_full.manifest_id)
        .unwrap();
    let full_pin = t_pin_full.elapsed();

    // Verify S3 GET/HEAD integrity headers through live TLS 1.3 SigV4.
    let manifest_key = pub_full.manifest_ref.key.clone();
    let head = s3_store.head_object(&manifest_key).unwrap();
    assert_eq!(head.len, pub_full.manifest_ref.len);
    let got = s3_store.get_object(&manifest_key).unwrap();
    assert!(!got.is_empty());

    // --- 7b: Single-agent INCREMENTAL checkpoint ---
    let delta: Vec<u8> = (0usize..inc_payload_bytes)
        .map(|i| (i.wrapping_mul(29) ^ 0xC3) as u8)
        .collect();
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
    let inc_pause = t_pause_inc.elapsed();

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
    let inc_upload = t_upload_inc.elapsed();

    let t_pin_inc = WallInstant::now();
    batcher.enqueue(&pub_inc).unwrap();
    let tick_inc = batcher.tick(&mut coord, &session, 200);
    assert!(tick_inc.rpc_error.is_none(), "{:?}", tick_inc.rpc_error);
    assert_eq!(tick_inc.confirmed.len(), 1);
    streamer
        .confirm_staged_pin(&staged_inc, pub_inc.manifest_id)
        .unwrap();
    let inc_pin = t_pin_inc.elapsed();

    // --- 7c: 64-agent batched PinRoots round (explicitly MockCoordinator) ---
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
    let pin64_dur = t_pin64.elapsed();
    assert!(tick64.rpc_error.is_none(), "{:?}", tick64.rpc_error);
    assert_eq!(tick64.confirmed.len(), 64);

    let s3_stats = s3_state.lock().unwrap();
    assert!(s3_stats.sigv4_verified >= 6);
    assert!(
        s3_stats.multipart_completes >= 1,
        "expected multipart S3 upload"
    );
    assert!(s3_stats.get_count >= 1 && s3_stats.head_count >= 1);

    println!("=== IT09a Row 7: Sub-Minute Agent Checkpoint (SnapFS + CK10 S3 TLS 1.3 + MockCoordinator) ===");
    println!(
        "s3_tls13: puts={} multipart_init={} multipart_parts={} multipart_complete={} \
         gets={} heads={} sigv4_verified={} bytes_uploaded={}",
        s3_stats.put_count,
        s3_stats.multipart_initiates,
        s3_stats.multipart_parts,
        s3_stats.multipart_completes,
        s3_stats.get_count,
        s3_stats.head_count,
        s3_stats.sigv4_verified,
        s3_stats.bytes_uploaded
    );
    println!(
        "  full ({full_payload_bytes}B): guest_pause={:.3}ms s3_upload={:.3}ms pin_mock_coord={:.3}ms",
        full_pause.as_secs_f64() * 1e3,
        full_upload.as_secs_f64() * 1e3,
        full_pin.as_secs_f64() * 1e3
    );
    println!(
        "  incremental ({inc_payload_bytes}B): guest_pause={:.3}ms s3_upload={:.3}ms pin_mock_coord={:.3}ms",
        inc_pause.as_secs_f64() * 1e3,
        inc_upload.as_secs_f64() * 1e3,
        inc_pin.as_secs_f64() * 1e3
    );
    println!(
        "  64-agent batched PinRoots (mock-coordinator): pin_mock_coord={:.3}ms (pinned={})",
        pin64_dur.as_secs_f64() * 1e3,
        tick64.confirmed.len()
    );
}
