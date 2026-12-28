//! `IT09a-benchmarks-plain-vm`: Host component microbenchmarks covering
//! `docs/skyuos-design.md` §7.2 (rows 1, 2, 3, and 6) and §7.3 (64-agent layout,
//! owner approval A8):
//!
//! - **§7.3 Layout (`it09a_layout_64_agent_section_7_3`):** Verifies
//!   `cvm_hv::StaticPartitionMap::reference_64_agent_layout(0)` core, RAM,
//!   SWIOTLB, PT pool/quota, and usable-payload budgets.
//! - **Row 1 (`it09a_row1_pure_userspace_compute`):** Native host baseline vs
//!   SkyuOS `MockUserSpace` (`copy_to_user`/`copy_from_user`) compute & memory
//!   loops (numeric + JSON/AST-style scanner + strided walk).
//! - **Row 2 (`it09a_row2_llm_tool_use_agent_loop`):** End-to-end tool loop over
//!   `SnapFs` file edits + `fsync` + read-back verify and `net_core` ↔
//!   `partition0_io` (`VirtioNetBackend` + `L3Forwarder` egress filter) HTTP
//!   round-trips, reporting outbound + inbound P0 L3 forwarding µs vs simulated
//!   WAN RTTs (`10`, `50`, `200 ms`).
//! - **Row 3 (`it09a_row3_build_fork_exec_mmu_batching`):** Real `MmuBatch`
//!   (up to 64 ops) + 16-page fault-around (`LX03`/`LX07`/`LX08`) vs like-for-like
//!   unbatched single-page `MmuMap`/`MmuUnmap` transitions across dense
//!   sequential `fork`/`exec` bursts inside `linux-abi`.
//! - **Row 6 (`it09a_row6_intra_vpc_tcp_tso_on_vs_off`):** Sustained TCP bulk
//!   transfer across `net_core` ↔ `partition0_io` over a 1,500-byte external
//!   MTU path, running and reporting **Upstream TSO ON** and **Upstream TSO OFF**
//!   separately (with P0 `fwd`, `submit_tx`, mock NIC, and end-to-end loopback
//!   timings split) and verifying byte-identical delivery and clean FIN shutdown.
//!
//! Default debug-mode runs stay fast (`< 5s`); set `SKYUOS_BENCH_FULL=1` (used by
//! `scripts/run-benchmarks-it09a.sh` in `--release`) for full-scale measurements.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant as WallInstant;

use cvm_hv::partition_map::{
    PartitionKind, StaticPartitionMap, AGENT_DMA_ARENA_SIZE, AGENT_FIXED_KERNEL_MEM,
    AGENT_PT_QUOTA_FRAMES, HV_CODE_DATA_SIZE, MAX_AGENTS, P0_DEFAULT_RAM_SIZE,
    SWIOTLB_DEFAULT_SIZE,
};
use frame_api::{FrameError, P0Frame, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use frame_mock::{MockConfig, MockFrame, MockUserSpace};
use hv_abi::{
    BounceIoComp, BounceIoOp, HvStatus, MmuOp, MmuProgress, ProtFlags, UserExitInfo, UserRegs,
    MMU_WORK_BUDGET, PAGE_SIZE, STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING,
    VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
};
use linux_abi::agent_socket_table_config;
use linux_abi::fd_table::{FDTable, FdFlags, OfdKind, OpenFileDesc, OpenFlags, O_RDONLY};
use linux_abi::file_mmap::{
    mmap_file, resolve_file_page_fault, FilePageCache, MmapArgs, FAULT_AROUND_PAGES,
};
use linux_abi::frame_alloc::FrameAllocator;
use linux_abi::vm_mappings::{MmapFlags, VmMapSet};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, RecvFlags, SendFlags, SocketAddrV4,
    SocketOps, SocketReadiness, SocketStack, VirtioNetAdapter, AF_INET, SOCK_STREAM,
};
use partition0_io::{
    ipv4_header_checksum, AgentId, ArpCache, ArpConfig, DropReason, EgressPolicy, ForwarderConfig,
    GroConfig, GroPacket, GroTable, InboundOutcome, L3Forwarder, NetDropReason, OutboundArpOutcome,
    TxPath, TxPollResult, UpstreamNetConfig, UpstreamNetDriver, VirtioNetBackend,
    VirtioNetHdr as P0NetHdr, ETH_HDR_LEN, ETH_TYPE_IPV4, GUEST_IPV4_ADDR, IPV4_MIN_HDR_LEN,
    IP_PROTO_TCP, TCP_MIN_HDR_LEN, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM,
    VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE,
    DEFAULT_LOG_BLOCKS,
};
use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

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

// ============================================================================
// §7.3 — 64-Agent Layout Verification & Packing Budget
// ============================================================================

#[test]
fn it09a_layout_64_agent_section_7_3() {
    let map = StaticPartitionMap::reference_64_agent_layout(0);
    map.validate()
        .expect("reference 64-agent §7.3 layout must validate");

    assert_eq!(map.total_cores, 16);
    assert_eq!(map.p0_worker_count, 2);
    assert_eq!(map.p0_worker_cores[0], 0);
    assert_eq!(map.p0_worker_cores[1], 1);
    assert_eq!(map.hv_reserved.len, HV_CODE_DATA_SIZE);
    assert_eq!(map.swiotlb.len, SWIOTLB_DEFAULT_SIZE);

    let p0 = map.partitions[0].expect("P0 slice");
    assert_eq!(p0.kind, PartitionKind::Partition0);
    assert_eq!(p0.hpa.len, P0_DEFAULT_RAM_SIZE);

    let mut agent_count = 0usize;
    let mut worker_counts = [0usize; 2];
    let mut per_core = [0usize; 16];
    let mut total_agent_ram = 0u64;
    let mut total_agent_fixed = 0u64;
    let mut total_agent_payload = 0u64;
    let mut first_payload_mib = 0.0f64;

    for slot in &map.partitions[1..] {
        let s = slot.expect("all 64 agent slots populated");
        assert_eq!(s.kind, PartitionKind::Agent);
        assert_eq!(s.kernel_typed_len, AGENT_FIXED_KERNEL_MEM);
        assert_eq!(s.dma_offset, AGENT_FIXED_KERNEL_MEM);
        assert_eq!(s.pt_quota_frames, AGENT_PT_QUOTA_FRAMES);
        assert!(s.core_id >= 2 && s.core_id < 16);
        worker_counts[s.p0_worker_id as usize] += 1;
        per_core[s.core_id as usize] += 1;
        let fixed = s.kernel_typed_len + AGENT_DMA_ARENA_SIZE;
        let payload = s.hpa.len - fixed;
        total_agent_ram += s.hpa.len;
        total_agent_fixed += fixed;
        total_agent_payload += payload;
        if agent_count == 0 {
            first_payload_mib = payload as f64 / (1024.0 * 1024.0);
        }
        agent_count += 1;
    }

    assert_eq!(agent_count, MAX_AGENTS);
    assert_eq!(worker_counts, [32, 32]);
    assert!(per_core[2..].iter().all(|&c| c == 4 || c == 5));
    let hv_swiotlb_pt = map.hv_reserved.len + map.swiotlb.len + map.pt_pool.hpa.len;
    assert_eq!(hv_swiotlb_pt, 592 * 1024 * 1024);
    assert_eq!(total_agent_fixed, 2 * 1024 * 1024 * 1024);
    let total_ram = hv_swiotlb_pt + p0.hpa.len + total_agent_ram;
    const HOST_64GIB: u64 = 64 * 1024 * 1024 * 1024;
    assert!(total_ram <= HOST_64GIB);
    let slack_mib = (HOST_64GIB - total_ram) / (1024 * 1024);

    println!(
        "=== IT09a §7.3: 64-Agent Reference Layout Verification (total={}MiB, 2MiB-align slack={}MiB) ===",
        total_ram / (1024 * 1024),
        slack_mib
    );
    println!(
        "cores={} (p0={} cores[0..2], agent={} cores[2..16], per_core={:?}) \
         p0_worker_agents={:?}",
        map.total_cores,
        map.p0_worker_count,
        map.total_cores - map.p0_worker_count as u16,
        &per_core[2..],
        worker_counts
    );
    println!(
        "hv_reserved={}MiB swiotlb={}MiB pt_pool={}MiB (subtotal={}MiB, {:.2}%) \
         p0_ram={}MiB ({:.2}%)",
        map.hv_reserved.len / (1024 * 1024),
        map.swiotlb.len / (1024 * 1024),
        map.pt_pool.hpa.len / (1024 * 1024),
        hv_swiotlb_pt / (1024 * 1024),
        hv_swiotlb_pt as f64 * 100.0 / total_ram as f64,
        p0.hpa.len / (1024 * 1024),
        p0.hpa.len as f64 * 100.0 / total_ram as f64,
    );
    println!(
        "agents={agent_count} fixed_kernel_plus_dma={}MiB/agent ({:.2}GiB total, {:.2}%) \
         usable_payload={first_payload_mib:.0}MiB/agent ({:.2}GiB total, {:.2}%) \
         pt_quota={} frames ({}MiB/agent)",
        (AGENT_FIXED_KERNEL_MEM + AGENT_DMA_ARENA_SIZE) / (1024 * 1024),
        total_agent_fixed as f64 / (1024.0 * 1024.0 * 1024.0),
        total_agent_fixed as f64 * 100.0 / total_ram as f64,
        total_agent_payload as f64 / (1024.0 * 1024.0 * 1024.0),
        total_agent_payload as f64 * 100.0 / total_ram as f64,
        AGENT_PT_QUOTA_FRAMES,
        (AGENT_PT_QUOTA_FRAMES as u64 * PAGE_SIZE) / (1024 * 1024),
    );
}

// ============================================================================
// Row 1 — Pure Userspace Compute (Host baseline vs SkyuOS frame copy path)
// ============================================================================

fn compute_kernel(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut tokens = 0u64;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',' | b'"') {
            tokens += 1;
        }
    }
    hash ^ (tokens << 32)
}

#[test]
fn it09a_row1_pure_userspace_compute() {
    let full = full_bench_mode();
    let iters = if full { 64usize } else { 8usize };
    let (warmups, repeats) = sample_counts(full);
    let buf_len = 64 * 1024usize;
    let json_sample: Vec<u8> =
        br#"{"agent":"skyuos","step":42,"tool":"shell","args":["cargo","test"],"ok":true},"#
            .iter()
            .copied()
            .cycle()
            .take(buf_len)
            .collect();

    let mut frame = MockFrame::new(MockConfig::default());
    let vm = frame.user_space_mut();
    let (base_gpa, _) = vm.untyped_ram_range();
    let pages = buf_len / (PAGE_SIZE as usize);
    let va_base = 0x0040_0000u64;
    let rw = ProtFlags::READ.union(ProtFlags::WRITE);
    let ops: Vec<MmuOp> = (0..pages)
        .map(|p| {
            MmuOp::map(
                va_base + (p as u64) * PAGE_SIZE,
                base_gpa + (p as u64) * PAGE_SIZE,
                rw,
            )
        })
        .collect();
    let prog = vm.map_batch(1, &ops).expect("map_batch");
    assert_eq!(prog.done as usize, pages);

    let mut scratch = vec![0u8; buf_len];
    for _ in 0..warmups {
        let _ = compute_kernel(&json_sample);
        vm.copy_to_user(1, va_base, &json_sample).unwrap();
        vm.copy_from_user(1, va_base, &mut scratch).unwrap();
    }

    let mut native_ms_samples = Vec::with_capacity(repeats);
    let mut guest_ms_samples = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let t_native = WallInstant::now();
        let mut native_acc = 0u64;
        for i in 0..iters {
            native_acc = native_acc.wrapping_add(compute_kernel(&json_sample) ^ (i as u64));
        }
        native_ms_samples.push(t_native.elapsed().as_secs_f64() * 1e3);

        let t_guest = WallInstant::now();
        let mut guest_acc = 0u64;
        for i in 0..iters {
            vm.copy_to_user(1, va_base, &json_sample)
                .expect("copy_to_user");
            vm.copy_from_user(1, va_base, &mut scratch)
                .expect("copy_from_user");
            guest_acc = guest_acc.wrapping_add(compute_kernel(&scratch) ^ (i as u64));
        }
        guest_ms_samples.push(t_guest.elapsed().as_secs_f64() * 1e3);
        assert_eq!(native_acc, guest_acc);
    }

    let (nat_med, nat_p95) = median_p95(&mut native_ms_samples);
    let (gst_med, gst_p95) = median_p95(&mut guest_ms_samples);
    let total_mib = (iters * buf_len) as f64 / (1024.0 * 1024.0);
    let native_mib_s = total_mib / (nat_med / 1e3);
    let guest_mib_s = total_mib / (gst_med / 1e3);
    let overhead_ratio = gst_med / nat_med;

    println!("=== IT09a Row 1: Pure Userspace Compute (numeric + JSON scan, host vs frame-mock copy boundary) ===");
    println!(
        "samples={repeats} (warmup={warmups}) iters={iters} buf={}KiB \
         native: med={nat_med:.3} p95={nat_p95:.3}ms ({native_mib_s:.1} MiB/s) | \
         frame_copy: med={gst_med:.3} p95={gst_p95:.3}ms ({guest_mib_s:.1} MiB/s) | ratio={overhead_ratio:.2}x",
        buf_len / 1024,
    );
}

// ============================================================================
// CountingVmSpace wrapper (exact hypercall transition counter for Row 3)
// ============================================================================

#[derive(Default, Clone, Debug)]
struct MmuCallStats {
    map_untyped_calls: u64,
    map_batch_calls: u64,
    map_batch_ops: u64,
    batch_op_lens: Vec<usize>,
    unmap_calls: u64,
    protect_calls: u64,
}

impl MmuCallStats {
    fn total_hypercalls(&self) -> u64 {
        self.map_untyped_calls + self.map_batch_calls + self.unmap_calls + self.protect_calls
    }
}

struct CountingVmSpace {
    inner: MockUserSpace,
    stats: MmuCallStats,
}

impl CountingVmSpace {
    fn new(inner: MockUserSpace) -> Self {
        Self {
            inner,
            stats: MmuCallStats::default(),
        }
    }
}

impl VmSpaceOps for CountingVmSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        self.inner.untyped_ram_range()
    }
    fn map_untyped(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.stats.map_untyped_calls += 1;
        self.inner.map_untyped(asid, vaddr, gpa, prot)
    }
    fn map_batch(&mut self, asid: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
        let len = ops.len().min(MMU_WORK_BUDGET as usize);
        self.stats.map_batch_calls += 1;
        self.stats.map_batch_ops += len as u64;
        self.stats.batch_op_lens.push(len);
        self.inner.map_batch(asid, ops)
    }
    fn unmap(&mut self, asid: u16, vaddr: u64, len: u64) -> Result<MmuProgress, FrameError> {
        self.stats.unmap_calls += 1;
        self.inner.unmap(asid, vaddr, len)
    }
    fn protect(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.stats.protect_calls += 1;
        self.inner.protect(asid, vaddr, gpa, prot)
    }
    fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        self.inner.run_user(asid, regs)
    }
    fn copy_from_user(&self, asid: u16, user_vaddr: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.copy_from_user(asid, user_vaddr, dst)
    }
    fn copy_to_user(&mut self, asid: u16, user_vaddr: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.copy_to_user(asid, user_vaddr, src)
    }
    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_untyped(gpa, dst)
    }
    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_untyped(gpa, src)
    }
    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
        self.inner.zero_untyped_page(gpa)
    }
    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
        self.inner.copy_untyped_page(src_gpa, dst_gpa)
    }
}

// ============================================================================
// Shared MemIo + Ethernet/TCP helpers (used by Rows 2 & 6)
// ============================================================================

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

const AGENT_ID: u16 = 1;
const AGENT_IP: [u8; 4] = GUEST_IPV4_ADDR;
const GUEST_GW_IP: [u8; 4] = [10, 0, 2, 1];
const P0_EXT_IP: [u8; 4] = [203, 0, 113, 10];
const GATEWAY_IP: [u8; 4] = [203, 0, 113, 1];
const REMOTE_IP: [u8; 4] = [93, 184, 216, 34];
const REMOTE_PORT: u16 = 8080;
const P0_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const GW_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE];
const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = 1460;
const MAX_ETH_FRAME_LEN: usize = ETH_HDR_LEN + EXT_MTU as usize;
const FEATURES_TSO_ON: u64 =
    VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;
const FEATURES_TSO_OFF: u64 = VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4;
const UPSTREAM_TX_STAGING: usize = 0;
const UPSTREAM_RX_STAGING: usize = 128 * 1024;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn full_tcp_csum(src_ip: [u8; 4], dst_ip: [u8; 4], seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u32::from(u16::from_be_bytes([src_ip[0], src_ip[1]]));
    sum += u32::from(u16::from_be_bytes([src_ip[2], src_ip[3]]));
    sum += u32::from(u16::from_be_bytes([dst_ip[0], dst_ip[1]]));
    sum += u32::from(u16::from_be_bytes([dst_ip[2], dst_ip[3]]));
    sum += u32::from(IP_PROTO_TCP);
    sum += seg.len() as u32;
    let mut i = 0;
    while i + 1 < seg.len() {
        sum += u32::from(u16::from_be_bytes([seg[i], seg[i + 1]]));
        i += 2;
    }
    if i < seg.len() {
        sum += u32::from(seg[i]) << 8;
    }
    fold_ones_complement(sum)
}

fn build_eth_ipv4(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    id: u16,
    l4: &[u8],
) -> Vec<u8> {
    let total_len = IPV4_MIN_HDR_LEN + l4.len();
    let mut pkt = vec![0u8; ETH_HDR_LEN + total_len];
    pkt[0..6].copy_from_slice(&dst_mac);
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    let l3 = &mut pkt[ETH_HDR_LEN..];
    l3[0] = 0x45;
    l3[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    l3[4..6].copy_from_slice(&id.to_be_bytes());
    l3[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    l3[8] = 64;
    l3[9] = proto;
    l3[12..16].copy_from_slice(&src);
    l3[16..20].copy_from_slice(&dst);
    let csum = ipv4_header_checksum(&l3[..IPV4_MIN_HDR_LEN]).unwrap();
    l3[10..12].copy_from_slice(&csum.to_be_bytes());
    l3[IPV4_MIN_HDR_LEN..].copy_from_slice(l4);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_l4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let opt_pad = (4 - (options.len() % 4)) % 4;
    let hdr_len = TCP_MIN_HDR_LEN + options.len() + opt_pad;
    let mut seg = vec![0u8; hdr_len + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&(u16::MAX).to_be_bytes());
    seg[TCP_MIN_HDR_LEN..TCP_MIN_HDR_LEN + options.len()].copy_from_slice(options);
    seg[hdr_len..].copy_from_slice(payload);
    let csum = full_tcp_csum(src_ip, dst_ip, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn nic_segment_tso(hdr: P0NetHdr, eth_frame: &[u8], tso_on: bool) -> Vec<Vec<u8>> {
    if !tso_on {
        assert!(
            eth_frame.len() <= MAX_ETH_FRAME_LEN,
            "TSO-off wire frame exceeded {MAX_ETH_FRAME_LEN} B: {}",
            eth_frame.len()
        );
        let mut frame = eth_frame.to_vec();
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
            let cs = usize::from(hdr.csum_start);
            let co = cs + usize::from(hdr.csum_offset);
            let ip = &frame[ETH_HDR_LEN..];
            let src = [ip[12], ip[13], ip[14], ip[15]];
            let dst = [ip[16], ip[17], ip[18], ip[19]];
            frame[co..co + 2].copy_from_slice(&[0, 0]);
            let csum = full_tcp_csum(src, dst, &frame[cs..]);
            frame[co..co + 2].copy_from_slice(&csum.to_be_bytes());
        }
        return vec![frame];
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        let mut frame = eth_frame.to_vec();
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
            let cs = usize::from(hdr.csum_start);
            let co = cs + usize::from(hdr.csum_offset);
            let ip = &frame[ETH_HDR_LEN..];
            let src = [ip[12], ip[13], ip[14], ip[15]];
            let dst = [ip[16], ip[17], ip[18], ip[19]];
            frame[co..co + 2].copy_from_slice(&[0, 0]);
            let csum = full_tcp_csum(src, dst, &frame[cs..]);
            frame[co..co + 2].copy_from_slice(&csum.to_be_bytes());
        }
        return vec![frame];
    }
    let ip = &eth_frame[ETH_HDR_LEN..];
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    let total_hdr = usize::from(hdr.hdr_len);
    let tcp_hdr_len = total_hdr - ETH_HDR_LEN - ihl;
    let payload = &eth_frame[total_hdr..];
    let mss = usize::from(hdr.gso_size);
    let src = [ip[12], ip[13], ip[14], ip[15]];
    let dst = [ip[16], ip[17], ip[18], ip[19]];
    let base_seq = u32::from_be_bytes(
        eth_frame[ETH_HDR_LEN + ihl + 4..ETH_HDR_LEN + ihl + 8]
            .try_into()
            .unwrap(),
    );
    let base_id = u16::from_be_bytes([ip[4], ip[5]]);
    let base_flags = eth_frame[ETH_HDR_LEN + ihl + 13];
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut idx = 0u16;
    while off < payload.len() {
        let len = (payload.len() - off).min(mss);
        let is_last = off + len == payload.len();
        let mut seg = Vec::with_capacity(total_hdr + len);
        seg.extend_from_slice(&eth_frame[..total_hdr]);
        seg.extend_from_slice(&payload[off..off + len]);
        let ip_len = (ihl + tcp_hdr_len + len) as u16;
        seg[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&ip_len.to_be_bytes());
        seg[ETH_HDR_LEN + 4..ETH_HDR_LEN + 6]
            .copy_from_slice(&base_id.wrapping_add(idx).to_be_bytes());
        seg[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&[0, 0]);
        let ip_ck = ipv4_header_checksum(&seg[ETH_HDR_LEN..ETH_HDR_LEN + ihl]).unwrap();
        seg[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&ip_ck.to_be_bytes());
        let seq = base_seq.wrapping_add(off as u32);
        seg[ETH_HDR_LEN + ihl + 4..ETH_HDR_LEN + ihl + 8].copy_from_slice(&seq.to_be_bytes());
        let mut fl = base_flags;
        if !is_last {
            fl &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        seg[ETH_HDR_LEN + ihl + 13] = fl;
        seg[ETH_HDR_LEN + ihl + 16..ETH_HDR_LEN + ihl + 18].copy_from_slice(&[0, 0]);
        let tc = full_tcp_csum(src, dst, &seg[ETH_HDR_LEN + ihl..]);
        seg[ETH_HDR_LEN + ihl + 16..ETH_HDR_LEN + ihl + 18].copy_from_slice(&tc.to_be_bytes());
        out.push(seg);
        off += len;
        idx = idx.wrapping_add(1);
    }
    out
}

struct P0NetChain {
    p0_frame: MockP0Frame,
    arena: MockArenaView,
    backend: VirtioNetBackend,
    fwd: L3Forwarder,
    arp: ArpCache,
    driver: UpstreamNetDriver,
    gro: GroTable,
    tso_on: bool,
    now_ns: u64,
    tx_tso_passthrough: usize,
    tx_sw_gso: usize,
    tx_wire_frames: usize,
    tx_super_frames: usize,
    dropped_tx: Vec<NetDropReason>,
    dropped_fwd: Vec<DropReason>,
    fwd_out_time_ns: u64,
    fwd_out_calls: usize,
    fwd_in_time_ns: u64,
    fwd_in_calls: usize,
    submit_tx_time_ns: u64,
    nic_seg_time_ns: u64,
}

impl P0NetChain {
    fn new(tso_on: bool) -> (Self, MockArenaView) {
        let p0_frame = MockP0Frame::new(0, AGENT_ID);
        let arena = p0_frame.clone_agent_arena(AGENT_ID).expect("agent arena");
        assert_eq!(arena.len(), STATIC_DMA_ARENA_SIZE);
        let backend = VirtioNetBackend::from_regions(
            AGENT_ID,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_RX_DATA,
            EXT_MSS,
        )
        .unwrap()
        .with_ext_mtu(EXT_MTU)
        .unwrap();
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(P0_EXT_IP)).unwrap();
        fwd.register_agent(AgentId(AGENT_ID), EgressPolicy::public_internet_only())
            .unwrap();
        let mut arp = ArpCache::new(ArpConfig::new(P0_EXT_IP, P0_MAC, GATEWAY_IP)).unwrap();
        arp.insert_static(GATEWAY_IP, GW_MAC, 0).unwrap();
        let features = if tso_on {
            FEATURES_TSO_ON
        } else {
            FEATURES_TSO_OFF
        };
        let mut drv_cfg =
            UpstreamNetConfig::new(0, features, EXT_MSS, P0_MAC, GW_MAC).with_ext_mtu(EXT_MTU);
        drv_cfg.max_in_flight_descs = 256;
        let driver = UpstreamNetDriver::attach(drv_cfg).unwrap();
        let gro = GroTable::new(GroConfig::new(EXT_MSS).with_ext_mtu(EXT_MTU)).unwrap();
        let guest_arena = arena.clone();
        (
            Self {
                p0_frame,
                arena,
                backend,
                fwd,
                arp,
                driver,
                gro,
                tso_on,
                now_ns: 1_000_000,
                tx_tso_passthrough: 0,
                tx_sw_gso: 0,
                tx_wire_frames: 0,
                tx_super_frames: 0,
                dropped_tx: Vec::new(),
                dropped_fwd: Vec::new(),
                fwd_out_time_ns: 0,
                fwd_out_calls: 0,
                fwd_in_time_ns: 0,
                fwd_in_calls: 0,
                submit_tx_time_ns: 0,
                nic_seg_time_ns: 0,
            },
            guest_arena,
        )
    }

    fn reset_counters(&mut self) {
        self.tx_tso_passthrough = 0;
        self.tx_sw_gso = 0;
        self.tx_wire_frames = 0;
        self.tx_super_frames = 0;
        self.fwd_out_time_ns = 0;
        self.fwd_out_calls = 0;
        self.fwd_in_time_ns = 0;
        self.fwd_in_calls = 0;
        self.submit_tx_time_ns = 0;
        self.nic_seg_time_ns = 0;
    }

    fn pump_tx(&mut self) -> Vec<Vec<u8>> {
        let mut wire = Vec::new();
        let staging_base = self.p0_frame.bounce_staging_range().base;
        let staging = self.p0_frame.clone_staging_view();
        loop {
            self.now_ns += 1_000;
            let mut captured = None;
            let res = self
                .backend
                .poll_tx_with_frame(&self.arena, &mut self.p0_frame, |hdr, l3| {
                    captured = Some((hdr, l3.to_vec()));
                })
                .unwrap();
            match res {
                TxPollResult::Empty => break,
                TxPollResult::Dropped(r) => self.dropped_tx.push(r),
                TxPollResult::Forwarded(_) => {
                    let (hop1_hdr, hop1_l3) = captured.unwrap();
                    if hop1_hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                        self.tx_super_frames += 1;
                    }
                    let tf = WallInstant::now();
                    let out = self.fwd.forward_outbound_with_arp(
                        AgentId(AGENT_ID),
                        hop1_hdr,
                        &hop1_l3,
                        self.now_ns,
                        &mut self.arp,
                    );
                    self.fwd_out_time_ns += tf.elapsed().as_nanos() as u64;
                    self.fwd_out_calls += 1;
                    match out {
                        OutboundArpOutcome::Dropped { reason, .. } => self.dropped_fwd.push(reason),
                        OutboundArpOutcome::Send {
                            eth_src,
                            eth_dst,
                            hdr,
                            l3_payload,
                        } => {
                            let ts = WallInstant::now();
                            let summary = self
                                .driver
                                .submit_tx_frame_with_macs(
                                    &mut self.p0_frame,
                                    UPSTREAM_TX_STAGING,
                                    eth_dst,
                                    eth_src,
                                    hdr,
                                    &l3_payload,
                                )
                                .unwrap();
                            self.submit_tx_time_ns += ts.elapsed().as_nanos() as u64;
                            match summary.path {
                                TxPath::Tso4PassThrough => self.tx_tso_passthrough += 1,
                                TxPath::SwGsoTcp4 => self.tx_sw_gso += 1,
                                _ => {}
                            }
                            let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
                            for op in ops {
                                assert_eq!(op.op, BounceIoOp::NetTx as u16);
                                let mut raw = vec![0u8; op.len as usize];
                                staging
                                    .read_bytes((op.buf_gpa - staging_base) as usize, &mut raw)
                                    .unwrap();
                                let hdr_arr: [u8; VIRTIO_NET_HDR_LEN] =
                                    raw[..VIRTIO_NET_HDR_LEN].try_into().unwrap();
                                let whdr = P0NetHdr::decode(&hdr_arr);
                                let eth = &raw[VIRTIO_NET_HDR_LEN..];
                                self.tx_wire_frames += 1;
                                let tn = WallInstant::now();
                                for seg in nic_segment_tso(whdr, eth, self.tso_on) {
                                    wire.push(seg);
                                }
                                self.nic_seg_time_ns += tn.elapsed().as_nanos() as u64;
                                self.p0_frame.bounce_completions.push_back(BounceIoComp {
                                    req_id: op.req_id,
                                    status: HvStatus::Ok as u32,
                                    bytes_done: op.len,
                                });
                            }
                            let polled = self
                                .driver
                                .poll_completions(&mut self.p0_frame, 256)
                                .unwrap();
                            assert!(polled.unexpected.is_empty());
                        }
                        other => panic!("unexpected forward outcome: {other:?}"),
                    }
                }
            }
        }
        wire
    }

    fn inject_rx(&mut self, eth_frame: &[u8]) {
        assert!(eth_frame.len() <= MAX_ETH_FRAME_LEN);
        self.now_ns += 50_000;
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + eth_frame.len());
        let hdr = P0NetHdr {
            flags: 0,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        };
        raw.extend_from_slice(&hdr.encode());
        raw.extend_from_slice(eth_frame);

        let staging = self.p0_frame.clone_staging_view();
        staging.write_bytes(UPSTREAM_RX_STAGING, &raw).unwrap();
        let rx_req = self
            .driver
            .submit_rx(&mut self.p0_frame, UPSTREAM_RX_STAGING, raw.len() as u32)
            .expect("submit_rx");
        let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
        assert_eq!(ops.len(), 1);
        self.p0_frame.bounce_completions.push_back(BounceIoComp {
            req_id: ops[0].req_id,
            status: HvStatus::Ok as u32,
            bytes_done: raw.len() as u32,
        });
        let polled = self.driver.poll_completions(&mut self.p0_frame, 4).unwrap();
        assert_eq!(polled.completed.len(), 1);
        assert_eq!(polled.completed[0].req_id, rx_req);
        let mut l3_buf = vec![0u8; 2048];
        let (dec_hdr, _eth, dec_len) = self
            .driver
            .read_rx_completion_into(&self.p0_frame, &polled.completed[0], &mut l3_buf)
            .unwrap();
        let tfi = WallInstant::now();
        let out_in = self
            .fwd
            .forward_inbound(dec_hdr, &l3_buf[..dec_len], self.now_ns);
        self.fwd_in_time_ns += tfi.elapsed().as_nanos() as u64;
        self.fwd_in_calls += 1;
        let (aid, in_hdr, in_l3) = match out_in {
            InboundOutcome::Deliver {
                agent_id,
                hdr,
                l3_payload,
            } => (agent_id, hdr, l3_payload),
            other => panic!("expected InboundOutcome::Deliver, got {other:?}"),
        };
        assert_eq!(aid, AgentId(AGENT_ID));
        let pkts = self.gro.ingest(aid.0, in_hdr, &in_l3, self.now_ns);
        self.deliver_gro_packets(pkts);
        let flushed = self.gro.flush_all();
        self.deliver_gro_packets(flushed);
    }

    fn deliver_gro_packets(&mut self, pkts: Vec<GroPacket>) {
        for pkt in pkts {
            self.backend
                .deliver_rx_with_frame(&self.arena, &mut self.p0_frame, pkt.hdr, &pkt.payload)
                .unwrap();
        }
    }
}

fn make_guest_stack(guest_arena: MockArenaView) -> SocketStack<VirtioNetAdapter<MockArenaView>> {
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_arena).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, guest_arena);
    let l3_cfg = L3Config::new(AGENT_IP, 30, GUEST_GW_IP, EXT_MTU, EXT_MSS, 0xCAFE_09A1).unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let mut cfg = agent_socket_table_config(&l3_cfg);
    cfg.max_sockets = 4;
    cfg.max_extra_listener_slots = 4;
    cfg.tcp_rx_buf_bytes = 64 * 1024;
    cfg.tcp_tx_buf_bytes = 64 * 1024;
    SocketStack::new(iface, device, cfg).unwrap()
}

// ============================================================================
// Row 2 — LLM / Tool-Use Agent Loop
// ============================================================================

fn run_row2_once(turns: usize) -> (f64, f64, f64, usize, usize) {
    let layout = PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 256 + 32, DEFAULT_LOG_BLOCKS).unwrap();
    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x21; 32],
        64,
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
    let h = fs.create(fs.root(), b"tool.rs", attrs).unwrap();

    let (mut p0, guest_arena) = P0NetChain::new(true);
    let mut stack = make_guest_stack(guest_arena);
    let sock = stack.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    let _ = stack.connect(sock, SocketAddrV4::new(REMOTE_IP, REMOTE_PORT));

    let mut now_ns = 0u64;
    let mut nat_sp = 0u16;
    let mut peer_seq = 500_000u32;
    let mut peer_ack = 0u32;
    let mut ip_id = 1u16;
    let mut connected = false;

    let step_tcp = |stack: &mut SocketStack<_>,
                    p0: &mut P0NetChain,
                    now_ns: &mut u64,
                    connected: &mut bool,
                    nat_sp: &mut u16,
                    peer_seq: &mut u32,
                    peer_ack: &mut u32,
                    ip_id: &mut u16,
                    rx_body: &mut Vec<u8>| {
        *now_ns += 50_000;
        let _ = stack.poll(*now_ns);
        for eth in p0.pump_tx() {
            let l3 = &eth[ETH_HDR_LEN..];
            let ihl = usize::from(l3[0] & 0x0F) * 4;
            let l4 = &l3[ihl..];
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let doff = usize::from(l4[12] >> 4) * 4;
            let flags = l4[13];
            let body = &l4[doff..];
            if (flags & TCP_FLAG_SYN) != 0 && !*connected {
                *connected = true;
                *nat_sp = sp;
                *peer_ack = seq.wrapping_add(1);
                let opts = [2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8];
                let sa = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    REMOTE_PORT,
                    sp,
                    *peer_seq,
                    *peer_ack,
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    &opts,
                    &[],
                );
                let frame = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    REMOTE_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    *ip_id,
                    &sa,
                );
                *ip_id = ip_id.wrapping_add(1);
                *peer_seq = peer_seq.wrapping_add(1);
                p0.inject_rx(&frame);
            } else if !body.is_empty() {
                rx_body.extend_from_slice(body);
                *peer_ack = seq.wrapping_add(body.len() as u32);
                // Real HTTP/1.1 CRLF framing (not escaped literal `\r\n`).
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
                let pkt = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    REMOTE_PORT,
                    *nat_sp,
                    *peer_seq,
                    *peer_ack,
                    TCP_FLAG_PSH | TCP_FLAG_ACK,
                    &[],
                    resp,
                );
                let frame = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    REMOTE_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    *ip_id,
                    &pkt,
                );
                *ip_id = ip_id.wrapping_add(1);
                *peer_seq = peer_seq.wrapping_add(resp.len() as u32);
                p0.inject_rx(&frame);
            }
        }
    };

    let mut rx_from_guest = Vec::new();
    for _ in 0..32 {
        step_tcp(
            &mut stack,
            &mut p0,
            &mut now_ns,
            &mut connected,
            &mut nat_sp,
            &mut peer_seq,
            &mut peer_ack,
            &mut ip_id,
            &mut rx_from_guest,
        );
        if connected
            && stack
                .poll_readiness(sock)
                .unwrap()
                .contains(SocketReadiness::OUT)
        {
            break;
        }
    }
    assert!(
        stack
            .poll_readiness(sock)
            .unwrap()
            .contains(SocketReadiness::OUT),
        "TCP must connect"
    );

    // Zero handshake counters so L3 forwarding metrics measure HTTP turns only.
    p0.reset_counters();

    let req = b"POST /v1/messages HTTP/1.1\r\nHost: api.example\r\nContent-Length: 22\r\n\r\n{\"prompt\":\"run tests\"}";
    let mut rx_buf = [0u8; 256];
    let mut edit_total_ns = 0u64;
    let mut total_responses = 0usize;

    let t_loop = WallInstant::now();
    for t in 0..turns {
        let sent = stack.send(sock, req, SendFlags::default()).unwrap();
        assert_eq!(sent, req.len());
        let mut got_resp = false;
        for _ in 0..24 {
            step_tcp(
                &mut stack,
                &mut p0,
                &mut now_ns,
                &mut connected,
                &mut nat_sp,
                &mut peer_seq,
                &mut peer_ack,
                &mut ip_id,
                &mut rx_from_guest,
            );
            if let Ok(n) = stack.recv(sock, &mut rx_buf, RecvFlags::default()) {
                if n > 0 {
                    let text = std::str::from_utf8(&rx_buf[..n]).unwrap();
                    let (hdrs, body) = text
                        .split_once("\r\n\r\n")
                        .expect("HTTP response must contain real CRLF header terminator");
                    assert!(hdrs.starts_with("HTTP/1.1 200 OK\r\n"));
                    assert_eq!(body, "{\"ok\":true}");
                    total_responses += 1;
                    got_resp = true;
                    break;
                }
            }
        }
        assert!(got_resp, "turn {t} must receive HTTP 200 OK");

        let te = WallInstant::now();
        let edit = format!("// tool edit iteration {t}\npub fn val() -> u64 {{ {t} }}\n");
        fs.write(h, 0, edit.as_bytes(), 10_000 + (t as u64) * 1_000)
            .unwrap();
        let _ = fs.fsync(h, 10_500 + (t as u64) * 1_000).unwrap();
        let mut rb = vec![0u8; edit.len()];
        assert_eq!(fs.read(h, 0, &mut rb).unwrap(), edit.len());
        assert_eq!(rb, edit.as_bytes());
        edit_total_ns += te.elapsed().as_nanos() as u64;
    }
    let loop_ms = t_loop.elapsed().as_secs_f64() * 1e3;
    assert_eq!(total_responses, turns);
    assert!(p0.dropped_tx.is_empty() && p0.dropped_fwd.is_empty());
    assert!(
        p0.fwd_out_calls >= turns && p0.fwd_in_calls >= turns,
        "must measure both outbound ({}) and inbound ({}) L3 forwarding",
        p0.fwd_out_calls,
        p0.fwd_in_calls
    );

    let avg_edit_us = (edit_total_ns as f64 / 1e3) / turns as f64;
    let rtt_fwd_us = ((p0.fwd_out_time_ns + p0.fwd_in_time_ns) as f64 / 1e3) / turns as f64;
    (
        loop_ms,
        avg_edit_us,
        rtt_fwd_us,
        p0.fwd_out_calls,
        p0.fwd_in_calls,
    )
}

#[test]
fn it09a_row2_llm_tool_use_agent_loop() {
    let full = full_bench_mode();
    let turns = if full { 20usize } else { 4usize };
    let (warmups, repeats) = sample_counts(full);

    for _ in 0..warmups {
        let _ = run_row2_once(turns);
    }

    let mut loop_ms_samples = Vec::with_capacity(repeats);
    let mut edit_us_samples = Vec::with_capacity(repeats);
    let mut fwd_us_samples = Vec::with_capacity(repeats);
    let mut last_calls = (0, 0);

    for _ in 0..repeats {
        let (loop_ms, edit_us, rtt_fwd_us, out_c, in_c) = run_row2_once(turns);
        loop_ms_samples.push(loop_ms);
        edit_us_samples.push(edit_us);
        fwd_us_samples.push(rtt_fwd_us);
        last_calls = (out_c, in_c);
    }

    let (loop_med, loop_p95) = median_p95(&mut loop_ms_samples);
    let (edit_med, edit_p95) = median_p95(&mut edit_us_samples);
    let (fwd_med, fwd_p95) = median_p95(&mut fwd_us_samples);
    let avg_turn_us = (loop_med * 1e3) / turns as f64;

    println!("=== IT09a Row 2: LLM / Tool-Use Agent Loop (HTTP CRLF round-trip + SnapFS edit/fsync/readback) ===");
    println!(
        "samples={repeats} (warmup={warmups}) turns={turns} \
         loop: med={loop_med:.3} p95={loop_p95:.3}ms (avg_turn={avg_turn_us:.2}us) | \
         fs_edit_fsync: med={edit_med:.2} p95={edit_p95:.2}us | \
         p0_l3_fwd_rtt_per_turn: med={fwd_med:.2} p95={fwd_p95:.2}us (out_calls={}, in_calls={})",
        last_calls.0, last_calls.1
    );
    for rtt_ms in [10.0_f64, 50.0, 200.0] {
        let pct = (fwd_med / (rtt_ms * 1e3)) * 100.0;
        println!("  vs sim_wan_rtt={rtt_ms:.0}ms: p0_l3_fwd_rtt_overhead={pct:.4}%");
    }
}

// ============================================================================
// Row 3 — Build & Package Storms (batched MmuBatch + 16p fault-around vs unbatched)
// ============================================================================

fn run_row3_once(
    bursts: usize,
    exec_pages: usize,
    fault_file_pages: usize,
    fs: &mut SnapFs<MemIo>,
    fds: &FDTable,
    so_fd: i32,
) -> (f64, f64, MmuCallStats, MmuCallStats) {
    let total_untyped_pages = 512usize;
    let ram_base = 0x0200_0000u64;
    let ram_len = (total_untyped_pages as u64) * PAGE_SIZE;
    let rx = ProtFlags::READ.union(ProtFlags::EXEC);
    let va_exec = 0x0040_0000u64;
    let va_so = 0x0080_0000u64;

    // --- Batched path: real VmMapSet / mmap_file / resolve_file_page_fault (16p) / share_cow_into / teardown ---
    let mut vm_b = CountingVmSpace::new(MockUserSpace::new(ram_base, ram_len as usize, 2048));
    let mut alloc_b = FrameAllocator::new(ram_base, ram_len).unwrap();
    let mut fcache_b = FilePageCache::new(128);
    let mut fault_around_batches = 0usize;

    let t_batched = WallInstant::now();
    for _ in 0..bursts {
        let mut parent = VmMapSet::new();
        let mut child = VmMapSet::new();
        // 1. Exec-like batched population (64 pages -> 1 MmuBatch).
        let frames: Vec<_> = (0..exec_pages)
            .map(|_| alloc_b.alloc_zeroed(&mut vm_b).unwrap())
            .collect();
        let ops: Vec<MmuOp> = frames
            .iter()
            .enumerate()
            .map(|(i, f)| MmuOp::map(va_exec + (i as u64) * PAGE_SIZE, f.gpa(), rx))
            .collect();
        let prog = vm_b.map_batch(1, &ops).unwrap();
        assert_eq!(prog.done as usize, exec_pages);
        drop(frames);
        // 2. mmap_file + 16-page fault-around (exact 4 batches of 16 pages per burst).
        let _ = mmap_file(
            &mut vm_b,
            &mut alloc_b,
            &mut parent,
            fds,
            1,
            &MmapArgs {
                addr: va_so,
                len: (fault_file_pages as u64) * PAGE_SIZE,
                prot: ProtFlags::READ,
                flags: MmapFlags::PRIVATE | MmapFlags::FIXED,
                fd: so_fd,
                offset: 0,
            },
        )
        .unwrap();
        for chunk in (0..fault_file_pages).step_by(FAULT_AROUND_PAGES) {
            let before = vm_b.stats.batch_op_lens.len();
            resolve_file_page_fault(
                &mut vm_b,
                &mut alloc_b,
                &mut parent,
                &mut fcache_b,
                fs,
                1,
                va_so + (chunk as u64) * PAGE_SIZE,
                0,
            )
            .unwrap();
            let added = &vm_b.stats.batch_op_lens[before..];
            assert_eq!(
                added.len(),
                1,
                "expected 1 MmuBatch per fault-around window"
            );
            assert_eq!(
                added[0], FAULT_AROUND_PAGES,
                "fault-around must map exactly {FAULT_AROUND_PAGES} pages per batch"
            );
            fault_around_batches += 1;
        }
        // 3. fork CoW share (read-only .so mapping: maps into child in 1 MmuBatch, zero parent protect).
        parent
            .share_cow_into(&mut vm_b, &mut alloc_b, 1, 2, &mut child)
            .unwrap();
        // 4. Child & parent teardown (bounded 64-page unmap calls).
        child.teardown(&mut vm_b, &mut alloc_b, 2).unwrap();
        parent.teardown(&mut vm_b, &mut alloc_b, 1).unwrap();
        let _ = vm_b
            .unmap(1, va_exec, (exec_pages as u64) * PAGE_SIZE)
            .unwrap();
        fcache_b.evict_all(&mut vm_b, &mut alloc_b).unwrap();
        alloc_b = FrameAllocator::new(ram_base, ram_len).unwrap();
    }
    let batched_ms = t_batched.elapsed().as_secs_f64() * 1e3;
    let batched_stats = vm_b.stats;
    assert_eq!(
        fault_around_batches,
        bursts * (fault_file_pages / FAULT_AROUND_PAGES)
    );
    assert_eq!(batched_stats.protect_calls, 0);

    // --- Like-for-like unbatched baseline: exact same page operations one page at a time ---
    // (64 exec maps + 64 read-only .so maps + 64 child maps + 192 unmaps = 384 ops/burst;
    //  no spurious protect calls since the .so mapping is already PROT_READ.)
    let mut vm_u = CountingVmSpace::new(MockUserSpace::new(ram_base, ram_len as usize, 2048));
    let t_unbatched = WallInstant::now();
    for _ in 0..bursts {
        for i in 0..exec_pages {
            vm_u.map_untyped(
                1,
                va_exec + (i as u64) * PAGE_SIZE,
                ram_base + (i as u64) * PAGE_SIZE,
                rx,
            )
            .unwrap();
        }
        for i in 0..fault_file_pages {
            vm_u.map_untyped(
                1,
                va_so + (i as u64) * PAGE_SIZE,
                ram_base + ((exec_pages + i) as u64) * PAGE_SIZE,
                ProtFlags::READ,
            )
            .unwrap();
        }
        for i in 0..fault_file_pages {
            let va = va_so + (i as u64) * PAGE_SIZE;
            let gpa = ram_base + ((exec_pages + i) as u64) * PAGE_SIZE;
            vm_u.map_untyped(2, va, gpa, ProtFlags::READ).unwrap();
        }
        for i in 0..fault_file_pages {
            let va = va_so + (i as u64) * PAGE_SIZE;
            vm_u.unmap(2, va, PAGE_SIZE).unwrap();
            vm_u.unmap(1, va, PAGE_SIZE).unwrap();
        }
        for i in 0..exec_pages {
            vm_u.unmap(1, va_exec + (i as u64) * PAGE_SIZE, PAGE_SIZE)
                .unwrap();
        }
    }
    let unbatched_ms = t_unbatched.elapsed().as_secs_f64() * 1e3;
    let unbatched_stats = vm_u.stats;

    assert_eq!(batched_stats.map_batch_calls, (bursts * 6) as u64);
    assert_eq!(batched_stats.unmap_calls, (bursts * 3) as u64);
    assert_eq!(batched_stats.total_hypercalls(), (bursts * 9) as u64);
    assert_eq!(unbatched_stats.protect_calls, 0);
    assert_eq!(unbatched_stats.total_hypercalls(), (bursts * 384) as u64);

    (batched_ms, unbatched_ms, batched_stats, unbatched_stats)
}

#[test]
fn it09a_row3_build_fork_exec_mmu_batching() {
    let full = full_bench_mode();
    let bursts = if full { 16usize } else { 4usize };
    let (warmups, repeats) = sample_counts(full);
    let exec_pages = 64usize; // 256 KiB ELF segment
    let fault_file_pages = 64usize; // 256 KiB .so fault-around (dense sequential best case)

    let layout = PoolLayout::new(32 + DEFAULT_LOG_BLOCKS + 256 + 32, DEFAULT_LOG_BLOCKS).unwrap();
    let mut fs = SnapFs::format(
        MemIo::new(layout.total_blocks()),
        layout,
        [0x33; 32],
        64,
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
    let so_h = fs.create(fs.root(), b"libfoo.so", attrs).unwrap();
    let so_bytes: Vec<u8> = (0usize..fault_file_pages * (PAGE_SIZE as usize))
        .map(|i| (i.wrapping_mul(13) ^ 0x5A) as u8)
        .collect();
    fs.write(so_h, 0, &so_bytes, 2_500).unwrap();
    let _ = fs.fsync(so_h, 3_000).unwrap();

    let mut fds = FDTable::new(64);
    let so_fd = fds
        .alloc(
            OpenFileDesc::new(OfdKind::File(so_h), OpenFlags::from_bits_truncate(O_RDONLY)),
            FdFlags::from_bits_truncate(0),
        )
        .unwrap();

    for _ in 0..warmups {
        let _ = run_row3_once(bursts, exec_pages, fault_file_pages, &mut fs, &fds, so_fd);
    }

    let mut b_ms = Vec::with_capacity(repeats);
    let mut u_ms = Vec::with_capacity(repeats);
    let mut last_b = None;
    let mut last_u = None;

    for _ in 0..repeats {
        let (bm, um, bs, us) =
            run_row3_once(bursts, exec_pages, fault_file_pages, &mut fs, &fds, so_fd);
        b_ms.push(bm);
        u_ms.push(um);
        last_b = Some(bs);
        last_u = Some(us);
    }

    let bs = last_b.unwrap();
    let us = last_u.unwrap();
    let (bm_med, bm_p95) = median_p95(&mut b_ms);
    let (um_med, um_p95) = median_p95(&mut u_ms);
    let reduction = us.total_hypercalls() as f64 / bs.total_hypercalls() as f64;
    let wall_speedup = um_med / bm_med;
    assert!((reduction - (384.0 / 9.0)).abs() < 0.01);

    println!(
        "=== IT09a Row 3: Build & Package Storms (dense sequential best case, like-for-like) ==="
    );
    println!(
        "samples={repeats} (warmup={warmups}) bursts={bursts} exec_pages={exec_pages} so_pages={fault_file_pages} \
         batched_hypercalls={} (batch={} unmap={} map={} prot={}) | \
         unbatched_hypercalls={} (map={} prot={} unmap={}) | reduction={reduction:.2}x",
        bs.total_hypercalls(),
        bs.map_batch_calls,
        bs.unmap_calls,
        bs.map_untyped_calls,
        bs.protect_calls,
        us.total_hypercalls(),
        us.map_untyped_calls,
        us.protect_calls,
        us.unmap_calls,
    );
    println!(
        "  in_process_time (zero VM-exit/INVPCID): batched med={bm_med:.3} p95={bm_p95:.3}ms | \
         unbatched med={um_med:.3} p95={um_p95:.3}ms | wall_speedup={wall_speedup:.2}x"
    );
}

// ============================================================================
// Row 6 — High-Rate Intra-VPC Networking (64 KiB GSO TCP, TSO ON vs TSO OFF)
// ============================================================================

struct TcpBenchResult {
    elapsed_ms: f64,
    fwd_out_ms: f64,
    submit_tx_ms: f64,
    nic_seg_ms: f64,
    super_frames: usize,
    upstream_frames: usize,
    wire_segments: usize,
    tso_passthrough: usize,
    sw_gso: usize,
    digest: [u8; 32],
}

fn run_tcp_bulk_bench(tso_on: bool, payload: &[u8]) -> TcpBenchResult {
    let (mut p0, guest_arena) = P0NetChain::new(tso_on);
    let mut stack = make_guest_stack(guest_arena);
    let sock = stack.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    let _ = stack.connect(sock, SocketAddrV4::new(REMOTE_IP, REMOTE_PORT));

    let mut now_ns = 0u64;
    let mut nat_sp = 0u16;
    let mut peer_seq = 900_000u32;
    let mut expected_seq = 0u32;
    let mut base_seq = 0u32;
    let mut ip_id = 1u16;
    let mut connected = false;
    let mut fin_received = false;
    let mut rx_buf = vec![0u8; payload.len()];
    let mut rx_contig = 0usize;
    let mut ooo: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

    let mut pump = |stack: &mut SocketStack<_>, p0: &mut P0NetChain| {
        now_ns += 10_000;
        let _ = stack.poll(now_ns);
        let wire = p0.pump_tx();
        let mut call_segs = 0usize;
        let mut need_ack = false;
        for eth in wire {
            assert!(eth.len() <= MAX_ETH_FRAME_LEN);
            call_segs += 1;
            let l3 = &eth[ETH_HDR_LEN..];
            if l3[9] != IP_PROTO_TCP {
                continue;
            }
            let ihl = usize::from(l3[0] & 0x0F) * 4;
            let l4 = &l3[ihl..];
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let doff = usize::from(l4[12] >> 4) * 4;
            let flags = l4[13];
            let body = &l4[doff..];
            assert_eq!(flags & TCP_FLAG_RST, 0, "unexpected RST");

            if (flags & TCP_FLAG_SYN) != 0 && !connected {
                connected = true;
                nat_sp = sp;
                base_seq = seq.wrapping_add(1);
                expected_seq = base_seq;
                let opts = [2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8];
                let sa = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    REMOTE_PORT,
                    sp,
                    peer_seq,
                    expected_seq,
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    &opts,
                    &[],
                );
                let frame = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    REMOTE_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    ip_id,
                    &sa,
                );
                ip_id = ip_id.wrapping_add(1);
                peer_seq = peer_seq.wrapping_add(1);
                p0.inject_rx(&frame);
                continue;
            }
            if !body.is_empty() {
                let rel = seq.wrapping_sub(base_seq) as usize;
                let end = (rel + body.len()).min(rx_buf.len());
                if rel <= rx_contig && end > rx_contig {
                    let skip = rx_contig - rel;
                    let take = end - rx_contig;
                    rx_buf[rx_contig..rx_contig + take].copy_from_slice(&body[skip..skip + take]);
                    rx_contig += take;
                    // Drain any buffered out-of-order segments now contiguous.
                    while let Some((&k, _)) = ooo.first_key_value() {
                        if k > rx_contig {
                            break;
                        }
                        let seg = ooo.pop_first().unwrap().1;
                        let seg_end = (k + seg.len()).min(rx_buf.len());
                        if seg_end > rx_contig {
                            let s_skip = rx_contig - k;
                            let s_take = seg_end - rx_contig;
                            rx_buf[rx_contig..rx_contig + s_take]
                                .copy_from_slice(&seg[s_skip..s_skip + s_take]);
                            rx_contig += s_take;
                        }
                    }
                    expected_seq = base_seq.wrapping_add(rx_contig as u32);
                } else if rel > rx_contig && rel < rx_buf.len() {
                    ooo.entry(rel).or_insert_with(|| body[..end - rel].to_vec());
                }
                need_ack = true;
            }
            if (flags & TCP_FLAG_FIN) != 0 && !fin_received {
                fin_received = true;
                expected_seq = expected_seq.wrapping_add(1);
                need_ack = true;
            }
        }
        if need_ack && connected {
            let ack = build_tcp_l4(
                REMOTE_IP,
                P0_EXT_IP,
                REMOTE_PORT,
                nat_sp,
                peer_seq,
                expected_seq,
                TCP_FLAG_ACK,
                &[],
                &[],
            );
            let frame = build_eth_ipv4(
                GW_MAC,
                P0_MAC,
                REMOTE_IP,
                P0_EXT_IP,
                IP_PROTO_TCP,
                ip_id,
                &ack,
            );
            ip_id = ip_id.wrapping_add(1);
            p0.inject_rx(&frame);
        }
        (connected, fin_received, rx_contig, call_segs)
    };

    for _ in 0..32 {
        let (is_conn, _, _, _) = pump(&mut stack, &mut p0);
        if is_conn
            && stack
                .poll_readiness(sock)
                .unwrap()
                .contains(SocketReadiness::OUT)
        {
            break;
        }
    }
    assert!(stack
        .poll_readiness(sock)
        .unwrap()
        .contains(SocketReadiness::OUT));

    // Snapshot / zero handshake counters right at `t0` so SYN/ACK frames do not
    // inflate payload upstream frame counts or FPS.
    p0.reset_counters();
    let mut wire_segments = 0usize;

    let t0 = WallInstant::now();
    let mut sent = 0usize;
    let mut closed = false;
    let mut done_cleanly = false;
    for _ in 0..20_000 {
        if sent < payload.len() {
            let chunk = &payload[sent..(sent + 32 * 1024).min(payload.len())];
            if let Ok(n) = stack.send(sock, chunk, SendFlags::default()) {
                sent += n;
            }
        } else if !closed {
            stack.close(sock).unwrap();
            closed = true;
        }
        let (_, is_fin, got_len, call_segs) = pump(&mut stack, &mut p0);
        wire_segments += call_segs;
        if is_fin && got_len == payload.len() {
            done_cleanly = true;
            break;
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;

    assert!(
        done_cleanly,
        "TCP bulk transfer did not complete cleanly with FIN within poll budget (sent={sent}/{}, rx_contig={rx_contig}/{})",
        payload.len(),
        payload.len()
    );
    assert!(
        fin_received,
        "receiver must observe TCP FIN before timing stops"
    );
    assert_eq!(sent, payload.len());
    assert_eq!(
        rx_contig,
        payload.len(),
        "all bytes must arrive contiguously"
    );
    assert!(ooo.is_empty(), "all out-of-order segments must drain");
    assert_eq!(rx_buf, payload, "byte-identical payload required");
    assert!(p0.dropped_tx.is_empty() && p0.dropped_fwd.is_empty());

    let mut digest = [0u8; 32];
    let h = compute_kernel(&rx_buf);
    digest[..8].copy_from_slice(&h.to_le_bytes());

    TcpBenchResult {
        elapsed_ms,
        fwd_out_ms: p0.fwd_out_time_ns as f64 / 1e6,
        submit_tx_ms: p0.submit_tx_time_ns as f64 / 1e6,
        nic_seg_ms: p0.nic_seg_time_ns as f64 / 1e6,
        super_frames: p0.tx_super_frames,
        upstream_frames: p0.tx_wire_frames,
        wire_segments,
        tso_passthrough: p0.tx_tso_passthrough,
        sw_gso: p0.tx_sw_gso,
        digest,
    }
}

#[test]
fn it09a_row6_intra_vpc_tcp_tso_on_vs_off() {
    let full = full_bench_mode();
    let (warmups, repeats) = sample_counts(full);
    let payload_bytes = if full { 4 * 1024 * 1024 } else { 256 * 1024 };
    let payload: Vec<u8> = (0usize..payload_bytes)
        .map(|i| (i.wrapping_mul(37) ^ (i >> 8) ^ 0xA5) as u8)
        .collect();

    for _ in 0..warmups {
        let _ = run_tcp_bulk_bench(true, &payload);
        let _ = run_tcp_bulk_bench(false, &payload);
    }

    let mut on_e2e = Vec::with_capacity(repeats);
    let mut on_fwd = Vec::with_capacity(repeats);
    let mut on_sub = Vec::with_capacity(repeats);
    let mut on_nic = Vec::with_capacity(repeats);
    let mut off_e2e = Vec::with_capacity(repeats);
    let mut off_fwd = Vec::with_capacity(repeats);
    let mut off_sub = Vec::with_capacity(repeats);
    let mut off_nic = Vec::with_capacity(repeats);
    let mut last_on = None;
    let mut last_off = None;

    for _ in 0..repeats {
        let on = run_tcp_bulk_bench(true, &payload);
        let off = run_tcp_bulk_bench(false, &payload);
        assert_eq!(
            on.digest, off.digest,
            "TSO ON and TSO OFF must match byte-for-byte"
        );
        let expected_super = payload_bytes.div_ceil(32 * 1024);
        let segs_per_super = (32 * 1024usize).div_ceil(EXT_MSS as usize);
        let expected_wire_segs = expected_super * segs_per_super + 1; // +1 for FIN
        assert_eq!(on.super_frames, expected_super);
        assert_eq!(off.super_frames, expected_super);
        assert_eq!(on.tso_passthrough, expected_super);
        assert_eq!(on.sw_gso, 0);
        assert_eq!(off.sw_gso, expected_super);
        assert_eq!(off.tso_passthrough, 0);
        assert_eq!(on.upstream_frames, expected_super + 1); // +1 for FIN
        assert_eq!(off.upstream_frames, expected_wire_segs);
        assert_eq!(on.wire_segments, expected_wire_segs);
        assert_eq!(off.wire_segments, expected_wire_segs);
        on_e2e.push(on.elapsed_ms);
        on_fwd.push(on.fwd_out_ms);
        on_sub.push(on.submit_tx_ms);
        on_nic.push(on.nic_seg_ms);
        off_e2e.push(off.elapsed_ms);
        off_fwd.push(off.fwd_out_ms);
        off_sub.push(off.submit_tx_ms);
        off_nic.push(off.nic_seg_ms);
        last_on = Some(on);
        last_off = Some(off);
    }

    let on = last_on.unwrap();
    let off = last_off.unwrap();
    let (on_e2e_m, on_e2e_p) = median_p95(&mut on_e2e);
    let (on_fwd_m, _) = median_p95(&mut on_fwd);
    let (on_sub_m, on_sub_p) = median_p95(&mut on_sub);
    let (on_nic_m, _) = median_p95(&mut on_nic);
    let (off_e2e_m, off_e2e_p) = median_p95(&mut off_e2e);
    let (off_fwd_m, _) = median_p95(&mut off_fwd);
    let (off_sub_m, off_sub_p) = median_p95(&mut off_sub);
    let (off_nic_m, _) = median_p95(&mut off_nic);

    let mib = payload_bytes as f64 / (1024.0 * 1024.0);
    let on_mib_s = mib / (on_e2e_m / 1e3);
    let on_gbps = (payload_bytes as f64 * 8.0 / 1e9) / (on_e2e_m / 1e3);
    let on_fps = on.upstream_frames as f64 / (on_e2e_m / 1e3);
    let off_mib_s = mib / (off_e2e_m / 1e3);
    let off_gbps = (payload_bytes as f64 * 8.0 / 1e9) / (off_e2e_m / 1e3);
    let off_fps = off.upstream_frames as f64 / (off_e2e_m / 1e3);

    println!("=== IT09a Row 6: High-Rate Intra-VPC TCP Bulk Transfer (MTU=1500, MSS=1460, post-handshake counters) ===");
    println!(
        "  samples={repeats} (warmup={warmups}) payload={mib:.2}MiB fin_verified=true byte_identical=true"
    );
    println!(
        "  TSO_ON  (HOST_TSO4): e2e med={on_e2e_m:.3} p95={on_e2e_p:.3}ms ({on_mib_s:.2} MiB/s, {on_gbps:.3} Gbps) | \
         p0_fwd={on_fwd_m:.3}ms p0_submit_tx med={on_sub_m:.3} p95={on_sub_p:.3}ms mock_nic={on_nic_m:.3}ms | \
         super={} upstream={} wire_segs={} fps={on_fps:.0} tso_pass={} sw_gso={}",
        on.super_frames,
        on.upstream_frames,
        on.wire_segments,
        on.tso_passthrough,
        on.sw_gso
    );
    println!(
        "  TSO_OFF (SW seg):    e2e med={off_e2e_m:.3} p95={off_e2e_p:.3}ms ({off_mib_s:.2} MiB/s, {off_gbps:.3} Gbps) | \
         p0_fwd={off_fwd_m:.3}ms p0_submit_tx med={off_sub_m:.3} p95={off_sub_p:.3}ms mock_nic={off_nic_m:.3}ms | \
         super={} upstream={} wire_segs={} fps={off_fps:.0} tso_pass={} sw_gso={}",
        off.super_frames,
        off.upstream_frames,
        off.wire_segments,
        off.tso_passthrough,
        off.sw_gso
    );
    println!(
        "  ratios (TSO_OFF / TSO_ON): e2e={:.2}x p0_submit_tx={:.2}x upstream_frames={:.2}x",
        off_e2e_m / on_e2e_m,
        off_sub_m / on_sub_m,
        off.upstream_frames as f64 / on.upstream_frames as f64
    );
}
