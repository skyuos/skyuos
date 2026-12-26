//! IT04 Stage 2 **single-process joined end-to-end** networking test suite
//! (`docs/skyuos-design.md` §7.1, §9).
//!
//! Joins the **real guest stack** directly to the **real Partition 0 stack**
//! over one shared `[STATIC_DMA_ARENA]` (`frame_mock::p0_mock::MockArenaView`):
//!
//! ```text
//!   AgentKernel (real Linux syscalls: SYS_MMAP, SYS_SOCKET, SYS_CONNECT,
//!                SYS_SENDTO, SYS_RECVFROM, SYS_EPOLL_*, SYS_SHUTDOWN, SYS_CLOSE)
//!     -> linux_abi::SocketTable + net_core::SocketStack + L3Interface + NetDevice
//!     -> net_core::VirtioNetAdapter
//!     -> virtio_guest::net::VirtioNetDevice   (shared MockArenaView split ring)
//!     -> partition0_io::VirtioNetBackend      (IO10 Hop-1 validation + MSS clamp)
//!     -> partition0_io::L3Forwarder + ArpCache (IO12 fail-closed filter + NAPT)
//!     -> partition0_io::UpstreamNetDriver     (IO11 Hop-2 Eth framing, TSO on/off)
//!     -> Independent RFC 791/793/1071 external Ethernet peer
//!     -> partition0_io::UpstreamNetDriver::read_rx_completion_into / decode_rx_frame_into
//!     -> partition0_io::L3Forwarder::forward_inbound (reverse NAPT + checksum delta)
//!     -> partition0_io::GroTable              (IO13 GRO on/off)
//!     -> partition0_io::VirtioNetBackend::deliver_rx (shared MockArenaView split ring)
//!     -> AgentKernel SYS_RECVFROM
//! ```
//!
//! This closes Fable review P1-1 by exercising the live cross-boundary contract
//! in a single process, explicitly catching integration-only bugs such as:
//! - stale partial pseudo-header checksum after NAPT rewrite on `GSO_TCPV4` TX
//! - invalid partial pseudo-header checksum seed emitted by `GroTable` on RX

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use frame_api::{EventMask, FrameError, P0Frame, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use frame_mock::{MockConfig, MockDmaRegion, MockFrame, MockUserSpace};
use hv_abi::{
    BootInfo, BounceIoComp, BounceIoOp, HvStatus, MmuProgress, ProtFlags, UserExitInfo,
    UserExitReason, UserRegs, INIT_CMDLINE_MAX, STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_DATA,
    VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING, VRING_AVAIL_IDX_OFFSET,
    VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
};
use linux_abi::{
    agent_socket_table_config, AgentKernel, AgentKernelConfig, EntropyError, EntropyMode,
    EntropySource, Errno, SockAddrIn, SYS_CLOSE, SYS_CONNECT, SYS_EXIT_GROUP, SYS_RECVFROM,
    SYS_SENDTO, SYS_SHUTDOWN, SYS_SOCKET,
};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, SocketAddrV4, SocketStack,
    VirtioNetAdapter, AF_INET, SHUT_WR, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM,
};
use partition0_io::{
    decode_rx_frame_into_with_mtu, ipv4_header_checksum, tcp_checksum_ipv4, udp_checksum_ipv4,
    validate_and_clamp_ipv6_packet_with_mtu, AgentId, ArpCache, ArpConfig, DropReason,
    EgressPolicy, ForwarderConfig, GroConfig, GroTable, InboundOutcome, L3Forwarder, NetDirection,
    NetDropReason, OutboundArpOutcome, RxDeliverResult, TxPath, TxPollResult, UpstreamNetConfig,
    UpstreamNetDriver, VirtioNetBackend, VirtioNetHdr as P0NetHdr, ETH_ADDR_LEN, ETH_HDR_LEN,
    ETH_TYPE_IPV4, GUEST_IPV4_ADDR, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, IP_PROTO_TCP, IP_PROTO_UDP,
    TCP_FLAG_ACK, TCP_FLAG_CWR, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_MIN_HDR_LEN, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4,
    VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE,
};
use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

const AGENT_ID: u16 = 1;
const AGENT: AgentId = AgentId(AGENT_ID);
const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = EXT_MTU - 40; // 1460
const MAX_ETH_FRAME_LEN: usize = ETH_HDR_LEN + EXT_MTU as usize; // 1514
const MAX_UDP_PAYLOAD: usize = (EXT_MTU as usize) - 28; // 1472

const P0_EXT_IP: [u8; 4] = [203, 0, 113, 10];
const GATEWAY_IP: [u8; 4] = [203, 0, 113, 1];
const GUEST_GW_IP: [u8; 4] = [10, 0, 2, 1];
const REMOTE_IP: [u8; 4] = [93, 184, 216, 34];
const REMOTE_PORT: u16 = 443;

const P0_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0x00, 0x53, 0x4B, 0x59, 0x01];
const GW_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

const FEATURES_TSO_ON: u64 =
    VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;
const FEATURES_TSO_OFF: u64 = VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4;

const UPSTREAM_TX_STAGING: usize = 0;
const UPSTREAM_RX_STAGING: usize = 128 * 1024;

const fn plain_p0_hdr() -> P0NetHdr {
    P0NetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 0,
    }
}

struct MemBlk(Arc<Mutex<Vec<u8>>>);

impl MemBlk {
    fn new(blocks: u64) -> Self {
        Self(Arc::new(Mutex::new(vec![
            0u8;
            (blocks as usize) * BLOCK_SIZE
        ])))
    }
    fn clone_handle(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl BlockIo for MemBlk {
    fn num_blocks(&self) -> u64 {
        (self.0.lock().unwrap().len() / BLOCK_SIZE) as u64
    }
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let g = self.0.lock().unwrap();
        let off = (start.0 as usize) * BLOCK_SIZE;
        buf.copy_from_slice(&g[off..off + buf.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let mut g = self.0.lock().unwrap();
        let off = (start.0 as usize) * BLOCK_SIZE;
        g[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

type RunUserCb = Box<dyn FnMut(&mut MockUserSpace, &mut UserRegs) -> UserExitInfo>;

struct ScriptedUserSpace {
    inner: MockUserSpace,
    cb: RunUserCb,
}

impl VmSpaceOps for ScriptedUserSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        self.inner.untyped_ram_range()
    }
    fn map_untyped(
        &mut self,
        asid: u16,
        va: u64,
        gpa: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.inner.map_untyped(asid, va, gpa, prot)
    }
    fn map_batch(&mut self, asid: u16, ops: &[hv_abi::MmuOp]) -> Result<MmuProgress, FrameError> {
        self.inner.map_batch(asid, ops)
    }
    fn unmap(&mut self, asid: u16, va: u64, len: u64) -> Result<MmuProgress, FrameError> {
        self.inner.unmap(asid, va, len)
    }
    fn protect(
        &mut self,
        asid: u16,
        va: u64,
        len: u64,
        prot: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.inner.protect(asid, va, len, prot)
    }
    fn run_user(&mut self, asid: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        let _ = asid;
        Ok((self.cb)(&mut self.inner, regs))
    }
    fn copy_from_user(&self, asid: u16, va: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.copy_from_user(asid, va, dst)
    }
    fn copy_to_user(&mut self, asid: u16, va: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.copy_to_user(asid, va, src)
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

struct TestEntropy(u8);

impl EntropySource for TestEntropy {
    fn fill_bytes(&mut self, dst: &mut [u8], _mode: EntropyMode) -> Result<(), EntropyError> {
        for b in dst.iter_mut() {
            self.0 = self.0.wrapping_add(31);
            *b = self.0;
        }
        Ok(())
    }
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        self.0 = seed[0];
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn syscall_exit(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    regs: &mut UserRegs,
) -> UserExitInfo {
    regs.rax = nr;
    regs.rdi = a0;
    regs.rsi = a1;
    regs.rdx = a2;
    regs.r10 = a3;
    regs.r8 = a4;
    regs.r9 = a5;
    UserExitInfo {
        reason: UserExitReason::Syscall as u32,
        vector: 0,
        fault_addr: 0,
        error_code: 0,
    }
}

fn minimal_elf(entry: u64) -> Vec<u8> {
    let mut e = vec![0u8; 4096];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    e[16..18].copy_from_slice(&2u16.to_le_bytes());
    e[18..20].copy_from_slice(&62u16.to_le_bytes());
    e[20..24].copy_from_slice(&1u32.to_le_bytes());
    e[24..32].copy_from_slice(&entry.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes());
    e[52..54].copy_from_slice(&64u16.to_le_bytes());
    e[54..56].copy_from_slice(&56u16.to_le_bytes());
    e[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = 64;
    e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    e[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    e[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    e[p + 16..p + 24].copy_from_slice(&entry.to_le_bytes());
    e[p + 24..p + 32].copy_from_slice(&entry.to_le_bytes());
    e[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    e
}

fn setup_kernel_fs_and_boot_info(total_blocks: u64, log_blocks: u64) -> (MemBlk, BootInfo) {
    let layout = PoolLayout::new(total_blocks, log_blocks).unwrap();
    let blk = MemBlk::new(total_blocks);
    let blk_handle = blk.clone_handle();
    let mut fs = SnapFs::format(blk, layout, [0x77; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    let init_h = fs
        .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
        .unwrap();
    fs.write(init_h, 0, &minimal_elf(0x40_0000), 1000).unwrap();
    fs.sync(1000).unwrap();
    drop(fs);

    let mock = MockFrame::new(MockConfig::default());
    let mut bi = *mock.boot_info();
    bi.blk_capacity_sectors = total_blocks * 8;
    bi.ipv4_addr = GUEST_IPV4_ADDR;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = GUEST_GW_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    (blk_handle, bi)
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = (i as u32).wrapping_mul(2_654_435_761) >> 24;
            seed ^ (x as u8) ^ ((i & 0xFF) as u8)
        })
        .collect()
}

fn rfc1071_checksum(initial: u32, data: &[u8]) -> u16 {
    let mut sum = initial;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = rem {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_sum(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: usize) -> u32 {
    u32::from(u16::from_be_bytes([src[0], src[1]]))
        + u32::from(u16::from_be_bytes([src[2], src[3]]))
        + u32::from(u16::from_be_bytes([dst[0], dst[1]]))
        + u32::from(u16::from_be_bytes([dst[2], dst[3]]))
        + u32::from(proto)
        + l4_len as u32
}

fn uncomp_pseudo_sum(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: usize) -> u16 {
    let mut s = pseudo_sum(src, dst, proto, l4_len);
    while (s >> 16) != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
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
    let csum = rfc1071_checksum(0, &l3[..IPV4_MIN_HDR_LEN]);
    l3[10..12].copy_from_slice(&csum.to_be_bytes());
    l3[IPV4_MIN_HDR_LEN..].copy_from_slice(l4);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_l4(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let hlen = TCP_MIN_HDR_LEN + opts.len();
    let mut seg = vec![0u8; hlen + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((hlen / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    seg[20..20 + opts.len()].copy_from_slice(opts);
    seg[hlen..].copy_from_slice(payload);
    let csum = rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_TCP, seg.len()), &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_udp_l4(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let mut seg = vec![0u8; ulen];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    seg[8..].copy_from_slice(payload);
    let mut csum = rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_UDP, ulen), &seg);
    if csum == 0 {
        csum = 0xFFFF;
    }
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

/// Independent RFC 791/793/1071 NIC TSO segmenter oracle verifying the exact
/// Hop-2 `virtio_net_hdr` and **uncomplemented partial pseudo-header checksum seed**
/// after Partition 0 NAPT rewrite (explicitly catches stale NAT partial checksums).
fn independent_nic_tso(hdr: P0NetHdr, eth_frame: &[u8], tso_on: bool) -> Vec<Vec<u8>> {
    assert!(eth_frame.len() >= ETH_HDR_LEN + IPV4_MIN_HDR_LEN);
    let eth = &eth_frame[..ETH_HDR_LEN];
    let l3 = &eth_frame[ETH_HDR_LEN..];
    assert_eq!(u16::from_be_bytes([eth[12], eth[13]]), ETH_TYPE_IPV4);
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([l3[2], l3[3]]));
    assert_eq!(total_len, l3.len());
    assert_eq!(
        ipv4_header_checksum(&l3[..ihl]).unwrap(),
        u16::from_be_bytes([l3[10], l3[11]])
    );
    let src: [u8; 4] = l3[12..16].try_into().unwrap();
    let dst: [u8; 4] = l3[16..20].try_into().unwrap();
    assert_eq!(src, P0_EXT_IP, "NAPT must translate source IP to P0_EXT_IP");

    if !tso_on {
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(hdr.flags, 0);
        assert!(
            eth_frame.len() <= MAX_ETH_FRAME_LEN,
            "TSO-off wire frame exceeded {MAX_ETH_FRAME_LEN} B: {}",
            eth_frame.len()
        );
        if l3[9] == IP_PROTO_TCP {
            let l4 = &l3[ihl..];
            assert_eq!(
                tcp_checksum_ipv4(&l3[..ihl], l4).unwrap(),
                u16::from_be_bytes([l4[16], l4[17]]),
                "bad TSO-off TCP checksum on wire"
            );
        } else if l3[9] == IP_PROTO_UDP {
            let l4 = &l3[ihl..];
            assert_eq!(
                udp_checksum_ipv4(&l3[..ihl], l4).unwrap(),
                u16::from_be_bytes([l4[6], l4[7]]),
                "bad TSO-off UDP checksum on wire"
            );
        }
        return vec![eth_frame.to_vec()];
    }

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
        assert_eq!(l3[9], IP_PROTO_TCP);
        assert_ne!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
        let l4 = &l3[ihl..];
        let tcp_hlen = usize::from(l4[12] >> 4) * 4;
        assert_eq!(usize::from(hdr.hdr_len), ETH_HDR_LEN + ihl + tcp_hlen);
        assert_eq!(usize::from(hdr.csum_start), ETH_HDR_LEN + ihl);
        assert_eq!(hdr.csum_offset, 16);
        assert!(hdr.gso_size > 0 && hdr.gso_size <= EXT_MSS);
        assert!(ihl + tcp_hlen + usize::from(hdr.gso_size) <= usize::from(EXT_MTU));
        // Explicitly catches NAT leaving a stale partial checksum seed on GSO_TCPV4!
        let stored_seed = u16::from_be_bytes([l4[16], l4[17]]);
        let expected_seed = uncomp_pseudo_sum(src, dst, IP_PROTO_TCP, l4.len());
        assert_eq!(
            stored_seed, expected_seed,
            "stale/corrupt partial pseudo-header checksum seed after NAPT on GSO_TCPV4!"
        );
        let base_id = u16::from_be_bytes([l3[4], l3[5]]);
        let base_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let payload = &l4[tcp_hlen..];
        let gso = usize::from(hdr.gso_size);
        let mut out = Vec::new();
        let mut off = 0usize;
        let mut idx = 0u16;
        while off < payload.len() {
            let chunk = (payload.len() - off).min(gso);
            let is_last = off + chunk == payload.len();
            let mut seg_l4 = Vec::with_capacity(tcp_hlen + chunk);
            seg_l4.extend_from_slice(&l4[..tcp_hlen]);
            seg_l4[4..8].copy_from_slice(&base_seq.wrapping_add(off as u32).to_be_bytes());
            if !is_last {
                seg_l4[13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            if idx > 0 {
                seg_l4[13] &= !TCP_FLAG_CWR;
            }
            seg_l4[16..18].copy_from_slice(&[0, 0]);
            seg_l4.extend_from_slice(&payload[off..off + chunk]);
            let csum = rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_TCP, seg_l4.len()), &seg_l4);
            seg_l4[16..18].copy_from_slice(&csum.to_be_bytes());
            let src_mac: [u8; 6] = eth[6..12].try_into().unwrap();
            let dst_mac: [u8; 6] = eth[0..6].try_into().unwrap();
            let seg = build_eth_ipv4(
                src_mac,
                dst_mac,
                src,
                dst,
                IP_PROTO_TCP,
                base_id.wrapping_add(idx),
                &seg_l4,
            );
            assert!(seg.len() <= MAX_ETH_FRAME_LEN);
            out.push(seg);
            off += chunk;
            idx = idx.wrapping_add(1);
        }
        out
    } else if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        let mut out_l3 = l3.to_vec();
        let csum_start = usize::from(hdr.csum_start) - ETH_HDR_LEN;
        let csum_off = usize::from(hdr.csum_offset);
        assert_eq!(csum_start, ihl);
        let l4 = &mut out_l3[csum_start..];
        let proto = l3[9];
        let stored_seed = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        let expected_seed = uncomp_pseudo_sum(src, dst, proto, l4.len());
        assert_eq!(
            stored_seed, expected_seed,
            "stale/corrupt partial seed after NAPT"
        );
        l4[csum_off..csum_off + 2].copy_from_slice(&[0, 0]);
        let mut csum = rfc1071_checksum(pseudo_sum(src, dst, proto, l4.len()), l4);
        if proto == IP_PROTO_UDP && csum == 0 {
            csum = 0xFFFF;
        }
        l4[csum_off..csum_off + 2].copy_from_slice(&csum.to_be_bytes());
        let mut out = eth.to_vec();
        out.extend_from_slice(&out_l3);
        vec![out]
    } else {
        vec![eth_frame.to_vec()]
    }
}

/// Complete real Partition 0 pipeline joined to the guest's shared `MockArenaView`.
struct RealP0Chain {
    p0_frame: MockP0Frame,
    arena: MockArenaView,
    backend: VirtioNetBackend,
    fwd: L3Forwarder,
    arp: ArpCache,
    driver: UpstreamNetDriver,
    gro: GroTable,
    tso_on: bool,
    gro_on: bool,
    now_ns: u64,
    // Stats observed on the external Ethernet wire.
    tso_paths_seen: Vec<TxPath>,
    p0_gso_tx_seen: usize,
    gro_super_segs_delivered: usize,
    hop1_rx_delivered: usize,
    dropped_tx: Vec<NetDropReason>,
    dropped_fwd: Vec<DropReason>,
    wire_tx_lens: Vec<usize>,
}

impl RealP0Chain {
    fn new(tso_on: bool, gro_on: bool, policy: EgressPolicy) -> (Self, MockArenaView) {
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
        .expect("VirtioNetBackend")
        .with_ext_mtu(EXT_MTU)
        .expect("with_ext_mtu");
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(P0_EXT_IP)).expect("L3Forwarder");
        fwd.register_agent(AGENT, policy).expect("register_agent");
        let mut arp =
            ArpCache::new(ArpConfig::new(P0_EXT_IP, P0_MAC, GATEWAY_IP)).expect("ArpCache");
        arp.insert_static(GATEWAY_IP, GW_MAC, 0).expect("static gw");
        let features = if tso_on {
            FEATURES_TSO_ON
        } else {
            FEATURES_TSO_OFF
        };
        let mut drv_cfg =
            UpstreamNetConfig::new(0, features, EXT_MSS, P0_MAC, GW_MAC).with_ext_mtu(EXT_MTU);
        drv_cfg.max_in_flight_descs = 256;
        let driver = UpstreamNetDriver::attach(drv_cfg).expect("UpstreamNetDriver");
        let gro = GroTable::new(GroConfig::new(EXT_MSS).with_ext_mtu(EXT_MTU)).expect("GroTable");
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
                gro_on,
                now_ns: 1_000_000,
                tso_paths_seen: Vec::new(),
                p0_gso_tx_seen: 0,
                gro_super_segs_delivered: 0,
                hop1_rx_delivered: 0,
                dropped_tx: Vec::new(),
                dropped_fwd: Vec::new(),
                wire_tx_lens: Vec::new(),
            },
            guest_arena,
        )
    }

    /// Drains guest TX through `VirtioNetBackend -> L3Forwarder -> UpstreamNetDriver`
    /// and returns finalized external Ethernet wire frames from `independent_nic_tso`.
    fn pump_tx_to_wire(&mut self) -> Vec<Vec<u8>> {
        let mut wire_frames = Vec::new();
        let staging_base = self.p0_frame.bounce_staging_range().base;
        let staging = self.p0_frame.clone_staging_view();

        loop {
            self.now_ns += 10_000;
            let mut captured = None;
            let res = self
                .backend
                .poll_tx_with_frame(&self.arena, &mut self.p0_frame, |hdr, l3| {
                    captured = Some((hdr, l3.to_vec()));
                })
                .expect("poll_tx");
            match res {
                TxPollResult::Empty => break,
                TxPollResult::Dropped(reason) => {
                    self.dropped_tx.push(reason);
                }
                TxPollResult::Forwarded(_) => {
                    let (hop1_hdr, hop1_l3) = captured.unwrap();
                    if hop1_hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                        self.p0_gso_tx_seen += 1;
                    }
                    match self.fwd.forward_outbound_with_arp(
                        AGENT,
                        hop1_hdr,
                        &hop1_l3,
                        self.now_ns,
                        &mut self.arp,
                    ) {
                        OutboundArpOutcome::Dropped { reason, .. } => {
                            self.dropped_fwd.push(reason);
                        }
                        OutboundArpOutcome::Send {
                            eth_src,
                            eth_dst,
                            hdr,
                            l3_payload,
                        } => {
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
                                .expect("submit_tx_frame_with_macs");
                            self.tso_paths_seen.push(summary.path);

                            let ops = std::mem::take(&mut self.p0_frame.submitted_bounce_io);
                            let mut comps = Vec::with_capacity(ops.len());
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
                                self.wire_tx_lens.push(eth.len());
                                for seg in independent_nic_tso(whdr, eth, self.tso_on) {
                                    wire_frames.push(seg);
                                }
                                comps.push(BounceIoComp {
                                    req_id: op.req_id,
                                    status: HvStatus::Ok as u32,
                                    bytes_done: op.len,
                                });
                            }
                            self.p0_frame.bounce_completions.extend(comps);
                            let polled = self
                                .driver
                                .poll_completions(&mut self.p0_frame, 256)
                                .expect("poll upstream TX comps");
                            assert!(polled.unexpected.is_empty());
                        }
                        other => panic!("unexpected forward_outbound_with_arp: {other:?}"),
                    }
                }
            }
        }
        wire_frames
    }

    /// Feeds one external Ethernet frame (from peer) into `UpstreamNetDriver ->
    /// L3Forwarder -> GroTable -> VirtioNetBackend::deliver_rx`.
    fn inject_wire_rx(&mut self, eth_frame: &[u8]) {
        assert!(eth_frame.len() <= MAX_ETH_FRAME_LEN);
        self.now_ns += 50_000;
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + eth_frame.len());
        raw.extend_from_slice(&plain_p0_hdr().encode());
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
        let polled = self
            .driver
            .poll_completions(&mut self.p0_frame, 4)
            .expect("poll RX comp");
        assert_eq!(polled.completed.len(), 1);
        assert_eq!(polled.completed[0].req_id, rx_req);
        let mut l3_buf = vec![0u8; 2048];
        let (dec_hdr, _eth, dec_len) = self
            .driver
            .read_rx_completion_into(&self.p0_frame, &polled.completed[0], &mut l3_buf)
            .expect("read_rx_completion_into");
        let (aid, in_hdr, in_l3) =
            match self
                .fwd
                .forward_inbound(dec_hdr, &l3_buf[..dec_len], self.now_ns)
            {
                InboundOutcome::Deliver {
                    agent_id,
                    hdr,
                    l3_payload,
                } => (agent_id, hdr, l3_payload),
                other => panic!("expected InboundOutcome::Deliver, got {other:?}"),
            };
        assert_eq!(aid, AGENT);
        if self.gro_on {
            let pkts = self.gro.ingest(aid.0, in_hdr, &in_l3, self.now_ns);
            self.deliver_gro_packets(pkts);
        } else {
            self.deliver_one_hop1(in_hdr, &in_l3);
        }
    }

    fn flush_gro_to_guest(&mut self) {
        if self.gro_on {
            let pkts = self.gro.flush_all();
            self.deliver_gro_packets(pkts);
        }
    }

    fn deliver_gro_packets(&mut self, pkts: Vec<partition0_io::GroPacket>) {
        for pkt in pkts {
            if pkt.hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                self.gro_super_segs_delivered += 1;
            }
            self.deliver_one_hop1(pkt.hdr, &pkt.payload);
        }
    }

    fn deliver_one_hop1(&mut self, hdr: P0NetHdr, l3: &[u8]) {
        let deliver = self
            .backend
            .deliver_rx_with_frame(&self.arena, &mut self.p0_frame, hdr, l3)
            .expect("deliver_rx");
        assert!(
            matches!(deliver, RxDeliverResult::Delivered { .. }),
            "expected Delivered, got {deliver:?}"
        );
        self.hop1_rx_delivered += 1;
    }

    fn has_guest_irq(&mut self) -> bool {
        !self.p0_frame.injected_events.is_empty() && {
            self.p0_frame.injected_events.clear();
            true
        }
    }
}

struct JoinedHaltingFrame {
    us: ScriptedUserSpace,
    dma: MockDmaRegion,
    boot_info: BootInfo,
    step: usize,
    pending_events: EventMask,
    p0: RealP0Chain,
    on_pump: Box<dyn FnMut(&mut RealP0Chain) -> bool>,
}

impl VerifiedFrame for JoinedHaltingFrame {
    type UserSpace = ScriptedUserSpace;
    type DmaRegion = MockDmaRegion;
    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }
    fn user_space(&self) -> &Self::UserSpace {
        &self.us
    }
    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.us
    }
    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma
    }
    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma
    }
    fn take_pending_events(&mut self) -> EventMask {
        let e = self.pending_events;
        self.pending_events = EventMask::EMPTY;
        e
    }
    fn set_events_masked(&mut self, _masked: bool) {}
    fn dma_notify(&mut self, _dev_queue_mask: u32) {
        if (self.on_pump)(&mut self.p0) {
            self.pending_events = self.pending_events.union(EventMask::VIRTIO_NET);
        }
    }
    fn arm_timer(&mut self, _deadline_ns: u64) {}
    fn monotonic_ns(&self) -> u64 {
        (self.step as u64) * 1_000_000
    }
    fn wall_clock_ns(&self) -> u64 {
        1_700_000_000_000_000_000
    }
    fn halt_until_event(&mut self) {
        self.step += 1;
        if (self.on_pump)(&mut self.p0) {
            self.pending_events = self.pending_events.union(EventMask::VIRTIO_NET);
        }
    }
    fn ack_snapshot_commit(&mut self, _ack: &hv_abi::SnapAck) -> Result<(), FrameError> {
        Ok(())
    }
}

struct JoinedTcpSummary {
    p0_gso_tx_seen: usize,
    tso_paths: Vec<TxPath>,
    gro_super_segs_delivered: usize,
    hop1_rx_delivered: usize,
}

fn run_joined_tcp_combo(tso_on: bool, gro_on: bool, payload: &[u8]) -> JoinedTcpSummary {
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (p0, guest_arena) = RealP0Chain::new(tso_on, gro_on, EgressPolicy::public_internet_only());

    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_arena).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, guest_arena);
    let l3_cfg = L3Config::new(
        GUEST_IPV4_ADDR,
        30,
        GUEST_GW_IP,
        EXT_MTU,
        EXT_MSS,
        0xCAFE_1004,
    )
    .unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let mut tbl_cfg = agent_socket_table_config(&l3_cfg);
    tbl_cfg.max_sockets = 4;
    tbl_cfg.max_extra_listener_slots = 4;
    tbl_cfg.tcp_rx_buf_bytes = 64 * 1024;
    tbl_cfg.tcp_tx_buf_bytes = 64 * 1024;
    let stack = SocketStack::new(iface, device, tbl_cfg).unwrap();

    #[derive(Default)]
    struct ExtPeer {
        connected: bool,
        nat_src_port: u16,
        peer_seq: u32,
        peer_acked: u32,
        expected_seq: u32,
        client_wnd: usize,
        rx_base_seq: u32,
        rx_map: BTreeMap<usize, u8>,
        pending_echo: VecDeque<u8>,
        fin_received: bool,
        fin_sent: bool,
        ip_id: u16,
    }
    let peer_state = Arc::new(Mutex::new(ExtPeer {
        peer_seq: 120_000,
        client_wnd: 64 * 1024,
        ip_id: 1,
        ..ExtPeer::default()
    }));
    let peer_pump = Arc::clone(&peer_state);
    let peer_check = Arc::clone(&peer_state);
    let stats_slot = Arc::new(Mutex::new(None::<JoinedTcpSummary>));
    let stats_pump = Arc::clone(&stats_slot);

    let on_pump: Box<dyn FnMut(&mut RealP0Chain) -> bool> = Box::new(move |p0| {
        let wire_tx = p0.pump_tx_to_wire();
        let mut st = peer_pump.lock().unwrap();
        let mut need_ack = false;

        for eth in wire_tx {
            assert!(eth.len() <= MAX_ETH_FRAME_LEN);
            let l3 = &eth[ETH_HDR_LEN..];
            if l3[9] != IP_PROTO_TCP {
                continue;
            }
            let ihl = usize::from(l3[0] & 0x0F) * 4;
            let l4 = &l3[ihl..];
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let doff = usize::from(l4[12] >> 4) * 4;
            let flags = l4[13];
            let wnd = usize::from(u16::from_be_bytes([l4[14], l4[15]]));
            let body = &l4[doff..];

            if (flags & TCP_FLAG_SYN) != 0 && !st.connected {
                st.connected = true;
                st.nat_src_port = sp;
                st.rx_base_seq = seq.wrapping_add(1);
                st.expected_seq = seq.wrapping_add(1);
                st.client_wnd = wnd;
                let opts = [2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8];
                let sa_l4 = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    REMOTE_PORT,
                    sp,
                    st.peer_seq,
                    st.expected_seq,
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    &opts,
                    &[],
                );
                let sa_eth = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    REMOTE_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    st.ip_id,
                    &sa_l4,
                );
                st.ip_id = st.ip_id.wrapping_add(1);
                st.peer_seq = st.peer_seq.wrapping_add(1);
                st.peer_acked = st.peer_seq;
                p0.inject_wire_rx(&sa_eth);
            } else if st.connected && (flags & TCP_FLAG_RST) == 0 {
                assert_eq!(sp, st.nat_src_port, "NAPT port drifted mid-connection");
                if (flags & TCP_FLAG_ACK) != 0 {
                    st.peer_acked = ack;
                    st.client_wnd = wnd;
                }
                if !body.is_empty() {
                    let rel = seq.wrapping_sub(st.rx_base_seq) as usize;
                    for (i, &b) in body.iter().enumerate() {
                        st.rx_map.insert(rel + i, b);
                    }
                    if seq == st.expected_seq {
                        st.expected_seq = st.expected_seq.wrapping_add(body.len() as u32);
                        st.pending_echo.extend(body.iter().copied());
                        loop {
                            let next_rel = st.expected_seq.wrapping_sub(st.rx_base_seq) as usize;
                            if let Some(&b) = st.rx_map.get(&next_rel) {
                                st.pending_echo.push_back(b);
                                st.expected_seq = st.expected_seq.wrapping_add(1);
                            } else {
                                break;
                            }
                        }
                    }
                    need_ack = true;
                }
                if (flags & TCP_FLAG_FIN) != 0
                    && seq.wrapping_add(body.len() as u32) == st.expected_seq
                {
                    st.fin_received = true;
                    st.expected_seq = st.expected_seq.wrapping_add(1);
                    need_ack = true;
                }
            }
        }

        // Send echoed data strictly as <= 1500 B IPv4 / <= 1514 B Ethernet segments
        // so real Partition 0 `GroTable` performs actual RX coalescing when `gro_on == true`!
        if st.connected && !st.pending_echo.is_empty() {
            let in_flight = st.peer_seq.wrapping_sub(st.peer_acked) as usize;
            let mut avail_wnd = st.client_wnd.saturating_sub(in_flight);
            while !st.pending_echo.is_empty() && avail_wnd > 0 {
                let take = st
                    .pending_echo
                    .len()
                    .min(usize::from(EXT_MSS))
                    .min(avail_wnd);
                let chunk: Vec<u8> = st.pending_echo.drain(..take).collect();
                let is_tail = st.pending_echo.is_empty() || avail_wnd == take;
                let flags = if is_tail {
                    TCP_FLAG_ACK | TCP_FLAG_PSH
                } else {
                    TCP_FLAG_ACK
                };
                let l4 = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    REMOTE_PORT,
                    st.nat_src_port,
                    st.peer_seq,
                    st.expected_seq,
                    flags,
                    &[],
                    &chunk,
                );
                let eth = build_eth_ipv4(
                    GW_MAC,
                    P0_MAC,
                    REMOTE_IP,
                    P0_EXT_IP,
                    IP_PROTO_TCP,
                    st.ip_id,
                    &l4,
                );
                st.ip_id = st.ip_id.wrapping_add(1);
                st.peer_seq = st.peer_seq.wrapping_add(chunk.len() as u32);
                avail_wnd = avail_wnd.saturating_sub(chunk.len());
                p0.inject_wire_rx(&eth);
            }
            p0.flush_gro_to_guest();
        } else if need_ack && st.connected {
            let flags = if st.fin_received && !st.fin_sent && st.pending_echo.is_empty() {
                st.fin_sent = true;
                TCP_FLAG_ACK | TCP_FLAG_FIN
            } else {
                TCP_FLAG_ACK
            };
            let l4 = build_tcp_l4(
                REMOTE_IP,
                P0_EXT_IP,
                REMOTE_PORT,
                st.nat_src_port,
                st.peer_seq,
                st.expected_seq,
                flags,
                &[],
                &[],
            );
            if (flags & TCP_FLAG_FIN) != 0 {
                st.peer_seq = st.peer_seq.wrapping_add(1);
            }
            let eth = build_eth_ipv4(
                GW_MAC,
                P0_MAC,
                REMOTE_IP,
                P0_EXT_IP,
                IP_PROTO_TCP,
                st.ip_id,
                &l4,
            );
            st.ip_id = st.ip_id.wrapping_add(1);
            p0.inject_wire_rx(&eth);
            p0.flush_gro_to_guest();
        }

        *stats_pump.lock().unwrap() = Some(JoinedTcpSummary {
            p0_gso_tx_seen: p0.p0_gso_tx_seen,
            tso_paths: p0.tso_paths_seen.clone(),
            gro_super_segs_delivered: p0.gro_super_segs_delivered,
            hop1_rx_delivered: p0.hop1_rx_delivered,
        });
        p0.has_guest_irq()
    });

    let expected = payload.to_vec();
    let expected_cb = expected.clone();
    let mut phase = 0u32;
    let mut fd = -1i64;
    let mut epfd = -1i64;
    let mut sent = 0usize;
    let mut recvd = Vec::with_capacity(payload.len());
    let addr_va = 0x50_0000u64;
    let tx_va = 0x51_0000u64;
    let rx_va = 0x52_0000u64;
    let mut mapped = false;
    let mut last_send_blocked = false;
    let mut switched_to_rx_only = false;

    let cb: RunUserCb = Box::new(move |us, regs| {
        if !mapped {
            mapped = true;
            return syscall_exit(9, addr_va, 0x3_0000, 3, 0x32, u64::MAX, 0, regs);
        }
        match phase {
            0 => {
                assert_eq!(regs.rax, addr_va);
                let sa = SockAddrIn::from_v4(SocketAddrV4::new(REMOTE_IP, REMOTE_PORT)).to_bytes();
                us.copy_to_user(1, addr_va, &sa).unwrap();
                phase = 1;
                syscall_exit(
                    SYS_SOCKET,
                    AF_INET as u64,
                    (SOCK_STREAM | SOCK_NONBLOCK) as u64,
                    0,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            1 => {
                fd = regs.rax as i64;
                assert!(fd >= 0);
                phase = 10;
                syscall_exit(291, 0, 0, 0, 0, 0, 0, regs)
            }
            10 => {
                epfd = regs.rax as i64;
                let mut ev = [0u8; 12];
                ev[0..4].copy_from_slice(&5u32.to_le_bytes());
                ev[4..12].copy_from_slice(&(fd as u64).to_le_bytes());
                us.copy_to_user(1, addr_va + 64, &ev).unwrap();
                phase = 11;
                syscall_exit(233, epfd as u64, 1, fd as u64, addr_va + 64, 0, 0, regs)
            }
            11 => {
                assert_eq!(regs.rax, 0);
                phase = 2;
                syscall_exit(SYS_CONNECT, fd as u64, addr_va, 16, 0, 0, 0, regs)
            }
            2 => {
                let ret = regs.rax as i64;
                assert!(
                    ret == -(Errno::EINPROGRESS.as_i32() as i64)
                        || ret == -(Errno::EALREADY.as_i32() as i64)
                );
                phase = 12;
                syscall_exit(232, epfd as u64, addr_va + 128, 4, u64::MAX, 0, 0, regs)
            }
            12 => {
                last_send_blocked = false;
                if sent < expected_cb.len() {
                    let chunk = (expected_cb.len() - sent).min(16 * 1024);
                    us.copy_to_user(1, tx_va, &expected_cb[sent..sent + chunk])
                        .unwrap();
                    phase = 3;
                    syscall_exit(SYS_SENDTO, fd as u64, tx_va, chunk as u64, 0, 0, 0, regs)
                } else {
                    phase = 4;
                    syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs)
                }
            }
            13 => {
                assert_eq!(regs.rax, 0);
                phase = 12;
                syscall_exit(232, epfd as u64, addr_va + 128, 4, u64::MAX, 0, 0, regs)
            }
            3 => {
                let ret = regs.rax as i64;
                if ret > 0 {
                    sent += ret as usize;
                    last_send_blocked = false;
                } else {
                    assert!(
                        ret == -(Errno::EAGAIN.as_i32() as i64)
                            || ret == -(Errno::ENOTCONN.as_i32() as i64)
                            || ret == -(Errno::EINPROGRESS.as_i32() as i64)
                    );
                    last_send_blocked = true;
                }
                phase = 4;
                syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs)
            }
            4 => {
                let ret = regs.rax as i64;
                let last_recv_blocked = if ret > 0 {
                    let n = ret as usize;
                    let mut tmp = vec![0u8; n];
                    us.copy_from_user(1, rx_va, &mut tmp).unwrap();
                    recvd.extend_from_slice(&tmp);
                    false
                } else {
                    assert!(
                        ret == -(Errno::EAGAIN.as_i32() as i64)
                            || ret == -(Errno::ENOTCONN.as_i32() as i64)
                    );
                    true
                };
                if recvd.len() == expected_cb.len() {
                    assert_eq!(recvd, expected_cb, "joined TCP echo mismatch");
                    phase = 5;
                    syscall_exit(SYS_SHUTDOWN, fd as u64, SHUT_WR as u64, 0, 0, 0, 0, regs)
                } else if sent == expected_cb.len() && !switched_to_rx_only {
                    switched_to_rx_only = true;
                    let mut ev = [0u8; 12];
                    ev[0..4].copy_from_slice(&1u32.to_le_bytes());
                    ev[4..12].copy_from_slice(&(fd as u64).to_le_bytes());
                    us.copy_to_user(1, addr_va + 64, &ev).unwrap();
                    phase = 13;
                    syscall_exit(233, epfd as u64, 3, fd as u64, addr_va + 64, 0, 0, regs)
                } else if (last_send_blocked || sent == expected_cb.len()) && last_recv_blocked {
                    phase = 12;
                    syscall_exit(232, epfd as u64, addr_va + 128, 4, u64::MAX, 0, 0, regs)
                } else if sent < expected_cb.len() {
                    let chunk = (expected_cb.len() - sent).min(16 * 1024);
                    us.copy_to_user(1, tx_va, &expected_cb[sent..sent + chunk])
                        .unwrap();
                    phase = 3;
                    syscall_exit(SYS_SENDTO, fd as u64, tx_va, chunk as u64, 0, 0, 0, regs)
                } else {
                    phase = 4;
                    syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs)
                }
            }
            5 => {
                phase = 6;
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            6 => {
                phase = 7;
                syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
            }
            _ => unreachable!(),
        }
    });

    let frame = JoinedHaltingFrame {
        us: ScriptedUserSpace {
            inner: MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256),
            cb,
        },
        dma: MockDmaRegion::new(STATIC_DMA_ARENA_SIZE),
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        p0,
        on_pump,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(40_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(5)).unwrap();
    kernel.attach_net(stack);
    assert_eq!(kernel.run().unwrap(), 0);

    let st = peer_check.lock().unwrap();
    let peer_got: Vec<u8> = (0..payload.len())
        .map(|i| *st.rx_map.get(&i).unwrap())
        .collect();
    assert_eq!(peer_got, payload, "external peer received mismatch");
    let summary = stats_slot.lock().unwrap().take().unwrap();
    summary
}

#[test]
fn it04_joined_tcp_bulk_all_4_tso_gro_combos() {
    let payload = pattern_bytes(0x6D, 131_072); // 128 KiB bulk transfer over 1,500 B path

    let tso_on_gro_on = run_joined_tcp_combo(true, true, &payload);
    let tso_off_gro_on = run_joined_tcp_combo(false, true, &payload);
    let tso_on_gro_off = run_joined_tcp_combo(true, false, &payload);
    let tso_off_gro_off = run_joined_tcp_combo(false, false, &payload);

    for (label, s, expect_tso, expect_gro) in [
        ("TSO_ON+GRO_ON", &tso_on_gro_on, true, true),
        ("TSO_OFF+GRO_ON", &tso_off_gro_on, false, true),
        ("TSO_ON+GRO_OFF", &tso_on_gro_off, true, false),
        ("TSO_OFF+GRO_OFF", &tso_off_gro_off, false, false),
    ] {
        assert!(
            s.p0_gso_tx_seen > 0,
            "{label}: expected real guest GSO_TCPV4 TX reaching Partition 0"
        );
        if expect_tso {
            assert!(
                s.tso_paths.contains(&TxPath::Tso4PassThrough),
                "{label}: expected TxPath::Tso4PassThrough"
            );
        } else {
            assert!(
                s.tso_paths.contains(&TxPath::SwGsoTcp4),
                "{label}: expected TxPath::SwGsoTcp4"
            );
        }
        if expect_gro {
            assert!(
                s.gro_super_segs_delivered > 0,
                "{label}: expected real GroTable coalesced super-segments delivered to guest"
            );
        } else {
            assert_eq!(
                s.gro_super_segs_delivered, 0,
                "{label}: GRO off must not emit GSO super-segments"
            );
        }
    }
    assert!(
        tso_on_gro_on.hop1_rx_delivered < tso_on_gro_off.hop1_rx_delivered,
        "GRO ON must deliver fewer Hop-1 RX packets than GRO OFF (on={}, off={})",
        tso_on_gro_on.hop1_rx_delivered,
        tso_on_gro_off.hop1_rx_delivered
    );
    assert!(
        tso_off_gro_on.hop1_rx_delivered < tso_off_gro_off.hop1_rx_delivered,
        "GRO ON must deliver fewer Hop-1 RX packets than GRO OFF under TSO OFF (on={}, off={})",
        tso_off_gro_on.hop1_rx_delivered,
        tso_off_gro_off.hop1_rx_delivered
    );
}

#[test]
fn it04_joined_udp_mtu_and_egress_isolation() {
    let sizes: &[usize] = &[1200, 1280, 1472, 1473, 1500, 4096];
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (p0, guest_arena) = RealP0Chain::new(false, true, EgressPolicy::public_internet_only());

    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_arena).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, guest_arena);
    let l3_cfg = L3Config::new(
        GUEST_IPV4_ADDR,
        30,
        GUEST_GW_IP,
        EXT_MTU,
        EXT_MSS,
        0xBEEF_1004,
    )
    .unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let stack = SocketStack::new(iface, device, agent_socket_table_config(&l3_cfg)).unwrap();

    let seen_eth_lens = Arc::new(Mutex::new(Vec::<usize>::new()));
    let seen_eth_pump = Arc::clone(&seen_eth_lens);
    let meta_drops = Arc::new(Mutex::new(0usize));
    let meta_drops_pump = Arc::clone(&meta_drops);

    let on_pump: Box<dyn FnMut(&mut RealP0Chain) -> bool> = Box::new(move |p0| {
        let before = p0.dropped_fwd.len();
        let wire_tx = p0.pump_tx_to_wire();
        *meta_drops_pump.lock().unwrap() += p0.dropped_fwd[before..]
            .iter()
            .filter(|&&r| r == DropReason::MetadataBlocked)
            .count();
        for eth in wire_tx {
            assert!(
                eth.len() <= MAX_ETH_FRAME_LEN,
                "joined UDP wire frame exceeded {MAX_ETH_FRAME_LEN} B: {}",
                eth.len()
            );
            seen_eth_pump.lock().unwrap().push(eth.len());
            let l3 = &eth[ETH_HDR_LEN..];
            assert_eq!(l3[9], IP_PROTO_UDP);
            let nat_port = u16::from_be_bytes([l3[20], l3[21]]);
            let body = &l3[28..];
            let reply_l4 = build_udp_l4(REMOTE_IP, P0_EXT_IP, REMOTE_PORT, nat_port, body);
            let reply_eth = build_eth_ipv4(
                GW_MAC,
                P0_MAC,
                REMOTE_IP,
                P0_EXT_IP,
                IP_PROTO_UDP,
                99,
                &reply_l4,
            );
            p0.inject_wire_rx(&reply_eth);
        }
        p0.has_guest_irq()
    });

    let addr_va = 0x50_0000u64;
    let tx_va = 0x51_0000u64;
    let rx_va = 0x52_0000u64;
    let mut mapped = false;
    let mut phase = 0u32;
    let mut idx = 0usize;
    let mut fd = -1i64;
    let sizes_vec = sizes.to_vec();

    let cb: RunUserCb = Box::new(move |us, regs| {
        if !mapped {
            mapped = true;
            return syscall_exit(9, addr_va, 0x3_0000, 3, 0x32, u64::MAX, 0, regs);
        }
        match phase {
            0 => {
                let sa = SockAddrIn::from_v4(SocketAddrV4::new(REMOTE_IP, REMOTE_PORT)).to_bytes();
                us.copy_to_user(1, addr_va, &sa).unwrap();
                let meta_sa =
                    SockAddrIn::from_v4(SocketAddrV4::new([169, 254, 169, 254], 80)).to_bytes();
                us.copy_to_user(1, addr_va + 32, &meta_sa).unwrap();
                phase = 1;
                syscall_exit(
                    SYS_SOCKET,
                    AF_INET as u64,
                    SOCK_DGRAM as u64,
                    0,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            1 => {
                fd = regs.rax as i64;
                assert!(fd >= 0);
                // First send a packet to cloud metadata (169.254.169.254:80); guest permits UDP,
                // Partition 0 L3Forwarder MUST drop it fail-closed with zero wire output!
                us.copy_to_user(1, tx_va, b"imds").unwrap();
                phase = 10;
                syscall_exit(SYS_SENDTO, fd as u64, tx_va, 4, 0, addr_va + 32, 16, regs)
            }
            10 => {
                assert_eq!(regs.rax as i64, 4);
                let sz = sizes_vec[idx];
                let body = pattern_bytes(0x40 + idx as u8, sz);
                us.copy_to_user(1, tx_va, &body).unwrap();
                phase = 2;
                syscall_exit(
                    SYS_SENDTO, fd as u64, tx_va, sz as u64, 0, addr_va, 16, regs,
                )
            }
            2 => {
                let sz = sizes_vec[idx];
                let ret = regs.rax as i64;
                if sz <= MAX_UDP_PAYLOAD {
                    assert_eq!(ret, sz as i64);
                    phase = 3;
                    syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs)
                } else {
                    assert_eq!(ret, -(Errno::EMSGSIZE.as_i32() as i64));
                    idx += 1;
                    if idx == sizes_vec.len() {
                        phase = 4;
                        syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
                    } else {
                        let next_sz = sizes_vec[idx];
                        let body = pattern_bytes(0x40 + idx as u8, next_sz);
                        us.copy_to_user(1, tx_va, &body).unwrap();
                        syscall_exit(
                            SYS_SENDTO,
                            fd as u64,
                            tx_va,
                            next_sz as u64,
                            0,
                            addr_va,
                            16,
                            regs,
                        )
                    }
                }
            }
            3 => {
                let sz = sizes_vec[idx];
                assert_eq!(regs.rax as i64, sz as i64);
                let mut got = vec![0u8; sz];
                us.copy_from_user(1, rx_va, &mut got).unwrap();
                assert_eq!(got, pattern_bytes(0x40 + idx as u8, sz));
                idx += 1;
                if idx == sizes_vec.len() {
                    phase = 4;
                    syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
                } else {
                    let next_sz = sizes_vec[idx];
                    let body = pattern_bytes(0x40 + idx as u8, next_sz);
                    us.copy_to_user(1, tx_va, &body).unwrap();
                    phase = 2;
                    syscall_exit(
                        SYS_SENDTO,
                        fd as u64,
                        tx_va,
                        next_sz as u64,
                        0,
                        addr_va,
                        16,
                        regs,
                    )
                }
            }
            4 => {
                phase = 5;
                syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
            }
            _ => unreachable!(),
        }
    });

    let frame = JoinedHaltingFrame {
        us: ScriptedUserSpace {
            inner: MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256),
            cb,
        },
        dma: MockDmaRegion::new(STATIC_DMA_ARENA_SIZE),
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        p0,
        on_pump,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(2_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(13)).unwrap();
    kernel.attach_net(stack);
    assert_eq!(kernel.run().unwrap(), 0);
    assert_eq!(
        *meta_drops.lock().unwrap(),
        1,
        "metadata egress must be blocked by L3Forwarder"
    );
    assert_eq!(&*seen_eth_lens.lock().unwrap(), &[1242, 1322, 1514]);

    // Also test a hostile 1,501 B GSO_NONE UDP frame injected directly into the shared Hop-1 TX
    // ring (bypassing net-core), proving Partition 0 actively drops it as FrameTooLarge,
    // plus tiny Stage 2 nit checks (ext_mtu=576 boundary, GroConfig ext_mss+40, deliver_rx_frame,
    // IPv6 ext_mss < ext_mtu - 60).
    let (mut p0_b, arena_b) = RealP0Chain::new(false, true, EgressPolicy::public_internet_only());
    let mut guest_b = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &arena_b).unwrap();
    guest_b.fill_rx(&arena_b).unwrap();
    let big_l4 = build_udp_l4(GUEST_IPV4_ADDR, REMOTE_IP, 40_000, 443, &[0x99; 1473]);
    let big_eth = build_eth_ipv4(
        P0_MAC,
        GW_MAC,
        GUEST_IPV4_ADDR,
        REMOTE_IP,
        IP_PROTO_UDP,
        1,
        &big_l4,
    );
    let big_l3 = &big_eth[ETH_HDR_LEN..];
    assert_eq!(big_l3.len(), 1501);
    let ring_base = VIRTIO_NET_TX_RING.offset;
    let data_base = VIRTIO_NET_TX_DATA.offset;
    let avail_idx = arena_b
        .load_u16_acquire(ring_base + VRING_AVAIL_IDX_OFFSET)
        .unwrap();
    let slot = (avail_idx % 256) as usize;
    let mut raw_hop1 = Vec::with_capacity(VIRTIO_NET_HDR_LEN + big_l3.len());
    raw_hop1.extend_from_slice(&plain_p0_hdr().encode());
    raw_hop1.extend_from_slice(big_l3);
    arena_b.write_bytes(data_base, &raw_hop1).unwrap();
    let mut desc = [0u8; VRING_DESC_SIZE];
    desc[0..8].copy_from_slice(&(data_base as u64).to_le_bytes());
    desc[8..12].copy_from_slice(&(raw_hop1.len() as u32).to_le_bytes());
    arena_b
        .write_bytes(
            ring_base + VRING_DESC_OFFSET + slot * VRING_DESC_SIZE,
            &desc,
        )
        .unwrap();
    arena_b
        .store_u16_release(ring_base + VRING_AVAIL_RING_OFFSET + slot * 2, slot as u16)
        .unwrap();
    arena_b.fence_seq_cst();
    arena_b
        .store_u16_release(
            ring_base + VRING_AVAIL_IDX_OFFSET,
            avail_idx.wrapping_add(1),
        )
        .unwrap();
    let leaked = p0_b.pump_tx_to_wire();
    assert!(leaked.is_empty());
    assert_eq!(p0_b.dropped_tx, vec![NetDropReason::FrameTooLarge]);

    // Nit checks: deliver_rx_frame, exact MIN_EXT_MTU=576 boundary, GroConfig ext_mss+40,
    // and IPv6 SYN MSS clamping to ext_mss when ext_mss < ext_mtu - 60.
    let small_l4 = build_udp_l4(REMOTE_IP, GUEST_IPV4_ADDR, 443, 40_000, b"ok-frame");
    let small_eth = build_eth_ipv4(
        GW_MAC,
        P0_MAC,
        REMOTE_IP,
        GUEST_IPV4_ADDR,
        IP_PROTO_UDP,
        2,
        &small_l4,
    );
    let mut raw_rx_frame = Vec::with_capacity(VIRTIO_NET_HDR_LEN + small_eth.len() - ETH_HDR_LEN);
    raw_rx_frame.extend_from_slice(&plain_p0_hdr().encode());
    raw_rx_frame.extend_from_slice(&small_eth[ETH_HDR_LEN..]);
    let mut noop_inj = partition0_io::P0FrameEventInjector(&mut p0_b.p0_frame);
    assert!(matches!(
        p0_b.backend
            .deliver_rx_frame(&arena_b, &mut noop_inj, &raw_rx_frame)
            .unwrap(),
        RxDeliverResult::Delivered { .. }
    ));
    assert!(GroTable::new(GroConfig::new(536).with_ext_mtu(576)).is_ok());
    assert!(GroTable::new(GroConfig::new(1460).with_ext_mtu(1499)).is_err());
    assert!(
        UpstreamNetConfig::new(0, FEATURES_TSO_OFF, 536, P0_MAC, GW_MAC)
            .with_ext_mtu(576)
            .validate()
            .is_ok()
    );
    let mut v6_syn = vec![0u8; IPV6_HDR_LEN + 24];
    v6_syn[0] = 0x60;
    v6_syn[4..6].copy_from_slice(&24u16.to_be_bytes());
    v6_syn[6] = IP_PROTO_TCP;
    v6_syn[7] = 64;
    v6_syn[IPV6_HDR_LEN + 12] = 0x60;
    v6_syn[IPV6_HDR_LEN + 13] = TCP_FLAG_SYN;
    v6_syn[IPV6_HDR_LEN + 20..IPV6_HDR_LEN + 24].copy_from_slice(&[
        2,
        4,
        (9000u16 >> 8) as u8,
        9000u16 as u8,
    ]);
    let clamped = validate_and_clamp_ipv6_packet_with_mtu(
        NetDirection::Tx,
        1500,
        1400, // 1400 < 1500 - 60 (1440), so ext_mss wins
        plain_p0_hdr(),
        &mut v6_syn,
    )
    .expect("IPv6 SYN clamp ext_mss");
    assert_eq!(clamped.new_mss, Some(1400));
    let mut dummy = vec![0u8; 2048];
    assert!(decode_rx_frame_into_with_mtu(&raw_rx_frame, 1500, 1460, &mut dummy).is_err());
}
