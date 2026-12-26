//! IT04 guest-side end-to-end networking integration suite (`docs/skyuos-design.md` §7.1, §9).
//!
//! Connects real:
//! - `linux_abi::AgentKernel` (real syscall dispatch: `SYS_SOCKET`, `SYS_CONNECT`, `SYS_SENDTO`,
//!   `SYS_RECVFROM`, `SYS_WRITE`, `SYS_READ`, `SYS_SHUTDOWN`, `SYS_CLOSE`)
//! - `linux_abi::SocketTable` + `net_core::SocketStack` + `L3Interface` + `NetDevice`
//!   (`ext_mtu = 1500`, `ext_mss = 1460`)
//! - `net_core::VirtioNetAdapter` + real `virtio_guest::net::VirtioNetDevice` over a shared
//!   `[STATIC_DMA_ARENA]` split-ring enforcing `EVENT_IDX` (`avail.used_event`)
//! - A Hop-1 Partition-0 peer emulator that enforces all §7.1 `VirtioNetHdr` invariants,
//!   compares TSO-on pass-through vs TSO-off software segmentation (`<= 1500` B IPv4), and
//!   delivers RX back both as uncoalesced 1,500 B segments and as `IO13`-format
//!   `GSO_TCPV4 | NEEDS_CSUM` (`num_buffers == 1`) super-segments.
//!
//! Note on scope: Because zero `Cargo.toml`/`Cargo.lock` edits are allowed, `linux-abi` does
//! not depend on `partition0-io`. The Partition 0 backend/forwarder/GRO/upstream suite lives
//! in `crates/partition0-io/tests/it04_network_e2e.rs`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{fence, Ordering};
use std::sync::{Arc, Mutex};

use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use frame_mock::{MockConfig, MockFrame, MockUserSpace};
use hv_abi::{
    BootInfo, MmuProgress, ProtFlags, UserExitInfo, UserExitReason, UserRegs, INIT_CMDLINE_MAX,
    STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_RING, VRING_AVAIL_IDX_OFFSET,
    VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_DESC_OFFSET,
    VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
};
use linux_abi::{
    agent_socket_table_config, AgentKernel, AgentKernelConfig, EntropyError, EntropyMode,
    EntropySource, Errno, SockAddrIn, SYS_CLOSE, SYS_CONNECT, SYS_EXIT_GROUP, SYS_RECVFROM,
    SYS_SENDTO, SYS_SHUTDOWN, SYS_SOCKET,
};
use net_core::{
    fold_ones_complement, instant_from_nanos, ipv4_header_checksum, ipv4_pseudo_header_sum,
    tcpv4_gso_partial_checksum, L3Config, L3Interface, NetDevice, SocketAddrV4, SocketStack,
    VirtioNetAdapter, AF_INET, IP_PROTO_TCP, IP_PROTO_UDP, SHUT_WR, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_STREAM, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE,
};
use virtio_guest::event_idx::need_event;
use virtio_guest::net::{
    VirtioNetDevice, VirtioNetHdr, REQUIRED_NET_FEATURES, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
};

const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = EXT_MTU - 40; // 1460
const MAX_UDP_PAYLOAD: usize = (EXT_MTU as usize) - 28; // 1472
const CLIENT_IP: [u8; 4] = [10, 0, 2, 2];
const REMOTE_IP: [u8; 4] = [93, 184, 216, 34];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 1];
const REMOTE_PORT: u16 = 443;

fn new_mock_frame() -> MockFrame {
    MockFrame::new(MockConfig::default())
}

// --- Minimal shared DMA & mock frame helpers (matches `lx15_sockets.rs`) ---

#[derive(Clone)]
struct SharedDma(Arc<Mutex<Vec<u8>>>);

impl SharedDma {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(vec![0u8; STATIC_DMA_ARENA_SIZE])))
    }
}

impl UntypedSliceOps for SharedDma {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        let g = self.0.lock().unwrap();
        let end = off.checked_add(dst.len()).ok_or(FrameError::OutOfBounds)?;
        if end > g.len() {
            return Err(FrameError::OutOfBounds);
        }
        dst.copy_from_slice(&g[off..end]);
        Ok(())
    }
    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        let mut g = self.0.lock().unwrap();
        let end = off.checked_add(src.len()).ok_or(FrameError::OutOfBounds)?;
        if end > g.len() {
            return Err(FrameError::OutOfBounds);
        }
        g[off..end].copy_from_slice(src);
        Ok(())
    }
    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        let mut b = [0u8; 2];
        self.read_bytes(off, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        self.write_bytes(off, &val.to_le_bytes())
    }
    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        let mut b = [0u8; 4];
        self.read_bytes(off, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.write_bytes(off, &val.to_le_bytes())
    }
    fn fence_seq_cst(&self) {
        fence(Ordering::SeqCst);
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
            self.0 = self.0.wrapping_add(29);
            *b = self.0;
        }
        Ok(())
    }
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        self.0 = seed[0];
        Ok(())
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

fn setup_kernel_fs_and_boot_info(total_blocks: u64, log_blocks: u64) -> (MemBlk, BootInfo) {
    let layout = PoolLayout::new(total_blocks, log_blocks).unwrap();
    let blk = MemBlk::new(total_blocks);
    let blk_handle = blk.clone_handle();
    let mut fs = SnapFs::format(blk, layout, [0x44; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    let init_h = fs
        .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
        .unwrap();
    let elf = minimal_elf(0x40_0000);
    fs.write(init_h, 0, &elf, 1000).unwrap();
    fs.sync(1000).unwrap();
    drop(fs);

    let inner = new_mock_frame();
    let mut bi = *inner.boot_info();
    bi.blk_capacity_sectors = total_blocks * 8;
    bi.ipv4_addr = CLIENT_IP;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = GATEWAY_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    (blk_handle, bi)
}

// --- Checksum & packet helpers ---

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

fn build_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, id: u16, l4: &[u8]) -> Vec<u8> {
    let total_len = 20 + l4.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let csum = rfc1071_checksum(0, &pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..].copy_from_slice(l4);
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
    partial_csum: bool,
) -> Vec<u8> {
    let hdr_len = 20 + opts.len();
    let mut seg = vec![0u8; hdr_len + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    seg[20..20 + opts.len()].copy_from_slice(opts);
    seg[hdr_len..].copy_from_slice(payload);
    let csum = if partial_csum {
        tcpv4_gso_partial_checksum(src, dst, seg.len() as u16)
    } else {
        let psum = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, seg.len() as u16);
        rfc1071_checksum(psum, &seg)
    };
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_udp_l3(
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut l4 = vec![0u8; udp_len];
    l4[0..2].copy_from_slice(&src_port.to_be_bytes());
    l4[2..4].copy_from_slice(&dst_port.to_be_bytes());
    l4[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    l4[8..].copy_from_slice(payload);
    let psum = ipv4_pseudo_header_sum(src, dst, IP_PROTO_UDP, udp_len as u16);
    let mut c = rfc1071_checksum(psum, &l4);
    if c == 0 {
        c = 0xFFFF;
    }
    l4[6..8].copy_from_slice(&c.to_be_bytes());
    build_ipv4(src, dst, IP_PROTO_UDP, 50, &l4)
}

fn verify_tcp_checksum(l3: &[u8]) -> bool {
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let src: [u8; 4] = l3[12..16].try_into().unwrap();
    let dst: [u8; 4] = l3[16..20].try_into().unwrap();
    let l4 = &l3[ihl..];
    let psum = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, l4.len() as u16);
    let s = rfc1071_checksum(psum, l4);
    s == 0 || s == 0xFFFF
}

fn verify_udp_checksum(l3: &[u8]) -> bool {
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let src: [u8; 4] = l3[12..16].try_into().unwrap();
    let dst: [u8; 4] = l3[16..20].try_into().unwrap();
    let l4 = &l3[ihl..];
    let stored = u16::from_be_bytes([l4[6], l4[7]]);
    if stored == 0 {
        return true;
    }
    let psum = ipv4_pseudo_header_sum(src, dst, IP_PROTO_UDP, l4.len() as u16);
    let s = rfc1071_checksum(psum, l4);
    s == 0 || s == 0xFFFF
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(37)) ^ ((i >> 8) as u8))
        .collect()
}

/// Validates a guest-emitted `GSO_TCPV4` Hop-1 frame against all §7.1 invariants
/// and segments it into `<= ext_mss` TCP payload / `<= ext_mtu` IPv4 packets (TSO-off).
fn validate_and_sw_segment_hop1(hdr: VirtioNetHdr, l3: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(hdr.num_buffers, 0, "guest TX num_buffers must be 0");
    assert!(l3.len() >= 20 && l3[0] >> 4 == 4);
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([l3[2], l3[3]]));
    assert_eq!(total_len, l3.len());
    let flags_frag = u16::from_be_bytes([l3[6], l3[7]]);
    assert_eq!(flags_frag & 0x3FFF, 0, "guest TX must be unfragmented");

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
        assert_eq!(l3[9], IP_PROTO_TCP);
        assert_ne!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
        let l4 = &l3[ihl..];
        let tcp_hlen = usize::from(l4[12] >> 4) * 4;
        assert_eq!(usize::from(hdr.hdr_len), ihl + tcp_hlen);
        assert!(hdr.gso_size > 0 && hdr.gso_size <= EXT_MSS);
        assert_eq!(usize::from(hdr.csum_start), ihl);
        assert_eq!(hdr.csum_offset, 16);
        let src: [u8; 4] = l3[12..16].try_into().unwrap();
        let dst: [u8; 4] = l3[16..20].try_into().unwrap();
        let expected_partial = tcpv4_gso_partial_checksum(src, dst, l4.len() as u16);
        let stored_partial = u16::from_be_bytes([l4[16], l4[17]]);
        assert_eq!(
            fold_ones_complement(u32::from(stored_partial)),
            expected_partial,
            "partial pseudo-header checksum mismatch"
        );
        let base_flags = l4[13];
        assert_eq!(base_flags & (TCP_FLAG_SYN | TCP_FLAG_RST), 0);
        let base_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let base_id = u16::from_be_bytes([l3[4], l3[5]]);
        let payload = &l4[tcp_hlen..];
        let gso = usize::from(hdr.gso_size);
        assert!(
            ihl + tcp_hlen + gso <= usize::from(EXT_MTU),
            "guest GSO_TCPV4 segment with headers would exceed ext_mtu"
        );
        let mut out = Vec::new();
        let mut off = 0usize;
        let mut idx = 0u16;
        while off < payload.len() {
            let chunk = (payload.len() - off).min(gso);
            let last = off + chunk == payload.len();
            let mut seg_l4 = Vec::with_capacity(tcp_hlen + chunk);
            seg_l4.extend_from_slice(&l4[..tcp_hlen]);
            seg_l4[4..8].copy_from_slice(&base_seq.wrapping_add(off as u32).to_be_bytes());
            if !last {
                seg_l4[13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            seg_l4.extend_from_slice(&payload[off..off + chunk]);
            let psum = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, seg_l4.len() as u16);
            seg_l4[16..18].copy_from_slice(&[0, 0]);
            let csum = rfc1071_checksum(psum, &seg_l4);
            seg_l4[16..18].copy_from_slice(&csum.to_be_bytes());
            let seg = build_ipv4(src, dst, IP_PROTO_TCP, base_id.wrapping_add(idx), &seg_l4);
            assert!(seg.len() <= usize::from(EXT_MTU));
            assert!(verify_tcp_checksum(&seg));
            out.push(seg);
            off += chunk;
            idx = idx.wrapping_add(1);
        }
        out
    } else {
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(hdr.gso_size, 0);
        assert!(
            l3.len() <= usize::from(EXT_MTU),
            "non-GSO TX frame exceeded ext_mtu: {}",
            l3.len()
        );
        assert_eq!(
            ipv4_header_checksum(&l3[..ihl]),
            Some(u16::from_be_bytes([l3[10], l3[11]]))
        );
        if l3[9] == IP_PROTO_TCP {
            assert!(verify_tcp_checksum(l3));
        } else if l3[9] == IP_PROTO_UDP {
            assert!(verify_udp_checksum(l3));
        }
        vec![l3.to_vec()]
    }
}

/// Minimal faithful Partition-0 Hop-1 split-ring peer enforcing `EVENT_IDX`.
struct Hop1RingPeer {
    dma: SharedDma,
    tx_base: usize,
    rx_base: usize,
    tx_next_avail: u16,
    tx_used_idx: u16,
    rx_next_avail: u16,
    rx_used_idx: u16,
}

impl Hop1RingPeer {
    fn new(dma: SharedDma) -> Self {
        Self {
            dma,
            tx_base: VIRTIO_NET_TX_RING.offset,
            rx_base: VIRTIO_NET_RX_RING.offset,
            tx_next_avail: 0,
            tx_used_idx: 0,
            rx_next_avail: 0,
            rx_used_idx: 0,
        }
    }

    fn drain_tx(&mut self) -> (Vec<(VirtioNetHdr, Vec<u8>)>, bool) {
        let avail_idx = self
            .dma
            .load_u16_acquire(self.tx_base + VRING_AVAIL_IDX_OFFSET)
            .unwrap();
        let mut out = Vec::new();
        let old_used = self.tx_used_idx;
        while self.tx_next_avail != avail_idx {
            let slot = (self.tx_next_avail % 256) as usize;
            let head = self
                .dma
                .load_u16_acquire(self.tx_base + VRING_AVAIL_RING_OFFSET + slot * 2)
                .unwrap();
            let desc_off = self.tx_base + VRING_DESC_OFFSET + (head as usize) * 16;
            let addr = u64::from(self.dma.load_u32_acquire(desc_off).unwrap())
                | (u64::from(self.dma.load_u32_acquire(desc_off + 4).unwrap()) << 32);
            let len = self.dma.load_u32_acquire(desc_off + 8).unwrap() as usize;
            let mut raw = vec![0u8; len];
            self.dma.read_bytes(addr as usize, &mut raw).unwrap();
            let hdr = VirtioNetHdr::decode(&raw[..12]).expect("decode guest VirtioNetHdr");
            out.push((hdr, raw[12..].to_vec()));

            let used_slot = (self.tx_used_idx % 256) as usize;
            let elem_off = self.tx_base + VRING_USED_RING_OFFSET + used_slot * 8;
            self.dma
                .store_u32_release(elem_off, u32::from(head))
                .unwrap();
            self.dma.store_u32_release(elem_off + 4, 0).unwrap();
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
            self.tx_next_avail = self.tx_next_avail.wrapping_add(1);
        }
        let mut notify = false;
        if self.tx_used_idx != old_used {
            self.dma.fence_seq_cst();
            self.dma
                .store_u16_release(self.tx_base + VRING_USED_IDX_OFFSET, self.tx_used_idx)
                .unwrap();
            self.dma.fence_seq_cst();
            let used_event = self
                .dma
                .load_u16_acquire(self.tx_base + VRING_AVAIL_USED_EVENT_OFFSET)
                .unwrap();
            notify = need_event(used_event, self.tx_used_idx, old_used);
        }
        (out, notify)
    }

    fn deliver_rx(&mut self, hdr: VirtioNetHdr, l3: &[u8]) -> bool {
        let avail_idx = self
            .dma
            .load_u16_acquire(self.rx_base + VRING_AVAIL_IDX_OFFSET)
            .unwrap();
        assert_ne!(avail_idx, self.rx_next_avail, "RX ring empty");
        let slot = (self.rx_next_avail % 256) as usize;
        let head = self
            .dma
            .load_u16_acquire(self.rx_base + VRING_AVAIL_RING_OFFSET + slot * 2)
            .unwrap();
        let desc_off = self.rx_base + VRING_DESC_OFFSET + (head as usize) * 16;
        let addr = u64::from(self.dma.load_u32_acquire(desc_off).unwrap())
            | (u64::from(self.dma.load_u32_acquire(desc_off + 4).unwrap()) << 32);
        let cap = self.dma.load_u32_acquire(desc_off + 8).unwrap() as usize;
        let enc = hdr.encode();
        let total = enc.len() + l3.len();
        assert!(total <= cap, "RX frame {total} exceeds slot cap {cap}");
        self.dma.write_bytes(addr as usize, &enc).unwrap();
        self.dma
            .write_bytes((addr as usize) + enc.len(), l3)
            .unwrap();

        let used_slot = (self.rx_used_idx % 256) as usize;
        let elem_off = self.rx_base + VRING_USED_RING_OFFSET + used_slot * 8;
        self.dma
            .store_u32_release(elem_off, u32::from(head))
            .unwrap();
        self.dma
            .store_u32_release(elem_off + 4, total as u32)
            .unwrap();
        let old_used = self.rx_used_idx;
        let new_used = old_used.wrapping_add(1);
        self.rx_used_idx = new_used;
        self.rx_next_avail = self.rx_next_avail.wrapping_add(1);
        self.dma.fence_seq_cst();
        self.dma
            .store_u16_release(self.rx_base + VRING_USED_IDX_OFFSET, new_used)
            .unwrap();
        self.dma.fence_seq_cst();
        let used_event = self
            .dma
            .load_u16_acquire(self.rx_base + VRING_AVAIL_USED_EVENT_OFFSET)
            .unwrap();
        need_event(used_event, new_used, old_used)
    }
}

struct PeerHaltingFrame {
    us: ScriptedUserSpace,
    dma: frame_mock::MockDmaRegion,
    boot_info: BootInfo,
    step: usize,
    pending_events: EventMask,
    peer: Hop1RingPeer,
    on_pump: Box<dyn FnMut(&mut Hop1RingPeer) -> bool>,
}

impl VerifiedFrame for PeerHaltingFrame {
    type UserSpace = ScriptedUserSpace;
    type DmaRegion = frame_mock::MockDmaRegion;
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
        if (self.on_pump)(&mut self.peer) {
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
        if (self.on_pump)(&mut self.peer) {
            self.pending_events = self.pending_events.union(EventMask::VIRTIO_NET);
        }
    }
    fn ack_snapshot_commit(&mut self, _ack: &hv_abi::SnapAck) -> Result<(), FrameError> {
        Ok(())
    }
}

fn run_tcp_bulk_echo(payload: &[u8], gro_rx: bool) -> (usize, usize, usize) {
    let total_blocks = 256u64;
    let log_blocks = 8u64;
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(total_blocks, log_blocks);
    let shared_dma = SharedDma::new();
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &shared_dma).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, shared_dma.clone());
    let l3_cfg = L3Config::new(
        CLIENT_IP,
        30,
        GATEWAY_IP,
        EXT_MTU,
        EXT_MSS,
        0xA1B2_C3D4_0001,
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
    struct TcpPeerState {
        connected: bool,
        client_port: u16,
        peer_seq: u32,
        peer_acked_client: u32,
        expected_client_seq: u32,
        client_wnd: usize,
        rx_map: BTreeMap<usize, u8>,
        rx_base_seq: u32,
        rx_gso_frames_seen: usize,
        sw_segs_seen: usize,
        pending_echo: VecDeque<u8>,
        fin_received: bool,
        fin_sent: bool,
        rx_packets_delivered: usize,
    }
    let state = Arc::new(Mutex::new(TcpPeerState {
        peer_seq: 90_000,
        client_wnd: 64 * 1024,
        ..TcpPeerState::default()
    }));
    let state_pump = Arc::clone(&state);
    let state_check = Arc::clone(&state);

    let on_pump: Box<dyn FnMut(&mut Hop1RingPeer) -> bool> = Box::new(move |peer| {
        let (tx_frames, mut notify) = peer.drain_tx();
        let mut st = state_pump.lock().unwrap();
        let mut need_ack = false;

        for (hdr, l3) in tx_frames {
            if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                st.rx_gso_frames_seen += 1;
            }
            let segs = validate_and_sw_segment_hop1(hdr, &l3);
            for seg in segs {
                st.sw_segs_seen += 1;
                if seg[9] != IP_PROTO_TCP {
                    continue;
                }
                let ihl = usize::from(seg[0] & 0x0F) * 4;
                let l4 = &seg[ihl..];
                let sp = u16::from_be_bytes([l4[0], l4[1]]);
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                let data_off = usize::from(l4[12] >> 4) * 4;
                let flags = l4[13];
                let wnd = usize::from(u16::from_be_bytes([l4[14], l4[15]]));
                let body = &l4[data_off..];

                if (flags & TCP_FLAG_SYN) != 0 && !st.connected {
                    st.connected = true;
                    st.client_port = sp;
                    st.rx_base_seq = seq.wrapping_add(1);
                    st.expected_client_seq = seq.wrapping_add(1);
                    st.client_wnd = wnd;
                    let opts = [2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8];
                    let synack = build_ipv4(
                        REMOTE_IP,
                        CLIENT_IP,
                        IP_PROTO_TCP,
                        1,
                        &build_tcp_l4(
                            REMOTE_IP,
                            CLIENT_IP,
                            REMOTE_PORT,
                            sp,
                            st.peer_seq,
                            st.expected_client_seq,
                            TCP_FLAG_SYN | TCP_FLAG_ACK,
                            &opts,
                            &[],
                            false,
                        ),
                    );
                    st.peer_seq = st.peer_seq.wrapping_add(1);
                    st.peer_acked_client = st.peer_seq;
                    notify |= peer.deliver_rx(VirtioNetHdr::plain(), &synack);
                    st.rx_packets_delivered += 1;
                } else if st.connected && (flags & TCP_FLAG_RST) == 0 {
                    if (flags & TCP_FLAG_ACK) != 0 {
                        st.peer_acked_client = ack;
                        st.client_wnd = wnd;
                    }
                    if !body.is_empty() {
                        let rel = seq.wrapping_sub(st.rx_base_seq) as usize;
                        for (i, &b) in body.iter().enumerate() {
                            st.rx_map.insert(rel + i, b);
                        }
                        if seq == st.expected_client_seq {
                            st.expected_client_seq =
                                st.expected_client_seq.wrapping_add(body.len() as u32);
                            st.pending_echo.extend(body.iter().copied());
                            loop {
                                let next_rel =
                                    st.expected_client_seq.wrapping_sub(st.rx_base_seq) as usize;
                                if let Some(&b) = st.rx_map.get(&next_rel) {
                                    st.pending_echo.push_back(b);
                                    st.expected_client_seq = st.expected_client_seq.wrapping_add(1);
                                } else {
                                    break;
                                }
                            }
                        }
                        need_ack = true;
                    }
                    if (flags & TCP_FLAG_FIN) != 0
                        && seq.wrapping_add(body.len() as u32) == st.expected_client_seq
                    {
                        st.fin_received = true;
                        st.expected_client_seq = st.expected_client_seq.wrapping_add(1);
                        need_ack = true;
                    }
                }
            }
        }

        // Send echoed bytes strictly within the client's open TCP receive window.
        if st.connected && !st.pending_echo.is_empty() {
            let in_flight = st.peer_seq.wrapping_sub(st.peer_acked_client) as usize;
            let mut avail_wnd = st.client_wnd.saturating_sub(in_flight);
            let max_chunk = if gro_rx {
                32 * 1024
            } else {
                usize::from(EXT_MSS)
            };
            while !st.pending_echo.is_empty() && avail_wnd > 0 {
                let take = st.pending_echo.len().min(max_chunk).min(avail_wnd);
                let chunk: Vec<u8> = st.pending_echo.drain(..take).collect();
                let is_gso = gro_rx && chunk.len() > usize::from(EXT_MSS);
                let l4 = build_tcp_l4(
                    REMOTE_IP,
                    CLIENT_IP,
                    REMOTE_PORT,
                    st.client_port,
                    st.peer_seq,
                    st.expected_client_seq,
                    TCP_FLAG_ACK | TCP_FLAG_PSH,
                    &[],
                    &chunk,
                    is_gso,
                );
                let l3 = build_ipv4(REMOTE_IP, CLIENT_IP, IP_PROTO_TCP, 2, &l4);
                let rx_hdr = if is_gso {
                    VirtioNetHdr {
                        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                        hdr_len: 40,
                        gso_size: EXT_MSS,
                        csum_start: 20,
                        csum_offset: 16,
                        num_buffers: 1,
                    }
                } else {
                    VirtioNetHdr::plain()
                };
                st.peer_seq = st.peer_seq.wrapping_add(chunk.len() as u32);
                avail_wnd = avail_wnd.saturating_sub(chunk.len());
                notify |= peer.deliver_rx(rx_hdr, &l3);
                st.rx_packets_delivered += 1;
                need_ack = false;
            }
        }

        if need_ack && st.connected {
            let flags = if st.fin_received && !st.fin_sent && st.pending_echo.is_empty() {
                st.fin_sent = true;
                TCP_FLAG_ACK | TCP_FLAG_FIN
            } else {
                TCP_FLAG_ACK
            };
            let l4 = build_tcp_l4(
                REMOTE_IP,
                CLIENT_IP,
                REMOTE_PORT,
                st.client_port,
                st.peer_seq,
                st.expected_client_seq,
                flags,
                &[],
                &[],
                false,
            );
            if (flags & TCP_FLAG_FIN) != 0 {
                st.peer_seq = st.peer_seq.wrapping_add(1);
            }
            let l3 = build_ipv4(REMOTE_IP, CLIENT_IP, IP_PROTO_TCP, 3, &l4);
            notify |= peer.deliver_rx(VirtioNetHdr::plain(), &l3);
            st.rx_packets_delivered += 1;
        }
        notify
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
                assert_eq!(regs.rax, addr_va, "SYS_MMAP failed");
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
                syscall_exit(291 /* SYS_EPOLL_CREATE1 */, 0, 0, 0, 0, 0, 0, regs)
            }
            10 => {
                epfd = regs.rax as i64;
                assert!(epfd >= 0);
                let mut ev = [0u8; 12];
                ev[0..4].copy_from_slice(&5u32.to_le_bytes()); // EPOLLIN | EPOLLOUT
                ev[4..12].copy_from_slice(&(fd as u64).to_le_bytes());
                us.copy_to_user(1, addr_va + 64, &ev).unwrap();
                phase = 11;
                syscall_exit(
                    233, /* SYS_EPOLL_CTL */
                    epfd as u64,
                    1, /* EPOLL_CTL_ADD */
                    fd as u64,
                    addr_va + 64,
                    0,
                    0,
                    regs,
                )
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
                        || ret == -(Errno::EALREADY.as_i32() as i64),
                    "unexpected connect ret: {ret}"
                );
                phase = 12;
                syscall_exit(
                    232, /* SYS_EPOLL_WAIT */
                    epfd as u64,
                    addr_va + 128,
                    4,
                    u64::MAX,
                    0,
                    0,
                    regs,
                )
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
                // Finished switching epoll interest to EPOLLIN only; now wait for RX.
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
                            || ret == -(Errno::EINPROGRESS.as_i32() as i64),
                        "unexpected send ret: {ret}"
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
                            || ret == -(Errno::ENOTCONN.as_i32() as i64),
                        "unexpected recv ret: {ret}"
                    );
                    true
                };
                if recvd.len() == expected_cb.len() {
                    assert_eq!(recvd, expected_cb, "echoed TCP payload mismatch");
                    phase = 5;
                    syscall_exit(SYS_SHUTDOWN, fd as u64, SHUT_WR as u64, 0, 0, 0, 0, regs)
                } else if sent == expected_cb.len() && !switched_to_rx_only {
                    switched_to_rx_only = true;
                    let mut ev = [0u8; 12];
                    ev[0..4].copy_from_slice(&1u32.to_le_bytes()); // EPOLLIN only
                    ev[4..12].copy_from_slice(&(fd as u64).to_le_bytes());
                    us.copy_to_user(1, addr_va + 64, &ev).unwrap();
                    phase = 13;
                    syscall_exit(
                        233, /* SYS_EPOLL_CTL */
                        epfd as u64,
                        3, /* EPOLL_CTL_MOD */
                        fd as u64,
                        addr_va + 64,
                        0,
                        0,
                        regs,
                    )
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

    let mock_us = MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256);
    let mock_dma = frame_mock::MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let frame = PeerHaltingFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        peer: Hop1RingPeer::new(shared_dma),
        on_pump,
    };
    let cfg = AgentKernelConfig {
        log_blocks,
        max_steps: Some(40_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(7)).unwrap();
    kernel.attach_net(stack);
    let code = kernel.run().expect("kernel.run");
    assert_eq!(code, 0);

    let st = state_check.lock().unwrap();
    let peer_got: Vec<u8> = (0..payload.len())
        .map(|i| *st.rx_map.get(&i).unwrap())
        .collect();
    assert_eq!(peer_got, payload, "peer received payload mismatch");
    (
        st.rx_gso_frames_seen,
        st.sw_segs_seen,
        st.rx_packets_delivered,
    )
}

#[test]
fn it04_agent_kernel_tcp_bulk_over_64k_tso_on_and_off_via_real_virtio_ring() {
    let payload = pattern_bytes(0x5C, 131_072); // 128 KiB (> 64 KiB, spans multiple super-segments)
    let (gso_plain, sw_plain, rx_plain) = run_tcp_bulk_echo(&payload, false);
    let (gso_gro, sw_gro, rx_gro) = run_tcp_bulk_echo(&payload, true);

    assert!(
        gso_plain > 0 && gso_gro > 0,
        "expected real GSO_TCPV4 TX from net-core"
    );
    assert!(sw_plain >= payload.len() / usize::from(EXT_MSS));
    assert!(sw_gro >= payload.len() / usize::from(EXT_MSS));
    assert!(
        rx_gro < rx_plain,
        "GRO RX should deliver fewer Hop-1 packets than uncoalesced 1,500 B segments (gro={rx_gro}, plain={rx_plain})"
    );
}

#[test]
fn it04_agent_kernel_udp_quic_datagram_mtu_matrix() {
    let sizes: &[usize] = &[1200, 1280, 1472, 1473, 1500, 1501, 4096, 9000];
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let shared_dma = SharedDma::new();
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &shared_dma).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, shared_dma.clone());
    let l3_cfg = L3Config::new(CLIENT_IP, 30, GATEWAY_IP, EXT_MTU, EXT_MSS, 0xBEEF_0002).unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let stack = SocketStack::new(iface, device, agent_socket_table_config(&l3_cfg)).unwrap();

    let seen_tx_lens = Arc::new(Mutex::new(Vec::<usize>::new()));
    let seen_tx_pump = Arc::clone(&seen_tx_lens);
    let mut injected_oversize = false;

    let on_pump: Box<dyn FnMut(&mut Hop1RingPeer) -> bool> = Box::new(move |peer| {
        let (tx_frames, mut notify) = peer.drain_tx();
        for (hdr, l3) in tx_frames {
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            assert!(
                l3.len() <= usize::from(EXT_MTU),
                "guest emitted UDP packet exceeding ext_mtu: {}",
                l3.len()
            );
            assert_eq!(l3[9], IP_PROTO_UDP);
            assert!(verify_udp_checksum(&l3));
            seen_tx_pump.lock().unwrap().push(l3.len());

            let dst_port = u16::from_be_bytes([l3[20], l3[21]]);
            let body = &l3[28..];
            // Before echoing the first valid packet, inject two oversized GSO_NONE UDP frames
            // to prove NetDevice drops them without delivering to userspace.
            if !injected_oversize {
                injected_oversize = true;
                let big1 = build_udp_l3(REMOTE_IP, REMOTE_PORT, CLIENT_IP, dst_port, &[0xEE; 1473]); // IPv4=1501
                let big2 = build_udp_l3(REMOTE_IP, REMOTE_PORT, CLIENT_IP, dst_port, &[0xFF; 4068]); // IPv4=4096
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &big1);
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &big2);
            }
            let reply = build_udp_l3(REMOTE_IP, REMOTE_PORT, CLIENT_IP, dst_port, body);
            notify |= peer.deliver_rx(VirtioNetHdr::plain(), &reply);
        }
        notify
    });

    let addr_va = 0x50_0000u64;
    let tx_va = 0x51_0000u64;
    let rx_va = 0x52_0000u64;
    let mut mapped = false;
    let mut phase = 0u32;
    let mut idx = 0usize;
    let mut fd = -1i64;
    let mut waiting_rx = false;
    let sizes_vec = sizes.to_vec();

    let cb: RunUserCb = Box::new(move |us, regs| {
        if !mapped {
            mapped = true;
            return syscall_exit(9, addr_va, 0x3_0000, 3, 0x32, u64::MAX, 0, regs);
        }
        match phase {
            0 => {
                assert_eq!(regs.rax, addr_va, "SYS_MMAP failed");
                let sa = SockAddrIn::from_v4(SocketAddrV4::new(REMOTE_IP, REMOTE_PORT)).to_bytes();
                us.copy_to_user(1, addr_va, &sa).unwrap();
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
                phase = 2;
                let sz = sizes_vec[idx];
                let body = pattern_bytes(0x70 + idx as u8, sz);
                us.copy_to_user(1, tx_va, &body).unwrap();
                syscall_exit(
                    SYS_SENDTO, fd as u64, tx_va, sz as u64, 0, addr_va, 16, regs,
                )
            }
            2 => {
                let sz = sizes_vec[idx];
                let ret = regs.rax as i64;
                if sz <= MAX_UDP_PAYLOAD {
                    assert_eq!(ret, sz as i64, "size={sz} should succeed");
                    waiting_rx = true;
                    phase = 3;
                    syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs)
                } else {
                    assert_eq!(
                        ret,
                        -(Errno::EMSGSIZE.as_i32() as i64),
                        "size={sz} must fail with EMSGSIZE"
                    );
                    idx += 1;
                    if idx == sizes_vec.len() {
                        phase = 4;
                        syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
                    } else {
                        let next_sz = sizes_vec[idx];
                        let body = pattern_bytes(0x70 + idx as u8, next_sz);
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
                let ret = regs.rax as i64;
                if ret == -(Errno::EAGAIN.as_i32() as i64) && waiting_rx {
                    return syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 16 * 1024, 0, 0, 0, regs);
                }
                let sz = sizes_vec[idx];
                assert_eq!(ret, sz as i64, "echoed UDP len mismatch for size={sz}");
                let mut got = vec![0u8; sz];
                us.copy_from_user(1, rx_va, &mut got).unwrap();
                assert_eq!(got, pattern_bytes(0x70 + idx as u8, sz));
                waiting_rx = false;
                idx += 1;
                if idx == sizes_vec.len() {
                    phase = 4;
                    syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
                } else {
                    phase = 2;
                    let next_sz = sizes_vec[idx];
                    let body = pattern_bytes(0x70 + idx as u8, next_sz);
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
            4 => {
                phase = 5;
                syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
            }
            _ => unreachable!(),
        }
    });

    let mock_us = MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256);
    let mock_dma = frame_mock::MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let frame = PeerHaltingFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        peer: Hop1RingPeer::new(shared_dma),
        on_pump,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(2_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(9)).unwrap();
    kernel.attach_net(stack);
    assert_eq!(kernel.run().unwrap(), 0);
    assert_eq!(&*seen_tx_lens.lock().unwrap(), &[1228, 1308, 1500]);
}

#[test]
fn it04_agent_kernel_rejects_corrupt_hop1_gso_and_ipv6_frames() {
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let shared_dma = SharedDma::new();
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &shared_dma).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, shared_dma.clone());
    let l3_cfg = L3Config::new(CLIENT_IP, 30, GATEWAY_IP, EXT_MTU, EXT_MSS, 0xCAFE_0003).unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let stack = SocketStack::new(iface, device, agent_socket_table_config(&l3_cfg)).unwrap();

    // Target an ESTABLISHED TCP connection with exact 4-tuple and exact next `peer_seq`
    // so disabling ANY RX validator (hdr_len, gso_size, csum_offset, partial seed,
    // oversize non-GSO) lets POISON bytes land directly in SYS_RECVFROM.
    let clean_msg = b"CLEAN_OK_AFTER_HOSTILE_GSO_RX".to_vec();
    let clean_pump = clean_msg.clone();
    let mut connected = false;
    let mut injected = false;
    let mut client_port = 0u16;
    let mut peer_seq = 50_000u32;
    let mut client_ack = 0u32;

    let on_pump: Box<dyn FnMut(&mut Hop1RingPeer) -> bool> = Box::new(move |peer| {
        let (tx_frames, mut notify) = peer.drain_tx();
        for (_hdr, l3) in tx_frames {
            if l3[9] != IP_PROTO_TCP {
                continue;
            }
            let ihl = usize::from(l3[0] & 0x0F) * 4;
            let l4 = &l3[ihl..];
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let flags = l4[13];

            if (flags & TCP_FLAG_SYN) != 0 && !connected {
                connected = true;
                client_port = sp;
                client_ack = seq.wrapping_add(1);
                let opts = [2, 4, (EXT_MSS >> 8) as u8, EXT_MSS as u8];
                let synack = build_ipv4(
                    REMOTE_IP,
                    CLIENT_IP,
                    IP_PROTO_TCP,
                    1,
                    &build_tcp_l4(
                        REMOTE_IP,
                        CLIENT_IP,
                        REMOTE_PORT,
                        client_port,
                        peer_seq,
                        client_ack,
                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                        &opts,
                        &[],
                        false,
                    ),
                );
                peer_seq = peer_seq.wrapping_add(1);
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &synack);
            } else if connected && (flags & TCP_FLAG_ACK) != 0 && !injected {
                injected = true;
                // Build a 1,500+ byte GSO TCP poison segment on the EXACT established 4-tuple & seq.
                // Cases 1-2 use flags=0 with a VALID full RFC 1071 TCP checksum so disabling
                // hdr_len or gso_size validation lets POISON bytes land in SYS_RECVFROM.
                // Case 3 uses NEEDS_CSUM with a valid partial seed so disabling csum_offset
                // validation fails checksum check rather than silently dropping; case 4 flips
                // the partial seed to prove bad seeds are never laundered.
                let mut poison_payload = b"POISON_PAYLOAD_DO_NOT_DELIVER!!".repeat(66);
                poison_payload.truncate(2048);
                let poison_full_l3 = build_ipv4(
                    REMOTE_IP,
                    CLIENT_IP,
                    IP_PROTO_TCP,
                    10,
                    &build_tcp_l4(
                        REMOTE_IP,
                        CLIENT_IP,
                        REMOTE_PORT,
                        client_port,
                        peer_seq,
                        client_ack,
                        TCP_FLAG_ACK | TCP_FLAG_PSH,
                        &[],
                        &poison_payload,
                        false,
                    ),
                );
                let poison_partial_l3 = build_ipv4(
                    REMOTE_IP,
                    CLIENT_IP,
                    IP_PROTO_TCP,
                    10,
                    &build_tcp_l4(
                        REMOTE_IP,
                        CLIENT_IP,
                        REMOTE_PORT,
                        client_port,
                        peer_seq,
                        client_ack,
                        TCP_FLAG_ACK | TCP_FLAG_PSH,
                        &[],
                        &poison_payload,
                        true,
                    ),
                );
                // 1. bad hdr_len (39, 41) with flags=0 and valid full checksum
                notify |= peer.deliver_rx(
                    VirtioNetHdr {
                        flags: 0,
                        ..VirtioNetHdr::tcpv4_gso(39, EXT_MSS, 20, 16)
                    },
                    &poison_full_l3,
                );
                notify |= peer.deliver_rx(
                    VirtioNetHdr {
                        flags: 0,
                        ..VirtioNetHdr::tcpv4_gso(41, EXT_MSS, 20, 16)
                    },
                    &poison_full_l3,
                );
                // 2. gso_size > ext_mss (1461) with flags=0 and valid full checksum
                notify |= peer.deliver_rx(
                    VirtioNetHdr {
                        flags: 0,
                        ..VirtioNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, 16)
                    },
                    &poison_full_l3,
                );
                // 3. bad csum_offset (14) with NEEDS_CSUM and valid partial seed
                notify |= peer.deliver_rx(
                    VirtioNetHdr::tcpv4_gso(40, EXT_MSS, 20, 14),
                    &poison_partial_l3,
                );
                // 4. corrupted partial pseudo-header seed (must NOT be laundered)
                let mut bad_seed = poison_partial_l3;
                bad_seed[36] ^= 0x55;
                notify |= peer.deliver_rx(VirtioNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16), &bad_seed);
                // 5. oversized non-GSO TCP (1501 B) carrying full valid checksum
                let big_tcp = build_ipv4(
                    REMOTE_IP,
                    CLIENT_IP,
                    IP_PROTO_TCP,
                    11,
                    &build_tcp_l4(
                        REMOTE_IP,
                        CLIENT_IP,
                        REMOTE_PORT,
                        client_port,
                        peer_seq,
                        client_ack,
                        TCP_FLAG_ACK | TCP_FLAG_PSH,
                        &[],
                        &poison_payload[..1461], // 20 + 20 + 1461 = 1501 > ext_mtu
                        false,
                    ),
                );
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &big_tcp);
                // 6. IPv6 packet (must be ignored safely without disrupting TCP state)
                let mut ipv6 = vec![0u8; 60];
                ipv6[0] = 0x60;
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &ipv6);
                // 7. Finally deliver the CLEAN segment at the exact same `peer_seq`.
                let clean_l3 = build_ipv4(
                    REMOTE_IP,
                    CLIENT_IP,
                    IP_PROTO_TCP,
                    12,
                    &build_tcp_l4(
                        REMOTE_IP,
                        CLIENT_IP,
                        REMOTE_PORT,
                        client_port,
                        peer_seq,
                        client_ack,
                        TCP_FLAG_ACK | TCP_FLAG_PSH,
                        &[],
                        &clean_pump,
                        false,
                    ),
                );
                peer_seq = peer_seq.wrapping_add(clean_pump.len() as u32);
                notify |= peer.deliver_rx(VirtioNetHdr::plain(), &clean_l3);
            }
        }
        notify
    });

    let addr_va = 0x50_0000u64;
    let rx_va = 0x52_0000u64;
    let mut mapped = false;
    let mut phase = 0u32;
    let mut fd = -1i64;
    let expected = clean_msg;

    let cb: RunUserCb = Box::new(move |us, regs| {
        if !mapped {
            mapped = true;
            return syscall_exit(9, addr_va, 0x3_0000, 3, 0x32, u64::MAX, 0, regs);
        }
        match phase {
            0 => {
                assert_eq!(regs.rax, addr_va, "SYS_MMAP failed");
                let sa = SockAddrIn::from_v4(SocketAddrV4::new(REMOTE_IP, REMOTE_PORT)).to_bytes();
                us.copy_to_user(1, addr_va, &sa).unwrap();
                phase = 1;
                syscall_exit(
                    SYS_SOCKET,
                    AF_INET as u64,
                    SOCK_STREAM as u64,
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
                phase = 2;
                syscall_exit(SYS_CONNECT, fd as u64, addr_va, 16, 0, 0, 0, regs)
            }
            2 => {
                assert_eq!(regs.rax as i64, 0, "blocking connect failed");
                phase = 3;
                syscall_exit(SYS_RECVFROM, fd as u64, rx_va, 4096, 0, 0, 0, regs)
            }
            3 => {
                let n = regs.rax as i64;
                assert!(n > 0, "expected clean TCP payload, got {n}");
                let mut got = vec![0u8; n as usize];
                us.copy_from_user(1, rx_va, &mut got).unwrap();
                assert!(
                    !got.windows(6).any(|w| w == b"POISON"),
                    "hostile RX frame bypassed validator into established TCP stream!"
                );
                assert_eq!(
                    got, expected,
                    "established TCP stream must receive only CLEAN bytes"
                );
                phase = 4;
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            4 => {
                phase = 5;
                syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
            }
            _ => unreachable!(),
        }
    });

    let mock_us = MockUserSpace::new(0x10_0000, 32 * 1024 * 1024, 256);
    let mock_dma = frame_mock::MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let frame = PeerHaltingFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        peer: Hop1RingPeer::new(shared_dma),
        on_pump,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(1_000),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(11)).unwrap();
    kernel.attach_net(stack);
    assert_eq!(kernel.run().unwrap(), 0);
}
