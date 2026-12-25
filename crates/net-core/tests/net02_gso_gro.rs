//! Integration tests for `NET02-tcp-gso-gro` (64 KiB TCP GSO/GRO super-segments and
//! `virtio_net_hdr` offload validation per design §7.1), plus the 7 parser/checksum and
//! `NetDevice::try_new` boundary follow-up tests from `NET01` review `8057824211`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use frame_mock::MockDmaRegion;
use hv_abi::{
    ARENA_NET_SLOT_SIZE, MIN_EXT_MTU, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA,
    VIRTIO_NET_TX_RING,
};
use net_core::{
    clamp_tcp_mss_ipv4, fill_tcp_checksum_ipv4, fold_checksum, fold_ones_complement,
    ipv4_header_checksum, ipv4_pseudo_header_sum, ones_complement_sum, prepare_tx_gso_tcpv4,
    tcp_payload_len, tcpv4_gso_partial_checksum, validate_and_prepare_rx_gso_tcpv4,
    validate_gso_tcpv4_hdr, verify_ipv4_header_checksum, verify_l4_checksum, GsoError, L3Config,
    L3ConfigError, L3Interface, NetDevice, NetTokenTransport, RxFillStatus, TransportError,
    TransportSlotCounts, VirtioNetAdapter, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
    MAX_GSO_TCPV4_PAYLOAD_LEN, TCP_CSUM_OFFSET, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH,
    TCP_FLAG_RST, TCP_FLAG_SYN,
};
use smoltcp::iface::SocketSet;
use smoltcp::phy::{Checksum, Device, Medium, PacketMeta, TxToken};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, IpAddress, IpEndpoint, IpListenEndpoint};
use virtio_guest::net::{
    VirtioNetDevice, VirtioNetHdr, NET_RX_SLOTS, NET_TX_SLOTS, REQUIRED_NET_FEATURES,
    VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_F_RSC_INFO,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use virtio_guest::split_ring::{Desc, QUEUE_SIZE, VRING_DESC_F_WRITE};

// ---------------------------------------------------------------------------
// Minimal in-memory paired transport for GSO/GRO integration tests
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LinkQueue {
    frames: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    tx_log: Vec<(VirtioNetHdr, Vec<u8>)>,
    max_tx_len: usize,
}

#[derive(Clone, Debug)]
struct MemRxToken(Vec<u8>);

#[derive(Debug)]
struct MemTransport {
    rx_q: Rc<RefCell<LinkQueue>>,
    tx_q: Rc<RefCell<LinkQueue>>,
    rx_cap: usize,
    tx_cap: usize,
    rx_free: usize,
    rx_in_flight: usize,
    tx_free: usize,
    tx_in_flight: usize,
}

impl MemTransport {
    fn pair(rx_cap: usize, tx_cap: usize) -> (Self, Self) {
        let a_to_b = Rc::new(RefCell::new(LinkQueue {
            frames: VecDeque::new(),
            tx_log: Vec::new(),
            max_tx_len: 0,
        }));
        let b_to_a = Rc::new(RefCell::new(LinkQueue {
            frames: VecDeque::new(),
            tx_log: Vec::new(),
            max_tx_len: 0,
        }));
        let a = Self {
            rx_q: b_to_a.clone(),
            tx_q: a_to_b.clone(),
            rx_cap,
            tx_cap,
            rx_free: rx_cap,
            rx_in_flight: 0,
            tx_free: tx_cap,
            tx_in_flight: 0,
        };
        let b = Self {
            rx_q: a_to_b,
            tx_q: b_to_a,
            rx_cap,
            tx_cap,
            rx_free: rx_cap,
            rx_in_flight: 0,
            tx_free: tx_cap,
            tx_in_flight: 0,
        };
        (a, b)
    }

    fn inject_raw_rx(&self, hdr: VirtioNetHdr, payload: Vec<u8>) {
        self.rx_q.borrow_mut().frames.push_back((hdr, payload));
    }

    fn tx_log(&self) -> Vec<(VirtioNetHdr, Vec<u8>)> {
        self.tx_q.borrow().tx_log.clone()
    }

    fn max_tx_len_seen(&self) -> usize {
        self.tx_q.borrow().max_tx_len
    }

    fn assert_no_leaks(&self) {
        assert_eq!(self.rx_free + self.rx_in_flight, self.rx_cap);
        assert_eq!(self.tx_free + self.tx_in_flight, self.tx_cap);
    }
}

impl NetTokenTransport for MemTransport {
    type RxToken = MemRxToken;

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        let posted = self.rx_free;
        self.rx_in_flight += posted;
        self.rx_free = 0;
        Ok(RxFillStatus {
            posted,
            should_notify: posted > 0,
        })
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        if self.rx_in_flight == 0 {
            return Ok(None);
        }
        let Some((hdr, payload)) = self.rx_q.borrow_mut().frames.pop_front() else {
            return Ok(None);
        };
        self.rx_in_flight -= 1;
        let len = payload.len();
        Ok(Some((MemRxToken(payload), hdr, len)))
    }

    fn read_rx_payload(
        &self,
        token: &Self::RxToken,
        payload_off: usize,
        dst: &mut [u8],
    ) -> Result<(), TransportError> {
        let end = payload_off
            .checked_add(dst.len())
            .ok_or(TransportError::OutOfBounds)?;
        let src = token
            .0
            .get(payload_off..end)
            .ok_or(TransportError::OutOfBounds)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn repost_rx_token(&mut self, _token: Self::RxToken) -> Result<bool, TransportError> {
        self.rx_in_flight += 1;
        Ok(false)
    }

    fn release_rx_token(&mut self, _token: Self::RxToken) -> Result<(), TransportError> {
        self.rx_free += 1;
        Ok(())
    }

    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError> {
        header
            .validate_tx(payload.len())
            .map_err(TransportError::InvalidHeader)?;
        if self.tx_free == 0 {
            return Err(TransportError::TxBusy);
        }
        self.tx_free -= 1;
        self.tx_in_flight += 1;
        let mut q = self.tx_q.borrow_mut();
        q.max_tx_len = q.max_tx_len.max(payload.len());
        q.tx_log.push((*header, payload.to_vec()));
        q.frames.push_back((*header, payload.to_vec()));
        Ok(true)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        let n = self.tx_in_flight;
        self.tx_in_flight = 0;
        self.tx_free += n;
        Ok(n)
    }

    fn can_transmit(&self) -> bool {
        self.tx_free > 0
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts {
            rx_free: self.rx_free,
            rx_in_flight: self.rx_in_flight,
            tx_free: self.tx_free,
            tx_in_flight: self.tx_in_flight,
        }
    }
}

// ---------------------------------------------------------------------------
// Packet & software-segmentation helpers
// ---------------------------------------------------------------------------

fn compute_ipv4_csum(pkt: &mut [u8]) {
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    pkt[10] = 0;
    pkt[11] = 0;
    let csum = ipv4_header_checksum(&pkt[..ihl]).unwrap();
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ip_opts: &[u8],
    tcp_opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    assert!(ip_opts.len().is_multiple_of(4));
    assert!(tcp_opts.len().is_multiple_of(4));
    let ip_hdr_len = 20 + ip_opts.len();
    let tcp_hdr_len = 20 + tcp_opts.len();
    let total_len = ip_hdr_len + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x40 | ((ip_hdr_len / 4) as u8);
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1, unfragmented
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..ip_hdr_len].copy_from_slice(ip_opts);
    compute_ipv4_csum(&mut pkt);

    let l4 = &mut pkt[ip_hdr_len..];
    l4[0..2].copy_from_slice(&src_port.to_be_bytes());
    l4[2..4].copy_from_slice(&dst_port.to_be_bytes());
    l4[4..8].copy_from_slice(&seq.to_be_bytes());
    l4[8..12].copy_from_slice(&ack.to_be_bytes());
    l4[12] = ((tcp_hdr_len / 4) as u8) << 4;
    l4[13] = flags;
    l4[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    l4[20..tcp_hdr_len].copy_from_slice(tcp_opts);
    l4[tcp_hdr_len..].copy_from_slice(payload);

    let pseudo =
        ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, (tcp_hdr_len + payload.len()) as u16);
    let csum = fold_checksum(ones_complement_sum(pseudo, l4));
    l4[TCP_CSUM_OFFSET..TCP_CSUM_OFFSET + 2].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_ipv4_udp(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    compute_ipv4_csum(&mut pkt);
    let udp_len = (8 + payload.len()) as u16;
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let pseudo = ipv4_pseudo_header_sum(src, dst, IP_PROTO_UDP, udp_len);
    let mut csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
    if csum == 0 {
        csum = 0xFFFF;
    }
    pkt[26..28].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn parse_tcp_syn_mss(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < 40 || pkt[9] != IP_PROTO_TCP {
        return None;
    }
    let ip_len = usize::from(pkt[0] & 0x0F) * 4;
    let l4 = pkt.get(ip_len..)?;
    if l4.len() < 20 || (l4[13] & TCP_FLAG_SYN) == 0 {
        return None;
    }
    let tcp_len = usize::from(l4[12] >> 4) * 4;
    let mut i = 20usize;
    while i < tcp_len && i < l4.len() {
        match l4[i] {
            0 => break,
            1 => i += 1,
            2 if i + 3 < tcp_len && l4[i + 1] == 4 => {
                return Some(u16::from_be_bytes([l4[i + 2], l4[i + 3]]));
            }
            _ => {
                if i + 1 >= tcp_len || l4[i + 1] < 2 {
                    break;
                }
                i += usize::from(l4[i + 1]);
            }
        }
    }
    None
}

/// Simulates Hop-2 software segmentation (when upstream NIC lacks `HOST_TSO4`).
fn software_segment_gso_tcpv4(hdr: &VirtioNetHdr, pkt: &[u8], ext_mss: u16) -> Vec<Vec<u8>> {
    let info = validate_gso_tcpv4_hdr(hdr, pkt, ext_mss, true).unwrap();
    let ip_len = info.ip_hdr_len;
    let hdr_len = info.total_hdr_len;
    let payload = &pkt[hdr_len..];
    let base_seq = u32::from_be_bytes([
        pkt[ip_len + 4],
        pkt[ip_len + 5],
        pkt[ip_len + 6],
        pkt[ip_len + 7],
    ]);
    let base_ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let gso_size = usize::from(info.gso_size);
    let chunks: Vec<&[u8]> = payload.chunks(gso_size).collect();
    let mut out = Vec::with_capacity(chunks.len());
    let mut seq_off = 0u32;
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let mut seg = Vec::with_capacity(hdr_len + chunk.len());
        seg.extend_from_slice(&pkt[..hdr_len]);
        seg.extend_from_slice(chunk);
        let seg_total = seg.len() as u16;
        seg[2..4].copy_from_slice(&seg_total.to_be_bytes());
        let seg_id = base_ip_id.wrapping_add(idx as u16);
        seg[4..6].copy_from_slice(&seg_id.to_be_bytes());
        compute_ipv4_csum(&mut seg);

        let seg_seq = base_seq.wrapping_add(seq_off);
        seg[ip_len + 4..ip_len + 8].copy_from_slice(&seg_seq.to_be_bytes());
        if !is_last {
            seg[ip_len + 13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        fill_tcp_checksum_ipv4(&mut seg).unwrap();
        assert!(verify_ipv4_header_checksum(&seg));
        assert!(verify_l4_checksum(&seg));
        assert!(tcp_payload_len(&seg).unwrap() <= usize::from(ext_mss));
        out.push(seg);
        seq_off = seq_off.wrapping_add(chunk.len() as u32);
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal VirtioNetDevice mock peer for VirtioNetAdapter GSO test
// ---------------------------------------------------------------------------

const MOCK_RING_DESC_BASE: usize = 0;
const MOCK_RING_AVAIL_BASE: usize = 4096;
const MOCK_RING_USED_BASE: usize = 8192;

struct MockPeer {
    dma: MockDmaRegion,
    rx_avail_idx: u16,
    rx_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    tx_captured: Vec<(VirtioNetHdr, Vec<u8>)>,
}

impl MockPeer {
    fn new(dma: MockDmaRegion) -> Self {
        Self {
            dma,
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_captured: Vec::new(),
        }
    }

    fn read_u16(&self, off: usize) -> u16 {
        let mut b = [0u8; 2];
        frame_api::UntypedSliceOps::read_bytes(&self.dma, off, &mut b).unwrap();
        u16::from_le_bytes(b)
    }

    fn write_u16(&self, off: usize, v: u16) {
        frame_api::UntypedSliceOps::write_bytes(&self.dma, off, &v.to_le_bytes()).unwrap();
    }

    fn write_u32(&self, off: usize, v: u32) {
        frame_api::UntypedSliceOps::write_bytes(&self.dma, off, &v.to_le_bytes()).unwrap();
    }

    fn read_desc(&self, ring_base: usize, idx: u16) -> Desc {
        let off = ring_base + MOCK_RING_DESC_BASE + usize::from(idx) * 16;
        let mut b = [0u8; 16];
        frame_api::UntypedSliceOps::read_bytes(&self.dma, off, &mut b).unwrap();
        Desc {
            addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(b[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(b[14..16].try_into().unwrap()),
        }
    }

    fn deliver_rx(&mut self, hdr: VirtioNetHdr, payload: &[u8]) {
        let avail = self.read_u16(VIRTIO_NET_RX_RING.offset + MOCK_RING_AVAIL_BASE + 2);
        assert!(self.rx_avail_idx != avail, "no posted RX descriptors");
        let slot_idx = usize::from(self.rx_avail_idx % (QUEUE_SIZE as u16));
        let desc_id =
            self.read_u16(VIRTIO_NET_RX_RING.offset + MOCK_RING_AVAIL_BASE + 4 + slot_idx * 2);
        let desc = self.read_desc(VIRTIO_NET_RX_RING.offset, desc_id);
        assert_ne!(desc.flags & VRING_DESC_F_WRITE, 0);
        let total = VIRTIO_NET_HDR_LEN + payload.len();
        assert!(total <= desc.len as usize && total <= ARENA_NET_SLOT_SIZE);
        let base = desc.addr as usize;
        frame_api::UntypedSliceOps::write_bytes(&self.dma, base, &hdr.encode()).unwrap();
        frame_api::UntypedSliceOps::write_bytes(&self.dma, base + VIRTIO_NET_HDR_LEN, payload)
            .unwrap();
        let used_slot = usize::from(self.rx_used_idx % (QUEUE_SIZE as u16));
        let used_elem = VIRTIO_NET_RX_RING.offset + MOCK_RING_USED_BASE + 4 + used_slot * 8;
        self.write_u32(used_elem, u32::from(desc_id));
        self.write_u32(used_elem + 4, total as u32);
        self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
        self.rx_used_idx = self.rx_used_idx.wrapping_add(1);
        self.write_u16(
            VIRTIO_NET_RX_RING.offset + MOCK_RING_USED_BASE + 2,
            self.rx_used_idx,
        );
    }

    fn drain_tx(&mut self) {
        let avail = self.read_u16(VIRTIO_NET_TX_RING.offset + MOCK_RING_AVAIL_BASE + 2);
        while self.tx_avail_idx != avail {
            let slot_idx = usize::from(self.tx_avail_idx % (QUEUE_SIZE as u16));
            let desc_id =
                self.read_u16(VIRTIO_NET_TX_RING.offset + MOCK_RING_AVAIL_BASE + 4 + slot_idx * 2);
            let desc = self.read_desc(VIRTIO_NET_TX_RING.offset, desc_id);
            let mut raw = vec![0u8; desc.len as usize];
            frame_api::UntypedSliceOps::read_bytes(&self.dma, desc.addr as usize, &mut raw)
                .unwrap();
            let hdr = VirtioNetHdr::decode(&raw).unwrap();
            let payload = raw[VIRTIO_NET_HDR_LEN..].to_vec();
            self.tx_captured.push((hdr, payload));

            let used_slot = usize::from(self.tx_used_idx % (QUEUE_SIZE as u16));
            let used_elem = VIRTIO_NET_TX_RING.offset + MOCK_RING_USED_BASE + 4 + used_slot * 8;
            self.write_u32(used_elem, u32::from(desc_id));
            self.write_u32(used_elem + 4, 0);
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
            self.write_u16(
                VIRTIO_NET_TX_RING.offset + MOCK_RING_USED_BASE + 2,
                self.tx_used_idx,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 1. TX/RX 64 KiB GSO_TCPV4 super-segments + UDP/ICMP MTU enforcement
// ---------------------------------------------------------------------------

#[test]
fn tcp_gso_64k_tx_rx_and_software_segmentation_round_trip() {
    let (tr_guest, tr_peer) = MemTransport::pair(64, 64);
    let mut guest_dev = NetDevice::new(tr_guest, 1500, 1460);
    let mut peer_dev = NetDevice::new(tr_peer, 1500, 1460);
    guest_dev.fill_rx().unwrap();
    peer_dev.fill_rx().unwrap();

    // Verify capabilities honestly enable TCPv4 segmentation offload while keeping MTU == ext_mtu.
    let caps = guest_dev.capabilities();
    assert_eq!(caps.medium, Medium::Ip);
    assert_eq!(caps.max_transmission_unit, 1500);
    assert_eq!(caps.ip_mtu(), 1500);
    assert!(matches!(caps.checksum.ipv4, Checksum::Both));
    assert!(matches!(caps.checksum.udp, Checksum::Both));
    assert!(matches!(caps.checksum.icmpv4, Checksum::Both));
    assert!(matches!(caps.checksum.tcp, Checksum::Rx));
    assert_eq!(
        caps.segmentation.tcpv4.map(|v| v.get()),
        Some(MAX_GSO_TCPV4_PAYLOAD_LEN)
    );
    assert_eq!(caps.segmentation.tcpv6, None);

    let now = Instant::from_millis(0);
    let guest_cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0x1122).unwrap();
    let peer_cfg = L3Config::new([10, 0, 2, 1], 30, [10, 0, 2, 2], 1500, 1460, 0x3344).unwrap();
    let mut guest_iface = L3Interface::new(guest_cfg, &mut guest_dev, now).unwrap();
    let mut peer_iface = L3Interface::new(peer_cfg, &mut peer_dev, now).unwrap();

    let mut g_socks = SocketSet::new(vec![]);
    let mut p_socks = SocketSet::new(vec![]);
    let buf_size = 128 * 1024;
    let g_tcp = g_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; buf_size]),
        tcp::SocketBuffer::new(vec![0u8; buf_size]),
    ));
    let p_tcp = p_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; buf_size]),
        tcp::SocketBuffer::new(vec![0u8; buf_size]),
    ));
    p_socks.get_mut::<tcp::Socket>(p_tcp).listen(9000).unwrap();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .connect(
            guest_iface.interface_mut().context(),
            IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 9000),
            45000,
        )
        .unwrap();

    // Complete 3-way handshake first so the send buffer fills before first bulk poll.
    let mut step = 1u64;
    while step < 50 {
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
        step += 1;
        if g_socks.get::<tcp::Socket>(g_tcp).state() == tcp::State::Established
            && p_socks.get::<tcp::Socket>(p_tcp).state() == tcp::State::Established
        {
            break;
        }
    }
    assert_eq!(
        g_socks.get::<tcp::Socket>(g_tcp).state(),
        tcp::State::Established
    );

    // Send 200 KiB (>= 3x 64 KiB) to exercise multi-super-segment TX & RX.
    let send_data: Vec<u8> = (0..(200 * 1024)).map(|i| (i * 37 + 13) as u8).collect();
    let mut sent = 0usize;
    let mut received = Vec::with_capacity(send_data.len());
    while step < 500 && received.len() < send_data.len() {
        let gs = g_socks.get_mut::<tcp::Socket>(g_tcp);
        if gs.can_send() && sent < send_data.len() {
            sent += gs.send_slice(&send_data[sent..]).unwrap();
        }
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
        let ps = p_socks.get_mut::<tcp::Socket>(p_tcp);
        if ps.can_recv() {
            let mut tmp = [0u8; 65_536];
            let n = ps.recv_slice(&mut tmp).unwrap();
            received.extend_from_slice(&tmp[..n]);
        }
        step += 1;
    }

    assert_eq!(received, send_data);
    assert!(guest_dev.stats().tx_gso_segments > 0);
    assert!(peer_dev.stats().rx_gso_segments > 0);
    assert_eq!(guest_dev.stats().tx_dropped_bad_gso, 0);
    assert_eq!(peer_dev.stats().rx_dropped_bad_gso, 0);

    // Validate every single emitted frame on the wire and software-segment GSO frames.
    let mut max_gso_len = 0usize;
    let mut saw_gso = false;
    let mut reassembled = Vec::new();
    for (hdr, pkt) in guest_dev.transport().tx_log() {
        assert!(verify_ipv4_header_checksum(&pkt));
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            saw_gso = true;
            max_gso_len = max_gso_len.max(pkt.len());
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(hdr.num_buffers, 0);
            assert!(hdr.gso_size > 0 && hdr.gso_size <= 1460);
            assert!(pkt.len() > 1500 && pkt.len() <= MAX_GSO_TCPV4_PAYLOAD_LEN);
            let info = validate_gso_tcpv4_hdr(&hdr, &pkt, 1460, true).unwrap();
            assert_eq!(usize::from(hdr.hdr_len), info.ip_hdr_len + info.tcp_hdr_len);
            assert_eq!(usize::from(hdr.csum_start), info.ip_hdr_len);
            assert_eq!(usize::from(hdr.csum_offset), TCP_CSUM_OFFSET);
            let src = pkt[12..16].try_into().unwrap();
            let dst = pkt[16..20].try_into().unwrap();
            let l4_len = (pkt.len() - info.ip_hdr_len) as u16;
            let expected_partial = tcpv4_gso_partial_checksum(src, dst, l4_len);
            let wire_csum = u16::from_be_bytes([
                pkt[info.ip_hdr_len + TCP_CSUM_OFFSET],
                pkt[info.ip_hdr_len + TCP_CSUM_OFFSET + 1],
            ]);
            assert_eq!(wire_csum, expected_partial);
            // Hop-2 software segmentation round-trip produces valid <= ext_mtu packets.
            for seg in software_segment_gso_tcpv4(&hdr, &pkt, 1460) {
                assert!(seg.len() <= 1500);
                let slen = tcp_payload_len(&seg).unwrap();
                let sip = usize::from(seg[0] & 0x0F) * 4;
                let stcp = usize::from(seg[sip + 12] >> 4) * 4;
                reassembled.extend_from_slice(&seg[sip + stcp..sip + stcp + slen]);
            }
        } else {
            assert_eq!(hdr, VirtioNetHdr::plain());
            assert!(pkt.len() <= 1500);
            assert!(verify_l4_checksum(&pkt));
            if let Some(plen) = tcp_payload_len(&pkt) {
                if plen > 0 {
                    let ip_len = usize::from(pkt[0] & 0x0F) * 4;
                    let tcp_len = usize::from(pkt[ip_len + 12] >> 4) * 4;
                    reassembled.extend_from_slice(&pkt[ip_len + tcp_len..]);
                }
            }
        }
    }
    assert!(saw_gso);
    assert!(
        (60_000..=MAX_GSO_TCPV4_PAYLOAD_LEN).contains(&max_gso_len),
        "expected near-64 KiB GSO super-segment, got max_gso_len={max_gso_len}"
    );
    assert_eq!(reassembled, send_data);
    guest_dev.transport().assert_no_leaks();
    peer_dev.transport().assert_no_leaks();
}

#[test]
fn gso_respects_ext_mss_while_udp_and_icmp_stay_bounded_by_ext_mtu() {
    let (tr_guest, tr_peer) = MemTransport::pair(64, 64);
    let mut guest_dev = NetDevice::new(tr_guest, 1500, 1200);
    let mut peer_dev = NetDevice::new(tr_peer, 1500, 1460);
    guest_dev.fill_rx().unwrap();
    peer_dev.fill_rx().unwrap();

    let now = Instant::from_millis(0);
    let guest_cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1200, 0xAAAA).unwrap();
    let peer_cfg = L3Config::new([10, 0, 2, 1], 30, [10, 0, 2, 2], 1500, 1460, 0xBBBB).unwrap();
    let mut guest_iface = L3Interface::new(guest_cfg, &mut guest_dev, now).unwrap();
    let mut peer_iface = L3Interface::new(peer_cfg, &mut peer_dev, now).unwrap();

    let mut g_socks = SocketSet::new(vec![]);
    let mut p_socks = SocketSet::new(vec![]);

    // 1. UDP max datagram (1472 B payload = 1500 B IPv4 frame) works, oversized rejected.
    let g_udp = g_socks.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
    ));
    let p_udp = p_socks.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
    ));
    g_socks
        .get_mut::<udp::Socket>(g_udp)
        .bind(IpListenEndpoint::from(5200))
        .unwrap();
    p_socks
        .get_mut::<udp::Socket>(p_udp)
        .bind(IpListenEndpoint::from(6200))
        .unwrap();
    let max_udp = vec![0x5Au8; 1472];
    g_socks
        .get_mut::<udp::Socket>(g_udp)
        .send_slice(&max_udp, IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 6200))
        .unwrap();
    for step in 1..10 {
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
    }
    let mut rx = vec![0u8; 2048];
    let (n, _) = p_socks
        .get_mut::<udp::Socket>(p_udp)
        .recv_slice(&mut rx)
        .unwrap();
    assert_eq!(n, 1472);
    assert_eq!(&rx[..n], &max_udp[..]);
    assert_eq!(guest_dev.transport().max_tx_len_seen(), 1500);

    // 2. ICMP echo with max IPv4 payload (1472 B data = 1500 B IPv4 frame).
    let g_icmp = g_socks.add(icmp::Socket::new(
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
    ));
    g_socks
        .get_mut::<icmp::Socket>(g_icmp)
        .bind(icmp::Endpoint::Ident(0x4242))
        .unwrap();
    let icmp_data = vec![0x33u8; 1472];
    let echo = Icmpv4Repr::EchoRequest {
        ident: 0x4242,
        seq_no: 1,
        data: &icmp_data,
    };
    let buf = g_socks
        .get_mut::<icmp::Socket>(g_icmp)
        .send(echo.buffer_len(), IpAddress::v4(10, 0, 2, 1))
        .unwrap();
    echo.emit(
        &mut Icmpv4Packet::new_unchecked(buf),
        &guest_dev.capabilities().checksum,
    );
    for step in 10..20 {
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
    }
    let (reply, _) = g_socks.get_mut::<icmp::Socket>(g_icmp).recv().unwrap();
    assert_eq!(
        Icmpv4Packet::new_checked(reply).unwrap().data(),
        &icmp_data[..]
    );
    assert_eq!(guest_dev.transport().max_tx_len_seen(), 1500);

    // 3. Direct non-GSO TxToken MUST still drop len > ext_mtu (1501).
    let tok = guest_dev.transmit(now).unwrap();
    tok.consume(1501, |b| assert!(b.is_empty()));
    assert_eq!(guest_dev.stats().tx_dropped_oversized, 1);

    // 4. Direct GSO TxToken MUST drop len > NET_MAX_PAYLOAD_LEN (65_525).
    let mut tok = guest_dev.transmit(now).unwrap();
    let mut meta = PacketMeta::default();
    meta.segmentation_offload_size = core::num::NonZeroU16::new(1200);
    tok.set_meta(meta);
    tok.consume(MAX_GSO_TCPV4_PAYLOAD_LEN + 1, |b| assert!(b.is_empty()));
    assert_eq!(guest_dev.stats().tx_dropped_oversized, 2);

    // 5. TCP bulk send emits GSO_TCPV4 super-segments with gso_size == 1200 and SYN MSS == 1200.
    let g_tcp = g_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    ));
    let p_tcp = p_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    ));
    p_socks.get_mut::<tcp::Socket>(p_tcp).listen(7000).unwrap();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .connect(
            guest_iface.interface_mut().context(),
            IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 7000),
            41000,
        )
        .unwrap();
    let mut step = 20u64;
    while step < 80 {
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
        step += 1;
        if g_socks.get::<tcp::Socket>(g_tcp).state() == tcp::State::Established
            && p_socks.get::<tcp::Socket>(p_tcp).state() == tcp::State::Established
        {
            break;
        }
    }
    let payload: Vec<u8> = (0..40_000).map(|i| (i * 19 + 5) as u8).collect();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .send_slice(&payload)
        .unwrap();
    let mut got = Vec::new();
    while step < 250 && got.len() < payload.len() {
        let t = now + Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
        let ps = p_socks.get_mut::<tcp::Socket>(p_tcp);
        if ps.can_recv() {
            let mut tmp = [0u8; 65_536];
            let n = ps.recv_slice(&mut tmp).unwrap();
            got.extend_from_slice(&tmp[..n]);
        }
        step += 1;
    }
    assert_eq!(got, payload);

    let mut saw_syn = false;
    let mut saw_gso = false;
    for (hdr, pkt) in guest_dev.transport().tx_log() {
        if let Some(mss) = parse_tcp_syn_mss(&pkt) {
            saw_syn = true;
            assert_eq!(mss, 1200);
        }
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            saw_gso = true;
            assert_eq!(hdr.gso_size, 1200);
            validate_gso_tcpv4_hdr(&hdr, &pkt, 1200, true).unwrap();
        } else {
            assert_eq!(hdr, VirtioNetHdr::plain());
            assert!(pkt.len() <= 1500);
            assert!(verify_l4_checksum(&pkt));
        }
    }
    assert!(saw_syn);
    assert!(saw_gso);
    assert!(guest_dev.stats().tx_mss_clamped >= 1);
    assert!(guest_dev.stats().rx_mss_clamped >= 1);
    guest_dev.transport().assert_no_leaks();
    peer_dev.transport().assert_no_leaks();
}

#[test]
fn virtio_net_adapter_handles_full_65524_byte_gso_rx_and_tx() {
    let total_dma = VIRTIO_NET_TX_DATA.offset + VIRTIO_NET_TX_DATA.len;
    let dma = MockDmaRegion::new(total_dma);
    let mut peer = MockPeer::new(dma.clone());
    let dev = VirtioNetDevice::init(
        REQUIRED_NET_FEATURES,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_RX_DATA,
        VIRTIO_NET_TX_DATA,
        &dma,
    )
    .unwrap();
    let adapter = VirtioNetAdapter::new(dev, dma);
    let mut net_dev = NetDevice::new(adapter, 1500, 1460);
    net_dev.fill_rx().unwrap();

    // Establish a TCP session and inject a full 65_524-byte RX GSO_TCPV4 super-segment.
    let now = Instant::from_millis(0);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0x7777).unwrap();
    let mut iface = L3Interface::new(cfg, &mut net_dev, now).unwrap();
    let mut socks = SocketSet::new(vec![]);
    let sock = socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
    ));
    socks.get_mut::<tcp::Socket>(sock).listen(8080).unwrap();

    // Handshake from peer (10.0.2.1:50000 -> 10.0.2.2:8080).
    let syn = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        50000,
        8080,
        1000,
        0,
        TCP_FLAG_SYN,
        &[],
        &[2, 4, 5, 0xb4],
        &[],
    );
    peer.deliver_rx(VirtioNetHdr::plain(), &syn);
    iface.poll(now, &mut net_dev, &mut socks);
    peer.drain_tx();
    assert_eq!(peer.tx_captured.len(), 1);
    let (sa_hdr, sa_pkt) = peer.tx_captured.pop().unwrap();
    assert_eq!(sa_hdr, VirtioNetHdr::plain());
    assert!(verify_ipv4_header_checksum(&sa_pkt));
    assert!(verify_l4_checksum(&sa_pkt));
    let guest_isn = u32::from_be_bytes(sa_pkt[24..28].try_into().unwrap());
    let ack = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        50000,
        8080,
        1001,
        guest_isn.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
        &[],
        &[],
    );
    peer.deliver_rx(VirtioNetHdr::plain(), &ack);
    iface.poll(now + Duration::from_millis(1), &mut net_dev, &mut socks);
    assert_eq!(
        socks.get::<tcp::Socket>(sock).state(),
        tcp::State::Established
    );

    // Exact 65_524-byte RX GSO_TCPV4 super-segment (40 B headers + 65_484 B payload).
    let big_payload: Vec<u8> = (0..(MAX_GSO_TCPV4_PAYLOAD_LEN - 40))
        .map(|i| (i * 29 + 3) as u8)
        .collect();
    let mut rx_super = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        50000,
        8080,
        1001,
        guest_isn.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        &[],
        &[],
        &big_payload,
    );
    assert_eq!(rx_super.len(), MAX_GSO_TCPV4_PAYLOAD_LEN);
    let partial =
        tcpv4_gso_partial_checksum([10, 0, 2, 1], [10, 0, 2, 2], (rx_super.len() - 20) as u16);
    rx_super[20 + TCP_CSUM_OFFSET..20 + TCP_CSUM_OFFSET + 2]
        .copy_from_slice(&partial.to_be_bytes());
    let rx_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 20,
        csum_offset: TCP_CSUM_OFFSET as u16,
        num_buffers: 1,
    };
    peer.deliver_rx(rx_hdr, &rx_super);
    iface.poll(now + Duration::from_millis(2), &mut net_dev, &mut socks);
    assert_eq!(net_dev.stats().rx_gso_segments, 1);

    let mut recv_buf = vec![0u8; big_payload.len()];
    let n = socks
        .get_mut::<tcp::Socket>(sock)
        .recv_slice(&mut recv_buf)
        .unwrap();
    assert_eq!(n, big_payload.len());
    assert_eq!(recv_buf, big_payload);

    // Send 65_484 B back out -> emits a single 65_524-byte GSO_TCPV4 TX frame over VirtioNetAdapter.
    peer.drain_tx();
    peer.tx_captured.clear();
    let written = socks
        .get_mut::<tcp::Socket>(sock)
        .send_slice(&big_payload)
        .unwrap();
    assert_eq!(written, big_payload.len());
    iface.poll(now + Duration::from_millis(3), &mut net_dev, &mut socks);
    peer.drain_tx();
    assert!(net_dev.stats().tx_gso_segments >= 1);
    assert!(!peer.tx_captured.is_empty());
    let (tx_hdr, tx_pkt) = &peer.tx_captured[0];
    assert_eq!(tx_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(tx_hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
    assert_eq!(tx_hdr.gso_size, 1460);
    validate_gso_tcpv4_hdr(tx_hdr, tx_pkt, 1460, true).unwrap();
    assert!(tx_pkt.len() <= MAX_GSO_TCPV4_PAYLOAD_LEN);

    net_dev.reclaim_tx().unwrap();
    let sc = net_dev.slot_counts();
    assert_eq!(sc.rx_free + sc.rx_in_flight, NET_RX_SLOTS);
    assert_eq!(sc.tx_free, NET_TX_SLOTS);
    assert_eq!(sc.tx_in_flight, 0);
}

// ---------------------------------------------------------------------------
// 2. Hostile / malformed §7.1 GSO_TCPV4 rejection suite
// ---------------------------------------------------------------------------

#[test]
fn gso_tcpv4_rejects_all_malformed_and_hostile_headers() {
    let base_payload = vec![0xABu8; 3000];
    let valid_pkt = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        12345,
        80,
        1,
        1,
        TCP_FLAG_ACK,
        &[],
        &[],
        &base_payload,
    );
    let valid_tx = VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16);
    assert!(validate_gso_tcpv4_hdr(&valid_tx, &valid_pkt, 1460, true).is_ok());
    assert!(validate_gso_tcpv4_hdr(&valid_tx, &valid_pkt, 1460, false).is_ok());

    // Valid with IPv4 options (IHL=6 -> 24 B) + TCP options (data_offset=8 -> 32 B).
    let opts_pkt = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        12345,
        80,
        1,
        1,
        TCP_FLAG_ACK,
        &[1, 1, 1, 1],
        &[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
        &base_payload,
    );
    let opts_hdr = VirtioNetHdr::tcpv4_gso(56, 1460, 24, 16);
    let info = validate_gso_tcpv4_hdr(&opts_hdr, &opts_pkt, 1460, true).unwrap();
    assert_eq!(
        (info.ip_hdr_len, info.tcp_hdr_len, info.total_hdr_len),
        (24, 32, 56)
    );
    assert_eq!(info.tcp_payload_len, base_payload.len());

    // Check WrongGsoType.
    let mut err_hdr = valid_tx;
    err_hdr.gso_type = VIRTIO_NET_HDR_GSO_NONE;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, true),
        Err(GsoError::WrongGsoType(VIRTIO_NET_HDR_GSO_NONE))
    );

    // Flags & num_buffers checks.
    err_hdr = valid_tx;
    err_hdr.flags = 0;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, true),
        Err(GsoError::InvalidFlags(0))
    );
    err_hdr.flags = VIRTIO_NET_HDR_F_DATA_VALID;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, true),
        Err(GsoError::InvalidFlags(VIRTIO_NET_HDR_F_DATA_VALID))
    );
    err_hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, false),
        Err(GsoError::InvalidFlags(err_hdr.flags))
    );
    err_hdr.flags = VIRTIO_NET_HDR_F_RSC_INFO;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, false),
        Err(GsoError::InvalidFlags(VIRTIO_NET_HDR_F_RSC_INFO))
    );
    err_hdr = valid_tx;
    err_hdr.num_buffers = 1;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, true),
        Err(GsoError::InvalidNumBuffers(1))
    );
    err_hdr.num_buffers = 2;
    assert_eq!(
        validate_gso_tcpv4_hdr(&err_hdr, &valid_pkt, 1460, false),
        Err(GsoError::InvalidNumBuffers(2))
    );

    // Oversized packet (> 65_524 B).
    let oversized = vec![0x45u8; MAX_GSO_TCPV4_PAYLOAD_LEN + 1];
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &oversized, 1460, false),
        Err(GsoError::PacketTooLarge {
            len: MAX_GSO_TCPV4_PAYLOAD_LEN + 1,
            max: MAX_GSO_TCPV4_PAYLOAD_LEN,
        })
    );

    // gso_size bounds (0, ext_mss + 1, ext_mss == 0).
    let mut bad_gso = valid_tx;
    bad_gso.gso_size = 1461;
    assert_eq!(
        validate_gso_tcpv4_hdr(&bad_gso, &valid_pkt, 1460, false),
        Err(GsoError::InvalidGsoSize {
            gso_size: 1461,
            ext_mss: 1460,
        })
    );
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &valid_pkt, 0, false),
        Err(GsoError::InvalidGsoSize {
            gso_size: 1460,
            ext_mss: 0,
        })
    );
    bad_gso.gso_size = 0;
    assert!(matches!(
        validate_gso_tcpv4_hdr(&bad_gso, &valid_pkt, 1460, false),
        Err(GsoError::InvalidVirtioHdr(_))
    ));

    // hdr_len mismatches.
    for bad_hl in [39u16, 41, 44, 60] {
        let mut h = valid_tx;
        h.hdr_len = bad_hl;
        let res = validate_gso_tcpv4_hdr(&h, &valid_pkt, 1460, false);
        assert!(res.is_err(), "hdr_len={bad_hl} must fail");
    }
    let mut h_off = valid_tx;
    h_off.hdr_len = 44;
    assert_eq!(
        validate_gso_tcpv4_hdr(&h_off, &valid_pkt, 1460, false),
        Err(GsoError::InvalidHeaderLen {
            hdr_len: 44,
            expected: 40,
        })
    );

    // csum_start / csum_offset mismatches.
    for (start, offset) in [
        (0u16, 16u16),
        (19, 16),
        (21, 16),
        (20, 15),
        (20, 17),
        (20, 22),
    ] {
        let h = VirtioNetHdr::tcpv4_gso(40, 1460, start, offset);
        assert!(
            validate_gso_tcpv4_hdr(&h, &valid_pkt, 1460, false).is_err(),
            "start={start}, offset={offset} must fail"
        );
    }
    // Non-zero bogus offsets on RX with flags == 0 / DATA_VALID also rejected.
    let bad_dv_off = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 10,
        csum_offset: 16,
        num_buffers: 0,
    };
    assert_eq!(
        validate_gso_tcpv4_hdr(&bad_dv_off, &valid_pkt, 1460, false),
        Err(GsoError::InvalidChecksumOffsets {
            csum_start: 10,
            csum_offset: 16,
            expected_start: 20,
            expected_offset: TCP_CSUM_OFFSET,
        })
    );

    // Fragmented IPv4 (MF=1 and nonzero offset).
    let mut frag = valid_pkt.clone();
    frag[6] |= 0x20;
    compute_ipv4_csum(&mut frag);
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &frag, 1460, false),
        Err(GsoError::FragmentedIpv4)
    );
    let mut frag2 = valid_pkt.clone();
    frag2[7] = 1;
    compute_ipv4_csum(&mut frag2);
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &frag2, 1460, false),
        Err(GsoError::FragmentedIpv4)
    );

    // Non-TCP (UDP).
    let udp_big = build_ipv4_udp([10, 0, 2, 1], [10, 0, 2, 2], 1234, 5678, &base_payload);
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &udp_big, 1460, false),
        Err(GsoError::NotTcp {
            protocol: IP_PROTO_UDP,
        })
    );

    // Truncated TCP header (l4.len() == 19) with total_len matching 39 B.
    let mut short_l4 = vec![0u8; 39];
    short_l4[0] = 0x45;
    short_l4[2..4].copy_from_slice(&39u16.to_be_bytes());
    short_l4[9] = IP_PROTO_TCP;
    compute_ipv4_csum(&mut short_l4);
    assert!(matches!(
        validate_gso_tcpv4_hdr(&valid_tx, &short_l4, 1460, false),
        Err(GsoError::InvalidVirtioHdr(_))
    ));
    let trunc_hdr = VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16);
    assert!(validate_gso_tcpv4_hdr(&trunc_hdr, &[0x45; 60], 1460, false).is_err());

    // Invalid TCP data offset (< 5 and > l4.len()).
    let mut bad_doff = valid_pkt.clone();
    bad_doff[20 + 12] = 4 << 4;
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &bad_doff, 1460, false),
        Err(GsoError::InvalidTcpDataOffset {
            data_offset: 4,
            l4_len: valid_pkt.len() - 20,
        })
    );
    let mut bad_doff2 = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        1,
        2,
        1,
        1,
        TCP_FLAG_ACK,
        &[],
        &[],
        &[],
    );
    bad_doff2[20 + 12] = 6 << 4;
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &bad_doff2, 1460, false),
        Err(GsoError::InvalidTcpDataOffset {
            data_offset: 6,
            l4_len: 20,
        })
    );

    // Disallowed SYN / RST flags.
    for flags in [
        TCP_FLAG_SYN,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        TCP_FLAG_RST,
        TCP_FLAG_RST | TCP_FLAG_ACK,
    ] {
        let mut p = valid_pkt.clone();
        p[20 + 13] = flags;
        assert_eq!(
            validate_gso_tcpv4_hdr(&valid_tx, &p, 1460, false),
            Err(GsoError::InvalidGsoTcpFlags { flags })
        );
    }

    // Empty TCP payload.
    let empty_tcp = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        1,
        2,
        1,
        1,
        TCP_FLAG_ACK,
        &[],
        &[],
        &[],
    );
    assert_eq!(
        validate_gso_tcpv4_hdr(&valid_tx, &empty_tcp, 1460, false),
        Err(GsoError::EmptyTcpPayload)
    );

    // prepare_tx_gso_tcpv4 clamps requested_gso_size > ext_mss and rejects zero.
    let mut tx_pkt = valid_pkt.clone();
    let hdr = prepare_tx_gso_tcpv4(&mut tx_pkt, 9000, 1200).unwrap();
    assert_eq!(hdr.gso_size, 1200);
    assert!(matches!(
        prepare_tx_gso_tcpv4(&mut tx_pkt, 0, 1200),
        Err(GsoError::InvalidGsoSize {
            gso_size: 0,
            ext_mss: 1200
        })
    ));

    // Hostile 64 KiB fuzz patterns never panic.
    for fill in [0x00u8, 0x45, 0xFF] {
        let mut buf = vec![fill; MAX_GSO_TCPV4_PAYLOAD_LEN];
        assert!(validate_and_prepare_rx_gso_tcpv4(&valid_tx, &mut buf, 1460).is_err());
    }

    // Ensure every GsoError Display arm formats non-empty text.
    let errors: Vec<GsoError> = vec![
        GsoError::WrongGsoType(3),
        GsoError::InvalidFlags(0xFF),
        GsoError::InvalidNumBuffers(2),
        GsoError::PacketTooLarge {
            len: 70_000,
            max: 65_524,
        },
        GsoError::FragmentedIpv4,
        GsoError::NotTcp { protocol: 17 },
        GsoError::TruncatedTcpHeader { len: 12 },
        GsoError::InvalidTcpDataOffset {
            data_offset: 3,
            l4_len: 20,
        },
        GsoError::InvalidGsoTcpFlags {
            flags: TCP_FLAG_SYN,
        },
        GsoError::EmptyTcpPayload,
        GsoError::InvalidHeaderLen {
            hdr_len: 44,
            expected: 40,
        },
        GsoError::InvalidGsoSize {
            gso_size: 1500,
            ext_mss: 1460,
        },
        GsoError::InvalidChecksumOffsets {
            csum_start: 10,
            csum_offset: 16,
            expected_start: 20,
            expected_offset: 16,
        },
    ];
    for e in errors {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn rx_gso_corrupt_checksum_dropped_when_needs_csum_clear_and_valid_accepted() {
    let (tr_guest, _tr_peer) = MemTransport::pair(16, 16);
    let mut dev = NetDevice::new(tr_guest, 1500, 1460);
    dev.fill_rx().unwrap();

    let now = Instant::from_millis(0);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0xCAFE).unwrap();
    let mut iface = L3Interface::new(cfg, &mut dev, now).unwrap();
    let mut socks = SocketSet::new(vec![]);
    let sock = socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    ));
    socks.get_mut::<tcp::Socket>(sock).listen(8080).unwrap();

    // Complete handshake.
    let syn = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        51000,
        8080,
        100,
        0,
        TCP_FLAG_SYN,
        &[],
        &[2, 4, 5, 0xb4],
        &[],
    );
    dev.transport().inject_raw_rx(VirtioNetHdr::plain(), syn);
    iface.poll(now, &mut dev, &mut socks);
    let (_, sa_pkt) = dev.transport().tx_log().pop().unwrap();
    let isn = u32::from_be_bytes(sa_pkt[24..28].try_into().unwrap());
    let ack = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        51000,
        8080,
        101,
        isn.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
        &[],
        &[],
    );
    dev.transport().inject_raw_rx(VirtioNetHdr::plain(), ack);
    iface.poll(now + Duration::from_millis(1), &mut dev, &mut socks);
    assert_eq!(
        socks.get::<tcp::Socket>(sock).state(),
        tcp::State::Established
    );

    // Inject corrupt GSO_TCPV4 with flags=0 and flags=DATA_VALID -> MUST be dropped by smoltcp.
    let data = vec![0x77u8; 4000];
    let good_super = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        51000,
        8080,
        101,
        isn.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        &[],
        &[],
        &data,
    );
    let mut bad_super = good_super.clone();
    bad_super[45] ^= 0xFF;

    for flags in [0u8, VIRTIO_NET_HDR_F_DATA_VALID] {
        let hdr = VirtioNetHdr {
            flags,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1460,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        };
        dev.transport().inject_raw_rx(hdr, bad_super.clone());
        iface.poll(now + Duration::from_millis(2), &mut dev, &mut socks);
        assert!(!socks.get::<tcp::Socket>(sock).can_recv());
    }

    // Valid GSO_TCPV4 with DATA_VALID and intact checksum MUST be accepted.
    let valid_dv = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1460,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 1,
    };
    dev.transport().inject_raw_rx(valid_dv, good_super);
    iface.poll(now + Duration::from_millis(3), &mut dev, &mut socks);
    let mut out = vec![0u8; data.len()];
    let n = socks
        .get_mut::<tcp::Socket>(sock)
        .recv_slice(&mut out)
        .unwrap();
    assert_eq!(n, data.len());
    assert_eq!(out, data);

    // Direct bad TX GSO_TCPV4 increments tx_dropped_bad_gso and emits nothing.
    let tx_before = dev.transport().tx_log().len();
    let mut tok = dev.transmit(now).unwrap();
    let mut meta = PacketMeta::default();
    meta.segmentation_offload_size = core::num::NonZeroU16::new(1460);
    tok.set_meta(meta);
    tok.consume(100, |b| b.fill(0x45));
    assert_eq!(dev.stats().tx_dropped_bad_gso, 1);
    assert_eq!(dev.transport().tx_log().len(), tx_before);
    dev.transport().assert_no_leaks();
}

// ---------------------------------------------------------------------------
// 3. Fable 8057824211 non-blocking follow-up tests from NET01
// ---------------------------------------------------------------------------

#[test]
fn net01_followup_seven_parser_and_checksum_rows() {
    // (a) SYN with l4.len() == 20 and data-offset nibble 6 -> Ok(false).
    let mut syn_bad_doff = build_ipv4_tcp(
        [10, 0, 2, 2],
        [10, 0, 2, 1],
        40000,
        80,
        1,
        0,
        TCP_FLAG_SYN,
        &[],
        &[],
        &[],
    );
    assert_eq!(syn_bad_doff.len() - 20, 20);
    syn_bad_doff[20 + 12] = 6 << 4;
    let before_a = syn_bad_doff.clone();
    assert_eq!(clamp_tcp_mss_ipv4(&mut syn_bad_doff, 1200), Ok(false));
    assert_eq!(syn_bad_doff, before_a);

    // (b) protocol-6 frame with 12-byte L4 -> clamp Ok(false) and tcp_payload_len None.
    let mut short_tcp = vec![0u8; 32];
    short_tcp[0] = 0x45;
    short_tcp[2..4].copy_from_slice(&32u16.to_be_bytes());
    short_tcp[9] = IP_PROTO_TCP;
    short_tcp[12..16].copy_from_slice(&[10, 0, 2, 2]);
    short_tcp[16..20].copy_from_slice(&[10, 0, 2, 1]);
    compute_ipv4_csum(&mut short_tcp);
    assert_eq!(clamp_tcp_mss_ipv4(&mut short_tcp, 1200), Ok(false));
    assert_eq!(tcp_payload_len(&short_tcp), None);

    // (c) options [1, 1, 2, 4] with no payload -> Ok(false).
    let mut trunc_mss_opt = build_ipv4_tcp(
        [10, 0, 2, 2],
        [10, 0, 2, 1],
        40000,
        80,
        1,
        0,
        TCP_FLAG_SYN,
        &[],
        &[1, 1, 2, 4],
        &[],
    );
    let before_c = trunc_mss_opt.clone();
    assert_eq!(clamp_tcp_mss_ipv4(&mut trunc_mss_opt, 1200), Ok(false));
    assert_eq!(trunc_mss_opt, before_c);

    // (d) option [254, 4, 0xFF, 0xFF] -> unchanged.
    let mut exp_opt = build_ipv4_tcp(
        [10, 0, 2, 2],
        [10, 0, 2, 1],
        40000,
        80,
        1,
        0,
        TCP_FLAG_SYN,
        &[],
        &[254, 4, 0xFF, 0xFF],
        &[],
    );
    let before_d = exp_opt.clone();
    assert_eq!(clamp_tcp_mss_ipv4(&mut exp_opt, 1200), Ok(false));
    assert_eq!(exp_opt, before_d);

    // (e) UDP payload mimicking SYN with MSS option -> unchanged.
    let mut fake_tcp = [0u8; 24];
    fake_tcp[12] = 6 << 4;
    fake_tcp[13] = TCP_FLAG_SYN;
    fake_tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xB4]); // MSS=1460
    let mut udp_mimic = build_ipv4_udp([10, 0, 2, 2], [10, 0, 2, 1], 40000, 80, &fake_tcp);
    let before_e = udp_mimic.clone();
    assert_eq!(clamp_tcp_mss_ipv4(&mut udp_mimic, 1200), Ok(false));
    assert_eq!(udp_mimic, before_e);

    // (f) fragmented TCP -> tcp_payload_len == None.
    let mut frag_tcp = build_ipv4_tcp(
        [10, 0, 2, 2],
        [10, 0, 2, 1],
        40000,
        80,
        1,
        1,
        TCP_FLAG_ACK,
        &[],
        &[],
        b"hello",
    );
    frag_tcp[6] |= 0x20; // MF=1
    compute_ipv4_csum(&mut frag_tcp);
    assert_eq!(tcp_payload_len(&frag_tcp), None);

    // (g) ipv4_header_checksum on a header with a non-zero checksum field equals that field.
    let hdr_with_csum = &frag_tcp[..20];
    let stored = u16::from_be_bytes([hdr_with_csum[10], hdr_with_csum[11]]);
    assert_ne!(stored, 0);
    assert_eq!(ipv4_header_checksum(hdr_with_csum), Some(stored));

    // Also sanity-check fold_ones_complement and fill_tcp_checksum_ipv4 on non-TCP/short inputs.
    assert_eq!(fold_ones_complement(0x0001_FFFF), 0x0001);
    assert_eq!(fold_ones_complement(0x0002_0001), 0x0003);
    assert_eq!(fill_tcp_checksum_ipv4(&mut udp_mimic), Ok(()));
    assert_eq!(fill_tcp_checksum_ipv4(&mut frag_tcp), Ok(()));
    assert!(fill_tcp_checksum_ipv4(&mut short_tcp).is_err());

    // Sanity-check IP_PROTO_ICMP is unused warning-free.
    assert_eq!(IP_PROTO_ICMP, 1);
}

#[test]
fn net01_followup_net_device_try_new_bounds() {
    let (tr_ok, _) = MemTransport::pair(4, 4);
    let dev = NetDevice::try_new(tr_ok, 576, 536).unwrap();
    assert_eq!(dev.ext_mtu(), 576);
    assert_eq!(dev.ext_mss(), 536);

    let (tr_hi_mss, _) = MemTransport::pair(4, 4);
    assert_eq!(
        NetDevice::try_new(tr_hi_mss, 576, 537).unwrap_err(),
        L3ConfigError::InvalidMss { mss: 537, max: 536 }
    );

    let (tr_lo_mtu, _) = MemTransport::pair(4, 4);
    assert_eq!(
        NetDevice::try_new(tr_lo_mtu, 575, 535).unwrap_err(),
        L3ConfigError::InvalidMtu {
            mtu: 575,
            min: MIN_EXT_MTU,
        }
    );
}

#[test]
fn rx_gso_corrupt_needs_csum_partial_seed_is_dropped_not_laundered() {
    let (tr_guest, _tr_peer) = MemTransport::pair(16, 16);
    let mut dev = NetDevice::new(tr_guest, 1500, 1460);
    dev.fill_rx().unwrap();

    let now = Instant::from_millis(0);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0xD00D).unwrap();
    let mut iface = L3Interface::new(cfg, &mut dev, now).unwrap();
    let mut socks = SocketSet::new(vec![]);
    let sock = socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
    ));
    socks.get_mut::<tcp::Socket>(sock).listen(8080).unwrap();

    // Complete 3-way handshake.
    let syn = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        52000,
        8080,
        500,
        0,
        TCP_FLAG_SYN,
        &[],
        &[2, 4, 5, 0xb4],
        &[],
    );
    dev.transport().inject_raw_rx(VirtioNetHdr::plain(), syn);
    iface.poll(now, &mut dev, &mut socks);
    let (_, sa_pkt) = dev.transport().tx_log().pop().unwrap();
    let isn = u32::from_be_bytes(sa_pkt[24..28].try_into().unwrap());
    let ack = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        52000,
        8080,
        501,
        isn.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
        &[],
        &[],
    );
    dev.transport().inject_raw_rx(VirtioNetHdr::plain(), ack);
    iface.poll(now + Duration::from_millis(1), &mut dev, &mut socks);
    assert_eq!(
        socks.get::<tcp::Socket>(sock).state(),
        tcp::State::Established
    );

    // Build a GSO_TCPV4 | NEEDS_CSUM frame with a CORRUPTED partial pseudo-header seed.
    let data = vec![0x99u8; 4000];
    let mut pkt = build_ipv4_tcp(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        52000,
        8080,
        501,
        isn.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        &[],
        &[],
        &data,
    );
    let expected_partial =
        tcpv4_gso_partial_checksum([10, 0, 2, 1], [10, 0, 2, 2], (pkt.len() - 20) as u16);
    let bad_seed = expected_partial ^ 0x0001;
    pkt[20 + TCP_CSUM_OFFSET..20 + TCP_CSUM_OFFSET + 2].copy_from_slice(&bad_seed.to_be_bytes());
    let gso_hdr = VirtioNetHdr::tcpv4_gso(40, 1460, 20, TCP_CSUM_OFFSET as u16);

    dev.transport().inject_raw_rx(
        VirtioNetHdr {
            num_buffers: 1,
            ..gso_hdr
        },
        pkt.clone(),
    );
    iface.poll(now + Duration::from_millis(2), &mut dev, &mut socks);
    assert!(
        !socks.get::<tcp::Socket>(sock).can_recv(),
        "corrupted NEEDS_CSUM partial seed must NOT be laundered"
    );

    // Now supply the exact valid partial seed -> accepted and delivered intact.
    pkt[20 + TCP_CSUM_OFFSET..20 + TCP_CSUM_OFFSET + 2]
        .copy_from_slice(&expected_partial.to_be_bytes());
    dev.transport().inject_raw_rx(
        VirtioNetHdr {
            num_buffers: 1,
            ..gso_hdr
        },
        pkt,
    );
    iface.poll(now + Duration::from_millis(3), &mut dev, &mut socks);
    let mut got = vec![0u8; data.len()];
    let n = socks
        .get_mut::<tcp::Socket>(sock)
        .recv_slice(&mut got)
        .unwrap();
    assert_eq!(n, data.len());
    assert_eq!(got, data);
    dev.transport().assert_no_leaks();
}

#[test]
fn ipv6_packets_rejected_fail_closed_on_rx_and_tx() {
    let (tr, _peer) = MemTransport::pair(8, 8);
    let mut dev = NetDevice::new(tr, 1500, 1460);
    dev.fill_rx().unwrap();

    let now = Instant::from_millis(0);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0x6666).unwrap();
    let mut iface = L3Interface::new(cfg, &mut dev, now).unwrap();
    let mut socks = SocketSet::new(vec![]);

    // Craft minimal IPv6 header (version nibble = 6, payload_len = 20, next_hdr = TCP).
    let mut ipv6_pkt = vec![0u8; 60];
    ipv6_pkt[0] = 0x60;
    ipv6_pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
    ipv6_pkt[6] = IP_PROTO_TCP;

    // RX non-GSO IPv6 -> dropped as rx_dropped_malformed.
    dev.transport()
        .inject_raw_rx(VirtioNetHdr::plain(), ipv6_pkt.clone());
    // RX GSO_TCPV4 IPv6 -> dropped as rx_dropped_bad_gso.
    dev.transport()
        .inject_raw_rx(VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16), ipv6_pkt.clone());
    iface.poll(now, &mut dev, &mut socks);
    assert_eq!(dev.stats().rx_dropped_malformed, 1);
    assert_eq!(dev.stats().rx_dropped_bad_gso, 1);
    assert_eq!(dev.stats().rx_packets, 0);

    // TX non-GSO IPv6 -> dropped as tx_dropped_malformed.
    let tok = dev.transmit(now).unwrap();
    tok.consume(ipv6_pkt.len(), |b| b.copy_from_slice(&ipv6_pkt));
    assert_eq!(dev.stats().tx_dropped_malformed, 1);

    // TX GSO IPv6 -> dropped as tx_dropped_bad_gso.
    let mut gso_tok = dev.transmit(now).unwrap();
    let mut meta = PacketMeta::default();
    meta.segmentation_offload_size = core::num::NonZeroU16::new(1460);
    gso_tok.set_meta(meta);
    gso_tok.consume(ipv6_pkt.len(), |b| b.copy_from_slice(&ipv6_pkt));
    assert_eq!(dev.stats().tx_dropped_bad_gso, 1);
    assert!(dev.transport().tx_log().is_empty());
    dev.transport().assert_no_leaks();
}
