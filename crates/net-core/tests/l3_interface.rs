#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use frame_api::{FrameError, UntypedSliceOps};
use frame_mock::MockDmaRegion;
use hv_abi::{
    BootInfo, BootInfoError, BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, MIN_EXT_MTU,
    PAGE_SIZE, STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA,
    VIRTIO_NET_TX_RING,
};
use net_core::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fold_checksum, instant_from_nanos,
    ipv4_header_checksum, ipv4_pseudo_header_sum, ones_complement_sum, tcp_payload_len,
    validate_gso_tcpv4_hdr, validate_ipv4_l3_frame, verify_ipv4_header_checksum,
    verify_l4_checksum, L3Config, L3ConfigError, L3Interface, NetDevice, NetTokenTransport,
    PacketError, RxFillStatus, TransportError, TransportSlotCounts, VirtioNetAdapter, IP_PROTO_TCP,
    IP_PROTO_UDP, TCP_CSUM_OFFSET, UDP_CSUM_OFFSET,
};
use smoltcp::iface::{SocketSet, SocketStorage};
use smoltcp::phy::{Checksum, Device, Medium, TxToken as _};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    Icmpv4Packet, Icmpv4Repr, IpAddress, IpEndpoint, IpListenEndpoint, Ipv4Address,
};
use virtio_guest::net::{
    NetError, VirtioNetDevice, VirtioNetHdr, NET_MAX_PAYLOAD_LEN, NET_RX_SLOTS, NET_TOKEN_BUF_SIZE,
    NET_TX_SLOTS, REQUIRED_NET_FEATURES, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_F_RSC_INFO, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_LEN,
};
use virtio_guest::split_ring::{
    VirtioError, AVAIL_IDX_OFFSET, AVAIL_RING_OFFSET, DESC_SIZE, DESC_TABLE_OFFSET, RING_MASK,
    USED_AVAIL_EVENT_OFFSET, USED_IDX_OFFSET, USED_RING_OFFSET,
};

fn valid_boot_info() -> BootInfo {
    let mut bi = BootInfo::zeroed();
    bi.magic = BOOT_INFO_MAGIC;
    bi.version = BOOT_INFO_VERSION;
    bi.partition_id = 1;
    bi.ram_len = 64 * 1024 * 1024;
    bi.kernel_typed_base = 0;
    bi.kernel_typed_len = 8 * 1024 * 1024;
    bi.dma_arena_base = 16 * 1024 * 1024;
    bi.dma_arena_len = STATIC_DMA_ARENA_SIZE as u64;
    debug_assert_eq!(bi.dma_arena_base % LARGE_PAGE_SIZE, 0);
    bi.user_untyped_base = 32 * 1024 * 1024;
    bi.user_untyped_len = 32 * 1024 * 1024;
    bi.vcpu_shared_state_gpa = 8 * 1024 * 1024;
    debug_assert_eq!(bi.vcpu_shared_state_gpa % PAGE_SIZE, 0);
    bi.ipv4_addr = [10, 0, 2, 2];
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = [10, 0, 2, 1];
    bi.ext_mtu = 1500;
    bi.ext_mss = 1460;
    bi.tsc_mult = 1;
    bi.tsc_shift = 0;
    bi
}

fn compute_ipv4_checksum(pkt: &mut [u8]) {
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    pkt[10] = 0;
    pkt[11] = 0;
    let csum = ipv4_header_checksum(&pkt[..ihl]).unwrap();
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
}

fn build_udp_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    compute_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let pseudo = ipv4_pseudo_header_sum(src, dst, IP_PROTO_UDP, udp_len as u16);
    let mut csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
    if csum == 0 {
        csum = 0xFFFF;
    }
    pkt[26..28].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_tcp_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    compute_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = 0x18; // PSH | ACK
    pkt[34..36].copy_from_slice(&4096u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);

    let pseudo = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, tcp_len as u16);
    let csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
    pkt[36..38].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_icmp_echo_req(src: [u8; 4], dst: [u8; 4], ident: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let icmp_len = 8 + data.len();
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    compute_ipv4_checksum(&mut pkt);

    pkt[20] = 8; // echo request
    pkt[24..26].copy_from_slice(&ident.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..].copy_from_slice(data);
    let csum = fold_checksum(ones_complement_sum(0, &pkt[20..]));
    pkt[22..24].copy_from_slice(&csum.to_be_bytes());
    pkt
}

// ---------------------------------------------------------------------------
// In-memory NetTokenTransport loopback pair with explicit slot accounting
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SharedQueue {
    frames: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    tx_log: Vec<(VirtioNetHdr, Vec<u8>)>,
    max_tx_len_seen: usize,
}

#[derive(Debug)]
struct MemRxToken {
    slot: usize,
    payload: Vec<u8>,
}

struct MemTransport {
    rx_queue: Rc<RefCell<SharedQueue>>,
    tx_queue: Rc<RefCell<SharedQueue>>,
    rx_total: usize,
    rx_free: usize,
    rx_in_flight: usize,
    rx_checked_out: Vec<bool>,
    tx_total: usize,
    tx_in_flight: usize,
    reclaim_ready: bool,
}

impl MemTransport {
    fn pair(rx_slots: usize, tx_slots: usize) -> (Self, Self) {
        let a_to_b = Rc::new(RefCell::new(SharedQueue::default()));
        let b_to_a = Rc::new(RefCell::new(SharedQueue::default()));
        let a = Self {
            rx_queue: Rc::clone(&b_to_a),
            tx_queue: Rc::clone(&a_to_b),
            rx_total: rx_slots,
            rx_free: rx_slots,
            rx_in_flight: 0,
            rx_checked_out: vec![false; rx_slots],
            tx_total: tx_slots,
            tx_in_flight: 0,
            reclaim_ready: true,
        };
        let b = Self {
            rx_queue: a_to_b,
            tx_queue: b_to_a,
            rx_total: rx_slots,
            rx_free: rx_slots,
            rx_in_flight: 0,
            rx_checked_out: vec![false; rx_slots],
            tx_total: tx_slots,
            tx_in_flight: 0,
            reclaim_ready: true,
        };
        (a, b)
    }

    fn inject_raw_rx(&self, hdr: VirtioNetHdr, payload: Vec<u8>) {
        self.rx_queue.borrow_mut().frames.push_back((hdr, payload));
    }

    fn tx_log(&self) -> Vec<(VirtioNetHdr, Vec<u8>)> {
        self.tx_queue.borrow().tx_log.clone()
    }

    fn max_tx_len_seen(&self) -> usize {
        self.tx_queue.borrow().max_tx_len_seen
    }

    fn assert_no_leaks(&self) {
        assert_eq!(
            self.rx_free + self.rx_in_flight,
            self.rx_total,
            "RX slot leak detected"
        );
        assert!(
            self.rx_checked_out.iter().all(|&held| !held),
            "RX token still checked out"
        );
        assert_eq!(self.tx_in_flight, 0, "TX slot still in flight");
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
        let Some((hdr, payload)) = self.rx_queue.borrow_mut().frames.pop_front() else {
            return Ok(None);
        };
        let slot = self
            .rx_checked_out
            .iter()
            .position(|&held| !held)
            .expect("slot must exist when rx_in_flight > 0");
        self.rx_in_flight -= 1;
        self.rx_checked_out[slot] = true;
        let len = payload.len();
        Ok(Some((MemRxToken { slot, payload }, hdr, len)))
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
            .payload
            .get(payload_off..end)
            .ok_or(TransportError::OutOfBounds)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn repost_rx_token(&mut self, token: Self::RxToken) -> Result<bool, TransportError> {
        if !self.rx_checked_out[token.slot] {
            return Err(TransportError::InvalidToken);
        }
        self.rx_checked_out[token.slot] = false;
        self.rx_in_flight += 1;
        Ok(true)
    }

    fn release_rx_token(&mut self, token: Self::RxToken) -> Result<(), TransportError> {
        if !self.rx_checked_out[token.slot] {
            return Err(TransportError::InvalidToken);
        }
        self.rx_checked_out[token.slot] = false;
        self.rx_free += 1;
        Ok(())
    }

    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError> {
        header
            .validate_tx(payload.len())
            .map_err(TransportError::InvalidHeader)?;
        if !self.can_transmit() {
            return Err(TransportError::TxBusy);
        }
        self.tx_in_flight += 1;
        let mut q = self.tx_queue.borrow_mut();
        q.max_tx_len_seen = q.max_tx_len_seen.max(payload.len());
        q.tx_log.push((*header, payload.to_vec()));
        q.frames.push_back((*header, payload.to_vec()));
        Ok(true)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        if !self.reclaim_ready {
            return Ok(0);
        }
        let reclaimed = self.tx_in_flight;
        self.tx_in_flight = 0;
        Ok(reclaimed)
    }

    fn can_transmit(&self) -> bool {
        self.tx_in_flight < self.tx_total
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts {
            rx_free: self.rx_free,
            rx_in_flight: self.rx_in_flight,
            tx_free: self.tx_total - self.tx_in_flight,
            tx_in_flight: self.tx_in_flight,
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Partition 0 split-ring peer for VirtioNetAdapter DMA loopback tests
// ---------------------------------------------------------------------------

struct FakeNetPeer {
    dma: MockDmaRegion,
    rx_last_avail: u16,
    tx_last_avail: u16,
    rx_used_idx: u16,
    tx_used_idx: u16,
    tx_frames: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    max_tx_len_seen: usize,
}

impl FakeNetPeer {
    fn new(dma: MockDmaRegion) -> Self {
        Self {
            dma,
            rx_last_avail: 0,
            tx_last_avail: 0,
            rx_used_idx: 0,
            tx_used_idx: 0,
            tx_frames: VecDeque::new(),
            max_tx_len_seen: 0,
        }
    }

    fn read_desc(&self, ring_base: usize, desc_id: u16) -> (u64, u32) {
        let off = ring_base + DESC_TABLE_OFFSET + (desc_id as usize) * DESC_SIZE;
        let mut addr_bytes = [0u8; 8];
        self.dma.read_bytes(off, &mut addr_bytes).unwrap();
        let addr = u64::from_le_bytes(addr_bytes);
        let len = self.dma.load_u32_acquire(off + 8).unwrap();
        (addr, len)
    }

    fn drain_tx(&mut self) -> Vec<(VirtioNetHdr, Vec<u8>)> {
        let mut drained = Vec::new();
        let tx_base = VIRTIO_NET_TX_RING.offset;
        let avail_idx = self
            .dma
            .load_u16_acquire(tx_base + AVAIL_IDX_OFFSET)
            .unwrap();
        while self.tx_last_avail != avail_idx {
            let slot = (self.tx_last_avail & RING_MASK) as usize;
            let desc_id = self
                .dma
                .load_u16_acquire(tx_base + AVAIL_RING_OFFSET + slot * 2)
                .unwrap();
            let (addr, len) = self.read_desc(tx_base, desc_id);
            let mut buf = vec![0u8; len as usize];
            self.dma.read_bytes(addr as usize, &mut buf).unwrap();
            let hdr = VirtioNetHdr::decode(&buf[..VIRTIO_NET_HDR_LEN]).unwrap();
            let payload = buf[VIRTIO_NET_HDR_LEN..].to_vec();
            self.max_tx_len_seen = self.max_tx_len_seen.max(payload.len());
            self.tx_frames.push_back((hdr, payload.clone()));
            drained.push((hdr, payload));

            // Push completion to tx used ring.
            let used_slot = (self.tx_used_idx & RING_MASK) as usize;
            let elem_off = tx_base + USED_RING_OFFSET + used_slot * 8;
            self.dma
                .store_u32_release(elem_off, desc_id as u32)
                .unwrap();
            self.dma.store_u32_release(elem_off + 4, 0).unwrap();
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
            self.dma
                .store_u16_release(tx_base + USED_IDX_OFFSET, self.tx_used_idx)
                .unwrap();

            self.tx_last_avail = self.tx_last_avail.wrapping_add(1);
        }
        drained
    }

    fn deliver_rx_raw(&mut self, raw_frame: &[u8]) -> bool {
        let rx_base = VIRTIO_NET_RX_RING.offset;
        let avail_idx = self
            .dma
            .load_u16_acquire(rx_base + AVAIL_IDX_OFFSET)
            .unwrap();
        if self.rx_last_avail == avail_idx {
            return false;
        }
        let slot = (self.rx_last_avail & RING_MASK) as usize;
        let desc_id = self
            .dma
            .load_u16_acquire(rx_base + AVAIL_RING_OFFSET + slot * 2)
            .unwrap();
        let (addr, cap) = self.read_desc(rx_base, desc_id);
        let write_len = raw_frame.len().min(cap as usize);
        self.dma
            .write_bytes(addr as usize, &raw_frame[..write_len])
            .unwrap();

        let used_slot = (self.rx_used_idx & RING_MASK) as usize;
        let elem_off = rx_base + USED_RING_OFFSET + used_slot * 8;
        self.dma
            .store_u32_release(elem_off, desc_id as u32)
            .unwrap();
        self.dma
            .store_u32_release(elem_off + 4, raw_frame.len() as u32)
            .unwrap();
        self.rx_used_idx = self.rx_used_idx.wrapping_add(1);
        self.dma
            .store_u16_release(rx_base + USED_IDX_OFFSET, self.rx_used_idx)
            .unwrap();

        self.rx_last_avail = self.rx_last_avail.wrapping_add(1);
        true
    }

    fn deliver_rx(&mut self, hdr: VirtioNetHdr, payload: &[u8]) -> bool {
        let mut frame = Vec::with_capacity(VIRTIO_NET_HDR_LEN + payload.len());
        frame.extend_from_slice(&hdr.encode());
        frame.extend_from_slice(payload);
        self.deliver_rx_raw(&frame)
    }

    fn forward_from(&mut self, src: &mut FakeNetPeer) {
        for (hdr, payload) in src.drain_tx() {
            assert!(self.deliver_rx(hdr, &payload), "peer RX ring full");
        }
    }
}

// ---------------------------------------------------------------------------
// Fault-injecting UntypedSliceOps wrapper
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FaultDma {
    inner: MockDmaRegion,
    fail_write_at: Rc<RefCell<Option<usize>>>,
    fail_load_u16_at: Rc<RefCell<Option<usize>>>,
}

impl FaultDma {
    fn new(inner: MockDmaRegion) -> Self {
        Self {
            inner,
            fail_write_at: Rc::new(RefCell::new(None)),
            fail_load_u16_at: Rc::new(RefCell::new(None)),
        }
    }
}

impl UntypedSliceOps for FaultDma {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_bytes(off, dst)
    }

    fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), FrameError> {
        if let Some(target) = *self.fail_write_at.borrow() {
            if off == target {
                return Err(FrameError::OutOfBounds);
            }
        }
        self.inner.write_bytes(off, src)
    }

    fn load_u16_acquire(&self, off: usize) -> Result<u16, FrameError> {
        if let Some(target) = *self.fail_load_u16_at.borrow() {
            if off == target {
                return Err(FrameError::OutOfBounds);
            }
        }
        self.inner.load_u16_acquire(off)
    }

    fn store_u16_release(&self, off: usize, val: u16) -> Result<(), FrameError> {
        self.inner.store_u16_release(off, val)
    }

    fn load_u32_acquire(&self, off: usize) -> Result<u32, FrameError> {
        self.inner.load_u32_acquire(off)
    }

    fn store_u32_release(&self, off: usize, val: u32) -> Result<(), FrameError> {
        self.inner.store_u32_release(off, val)
    }

    fn fence_seq_cst(&self) {
        self.inner.fence_seq_cst();
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[test]
fn boot_info_config_valid_and_boundary_cases() {
    let bi = valid_boot_info();
    let cfg = L3Config::from_boot_info(&bi, 0xCAFE_BABE_1234_5678).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(
        dbg.contains("[redacted]"),
        "Debug must redact random_seed: {dbg}"
    );
    assert!(
        !dbg.contains("14627332234625209976") && !dbg.contains("cafebabe"),
        "Debug leaked random_seed: {dbg}"
    );
    assert_eq!(cfg.ipv4_octets(), [10, 0, 2, 2]);
    assert_eq!(cfg.ipv4_addr(), Ipv4Address::new(10, 0, 2, 2));
    assert_eq!(cfg.ipv4_prefix_len(), 30);
    assert_eq!(cfg.gateway_octets(), [10, 0, 2, 1]);
    assert_eq!(cfg.gateway_addr(), Ipv4Address::new(10, 0, 2, 1));
    assert_eq!(cfg.ext_mtu(), 1500);
    assert_eq!(cfg.ext_mss(), 1460);
    assert_eq!(cfg.random_seed(), 0xCAFE_BABE_1234_5678);
    assert_eq!(cfg.ipv4_cidr().address(), Ipv4Address::new(10, 0, 2, 2));
    assert_eq!(cfg.ipv4_cidr().prefix_len(), 30);

    // RFC 3021 /31 point-to-point allows both addresses.
    assert!(L3Config::new(
        [10, 0, 2, 0],
        31,
        [10, 0, 2, 1],
        1500,
        1460,
        0x1234_5678_9ABC_DEF0
    )
    .is_ok());
    // /32 host route with point-to-point gateway.
    assert!(L3Config::new(
        [10, 0, 2, 2],
        32,
        [10, 0, 2, 1],
        1500,
        1460,
        0x1234_5678_9ABC_DEF0
    )
    .is_ok());
    // Minimum RFC 791 MTU and matching max MSS.
    assert!(L3Config::new(
        [10, 0, 2, 2],
        30,
        [10, 0, 2, 1],
        MIN_EXT_MTU,
        MIN_EXT_MTU - 40,
        0x1234_5678_9ABC_DEF0
    )
    .is_ok());
    // Jumbo MTU with conservative MSS.
    assert!(L3Config::new(
        [10, 0, 2, 2],
        30,
        [10, 0, 2, 1],
        9000,
        1460,
        0x1234_5678_9ABC_DEF0
    )
    .is_ok());
    // Off-subnet gateway for /24 is permitted without misclassifying host bits.
    assert!(L3Config::new(
        [10, 0, 10, 2],
        24,
        [10, 0, 20, 0],
        1500,
        1460,
        0x1234_5678_9ABC_DEF0
    )
    .is_ok());
}

#[test]
fn boot_info_config_rejects_all_invalid_inputs() {
    let mut bad_magic = valid_boot_info();
    bad_magic.magic = 0;
    assert_eq!(
        L3Config::from_boot_info(&bad_magic, 0x1111_2222_3333_4444),
        Err(L3ConfigError::InvalidBootInfo(BootInfoError::BadMagic))
    );

    let bad_ips = [
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [127, 0, 0, 1],
        [127, 255, 255, 254],
        [224, 0, 0, 1],
        [239, 255, 255, 255],
        [240, 0, 0, 1],
        [255, 255, 255, 255],
    ];
    for ip in bad_ips {
        assert_eq!(
            L3Config::new(ip, 30, [10, 0, 2, 1], 1500, 1460, 0x1234_5678_9ABC_DEF0),
            Err(L3ConfigError::InvalidGuestAddr(ip))
        );
        assert_eq!(
            L3Config::new([10, 0, 2, 2], 30, ip, 1500, 1460, 0x1234_5678_9ABC_DEF0),
            Err(L3ConfigError::InvalidGatewayAddr(ip))
        );
    }

    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 2],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::GuestEqualsGateway([10, 0, 2, 2]))
    );

    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            0,
            [10, 0, 2, 1],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidPrefixLen(0))
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            33,
            [10, 0, 2, 1],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidPrefixLen(33))
    );

    // Subnet network and directed broadcast for /30.
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 0],
            30,
            [10, 0, 2, 1],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::SubnetAddressNotUsable {
            addr: [10, 0, 2, 0],
            prefix_len: 30,
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 3],
            30,
            [10, 0, 2, 1],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::SubnetAddressNotUsable {
            addr: [10, 0, 2, 3],
            prefix_len: 30,
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 0],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::SubnetAddressNotUsable {
            addr: [10, 0, 2, 0],
            prefix_len: 30,
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 3],
            1500,
            1460,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::SubnetAddressNotUsable {
            addr: [10, 0, 2, 3],
            prefix_len: 30,
        })
    );

    // MTU & MSS bounds.
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 1],
            575,
            535,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidMtu {
            mtu: 575,
            min: MIN_EXT_MTU,
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 1],
            0,
            0,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidMtu {
            mtu: 0,
            min: MIN_EXT_MTU,
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 1],
            1500,
            0,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidMss { mss: 0, max: 1460 })
    );
    for small_mss in [400u16, 535u16] {
        assert_eq!(
            L3Config::new(
                [10, 0, 2, 2],
                30,
                [10, 0, 2, 1],
                1500,
                small_mss,
                0x1234_5678_9ABC_DEF0
            ),
            Err(L3ConfigError::InvalidMss {
                mss: small_mss,
                max: 1460
            })
        );
    }
    assert!(L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 536, 0x1234).is_ok());
    let (tr_bad_mtu, _p) = MemTransport::pair(2, 2);
    assert_eq!(
        NetDevice::try_new(tr_bad_mtu, 0, 0).err(),
        Some(L3ConfigError::InvalidMtu {
            mtu: 0,
            min: MIN_EXT_MTU
        })
    );
    let (tr_bad_mss, _p2) = MemTransport::pair(2, 2);
    assert_eq!(
        NetDevice::try_new(tr_bad_mss, 1500, 400).err(),
        Some(L3ConfigError::InvalidMss {
            mss: 400,
            max: 1460
        })
    );
    assert_eq!(
        L3Config::new(
            [10, 0, 2, 2],
            30,
            [10, 0, 2, 1],
            1500,
            1461,
            0x1234_5678_9ABC_DEF0
        ),
        Err(L3ConfigError::InvalidMss {
            mss: 1461,
            max: 1460,
        })
    );

    // Timestamp conversion produces non-negative microseconds even at u64::MAX.
    assert_eq!(instant_from_nanos(0), Instant::from_micros(0));
    assert_eq!(instant_from_nanos(2_500_000), Instant::from_micros(2_500));
    assert_eq!(
        instant_from_nanos(u64::MAX),
        Instant::from_micros((u64::MAX / 1_000) as i64)
    );
    assert!(instant_from_nanos(u64::MAX).total_micros() > 0);
}

#[test]
fn checksum_and_ipv4_framing_helpers() {
    assert_eq!(validate_ipv4_l3_frame(&[]), Err(PacketError::EmptyPacket));
    assert_eq!(
        validate_ipv4_l3_frame(&[0x45; 19]),
        Err(PacketError::TooShort { len: 19 })
    );
    let mut ipv6 = [0u8; 40];
    ipv6[0] = 0x60;
    assert_eq!(
        validate_ipv4_l3_frame(&ipv6),
        Err(PacketError::NotIpv4 { version: 6 })
    );
    let mut bad_ihl = [0u8; 20];
    bad_ihl[0] = 0x44;
    assert_eq!(
        validate_ipv4_l3_frame(&bad_ihl),
        Err(PacketError::InvalidIhl { ihl: 4, len: 20 })
    );
    let mut bad_total = [0u8; 20];
    bad_total[0] = 0x45;
    bad_total[2..4].copy_from_slice(&24u16.to_be_bytes());
    assert_eq!(
        validate_ipv4_l3_frame(&bad_total),
        Err(PacketError::InvalidTotalLen {
            total_len: 24,
            hdr_len: 20,
            frame_len: 20,
        })
    );

    // Valid ICMP, TCP, UDP checksum verification.
    let icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 7, 1, b"ping");
    assert!(verify_ipv4_header_checksum(&icmp));
    assert!(verify_l4_checksum(&icmp));

    let mut udp = build_udp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 5000, 6000, b"hello");
    assert!(verify_ipv4_header_checksum(&udp));
    assert!(verify_l4_checksum(&udp));
    // RFC 768: 0x0000 means UDP checksum absent.
    udp[26] = 0;
    udp[27] = 0;
    assert!(verify_l4_checksum(&udp));

    // Partial checksum completion for UDP (including 0x0000 -> 0xFFFF).
    let udp_zero_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: UDP_CSUM_OFFSET as u16,
        num_buffers: 0,
    };
    let mut udp_partial = build_udp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 1234, 4321, b"skyuos");
    let orig_csum = [udp_partial[26], udp_partial[27]];
    udp_partial[26..28].copy_from_slice(&[0, 0]);
    complete_partial_checksum(&udp_zero_hdr, &mut udp_partial).unwrap();
    assert_eq!(&udp_partial[26..28], &orig_csum);

    // Force a UDP packet whose ones'-complement checksum evaluates to 0x0000 -> must emit 0xFFFF.
    let mut udp_all_ones = build_udp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 1234, 4321, &[0, 0]);
    let pseudo = ipv4_pseudo_header_sum([10, 0, 2, 1], [10, 0, 2, 2], IP_PROTO_UDP, 10);
    udp_all_ones[26..28].copy_from_slice(&[0, 0]);
    let base_sum = ones_complement_sum(pseudo, &udp_all_ones[20..]);
    let needed_word = fold_checksum(base_sum);
    udp_all_ones[28..30].copy_from_slice(&needed_word.to_be_bytes());
    complete_partial_checksum(&udp_zero_hdr, &mut udp_all_ones).unwrap();
    assert_eq!(
        u16::from_be_bytes([udp_all_ones[26], udp_all_ones[27]]),
        0xFFFF
    );

    // Partial checksum completion for TCP.
    let mut tcp_pkt = build_tcp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 8080, 9090, b"stream!");
    let orig_tcp_csum = [tcp_pkt[36], tcp_pkt[37]];
    tcp_pkt[36..38].copy_from_slice(&[0, 0]);
    let tcp_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: TCP_CSUM_OFFSET as u16,
        num_buffers: 0,
    };
    complete_partial_checksum(&tcp_hdr, &mut tcp_pkt).unwrap();
    assert_eq!(&tcp_pkt[36..38], &orig_tcp_csum);

    // GSO_TCPV4 rejected by GSO_NONE partial checksum helper.
    let gso_hdr = VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16);
    assert_eq!(
        complete_partial_checksum(&gso_hdr, &mut tcp_pkt),
        Err(PacketError::UnsupportedGsoType(VIRTIO_NET_HDR_GSO_TCPV4))
    );

    // Out-of-bounds checksum offsets rejected without panic.
    let oob_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: u16::MAX,
        csum_offset: 10,
        ..VirtioNetHdr::plain()
    };
    assert_eq!(
        complete_partial_checksum(&oob_hdr, &mut tcp_pkt),
        Err(PacketError::InvalidChecksumOffsets {
            csum_start: u16::MAX,
            csum_offset: 10,
            len: tcp_pkt.len(),
        })
    );

    // Invalid IPv4 header checksum lengths return None.
    assert_eq!(ipv4_header_checksum(&[0u8; 19]), None);
    assert_eq!(ipv4_header_checksum(&[0u8; 21]), None);
    assert_eq!(ipv4_header_checksum(&[0u8; 64]), None);
}

#[test]
fn device_capabilities_enforce_ext_mtu_not_64k() {
    for mtu in [MIN_EXT_MTU, 1400, 1500, 9000] {
        let (tr, _peer) = MemTransport::pair(16, 16);
        let mut dev = NetDevice::new(tr, mtu, mtu - 40);
        let caps = dev.capabilities();
        assert_eq!(caps.medium, Medium::Ip);
        assert_eq!(caps.max_transmission_unit, usize::from(mtu));
        assert_eq!(caps.ip_mtu(), usize::from(mtu));
        assert_ne!(caps.max_transmission_unit, 65_536);
        assert_ne!(caps.max_transmission_unit, NET_TOKEN_BUF_SIZE);
        assert_ne!(caps.max_transmission_unit, NET_MAX_PAYLOAD_LEN);
        assert!(matches!(caps.checksum.ipv4, Checksum::Both));
        assert!(matches!(caps.checksum.tcp, Checksum::Rx));
        assert!(matches!(caps.checksum.udp, Checksum::Both));
        assert!(matches!(caps.checksum.icmpv4, Checksum::Both));
        assert_eq!(
            caps.segmentation.tcpv4.map(|v| v.get()),
            Some(NET_MAX_PAYLOAD_LEN)
        );
        assert_eq!(caps.segmentation.tcpv6, None);

        // Direct TxToken bounds enforcement: empty and oversized are dropped, never sent.
        let tok0 = dev.transmit(Instant::from_millis(0)).unwrap();
        tok0.consume(0, |buf| assert!(buf.is_empty()));
        assert_eq!(dev.stats().tx_dropped_empty, 1);

        let tok_big = dev.transmit(Instant::from_millis(0)).unwrap();
        tok_big.consume(usize::from(mtu) + 1, |buf| assert!(buf.is_empty()));
        assert_eq!(dev.stats().tx_dropped_oversized, 1);
        assert_eq!(dev.stats().tx_packets, 0);
        dev.transport().assert_no_leaks();
    }
}

#[test]
fn mem_loopback_icmp_udp_and_tcp_exchange() {
    let (tr_guest, tr_peer) = MemTransport::pair(32, 32);
    let mut guest_dev = NetDevice::new(tr_guest, 1500, 1460);
    let mut peer_dev = NetDevice::new(tr_peer, 1500, 1460);
    guest_dev.fill_rx().unwrap();
    peer_dev.fill_rx().unwrap();

    let now = Instant::from_millis(10);
    let guest_cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 1).unwrap();
    let peer_cfg = L3Config::new([10, 0, 2, 1], 30, [10, 0, 2, 2], 1500, 1460, 2).unwrap();
    let mut guest_iface = L3Interface::new(guest_cfg, &mut guest_dev, now).unwrap();
    let mut peer_iface = L3Interface::new(peer_cfg, &mut peer_dev, now).unwrap();

    let mut g_storage: [SocketStorage<'_>; 4] = Default::default();
    let mut p_storage: [SocketStorage<'_>; 4] = Default::default();
    let mut g_socks = SocketSet::new(&mut g_storage[..]);
    let mut p_socks = SocketSet::new(&mut p_storage[..]);

    // 1. ICMPv4 echo (peer sends echo request -> guest replies automatically -> peer receives reply).
    let p_icmp = p_socks.add(icmp::Socket::new(
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 512]),
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 512]),
    ));
    let ident = 0x1234;
    let payload = b"skyuos-net01-icmp-echo";
    {
        let sock = p_socks.get_mut::<icmp::Socket>(p_icmp);
        sock.bind(icmp::Endpoint::Ident(ident)).unwrap();
        let repr = Icmpv4Repr::EchoRequest {
            ident,
            seq_no: 42,
            data: payload,
        };
        let buf = sock
            .send(repr.buffer_len(), IpAddress::v4(10, 0, 2, 2))
            .unwrap();
        let mut pkt = Icmpv4Packet::new_unchecked(buf);
        repr.emit(&mut pkt, &smoltcp::phy::ChecksumCapabilities::default());
    }
    for step in 0..8 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
    }
    {
        let sock = p_socks.get_mut::<icmp::Socket>(p_icmp);
        let (bytes, from) = sock.recv().unwrap_or_else(|e| {
            panic!(
                "icmp recv failed: {e:?}; peer_stats={:?}; guest_stats={:?}",
                peer_dev.stats(),
                guest_dev.stats()
            )
        });
        assert_eq!(from, IpAddress::v4(10, 0, 2, 2));
        let pkt = Icmpv4Packet::new_checked(bytes).unwrap();
        assert_eq!(pkt.echo_ident(), ident);
        assert_eq!(pkt.echo_seq_no(), 42);
        assert_eq!(pkt.data(), payload);
    }

    // 2. UDP: max datagram (1500 - 20 - 8 = 1472 B) succeeds; oversized (1473 B) never emits > 1500 B.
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
        .bind(IpListenEndpoint::from(5000))
        .unwrap();
    p_socks
        .get_mut::<udp::Socket>(p_udp)
        .bind(IpListenEndpoint::from(6000))
        .unwrap();

    let max_udp = vec![0x5Au8; 1472];
    g_socks
        .get_mut::<udp::Socket>(g_udp)
        .send_slice(&max_udp, IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 6000))
        .unwrap();
    // Queue oversized UDP datagram (1473 B) -> must be dropped / never emitted > 1500 B.
    let over_udp = vec![0xA5u8; 1473];
    let _ = g_socks
        .get_mut::<udp::Socket>(g_udp)
        .send_slice(&over_udp, IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 6000));
    for step in 10..20 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
    }
    let mut recv_buf = vec![0u8; 2048];
    let (n, meta) = p_socks
        .get_mut::<udp::Socket>(p_udp)
        .recv_slice(&mut recv_buf)
        .unwrap();
    assert_eq!(n, 1472);
    assert_eq!(&recv_buf[..n], &max_udp[..]);
    assert_eq!(
        meta.endpoint,
        IpEndpoint::new(IpAddress::v4(10, 0, 2, 2), 5000)
    );
    assert!(!p_socks.get_mut::<udp::Socket>(p_udp).can_recv());
    assert!(guest_dev.transport().max_tx_len_seen() <= 1500);

    // Every TX frame from guest must carry plain VirtioNetHdr (honest software checksums).
    for (hdr, payload) in guest_dev.transport().tx_log() {
        assert_eq!(hdr, VirtioNetHdr::plain());
        assert!(payload.len() <= 1500);
        assert!(verify_ipv4_header_checksum(&payload));
        assert!(verify_l4_checksum(&payload));
    }

    // 3. TCP 3-way handshake + 32 KiB bidirectional transfer + clean close.
    let g_tcp = g_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    let p_tcp = p_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    p_socks.get_mut::<tcp::Socket>(p_tcp).listen(8080).unwrap();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .connect(
            guest_iface.interface_mut().context(),
            IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 8080),
            40000,
        )
        .unwrap();

    let send_data: Vec<u8> = (0..(32 * 1024)).map(|i| (i * 31 + 7) as u8).collect();
    let mut g_sent = 0usize;
    let mut g_recv = Vec::with_capacity(send_data.len());
    let mut p_recv = Vec::with_capacity(send_data.len());
    let mut p_sent = 0usize;

    for step in 20..400 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);

        let gs = g_socks.get_mut::<tcp::Socket>(g_tcp);
        if gs.can_send() && g_sent < send_data.len() {
            g_sent += gs.send_slice(&send_data[g_sent..]).unwrap();
        }
        if gs.can_recv() {
            let mut tmp = [0u8; 2048];
            let n = gs.recv_slice(&mut tmp).unwrap();
            g_recv.extend_from_slice(&tmp[..n]);
        }

        let ps = p_socks.get_mut::<tcp::Socket>(p_tcp);
        if ps.can_recv() {
            let mut tmp = [0u8; 2048];
            let n = ps.recv_slice(&mut tmp).unwrap();
            p_recv.extend_from_slice(&tmp[..n]);
        }
        if ps.can_send() && p_sent < p_recv.len() {
            p_sent += ps.send_slice(&p_recv[p_sent..]).unwrap();
        }
        if g_recv.len() == send_data.len() && p_recv.len() == send_data.len() {
            break;
        }
    }

    assert_eq!(p_recv, send_data);
    assert_eq!(g_recv, send_data);
    assert!(guest_dev.transport().max_tx_len_seen() <= NET_MAX_PAYLOAD_LEN);
    assert!(peer_dev.transport().max_tx_len_seen() <= NET_MAX_PAYLOAD_LEN);
    for (hdr, pkt) in guest_dev.transport().tx_log() {
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            assert!(hdr.gso_size > 0 && hdr.gso_size <= 1460);
        } else {
            assert!(pkt.len() <= 1500);
        }
    }
    guest_dev.reclaim_tx().unwrap();
    peer_dev.reclaim_tx().unwrap();
    guest_dev.transport().assert_no_leaks();
    peer_dev.transport().assert_no_leaks();
}

#[test]
fn rx_needs_csum_completion_bad_checksum_drop_and_malformed_rejection() {
    let (tr_guest, tr_peer) = MemTransport::pair(8, 8);
    let mut guest_dev = NetDevice::new(tr_guest, 1500, 1460);
    guest_dev.fill_rx().unwrap();

    let now = Instant::from_millis(0);
    let cfg = L3Config::new(
        [10, 0, 2, 2],
        30,
        [10, 0, 2, 1],
        1500,
        1460,
        0x1234_5678_9ABC_DEF0,
    )
    .unwrap();
    let mut iface = L3Interface::new(cfg, &mut guest_dev, now).unwrap();
    let mut storage: [SocketStorage<'_>; 2] = Default::default();
    let mut socks = SocketSet::new(&mut storage[..]);
    let udp_h = socks.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
    ));
    socks
        .get_mut::<udp::Socket>(udp_h)
        .bind(IpListenEndpoint::from(9000))
        .unwrap();

    // 1. Valid UDP packet with NEEDS_CSUM and zeroed checksum field -> completed and delivered.
    let mut needs_csum_udp =
        build_udp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 7000, 9000, b"partial-ok");
    needs_csum_udp[26..28].copy_from_slice(&[0, 0]);
    let hdr_needs = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: UDP_CSUM_OFFSET as u16,
        num_buffers: 0,
    };
    guest_dev
        .transport()
        .inject_raw_rx(hdr_needs, needs_csum_udp);
    iface.poll(now, &mut guest_dev, &mut socks);
    let mut buf = [0u8; 64];
    let (n, _) = socks
        .get_mut::<udp::Socket>(udp_h)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"partial-ok");
    assert_eq!(
        guest_dev.last_rx_meta().unwrap().header.flags,
        VIRTIO_NET_HDR_F_NEEDS_CSUM
    );

    // 2. Corrupted UDP checksum with DATA_VALID set is still caught honestly by smoltcp.
    let mut bad_csum = build_udp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 7000, 9000, b"corrupt!");
    bad_csum[28] ^= 0xFF;
    let hdr_dv = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        ..VirtioNetHdr::plain()
    };
    guest_dev.transport().inject_raw_rx(hdr_dv, bad_csum);
    iface.poll(now, &mut guest_dev, &mut socks);
    assert!(!socks.get_mut::<udp::Socket>(udp_h).can_recv());

    // 3. Reject empty, bad hdr, GSO_TCPV4 64 KiB, oversized GSO_NONE (1501 & 65_524), malformed IPv4.
    guest_dev
        .transport()
        .inject_raw_rx(VirtioNetHdr::plain(), vec![]);
    guest_dev.transport().inject_raw_rx(
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_RSC_INFO,
            ..VirtioNetHdr::plain()
        },
        vec![0x45; 20],
    );
    guest_dev.transport().inject_raw_rx(
        VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_UDP,
            ..VirtioNetHdr::plain()
        },
        vec![0x45; 20],
    );
    guest_dev.transport().inject_raw_rx(
        VirtioNetHdr::tcpv4_gso(40, 1460, 20, 16),
        vec![0x45; NET_MAX_PAYLOAD_LEN],
    );
    guest_dev
        .transport()
        .inject_raw_rx(VirtioNetHdr::plain(), vec![0x45; 1501]);
    guest_dev
        .transport()
        .inject_raw_rx(VirtioNetHdr::plain(), vec![0x45; NET_MAX_PAYLOAD_LEN]);
    guest_dev
        .transport()
        .inject_raw_rx(VirtioNetHdr::plain(), vec![0x45; 10]); // truncated IPv4
    guest_dev
        .transport()
        .inject_raw_rx(VirtioNetHdr::plain(), vec![0x60; 40]); // IPv6

    iface.poll(now, &mut guest_dev, &mut socks);
    let stats = guest_dev.stats();
    assert_eq!(stats.rx_dropped_empty, 1);
    assert_eq!(stats.rx_dropped_bad_hdr, 2);
    assert_eq!(stats.rx_dropped_bad_gso, 1);
    assert_eq!(stats.rx_dropped_gso_unsupported, 0);
    assert_eq!(stats.rx_dropped_oversized, 2);
    assert_eq!(stats.rx_dropped_malformed, 2);
    assert!(!socks.get_mut::<udp::Socket>(udp_h).can_recv());
    guest_dev.transport().assert_no_leaks();
    drop(tr_peer);
}

#[test]
fn slot_exhaustion_backpressure_and_drop_safety() {
    let (tr, _peer) = MemTransport::pair(2, 2);
    let mut dev = NetDevice::new(tr, 1500, 1460);
    dev.fill_rx().unwrap();

    // Queue an inbound frame, then exhaust both TX slots.
    let icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 1, 1, b"hold");
    dev.transport().inject_raw_rx(VirtioNetHdr::plain(), icmp);

    let frame = vec![0x45u8; 40];
    assert!(dev
        .transport_mut()
        .submit_tx(&VirtioNetHdr::plain(), &frame)
        .unwrap());
    assert!(dev
        .transport_mut()
        .submit_tx(&VirtioNetHdr::plain(), &frame)
        .unwrap());
    assert_eq!(
        dev.transport_mut()
            .submit_tx(&VirtioNetHdr::plain(), &frame),
        Err(TransportError::TxBusy)
    );

    // Verify NetDevice::receive and NetDevice::transmit apply backpressure while TX is full
    // without dequeuing or dropping the queued RX frame.
    dev.transport_mut().reclaim_ready = false;
    assert_eq!(dev.slot_counts().tx_in_flight, 2);
    assert!(dev.receive(Instant::from_millis(0)).is_none());
    assert!(dev.transmit(Instant::from_millis(0)).is_none());
    assert_eq!(dev.stats().tx_busy, 1);

    dev.transport_mut().reclaim_ready = true;
    dev.reclaim_tx().unwrap();
    assert_eq!(dev.slot_counts().tx_in_flight, 0);

    // Leaving unconsumed phy::RxToken and phy::TxToken out of scope must leak zero slots.
    {
        let (rx_tok, tx_tok) = dev.receive(Instant::from_millis(0)).unwrap();
        let _ = (rx_tok, tx_tok);
    }
    {
        let tx_tok = dev.transmit(Instant::from_millis(0)).unwrap();
        let _ = tx_tok;
    }
    dev.transport().assert_no_leaks();
}

#[test]
fn virtio_net_adapter_icmp_tcp_and_ring_wrap_zero_leaks() {
    let guest_dma = MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let peer_dma = MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let guest_virtio = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_dma).unwrap();
    let peer_virtio = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &peer_dma).unwrap();

    let mut guest_adapter = VirtioNetAdapter::new(guest_virtio, guest_dma.clone());
    let peer_adapter = VirtioNetAdapter::new(peer_virtio, peer_dma.clone());
    assert!(guest_adapter.recheck_rx_before_halt().is_ok());
    assert!(guest_adapter.recheck_tx_before_halt().is_ok());

    // DATA_VALID on Tx must be rejected fail-closed.
    let bad_tx_hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_DATA_VALID,
        ..VirtioNetHdr::plain()
    };
    assert!(matches!(
        guest_adapter.submit_tx(&bad_tx_hdr, &[0x45; 20]),
        Err(TransportError::InvalidHeader(_))
    ));

    let mut guest_dev = NetDevice::new(guest_adapter, 1500, 1460);
    let mut peer_dev = NetDevice::new(peer_adapter, 1500, 1460);
    let mut guest_link = FakeNetPeer::new(guest_dma);
    let mut peer_link = FakeNetPeer::new(peer_dma);

    assert_eq!(guest_dev.fill_rx().unwrap(), NET_RX_SLOTS);
    assert_eq!(peer_dev.fill_rx().unwrap(), NET_RX_SLOTS);
    assert!(guest_dev.take_rx_notify());

    let now = Instant::from_millis(100);
    let g_cfg = L3Config::from_boot_info(&valid_boot_info(), 0xAAAA_BBBB_CCCC_DDDD).unwrap();
    let p_cfg = L3Config::new(
        [10, 0, 2, 1],
        30,
        [10, 0, 2, 2],
        1500,
        1460,
        0x1234_5678_9ABC_DEF0,
    )
    .unwrap();
    let mut g_iface = L3Interface::new(g_cfg, &mut guest_dev, now).unwrap();
    let mut p_iface = L3Interface::new(p_cfg, &mut peer_dev, now).unwrap();

    let mut g_storage: [SocketStorage<'_>; 2] = Default::default();
    let mut p_storage: [SocketStorage<'_>; 2] = Default::default();
    let mut g_socks = SocketSet::new(&mut g_storage[..]);
    let mut p_socks = SocketSet::new(&mut p_storage[..]);

    let p_icmp = p_socks.add(icmp::Socket::new(
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 8], vec![0u8; 2048]),
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 8], vec![0u8; 2048]),
    ));
    p_socks
        .get_mut::<icmp::Socket>(p_icmp)
        .bind(icmp::Endpoint::Ident(0xABCD))
        .unwrap();

    // Pump 320 ICMPv4 echo round-trips (> 256 split-ring size -> full ring wrap-around).
    for seq in 0u16..320 {
        let t = now + smoltcp::time::Duration::from_millis(u64::from(seq));
        let payload = seq.to_le_bytes();
        let repr = Icmpv4Repr::EchoRequest {
            ident: 0xABCD,
            seq_no: seq,
            data: &payload,
        };
        let buf = p_socks
            .get_mut::<icmp::Socket>(p_icmp)
            .send(repr.buffer_len(), IpAddress::v4(10, 0, 2, 2))
            .unwrap();
        let mut pkt = Icmpv4Packet::new_unchecked(buf);
        repr.emit(&mut pkt, &smoltcp::phy::ChecksumCapabilities::default());

        p_iface.poll(t, &mut peer_dev, &mut p_socks);
        guest_link.forward_from(&mut peer_link);
        g_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_link.forward_from(&mut guest_link);
        p_iface.poll(t, &mut peer_dev, &mut p_socks);

        let (reply_bytes, _) = p_socks.get_mut::<icmp::Socket>(p_icmp).recv().unwrap();
        let reply = Icmpv4Packet::new_checked(reply_bytes).unwrap();
        assert_eq!(reply.echo_seq_no(), seq);
        assert_eq!(reply.data(), &payload);
    }

    assert!(guest_dev.take_tx_notify());
    guest_dev.reclaim_tx().unwrap();
    peer_dev.reclaim_tx().unwrap();

    // Inject 3 malformed used.len/header completions followed by 1 good ICMP echo request.
    // A single poll() must drain all 3 bad completions, auto-refill Rx without draining the
    // ring, and answer the good frame immediately with no manual fill_rx().
    assert!(guest_link.deliver_rx_raw(&[0u8; 4])); // shorter than VIRTIO_NET_HDR_LEN
    assert!(guest_link.deliver_rx_raw(&vec![0u8; NET_TOKEN_BUF_SIZE + 1])); // > 64 KiB
    let mut bad_flags = [0u8; VIRTIO_NET_HDR_LEN + 20];
    bad_flags[0] = VIRTIO_NET_HDR_F_RSC_INFO;
    assert!(guest_link.deliver_rx_raw(&bad_flags));
    let good_icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 0xABCD, 999, b"after-bad");
    assert!(guest_link.deliver_rx(VirtioNetHdr::plain(), &good_icmp));

    g_iface.poll(
        now + smoltcp::time::Duration::from_millis(500),
        &mut guest_dev,
        &mut g_socks,
    );
    assert_eq!(guest_dev.stats().rx_transport_errors, 3);
    peer_link.forward_from(&mut guest_link);
    p_iface.poll(
        now + smoltcp::time::Duration::from_millis(501),
        &mut peer_dev,
        &mut p_socks,
    );
    let (reply_bytes, _) = p_socks.get_mut::<icmp::Socket>(p_icmp).recv().unwrap();
    let reply = Icmpv4Packet::new_checked(reply_bytes).unwrap();
    assert_eq!(reply.echo_seq_no(), 999);
    assert_eq!(reply.data(), b"after-bad");

    // Verify zero leaked slots and full Rx ring auto-refill without manual fill_rx().
    guest_dev.reclaim_tx().unwrap();
    let gc = guest_dev.slot_counts();
    let pc = peer_dev.slot_counts();
    assert_eq!(
        gc.rx_in_flight,
        NET_RX_SLOTS,
        "gc={gc:?}, stats={:?}",
        guest_dev.stats()
    );
    assert_eq!(gc.rx_free, 0);
    assert_eq!(gc.tx_free, NET_TX_SLOTS);
    assert_eq!(gc.tx_in_flight, 0);
    assert_eq!(pc.rx_free + pc.rx_in_flight, NET_RX_SLOTS);
    assert_eq!(pc.tx_free, NET_TX_SLOTS);
    assert_eq!(pc.tx_in_flight, 0);
    assert!(guest_link.max_tx_len_seen <= 1500);
    assert!(peer_link.max_tx_len_seen <= 1500);

    // Verify TCP handshake + payload over real VirtioNetAdapter as well.
    let g_tcp = g_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 8192]),
        tcp::SocketBuffer::new(vec![0u8; 8192]),
    ));
    let p_tcp = p_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 8192]),
        tcp::SocketBuffer::new(vec![0u8; 8192]),
    ));
    p_socks.get_mut::<tcp::Socket>(p_tcp).listen(9090).unwrap();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .connect(
            g_iface.interface_mut().context(),
            IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 9090),
            41000,
        )
        .unwrap();

    let msg = b"virtio-net-adapter-tcp-payload-ok";
    let mut sent = false;
    let mut got = Vec::new();
    for step in 500u64..540 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        g_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_link.forward_from(&mut guest_link);
        p_iface.poll(t, &mut peer_dev, &mut p_socks);
        guest_link.forward_from(&mut peer_link);

        let gs = g_socks.get_mut::<tcp::Socket>(g_tcp);
        if !sent && gs.can_send() {
            gs.send_slice(msg).unwrap();
            sent = true;
        }
        let ps = p_socks.get_mut::<tcp::Socket>(p_tcp);
        if ps.can_recv() {
            let mut tmp = [0u8; 128];
            let n = ps.recv_slice(&mut tmp).unwrap();
            got.extend_from_slice(&tmp[..n]);
        }
        if got.len() == msg.len() {
            break;
        }
    }
    assert_eq!(got.as_slice(), msg);
    guest_dev.reclaim_tx().unwrap();
    assert_eq!(guest_dev.slot_counts().tx_in_flight, 0);
}

#[test]
fn virtio_net_adapter_dma_fault_recovery_and_deferred_notify() {
    let raw_dma = MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let fault_dma = FaultDma::new(raw_dma.clone());
    let dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &fault_dma).unwrap();
    let mut adapter = VirtioNetAdapter::new(dev, fault_dma.clone());

    // Fail write to slot 0 during submit_tx -> slot & descriptor must roll back (zero leak).
    *fault_dma.fail_write_at.borrow_mut() = Some(VIRTIO_NET_TX_DATA.offset);
    assert_eq!(
        adapter.submit_tx(&VirtioNetHdr::plain(), &[0x45; 20]),
        Err(TransportError::Virtio(NetError::Frame(
            FrameError::OutOfBounds
        )))
    );
    assert_eq!(adapter.slot_counts().tx_free, NET_TX_SLOTS);
    assert_eq!(adapter.slot_counts().tx_in_flight, 0);
    assert!(!adapter.has_pending_tx_notify());
    *fault_dma.fail_write_at.borrow_mut() = None;

    // Fail avail_event read after push_avail commits -> slot stays InFlight and pending_tx_notify is set.
    let tx_avail_event_off = VIRTIO_NET_TX_RING.offset + USED_AVAIL_EVENT_OFFSET;
    *fault_dma.fail_load_u16_at.borrow_mut() = Some(tx_avail_event_off);
    assert_eq!(
        adapter.submit_tx(&VirtioNetHdr::plain(), &[0x45; 20]),
        Err(TransportError::Virtio(NetError::Virtio(
            VirtioError::Frame(FrameError::OutOfBounds)
        )))
    );
    assert_eq!(adapter.slot_counts().tx_in_flight, 1);
    assert!(adapter.has_pending_tx_notify());

    // Clear fault and verify reclaim_tx retries and clears pending_tx_notify.
    *fault_dma.fail_load_u16_at.borrow_mut() = None;
    assert_eq!(adapter.reclaim_tx().unwrap(), 0);
    assert!(!adapter.has_pending_tx_notify());

    // Fail RX avail_event read during fill_rx -> slots posted, pending_rx_notify set, flush_rx_notify clears it.
    let rx_avail_event_off = VIRTIO_NET_RX_RING.offset + USED_AVAIL_EVENT_OFFSET;
    *fault_dma.fail_load_u16_at.borrow_mut() = Some(rx_avail_event_off);
    assert_eq!(
        adapter.fill_rx(),
        Err(TransportError::Virtio(NetError::Virtio(
            VirtioError::Frame(FrameError::OutOfBounds)
        )))
    );
    assert_eq!(adapter.slot_counts().rx_in_flight, NET_RX_SLOTS);
    assert!(adapter.has_pending_rx_notify());
    *fault_dma.fail_load_u16_at.borrow_mut() = None;
    let _ = adapter.flush_rx_notify().unwrap();
    assert!(!adapter.has_pending_rx_notify());

    // Latch both pending notify flags, then verify reset() clears both and restores full free pools.
    *fault_dma.fail_load_u16_at.borrow_mut() = Some(tx_avail_event_off);
    assert_eq!(
        adapter.submit_tx(&VirtioNetHdr::plain(), &[0x45; 20]),
        Err(TransportError::Virtio(NetError::Virtio(
            VirtioError::Frame(FrameError::OutOfBounds)
        )))
    );
    assert!(adapter.has_pending_tx_notify());
    *fault_dma.fail_load_u16_at.borrow_mut() = None;
    adapter.reset().unwrap();
    assert!(!adapter.has_pending_tx_notify());
    assert!(!adapter.has_pending_rx_notify());
    assert_eq!(adapter.slot_counts().rx_free, NET_RX_SLOTS);
    assert_eq!(adapter.slot_counts().rx_in_flight, 0);
    assert_eq!(adapter.slot_counts().tx_free, NET_TX_SLOTS);
    assert_eq!(adapter.slot_counts().tx_in_flight, 0);

    // Exhaust all TX slots and verify can_transmit() == false + TxBusy.
    for _ in 0..NET_TX_SLOTS {
        let _ = adapter
            .submit_tx(&VirtioNetHdr::plain(), &[0x45; 20])
            .unwrap();
    }
    assert!(!adapter.can_transmit());
    assert_eq!(
        adapter.submit_tx(&VirtioNetHdr::plain(), &[0x45; 20]),
        Err(TransportError::TxBusy)
    );
    assert_eq!(VIRTIO_NET_RX_DATA.len / NET_TOKEN_BUF_SIZE, NET_RX_SLOTS);
    const {
        assert!(VIRTIO_NET_RX_RING.offset < VIRTIO_NET_TX_RING.offset);
    }
}

fn parse_tcp_syn_seq_and_mss(pkt: &[u8]) -> Option<(u32, Option<u16>)> {
    let info = validate_ipv4_l3_frame(pkt).ok()?;
    if info.protocol != IP_PROTO_TCP {
        return None;
    }
    let l4 = &pkt[info.hdr_len..];
    if l4.len() < 20 || (l4[13] & 0x02) == 0 {
        return None;
    }
    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    let data_offset = ((l4[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > l4.len() {
        return Some((seq, None));
    }
    let mut mss = None;
    let mut i = 20usize;
    while i < data_offset {
        match l4[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= data_offset {
                    break;
                }
                let opt_len = l4[i + 1] as usize;
                if opt_len < 2 || i + opt_len > data_offset {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    mss = Some(u16::from_be_bytes([l4[i + 2], l4[i + 3]]));
                }
                i += opt_len;
            }
        }
    }
    Some((seq, mss))
}

fn build_tcp_syn_with_options(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    opts: &[u8],
) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let tcp_len = 20 + opts.len();
    let total_len = 20 + tcp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    compute_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = ((tcp_len / 4) as u8) << 4;
    pkt[33] = 0x02; // SYN
    pkt[34..36].copy_from_slice(&4096u16.to_be_bytes());
    pkt[40..40 + opts.len()].copy_from_slice(opts);

    let pseudo = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, tcp_len as u16);
    let csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
    pkt[36..38].copy_from_slice(&csum.to_be_bytes());
    pkt
}

#[test]
fn distinct_random_seeds_produce_distinct_syn_seq_numbers() {
    let bi = valid_boot_info();
    let now = Instant::from_millis(10);

    let mut syn_seqs = [0u32; 2];
    for (idx, seed) in [0x0123_4567_89AB_CDEFu64, 0xFEDC_BA98_7654_3210u64]
        .into_iter()
        .enumerate()
    {
        let (tr, _peer) = MemTransport::pair(8, 8);
        let cfg = L3Config::from_boot_info(&bi, seed).unwrap();
        let mut dev = NetDevice::from_config(tr, &cfg);
        dev.fill_rx().unwrap();
        let mut iface = L3Interface::from_boot_info(&bi, seed, &mut dev, now).unwrap();

        let mut storage: [SocketStorage<'_>; 2] = Default::default();
        let mut socks = SocketSet::new(&mut storage[..]);
        let sock = socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        socks
            .get_mut::<tcp::Socket>(sock)
            .connect(
                iface.interface_mut().context(),
                IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 443),
                40000,
            )
            .unwrap();
        iface.poll(now, &mut dev, &mut socks);

        let log = dev.transport().tx_log();
        let (seq, mss) = parse_tcp_syn_seq_and_mss(&log[0].1).expect("outbound TCP SYN");
        assert_eq!(mss, Some(1460));
        syn_seqs[idx] = seq;
    }

    assert_ne!(
        syn_seqs[0], syn_seqs[1],
        "distinct random_seed values must yield distinct initial TCP SYN sequence numbers"
    );
}

#[test]
fn interface_rejects_mismatched_device_mtu_and_mss() {
    let now = Instant::from_millis(0);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1200, 0x99).unwrap();

    let (tr_mtu, _p1) = MemTransport::pair(4, 4);
    let mut wrong_mtu_dev = NetDevice::new(tr_mtu, 1400, 1200);
    assert_eq!(
        L3Interface::new(cfg, &mut wrong_mtu_dev, now).err(),
        Some(L3ConfigError::DeviceMtuMismatch {
            config_mtu: 1500,
            device_mtu: 1400,
        })
    );

    let (tr_mss, _p2) = MemTransport::pair(4, 4);
    let mut wrong_mss_dev = NetDevice::new(tr_mss, 1500, 1460);
    assert_eq!(
        L3Interface::new(cfg, &mut wrong_mss_dev, now).err(),
        Some(L3ConfigError::DeviceMssMismatch {
            config_mss: 1200,
            device_mss: 1460,
        })
    );
}

#[test]
fn clamp_tcp_mss_even_odd_and_no_checksum_laundering() {
    // Even-aligned MSS option (offset 20, value offset 22): 1460 -> 1200.
    let mut even_syn = build_tcp_syn_with_options(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        5000,
        6000,
        &[2, 4, 0x05, 0xB4],
    );
    assert!(verify_l4_checksum(&even_syn));
    assert_eq!(clamp_tcp_mss_ipv4(&mut even_syn, 1200), Ok(true));
    assert_eq!(parse_tcp_syn_seq_and_mss(&even_syn).unwrap().1, Some(1200));
    assert!(verify_l4_checksum(&even_syn));
    // Already <= 1200 -> no-op.
    assert_eq!(clamp_tcp_mss_ipv4(&mut even_syn, 1200), Ok(false));

    // Odd-aligned MSS option (NOP at 20, kind=2 at 21, value at 23..25): 1460 -> 1200.
    let mut odd_syn = build_tcp_syn_with_options(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        5000,
        6000,
        &[1, 2, 4, 0x05, 0xB4, 1, 1, 0],
    );
    assert!(verify_l4_checksum(&odd_syn));
    assert_eq!(clamp_tcp_mss_ipv4(&mut odd_syn, 1200), Ok(true));
    assert_eq!(parse_tcp_syn_seq_and_mss(&odd_syn).unwrap().1, Some(1200));
    assert!(verify_l4_checksum(&odd_syn));

    // Corrupted checksum MUST stay corrupted (RFC 1624 must never launder a bad checksum).
    let mut corrupt_syn = build_tcp_syn_with_options(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        5000,
        6000,
        &[2, 4, 0x05, 0xB4],
    );
    corrupt_syn[20] ^= 0x01; // flip sport bit
    assert!(!verify_l4_checksum(&corrupt_syn));
    assert_eq!(clamp_tcp_mss_ipv4(&mut corrupt_syn, 1200), Ok(true));
    assert!(!verify_l4_checksum(&corrupt_syn));

    // Non-SYN TCP packet with payload length helper.
    let mut data_pkt = build_tcp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 5000, 6000, &[0xAB; 1234]);
    assert_eq!(tcp_payload_len(&data_pkt), Some(1234));
    assert_eq!(clamp_tcp_mss_ipv4(&mut data_pkt, 1200), Ok(false));
}

#[test]
fn ext_mss_clamps_syn_and_caps_tcp_payload_without_limiting_udp() {
    let mut bi = valid_boot_info();
    bi.ext_mtu = 1500;
    bi.ext_mss = 1200;

    let (tr_guest, tr_peer) = MemTransport::pair(64, 64);
    let g_cfg = L3Config::from_boot_info(&bi, 0x1020_3040_5060_7080).unwrap();
    // Peer advertises full 1460 MSS while guest enforces ext_mtu=1500, ext_mss=1200.
    let p_cfg = L3Config::new(
        [10, 0, 2, 1],
        30,
        [10, 0, 2, 2],
        1500,
        1460,
        0x8070_6050_4030_2010,
    )
    .unwrap();
    let mut guest_dev = NetDevice::from_config(tr_guest, &g_cfg);
    let mut peer_dev = NetDevice::from_config(tr_peer, &p_cfg);
    guest_dev.fill_rx().unwrap();
    peer_dev.fill_rx().unwrap();

    let now = Instant::from_millis(50);
    let mut guest_iface = L3Interface::new(g_cfg, &mut guest_dev, now).unwrap();
    let mut peer_iface = L3Interface::new(p_cfg, &mut peer_dev, now).unwrap();

    let mut g_storage: [SocketStorage<'_>; 4] = Default::default();
    let mut p_storage: [SocketStorage<'_>; 4] = Default::default();
    let mut g_socks = SocketSet::new(&mut g_storage[..]);
    let mut p_socks = SocketSet::new(&mut p_storage[..]);

    // 1. TCP transfer: guest SYN advertises MSS <= 1200, peer SYN-ACK MSS 1460 is clamped on RX,
    //    and every outbound guest TCP data segment has payload <= 1200.
    let g_tcp = g_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    let p_tcp = p_socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    p_socks.get_mut::<tcp::Socket>(p_tcp).listen(7070).unwrap();
    g_socks
        .get_mut::<tcp::Socket>(g_tcp)
        .connect(
            guest_iface.interface_mut().context(),
            IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 7070),
            42000,
        )
        .unwrap();

    let stream: Vec<u8> = (0..(16 * 1024)).map(|i| (i * 13 + 3) as u8).collect();
    let mut sent = 0usize;
    let mut received = Vec::new();
    for step in 0..200 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);

        let gs = g_socks.get_mut::<tcp::Socket>(g_tcp);
        if gs.can_send() && sent < stream.len() {
            sent += gs.send_slice(&stream[sent..]).unwrap();
        }
        let ps = p_socks.get_mut::<tcp::Socket>(p_tcp);
        if ps.can_recv() {
            let mut tmp = [0u8; 2048];
            let n = ps.recv_slice(&mut tmp).unwrap();
            received.extend_from_slice(&tmp[..n]);
        }
        if received.len() == stream.len() {
            break;
        }
    }
    assert_eq!(received, stream);

    let mut saw_syn = false;
    let mut max_tcp_payload = 0usize;
    for (hdr, pkt) in guest_dev.transport().tx_log() {
        assert!(verify_ipv4_header_checksum(&pkt));
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert!(
                hdr.gso_size > 0 && hdr.gso_size <= 1200,
                "GSO gso_size={} exceeded ext_mss=1200",
                hdr.gso_size
            );
            validate_gso_tcpv4_hdr(&hdr, &pkt, 1200, true).unwrap();
            max_tcp_payload = max_tcp_payload.max(usize::from(hdr.gso_size));
        } else {
            assert!(verify_l4_checksum(&pkt));
            if let Some((_seq, mss)) = parse_tcp_syn_seq_and_mss(&pkt) {
                saw_syn = true;
                assert_eq!(mss, Some(1200));
            }
            if let Some(plen) = tcp_payload_len(&pkt) {
                assert!(plen <= 1200, "TCP payload {plen} exceeded ext_mss=1200");
                max_tcp_payload = max_tcp_payload.max(plen);
            }
        }
    }
    assert!(saw_syn);
    assert!(max_tcp_payload > 0 && max_tcp_payload <= 1200);
    assert!(guest_dev.stats().tx_mss_clamped >= 1);
    assert!(guest_dev.stats().rx_mss_clamped >= 1);

    // 2. UDP MUST still transmit full ext_mtu - 28 = 1472-byte datagrams (1500-byte IPv4 frame).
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
        .bind(IpListenEndpoint::from(5100))
        .unwrap();
    p_socks
        .get_mut::<udp::Socket>(p_udp)
        .bind(IpListenEndpoint::from(6100))
        .unwrap();

    let full_udp = vec![0x3Cu8; 1472];
    g_socks
        .get_mut::<udp::Socket>(g_udp)
        .send_slice(&full_udp, IpEndpoint::new(IpAddress::v4(10, 0, 2, 1), 6100))
        .unwrap();
    for step in 200..210 {
        let t = now + smoltcp::time::Duration::from_millis(step);
        guest_iface.poll(t, &mut guest_dev, &mut g_socks);
        peer_iface.poll(t, &mut peer_dev, &mut p_socks);
    }
    let mut rx_buf = vec![0u8; 2048];
    let (n, _) = p_socks
        .get_mut::<udp::Socket>(p_udp)
        .recv_slice(&mut rx_buf)
        .unwrap();
    assert_eq!(n, 1472);
    assert_eq!(&rx_buf[..n], &full_udp[..]);
    let max_non_gso = guest_dev
        .transport()
        .tx_log()
        .into_iter()
        .filter(|(hdr, _)| hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE)
        .map(|(_, pkt)| pkt.len())
        .max()
        .unwrap_or(0);
    assert_eq!(max_non_gso, 1500);
    assert!(guest_dev.transport().max_tx_len_seen() <= NET_MAX_PAYLOAD_LEN);
    assert_eq!(guest_dev.stats().tx_dropped_oversized, 0);

    guest_dev.transport().assert_no_leaks();
    peer_dev.transport().assert_no_leaks();
}

#[test]
fn checksum_known_answer_vectors_and_framing_boundaries() {
    // RFC 1071 §3 known-answer vector: sum yields 0xdd2 -> folded complement 0x220d.
    let rfc_bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(fold_checksum(ones_complement_sum(0, &rfc_bytes)), 0x220d);

    // Odd-length tail byte order: [0x01, 0x02, 0x03] => 0x0102 + 0x0300 = 0x0402 -> !0x0402 = 0xfbfd.
    assert_eq!(
        fold_checksum(ones_complement_sum(0, &[0x01, 0x02, 0x03])),
        0xfbfd
    );

    // Long buffer of 65_535 0xFF bytes: u64 accumulator preserves every carry.
    let long_ff = vec![0xFFu8; 65_535];
    let mut ref_sum: u64 = 0;
    for &chunk in long_ff.as_chunks::<2>().0 {
        ref_sum += u64::from(u16::from_be_bytes(chunk));
    }
    ref_sum += u64::from(u16::from_be_bytes([0xFF, 0x00]));
    while (ref_sum >> 16) != 0 {
        ref_sum = (ref_sum & 0xFFFF) + (ref_sum >> 16);
    }
    assert_eq!(
        fold_checksum(ones_complement_sum(0, &long_ff)),
        !(ref_sum as u16)
    );

    // Multi-pass carry fold: 0x0001_FFFF -> 0x0001_0000 -> 0x0001 -> !0x0001 = 0xFFFE.
    assert_eq!(fold_checksum(0x0001_FFFF), 0xFFFE);

    // Standard IPv4 header checksum known-answer vectors (0xb861 and 0xb1e6).
    let ipv4_vec1 = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    assert_eq!(ipv4_header_checksum(&ipv4_vec1), Some(0xb861));
    let mut ipv4_vec1_ok = vec![0u8; 0x0073];
    ipv4_vec1_ok[..20].copy_from_slice(&ipv4_vec1);
    ipv4_vec1_ok[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
    assert!(verify_ipv4_header_checksum(&ipv4_vec1_ok));
    ipv4_vec1_ok[8] ^= 0x01;
    assert!(!verify_ipv4_header_checksum(&ipv4_vec1_ok));
    ipv4_vec1_ok[8] ^= 0x01;
    ipv4_vec1_ok[12] ^= 0x01; // src IP byte 12 must affect header checksum (pins hdr[12..])
    assert!(!verify_ipv4_header_checksum(&ipv4_vec1_ok));

    let ipv4_vec2 = [
        0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a,
        0x63, 0xac, 0x10, 0x0a, 0x0c,
    ];
    assert_eq!(ipv4_header_checksum(&ipv4_vec2), Some(0xb1e6));

    // Trailing bytes after total_len must be rejected.
    let mut trailing = vec![0u8; 24];
    trailing[0] = 0x45;
    trailing[2..4].copy_from_slice(&20u16.to_be_bytes());
    assert_eq!(
        validate_ipv4_l3_frame(&trailing),
        Err(PacketError::InvalidTotalLen {
            total_len: 20,
            hdr_len: 20,
            frame_len: 24,
        })
    );

    // Fragment flags: DF alone is unfragmented; MF or nonzero offset is fragmented.
    let mut frag = [0u8; 20];
    frag[0] = 0x45;
    frag[2..4].copy_from_slice(&20u16.to_be_bytes());
    frag[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF only
    assert!(!validate_ipv4_l3_frame(&frag).unwrap().is_fragmented);
    frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
    assert!(validate_ipv4_l3_frame(&frag).unwrap().is_fragmented);
    frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes()); // frag offset = 1
    assert!(validate_ipv4_l3_frame(&frag).unwrap().is_fragmented);

    // IHL > 5 (24-byte IPv4 header with 4-byte options).
    let mut opts_pkt = [0u8; 24];
    opts_pkt[0] = 0x46;
    opts_pkt[2..4].copy_from_slice(&24u16.to_be_bytes());
    let opts_csum = ipv4_header_checksum(&opts_pkt).unwrap();
    opts_pkt[10..12].copy_from_slice(&opts_csum.to_be_bytes());
    assert_eq!(validate_ipv4_l3_frame(&opts_pkt).unwrap().hdr_len, 24);
    assert!(verify_ipv4_header_checksum(&opts_pkt));

    // complete_partial_checksum boundary: field_end == len + 1 must fail without mutating buffer.
    let mut pkt = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 1, 2, b"test");
    let before = pkt.clone();
    let hdr_edge = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: (pkt.len() - 1) as u16,
        csum_offset: 0,
        ..VirtioNetHdr::plain()
    };
    assert_eq!(
        complete_partial_checksum(&hdr_edge, &mut pkt),
        Err(PacketError::InvalidChecksumOffsets {
            csum_start: (before.len() - 1) as u16,
            csum_offset: 0,
            len: before.len(),
        })
    );
    assert_eq!(pkt, before);

    // Generic seed path with a non-zero partial seed (pre-sum ICMP payload words into the
    // checksum field and cover the ICMP header via csum_start=20, csum_offset=2).
    let orig_icmp_csum = [pkt[22], pkt[23]];
    let split_off = 28usize; // payload starts here
    let partial_seed = ones_complement_sum(0, &pkt[split_off..]) as u16;
    assert_ne!(partial_seed, 0);
    pkt[22..24].copy_from_slice(&partial_seed.to_be_bytes());
    let mut split_pkt = pkt.clone();
    let hdr_generic = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 20,
        csum_offset: 2,
        ..VirtioNetHdr::plain()
    };
    // Zero the pre-summed payload bytes in a copy so complete_partial_checksum must include
    // `partial_seed` from the target field to reproduce `orig_icmp_csum` exactly.
    split_pkt[split_off..].fill(0);
    complete_partial_checksum(&hdr_generic, &mut split_pkt).unwrap();
    assert_eq!(&split_pkt[22..24], &orig_icmp_csum);
    pkt[22..24].copy_from_slice(&orig_icmp_csum);

    // Odd csum_offset in generic path must be rejected without mutating buffer.
    let before_odd = pkt.clone();
    let hdr_odd = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 20,
        csum_offset: 5,
        ..VirtioNetHdr::plain()
    };
    assert_eq!(
        complete_partial_checksum(&hdr_odd, &mut pkt),
        Err(PacketError::InvalidChecksumOffsets {
            csum_start: 20,
            csum_offset: 5,
            len: before_odd.len(),
        })
    );
    assert_eq!(pkt, before_odd);

    // Non-zero pseudo-header seed on TCP NEEDS_CSUM is replaced with the valid completed checksum.
    let mut tcp = build_tcp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 4000, 80, b"seed-test");
    let expected_csum = [tcp[36], tcp[37]];
    let pseudo = ipv4_pseudo_header_sum([10, 0, 2, 1], [10, 0, 2, 2], IP_PROTO_TCP, 29);
    let pseudo_seed = (!fold_checksum(pseudo)).to_be_bytes();
    assert_ne!(pseudo_seed, [0, 0]);
    assert_ne!(pseudo_seed, expected_csum);
    tcp[36..38].copy_from_slice(&pseudo_seed);
    let hdr_tcp = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 20,
        csum_offset: TCP_CSUM_OFFSET as u16,
        ..VirtioNetHdr::plain()
    };
    complete_partial_checksum(&hdr_tcp, &mut tcp).unwrap();
    assert_eq!(&tcp[36..38], &expected_csum);
    assert!(verify_l4_checksum(&tcp));
}

#[test]
fn rx_needs_csum_tcp_and_odd_csum_offset_rejected() {
    let (tr, _peer) = MemTransport::pair(8, 8);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0x5555).unwrap();
    let mut dev = NetDevice::from_config(tr, &cfg);
    dev.fill_rx().unwrap();

    // 1. TCP SYN with non-zero pseudo-header seed and NEEDS_CSUM must be completed so
    //    NetDevice delivers a valid checksummed packet to smoltcp.
    let mut syn = build_tcp_syn_with_options(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        45000,
        8080,
        &[2, 4, 0x05, 0xB4],
    );
    let expected = [syn[36], syn[37]];
    let pseudo = ipv4_pseudo_header_sum([10, 0, 2, 1], [10, 0, 2, 2], IP_PROTO_TCP, 24);
    syn[36..38].copy_from_slice(&(!fold_checksum(pseudo)).to_be_bytes());
    let hdr_tcp = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 20,
        csum_offset: TCP_CSUM_OFFSET as u16,
        ..VirtioNetHdr::plain()
    };
    dev.transport().inject_raw_rx(hdr_tcp, syn);

    // 2. Odd csum_offset must be rejected with rx_dropped_bad_csum incremented.
    let icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 1, 1, b"odd");
    let hdr_odd = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        csum_start: 20,
        csum_offset: 5,
        ..VirtioNetHdr::plain()
    };
    dev.transport().inject_raw_rx(hdr_odd, icmp);

    let (rx, _tx) = dev.receive(Instant::from_millis(0)).unwrap();
    let mut received = Vec::new();
    smoltcp::phy::RxToken::consume(rx, |b| received.extend_from_slice(b));
    assert_eq!(&received[36..38], &expected);
    assert!(verify_l4_checksum(&received));

    assert!(dev.receive(Instant::from_millis(1)).is_none());
    assert_eq!(dev.stats().rx_dropped_bad_csum, 1);
    dev.transport().assert_no_leaks();
}

#[test]
fn gateway_route_installed_and_off_subnet_egress() {
    let (tr, _peer) = MemTransport::pair(8, 8);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1460, 0x7777).unwrap();
    let mut dev = NetDevice::from_config(tr, &cfg);
    dev.fill_rx().unwrap();
    let now = Instant::from_millis(0);
    let mut iface = L3Interface::new(cfg, &mut dev, now).unwrap();

    let mut storage: [SocketStorage<'_>; 2] = Default::default();
    let mut socks = SocketSet::new(&mut storage[..]);
    let udp_h = socks.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 1024]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 1024]),
    ));
    socks
        .get_mut::<udp::Socket>(udp_h)
        .bind(IpListenEndpoint::from(5300))
        .unwrap();

    // Default IPv4 route must point to the configured gateway (kills missing-route & self-route mutants).
    let default_route = iface
        .interface_mut()
        .routes_mut()
        .get_default_ipv4_route()
        .expect("default IPv4 gateway route must be installed");
    assert_eq!(default_route.via_router, IpAddress::v4(10, 0, 2, 1));

    // Off-subnet destination (93.184.216.34) MUST egress with guest src and remote dst.
    let remote = IpEndpoint::new(IpAddress::v4(93, 184, 216, 34), 53);
    socks
        .get_mut::<udp::Socket>(udp_h)
        .send_slice(b"dns-query", remote)
        .unwrap();
    iface.poll(now, &mut dev, &mut socks);
    let log = dev.transport().tx_log();
    assert_eq!(log.len(), 1);
    let info = validate_ipv4_l3_frame(&log[0].1).unwrap();
    assert_eq!(info.src, [10, 0, 2, 2]);
    assert_eq!(info.dst, [93, 184, 216, 34]);

    // Removing the default IPv4 route clears the route table entry (note: smoltcp's Medium::Ip
    // dispatches L3 frames directly over the point-to-point link without ARP/next-hop lookup).
    assert_eq!(
        iface
            .interface_mut()
            .routes_mut()
            .remove_default_ipv4_route()
            .map(|r| r.via_router),
        Some(IpAddress::v4(10, 0, 2, 1))
    );
    assert!(iface
        .interface_mut()
        .routes_mut()
        .get_default_ipv4_route()
        .is_none());
    dev.reclaim_tx().unwrap();
    dev.transport().assert_no_leaks();
}

#[test]
fn virtio_net_adapter_full_rx_drain_auto_refills_and_delivers_good_frame() {
    let guest_dma = MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let guest_virtio = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &guest_dma).unwrap();
    let cfg = L3Config::from_boot_info(&valid_boot_info(), 0x4242).unwrap();
    let mut guest_dev =
        NetDevice::from_config(VirtioNetAdapter::new(guest_virtio, guest_dma.clone()), &cfg);
    let mut guest_link = FakeNetPeer::new(guest_dma);

    assert_eq!(guest_dev.fill_rx().unwrap(), NET_RX_SLOTS);
    assert!(guest_dev.take_rx_notify());
    assert!(!guest_dev.take_rx_notify());

    let now = Instant::from_millis(0);
    let mut g_iface = L3Interface::new(cfg, &mut guest_dev, now).unwrap();
    let mut g_storage: [SocketStorage<'_>; 2] = Default::default();
    let mut g_socks = SocketSet::new(&mut g_storage[..]);

    // Pump >= NET_RX_SLOTS (96) malformed used.len completions, then queue 1 good ICMP echo.
    // Without auto-refill, the Rx ring would be drained to 0 before the good frame can even be delivered.
    for _ in 0..NET_RX_SLOTS {
        assert!(guest_link.deliver_rx_raw(&[0u8; 4]));
    }
    g_iface.poll(now, &mut guest_dev, &mut g_socks);
    assert_eq!(guest_dev.stats().rx_transport_errors, NET_RX_SLOTS as u64);
    assert_eq!(guest_dev.slot_counts().rx_in_flight, NET_RX_SLOTS);
    assert_eq!(guest_dev.slot_counts().rx_free, 0);

    let good_icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 0x4242, 1, b"still-alive");
    assert!(guest_link.deliver_rx(VirtioNetHdr::plain(), &good_icmp));
    g_iface.poll(
        now + smoltcp::time::Duration::from_millis(1),
        &mut guest_dev,
        &mut g_socks,
    );
    let replies = guest_link.drain_tx();
    assert_eq!(replies.len(), 1);
    let info = validate_ipv4_l3_frame(&replies[0].1).unwrap();
    let reply = Icmpv4Packet::new_checked(&replies[0].1[info.hdr_len..]).unwrap();
    assert_eq!(reply.echo_ident(), 0x4242);
    assert_eq!(reply.data(), b"still-alive");
    assert!(guest_dev.take_tx_notify());
    assert!(!guest_dev.take_tx_notify());
}

#[test]
fn tcp_option_parser_table_and_payload_len() {
    type OptCase<'a> = (&'a str, &'a [u8], u8, bool, u8, bool, Option<u16>);
    let cases: &[OptCase<'_>] = &[
        // (name, opts, tcp_flags, fragmented, raw_data_offset_nibble, expect_clamped, expect_mss)
        (
            "opt_len_0_stops",
            &[2, 0, 2, 4, 0x05, 0xB4, 0, 0],
            0x02,
            false,
            7,
            false,
            None,
        ),
        (
            "opt_len_1_stops",
            &[2, 1, 2, 4, 0x05, 0xB4, 0, 0],
            0x02,
            false,
            7,
            false,
            None,
        ),
        (
            "opt_overrun_stops",
            &[2, 8, 0x05, 0xB4],
            0x02,
            false,
            6,
            false,
            None,
        ),
        (
            "kind_as_last_byte",
            &[1, 1, 1, 2],
            0x02,
            false,
            6,
            false,
            None,
        ),
        (
            "eol_before_mss",
            &[0, 1, 2, 4, 0x05, 0xB4, 0, 0],
            0x02,
            false,
            7,
            false,
            None,
        ),
        (
            "non_syn_untouched",
            &[2, 4, 0x05, 0xB4],
            0x10, // ACK only
            false,
            6,
            false,
            Some(1460),
        ),
        (
            "fragmented_syn_untouched",
            &[2, 4, 0x05, 0xB4],
            0x02,
            true,
            6,
            false,
            Some(1460),
        ),
        (
            "mss_len_2_ignored",
            &[2, 2, 1, 1],
            0x02,
            false,
            6,
            false,
            None,
        ),
        (
            "mss_len_6_ignored",
            &[2, 6, 0x05, 0xB4, 0, 0, 0, 0],
            0x02,
            false,
            7,
            false,
            None,
        ),
        (
            "two_mss_options_both_clamped",
            &[2, 4, 0x05, 0xB4, 2, 4, 0x05, 0xDC],
            0x02,
            false,
            7,
            true,
            Some(1200),
        ),
    ];

    for &(name, opts, flags, fragmented, doff_nibble, expect_clamped, expect_mss) in cases {
        let mut pkt = build_tcp_syn_with_options([10, 0, 2, 1], [10, 0, 2, 2], 5000, 6000, opts);
        pkt[32] = doff_nibble << 4;
        pkt[33] = flags;
        if fragmented {
            pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF flag
            compute_ipv4_checksum(&mut pkt);
        }
        let l4_len = (pkt.len() - 20) as u16;
        pkt[36..38].copy_from_slice(&[0, 0]);
        let pseudo = ipv4_pseudo_header_sum([10, 0, 2, 1], [10, 0, 2, 2], IP_PROTO_TCP, l4_len);
        let csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
        pkt[36..38].copy_from_slice(&csum.to_be_bytes());

        assert_eq!(
            clamp_tcp_mss_ipv4(&mut pkt, 1200),
            Ok(expect_clamped),
            "case {name}"
        );
        if !fragmented {
            assert!(verify_l4_checksum(&pkt), "case {name} broke TCP checksum");
        }
        if name == "two_mss_options_both_clamped" {
            let m1 = u16::from_be_bytes([pkt[42], pkt[43]]);
            let m2 = u16::from_be_bytes([pkt[46], pkt[47]]);
            assert_eq!((m1, m2), (1200, 1200));
        } else if name == "non_syn_untouched" {
            assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1460);
        } else if let Some(want) = expect_mss {
            assert_eq!(
                parse_tcp_syn_seq_and_mss(&pkt).unwrap().1,
                Some(want),
                "case {name}"
            );
        }
    }

    // data_offset < 20 and data_offset > l4.len() must return Ok(false) / None without panicking.
    let mut short_doff = build_tcp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 5000, 6000, b"hi");
    short_doff[32] = 0x40; // 16 bytes < 20
    assert_eq!(clamp_tcp_mss_ipv4(&mut short_doff, 1200), Ok(false));
    assert_eq!(tcp_payload_len(&short_doff), None);

    let mut huge_doff = build_tcp_ipv4([10, 0, 2, 1], [10, 0, 2, 2], 5000, 6000, b"hi");
    huge_doff[32] = 0xF0; // 60 bytes > l4.len() (22)
    huge_doff[33] = 0x02;
    assert_eq!(clamp_tcp_mss_ipv4(&mut huge_doff, 1200), Ok(false));
    assert_eq!(tcp_payload_len(&huge_doff), None);

    // tcp_payload_len with TCP options (data_offset = 28 bytes).
    let mut with_opts = build_tcp_syn_with_options(
        [10, 0, 2, 1],
        [10, 0, 2, 2],
        5000,
        6000,
        &[2, 4, 0x05, 0xB4, 1, 1, 1, 1],
    );
    with_opts.extend_from_slice(b"payload-5");
    let new_total = with_opts.len() as u16;
    with_opts[2..4].copy_from_slice(&new_total.to_be_bytes());
    compute_ipv4_checksum(&mut with_opts);
    assert_eq!(tcp_payload_len(&with_opts), Some(9));
}

#[test]
fn tx_tcp_payload_over_ext_mss_dropped_and_adapter_rx_notify_and_loop_bound() {
    // 1. Direct NetDevice::transmit drop guard: TCP payload > ext_mss must be dropped without emit.
    let (tr, _peer) = MemTransport::pair(8, 8);
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1200, 0x3333).unwrap();
    let mut dev = NetDevice::from_config(tr, &cfg);
    let oversized_tcp = build_tcp_ipv4([10, 0, 2, 2], [10, 0, 2, 1], 40000, 80, &[0xAA; 1201]);
    assert_eq!(oversized_tcp.len(), 1241);
    assert!(oversized_tcp.len() <= 1500);
    let tok = dev.transmit(Instant::from_millis(0)).unwrap();
    tok.consume(oversized_tcp.len(), |buf| {
        buf.copy_from_slice(&oversized_tcp)
    });
    assert_eq!(dev.stats().tx_dropped_oversized, 1);
    assert_eq!(dev.stats().tx_packets, 0);
    assert!(dev.transport().tx_log().is_empty());

    // 2. Bounded malformed Rx loop: 97 bad frames -> single receive() stops at NET_RX_SLOTS (96).
    dev.fill_rx().unwrap();
    for _ in 0..(NET_RX_SLOTS + 1) {
        dev.transport().inject_raw_rx(VirtioNetHdr::plain(), vec![]);
    }
    assert!(dev.receive(Instant::from_millis(1)).is_none());
    assert_eq!(dev.stats().rx_dropped_empty, NET_RX_SLOTS as u64);
    assert!(dev.receive(Instant::from_millis(2)).is_none());
    assert_eq!(dev.stats().rx_dropped_empty, (NET_RX_SLOTS + 1) as u64);
    dev.transport().assert_no_leaks();

    // 3. VirtioNetAdapter::repost_rx_token latches pending_rx_notify on avail_event load error,
    //    and reset() clears pending_rx_notify cleanly.
    let raw_dma = MockDmaRegion::new(STATIC_DMA_ARENA_SIZE);
    let fault_dma = FaultDma::new(raw_dma.clone());
    let virtio = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &fault_dma).unwrap();
    let mut adapter = VirtioNetAdapter::new(virtio, fault_dma.clone());
    let mut link = FakeNetPeer::new(raw_dma);

    assert_eq!(adapter.fill_rx().unwrap().posted, NET_RX_SLOTS);
    let icmp = build_icmp_echo_req([10, 0, 2, 1], [10, 0, 2, 2], 1, 1, b"repost");
    assert!(link.deliver_rx(VirtioNetHdr::plain(), &icmp));
    let (tok, _hdr, _len) = adapter.poll_rx_token().unwrap().unwrap();

    let rx_avail_event_off = VIRTIO_NET_RX_RING.offset + USED_AVAIL_EVENT_OFFSET;
    *fault_dma.fail_load_u16_at.borrow_mut() = Some(rx_avail_event_off);
    assert_eq!(
        adapter.repost_rx_token(tok),
        Err(TransportError::Virtio(NetError::Virtio(
            VirtioError::Frame(FrameError::OutOfBounds)
        )))
    );
    assert!(adapter.has_pending_rx_notify());
    *fault_dma.fail_load_u16_at.borrow_mut() = None;
    adapter.reset().unwrap();
    assert!(!adapter.has_pending_rx_notify());
    assert_eq!(adapter.slot_counts().rx_free, NET_RX_SLOTS);
    assert_eq!(adapter.slot_counts().rx_in_flight, 0);
}
