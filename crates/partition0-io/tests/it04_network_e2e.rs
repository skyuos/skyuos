//! IT04 Partition 0 end-to-end networking integration suite (`docs/skyuos-design.md` §7.1, §9).
//!
//! Connects real:
//! - Guest-side `virtio_guest::net::VirtioNetDevice` over a shared `[STATIC_DMA_ARENA]`
//!   (`frame_mock::p0_mock::MockArenaView`)
//! - Partition 0 `VirtioNetBackend` (`IO10` Hop-1 validation & bidirectional MSS clamping)
//! - Partition 0 `L3Forwarder` + `EgressPolicy` + `ArpCache` (`IO12` fail-closed egress filter,
//!   NAPT / static IP, ARP gateway resolution)
//! - Partition 0 `UpstreamNetDriver` + `prepare_tx_frames` / `segment_tcp_ipv4` /
//!   `decode_rx_frame_into` (`IO11` Hop-2 Ethernet framing, TSO-on vs software-GSO-off)
//! - Partition 0 `GroTable` (`IO13` RX GRO coalescing back into `GSO_TCPV4 | NEEDS_CSUM`)
//!
//! Note on scope: Because zero `Cargo.toml`/`Cargo.lock` edits are allowed, `partition0-io`
//! does not depend on `net-core` or `linux-abi`. Guest `AgentKernel` + `VirtioNetAdapter` +
//! `net-core` tests live in `crates/linux-abi/tests/it04_guest_net_e2e.rs` and verify the
//! identical Hop-1 wire contract.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use frame_api::{P0Frame, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    BounceIoComp, BounceIoOp, HvStatus, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA,
    VIRTIO_NET_TX_RING,
};
use partition0_io::{
    build_arp_reply_frame, complete_needs_csum_in_place, decode_rx_frame_into,
    ipv4_header_checksum, prepare_tx_frames, segment_tcp_ipv4, tcp_checksum_ipv4,
    udp_checksum_ipv4, update_ipv4_header_checksum, validate_and_clamp_packet, AgentId, ArpCache,
    ArpConfig, ArpProcessOutcome, DropReason, EgressPolicy, EgressRule, EthernetHdr,
    ForwarderConfig, ForwardingMode, GroConfig, GroTable, InboundOutcome, Ipv4Cidr, L3Forwarder,
    L4Proto, NetDirection, NetDropReason, OutboundArpOutcome, OutboundOutcome, PortRange,
    RejectDetail, RxDeliverResult, TxPath, TxPollResult, UpstreamNetConfig, UpstreamNetDriver,
    VirtioNetBackend, VirtioNetHdr as P0NetHdr, ETH_ADDR_LEN, ETH_HDR_LEN, ETH_TYPE_IPV4,
    GUEST_IPV4_ADDR, IPV4_MIN_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, TCP_FLAG_ACK,
    TCP_FLAG_CWR, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HDR_LEN,
    UDP_MIN_HDR_LEN, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4,
    VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_LEN,
};
use virtio_guest::{
    VirtioNetDevice, VirtioNetHdr as GuestNetHdr, NET_MAX_PAYLOAD_LEN, NET_RX_SLOTS,
    REQUIRED_NET_FEATURES, VIRTIO_NET_HDR_GSO_UDP,
};

const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = EXT_MTU - 40; // 1460
const MAX_ETH_FRAME_LEN: usize = ETH_HDR_LEN + EXT_MTU as usize; // 1514
const MAX_GSO_TCPV4_DATA: usize = NET_MAX_PAYLOAD_LEN - 40; // 65_484

const AGENT_1: AgentId = AgentId(1);
const AGENT_2: AgentId = AgentId(2);
const P0_EXT_IP: [u8; 4] = [203, 0, 113, 10];
const STATIC_IP_1: [u8; 4] = [203, 0, 113, 21];
const STATIC_IP_2: [u8; 4] = [203, 0, 113, 22];
const GATEWAY_IP: [u8; 4] = [203, 0, 113, 1];
const REMOTE_IP: [u8; 4] = [93, 184, 216, 34];

const P0_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0x00, 0x53, 0x4B, 0x59, 0x01];
const GW_MAC: [u8; ETH_ADDR_LEN] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

const FEATURES_TSO_ON: u64 =
    VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;
const FEATURES_TSO_OFF: u64 = VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4;

const UPSTREAM_STAGING_OFF: usize = 0;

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

struct AgentHarness {
    frame: MockP0Frame,
    arena: MockArenaView,
    guest: VirtioNetDevice,
    backend: VirtioNetBackend,
}

impl AgentHarness {
    fn new(agent_id: u16, ext_mss: u16) -> Self {
        let frame = MockP0Frame::new(0, agent_id);
        let arena = frame.clone_agent_arena(agent_id).expect("agent arena");
        let mut guest =
            VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &arena).expect("init guest net");
        let fill = guest.fill_rx(&arena).expect("fill_rx");
        assert_eq!(fill.posted, NET_RX_SLOTS);
        let backend = VirtioNetBackend::from_regions(
            agent_id,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_RX_DATA,
            ext_mss,
        )
        .expect("init VirtioNetBackend");
        Self {
            frame,
            arena,
            guest,
            backend,
        }
    }

    fn tx_submit_and_poll(
        &mut self,
        hdr: GuestNetHdr,
        l3: &[u8],
    ) -> (TxPollResult, Option<(P0NetHdr, Vec<u8>)>) {
        self.guest
            .submit_tx(&self.arena, &hdr, l3)
            .expect("submit_tx");
        let mut captured = None;
        let res = self
            .backend
            .poll_tx_with_frame(&self.arena, &mut self.frame, |out_hdr, out_l3| {
                captured = Some((out_hdr, out_l3.to_vec()));
            })
            .expect("poll_tx");
        let reclaimed = self.guest.reclaim_tx(&self.arena).expect("reclaim_tx");
        assert_eq!(reclaimed, 1, "TX descriptor must be returned to guest");
        (res, captured)
    }

    /// Writes an arbitrary (potentially malformed) `VirtioNetHdr` + L3 payload
    /// directly into the Hop-1 TX split ring, bypassing `virtio-guest`'s
    /// client-side checks so Partition 0's untrusted validator is tested against
    /// a hostile guest kernel.
    fn raw_tx_submit_and_poll(
        &mut self,
        hdr: GuestNetHdr,
        l3: &[u8],
    ) -> (TxPollResult, Option<(P0NetHdr, Vec<u8>)>) {
        use hv_abi::{
            VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
        };
        let ring_base = VIRTIO_NET_TX_RING.offset;
        let data_base = VIRTIO_NET_TX_DATA.offset;
        let mut avail_idx = self
            .arena
            .load_u16_acquire(ring_base + VRING_AVAIL_IDX_OFFSET)
            .unwrap();
        let slot = (avail_idx % 256) as usize;
        let buf_off = data_base + (slot % 4) * 65_536;
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + l3.len());
        raw.extend_from_slice(&hdr.encode());
        raw.extend_from_slice(l3);
        self.arena.write_bytes(buf_off, &raw).unwrap();

        let desc_off = ring_base + VRING_DESC_OFFSET + slot * VRING_DESC_SIZE;
        let mut desc = [0u8; VRING_DESC_SIZE];
        desc[0..8].copy_from_slice(&(buf_off as u64).to_le_bytes());
        desc[8..12].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        self.arena.write_bytes(desc_off, &desc).unwrap();
        self.arena
            .store_u16_release(ring_base + VRING_AVAIL_RING_OFFSET + slot * 2, slot as u16)
            .unwrap();
        avail_idx = avail_idx.wrapping_add(1);
        self.arena.fence_seq_cst();
        self.arena
            .store_u16_release(ring_base + VRING_AVAIL_IDX_OFFSET, avail_idx)
            .unwrap();

        let mut captured = None;
        let res = self
            .backend
            .poll_tx_with_frame(&self.arena, &mut self.frame, |out_hdr, out_l3| {
                captured = Some((out_hdr, out_l3.to_vec()));
            })
            .expect("poll_tx");
        (res, captured)
    }

    fn rx_deliver_and_poll(&mut self, hdr: P0NetHdr, l3: &[u8]) -> (GuestNetHdr, Vec<u8>) {
        let deliver = self
            .backend
            .deliver_rx_with_frame(&self.arena, &mut self.frame, hdr, l3)
            .expect("deliver_rx");
        assert!(
            matches!(deliver, RxDeliverResult::Delivered { .. }),
            "expected Delivered, got {deliver:?}"
        );
        let mut buf = vec![0u8; NET_MAX_PAYLOAD_LEN];
        let rx = self
            .guest
            .poll_rx(&self.arena, &mut buf)
            .expect("poll_rx")
            .expect("expected rx packet");
        buf.truncate(rx.payload_len);
        self.guest.fill_rx(&self.arena).expect("fill_rx");
        (rx.header, buf)
    }
}

fn new_forwarder_and_arp(mode: ForwardingMode, policy: EgressPolicy) -> (L3Forwarder, ArpCache) {
    let fwd_cfg = match mode {
        ForwardingMode::Napt { external_ip, .. } => ForwarderConfig::napt(external_ip),
        ForwardingMode::StaticIp => ForwarderConfig::static_ip(),
    };
    let mut fwd = L3Forwarder::new(fwd_cfg).expect("init L3Forwarder");
    match mode {
        ForwardingMode::Napt { .. } => {
            fwd.register_agent(AGENT_1, policy.clone())
                .expect("register agent 1");
            fwd.register_agent(AGENT_2, policy)
                .expect("register agent 2");
        }
        ForwardingMode::StaticIp => {
            fwd.register_agent_static(AGENT_1, STATIC_IP_1, policy.clone())
                .expect("register static agent 1");
            fwd.register_agent_static(AGENT_2, STATIC_IP_2, policy)
                .expect("register static agent 2");
        }
    }
    let mut arp =
        ArpCache::new(ArpConfig::new(P0_EXT_IP, P0_MAC, GATEWAY_IP)).expect("init ArpCache");
    arp.insert_static(GATEWAY_IP, GW_MAC, 0)
        .expect("insert static gateway ARP");
    (fwd, arp)
}

fn napt_mode() -> ForwardingMode {
    ForwardingMode::napt_default(P0_EXT_IP)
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

fn build_ipv4_pkt(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    id: u16,
    flags_frag: u16,
    l4: &[u8],
) -> Vec<u8> {
    let total_len = IPV4_MIN_HDR_LEN + l4.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let csum = rfc1071_checksum(0, &pkt[..IPV4_MIN_HDR_LEN]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[IPV4_MIN_HDR_LEN..].copy_from_slice(l4);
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
    assert_eq!(opts.len() % 4, 0);
    let hdr_len = TCP_MIN_HDR_LEN + opts.len();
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
        uncomp_pseudo_sum(src, dst, IP_PROTO_TCP, seg.len())
    } else {
        rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_TCP, seg.len()), &seg)
    };
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_tcp_syn_l3(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    mss: u16,
) -> Vec<u8> {
    let opts = [2, 4, (mss >> 8) as u8, mss as u8];
    let l4 = build_tcp_l4(
        src,
        dst,
        src_port,
        dst_port,
        seq,
        0,
        TCP_FLAG_SYN,
        &opts,
        &[],
        false,
    );
    build_ipv4_pkt(src, dst, IP_PROTO_TCP, 1, 0x4000, &l4)
}

fn build_tcp_synack_l3(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    mss: u16,
) -> Vec<u8> {
    let opts = [2, 4, (mss >> 8) as u8, mss as u8];
    let l4 = build_tcp_l4(
        src,
        dst,
        src_port,
        dst_port,
        seq,
        ack,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        &opts,
        &[],
        false,
    );
    build_ipv4_pkt(src, dst, IP_PROTO_TCP, 2, 0x4000, &l4)
}

fn parse_tcp_mss_opt(l3: &[u8]) -> Option<u16> {
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let tcp_hdr_len = usize::from(l3[ihl + 12] >> 4) * 4;
    let opts = &l3[ihl + TCP_MIN_HDR_LEN..ihl + tcp_hdr_len];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= opts.len() && opts[i + 1] == 4 => {
                return Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
            }
            _ => {
                if i + 1 >= opts.len() || opts[i + 1] < 2 {
                    break;
                }
                i += usize::from(opts[i + 1]);
            }
        }
    }
    None
}

fn build_udp_l3(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    partial_csum: bool,
) -> (GuestNetHdr, Vec<u8>) {
    let udp_len = UDP_MIN_HDR_LEN + payload.len();
    let mut l4 = vec![0u8; udp_len];
    l4[0..2].copy_from_slice(&src_port.to_be_bytes());
    l4[2..4].copy_from_slice(&dst_port.to_be_bytes());
    l4[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    l4[8..].copy_from_slice(payload);
    let csum = if partial_csum {
        uncomp_pseudo_sum(src, dst, IP_PROTO_UDP, udp_len)
    } else {
        let c = rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_UDP, udp_len), &l4);
        if c == 0 {
            0xFFFF
        } else {
            c
        }
    };
    l4[6..8].copy_from_slice(&csum.to_be_bytes());
    let l3 = build_ipv4_pkt(src, dst, IP_PROTO_UDP, 10, 0x4000, &l4);
    let hdr = if partial_csum {
        GuestNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: IPV4_MIN_HDR_LEN as u16,
            csum_offset: 6,
            num_buffers: 0,
        }
    } else {
        GuestNetHdr::plain()
    };
    (hdr, l3)
}

fn build_icmp_echo_l3(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut l4 = vec![0u8; 8 + payload.len()];
    l4[0] = 8; // Echo Request
    l4[4..6].copy_from_slice(&id.to_be_bytes());
    l4[6..8].copy_from_slice(&seq.to_be_bytes());
    l4[8..].copy_from_slice(payload);
    let csum = rfc1071_checksum(0, &l4);
    l4[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_pkt(src, dst, IP_PROTO_ICMP, 20, 0x4000, &l4)
}

/// Completes a `BounceIoOp::NetTx` batch submitted through `UpstreamNetDriver`
/// on `MockP0Frame` and returns the raw wire bytes written by Partition 0.
fn drain_upstream_tx(
    driver: &mut UpstreamNetDriver,
    frame: &mut MockP0Frame,
) -> Vec<(P0NetHdr, Vec<u8>)> {
    let mut out = Vec::new();
    let staging_base = frame.bounce_staging_range().base;
    let staging = frame.clone_staging_view();
    let submitted = std::mem::take(&mut frame.submitted_bounce_io);
    let mut comps = Vec::new();
    for op in submitted {
        assert_eq!(op.op, BounceIoOp::NetTx as u16);
        let mut raw = vec![0u8; op.len as usize];
        let off = (op.buf_gpa - staging_base) as usize;
        staging
            .read_bytes(off, &mut raw)
            .expect("read bounce staging");
        let hdr_arr: [u8; VIRTIO_NET_HDR_LEN] = raw[..VIRTIO_NET_HDR_LEN].try_into().unwrap();
        let hdr = P0NetHdr::decode(&hdr_arr);
        out.push((hdr, raw[VIRTIO_NET_HDR_LEN..].to_vec()));
        comps.push(BounceIoComp {
            req_id: op.req_id,
            status: HvStatus::Ok as u32,
            bytes_done: op.len,
        });
    }
    if !comps.is_empty() {
        frame.bounce_completions.extend(comps);
        let polled = driver
            .poll_completions(frame, 64)
            .expect("poll upstream completions");
        assert!(polled.unexpected.is_empty());
    }
    out
}

/// Verifies IPv4 header checksum and TCP checksum on a finalized (non-GSO, plain)
/// Ethernet frame, and returns `(seq, tcp_flags, payload, src_ip, dst_ip, src_port, dst_port)`.
#[allow(clippy::type_complexity)]
fn verify_and_parse_eth_tcp(eth_frame: &[u8]) -> (u32, u8, Vec<u8>, [u8; 4], [u8; 4], u16, u16) {
    assert!(eth_frame.len() >= ETH_HDR_LEN + IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN);
    let eth_type = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);
    assert_eq!(eth_type, ETH_TYPE_IPV4);
    let l3 = &eth_frame[ETH_HDR_LEN..];
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([l3[2], l3[3]]));
    assert_eq!(total_len, l3.len(), "IPv4 total_len mismatch");
    assert_eq!(
        ipv4_header_checksum(&l3[..ihl]).unwrap(),
        u16::from_be_bytes([l3[10], l3[11]]),
        "bad IPv4 header checksum"
    );
    assert_eq!(l3[9], IP_PROTO_TCP);
    let src_ip: [u8; 4] = l3[12..16].try_into().unwrap();
    let dst_ip: [u8; 4] = l3[16..20].try_into().unwrap();
    let l4 = &l3[ihl..];
    let tcp_csum = tcp_checksum_ipv4(&l3[..ihl], l4).unwrap();
    assert_eq!(
        tcp_csum,
        u16::from_be_bytes([l4[16], l4[17]]),
        "bad finalized TCP checksum"
    );
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    let data_off = usize::from(l4[12] >> 4) * 4;
    let flags = l4[13];
    (
        seq,
        flags,
        l4[data_off..].to_vec(),
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    )
}

/// Independent RFC 791/793/1071 NIC TSO segmenter oracle (does NOT call
/// production `segment_tcp_ipv4` or `complete_needs_csum_in_place`).
///
/// Validates the Hop-2 `virtio_net_hdr` (`hdr_len`, `csum_start`, `csum_offset`,
/// `gso_size`, `ext_mtu`), verifies the wire uncomplemented partial pseudo-header
/// checksum seed, splits TCP payloads into `<= gso_size` segments, increments IPv4
/// ID wrappingly per segment, clears `FIN`/`PSH` on non-final segments, clears
/// `CWR` on non-first segments, and computes full RFC 1071 IPv4/L4 checksums.
fn independent_nic_tso(hdr: P0NetHdr, eth_frame: &[u8]) -> Vec<(P0NetHdr, Vec<u8>)> {
    assert!(eth_frame.len() >= ETH_HDR_LEN + IPV4_MIN_HDR_LEN);
    let eth = &eth_frame[..ETH_HDR_LEN];
    let l3 = &eth_frame[ETH_HDR_LEN..];
    assert_eq!(u16::from_be_bytes([eth[12], eth[13]]), ETH_TYPE_IPV4);
    let ihl = usize::from(l3[0] & 0x0F) * 4;
    let total_len = usize::from(u16::from_be_bytes([l3[2], l3[3]]));
    assert_eq!(total_len, l3.len());
    let src: [u8; 4] = l3[12..16].try_into().unwrap();
    let dst: [u8; 4] = l3[16..20].try_into().unwrap();

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
        assert_eq!(l3[9], IP_PROTO_TCP);
        assert_ne!(hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM, 0);
        let l4 = &l3[ihl..];
        let tcp_hlen = usize::from(l4[12] >> 4) * 4;
        assert_eq!(usize::from(hdr.hdr_len), ETH_HDR_LEN + ihl + tcp_hlen);
        assert_eq!(usize::from(hdr.csum_start), ETH_HDR_LEN + ihl);
        assert_eq!(hdr.csum_offset, 16);
        assert!(hdr.gso_size > 0 && hdr.gso_size <= EXT_MSS);
        assert!(
            ihl + tcp_hlen + usize::from(hdr.gso_size) <= usize::from(EXT_MTU),
            "TSO segment with headers would exceed ext_mtu"
        );
        // Verify uncomplemented partial pseudo-header checksum seed on wire.
        let stored_seed = u16::from_be_bytes([l4[16], l4[17]]);
        let expected_seed = uncomp_pseudo_sum(src, dst, IP_PROTO_TCP, l4.len());
        assert_eq!(
            stored_seed, expected_seed,
            "Hop-2 TSO partial pseudo-header checksum seed mismatch"
        );
        let base_id = u16::from_be_bytes([l3[4], l3[5]]);
        let base_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let payload = &l4[tcp_hlen..];
        let gso = usize::from(hdr.gso_size);
        let mut out = Vec::new();
        let mut off = 0usize;
        let mut seg_idx = 0u16;
        while off < payload.len() {
            let chunk = (payload.len() - off).min(gso);
            let is_last = off + chunk == payload.len();
            let mut seg_ip = l3[..ihl].to_vec();
            let seg_total = ihl + tcp_hlen + chunk;
            assert!(seg_total <= usize::from(EXT_MTU));
            seg_ip[2..4].copy_from_slice(&(seg_total as u16).to_be_bytes());
            seg_ip[4..6].copy_from_slice(&base_id.wrapping_add(seg_idx).to_be_bytes());
            seg_ip[10..12].copy_from_slice(&[0, 0]);
            let ip_csum = rfc1071_checksum(0, &seg_ip);
            seg_ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let mut seg_l4 = Vec::with_capacity(tcp_hlen + chunk);
            seg_l4.extend_from_slice(&l4[..tcp_hlen]);
            seg_l4[4..8].copy_from_slice(&base_seq.wrapping_add(off as u32).to_be_bytes());
            if !is_last {
                seg_l4[13] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
            if seg_idx > 0 {
                seg_l4[13] &= !TCP_FLAG_CWR;
            }
            seg_l4[16..18].copy_from_slice(&[0, 0]);
            seg_l4.extend_from_slice(&payload[off..off + chunk]);
            let tcp_csum =
                rfc1071_checksum(pseudo_sum(src, dst, IP_PROTO_TCP, seg_l4.len()), &seg_l4);
            seg_l4[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

            let mut seg_eth = Vec::with_capacity(ETH_HDR_LEN + seg_total);
            seg_eth.extend_from_slice(eth);
            seg_eth.extend_from_slice(&seg_ip);
            seg_eth.extend_from_slice(&seg_l4);
            out.push((plain_p0_hdr(), seg_eth));
            off += chunk;
            seg_idx = seg_idx.wrapping_add(1);
        }
        out
    } else if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        let mut out_l3 = l3.to_vec();
        let csum_start = usize::from(hdr.csum_start) - ETH_HDR_LEN;
        let csum_off = usize::from(hdr.csum_offset);
        assert_eq!(csum_start, ihl);
        let l4 = &mut out_l3[csum_start..];
        let proto = l3[9];
        // Verify uncomplemented partial pseudo-header checksum seed on wire.
        let stored_seed = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
        let expected_seed = uncomp_pseudo_sum(src, dst, proto, l4.len());
        assert_eq!(
            stored_seed, expected_seed,
            "Hop-2 non-GSO partial pseudo-header checksum seed mismatch"
        );
        l4[csum_off..csum_off + 2].copy_from_slice(&[0, 0]);
        let mut csum = rfc1071_checksum(pseudo_sum(src, dst, proto, l4.len()), l4);
        if proto == IP_PROTO_UDP && csum == 0 {
            csum = 0xFFFF;
        }
        l4[csum_off..csum_off + 2].copy_from_slice(&csum.to_be_bytes());
        let mut out = eth.to_vec();
        out.extend_from_slice(&out_l3);
        vec![(plain_p0_hdr(), out)]
    } else {
        vec![(hdr, eth_frame.to_vec())]
    }
}

fn simulate_nic_tso(hdr: P0NetHdr, eth_frame: &[u8]) -> Vec<(P0NetHdr, Vec<u8>)> {
    independent_nic_tso(hdr, eth_frame)
}

fn reassemble_tcp_stream(base_seq: u32, segs: &[(u32, u8, Vec<u8>)]) -> (Vec<u8>, bool) {
    let mut map: BTreeMap<usize, u8> = BTreeMap::new();
    let mut saw_fin = false;
    let mut max_end = 0usize;
    for (seq, flags, payload) in segs {
        let off = seq.wrapping_sub(base_seq) as usize;
        for (i, &b) in payload.iter().enumerate() {
            if let Some(prev) = map.insert(off + i, b) {
                assert_eq!(prev, b, "conflicting duplicate byte at offset {}", off + i);
            }
        }
        max_end = max_end.max(off + payload.len());
        if (*flags & TCP_FLAG_FIN) != 0 {
            saw_fin = true;
        }
    }
    let mut out = Vec::with_capacity(max_end);
    for i in 0..max_end {
        out.push(
            *map.get(&i)
                .unwrap_or_else(|| panic!("gap in TCP stream at byte {i}")),
        );
    }
    (out, saw_fin)
}

trait ForwardingModeExt {
    fn napt_default(external_ip: [u8; 4]) -> ForwardingMode;
}

impl ForwardingModeExt for ForwardingMode {
    fn napt_default(external_ip: [u8; 4]) -> ForwardingMode {
        ForwarderConfig::napt(external_ip).mode
    }
}

/// Runs a full outbound TCP stream transfer through the real Hop-1 ring,
/// `VirtioNetBackend`, `L3Forwarder`, and `UpstreamNetDriver` with the given
/// upstream feature flags (`FEATURES_TSO_ON` or `FEATURES_TSO_OFF`).
fn run_outbound_tcp_path(
    features: u64,
    payload: &[u8],
    base_seq: u32,
    src_port: u16,
) -> (Vec<u8>, Vec<TxPath>, Vec<usize>, usize, usize) {
    let mut h = AgentHarness::new(AGENT_1.0, EXT_MSS);
    let (mut fwd, mut arp) =
        new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
    let mut up_cfg = UpstreamNetConfig::new(0, features, EXT_MSS, P0_MAC, GW_MAC);
    up_cfg.max_in_flight_descs = 256;
    let mut driver = UpstreamNetDriver::attach(up_cfg).expect("attach UpstreamNetDriver");

    let mut now_ns = 1_000_000u64;
    let mut paths = Vec::new();
    let mut wire_lens = Vec::new();
    let mut parsed_segs = Vec::new();

    // 1. Handshake SYN with inflated MSS 9000 -> clamped to 1460 through Hop-1 & Hop-2.
    let syn = build_tcp_syn_l3(
        GUEST_IPV4_ADDR,
        REMOTE_IP,
        src_port,
        443,
        base_seq.wrapping_sub(1),
        9000,
    );
    let (syn_res, syn_cap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &syn);
    assert!(matches!(syn_res, TxPollResult::Forwarded(v) if v.mss_clamped));
    let (syn_hdr, syn_l3) = syn_cap.unwrap();
    assert_eq!(parse_tcp_mss_opt(&syn_l3), Some(EXT_MSS));
    let clamped_syn_mss = usize::from(EXT_MSS);
    let syn_out = fwd.forward_outbound_with_arp(AGENT_1, syn_hdr, &syn_l3, now_ns, &mut arp);
    let (syn_hdr2, syn_l3_nat, dst_mac, src_mac) = match syn_out {
        OutboundArpOutcome::Send {
            eth_src,
            eth_dst,
            hdr,
            l3_payload,
        } => (hdr, l3_payload, eth_dst, eth_src),
        other => panic!("expected Send for SYN, got {other:?}"),
    };
    assert_eq!(dst_mac, GW_MAC);
    driver
        .submit_tx_frame_with_macs(
            &mut h.frame,
            UPSTREAM_STAGING_OFF,
            dst_mac,
            src_mac,
            syn_hdr2,
            &syn_l3_nat,
        )
        .expect("submit SYN upstream");
    let syn_wire = drain_upstream_tx(&mut driver, &mut h.frame);
    assert_eq!(syn_wire.len(), 1);
    let (_, _, _, syn_src_ip, syn_dst_ip, translated_src_port, syn_dport) =
        verify_and_parse_eth_tcp(&syn_wire[0].1);
    assert_eq!(syn_src_ip, P0_EXT_IP);
    assert_eq!(syn_dst_ip, REMOTE_IP);
    assert_eq!(syn_dport, 443);

    // 2. Transmit `payload` in GSO-sized super-segments (up to MAX_GSO_TCPV4_DATA = 65_484 B).
    let mut off = 0usize;
    let mut ip_id = 100u16;
    while off < payload.len() {
        now_ns += 100_000;
        let chunk_len = (payload.len() - off).min(MAX_GSO_TCPV4_DATA);
        let is_last = off + chunk_len == payload.len();
        let tcp_flags = if is_last {
            TCP_FLAG_ACK | TCP_FLAG_PSH | TCP_FLAG_FIN | TCP_FLAG_CWR
        } else {
            TCP_FLAG_ACK | TCP_FLAG_CWR
        };
        let l4 = build_tcp_l4(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            src_port,
            443,
            base_seq.wrapping_add(off as u32),
            1,
            tcp_flags,
            &[],
            &payload[off..off + chunk_len],
            true,
        );
        let l3 = build_ipv4_pkt(GUEST_IPV4_ADDR, REMOTE_IP, IP_PROTO_TCP, ip_id, 0x4000, &l4);
        ip_id = ip_id.wrapping_add(1);
        let hdr = if chunk_len > usize::from(EXT_MSS) {
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16)
        } else {
            GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 40,
                gso_size: 0,
                csum_start: 20,
                csum_offset: 16,
                num_buffers: 0,
            }
        };

        let (poll_res, cap) = h.tx_submit_and_poll(hdr, &l3);
        assert!(matches!(poll_res, TxPollResult::Forwarded(_)));
        let (hop1_hdr, hop1_l3) = cap.unwrap();

        let (nat_hdr, nat_l3, dst_mac, src_mac) =
            match fwd.forward_outbound_with_arp(AGENT_1, hop1_hdr, &hop1_l3, now_ns, &mut arp) {
                OutboundArpOutcome::Send {
                    eth_src,
                    eth_dst,
                    hdr,
                    l3_payload,
                } => (hdr, l3_payload, eth_dst, eth_src),
                other => panic!("expected Send for chunk at {off}, got {other:?}"),
            };

        let summary = driver
            .submit_tx_frame_with_macs(
                &mut h.frame,
                UPSTREAM_STAGING_OFF,
                dst_mac,
                src_mac,
                nat_hdr,
                &nat_l3,
            )
            .expect("submit upstream chunk");
        paths.push(summary.path);

        let raw_frames = drain_upstream_tx(&mut driver, &mut h.frame);
        let expected_base_id = ip_id.wrapping_sub(1);
        let expected_total_segs = raw_frames.len();
        for (raw_idx, (whdr, eth_frame)) in raw_frames.into_iter().enumerate() {
            wire_lens.push(eth_frame.len());
            if features == FEATURES_TSO_OFF {
                assert!(
                    eth_frame.len() <= MAX_ETH_FRAME_LEN,
                    "TSO-off frame exceeded 1514 B: {}",
                    eth_frame.len()
                );
                assert_eq!(whdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
                assert_eq!(whdr.flags, 0);
                let seg_id =
                    u16::from_be_bytes([eth_frame[ETH_HDR_LEN + 4], eth_frame[ETH_HDR_LEN + 5]]);
                assert_eq!(
                    seg_id,
                    expected_base_id.wrapping_add(raw_idx as u16),
                    "TSO-off SW-GSO IPv4 ID must increment by +1 per segment"
                );
            }
            let nic_segs = simulate_nic_tso(whdr, &eth_frame);
            let total_segs = if features == FEATURES_TSO_OFF {
                expected_total_segs
            } else {
                nic_segs.len()
            };
            for (seg_idx, (shdr, seg_eth)) in nic_segs.into_iter().enumerate() {
                let abs_idx = if features == FEATURES_TSO_OFF {
                    raw_idx
                } else {
                    seg_idx
                };
                assert_eq!(shdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
                assert!(
                    seg_eth.len() <= MAX_ETH_FRAME_LEN,
                    "wire segment exceeded 1514 B: {}",
                    seg_eth.len()
                );
                let (seq, flags, data, sip, dip, sp, dp) = verify_and_parse_eth_tcp(&seg_eth);
                assert_eq!(sip, P0_EXT_IP);
                assert_eq!(dip, REMOTE_IP);
                assert_eq!(sp, translated_src_port);
                assert_eq!(dp, 443);
                assert!(data.len() <= usize::from(EXT_MSS));
                if abs_idx > 0 {
                    assert_eq!(
                        flags & TCP_FLAG_CWR,
                        0,
                        "CWR must be cleared on non-first segment"
                    );
                }
                let is_final_seg = abs_idx + 1 == total_segs;
                if is_final_seg && is_last {
                    assert_eq!(
                        flags & (TCP_FLAG_FIN | TCP_FLAG_PSH),
                        TCP_FLAG_FIN | TCP_FLAG_PSH,
                        "final segment must retain FIN|PSH"
                    );
                } else {
                    assert_eq!(
                        flags & (TCP_FLAG_FIN | TCP_FLAG_PSH),
                        0,
                        "intermediate segment {abs_idx}/{total_segs} must clear FIN and PSH"
                    );
                }
                parsed_segs.push((seq, flags, data));
            }
        }
        off += chunk_len;
    }

    let (reassembled, saw_fin) = reassemble_tcp_stream(base_seq, &parsed_segs);
    assert!(saw_fin, "final FIN must survive TSO/SW-GSO segmentation");
    (
        reassembled,
        paths,
        wire_lens,
        clamped_syn_mss,
        parsed_segs.len(),
    )
}

/// Delivers segmented 1,500-byte Ethernet TCP frames from a remote peer through
/// `IO11::decode_rx_frame_into` -> `IO12::forward_inbound` -> `IO13::GroTable` ->
/// `VirtioNetBackend::deliver_rx` -> `VirtioNetDevice::poll_rx`, returning the
/// reassembled TCP payload, number of Hop-1 packets delivered, and count of GRO super-segments.
fn run_inbound_tcp_gro_path(
    payload: &[u8],
    base_seq: u32,
    guest_port: u16,
    peer_flags: u8,
) -> (Vec<u8>, usize, usize) {
    let mut h = AgentHarness::new(AGENT_1.0, EXT_MSS);
    let (mut fwd, mut arp) =
        new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
    let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).expect("init GroTable");

    let mut now_ns = 1_000_000u64;
    let syn = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, guest_port, 443, 5000, 9000);
    let ext_port =
        match fwd.forward_outbound_with_arp(AGENT_1, plain_p0_hdr(), &syn, now_ns, &mut arp) {
            OutboundArpOutcome::Send { l3_payload, .. } => u16::from_be_bytes([
                l3_payload[IPV4_MIN_HDR_LEN],
                l3_payload[IPV4_MIN_HDR_LEN + 1],
            ]),
            other => panic!("expected Send for SYN prime, got {other:?}"),
        };

    let synack_l3 = build_tcp_synack_l3(
        REMOTE_IP,
        P0_EXT_IP,
        443,
        ext_port,
        base_seq.wrapping_sub(1),
        5001,
        9000,
    );
    let eth = EthernetHdr::new(P0_MAC, GW_MAC, ETH_TYPE_IPV4);
    let mut raw_synack = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + synack_l3.len());
    raw_synack.extend_from_slice(&plain_p0_hdr().encode());
    raw_synack.extend_from_slice(&eth.encode());
    raw_synack.extend_from_slice(&synack_l3);
    let mut l3_scratch = vec![0u8; NET_MAX_PAYLOAD_LEN];
    let (dec_hdr, _, dec_len) =
        decode_rx_frame_into(&raw_synack, EXT_MSS, &mut l3_scratch).expect("decode SYN-ACK");
    assert_eq!(parse_tcp_mss_opt(&l3_scratch[..dec_len]), Some(EXT_MSS));
    let (aid, in_hdr, in_l3) = match fwd.forward_inbound(dec_hdr, &l3_scratch[..dec_len], now_ns) {
        InboundOutcome::Deliver {
            agent_id,
            hdr,
            l3_payload,
        } => (agent_id, hdr, l3_payload),
        other => panic!("expected Deliver for SYN-ACK, got {other:?}"),
    };
    assert_eq!(aid, AGENT_1);
    let sa_pkts = gro.ingest(aid.0, in_hdr, &in_l3, now_ns);
    assert_eq!(sa_pkts.len(), 1);
    let (_, guest_synack) = h.rx_deliver_and_poll(sa_pkts[0].hdr, &sa_pkts[0].payload);
    assert_eq!(parse_tcp_mss_opt(&guest_synack), Some(EXT_MSS));

    let mut hop1_pkts = 0usize;
    let mut gro_super_segs = 0usize;
    let mut reassembled_segs = Vec::new();
    let mut off = 0usize;
    let mut ip_id = 1u16;

    let mut deliver_gro_pkts = |pkts: Vec<partition0_io::GroPacket>| {
        for pkt in pkts {
            hop1_pkts += 1;
            let (rx_hdr, rx_l3) = h.rx_deliver_and_poll(pkt.hdr, &pkt.payload);
            let rx_p0 = P0NetHdr {
                flags: rx_hdr.flags,
                gso_type: rx_hdr.gso_type,
                hdr_len: rx_hdr.hdr_len,
                gso_size: rx_hdr.gso_size,
                csum_start: rx_hdr.csum_start,
                csum_offset: rx_hdr.csum_offset,
                num_buffers: rx_hdr.num_buffers,
            };
            let mut check_buf = rx_l3.clone();
            validate_and_clamp_packet(NetDirection::Rx, EXT_MSS, rx_p0, &mut check_buf)
                .expect("IO10 must accept GRO-emitted Hop-1 frame");

            if rx_p0.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                gro_super_segs += 1;
                assert_eq!(rx_p0.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
                assert_eq!(rx_p0.hdr_len, 40);
                assert_eq!(rx_p0.csum_start, 20);
                assert_eq!(rx_p0.csum_offset, 16);
                assert_eq!(rx_p0.gso_size, EXT_MSS);
                assert_eq!(rx_p0.num_buffers, 1);
                // Re-segment with our independent oracle (does NOT rely on production IO11).
                let mut eth_gso = Vec::with_capacity(ETH_HDR_LEN + rx_l3.len());
                eth_gso.extend_from_slice(&eth.encode());
                eth_gso.extend_from_slice(&rx_l3);
                let gso_h2 = P0NetHdr {
                    hdr_len: rx_p0.hdr_len + ETH_HDR_LEN as u16,
                    csum_start: rx_p0.csum_start + ETH_HDR_LEN as u16,
                    ..rx_p0
                };
                for (_, seg_eth) in independent_nic_tso(gso_h2, &eth_gso) {
                    let (seq, flags, data, sip, dip, _, dp) = verify_and_parse_eth_tcp(&seg_eth);
                    assert_eq!(sip, REMOTE_IP);
                    assert_eq!(dip, GUEST_IPV4_ADDR);
                    assert_eq!(dp, guest_port);
                    reassembled_segs.push((seq, flags, data));
                }
            } else {
                let mut eth_tmp = Vec::with_capacity(ETH_HDR_LEN + rx_l3.len());
                eth_tmp.extend_from_slice(&eth.encode());
                eth_tmp.extend_from_slice(&rx_l3);
                let (seq, flags, data, sip, dip, _, dp) = verify_and_parse_eth_tcp(&eth_tmp);
                assert_eq!(sip, REMOTE_IP);
                assert_eq!(dip, GUEST_IPV4_ADDR);
                assert_eq!(dp, guest_port);
                reassembled_segs.push((seq, flags, data));
            }
        }
    };

    while off < payload.len() {
        now_ns += 50_000;
        let chunk_len = (payload.len() - off).min(usize::from(EXT_MSS));
        let is_last = off + chunk_len == payload.len();
        let tcp_flags = if is_last {
            TCP_FLAG_ACK | TCP_FLAG_PSH
        } else {
            TCP_FLAG_ACK
        };
        let l4 = build_tcp_l4(
            REMOTE_IP,
            P0_EXT_IP,
            443,
            ext_port,
            base_seq.wrapping_add(off as u32),
            5001,
            tcp_flags,
            &[],
            &payload[off..off + chunk_len],
            false,
        );
        let l3 = build_ipv4_pkt(REMOTE_IP, P0_EXT_IP, IP_PROTO_TCP, ip_id, 0x4000, &l4);
        ip_id = ip_id.wrapping_add(1);
        assert!(l3.len() <= usize::from(EXT_MTU));

        let rx_wire_hdr = P0NetHdr {
            flags: peer_flags,
            ..plain_p0_hdr()
        };
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + l3.len());
        raw.extend_from_slice(&rx_wire_hdr.encode());
        raw.extend_from_slice(&eth.encode());
        raw.extend_from_slice(&l3);
        assert!(raw.len() - VIRTIO_NET_HDR_LEN <= MAX_ETH_FRAME_LEN);

        let (dec_hdr, _, dec_len) =
            decode_rx_frame_into(&raw, EXT_MSS, &mut l3_scratch).expect("decode rx segment");
        let (aid, in_hdr, in_l3) =
            match fwd.forward_inbound(dec_hdr, &l3_scratch[..dec_len], now_ns) {
                InboundOutcome::Deliver {
                    agent_id,
                    hdr,
                    l3_payload,
                } => (agent_id, hdr, l3_payload),
                other => panic!("expected Deliver at {off}, got {other:?}"),
            };
        assert_eq!(aid, AGENT_1);
        let emitted = gro.ingest(aid.0, in_hdr, &in_l3, now_ns);
        deliver_gro_pkts(emitted);
        off += chunk_len;
    }

    deliver_gro_pkts(gro.flush_all());
    // Kill PSH-lost-in-GRO mutant: the final inbound segment always carries TCP_FLAG_PSH.
    assert!(
        reassembled_segs
            .iter()
            .any(|(_, flags, _)| (*flags & TCP_FLAG_PSH) != 0),
        "GroTable must preserve TCP_FLAG_PSH on final coalesced segment"
    );
    let (reassembled, _) = reassemble_tcp_stream(base_seq, &reassembled_segs);
    (reassembled, hop1_pkts, gro_super_segs)
}

#[test]
fn it04_tcp_payload_identity_tso_on_vs_tso_off_bidirectional() {
    let sizes: &[usize] = &[
        1,
        usize::from(EXT_MSS) - 1, // 1459
        usize::from(EXT_MSS),     // 1460
        usize::from(EXT_MSS) + 1, // 1461
        usize::from(EXT_MSS) * 2, // 2920
        MAX_GSO_TCPV4_DATA,       // 65_484 (exact max single GSO_TCPV4 payload)
        65_536,                   // 64 KiB (spans 2 Hop-1 frames)
        131_072,                  // 128 KiB (spans 3 Hop-1 frames)
        200_000,                  // odd multi-super-segment size
    ];

    for (idx, &size) in sizes.iter().enumerate() {
        let payload = pattern_bytes(0x31u8.wrapping_add(idx as u8), size);
        let base_seq = 0xFFFF_8000u32.wrapping_add((idx as u32) * 0x10_000);
        let src_port = 33_000 + idx as u16;

        let (tso_on_bytes, on_paths, _on_lens, on_mss, on_segs) =
            run_outbound_tcp_path(FEATURES_TSO_ON, &payload, base_seq, src_port);
        let (tso_off_bytes, off_paths, off_lens, off_mss, off_segs) =
            run_outbound_tcp_path(FEATURES_TSO_OFF, &payload, base_seq, src_port);

        assert_eq!(on_mss, usize::from(EXT_MSS));
        assert_eq!(off_mss, usize::from(EXT_MSS));
        assert_eq!(tso_on_bytes, payload, "TSO-on TX mismatch for size={size}");
        assert_eq!(
            tso_off_bytes, payload,
            "TSO-off TX mismatch for size={size}"
        );
        assert_eq!(
            tso_on_bytes, tso_off_bytes,
            "TSO-on vs TSO-off mismatch for size={size}"
        );
        assert_eq!(
            on_segs, off_segs,
            "segment count should match for size={size}"
        );

        if size > usize::from(EXT_MSS) {
            assert!(
                on_paths.contains(&TxPath::Tso4PassThrough),
                "size={size} should hit Tso4PassThrough"
            );
            assert!(
                off_paths.contains(&TxPath::SwGsoTcp4),
                "size={size} should hit SwGsoTcp4"
            );
        } else {
            assert!(on_paths.contains(&TxPath::NeedsCsumPassThrough));
            assert!(off_paths.contains(&TxPath::SwChecksum));
        }
        assert!(
            off_lens.iter().all(|&n| n <= MAX_ETH_FRAME_LEN),
            "TSO-off wire frame exceeded {MAX_ETH_FRAME_LEN} B for size={size}"
        );
    }

    for peer_flags in [0u8, VIRTIO_NET_HDR_F_DATA_VALID] {
        for &size in &[1usize, 1460, 1461, 65_484, 131_072, 200_000] {
            let payload = pattern_bytes(0xA5 ^ peer_flags, size);
            let (rx_bytes, hop1_pkts, super_segs) =
                run_inbound_tcp_gro_path(&payload, 0xFFFF_F000, 34_500, peer_flags);
            assert_eq!(
                rx_bytes, payload,
                "GRO RX mismatch for size={size} flags={peer_flags:#x}"
            );
            if size >= usize::from(EXT_MSS) * 2 {
                assert!(
                    super_segs > 0,
                    "expected GRO super-segments for size={size}"
                );
                let raw_segs = size.div_ceil(usize::from(EXT_MSS));
                assert!(
                    hop1_pkts < raw_segs,
                    "GRO should reduce Hop-1 packet count: got {hop1_pkts} vs {raw_segs}"
                );
            }
        }
    }
}

#[test]
fn it04_tcp_multi_agent_gro_and_napt_roundtrip_tso_on_off() {
    for features in [FEATURES_TSO_ON, FEATURES_TSO_OFF] {
        let mut h1 = AgentHarness::new(AGENT_1.0, EXT_MSS);
        let mut h2 = AgentHarness::new(AGENT_2.0, EXT_MSS);
        let (mut fwd, mut arp) =
            new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).expect("init GroTable");
        let mut driver =
            UpstreamNetDriver::attach(UpstreamNetConfig::new(0, features, EXT_MSS, P0_MAC, GW_MAC))
                .expect("attach driver");

        let p1 = pattern_bytes(0x11, 70_000);
        let p2 = pattern_bytes(0x99, 70_000);
        let now_ns = 2_000_000u64;

        let syn1 = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 35_000, 443, 100, 1460);
        let syn2 = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 35_000, 443, 200, 1460);
        let ext_port_1 =
            match fwd.forward_outbound_with_arp(AGENT_1, plain_p0_hdr(), &syn1, now_ns, &mut arp) {
                OutboundArpOutcome::Send { l3_payload, .. } => {
                    u16::from_be_bytes([l3_payload[20], l3_payload[21]])
                }
                other => panic!("{other:?}"),
            };
        let ext_port_2 =
            match fwd.forward_outbound_with_arp(AGENT_2, plain_p0_hdr(), &syn2, now_ns, &mut arp) {
                OutboundArpOutcome::Send { l3_payload, .. } => {
                    u16::from_be_bytes([l3_payload[20], l3_payload[21]])
                }
                other => panic!("{other:?}"),
            };
        assert_ne!(
            ext_port_1, ext_port_2,
            "NAPT must assign distinct external ports"
        );

        let mut rx_on_peer_1 = Vec::new();
        let mut rx_on_peer_2 = Vec::new();
        let mut off = 0usize;
        while off < p1.len() {
            let chunk = (p1.len() - off).min(35_000);
            for (agent, h, p, base, out_segs) in [
                (AGENT_1, &mut h1, &p1, 101u32, &mut rx_on_peer_1),
                (AGENT_2, &mut h2, &p2, 201u32, &mut rx_on_peer_2),
            ] {
                let l4 = build_tcp_l4(
                    GUEST_IPV4_ADDR,
                    REMOTE_IP,
                    35_000,
                    443,
                    base + off as u32,
                    1,
                    TCP_FLAG_ACK | TCP_FLAG_PSH,
                    &[],
                    &p[off..off + chunk],
                    true,
                );
                let l3 = build_ipv4_pkt(GUEST_IPV4_ADDR, REMOTE_IP, IP_PROTO_TCP, 1, 0x4000, &l4);
                let ghdr = GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16);
                let (res, cap) = h.tx_submit_and_poll(ghdr, &l3);
                assert!(matches!(res, TxPollResult::Forwarded(_)));
                let (phdr, pl3) = cap.unwrap();
                let (nhdr, nl3, dmac, smac) =
                    match fwd.forward_outbound_with_arp(agent, phdr, &pl3, now_ns, &mut arp) {
                        OutboundArpOutcome::Send {
                            eth_src,
                            eth_dst,
                            hdr,
                            l3_payload,
                        } => (hdr, l3_payload, eth_dst, eth_src),
                        other => panic!("{other:?}"),
                    };
                driver
                    .submit_tx_frame_with_macs(
                        &mut h.frame,
                        UPSTREAM_STAGING_OFF,
                        dmac,
                        smac,
                        nhdr,
                        &nl3,
                    )
                    .expect("submit");
                for (wh, wf) in drain_upstream_tx(&mut driver, &mut h.frame) {
                    for (_, seth) in simulate_nic_tso(wh, &wf) {
                        assert!(seth.len() <= MAX_ETH_FRAME_LEN);
                        let (seq, flags, data, _, _, sp, _) = verify_and_parse_eth_tcp(&seth);
                        let expected_sp = if agent == AGENT_1 {
                            ext_port_1
                        } else {
                            ext_port_2
                        };
                        assert_eq!(sp, expected_sp);
                        out_segs.push((seq, flags, data));
                    }
                }
            }
            off += chunk;
        }
        assert_eq!(reassemble_tcp_stream(101, &rx_on_peer_1).0, p1);
        assert_eq!(reassemble_tcp_stream(201, &rx_on_peer_2).0, p2);

        let mut g1_segs = Vec::new();
        let mut g2_segs = Vec::new();
        let eth = EthernetHdr::new(P0_MAC, GW_MAC, ETH_TYPE_IPV4);
        let mut scratch = vec![0u8; NET_MAX_PAYLOAD_LEN];
        let mut in_off = 0usize;
        while in_off < p1.len() {
            let chunk = (p1.len() - in_off).min(usize::from(EXT_MSS));
            for (expected_agent, ext_port, p, base) in [
                (AGENT_1, ext_port_1, &p1, 1001u32),
                (AGENT_2, ext_port_2, &p2, 2001u32),
            ] {
                let l4 = build_tcp_l4(
                    REMOTE_IP,
                    P0_EXT_IP,
                    443,
                    ext_port,
                    base + in_off as u32,
                    1,
                    TCP_FLAG_ACK,
                    &[],
                    &p[in_off..in_off + chunk],
                    false,
                );
                let l3 = build_ipv4_pkt(REMOTE_IP, P0_EXT_IP, IP_PROTO_TCP, 1, 0x4000, &l4);
                let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + l3.len());
                raw.extend_from_slice(&plain_p0_hdr().encode());
                raw.extend_from_slice(&eth.encode());
                raw.extend_from_slice(&l3);
                let (dh, _, dl) =
                    decode_rx_frame_into(&raw, EXT_MSS, &mut scratch).expect("decode");
                let (aid, ih, il3) = match fwd.forward_inbound(dh, &scratch[..dl], now_ns) {
                    InboundOutcome::Deliver {
                        agent_id,
                        hdr,
                        l3_payload,
                    } => (agent_id, hdr, l3_payload),
                    other => panic!("{other:?}"),
                };
                assert_eq!(aid, expected_agent);
                for gp in gro.ingest(aid.0, ih, &il3, now_ns) {
                    let target = if gp.agent_id == AGENT_1.0 {
                        (&mut h1, &mut g1_segs)
                    } else {
                        (&mut h2, &mut g2_segs)
                    };
                    let (rh, rl3) = target.0.rx_deliver_and_poll(gp.hdr, &gp.payload);
                    let rp0 = P0NetHdr {
                        flags: rh.flags,
                        gso_type: rh.gso_type,
                        hdr_len: rh.hdr_len,
                        gso_size: rh.gso_size,
                        csum_start: rh.csum_start,
                        csum_offset: rh.csum_offset,
                        num_buffers: rh.num_buffers,
                    };
                    if rp0.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                        for f in segment_tcp_ipv4(eth, rp0, &rl3).expect("seg") {
                            let (seq, flags, data, _, _, _, dp) =
                                verify_and_parse_eth_tcp(&f.bytes[VIRTIO_NET_HDR_LEN..]);
                            assert_eq!(dp, 35_000);
                            target.1.push((seq, flags, data));
                        }
                    } else {
                        let mut e = eth.encode().to_vec();
                        e.extend_from_slice(&rl3);
                        let (seq, flags, data, _, _, _, dp) = verify_and_parse_eth_tcp(&e);
                        assert_eq!(dp, 35_000);
                        target.1.push((seq, flags, data));
                    }
                }
            }
            in_off += chunk;
        }
        for gp in gro.flush_all() {
            let target = if gp.agent_id == AGENT_1.0 {
                (&mut h1, &mut g1_segs)
            } else {
                (&mut h2, &mut g2_segs)
            };
            let (rh, rl3) = target.0.rx_deliver_and_poll(gp.hdr, &gp.payload);
            let rp0 = P0NetHdr {
                flags: rh.flags,
                gso_type: rh.gso_type,
                hdr_len: rh.hdr_len,
                gso_size: rh.gso_size,
                csum_start: rh.csum_start,
                csum_offset: rh.csum_offset,
                num_buffers: rh.num_buffers,
            };
            if rp0.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                for f in segment_tcp_ipv4(eth, rp0, &rl3).expect("seg") {
                    let (seq, flags, data, _, _, _, _) =
                        verify_and_parse_eth_tcp(&f.bytes[VIRTIO_NET_HDR_LEN..]);
                    target.1.push((seq, flags, data));
                }
            } else {
                let mut e = eth.encode().to_vec();
                e.extend_from_slice(&rl3);
                let (seq, flags, data, _, _, _, _) = verify_and_parse_eth_tcp(&e);
                target.1.push((seq, flags, data));
            }
        }
        assert_eq!(reassemble_tcp_stream(1001, &g1_segs).0, p1);
        assert_eq!(reassemble_tcp_stream(2001, &g2_segs).0, p2);
    }
}

#[test]
fn it04_udp_and_quic_datagram_mtu_boundary_matrix() {
    let sizes: &[usize] = &[1200, 1280, 1472, 1473, 1500, 1501, 4096, 9000];
    let max_udp_payload = usize::from(EXT_MTU) - IPV4_MIN_HDR_LEN - UDP_MIN_HDR_LEN; // 1472

    for features in [FEATURES_TSO_ON, FEATURES_TSO_OFF] {
        let mut h = AgentHarness::new(AGENT_1.0, EXT_MSS);
        let (mut fwd, mut arp) =
            new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).expect("init GroTable");
        let mut driver =
            UpstreamNetDriver::attach(UpstreamNetConfig::new(0, features, EXT_MSS, P0_MAC, GW_MAC))
                .expect("attach driver");
        let mut now_ns = 3_000_000u64;

        for &size in sizes {
            now_ns += 100_000;
            let body = pattern_bytes(0x5A, size);
            let (ghdr, l3) = build_udp_l3(GUEST_IPV4_ADDR, REMOTE_IP, 36_000, 443, &body, true);

            // 1. UDP carrying GSO_TCPV4 MUST ALWAYS be rejected on every size (even when a
            //    hostile guest bypasses `virtio-guest` client checks).
            let bad_gso_hdr = GuestNetHdr::tcpv4_gso(28, EXT_MSS, 20, 6);
            let mut raw_h = AgentHarness::new(AGENT_1.0, EXT_MSS);
            let (bad_res, bad_cap) = raw_h.raw_tx_submit_and_poll(bad_gso_hdr, &l3);
            assert_eq!(bad_res, TxPollResult::Dropped(NetDropReason::NotTcp));
            assert!(bad_cap.is_none());

            // 2. Normal GSO_NONE UDP/QUIC datagram path.
            let (res, cap) = h.tx_submit_and_poll(ghdr, &l3);

            if size <= max_udp_payload {
                assert!(matches!(res, TxPollResult::Forwarded(_)));
                let (phdr, pl3) = cap.unwrap();
                let (nhdr, nl3, dmac, smac) =
                    match fwd.forward_outbound_with_arp(AGENT_1, phdr, &pl3, now_ns, &mut arp) {
                        OutboundArpOutcome::Send {
                            eth_src,
                            eth_dst,
                            hdr,
                            l3_payload,
                        } => (hdr, l3_payload, eth_dst, eth_src),
                        other => panic!("size={size} expected Send, got {other:?}"),
                    };
                assert!(nl3.len() <= usize::from(EXT_MTU));
                driver
                    .submit_tx_frame_with_macs(
                        &mut h.frame,
                        UPSTREAM_STAGING_OFF,
                        dmac,
                        smac,
                        nhdr,
                        &nl3,
                    )
                    .expect("submit UDP");
                let raw = drain_upstream_tx(&mut driver, &mut h.frame);
                assert_eq!(raw.len(), 1);
                let (whdr, eth_frame) = &raw[0];
                assert!(
                    eth_frame.len() <= MAX_ETH_FRAME_LEN,
                    "UDP frame exceeded {MAX_ETH_FRAME_LEN} B: {}",
                    eth_frame.len()
                );
                let ip_total =
                    u16::from_be_bytes([eth_frame[ETH_HDR_LEN + 2], eth_frame[ETH_HDR_LEN + 3]]);
                assert!(ip_total <= EXT_MTU);

                let final_l3 = if (whdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
                    let mut tmp = eth_frame[ETH_HDR_LEN..].to_vec();
                    let h1 = P0NetHdr {
                        hdr_len: 0,
                        csum_start: whdr.csum_start - ETH_HDR_LEN as u16,
                        ..*whdr
                    };
                    complete_needs_csum_in_place(&mut tmp, h1).expect("complete udp csum");
                    tmp
                } else {
                    assert_eq!(whdr.flags, 0);
                    eth_frame[ETH_HDR_LEN..].to_vec()
                };
                assert_eq!(
                    ipv4_header_checksum(&final_l3[..20]).unwrap(),
                    u16::from_be_bytes([final_l3[10], final_l3[11]])
                );
                let ucsum = udp_checksum_ipv4(&final_l3[..20], &final_l3[20..]).unwrap();
                assert_eq!(ucsum, u16::from_be_bytes([final_l3[26], final_l3[27]]));
                assert_eq!(&final_l3[28..], body.as_slice());

                let ext_port = u16::from_be_bytes([nl3[20], nl3[21]]);
                let (_, reply_l3) = build_udp_l3(REMOTE_IP, P0_EXT_IP, 443, ext_port, &body, false);
                let eth = EthernetHdr::new(P0_MAC, GW_MAC, ETH_TYPE_IPV4);
                let mut raw_rx =
                    Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + reply_l3.len());
                raw_rx.extend_from_slice(&plain_p0_hdr().encode());
                raw_rx.extend_from_slice(&eth.encode());
                raw_rx.extend_from_slice(&reply_l3);
                let mut scratch = vec![0u8; NET_MAX_PAYLOAD_LEN];
                let (dh, _, dl) =
                    decode_rx_frame_into(&raw_rx, EXT_MSS, &mut scratch).expect("decode UDP RX");
                let (aid, ih, il3) = match fwd.forward_inbound(dh, &scratch[..dl], now_ns) {
                    InboundOutcome::Deliver {
                        agent_id,
                        hdr,
                        l3_payload,
                    } => (agent_id, hdr, l3_payload),
                    other => panic!("expected UDP Deliver, got {other:?}"),
                };
                assert_eq!(aid, AGENT_1);
                let gro_out = gro.ingest(aid.0, ih, &il3, now_ns);
                assert_eq!(gro_out.len(), 1, "UDP must never be buffered in GRO");
                assert_eq!(gro_out[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
                let (_, guest_l3) = h.rx_deliver_and_poll(gro_out[0].hdr, &gro_out[0].payload);
                assert!(guest_l3.len() <= usize::from(EXT_MTU));
                assert_eq!(&guest_l3[28..], body.as_slice());
            } else {
                // P1-2: Partition 0 actively rejects oversized GSO_NONE UDP/QUIC frames.
                assert_eq!(
                    res,
                    TxPollResult::Dropped(NetDropReason::FrameTooLarge),
                    "size={size} UDP must be dropped by Partition 0 as FrameTooLarge"
                );
                assert!(cap.is_none(), "oversized UDP must never leak upstream");
                let p0_udp_hdr = P0NetHdr {
                    flags: ghdr.flags,
                    gso_type: ghdr.gso_type,
                    hdr_len: ghdr.hdr_len,
                    gso_size: ghdr.gso_size,
                    csum_start: ghdr.csum_start,
                    csum_offset: ghdr.csum_offset,
                    num_buffers: ghdr.num_buffers,
                };
                assert!(
                    prepare_tx_frames(features, EXT_MSS, GW_MAC, P0_MAC, p0_udp_hdr, &l3).is_err(),
                    "prepare_tx_frames must also reject oversized GSO_NONE UDP size={size}"
                );
            }
        }

        // Also reject oversized 60,000 B GSO_NONE UDP and oversized GSO_NONE TCP (1501 B, 4096 B).
        let (_, jumbo_udp) = build_udp_l3(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            36_001,
            443,
            &vec![0x77; 60_000],
            true,
        );
        let (jres, jcap) = h.tx_submit_and_poll(
            GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: 20,
                csum_offset: 6,
                num_buffers: 0,
            },
            &jumbo_udp,
        );
        assert_eq!(jres, TxPollResult::Dropped(NetDropReason::FrameTooLarge));
        assert!(jcap.is_none());

        for tcp_data_len in [1461usize, 4056usize] {
            let big_tcp = build_ipv4_pkt(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                IP_PROTO_TCP,
                55,
                0x4000,
                &build_tcp_l4(
                    GUEST_IPV4_ADDR,
                    REMOTE_IP,
                    36_002,
                    443,
                    1,
                    1,
                    TCP_FLAG_ACK | TCP_FLAG_PSH,
                    &[],
                    &vec![0x88; tcp_data_len],
                    false,
                ),
            );
            let (tres, tcap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &big_tcp);
            assert_eq!(tres, TxPollResult::Dropped(NetDropReason::FrameTooLarge));
            assert!(tcap.is_none());
        }

        // P1-2: TCP GSO with 12-byte timestamp options (hdr_len = 52):
        // gso_size = 1460 -> 52 + 1460 = 1512 > 1500 MUST be dropped as InvalidGsoSize;
        // gso_size = 1448 -> 52 + 1448 = 1500 == ext_mtu MUST succeed with all segments <= 1500 B.
        let ts_opts = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let ts_tcp = build_ipv4_pkt(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            IP_PROTO_TCP,
            66,
            0x4000,
            &build_tcp_l4(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                36_003,
                443,
                1000,
                1,
                TCP_FLAG_ACK | TCP_FLAG_PSH | TCP_FLAG_FIN,
                &ts_opts,
                &pattern_bytes(0xC3, 4096),
                true,
            ),
        );
        let (bad_ts_res, bad_ts_cap) =
            h.tx_submit_and_poll(GuestNetHdr::tcpv4_gso(52, EXT_MSS, 20, 16), &ts_tcp);
        assert_eq!(
            bad_ts_res,
            TxPollResult::Dropped(NetDropReason::InvalidGsoSize)
        );
        assert!(bad_ts_cap.is_none());

        let (ok_ts_res, ok_ts_cap) =
            h.tx_submit_and_poll(GuestNetHdr::tcpv4_gso(52, EXT_MSS - 12, 20, 16), &ts_tcp);
        assert!(matches!(ok_ts_res, TxPollResult::Forwarded(_)));
        let (ts_hdr, ts_l3) = ok_ts_cap.unwrap();
        let ts_prep =
            prepare_tx_frames(features, EXT_MSS, GW_MAC, P0_MAC, ts_hdr, &ts_l3).expect("ts GSO");
        for ef in ts_prep.frames {
            for (_, seg_eth) in independent_nic_tso(ef.hdr, &ef.bytes[VIRTIO_NET_HDR_LEN..]) {
                assert!(
                    seg_eth.len() <= MAX_ETH_FRAME_LEN,
                    "TCP-with-options segment exceeded 1514 B: {}",
                    seg_eth.len()
                );
            }
        }
    }
}

#[test]
fn it04_l3_egress_filter_fail_closed_end_to_end() {
    let mut h = AgentHarness::new(AGENT_1.0, EXT_MSS);
    let now_ns = 10_000_000u64;

    // 1. Default-deny policy (`EgressPolicy::deny_all`) rejects even public IPv4.
    {
        let (mut fwd, mut arp) = new_forwarder_and_arp(napt_mode(), EgressPolicy::deny_all());
        let l3 = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 34_000, 443, 1, 1460);
        let (_, cap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &l3);
        let (phdr, pl3) = cap.unwrap();
        let out = fwd.forward_outbound_with_arp(AGENT_1, phdr, &pl3, now_ns, &mut arp);
        assert!(matches!(
            out,
            OutboundArpOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::DefaultDeny),
            }
        ));
        assert_eq!(fwd.stats().tx_forwarded, 0);
    }

    // 2. Public-internet-only policy with explicit allow rules attempting to override
    //    unconditional reserved tiers (metadata, guest subnet, hairpin NAPT IP).
    let mut policy = EgressPolicy::public_internet_only();
    policy.allow_rules.push(EgressRule::new(
        Ipv4Cidr::new([169, 254, 169, 254], 32).unwrap(),
        None,
        None,
    ));
    policy.allow_rules.push(EgressRule::new(
        Ipv4Cidr::new([168, 63, 129, 16], 32).unwrap(),
        None,
        None,
    ));
    policy.allow_rules.push(EgressRule::new(
        Ipv4Cidr::new([10, 0, 2, 0], 30).unwrap(),
        None,
        None,
    ));
    policy.allow_rules.push(EgressRule::new(
        Ipv4Cidr::new(P0_EXT_IP, 32).unwrap(),
        None,
        None,
    ));
    let (mut fwd, mut arp) = new_forwarder_and_arp(napt_mode(), policy);

    let blocked_dsts: &[([u8; 4], DropReason, Option<RejectDetail>, &str)] = &[
        (
            [10, 0, 2, 0],
            DropReason::CrossAgentDestination,
            None,
            "guest net addr",
        ),
        (
            [10, 0, 2, 1],
            DropReason::CrossAgentDestination,
            None,
            "guest gateway",
        ),
        (
            [10, 0, 2, 2],
            DropReason::CrossAgentDestination,
            None,
            "guest self",
        ),
        (
            [10, 0, 2, 3],
            DropReason::CrossAgentDestination,
            None,
            "guest subnet broadcast",
        ),
        (
            P0_EXT_IP,
            DropReason::CrossAgentDestination,
            None,
            "hairpin NAPT IP",
        ),
        (
            [169, 254, 169, 254],
            DropReason::MetadataBlocked,
            None,
            "AWS/GCP/Azure IMDS",
        ),
        (
            [168, 63, 129, 16],
            DropReason::MetadataBlocked,
            None,
            "Azure WireServer",
        ),
        (
            [169, 254, 1, 1],
            DropReason::LinkLocalBlocked,
            None,
            "link-local",
        ),
        (
            [127, 0, 0, 1],
            DropReason::LoopbackBlocked,
            None,
            "loopback",
        ),
        (
            [224, 0, 0, 1],
            DropReason::MulticastBlocked,
            None,
            "multicast",
        ),
        (
            [255, 255, 255, 255],
            DropReason::BroadcastBlocked,
            None,
            "broadcast",
        ),
        (
            [0, 0, 0, 0],
            DropReason::PolicyOrFlowRejected,
            Some(RejectDetail::ReservedDestination),
            "unspecified",
        ),
        (
            [10, 0, 0, 1],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 10/8 start",
        ),
        (
            [10, 255, 255, 254],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 10/8 end",
        ),
        (
            [172, 16, 0, 1],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 172.16/12 start",
        ),
        (
            [172, 31, 255, 254],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 172.16/12 end",
        ),
        (
            [192, 168, 0, 1],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 192.168/16 start",
        ),
        (
            [192, 168, 255, 254],
            DropReason::PrivateRfc1918Blocked,
            None,
            "RFC1918 192.168/16 end",
        ),
    ];

    for &(dst, expected_reason, expected_detail, label) in blocked_dsts {
        let l3 = build_tcp_syn_l3(GUEST_IPV4_ADDR, dst, 34_100, 443, 1, 1460);
        let (_, cap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &l3);
        let (phdr, pl3) = cap.unwrap();
        let out = fwd.forward_outbound_with_arp(AGENT_1, phdr, &pl3, now_ns, &mut arp);
        match out {
            OutboundArpOutcome::Dropped { reason, detail } => {
                assert_eq!(reason, expected_reason, "{label} ({dst:?}) reason");
                if let Some(exp_d) = expected_detail {
                    assert_eq!(detail, Some(exp_d), "{label} ({dst:?}) detail");
                }
            }
            other => panic!("{label} ({dst:?}): expected Dropped, got {other:?}"),
        }
    }

    // 3. Spoofed guest source IPs must be rejected even for an allowed external destination.
    for spoofed_src in [
        [10, 0, 2, 1],
        [10, 0, 2, 3],
        [192, 168, 1, 50],
        [203, 0, 113, 99],
        [0, 0, 0, 0],
    ] {
        let l3 = build_tcp_syn_l3(spoofed_src, REMOTE_IP, 34_200, 443, 1, 1460);
        let (_, cap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &l3);
        let (phdr, pl3) = cap.unwrap();
        let out = fwd.forward_outbound_with_arp(AGENT_1, phdr, &pl3, now_ns, &mut arp);
        assert!(
            matches!(
                out,
                OutboundArpOutcome::Dropped {
                    reason: DropReason::SpoofedSourceIp,
                    ..
                }
            ),
            "spoofed src {spoofed_src:?}: got {out:?}"
        );
    }
    assert_eq!(
        fwd.stats().tx_forwarded,
        0,
        "no blocked/spoofed packet may forward"
    );

    // 4. StaticIp mode: cross-agent traffic to sibling agent's static IP is blocked even if allow-listed.
    {
        let mut static_policy = EgressPolicy::deny_all();
        static_policy.allow_rules.push(EgressRule::new(
            Ipv4Cidr::new(STATIC_IP_2, 32).unwrap(),
            None,
            None,
        ));
        static_policy.allow_rules.push(EgressRule::new(
            Ipv4Cidr::new(REMOTE_IP, 32).unwrap(),
            Some(L4Proto::Tcp),
            Some(PortRange::exact(443)),
        ));
        let (mut sfwd, mut sarp) = new_forwarder_and_arp(ForwardingMode::StaticIp, static_policy);
        let cross = build_tcp_syn_l3(GUEST_IPV4_ADDR, STATIC_IP_2, 34_300, 443, 1, 1460);
        let out =
            sfwd.forward_outbound_with_arp(AGENT_1, plain_p0_hdr(), &cross, now_ns, &mut sarp);
        assert!(matches!(
            out,
            OutboundArpOutcome::Dropped {
                reason: DropReason::CrossAgentDestination,
                ..
            }
        ));

        let allowed = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 34_301, 443, 1, 1460);
        let out_ok =
            sfwd.forward_outbound_with_arp(AGENT_1, plain_p0_hdr(), &allowed, now_ns, &mut sarp);
        assert!(matches!(
            out_ok,
            OutboundArpOutcome::Send { ref l3_payload, .. } if l3_payload[12..16] == STATIC_IP_1
        ));
    }

    // 5. Dynamic ARP miss -> queue -> spoofed ARP reply rejected -> valid reply flushes -> upstream TX -> inbound demux.
    let mut dyn_arp =
        ArpCache::new(ArpConfig::new(P0_EXT_IP, P0_MAC, GATEWAY_IP)).expect("dynamic arp");
    let mut driver = UpstreamNetDriver::attach(UpstreamNetConfig::new(
        0,
        FEATURES_TSO_OFF,
        EXT_MSS,
        P0_MAC,
        GW_MAC,
    ))
    .expect("driver");
    let syn = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 34_400, 443, 77, 1460);
    let (_, cap) = h.tx_submit_and_poll(GuestNetHdr::plain(), &syn);
    let (phdr, pl3) = cap.unwrap();
    let arp_miss = fwd.forward_outbound_with_arp(AGENT_1, phdr, &pl3, now_ns, &mut dyn_arp);
    assert!(matches!(
        arp_miss,
        OutboundArpOutcome::AwaitingArp {
            request_frame: Some(_),
            queued: true,
        }
    ));

    let bad_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
    let bad_reply = build_arp_reply_frame(bad_mac, [198, 51, 100, 1], P0_MAC, P0_EXT_IP);
    assert!(!matches!(
        dyn_arp.handle_frame(&bad_reply, now_ns + 1_000),
        ArpProcessOutcome::Resolved { .. }
    ));

    let good_reply = build_arp_reply_frame(GW_MAC, GATEWAY_IP, P0_MAC, P0_EXT_IP);
    let drained = match dyn_arp.handle_frame(&good_reply, now_ns + 2_000) {
        ArpProcessOutcome::Resolved { drained, .. } => drained,
        other => panic!("expected Resolved, got {other:?}"),
    };
    assert_eq!(drained.len(), 1);
    let pframe = &drained[0];
    driver
        .submit_tx_frame_with_macs(
            &mut h.frame,
            UPSTREAM_STAGING_OFF,
            GW_MAC,
            P0_MAC,
            pframe.hdr,
            &pframe.l3_payload,
        )
        .expect("submit flushed frame");
    let wire = drain_upstream_tx(&mut driver, &mut h.frame);
    assert_eq!(wire.len(), 1);
    let (_, _, _, sip, dip, sp, dp) = verify_and_parse_eth_tcp(&wire[0].1);
    assert_eq!((sip, dip, dp), (P0_EXT_IP, REMOTE_IP, 443));

    let synack = build_tcp_synack_l3(REMOTE_IP, P0_EXT_IP, 443, sp, 88, 78, 1460);
    match fwd.forward_inbound(plain_p0_hdr(), &synack, now_ns + 3_000) {
        InboundOutcome::Deliver {
            agent_id,
            l3_payload,
            ..
        } => {
            assert_eq!(agent_id, AGENT_1);
            assert_eq!(&l3_payload[16..20], &GUEST_IPV4_ADDR);
        }
        other => panic!("expected Deliver to AGENT_1, got {other:?}"),
    }
}

#[test]
fn it04_untrusted_virtio_net_hdr_negative_and_fuzz() {
    let mut h = AgentHarness::new(AGENT_1.0, EXT_MSS);
    let (mut fwd, _arp) = new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
    let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).expect("init GroTable");

    let valid_tcp = build_ipv4_pkt(
        GUEST_IPV4_ADDR,
        REMOTE_IP,
        IP_PROTO_TCP,
        1,
        0x4000,
        &build_tcp_l4(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            37_000,
            443,
            1,
            1,
            TCP_FLAG_ACK,
            &[],
            &[0xAB; 2048],
            true,
        ),
    );
    let valid_udp = build_udp_l3(GUEST_IPV4_ADDR, REMOTE_IP, 37_001, 53, &[0xCD; 64], true).1;
    let valid_icmp = build_icmp_echo_l3(GUEST_IPV4_ADDR, REMOTE_IP, 1, 1, b"ping");

    let cases: Vec<(GuestNetHdr, Vec<u8>, NetDropReason, &str)> = vec![
        (
            GuestNetHdr::tcpv4_gso(0, EXT_MSS, 20, 16),
            valid_tcp.clone(),
            NetDropReason::BadHeaderLength,
            "hdr_len=0",
        ),
        (
            GuestNetHdr::tcpv4_gso(39, EXT_MSS, 20, 16),
            valid_tcp.clone(),
            NetDropReason::BadHeaderLength,
            "hdr_len=39",
        ),
        (
            GuestNetHdr::tcpv4_gso(41, EXT_MSS, 20, 16),
            valid_tcp.clone(),
            NetDropReason::BadHeaderLength,
            "hdr_len=41",
        ),
        (
            GuestNetHdr::tcpv4_gso(u16::MAX, EXT_MSS, 20, 16),
            valid_tcp.clone(),
            NetDropReason::BadHeaderLength,
            "hdr_len=MAX",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, 0, 20, 16),
            valid_tcp.clone(),
            NetDropReason::InvalidGsoSize,
            "gso_size=0",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, 16),
            valid_tcp.clone(),
            NetDropReason::InvalidGsoSize,
            "gso_size=1461",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, u16::MAX, 20, 16),
            valid_tcp.clone(),
            NetDropReason::InvalidGsoSize,
            "gso_size=MAX",
        ),
        (
            GuestNetHdr {
                gso_size: 1000,
                ..GuestNetHdr::plain()
            },
            valid_tcp.clone(),
            NetDropReason::InvalidGsoSize,
            "nonzero gso_size with GSO_NONE",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 19, 16),
            valid_tcp.clone(),
            NetDropReason::InvalidChecksumOffset,
            "csum_start=19",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 21, 16),
            valid_tcp.clone(),
            NetDropReason::InvalidChecksumOffset,
            "csum_start=21",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 15),
            valid_tcp.clone(),
            NetDropReason::InvalidChecksumOffset,
            "csum_offset=15",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 17),
            valid_tcp.clone(),
            NetDropReason::InvalidChecksumOffset,
            "csum_offset=17",
        ),
        (
            GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: u16::MAX,
                csum_offset: u16::MAX,
                num_buffers: 0,
            },
            valid_udp.clone(),
            NetDropReason::InvalidChecksumOffset,
            "csum overflow",
        ),
        (
            GuestNetHdr {
                flags: 0,
                ..GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16)
            },
            valid_tcp.clone(),
            NetDropReason::MissingNeedsCsum,
            "missing NEEDS_CSUM on GSO_TCPV4 TX",
        ),
        (
            GuestNetHdr {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                ..GuestNetHdr::plain()
            },
            valid_tcp.clone(),
            NetDropReason::InvalidFlags,
            "DATA_VALID on TX",
        ),
        (
            GuestNetHdr {
                flags: 0x04,
                ..GuestNetHdr::plain()
            },
            valid_tcp.clone(),
            NetDropReason::InvalidFlags,
            "unknown flag 0x04",
        ),
        (
            GuestNetHdr::tcpv4_gso(28, EXT_MSS, 20, 6),
            valid_udp,
            NetDropReason::NotTcp,
            "UDP with GSO_TCPV4",
        ),
        (
            GuestNetHdr::tcpv4_gso(28, EXT_MSS, 20, 2),
            valid_icmp,
            NetDropReason::NotTcp,
            "ICMP with GSO_TCPV4",
        ),
        (
            GuestNetHdr {
                gso_type: VIRTIO_NET_HDR_GSO_UDP,
                ..GuestNetHdr::plain()
            },
            valid_tcp.clone(),
            NetDropReason::InvalidGsoType,
            "GSO_UDP",
        ),
        (
            GuestNetHdr {
                gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
                ..GuestNetHdr::plain()
            },
            valid_tcp.clone(),
            NetDropReason::InvalidGsoType,
            "GSO_TCPV6",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16),
            {
                let mut f = valid_tcp.clone();
                f[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
                update_ipv4_header_checksum(&mut f[..20]).unwrap();
                f
            },
            NetDropReason::FragmentedIpv4,
            "MF=1 with GSO_TCPV4",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16),
            {
                let mut f = valid_tcp.clone();
                f[6..8].copy_from_slice(&0x0008u16.to_be_bytes());
                update_ipv4_header_checksum(&mut f[..20]).unwrap();
                f
            },
            NetDropReason::FragmentedIpv4,
            "frag_off=8 with GSO_TCPV4",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16),
            {
                let mut f = valid_tcp.clone();
                f.push(0xFF);
                f
            },
            NetDropReason::Ipv4LengthMismatch,
            "trailing byte",
        ),
        (
            GuestNetHdr::tcpv4_gso(40, EXT_MSS, 20, 16),
            valid_tcp[..valid_tcp.len() - 1].to_vec(),
            NetDropReason::Ipv4LengthMismatch,
            "truncated IPv4",
        ),
        (
            GuestNetHdr::plain(),
            {
                let mut f = vec![0u8; 60];
                f[0] = 0x60;
                f
            },
            NetDropReason::NotIpv4,
            "IPv6",
        ),
        (
            GuestNetHdr::plain(),
            {
                let mut f = vec![0u8; 40];
                f[0] = 0x44;
                f
            },
            NetDropReason::BadHeaderLength,
            "IHL=4",
        ),
    ];

    let in_flight_before = h.guest.tx_pool().in_flight_count();
    for (hdr, pkt, expected, label) in cases {
        let (res, cap) = h.raw_tx_submit_and_poll(hdr, &pkt);
        assert_eq!(res, TxPollResult::Dropped(expected), "case {label}");
        assert!(cap.is_none(), "case {label} must never leak upstream");
    }

    let mut rf_pkt = build_tcp_syn_l3(GUEST_IPV4_ADDR, REMOTE_IP, 37_002, 443, 1, 1460);
    rf_pkt[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
    update_ipv4_header_checksum(&mut rf_pkt[..20]).unwrap();
    assert!(matches!(
        fwd.forward_outbound(AGENT_1, plain_p0_hdr(), &rf_pkt, 1_000),
        OutboundOutcome::Dropped {
            reason: DropReason::MalformedHeader,
            ..
        }
    ));

    let gso_p0_hdr = P0NetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: EXT_MSS,
        csum_start: 20,
        csum_offset: 16,
        num_buffers: 0,
    };
    let mut syn_gso = valid_tcp.clone();
    syn_gso[33] = TCP_FLAG_SYN | TCP_FLAG_ACK;
    assert!(prepare_tx_frames(
        FEATURES_TSO_OFF,
        EXT_MSS,
        GW_MAC,
        P0_MAC,
        gso_p0_hdr,
        &syn_gso
    )
    .is_err());

    let mut rst_gso = valid_tcp;
    rst_gso[33] = TCP_FLAG_RST;
    assert!(prepare_tx_frames(
        FEATURES_TSO_OFF,
        EXT_MSS,
        GW_MAC,
        P0_MAC,
        gso_p0_hdr,
        &rst_gso
    )
    .is_err());

    // Deterministic xorshift64 fuzz sweep (2,500 iterations).
    let mut rng = 0x517C_C1B7_2722_0A95u64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut forwarded_count = 0usize;
    let mut dropped_count = 0usize;
    for iter in 0..2_500usize {
        let r1 = next_u64();
        let r2 = next_u64();
        let hdr = GuestNetHdr {
            flags: (r1 & 0xFF) as u8,
            gso_type: ((r1 >> 8) & 0xFF) as u8,
            hdr_len: ((r1 >> 16) & 0xFFFF) as u16,
            gso_size: ((r1 >> 32) & 0xFFFF) as u16,
            csum_start: ((r1 >> 48) & 0xFFFF) as u16,
            csum_offset: (r2 & 0xFFFF) as u16,
            num_buffers: ((r2 >> 16) & 0xFFFF) as u16,
        };
        let pkt_len = match iter % 5 {
            0 => (r2 as usize) % 64,
            1 => 40 + ((r2 as usize) % 2048),
            _ => 20 + ((r2 as usize) % 1600),
        };
        let mut pkt = vec![0u8; pkt_len];
        for b in &mut pkt {
            *b = (next_u64() & 0xFF) as u8;
        }
        if iter % 5 >= 3 && pkt_len >= 40 {
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
            pkt[6..8].copy_from_slice(&(((next_u64() & 0xF) as u16) << 12).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = match iter % 3 {
                0 => IP_PROTO_TCP,
                1 => IP_PROTO_UDP,
                _ => IP_PROTO_ICMP,
            };
            pkt[12..16].copy_from_slice(&GUEST_IPV4_ADDR);
            pkt[16..20].copy_from_slice(&REMOTE_IP);
            let _ = update_ipv4_header_checksum(&mut pkt[..20]);
            pkt[32] = 0x50;
        }

        let (res, cap) = h.raw_tx_submit_and_poll(hdr, &pkt);
        match res {
            TxPollResult::Forwarded(v) => {
                forwarded_count += 1;
                let (phdr, pl3) = cap.expect("forwarded must capture payload");
                assert_eq!(phdr, v.hdr);
                assert!(pl3.len() >= IPV4_MIN_HDR_LEN && pl3.len() <= NET_MAX_PAYLOAD_LEN);
                if phdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                    assert!(phdr.gso_size > 0 && phdr.gso_size <= EXT_MSS);
                    assert_eq!(phdr.csum_offset, 16);
                    assert_eq!(
                        phdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        VIRTIO_NET_HDR_F_NEEDS_CSUM
                    );
                }
                let _ = fwd.forward_outbound(AGENT_1, phdr, &pl3, 1_000 + iter as u64);
                let _ = prepare_tx_frames(FEATURES_TSO_ON, EXT_MSS, GW_MAC, P0_MAC, phdr, &pl3);
                let _ = prepare_tx_frames(FEATURES_TSO_OFF, EXT_MSS, GW_MAC, P0_MAC, phdr, &pl3);
                let _ = gro.ingest(AGENT_1.0, phdr, &pl3, 1_000 + iter as u64);
            }
            TxPollResult::Dropped(_) => {
                dropped_count += 1;
                assert!(cap.is_none());
            }
            TxPollResult::Empty => panic!("unexpected Empty after raw_tx_submit_and_poll"),
        }
    }
    let _ = gro.flush_all();
    assert!(
        dropped_count > 2_000,
        "fuzz should reject vast majority of malformed frames (dropped={dropped_count}, forwarded={forwarded_count})"
    );
    assert_eq!(h.guest.tx_pool().in_flight_count(), in_flight_before);
}

#[test]
fn it04_ext_mtu_independent_of_ext_mss_ipv6_and_gro_psh() {
    use partition0_io::{
        prepare_tx_frames_with_mtu, validate_and_clamp_ipv6_packet,
        validate_and_clamp_ipv6_packet_with_mtu, validate_and_clamp_packet_with_mtu, IPV6_HDR_LEN,
        VIRTIO_NET_F_HOST_TSO6,
    };

    // 1. Explicit ext_mtu = 1500, ext_mss = 1400:
    //    - A legal 1500 B UDP packet (1472 B payload) MUST PASS both VirtioNetBackend and UpstreamNetDriver.
    //    - A 1501 B UDP packet MUST DROP as FrameTooLarge.
    //    - GSO_TCPV4 with gso_size = 1400 MUST PASS, gso_size = 1401 MUST DROP as InvalidGsoSize.
    let mut h = AgentHarness::new(AGENT_1.0, 1400);
    h.backend = h.backend.with_ext_mtu(1500).expect("with_ext_mtu(1500)");
    assert_eq!(h.backend.ext_mtu(), 1500);
    assert_eq!(h.backend.ext_mss(), 1400);

    // Invalid ext_mtu < ext_mss + 40 must be rejected.
    let bad_cfg =
        UpstreamNetConfig::new(0, FEATURES_TSO_OFF, 1400, P0_MAC, GW_MAC).with_ext_mtu(1439);
    assert!(bad_cfg.validate().is_err());

    let (udp_hdr, udp_1500) =
        build_udp_l3(GUEST_IPV4_ADDR, REMOTE_IP, 38_000, 443, &[0x42; 1472], true);
    assert_eq!(udp_1500.len(), 1500);
    let (res_ok, cap_ok) = h.tx_submit_and_poll(udp_hdr, &udp_1500);
    assert!(matches!(res_ok, TxPollResult::Forwarded(_)));
    let (p0_udp_hdr, p0_udp_l3) = cap_ok.unwrap();
    assert!(
        prepare_tx_frames_with_mtu(
            FEATURES_TSO_OFF,
            1500,
            1400,
            GW_MAC,
            P0_MAC,
            p0_udp_hdr,
            &p0_udp_l3
        )
        .is_ok(),
        "legal 1500 B UDP packet must pass under ext_mtu=1500, ext_mss=1400"
    );

    let (udp_hdr_big, udp_1501) =
        build_udp_l3(GUEST_IPV4_ADDR, REMOTE_IP, 38_000, 443, &[0x43; 1473], true);
    assert_eq!(udp_1501.len(), 1501);
    let (res_drop, cap_drop) = h.tx_submit_and_poll(udp_hdr_big, &udp_1501);
    assert_eq!(
        res_drop,
        TxPollResult::Dropped(NetDropReason::FrameTooLarge)
    );
    assert!(cap_drop.is_none());

    let gso_tcp = build_ipv4_pkt(
        GUEST_IPV4_ADDR,
        REMOTE_IP,
        IP_PROTO_TCP,
        10,
        0x4000,
        &build_tcp_l4(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            38_001,
            443,
            1,
            1,
            TCP_FLAG_ACK,
            &[],
            &[0x55; 3000],
            true,
        ),
    );
    let (gso_ok, _) = h.tx_submit_and_poll(GuestNetHdr::tcpv4_gso(40, 1400, 20, 16), &gso_tcp);
    assert!(matches!(gso_ok, TxPollResult::Forwarded(_)));
    let (gso_p1, gso_p1_cap) =
        h.raw_tx_submit_and_poll(GuestNetHdr::tcpv4_gso(40, 1401, 20, 16), &gso_tcp);
    assert_eq!(gso_p1, TxPollResult::Dropped(NetDropReason::InvalidGsoSize));
    assert!(gso_p1_cap.is_none());

    // 2. Direct IPv6 ext_mtu enforcement (NOT ext_mss + 60!):
    //    1500 B passes, 1501 B drops, GSO_TCPV6 60+1440==1500 passes, 60+1441==1501 drops.
    let build_ipv6 = |next_hdr: u8, l4: &[u8]| -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HDR_LEN + l4.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        p[6] = next_hdr;
        p[7] = 64;
        p[40..].copy_from_slice(l4);
        p
    };
    let mut v6_udp_1500 = build_ipv6(IP_PROTO_UDP, &[0u8; 1500 - IPV6_HDR_LEN]);
    v6_udp_1500[44..46].copy_from_slice(&((1500 - IPV6_HDR_LEN) as u16).to_be_bytes());
    assert!(
        validate_and_clamp_ipv6_packet(NetDirection::Tx, EXT_MSS, plain_p0_hdr(), &mut v6_udp_1500)
            .is_ok(),
        "1500 B plain IPv6 packet must pass on a 1500 B path"
    );
    let mut v6_udp_1501 = build_ipv6(IP_PROTO_UDP, &[0u8; 1501 - IPV6_HDR_LEN]);
    v6_udp_1501[44..46].copy_from_slice(&((1501 - IPV6_HDR_LEN) as u16).to_be_bytes());
    assert_eq!(
        validate_and_clamp_ipv6_packet(NetDirection::Tx, EXT_MSS, plain_p0_hdr(), &mut v6_udp_1501),
        Err(NetDropReason::FrameTooLarge),
        "1501 B plain IPv6 packet must drop on a 1500 B path"
    );
    let mut v6_tcp_l4 = vec![0u8; 3000];
    v6_tcp_l4[12] = 0x50; // 20 B TCP header -> hdr_len = 60
    v6_tcp_l4[13] = TCP_FLAG_ACK;
    let mut v6_gso = build_ipv6(IP_PROTO_TCP, &v6_tcp_l4);
    let v6_gso_ok_hdr = P0NetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: partition0_io::VIRTIO_NET_HDR_GSO_TCPV6,
        hdr_len: 60,
        gso_size: 1440, // 60 + 1440 == 1500
        csum_start: 40,
        csum_offset: 16,
        num_buffers: 0,
    };
    assert!(validate_and_clamp_ipv6_packet_with_mtu(
        NetDirection::Tx,
        1500,
        EXT_MSS,
        v6_gso_ok_hdr,
        &mut v6_gso.clone(),
    )
    .is_ok());
    let v6_gso_big_hdr = P0NetHdr {
        gso_size: 1441, // 60 + 1441 == 1501 > 1500
        ..v6_gso_ok_hdr
    };
    assert_eq!(
        validate_and_clamp_ipv6_packet_with_mtu(
            NetDirection::Tx,
            1500,
            EXT_MSS,
            v6_gso_big_hdr,
            &mut v6_gso,
        ),
        Err(NetDropReason::InvalidGsoSize)
    );
    let _ = VIRTIO_NET_F_HOST_TSO6;

    // 3. Direct IHL > 5 rejection in L3Forwarder (and GSO+1 in validate_and_clamp_packet_with_mtu).
    let (mut fwd, _) = new_forwarder_and_arp(napt_mode(), EgressPolicy::public_internet_only());
    let mut ihl6_pkt = vec![0u8; 44];
    ihl6_pkt[0] = 0x46; // IHL = 6 (24 B IPv4 header)
    ihl6_pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
    ihl6_pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ihl6_pkt[8] = 64;
    ihl6_pkt[9] = IP_PROTO_TCP;
    ihl6_pkt[12..16].copy_from_slice(&GUEST_IPV4_ADDR);
    ihl6_pkt[16..20].copy_from_slice(&REMOTE_IP);
    update_ipv4_header_checksum(&mut ihl6_pkt[..24]).unwrap();
    ihl6_pkt[36] = 0x50;
    assert!(matches!(
        fwd.forward_outbound(AGENT_1, plain_p0_hdr(), &ihl6_pkt, 1_000),
        OutboundOutcome::Dropped {
            reason: DropReason::Ipv4OptionsUnsupported,
            ..
        }
    ));
    let mut gso_p1_pkt = gso_tcp.clone();
    assert_eq!(
        validate_and_clamp_packet_with_mtu(
            NetDirection::Tx,
            1500,
            EXT_MSS,
            P0NetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 40,
                gso_size: EXT_MSS + 1,
                csum_start: 20,
                csum_offset: 16,
                num_buffers: 0,
            },
            &mut gso_p1_pkt,
        ),
        Err(NetDropReason::InvalidGsoSize)
    );

    // 4. Direct GroTable PSH preservation test: 2 in-order segments where segment #2 carries PSH
    //    MUST coalesce into 1 super-segment whose TCP flags byte preserves TCP_FLAG_PSH.
    let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).expect("GroTable");
    let s1 = build_ipv4_pkt(
        REMOTE_IP,
        GUEST_IPV4_ADDR,
        IP_PROTO_TCP,
        1,
        0x4000,
        &build_tcp_l4(
            REMOTE_IP,
            GUEST_IPV4_ADDR,
            443,
            39_000,
            1000,
            1,
            TCP_FLAG_ACK,
            &[],
            &[0x11; 1460],
            false,
        ),
    );
    let s2 = build_ipv4_pkt(
        REMOTE_IP,
        GUEST_IPV4_ADDR,
        IP_PROTO_TCP,
        2,
        0x4000,
        &build_tcp_l4(
            REMOTE_IP,
            GUEST_IPV4_ADDR,
            443,
            39_000,
            2460,
            1,
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            &[],
            &[0x22; 1460],
            false,
        ),
    );
    assert!(gro
        .ingest(AGENT_1.0, plain_p0_hdr(), &s1, 10_000)
        .is_empty());
    let coalesced = gro.ingest(AGENT_1.0, plain_p0_hdr(), &s2, 20_000);
    assert_eq!(
        coalesced.len(),
        1,
        "PSH must flush the coalesced 2-segment super-frame"
    );
    assert_eq!(coalesced[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(coalesced[0].segment_count, 2);
    assert_ne!(
        coalesced[0].payload[33] & TCP_FLAG_PSH,
        0,
        "GroTable must preserve TCP_FLAG_PSH on coalesced super-segment"
    );

    // 5. Stage 1c: ext_mtu=1500 / ext_mss=1400 round trip through ALL 3 sites:
    //    (a) VirtioNetBackend RX, (b) UpstreamNetDriver submit/RX, (c) GroTable::ingest_upstream_eth_frame.
    let eth = EthernetHdr::new(P0_MAC, GW_MAC, ETH_TYPE_IPV4);
    let mut raw_udp_1500 = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + udp_1500.len());
    raw_udp_1500.extend_from_slice(&plain_p0_hdr().encode());
    raw_udp_1500.extend_from_slice(&eth.encode());
    raw_udp_1500.extend_from_slice(&udp_1500);
    // (a) Backend RX
    let (_, b_rx_1500) = h.rx_deliver_and_poll(plain_p0_hdr(), &udp_1500);
    assert_eq!(b_rx_1500.len(), 1500);
    // (b) UpstreamNetDriver TX & RX with ext_mtu = 1500, ext_mss = 1400
    let drv_cfg =
        UpstreamNetConfig::new(0, FEATURES_TSO_OFF, 1400, P0_MAC, GW_MAC).with_ext_mtu(1500);
    let mut drv = UpstreamNetDriver::attach(drv_cfg).expect("driver ext_mtu=1500/ext_mss=1400");
    drv.submit_tx_frame_with_macs(
        &mut h.frame,
        UPSTREAM_STAGING_OFF,
        GW_MAC,
        P0_MAC,
        p0_udp_hdr,
        &p0_udp_l3,
    )
    .expect("driver TX must accept 1500 B UDP at ext_mtu=1500, ext_mss=1400");
    let _ = drain_upstream_tx(&mut drv, &mut h.frame);
    let rx_req = drv
        .submit_rx(&mut h.frame, 2048, raw_udp_1500.len() as u32)
        .expect("submit_rx 1500 B UDP");
    let staging = h.frame.clone_staging_view();
    staging.write_bytes(2048, &raw_udp_1500).unwrap();
    let submitted_rx = std::mem::take(&mut h.frame.submitted_bounce_io);
    assert_eq!(submitted_rx.len(), 1);
    h.frame.bounce_completions.push_back(BounceIoComp {
        req_id: submitted_rx[0].req_id,
        status: HvStatus::Ok as u32,
        bytes_done: raw_udp_1500.len() as u32,
    });
    let polled_rx = drv.poll_completions(&mut h.frame, 4).unwrap();
    assert_eq!(polled_rx.completed.len(), 1);
    assert_eq!(polled_rx.completed[0].req_id, rx_req);
    let mut out_l3 = vec![0u8; 2048];
    let (_, _, out_len) = drv
        .read_rx_completion_into(&h.frame, &polled_rx.completed[0], &mut out_l3)
        .expect("driver RX must accept 1500 B UDP at ext_mtu=1500, ext_mss=1400");
    assert_eq!(out_len, 1500);
    // (c) GroTable::ingest_upstream_eth_frame with ext_mtu = 1500, ext_mss = 1400
    let mut gro_1500 =
        GroTable::new(GroConfig::new(1400).with_ext_mtu(1500)).expect("GroConfig 1500/1400");
    let gro_udp = gro_1500
        .ingest_upstream_eth_frame(AGENT_1.0, &raw_udp_1500, 50_000)
        .expect("GRO upstream RX must accept 1500 B UDP at ext_mtu=1500, ext_mss=1400");
    assert_eq!(gro_udp.len(), 1);
    assert_eq!(gro_udp[0].payload.len(), 1500);

    // 6. Stage 1c: exact hdr_len + gso_size == ext_mtu + 1 boundary (52 + 1449 == 1501) rejected.
    let ts_opts = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
    let mut ts_tcp = build_ipv4_pkt(
        GUEST_IPV4_ADDR,
        REMOTE_IP,
        IP_PROTO_TCP,
        77,
        0x4000,
        &build_tcp_l4(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            38_002,
            443,
            1,
            1,
            TCP_FLAG_ACK,
            &ts_opts,
            &[0x66; 3000],
            true,
        ),
    );
    assert_eq!(
        validate_and_clamp_packet_with_mtu(
            NetDirection::Tx,
            1500,
            EXT_MSS,
            P0NetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 52,
                gso_size: 1449, // 52 + 1449 == 1501 == ext_mtu + 1
                csum_start: 20,
                csum_offset: 16,
                num_buffers: 0,
            },
            &mut ts_tcp,
        ),
        Err(NetDropReason::InvalidGsoSize)
    );

    // 7. Stage 1c: MIN_EXT_MTU (576) enforced across GroConfig, VirtioNetBackend, and UpstreamNetConfig.
    assert!(GroTable::new(GroConfig::new(500).with_ext_mtu(575)).is_err());
    assert!(
        UpstreamNetConfig::new(0, FEATURES_TSO_OFF, 500, P0_MAC, GW_MAC)
            .with_ext_mtu(575)
            .validate()
            .is_err()
    );
    let h_min = AgentHarness::new(AGENT_1.0, 500);
    assert!(h_min.backend.with_ext_mtu(575).is_err());

    // 8. Stage 1c: IPv6 SYN MSS clamps to min(ext_mss, ext_mtu - 60) == 1440 at ext_mtu=1500, ext_mss=1460.
    let mut v6_syn_l4 = vec![0u8; 24];
    v6_syn_l4[12] = 0x60; // 24 B TCP header
    v6_syn_l4[13] = TCP_FLAG_SYN;
    v6_syn_l4[20..24].copy_from_slice(&[2, 4, (9000u16 >> 8) as u8, 9000u16 as u8]);
    let mut v6_syn = build_ipv6(IP_PROTO_TCP, &v6_syn_l4);
    let clamped = validate_and_clamp_ipv6_packet_with_mtu(
        NetDirection::Tx,
        1500,
        EXT_MSS,
        plain_p0_hdr(),
        &mut v6_syn,
    )
    .expect("IPv6 SYN clamp");
    assert!(clamped.mss_clamped);
    assert_eq!(clamped.old_mss, Some(9000));
    assert_eq!(clamped.new_mss, Some(1440));
    assert_eq!(u16::from_be_bytes([v6_syn[62], v6_syn[63]]), 1440);
}
