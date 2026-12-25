//! Deterministic property tests and `NET02` follow-up regression tests for `NET40-kani-net-parsers`.
//!
//! Uses a pure-Rust seeded PRNG (`SplitMix64`, zero external crates) with optional `NET40_SEED`
//! environment variable override (seed + case index printed on failure) to fuzz tens of
//! thousands of untrusted 64 KiB `virtio_net_hdr` + IPv4/TCP/UDP/IPv6 frames across:
//! - `validate_ipv4_l3_frame`
//! - `complete_partial_checksum`
//! - `clamp_tcp_mss_ipv4` (including independent frame-condition check)
//! - `validate_gso_tcpv4_hdr`
//! - `validate_and_prepare_rx_gso_tcpv4`
//! - `prepare_tx_gso_tcpv4` (including `65_525..=65_535`-byte consistent-`total_len` rejections)
//! - `NetDevice::receive` (non-vacuous GSO + non-GSO acceptance, drop coverage, single
//!   accounting event, zero slot leaks, no non-GSO > `ext_mtu`)
//!
//! Also folds in the non-blocking `NET02` follow-up items from Fable review `8059067364`.

use std::collections::VecDeque;
use std::num::NonZeroU16;

use net_core::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fill_tcp_checksum_ipv4, fold_checksum,
    ipv4_header_checksum, ipv4_pseudo_header_sum, ones_complement_sum, prepare_tx_gso_tcpv4,
    tcp_payload_len, tcpv4_gso_partial_checksum, validate_and_prepare_rx_gso_tcpv4,
    validate_gso_tcpv4_hdr, validate_ipv4_l3_frame, verify_l4_checksum, GsoError, NetDevice,
    NetTokenTransport, PacketError, RxFillStatus, TransportError, TransportSlotCounts,
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, MAX_GSO_TCPV4_PAYLOAD_LEN, MIN_IPV4_HDR_LEN,
    TCP_CSUM_OFFSET, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
    UDP_CSUM_OFFSET,
};
use smoltcp::phy::{Device, PacketMeta, TxToken};
use smoltcp::time::Instant;
use virtio_guest::net::{
    VirtioNetHdr, NET_MAX_PAYLOAD_LEN, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_F_RSC_INFO, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP,
};

// ---------------------------------------------------------------------------
// Pure-Rust deterministic PRNG (SplitMix64) with NET40_SEED override
// ---------------------------------------------------------------------------

fn test_seed(default_seed: u64) -> u64 {
    std::env::var("NET40_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|base| base ^ default_seed)
        .unwrap_or(default_seed)
}

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let (chunks, rem) = dst.as_chunks_mut::<8>();
        for c in chunks {
            *c = self.next_u64().to_le_bytes();
        }
        let tail = self.next_u64().to_le_bytes();
        rem.copy_from_slice(&tail[..rem.len()]);
    }
}

// ---------------------------------------------------------------------------
// Frame builders & independent spec helpers
// ---------------------------------------------------------------------------

const SRC_IP: [u8; 4] = [10, 0, 0, 2];
const DST_IP: [u8; 4] = [10, 0, 0, 1];
const SPEC_IPV4_FRAG_MASK: u16 = 0x3FFF;

fn build_ipv4_tcp_frame(
    ip_opts: &[u8],
    tcp_opts: &[u8],
    flags: u8,
    payload: &[u8],
    frag_flags: u16,
    seed_csum: bool,
) -> Vec<u8> {
    assert!(ip_opts.len().is_multiple_of(4) && ip_opts.len() <= 40);
    assert!(tcp_opts.len().is_multiple_of(4) && tcp_opts.len() <= 40);
    let ip_hdr_len = 20 + ip_opts.len();
    let tcp_hdr_len = 20 + tcp_opts.len();
    let total_len = ip_hdr_len + tcp_hdr_len + payload.len();
    assert!(total_len <= u16::MAX as usize);

    let mut frame = vec![0u8; total_len];
    frame[0] = (4u8 << 4) | ((ip_hdr_len / 4) as u8);
    frame[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    frame[6..8].copy_from_slice(&frag_flags.to_be_bytes());
    frame[8] = 64;
    frame[9] = IP_PROTO_TCP;
    frame[12..16].copy_from_slice(&SRC_IP);
    frame[16..20].copy_from_slice(&DST_IP);
    frame[20..ip_hdr_len].copy_from_slice(ip_opts);
    let ip_csum = ipv4_header_checksum(&frame[..ip_hdr_len]).unwrap();
    frame[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let l4 = &mut frame[ip_hdr_len..];
    l4[0..2].copy_from_slice(&40000u16.to_be_bytes());
    l4[2..4].copy_from_slice(&80u16.to_be_bytes());
    l4[4..8].copy_from_slice(&1000u32.to_be_bytes());
    l4[8..12].copy_from_slice(&2000u32.to_be_bytes());
    l4[12] = ((tcp_hdr_len / 4) as u8) << 4;
    l4[13] = flags;
    l4[14..16].copy_from_slice(&65535u16.to_be_bytes());
    l4[20..tcp_hdr_len].copy_from_slice(tcp_opts);
    l4[tcp_hdr_len..].copy_from_slice(payload);

    if seed_csum {
        let partial = tcpv4_gso_partial_checksum(SRC_IP, DST_IP, l4.len() as u16);
        l4[TCP_CSUM_OFFSET..TCP_CSUM_OFFSET + 2].copy_from_slice(&partial.to_be_bytes());
    } else {
        fill_tcp_checksum_ipv4(&mut frame).unwrap();
    }
    frame
}

fn build_ipv4_udp_frame(payload: &[u8], force_zero_csum: bool) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut frame = vec![0u8; total_len];
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    frame[8] = 64;
    frame[9] = IP_PROTO_UDP;
    frame[12..16].copy_from_slice(&SRC_IP);
    frame[16..20].copy_from_slice(&DST_IP);
    let ip_csum = ipv4_header_checksum(&frame[..20]).unwrap();
    frame[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let l4 = &mut frame[20..];
    l4[0..2].copy_from_slice(&50000u16.to_be_bytes());
    l4[2..4].copy_from_slice(&53u16.to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    l4[4..6].copy_from_slice(&udp_len.to_be_bytes());
    l4[8..].copy_from_slice(payload);
    if !force_zero_csum {
        let pseudo = ipv4_pseudo_header_sum(SRC_IP, DST_IP, IP_PROTO_UDP, udp_len);
        let mut csum = fold_checksum(ones_complement_sum(pseudo, l4));
        if csum == 0 {
            csum = 0xFFFF;
        }
        l4[UDP_CSUM_OFFSET..UDP_CSUM_OFFSET + 2].copy_from_slice(&csum.to_be_bytes());
    }
    frame
}

/// Independent RFC 793 TCP option spec model: computes whether any well-formed MSS option
/// strictly before EOL or any invalid option (`opt_len < 2` or overrun) would be clamped,
/// marks strictly the allowed-to-change byte positions (MSS value bytes + TCP checksum bytes),
/// and returns the starting byte indices of all spec-visited valid MSS value fields.
fn spec_clamp_frame(orig: &[u8], max_mss: u16) -> (bool, Vec<bool>, Vec<usize>) {
    let mut allowed = vec![false; orig.len()];
    let mut mss_positions = Vec::new();
    let Ok(info) = validate_ipv4_l3_frame(orig) else {
        return (false, allowed, mss_positions);
    };
    if info.is_fragmented || info.protocol != IP_PROTO_TCP {
        return (false, allowed, mss_positions);
    }
    let l4 = &orig[info.hdr_len..];
    if l4.len() < 20 || (l4[13] & TCP_FLAG_SYN) == 0 {
        return (false, allowed, mss_positions);
    }
    let data_offset = usize::from(l4[12] >> 4) * 4;
    if data_offset < 20 || data_offset > l4.len() {
        return (false, allowed, mss_positions);
    }
    let mut clamped = false;
    let mut i = 20usize;
    while i < data_offset {
        match l4[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= data_offset {
                    break;
                }
                let opt_len = usize::from(l4[i + 1]);
                // RFC 793: every non-EOL/NOP option must have opt_len >= 2 and fit in header.
                if opt_len < 2 || i + opt_len > data_offset {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    mss_positions.push(info.hdr_len + i + 2);
                    let mss = u16::from_be_bytes([l4[i + 2], l4[i + 3]]);
                    if mss > max_mss {
                        allowed[info.hdr_len + i + 2] = true;
                        allowed[info.hdr_len + i + 3] = true;
                        clamped = true;
                    }
                }
                i += opt_len;
            }
        }
    }
    if clamped {
        allowed[info.hdr_len + TCP_CSUM_OFFSET] = true;
        allowed[info.hdr_len + TCP_CSUM_OFFSET + 1] = true;
    }
    (clamped, allowed, mss_positions)
}

fn random_hdr(rng: &mut Rng) -> VirtioNetHdr {
    let flags = match rng.range(6) {
        0 => 0,
        1 => VIRTIO_NET_HDR_F_NEEDS_CSUM,
        2 => VIRTIO_NET_HDR_F_DATA_VALID,
        3 => VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
        4 => VIRTIO_NET_HDR_F_RSC_INFO,
        _ => rng.next_u8(),
    };
    let gso_type = match rng.range(6) {
        0 | 1 => VIRTIO_NET_HDR_GSO_NONE,
        2 | 3 => VIRTIO_NET_HDR_GSO_TCPV4,
        4 => match rng.range(3) {
            0 => VIRTIO_NET_HDR_GSO_UDP,
            1 => VIRTIO_NET_HDR_GSO_TCPV6,
            _ => 0x81, // GSO_ECN | GSO_TCPV4
        },
        _ => rng.next_u8(),
    };
    let hdr_len = match rng.range(5) {
        0 => 0,
        1 => 40,
        2 => 52,
        3 => 60,
        _ => rng.next_u16(),
    };
    let gso_size = match rng.range(6) {
        0 => 0,
        1 => 1,
        2 => 536,
        3 => 1200,
        4 => 1460,
        _ => rng.next_u16(),
    };
    let csum_start = match rng.range(5) {
        0 => 0,
        1 => 20,
        2 => 28,
        3 => u16::MAX,
        _ => rng.next_u16(),
    };
    let csum_offset = match rng.range(5) {
        0 => 0,
        1 => TCP_CSUM_OFFSET as u16,
        2 => UDP_CSUM_OFFSET as u16,
        3 => 17, // odd offset
        _ => rng.next_u16(),
    };
    let num_buffers = match rng.range(4) {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => rng.next_u16(),
    };
    VirtioNetHdr {
        flags,
        gso_type,
        hdr_len,
        gso_size,
        csum_start,
        csum_offset,
        num_buffers,
    }
}

/// Generates a semi-structured untrusted frame: mix of completely random bytes, IPv6,
/// malformed IPv4/TCP/UDP, valid non-GSO frames, and near-64 KiB / full-64 KiB GSO frames.
fn generate_untrusted_frame(rng: &mut Rng) -> (VirtioNetHdr, Vec<u8>) {
    let hdr = random_hdr(rng);
    let kind = rng.range(10);
    let payload = match kind {
        0 => Vec::new(),
        1 => {
            // Short random bytes (1..=64)
            let len = 1 + rng.range(64);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        }
        2 => {
            // IPv6-shaped packet
            let len = 40 + rng.range(128);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b[0] = 0x60 | (rng.next_u8() & 0x0F);
            b[6] = IP_PROTO_TCP;
            b
        }
        3 => {
            // Structured IPv4/TCP with random corruptions & options (incl. SYN, opts)
            let ip_opt_words = rng.range(6);
            let tcp_opt_words = rng.range(11);
            let mut ip_opts = vec![0u8; ip_opt_words * 4];
            rng.fill_bytes(&mut ip_opts);
            let mut tcp_opts = vec![0u8; tcp_opt_words * 4];
            rng.fill_bytes(&mut tcp_opts);
            let pay_len = rng.range(1500);
            let mut pay = vec![0u8; pay_len];
            rng.fill_bytes(&mut pay);
            let flags = rng.next_u8();
            let frag = if rng.range(4) == 0 { rng.next_u16() } else { 0 };
            let mut f =
                build_ipv4_tcp_frame(&ip_opts, &tcp_opts, flags, &pay, frag, rng.next_bool());
            if rng.range(3) == 0 {
                let idx = rng.range(f.len());
                f[idx] ^= rng.next_u8();
            }
            f
        }
        4 => {
            // Large/64 KiB GSO-shaped TCPv4 frame (up to 65_535 with consistent total_len)
            let ip_opt_words = rng.range(4);
            let tcp_opt_words = rng.range(4);
            let ip_opts = vec![0u8; ip_opt_words * 4];
            let tcp_opts = vec![0u8; tcp_opt_words * 4];
            let hdr_total = (20 + ip_opts.len()) + (20 + tcp_opts.len());
            let max_pay = NET_MAX_PAYLOAD_LEN - hdr_total;
            let pay_len = match rng.range(6) {
                0 => max_pay,
                1 => max_pay.saturating_sub(1),
                2 => 1 + rng.range(200),
                3 => (u16::MAX as usize) - hdr_total - rng.range(11), // 65_525..=65_535
                _ => 1500 + rng.range(max_pay.saturating_sub(1500)),
            };
            let mut pay = vec![0xA5u8; pay_len];
            if pay_len >= 16 {
                rng.fill_bytes(&mut pay[..16]);
            }
            let flags = match rng.range(5) {
                0 => TCP_FLAG_SYN,
                1 => TCP_FLAG_RST,
                2 => TCP_FLAG_ACK | TCP_FLAG_FIN,
                _ => TCP_FLAG_ACK | TCP_FLAG_PSH,
            };
            build_ipv4_tcp_frame(&ip_opts, &tcp_opts, flags, &pay, 0, rng.next_bool())
        }
        5 => {
            // Valid or slightly mutated UDP frame
            let pay_len = rng.range(1600);
            let mut pay = vec![0u8; pay_len];
            rng.fill_bytes(&mut pay);
            let mut f = build_ipv4_udp_frame(&pay, rng.next_bool());
            if rng.range(4) == 0 {
                let idx = rng.range(f.len());
                f[idx] ^= 0x55;
            }
            f
        }
        6 => {
            // Structured ICMP-shaped frame
            let len = 20 + rng.range(1500);
            let mut f = vec![0u8; len];
            f[0] = 0x45;
            f[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            f[9] = IP_PROTO_ICMP;
            f[12..16].copy_from_slice(&SRC_IP);
            f[16..20].copy_from_slice(&DST_IP);
            f
        }
        _ => {
            // Valid SYN/SYN-ACK with crafted MSS options (incl. opt_len 0/1/overrun/multi-MSS)
            let tcp_opts = craft_tcp_options(rng);
            let flags = if rng.next_bool() {
                TCP_FLAG_SYN
            } else {
                TCP_FLAG_SYN | TCP_FLAG_ACK
            };
            let frag = if rng.range(6) == 0 { 0x2000 } else { 0 };
            build_ipv4_tcp_frame(&[], &tcp_opts, flags, &[], frag, false)
        }
    };
    (hdr, payload)
}

fn craft_tcp_options(rng: &mut Rng) -> Vec<u8> {
    let words = 1 + rng.range(10); // 4..=40 bytes
    let mut opts = vec![0u8; words * 4];
    let mut i = 0;
    while i < opts.len() {
        match rng.range(8) {
            0 => {
                opts[i] = 0; // EOL
                break;
            }
            1 => {
                opts[i] = 1; // NOP (shifts alignment odd/even)
                i += 1;
            }
            2 | 3 => {
                if i + 4 <= opts.len() {
                    opts[i] = 2;
                    opts[i + 1] = 4;
                    let mss = rng.next_u16();
                    opts[i + 2..i + 4].copy_from_slice(&mss.to_be_bytes());
                    i += 4;
                } else {
                    opts[i] = 1;
                    i += 1;
                }
            }
            4 => {
                opts[i] = 2;
                if i + 1 < opts.len() {
                    opts[i + 1] = [0, 1, 2, 3, 5, 255][rng.range(6)];
                }
                break;
            }
            5 => {
                opts[i] = 30;
                if i + 1 < opts.len() {
                    opts[i + 1] = if rng.next_bool() { 0 } else { 1 };
                }
                break;
            }
            6 => {
                opts[i] = 31;
                if i + 1 < opts.len() {
                    opts[i + 1] = (opts.len() - i + 1 + rng.range(10)).min(255) as u8;
                }
                break;
            }
            _ => {
                let len = if rng.next_bool() { 3 } else { 10 };
                if i + len <= opts.len() {
                    opts[i] = if len == 3 { 3 } else { 8 };
                    opts[i + 1] = len as u8;
                    i += len;
                } else {
                    opts[i] = 1;
                    i += 1;
                }
            }
        }
    }
    opts
}

// ---------------------------------------------------------------------------
// Minimal leak-checking in-memory transport for NetDevice::receive fuzzing
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PropRxToken(Vec<u8>);

#[derive(Debug)]
struct PropTransport {
    rx_q: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    tx_log: Vec<(VirtioNetHdr, Vec<u8>)>,
    rx_cap: usize,
    tx_cap: usize,
    rx_free: usize,
    rx_in_flight: usize,
    tx_free: usize,
    tx_in_flight: usize,
}

impl PropTransport {
    fn new(rx_cap: usize, tx_cap: usize) -> Self {
        Self {
            rx_q: VecDeque::new(),
            tx_log: Vec::new(),
            rx_cap,
            tx_cap,
            rx_free: rx_cap,
            rx_in_flight: 0,
            tx_free: tx_cap,
            tx_in_flight: 0,
        }
    }

    fn assert_no_leaks(&self) {
        assert_eq!(self.rx_free + self.rx_in_flight, self.rx_cap);
        assert_eq!(self.tx_free + self.tx_in_flight, self.tx_cap);
    }
}

impl NetTokenTransport for PropTransport {
    type RxToken = PropRxToken;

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
        let Some((hdr, payload)) = self.rx_q.pop_front() else {
            return Ok(None);
        };
        self.rx_in_flight -= 1;
        let len = payload.len();
        Ok(Some((PropRxToken(payload), hdr, len)))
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
        if self.tx_free == 0 {
            return Err(TransportError::TxBusy);
        }
        self.tx_free -= 1;
        self.tx_in_flight += 1;
        self.tx_log.push((*header, payload.to_vec()));
        Ok(true)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        let n = self.tx_in_flight;
        self.tx_free += n;
        self.tx_in_flight = 0;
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
// Deterministic property tests (tens of thousands of untrusted 64 KiB frames)
// ---------------------------------------------------------------------------

#[test]
fn prop_validate_ipv4_l3_frame_50k() {
    let seed = test_seed(0x4E45_5434_3000_0001);
    let mut rng = Rng::new(seed);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for case in 0..50_000usize {
        let (_hdr, frame) = generate_untrusted_frame(&mut rng);
        match validate_ipv4_l3_frame(&frame) {
            Ok(info) => {
                ok_count += 1;
                assert!(
                    frame.len() >= MIN_IPV4_HDR_LEN,
                    "seed={seed:#x} case={case}: short Ok len={}",
                    frame.len()
                );
                assert_eq!(frame[0] >> 4, 4, "seed={seed:#x} case={case}");
                assert!(
                    info.hdr_len >= 20 && info.hdr_len <= 60,
                    "seed={seed:#x} case={case}"
                );
                assert_eq!(info.hdr_len % 4, 0, "seed={seed:#x} case={case}");
                assert_eq!(info.total_len, frame.len(), "seed={seed:#x} case={case}");
                assert!(info.hdr_len <= frame.len(), "seed={seed:#x} case={case}");
                assert_eq!(info.protocol, frame[9], "seed={seed:#x} case={case}");
                assert_eq!(info.src, frame[12..16], "seed={seed:#x} case={case}");
                assert_eq!(info.dst, frame[16..20], "seed={seed:#x} case={case}");
                let expected_frag =
                    (u16::from_be_bytes([frame[6], frame[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
                assert_eq!(
                    info.is_fragmented, expected_frag,
                    "seed={seed:#x} case={case}: is_fragmented mismatch"
                );
            }
            Err(err) => {
                err_count += 1;
                if frame.is_empty() {
                    assert_eq!(err, PacketError::EmptyPacket, "seed={seed:#x} case={case}");
                } else if frame.len() < MIN_IPV4_HDR_LEN {
                    assert_eq!(
                        err,
                        PacketError::TooShort { len: frame.len() },
                        "seed={seed:#x} case={case}"
                    );
                } else if (frame[0] >> 4) != 4 {
                    assert_eq!(
                        err,
                        PacketError::NotIpv4 {
                            version: frame[0] >> 4
                        },
                        "seed={seed:#x} case={case}"
                    );
                } else {
                    let ihl = frame[0] & 0x0F;
                    let hdr_len = usize::from(ihl) * 4;
                    if ihl < 5 || hdr_len > frame.len() {
                        assert_eq!(
                            err,
                            PacketError::InvalidIhl {
                                ihl,
                                len: frame.len()
                            },
                            "seed={seed:#x} case={case}"
                        );
                    } else {
                        let total_len = u16::from_be_bytes([frame[2], frame[3]]);
                        assert!(
                            usize::from(total_len) < hdr_len
                                || usize::from(total_len) != frame.len(),
                            "seed={seed:#x} case={case}: unexpected Err={err:?}"
                        );
                        assert_eq!(
                            err,
                            PacketError::InvalidTotalLen {
                                total_len,
                                hdr_len,
                                frame_len: frame.len()
                            },
                            "seed={seed:#x} case={case}"
                        );
                    }
                }
            }
        }
    }
    assert!(ok_count > 1_000 && err_count > 1_000, "seed={seed:#x}");
}

#[test]
fn prop_complete_partial_checksum_30k() {
    let seed = test_seed(0x4E45_5434_3000_0002);
    let mut rng = Rng::new(seed);
    let mut ok_csum = 0usize;
    let mut ok_tcp = 0usize;
    let mut ok_udp = 0usize;
    let mut err_csum = 0usize;

    for case in 0..30_000usize {
        let (mut hdr, mut frame) = generate_untrusted_frame(&mut rng);
        // Ensure valid TCP/UDP NEEDS_CSUM frames are well represented.
        if case % 5 == 0 {
            if let Ok(info) = validate_ipv4_l3_frame(&frame) {
                if !info.is_fragmented
                    && frame.len() <= u16::MAX as usize
                    && ((info.protocol == IP_PROTO_TCP && frame.len() - info.hdr_len >= 20)
                        || (info.protocol == IP_PROTO_UDP && frame.len() - info.hdr_len >= 8))
                {
                    hdr = VirtioNetHdr {
                        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        gso_type: VIRTIO_NET_HDR_GSO_NONE,
                        hdr_len: 0,
                        gso_size: 0,
                        csum_start: info.hdr_len as u16,
                        csum_offset: if info.protocol == IP_PROTO_TCP {
                            TCP_CSUM_OFFSET as u16
                        } else {
                            UDP_CSUM_OFFSET as u16
                        },
                        num_buffers: 0,
                    };
                }
            }
        }
        let orig = frame.clone();
        match complete_partial_checksum(&hdr, &mut frame) {
            Ok(()) => {
                if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
                    assert_eq!(
                        frame, orig,
                        "seed={seed:#x} case={case}: no-op NEEDS_CSUM==0 mutated buffer"
                    );
                } else {
                    ok_csum += 1;
                    assert_eq!(
                        hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE,
                        "seed={seed:#x} case={case}"
                    );
                    let pos = usize::from(hdr.csum_start) + usize::from(hdr.csum_offset);
                    assert!(pos + 2 <= frame.len(), "seed={seed:#x} case={case}");
                    if let Ok(info) = validate_ipv4_l3_frame(&orig) {
                        if !info.is_fragmented
                            && frame.len() <= u16::MAX as usize
                            && info.protocol == IP_PROTO_UDP
                            && usize::from(hdr.csum_start) == info.hdr_len
                            && usize::from(hdr.csum_offset) == UDP_CSUM_OFFSET
                        {
                            ok_udp += 1;
                            let written = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
                            assert_ne!(
                                written, 0,
                                "seed={seed:#x} case={case}: RFC 768 UDP checksum must not be 0"
                            );
                            assert!(
                                verify_l4_checksum(&frame),
                                "seed={seed:#x} case={case}: UDP checksum invalid"
                            );
                        } else if !info.is_fragmented
                            && frame.len() <= u16::MAX as usize
                            && info.protocol == IP_PROTO_TCP
                            && usize::from(hdr.csum_start) == info.hdr_len
                            && usize::from(hdr.csum_offset) == TCP_CSUM_OFFSET
                        {
                            ok_tcp += 1;
                            assert!(
                                verify_l4_checksum(&frame),
                                "seed={seed:#x} case={case}: TCP checksum invalid"
                            );
                        }
                    }
                }
            }
            Err(_) => {
                err_csum += 1;
                assert_eq!(
                    frame, orig,
                    "seed={seed:#x} case={case}: buffer must be untouched on error"
                );
            }
        }
    }
    assert!(
        ok_csum > 500 && ok_tcp > 200 && ok_udp > 100 && err_csum > 1_000,
        "seed={seed:#x}: ok_csum={ok_csum} ok_tcp={ok_tcp} ok_udp={ok_udp} err_csum={err_csum}"
    );
}

#[test]
fn prop_clamp_tcp_mss_ipv4_30k() {
    let seed = test_seed(0x4E45_5434_3000_0003);
    let mut rng = Rng::new(seed);
    let mut clamped_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut err_count = 0usize;

    for case in 0..30_000usize {
        let (_hdr, mut frame) = generate_untrusted_frame(&mut rng);
        let orig = frame.clone();
        let was_valid_l4 = verify_l4_checksum(&orig);
        let max_mss = match rng.range(5) {
            0 => 536,
            1 => 1200,
            2 => 1460,
            3 => 1,
            _ => rng.next_u16(),
        };
        let (spec_clamped, allowed, mss_positions) = spec_clamp_frame(&orig, max_mss);

        match clamp_tcp_mss_ipv4(&mut frame, max_mss) {
            Ok(clamped) => {
                assert_eq!(
                    clamped, spec_clamped,
                    "seed={seed:#x} case={case}: clamped mismatch vs spec (max_mss={max_mss})"
                );
                // Frame condition: only spec-visited MSS value bytes and TCP checksum bytes may change.
                for idx in 0..frame.len() {
                    if !allowed[idx] {
                        assert_eq!(
                            frame[idx], orig[idx],
                            "seed={seed:#x} case={case}: unauthorized byte mutation at idx={idx}"
                        );
                    }
                }
                for pos in mss_positions {
                    let mss = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
                    assert!(
                        mss <= max_mss,
                        "seed={seed:#x} case={case}: MSS {mss} > {max_mss} at pos={pos}"
                    );
                }
                if clamped {
                    clamped_count += 1;
                    if was_valid_l4 {
                        assert!(
                            verify_l4_checksum(&frame),
                            "seed={seed:#x} case={case}: RFC 1624 update broke valid TCP checksum"
                        );
                    }
                } else {
                    unchanged_count += 1;
                    assert_eq!(
                        frame, orig,
                        "seed={seed:#x} case={case}: Ok(false) mutated buffer"
                    );
                }
            }
            Err(_) => {
                err_count += 1;
                assert_eq!(
                    frame, orig,
                    "seed={seed:#x} case={case}: Err mutated buffer"
                );
            }
        }
    }
    assert!(
        clamped_count > 500 && unchanged_count > 1_000 && err_count > 1_000,
        "seed={seed:#x}"
    );
}

#[test]
fn prop_gso_validators_and_preparers_30k() {
    let seed = test_seed(0x4E45_5434_3000_0004);
    let mut rng = Rng::new(seed);
    let mut rx_ok = 0usize;
    let mut rx_err = 0usize;
    let mut tx_ok = 0usize;
    let mut tx_err = 0usize;

    for case in 0..30_000usize {
        let (mut hdr, mut frame) = generate_untrusted_frame(&mut rng);
        let ext_mss = match rng.range(5) {
            0 => 0,
            1 => 536,
            2 => 1200,
            3 => 1460,
            _ => rng.next_u16(),
        };
        if rng.range(3) == 0 {
            if let Ok(info) = validate_ipv4_l3_frame(&frame) {
                if info.protocol == IP_PROTO_TCP && frame.len() - info.hdr_len >= 20 {
                    let tcp_hdr_len = usize::from(frame[info.hdr_len + 12] >> 4) * 4;
                    if tcp_hdr_len >= 20 && info.hdr_len + tcp_hdr_len < frame.len() {
                        hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
                        hdr.hdr_len = (info.hdr_len + tcp_hdr_len) as u16;
                        hdr.gso_size = ext_mss.min(1200);
                        hdr.csum_start = info.hdr_len as u16;
                        hdr.csum_offset = TCP_CSUM_OFFSET as u16;
                        hdr.num_buffers = if rng.next_bool() { 0 } else { 1 };
                        hdr.flags = match rng.range(3) {
                            0 => VIRTIO_NET_HDR_F_NEEDS_CSUM,
                            1 => VIRTIO_NET_HDR_F_DATA_VALID,
                            _ => 0,
                        };
                    }
                }
            }
        }

        let is_tx = rng.next_bool();
        if let Ok(info) = validate_gso_tcpv4_hdr(&hdr, &frame, ext_mss, is_tx) {
            assert!(
                frame.len() <= MAX_GSO_TCPV4_PAYLOAD_LEN,
                "seed={seed:#x} case={case}"
            );
            assert!(
                ext_mss > 0 && info.gso_size > 0 && info.gso_size <= ext_mss,
                "seed={seed:#x} case={case}"
            );
            assert_eq!(
                info.total_hdr_len,
                info.ip_hdr_len + info.tcp_hdr_len,
                "seed={seed:#x} case={case}"
            );
            assert_eq!(
                usize::from(hdr.hdr_len),
                info.total_hdr_len,
                "seed={seed:#x} case={case}"
            );
            assert_eq!(
                info.total_hdr_len + info.tcp_payload_len,
                frame.len(),
                "seed={seed:#x} case={case}"
            );
            assert!(info.tcp_payload_len >= 1, "seed={seed:#x} case={case}");
            assert_eq!(
                info.tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST),
                0,
                "seed={seed:#x} case={case}"
            );
        }

        let orig = frame.clone();
        match validate_and_prepare_rx_gso_tcpv4(&hdr, &mut frame, ext_mss) {
            Ok(info) => {
                rx_ok += 1;
                if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
                    assert_eq!(
                        frame, orig,
                        "seed={seed:#x} case={case}: wire checksum touched w/o NEEDS_CSUM"
                    );
                } else {
                    let pos = info.ip_hdr_len + TCP_CSUM_OFFSET;
                    let seed_val = u16::from_be_bytes([orig[pos], orig[pos + 1]]);
                    let mut z = orig[info.ip_hdr_len..].to_vec();
                    z[TCP_CSUM_OFFSET] = 0;
                    z[TCP_CSUM_OFFSET + 1] = 0;
                    let expected = fold_checksum(ones_complement_sum(u32::from(seed_val), &z));
                    assert_eq!(
                        u16::from_be_bytes([frame[pos], frame[pos + 1]]),
                        expected,
                        "seed={seed:#x} case={case}"
                    );
                }
            }
            Err(_) => {
                rx_err += 1;
                assert_eq!(
                    frame, orig,
                    "seed={seed:#x} case={case}: buffer mutated on Rx GSO error"
                );
            }
        }

        let mut tx_frame = orig.clone();
        let req_mss = match rng.range(4) {
            0 => 0,
            1 => 536,
            2 => 1460,
            _ => rng.next_u16(),
        };
        match prepare_tx_gso_tcpv4(&mut tx_frame, req_mss, ext_mss) {
            Ok(tx_hdr) => {
                tx_ok += 1;
                assert!(
                    tx_frame.len() <= MAX_GSO_TCPV4_PAYLOAD_LEN,
                    "seed={seed:#x} case={case}"
                );
                assert_eq!(
                    tx_hdr.gso_size,
                    req_mss.min(ext_mss),
                    "seed={seed:#x} case={case}"
                );
                assert!(
                    validate_gso_tcpv4_hdr(&tx_hdr, &tx_frame, ext_mss, true).is_ok(),
                    "seed={seed:#x} case={case}"
                );
            }
            Err(_) => {
                tx_err += 1;
                assert_eq!(
                    tx_frame, orig,
                    "seed={seed:#x} case={case}: buffer mutated on Tx GSO error"
                );
            }
        }
    }
    assert!(
        rx_ok > 500 && rx_err > 1_000 && tx_ok > 500 && tx_err > 1_000,
        "seed={seed:#x}"
    );
}

#[test]
fn prop_net_device_receive_fuzz_20k() {
    let seed = test_seed(0x4E45_5434_3000_0005);
    let mut rng = Rng::new(seed);
    const EXT_MTU: u16 = 1500;
    const EXT_MSS: u16 = 1200;
    const CAP: usize = 64;

    let mut dev = NetDevice::try_new(PropTransport::new(CAP, CAP), EXT_MTU, EXT_MSS).unwrap();
    dev.fill_rx().unwrap();

    let total_frames = 20_000usize;
    let mut accepted = 0usize;
    let mut accepted_gso = 0usize;

    for case in 0..total_frames {
        // Craft matching valid GSO / non-GSO / drop-triggering headers so no branch is vacuous.
        let (hdr, frame) = match case % 10 {
            0 => {
                // Valid Rx GSO super-segment (NEEDS_CSUM / DATA_VALID / plain)
                let pay_len = 1 + rng.range(8000);
                let pay = vec![0x55u8; pay_len];
                let flags_mode = rng.range(3);
                let seed_csum = flags_mode == 0;
                let f =
                    build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK | TCP_FLAG_PSH, &pay, 0, seed_csum);
                let h = VirtioNetHdr {
                    flags: match flags_mode {
                        0 => VIRTIO_NET_HDR_F_NEEDS_CSUM,
                        1 => VIRTIO_NET_HDR_F_DATA_VALID,
                        _ => 0,
                    },
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                    hdr_len: 40,
                    gso_size: EXT_MSS,
                    csum_start: if flags_mode == 0 { 20 } else { 0 },
                    csum_offset: if flags_mode == 0 {
                        TCP_CSUM_OFFSET as u16
                    } else {
                        0
                    },
                    num_buffers: 1,
                };
                (h, f)
            }
            1 => {
                // Valid non-GSO IPv4/TCP frame <= ext_mtu (mix of SYN clamping and normal data)
                let opts: &[u8] = if rng.next_bool() {
                    &[2, 4, 0x05, 0xB4]
                } else {
                    &[]
                };
                let tcp_flags = if opts.is_empty() {
                    TCP_FLAG_ACK
                } else {
                    TCP_FLAG_SYN
                };
                let f = build_ipv4_tcp_frame(&[], opts, tcp_flags, &[0x11u8; 64], 0, false);
                (VirtioNetHdr::plain(), f)
            }
            2 => {
                // Non-GSO NEEDS_CSUM with odd csum_offset -> rx_dropped_bad_csum
                let f = build_ipv4_udp_frame(&[0u8; 32], false);
                let h = VirtioNetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    gso_type: VIRTIO_NET_HDR_GSO_NONE,
                    hdr_len: 0,
                    gso_size: 0,
                    csum_start: 20,
                    csum_offset: 7, // odd
                    num_buffers: 0,
                };
                (h, f)
            }
            3 => {
                // Malformed non-GSO IPv6 frame -> rx_dropped_malformed
                let mut f = vec![0u8; 60];
                f[0] = 0x60;
                (VirtioNetHdr::plain(), f)
            }
            4 => {
                // Bad Rx GSO (gso_size = EXT_MSS + 1) -> rx_dropped_bad_gso
                let f = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK, &[0x22u8; 2000], 0, true);
                let h = VirtioNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, TCP_CSUM_OFFSET as u16);
                (h, f)
            }
            _ => generate_untrusted_frame(&mut rng),
        };
        dev.transport_mut().rx_q.push_back((hdr, frame));

        if let Some((rx_tok, _tx_tok)) = dev.receive(Instant::from_millis(0)) {
            accepted += 1;
            let meta = rx_tok.rx_meta();
            if meta.header.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                accepted_gso += 1;
                assert!(
                    meta.payload_len <= NET_MAX_PAYLOAD_LEN,
                    "seed={seed:#x} case={case}"
                );
                assert!(
                    meta.header.gso_size >= 1 && meta.header.gso_size <= EXT_MSS,
                    "seed={seed:#x} case={case}"
                );
            } else {
                assert_eq!(
                    meta.header.gso_type, VIRTIO_NET_HDR_GSO_NONE,
                    "seed={seed:#x} case={case}"
                );
                assert!(
                    meta.payload_len <= usize::from(EXT_MTU),
                    "seed={seed:#x} case={case}: non-GSO > ext_mtu accepted: len={}",
                    meta.payload_len
                );
            }
            // Drop both tokens unconsumed to verify drop-safety (zero slot leaks).
        }
        dev.transport().assert_no_leaks();
    }

    let s = dev.stats();
    let accounted = s.rx_packets
        + s.rx_dropped_empty
        + s.rx_dropped_oversized
        + s.rx_dropped_bad_hdr
        + s.rx_dropped_malformed
        + s.rx_dropped_bad_csum
        + s.rx_dropped_bad_gso
        + s.rx_dropped_gso_unsupported;
    assert_eq!(
        accounted, total_frames as u64,
        "seed={seed:#x}: every polled frame must produce exactly one accounting event"
    );
    assert_eq!(s.rx_packets, accepted as u64, "seed={seed:#x}");
    assert_eq!(s.rx_gso_segments, accepted_gso as u64, "seed={seed:#x}");
    assert!(accepted >= 3_500, "seed={seed:#x}: accepted={accepted}");
    assert!(
        accepted_gso >= 1_500,
        "seed={seed:#x}: accepted_gso={accepted_gso}"
    );
    assert!(
        s.rx_dropped_empty >= 100,
        "seed={seed:#x}: empty={}",
        s.rx_dropped_empty
    );
    assert!(
        s.rx_dropped_oversized >= 50,
        "seed={seed:#x}: oversized={}",
        s.rx_dropped_oversized
    );
    assert!(
        s.rx_dropped_bad_hdr >= 1_000,
        "seed={seed:#x}: bad_hdr={}",
        s.rx_dropped_bad_hdr
    );
    assert!(
        s.rx_dropped_malformed >= 1_500,
        "seed={seed:#x}: malformed={}",
        s.rx_dropped_malformed
    );
    assert!(
        s.rx_dropped_bad_csum >= 1_500,
        "seed={seed:#x}: bad_csum={}",
        s.rx_dropped_bad_csum
    );
    assert!(
        s.rx_dropped_bad_gso >= 1_500,
        "seed={seed:#x}: bad_gso={}",
        s.rx_dropped_bad_gso
    );
    assert!(
        s.rx_mss_clamped >= 500,
        "seed={seed:#x}: mss_clamped={}",
        s.rx_mss_clamped
    );
    assert_eq!(s.rx_transport_errors, 0, "seed={seed:#x}");
    assert_eq!(s.rx_repost_errors, 0, "seed={seed:#x}");
    dev.transport().assert_no_leaks();
}

// ---------------------------------------------------------------------------
// Regression tests for P1/P2 findings (64 KiB reject, opt_len==1) & NET02 follow-ups
// ---------------------------------------------------------------------------

#[test]
fn prepare_tx_gso_tcpv4_rejects_oversize_consistent_total_len_without_mutating() {
    for total_len in (NET_MAX_PAYLOAD_LEN + 1)..=(u16::MAX as usize) {
        let pay_len = total_len - 40;
        let pay = vec![0x33u8; pay_len];
        let mut frame = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK | TCP_FLAG_PSH, &pay, 0, false);
        assert_eq!(frame.len(), total_len);
        let orig = frame.clone();
        assert_eq!(
            prepare_tx_gso_tcpv4(&mut frame, 1200, 1200),
            Err(GsoError::PacketTooLarge {
                len: total_len,
                max: MAX_GSO_TCPV4_PAYLOAD_LEN
            })
        );
        assert_eq!(frame, orig, "oversize len={total_len} mutated buffer");
    }
}

#[test]
fn clamp_tcp_mss_opt_len_1_does_not_fall_through_to_mss() {
    // Unknown option (kind=30, opt_len=1) immediately followed by MSS=2000 (kind=2, len=4).
    // RFC 793 requires halting on opt_len < 2 rather than advancing by 1 into the MSS bytes.
    let tcp_opts = [30, 1, 2, 4, 0x07, 0xD0, 0, 0];
    let mut frame = build_ipv4_tcp_frame(&[], &tcp_opts, TCP_FLAG_SYN, &[], 0, false);
    let orig = frame.clone();
    assert_eq!(clamp_tcp_mss_ipv4(&mut frame, 1200), Ok(false));
    assert_eq!(frame, orig);
}

#[test]
fn net02_followup_gso_size_below_ext_mss_peer_536() {
    let payload = vec![0x42u8; 4096];
    let mut frame = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK | TCP_FLAG_PSH, &payload, 0, false);
    let hdr = prepare_tx_gso_tcpv4(&mut frame, 536, 1200).unwrap();
    assert_eq!(hdr.gso_size, 536);
    let info = validate_gso_tcpv4_hdr(&hdr, &frame, 1200, true).unwrap();
    assert_eq!(info.gso_size, 536);
    assert_eq!(info.total_hdr_len, 40);
}

#[test]
fn net02_followup_gso_with_tcp_timestamps_options_hdr_len_52() {
    let tcp_opts = [1, 1, 8, 10, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let ext_mss = 1200u16;
    let eff_mss = ext_mss - 12;
    let payload = vec![0x5Au8; 6000];

    let mut tx_frame = build_ipv4_tcp_frame(
        &[],
        &tcp_opts,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        &payload,
        0,
        false,
    );
    let tx_hdr = prepare_tx_gso_tcpv4(&mut tx_frame, eff_mss, ext_mss).unwrap();
    assert_eq!(tx_hdr.hdr_len, 52);
    assert_eq!(tx_hdr.gso_size, eff_mss);
    let info = validate_gso_tcpv4_hdr(&tx_hdr, &tx_frame, ext_mss, true).unwrap();
    assert_eq!(info.ip_hdr_len, 20);
    assert_eq!(info.tcp_hdr_len, 32);
    assert_eq!(info.total_hdr_len, 52);
    assert_eq!(info.gso_size, eff_mss);

    let mut rx_frame = tx_frame.clone();
    let rx_info = validate_and_prepare_rx_gso_tcpv4(&tx_hdr, &mut rx_frame, ext_mss).unwrap();
    assert_eq!(rx_info.total_hdr_len, 52);
    assert!(verify_l4_checksum(&rx_frame));
}

#[test]
fn net02_followup_rx_gso_with_tcp_options_wrong_hdr_len_40() {
    let tcp_opts = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let payload = vec![0x77u8; 3000];
    let mut frame = build_ipv4_tcp_frame(
        &[],
        &tcp_opts,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        &payload,
        0,
        true,
    );
    let orig = frame.clone();
    let bad_hdr = VirtioNetHdr::tcpv4_gso(40, 1188, 20, TCP_CSUM_OFFSET as u16);
    assert_eq!(
        validate_and_prepare_rx_gso_tcpv4(&bad_hdr, &mut frame, 1200),
        Err(GsoError::InvalidHeaderLen {
            hdr_len: 40,
            expected: 52
        })
    );
    assert_eq!(frame, orig);
}

#[test]
fn net02_followup_device_ext_mss_wiring_rx_and_tx() {
    const EXT_MTU: u16 = 1500;
    const EXT_MSS: u16 = 1200;
    let mut dev = NetDevice::try_new(PropTransport::new(16, 16), EXT_MTU, EXT_MSS).unwrap();
    dev.fill_rx().unwrap();

    let payload = vec![0xABu8; 4096];
    let rx_frame = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK | TCP_FLAG_PSH, &payload, 0, true);
    let bad_rx_hdr = VirtioNetHdr::tcpv4_gso(40, EXT_MSS + 1, 20, TCP_CSUM_OFFSET as u16);
    dev.transport_mut().rx_q.push_back((bad_rx_hdr, rx_frame));
    assert!(dev.receive(Instant::from_millis(0)).is_none());
    assert_eq!(dev.stats().rx_dropped_bad_gso, 1);
    assert_eq!(dev.stats().rx_packets, 0);

    let tx_frame = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK | TCP_FLAG_PSH, &payload, 0, false);
    let mut tok = dev.transmit(Instant::from_millis(0)).unwrap();
    let mut meta = PacketMeta::default();
    meta.segmentation_offload_size = NonZeroU16::new(1460);
    tok.set_meta(meta);
    tok.consume(tx_frame.len(), |buf| buf.copy_from_slice(&tx_frame));

    assert_eq!(dev.stats().tx_packets, 1);
    assert_eq!(dev.stats().tx_gso_segments, 1);
    let (emitted_hdr, emitted_pkt) = dev.transport().tx_log[0].clone();
    assert_eq!(emitted_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(emitted_hdr.gso_size, EXT_MSS);
    assert_eq!(emitted_pkt.len(), tx_frame.len());
    dev.transport().assert_no_leaks();
}

#[test]
fn net02_followup_validate_gso_l4_len_lt_20_guard_ihl7_total40() {
    let mut frame = vec![0u8; 40];
    frame[0] = (4u8 << 4) | 7;
    frame[2..4].copy_from_slice(&40u16.to_be_bytes());
    frame[9] = IP_PROTO_TCP;
    frame[12..16].copy_from_slice(&SRC_IP);
    frame[16..20].copy_from_slice(&DST_IP);
    let ip_csum = ipv4_header_checksum(&frame[..28]).unwrap();
    frame[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let hdr = VirtioNetHdr::tcpv4_gso(40, 1200, 20, TCP_CSUM_OFFSET as u16);
    for is_tx in [false, true] {
        assert_eq!(
            validate_gso_tcpv4_hdr(&hdr, &frame, 1200, is_tx),
            Err(GsoError::TruncatedTcpHeader { len: 12 })
        );
    }
    let rx_plain = VirtioNetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: 1200,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 0,
    };
    assert_eq!(
        validate_gso_tcpv4_hdr(&rx_plain, &frame, 1200, false),
        Err(GsoError::TruncatedTcpHeader { len: 12 })
    );
}

#[test]
fn net02_followup_fill_tcp_checksum_fragmented_and_20b_boundary() {
    let mut frag = vec![0u8; 32];
    frag[0] = 0x45;
    frag[2..4].copy_from_slice(&32u16.to_be_bytes());
    frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1
    frag[9] = IP_PROTO_TCP;
    frag[12..16].copy_from_slice(&SRC_IP);
    frag[16..20].copy_from_slice(&DST_IP);
    let frag_orig = frag.clone();
    assert_eq!(fill_tcp_checksum_ipv4(&mut frag), Ok(()));
    assert_eq!(frag, frag_orig);

    let mut exact = build_ipv4_tcp_frame(&[], &[], TCP_FLAG_ACK, &[], 0, false);
    assert_eq!(exact.len(), 40);
    assert_eq!(tcp_payload_len(&exact), Some(0));
    exact[20 + TCP_CSUM_OFFSET] = 0xDE;
    exact[20 + TCP_CSUM_OFFSET + 1] = 0xAD;
    assert_eq!(fill_tcp_checksum_ipv4(&mut exact), Ok(()));
    assert!(verify_l4_checksum(&exact));

    let mut short = vec![0u8; 39];
    short[0] = 0x45;
    short[2..4].copy_from_slice(&39u16.to_be_bytes());
    short[9] = IP_PROTO_TCP;
    short[12..16].copy_from_slice(&SRC_IP);
    short[16..20].copy_from_slice(&DST_IP);
    short[36..38].copy_from_slice(&[0xBE, 0xEF]);
    let short_orig = short.clone();
    assert_eq!(
        fill_tcp_checksum_ipv4(&mut short),
        Err(PacketError::TooShort { len: 19 })
    );
    assert_eq!(short, short_orig);
}

#[test]
fn net02_followup_tx_token_drops_malformed_truncated_tcp() {
    let mut dev = NetDevice::try_new(PropTransport::new(16, 16), 1500, 1200).unwrap();
    let mut bad = vec![0u8; 32];
    bad[0] = 0x45;
    bad[2..4].copy_from_slice(&32u16.to_be_bytes());
    bad[9] = IP_PROTO_TCP;
    bad[12..16].copy_from_slice(&SRC_IP);
    bad[16..20].copy_from_slice(&DST_IP);

    let tok = dev.transmit(Instant::from_millis(0)).unwrap();
    tok.consume(bad.len(), |buf| buf.copy_from_slice(&bad));

    assert_eq!(dev.stats().tx_packets, 0);
    assert_eq!(dev.stats().tx_dropped_malformed, 1);
    assert!(dev.transport().tx_log.is_empty());
    dev.transport().assert_no_leaks();
}
