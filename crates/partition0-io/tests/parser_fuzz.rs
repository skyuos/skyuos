//! Deterministic zero-dependency fuzz and property tests for Partition 0's
//! `virtio_net_hdr` / IPv4 / TCP / MSS parser and `DeviceSplitRing` descriptor
//! validator (`IO40`, design §4.3 & §7.1).

use frame_api::{FrameError, UntypedSliceOps};
use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
use hv_abi::{
    EV_VIRTIO_NET, VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
    VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET, VRING_DESC_SIZE,
    VRING_QUEUE_SIZE, VRING_RING_MASK, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET,
    VRING_USED_RING_OFFSET,
};
use partition0_io::{
    need_event, rfc1624_update_u16, validate_and_clamp_frame, validate_and_clamp_packet,
    ChainError, DescriptorChain, DeviceRingError, DeviceSplitRing, EventInjector, NetDirection,
    NetDropReason, RawDesc, RxDeliverResult, TxPollResult, ValidatedNetFrame, VirtioNetBackend,
    VirtioNetHdr, IPV4_FRAG_MASK, IPV4_MIN_HDR_LEN, IP_PROTO_TCP, MAX_NET_FRAME_LEN,
    NET_MAX_PACKET_SIZE, TCP_CSUM_OFFSET, TCP_FLAG_SYN, TCP_MIN_HDR_LEN, TCP_OPT_EOL, TCP_OPT_MSS,
    TCP_OPT_MSS_LEN, TCP_OPT_NOP, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_KNOWN_MASK,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_LEN, VRING_DESC_F_ALLOWED, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
};

const IP_PROTO_UDP: u8 = 17;
const UDP_MIN_HDR_LEN: usize = 8;
const UDP_CSUM_OFFSET: u16 = 6;

/// Simple deterministic xorshift64* PRNG (zero external dependencies).
#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    fn next_range(&mut self, max_exclusive: usize) -> usize {
        assert!(max_exclusive > 0);
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }
}

struct NoopInjector;

impl EventInjector for NoopInjector {
    fn inject_event(&mut self, _target_partition: u16, _event_mask: u32) -> Result<(), FrameError> {
        Ok(())
    }
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn eq_ones_complement(a: u16, b: u16) -> bool {
    a == b || (a == 0x0000 && b == 0xFFFF) || (a == 0xFFFF && b == 0x0000)
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], 0]));
    }
    !fold_ones_complement(sum)
}

fn compute_tcp_ipv4_checksum(payload: &[u8], ip_hdr_len: usize) -> u16 {
    let tcp_len = payload.len() - ip_hdr_len;
    let mut sum = 0u32;
    // IPv4 pseudo-header: src (12..16), dst (16..20), zero+proto (6), tcp_len.
    for chunk in payload[12..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    sum += u32::from(IP_PROTO_TCP);
    sum += tcp_len as u32;

    let tcp = &payload[ip_hdr_len..];
    let mut i = 0;
    while i + 1 < tcp.len() {
        if i != usize::from(TCP_CSUM_OFFSET) {
            sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
        }
        i += 2;
    }
    if i < tcp.len() {
        sum += u32::from(u16::from_be_bytes([tcp[i], 0]));
    }
    !fold_ones_complement(sum)
}

fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; VRING_DESC_SIZE] {
    let a = addr.to_le_bytes();
    let l = len.to_le_bytes();
    let f = flags.to_le_bytes();
    let n = next.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1], n[0],
        n[1],
    ]
}

fn write_desc(arena: &MockArenaView, ring_base: usize, idx: u16, raw: [u8; VRING_DESC_SIZE]) {
    let off = ring_base + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
    arena.write_bytes(off, &raw).unwrap();
}

fn push_avail(arena: &MockArenaView, ring_base: usize, avail_idx: &mut u16, head: u16) {
    let slot = usize::from(*avail_idx & VRING_RING_MASK);
    arena
        .store_u16_release(ring_base + VRING_AVAIL_RING_OFFSET + slot * 2, head)
        .unwrap();
    arena.fence_seq_cst();
    *avail_idx = avail_idx.wrapping_add(1);
    arena
        .store_u16_release(ring_base + VRING_AVAIL_IDX_OFFSET, *avail_idx)
        .unwrap();
}

fn pop_used(arena: &MockArenaView, ring_base: usize, last_used: &mut u16) -> Option<(u32, u32)> {
    let used_idx = arena
        .load_u16_acquire(ring_base + VRING_USED_IDX_OFFSET)
        .unwrap();
    if used_idx == *last_used {
        return None;
    }
    let slot = usize::from(*last_used & VRING_RING_MASK);
    let off = ring_base + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
    let id = arena.load_u32_acquire(off).unwrap();
    let len = arena.load_u32_acquire(off + 4).unwrap();
    *last_used = last_used.wrapping_add(1);
    Some((id, len))
}

fn assert_design_7_1_invariants(
    dir: NetDirection,
    ext_mss: u16,
    hdr: VirtioNetHdr,
    orig_payload: &[u8],
    clamped_payload: &[u8],
    info: ValidatedNetFrame,
) {
    assert!(ext_mss > 0);
    assert_eq!(info.hdr, hdr);
    assert_eq!(info.payload_len, orig_payload.len());
    assert_eq!(orig_payload.len(), clamped_payload.len());
    assert!(info.payload_len <= NET_MAX_PACKET_SIZE);

    assert_eq!(hdr.flags & !VIRTIO_NET_HDR_F_KNOWN_MASK, 0);
    match dir {
        NetDirection::Tx => assert_eq!(hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID, 0),
        NetDirection::Rx => {
            assert_ne!(
                hdr.flags & VIRTIO_NET_HDR_F_KNOWN_MASK,
                VIRTIO_NET_HDR_F_KNOWN_MASK
            );
        }
    }
    assert!(hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE || hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4);

    assert!(orig_payload.len() >= IPV4_MIN_HDR_LEN);
    assert_eq!(orig_payload[0] >> 4, 4);
    let ip_hdr_len = usize::from(orig_payload[0] & 0x0F) * 4;
    assert_eq!(info.ip_hdr_len, ip_hdr_len);
    assert!(ip_hdr_len >= IPV4_MIN_HDR_LEN && ip_hdr_len <= orig_payload.len());
    let total_len = usize::from(u16::from_be_bytes([orig_payload[2], orig_payload[3]]));
    assert_eq!(total_len, orig_payload.len());

    let flags_frag = u16::from_be_bytes([orig_payload[6], orig_payload[7]]);
    let is_frag = (flags_frag & IPV4_FRAG_MASK) != 0;
    let proto = orig_payload[9];
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
        // Check 3: unfragmented IPv4 TCP matching buffer len.
        assert!(!is_frag);
        assert_eq!(proto, IP_PROTO_TCP);
        // Check 1: hdr_len == IHL*4 + data_offset*4.
        let tcp_len = info.tcp_hdr_len.expect("GSO_TCPV4 must have tcp_hdr_len");
        let data_off = usize::from(orig_payload[ip_hdr_len + 12] >> 4) * 4;
        assert_eq!(tcp_len, data_off);
        assert!(tcp_len >= TCP_MIN_HDR_LEN);
        assert_eq!(usize::from(hdr.hdr_len), ip_hdr_len + tcp_len);
        assert!(ip_hdr_len + tcp_len <= orig_payload.len());
        // Check 2: 0 < gso_size <= ext_mss.
        assert!(hdr.gso_size > 0 && hdr.gso_size <= ext_mss);
        // Check 4: NEEDS_CSUM on TX; csum_start == IHL*4 && csum_offset == 16.
        if dir == NetDirection::Tx {
            assert!(needs_csum);
        }
        if dir == NetDirection::Tx || needs_csum {
            assert_eq!(usize::from(hdr.csum_start), ip_hdr_len);
            assert_eq!(hdr.csum_offset, TCP_CSUM_OFFSET);
            assert!(
                usize::from(hdr.csum_start) + usize::from(hdr.csum_offset) + 2
                    <= orig_payload.len()
            );
        }
    } else {
        assert_eq!(hdr.gso_size, 0);
        if needs_csum {
            assert!(!is_frag);
            let end = usize::from(hdr.csum_start) + usize::from(hdr.csum_offset) + 2;
            assert!(end <= orig_payload.len());
            if proto == IP_PROTO_TCP {
                assert_eq!(usize::from(hdr.csum_start), ip_hdr_len);
                assert_eq!(hdr.csum_offset, TCP_CSUM_OFFSET);
            } else if proto == IP_PROTO_UDP {
                assert!(ip_hdr_len + UDP_MIN_HDR_LEN <= orig_payload.len());
                assert_eq!(usize::from(hdr.csum_start), ip_hdr_len);
                assert_eq!(hdr.csum_offset, UDP_CSUM_OFFSET);
            } else {
                assert!(usize::from(hdr.csum_start) >= ip_hdr_len);
            }
        }
    }

    // If TCP SYN/SYN-ACK, every valid MSS option must now be <= ext_mss, and
    // NEEDS_CSUM must leave the checksum field untouched.
    if let Some(tcp_len) = info.tcp_hdr_len {
        let orig_tcp = &orig_payload[ip_hdr_len..];
        let clamped_tcp = &clamped_payload[ip_hdr_len..];
        if (orig_tcp[13] & TCP_FLAG_SYN) != 0 {
            let mut pos = TCP_MIN_HDR_LEN;
            while pos < tcp_len {
                let kind = clamped_tcp[pos];
                if kind == TCP_OPT_EOL {
                    break;
                } else if kind == TCP_OPT_NOP {
                    pos += 1;
                } else {
                    let opt_len = usize::from(clamped_tcp[pos + 1]);
                    assert!(opt_len >= 2 && pos + opt_len <= tcp_len);
                    if kind == TCP_OPT_MSS {
                        assert_eq!(opt_len, usize::from(TCP_OPT_MSS_LEN));
                        let mss = u16::from_be_bytes([clamped_tcp[pos + 2], clamped_tcp[pos + 3]]);
                        assert!(mss <= ext_mss);
                    }
                    pos += opt_len;
                }
            }
            if needs_csum {
                let ci = usize::from(TCP_CSUM_OFFSET);
                assert_eq!(clamped_tcp[ci..ci + 2], orig_tcp[ci..ci + 2]);
            }
        }
    }
}

fn build_valid_tcp_packet(
    rng: &mut Rng,
    ip_hdr_len: usize,
    tcp_opts: &[u8],
    body_len: usize,
    syn: bool,
) -> Vec<u8> {
    assert!(ip_hdr_len >= IPV4_MIN_HDR_LEN && ip_hdr_len.is_multiple_of(4) && ip_hdr_len <= 60);
    let tcp_hdr_len = TCP_MIN_HDR_LEN + tcp_opts.len();
    assert!(tcp_hdr_len.is_multiple_of(4) && tcp_hdr_len <= 60);
    let total_len = ip_hdr_len + tcp_hdr_len + body_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = (4 << 4) | ((ip_hdr_len / 4) as u8);
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1, MF=0, offset=0
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    rng.fill_bytes(&mut pkt[12..20]); // random src/dst IP
    let tcp = &mut pkt[ip_hdr_len..];
    tcp[0..2].copy_from_slice(&rng.next_u16().to_be_bytes());
    tcp[2..4].copy_from_slice(&rng.next_u16().to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = if syn { TCP_FLAG_SYN | 0x10 } else { 0x10 };
    tcp[TCP_MIN_HDR_LEN..TCP_MIN_HDR_LEN + tcp_opts.len()].copy_from_slice(tcp_opts);
    rng.fill_bytes(&mut tcp[tcp_hdr_len..]);
    let csum = compute_tcp_ipv4_checksum(&pkt, ip_hdr_len);
    let ci = ip_hdr_len + usize::from(TCP_CSUM_OFFSET);
    pkt[ci..ci + 2].copy_from_slice(&csum.to_be_bytes());
    pkt
}

#[test]
fn fuzz_virtio_net_hdr_decode_encode() {
    let mut rng = Rng::new(0x1040_0001_CAFE_BABE);
    for _ in 0..5_000 {
        let mut raw = [0u8; VIRTIO_NET_HDR_LEN];
        rng.fill_bytes(&mut raw);
        let decoded = VirtioNetHdr::decode(&raw);
        assert_eq!(decoded.encode(), raw);
        assert_eq!(VirtioNetHdr::decode(&decoded.encode()), decoded);
    }
}

#[test]
fn fuzz_rfc1624_against_full_checksum() {
    let mut rng = Rng::new(0x1040_0002_DEAD_BEEF);
    for _ in 0..10_000 {
        let word_count = 2 + rng.next_range(30);
        let mut buf = vec![0u8; word_count * 2];
        rng.fill_bytes(&mut buf);
        let old_csum = ones_complement_checksum(&buf);
        let idx = rng.next_range(word_count);
        let old_word = u16::from_be_bytes([buf[idx * 2], buf[idx * 2 + 1]]);
        let new_word = rng.next_u16();
        buf[idx * 2..idx * 2 + 2].copy_from_slice(&new_word.to_be_bytes());
        let expected_csum = ones_complement_checksum(&buf);
        let actual_csum = rfc1624_update_u16(old_csum, old_word, new_word);
        assert!(
            eq_ones_complement(actual_csum, expected_csum),
            "RFC 1624 mismatch: old_csum={old_csum:#x} old={old_word:#x} new={new_word:#x} actual={actual_csum:#x} expected={expected_csum:#x}"
        );
    }
}

#[test]
fn fuzz_validate_and_clamp_frame_and_packet() {
    let mut rng = Rng::new(0x1040_0003_FACE_FEED);
    let mut accepted = 0usize;
    let mut clamped_checked = 0usize;

    // 1. Completely arbitrary frames across lengths 0..=160.
    for _ in 0..8_000 {
        let dir = if (rng.next_u8() & 1) == 0 {
            NetDirection::Tx
        } else {
            NetDirection::Rx
        };
        let ext_mss = if rng.next_range(20) == 0 {
            0
        } else {
            1 + (rng.next_u16() % 1600)
        };
        let len = rng.next_range(161);
        let mut frame = vec![0u8; len];
        rng.fill_bytes(&mut frame);
        let orig = frame.clone();

        let res = validate_and_clamp_frame(dir, ext_mss, &mut frame);
        if len < VIRTIO_NET_HDR_LEN {
            assert_eq!(res, Err(NetDropReason::FrameTooShort));
        } else if let Ok(info) = res {
            let hdr_bytes: [u8; VIRTIO_NET_HDR_LEN] =
                orig[..VIRTIO_NET_HDR_LEN].try_into().unwrap();
            assert_design_7_1_invariants(
                dir,
                ext_mss,
                VirtioNetHdr::decode(&hdr_bytes),
                &orig[VIRTIO_NET_HDR_LEN..],
                &frame[VIRTIO_NET_HDR_LEN..],
                info,
            );
            accepted += 1;
        }
    }

    // 2. Structured mutations of valid IPv4/TCP/GSO/SYN frames.
    for _ in 0..12_000 {
        let dir = if (rng.next_u8() & 1) == 0 {
            NetDirection::Tx
        } else {
            NetDirection::Rx
        };
        let ext_mss = 536 + (rng.next_u16() % 1000);
        let ip_hdr_len = 20 + rng.next_range(4) * 4;
        let syn = (rng.next_u8() & 1) == 0;
        let opt_variant = rng.next_range(7);
        let oversz_mss = ext_mss.saturating_add(1 + rng.next_u16() % 1000);
        let [mss_hi, mss_lo] = oversz_mss.to_be_bytes();
        let opts: Vec<u8> = match opt_variant {
            0 => vec![],
            1 => vec![TCP_OPT_MSS, TCP_OPT_MSS_LEN, mss_hi, mss_lo], // even aligned
            2 => vec![
                TCP_OPT_NOP,
                TCP_OPT_MSS,
                TCP_OPT_MSS_LEN,
                mss_hi,
                mss_lo,
                TCP_OPT_EOL,
                0,
                0,
            ], // odd aligned
            3 => vec![
                TCP_OPT_MSS,
                TCP_OPT_MSS_LEN,
                mss_hi,
                mss_lo,
                TCP_OPT_NOP,
                TCP_OPT_MSS,
                TCP_OPT_MSS_LEN,
                mss_hi,
                mss_lo,
                TCP_OPT_EOL,
                0,
                0,
            ], // multiple MSS options (even + odd)
            4 => vec![TCP_OPT_NOP, 0x05, 0x00, 0x00],                // opt_len == 0
            5 => vec![TCP_OPT_MSS, 0x03, 0x05, 0xB4],                // truncated MSS
            _ => vec![TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_MSS], // truncated at hdr end
        };
        let body_len = rng.next_range(64);
        let mut payload = build_valid_tcp_packet(&mut rng, ip_hdr_len, &opts, body_len, syn);
        let tcp_hdr_len = TCP_MIN_HDR_LEN + opts.len();
        let is_gso = (rng.next_u8() & 1) == 0;

        let mut hdr = if is_gso {
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: (ip_hdr_len + tcp_hdr_len) as u16,
                gso_size: 1 + (rng.next_u16() % ext_mss),
                csum_start: ip_hdr_len as u16,
                csum_offset: TCP_CSUM_OFFSET,
                num_buffers: rng.next_u16(),
            }
        } else {
            VirtioNetHdr {
                flags: if (rng.next_u8() & 1) == 0 {
                    0
                } else {
                    VIRTIO_NET_HDR_F_NEEDS_CSUM
                },
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: (ip_hdr_len + tcp_hdr_len) as u16,
                gso_size: 0,
                csum_start: ip_hdr_len as u16,
                csum_offset: TCP_CSUM_OFFSET,
                num_buffers: rng.next_u16(),
            }
        };

        // Apply 0..=2 targeted mutations.
        let mutations = rng.next_range(3);
        let mut mutated = false;
        for _ in 0..mutations {
            mutated = true;
            match rng.next_range(12) {
                0 => hdr.hdr_len = hdr.hdr_len.wrapping_add(rng.next_u16()),
                1 => hdr.gso_size = rng.next_u16(),
                2 => hdr.csum_start = rng.next_u16(),
                3 => hdr.csum_offset = rng.next_u16(),
                4 => hdr.flags = rng.next_u8(),
                5 => hdr.gso_type = rng.next_u8(),
                6 => {
                    // Mutate IPv4 flags/fragment offset (MF or non-zero offset).
                    let frag = rng.next_u16();
                    payload[6..8].copy_from_slice(&frag.to_be_bytes());
                }
                7 => {
                    // Mutate IPv4 total_len.
                    let tlen = rng.next_u16();
                    payload[2..4].copy_from_slice(&tlen.to_be_bytes());
                }
                8 => {
                    // Mutate IPv4 version / IHL.
                    payload[0] = rng.next_u8();
                }
                9 => {
                    // Mutate IPv4 proto.
                    payload[9] = rng.next_u8();
                }
                10 => {
                    // Mutate TCP data_offset.
                    payload[ip_hdr_len + 12] = rng.next_u8();
                }
                _ => {
                    // Mutate an option byte if present.
                    if !opts.is_empty() {
                        let oi = ip_hdr_len + TCP_MIN_HDR_LEN + rng.next_range(opts.len());
                        payload[oi] = rng.next_u8();
                    }
                }
            }
        }

        let orig = payload.clone();
        if let Ok(info) = validate_and_clamp_packet(dir, ext_mss, hdr, &mut payload) {
            assert_design_7_1_invariants(dir, ext_mss, hdr, &orig, &payload, info);
            accepted += 1;

            // On unmutated valid packets with !NEEDS_CSUM, verify RFC 1624 kept
            // the full TCP/IPv4 checksum valid after clamping MSS.
            if !mutated && info.mss_clamped && (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
                let ci = ip_hdr_len + usize::from(TCP_CSUM_OFFSET);
                let actual = u16::from_be_bytes([payload[ci], payload[ci + 1]]);
                let recomputed = compute_tcp_ipv4_checksum(&payload, ip_hdr_len);
                assert!(
                    eq_ones_complement(actual, recomputed),
                    "clamped TCP checksum mismatch: actual={actual:#x} recomputed={recomputed:#x} opt_variant={opt_variant} body_len={body_len}"
                );
                clamped_checked += 1;
            }
        }
    }

    assert!(
        accepted > 500,
        "expected many valid mutated frames to pass, got {accepted}"
    );
    assert!(
        clamped_checked > 100,
        "expected many clamped TCP checksums to be verified, got {clamped_checked}"
    );
}

#[test]
fn fuzz_fragmented_ipv4_and_targeted_edge_cases() {
    let ext_mss = 1200u16;
    let mut rng = Rng::new(0x1040_0004_0BAD_F00D);

    // Exhaustive fragment bits sweep on GSO_TCPV4 and GSO_NONE+NEEDS_CSUM.
    for frag_val in [
        0x2000u16, // MF=1, off=0
        0x0001u16, // MF=0, off=1
        0x00B9u16, // MF=0, off=185
        0x20B9u16, // MF=1, off=185
        0x3FFFu16, // MF=1, max off
        0x6000u16, // DF=1, MF=1
    ] {
        let mut pkt = build_valid_tcp_packet(&mut rng, 20, &[], 32, false);
        pkt[6..8].copy_from_slice(&frag_val.to_be_bytes());
        let gso_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, gso_hdr, &mut pkt.clone()),
            Err(NetDropReason::FragmentedIpv4)
        );
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Rx, ext_mss, gso_hdr, &mut pkt.clone()),
            Err(NetDropReason::FragmentedIpv4)
        );
        let csum_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, csum_hdr, &mut pkt.clone()),
            Err(NetDropReason::FragmentedIpv4)
        );
    }

    // Targeted gso_size boundaries.
    for (bad_gso_size, exp) in [
        (0u16, Err(NetDropReason::InvalidGsoSize)),
        (ext_mss + 1, Err(NetDropReason::InvalidGsoSize)),
        (u16::MAX, Err(NetDropReason::InvalidGsoSize)),
    ] {
        let mut pkt = build_valid_tcp_packet(&mut rng, 20, &[], 32, false);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: bad_gso_size,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut pkt),
            exp
        );
    }

    // Targeted hdr_len and checksum offset overflow edge cases.
    let base_pkt = build_valid_tcp_packet(&mut rng, 20, &[], 32, false);
    for bad_hdr_len in [0u16, 39, 41, u16::MAX] {
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: bad_hdr_len,
            gso_size: 512,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut base_pkt.clone()),
            Err(NetDropReason::BadHeaderLength)
        );
    }
    for (cs, co) in [
        (19u16, TCP_CSUM_OFFSET),
        (21, TCP_CSUM_OFFSET),
        (20, 15),
        (20, 17),
        (u16::MAX, u16::MAX),
    ] {
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 512,
            csum_start: cs,
            csum_offset: co,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut base_pkt.clone()),
            Err(NetDropReason::InvalidChecksumOffset)
        );
    }

    // Targeted malformed TCP option lengths on SYN and SYN-ACK.
    for opt_len in [0u8, 1, 2, 3, 5, 255] {
        let opts = [TCP_OPT_MSS, opt_len, 0x05, 0xB4];
        let mut pkt = build_valid_tcp_packet(&mut rng, 20, &opts, 0, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 44,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut pkt),
            Err(NetDropReason::MalformedTcpOption),
            "expected MalformedTcpOption for opt_len={opt_len}"
        );
    }

    // TX GSO_TCPV4 with flags = 0 must be rejected with MissingNeedsCsum.
    {
        let mut pkt = build_valid_tcp_packet(&mut rng, 20, &[], 32, false);
        let hdr = VirtioNetHdr {
            flags: 0,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 512,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut pkt),
            Err(NetDropReason::MissingNeedsCsum)
        );
    }

    // Exact off-by-1 checksum field end: csum_start + csum_offset + 2 == len + 1.
    {
        let mut pkt = build_valid_tcp_packet(&mut rng, 20, &[], 0, false);
        pkt[9] = 253; // experimental proto to hit generic bounds check
        let len = pkt.len();
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: (len - 20 - 1) as u16,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, ext_mss, hdr, &mut pkt),
            Err(NetDropReason::InvalidChecksumOffset)
        );
    }

    // Oversized frame > MAX_NET_FRAME_LEN rejected cleanly.
    let mut huge = vec![0u8; MAX_NET_FRAME_LEN + 1];
    assert_eq!(
        validate_and_clamp_frame(NetDirection::Tx, ext_mss, &mut huge),
        Err(NetDropReason::FrameTooLarge)
    );
}

#[test]
fn fuzz_device_split_ring_malformed_chains_and_no_leaks() {
    let mut rng = Rng::new(0x1040_0005_5151_A0A0);
    let arena = MockArenaView::new();
    // Use RX_RING/RX_DATA because RX_DATA does not end at STATIC_DMA_ARENA_SIZE,
    // ensuring "past data region end" is strictly distinguished from arena end.
    let ring_region = VIRTIO_NET_RX_RING;
    let data_region = VIRTIO_NET_RX_DATA;
    let mut ring =
        DeviceSplitRing::from_regions(1, EV_VIRTIO_NET, ring_region, data_region).unwrap();
    let mut avail_idx = 0u16;
    let mut last_used = 0u16;
    let mut chain = DescriptorChain::new();
    let mut expected_drops = 0u64;
    let mut completed_valid = 0usize;
    let mut alias_rejections = 0usize;

    // Explicit boundary need_event triples (including wraparound).
    for (n, o, e, exp) in [
        (0u16, 0u16, 0u16, false),
        (5, 5, 5, false),
        (6, 5, 5, true),
        (6, 5, 6, false),
        (10, 5, 9, true),
        (10, 5, 10, false),
        (1, 0xFFFF, 0xFFFF, true),
        (1, 0xFFFF, 0x0000, true),
        (1, 0xFFFF, 0x0001, false),
        (0x0000, 0xFFFF, 0xFFFF, true),
        (0x0000, 0xFFFF, 0x0000, false),
    ] {
        assert_eq!(
            need_event(n, o, e),
            exp,
            "need_event({n}, {o}, {e}) expected {exp}"
        );
    }

    // Track up to 4 simultaneously in-flight chains so we exercise aliasing
    // against real live descriptors instead of always testing an empty ring.
    // Partition descriptor table into 4 disjoint 4-slot buckets (0..16) for
    // live chains, and use indices 16..256 for malformed/random chains.
    let mut live_heads: Vec<(u16, Vec<u16>)> = Vec::new();
    let mut next_bucket = 0usize;

    for i in 0..5_000 {
        // Test need_event wrap-around property continuously.
        let n = rng.next_u16();
        let o = rng.next_u16();
        let e = rng.next_u16();
        assert_eq!(need_event(n, o, e), e.wrapping_sub(o) < n.wrapping_sub(o));

        let kind = i % 10;
        let head: u16 = match kind {
            0 => (VRING_QUEUE_SIZE as u16).wrapping_add(rng.next_u16() % 100), // OOB head
            7..=9 => {
                // Keep at most 4 live chains simultaneously; complete oldest first
                // so the chosen bucket is guaranteed free.
                let bucket = next_bucket % 4;
                next_bucket += 1;
                if let Some(pos) = live_heads
                    .iter()
                    .position(|(h, _)| usize::from(*h) / 4 == bucket)
                {
                    let (old_head, old_idxs) = live_heads.remove(pos);
                    let mut inj = NoopInjector;
                    ring.complete_used_and_notify(&arena, old_head, 64, &mut inj)
                        .unwrap();
                    assert!(!ring.is_head_in_flight(old_head));
                    for d_idx in old_idxs {
                        assert!(!ring.is_desc_in_flight(d_idx));
                    }
                    assert_eq!(
                        pop_used(&arena, ring_region.offset, &mut last_used),
                        Some((u32::from(old_head), 64))
                    );
                }
                (bucket * 4) as u16
            }
            _ => 16 + (rng.next_u16() % ((VRING_QUEUE_SIZE - 16) as u16)),
        };
        let valid_addr =
            (data_region.offset + (usize::from(head) * 64) % (data_region.len - 256)) as u64;
        let before_in_flight = ring.num_in_flight();

        // Expected error discriminator for deterministic malformed kinds.
        let mut expect_alias = false;
        let mut expect_indirect = false;
        let mut expect_zero_len = false;

        match kind {
            0 => {
                // Out-of-range head index.
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            1 => {
                // Self-cycle.
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 64, VRING_DESC_F_NEXT, head),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            2 => {
                // 2-node cycle (within 16..256 so it never hits live buckets).
                let next = 16 + ((head - 16 + 1) % ((VRING_QUEUE_SIZE - 16) as u16));
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 64, VRING_DESC_F_NEXT, next),
                );
                write_desc(
                    &arena,
                    ring_region.offset,
                    next,
                    encode_desc(valid_addr, 64, VRING_DESC_F_NEXT, head),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            3 => {
                // Indirect or invalid flags.
                let bad_flags = if (rng.next_u8() & 1) == 0 {
                    expect_indirect = true;
                    VRING_DESC_F_INDIRECT
                } else {
                    rng.next_u16() | (1u16 << (3 + rng.next_range(13)))
                };
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 64, bad_flags, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            4 => {
                // Zero-length or u64 address overflow.
                let (addr, len) = if (rng.next_u8() & 1) == 0 {
                    expect_zero_len = true;
                    (valid_addr, 0)
                } else {
                    (u64::MAX - 8, 64)
                };
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(addr, len, 0, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            5 => {
                // Out-of-bounds DMA span (inside ring metadata or past RX_DATA end
                // while still inside STATIC_DMA_ARENA_SIZE).
                let bad_addr = if (rng.next_u8() & 1) == 0 {
                    ring_region.offset as u64
                } else {
                    (data_region.offset + data_region.len - 8) as u64
                };
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(bad_addr, 64, 0, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            6 => {
                if let Some((_, live_idxs)) = live_heads.first() {
                    if (i / 10) % 2 == 0 {
                        // Link from a fresh descriptor into a currently in-flight descriptor.
                        let busy = live_idxs[rng.next_range(live_idxs.len())];
                        expect_alias = true;
                        write_desc(
                            &arena,
                            ring_region.offset,
                            head,
                            encode_desc(valid_addr, 64, VRING_DESC_F_NEXT, busy),
                        );
                        push_avail(&arena, ring_region.offset, &mut avail_idx, head);
                    } else {
                        // Completely random raw descriptor bytes.
                        let mut raw = [0u8; VRING_DESC_SIZE];
                        rng.fill_bytes(&mut raw);
                        let decoded = RawDesc::decode(&raw);
                        assert_eq!(
                            encode_desc(decoded.addr, decoded.len, decoded.flags, decoded.next),
                            raw
                        );
                        write_desc(&arena, ring_region.offset, head, raw);
                        push_avail(&arena, ring_region.offset, &mut avail_idx, head);
                    }
                } else {
                    let mut raw = [0u8; VRING_DESC_SIZE];
                    rng.fill_bytes(&mut raw);
                    write_desc(&arena, ring_region.offset, head, raw);
                    push_avail(&arena, ring_region.offset, &mut avail_idx, head);
                }
            }
            7 => {
                // Valid 3-descriptor chain in its disjoint 4-slot bucket.
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 16, VRING_DESC_F_NEXT, head + 1),
                );
                write_desc(
                    &arena,
                    ring_region.offset,
                    head + 1,
                    encode_desc(valid_addr + 16, 24, VRING_DESC_F_NEXT, head + 2),
                );
                write_desc(
                    &arena,
                    ring_region.offset,
                    head + 2,
                    encode_desc(valid_addr + 40, 24, 0, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            8 => {
                // Valid 2-descriptor chain in its disjoint 4-slot bucket.
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 32, VRING_DESC_F_NEXT, head + 1),
                );
                write_desc(
                    &arena,
                    ring_region.offset,
                    head + 1,
                    encode_desc(valid_addr + 32, 32, 0, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
            _ => {
                // Valid 1-descriptor chain.
                write_desc(
                    &arena,
                    ring_region.offset,
                    head,
                    encode_desc(valid_addr, 64, rng.next_u16() & VRING_DESC_F_WRITE, 0),
                );
                push_avail(&arena, ring_region.offset, &mut avail_idx, head);
            }
        }

        match ring.pop_avail_into(&arena, &mut chain) {
            Ok(true) => {
                assert!(matches!(kind, 6..=9));
                assert!(!expect_alias);
                assert_eq!(ring.num_in_flight(), before_in_flight + 1);
                assert_eq!(chain.head(), head);
                assert!(ring.is_head_in_flight(head));
                let mut idxs = Vec::with_capacity(chain.len());
                for d in chain.as_slice() {
                    assert_eq!(d.flags & !VRING_DESC_F_ALLOWED, 0);
                    assert!(d.len > 0);
                    assert!(d.offset >= data_region.offset);
                    assert!(d.offset + d.len as usize <= data_region.offset + data_region.len);
                    assert!(ring.is_desc_in_flight(d.idx));
                    idxs.push(d.idx);
                }
                if kind >= 7 {
                    live_heads.push((head, idxs));
                } else {
                    // Random kind-6 descriptor unexpectedly passed; complete immediately
                    // so it does not leak across iterations.
                    let mut inj = NoopInjector;
                    ring.complete_used_and_notify(&arena, head, 0, &mut inj)
                        .unwrap();
                    let _ = pop_used(&arena, ring_region.offset, &mut last_used);
                    for d_idx in idxs {
                        assert!(!ring.is_desc_in_flight(d_idx));
                    }
                }
                completed_valid += 1;
            }
            Err(DeviceRingError::MalformedChain {
                head: err_head,
                error,
            }) => {
                assert_eq!(err_head, head);
                assert!(chain.is_empty());
                assert_eq!(ring.num_in_flight(), before_in_flight);
                expected_drops += 1;
                assert_eq!(ring.dropped_chains(), expected_drops);
                match kind {
                    0 => assert_eq!(error, ChainError::InvalidDescriptorIndex(head)),
                    1 | 2 => assert_eq!(error, ChainError::Cycle(head)),
                    3 => {
                        if expect_indirect {
                            assert_eq!(error, ChainError::IndirectUnsupported);
                        } else {
                            assert!(matches!(
                                error,
                                ChainError::IndirectUnsupported | ChainError::InvalidFlags(_)
                            ));
                        }
                    }
                    4 => {
                        if expect_zero_len {
                            assert_eq!(error, ChainError::ZeroLength);
                        } else {
                            assert_eq!(error, ChainError::AddressOverflow);
                        }
                    }
                    5 => assert_eq!(error, ChainError::OutOfBounds),
                    6 if expect_alias => {
                        assert!(matches!(error, ChainError::DescriptorAlreadyInFlight(_)));
                        alias_rejections += 1;
                    }
                    7..=9 => panic!("valid chain kind {kind} unexpectedly rejected: {error:?}"),
                    _ => {}
                }
            }
            other => panic!("unexpected pop_avail_into result: {other:?}"),
        }
    }

    // Drain remaining live chains and assert zero leaks.
    let mut inj = NoopInjector;
    for (old_head, old_idxs) in live_heads {
        ring.complete_used_and_notify(&arena, old_head, 64, &mut inj)
            .unwrap();
        assert!(!ring.is_head_in_flight(old_head));
        for d_idx in old_idxs {
            assert!(!ring.is_desc_in_flight(d_idx));
        }
        assert_eq!(
            pop_used(&arena, ring_region.offset, &mut last_used),
            Some((u32::from(old_head), 64))
        );
    }

    assert!(completed_valid > 1_000);
    assert!(expected_drops > 2_000);
    assert!(alias_rejections > 100);
    assert_eq!(ring.num_in_flight(), 0);
}

#[test]
fn fuzz_net_backend_zero_descriptor_leaks() {
    let mut rng = Rng::new(0x1040_0006_ABCD_1234);
    let arena = MockArenaView::new();
    let mut frame = MockP0Frame::new(0, 1);
    let mut backend = VirtioNetBackend::from_regions(
        1,
        VIRTIO_NET_TX_RING,
        VIRTIO_NET_TX_DATA,
        VIRTIO_NET_RX_RING,
        VIRTIO_NET_RX_DATA,
        1400,
    )
    .unwrap();
    let mut tx_avail = 0u16;
    let mut tx_used = 0u16;
    let mut rx_avail = 0u16;
    let mut rx_used = 0u16;

    let mut tx_forwarded = 0u64;
    let mut tx_dropped = 0u64;
    let mut rx_delivered = 0u64;

    for i in 0..1_000 {
        let head = (i % VRING_QUEUE_SIZE) as u16;
        let tx_off =
            VIRTIO_NET_TX_DATA.offset + (usize::from(head) * 128) % (VIRTIO_NET_TX_DATA.len - 256);

        if i % 5 == 0 {
            // Malformed cycle in TX ring.
            write_desc(
                &arena,
                VIRTIO_NET_TX_RING.offset,
                head,
                encode_desc(tx_off as u64, 64, VRING_DESC_F_NEXT, head),
            );
            push_avail(&arena, VIRTIO_NET_TX_RING.offset, &mut tx_avail, head);
            let res = backend
                .poll_tx_with_frame(&arena, &mut frame, |_, _| panic!("cycle must drop"))
                .unwrap();
            assert_eq!(
                res,
                TxPollResult::Dropped(NetDropReason::MalformedRingChain)
            );
            tx_dropped += 1;
        } else {
            let len = if i % 4 == 0 {
                // Random frame length including short frames.
                rng.next_range(80)
            } else {
                VIRTIO_NET_HDR_LEN + 40 + rng.next_range(32)
            };
            let mut buf = vec![0u8; len.max(1)];
            rng.fill_bytes(&mut buf);
            if i % 3 == 0 && len >= VIRTIO_NET_HDR_LEN + 40 {
                // Plant a valid GSO_TCPV4 header occasionally to exercise forward path.
                let pkt = build_valid_tcp_packet(
                    &mut rng,
                    20,
                    &[],
                    len - VIRTIO_NET_HDR_LEN - 40,
                    i % 2 == 0,
                );
                let hdr = VirtioNetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                    hdr_len: 40,
                    gso_size: 1200,
                    csum_start: 20,
                    csum_offset: TCP_CSUM_OFFSET,
                    num_buffers: 0,
                };
                buf[..VIRTIO_NET_HDR_LEN].copy_from_slice(&hdr.encode());
                buf[VIRTIO_NET_HDR_LEN..].copy_from_slice(&pkt);
            }
            arena.write_bytes(tx_off, &buf).unwrap();
            let flags = if i % 11 == 0 { VRING_DESC_F_WRITE } else { 0 };
            write_desc(
                &arena,
                VIRTIO_NET_TX_RING.offset,
                head,
                encode_desc(tx_off as u64, buf.len() as u32, flags, 0),
            );
            push_avail(&arena, VIRTIO_NET_TX_RING.offset, &mut tx_avail, head);
            let res = backend
                .poll_tx_with_frame(&arena, &mut frame, |_, _| {})
                .unwrap();
            match res {
                TxPollResult::Forwarded(_) => tx_forwarded += 1,
                TxPollResult::Dropped(_) => tx_dropped += 1,
                TxPollResult::Empty => panic!("expected queued TX descriptor"),
            }
            assert_eq!(
                pop_used(&arena, VIRTIO_NET_TX_RING.offset, &mut tx_used),
                Some((u32::from(head), 0))
            );
        }
        assert_eq!(backend.tx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().tx_forwarded, tx_forwarded);
        assert_eq!(backend.stats().tx_dropped, tx_dropped);

        // Fuzz RX delivery with both planted valid frames and random frames.
        let rx_off =
            VIRTIO_NET_RX_DATA.offset + (usize::from(head) * 128) % (VIRTIO_NET_RX_DATA.len - 256);
        write_desc(
            &arena,
            VIRTIO_NET_RX_RING.offset,
            head,
            encode_desc(rx_off as u64, 128, VRING_DESC_F_WRITE, 0),
        );
        push_avail(&arena, VIRTIO_NET_RX_RING.offset, &mut rx_avail, head);
        let raw_rx = if i % 4 == 1 {
            let body_len = rng.next_range(32);
            let pkt = build_valid_tcp_packet(&mut rng, 20, &[], body_len, i % 8 == 1);
            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 40,
                gso_size: 0,
                csum_start: 0,
                csum_offset: 0,
                num_buffers: 1,
            };
            let mut v = Vec::with_capacity(VIRTIO_NET_HDR_LEN + pkt.len());
            v.extend_from_slice(&hdr.encode());
            v.extend_from_slice(&pkt);
            v
        } else {
            let mut v = vec![0u8; rng.next_range(96)];
            rng.fill_bytes(&mut v);
            v
        };
        let mut inj = NoopInjector;
        let rx_res = backend.deliver_rx_frame(&arena, &mut inj, &raw_rx).unwrap();
        if let RxDeliverResult::Delivered(_) = rx_res {
            assert!(pop_used(&arena, VIRTIO_NET_RX_RING.offset, &mut rx_used).is_some());
            rx_delivered += 1;
        } else {
            // Reclaim unused RX descriptor when RX frame dropped before popping.
            if let Ok(Some(ch)) = backend.rx_ring_mut().pop_avail(&arena) {
                backend
                    .rx_ring_mut()
                    .complete_used_and_notify(&arena, ch.head(), 0, &mut inj)
                    .unwrap();
                let _ = pop_used(&arena, VIRTIO_NET_RX_RING.offset, &mut rx_used);
            } else {
                // If RxDeliverResult::Dropped consumed a queued buffer (e.g. BufferTooSmall).
                let _ = pop_used(&arena, VIRTIO_NET_RX_RING.offset, &mut rx_used);
            }
        }
        assert_eq!(backend.rx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().rx_delivered, rx_delivered);
    }

    assert!(tx_forwarded > 50);
    assert!(tx_dropped > 200);
    assert!(rx_delivered >= 200);
}
