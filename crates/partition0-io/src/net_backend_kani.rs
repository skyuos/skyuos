//! Bounded Kani proof harnesses for [`VirtioNetHdr`], [`rfc1624_update_u16`],
//! [`validate_and_clamp_packet`], [`validate_and_clamp_frame`], TCP MSS option
//! clamping, and checksum offset validation (`IO40`, design §4.3 & §7.1).
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are
//! unaffected.

use super::{
    clamp_tcp_mss_in_place, parse_tcp_hdr_len, rfc1624_update_u16, validate_and_clamp_frame,
    validate_and_clamp_packet, validate_csum_field, NetDirection, NetDropReason, VirtioNetHdr,
    IPV4_MIN_HDR_LEN, NET_MAX_PACKET_SIZE, TCP_FLAG_SYN, TCP_MIN_HDR_LEN, TCP_OPT_EOL, TCP_OPT_MSS,
    TCP_OPT_MSS_LEN, TCP_OPT_NOP, UDP_MIN_HDR_LEN, VIRTIO_NET_HDR_F_DATA_VALID,
    VIRTIO_NET_HDR_F_KNOWN_MASK, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};

/// Folds a 32-bit one's-complement sum into a 16-bit value (helper for verifying
/// RFC 1624 Eq. 3 up to the `-0 = 0xFFFF` / `+0 = 0x0000` equivalence).
const fn fold_u16(mut sum: u32) -> u16 {
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum as u16
}

const fn eq_ones_complement(a: u16, b: u16) -> bool {
    a == b || (a == 0x0000 && b == 0xFFFF) || (a == 0xFFFF && b == 0x0000)
}

/// Proves `VirtioNetHdr::decode` and `encode` are exact inverses for all 12-byte
/// inputs without panicking.
#[kani::proof]
fn proof_virtio_net_hdr_encode_decode_roundtrip() {
    let raw: [u8; VIRTIO_NET_HDR_LEN] = kani::any();
    let decoded = VirtioNetHdr::decode(&raw);
    assert_eq!(decoded.encode(), raw);

    let hdr = VirtioNetHdr {
        flags: kani::any(),
        gso_type: kani::any(),
        hdr_len: kani::any(),
        gso_size: kani::any(),
        csum_start: kani::any(),
        csum_offset: kani::any(),
        num_buffers: kani::any(),
    };
    assert_eq!(VirtioNetHdr::decode(&hdr.encode()), hdr);
}

/// Proves `rfc1624_update_u16` is panic-free, overflow-free, satisfies RFC 1624
/// Eq. 3 (`~HC' + m ≡ ~HC + m' (mod 0xFFFF)`), and round-trips modulo `{0, 0xFFFF}`.
#[kani::proof]
#[kani::unwind(4)]
fn proof_rfc1624_update_u16_soundness() {
    let old_csum: u16 = kani::any();
    let old_word: u16 = kani::any();
    let new_word: u16 = kani::any();

    let updated = rfc1624_update_u16(old_csum, old_word, new_word);
    let lhs = fold_u16(u32::from(!updated) + u32::from(old_word));
    let rhs = fold_u16(u32::from(!old_csum) + u32::from(new_word));
    assert!(eq_ones_complement(lhs, rhs));

    let reverted = rfc1624_update_u16(updated, new_word, old_word);
    assert!(eq_ones_complement(reverted, old_csum));

    let same = rfc1624_update_u16(old_csum, old_word, old_word);
    assert!(eq_ones_complement(same, old_csum));
}

/// Proves `validate_and_clamp_packet` is panic-free and overflow-free for all
/// symbolic `VirtioNetHdr` fields and IPv4/TCP header fields, and that every
/// accepted `GSO_TCPV4` packet strictly satisfies all four design §7.1 checks.
#[kani::proof]
#[kani::unwind(10)]
fn proof_validate_and_clamp_gso_tcpv4_invariants() {
    // Independent spec literals (RFC 791 / RFC 793 / RFC 768) so a wrong
    // production constant cannot mask itself in the post-call assertions.
    const SPEC_IPV4_FRAG_MASK: u16 = 0x3FFF;
    const SPEC_IP_PROTO_TCP: u8 = 6;
    const SPEC_IP_PROTO_UDP: u8 = 17;
    const SPEC_TCP_CSUM_OFFSET: u16 = 16;
    const SPEC_UDP_CSUM_OFFSET: u16 = 6;

    let is_tx: bool = kani::any();
    let dir = if is_tx {
        NetDirection::Tx
    } else {
        NetDirection::Rx
    };
    let ext_mss: u16 = kani::any();
    let hdr = VirtioNetHdr {
        flags: kani::any(),
        gso_type: kani::any(),
        hdr_len: kani::any(),
        gso_size: kani::any(),
        csum_start: kani::any(),
        csum_offset: kani::any(),
        num_buffers: kani::any(),
    };

    let mut buf: [u8; 48] = [0; 48];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    // Symbolic IPv4 fields inspected by the validator.
    buf[0] = kani::any(); // version + IHL
    buf[2] = kani::any(); // total_len hi
    buf[3] = kani::any(); // total_len lo
    buf[6] = kani::any(); // flags + frag off hi
    buf[7] = kani::any(); // frag off lo
    buf[9] = kani::any(); // proto
                          // Standard IHL=5 places TCP at offset 20; make TCP data_offset, flags,
                          // checksum, and the 8 option bytes at 40..48 symbolic (non-5 IHLs also
                          // see arbitrary bytes in 40..48; unused TCP/IP bytes remain 0 for tractability).
    buf[20 + 12] = kani::any(); // data_offset (for IHL=5)
    buf[20 + 13] = kani::any(); // TCP flags
    buf[20 + 16] = kani::any(); // TCP csum hi
    buf[20 + 17] = kani::any(); // TCP csum lo
    buf[40] = kani::any();
    buf[41] = kani::any();
    buf[42] = kani::any();
    buf[43] = kani::any();
    buf[44] = kani::any();
    buf[45] = kani::any();
    buf[46] = kani::any();
    buf[47] = kani::any();
    // Snapshot immutable header fields for post-call assertions.
    let orig_ver = buf[0] >> 4;
    let orig_ihl_bytes = usize::from(buf[0] & 0x0F) * 4;
    let orig_total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let orig_flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
    let orig_proto = buf[9];

    let payload = &mut buf[..len];
    if let Ok(info) = validate_and_clamp_packet(dir, ext_mss, hdr, payload) {
        assert!(ext_mss > 0);
        assert_eq!(info.payload_len, len);
        assert!(info.payload_len <= NET_MAX_PACKET_SIZE);
        assert_eq!(info.hdr, hdr);

        // Flag and gso_type validity.
        assert_eq!(hdr.flags & !VIRTIO_NET_HDR_F_KNOWN_MASK, 0);
        match dir {
            NetDirection::Tx => assert_eq!(hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID, 0),
            NetDirection::Rx => {
                assert_ne!(
                    hdr.flags & VIRTIO_NET_HDR_F_KNOWN_MASK,
                    VIRTIO_NET_HDR_F_KNOWN_MASK
                )
            }
        }
        assert!(
            hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE || hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4
        );

        // IPv4 structural checks.
        assert_eq!(orig_ver, 4);
        assert_eq!(info.ip_hdr_len, orig_ihl_bytes);
        assert!(info.ip_hdr_len >= IPV4_MIN_HDR_LEN);
        assert!(info.ip_hdr_len <= len);
        assert_eq!(orig_total_len, len);

        let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
        let is_frag = (orig_flags_frag & SPEC_IPV4_FRAG_MASK) != 0;

        if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            // Check 3 (§7.1): unfragmented IPv4 TCP matching buffer length.
            assert!(!is_frag);
            assert_eq!(orig_proto, SPEC_IP_PROTO_TCP);

            // Check 1 (§7.1): hdr_len == IHL*4 + data_offset*4.
            let tcp_len = info.tcp_hdr_len.unwrap();
            assert!(tcp_len >= TCP_MIN_HDR_LEN);
            assert_eq!(tcp_len % 4, 0);
            assert_eq!(usize::from(hdr.hdr_len), info.ip_hdr_len + tcp_len);
            assert!(info.ip_hdr_len + tcp_len <= len);

            // Check 2 (§7.1): 0 < gso_size <= ext_mss and hdr_len + gso_size <= ext_mtu.
            assert!(hdr.gso_size > 0);
            assert!(hdr.gso_size <= ext_mss);
            assert!(
                info.ip_hdr_len + tcp_len + usize::from(hdr.gso_size)
                    <= usize::from(ext_mss).saturating_add(IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN)
            );

            // Check 4 (§7.1): NEEDS_CSUM on TX; csum_start == IHL*4 && csum_offset == 16.
            if dir == NetDirection::Tx {
                assert!(needs_csum);
            }
            if dir == NetDirection::Tx || needs_csum {
                assert_eq!(usize::from(hdr.csum_start), info.ip_hdr_len);
                assert_eq!(hdr.csum_offset, SPEC_TCP_CSUM_OFFSET);
                assert!(usize::from(hdr.csum_start) + usize::from(hdr.csum_offset) + 2 <= len);
            }
        } else {
            // GSO_NONE invariants.
            assert_eq!(hdr.gso_size, 0);
            assert!(
                info.payload_len
                    <= usize::from(ext_mss).saturating_add(IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN)
            );
            if needs_csum {
                assert!(!is_frag);
                let end = usize::from(hdr.csum_start) + usize::from(hdr.csum_offset) + 2;
                assert!(end <= len);
                if orig_proto == SPEC_IP_PROTO_TCP {
                    assert_eq!(usize::from(hdr.csum_start), info.ip_hdr_len);
                    assert_eq!(hdr.csum_offset, SPEC_TCP_CSUM_OFFSET);
                } else if orig_proto == SPEC_IP_PROTO_UDP {
                    assert!(info.ip_hdr_len + UDP_MIN_HDR_LEN <= len);
                    assert_eq!(usize::from(hdr.csum_start), info.ip_hdr_len);
                    assert_eq!(hdr.csum_offset, SPEC_UDP_CSUM_OFFSET);
                } else {
                    assert!(usize::from(hdr.csum_start) >= info.ip_hdr_len);
                }
            }
        }
    }
}

/// Proves `validate_and_clamp_frame` rejects frames shorter than
/// `VIRTIO_NET_HDR_LEN` with `FrameTooShort` and never panics on short/arbitrary
/// frame buffers.
#[kani::proof]
#[kani::unwind(6)]
fn proof_validate_and_clamp_frame_short_and_arbitrary() {
    let is_tx: bool = kani::any();
    let dir = if is_tx {
        NetDirection::Tx
    } else {
        NetDirection::Rx
    };
    let ext_mss: u16 = kani::any();
    let mut frame: [u8; VIRTIO_NET_HDR_LEN + 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= frame.len());

    let res = validate_and_clamp_frame(dir, ext_mss, &mut frame[..len]);
    if len < VIRTIO_NET_HDR_LEN {
        assert_eq!(res, Err(NetDropReason::FrameTooShort));
    }
}

/// Proves `clamp_tcp_mss_in_place` never panics, loops forever (e.g. `opt_len == 0`),
/// or indexes out of bounds on malformed/truncated TCP options, rejects invalid
/// options on SYN/SYN-ACK, leaves checksum untouched when `NEEDS_CSUM` is set,
/// and leaves every valid MSS option `<= ext_mss`.
#[kani::proof]
#[kani::unwind(14)]
fn proof_tcp_mss_option_clamping_safety() {
    let mut tcp_seg: [u8; 32] = [0; 32];
    let seg_len: usize = kani::any();
    let tcp_hdr_len: usize = kani::any();
    let ext_mss: u16 = kani::any();
    let needs_csum: bool = kani::any();
    kani::assume(seg_len <= tcp_seg.len());
    kani::assume(ext_mss > 0);

    // Symbolic flags, checksum, and up to 12 option bytes.
    tcp_seg[13] = kani::any();
    tcp_seg[16] = kani::any();
    tcp_seg[17] = kani::any();
    let mut i = TCP_MIN_HDR_LEN;
    while i < tcp_seg.len() {
        tcp_seg[i] = kani::any();
        i += 1;
    }

    let orig_flags = tcp_seg[13];
    let orig_csum = [tcp_seg[16], tcp_seg[17]];

    match clamp_tcp_mss_in_place(&mut tcp_seg[..seg_len], tcp_hdr_len, ext_mss, needs_csum) {
        Ok((clamped, old_mss, new_mss)) => {
            assert!(tcp_hdr_len >= TCP_MIN_HDR_LEN && tcp_hdr_len <= seg_len);
            if (orig_flags & TCP_FLAG_SYN) == 0 {
                assert!(!clamped);
                assert_eq!(old_mss, None);
                assert_eq!(new_mss, None);
                assert_eq!([tcp_seg[16], tcp_seg[17]], orig_csum);
            } else {
                if clamped {
                    assert!(old_mss.is_some());
                    assert!(old_mss.unwrap() > ext_mss);
                    assert_eq!(new_mss, Some(ext_mss));
                } else {
                    assert_eq!(old_mss, None);
                    assert_eq!(new_mss, None);
                }
                if needs_csum {
                    assert_eq!([tcp_seg[16], tcp_seg[17]], orig_csum);
                }

                // Re-scan accepted option list: every MSS option must be <= ext_mss.
                let mut pos = TCP_MIN_HDR_LEN;
                while pos < tcp_hdr_len {
                    let kind = tcp_seg[pos];
                    if kind == TCP_OPT_EOL {
                        break;
                    } else if kind == TCP_OPT_NOP {
                        pos += 1;
                    } else {
                        assert!(pos + 1 < tcp_hdr_len);
                        let opt_len = usize::from(tcp_seg[pos + 1]);
                        assert!(opt_len >= 2);
                        assert!(pos + opt_len <= tcp_hdr_len);
                        if kind == TCP_OPT_MSS {
                            assert_eq!(opt_len, usize::from(TCP_OPT_MSS_LEN));
                            let mss = u16::from_be_bytes([tcp_seg[pos + 2], tcp_seg[pos + 3]]);
                            assert!(mss <= ext_mss);
                        }
                        pos += opt_len;
                    }
                }
            }
        }
        Err(NetDropReason::BadHeaderLength) => {
            assert!(tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > seg_len);
        }
        Err(NetDropReason::MalformedTcpOption) => {
            assert_ne!(orig_flags & TCP_FLAG_SYN, 0);
        }
        Err(_) => unreachable!(),
    }
}

/// Proves `parse_tcp_hdr_len` and `validate_csum_field` are overflow-free and
/// panic-free across extreme `usize` / `u16` boundary values.
#[kani::proof]
fn proof_parse_tcp_hdr_len_and_validate_csum_field() {
    let ip_hdr_len: usize = kani::any();
    let payload: [u8; 40] = kani::any();
    if let Ok(tcp_len) = parse_tcp_hdr_len(&payload, ip_hdr_len) {
        assert!(ip_hdr_len.checked_add(TCP_MIN_HDR_LEN).unwrap() <= payload.len());
        assert!(tcp_len >= TCP_MIN_HDR_LEN);
        assert_eq!(tcp_len % 4, 0);
    }

    let hdr = VirtioNetHdr {
        flags: kani::any(),
        gso_type: kani::any(),
        hdr_len: kani::any(),
        gso_size: kani::any(),
        csum_start: kani::any(),
        csum_offset: kani::any(),
        num_buffers: kani::any(),
    };
    let payload_len: usize = kani::any();
    let check_expected: bool = kani::any();
    let exp_start: usize = kani::any();
    let exp_offset: u16 = kani::any();
    let expected = if check_expected {
        Some((exp_start, exp_offset))
    } else {
        None
    };

    if validate_csum_field(hdr, payload_len, expected).is_ok() {
        let start = usize::from(hdr.csum_start);
        let offset = usize::from(hdr.csum_offset);
        if let Some((es, eo)) = expected {
            assert_eq!(start, es);
            assert_eq!(hdr.csum_offset, eo);
        }
        let end = start
            .checked_add(offset)
            .and_then(|p| p.checked_add(2))
            .unwrap();
        assert!(end <= payload_len);
    }
}
