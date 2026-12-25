//! Bounded Kani proof harnesses for `net-core` frame parsers, checksum helpers,
//! `GSO_TCPV4` offload validators/preparers, and L3 configuration guards (`NET40`, §4.3 & §7.1).
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are unaffected.
//! Style mirrors `crates/partition0-io/src/net_backend_kani.rs`: small symbolic buffers keep
//! CBMC runtime fast for CI `verify`, paired with `NET_MAX_PAYLOAD_LEN` (`65_523..=65_525` /
//! `usize::MAX`) `VirtioNetHdr` and `u16::MAX` checksum-offset overflow boundary harnesses
//! (full 65,524-byte heap-buffer fuzzing runs in `tests/net40_parser_props.rs`).

use virtio_guest::net::{
    VirtioNetHdr, NET_MAX_PAYLOAD_LEN, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
};

use crate::checksum::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fill_tcp_checksum_ipv4, fold_checksum,
    fold_ones_complement, ipv4_header_checksum, ipv4_pseudo_header_sum, ones_complement_sum,
    tcp_payload_len, validate_ipv4_l3_frame, verify_l4_checksum, PacketError, IP_PROTO_TCP,
    IP_PROTO_UDP, MAX_IPV4_HDR_LEN, MIN_IPV4_HDR_LEN, TCP_CSUM_OFFSET, UDP_CSUM_OFFSET,
};
use crate::config::{L3Config, L3ConfigError, IPV4_TCP_BASE_HDR_LEN, MIN_TCP_MSS};
use crate::device::NetDevice;
use crate::gso::{
    prepare_tx_gso_tcpv4, tcpv4_gso_partial_checksum, validate_and_prepare_rx_gso_tcpv4,
    validate_gso_tcpv4_hdr, GsoError, MAX_GSO_TCPV4_PAYLOAD_LEN, MAX_TCP_HDR_LEN, MIN_TCP_HDR_LEN,
    TCP_FLAG_RST, TCP_FLAG_SYN,
};
use crate::transport::{NetTokenTransport, RxFillStatus, TransportError, TransportSlotCounts};
use hv_abi::MIN_EXT_MTU;

const SPEC_IPV4_FRAG_MASK: u16 = 0x3FFF;
const SPEC_TCP_OPT_EOL: u8 = 0;
const SPEC_TCP_OPT_NOP: u8 = 1;
const SPEC_TCP_OPT_MSS: u8 = 2;
const SPEC_TCP_OPT_MSS_LEN: usize = 4;

fn any_virtio_net_hdr() -> VirtioNetHdr {
    VirtioNetHdr {
        flags: kani::any(),
        gso_type: kani::any(),
        hdr_len: kani::any(),
        gso_size: kani::any(),
        csum_start: kani::any(),
        csum_offset: kani::any(),
        num_buffers: kani::any(),
    }
}

/// Seeds only the IPv4 header fields inspected by `validate_ipv4_l3_frame` (and `src`/`dst`)
/// to keep CBMC SAT formulas compact.
fn seed_symbolic_ipv4_hdr(buf: &mut [u8]) {
    buf[0] = kani::any(); // version + IHL
    buf[2] = kani::any(); // total_len hi
    buf[3] = kani::any(); // total_len lo
    buf[6] = kani::any(); // flags + frag off hi
    buf[7] = kani::any(); // frag off lo
    buf[9] = kani::any(); // protocol
    buf[12] = kani::any();
    buf[13] = kani::any();
    buf[14] = kani::any();
    buf[15] = kani::any();
    buf[16] = kani::any();
    buf[17] = kani::any();
    buf[18] = kani::any();
    buf[19] = kani::any();
}

/// Seeds symbolic TCP `data_offset`, `flags`, and checksum bytes at the offset implied by
/// `buf[0]` (`IHL * 4`), covering every valid IPv4 `IHL` in `5..=15` with minimal symbolic bytes.
fn seed_symbolic_tcp_at_ihl(buf: &mut [u8]) {
    let ihl_bytes = usize::from(buf[0] & 0x0F) * 4;
    if (MIN_IPV4_HDR_LEN..=MAX_IPV4_HDR_LEN).contains(&ihl_bytes) && ihl_bytes + 18 <= buf.len() {
        buf[ihl_bytes + 12] = kani::any(); // data_offset
        buf[ihl_bytes + 13] = kani::any(); // TCP flags
        buf[ihl_bytes + 16] = kani::any(); // checksum hi
        buf[ihl_bytes + 17] = kani::any(); // checksum lo
    }
}

/// Asserts two equal-length byte slices match at every index using a universal symbolic index
/// (mathematically equivalent to `∀ i < len. a[i] == b[i]` with zero loop unwinding in CBMC).
fn assert_bytes_eq(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    if !a.is_empty() {
        let idx: usize = kani::any();
        kani::assume(idx < a.len());
        assert_eq!(a[idx], b[idx]);
    }
}

/// Dummy zero-sized transport for proving `NetDevice::try_new` bounds checks.
struct DummyTransport;

impl NetTokenTransport for DummyTransport {
    type RxToken = ();

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus::default())
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        Ok(None)
    }

    fn read_rx_payload(
        &self,
        _token: &Self::RxToken,
        _payload_off: usize,
        _dst: &mut [u8],
    ) -> Result<(), TransportError> {
        Ok(())
    }

    fn repost_rx_token(&mut self, _token: Self::RxToken) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn release_rx_token(&mut self, _token: Self::RxToken) -> Result<(), TransportError> {
        Ok(())
    }

    fn submit_tx(
        &mut self,
        _header: &VirtioNetHdr,
        _payload: &[u8],
    ) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        Ok(0)
    }

    fn can_transmit(&self) -> bool {
        true
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts::default()
    }
}

/// Proves `validate_ipv4_l3_frame` is panic-free and exact for arbitrary header fields and
/// slice lengths `0..=64` (covering all `Ok` and `Err` arms).
#[kani::proof]
fn proof_validate_ipv4_l3_frame_bounded() {
    let mut buf = [0u8; 64];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);

    let orig_ver = buf[0] >> 4;
    let orig_ihl = buf[0] & 0x0F;
    let orig_hdr_len = usize::from(orig_ihl) * 4;
    let orig_total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];
    let orig_src = [buf[12], buf[13], buf[14], buf[15]];
    let orig_dst = [buf[16], buf[17], buf[18], buf[19]];

    match validate_ipv4_l3_frame(&buf[..len]) {
        Ok(info) => {
            assert_eq!(orig_ver, 4);
            assert!(orig_ihl >= 5);
            assert!(info.hdr_len >= MIN_IPV4_HDR_LEN && info.hdr_len <= MAX_IPV4_HDR_LEN);
            assert_eq!(info.hdr_len, orig_hdr_len);
            assert_eq!(info.hdr_len % 4, 0);
            assert!(info.hdr_len <= len);
            assert_eq!(info.total_len, usize::from(orig_total_len));
            assert_eq!(info.total_len, len);
            assert_eq!(info.protocol, orig_proto);
            assert_eq!(info.src, orig_src);
            assert_eq!(info.dst, orig_dst);
            assert_eq!(info.is_fragmented, orig_frag);
            kani::cover!(!info.is_fragmented, "ipv4_ok_unfragmented");
            kani::cover!(info.is_fragmented, "ipv4_ok_fragmented");
        }
        Err(PacketError::EmptyPacket) => {
            assert_eq!(len, 0);
            kani::cover!(true, "ipv4_err_empty");
        }
        Err(PacketError::TooShort { len: got }) => {
            assert!(len > 0 && len < MIN_IPV4_HDR_LEN);
            assert_eq!(got, len);
            kani::cover!(true, "ipv4_err_too_short");
        }
        Err(PacketError::NotIpv4 { version }) => {
            assert_ne!(orig_ver, 4);
            assert_eq!(version, orig_ver);
            kani::cover!(true, "ipv4_err_not_ipv4");
        }
        Err(PacketError::InvalidIhl { ihl, len: got }) => {
            assert!(orig_ihl < 5 || orig_hdr_len > len);
            assert_eq!(ihl, orig_ihl);
            assert_eq!(got, len);
            kani::cover!(true, "ipv4_err_invalid_ihl");
        }
        Err(PacketError::InvalidTotalLen {
            total_len,
            hdr_len,
            frame_len,
        }) => {
            assert!(
                usize::from(orig_total_len) < orig_hdr_len || usize::from(orig_total_len) != len
            );
            assert_eq!(total_len, orig_total_len);
            assert_eq!(hdr_len, orig_hdr_len);
            assert_eq!(frame_len, len);
            kani::cover!(true, "ipv4_err_invalid_total_len");
        }
        Err(_) => unreachable!(),
    }
}

/// Proves `VirtioNetHdr::validate_tx` and `validate_rx` are panic-free and fail closed across
/// the exact 64 KiB token payload boundaries (`65_523`, `65_524`, `65_525`, and `usize::MAX`)
/// for arbitrary header fields without allocating a 64 KiB CBMC byte array.
#[kani::proof]
fn proof_64k_length_hdr_boundaries() {
    let hdr = any_virtio_net_hdr();
    let pick: u8 = kani::any();
    let len = match pick {
        0 => NET_MAX_PAYLOAD_LEN - 1,
        1 => NET_MAX_PAYLOAD_LEN,
        2 => NET_MAX_PAYLOAD_LEN + 1,
        _ => usize::MAX,
    };

    let tx_res = hdr.validate_tx(len);
    let rx_res = hdr.validate_rx(len);
    if len > NET_MAX_PAYLOAD_LEN {
        assert!(tx_res.is_err());
        assert!(rx_res.is_err());
        kani::cover!(len == NET_MAX_PAYLOAD_LEN + 1, "hdr_64k_plus_1_rejected");
        kani::cover!(len == usize::MAX, "hdr_usize_max_rejected");
    } else {
        kani::cover!(
            tx_res.is_ok() && len == NET_MAX_PAYLOAD_LEN,
            "hdr_tx_64k_ok"
        );
        kani::cover!(
            rx_res.is_ok() && len == NET_MAX_PAYLOAD_LEN,
            "hdr_rx_64k_ok"
        );
        kani::cover!(tx_res.is_err(), "hdr_tx_64k_err");
        kani::cover!(rx_res.is_err(), "hdr_rx_64k_err");
    }
}

/// Proves `complete_partial_checksum` is panic-free, overflow-free, leaves the buffer untouched
/// on error or when `NEEDS_CSUM` is clear, rejects odd generic `csum_offset` and `gso_type != GSO_NONE`,
/// and enforces RFC 768 non-zero UDP checksums.
#[kani::proof]
#[kani::unwind(24)]
fn proof_complete_partial_checksum_bounded() {
    let hdr = any_virtio_net_hdr();
    let mut buf = [0u8; 40];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);
    buf[26] = kani::any(); // UDP csum hi (IHL=5)
    buf[27] = kani::any(); // UDP csum lo
    buf[36] = kani::any(); // TCP csum hi (IHL=5)
    buf[37] = kani::any(); // TCP csum lo
    let snap = buf;

    let res = complete_partial_checksum(&hdr, &mut buf[..len]);
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    let start = usize::from(hdr.csum_start);
    let offset = usize::from(hdr.csum_offset);

    match res {
        Ok(()) => {
            if !needs_csum {
                assert_bytes_eq(&buf[..len], &snap[..len]);
                kani::cover!(true, "csum_ok_noop");
            } else {
                assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
                let end = start
                    .checked_add(offset)
                    .and_then(|v| v.checked_add(2))
                    .unwrap();
                assert!(start < len && end <= len);
                let field_pos = start + offset;
                let info = validate_ipv4_l3_frame(&snap[..len]).ok();
                let is_ipv4_tcp = matches!(
                    info,
                    Some(i)
                        if !i.is_fragmented
                            && i.protocol == IP_PROTO_TCP
                            && start == i.hdr_len
                            && offset == TCP_CSUM_OFFSET
                );
                let is_ipv4_udp = matches!(
                    info,
                    Some(i)
                        if !i.is_fragmented
                            && i.protocol == IP_PROTO_UDP
                            && start == i.hdr_len
                            && offset == UDP_CSUM_OFFSET
                );
                if is_ipv4_udp {
                    let written = u16::from_be_bytes([buf[field_pos], buf[field_pos + 1]]);
                    assert_ne!(written, 0);
                    kani::cover!(true, "csum_ok_ipv4_udp");
                } else if is_ipv4_tcp {
                    kani::cover!(true, "csum_ok_ipv4_tcp");
                } else {
                    assert_eq!(offset % 2, 0);
                    kani::cover!(true, "csum_ok_generic");
                }
            }
        }
        Err(PacketError::UnsupportedGsoType(g)) => {
            assert!(needs_csum);
            assert_ne!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            assert_eq!(g, hdr.gso_type);
            assert_bytes_eq(&buf[..len], &snap[..len]);
            kani::cover!(true, "csum_err_gso_type");
        }
        Err(PacketError::InvalidChecksumOffsets { .. }) => {
            assert!(needs_csum);
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            assert_bytes_eq(&buf[..len], &snap[..len]);
            let odd_generic = !offset.is_multiple_of(2);
            let bad_bounds = start
                .checked_add(offset)
                .and_then(|v| v.checked_add(2))
                .is_none_or(|end| start >= len || end > len);
            assert!(bad_bounds || odd_generic);
            kani::cover!(bad_bounds, "csum_err_oob_or_overflow");
            kani::cover!(!bad_bounds && odd_generic, "csum_err_odd_offset");
        }
        Err(_) => unreachable!(),
    }
}

/// Verifies `complete_partial_checksum` overflow and tail-boundary behavior across extreme
/// `u16` offset combinations (`u16::MAX`, `u16::MAX - 1`, `len`, `len - 1`, `len - 2`, odd
/// offsets) without allocating a 64 KiB CBMC byte array.
#[kani::proof]
#[kani::unwind(12)]
fn proof_complete_partial_checksum_overflow_boundaries() {
    let mut buf = [0u8; 16];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let case: u8 = kani::any();
    let (csum_start, csum_offset) = match case {
        0 => (len.saturating_sub(4) as u16, 0u16),
        1 => (len.saturating_sub(2) as u16, 0u16),
        2 => (len.saturating_sub(1) as u16, 0u16),
        3 => (len as u16, 0u16),
        4 => (0u16, 1u16), // odd offset
        5 => (u16::MAX, 1u16),
        _ => (u16::MAX, u16::MAX),
    };
    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start,
        csum_offset,
        num_buffers: 0,
    };

    let res = complete_partial_checksum(&hdr, &mut buf[..len]);
    let start = usize::from(csum_start);
    let offset = usize::from(csum_offset);
    let valid_bounds = start
        .checked_add(offset)
        .and_then(|v| v.checked_add(2))
        .is_some_and(|end| start < len && end <= len);
    if !valid_bounds || !offset.is_multiple_of(2) {
        assert!(matches!(
            res,
            Err(PacketError::InvalidChecksumOffsets { .. })
        ));
        kani::cover!(!valid_bounds && case >= 5, "csum_ovf_err_u16_max");
        kani::cover!(!valid_bounds && case == 2, "csum_ovf_err_tail_oob");
        kani::cover!(
            valid_bounds && !offset.is_multiple_of(2),
            "csum_ovf_err_odd"
        );
    } else {
        assert!(res.is_ok());
        kani::cover!(case == 1, "csum_ovf_ok_exact_last_2b");
    }
}

/// Proves `clamp_tcp_mss_ipv4` terminates on malformed options (`opt_len` 0/1, overrunning
/// `data_offset`, EOL, MSS len != 4, multiple MSS options, non-SYN, fragments), never panics,
/// leaves the buffer untouched on `Err` / `Ok(false)`, and clamps every valid MSS option `<= max_mss`.
#[kani::proof]
#[kani::unwind(16)]
fn proof_clamp_tcp_mss_ipv4_bounded() {
    let mut buf = [0u8; 52]; // IPv4 (20) + TCP (20) + up to 12 option bytes
    let len: usize = kani::any();
    let max_mss: u16 = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);
    buf[20 + 12] = kani::any(); // TCP data_offset (IHL=5)
    buf[20 + 13] = kani::any(); // TCP flags
    buf[20 + 16] = kani::any(); // TCP csum hi
    buf[20 + 17] = kani::any(); // TCP csum lo
    let mut k = 40;
    while k < 52 {
        buf[k] = kani::any();
        k += 1;
    }
    let snap = buf;

    match clamp_tcp_mss_ipv4(&mut buf[..len], max_mss) {
        Ok(clamped) => {
            let info = validate_ipv4_l3_frame(&snap[..len]).unwrap();
            if !clamped {
                assert_bytes_eq(&buf[..len], &snap[..len]);
                kani::cover!(true, "clamp_ok_unchanged");
            } else {
                assert!(!info.is_fragmented);
                assert_eq!(info.protocol, IP_PROTO_TCP);
                let l4 = &buf[info.hdr_len..len];
                assert!(l4.len() >= MIN_TCP_HDR_LEN);
                assert_ne!(l4[13] & TCP_FLAG_SYN, 0);
                let data_offset = usize::from(l4[12] >> 4) * 4;
                assert!(data_offset >= MIN_TCP_HDR_LEN && data_offset <= l4.len());

                // Re-scan option list: every valid MSS option before EOL/malformed is <= max_mss.
                let mut i = MIN_TCP_HDR_LEN;
                while i < data_offset {
                    let kind = l4[i];
                    if kind == SPEC_TCP_OPT_EOL {
                        break;
                    }
                    if kind == SPEC_TCP_OPT_NOP {
                        i += 1;
                        continue;
                    }
                    if i + 1 >= data_offset {
                        break;
                    }
                    let opt_len = usize::from(l4[i + 1]);
                    if opt_len < 2 || i + opt_len > data_offset {
                        break;
                    }
                    if kind == SPEC_TCP_OPT_MSS && opt_len == SPEC_TCP_OPT_MSS_LEN {
                        let mss = u16::from_be_bytes([l4[i + 2], l4[i + 3]]);
                        assert!(mss <= max_mss);
                    }
                    i += opt_len;
                }
                kani::cover!(true, "clamp_ok_modified");
            }
        }
        Err(_) => {
            assert_bytes_eq(&buf[..len], &snap[..len]);
            kani::cover!(true, "clamp_err_invalid_ipv4");
        }
    }
}

/// Proves `validate_gso_tcpv4_hdr` enforces every §7.1 invariant for both Tx and Rx across
/// untrusted `VirtioNetHdr`, `ext_mss`, IPv4/TCP headers, `SYN`/`RST`, empty payloads,
/// non-TCP/fragmented packets, and truncated TCP headers (`IHL = 7, total_len = 40`).
#[kani::proof]
fn proof_validate_gso_tcpv4_hdr_bounded() {
    let mut buf = [0u8; 80];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let is_tx: bool = kani::any();
    let ext_mss: u16 = kani::any();
    let hdr = any_virtio_net_hdr();

    seed_symbolic_ipv4_hdr(&mut buf);
    seed_symbolic_tcp_at_ihl(&mut buf);

    let orig_ihl_bytes = usize::from(buf[0] & 0x0F) * 4;
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];

    match validate_gso_tcpv4_hdr(&hdr, &buf[..len], ext_mss, is_tx) {
        Ok(info) => {
            assert!(len <= MAX_GSO_TCPV4_PAYLOAD_LEN);
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
            assert!(ext_mss > 0 && hdr.gso_size > 0 && hdr.gso_size <= ext_mss);
            assert_eq!(info.gso_size, hdr.gso_size);
            if is_tx {
                assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
                assert_eq!(hdr.num_buffers, 0);
            } else {
                let allowed = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;
                assert_eq!(hdr.flags & !allowed, 0);
                assert_ne!(hdr.flags & allowed, allowed);
                assert!(hdr.num_buffers <= 1);
            }
            assert!(!orig_frag);
            assert_eq!(orig_proto, IP_PROTO_TCP);
            assert_eq!(info.ip_hdr_len, orig_ihl_bytes);
            assert!(info.ip_hdr_len >= MIN_IPV4_HDR_LEN && info.ip_hdr_len <= MAX_IPV4_HDR_LEN);
            assert!(info.tcp_hdr_len >= MIN_TCP_HDR_LEN && info.tcp_hdr_len <= MAX_TCP_HDR_LEN);
            assert_eq!(info.tcp_hdr_len % 4, 0);
            assert_eq!(info.total_hdr_len, info.ip_hdr_len + info.tcp_hdr_len);
            assert_eq!(usize::from(hdr.hdr_len), info.total_hdr_len);
            assert!(info.tcp_payload_len >= 1);
            assert_eq!(info.total_hdr_len + info.tcp_payload_len, len);
            assert_eq!(info.tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST), 0);
            let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
            if is_tx || needs_csum || hdr.csum_start != 0 || hdr.csum_offset != 0 {
                assert_eq!(usize::from(hdr.csum_start), info.ip_hdr_len);
                assert_eq!(usize::from(hdr.csum_offset), TCP_CSUM_OFFSET);
                assert!(
                    usize::from(hdr.csum_start) + usize::from(hdr.csum_offset) + 2
                        <= info.total_hdr_len
                );
            }
            kani::cover!(is_tx, "gso_ok_tx");
            kani::cover!(!is_tx && hdr.flags == 0, "gso_ok_rx_plain");
            kani::cover!(
                !is_tx && hdr.flags == VIRTIO_NET_HDR_F_NEEDS_CSUM,
                "gso_ok_rx_needs_csum"
            );
            kani::cover!(
                !is_tx && hdr.flags == VIRTIO_NET_HDR_F_DATA_VALID,
                "gso_ok_rx_data_valid"
            );
        }
        Err(err) => {
            kani::cover!(
                matches!(err, GsoError::WrongGsoType(_)),
                "gso_err_wrong_type"
            );
            kani::cover!(matches!(err, GsoError::InvalidFlags(_)), "gso_err_flags");
            kani::cover!(
                matches!(err, GsoError::InvalidNumBuffers(_)),
                "gso_err_num_buffers"
            );
            kani::cover!(
                matches!(err, GsoError::InvalidGsoSize { .. }),
                "gso_err_gso_size"
            );
            kani::cover!(matches!(err, GsoError::FragmentedIpv4), "gso_err_frag");
            kani::cover!(matches!(err, GsoError::NotTcp { .. }), "gso_err_not_tcp");
            kani::cover!(
                matches!(err, GsoError::TruncatedTcpHeader { .. }),
                "gso_err_trunc_tcp"
            );
            kani::cover!(
                matches!(err, GsoError::InvalidTcpDataOffset { .. }),
                "gso_err_data_offset"
            );
            kani::cover!(
                matches!(err, GsoError::InvalidGsoTcpFlags { .. }),
                "gso_err_tcp_flags"
            );
            kani::cover!(
                matches!(err, GsoError::EmptyTcpPayload),
                "gso_err_empty_payload"
            );
            kani::cover!(
                matches!(err, GsoError::InvalidHeaderLen { .. }),
                "gso_err_hdr_len"
            );
            kani::cover!(
                matches!(err, GsoError::InvalidChecksumOffsets { .. }),
                "gso_err_csum_offsets"
            );
        }
    }
}

/// Proves `validate_and_prepare_rx_gso_tcpv4` is panic-free, leaves the buffer untouched on
/// error or when `NEEDS_CSUM` is clear, and completes the TCP checksum strictly from the wire
/// seed when `NEEDS_CSUM` is set.
#[kani::proof]
#[kani::unwind(18)]
fn proof_validate_and_prepare_rx_gso_tcpv4_bounded() {
    let mut buf = [0u8; 48];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let ext_mss: u16 = kani::any();
    let hdr = any_virtio_net_hdr();

    seed_symbolic_ipv4_hdr(&mut buf);
    seed_symbolic_tcp_at_ihl(&mut buf);
    let snap = buf;

    match validate_and_prepare_rx_gso_tcpv4(&hdr, &mut buf[..len], ext_mss) {
        Ok(info) => {
            if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
                assert_bytes_eq(&buf[..len], &snap[..len]);
                kani::cover!(true, "rx_gso_ok_no_csum_touch");
            } else {
                let csum_pos = info.ip_hdr_len + TCP_CSUM_OFFSET;
                let seed = u16::from_be_bytes([snap[csum_pos], snap[csum_pos + 1]]);
                let mut zeroed_l4 = [0u8; 48];
                let l4_len = len - info.ip_hdr_len;
                zeroed_l4[..l4_len].copy_from_slice(&snap[info.ip_hdr_len..len]);
                zeroed_l4[TCP_CSUM_OFFSET] = 0;
                zeroed_l4[TCP_CSUM_OFFSET + 1] = 0;
                let expected =
                    fold_checksum(ones_complement_sum(u32::from(seed), &zeroed_l4[..l4_len]));
                assert_eq!(
                    u16::from_be_bytes([buf[csum_pos], buf[csum_pos + 1]]),
                    expected
                );
                kani::cover!(true, "rx_gso_ok_needs_csum_completed");
            }
        }
        Err(_) => {
            assert_bytes_eq(&buf[..len], &snap[..len]);
            kani::cover!(true, "rx_gso_err_untouched");
        }
    }
}

/// Proves `prepare_tx_gso_tcpv4` is panic-free, leaves the buffer untouched on error, clamps
/// `requested_gso_size` to `ext_mss`, writes the exact uncomplemented IPv4 pseudo-header sum,
/// and produces a header accepted by `validate_gso_tcpv4_hdr(..., is_tx = true)`.
#[kani::proof]
#[kani::unwind(4)]
fn proof_prepare_tx_gso_tcpv4_bounded() {
    let mut buf = [0u8; 80];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let requested_gso_size: u16 = kani::any();
    let ext_mss: u16 = kani::any();

    seed_symbolic_ipv4_hdr(&mut buf);
    seed_symbolic_tcp_at_ihl(&mut buf);
    let snap = buf;
    let orig_ihl_bytes = usize::from(buf[0] & 0x0F) * 4;
    let orig_src = [buf[12], buf[13], buf[14], buf[15]];
    let orig_dst = [buf[16], buf[17], buf[18], buf[19]];

    match prepare_tx_gso_tcpv4(&mut buf[..len], requested_gso_size, ext_mss) {
        Ok(hdr) => {
            assert!(ext_mss > 0 && requested_gso_size > 0);
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
            assert_eq!(hdr.num_buffers, 0);
            assert_eq!(hdr.gso_size, requested_gso_size.min(ext_mss));
            assert_eq!(usize::from(hdr.csum_start), orig_ihl_bytes);
            assert_eq!(usize::from(hdr.csum_offset), TCP_CSUM_OFFSET);
            let l4_len = (len - orig_ihl_bytes) as u16;
            let expected_partial = tcpv4_gso_partial_checksum(orig_src, orig_dst, l4_len);
            let csum_pos = orig_ihl_bytes + TCP_CSUM_OFFSET;
            assert_eq!(
                u16::from_be_bytes([buf[csum_pos], buf[csum_pos + 1]]),
                expected_partial
            );
            assert!(validate_gso_tcpv4_hdr(&hdr, &buf[..len], ext_mss, true).is_ok());
            kani::cover!(requested_gso_size > ext_mss, "tx_gso_ok_clamped");
            kani::cover!(requested_gso_size < ext_mss, "tx_gso_ok_unclamped");
        }
        Err(err) => {
            assert_bytes_eq(&buf[..len], &snap[..len]);
            kani::cover!(
                matches!(err, GsoError::InvalidGsoSize { .. }),
                "tx_gso_err_size"
            );
            kani::cover!(matches!(err, GsoError::FragmentedIpv4), "tx_gso_err_frag");
            kani::cover!(
                matches!(err, GsoError::EmptyTcpPayload),
                "tx_gso_err_empty_payload"
            );
        }
    }
}

/// Proves `L3Config::new` and `NetDevice::try_new` are panic-free and fail closed for arbitrary
/// IPv4 addresses, prefix lengths, `ext_mtu`, `ext_mss`, and `random_seed`.
#[kani::proof]
fn proof_l3_config_new_and_net_device_try_new() {
    let ipv4_addr: [u8; 4] = kani::any();
    let ipv4_prefix_len: u8 = kani::any();
    let ipv4_gateway: [u8; 4] = kani::any();
    let ext_mtu: u16 = kani::any();
    let ext_mss: u16 = kani::any();
    let random_seed: u64 = kani::any();

    match L3Config::new(
        ipv4_addr,
        ipv4_prefix_len,
        ipv4_gateway,
        ext_mtu,
        ext_mss,
        random_seed,
    ) {
        Ok(cfg) => {
            assert!((1..=32).contains(&cfg.ipv4_prefix_len()));
            assert_ne!(cfg.ipv4_octets(), cfg.gateway_octets());
            assert!(cfg.ext_mtu() >= MIN_EXT_MTU);
            assert!(cfg.ext_mss() >= MIN_TCP_MSS);
            assert!(cfg.ext_mss() <= cfg.ext_mtu() - IPV4_TCP_BASE_HDR_LEN);
            assert_eq!(cfg.random_seed(), random_seed);
            kani::cover!(true, "cfg_ok");
        }
        Err(err) => {
            kani::cover!(
                matches!(err, L3ConfigError::InvalidPrefixLen(_)),
                "cfg_err_prefix"
            );
            kani::cover!(
                matches!(err, L3ConfigError::InvalidGuestAddr(_)),
                "cfg_err_guest"
            );
            kani::cover!(
                matches!(err, L3ConfigError::InvalidGatewayAddr(_)),
                "cfg_err_gw"
            );
            kani::cover!(
                matches!(err, L3ConfigError::GuestEqualsGateway(_)),
                "cfg_err_same"
            );
            kani::cover!(
                matches!(err, L3ConfigError::SubnetAddressNotUsable { .. }),
                "cfg_err_subnet"
            );
            kani::cover!(
                matches!(err, L3ConfigError::InvalidMtu { .. }),
                "cfg_err_mtu"
            );
            kani::cover!(
                matches!(err, L3ConfigError::InvalidMss { .. }),
                "cfg_err_mss"
            );
        }
    }

    match NetDevice::try_new(DummyTransport, ext_mtu, ext_mss) {
        Ok(dev) => {
            assert!(dev.ext_mtu() >= MIN_EXT_MTU);
            assert!(dev.ext_mss() >= MIN_TCP_MSS);
            assert!(dev.ext_mss() <= dev.ext_mtu() - IPV4_TCP_BASE_HDR_LEN);
            kani::cover!(true, "dev_try_new_ok");
        }
        Err(L3ConfigError::InvalidMtu { mtu, min }) => {
            assert_eq!(mtu, ext_mtu);
            assert_eq!(min, MIN_EXT_MTU);
            assert!(ext_mtu < MIN_EXT_MTU);
            kani::cover!(true, "dev_try_new_err_mtu");
        }
        Err(L3ConfigError::InvalidMss { mss, max }) => {
            assert_eq!(mss, ext_mss);
            assert!(ext_mtu >= MIN_EXT_MTU);
            assert_eq!(max, ext_mtu - IPV4_TCP_BASE_HDR_LEN);
            assert!(ext_mss < MIN_TCP_MSS || ext_mss > max);
            kani::cover!(true, "dev_try_new_err_mss");
        }
        Err(_) => unreachable!(),
    }
}

/// Proves `tcpv4_gso_partial_checksum` idempotence and `tcp_payload_len` exact bounds.
#[kani::proof]
#[kani::unwind(4)]
fn proof_tcpv4_partial_csum_and_tcp_payload_len() {
    let src: [u8; 4] = kani::any();
    let dst: [u8; 4] = kani::any();
    let l4_len: u16 = kani::any();
    let partial = tcpv4_gso_partial_checksum(src, dst, l4_len);
    assert_eq!(
        partial,
        fold_ones_complement(ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, l4_len))
    );
    assert_eq!(fold_ones_complement(u32::from(partial)), partial);

    let mut pkt = [0u8; 64];
    let pkt_len: usize = kani::any();
    kani::assume(pkt_len <= pkt.len());
    seed_symbolic_ipv4_hdr(&mut pkt);
    seed_symbolic_tcp_at_ihl(&mut pkt);

    if let Some(plen) = tcp_payload_len(&pkt[..pkt_len]) {
        let info = validate_ipv4_l3_frame(&pkt[..pkt_len]).unwrap();
        assert!(!info.is_fragmented);
        assert_eq!(info.protocol, IP_PROTO_TCP);
        let d_off = usize::from(pkt[info.hdr_len + 12] >> 4) * 4;
        assert!(d_off >= MIN_TCP_HDR_LEN && info.hdr_len + d_off <= pkt_len);
        assert_eq!(plen, pkt_len - info.hdr_len - d_off);
        kani::cover!(plen == 0, "tcp_plen_zero");
        kani::cover!(plen > 0, "tcp_plen_nonzero");
    } else {
        kani::cover!(true, "tcp_plen_none");
    }
}

/// Proves `ipv4_header_checksum` domain (`20..=60`, multiple of 4) and independence from
/// header checksum bytes `10..12`.
#[kani::proof]
#[kani::unwind(34)]
fn proof_ipv4_header_checksum_bounded() {
    let mut hdr_buf = [0u8; 64];
    let hdr_len: usize = kani::any();
    kani::assume(hdr_len <= hdr_buf.len());
    hdr_buf[0] = kani::any();
    hdr_buf[2] = kani::any();
    hdr_buf[10] = kani::any();
    hdr_buf[11] = kani::any();
    hdr_buf[19] = kani::any();
    let c1 = ipv4_header_checksum(&hdr_buf[..hdr_len]);
    let mut hdr_buf2 = hdr_buf;
    hdr_buf2[10] = kani::any();
    hdr_buf2[11] = kani::any();
    let c2 = ipv4_header_checksum(&hdr_buf2[..hdr_len]);
    assert_eq!(c1, c2);
    if (MIN_IPV4_HDR_LEN..=MAX_IPV4_HDR_LEN).contains(&hdr_len) && hdr_len.is_multiple_of(4) {
        assert!(c1.is_some());
        kani::cover!(true, "ip_hdr_csum_some");
    } else {
        assert!(c1.is_none());
        kani::cover!(true, "ip_hdr_csum_none");
    }
}

/// Proves `fill_tcp_checksum_ipv4` handles fragmented/non-TCP no-ops, rejects `l4.len() < 20`,
/// leaves buffers untouched on error, and produces a valid RFC 1071 checksum at the exact
/// 20-byte TCP header boundary.
#[kani::proof]
#[kani::unwind(16)]
fn proof_fill_tcp_checksum_ipv4_bounded() {
    let mut pkt = [0u8; 44];
    let pkt_len: usize = kani::any();
    kani::assume(pkt_len <= pkt.len());
    seed_symbolic_ipv4_hdr(&mut pkt);
    seed_symbolic_tcp_at_ihl(&mut pkt);
    let snap = pkt;

    match fill_tcp_checksum_ipv4(&mut pkt[..pkt_len]) {
        Ok(()) => {
            let info = validate_ipv4_l3_frame(&snap[..pkt_len]).unwrap();
            if info.is_fragmented || info.protocol != IP_PROTO_TCP {
                assert_bytes_eq(&pkt[..pkt_len], &snap[..pkt_len]);
                kani::cover!(info.is_fragmented, "fill_tcp_ok_frag_noop");
                kani::cover!(
                    !info.is_fragmented && info.protocol != IP_PROTO_TCP,
                    "fill_tcp_ok_non_tcp_noop"
                );
            } else {
                assert!(pkt_len - info.hdr_len >= MIN_TCP_HDR_LEN);
                assert!(verify_l4_checksum(&pkt[..pkt_len]));
                kani::cover!(
                    pkt_len - info.hdr_len == MIN_TCP_HDR_LEN,
                    "fill_tcp_ok_exact_20b"
                );
            }
        }
        Err(PacketError::TooShort { len: got }) => {
            if let Ok(info) = validate_ipv4_l3_frame(&snap[..pkt_len]) {
                assert!(!info.is_fragmented && info.protocol == IP_PROTO_TCP);
                assert_eq!(got, pkt_len - info.hdr_len);
                assert!(got < MIN_TCP_HDR_LEN);
                kani::cover!(true, "fill_tcp_err_trunc_l4");
            } else {
                assert_eq!(got, pkt_len);
                assert!(pkt_len > 0 && pkt_len < MIN_IPV4_HDR_LEN);
                kani::cover!(true, "fill_tcp_err_short_ipv4");
            }
            assert_bytes_eq(&pkt[..pkt_len], &snap[..pkt_len]);
        }
        Err(_) => {
            assert_bytes_eq(&pkt[..pkt_len], &snap[..pkt_len]);
            kani::cover!(true, "fill_tcp_err_bad_ipv4");
        }
    }
}
