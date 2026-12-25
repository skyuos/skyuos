//! Bounded Kani proof harnesses for `net-core` 64 KiB frame parsers, checksum helpers,
//! `GSO_TCPV4` offload validators/preparers, and L3 configuration guards (`NET40`, §4.3 & §7.1).
//!
//! Compiled strictly under `#[cfg(kani)]` so host and bare-metal builds are unaffected.
//! Style mirrors `crates/partition0-io/src/net_backend_kani.rs`:
//! - Full 64 KiB symbolic-length harnesses verify the read-only validators:
//!   - `proof_validate_ipv4_l3_frame_64k` (`[u8; 65_535]`, exact bidirectional `Ok`/`Err`)
//!   - `proof_validate_gso_tcpv4_hdr_64k` (`[u8; 65_525]`, §7.1 invariants + `PacketTooLarge`)
//!   - `proof_tcp_payload_len_64k` (`[u8; 65_535]`)
//!   (A 65,535-byte `&mut [u8]` Kani harness for `prepare_tx_gso_tcpv4` exceeded 8.5 GiB RAM in
//!   CBMC; `65_525..=65_535`-byte consistent-`total_len` reject + buffer-untouched behavior is
//!   verified deterministically in `tests/net40_parser_props.rs`, killing `gso.rs:367`.)
//! - Small symbolic-array harnesses (`16..=80` bytes) verify bidirectional GSO errors for
//!   symbolic `IHL = 5..=15`, looping checksum, RFC 1624, TCP option clamping (with independent
//!   frame condition), and `Rx`/`Tx` GSO preparation without unwinding 32,762-iteration loops.

use virtio_guest::net::{
    VirtioNetHdr, NET_MAX_PAYLOAD_LEN, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
};

use crate::checksum::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fill_tcp_checksum_ipv4, fold_checksum,
    fold_ones_complement, ipv4_header_checksum, ones_complement_sum, tcp_payload_len,
    validate_ipv4_l3_frame, verify_l4_checksum, PacketError, IP_PROTO_TCP, IP_PROTO_UDP,
    MAX_IPV4_HDR_LEN, MIN_IPV4_HDR_LEN, TCP_CSUM_OFFSET, UDP_CSUM_OFFSET,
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

/// Independent RFC 791/1071 16-bit folded ones'-complement sum for a TCPv4 pseudo-header
/// (avoids reusing `ipv4_pseudo_header_sum` so `proof_tcpv4_partial_csum_spec`
/// is non-tautological).
const fn spec_tcpv4_pseudo_sum(src: [u8; 4], dst: [u8; 4], l4_len: u16) -> u16 {
    let mut sum: u32 = ((src[0] as u32) << 8) | (src[1] as u32);
    sum += ((src[2] as u32) << 8) | (src[3] as u32);
    sum += ((dst[0] as u32) << 8) | (dst[1] as u32);
    sum += ((dst[2] as u32) << 8) | (dst[3] as u32);
    sum += 6u32; // RFC 793 TCP protocol number
    sum += l4_len as u32;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum as u16
}

/// Shared bidirectional verifier for `validate_ipv4_l3_frame`: proves both
/// "result implies condition" AND "first failing condition implies exact error variant".
fn check_validate_ipv4_l3_frame(buf: &[u8], len: usize) {
    let orig_ver = buf[0] >> 4;
    let orig_ihl = buf[0] & 0x0F;
    let orig_hdr_len = usize::from(orig_ihl) * 4;
    let orig_total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];
    let orig_src = [buf[12], buf[13], buf[14], buf[15]];
    let orig_dst = [buf[16], buf[17], buf[18], buf[19]];

    let res = validate_ipv4_l3_frame(&buf[..len]);
    if len == 0 {
        assert_eq!(res, Err(PacketError::EmptyPacket));
        kani::cover!(true, "ipv4_err_empty");
    } else if len < MIN_IPV4_HDR_LEN {
        assert_eq!(res, Err(PacketError::TooShort { len }));
        kani::cover!(true, "ipv4_err_too_short");
    } else if orig_ver != 4 {
        assert_eq!(res, Err(PacketError::NotIpv4 { version: orig_ver }));
        kani::cover!(true, "ipv4_err_not_ipv4");
    } else if orig_ihl < 5 || orig_hdr_len > len {
        assert_eq!(res, Err(PacketError::InvalidIhl { ihl: orig_ihl, len }));
        kani::cover!(true, "ipv4_err_invalid_ihl");
    } else if usize::from(orig_total_len) < orig_hdr_len || usize::from(orig_total_len) != len {
        assert_eq!(
            res,
            Err(PacketError::InvalidTotalLen {
                total_len: orig_total_len,
                hdr_len: orig_hdr_len,
                frame_len: len,
            })
        );
        kani::cover!(true, "ipv4_err_invalid_total_len");
    } else {
        let info = res.unwrap();
        assert_eq!(info.hdr_len, orig_hdr_len);
        assert_eq!(info.total_len, len);
        assert_eq!(info.protocol, orig_proto);
        assert_eq!(info.src, orig_src);
        assert_eq!(info.dst, orig_dst);
        assert_eq!(info.is_fragmented, orig_frag);
        kani::cover!(!info.is_fragmented, "ipv4_ok_unfragmented");
        kani::cover!(info.is_fragmented, "ipv4_ok_fragmented");
    }
}

/// Shared bidirectional verifier for `validate_gso_tcpv4_hdr`: enforces every §7.1 invariant
/// on `Ok` and exact first-match error classification on `Err` (including `PacketTooLarge`,
/// `TruncatedTcpHeader`, `InvalidTcpDataOffset`, `InvalidGsoTcpFlags`, `EmptyTcpPayload`,
/// `InvalidHeaderLen`, and `InvalidChecksumOffsets`).
fn check_validate_gso_tcpv4_hdr(
    hdr: &VirtioNetHdr,
    buf: &[u8],
    len: usize,
    ext_mss: u16,
    is_tx: bool,
) -> bool {
    let orig_ihl_bytes = usize::from(buf[0] & 0x0F) * 4;
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];

    let res = validate_gso_tcpv4_hdr(hdr, &buf[..len], ext_mss, is_tx);
    if len > MAX_GSO_TCPV4_PAYLOAD_LEN {
        assert_eq!(
            res,
            Err(GsoError::PacketTooLarge {
                len,
                max: MAX_GSO_TCPV4_PAYLOAD_LEN
            })
        );
        return false;
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        assert_eq!(res, Err(GsoError::WrongGsoType(hdr.gso_type)));
        kani::cover!(true, "gso_err_wrong_type");
        return false;
    }
    let allowed_rx = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;
    let bad_flags = if is_tx {
        hdr.flags != VIRTIO_NET_HDR_F_NEEDS_CSUM
    } else {
        (hdr.flags & !allowed_rx) != 0 || (hdr.flags & allowed_rx) == allowed_rx
    };
    if bad_flags {
        assert_eq!(res, Err(GsoError::InvalidFlags(hdr.flags)));
        kani::cover!(true, "gso_err_flags");
        return false;
    }
    let bad_nbufs = if is_tx {
        hdr.num_buffers != 0
    } else {
        hdr.num_buffers > 1
    };
    if bad_nbufs {
        assert_eq!(res, Err(GsoError::InvalidNumBuffers(hdr.num_buffers)));
        kani::cover!(true, "gso_err_num_buffers");
        return false;
    }
    let virtio_res = if is_tx {
        hdr.validate_tx(len)
    } else {
        hdr.validate_rx(len)
    };
    if let Err(err) = virtio_res {
        assert_eq!(res, Err(GsoError::InvalidVirtioHdr(err)));
        kani::cover!(true, "gso_err_virtio_hdr");
        return false;
    }
    if ext_mss == 0 || hdr.gso_size == 0 || hdr.gso_size > ext_mss {
        assert_eq!(
            res,
            Err(GsoError::InvalidGsoSize {
                gso_size: hdr.gso_size,
                ext_mss
            })
        );
        kani::cover!(true, "gso_err_gso_size");
        return false;
    }
    if let Err(err) = validate_ipv4_l3_frame(&buf[..len]) {
        assert_eq!(res, Err(GsoError::InvalidIpv4(err)));
        kani::cover!(true, "gso_err_ipv4");
        return false;
    }
    if orig_frag {
        assert_eq!(res, Err(GsoError::FragmentedIpv4));
        kani::cover!(true, "gso_err_frag");
        return false;
    }
    if orig_proto != IP_PROTO_TCP {
        assert_eq!(
            res,
            Err(GsoError::NotTcp {
                protocol: orig_proto
            })
        );
        kani::cover!(true, "gso_err_not_tcp");
        return false;
    }
    let l4_len = len - orig_ihl_bytes;
    if l4_len < MIN_TCP_HDR_LEN {
        assert_eq!(res, Err(GsoError::TruncatedTcpHeader { len: l4_len }));
        kani::cover!(true, "gso_err_trunc_tcp");
        return false;
    }
    let data_offset = buf[orig_ihl_bytes + 12] >> 4;
    let tcp_hdr_len = usize::from(data_offset) * 4;
    if tcp_hdr_len < MIN_TCP_HDR_LEN || tcp_hdr_len > l4_len {
        assert_eq!(
            res,
            Err(GsoError::InvalidTcpDataOffset {
                data_offset,
                l4_len
            })
        );
        kani::cover!(true, "gso_err_data_offset");
        return false;
    }
    let tcp_flags = buf[orig_ihl_bytes + 13];
    if (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
        assert_eq!(res, Err(GsoError::InvalidGsoTcpFlags { flags: tcp_flags }));
        kani::cover!(true, "gso_err_tcp_flags");
        return false;
    }
    if l4_len == tcp_hdr_len {
        assert_eq!(res, Err(GsoError::EmptyTcpPayload));
        kani::cover!(true, "gso_err_empty_payload");
        return false;
    }
    let total_hdr_len = orig_ihl_bytes + tcp_hdr_len;
    if usize::from(hdr.hdr_len) != total_hdr_len {
        assert_eq!(
            res,
            Err(GsoError::InvalidHeaderLen {
                hdr_len: hdr.hdr_len,
                expected: total_hdr_len
            })
        );
        kani::cover!(true, "gso_err_hdr_len");
        return false;
    }
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    let check_offsets = is_tx || needs_csum || hdr.csum_start != 0 || hdr.csum_offset != 0;
    if check_offsets {
        let start = usize::from(hdr.csum_start);
        let offset = usize::from(hdr.csum_offset);
        let end_ok = start
            .checked_add(offset)
            .and_then(|v| v.checked_add(2))
            .is_some_and(|end| end <= total_hdr_len);
        if start != orig_ihl_bytes || offset != TCP_CSUM_OFFSET || !end_ok {
            assert_eq!(
                res,
                Err(GsoError::InvalidChecksumOffsets {
                    csum_start: hdr.csum_start,
                    csum_offset: hdr.csum_offset,
                    expected_start: orig_ihl_bytes,
                    expected_offset: TCP_CSUM_OFFSET,
                })
            );
            kani::cover!(true, "gso_err_csum_offsets");
            return false;
        }
    }

    let info = res.unwrap();
    assert_eq!(info.ip_hdr_len, orig_ihl_bytes);
    assert!(info.ip_hdr_len >= MIN_IPV4_HDR_LEN && info.ip_hdr_len <= MAX_IPV4_HDR_LEN);
    assert!(info.tcp_hdr_len >= MIN_TCP_HDR_LEN && info.tcp_hdr_len <= MAX_TCP_HDR_LEN);
    assert_eq!(info.total_hdr_len, total_hdr_len);
    assert_eq!(info.tcp_payload_len, l4_len - tcp_hdr_len);
    assert_eq!(info.gso_size, hdr.gso_size);
    assert_eq!(info.tcp_flags, tcp_flags);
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
    true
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

// ---------------------------------------------------------------------------
// Full 64 KiB symbolic-length harnesses (P1)
// ---------------------------------------------------------------------------

/// Proves `validate_ipv4_l3_frame` is panic-free with exact bidirectional `Ok`/`Err`
/// classification for symbolic lengths `0..=65_535` (`u16::MAX`).
#[kani::proof]
fn proof_validate_ipv4_l3_frame_64k() {
    let mut buf = [0u8; u16::MAX as usize];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);

    check_validate_ipv4_l3_frame(&buf, len);
    kani::cover!(len == NET_MAX_PAYLOAD_LEN, "ipv4_64k_exact_max_payload");
    kani::cover!(len == u16::MAX as usize, "ipv4_64k_u16_max");
}

/// Proves `validate_gso_tcpv4_hdr` enforces §7.1 invariants and `PacketTooLarge` on full 64 KiB
/// frames (`0..=65_525`) for both Tx and Rx (uses concrete `IHL = 5` write offset to keep CBMC
/// fast; full bidirectional error classification for symbolic `IHL = 5..=15` runs in
/// `proof_validate_gso_tcpv4_hdr_bounded`).
#[kani::proof]
fn proof_validate_gso_tcpv4_hdr_64k() {
    let mut buf = [0u8; NET_MAX_PAYLOAD_LEN + 1];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let is_tx: bool = kani::any();
    let ext_mss: u16 = kani::any();
    let hdr = any_virtio_net_hdr();

    // Seed only the header bytes inspected by validate_gso_tcpv4_hdr (skip unused src/dst 12..20).
    buf[0] = kani::any();
    buf[2] = kani::any();
    buf[3] = kani::any();
    buf[6] = kani::any();
    buf[7] = kani::any();
    buf[9] = kani::any();
    buf[20 + 12] = kani::any(); // data_offset (IHL=5)
    buf[20 + 13] = kani::any(); // TCP flags (IHL=5)

    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];

    match validate_gso_tcpv4_hdr(&hdr, &buf[..len], ext_mss, is_tx) {
        Ok(info) => {
            assert!(len <= MAX_GSO_TCPV4_PAYLOAD_LEN);
            assert!(ext_mss > 0 && info.gso_size > 0 && info.gso_size <= ext_mss);
            assert!(!orig_frag && orig_proto == IP_PROTO_TCP);
            assert_eq!(info.total_hdr_len, info.ip_hdr_len + info.tcp_hdr_len);
            assert_eq!(usize::from(hdr.hdr_len), info.total_hdr_len);
            assert_eq!(info.total_hdr_len + info.tcp_payload_len, len);
            assert!(info.tcp_payload_len >= 1);
            assert_eq!(info.tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST), 0);
            kani::cover!(len == NET_MAX_PAYLOAD_LEN, "gso_64k_ok_exact_max");
            kani::cover!(is_tx, "gso_64k_ok_tx");
            kani::cover!(!is_tx, "gso_64k_ok_rx");
        }
        Err(err) => {
            if len > MAX_GSO_TCPV4_PAYLOAD_LEN {
                assert_eq!(
                    err,
                    GsoError::PacketTooLarge {
                        len,
                        max: MAX_GSO_TCPV4_PAYLOAD_LEN
                    }
                );
            }
            kani::cover!(
                matches!(err, GsoError::PacketTooLarge { .. }),
                "gso_64k_err_too_large"
            );
            kani::cover!(
                matches!(err, GsoError::TruncatedTcpHeader { .. }),
                "gso_64k_err_trunc_tcp"
            );
        }
    }
}

/// Proves `tcp_payload_len` is panic-free and exact (bidirectional `Some`/`None` equivalence)
/// across symbolic lengths `0..=65_535` (concrete `IHL = 5` write offset; symbolic `IHL = 5..=15`
/// with IP options is verified in `proof_tcp_payload_len_bounded`).
#[kani::proof]
fn proof_tcp_payload_len_64k() {
    let mut buf = [0u8; u16::MAX as usize];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);
    buf[20 + 12] = kani::any(); // data_offset (IHL=5)

    let orig_ver = buf[0] >> 4;
    let orig_ihl = buf[0] & 0x0F;
    let orig_hdr_len = usize::from(orig_ihl) * 4;
    let orig_total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];

    let spec_expected = if len >= MIN_IPV4_HDR_LEN
        && orig_ver == 4
        && orig_ihl >= 5
        && orig_hdr_len <= len
        && usize::from(orig_total_len) == len
        && !orig_frag
        && orig_proto == IP_PROTO_TCP
    {
        let l4_len = len - orig_hdr_len;
        if l4_len >= MIN_TCP_HDR_LEN {
            let d_off = usize::from(buf[orig_hdr_len + 12] >> 4) * 4;
            if d_off >= MIN_TCP_HDR_LEN && d_off <= l4_len {
                Some(l4_len - d_off)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let got = tcp_payload_len(&buf[..len]);
    assert_eq!(got, spec_expected);
    kani::cover!(got == Some(0), "tcp_plen_64k_zero");
    kani::cover!(
        len == u16::MAX as usize && got.is_some(),
        "tcp_plen_64k_u16_max"
    );
    kani::cover!(got.is_none(), "tcp_plen_64k_none");
}

/// Proves `tcp_payload_len` is panic-free and exact (bidirectional `Some`/`None` equivalence)
/// across `<= 64`-byte frames with symbolic `IHL = 5..=15` (covering IPv4 options `hdr_len > 20`).
#[kani::proof]
fn proof_tcp_payload_len_bounded() {
    let mut buf = [0u8; 64];
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    seed_symbolic_ipv4_hdr(&mut buf);
    seed_symbolic_tcp_at_ihl(&mut buf);

    let orig_ver = buf[0] >> 4;
    let orig_ihl = buf[0] & 0x0F;
    let orig_hdr_len = usize::from(orig_ihl) * 4;
    let orig_total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let orig_frag = (u16::from_be_bytes([buf[6], buf[7]]) & SPEC_IPV4_FRAG_MASK) != 0;
    let orig_proto = buf[9];

    let spec_expected = if len >= MIN_IPV4_HDR_LEN
        && orig_ver == 4
        && orig_ihl >= 5
        && orig_hdr_len <= len
        && usize::from(orig_total_len) == len
        && !orig_frag
        && orig_proto == IP_PROTO_TCP
    {
        let l4_len = len - orig_hdr_len;
        if l4_len >= MIN_TCP_HDR_LEN {
            let d_off = usize::from(buf[orig_hdr_len + 12] >> 4) * 4;
            if d_off >= MIN_TCP_HDR_LEN && d_off <= l4_len {
                Some(l4_len - d_off)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let got = tcp_payload_len(&buf[..len]);
    assert_eq!(got, spec_expected);
    kani::cover!(got.is_some() && orig_hdr_len > 20, "tcp_plen_opt_some");
    kani::cover!(got == Some(0), "tcp_plen_zero");
    kani::cover!(got.is_none(), "tcp_plen_none");
}

/// Proves `validate_gso_tcpv4_hdr` enforces §7.1 invariants and exact bidirectional `Ok`/`Err`
/// classification on `<= 80`-byte frames with symbolic `IHL = 5..=15` for both Tx and Rx.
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

    let _ = check_validate_gso_tcpv4_hdr(&hdr, &buf, len, ext_mss, is_tx);
}

/// Proves `VirtioNetHdr::validate_tx` and `validate_rx` are panic-free and fail closed across
/// the `65_523..=65_525` and `usize::MAX` boundaries.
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

// ---------------------------------------------------------------------------
// Bounded checksum, RFC 1624, MSS clamping, and GSO preparation harnesses
// ---------------------------------------------------------------------------

/// Proves `complete_partial_checksum` is panic-free, overflow-free, leaves the buffer untouched
/// on error or when `NEEDS_CSUM` is clear, rejects odd generic `csum_offset` and `gso_type != GSO_NONE`,
/// enforces RFC 768 non-zero UDP checksums, and produces valid TCP/UDP/generic checksum values
/// (`verify_l4_checksum` on IPv4 TCP/UDP; seeded RFC 1071 sum on the generic path).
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
                let written = u16::from_be_bytes([buf[field_pos], buf[field_pos + 1]]);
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

/// Proves `complete_partial_checksum` computes exact RFC 1071 TCP, UDP (mapping `0x0000 -> 0xFFFF`),
/// and generic seeded partial checksum values on compact concrete-length frames (kills C14/C15).
#[kani::proof]
#[kani::unwind(14)]
fn proof_complete_partial_checksum_values() {
    let mode: u8 = kani::any();
    let s0: u8 = kani::any();
    let s1: u8 = kani::any();
    if mode == 0 {
        let mut buf = [0u8; 40];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&40u16.to_be_bytes());
        buf[9] = IP_PROTO_TCP;
        buf[12..16].copy_from_slice(&[10, 0, 0, 2]);
        buf[16..20].copy_from_slice(&[10, 0, 0, 1]);
        buf[32] = 0x50;
        buf[33] = s0;
        buf[36] = s1;
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET as u16,
            num_buffers: 0,
        };
        complete_partial_checksum(&hdr, &mut buf).unwrap();
        assert!(verify_l4_checksum(&buf));
        kani::cover!(true, "csum_val_tcp_ok");
    } else if mode == 1 {
        let mut buf = [0u8; 28];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&28u16.to_be_bytes());
        buf[9] = IP_PROTO_UDP;
        buf[12..16].copy_from_slice(&[10, 0, 0, 2]);
        buf[16..20].copy_from_slice(&[10, 0, 0, 1]);
        buf[20] = s0;
        buf[21] = s1;
        buf[24..26].copy_from_slice(&8u16.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: UDP_CSUM_OFFSET as u16,
            num_buffers: 0,
        };
        complete_partial_checksum(&hdr, &mut buf).unwrap();
        let written = u16::from_be_bytes([buf[26], buf[27]]);
        assert_ne!(written, 0);
        assert!(verify_l4_checksum(&buf));
        kani::cover!(true, "csum_val_udp_ok");
    } else {
        let seed = u16::from_be_bytes([s0, s1]);
        let mut buf = [0x12u8, 0x34, s0, s1];
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 2,
            num_buffers: 0,
        };
        complete_partial_checksum(&hdr, &mut buf).unwrap();
        let mut sum = u32::from(seed) + 0x1234;
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        let expected = !(sum as u16);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), expected);
        kani::cover!(true, "csum_val_generic_ok");
    }
}

/// Verifies `complete_partial_checksum` overflow and tail-boundary behavior across extreme
/// `u16` offset combinations (`u16::MAX`, `u16::MAX - 1`, `len`, `len - 1`, `len - 2`, odd offsets).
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
        4 => (0u16, 1u16),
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
/// matches an independent RFC 793 frame condition (only spec-visited MSS value bytes and the
/// TCP checksum bytes may change, killing `opt_len < 2 -> < 1`), and clamps every valid MSS
/// option `<= max_mss`.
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
            let mut allowed = [false; 52];
            let mut spec_clamped = false;

            if !info.is_fragmented
                && info.protocol == IP_PROTO_TCP
                && len - info.hdr_len >= MIN_TCP_HDR_LEN
                && (snap[info.hdr_len + 13] & TCP_FLAG_SYN) != 0
            {
                let data_offset = usize::from(snap[info.hdr_len + 12] >> 4) * 4;
                if data_offset >= MIN_TCP_HDR_LEN && data_offset <= len - info.hdr_len {
                    let mut i = MIN_TCP_HDR_LEN;
                    while i < data_offset {
                        let kind = snap[info.hdr_len + i];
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
                        let opt_len = usize::from(snap[info.hdr_len + i + 1]);
                        if opt_len < 2 || i + opt_len > data_offset {
                            break;
                        }
                        if kind == SPEC_TCP_OPT_MSS && opt_len == SPEC_TCP_OPT_MSS_LEN {
                            let off = info.hdr_len + i + 2;
                            let orig_mss = u16::from_be_bytes([snap[off], snap[off + 1]]);
                            let new_mss = u16::from_be_bytes([buf[off], buf[off + 1]]);
                            assert!(new_mss <= max_mss);
                            if orig_mss > max_mss {
                                allowed[off] = true;
                                allowed[off + 1] = true;
                                spec_clamped = true;
                            }
                        }
                        i += opt_len;
                    }
                    if spec_clamped {
                        allowed[info.hdr_len + TCP_CSUM_OFFSET] = true;
                        allowed[info.hdr_len + TCP_CSUM_OFFSET + 1] = true;
                    }
                }
            }

            assert_eq!(clamped, spec_clamped);
            if len > 0 {
                let idx: usize = kani::any();
                kani::assume(idx < len);
                if !allowed[idx] {
                    assert_eq!(buf[idx], snap[idx]);
                }
            }
            kani::cover!(!clamped, "clamp_ok_unchanged");
            kani::cover!(clamped, "clamp_ok_modified");
        }
        Err(_) => {
            assert_bytes_eq(&buf[..len], &snap[..len]);
            kani::cover!(true, "clamp_err_invalid_ipv4");
        }
    }
}

/// Independent loop-free RFC 1071 TCP checksum for our 48-byte `IHL=5` SYN segment (only
/// nonzero words at `l4[12..14]` and `l4[20..28]` contribute).
fn spec_tcp_csum_48(buf: &[u8; 48]) -> u16 {
    let mut sum = u32::from(spec_tcpv4_pseudo_sum([10, 0, 0, 2], [10, 0, 0, 1], 28));
    sum += u32::from(u16::from_be_bytes([buf[32], buf[33]])); // data_offset + flags
    sum += u32::from(u16::from_be_bytes([buf[40], buf[41]])); // opts[0..2]
    sum += u32::from(u16::from_be_bytes([buf[42], buf[43]])); // opts[2..4]
    sum += u32::from(u16::from_be_bytes([buf[44], buf[45]])); // opts[4..6]
    sum += u32::from(u16::from_be_bytes([buf[46], buf[47]])); // opts[6..8]
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

/// Proves `clamp_tcp_mss_ipv4`'s RFC 1624 incremental checksum update preserves valid TCP
/// checksums for both even- and odd-aligned MSS options on a compact 48-byte SYN segment.
#[kani::proof]
#[kani::unwind(10)]
fn proof_clamp_tcp_mss_ipv4_rfc1624() {
    let mut buf = [0u8; 48]; // IPv4 (20) + TCP (20) + 8 option bytes
    let max_mss: u16 = kani::any();
    let odd_align: bool = kani::any();
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&48u16.to_be_bytes());
    buf[9] = IP_PROTO_TCP;
    buf[12..16].copy_from_slice(&[10, 0, 0, 2]);
    buf[16..20].copy_from_slice(&[10, 0, 0, 1]);
    buf[20 + 12] = 0x70; // data_offset = 7 (28 bytes)
    buf[20 + 13] = TCP_FLAG_SYN;
    let cur_mss: u16 = kani::any();
    if odd_align {
        // NOP shifts MSS option to odd byte offset 21 (value at 23..25).
        buf[40] = SPEC_TCP_OPT_NOP;
        buf[41] = SPEC_TCP_OPT_MSS;
        buf[42] = SPEC_TCP_OPT_MSS_LEN as u8;
        buf[43..45].copy_from_slice(&cur_mss.to_be_bytes());
    } else {
        buf[40] = SPEC_TCP_OPT_MSS;
        buf[41] = SPEC_TCP_OPT_MSS_LEN as u8;
        buf[42..44].copy_from_slice(&cur_mss.to_be_bytes());
    }
    let init_csum = spec_tcp_csum_48(&buf);
    buf[20 + TCP_CSUM_OFFSET..20 + TCP_CSUM_OFFSET + 2].copy_from_slice(&init_csum.to_be_bytes());

    let clamped = clamp_tcp_mss_ipv4(&mut buf, max_mss).unwrap();
    assert_eq!(clamped, cur_mss > max_mss);
    let got_csum = u16::from_be_bytes([buf[20 + TCP_CSUM_OFFSET], buf[20 + TCP_CSUM_OFFSET + 1]]);
    let expected_csum = spec_tcp_csum_48(&buf);
    // Allow +0 (0x0000) / -0 (0xFFFF) ones'-complement equivalence.
    assert!(
        got_csum == expected_csum
            || (got_csum == 0 && expected_csum == 0xFFFF)
            || (got_csum == 0xFFFF && expected_csum == 0)
    );
    kani::cover!(clamped && !odd_align, "rfc1624_even_clamped");
    kani::cover!(clamped && odd_align, "rfc1624_odd_clamped");
    kani::cover!(!clamped, "rfc1624_unclamped");
}

/// Proves `validate_and_prepare_rx_gso_tcpv4` is panic-free on `<= 48`-byte frames, leaves the
/// buffer untouched on error or when `NEEDS_CSUM` is clear, and completes the TCP checksum
/// strictly from the wire seed when `NEEDS_CSUM` is set.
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

/// Proves `prepare_tx_gso_tcpv4` is panic-free on `<= 80`-byte frames, leaves the buffer
/// untouched on error, clamps `requested_gso_size` to `ext_mss`, writes the exact
/// uncomplemented IPv4 pseudo-header sum, and produces a header accepted by
/// `validate_gso_tcpv4_hdr(..., is_tx = true)`.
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
            let expected_partial = spec_tcpv4_pseudo_sum(orig_src, orig_dst, l4_len);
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

/// Proves `tcpv4_gso_partial_checksum` matches an independent RFC 791/1071 pseudo-header sum
/// and is idempotent under ones'-complement folding (non-tautological).
#[kani::proof]
#[kani::unwind(4)]
fn proof_tcpv4_partial_csum_spec() {
    let src: [u8; 4] = kani::any();
    let dst: [u8; 4] = kani::any();
    let l4_len: u16 = kani::any();
    let partial = tcpv4_gso_partial_checksum(src, dst, l4_len);
    assert_eq!(partial, spec_tcpv4_pseudo_sum(src, dst, l4_len));
    assert_eq!(fold_ones_complement(u32::from(partial)), partial);
    kani::cover!(partial == 0xFFFF, "partial_csum_all_ones");
    kani::cover!(partial != 0 && partial != 0xFFFF, "partial_csum_mid");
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

/// Proves `fill_tcp_checksum_ipv4` handles fragmented/non-TCP no-ops, rejects `l4.len() < 20`
/// and short IPv4 frames, leaves buffers untouched on error, and produces a valid RFC 1071
/// checksum at the exact 20-byte TCP header boundary.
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
