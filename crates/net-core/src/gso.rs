//! 64 KiB TCP GSO/GRO super-segment validation and `virtio_net_hdr` offload helpers (§7.1).
//!
//! Works with `smoltcp 0.14.0`'s native `segmentation-offload` feature:
//! - On **Tx**, `smoltcp` emits TCPv4 super-segments up to [`MAX_GSO_TCPV4_PAYLOAD_LEN`]
//!   (`65_524` bytes) with [`smoltcp::phy::PacketMeta::segmentation_offload_size`] set to the
//!   connection's effective MSS while keeping `max_transmission_unit == ext_mtu` for UDP/ICMP.
//!   [`prepare_tx_gso_tcpv4`] writes the Virtio 1.2 §5.1.6.2 uncomplemented IPv4 pseudo-header
//!   sum into the TCP checksum field and produces a validated `VirtioNetHdr` carrying
//!   `VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_GSO_TCPV4`.
//! - On **Rx**, [`validate_and_prepare_rx_gso_tcpv4`] enforces all §7.1 invariants on untrusted
//!   `GSO_TCPV4` frames (unfragmented IPv4, `total_len == frame.len()`, TCP header bounds,
//!   non-empty payload, no `SYN`/`RST`, `hdr_len == ip_hdr_len + tcp_hdr_len`,
//!   `0 < gso_size <= ext_mss`, `csum_start == ip_hdr_len`, `csum_offset == 16`), and completes
//!   the TCP checksum using the wire **seed** when `NEEDS_CSUM` is set (never replacing the seed
//!   with a freshly computed pseudo-header sum, so corrupted partial seeds are caught by
//!   `smoltcp`'s `Checksum::Rx`). Frames carrying `flags == 0` or `DATA_VALID` retain their wire
//!   TCP checksum so corrupt segments are dropped by `smoltcp`.

use core::fmt;

use virtio_guest::net::{
    NetError, VirtioNetHdr, NET_MAX_PAYLOAD_LEN, VIRTIO_NET_HDR_F_DATA_VALID,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
};

use crate::checksum::{
    fold_checksum, fold_ones_complement, ipv4_pseudo_header_sum, ones_complement_sum,
    validate_ipv4_l3_frame, PacketError, IP_PROTO_TCP, TCP_CSUM_OFFSET,
};

/// Minimum TCP header length in bytes (`data_offset == 5`).
pub const MIN_TCP_HDR_LEN: usize = 20;

/// Maximum TCP header length in bytes (`data_offset == 15`).
pub const MAX_TCP_HDR_LEN: usize = 60;

/// TCP `FIN` control flag bit (`0x01`).
pub const TCP_FLAG_FIN: u8 = 0x01;

/// TCP `SYN` control flag bit (`0x02`).
pub const TCP_FLAG_SYN: u8 = 0x02;

/// TCP `RST` control flag bit (`0x04`).
pub const TCP_FLAG_RST: u8 = 0x04;

/// TCP `PSH` control flag bit (`0x08`).
pub const TCP_FLAG_PSH: u8 = 0x08;

/// TCP `ACK` control flag bit (`0x10`).
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Maximum Hop-1 L3 payload length for a `GSO_TCPV4` super-segment (`65_524` bytes).
///
/// Strictly fits inside a 64 KiB `virtio-net` token (`12 + 65_524 = 65_536`) and within
/// IPv4's `u16` `total_len` field (`<= 65_535`) so `total_len` never wraps to `0`.
pub const MAX_GSO_TCPV4_PAYLOAD_LEN: usize = NET_MAX_PAYLOAD_LEN;

/// Parsed, validated metadata for a Hop-1 `GSO_TCPV4` super-segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsoFrameInfo {
    /// IPv4 header length in bytes (`20..=60`).
    pub ip_hdr_len: usize,
    /// TCP header length in bytes (`20..=60`).
    pub tcp_hdr_len: usize,
    /// Combined IPv4 + TCP header length in bytes (`hdr_len`).
    pub total_hdr_len: usize,
    /// TCP payload length in bytes (`>= 1`).
    pub tcp_payload_len: usize,
    /// Validated segmentation offload MSS (`1..=ext_mss`).
    pub gso_size: u16,
    /// Raw TCP control flags byte (offset 13 of the TCP header).
    pub tcp_flags: u8,
}

/// Errors returned when validating or preparing a Hop-1 `GSO_TCPV4` super-segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GsoError {
    /// Underlying `virtio_net_hdr` validation failed.
    InvalidVirtioHdr(NetError),
    /// Underlying IPv4 L3 framing or checksum helper failed.
    InvalidIpv4(PacketError),
    /// `gso_type` is not [`VIRTIO_NET_HDR_GSO_TCPV4`].
    WrongGsoType(u8),
    /// `virtio_net_hdr.flags` contains invalid, missing, or conflicting bits.
    InvalidFlags(u8),
    /// `virtio_net_hdr.num_buffers` is nonzero on Tx or exceeds `1` on Rx.
    InvalidNumBuffers(u16),
    /// L3 frame exceeds [`MAX_GSO_TCPV4_PAYLOAD_LEN`].
    PacketTooLarge {
        /// Observed L3 payload length in bytes.
        len: usize,
        /// Maximum allowed length in bytes.
        max: usize,
    },
    /// IPv4 packet is fragmented (`MF` set or fragment offset nonzero).
    FragmentedIpv4,
    /// IPv4 protocol is not TCP (`6`).
    NotTcp {
        /// Observed IPv4 protocol field.
        protocol: u8,
    },
    /// TCP header is shorter than 20 bytes.
    TruncatedTcpHeader {
        /// Observed L4 byte length.
        len: usize,
    },
    /// TCP data offset nibble is `< 5` or exceeds the available L4 bytes.
    InvalidTcpDataOffset {
        /// Raw 4-bit TCP data offset value.
        data_offset: u8,
        /// Observed L4 byte length.
        l4_len: usize,
    },
    /// `GSO_TCPV4` frame carries disallowed `SYN` or `RST` TCP flags.
    InvalidGsoTcpFlags {
        /// Raw TCP flags byte.
        flags: u8,
    },
    /// `GSO_TCPV4` frame has zero bytes of TCP payload.
    EmptyTcpPayload,
    /// `virtio_net_hdr.hdr_len` does not equal `ip_hdr_len + tcp_hdr_len`.
    InvalidHeaderLen {
        /// Observed `hdr_len` field.
        hdr_len: u16,
        /// Parsed `ip_hdr_len + tcp_hdr_len`.
        expected: usize,
    },
    /// `gso_size` is `0`, `ext_mss` is `0`, or `gso_size > ext_mss`.
    InvalidGsoSize {
        /// Observed `gso_size` (or requested MSS).
        gso_size: u16,
        /// Configured external TCP MSS ceiling.
        ext_mss: u16,
    },
    /// `csum_start` or `csum_offset` violates §7.1 (`ip_hdr_len`, `16`) or overflows header bounds.
    InvalidChecksumOffsets {
        /// Observed `csum_start`.
        csum_start: u16,
        /// Observed `csum_offset`.
        csum_offset: u16,
        /// Expected `csum_start` (`ip_hdr_len`).
        expected_start: usize,
        /// Expected `csum_offset` (`16`).
        expected_offset: usize,
    },
}

impl From<NetError> for GsoError {
    fn from(err: NetError) -> Self {
        Self::InvalidVirtioHdr(err)
    }
}

impl From<PacketError> for GsoError {
    fn from(err: PacketError) -> Self {
        Self::InvalidIpv4(err)
    }
}

impl fmt::Display for GsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVirtioHdr(err) => write!(f, "invalid GSO virtio_net_hdr: {err}"),
            Self::InvalidIpv4(err) => write!(f, "invalid GSO IPv4 frame: {err:?}"),
            Self::WrongGsoType(gso) => write!(f, "expected GSO_TCPV4, got gso_type={gso:#x}"),
            Self::InvalidFlags(flags) => write!(f, "invalid GSO virtio_net_hdr.flags={flags:#x}"),
            Self::InvalidNumBuffers(n) => write!(f, "invalid GSO num_buffers={n}"),
            Self::PacketTooLarge { len, max } => {
                write!(f, "GSO packet too large: len={len}, max={max}")
            }
            Self::FragmentedIpv4 => f.write_str("GSO_TCPV4 packet must be unfragmented IPv4"),
            Self::NotTcp { protocol } => {
                write!(f, "GSO_TCPV4 packet must be TCP (6), got {protocol}")
            }
            Self::TruncatedTcpHeader { len } => {
                write!(f, "GSO_TCPV4 TCP header truncated: l4_len={len}")
            }
            Self::InvalidTcpDataOffset {
                data_offset,
                l4_len,
            } => write!(
                f,
                "GSO_TCPV4 invalid TCP data_offset={data_offset} for l4_len={l4_len}"
            ),
            Self::InvalidGsoTcpFlags { flags } => {
                write!(f, "GSO_TCPV4 forbids SYN/RST TCP flags, got {flags:#x}")
            }
            Self::EmptyTcpPayload => f.write_str("GSO_TCPV4 packet has empty TCP payload"),
            Self::InvalidHeaderLen { hdr_len, expected } => {
                write!(f, "GSO_TCPV4 hdr_len={hdr_len} != parsed {expected}")
            }
            Self::InvalidGsoSize { gso_size, ext_mss } => {
                write!(
                    f,
                    "GSO_TCPV4 gso_size={gso_size} outside 1..={ext_mss} (ext_mss)"
                )
            }
            Self::InvalidChecksumOffsets {
                csum_start,
                csum_offset,
                expected_start,
                expected_offset,
            } => write!(
                f,
                "GSO_TCPV4 bad checksum offsets start={csum_start} offset={csum_offset}, \
                 expected start={expected_start} offset={expected_offset}"
            ),
        }
    }
}

impl core::error::Error for GsoError {}

/// Computes the uncomplemented, folded 16-bit IPv4 pseudo-header sum for `GSO_TCPV4`
/// `NEEDS_CSUM` frames (Virtio 1.2 §5.1.6.2, matching `partition0-io::gro_receive`).
pub const fn tcpv4_gso_partial_checksum(src: [u8; 4], dst: [u8; 4], l4_len: u16) -> u16 {
    fold_ones_complement(ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, l4_len))
}

/// Validates a Hop-1 `GSO_TCPV4` frame and header against all design §7.1 invariants.
///
/// Checks:
/// - `ext_mss > 0`, `l3.len() <= MAX_GSO_TCPV4_PAYLOAD_LEN`, `gso_type == GSO_TCPV4`.
/// - Direction-appropriate `flags` and `num_buffers`:
///   - Tx (`is_tx == true`): `flags == NEEDS_CSUM`, `num_buffers == 0`.
///   - Rx (`is_tx == false`): `flags` in `{0, NEEDS_CSUM, DATA_VALID}`, `num_buffers <= 1`.
/// - Unfragmented IPv4 frame with `total_len == l3.len()` and `protocol == TCP`.
/// - Valid TCP header bounds (`20 <= data_offset * 4 <= l4.len()`), non-empty TCP payload,
///   and neither `SYN` nor `RST` set.
/// - `hdr.hdr_len == ip_hdr_len + tcp_hdr_len`.
/// - `0 < hdr.gso_size <= ext_mss`.
/// - When `is_tx` or `NEEDS_CSUM` is set (or on Rx when either offset is nonzero):
///   `csum_start == ip_hdr_len`, `csum_offset == 16`, and checked
///   `csum_start + csum_offset + 2 <= hdr.hdr_len`.
pub fn validate_gso_tcpv4_hdr(
    hdr: &VirtioNetHdr,
    l3: &[u8],
    ext_mss: u16,
    is_tx: bool,
) -> Result<GsoFrameInfo, GsoError> {
    if l3.len() > MAX_GSO_TCPV4_PAYLOAD_LEN {
        return Err(GsoError::PacketTooLarge {
            len: l3.len(),
            max: MAX_GSO_TCPV4_PAYLOAD_LEN,
        });
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        return Err(GsoError::WrongGsoType(hdr.gso_type));
    }

    if is_tx {
        if hdr.flags != VIRTIO_NET_HDR_F_NEEDS_CSUM {
            return Err(GsoError::InvalidFlags(hdr.flags));
        }
        if hdr.num_buffers != 0 {
            return Err(GsoError::InvalidNumBuffers(hdr.num_buffers));
        }
        hdr.validate_tx(l3.len())?;
    } else {
        let allowed = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;
        if (hdr.flags & !allowed) != 0 || (hdr.flags & allowed) == allowed {
            return Err(GsoError::InvalidFlags(hdr.flags));
        }
        if hdr.num_buffers > 1 {
            return Err(GsoError::InvalidNumBuffers(hdr.num_buffers));
        }
        hdr.validate_rx(l3.len())?;
    }

    if ext_mss == 0 || hdr.gso_size == 0 || hdr.gso_size > ext_mss {
        return Err(GsoError::InvalidGsoSize {
            gso_size: hdr.gso_size,
            ext_mss,
        });
    }

    let info = validate_ipv4_l3_frame(l3)?;
    if info.is_fragmented {
        return Err(GsoError::FragmentedIpv4);
    }
    if info.protocol != IP_PROTO_TCP {
        return Err(GsoError::NotTcp {
            protocol: info.protocol,
        });
    }

    let l4 = &l3[info.hdr_len..];
    if l4.len() < MIN_TCP_HDR_LEN {
        return Err(GsoError::TruncatedTcpHeader { len: l4.len() });
    }
    let data_offset = l4[12] >> 4;
    let tcp_hdr_len = usize::from(data_offset) * 4;
    if tcp_hdr_len < MIN_TCP_HDR_LEN || tcp_hdr_len > l4.len() {
        return Err(GsoError::InvalidTcpDataOffset {
            data_offset,
            l4_len: l4.len(),
        });
    }
    let tcp_flags = l4[13];
    if (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
        return Err(GsoError::InvalidGsoTcpFlags { flags: tcp_flags });
    }
    let tcp_payload_len = l4.len() - tcp_hdr_len;
    if tcp_payload_len == 0 {
        return Err(GsoError::EmptyTcpPayload);
    }

    let total_hdr_len =
        info.hdr_len
            .checked_add(tcp_hdr_len)
            .ok_or(GsoError::InvalidHeaderLen {
                hdr_len: hdr.hdr_len,
                expected: usize::MAX,
            })?;
    if usize::from(hdr.hdr_len) != total_hdr_len {
        return Err(GsoError::InvalidHeaderLen {
            hdr_len: hdr.hdr_len,
            expected: total_hdr_len,
        });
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
        if start != info.hdr_len || offset != TCP_CSUM_OFFSET || !end_ok {
            return Err(GsoError::InvalidChecksumOffsets {
                csum_start: hdr.csum_start,
                csum_offset: hdr.csum_offset,
                expected_start: info.hdr_len,
                expected_offset: TCP_CSUM_OFFSET,
            });
        }
    }

    Ok(GsoFrameInfo {
        ip_hdr_len: info.hdr_len,
        tcp_hdr_len,
        total_hdr_len,
        tcp_payload_len,
        gso_size: hdr.gso_size,
        tcp_flags,
    })
}

/// Prepares an outbound TCPv4 super-segment for `VIRTIO_NET_HDR_GSO_TCPV4` transmission.
///
/// Clamps `requested_gso_size` to `ext_mss` (rejecting `0`), writes the uncomplemented folded
/// IPv4 pseudo-header sum into the TCP checksum field (Virtio 1.2 §5.1.6.2), constructs the
/// matching `VirtioNetHdr`, and re-validates all §7.1 invariants before returning.
pub fn prepare_tx_gso_tcpv4(
    l3: &mut [u8],
    requested_gso_size: u16,
    ext_mss: u16,
) -> Result<VirtioNetHdr, GsoError> {
    if ext_mss == 0 || requested_gso_size == 0 {
        return Err(GsoError::InvalidGsoSize {
            gso_size: requested_gso_size,
            ext_mss,
        });
    }
    if l3.len() > MAX_GSO_TCPV4_PAYLOAD_LEN {
        return Err(GsoError::PacketTooLarge {
            len: l3.len(),
            max: MAX_GSO_TCPV4_PAYLOAD_LEN,
        });
    }

    let info = validate_ipv4_l3_frame(l3)?;
    if info.is_fragmented {
        return Err(GsoError::FragmentedIpv4);
    }
    if info.protocol != IP_PROTO_TCP {
        return Err(GsoError::NotTcp {
            protocol: info.protocol,
        });
    }

    let l4_len = l3.len() - info.hdr_len;
    if l4_len < MIN_TCP_HDR_LEN {
        return Err(GsoError::TruncatedTcpHeader { len: l4_len });
    }
    let data_offset = l3[info.hdr_len + 12] >> 4;
    let tcp_hdr_len = usize::from(data_offset) * 4;
    if tcp_hdr_len < MIN_TCP_HDR_LEN || tcp_hdr_len > l4_len {
        return Err(GsoError::InvalidTcpDataOffset {
            data_offset,
            l4_len,
        });
    }
    let tcp_flags = l3[info.hdr_len + 13];
    if (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
        return Err(GsoError::InvalidGsoTcpFlags { flags: tcp_flags });
    }
    if l4_len == tcp_hdr_len {
        return Err(GsoError::EmptyTcpPayload);
    }

    let l4_len_u16 = u16::try_from(l4_len).map_err(|_| GsoError::PacketTooLarge {
        len: l3.len(),
        max: MAX_GSO_TCPV4_PAYLOAD_LEN,
    })?;
    let total_hdr_len = info.hdr_len + tcp_hdr_len;
    let hdr_len_u16 = u16::try_from(total_hdr_len).map_err(|_| GsoError::InvalidHeaderLen {
        hdr_len: u16::MAX,
        expected: total_hdr_len,
    })?;
    let csum_start_u16 = u16::try_from(info.hdr_len).map_err(|_| GsoError::InvalidHeaderLen {
        hdr_len: u16::MAX,
        expected: info.hdr_len,
    })?;
    let gso_size = requested_gso_size.min(ext_mss);

    let partial = tcpv4_gso_partial_checksum(info.src, info.dst, l4_len_u16);
    let csum_pos = info.hdr_len + TCP_CSUM_OFFSET;
    l3[csum_pos..csum_pos + 2].copy_from_slice(&partial.to_be_bytes());

    let hdr = VirtioNetHdr::tcpv4_gso(
        hdr_len_u16,
        gso_size,
        csum_start_u16,
        TCP_CSUM_OFFSET as u16,
    );
    validate_gso_tcpv4_hdr(&hdr, l3, ext_mss, true)?;
    Ok(hdr)
}

/// Validates an inbound Hop-1 `GSO_TCPV4` super-segment against all §7.1 invariants and, when
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` is set, completes the TCP checksum using the wire partial
/// pseudo-header seed (never recomputing the pseudo-header from scratch, so a corrupted partial
/// seed is caught by `smoltcp`'s `Checksum::Rx` check instead of being laundered).
///
/// When `NEEDS_CSUM` is clear (`flags == 0` or `DATA_VALID`), the wire TCP checksum is left
/// untouched so corrupt segments are rejected by `smoltcp`.
pub fn validate_and_prepare_rx_gso_tcpv4(
    hdr: &VirtioNetHdr,
    l3: &mut [u8],
    ext_mss: u16,
) -> Result<GsoFrameInfo, GsoError> {
    let info = validate_gso_tcpv4_hdr(hdr, l3, ext_mss, false)?;
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        let csum_pos = info.ip_hdr_len + TCP_CSUM_OFFSET;
        let seed = u16::from_be_bytes([l3[csum_pos], l3[csum_pos + 1]]);
        l3[csum_pos] = 0;
        l3[csum_pos + 1] = 0;
        let csum = fold_checksum(ones_complement_sum(u32::from(seed), &l3[info.ip_hdr_len..]));
        l3[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
    }
    Ok(info)
}
