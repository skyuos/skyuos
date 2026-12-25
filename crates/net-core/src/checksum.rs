//! Pure-Rust, panic-free RFC 1071 checksum and IPv4 L3 framing helpers.
//!
//! Used in `NET01` to validate inbound L3 frames and complete `VIRTIO_NET_HDR_F_NEEDS_CSUM`
//! partial checksums on non-GSO (`GSO_NONE`) frames before passing them to `smoltcp` (whose
//! [`smoltcp::phy::ChecksumCapabilities`] runs honest software verification on Rx and full
//! computation on Tx). The pseudo-header and folding helpers are also reusable by `NET02`
//! for partial TCP checksum generation on `GSO_TCPV4` super-segments.

use virtio_guest::net::{VirtioNetHdr, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE};

/// Minimum IPv4 header length in bytes (no options, `IHL == 5`).
pub const MIN_IPV4_HDR_LEN: usize = 20;

/// Maximum IPv4 header length in bytes (`IHL == 15`).
pub const MAX_IPV4_HDR_LEN: usize = 60;

/// IPv4 protocol number for ICMPv4.
pub const IP_PROTO_ICMP: u8 = 1;

/// IPv4 protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;

/// IPv4 protocol number for UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// Byte offset of the 16-bit checksum field inside a UDP header.
pub const UDP_CSUM_OFFSET: usize = 6;

/// Byte offset of the 16-bit checksum field inside a TCP header.
pub const TCP_CSUM_OFFSET: usize = 16;

/// IPv4 fragmentation/flags mask covering MF (`0x2000`) and fragment offset (`0x1FFF`).
const IPV4_FRAG_MASK: u16 = 0x3FFF;

/// Error returned when validating IPv4 framing or completing a partial checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketError {
    /// Payload is empty.
    EmptyPacket,
    /// Payload is shorter than the minimum 20-byte IPv4 header.
    TooShort {
        /// Observed packet length in bytes.
        len: usize,
    },
    /// IP version nibble is not `4`.
    NotIpv4 {
        /// Observed version nibble.
        version: u8,
    },
    /// IPv4 IHL is `< 5` or exceeds the available packet bytes.
    InvalidIhl {
        /// Observed `IHL` value in 32-bit words.
        ihl: u8,
        /// Observed packet length in bytes.
        len: usize,
    },
    /// IPv4 `total_len` is smaller than `ihl * 4` or does not match the frame length.
    InvalidTotalLen {
        /// `total_len` field from the IPv4 header.
        total_len: u16,
        /// Byte length of the IPv4 header (`ihl * 4`).
        hdr_len: usize,
        /// Observed frame length in bytes.
        frame_len: usize,
    },
    /// Partial checksum completion was requested for a GSO frame (`gso_type != GSO_NONE`).
    UnsupportedGsoType(u8),
    /// Checksum offsets from `virtio_net_hdr` overflow or lie outside the packet.
    InvalidChecksumOffsets {
        /// `csum_start` offset from `virtio_net_hdr`.
        csum_start: u16,
        /// `csum_offset` relative to `csum_start`.
        csum_offset: u16,
        /// Packet length in bytes.
        len: usize,
    },
}

/// Parsed minimal metadata for an IPv4 L3 packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4HeaderInfo {
    /// Header length in bytes (`20..=60`).
    pub hdr_len: usize,
    /// Total IPv4 packet length in bytes (guaranteed equal to the validated slice length).
    pub total_len: usize,
    /// Transport protocol number (`1` = ICMP, `6` = TCP, `17` = UDP, ...).
    pub protocol: u8,
    /// Source IPv4 address.
    pub src: [u8; 4],
    /// Destination IPv4 address.
    pub dst: [u8; 4],
    /// `true` when either MF is set or the fragment offset is nonzero.
    pub is_fragmented: bool,
}

/// Validates basic IPv4 L3 framing on a Hop-1 payload (no Ethernet header).
///
/// Enforces:
/// - `20 <= l3.len()`
/// - `version == 4`
/// - `ihl >= 5` and `ihl * 4 <= l3.len()`
/// - `total_len >= ihl * 4` and `total_len == l3.len()` (no truncation or trailing garbage)
pub fn validate_ipv4_l3_frame(l3: &[u8]) -> Result<Ipv4HeaderInfo, PacketError> {
    if l3.is_empty() {
        return Err(PacketError::EmptyPacket);
    }
    if l3.len() < MIN_IPV4_HDR_LEN {
        return Err(PacketError::TooShort { len: l3.len() });
    }
    let version = l3[0] >> 4;
    if version != 4 {
        return Err(PacketError::NotIpv4 { version });
    }
    let ihl = l3[0] & 0x0F;
    let hdr_len = (ihl as usize) * 4;
    if ihl < 5 || hdr_len > l3.len() {
        return Err(PacketError::InvalidIhl { ihl, len: l3.len() });
    }
    let total_len = u16::from_be_bytes([l3[2], l3[3]]);
    if (total_len as usize) < hdr_len || (total_len as usize) != l3.len() {
        return Err(PacketError::InvalidTotalLen {
            total_len,
            hdr_len,
            frame_len: l3.len(),
        });
    }
    let flags_frag = u16::from_be_bytes([l3[6], l3[7]]);
    let protocol = l3[9];
    let src = [l3[12], l3[13], l3[14], l3[15]];
    let dst = [l3[16], l3[17], l3[18], l3[19]];
    Ok(Ipv4HeaderInfo {
        hdr_len,
        total_len: total_len as usize,
        protocol,
        src,
        dst,
        is_fragmented: (flags_frag & IPV4_FRAG_MASK) != 0,
    })
}

/// Accumulates big-endian 16-bit words of `data` into an RFC 1071 ones'-complement sum.
///
/// Uses a `u64` accumulator and folds carries before returning so chained calls over long
/// buffers never lose carries. An odd trailing byte is treated as the high byte of a
/// zero-padded 16-bit word, so callers must only pass an even-length prefix when chaining
/// multiple chunks.
pub fn ones_complement_sum(initial: u32, data: &[u8]) -> u32 {
    let mut sum = u64::from(initial);
    let (pairs, remainder) = data.as_chunks::<2>();
    for &pair in pairs {
        sum += u64::from(u16::from_be_bytes(pair));
    }
    if let Some(&tail) = remainder.first() {
        sum += u64::from(u16::from_be_bytes([tail, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u32
}

/// Folds a 32-bit ones'-complement accumulator to 16 bits without inverting (used for the
/// uncomplemented IPv4 pseudo-header sum required by Virtio 1.2 §5.1.6.2 `NEEDS_CSUM`).
pub const fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// Folds a 32-bit ones'-complement accumulator to 16 bits and returns its bitwise inverse.
pub const fn fold_checksum(sum: u32) -> u16 {
    !fold_ones_complement(sum)
}

/// Computes the uncomplemented RFC 1071 IPv4 pseudo-header sum for TCP/UDP checksums.
pub const fn ipv4_pseudo_header_sum(src: [u8; 4], dst: [u8; 4], protocol: u8, l4_len: u16) -> u32 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += protocol as u32;
    sum += l4_len as u32;
    sum
}

/// Computes the RFC 1071 header checksum over an IPv4 header slice (treating bytes 10..12 as 0).
///
/// Returns `None` if `hdr.len()` is outside `20..=60` or not a multiple of 4.
pub fn ipv4_header_checksum(hdr: &[u8]) -> Option<u16> {
    if !(MIN_IPV4_HDR_LEN..=MAX_IPV4_HDR_LEN).contains(&hdr.len()) || !hdr.len().is_multiple_of(4) {
        return None;
    }
    let sum = ones_complement_sum(0, &hdr[..10]);
    let sum = ones_complement_sum(sum, &hdr[12..]);
    Some(fold_checksum(sum))
}

/// Verifies the IPv4 header checksum of a validated L3 packet slice.
pub fn verify_ipv4_header_checksum(l3: &[u8]) -> bool {
    let Ok(info) = validate_ipv4_l3_frame(l3) else {
        return false;
    };
    fold_checksum(ones_complement_sum(0, &l3[..info.hdr_len])) == 0
}

/// Verifies an IPv4 L4 checksum (TCP, UDP, or ICMPv4) for an unfragmented IPv4 packet.
///
/// For UDP, a wire checksum of `0x0000` is accepted per RFC 768 (checksum absent). For
/// protocols other than ICMPv4, TCP, and UDP, returns `true`. Fragmented packets return
/// `true` because the transport header/checksum cannot be checked on an isolated fragment.
pub fn verify_l4_checksum(l3: &[u8]) -> bool {
    let Ok(info) = validate_ipv4_l3_frame(l3) else {
        return false;
    };
    if info.is_fragmented {
        return true;
    }
    let l4 = &l3[info.hdr_len..];
    let Ok(l4_len) = u16::try_from(l4.len()) else {
        return false;
    };
    match info.protocol {
        IP_PROTO_ICMP => {
            if l4.len() < 4 {
                return false;
            }
            fold_checksum(ones_complement_sum(0, l4)) == 0
        }
        IP_PROTO_TCP => {
            if l4.len() < 20 {
                return false;
            }
            let pseudo = ipv4_pseudo_header_sum(info.src, info.dst, info.protocol, l4_len);
            fold_checksum(ones_complement_sum(pseudo, l4)) == 0
        }
        IP_PROTO_UDP => {
            if l4.len() < 8 {
                return false;
            }
            let wire_csum = u16::from_be_bytes([l4[UDP_CSUM_OFFSET], l4[UDP_CSUM_OFFSET + 1]]);
            if wire_csum == 0 {
                return true;
            }
            let pseudo = ipv4_pseudo_header_sum(info.src, info.dst, info.protocol, l4_len);
            fold_checksum(ones_complement_sum(pseudo, l4)) == 0
        }
        _ => true,
    }
}

/// Computes and writes the full RFC 1071 TCP checksum into an unfragmented IPv4/TCP frame.
///
/// Used when `smoltcp` runs with `Checksum::Rx` on TCP (required by `segmentation-offload`)
/// to finalize non-GSO outbound TCP segments and to complete inbound `GSO_TCPV4` frames
/// carrying `VIRTIO_NET_HDR_F_NEEDS_CSUM`.
pub fn fill_tcp_checksum_ipv4(l3: &mut [u8]) -> Result<(), PacketError> {
    let info = validate_ipv4_l3_frame(l3)?;
    if info.is_fragmented || info.protocol != IP_PROTO_TCP {
        return Ok(());
    }
    let frame_len = l3.len();
    let l4 = &mut l3[info.hdr_len..];
    if l4.len() < 20 {
        return Err(PacketError::TooShort { len: l4.len() });
    }
    let l4_len = u16::try_from(l4.len()).map_err(|_| PacketError::InvalidTotalLen {
        total_len: u16::MAX,
        hdr_len: info.hdr_len,
        frame_len,
    })?;
    l4[TCP_CSUM_OFFSET] = 0;
    l4[TCP_CSUM_OFFSET + 1] = 0;
    let pseudo = ipv4_pseudo_header_sum(info.src, info.dst, info.protocol, l4_len);
    let csum = fold_checksum(ones_complement_sum(pseudo, l4));
    l4[TCP_CSUM_OFFSET..TCP_CSUM_OFFSET + 2].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Completes a Virtio 1.2 partial checksum in place for a non-GSO (`GSO_NONE`) packet.
///
/// When [`VIRTIO_NET_HDR_F_NEEDS_CSUM`] is clear, this is a no-op returning `Ok(())`.
/// When set on a `GSO_NONE` packet, validates `csum_start` and `csum_offset` bounds,
/// zeroes the 16-bit target field, computes the RFC 1071 ones'-complement checksum over
/// `&l3[csum_start..]`, and writes the result (converting `0x0000` to `0xFFFF` for IPv4
/// UDP per RFC 768).
pub fn complete_partial_checksum(hdr: &VirtioNetHdr, l3: &mut [u8]) -> Result<(), PacketError> {
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0 {
        return Ok(());
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE {
        return Err(PacketError::UnsupportedGsoType(hdr.gso_type));
    }
    let start = hdr.csum_start as usize;
    let offset = hdr.csum_offset as usize;
    let field_pos = start
        .checked_add(offset)
        .ok_or(PacketError::InvalidChecksumOffsets {
            csum_start: hdr.csum_start,
            csum_offset: hdr.csum_offset,
            len: l3.len(),
        })?;
    let field_end = field_pos
        .checked_add(2)
        .ok_or(PacketError::InvalidChecksumOffsets {
            csum_start: hdr.csum_start,
            csum_offset: hdr.csum_offset,
            len: l3.len(),
        })?;
    if start >= l3.len() || field_end > l3.len() {
        return Err(PacketError::InvalidChecksumOffsets {
            csum_start: hdr.csum_start,
            csum_offset: hdr.csum_offset,
            len: l3.len(),
        });
    }

    let info = validate_ipv4_l3_frame(l3).ok();
    let is_udp = matches!(
        info,
        Some(i)
            if !i.is_fragmented
                && i.protocol == IP_PROTO_UDP
                && start == i.hdr_len
                && offset == UDP_CSUM_OFFSET
    );

    // Zero the checksum field before summing to compute the fresh ones'-complement value.
    // Note: Virtio 1.2 §5.1.6.2 guarantees `l3[field_pos..field_end]` already holds the
    // uncomplemented pseudo-header sum for TCP/UDP. We compute the full RFC 1071 checksum
    // over `l3[start..]` using the pseudo-header when IPv4 TCP/UDP offsets match, or the
    // direct range with its seeded partial sum otherwise.
    let mut csum = if let Some(i) = info.filter(|i| {
        !i.is_fragmented
            && l3.len() <= u16::MAX as usize
            && ((i.protocol == IP_PROTO_TCP && start == i.hdr_len && offset == TCP_CSUM_OFFSET)
                || (i.protocol == IP_PROTO_UDP && start == i.hdr_len && offset == UDP_CSUM_OFFSET))
    }) {
        let l4_len = (l3.len() - i.hdr_len) as u16;
        l3[field_pos] = 0;
        l3[field_pos + 1] = 0;
        let pseudo = ipv4_pseudo_header_sum(i.src, i.dst, i.protocol, l4_len);
        fold_checksum(ones_complement_sum(pseudo, &l3[start..]))
    } else {
        // Generic Virtio partial checksum completion: the target 16-bit field must be at an
        // even offset relative to `csum_start` and initially hold the seeded partial sum.
        if !offset.is_multiple_of(2) {
            return Err(PacketError::InvalidChecksumOffsets {
                csum_start: hdr.csum_start,
                csum_offset: hdr.csum_offset,
                len: l3.len(),
            });
        }
        let seed = u16::from_be_bytes([l3[field_pos], l3[field_pos + 1]]);
        l3[field_pos] = 0;
        l3[field_pos + 1] = 0;
        let sum = ones_complement_sum(u32::from(seed), &l3[start..]);
        fold_checksum(sum)
    };

    if is_udp && csum == 0 {
        csum = 0xFFFF;
    }
    let bytes = csum.to_be_bytes();
    l3[field_pos] = bytes[0];
    l3[field_pos + 1] = bytes[1];
    Ok(())
}

/// Returns the TCP payload length for an unfragmented IPv4 TCP packet, or `None` for other
/// protocols, fragmented packets, or malformed TCP headers.
pub fn tcp_payload_len(l3: &[u8]) -> Option<usize> {
    let info = validate_ipv4_l3_frame(l3).ok()?;
    if info.is_fragmented || info.protocol != IP_PROTO_TCP {
        return None;
    }
    let l4 = l3.get(info.hdr_len..)?;
    if l4.len() < 20 {
        return None;
    }
    let data_offset = ((l4[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > l4.len() {
        return None;
    }
    Some(l4.len() - data_offset)
}

/// Clamps TCP MSS option(s) (`kind = 2, len = 4`) on an unfragmented IPv4 TCP `SYN` or
/// `SYN-ACK` segment down to at most `max_mss`, updating the TCP checksum incrementally per
/// RFC 1624 (preserving any pre-existing checksum error rather than laundering corrupt frames).
///
/// Handles both even- and odd-aligned MSS options safely. Returns `Ok(true)` if at least one
/// MSS option was clamped, or `Ok(false)` when no modification was needed.
pub fn clamp_tcp_mss_ipv4(l3: &mut [u8], max_mss: u16) -> Result<bool, PacketError> {
    let info = validate_ipv4_l3_frame(l3)?;
    if info.is_fragmented || info.protocol != IP_PROTO_TCP {
        return Ok(false);
    }
    let l4 = &mut l3[info.hdr_len..];
    if l4.len() < 20 {
        return Ok(false);
    }
    // Only clamp SYN / SYN-ACK packets (RFC 793 SYN flag = bit 1 of flags byte).
    if (l4[13] & 0x02) == 0 {
        return Ok(false);
    }
    let data_offset = ((l4[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > l4.len() {
        return Ok(false);
    }

    let mut clamped = false;
    let mut i = 20usize;
    while i < data_offset {
        let kind = l4[i];
        if kind == 0 {
            // End of option list (EOL).
            break;
        }
        if kind == 1 {
            // No-operation (NOP).
            i += 1;
            continue;
        }
        if i + 1 >= data_offset {
            break;
        }
        let opt_len = l4[i + 1] as usize;
        if opt_len < 2 || i + opt_len > data_offset {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let val_off = i + 2;
            let cur_mss = u16::from_be_bytes([l4[val_off], l4[val_off + 1]]);
            if cur_mss > max_mss {
                let new_bytes = max_mss.to_be_bytes();
                let old_csum = u16::from_be_bytes([l4[TCP_CSUM_OFFSET], l4[TCP_CSUM_OFFSET + 1]]);
                let new_csum = if val_off.is_multiple_of(2) {
                    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
                    let sum = u32::from(!old_csum) + u32::from(!cur_mss) + u32::from(max_mss);
                    l4[val_off] = new_bytes[0];
                    l4[val_off + 1] = new_bytes[1];
                    fold_checksum(sum)
                } else {
                    // Odd-aligned option straddles two 16-bit checksum words.
                    let prev_byte = l4[val_off - 1];
                    let next_byte = l4.get(val_off + 2).copied().unwrap_or(0);
                    let old_w1 = u16::from_be_bytes([prev_byte, l4[val_off]]);
                    let old_w2 = u16::from_be_bytes([l4[val_off + 1], next_byte]);
                    let new_w1 = u16::from_be_bytes([prev_byte, new_bytes[0]]);
                    let new_w2 = u16::from_be_bytes([new_bytes[1], next_byte]);
                    l4[val_off] = new_bytes[0];
                    l4[val_off + 1] = new_bytes[1];
                    let sum = u32::from(!old_csum)
                        + u32::from(!old_w1)
                        + u32::from(new_w1)
                        + u32::from(!old_w2)
                        + u32::from(new_w2);
                    fold_checksum(sum)
                };
                l4[TCP_CSUM_OFFSET..TCP_CSUM_OFFSET + 2].copy_from_slice(&new_csum.to_be_bytes());
                clamped = true;
            }
        }
        i += opt_len;
    }

    Ok(clamped)
}
