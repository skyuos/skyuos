//! `virtio-net` L3 device backend with `virtio_net_hdr` validation and bidirectional MSS clamping.
//!
//! Implements the Partition 0 Hop 1 (guest <-> Partition 0) contract from design
//! §5 and §7.1:
//! - Every frame is copied **once** from the untrusted agent arena into a
//!   private buffer before any header field, IPv4/TCP length, flag, offset, or
//!   option byte is inspected (no double-fetch / TOCTOU).
//! - Enforces the four §7.1 `virtio_net_hdr` checks on TSO4 super-segments
//!   (and strict flag/`gso_type`/`gso_size`/checksum-offset bounds on
//!   `GSO_NONE` frames):
//!   1. `hdr_len == ip_hdr_len + tcp_hdr_len` (IPv4 `IHL * 4` + TCP `data_offset * 4`);
//!   2. `0 < gso_size <= ext_mss` for `VIRTIO_NET_HDR_GSO_TCPV4`, and
//!      `gso_size == 0` for `VIRTIO_NET_HDR_GSO_NONE`;
//!   3. IPv4 header is unfragmented (`MF == 0`, fragment offset `0`) and
//!      `total_len == payload.len()`;
//!   4. `csum_start == ip_hdr_len` and `csum_offset == 16` (TCP checksum field)
//!      with checked in-bounds arithmetic.
//! - Clamps TCP `MSS` options (`kind = 2, len = 4`) above `ext_mss` on both
//!   `SYN` and `SYN-ACK` segments in **both** directions (Tx guest -> upstream
//!   and Rx upstream -> guest). When `VIRTIO_NET_HDR_F_NEEDS_CSUM` is clear,
//!   updates the TCP checksum incrementally per RFC 1624 (`~(~HC + ~m + m')`),
//!   handling both even and odd option alignments; when `NEEDS_CSUM` is set,
//!   leaves the partial pseudo-header checksum untouched.
//! - On any TX validation failure, increments drop counters and completes the
//!   ring descriptor with `written_len = 0` so no in-flight descriptor slot is
//!   ever leaked.

use alloc::vec::Vec;
use core::fmt;

use frame_api::P0Frame;
use frame_api::UntypedSliceOps;
use hv_abi::{ArenaRegion, ARENA_NET_SLOT_SIZE, EV_VIRTIO_NET};

use crate::device_ring::{
    DescriptorChain, DeviceRingError, DeviceSplitRing, EventInjector, P0FrameEventInjector,
};

/// Size in bytes of the Virtio 1.2 §5.1.6 `struct virtio_net_hdr` (with `num_buffers`).
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Virtio 1.2 §5.1.6: packet requires checksum completion at `csum_start + csum_offset`.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

/// Virtio 1.2 §5.1.6: packet checksum was already validated by the device/peer (RX only).
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;

/// Bitmask of `virtio_net_hdr.flags` bits recognized by the pinned SkyuOS profile.
pub const VIRTIO_NET_HDR_F_KNOWN_MASK: u8 =
    VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;

/// Virtio 1.2 §5.1.6: no GSO segmentation requested.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;

/// Virtio 1.2 §5.1.6: TCPv4 GSO super-segment.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;

/// Maximum IPv4 L3 packet payload size in bytes (`hv_abi::ARENA_NET_SLOT_SIZE` = 65,536).
pub const NET_MAX_PACKET_SIZE: usize = ARENA_NET_SLOT_SIZE;

/// Maximum total Hop 1 frame size (`VIRTIO_NET_HDR_LEN + NET_MAX_PACKET_SIZE`).
pub const MAX_NET_FRAME_LEN: usize = VIRTIO_NET_HDR_LEN + NET_MAX_PACKET_SIZE;

/// Minimum IPv4 header length in bytes (`IHL = 5`).
pub const IPV4_MIN_HDR_LEN: usize = 20;

/// IPv4 protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;

/// IPv4 protocol number for UDP.
const IP_PROTO_UDP: u8 = 17;

/// IPv4 flags/fragment-offset mask covering `MF` (bit 13) and fragment offset (bits 12..0).
pub const IPV4_FRAG_MASK: u16 = 0x3FFF;

/// Minimum TCP header length in bytes (`data_offset = 5`).
pub const TCP_MIN_HDR_LEN: usize = 20;

/// Byte offset of the TCP checksum field within the TCP header.
pub const TCP_CSUM_OFFSET: u16 = 16;

/// Minimum UDP header length in bytes.
const UDP_MIN_HDR_LEN: usize = 8;

/// Byte offset of the UDP checksum field within the UDP header.
const UDP_CSUM_OFFSET: u16 = 6;

/// TCP header `SYN` control bit (`0x02`). Matches both `SYN` and `SYN-ACK`.
pub const TCP_FLAG_SYN: u8 = 0x02;

/// TCP option kind: End of Option List.
pub const TCP_OPT_EOL: u8 = 0;

/// TCP option kind: No-Operation.
pub const TCP_OPT_NOP: u8 = 1;

/// TCP option kind: Maximum Segment Size.
pub const TCP_OPT_MSS: u8 = 2;

/// Expected byte length of the TCP MSS option (`kind`, `len`, `mss_hi`, `mss_lo`).
pub const TCP_OPT_MSS_LEN: u8 = 4;

/// Decoded Virtio 1.2 §5.1.6 `struct virtio_net_hdr` (12 bytes, little-endian on wire).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VirtioNetHdr {
    /// Offload flags (`0`, [`VIRTIO_NET_HDR_F_NEEDS_CSUM`], or RX-only [`VIRTIO_NET_HDR_F_DATA_VALID`]).
    pub flags: u8,
    /// Segmentation type ([`VIRTIO_NET_HDR_GSO_NONE`] or [`VIRTIO_NET_HDR_GSO_TCPV4`]).
    pub gso_type: u8,
    /// Combined L3+L4 header length (no Ethernet header on Hop 1).
    pub hdr_len: u16,
    /// Maximum segment payload size for GSO (`0` when `GSO_NONE`).
    pub gso_size: u16,
    /// Offset from start of IPv4 header where checksum calculation begins.
    pub csum_start: u16,
    /// Offset from `csum_start` to the 16-bit checksum field.
    pub csum_offset: u16,
    /// Number of merged RX buffers (`0` when unused on Hop 1 TX).
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    /// Encodes this header into its 12-byte little-endian wire representation.
    pub const fn encode(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let hdr_len = self.hdr_len.to_le_bytes();
        let gso_size = self.gso_size.to_le_bytes();
        let csum_start = self.csum_start.to_le_bytes();
        let csum_offset = self.csum_offset.to_le_bytes();
        let num_buffers = self.num_buffers.to_le_bytes();
        [
            self.flags,
            self.gso_type,
            hdr_len[0],
            hdr_len[1],
            gso_size[0],
            gso_size[1],
            csum_start[0],
            csum_start[1],
            csum_offset[0],
            csum_offset[1],
            num_buffers[0],
            num_buffers[1],
        ]
    }

    /// Decodes a 12-byte little-endian header from a private snapshot buffer.
    pub const fn decode(raw: &[u8; VIRTIO_NET_HDR_LEN]) -> Self {
        Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: u16::from_le_bytes([raw[2], raw[3]]),
            gso_size: u16::from_le_bytes([raw[4], raw[5]]),
            csum_start: u16::from_le_bytes([raw[6], raw[7]]),
            csum_offset: u16::from_le_bytes([raw[8], raw[9]]),
            num_buffers: u16::from_le_bytes([raw[10], raw[11]]),
        }
    }
}

/// Direction of packet traversal across Partition 0's `virtio-net` backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetDirection {
    /// Guest transmit -> upstream network.
    Tx,
    /// Upstream network -> guest receive.
    Rx,
}

/// Reason a `virtio-net` frame or descriptor chain was rejected and dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetDropReason {
    /// `DeviceSplitRing` rejected the descriptor chain before payload copy.
    MalformedRingChain,
    /// TX chain contained a writable descriptor or RX chain contained a read-only descriptor.
    InvalidDescriptorDirection,
    /// Frame was shorter than [`VIRTIO_NET_HDR_LEN`].
    FrameTooShort,
    /// Frame payload exceeded [`NET_MAX_PACKET_SIZE`].
    FrameTooLarge,
    /// `virtio_net_hdr.flags` contained unknown or invalid flag combinations.
    InvalidFlags,
    /// `virtio_net_hdr.gso_type` was not `GSO_NONE` or `GSO_TCPV4`.
    InvalidGsoType,
    /// `GSO_TCPV4` transmit frame lacked `VIRTIO_NET_HDR_F_NEEDS_CSUM`.
    MissingNeedsCsum,
    /// Payload was not IPv4 (`version != 4`).
    NotIpv4,
    /// IPv4 or TCP header did not fit within the frame buffer.
    TruncatedHeader,
    /// `hdr_len`, IPv4 `IHL`, or TCP `data_offset` was invalid or mismatched.
    BadHeaderLength,
    /// IPv4 `total_length` did not match the packet buffer length.
    Ipv4LengthMismatch,
    /// IPv4 header had `MF` set or non-zero fragment offset.
    FragmentedIpv4,
    /// `GSO_TCPV4` frame did not carry TCP (`protocol != 6`).
    NotTcp,
    /// `gso_size` was `0` or `> ext_mss` for `GSO_TCPV4`, or non-zero for `GSO_NONE`.
    InvalidGsoSize,
    /// `csum_start`/`csum_offset` mismatched the L4 header or overflowed packet bounds.
    InvalidChecksumOffset,
    /// TCP SYN/SYN-ACK option list contained a truncated, zero-length, or invalid MSS option.
    MalformedTcpOption,
    /// Guest RX descriptor chain was smaller than the validated frame.
    BufferTooSmall,
}

impl fmt::Display for NetDropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::MalformedRingChain => "malformed descriptor chain",
            Self::InvalidDescriptorDirection => "invalid descriptor read/write direction",
            Self::FrameTooShort => "frame shorter than virtio_net_hdr",
            Self::FrameTooLarge => "frame exceeds maximum L3 packet size",
            Self::InvalidFlags => "invalid virtio_net_hdr flags",
            Self::InvalidGsoType => "unsupported virtio_net_hdr gso_type",
            Self::MissingNeedsCsum => "GSO_TCPV4 frame missing VIRTIO_NET_HDR_F_NEEDS_CSUM",
            Self::NotIpv4 => "payload is not IPv4",
            Self::TruncatedHeader => "truncated IPv4 or L4 header",
            Self::BadHeaderLength => "invalid or mismatched hdr_len / IHL / TCP data_offset",
            Self::Ipv4LengthMismatch => "IPv4 total_length does not match buffer length",
            Self::FragmentedIpv4 => "fragmented IPv4 packet is rejected",
            Self::NotTcp => "GSO_TCPV4 packet is not TCP",
            Self::InvalidGsoSize => "invalid gso_size for gso_type / ext_mss",
            Self::InvalidChecksumOffset => "invalid or out-of-bounds csum_start / csum_offset",
            Self::MalformedTcpOption => "malformed TCP option list on SYN/SYN-ACK",
            Self::BufferTooSmall => "RX descriptor buffer too small for frame",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for NetDropReason {}

/// Summary returned for a frame that passed validation (and optional MSS clamping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedNetFrame {
    /// Decoded `virtio_net_hdr`.
    pub hdr: VirtioNetHdr,
    /// Parsed IPv4 header length in bytes (`IHL * 4`).
    pub ip_hdr_len: usize,
    /// Parsed TCP header length in bytes (`data_offset * 4`) when the frame is
    /// an unfragmented TCP segment.
    pub tcp_hdr_len: Option<usize>,
    /// Length of the IPv4 payload slice (excluding the 12-byte `virtio_net_hdr`).
    pub payload_len: usize,
    /// `true` if a TCP MSS option on SYN/SYN-ACK was clamped to `ext_mss`.
    pub mss_clamped: bool,
    /// Original MSS value before clamping, when `mss_clamped` is `true`.
    pub old_mss: Option<u16>,
    /// New MSS value after clamping, when `mss_clamped` is `true`.
    pub new_mss: Option<u16>,
}

/// Cumulative counters tracked by [`VirtioNetBackend`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetBackendStats {
    /// Valid TX frames forwarded from guest to upstream.
    pub tx_forwarded: u64,
    /// TX frames or descriptor chains dropped due to validation failures.
    pub tx_dropped: u64,
    /// Valid RX frames delivered from upstream to guest.
    pub rx_delivered: u64,
    /// RX frames or bad RX descriptors dropped.
    pub rx_dropped: u64,
    /// TX SYN/SYN-ACK frames whose TCP MSS option was clamped.
    pub tx_mss_clamped: u64,
    /// RX SYN/SYN-ACK frames whose TCP MSS option was clamped.
    pub rx_mss_clamped: u64,
}

/// Error returned by [`VirtioNetBackend`] construction or ring operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetBackendError {
    /// Configured `ext_mss` was `0`.
    InvalidExtMss,
    /// Configured `ext_mtu` was smaller than `ext_mss + 40`.
    InvalidExtMtu,
    /// Underlying [`DeviceSplitRing`] operation failed.
    Ring(DeviceRingError),
}

impl fmt::Display for NetBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExtMss => f.write_str("ext_mss must be non-zero"),
            Self::InvalidExtMtu => f.write_str("ext_mtu must be at least max(576, ext_mss + 40)"),
            Self::Ring(err) => write!(f, "virtio-net ring error: {err}"),
        }
    }
}

impl core::error::Error for NetBackendError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Ring(err) => Some(err),
            Self::InvalidExtMss | Self::InvalidExtMtu => None,
        }
    }
}

impl From<DeviceRingError> for NetBackendError {
    fn from(err: DeviceRingError) -> Self {
        Self::Ring(err)
    }
}

/// Outcome of polling one TX descriptor chain from the guest ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPollResult {
    /// No pending descriptor chain was available on the TX ring.
    Empty,
    /// Frame passed all checks and was handed to the forwarding callback.
    Forwarded(ValidatedNetFrame),
    /// Frame or descriptor chain was dropped and retired cleanly.
    Dropped(NetDropReason),
}

/// Outcome of attempting to deliver one RX frame into the guest ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxDeliverResult {
    /// Frame passed validation and was written to the guest RX ring.
    Delivered(ValidatedNetFrame),
    /// Frame or popped guest RX descriptor chain was dropped.
    Dropped(NetDropReason),
    /// Frame was valid, but the guest RX ring currently has no free buffer.
    NoBuffer,
}

/// Incrementally updates a 16-bit one's-complement checksum (RFC 1624 Eq. 3):
/// `HC' = ~(~HC + ~m + m')`.
#[inline]
pub const fn rfc1624_update_u16(old_csum: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = (!old_csum as u32) + (!old_word as u32) + (new_word as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Validates a complete Hop 1 frame (`[12-byte virtio_net_hdr][IPv4 packet]`)
/// using the default external path MTU `ext_mss + 40` and clamps TCP MSS on
/// SYN/SYN-ACK in `dir`.
pub fn validate_and_clamp_frame(
    dir: NetDirection,
    ext_mss: u16,
    frame: &mut [u8],
) -> Result<ValidatedNetFrame, NetDropReason> {
    validate_and_clamp_frame_with_mtu(
        dir,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
        frame,
    )
}

/// Validates a complete Hop 1 frame (`[12-byte virtio_net_hdr][IPv4 packet]`)
/// against an explicit external path `ext_mtu` and TCP `ext_mss`, clamping TCP
/// MSS on SYN/SYN-ACK in `dir`.
pub fn validate_and_clamp_frame_with_mtu(
    dir: NetDirection,
    ext_mtu: u16,
    ext_mss: u16,
    frame: &mut [u8],
) -> Result<ValidatedNetFrame, NetDropReason> {
    if frame.len() < VIRTIO_NET_HDR_LEN {
        return Err(NetDropReason::FrameTooShort);
    }
    let raw_hdr: [u8; VIRTIO_NET_HDR_LEN] = frame[..VIRTIO_NET_HDR_LEN]
        .try_into()
        .map_err(|_| NetDropReason::FrameTooShort)?;
    let hdr = VirtioNetHdr::decode(&raw_hdr);
    validate_and_clamp_packet_with_mtu(dir, ext_mtu, ext_mss, hdr, &mut frame[VIRTIO_NET_HDR_LEN..])
}

/// Validates a decoded [`VirtioNetHdr`] and its private mutable IPv4 `payload`
/// buffer using the default external path MTU `ext_mss + 40`.
pub fn validate_and_clamp_packet(
    dir: NetDirection,
    ext_mss: u16,
    hdr: VirtioNetHdr,
    payload: &mut [u8],
) -> Result<ValidatedNetFrame, NetDropReason> {
    validate_and_clamp_packet_with_mtu(
        dir,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
        hdr,
        payload,
    )
}

/// Validates a decoded [`VirtioNetHdr`] and its private mutable IPv4 `payload`
/// buffer against an explicit external path `ext_mtu` and TCP `ext_mss`
/// according to design §7.1, and clamps TCP MSS on SYN/SYN-ACK in `dir`.
pub fn validate_and_clamp_packet_with_mtu(
    dir: NetDirection,
    ext_mtu: u16,
    ext_mss: u16,
    hdr: VirtioNetHdr,
    payload: &mut [u8],
) -> Result<ValidatedNetFrame, NetDropReason> {
    if ext_mss == 0 || ext_mtu < ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
    {
        return Err(NetDropReason::InvalidGsoSize);
    }
    if payload.len() > NET_MAX_PACKET_SIZE {
        return Err(NetDropReason::FrameTooLarge);
    }

    // Flag and gso_type validity.
    if (hdr.flags & !VIRTIO_NET_HDR_F_KNOWN_MASK) != 0 {
        return Err(NetDropReason::InvalidFlags);
    }
    match dir {
        NetDirection::Tx => {
            if (hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0 {
                return Err(NetDropReason::InvalidFlags);
            }
        }
        NetDirection::Rx => {
            if (hdr.flags & VIRTIO_NET_HDR_F_KNOWN_MASK) == VIRTIO_NET_HDR_F_KNOWN_MASK {
                return Err(NetDropReason::InvalidFlags);
            }
        }
    }

    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE && hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        return Err(NetDropReason::InvalidGsoType);
    }

    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    // Parse and validate IPv4 header.
    if payload.len() < IPV4_MIN_HDR_LEN {
        return Err(NetDropReason::TruncatedHeader);
    }
    let version = payload[0] >> 4;
    if version != 4 {
        return Err(NetDropReason::NotIpv4);
    }
    let ip_hdr_len = usize::from(payload[0] & 0x0F) * 4;
    if ip_hdr_len < IPV4_MIN_HDR_LEN {
        return Err(NetDropReason::BadHeaderLength);
    }
    if ip_hdr_len > payload.len() {
        return Err(NetDropReason::TruncatedHeader);
    }

    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len < ip_hdr_len || total_len != payload.len() {
        return Err(NetDropReason::Ipv4LengthMismatch);
    }

    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    let is_fragmented = (flags_frag & IPV4_FRAG_MASK) != 0;
    let proto = payload[9];

    let ext_mtu_usize = usize::from(ext_mtu);

    let tcp_hdr_len = match hdr.gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 => {
            // Check 3 (§7.1): unfragmented IPv4 (total_len == payload.len() checked above).
            if is_fragmented {
                return Err(NetDropReason::FragmentedIpv4);
            }
            if proto != IP_PROTO_TCP {
                return Err(NetDropReason::NotTcp);
            }
            // On TX, §7.1 requires NEEDS_CSUM on every GSO_TCPV4 super-segment.
            if dir == NetDirection::Tx && !needs_csum {
                return Err(NetDropReason::MissingNeedsCsum);
            }

            let tcp_len = parse_tcp_hdr_len(payload, ip_hdr_len)?;
            let expected_hdr_len = ip_hdr_len
                .checked_add(tcp_len)
                .ok_or(NetDropReason::BadHeaderLength)?;
            if expected_hdr_len > payload.len() {
                return Err(NetDropReason::TruncatedHeader);
            }

            // Check 1 (§7.1): hdr_len equals IHL * 4 + TCP data offset * 4.
            if usize::from(hdr.hdr_len) != expected_hdr_len {
                return Err(NetDropReason::BadHeaderLength);
            }

            // Check 2 (§7.1): 0 < gso_size <= ext_mss and hdr_len + gso_size <= ext_mtu
            // so segments carrying IPv4/TCP options never exceed the external path MTU.
            if hdr.gso_size == 0
                || hdr.gso_size > ext_mss
                || expected_hdr_len.saturating_add(usize::from(hdr.gso_size)) > ext_mtu_usize
            {
                return Err(NetDropReason::InvalidGsoSize);
            }

            // Check 4 (§7.1): csum_start == IHL * 4 and csum_offset == 16, within packet.
            if dir == NetDirection::Tx || needs_csum {
                validate_csum_field(hdr, payload.len(), Some((ip_hdr_len, TCP_CSUM_OFFSET)))?;
            }

            Some(tcp_len)
        }
        VIRTIO_NET_HDR_GSO_NONE => {
            // gso_size must be 0 when GSO_NONE.
            if hdr.gso_size != 0 {
                return Err(NetDropReason::InvalidGsoSize);
            }
            // Non-GSO packets (UDP, QUIC, non-GSO TCP, ICMP) must fit within ext_mtu.
            if payload.len() > ext_mtu_usize {
                return Err(NetDropReason::FrameTooLarge);
            }

            let parsed_tcp_len = if !is_fragmented && proto == IP_PROTO_TCP {
                let tcp_len = parse_tcp_hdr_len(payload, ip_hdr_len)?;
                let expected = ip_hdr_len
                    .checked_add(tcp_len)
                    .ok_or(NetDropReason::BadHeaderLength)?;
                if expected > payload.len() {
                    return Err(NetDropReason::TruncatedHeader);
                }
                if hdr.hdr_len != 0 && usize::from(hdr.hdr_len) != expected {
                    return Err(NetDropReason::BadHeaderLength);
                }
                Some(tcp_len)
            } else {
                if hdr.hdr_len != 0 && usize::from(hdr.hdr_len) > payload.len() {
                    return Err(NetDropReason::BadHeaderLength);
                }
                None
            };

            if needs_csum {
                if is_fragmented {
                    return Err(NetDropReason::FragmentedIpv4);
                }
                match proto {
                    IP_PROTO_TCP => {
                        validate_csum_field(
                            hdr,
                            payload.len(),
                            Some((ip_hdr_len, TCP_CSUM_OFFSET)),
                        )?;
                    }
                    IP_PROTO_UDP => {
                        let udp_end = ip_hdr_len
                            .checked_add(UDP_MIN_HDR_LEN)
                            .ok_or(NetDropReason::TruncatedHeader)?;
                        if udp_end > payload.len() {
                            return Err(NetDropReason::TruncatedHeader);
                        }
                        validate_csum_field(
                            hdr,
                            payload.len(),
                            Some((ip_hdr_len, UDP_CSUM_OFFSET)),
                        )?;
                    }
                    _ => {
                        if usize::from(hdr.csum_start) < ip_hdr_len {
                            return Err(NetDropReason::InvalidChecksumOffset);
                        }
                        validate_csum_field(hdr, payload.len(), None)?;
                    }
                }
            }

            parsed_tcp_len
        }
        _ => return Err(NetDropReason::InvalidGsoType),
    };

    // Bidirectional TCP MSS clamping on SYN and SYN-ACK segments.
    let (mss_clamped, old_mss, new_mss) = if let Some(tcp_len) = tcp_hdr_len {
        let tcp_seg = &mut payload[ip_hdr_len..];
        clamp_tcp_mss_in_place(tcp_seg, tcp_len, ext_mss, needs_csum)?
    } else {
        (false, None, None)
    };

    Ok(ValidatedNetFrame {
        hdr,
        ip_hdr_len,
        tcp_hdr_len,
        payload_len: payload.len(),
        mss_clamped,
        old_mss,
        new_mss,
    })
}

fn parse_tcp_hdr_len(payload: &[u8], ip_hdr_len: usize) -> Result<usize, NetDropReason> {
    let min_end = ip_hdr_len
        .checked_add(TCP_MIN_HDR_LEN)
        .ok_or(NetDropReason::TruncatedHeader)?;
    if min_end > payload.len() {
        return Err(NetDropReason::TruncatedHeader);
    }
    let data_offset = usize::from(payload[ip_hdr_len + 12] >> 4) * 4;
    if data_offset < TCP_MIN_HDR_LEN {
        return Err(NetDropReason::BadHeaderLength);
    }
    Ok(data_offset)
}

fn validate_csum_field(
    hdr: VirtioNetHdr,
    payload_len: usize,
    expected: Option<(usize, u16)>,
) -> Result<(), NetDropReason> {
    let csum_start = usize::from(hdr.csum_start);
    let csum_offset = usize::from(hdr.csum_offset);

    if let Some((exp_start, exp_offset)) = expected {
        if csum_start != exp_start || hdr.csum_offset != exp_offset {
            return Err(NetDropReason::InvalidChecksumOffset);
        }
    }

    let field_end = csum_start
        .checked_add(csum_offset)
        .and_then(|pos| pos.checked_add(2))
        .ok_or(NetDropReason::InvalidChecksumOffset)?;
    if field_end > payload_len {
        return Err(NetDropReason::InvalidChecksumOffset);
    }
    Ok(())
}

/// Walks TCP options on `SYN` / `SYN-ACK` segments and clamps any `MSS > ext_mss`
/// in place. Returns `(clamped, old_mss, new_mss)`.
fn clamp_tcp_mss_in_place(
    tcp_seg: &mut [u8],
    tcp_hdr_len: usize,
    ext_mss: u16,
    needs_csum: bool,
) -> Result<(bool, Option<u16>, Option<u16>), NetDropReason> {
    if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp_seg.len() {
        return Err(NetDropReason::BadHeaderLength);
    }

    // Check SYN flag (0x02): covers both SYN and SYN-ACK.
    if (tcp_seg[13] & TCP_FLAG_SYN) == 0 {
        return Ok((false, None, None));
    }

    let mut clamped = false;
    let mut first_old_mss = None;
    let mut pos = TCP_MIN_HDR_LEN;

    while pos < tcp_hdr_len {
        let kind = tcp_seg[pos];
        match kind {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => {
                pos += 1;
            }
            _ => {
                let len_idx = pos
                    .checked_add(1)
                    .ok_or(NetDropReason::MalformedTcpOption)?;
                if len_idx >= tcp_hdr_len {
                    return Err(NetDropReason::MalformedTcpOption);
                }
                let opt_len = usize::from(tcp_seg[len_idx]);
                if opt_len < 2 {
                    return Err(NetDropReason::MalformedTcpOption);
                }
                let opt_end = pos
                    .checked_add(opt_len)
                    .ok_or(NetDropReason::MalformedTcpOption)?;
                if opt_end > tcp_hdr_len {
                    return Err(NetDropReason::MalformedTcpOption);
                }

                if kind == TCP_OPT_MSS {
                    if opt_len != usize::from(TCP_OPT_MSS_LEN) {
                        return Err(NetDropReason::MalformedTcpOption);
                    }
                    let val_off = pos + 2;
                    let old_mss = u16::from_be_bytes([tcp_seg[val_off], tcp_seg[val_off + 1]]);
                    if old_mss > ext_mss {
                        let old_bytes = old_mss.to_be_bytes();
                        let new_bytes = ext_mss.to_be_bytes();
                        tcp_seg[val_off] = new_bytes[0];
                        tcp_seg[val_off + 1] = new_bytes[1];

                        if !needs_csum {
                            let csum_idx = usize::from(TCP_CSUM_OFFSET);
                            let mut csum =
                                u16::from_be_bytes([tcp_seg[csum_idx], tcp_seg[csum_idx + 1]]);

                            if val_off.is_multiple_of(2) {
                                csum = rfc1624_update_u16(csum, old_mss, ext_mss);
                            } else {
                                // Option value straddles two 16-bit checksum words (e.g. after a NOP).
                                let prev = tcp_seg[val_off - 1];
                                let old_w0 = u16::from_be_bytes([prev, old_bytes[0]]);
                                let new_w0 = u16::from_be_bytes([prev, new_bytes[0]]);
                                csum = rfc1624_update_u16(csum, old_w0, new_w0);

                                let next = if val_off + 2 < tcp_seg.len() {
                                    tcp_seg[val_off + 2]
                                } else {
                                    0
                                };
                                let old_w1 = u16::from_be_bytes([old_bytes[1], next]);
                                let new_w1 = u16::from_be_bytes([new_bytes[1], next]);
                                csum = rfc1624_update_u16(csum, old_w1, new_w1);
                            }

                            let updated = csum.to_be_bytes();
                            tcp_seg[csum_idx] = updated[0];
                            tcp_seg[csum_idx + 1] = updated[1];
                        }

                        if first_old_mss.is_none() {
                            first_old_mss = Some(old_mss);
                        }
                        clamped = true;
                    }
                }

                pos = opt_end;
            }
        }
    }

    if clamped {
        Ok((true, first_old_mss, Some(ext_mss)))
    } else {
        Ok((false, None, None))
    }
}

/// Device-side `virtio-net` backend wrapping TX and RX [`DeviceSplitRing`]s
/// with single-copy validation and bidirectional TCP MSS clamping.
#[derive(Debug)]
pub struct VirtioNetBackend {
    tx_ring: DeviceSplitRing,
    rx_ring: DeviceSplitRing,
    ext_mtu: u16,
    ext_mss: u16,
    stats: NetBackendStats,
    chain_scratch: DescriptorChain,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl VirtioNetBackend {
    /// Creates a new [`VirtioNetBackend`] wrapping pre-constructed TX and RX
    /// device split rings. Uses default `ext_mtu = ext_mss + 40`. Rejects
    /// `ext_mss == 0`.
    pub fn new(
        tx_ring: DeviceSplitRing,
        rx_ring: DeviceSplitRing,
        ext_mss: u16,
    ) -> Result<Self, NetBackendError> {
        if ext_mss == 0 {
            return Err(NetBackendError::InvalidExtMss);
        }
        Ok(Self {
            tx_ring,
            rx_ring,
            ext_mtu: ext_mss
                .saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
                .max(hv_abi::MIN_EXT_MTU),
            ext_mss,
            stats: NetBackendStats::default(),
            chain_scratch: DescriptorChain::new(),
            tx_buf: Vec::new(),
            rx_buf: Vec::new(),
        })
    }

    /// Overrides the external path `ext_mtu` independently from `ext_mss`
    /// (must satisfy `ext_mtu >= MIN_EXT_MTU` and `ext_mtu >= ext_mss + 40`).
    pub fn with_ext_mtu(mut self, ext_mtu: u16) -> Result<Self, NetBackendError> {
        if ext_mtu < hv_abi::MIN_EXT_MTU
            || ext_mtu
                < self
                    .ext_mss
                    .saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
        {
            return Err(NetBackendError::InvalidExtMtu);
        }
        self.ext_mtu = ext_mtu;
        Ok(self)
    }

    /// Creates a new [`VirtioNetBackend`] directly from `hv_abi` ring and data
    /// [`ArenaRegion`]s, injecting [`EV_VIRTIO_NET`] on completion.
    pub fn from_regions(
        partition_id: u16,
        tx_ring_region: ArenaRegion,
        tx_data_region: ArenaRegion,
        rx_ring_region: ArenaRegion,
        rx_data_region: ArenaRegion,
        ext_mss: u16,
    ) -> Result<Self, NetBackendError> {
        let tx_ring = DeviceSplitRing::from_regions(
            partition_id,
            EV_VIRTIO_NET,
            tx_ring_region,
            tx_data_region,
        )?;
        let rx_ring = DeviceSplitRing::from_regions(
            partition_id,
            EV_VIRTIO_NET,
            rx_ring_region,
            rx_data_region,
        )?;
        Self::new(tx_ring, rx_ring, ext_mss)
    }

    /// Returns the configured external path MTU (`ext_mtu`).
    pub const fn ext_mtu(&self) -> u16 {
        self.ext_mtu
    }

    /// Returns the configured external TCP MSS clamp threshold.
    pub const fn ext_mss(&self) -> u16 {
        self.ext_mss
    }

    /// Returns a snapshot of cumulative backend counters.
    pub const fn stats(&self) -> NetBackendStats {
        self.stats
    }

    /// Returns an immutable reference to the TX device ring.
    pub const fn tx_ring(&self) -> &DeviceSplitRing {
        &self.tx_ring
    }

    /// Returns a mutable reference to the TX device ring.
    pub fn tx_ring_mut(&mut self) -> &mut DeviceSplitRing {
        &mut self.tx_ring
    }

    /// Returns an immutable reference to the RX device ring.
    pub const fn rx_ring(&self) -> &DeviceSplitRing {
        &self.rx_ring
    }

    /// Returns a mutable reference to the RX device ring.
    pub fn rx_ring_mut(&mut self) -> &mut DeviceSplitRing {
        &mut self.rx_ring
    }

    /// Polls one TX descriptor chain from `tx_ring`, copies all bytes **once**
    /// into a private buffer, validates all §7.1 `virtio_net_hdr` checks,
    /// clamps TCP MSS on SYN/SYN-ACK, invokes `on_forward` only for valid
    /// frames, and always completes the TX ring descriptor without leaking
    /// in-flight slots.
    pub fn poll_tx(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        on_forward: impl FnOnce(VirtioNetHdr, &[u8]),
    ) -> Result<TxPollResult, NetBackendError> {
        let popped = match self.tx_ring.pop_avail_into(arena, &mut self.chain_scratch) {
            Ok(popped) => popped,
            Err(DeviceRingError::MalformedChain { .. }) => {
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Ok(TxPollResult::Dropped(NetDropReason::MalformedRingChain));
            }
            Err(err) => return Err(NetBackendError::Ring(err)),
        };
        if !popped {
            return Ok(TxPollResult::Empty);
        }

        let head = self.chain_scratch.head();
        let total_u64 = self.chain_scratch.total_bytes();

        // Check descriptor direction and total size before reading payload bytes.
        if self
            .chain_scratch
            .as_slice()
            .iter()
            .any(|d| d.is_writable())
        {
            return self.drop_tx_chain(
                arena,
                injector,
                head,
                NetDropReason::InvalidDescriptorDirection,
            );
        }
        if total_u64 < VIRTIO_NET_HDR_LEN as u64 {
            return self.drop_tx_chain(arena, injector, head, NetDropReason::FrameTooShort);
        }
        if total_u64 > MAX_NET_FRAME_LEN as u64 {
            return self.drop_tx_chain(arena, injector, head, NetDropReason::FrameTooLarge);
        }

        let total_len = total_u64 as usize;
        self.tx_buf.clear();
        self.tx_buf.resize(total_len, 0);

        // Single copy from guest arena into private Partition 0 buffer.
        let mut cursor = 0usize;
        for desc in self.chain_scratch.as_slice() {
            let chunk_len = desc.len as usize;
            if let Err(err) =
                arena.read_bytes(desc.offset, &mut self.tx_buf[cursor..cursor + chunk_len])
            {
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                let _ = self
                    .tx_ring
                    .complete_used_and_notify(arena, head, 0, injector);
                return Err(NetBackendError::Ring(DeviceRingError::Arena(err)));
            }
            cursor += chunk_len;
        }

        let validated = match validate_and_clamp_frame_with_mtu(
            NetDirection::Tx,
            self.ext_mtu,
            self.ext_mss,
            &mut self.tx_buf,
        ) {
            Ok(info) => info,
            Err(reason) => return self.drop_tx_chain(arena, injector, head, reason),
        };

        if validated.mss_clamped {
            self.stats.tx_mss_clamped = self.stats.tx_mss_clamped.saturating_add(1);
        }
        self.stats.tx_forwarded = self.stats.tx_forwarded.saturating_add(1);
        on_forward(validated.hdr, &self.tx_buf[VIRTIO_NET_HDR_LEN..]);

        self.tx_ring
            .complete_used_and_notify(arena, head, 0, injector)?;
        Ok(TxPollResult::Forwarded(validated))
    }

    /// Convenience wrapper around [`Self::poll_tx`] injecting completion events
    /// through a [`P0Frame`].
    pub fn poll_tx_with_frame(
        &mut self,
        arena: &impl UntypedSliceOps,
        frame: &mut impl P0Frame,
        on_forward: impl FnOnce(VirtioNetHdr, &[u8]),
    ) -> Result<TxPollResult, NetBackendError> {
        let mut injector = P0FrameEventInjector(frame);
        self.poll_tx(arena, &mut injector, on_forward)
    }

    /// Validates an upstream RX frame (`hdr` + `payload`) in a private buffer,
    /// clamps TCP MSS on SYN/SYN-ACK, and writes it into the next writable guest
    /// RX descriptor chain when available.
    pub fn deliver_rx(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        hdr: VirtioNetHdr,
        payload: &[u8],
    ) -> Result<RxDeliverResult, NetBackendError> {
        if payload.len() > NET_MAX_PACKET_SIZE {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Ok(RxDeliverResult::Dropped(NetDropReason::FrameTooLarge));
        }

        let frame_len = VIRTIO_NET_HDR_LEN + payload.len();
        self.rx_buf.clear();
        self.rx_buf.reserve(frame_len);
        self.rx_buf.extend_from_slice(&hdr.encode());
        self.rx_buf.extend_from_slice(payload);

        let validated = match validate_and_clamp_frame_with_mtu(
            NetDirection::Rx,
            self.ext_mtu,
            self.ext_mss,
            &mut self.rx_buf,
        ) {
            Ok(info) => info,
            Err(reason) => {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                return Ok(RxDeliverResult::Dropped(reason));
            }
        };

        self.write_validated_rx(arena, injector, validated)
    }

    /// Validates a raw upstream RX frame (`[12-byte virtio_net_hdr][IPv4...]`)
    /// and delivers it into the next writable guest RX descriptor chain.
    pub fn deliver_rx_frame(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        raw_frame: &[u8],
    ) -> Result<RxDeliverResult, NetBackendError> {
        if raw_frame.len() < VIRTIO_NET_HDR_LEN {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Ok(RxDeliverResult::Dropped(NetDropReason::FrameTooShort));
        }
        if raw_frame.len() > MAX_NET_FRAME_LEN {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Ok(RxDeliverResult::Dropped(NetDropReason::FrameTooLarge));
        }

        self.rx_buf.clear();
        self.rx_buf.extend_from_slice(raw_frame);

        let validated = match validate_and_clamp_frame_with_mtu(
            NetDirection::Rx,
            self.ext_mtu,
            self.ext_mss,
            &mut self.rx_buf,
        ) {
            Ok(info) => info,
            Err(reason) => {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                return Ok(RxDeliverResult::Dropped(reason));
            }
        };

        self.write_validated_rx(arena, injector, validated)
    }

    /// Convenience wrapper around [`Self::deliver_rx`] injecting completion
    /// events through a [`P0Frame`].
    pub fn deliver_rx_with_frame(
        &mut self,
        arena: &impl UntypedSliceOps,
        frame: &mut impl P0Frame,
        hdr: VirtioNetHdr,
        payload: &[u8],
    ) -> Result<RxDeliverResult, NetBackendError> {
        let mut injector = P0FrameEventInjector(frame);
        self.deliver_rx(arena, &mut injector, hdr, payload)
    }

    fn drop_tx_chain(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        head: u16,
        reason: NetDropReason,
    ) -> Result<TxPollResult, NetBackendError> {
        self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
        self.tx_ring
            .complete_used_and_notify(arena, head, 0, injector)?;
        Ok(TxPollResult::Dropped(reason))
    }

    fn write_validated_rx(
        &mut self,
        arena: &impl UntypedSliceOps,
        injector: &mut impl EventInjector,
        validated: ValidatedNetFrame,
    ) -> Result<RxDeliverResult, NetBackendError> {
        let popped = match self.rx_ring.pop_avail_into(arena, &mut self.chain_scratch) {
            Ok(popped) => popped,
            Err(DeviceRingError::MalformedChain { .. }) => {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                return Ok(RxDeliverResult::Dropped(NetDropReason::MalformedRingChain));
            }
            Err(err) => return Err(NetBackendError::Ring(err)),
        };
        if !popped {
            return Ok(RxDeliverResult::NoBuffer);
        }

        let head = self.chain_scratch.head();
        let frame_len = self.rx_buf.len();

        if self
            .chain_scratch
            .as_slice()
            .iter()
            .any(|d| d.is_readable())
        {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            self.rx_ring
                .complete_used_and_notify(arena, head, 0, injector)?;
            return Ok(RxDeliverResult::Dropped(
                NetDropReason::InvalidDescriptorDirection,
            ));
        }
        if self.chain_scratch.total_bytes() < frame_len as u64 {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            self.rx_ring
                .complete_used_and_notify(arena, head, 0, injector)?;
            return Ok(RxDeliverResult::Dropped(NetDropReason::BufferTooSmall));
        }

        let mut cursor = 0usize;
        for desc in self.chain_scratch.as_slice() {
            if cursor >= frame_len {
                break;
            }
            let remaining = frame_len - cursor;
            let write_len = remaining.min(desc.len as usize);
            if let Err(err) =
                arena.write_bytes(desc.offset, &self.rx_buf[cursor..cursor + write_len])
            {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                let _ = self
                    .rx_ring
                    .complete_used_and_notify(arena, head, 0, injector);
                return Err(NetBackendError::Ring(DeviceRingError::Arena(err)));
            }
            cursor += write_len;
        }

        if validated.mss_clamped {
            self.stats.rx_mss_clamped = self.stats.rx_mss_clamped.saturating_add(1);
        }
        self.stats.rx_delivered = self.stats.rx_delivered.saturating_add(1);
        self.rx_ring
            .complete_used_and_notify(arena, head, frame_len as u32, injector)?;
        Ok(RxDeliverResult::Delivered(validated))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::cell::Cell;

    use frame_api::P0Frame;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        VIRTIO_NET_RX_DATA, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_DATA, VIRTIO_NET_TX_RING,
        VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET,
        VRING_DESC_OFFSET, VRING_DESC_SIZE, VRING_RING_MASK, VRING_USED_ELEM_SIZE,
        VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };

    use crate::device_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    use super::*;

    const EXT_MSS: u16 = 1460;
    const SRC_IP: [u8; 4] = [10, 0, 2, 2];
    const DST_IP: [u8; 4] = [10, 0, 2, 1];

    /// Computes full RFC 1071 one's-complement checksum over `data` (zero-padded if odd length).
    fn rfc1071_checksum(initial: u32, data: &[u8]) -> u16 {
        let mut sum = initial;
        let (chunks, rem) = data.as_chunks::<2>();
        for chunk in chunks {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        if let [last] = rem {
            sum += u32::from(u16::from_be_bytes([*last, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_pseudo_sum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_len: usize) -> u32 {
        u32::from(u16::from_be_bytes([src_ip[0], src_ip[1]]))
            + u32::from(u16::from_be_bytes([src_ip[2], src_ip[3]]))
            + u32::from(u16::from_be_bytes([dst_ip[0], dst_ip[1]]))
            + u32::from(u16::from_be_bytes([dst_ip[2], dst_ip[3]]))
            + u32::from(IP_PROTO_TCP)
            + tcp_len as u32
    }

    fn compute_tcp_full_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_seg: &[u8]) -> u16 {
        let mut tmp = tcp_seg.to_vec();
        tmp[16] = 0;
        tmp[17] = 0;
        rfc1071_checksum(tcp_pseudo_sum(src_ip, dst_ip, tmp.len()), &tmp)
    }

    fn build_ipv4_tcp_packet(
        (src_ip, dst_ip): ([u8; 4], [u8; 4]),
        ip_opts: &[u8],
        flags_frag: u16,
        tcp_flags: u8,
        tcp_opts: &[u8],
        tcp_payload: &[u8],
        partial_csum_only: bool,
    ) -> Vec<u8> {
        assert!(ip_opts.len().is_multiple_of(4));
        assert!(tcp_opts.len().is_multiple_of(4));
        let ip_hdr_len = IPV4_MIN_HDR_LEN + ip_opts.len();
        let tcp_hdr_len = TCP_MIN_HDR_LEN + tcp_opts.len();
        let tcp_len = tcp_hdr_len + tcp_payload.len();
        let total_len = ip_hdr_len + tcp_len;

        let mut pkt = vec![0u8; total_len];
        // IPv4 header
        pkt[0] = 0x40 | ((ip_hdr_len / 4) as u8);
        let tl = (total_len as u16).to_be_bytes();
        pkt[2] = tl[0];
        pkt[3] = tl[1];
        let ff = flags_frag.to_be_bytes();
        pkt[6] = ff[0];
        pkt[7] = ff[1];
        pkt[8] = 64;
        pkt[9] = IP_PROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..ip_hdr_len].copy_from_slice(ip_opts);
        let ip_csum = rfc1071_checksum(0, &pkt[..ip_hdr_len]).to_be_bytes();
        pkt[10] = ip_csum[0];
        pkt[11] = ip_csum[1];

        // TCP header
        let tcp = &mut pkt[ip_hdr_len..];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
        tcp[13] = tcp_flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..tcp_hdr_len].copy_from_slice(tcp_opts);
        tcp[tcp_hdr_len..].copy_from_slice(tcp_payload);

        let csum = if partial_csum_only {
            let mut sum = tcp_pseudo_sum(src_ip, dst_ip, tcp_len);
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            sum as u16
        } else {
            compute_tcp_full_checksum(src_ip, dst_ip, tcp)
        };
        let csum_bytes = csum.to_be_bytes();
        tcp[16] = csum_bytes[0];
        tcp[17] = csum_bytes[1];

        pkt
    }

    fn build_tso4_hdr(ip_hdr_len: usize, tcp_hdr_len: usize, gso_size: u16) -> VirtioNetHdr {
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: (ip_hdr_len + tcp_hdr_len) as u16,
            gso_size,
            csum_start: ip_hdr_len as u16,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        }
    }

    fn encode_desc(addr: u64, len: u32, flags: u16, next: u16) -> [u8; VRING_DESC_SIZE] {
        let a = addr.to_le_bytes();
        let l = len.to_le_bytes();
        let f = flags.to_le_bytes();
        let n = next.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1],
            n[0], n[1],
        ]
    }

    struct MockGuestNetRing {
        base_offset: usize,
        avail_idx: u16,
        last_used_idx: u16,
    }

    impl MockGuestNetRing {
        fn new(region: ArenaRegion) -> Self {
            Self {
                base_offset: region.offset,
                avail_idx: 0,
                last_used_idx: 0,
            }
        }

        fn write_desc(&self, arena: &impl UntypedSliceOps, idx: u16, raw: [u8; VRING_DESC_SIZE]) {
            let off = self.base_offset + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
            arena.write_bytes(off, &raw).unwrap();
        }

        fn push_avail(&mut self, arena: &impl UntypedSliceOps, head: u16) {
            let slot = usize::from(self.avail_idx & VRING_RING_MASK);
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_RING_OFFSET + slot * 2, head)
                .unwrap();
            arena.fence_seq_cst();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_IDX_OFFSET, self.avail_idx)
                .unwrap();
        }

        fn set_used_event(&self, arena: &impl UntypedSliceOps, event: u16) {
            arena
                .store_u16_release(self.base_offset + VRING_AVAIL_USED_EVENT_OFFSET, event)
                .unwrap();
        }

        fn pop_used(&mut self, arena: &impl UntypedSliceOps) -> Option<(u32, u32)> {
            let used_idx = arena
                .load_u16_acquire(self.base_offset + VRING_USED_IDX_OFFSET)
                .unwrap();
            if used_idx == self.last_used_idx {
                return None;
            }
            let slot = usize::from(self.last_used_idx & VRING_RING_MASK);
            let off = self.base_offset + VRING_USED_RING_OFFSET + slot * VRING_USED_ELEM_SIZE;
            let id = arena.load_u32_acquire(off).unwrap();
            let len = arena.load_u32_acquire(off + 4).unwrap();
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            Some((id, len))
        }
    }

    /// Arena wrapper that mutates payload bytes immediately after their first
    /// read to verify single-fetch copy-then-validate semantics.
    struct MutateOnPayloadReadArena<'a> {
        inner: &'a MockArenaView,
        data_start: usize,
        data_reads: Cell<usize>,
    }

    impl<'a> MutateOnPayloadReadArena<'a> {
        fn new(inner: &'a MockArenaView, data_start: usize) -> Self {
            Self {
                inner,
                data_start,
                data_reads: Cell::new(0),
            }
        }
    }

    impl UntypedSliceOps for MutateOnPayloadReadArena<'_> {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
            self.inner.read_bytes(off, dst)?;
            if off >= self.data_start && !dst.is_empty() {
                self.data_reads.set(self.data_reads.get() + 1);
                // Flip the first byte in the shared arena immediately after copying.
                let mut cur = [0u8; 1];
                self.inner.read_bytes(off, &mut cur)?;
                self.inner.write_bytes(off, &[cur[0] ^ 0xFF])?;
            }
            Ok(())
        }

        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), frame_api::FrameError> {
            self.inner.write_bytes(off, src)
        }

        fn load_u16_acquire(&self, off: usize) -> Result<u16, frame_api::FrameError> {
            self.inner.load_u16_acquire(off)
        }

        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), frame_api::FrameError> {
            self.inner.store_u16_release(off, val)
        }

        fn load_u32_acquire(&self, off: usize) -> Result<u32, frame_api::FrameError> {
            self.inner.load_u32_acquire(off)
        }

        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), frame_api::FrameError> {
            self.inner.store_u32_release(off, val)
        }

        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    fn make_backend() -> (VirtioNetBackend, MockP0Frame) {
        let frame = MockP0Frame::new(0, 2);
        let backend = VirtioNetBackend::from_regions(
            1,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_RX_DATA,
            EXT_MSS,
        )
        .unwrap();
        (backend, frame)
    }

    #[test]
    fn hdr_encode_decode_round_trip_and_zero_ext_mss_rejected() {
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 44,
            gso_size: 1460,
            csum_start: 24,
            csum_offset: 16,
            num_buffers: 3,
        };
        assert_eq!(VirtioNetHdr::decode(&hdr.encode()), hdr);

        let err = VirtioNetBackend::from_regions(
            1,
            VIRTIO_NET_TX_RING,
            VIRTIO_NET_TX_DATA,
            VIRTIO_NET_RX_RING,
            VIRTIO_NET_RX_DATA,
            0,
        )
        .unwrap_err();
        assert_eq!(err, NetBackendError::InvalidExtMss);
    }

    #[test]
    fn valid_plain_and_tso4_packets_pass() {
        // Plain TCP GSO_NONE packet (flags = 0).
        let mut plain =
            build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0, 0x18, &[], b"hello world", false);
        let res = validate_and_clamp_packet(
            NetDirection::Tx,
            EXT_MSS,
            VirtioNetHdr::default(),
            &mut plain,
        )
        .unwrap();
        assert_eq!(res.ip_hdr_len, 20);
        assert_eq!(res.tcp_hdr_len, Some(20));
        assert!(!res.mss_clamped);

        // Valid 16 KiB TSO4 super-segment with IPv4 and TCP options.
        let ip_opts = [TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_NOP]; // 4 bytes NOP padding
        let tcp_opts = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]; // NOP, NOP, timestamps (12 bytes)
        let payload = vec![0xABu8; 16 * 1024];
        let mut tso = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &ip_opts,
            0x4000, // DF bit set, MF=0, frag_off=0 -> allowed!
            0x18,
            &tcp_opts,
            &payload,
            true,
        );
        let oversize_hdr = build_tso4_hdr(24, 32, EXT_MSS);
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, oversize_hdr, &mut tso.clone()),
            Err(NetDropReason::InvalidGsoSize)
        );
        let hdr = build_tso4_hdr(24, 32, EXT_MSS - 16); // 24 + 32 + 1444 == 1500 (ext_mtu)
        let res = validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut tso).unwrap();
        assert_eq!(res.ip_hdr_len, 24);
        assert_eq!(res.tcp_hdr_len, Some(32));
        assert_eq!(res.hdr, hdr);
        assert!(!res.mss_clamped);
    }

    #[test]
    fn rejects_all_four_virtio_net_hdr_checks_and_bad_flags() {
        let payload = vec![0x11u8; 2000];
        let base_pkt =
            || build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0, 0x18, &[], &payload, true);
        let base_hdr = || build_tso4_hdr(20, 20, EXT_MSS);

        // Unknown flags bit.
        let mut pkt = base_pkt();
        let mut hdr = base_hdr();
        hdr.flags = 0x80;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidFlags)
        );

        // DATA_VALID forbidden on TX.
        hdr = base_hdr();
        hdr.flags = VIRTIO_NET_HDR_F_DATA_VALID;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidFlags)
        );

        // NEEDS_CSUM | DATA_VALID forbidden on RX.
        hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Rx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidFlags)
        );

        // Unknown gso_type.
        hdr = base_hdr();
        hdr.gso_type = 4; // GSO_UDP
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidGsoType)
        );

        // Missing NEEDS_CSUM on GSO_TCPV4 TX.
        hdr = base_hdr();
        hdr.flags = 0;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::MissingNeedsCsum)
        );

        // Check 1: hdr_len mismatch (39 instead of 40, and 44 instead of 40).
        hdr = base_hdr();
        hdr.hdr_len = 39;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::BadHeaderLength)
        );
        hdr.hdr_len = 44;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::BadHeaderLength)
        );

        // Check 1: truncated IPv4 / TCP header.
        let mut short_ip = vec![0x45u8; 19];
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut short_ip),
            Err(NetDropReason::TruncatedHeader)
        );
        let mut bad_ihl = vec![0u8; 40];
        bad_ihl[0] = 0x44; // IHL = 4 (< 5)
        bad_ihl[3] = 40;
        bad_ihl[9] = IP_PROTO_TCP;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut bad_ihl),
            Err(NetDropReason::BadHeaderLength)
        );
        let mut bad_doff = base_pkt();
        bad_doff[20 + 12] = 0x40; // TCP data_offset = 4 (< 5)
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut bad_doff),
            Err(NetDropReason::BadHeaderLength)
        );

        // Check 2: gso_size == 0 or > ext_mss when TSO4; non-zero when GSO_NONE.
        hdr = base_hdr();
        hdr.gso_size = 0;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidGsoSize)
        );
        hdr.gso_size = EXT_MSS + 1;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidGsoSize)
        );
        hdr = VirtioNetHdr {
            gso_size: 1400,
            ..VirtioNetHdr::default()
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidGsoSize)
        );

        // Check 3: fragmented IPv4 (MF=1 and non-zero frag offset) and total_len mismatch.
        let mut mf_pkt =
            build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0x2000, 0x18, &[], &payload, true);
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut mf_pkt),
            Err(NetDropReason::FragmentedIpv4)
        );
        let mut off_pkt =
            build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0x0008, 0x18, &[], &payload, true);
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut off_pkt),
            Err(NetDropReason::FragmentedIpv4)
        );
        let mut len_mismatch = base_pkt();
        len_mismatch.push(0x99); // trailing byte beyond IPv4 total_len
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, base_hdr(), &mut len_mismatch),
            Err(NetDropReason::Ipv4LengthMismatch)
        );

        // Check 4: csum_start / csum_offset mismatch and u16 overflow/OOB.
        hdr = base_hdr();
        hdr.csum_start = 24;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidChecksumOffset)
        );
        hdr = base_hdr();
        hdr.csum_offset = 14;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt),
            Err(NetDropReason::InvalidChecksumOffset)
        );
        // GSO_NONE NEEDS_CSUM overflow/OOB check on non-TCP proto (253).
        let mut raw_ip = vec![0u8; 28];
        raw_ip[0] = 0x45;
        raw_ip[3] = 28;
        raw_ip[9] = 253;
        hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            csum_start: u16::MAX,
            csum_offset: 10,
            ..VirtioNetHdr::default()
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut raw_ip),
            Err(NetDropReason::InvalidChecksumOffset)
        );
        hdr.csum_start = 20;
        hdr.csum_offset = 7; // 20 + 7 + 2 = 29 > 28
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut raw_ip),
            Err(NetDropReason::InvalidChecksumOffset)
        );
    }

    #[test]
    fn mss_clamping_syn_and_syn_ack_both_directions_matches_rfc1071() {
        // Test both even-aligned MSS option and odd-aligned (after NOP) MSS option!
        let option_layouts: &[(&str, [u8; 4], usize)] = &[
            ("even", [TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00], 2), // MSS = 8960
            (
                "odd_nop",
                [TCP_OPT_NOP, TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23],
                3,
            ),
        ];

        for &(dir, tcp_flags) in &[
            (NetDirection::Tx, 0x02u8), // SYN
            (NetDirection::Tx, 0x12u8), // SYN-ACK
            (NetDirection::Rx, 0x02u8), // SYN
            (NetDirection::Rx, 0x12u8), // SYN-ACK
        ] {
            for &(label, opts4, val_off) in option_layouts {
                let mut opts = opts4.to_vec();
                if label == "odd_nop" {
                    // Add low byte of MSS (0x00 -> 8960) + 3 bytes EOL padding for 4B alignment.
                    opts.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                }
                let mut pkt =
                    build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0, tcp_flags, &opts, &[], false);
                let res =
                    validate_and_clamp_packet(dir, EXT_MSS, VirtioNetHdr::default(), &mut pkt)
                        .unwrap();

                assert!(res.mss_clamped, "{dir:?} {tcp_flags:#x} {label}");
                assert_eq!(res.old_mss, Some(8960));
                assert_eq!(res.new_mss, Some(EXT_MSS));

                let tcp = &pkt[20..];
                let clamped_mss = u16::from_be_bytes([tcp[20 + val_off], tcp[20 + val_off + 1]]);
                assert_eq!(clamped_mss, EXT_MSS);

                let incremental_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
                let recomputed_csum = compute_tcp_full_checksum(SRC_IP, DST_IP, tcp);
                assert_eq!(
                    incremental_csum, recomputed_csum,
                    "RFC 1624 != RFC 1071 for {dir:?} flags={tcp_flags:#x} layout={label}"
                );
            }
        }
    }

    #[test]
    fn mss_noop_when_at_or_below_ext_mss_non_syn_and_needs_csum() {
        // MSS == ext_mss -> no-op.
        let mss_eq = EXT_MSS.to_be_bytes();
        let mut pkt_eq = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x02,
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, mss_eq[0], mss_eq[1]],
            &[],
            false,
        );
        let orig = pkt_eq.clone();
        let res = validate_and_clamp_packet(
            NetDirection::Tx,
            EXT_MSS,
            VirtioNetHdr::default(),
            &mut pkt_eq,
        )
        .unwrap();
        assert!(!res.mss_clamped);
        assert_eq!(pkt_eq, orig);

        // Non-SYN packet with MSS option bytes -> untouched.
        let mut pkt_ack = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x10, // ACK only
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00],
            &[],
            false,
        );
        let orig_ack = pkt_ack.clone();
        let res = validate_and_clamp_packet(
            NetDirection::Rx,
            EXT_MSS,
            VirtioNetHdr::default(),
            &mut pkt_ack,
        )
        .unwrap();
        assert!(!res.mss_clamped);
        assert_eq!(pkt_ack, orig_ack);

        // NEEDS_CSUM set: MSS clamped, partial pseudo-header checksum preserved verbatim.
        let mut pkt_partial = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x12, // SYN-ACK
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00],
            &[],
            true,
        );
        let orig_csum = [pkt_partial[36], pkt_partial[37]];
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 44,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let res =
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, hdr, &mut pkt_partial).unwrap();
        assert!(res.mss_clamped);
        assert_eq!([pkt_partial[36], pkt_partial[37]], orig_csum);
        assert_eq!(
            u16::from_be_bytes([pkt_partial[42], pkt_partial[43]]),
            EXT_MSS
        );
    }

    #[test]
    fn rejects_malformed_tcp_options_without_infinite_loop() {
        // opt_len == 0 would infinite-loop a naive parser.
        let mut zero_len =
            build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0, 0x02, &[2, 0, 0, 0], &[], false);
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Tx,
                EXT_MSS,
                VirtioNetHdr::default(),
                &mut zero_len
            ),
            Err(NetDropReason::MalformedTcpOption)
        );

        // Truncated option exceeding TCP header.
        let mut truncated = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x12,
            &[TCP_OPT_MSS, 8, 0x05, 0xDC],
            &[],
            false,
        );
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Rx,
                EXT_MSS,
                VirtioNetHdr::default(),
                &mut truncated
            ),
            Err(NetDropReason::MalformedTcpOption)
        );

        // Valid MSS followed by malformed zero-length option still rejected.
        let mut trailing_bad = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x02,
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00, 99, 0, 0, 0],
            &[],
            false,
        );
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Tx,
                EXT_MSS,
                VirtioNetHdr::default(),
                &mut trailing_bad
            ),
            Err(NetDropReason::MalformedTcpOption)
        );
    }

    #[test]
    fn backend_tx_single_copy_drop_without_leak_and_rx_delivery() {
        let (mut backend, mut frame) = make_backend();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut guest_tx = MockGuestNetRing::new(VIRTIO_NET_TX_RING);
        let mut guest_rx = MockGuestNetRing::new(VIRTIO_NET_RX_RING);
        guest_tx.set_used_event(&arena, 0);
        guest_rx.set_used_event(&arena, 0);

        // 1. Valid TX SYN with oversized MSS split across 2 descriptors (12B hdr + packet).
        let syn_pkt = build_ipv4_tcp_packet(
            (SRC_IP, DST_IP),
            &[],
            0,
            0x02,
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00],
            &[],
            false,
        );
        let hdr_bytes = VirtioNetHdr::default().encode();
        let hdr_off = VIRTIO_NET_TX_DATA.offset;
        let pkt_off = hdr_off + 64;
        arena.write_bytes(hdr_off, &hdr_bytes).unwrap();
        arena.write_bytes(pkt_off, &syn_pkt).unwrap();
        guest_tx.write_desc(
            &arena,
            0,
            encode_desc(
                hdr_off as u64,
                VIRTIO_NET_HDR_LEN as u32,
                VRING_DESC_F_NEXT,
                1,
            ),
        );
        guest_tx.write_desc(
            &arena,
            1,
            encode_desc(pkt_off as u64, syn_pkt.len() as u32, 0, 0),
        );
        guest_tx.push_avail(&arena, 0);

        let spy = MutateOnPayloadReadArena::new(&arena, VIRTIO_NET_TX_DATA.offset);
        let mut forwarded_pkt = Vec::new();
        let tx_res = backend
            .poll_tx_with_frame(&spy, &mut frame, |_hdr, p| {
                forwarded_pkt.extend_from_slice(p);
            })
            .unwrap();
        assert!(matches!(
            tx_res,
            TxPollResult::Forwarded(ValidatedNetFrame {
                mss_clamped: true,
                ..
            })
        ));
        // Exactly 2 payload descriptor reads (one per descriptor), never double-fetched.
        assert_eq!(spy.data_reads.get(), 2);
        // Even though spy flipped byte 0 after read, forwarded packet has valid IPv4 header + clamped MSS.
        assert_eq!(forwarded_pkt[0], 0x45);
        assert_eq!(
            u16::from_be_bytes([forwarded_pkt[42], forwarded_pkt[43]]),
            EXT_MSS
        );
        assert_eq!(guest_tx.pop_used(&arena), Some((0, 0)));
        assert_eq!(backend.tx_ring().num_in_flight(), 0);

        // 2. Malformed TX packet (bad gso_size) -> dropped, descriptor completed, zero leaked slots.
        let bad_hdr = build_tso4_hdr(20, 24, EXT_MSS + 500);
        let bad_off = VIRTIO_NET_TX_DATA.offset + 256;
        let mut bad_frame = Vec::from(bad_hdr.encode());
        bad_frame.extend_from_slice(&syn_pkt);
        arena.write_bytes(bad_off, &bad_frame).unwrap();
        guest_tx.write_desc(
            &arena,
            2,
            encode_desc(bad_off as u64, bad_frame.len() as u32, 0, 0),
        );
        guest_tx.push_avail(&arena, 2);

        let mut called = false;
        let drop_res = backend
            .poll_tx_with_frame(&arena, &mut frame, |_, _| called = true)
            .unwrap();
        assert_eq!(
            drop_res,
            TxPollResult::Dropped(NetDropReason::InvalidGsoSize)
        );
        assert!(!called);
        assert_eq!(guest_tx.pop_used(&arena), Some((2, 0)));
        assert_eq!(backend.tx_ring().num_in_flight(), 0);

        // 3. RX SYN-ACK delivery clamps MSS and delivers into writable RX ring chain.
        let syn_ack = build_ipv4_tcp_packet(
            (DST_IP, SRC_IP),
            &[],
            0,
            0x12,
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00],
            &[],
            false,
        );
        let rx_off = VIRTIO_NET_RX_DATA.offset;
        guest_rx.write_desc(
            &arena,
            0,
            encode_desc(rx_off as u64, 2048, VRING_DESC_F_WRITE, 0),
        );
        guest_rx.push_avail(&arena, 0);

        let rx_res = backend
            .deliver_rx_with_frame(&arena, &mut frame, VirtioNetHdr::default(), &syn_ack)
            .unwrap();
        assert!(matches!(
            rx_res,
            RxDeliverResult::Delivered(ValidatedNetFrame {
                mss_clamped: true,
                ..
            })
        ));
        let expected_len = VIRTIO_NET_HDR_LEN + syn_ack.len();
        assert_eq!(guest_rx.pop_used(&arena), Some((0, expected_len as u32)));
        let mut received = vec![0u8; expected_len];
        arena.read_bytes(rx_off, &mut received).unwrap();
        let tcp = &received[VIRTIO_NET_HDR_LEN + 20..];
        assert_eq!(u16::from_be_bytes([tcp[22], tcp[23]]), EXT_MSS);
        assert_eq!(
            u16::from_be_bytes([tcp[16], tcp[17]]),
            compute_tcp_full_checksum(DST_IP, SRC_IP, tcp)
        );
        assert_eq!(backend.rx_ring().num_in_flight(), 0);

        // Verify final counters.
        assert_eq!(
            backend.stats(),
            NetBackendStats {
                tx_forwarded: 1,
                tx_dropped: 1,
                rx_delivered: 1,
                rx_dropped: 0,
                tx_mss_clamped: 1,
                rx_mss_clamped: 1,
            }
        );
    }

    #[test]
    fn rx_no_buffer_and_too_small_descriptor_handled_cleanly() {
        let (mut backend, mut frame) = make_backend();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut guest_rx = MockGuestNetRing::new(VIRTIO_NET_RX_RING);
        guest_rx.set_used_event(&arena, 0);

        let pkt = build_ipv4_tcp_packet((DST_IP, SRC_IP), &[], 0, 0x18, &[], b"abcdef", false);

        // Empty RX ring returns NoBuffer without incrementing rx_dropped.
        let res = backend
            .deliver_rx_with_frame(&arena, &mut frame, VirtioNetHdr::default(), &pkt)
            .unwrap();
        assert_eq!(res, RxDeliverResult::NoBuffer);
        assert_eq!(backend.stats().rx_dropped, 0);

        // Too-small RX descriptor is completed with len 0 and counted as dropped.
        let rx_off = VIRTIO_NET_RX_DATA.offset;
        guest_rx.write_desc(
            &arena,
            0,
            encode_desc(rx_off as u64, 16, VRING_DESC_F_WRITE, 0),
        );
        guest_rx.push_avail(&arena, 0);
        let res = backend
            .deliver_rx_with_frame(&arena, &mut frame, VirtioNetHdr::default(), &pkt)
            .unwrap();
        assert_eq!(res, RxDeliverResult::Dropped(NetDropReason::BufferTooSmall));
        assert_eq!(guest_rx.pop_used(&arena), Some((0, 0)));
        assert_eq!(backend.rx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().rx_dropped, 1);

        // Read-only RX descriptor is dropped without writing or leaking.
        guest_rx.write_desc(&arena, 1, encode_desc(rx_off as u64, 2048, 0, 0));
        guest_rx.push_avail(&arena, 1);
        let res = backend
            .deliver_rx_with_frame(&arena, &mut frame, VirtioNetHdr::default(), &pkt)
            .unwrap();
        assert_eq!(
            res,
            RxDeliverResult::Dropped(NetDropReason::InvalidDescriptorDirection)
        );
        assert_eq!(guest_rx.pop_used(&arena), Some((1, 0)));
        assert_eq!(backend.rx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().rx_dropped, 2);
    }

    #[test]
    fn additional_edge_cases_udp_non_ipv4_rx_data_valid_and_tx_drops() {
        // Non-IPv4 (IPv6 version nibble).
        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Tx,
                EXT_MSS,
                VirtioNetHdr::default(),
                &mut ipv6
            ),
            Err(NetDropReason::NotIpv4)
        );

        // IPv4 total_len < ip_hdr_len.
        let mut short_total = vec![0u8; 20];
        short_total[0] = 0x45;
        short_total[3] = 16;
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Tx,
                EXT_MSS,
                VirtioNetHdr::default(),
                &mut short_total
            ),
            Err(NetDropReason::Ipv4LengthMismatch)
        );

        // GSO_TCPV4 on UDP rejected with NotTcp.
        let mut udp = vec![0u8; 32];
        udp[0] = 0x45;
        udp[3] = 32;
        udp[9] = IP_PROTO_UDP;
        assert_eq!(
            validate_and_clamp_packet(
                NetDirection::Tx,
                EXT_MSS,
                build_tso4_hdr(20, 20, EXT_MSS),
                &mut udp
            ),
            Err(NetDropReason::NotTcp)
        );

        // GSO_NONE NEEDS_CSUM on UDP: valid when csum_start=20, csum_offset=6; rejected otherwise.
        let udp_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 28,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 6,
            num_buffers: 0,
        };
        assert!(validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, udp_hdr, &mut udp).is_ok());
        let mut bad_udp_hdr = udp_hdr;
        bad_udp_hdr.csum_offset = 16;
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, bad_udp_hdr, &mut udp),
            Err(NetDropReason::InvalidChecksumOffset)
        );

        // GSO_NONE NEEDS_CSUM fragmented IPv4 rejected.
        let mut frag_csum =
            build_ipv4_tcp_packet((SRC_IP, DST_IP), &[], 0x2000, 0x18, &[], b"x", true);
        let tcp_csum_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 40,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        assert_eq!(
            validate_and_clamp_packet(NetDirection::Tx, EXT_MSS, tcp_csum_hdr, &mut frag_csum),
            Err(NetDropReason::FragmentedIpv4)
        );

        // RX with DATA_VALID clamps MSS and updates full TCP checksum.
        let mut rx_dv = build_ipv4_tcp_packet(
            (DST_IP, SRC_IP),
            &[],
            0,
            0x12,
            &[TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x00],
            &[],
            false,
        );
        let dv_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            ..VirtioNetHdr::default()
        };
        let res = validate_and_clamp_packet(NetDirection::Rx, EXT_MSS, dv_hdr, &mut rx_dv).unwrap();
        assert!(res.mss_clamped);
        let tcp = &rx_dv[20..];
        assert_eq!(
            u16::from_be_bytes([tcp[16], tcp[17]]),
            compute_tcp_full_checksum(DST_IP, SRC_IP, tcp)
        );

        // Invalid upstream RX frame drops cleanly without consuming guest RX buffer.
        let (mut backend, mut frame) = make_backend();
        let arena = frame.agent_arena(1).unwrap().clone();
        let mut guest_tx = MockGuestNetRing::new(VIRTIO_NET_TX_RING);
        let mut guest_rx = MockGuestNetRing::new(VIRTIO_NET_RX_RING);
        guest_tx.set_used_event(&arena, 0);
        guest_rx.set_used_event(&arena, 0);

        let rx_off = VIRTIO_NET_RX_DATA.offset;
        guest_rx.write_desc(
            &arena,
            0,
            encode_desc(rx_off as u64, 2048, VRING_DESC_F_WRITE, 0),
        );
        guest_rx.push_avail(&arena, 0);
        let bad_rx = backend
            .deliver_rx_frame(&arena, &mut P0FrameEventInjector(&mut frame), &[0u8; 4])
            .unwrap();
        assert_eq!(
            bad_rx,
            RxDeliverResult::Dropped(NetDropReason::FrameTooShort)
        );
        assert_eq!(guest_rx.pop_used(&arena), None);
        assert_eq!(backend.rx_ring().num_in_flight(), 0);

        // Valid RX still gets the untouched guest RX buffer 0.
        let good_pkt = build_ipv4_tcp_packet((DST_IP, SRC_IP), &[], 0, 0x18, &[], b"ok", false);
        let good_rx = backend
            .deliver_rx_with_frame(&arena, &mut frame, VirtioNetHdr::default(), &good_pkt)
            .unwrap();
        assert!(matches!(good_rx, RxDeliverResult::Delivered(_)));
        assert_eq!(
            guest_rx.pop_used(&arena),
            Some((0, (VIRTIO_NET_HDR_LEN + good_pkt.len()) as u32))
        );

        // TX writable descriptor & short frame (< 12 B) drop without leaking.
        let tx_off = VIRTIO_NET_TX_DATA.offset;
        guest_tx.write_desc(
            &arena,
            0,
            encode_desc(tx_off as u64, 64, VRING_DESC_F_WRITE, 0),
        );
        guest_tx.push_avail(&arena, 0);
        assert_eq!(
            backend
                .poll_tx_with_frame(&arena, &mut frame, |_, _| panic!("must drop"))
                .unwrap(),
            TxPollResult::Dropped(NetDropReason::InvalidDescriptorDirection)
        );
        assert_eq!(guest_tx.pop_used(&arena), Some((0, 0)));

        guest_tx.write_desc(&arena, 1, encode_desc(tx_off as u64, 8, 0, 0));
        guest_tx.push_avail(&arena, 1);
        assert_eq!(
            backend
                .poll_tx_with_frame(&arena, &mut frame, |_, _| panic!("must drop"))
                .unwrap(),
            TxPollResult::Dropped(NetDropReason::FrameTooShort)
        );
        assert_eq!(guest_tx.pop_used(&arena), Some((1, 0)));
        assert_eq!(backend.tx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().tx_dropped, 2);

        // TX oversized frame (> MAX_NET_FRAME_LEN) drops without leaking.
        guest_tx.write_desc(
            &arena,
            2,
            encode_desc(tx_off as u64, (MAX_NET_FRAME_LEN + 1) as u32, 0, 0),
        );
        guest_tx.push_avail(&arena, 2);
        assert_eq!(
            backend
                .poll_tx_with_frame(&arena, &mut frame, |_, _| panic!("must drop"))
                .unwrap(),
            TxPollResult::Dropped(NetDropReason::FrameTooLarge)
        );
        assert_eq!(guest_tx.pop_used(&arena), Some((2, 0)));
        assert_eq!(backend.tx_ring().num_in_flight(), 0);
        assert_eq!(backend.stats().tx_dropped, 3);

        // RFC 1624 Eq. 3 edge cases (0xFFFF / 0x0000 and carry wrap).
        assert_eq!(rfc1624_update_u16(0xFFFF, 0x0000, 0x0000), 0x0000);
        assert_eq!(rfc1624_update_u16(0x22D0, 0x5555, 0x3285), 0x45A0);
        assert_eq!(rfc1624_update_u16(0xFFFF, 0x1234, 0x1235), 0xFFFE);
    }
}

#[cfg(kani)]
#[path = "net_backend_kani.rs"]
mod kani_proofs;
