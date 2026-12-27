//! Upstream `virtio-net` driver over `cvm-hv` bounce I/O (`p0-frame` / `hv-abi`).
//!
//! Implements Hop 2 (Partition 0 <-> external NIC) from `docs/skyuos-design.md`
//! §7.1 (pipeline 3, `IO11`):
//! - Reuses `IO10`'s Hop 1 validator (`net_backend::validate_and_clamp_packet`)
//!   for IPv4 packets and enforces symmetric strict checks for IPv6 packets.
//! - Prepends a 14-byte Ethernet header on Tx (raising `virtio_net_hdr.hdr_len`
//!   and `virtio_net_hdr.csum_start` by `14` with checked `u16` arithmetic) and
//!   strips/parses the 14-byte Ethernet header on Rx (lowering non-zero offsets
//!   by `14` with underflow rejection).
//! - **TSO pass-through**: when the upstream device negotiates
//!   `VIRTIO_NET_F_CSUM` together with `VIRTIO_NET_F_HOST_TSO4` (or
//!   `VIRTIO_NET_F_HOST_TSO6`), validated GSO super-segments are forwarded
//!   intact with the rewritten `virtio_net_hdr`.
//! - **Software segmentation & checksums**: when upstream does not negotiate
//!   matching TSO features, IPv4/TCP and IPv6/TCP super-segments are split at
//!   `gso_size` (incrementing IPv4 ID, updating IPv4 `total_len` / IPv6
//!   `payload_len`, advancing TCP sequence numbers, clearing `FIN`/`PSH` on
//!   non-final segments and `CWR` on subsequent segments, rejecting `SYN`/`RST`
//!   and empty payloads), and valid RFC 1071 IPv4 header and TCP/UDP
//!   pseudo-header checksums are computed (with UDP `0x0000 -> 0xFFFF`). When
//!   `VIRTIO_NET_F_NEEDS_CSUM` is set on a non-GSO Tx packet and upstream lacks
//!   `VIRTIO_NET_F_CSUM`, the checksum is completed in software and
//!   `NEEDS_CSUM` is cleared.
//! - Submits `BounceIoOp::NetTx` / `BounceIoOp::NetRx` descriptors through
//!   [`P0Frame::submit_bounce_io`] with strict bounce-staging bounds, overlap,
//!   FIFO retry, and completion tracking mirroring `upstream_blk`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use frame_api::{FrameError, UntypedSliceOps};
use hv_abi::{BounceIoComp, BounceIoDesc, BounceIoOp, HvStatus};

use crate::net_backend::{
    rfc1624_update_u16, NetDirection, NetDropReason, VirtioNetHdr, IPV4_FRAG_MASK,
    IPV4_MIN_HDR_LEN, IP_PROTO_TCP, NET_MAX_PACKET_SIZE, TCP_CSUM_OFFSET, TCP_FLAG_SYN,
    TCP_MIN_HDR_LEN, TCP_OPT_EOL, TCP_OPT_MSS, TCP_OPT_MSS_LEN, TCP_OPT_NOP,
    VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_KNOWN_MASK, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use crate::runtime::P0Frame;
use crate::upstream_blk::{DeviceFailureReason, DeviceState};

/// Length of an IEEE 802.3 MAC address in bytes.
pub const ETH_ADDR_LEN: usize = 6;

/// Length of a standard untagged Ethernet II header in bytes.
pub const ETH_HDR_LEN: usize = 14;

/// EtherType for IPv4 (`0x0800`).
pub const ETH_TYPE_IPV4: u16 = 0x0800;

/// EtherType for IPv6 (`0x86DD`).
pub const ETH_TYPE_IPV6: u16 = 0x86DD;

/// Fixed IPv6 base header length in bytes.
pub const IPV6_HDR_LEN: usize = 40;

/// IP protocol number for UDP (`17`).
pub const IP_PROTO_UDP: u8 = 17;

/// Minimum UDP header length in bytes.
pub const UDP_MIN_HDR_LEN: usize = 8;

/// Byte offset of the UDP checksum field within the UDP header.
pub const UDP_CSUM_OFFSET: u16 = 6;

/// TCP header `FIN` control bit (`0x01`).
pub const TCP_FLAG_FIN: u8 = 0x01;

/// TCP header `RST` control bit (`0x04`).
pub const TCP_FLAG_RST: u8 = 0x04;

/// TCP header `PSH` control bit (`0x08`).
pub const TCP_FLAG_PSH: u8 = 0x08;

/// TCP header `CWR` control bit (`0x80`).
pub const TCP_FLAG_CWR: u8 = 0x80;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_CSUM` (bit 0).
/// Device handles packets with partial checksum (`NEEDS_CSUM`).
pub const VIRTIO_NET_F_CSUM: u64 = 1u64 << 0;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_GUEST_CSUM` (bit 1).
/// Driver handles packets with partial checksum on Rx.
pub const VIRTIO_NET_F_GUEST_CSUM: u64 = 1u64 << 1;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_GUEST_TSO4` (bit 7).
/// Driver can receive TCPv4 TSO super-segments on Rx.
pub const VIRTIO_NET_F_GUEST_TSO4: u64 = 1u64 << 7;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_GUEST_TSO6` (bit 8).
/// Driver can receive TCPv6 TSO super-segments on Rx.
pub const VIRTIO_NET_F_GUEST_TSO6: u64 = 1u64 << 8;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_HOST_TSO4` (bit 11).
/// Device can receive TCPv4 TSO super-segments on Tx (requires `VIRTIO_NET_F_CSUM`).
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1u64 << 11;

/// Virtio 1.2 §5.1.3: `VIRTIO_NET_F_HOST_TSO6` (bit 12).
/// Device can receive TCPv6 TSO super-segments on Tx (requires `VIRTIO_NET_F_CSUM`).
pub const VIRTIO_NET_F_HOST_TSO6: u64 = 1u64 << 12;

/// Virtio 1.2 §5.1.6: TCPv6 GSO super-segment.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

/// Minimum upstream Hop 2 frame length (`12-byte virtio_net_hdr + 14-byte Ethernet header`).
pub const MIN_UPSTREAM_NET_FRAME_LEN: usize = VIRTIO_NET_HDR_LEN + ETH_HDR_LEN;

/// Maximum upstream Hop 2 frame length (`12 + 14 + NET_MAX_PACKET_SIZE`).
pub const MAX_UPSTREAM_NET_FRAME_LEN: usize =
    VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + NET_MAX_PACKET_SIZE;

/// Default maximum [`BounceIoDesc`] entries passed in one `submit_bounce_io` call.
pub const DEFAULT_MAX_NET_BATCH_DESCS: usize = 64;

/// Default maximum tracked descriptors (queued + in flight) per upstream net device.
pub const DEFAULT_MAX_NET_IN_FLIGHT_DESCS: usize = 256;

const DESC_SEQ_BITS: u32 = 48;
const DESC_SEQ_MASK: u64 = (1u64 << DESC_SEQ_BITS) - 1;

/// Extracts the upstream `device_id` encoded in a [`BounceIoDesc::req_id`]
/// allocated by [`UpstreamNetDriver`].
pub const fn net_desc_id_device(desc_id: u64) -> u16 {
    (desc_id >> DESC_SEQ_BITS) as u16
}

/// Negotiates supported upstream `virtio-net` offload features while enforcing
/// Virtio 1.2 §5.1.3.1 feature dependencies:
/// - `HOST_TSO4` and `HOST_TSO6` are negotiated only if `VIRTIO_NET_F_CSUM` is offered.
/// - `GUEST_TSO4` and `GUEST_TSO6` are negotiated only if `VIRTIO_NET_F_GUEST_CSUM` is offered.
pub const fn negotiate_upstream_net_features(offered: u64) -> u64 {
    let mut negotiated = 0u64;
    if (offered & VIRTIO_NET_F_CSUM) != 0 {
        negotiated |= VIRTIO_NET_F_CSUM;
        if (offered & VIRTIO_NET_F_HOST_TSO4) != 0 {
            negotiated |= VIRTIO_NET_F_HOST_TSO4;
        }
        if (offered & VIRTIO_NET_F_HOST_TSO6) != 0 {
            negotiated |= VIRTIO_NET_F_HOST_TSO6;
        }
    }
    if (offered & VIRTIO_NET_F_GUEST_CSUM) != 0 {
        negotiated |= VIRTIO_NET_F_GUEST_CSUM;
        if (offered & VIRTIO_NET_F_GUEST_TSO4) != 0 {
            negotiated |= VIRTIO_NET_F_GUEST_TSO4;
        }
        if (offered & VIRTIO_NET_F_GUEST_TSO6) != 0 {
            negotiated |= VIRTIO_NET_F_GUEST_TSO6;
        }
    }
    negotiated
}

/// Standard 14-byte Ethernet II header (`dst`, `src`, big-endian `ethertype`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EthernetHdr {
    /// Destination MAC address.
    pub dst: [u8; ETH_ADDR_LEN],
    /// Source MAC address.
    pub src: [u8; ETH_ADDR_LEN],
    /// EtherType (e.g., [`ETH_TYPE_IPV4`] or [`ETH_TYPE_IPV6`]).
    pub ethertype: u16,
}

impl EthernetHdr {
    /// Constructs a new Ethernet II header.
    pub const fn new(dst: [u8; ETH_ADDR_LEN], src: [u8; ETH_ADDR_LEN], ethertype: u16) -> Self {
        Self {
            dst,
            src,
            ethertype,
        }
    }

    /// Encodes this header into its 14-byte wire representation.
    pub const fn encode(self) -> [u8; ETH_HDR_LEN] {
        let et = self.ethertype.to_be_bytes();
        [
            self.dst[0],
            self.dst[1],
            self.dst[2],
            self.dst[3],
            self.dst[4],
            self.dst[5],
            self.src[0],
            self.src[1],
            self.src[2],
            self.src[3],
            self.src[4],
            self.src[5],
            et[0],
            et[1],
        ]
    }

    /// Decodes a 14-byte Ethernet II header from the prefix of `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, UpstreamNetError> {
        if raw.len() < ETH_HDR_LEN {
            return Err(UpstreamNetError::TruncatedEthernetHeader { len: raw.len() });
        }
        Ok(Self {
            dst: [raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]],
            src: [raw[6], raw[7], raw[8], raw[9], raw[10], raw[11]],
            ethertype: u16::from_be_bytes([raw[12], raw[13]]),
        })
    }
}

/// Summary returned for a validated IPv6 packet (mirroring `ValidatedNetFrame`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedIpv6Frame {
    /// Decoded `virtio_net_hdr`.
    pub hdr: VirtioNetHdr,
    /// Fixed IPv6 base header length (`40`).
    pub ip_hdr_len: usize,
    /// Parsed TCP header length in bytes when `next_header == IP_PROTO_TCP`.
    pub tcp_hdr_len: Option<usize>,
    /// Total IPv6 packet length (`40 + payload_len`).
    pub payload_len: usize,
    /// `true` if a TCP MSS option on SYN/SYN-ACK was clamped to `ext_mss`.
    pub mss_clamped: bool,
    /// Original MSS value before clamping, when `mss_clamped` is `true`.
    pub old_mss: Option<u16>,
    /// New MSS value after clamping, when `mss_clamped` is `true`.
    pub new_mss: Option<u16>,
}

/// Processing path selected for a transmitted Hop 1 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxPath {
    /// Plain `GSO_NONE` packet forwarded without checksum or segmentation work.
    Plain,
    /// `GSO_NONE` packet with `NEEDS_CSUM` forwarded using upstream `HOST_CSUM`.
    NeedsCsumPassThrough,
    /// `GSO_NONE` packet whose checksum was completed in software (`NEEDS_CSUM` cleared).
    SwChecksum,
    /// `GSO_TCPV4` super-segment passed through using upstream `HOST_TSO4`.
    Tso4PassThrough,
    /// `GSO_TCPV6` super-segment passed through using upstream `HOST_TSO6`.
    Tso6PassThrough,
    /// `GSO_TCPV4` super-segment segmented and checksummed in software.
    SwGsoTcp4,
    /// `GSO_TCPV6` super-segment segmented and checksummed in software.
    SwGsoTcp6,
}

/// A single encoded Hop 2 frame (`[12-byte virtio_net_hdr][14-byte Ethernet][L3+L4...]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedUpstreamFrame {
    /// Rewritten Hop 2 `virtio_net_hdr` matching the prefix of `bytes`.
    pub hdr: VirtioNetHdr,
    /// Complete wire bytes ready to copy into bounce staging.
    pub bytes: Vec<u8>,
}

/// Output of preparing a Hop 1 L3 packet for Hop 2 upstream transmission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedTx {
    /// Which offload or software fallback path was selected.
    pub path: TxPath,
    /// One (pass-through / non-GSO) or more (software GSO) encoded Hop 2 frames.
    pub frames: Vec<EncodedUpstreamFrame>,
}

/// Decoded Hop 1 packet produced from a Hop 2 upstream Rx frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedRxPacket {
    /// Rewritten Hop 1 `virtio_net_hdr` (with non-zero offsets lowered by `14`).
    pub hdr: VirtioNetHdr,
    /// Stripped 14-byte Ethernet II header.
    pub eth: EthernetHdr,
    /// Validated L3 IPv4 or IPv6 packet bytes.
    pub l3_payload: Vec<u8>,
}

/// Unique monotonic identifier for a submitted upstream network descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamNetReqId(pub u64);

/// Direction/kind of a bounce I/O network descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetIoKind {
    /// Outbound Ethernet frame (`BounceIoOp::NetTx`).
    Tx,
    /// Inbound Ethernet frame buffer (`BounceIoOp::NetRx`).
    Rx,
}

/// Configuration for an [`UpstreamNetDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamNetConfig {
    /// Upstream device selector passed in [`BounceIoDesc::device_id`].
    pub device_id: u16,
    /// Virtio feature bitmask offered by the upstream device.
    pub offered_features: u64,
    /// External path L3 MTU cap enforced on non-GSO and segmented frames.
    pub ext_mtu: u16,
    /// External path TCP MSS cap used for validation and MSS clamping.
    pub ext_mss: u16,
    /// Default source MAC address prepended on Tx.
    pub src_mac: [u8; ETH_ADDR_LEN],
    /// Default destination MAC address prepended on Tx.
    pub dst_mac: [u8; ETH_ADDR_LEN],
    /// Maximum [`BounceIoDesc`] entries passed in one `submit_bounce_io` call.
    pub max_batch_descs: usize,
    /// Maximum tracked descriptors (queued + in flight) per driver instance.
    pub max_in_flight_descs: usize,
}

impl UpstreamNetConfig {
    /// Constructs a config using default `ext_mtu = ext_mss + 40` and default
    /// batch/queue limits.
    pub const fn new(
        device_id: u16,
        offered_features: u64,
        ext_mss: u16,
        src_mac: [u8; ETH_ADDR_LEN],
        dst_mac: [u8; ETH_ADDR_LEN],
    ) -> Self {
        Self {
            device_id,
            offered_features,
            ext_mtu: ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
            ext_mss,
            src_mac,
            dst_mac,
            max_batch_descs: DEFAULT_MAX_NET_BATCH_DESCS,
            max_in_flight_descs: DEFAULT_MAX_NET_IN_FLIGHT_DESCS,
        }
    }

    /// Overrides `ext_mtu` independently from `ext_mss` (must satisfy
    /// `ext_mtu >= MIN_EXT_MTU` (`576`) and `ext_mtu >= ext_mss + 40`).
    pub const fn with_ext_mtu(mut self, ext_mtu: u16) -> Self {
        self.ext_mtu = ext_mtu;
        self
    }

    /// Validates configuration invariants.
    pub const fn validate(&self) -> Result<(), UpstreamNetError> {
        if self.ext_mss == 0 {
            return Err(UpstreamNetError::InvalidConfig("ext_mss must be nonzero"));
        }
        if self.ext_mtu < hv_abi::MIN_EXT_MTU
            || self.ext_mtu
                < self
                    .ext_mss
                    .saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
        {
            return Err(UpstreamNetError::InvalidConfig(
                "ext_mtu must be at least max(576, ext_mss + 40)",
            ));
        }
        if self.max_batch_descs == 0 {
            return Err(UpstreamNetError::InvalidConfig(
                "max_batch_descs must be nonzero",
            ));
        }
        if self.max_in_flight_descs == 0 {
            return Err(UpstreamNetError::InvalidConfig(
                "max_in_flight_descs must be nonzero",
            ));
        }
        Ok(())
    }

    /// Returns the negotiated feature bitmask after enforcing Virtio 1.2 §5.1.3.1
    /// feature dependencies.
    pub const fn negotiated_features(&self) -> u64 {
        negotiate_upstream_net_features(self.offered_features)
    }
}

/// Cumulative counters tracked by [`UpstreamNetDriver`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpstreamNetStats {
    /// Hop 1 Tx packets accepted for transmission.
    pub tx_packets_in: u64,
    /// Hop 2 `NetTx` descriptors accepted by `submit_bounce_io`.
    pub tx_frames_out: u64,
    /// GSO super-segments forwarded via upstream TSO pass-through.
    pub tx_tso_passthrough: u64,
    /// GSO super-segments split in software.
    pub tx_sw_segmented: u64,
    /// Individual Hop 2 segments emitted by software GSO.
    pub tx_sw_segments_emitted: u64,
    /// Non-GSO `NEEDS_CSUM` packets checksummed in software.
    pub tx_sw_checksummed: u64,
    /// Tx packets rejected before submission.
    pub tx_dropped: u64,
    /// Hop 2 `NetRx` descriptors accepted by `submit_bounce_io`.
    pub rx_frames_in: u64,
    /// Validated Hop 1 Rx packets decoded after Ethernet strip.
    pub rx_packets_out: u64,
    /// Rx frames rejected during decode/validation.
    pub rx_dropped: u64,
    /// Descriptors completed with `HvStatus::Ok`.
    pub completed_ok: u64,
    /// Descriptors completed with an error status or invalid length.
    pub completed_err: u64,
    /// Unmatched / stale completions observed.
    pub stale_completions: u64,
    /// Completions with unknown raw status or unexpected `bytes_done`.
    pub invalid_completions: u64,
    /// Number of times [`UpstreamNetDriver::reset`] was invoked.
    pub resets: u64,
}

/// Completion entry for a tracked upstream network descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamNetCompletion {
    /// Logical request identifier returned at submission time.
    pub req_id: UpstreamNetReqId,
    /// Upstream device identifier.
    pub device_id: u16,
    /// Whether this descriptor was `Tx` or `Rx`.
    pub kind: NetIoKind,
    /// Bounce-staging offset recorded when the descriptor was submitted.
    pub staging_offset: usize,
    /// Descriptor capacity/expected length in bytes.
    pub expected_len: u32,
    /// Actual bytes completed (`0` on failure).
    pub bytes_done: u32,
    /// Completion status, or `None` for unknown raw status codes or reset aborts.
    pub status: Option<HvStatus>,
}

/// Result of feeding one [`BounceIoComp`] into [`UpstreamNetDriver::handle_completion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetCompletionMatch {
    /// Completion matched an in-flight descriptor owned by this driver.
    Completed(UpstreamNetCompletion),
    /// Completion did not match any in-flight descriptor of this driver.
    Unmatched(BounceIoComp),
}

/// Summary returned by [`UpstreamNetDriver::poll_completions`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetPollCompletions {
    /// Descriptors that completed during this poll.
    pub completed: Vec<UpstreamNetCompletion>,
    /// Unmatched completions belonging to stale/other-device traffic.
    pub unexpected: Vec<BounceIoComp>,
}

/// Outcome returned by [`UpstreamNetDriver::submit_tx_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSubmitSummary {
    /// Logical IDs for each emitted Hop 2 `NetTx` descriptor (length 1 for
    /// pass-through / non-GSO, or `N` for software-segmented GSO).
    pub req_ids: Vec<UpstreamNetReqId>,
    /// Which offload or software fallback path was taken.
    pub path: TxPath,
    /// Total wire bytes staged across all emitted frames.
    pub bytes_total: usize,
}

/// Underlying submission error surfaced directly or inside
/// [`UpstreamNetError::PartialSubmit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetSubmitError {
    /// Underlying `P0Frame` or bounce-staging validation error.
    Frame(FrameError),
    /// `submit_bounce_io` reported accepting more descriptors than requested.
    UnexpectedSubmitCount {
        /// Count returned by `submit_bounce_io`.
        accepted: u16,
        /// Slice length passed to `submit_bounce_io`.
        requested: usize,
    },
}

impl NetSubmitError {
    fn into_error(self) -> UpstreamNetError {
        match self {
            Self::Frame(err) => UpstreamNetError::Frame(err),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => UpstreamNetError::UnexpectedSubmitCount {
                accepted,
                requested,
            },
        }
    }
}

impl fmt::Display for NetSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "frame bounce I/O error: {err}"),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => write!(
                f,
                "submit_bounce_io returned accepted={accepted} > requested={requested}"
            ),
        }
    }
}

impl core::error::Error for NetSubmitError {}

/// Errors returned by upstream `virtio-net` framing, segmentation, or driver ops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamNetError {
    /// Invalid driver configuration.
    InvalidConfig(&'static str),
    /// Device is in [`DeviceState::Failed`] and must be reset before reuse.
    DeviceFailed(DeviceFailureReason),
    /// Hop 1 packet validation failed.
    InvalidPacket(NetDropReason),
    /// Adding `14` to a `virtio_net_hdr` offset overflowed `u16`.
    HeaderOffsetOverflow {
        /// Field name (`"hdr_len"` or `"csum_start"`).
        field: &'static str,
        /// Original Hop 1 value before adding `14`.
        value: u16,
    },
    /// Subtracting `14` from an Rx `virtio_net_hdr` offset underflowed.
    HeaderOffsetUnderflow {
        /// Field name (`"hdr_len"` or `"csum_start"`).
        field: &'static str,
        /// Original Hop 2 value before subtracting `14`.
        value: u16,
    },
    /// Raw frame was shorter than `12 + 14` bytes.
    TruncatedFrame {
        /// Observed frame length.
        len: usize,
    },
    /// Ethernet slice was shorter than 14 bytes.
    TruncatedEthernetHeader {
        /// Observed slice length.
        len: usize,
    },
    /// IP version was neither IPv4 (`4`) nor IPv6 (`6`).
    UnsupportedIpVersion(u8),
    /// Rx Ethernet frame carried an unsupported EtherType.
    UnsupportedEtherType(u16),
    /// GSO super-segment had disallowed TCP flags (e.g., `SYN` or `RST`).
    InvalidGsoTcpFlags(u8),
    /// GSO super-segment carried zero bytes of TCP payload.
    EmptyGsoPayload,
    /// Software segmentation produced a packet exceeding `u16::MAX` IP length.
    SegmentLengthOverflow,
    /// Packet header was too short for checksum computation.
    TruncatedChecksumHeader,
    /// Invalid or out-of-bounds `csum_start`/`csum_offset` field.
    InvalidChecksumBounds,
    /// UDP header `length` field was `< 8` or exceeded packet bytes.
    InvalidUdpLength {
        /// Declared UDP length.
        declared: usize,
        /// Available bytes from start of UDP header.
        available: usize,
    },
    /// Requested `NetRx` length was outside `[MIN_UPSTREAM_NET_FRAME_LEN, MAX_UPSTREAM_NET_FRAME_LEN]`.
    InvalidRxLength(u32),
    /// Destination caller buffer was too small for the decoded L3 packet.
    OutputBufferTooSmall {
        /// Required L3 byte length.
        needed: usize,
        /// Provided buffer length.
        available: usize,
    },
    /// Bounce-staging interval lies outside Partition 0's staging region or overflows.
    BounceBufferOutOfBounds {
        /// Requested bounce-staging byte offset.
        buf_offset: usize,
        /// Requested length in bytes.
        len: usize,
        /// Effective staging region length in bytes.
        staging_len: u64,
    },
    /// Bounce-staging interval overlaps a pending or in-flight descriptor
    /// (`NetTx` or `NetRx`).
    BounceBufferOverlap {
        /// Kind of the existing conflicting descriptor.
        existing_kind: NetIoKind,
        /// Start GPA of the existing conflicting interval.
        existing_gpa: u64,
        /// Length in bytes of the existing conflicting interval.
        existing_len: u32,
        /// Kind of the new conflicting descriptor.
        new_kind: NetIoKind,
        /// Start GPA of the new conflicting interval.
        new_gpa: u64,
        /// Length in bytes of the new conflicting interval.
        new_len: u32,
    },
    /// Submitting would exceed `max_in_flight_descs`.
    QueueFull {
        /// Slots needed.
        needed: usize,
        /// Free slots available.
        available: usize,
    },
    /// Monotonic request or descriptor ID space was exhausted.
    IdExhausted,
    /// Underlying `P0Frame` or bounce-staging validation error.
    Frame(FrameError),
    /// `submit_bounce_io` reported accepting more descriptors than requested.
    UnexpectedSubmitCount {
        /// Count returned by `submit_bounce_io`.
        accepted: u16,
        /// Slice length passed to `submit_bounce_io`.
        requested: usize,
    },
    /// Only a prefix of a multi-segment software-GSO Tx submission was accepted
    /// before `drain_pending` encountered an error.
    PartialSubmit {
        /// IDs of descriptors admitted into the driver (in flight or pending).
        admitted_req_ids: Vec<UpstreamNetReqId>,
        /// Descriptors accepted by `submit_bounce_io` from this call.
        accepted_descs: usize,
        /// Remaining descriptors from this call kept queued in FIFO order.
        pending_descs: usize,
        /// Underlying error returned by `drain_pending`.
        cause: NetSubmitError,
    },
    /// Rx completion failed or does not represent a completed `NetRx` buffer.
    InvalidRxCompletion,
}

impl fmt::Display for UpstreamNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid upstream net config: {msg}"),
            Self::DeviceFailed(reason) => write!(f, "upstream net device failed: {reason:?}"),
            Self::InvalidPacket(reason) => write!(f, "invalid network packet: {reason}"),
            Self::HeaderOffsetOverflow { field, value } => {
                write!(f, "virtio_net_hdr.{field} ({value}) overflows u16 when adding {ETH_HDR_LEN}")
            }
            Self::HeaderOffsetUnderflow { field, value } => {
                write!(f, "virtio_net_hdr.{field} ({value}) is smaller than {ETH_HDR_LEN}")
            }
            Self::TruncatedFrame { len } => {
                write!(f, "upstream net frame length {len} < {MIN_UPSTREAM_NET_FRAME_LEN}")
            }
            Self::TruncatedEthernetHeader { len } => {
                write!(f, "ethernet header length {len} < {ETH_HDR_LEN}")
            }
            Self::UnsupportedIpVersion(v) => write!(f, "unsupported IP version: {v}"),
            Self::UnsupportedEtherType(et) => write!(f, "unsupported ethertype: {et:#06x}"),
            Self::InvalidGsoTcpFlags(flags) => {
                write!(f, "invalid TCP flags {flags:#04x} for GSO segmentation")
            }
            Self::EmptyGsoPayload => f.write_str("GSO super-segment has empty TCP payload"),
            Self::SegmentLengthOverflow => f.write_str("GSO segment length overflows u16"),
            Self::TruncatedChecksumHeader => f.write_str("packet too short for checksum header"),
            Self::InvalidChecksumBounds => f.write_str("checksum offset/start out of bounds"),
            Self::InvalidUdpLength {
                declared,
                available,
            } => write!(f, "invalid UDP length {declared} for {available} available bytes"),
            Self::InvalidRxLength(len) => write!(
                f,
                "invalid NetRx buffer length {len} (expected {MIN_UPSTREAM_NET_FRAME_LEN}..={MAX_UPSTREAM_NET_FRAME_LEN})"
            ),
            Self::OutputBufferTooSmall { needed, available } => {
                write!(f, "output buffer too small: need {needed}, have {available}")
            }
            Self::BounceBufferOutOfBounds {
                buf_offset,
                len,
                staging_len,
            } => write!(
                f,
                "staging range [{buf_offset}, +{len}) exceeds bounce staging length {staging_len}"
            ),
            Self::BounceBufferOverlap {
                existing_kind,
                existing_gpa,
                existing_len,
                new_kind,
                new_gpa,
                new_len,
            } => write!(
                f,
                "bounce buffer overlap: {new_kind:?} [{new_gpa:#x}, +{new_len}) conflicts with {existing_kind:?} [{existing_gpa:#x}, +{existing_len})"
            ),
            Self::QueueFull { needed, available } => {
                write!(f, "upstream net queue full: need {needed}, {available} free")
            }
            Self::IdExhausted => f.write_str("upstream net ID space exhausted"),
            Self::Frame(err) => write!(f, "frame bounce I/O error: {err}"),
            Self::UnexpectedSubmitCount {
                accepted,
                requested,
            } => write!(
                f,
                "submit_bounce_io returned accepted={accepted} > requested={requested}"
            ),
            Self::PartialSubmit {
                admitted_req_ids,
                accepted_descs,
                pending_descs,
                cause,
            } => write!(
                f,
                "partial net submit ({} admitted, {accepted_descs} accepted, {pending_descs} pending): {cause}",
                admitted_req_ids.len()
            ),
            Self::InvalidRxCompletion => f.write_str("cannot read payload from failed or non-Rx completion"),
        }
    }
}

impl core::error::Error for UpstreamNetError {}

impl From<NetDropReason> for UpstreamNetError {
    fn from(reason: NetDropReason) -> Self {
        Self::InvalidPacket(reason)
    }
}

/// Adds big-endian 16-bit words from `data` (zero-padding a trailing odd byte)
/// into an RFC 1071 one's-complement accumulator without overflowing.
pub fn ones_complement_sum_add(acc: u32, data: &[u8]) -> u32 {
    let mut sum = u64::from(acc);
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u64::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = rem {
        sum += u64::from(u16::from_be_bytes([*last, 0]));
    }
    while (sum >> 32) != 0 {
        sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    }
    let mut folded = sum as u32;
    while (folded >> 16) != 0 {
        folded = (folded & 0xFFFF) + (folded >> 16);
    }
    folded
}

/// Folds a 32-bit one's-complement sum into a 16-bit RFC 1071 checksum.
#[inline]
pub const fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 1071 one's-complement Internet checksum over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold_ones_complement(ones_complement_sum_add(0, data))
}

/// Computes the RFC 791 IPv4 header checksum over `ip_hdr`, ignoring bytes
/// `10..12` (the existing checksum field).
pub fn ipv4_header_checksum(ip_hdr: &[u8]) -> Result<u16, UpstreamNetError> {
    if ip_hdr.len() < IPV4_MIN_HDR_LEN {
        return Err(UpstreamNetError::TruncatedChecksumHeader);
    }
    let mut sum = ones_complement_sum_add(0, &ip_hdr[..10]);
    sum = ones_complement_sum_add(sum, &ip_hdr[12..]);
    Ok(fold_ones_complement(sum))
}

/// Recomputes and writes the IPv4 header checksum into `ip_hdr[10..12]`.
pub fn update_ipv4_header_checksum(ip_hdr: &mut [u8]) -> Result<(), UpstreamNetError> {
    let csum = ipv4_header_checksum(ip_hdr)?;
    let bytes = csum.to_be_bytes();
    ip_hdr[10] = bytes[0];
    ip_hdr[11] = bytes[1];
    Ok(())
}

/// Returns the unfolded one's-complement IPv4 pseudo-header sum for `proto`.
pub fn pseudo_header_sum_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: u16) -> u32 {
    u32::from(u16::from_be_bytes([src[0], src[1]]))
        + u32::from(u16::from_be_bytes([src[2], src[3]]))
        + u32::from(u16::from_be_bytes([dst[0], dst[1]]))
        + u32::from(u16::from_be_bytes([dst[2], dst[3]]))
        + u32::from(proto)
        + u32::from(l4_len)
}

/// Returns the unfolded one's-complement IPv6 pseudo-header sum (RFC 8200 §8.1).
pub fn pseudo_header_sum_ipv6(src: [u8; 16], dst: [u8; 16], next_hdr: u8, l4_len: u32) -> u32 {
    let mut sum = ones_complement_sum_add(0, &src);
    sum = ones_complement_sum_add(sum, &dst);
    sum = sum.saturating_add(l4_len >> 16);
    sum = sum.saturating_add(l4_len & 0xFFFF);
    sum = sum.saturating_add(u32::from(next_hdr));
    sum
}

/// Computes the full TCP checksum for an IPv4 packet, treating bytes `16..18`
/// of `tcp_seg` as zero.
pub fn tcp_checksum_ipv4(ip_hdr: &[u8], tcp_seg: &[u8]) -> Result<u16, UpstreamNetError> {
    if ip_hdr.len() < IPV4_MIN_HDR_LEN || tcp_seg.len() < TCP_MIN_HDR_LEN {
        return Err(UpstreamNetError::TruncatedChecksumHeader);
    }
    let l4_len =
        u16::try_from(tcp_seg.len()).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;
    let src = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
    let dst = [ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]];
    let mut sum = pseudo_header_sum_ipv4(src, dst, IP_PROTO_TCP, l4_len);
    sum = ones_complement_sum_add(sum, &tcp_seg[..16]);
    sum = ones_complement_sum_add(sum, &tcp_seg[18..]);
    Ok(fold_ones_complement(sum))
}

/// Computes the full UDP checksum for an IPv4 datagram, treating bytes `6..8`
/// of `udp_seg` as zero and converting `0x0000` to `0xFFFF` per RFC 768.
pub fn udp_checksum_ipv4(ip_hdr: &[u8], udp_seg: &[u8]) -> Result<u16, UpstreamNetError> {
    if ip_hdr.len() < IPV4_MIN_HDR_LEN || udp_seg.len() < UDP_MIN_HDR_LEN {
        return Err(UpstreamNetError::TruncatedChecksumHeader);
    }
    let l4_len =
        u16::try_from(udp_seg.len()).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;
    let src = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
    let dst = [ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]];
    let mut sum = pseudo_header_sum_ipv4(src, dst, IP_PROTO_UDP, l4_len);
    sum = ones_complement_sum_add(sum, &udp_seg[..6]);
    sum = ones_complement_sum_add(sum, &udp_seg[8..]);
    let csum = fold_ones_complement(sum);
    Ok(if csum == 0 { 0xFFFF } else { csum })
}

/// Computes the full TCP checksum for an IPv6 packet, treating bytes `16..18`
/// of `tcp_seg` as zero.
pub fn tcp_checksum_ipv6(ip_hdr: &[u8], tcp_seg: &[u8]) -> Result<u16, UpstreamNetError> {
    if ip_hdr.len() < IPV6_HDR_LEN || tcp_seg.len() < TCP_MIN_HDR_LEN {
        return Err(UpstreamNetError::TruncatedChecksumHeader);
    }
    let l4_len =
        u32::try_from(tcp_seg.len()).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;
    let src: [u8; 16] = ip_hdr[8..24]
        .try_into()
        .map_err(|_| UpstreamNetError::TruncatedChecksumHeader)?;
    let dst: [u8; 16] = ip_hdr[24..40]
        .try_into()
        .map_err(|_| UpstreamNetError::TruncatedChecksumHeader)?;
    let mut sum = pseudo_header_sum_ipv6(src, dst, IP_PROTO_TCP, l4_len);
    sum = ones_complement_sum_add(sum, &tcp_seg[..16]);
    sum = ones_complement_sum_add(sum, &tcp_seg[18..]);
    Ok(fold_ones_complement(sum))
}

/// Computes the full UDP checksum for an IPv6 datagram, treating bytes `6..8`
/// of `udp_seg` as zero and converting `0x0000` to `0xFFFF` per RFC 8200 §8.1.
pub fn udp_checksum_ipv6(ip_hdr: &[u8], udp_seg: &[u8]) -> Result<u16, UpstreamNetError> {
    if ip_hdr.len() < IPV6_HDR_LEN || udp_seg.len() < UDP_MIN_HDR_LEN {
        return Err(UpstreamNetError::TruncatedChecksumHeader);
    }
    let l4_len =
        u32::try_from(udp_seg.len()).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;
    let src: [u8; 16] = ip_hdr[8..24]
        .try_into()
        .map_err(|_| UpstreamNetError::TruncatedChecksumHeader)?;
    let dst: [u8; 16] = ip_hdr[24..40]
        .try_into()
        .map_err(|_| UpstreamNetError::TruncatedChecksumHeader)?;
    let mut sum = pseudo_header_sum_ipv6(src, dst, IP_PROTO_UDP, l4_len);
    sum = ones_complement_sum_add(sum, &udp_seg[..6]);
    sum = ones_complement_sum_add(sum, &udp_seg[8..]);
    let csum = fold_ones_complement(sum);
    Ok(if csum == 0 { 0xFFFF } else { csum })
}

/// Completes `VIRTIO_NET_HDR_F_NEEDS_CSUM` in software on a non-GSO Hop 1 L3
/// packet (`l3_packet`).
///
/// For unfragmented IPv4/IPv6 TCP and UDP packets targeting the standard L4
/// checksum field, computes the full RFC 1071 pseudo-header checksum from
/// scratch (applying UDP `0x0000 -> 0xFFFF`). This produces the exact wire
/// checksum whether the guest seeded a Virtio partial pseudo-header sum or
/// left the field zero. For any other protocol, completes the Virtio 1.2
/// §5.1.6.2 partial sum over `l3_packet[csum_start..]`.
pub fn complete_needs_csum_in_place(
    l3_packet: &mut [u8],
    hdr: VirtioNetHdr,
) -> Result<(), UpstreamNetError> {
    let csum_start = usize::from(hdr.csum_start);
    let csum_offset = usize::from(hdr.csum_offset);
    let csum_pos = csum_start
        .checked_add(csum_offset)
        .ok_or(UpstreamNetError::InvalidChecksumBounds)?;
    let csum_end = csum_pos
        .checked_add(2)
        .ok_or(UpstreamNetError::InvalidChecksumBounds)?;
    if csum_end > l3_packet.len() || csum_start >= l3_packet.len() {
        return Err(UpstreamNetError::InvalidChecksumBounds);
    }

    let version = l3_packet[0] >> 4;
    let csum = match version {
        4 if l3_packet.len() >= IPV4_MIN_HDR_LEN => {
            let ihl = usize::from(l3_packet[0] & 0x0F) * 4;
            let flags_frag = u16::from_be_bytes([l3_packet[6], l3_packet[7]]);
            let proto = l3_packet[9];
            if ihl >= IPV4_MIN_HDR_LEN
                && ihl <= l3_packet.len()
                && (flags_frag & IPV4_FRAG_MASK) == 0
                && csum_start == ihl
                && proto == IP_PROTO_TCP
                && hdr.csum_offset == TCP_CSUM_OFFSET
            {
                tcp_checksum_ipv4(&l3_packet[..ihl], &l3_packet[ihl..])?
            } else if ihl >= IPV4_MIN_HDR_LEN
                && ihl <= l3_packet.len()
                && (flags_frag & IPV4_FRAG_MASK) == 0
                && csum_start == ihl
                && proto == IP_PROTO_UDP
                && hdr.csum_offset == UDP_CSUM_OFFSET
            {
                let udp_slice = &l3_packet[ihl..];
                if udp_slice.len() < UDP_MIN_HDR_LEN {
                    return Err(UpstreamNetError::TruncatedChecksumHeader);
                }
                let udp_len = usize::from(u16::from_be_bytes([udp_slice[4], udp_slice[5]]));
                if udp_len < UDP_MIN_HDR_LEN || udp_len > udp_slice.len() {
                    return Err(UpstreamNetError::InvalidUdpLength {
                        declared: udp_len,
                        available: udp_slice.len(),
                    });
                }
                udp_checksum_ipv4(&l3_packet[..ihl], &udp_slice[..udp_len])?
            } else {
                internet_checksum(&l3_packet[csum_start..])
            }
        }
        6 if l3_packet.len() >= IPV6_HDR_LEN => {
            let next_hdr = l3_packet[6];
            if csum_start == IPV6_HDR_LEN
                && next_hdr == IP_PROTO_TCP
                && hdr.csum_offset == TCP_CSUM_OFFSET
            {
                tcp_checksum_ipv6(&l3_packet[..IPV6_HDR_LEN], &l3_packet[IPV6_HDR_LEN..])?
            } else if csum_start == IPV6_HDR_LEN
                && next_hdr == IP_PROTO_UDP
                && hdr.csum_offset == UDP_CSUM_OFFSET
            {
                let udp_slice = &l3_packet[IPV6_HDR_LEN..];
                if udp_slice.len() < UDP_MIN_HDR_LEN {
                    return Err(UpstreamNetError::TruncatedChecksumHeader);
                }
                let udp_len = usize::from(u16::from_be_bytes([udp_slice[4], udp_slice[5]]));
                if udp_len < UDP_MIN_HDR_LEN || udp_len > udp_slice.len() {
                    return Err(UpstreamNetError::InvalidUdpLength {
                        declared: udp_len,
                        available: udp_slice.len(),
                    });
                }
                udp_checksum_ipv6(&l3_packet[..IPV6_HDR_LEN], &udp_slice[..udp_len])?
            } else {
                internet_checksum(&l3_packet[csum_start..])
            }
        }
        _ => internet_checksum(&l3_packet[csum_start..]),
    };

    let bytes = csum.to_be_bytes();
    l3_packet[csum_pos] = bytes[0];
    l3_packet[csum_pos + 1] = bytes[1];
    Ok(())
}

/// Raises `virtio_net_hdr.hdr_len` and `virtio_net_hdr.csum_start` by
/// [`ETH_HDR_LEN`] (`14`) using checked arithmetic and zeroes `num_buffers`.
///
/// Mirrors [`lower_rx_hdr_offsets`]: preserves zero `hdr_len` when GSO is not
/// active and preserves zero `csum_start` when `VIRTIO_NET_HDR_F_NEEDS_CSUM`
/// is clear.
pub const fn raise_tx_hdr_offsets(hdr: VirtioNetHdr) -> Result<VirtioNetHdr, UpstreamNetError> {
    let add = ETH_HDR_LEN as u16;
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    let is_gso = hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE;

    let hdr_len = if is_gso || hdr.hdr_len != 0 {
        let Some(val) = hdr.hdr_len.checked_add(add) else {
            return Err(UpstreamNetError::HeaderOffsetOverflow {
                field: "hdr_len",
                value: hdr.hdr_len,
            });
        };
        val
    } else {
        0
    };

    let csum_start = if needs_csum || hdr.csum_start != 0 {
        let Some(val) = hdr.csum_start.checked_add(add) else {
            return Err(UpstreamNetError::HeaderOffsetOverflow {
                field: "csum_start",
                value: hdr.csum_start,
            });
        };
        val
    } else {
        0
    };

    Ok(VirtioNetHdr {
        flags: hdr.flags,
        gso_type: hdr.gso_type,
        hdr_len,
        gso_size: hdr.gso_size,
        csum_start,
        csum_offset: hdr.csum_offset,
        num_buffers: 0,
    })
}

/// Lowers `virtio_net_hdr.hdr_len` and `virtio_net_hdr.csum_start` by
/// [`ETH_HDR_LEN`] (`14`) when stripping the Ethernet header on Rx.
///
/// Rejects underflow whenever `hdr_len`/`csum_start` is non-zero and `< 14`,
/// or when `NEEDS_CSUM` / GSO requires a valid offset `>= 14`.
pub const fn lower_rx_hdr_offsets(hdr: VirtioNetHdr) -> Result<VirtioNetHdr, UpstreamNetError> {
    let sub = ETH_HDR_LEN as u16;
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    let is_gso = hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE;

    let hdr_len = if is_gso || hdr.hdr_len != 0 {
        if hdr.hdr_len < sub {
            return Err(UpstreamNetError::HeaderOffsetUnderflow {
                field: "hdr_len",
                value: hdr.hdr_len,
            });
        }
        hdr.hdr_len - sub
    } else {
        0
    };

    let csum_start = if needs_csum || hdr.csum_start != 0 {
        if hdr.csum_start < sub {
            return Err(UpstreamNetError::HeaderOffsetUnderflow {
                field: "csum_start",
                value: hdr.csum_start,
            });
        }
        hdr.csum_start - sub
    } else {
        0
    };

    Ok(VirtioNetHdr {
        flags: hdr.flags,
        gso_type: hdr.gso_type,
        hdr_len,
        gso_size: hdr.gso_size,
        csum_start,
        csum_offset: hdr.csum_offset,
        num_buffers: hdr.num_buffers,
    })
}

/// Validates a Hop 1 IPv6 packet (fixed 40-byte base header) using the default
/// path MTU `ext_mss + 40` and clamps TCP MSS on `SYN` / `SYN-ACK` in `dir`.
pub fn validate_and_clamp_ipv6_packet(
    dir: NetDirection,
    ext_mss: u16,
    hdr: VirtioNetHdr,
    payload: &mut [u8],
) -> Result<ValidatedIpv6Frame, NetDropReason> {
    validate_and_clamp_ipv6_packet_with_mtu(
        dir,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
        hdr,
        payload,
    )
}

/// Validates a Hop 1 IPv6 packet (fixed 40-byte base header) against an explicit
/// external path `ext_mtu` and TCP `ext_mss`, clamping TCP MSS on `SYN` / `SYN-ACK`.
pub fn validate_and_clamp_ipv6_packet_with_mtu(
    dir: NetDirection,
    ext_mtu: u16,
    ext_mss: u16,
    hdr: VirtioNetHdr,
    payload: &mut [u8],
) -> Result<ValidatedIpv6Frame, NetDropReason> {
    if ext_mss == 0 || ext_mtu < ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
    {
        return Err(NetDropReason::InvalidGsoSize);
    }
    if payload.len() > NET_MAX_PACKET_SIZE {
        return Err(NetDropReason::FrameTooLarge);
    }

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

    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE && hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6 {
        return Err(NetDropReason::InvalidGsoType);
    }

    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    if payload.len() < IPV6_HDR_LEN {
        return Err(NetDropReason::TruncatedHeader);
    }
    if (payload[0] >> 4) != 6 {
        return Err(NetDropReason::BadHeaderLength);
    }
    let ip_payload_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    let expected_total = IPV6_HDR_LEN
        .checked_add(ip_payload_len)
        .ok_or(NetDropReason::BadHeaderLength)?;
    if expected_total != payload.len() {
        return Err(NetDropReason::Ipv4LengthMismatch);
    }

    let next_hdr = payload[6];
    let ext_mtu_usize = usize::from(ext_mtu);

    let tcp_hdr_len = match hdr.gso_type {
        VIRTIO_NET_HDR_GSO_TCPV6 => {
            if next_hdr != IP_PROTO_TCP {
                return Err(NetDropReason::NotTcp);
            }
            if dir == NetDirection::Tx && !needs_csum {
                return Err(NetDropReason::MissingNeedsCsum);
            }
            let tcp_len = parse_tcp_hdr_len(payload, IPV6_HDR_LEN)?;
            let expected_hdr_len = IPV6_HDR_LEN
                .checked_add(tcp_len)
                .ok_or(NetDropReason::BadHeaderLength)?;
            if expected_hdr_len > payload.len() {
                return Err(NetDropReason::TruncatedHeader);
            }
            if usize::from(hdr.hdr_len) != expected_hdr_len {
                return Err(NetDropReason::BadHeaderLength);
            }
            if hdr.gso_size == 0
                || hdr.gso_size > ext_mss
                || expected_hdr_len.saturating_add(usize::from(hdr.gso_size)) > ext_mtu_usize
            {
                return Err(NetDropReason::InvalidGsoSize);
            }
            if dir == NetDirection::Tx || needs_csum {
                validate_csum_bounds(hdr, payload.len(), Some((IPV6_HDR_LEN, TCP_CSUM_OFFSET)))?;
            }
            Some(tcp_len)
        }
        VIRTIO_NET_HDR_GSO_NONE => {
            if hdr.gso_size != 0 {
                return Err(NetDropReason::InvalidGsoSize);
            }
            if payload.len() > ext_mtu_usize {
                return Err(NetDropReason::FrameTooLarge);
            }
            let parsed_tcp_len = if next_hdr == IP_PROTO_TCP {
                let tcp_len = parse_tcp_hdr_len(payload, IPV6_HDR_LEN)?;
                let expected = IPV6_HDR_LEN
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
                match next_hdr {
                    IP_PROTO_TCP => {
                        validate_csum_bounds(
                            hdr,
                            payload.len(),
                            Some((IPV6_HDR_LEN, TCP_CSUM_OFFSET)),
                        )?;
                    }
                    IP_PROTO_UDP => {
                        let udp_end = IPV6_HDR_LEN
                            .checked_add(UDP_MIN_HDR_LEN)
                            .ok_or(NetDropReason::TruncatedHeader)?;
                        if udp_end > payload.len() {
                            return Err(NetDropReason::TruncatedHeader);
                        }
                        validate_csum_bounds(
                            hdr,
                            payload.len(),
                            Some((IPV6_HDR_LEN, UDP_CSUM_OFFSET)),
                        )?;
                    }
                    _ => {
                        if usize::from(hdr.csum_start) < IPV6_HDR_LEN {
                            return Err(NetDropReason::InvalidChecksumOffset);
                        }
                        validate_csum_bounds(hdr, payload.len(), None)?;
                    }
                }
            }
            parsed_tcp_len
        }
        _ => return Err(NetDropReason::InvalidGsoType),
    };

    let ipv6_mss_cap = ext_mss.min(ext_mtu.saturating_sub((IPV6_HDR_LEN + TCP_MIN_HDR_LEN) as u16));
    let (mss_clamped, old_mss, new_mss) = if let Some(tcp_len) = tcp_hdr_len {
        clamp_tcp_mss_in_place(
            &mut payload[IPV6_HDR_LEN..],
            tcp_len,
            ipv6_mss_cap,
            needs_csum,
        )?
    } else {
        (false, None, None)
    };

    Ok(ValidatedIpv6Frame {
        hdr,
        ip_hdr_len: IPV6_HDR_LEN,
        tcp_hdr_len,
        payload_len: payload.len(),
        mss_clamped,
        old_mss,
        new_mss,
    })
}

/// Exact O(1), zero-allocation preflight estimate of the Hop 2 frames and wire
/// bytes that [`prepare_tx_frames`] will emit for a Tx packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPlanEstimate {
    /// Exact number of Hop 2 `NetTx` descriptors that will be produced.
    pub segment_count: usize,
    /// Exact total wire bytes across all emitted Hop 2 frames (including
    /// `virtio_net_hdr` and Ethernet headers).
    pub total_wire_bytes: usize,
}

/// Computes the exact frame count and total wire byte size of a Hop 1 Tx packet
/// in O(1) time with zero heap allocations, allowing callers to reject DoS or
/// oversized software-GSO packets (e.g. near-64 KiB TCP with `gso_size = 1`)
/// before [`prepare_tx_frames`] allocates or computes checksums.
pub fn estimate_tx_plan(
    negotiated_features: u64,
    hdr: VirtioNetHdr,
    l3_payload: &[u8],
) -> Result<TxPlanEstimate, UpstreamNetError> {
    if l3_payload.is_empty() {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::TruncatedHeader,
        ));
    }
    if l3_payload.len() > NET_MAX_PACKET_SIZE {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::FrameTooLarge,
        ));
    }

    // Reject u16 offset overflow up front on every Tx path.
    let _ = raise_tx_hdr_offsets(hdr)?;

    let version = l3_payload[0] >> 4;
    let has_host_csum = (negotiated_features & VIRTIO_NET_F_CSUM) != 0;
    let has_host_tso4 = has_host_csum && (negotiated_features & VIRTIO_NET_F_HOST_TSO4) != 0;
    let has_host_tso6 = has_host_csum && (negotiated_features & VIRTIO_NET_F_HOST_TSO6) != 0;

    match (version, hdr.gso_type) {
        (4, VIRTIO_NET_HDR_GSO_TCPV4) if !has_host_tso4 => {
            if l3_payload.len() < IPV4_MIN_HDR_LEN {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::TruncatedHeader,
                ));
            }
            let ip_hdr_len = usize::from(l3_payload[0] & 0x0F) * 4;
            if ip_hdr_len < IPV4_MIN_HDR_LEN {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::BadHeaderLength,
                ));
            }
            if ip_hdr_len > l3_payload.len() {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::TruncatedHeader,
                ));
            }
            let flags_frag = u16::from_be_bytes([l3_payload[6], l3_payload[7]]);
            if (flags_frag & IPV4_FRAG_MASK) != 0 {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::FragmentedIpv4,
                ));
            }
            if l3_payload[9] != IP_PROTO_TCP {
                return Err(UpstreamNetError::InvalidPacket(NetDropReason::NotTcp));
            }
            let tcp_hdr_len = parse_tcp_hdr_len(l3_payload, ip_hdr_len)?;
            let combined_hdr =
                ip_hdr_len
                    .checked_add(tcp_hdr_len)
                    .ok_or(UpstreamNetError::InvalidPacket(
                        NetDropReason::BadHeaderLength,
                    ))?;
            if combined_hdr > l3_payload.len() {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::TruncatedHeader,
                ));
            }
            if usize::from(hdr.hdr_len) != combined_hdr {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::BadHeaderLength,
                ));
            }
            if hdr.gso_size == 0 {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::InvalidGsoSize,
                ));
            }
            let tcp_payload_len = l3_payload.len() - combined_hdr;
            if tcp_payload_len == 0 {
                return Err(UpstreamNetError::EmptyGsoPayload);
            }
            let segment_count = tcp_payload_len.div_ceil(usize::from(hdr.gso_size));
            let per_seg_hdr_bytes = VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + combined_hdr;
            let total_wire_bytes = segment_count
                .checked_mul(per_seg_hdr_bytes)
                .and_then(|n| n.checked_add(tcp_payload_len))
                .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
            Ok(TxPlanEstimate {
                segment_count,
                total_wire_bytes,
            })
        }
        (6, VIRTIO_NET_HDR_GSO_TCPV6) if !has_host_tso6 => {
            if l3_payload.len() < IPV6_HDR_LEN {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::TruncatedHeader,
                ));
            }
            if l3_payload[6] != IP_PROTO_TCP {
                return Err(UpstreamNetError::InvalidPacket(NetDropReason::NotTcp));
            }
            let tcp_hdr_len = parse_tcp_hdr_len(l3_payload, IPV6_HDR_LEN)?;
            let combined_hdr =
                IPV6_HDR_LEN
                    .checked_add(tcp_hdr_len)
                    .ok_or(UpstreamNetError::InvalidPacket(
                        NetDropReason::BadHeaderLength,
                    ))?;
            if combined_hdr > l3_payload.len() {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::TruncatedHeader,
                ));
            }
            if usize::from(hdr.hdr_len) != combined_hdr {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::BadHeaderLength,
                ));
            }
            if hdr.gso_size == 0 {
                return Err(UpstreamNetError::InvalidPacket(
                    NetDropReason::InvalidGsoSize,
                ));
            }
            let tcp_payload_len = l3_payload.len() - combined_hdr;
            if tcp_payload_len == 0 {
                return Err(UpstreamNetError::EmptyGsoPayload);
            }
            let segment_count = tcp_payload_len.div_ceil(usize::from(hdr.gso_size));
            let per_seg_hdr_bytes = VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + combined_hdr;
            let total_wire_bytes = segment_count
                .checked_mul(per_seg_hdr_bytes)
                .and_then(|n| n.checked_add(tcp_payload_len))
                .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
            Ok(TxPlanEstimate {
                segment_count,
                total_wire_bytes,
            })
        }
        (4, _) | (6, _) => {
            let total_wire_bytes = VIRTIO_NET_HDR_LEN
                .checked_add(ETH_HDR_LEN)
                .and_then(|n| n.checked_add(l3_payload.len()))
                .ok_or(UpstreamNetError::InvalidPacket(
                    NetDropReason::FrameTooLarge,
                ))?;
            Ok(TxPlanEstimate {
                segment_count: 1,
                total_wire_bytes,
            })
        }
        (other, _) => Err(UpstreamNetError::UnsupportedIpVersion(other)),
    }
}

/// Validates and transforms a Hop 1 L3 packet (`hdr` + `l3_payload`) into one
/// or more Hop 2 Ethernet-framed `virtio-net` packets ready for `NetTx`.
///
/// - Checks `+14` overflow on `hdr_len` and `csum_start` before forwarding or
///   segmenting.
/// - Forwards `GSO_TCPV4` / `GSO_TCPV6` intact when upstream negotiated the
///   corresponding `HOST_TSO*` feature (which requires `VIRTIO_NET_F_CSUM`).
/// - Otherwise segments IPv4/IPv6 TCP super-segments in software at `gso_size`
///   and computes full IPv4 header and TCP pseudo-header checksums.
/// - Completes `NEEDS_CSUM` in software on non-GSO packets when upstream lacks
///   `VIRTIO_NET_F_CSUM`.
pub fn prepare_tx_frames(
    negotiated_features: u64,
    ext_mss: u16,
    eth_dst: [u8; ETH_ADDR_LEN],
    eth_src: [u8; ETH_ADDR_LEN],
    hdr: VirtioNetHdr,
    l3_payload: &[u8],
) -> Result<PreparedTx, UpstreamNetError> {
    prepare_tx_frames_with_mtu(
        negotiated_features,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
        eth_dst,
        eth_src,
        hdr,
        l3_payload,
    )
}

/// Explicit-`ext_mtu` variant of [`prepare_tx_frames`] enforcing `ext_mtu`
/// independently from `ext_mss` (e.g., `ext_mtu = 1500, ext_mss = 1400`).
pub fn prepare_tx_frames_with_mtu(
    negotiated_features: u64,
    ext_mtu: u16,
    ext_mss: u16,
    eth_dst: [u8; ETH_ADDR_LEN],
    eth_src: [u8; ETH_ADDR_LEN],
    hdr: VirtioNetHdr,
    l3_payload: &[u8],
) -> Result<PreparedTx, UpstreamNetError> {
    if l3_payload.is_empty() {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::TruncatedHeader,
        ));
    }
    if l3_payload.len() > NET_MAX_PACKET_SIZE {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::FrameTooLarge,
        ));
    }

    // Reject offset overflow up front on every Tx path.
    let raised_hdr = raise_tx_hdr_offsets(hdr)?;

    let mut l3_buf = l3_payload.to_vec();
    let version = l3_buf[0] >> 4;
    let ethertype = match version {
        4 => {
            crate::net_backend::validate_and_clamp_packet_with_mtu(
                NetDirection::Tx,
                ext_mtu,
                ext_mss,
                hdr,
                &mut l3_buf,
            )?;
            ETH_TYPE_IPV4
        }
        6 => {
            validate_and_clamp_ipv6_packet_with_mtu(
                NetDirection::Tx,
                ext_mtu,
                ext_mss,
                hdr,
                &mut l3_buf,
            )?;
            ETH_TYPE_IPV6
        }
        other => return Err(UpstreamNetError::UnsupportedIpVersion(other)),
    };

    let eth = EthernetHdr::new(eth_dst, eth_src, ethertype);
    let has_host_csum = (negotiated_features & VIRTIO_NET_F_CSUM) != 0;
    let has_host_tso4 = has_host_csum && (negotiated_features & VIRTIO_NET_F_HOST_TSO4) != 0;
    let has_host_tso6 = has_host_csum && (negotiated_features & VIRTIO_NET_F_HOST_TSO6) != 0;
    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;

    match (version, hdr.gso_type) {
        (4, VIRTIO_NET_HDR_GSO_TCPV4) => {
            if has_host_tso4 {
                let frame = encode_eth_frame(raised_hdr, eth, &l3_buf)?;
                Ok(PreparedTx {
                    path: TxPath::Tso4PassThrough,
                    frames: alloc::vec![frame],
                })
            } else {
                let frames = segment_tcp_ipv4(eth, hdr, &l3_buf)?;
                Ok(PreparedTx {
                    path: TxPath::SwGsoTcp4,
                    frames,
                })
            }
        }
        (6, VIRTIO_NET_HDR_GSO_TCPV6) => {
            if has_host_tso6 {
                let frame = encode_eth_frame(raised_hdr, eth, &l3_buf)?;
                Ok(PreparedTx {
                    path: TxPath::Tso6PassThrough,
                    frames: alloc::vec![frame],
                })
            } else {
                let frames = segment_tcp_ipv6(eth, hdr, &l3_buf)?;
                Ok(PreparedTx {
                    path: TxPath::SwGsoTcp6,
                    frames,
                })
            }
        }
        (_, VIRTIO_NET_HDR_GSO_NONE) => {
            if needs_csum && !has_host_csum {
                complete_needs_csum_in_place(&mut l3_buf, hdr)?;
                let mut sw_hdr = raised_hdr;
                sw_hdr.flags &= !VIRTIO_NET_HDR_F_NEEDS_CSUM;
                sw_hdr.csum_start = 0;
                sw_hdr.csum_offset = 0;
                let frame = encode_eth_frame(sw_hdr, eth, &l3_buf)?;
                Ok(PreparedTx {
                    path: TxPath::SwChecksum,
                    frames: alloc::vec![frame],
                })
            } else {
                let path = if needs_csum {
                    TxPath::NeedsCsumPassThrough
                } else {
                    TxPath::Plain
                };
                let frame = encode_eth_frame(raised_hdr, eth, &l3_buf)?;
                Ok(PreparedTx {
                    path,
                    frames: alloc::vec![frame],
                })
            }
        }
        _ => Err(UpstreamNetError::InvalidPacket(
            NetDropReason::InvalidGsoType,
        )),
    }
}

/// Segments a validated Hop 1 IPv4/TCP GSO super-segment into `gso_size`-bounded
/// Ethernet-framed packets with updated IPv4 ID, `total_len`, IPv4 header
/// checksum, TCP sequence numbers, `FIN`/`PSH`/`CWR` flags, and TCP checksums.
pub fn segment_tcp_ipv4(
    eth: EthernetHdr,
    hdr: VirtioNetHdr,
    l3_payload: &[u8],
) -> Result<Vec<EncodedUpstreamFrame>, UpstreamNetError> {
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::InvalidGsoType,
        ));
    }
    if hdr.gso_size == 0 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::InvalidGsoSize,
        ));
    }
    if l3_payload.len() < IPV4_MIN_HDR_LEN || (l3_payload[0] >> 4) != 4 {
        return Err(UpstreamNetError::InvalidPacket(NetDropReason::NotIpv4));
    }
    let ip_hdr_len = usize::from(l3_payload[0] & 0x0F) * 4;
    if ip_hdr_len < IPV4_MIN_HDR_LEN || ip_hdr_len > l3_payload.len() {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::BadHeaderLength,
        ));
    }
    let flags_frag = u16::from_be_bytes([l3_payload[6], l3_payload[7]]);
    if (flags_frag & IPV4_FRAG_MASK) != 0 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::FragmentedIpv4,
        ));
    }
    if l3_payload[9] != IP_PROTO_TCP {
        return Err(UpstreamNetError::InvalidPacket(NetDropReason::NotTcp));
    }
    let total_len = usize::from(u16::from_be_bytes([l3_payload[2], l3_payload[3]]));
    if total_len != l3_payload.len() {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::Ipv4LengthMismatch,
        ));
    }

    let tcp_hdr_len = parse_tcp_hdr_len(l3_payload, ip_hdr_len)?;
    let combined_hdr =
        ip_hdr_len
            .checked_add(tcp_hdr_len)
            .ok_or(UpstreamNetError::InvalidPacket(
                NetDropReason::BadHeaderLength,
            ))?;
    if combined_hdr > l3_payload.len() || usize::from(hdr.hdr_len) != combined_hdr {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::BadHeaderLength,
        ));
    }

    let tcp_hdr = &l3_payload[ip_hdr_len..combined_hdr];
    let orig_tcp_flags = tcp_hdr[13];
    if (orig_tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
        return Err(UpstreamNetError::InvalidGsoTcpFlags(orig_tcp_flags));
    }
    let tcp_payload = &l3_payload[combined_hdr..];
    if tcp_payload.is_empty() {
        return Err(UpstreamNetError::EmptyGsoPayload);
    }

    let orig_ip_id = u16::from_be_bytes([l3_payload[4], l3_payload[5]]);
    let orig_seq = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let gso_size = usize::from(hdr.gso_size);
    let num_segs = tcp_payload.len().div_ceil(gso_size);
    let eth_bytes = eth.encode();
    let seg_virtio_hdr = VirtioNetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 0,
    };
    let seg_virtio_bytes = seg_virtio_hdr.encode();

    let mut out = Vec::with_capacity(num_segs);
    for i in 0..num_segs {
        let is_first = i == 0;
        let is_last = i + 1 == num_segs;
        let offset = i * gso_size;
        let chunk = &tcp_payload[offset..(offset + gso_size).min(tcp_payload.len())];
        let l3_len = combined_hdr
            .checked_add(chunk.len())
            .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
        let total_len_u16 =
            u16::try_from(l3_len).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;

        let mut frame_bytes = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + l3_len);
        frame_bytes.extend_from_slice(&seg_virtio_bytes);
        frame_bytes.extend_from_slice(&eth_bytes);
        frame_bytes.extend_from_slice(&l3_payload[..combined_hdr]);
        frame_bytes.extend_from_slice(chunk);

        let l3_start = VIRTIO_NET_HDR_LEN + ETH_HDR_LEN;
        let tcp_start = l3_start + ip_hdr_len;
        let ip_slice = &mut frame_bytes[l3_start..tcp_start];
        let len_bytes = total_len_u16.to_be_bytes();
        ip_slice[2] = len_bytes[0];
        ip_slice[3] = len_bytes[1];
        let id_bytes = orig_ip_id.wrapping_add(i as u16).to_be_bytes();
        ip_slice[4] = id_bytes[0];
        ip_slice[5] = id_bytes[1];
        update_ipv4_header_checksum(ip_slice)?;

        let tcp_slice = &mut frame_bytes[tcp_start..];
        let seq_bytes = orig_seq.wrapping_add(offset as u32).to_be_bytes();
        tcp_slice[4] = seq_bytes[0];
        tcp_slice[5] = seq_bytes[1];
        tcp_slice[6] = seq_bytes[2];
        tcp_slice[7] = seq_bytes[3];

        let mut flags = orig_tcp_flags;
        if !is_last {
            flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        if !is_first {
            flags &= !TCP_FLAG_CWR;
        }
        tcp_slice[13] = flags;
        tcp_slice[16] = 0;
        tcp_slice[17] = 0;

        let tcp_csum =
            tcp_checksum_ipv4(&frame_bytes[l3_start..tcp_start], &frame_bytes[tcp_start..])?;
        let csum_bytes = tcp_csum.to_be_bytes();
        frame_bytes[tcp_start + 16] = csum_bytes[0];
        frame_bytes[tcp_start + 17] = csum_bytes[1];

        out.push(EncodedUpstreamFrame {
            hdr: seg_virtio_hdr,
            bytes: frame_bytes,
        });
    }

    Ok(out)
}

/// Segments a validated Hop 1 IPv6/TCP GSO super-segment into `gso_size`-bounded
/// Ethernet-framed packets with updated IPv6 `payload_len`, TCP sequence numbers,
/// `FIN`/`PSH`/`CWR` flags, and TCP pseudo-header checksums.
pub fn segment_tcp_ipv6(
    eth: EthernetHdr,
    hdr: VirtioNetHdr,
    l3_payload: &[u8],
) -> Result<Vec<EncodedUpstreamFrame>, UpstreamNetError> {
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::InvalidGsoType,
        ));
    }
    if hdr.gso_size == 0 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::InvalidGsoSize,
        ));
    }
    if l3_payload.len() < IPV6_HDR_LEN || (l3_payload[0] >> 4) != 6 {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::BadHeaderLength,
        ));
    }
    let ip_payload_len = usize::from(u16::from_be_bytes([l3_payload[4], l3_payload[5]]));
    if IPV6_HDR_LEN + ip_payload_len != l3_payload.len() {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::Ipv4LengthMismatch,
        ));
    }
    if l3_payload[6] != IP_PROTO_TCP {
        return Err(UpstreamNetError::InvalidPacket(NetDropReason::NotTcp));
    }

    let tcp_hdr_len = parse_tcp_hdr_len(l3_payload, IPV6_HDR_LEN)?;
    let combined_hdr =
        IPV6_HDR_LEN
            .checked_add(tcp_hdr_len)
            .ok_or(UpstreamNetError::InvalidPacket(
                NetDropReason::BadHeaderLength,
            ))?;
    if combined_hdr > l3_payload.len() || usize::from(hdr.hdr_len) != combined_hdr {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::BadHeaderLength,
        ));
    }

    let tcp_hdr = &l3_payload[IPV6_HDR_LEN..combined_hdr];
    let orig_tcp_flags = tcp_hdr[13];
    if (orig_tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST)) != 0 {
        return Err(UpstreamNetError::InvalidGsoTcpFlags(orig_tcp_flags));
    }
    let tcp_payload = &l3_payload[combined_hdr..];
    if tcp_payload.is_empty() {
        return Err(UpstreamNetError::EmptyGsoPayload);
    }

    let orig_seq = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let gso_size = usize::from(hdr.gso_size);
    let num_segs = tcp_payload.len().div_ceil(gso_size);
    let eth_bytes = eth.encode();
    let seg_virtio_hdr = VirtioNetHdr {
        flags: 0,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
        num_buffers: 0,
    };
    let seg_virtio_bytes = seg_virtio_hdr.encode();

    let mut out = Vec::with_capacity(num_segs);
    for i in 0..num_segs {
        let is_first = i == 0;
        let is_last = i + 1 == num_segs;
        let offset = i * gso_size;
        let chunk = &tcp_payload[offset..(offset + gso_size).min(tcp_payload.len())];
        let tcp_len = tcp_hdr_len
            .checked_add(chunk.len())
            .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
        let payload_len_u16 =
            u16::try_from(tcp_len).map_err(|_| UpstreamNetError::SegmentLengthOverflow)?;
        let l3_len = IPV6_HDR_LEN + tcp_len;

        let mut frame_bytes = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + l3_len);
        frame_bytes.extend_from_slice(&seg_virtio_bytes);
        frame_bytes.extend_from_slice(&eth_bytes);
        frame_bytes.extend_from_slice(&l3_payload[..combined_hdr]);
        frame_bytes.extend_from_slice(chunk);

        let l3_start = VIRTIO_NET_HDR_LEN + ETH_HDR_LEN;
        let tcp_start = l3_start + IPV6_HDR_LEN;
        let len_bytes = payload_len_u16.to_be_bytes();
        frame_bytes[l3_start + 4] = len_bytes[0];
        frame_bytes[l3_start + 5] = len_bytes[1];

        let tcp_slice = &mut frame_bytes[tcp_start..];
        let seq_bytes = orig_seq.wrapping_add(offset as u32).to_be_bytes();
        tcp_slice[4] = seq_bytes[0];
        tcp_slice[5] = seq_bytes[1];
        tcp_slice[6] = seq_bytes[2];
        tcp_slice[7] = seq_bytes[3];

        let mut flags = orig_tcp_flags;
        if !is_last {
            flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        if !is_first {
            flags &= !TCP_FLAG_CWR;
        }
        tcp_slice[13] = flags;
        tcp_slice[16] = 0;
        tcp_slice[17] = 0;

        let tcp_csum =
            tcp_checksum_ipv6(&frame_bytes[l3_start..tcp_start], &frame_bytes[tcp_start..])?;
        let csum_bytes = tcp_csum.to_be_bytes();
        frame_bytes[tcp_start + 16] = csum_bytes[0];
        frame_bytes[tcp_start + 17] = csum_bytes[1];

        out.push(EncodedUpstreamFrame {
            hdr: seg_virtio_hdr,
            bytes: frame_bytes,
        });
    }

    Ok(out)
}

/// Parses and strips the 14-byte Ethernet header from a raw upstream Hop 2 Rx
/// frame (`[12-byte virtio_net_hdr][14-byte Ethernet][IPv4|IPv6...]`), lowers
/// non-zero `hdr_len`/`csum_start` by `14`, validates the L3 packet, and clamps
/// TCP MSS on `SYN`/`SYN-ACK`.
pub fn decode_rx_frame(
    raw_frame: &[u8],
    ext_mss: u16,
) -> Result<DecodedRxPacket, UpstreamNetError> {
    decode_rx_frame_with_mtu(
        raw_frame,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
    )
}

/// Explicit-`ext_mtu` variant of [`decode_rx_frame`].
pub fn decode_rx_frame_with_mtu(
    raw_frame: &[u8],
    ext_mtu: u16,
    ext_mss: u16,
) -> Result<DecodedRxPacket, UpstreamNetError> {
    if raw_frame.len() < MIN_UPSTREAM_NET_FRAME_LEN {
        return Err(UpstreamNetError::TruncatedFrame {
            len: raw_frame.len(),
        });
    }
    let l3_len = raw_frame.len() - MIN_UPSTREAM_NET_FRAME_LEN;
    let mut l3_payload = alloc::vec![0u8; l3_len];
    let (hdr, eth, _) =
        decode_rx_frame_into_with_mtu(raw_frame, ext_mtu, ext_mss, &mut l3_payload)?;
    Ok(DecodedRxPacket {
        hdr,
        eth,
        l3_payload,
    })
}

/// Zero-allocation variant of [`decode_rx_frame`] writing the validated Hop 1
/// L3 packet into `out_l3` and returning `(hop1_hdr, eth_hdr, l3_len)`.
pub fn decode_rx_frame_into(
    raw_frame: &[u8],
    ext_mss: u16,
    out_l3: &mut [u8],
) -> Result<(VirtioNetHdr, EthernetHdr, usize), UpstreamNetError> {
    decode_rx_frame_into_with_mtu(
        raw_frame,
        ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
        ext_mss,
        out_l3,
    )
}

/// Explicit-`ext_mtu` zero-allocation variant of [`decode_rx_frame_into`].
pub fn decode_rx_frame_into_with_mtu(
    raw_frame: &[u8],
    ext_mtu: u16,
    ext_mss: u16,
    out_l3: &mut [u8],
) -> Result<(VirtioNetHdr, EthernetHdr, usize), UpstreamNetError> {
    if raw_frame.len() < MIN_UPSTREAM_NET_FRAME_LEN {
        return Err(UpstreamNetError::TruncatedFrame {
            len: raw_frame.len(),
        });
    }
    if raw_frame.len() > MAX_UPSTREAM_NET_FRAME_LEN {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::FrameTooLarge,
        ));
    }
    let raw_hdr: [u8; VIRTIO_NET_HDR_LEN] =
        raw_frame[..VIRTIO_NET_HDR_LEN].try_into().map_err(|_| {
            UpstreamNetError::TruncatedFrame {
                len: raw_frame.len(),
            }
        })?;
    let raw_virtio = VirtioNetHdr::decode(&raw_hdr);
    let eth = EthernetHdr::decode(&raw_frame[VIRTIO_NET_HDR_LEN..MIN_UPSTREAM_NET_FRAME_LEN])?;
    if eth.ethertype != ETH_TYPE_IPV4 && eth.ethertype != ETH_TYPE_IPV6 {
        return Err(UpstreamNetError::UnsupportedEtherType(eth.ethertype));
    }

    let hop1_hdr = lower_rx_hdr_offsets(raw_virtio)?;
    let l3_src = &raw_frame[MIN_UPSTREAM_NET_FRAME_LEN..];
    if l3_src.len() > out_l3.len() {
        return Err(UpstreamNetError::OutputBufferTooSmall {
            needed: l3_src.len(),
            available: out_l3.len(),
        });
    }

    let l3_dst = &mut out_l3[..l3_src.len()];
    l3_dst.copy_from_slice(l3_src);

    match eth.ethertype {
        ETH_TYPE_IPV4 => {
            crate::net_backend::validate_and_clamp_packet_with_mtu(
                NetDirection::Rx,
                ext_mtu,
                ext_mss,
                hop1_hdr,
                l3_dst,
            )?;
        }
        ETH_TYPE_IPV6 => {
            validate_and_clamp_ipv6_packet_with_mtu(
                NetDirection::Rx,
                ext_mtu,
                ext_mss,
                hop1_hdr,
                l3_dst,
            )?;
        }
        other => return Err(UpstreamNetError::UnsupportedEtherType(other)),
    }

    Ok((hop1_hdr, eth, l3_src.len()))
}

fn encode_eth_frame(
    hdr: VirtioNetHdr,
    eth: EthernetHdr,
    l3_payload: &[u8],
) -> Result<EncodedUpstreamFrame, UpstreamNetError> {
    let total = VIRTIO_NET_HDR_LEN
        .checked_add(ETH_HDR_LEN)
        .and_then(|n| n.checked_add(l3_payload.len()))
        .ok_or(UpstreamNetError::InvalidPacket(
            NetDropReason::FrameTooLarge,
        ))?;
    if total > MAX_UPSTREAM_NET_FRAME_LEN {
        return Err(UpstreamNetError::InvalidPacket(
            NetDropReason::FrameTooLarge,
        ));
    }
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&hdr.encode());
    bytes.extend_from_slice(&eth.encode());
    bytes.extend_from_slice(l3_payload);
    Ok(EncodedUpstreamFrame { hdr, bytes })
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

fn validate_csum_bounds(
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

fn clamp_tcp_mss_in_place(
    tcp_seg: &mut [u8],
    tcp_hdr_len: usize,
    ext_mss: u16,
    needs_csum: bool,
) -> Result<(bool, Option<u16>, Option<u16>), NetDropReason> {
    if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > tcp_seg.len() {
        return Err(NetDropReason::BadHeaderLength);
    }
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
            TCP_OPT_NOP => pos += 1,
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

#[derive(Clone, Copy, Debug)]
struct StagingInterval {
    kind: NetIoKind,
    gpa: u64,
    len: u32,
}

impl StagingInterval {
    const fn end(self) -> u64 {
        self.gpa + self.len as u64
    }

    const fn conflicts_with(self, other: Self) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        self.gpa < other.end() && other.gpa < self.end()
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingNetDesc {
    req_id: UpstreamNetReqId,
    kind: NetIoKind,
    staging_offset: usize,
    desc: BounceIoDesc,
}

#[derive(Clone, Copy, Debug)]
struct InFlightNetDesc {
    req_id: UpstreamNetReqId,
    kind: NetIoKind,
    staging_offset: usize,
    buf_gpa: u64,
    expected_len: u32,
}

/// Upstream `virtio-net` driver over `P0Frame` bounce I/O.
#[derive(Debug)]
pub struct UpstreamNetDriver {
    config: UpstreamNetConfig,
    negotiated_features: u64,
    state: DeviceState,
    next_req_id: u64,
    next_desc_seq: u64,
    pending_descs: VecDeque<PendingNetDesc>,
    in_flight_descs: BTreeMap<u64, InFlightNetDesc>,
    stats: UpstreamNetStats,
}

impl UpstreamNetDriver {
    /// Attaches to an upstream `virtio-net` device described by `config`.
    pub fn attach(config: UpstreamNetConfig) -> Result<Self, UpstreamNetError> {
        config.validate()?;
        Ok(Self {
            config,
            negotiated_features: config.negotiated_features(),
            state: DeviceState::Ready,
            next_req_id: 1,
            next_desc_seq: 1,
            pending_descs: VecDeque::new(),
            in_flight_descs: BTreeMap::new(),
            stats: UpstreamNetStats::default(),
        })
    }

    /// Returns the attached upstream device selector.
    pub const fn device_id(&self) -> u16 {
        self.config.device_id
    }

    /// Returns the device configuration.
    pub const fn config(&self) -> UpstreamNetConfig {
        self.config
    }

    /// Returns the negotiated upstream `virtio-net` feature mask.
    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    /// Returns `true` if `VIRTIO_NET_F_CSUM` was negotiated.
    pub const fn has_host_csum(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_CSUM) != 0
    }

    /// Returns `true` if both `VIRTIO_NET_F_CSUM` and `VIRTIO_NET_F_HOST_TSO4` were negotiated.
    pub const fn has_host_tso4(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_HOST_TSO4) != 0
    }

    /// Returns `true` if both `VIRTIO_NET_F_CSUM` and `VIRTIO_NET_F_HOST_TSO6` were negotiated.
    pub const fn has_host_tso6(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_HOST_TSO6) != 0
    }

    /// Returns `true` if `VIRTIO_NET_F_GUEST_CSUM` was negotiated.
    pub const fn has_guest_csum(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_GUEST_CSUM) != 0
    }

    /// Returns `true` if both `VIRTIO_NET_F_GUEST_CSUM` and `VIRTIO_NET_F_GUEST_TSO4` were negotiated.
    pub const fn has_guest_tso4(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_GUEST_TSO4) != 0
    }

    /// Returns `true` if both `VIRTIO_NET_F_GUEST_CSUM` and `VIRTIO_NET_F_GUEST_TSO6` were negotiated.
    pub const fn has_guest_tso6(&self) -> bool {
        (self.negotiated_features & VIRTIO_NET_F_GUEST_TSO6) != 0
    }

    /// Returns the current [`DeviceState`].
    pub const fn state(&self) -> DeviceState {
        self.state
    }

    /// Returns cumulative driver statistics.
    pub const fn stats(&self) -> UpstreamNetStats {
        self.stats
    }

    /// Returns the number of descriptors queued locally awaiting bounce ring space.
    pub fn pending_submit_count(&self) -> usize {
        self.pending_descs.len()
    }

    /// Returns the number of descriptors accepted by `submit_bounce_io` and
    /// awaiting completion.
    pub fn in_flight_desc_count(&self) -> usize {
        self.in_flight_descs.len()
    }

    /// Marks the device failed so subsequent submissions are rejected until
    /// [`Self::reset`] is called.
    pub fn mark_failed(&mut self, reason: DeviceFailureReason) {
        self.state = DeviceState::Failed(reason);
    }

    /// Resets the device back to [`DeviceState::Ready`], aborting all queued
    /// and in-flight descriptors with synthetic `HvStatus::Eio` completions.
    ///
    /// Monotonic request and descriptor ID counters are preserved across reset
    /// so stale pre-reset completions are always classified as unmatched.
    pub fn reset(&mut self) -> Vec<UpstreamNetCompletion> {
        self.stats.resets = self.stats.resets.saturating_add(1);
        let mut aborted = Vec::with_capacity(self.pending_descs.len() + self.in_flight_descs.len());

        while let Some(pending) = self.pending_descs.pop_front() {
            self.stats.completed_err = self.stats.completed_err.saturating_add(1);
            aborted.push(UpstreamNetCompletion {
                req_id: pending.req_id,
                device_id: self.config.device_id,
                kind: pending.kind,
                staging_offset: pending.staging_offset,
                expected_len: pending.desc.len,
                bytes_done: 0,
                status: None,
            });
        }
        let inflight = core::mem::take(&mut self.in_flight_descs);
        for desc in inflight.into_values() {
            self.stats.completed_err = self.stats.completed_err.saturating_add(1);
            aborted.push(UpstreamNetCompletion {
                req_id: desc.req_id,
                device_id: self.config.device_id,
                kind: desc.kind,
                staging_offset: desc.staging_offset,
                expected_len: desc.expected_len,
                bytes_done: 0,
                status: None,
            });
        }

        self.state = DeviceState::Ready;
        aborted
    }

    /// Pure transformation helper using this driver's negotiated features,
    /// `ext_mss`, and default MAC addresses.
    pub fn prepare_tx(
        &self,
        hdr: VirtioNetHdr,
        l3_payload: &[u8],
    ) -> Result<PreparedTx, UpstreamNetError> {
        prepare_tx_frames_with_mtu(
            self.negotiated_features,
            self.config.ext_mtu,
            self.config.ext_mss,
            self.config.dst_mac,
            self.config.src_mac,
            hdr,
            l3_payload,
        )
    }

    /// Validates, frames (or software-segments), stages into bounce memory
    /// starting at `staging_offset`, and submits one Hop 1 L3 packet as one or
    /// more `BounceIoOp::NetTx` descriptors using the configured MAC addresses.
    pub fn submit_tx_frame<F: P0Frame>(
        &mut self,
        frame: &mut F,
        staging_offset: usize,
        hdr: VirtioNetHdr,
        l3_payload: &[u8],
    ) -> Result<TxSubmitSummary, UpstreamNetError> {
        self.submit_tx_frame_with_macs(
            frame,
            staging_offset,
            self.config.dst_mac,
            self.config.src_mac,
            hdr,
            l3_payload,
        )
    }

    /// Same as [`Self::submit_tx_frame`] with caller-supplied Ethernet MACs.
    pub fn submit_tx_frame_with_macs<F: P0Frame>(
        &mut self,
        frame: &mut F,
        staging_offset: usize,
        eth_dst: [u8; ETH_ADDR_LEN],
        eth_src: [u8; ETH_ADDR_LEN],
        hdr: VirtioNetHdr,
        l3_payload: &[u8],
    ) -> Result<TxSubmitSummary, UpstreamNetError> {
        self.ensure_ready()?;

        // O(1) zero-allocation preflight: reject oversized/DoS software-GSO
        // packets (e.g., near-64 KiB TCP with `gso_size = 1`) before allocating
        // segment buffers or computing checksums.
        let plan = match estimate_tx_plan(self.negotiated_features, hdr, l3_payload) {
            Ok(p) => p,
            Err(err) => {
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Err(err);
            }
        };

        let tracked = self.pending_descs.len() + self.in_flight_descs.len();
        let available = self.config.max_in_flight_descs.saturating_sub(tracked);
        if plan.segment_count > available {
            self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
            return Err(UpstreamNetError::QueueFull {
                needed: plan.segment_count,
                available,
            });
        }

        if let Err(err) = self.check_id_space(plan.segment_count as u64) {
            self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
            return Err(err);
        }

        let staging_range = frame.bounce_staging_range();
        let staging_view_len = frame.bounce_staging_view().len() as u64;
        let effective_staging_len = staging_range.len.min(staging_view_len);
        if let Err(err) = validate_staging_slot(
            staging_range,
            effective_staging_len,
            staging_offset,
            plan.total_wire_bytes,
        ) {
            self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
            return Err(err);
        }

        let prepared = match prepare_tx_frames_with_mtu(
            self.negotiated_features,
            self.config.ext_mtu,
            self.config.ext_mss,
            eth_dst,
            eth_src,
            hdr,
            l3_payload,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Err(err);
            }
        };

        let frame_count = prepared.frames.len();
        debug_assert_eq!(frame_count, plan.segment_count);

        // Phase 1: validate every frame's staging slot and disjointness before writing anything.
        let mut cursor = staging_offset;
        let mut total_bytes = 0usize;
        let mut slots = Vec::with_capacity(frame_count);
        for encoded in &prepared.frames {
            let len = encoded.bytes.len();
            let len_u32 = u32::try_from(len)
                .map_err(|_| UpstreamNetError::InvalidPacket(NetDropReason::FrameTooLarge))?;
            let buf_gpa = validate_staging_slot(staging_range, effective_staging_len, cursor, len)?;
            let iv = StagingInterval {
                kind: NetIoKind::Tx,
                gpa: buf_gpa,
                len: len_u32,
            };
            self.check_no_overlap(iv)?;
            slots.push((cursor, buf_gpa, len_u32));
            cursor = cursor
                .checked_add(len)
                .ok_or(UpstreamNetError::BounceBufferOutOfBounds {
                    buf_offset: cursor,
                    len,
                    staging_len: effective_staging_len,
                })?;
            total_bytes = total_bytes
                .checked_add(len)
                .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
        }

        // Phase 2: write encoded frames into bounce staging and build descriptors.
        let saved_next_req_id = self.next_req_id;
        let saved_next_desc_seq = self.next_desc_seq;

        let staging_view = frame.bounce_staging_view();
        let mut staged = Vec::with_capacity(frame_count);
        let mut req_ids = Vec::with_capacity(frame_count);
        for (encoded, (off, buf_gpa, len_u32)) in prepared.frames.iter().zip(slots) {
            if let Err(err) = staging_view.write_bytes(off, &encoded.bytes) {
                self.next_req_id = saved_next_req_id;
                self.next_desc_seq = saved_next_desc_seq;
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Err(UpstreamNetError::Frame(err));
            }
            let req_id = UpstreamNetReqId(self.next_req_id);
            self.next_req_id += 1;
            let desc_id = self.alloc_desc_id();
            let desc = BounceIoDesc {
                req_id: desc_id,
                buf_gpa,
                lba: 0,
                op: BounceIoOp::NetTx.as_u16(),
                device_id: self.config.device_id,
                len: len_u32,
                flags: 0,
                reserved: 0,
            };
            if let Err(err) = staging_range.validate_desc(&desc) {
                self.next_req_id = saved_next_req_id;
                self.next_desc_seq = saved_next_desc_seq;
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Err(UpstreamNetError::Frame(err));
            }
            req_ids.push(req_id);
            staged.push(PendingNetDesc {
                req_id,
                kind: NetIoKind::Tx,
                staging_offset: off,
                desc,
            });
        }

        let prior_pending = self.pending_descs.len();
        self.pending_descs.extend(staged);

        // Phase 3: flush queued descriptors in strict FIFO order.
        let (accepted_total, drain_err) = self.drain_pending_inner(frame);
        if let Some(cause) = drain_err {
            let new_accepted = accepted_total.saturating_sub(prior_pending);
            if new_accepted == 0 {
                for _ in 0..frame_count {
                    self.pending_descs.pop_back();
                }
                self.next_req_id = saved_next_req_id;
                self.next_desc_seq = saved_next_desc_seq;
                self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
                return Err(cause.into_error());
            }
            self.record_tx_path_stats(prepared.path, frame_count);
            return Err(UpstreamNetError::PartialSubmit {
                admitted_req_ids: req_ids,
                accepted_descs: new_accepted,
                pending_descs: frame_count - new_accepted,
                cause,
            });
        }

        self.record_tx_path_stats(prepared.path, frame_count);
        Ok(TxSubmitSummary {
            req_ids,
            path: prepared.path,
            bytes_total: total_bytes,
        })
    }

    /// Submits a raw Ethernet frame (such as an ARP request or reply) prefixed
    /// with a zeroed 12-byte `virtio_net_hdr` as a single `BounceIoOp::NetTx`
    /// descriptor at `staging_offset`.
    pub fn submit_raw_eth_tx<F: P0Frame>(
        &mut self,
        frame: &mut F,
        staging_offset: usize,
        raw_eth_frame: &[u8],
    ) -> Result<UpstreamNetReqId, UpstreamNetError> {
        self.ensure_ready()?;
        let total_len = VIRTIO_NET_HDR_LEN
            .checked_add(raw_eth_frame.len())
            .ok_or(UpstreamNetError::SegmentLengthOverflow)?;
        if raw_eth_frame.len() < ETH_HDR_LEN {
            return Err(UpstreamNetError::TruncatedFrame { len: total_len });
        }
        if total_len > MAX_UPSTREAM_NET_FRAME_LEN {
            return Err(UpstreamNetError::SegmentLengthOverflow);
        }
        let tracked = self.pending_descs.len() + self.in_flight_descs.len();
        let available = self.config.max_in_flight_descs.saturating_sub(tracked);
        if available == 0 {
            return Err(UpstreamNetError::QueueFull {
                needed: 1,
                available: 0,
            });
        }
        self.check_id_space(1)?;

        let staging_range = frame.bounce_staging_range();
        let staging_view_len = frame.bounce_staging_view().len() as u64;
        let effective_staging_len = staging_range.len.min(staging_view_len);
        let buf_gpa = validate_staging_slot(
            staging_range,
            effective_staging_len,
            staging_offset,
            total_len,
        )?;
        let total_u32 = total_len as u32;
        let iv = StagingInterval {
            kind: NetIoKind::Tx,
            gpa: buf_gpa,
            len: total_u32,
        };
        self.check_no_overlap(iv)?;

        let mut raw = alloc::vec![0u8; total_len];
        raw[VIRTIO_NET_HDR_LEN..].copy_from_slice(raw_eth_frame);
        frame
            .bounce_staging_view()
            .write_bytes(staging_offset, &raw)
            .map_err(UpstreamNetError::Frame)?;

        let saved_next_req_id = self.next_req_id;
        let saved_next_desc_seq = self.next_desc_seq;
        let req_id = UpstreamNetReqId(self.next_req_id);
        self.next_req_id += 1;
        let desc_id = self.alloc_desc_id();
        let desc = BounceIoDesc {
            req_id: desc_id,
            buf_gpa,
            lba: 0,
            op: BounceIoOp::NetTx.as_u16(),
            device_id: self.config.device_id,
            len: total_u32,
            flags: 0,
            reserved: 0,
        };
        staging_range
            .validate_desc(&desc)
            .map_err(UpstreamNetError::Frame)?;

        let prior_pending = self.pending_descs.len();
        self.pending_descs.push_back(PendingNetDesc {
            req_id,
            kind: NetIoKind::Tx,
            staging_offset,
            desc,
        });

        let (accepted_total, drain_err) = self.drain_pending_inner(frame);
        if let Some(cause) = drain_err {
            if accepted_total.saturating_sub(prior_pending) == 0 {
                self.pending_descs.pop_back();
                self.next_req_id = saved_next_req_id;
                self.next_desc_seq = saved_next_desc_seq;
                return Err(cause.into_error());
            }
        }
        Ok(req_id)
    }

    /// Submits one `BounceIoOp::NetRx` receive buffer at `staging_offset` with
    /// length `len`. Rejects overlaps against any pending or in-flight descriptor.
    pub fn submit_rx<F: P0Frame>(
        &mut self,
        frame: &mut F,
        staging_offset: usize,
        len: u32,
    ) -> Result<UpstreamNetReqId, UpstreamNetError> {
        self.ensure_ready()?;
        let len_usize = len as usize;
        if !(MIN_UPSTREAM_NET_FRAME_LEN..=MAX_UPSTREAM_NET_FRAME_LEN).contains(&len_usize) {
            return Err(UpstreamNetError::InvalidRxLength(len));
        }

        let tracked = self.pending_descs.len() + self.in_flight_descs.len();
        let available = self.config.max_in_flight_descs.saturating_sub(tracked);
        if available == 0 {
            return Err(UpstreamNetError::QueueFull {
                needed: 1,
                available: 0,
            });
        }

        self.check_id_space(1)?;

        let staging_range = frame.bounce_staging_range();
        let staging_view_len = frame.bounce_staging_view().len() as u64;
        let effective_staging_len = staging_range.len.min(staging_view_len);

        let buf_gpa = validate_staging_slot(
            staging_range,
            effective_staging_len,
            staging_offset,
            len_usize,
        )?;
        let iv = StagingInterval {
            kind: NetIoKind::Rx,
            gpa: buf_gpa,
            len,
        };
        self.check_no_overlap(iv)?;

        let saved_next_req_id = self.next_req_id;
        let saved_next_desc_seq = self.next_desc_seq;

        let req_id = UpstreamNetReqId(self.next_req_id);
        self.next_req_id += 1;
        let desc_id = self.alloc_desc_id();
        let desc = BounceIoDesc {
            req_id: desc_id,
            buf_gpa,
            lba: 0,
            op: BounceIoOp::NetRx.as_u16(),
            device_id: self.config.device_id,
            len,
            flags: 0,
            reserved: 0,
        };
        staging_range
            .validate_desc(&desc)
            .map_err(UpstreamNetError::Frame)?;

        let prior_pending = self.pending_descs.len();
        self.pending_descs.push_back(PendingNetDesc {
            req_id,
            kind: NetIoKind::Rx,
            staging_offset,
            desc,
        });

        let (accepted_total, drain_err) = self.drain_pending_inner(frame);
        if let Some(cause) = drain_err {
            if accepted_total.saturating_sub(prior_pending) == 0 {
                self.pending_descs.pop_back();
                self.next_req_id = saved_next_req_id;
                self.next_desc_seq = saved_next_desc_seq;
                return Err(cause.into_error());
            }
        }

        Ok(req_id)
    }

    /// Submits queued descriptors to `frame.submit_bounce_io` in strict FIFO
    /// order, bounded by `max_batch_descs` per call.
    pub fn drain_pending<F: P0Frame>(&mut self, frame: &mut F) -> Result<usize, UpstreamNetError> {
        self.ensure_ready()?;
        let (accepted, err) = self.drain_pending_inner(frame);
        match err {
            None => Ok(accepted),
            Some(cause) => Err(cause.into_error()),
        }
    }

    /// Processes a single [`BounceIoComp`] pulled from `frame.poll_bounce_io`.
    pub fn handle_completion(&mut self, comp: BounceIoComp) -> NetCompletionMatch {
        let Some(entry) = self.in_flight_descs.remove(&comp.req_id) else {
            return NetCompletionMatch::Unmatched(comp);
        };

        let (status, bytes_done) = match comp.status_code() {
            Ok(HvStatus::Ok) => {
                let valid_len = match entry.kind {
                    NetIoKind::Tx => comp.bytes_done == entry.expected_len,
                    NetIoKind::Rx => (MIN_UPSTREAM_NET_FRAME_LEN..=entry.expected_len as usize)
                        .contains(&(comp.bytes_done as usize)),
                };
                if valid_len {
                    self.stats.completed_ok = self.stats.completed_ok.saturating_add(1);
                    (Some(HvStatus::Ok), comp.bytes_done)
                } else {
                    self.stats.invalid_completions =
                        self.stats.invalid_completions.saturating_add(1);
                    self.stats.completed_err = self.stats.completed_err.saturating_add(1);
                    (Some(HvStatus::Eio), 0)
                }
            }
            Ok(err) => {
                self.stats.completed_err = self.stats.completed_err.saturating_add(1);
                (Some(err), 0)
            }
            Err(_) => {
                self.stats.invalid_completions = self.stats.invalid_completions.saturating_add(1);
                self.stats.completed_err = self.stats.completed_err.saturating_add(1);
                (None, 0)
            }
        };

        NetCompletionMatch::Completed(UpstreamNetCompletion {
            req_id: entry.req_id,
            device_id: self.config.device_id,
            kind: entry.kind,
            staging_offset: entry.staging_offset,
            expected_len: entry.expected_len,
            bytes_done,
            status,
        })
    }

    /// Polls up to `max_comps` entries from `frame.poll_bounce_io` and routes
    /// them through [`Self::handle_completion`].
    pub fn poll_completions<F: P0Frame>(
        &mut self,
        frame: &mut F,
        max_comps: usize,
    ) -> Result<NetPollCompletions, UpstreamNetError> {
        let mut out = NetPollCompletions::default();
        if max_comps == 0 {
            return Ok(out);
        }
        let mut buf = alloc::vec![BounceIoComp::default(); max_comps];
        let count = frame
            .poll_bounce_io(&mut buf)
            .map_err(UpstreamNetError::Frame)?;
        let count = usize::from(count).min(max_comps);

        for &comp in &buf[..count] {
            match self.handle_completion(comp) {
                NetCompletionMatch::Completed(done) => out.completed.push(done),
                NetCompletionMatch::Unmatched(raw) => {
                    self.stats.stale_completions = self.stats.stale_completions.saturating_add(1);
                    out.unexpected.push(raw);
                }
            }
        }
        Ok(out)
    }

    /// Reads a completed `NetRx` frame out of bounce staging, strips the
    /// 14-byte Ethernet header, lowers non-zero `virtio_net_hdr` offsets by
    /// `14`, validates the L3 packet (clamping TCP MSS if needed), and writes
    /// the Hop 1 L3 packet into `out_l3`.
    pub fn read_rx_completion_into<F: P0Frame>(
        &mut self,
        frame: &F,
        completion: &UpstreamNetCompletion,
        out_l3: &mut [u8],
    ) -> Result<(VirtioNetHdr, EthernetHdr, usize), UpstreamNetError> {
        if completion.kind != NetIoKind::Rx || completion.status != Some(HvStatus::Ok) {
            return Err(UpstreamNetError::InvalidRxCompletion);
        }
        let len = completion.bytes_done as usize;
        let mut raw = alloc::vec![0u8; len];
        frame
            .bounce_staging_view()
            .read_bytes(completion.staging_offset, &mut raw)
            .map_err(|err| {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                UpstreamNetError::Frame(err)
            })?;
        match decode_rx_frame_into_with_mtu(&raw, self.config.ext_mtu, self.config.ext_mss, out_l3)
        {
            Ok(decoded) => {
                self.stats.rx_packets_out = self.stats.rx_packets_out.saturating_add(1);
                Ok(decoded)
            }
            Err(err) => {
                self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
                Err(err)
            }
        }
    }

    fn drain_pending_inner<F: P0Frame>(
        &mut self,
        frame: &mut F,
    ) -> (usize, Option<NetSubmitError>) {
        let mut total_accepted = 0usize;
        let mut batch = Vec::new();

        while !self.pending_descs.is_empty() {
            let chunk_len = self.pending_descs.len().min(self.config.max_batch_descs);
            batch.clear();
            batch.reserve(chunk_len);
            for item in self.pending_descs.iter().take(chunk_len) {
                batch.push(item.desc);
            }

            let accepted_u16 = match frame.submit_bounce_io(&batch) {
                Ok(n) => n,
                Err(err) => return (total_accepted, Some(NetSubmitError::Frame(err))),
            };
            let accepted = usize::from(accepted_u16);
            if accepted > chunk_len {
                let reason = DeviceFailureReason::UnexpectedSubmitCount {
                    accepted: accepted_u16,
                    requested: chunk_len,
                };
                self.state = DeviceState::Failed(reason);
                return (
                    total_accepted,
                    Some(NetSubmitError::UnexpectedSubmitCount {
                        accepted: accepted_u16,
                        requested: chunk_len,
                    }),
                );
            }

            for _ in 0..accepted {
                let entry = self
                    .pending_descs
                    .pop_front()
                    .expect("accepted <= pending_descs.len()");
                self.in_flight_descs.insert(
                    entry.desc.req_id,
                    InFlightNetDesc {
                        req_id: entry.req_id,
                        kind: entry.kind,
                        staging_offset: entry.staging_offset,
                        buf_gpa: entry.desc.buf_gpa,
                        expected_len: entry.desc.len,
                    },
                );
                match entry.kind {
                    NetIoKind::Tx => {
                        self.stats.tx_frames_out = self.stats.tx_frames_out.saturating_add(1);
                    }
                    NetIoKind::Rx => {
                        self.stats.rx_frames_in = self.stats.rx_frames_in.saturating_add(1);
                    }
                }
            }

            total_accepted += accepted;
            if accepted < chunk_len {
                break;
            }
        }

        (total_accepted, None)
    }

    fn record_tx_path_stats(&mut self, path: TxPath, segments: usize) {
        self.stats.tx_packets_in = self.stats.tx_packets_in.saturating_add(1);
        match path {
            TxPath::Tso4PassThrough | TxPath::Tso6PassThrough => {
                self.stats.tx_tso_passthrough = self.stats.tx_tso_passthrough.saturating_add(1);
            }
            TxPath::SwGsoTcp4 | TxPath::SwGsoTcp6 => {
                self.stats.tx_sw_segmented = self.stats.tx_sw_segmented.saturating_add(1);
                self.stats.tx_sw_segments_emitted = self
                    .stats
                    .tx_sw_segments_emitted
                    .saturating_add(segments as u64);
            }
            TxPath::SwChecksum => {
                self.stats.tx_sw_checksummed = self.stats.tx_sw_checksummed.saturating_add(1);
            }
            TxPath::Plain | TxPath::NeedsCsumPassThrough => {}
        }
    }

    fn ensure_ready(&self) -> Result<(), UpstreamNetError> {
        match self.state {
            DeviceState::Ready => Ok(()),
            DeviceState::Failed(reason) => Err(UpstreamNetError::DeviceFailed(reason)),
        }
    }

    fn check_id_space(&self, count: u64) -> Result<(), UpstreamNetError> {
        if self.next_req_id.checked_add(count).is_none() {
            return Err(UpstreamNetError::IdExhausted);
        }
        let next_seq_end = self
            .next_desc_seq
            .checked_add(count)
            .ok_or(UpstreamNetError::IdExhausted)?;
        if next_seq_end > DESC_SEQ_MASK + 1 {
            return Err(UpstreamNetError::IdExhausted);
        }
        Ok(())
    }

    fn alloc_desc_id(&mut self) -> u64 {
        let seq = self.next_desc_seq;
        self.next_desc_seq += 1;
        (u64::from(self.config.device_id) << DESC_SEQ_BITS) | seq
    }

    fn check_no_overlap(&self, new_iv: StagingInterval) -> Result<(), UpstreamNetError> {
        for p in &self.pending_descs {
            let existing = StagingInterval {
                kind: p.kind,
                gpa: p.desc.buf_gpa,
                len: p.desc.len,
            };
            if existing.conflicts_with(new_iv) {
                return Err(UpstreamNetError::BounceBufferOverlap {
                    existing_kind: existing.kind,
                    existing_gpa: existing.gpa,
                    existing_len: existing.len,
                    new_kind: new_iv.kind,
                    new_gpa: new_iv.gpa,
                    new_len: new_iv.len,
                });
            }
        }
        for inflight in self.in_flight_descs.values() {
            let existing = StagingInterval {
                kind: inflight.kind,
                gpa: inflight.buf_gpa,
                len: inflight.expected_len,
            };
            if existing.conflicts_with(new_iv) {
                return Err(UpstreamNetError::BounceBufferOverlap {
                    existing_kind: existing.kind,
                    existing_gpa: existing.gpa,
                    existing_len: existing.len,
                    new_kind: new_iv.kind,
                    new_gpa: new_iv.gpa,
                    new_len: new_iv.len,
                });
            }
        }
        Ok(())
    }
}

fn validate_staging_slot(
    staging_range: frame_api::BounceStagingRange,
    effective_staging_len: u64,
    buf_offset: usize,
    len: usize,
) -> Result<u64, UpstreamNetError> {
    let off_u64 = buf_offset as u64;
    let len_u64 = len as u64;
    let end = off_u64
        .checked_add(len_u64)
        .ok_or(UpstreamNetError::BounceBufferOutOfBounds {
            buf_offset,
            len,
            staging_len: effective_staging_len,
        })?;
    if end > effective_staging_len {
        return Err(UpstreamNetError::BounceBufferOutOfBounds {
            buf_offset,
            len,
            staging_len: effective_staging_len,
        });
    }
    let buf_gpa = staging_range.base.checked_add(off_u64).ok_or(
        UpstreamNetError::BounceBufferOutOfBounds {
            buf_offset,
            len,
            staging_len: effective_staging_len,
        },
    )?;
    if !staging_range.contains_range(buf_gpa, len_u64) {
        return Err(UpstreamNetError::BounceBufferOutOfBounds {
            buf_offset,
            len,
            staging_len: effective_staging_len,
        });
    }
    Ok(buf_gpa)
}

#[cfg(test)]
mod tests {
    use super::*;
    use frame_api::BounceStagingRange;
    use frame_mock::p0_mock::MockP0Frame;

    const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const SRC_IP4: [u8; 4] = [10, 0, 2, 15];
    const DST_IP4: [u8; 4] = [93, 184, 216, 34];
    const SRC_IP6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST_IP6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const EXT_MSS: u16 = 1460;

    fn make_ipv4_tcp(
        ip_id: u16,
        seq: u32,
        tcp_flags: u8,
        tcp_opts: &[u8],
        payload: &[u8],
        partial_csum: bool,
    ) -> Vec<u8> {
        let tcp_hdr_len = TCP_MIN_HDR_LEN + tcp_opts.len();
        let ip_hdr_len = IPV4_MIN_HDR_LEN;
        let total_len = ip_hdr_len + tcp_hdr_len + payload.len();
        let mut pkt = alloc::vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_TCP;
        pkt[12..16].copy_from_slice(&SRC_IP4);
        pkt[16..20].copy_from_slice(&DST_IP4);
        update_ipv4_header_checksum(&mut pkt[..ip_hdr_len]).unwrap();

        let t = &mut pkt[ip_hdr_len..];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[12] = ((tcp_hdr_len / 4) as u8) << 4;
        t[13] = tcp_flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t[TCP_MIN_HDR_LEN..tcp_hdr_len].copy_from_slice(tcp_opts);
        t[tcp_hdr_len..].copy_from_slice(payload);

        if partial_csum {
            let pseudo = fold_ones_complement(pseudo_header_sum_ipv4(
                SRC_IP4,
                DST_IP4,
                IP_PROTO_TCP,
                (tcp_hdr_len + payload.len()) as u16,
            ));
            let partial = (!pseudo).to_be_bytes();
            pkt[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&partial);
        } else {
            let csum = tcp_checksum_ipv4(&pkt[..ip_hdr_len], &pkt[ip_hdr_len..]).unwrap();
            pkt[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn make_ipv4_udp(payload: &[u8], partial_csum: bool) -> Vec<u8> {
        let udp_len = UDP_MIN_HDR_LEN + payload.len();
        let total_len = IPV4_MIN_HDR_LEN + udp_len;
        let mut pkt = alloc::vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_UDP;
        pkt[12..16].copy_from_slice(&SRC_IP4);
        pkt[16..20].copy_from_slice(&DST_IP4);
        update_ipv4_header_checksum(&mut pkt[..IPV4_MIN_HDR_LEN]).unwrap();

        let u = &mut pkt[IPV4_MIN_HDR_LEN..];
        u[0..2].copy_from_slice(&12345u16.to_be_bytes());
        u[2..4].copy_from_slice(&53u16.to_be_bytes());
        u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        u[UDP_MIN_HDR_LEN..].copy_from_slice(payload);

        if partial_csum {
            let pseudo = fold_ones_complement(pseudo_header_sum_ipv4(
                SRC_IP4,
                DST_IP4,
                IP_PROTO_UDP,
                udp_len as u16,
            ));
            let partial = (!pseudo).to_be_bytes();
            pkt[IPV4_MIN_HDR_LEN + 6..IPV4_MIN_HDR_LEN + 8].copy_from_slice(&partial);
        } else {
            let csum =
                udp_checksum_ipv4(&pkt[..IPV4_MIN_HDR_LEN], &pkt[IPV4_MIN_HDR_LEN..]).unwrap();
            pkt[IPV4_MIN_HDR_LEN + 6..IPV4_MIN_HDR_LEN + 8].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn make_ipv6_tcp(seq: u32, tcp_flags: u8, payload: &[u8], partial_csum: bool) -> Vec<u8> {
        let tcp_len = TCP_MIN_HDR_LEN + payload.len();
        let total_len = IPV6_HDR_LEN + tcp_len;
        let mut pkt = alloc::vec![0u8; total_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = IP_PROTO_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&SRC_IP6);
        pkt[24..40].copy_from_slice(&DST_IP6);

        let t = &mut pkt[IPV6_HDR_LEN..];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[12] = 0x50;
        t[13] = tcp_flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t[TCP_MIN_HDR_LEN..].copy_from_slice(payload);

        if partial_csum {
            let pseudo = fold_ones_complement(pseudo_header_sum_ipv6(
                SRC_IP6,
                DST_IP6,
                IP_PROTO_TCP,
                tcp_len as u32,
            ));
            let partial = (!pseudo).to_be_bytes();
            pkt[IPV6_HDR_LEN + 16..IPV6_HDR_LEN + 18].copy_from_slice(&partial);
        } else {
            let csum = tcp_checksum_ipv6(&pkt[..IPV6_HDR_LEN], &pkt[IPV6_HDR_LEN..]).unwrap();
            pkt[IPV6_HDR_LEN + 16..IPV6_HDR_LEN + 18].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn verify_ipv4_hdr_csum(ip_hdr: &[u8]) {
        assert_eq!(internet_checksum(ip_hdr), 0);
    }

    fn verify_ipv4_tcp_csum(ip_hdr: &[u8], tcp_seg: &[u8]) {
        let src = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
        let dst = [ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]];
        let sum = ones_complement_sum_add(
            pseudo_header_sum_ipv4(src, dst, IP_PROTO_TCP, tcp_seg.len() as u16),
            tcp_seg,
        );
        assert_eq!(fold_ones_complement(sum), 0);
    }

    fn verify_ipv4_udp_csum(ip_hdr: &[u8], udp_seg: &[u8]) {
        let src = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
        let dst = [ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]];
        let sum = ones_complement_sum_add(
            pseudo_header_sum_ipv4(src, dst, IP_PROTO_UDP, udp_seg.len() as u16),
            udp_seg,
        );
        assert_eq!(fold_ones_complement(sum), 0);
    }

    fn verify_ipv6_tcp_csum(ip_hdr: &[u8], tcp_seg: &[u8]) {
        let src: [u8; 16] = ip_hdr[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip_hdr[24..40].try_into().unwrap();
        let sum = ones_complement_sum_add(
            pseudo_header_sum_ipv6(src, dst, IP_PROTO_TCP, tcp_seg.len() as u32),
            tcp_seg,
        );
        assert_eq!(fold_ones_complement(sum), 0);
    }

    fn test_frame() -> MockP0Frame {
        let mut frame = MockP0Frame::new(0, 1);
        frame
            .set_bounce_staging(BounceStagingRange::new(0x10_0000, 0x4_0000).unwrap())
            .unwrap();
        frame
    }

    #[test]
    fn feature_negotiation_enforces_csum_dependencies() {
        assert_eq!(negotiate_upstream_net_features(VIRTIO_NET_F_HOST_TSO4), 0);
        assert_eq!(negotiate_upstream_net_features(VIRTIO_NET_F_HOST_TSO6), 0);
        assert_eq!(negotiate_upstream_net_features(VIRTIO_NET_F_GUEST_TSO4), 0);
        assert_eq!(negotiate_upstream_net_features(VIRTIO_NET_F_GUEST_TSO6), 0);

        let all = VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_GUEST_CSUM
            | VIRTIO_NET_F_HOST_TSO4
            | VIRTIO_NET_F_HOST_TSO6
            | VIRTIO_NET_F_GUEST_TSO4
            | VIRTIO_NET_F_GUEST_TSO6
            | (1u64 << 40);
        let neg = negotiate_upstream_net_features(all);
        assert_eq!(
            neg,
            VIRTIO_NET_F_CSUM
                | VIRTIO_NET_F_GUEST_CSUM
                | VIRTIO_NET_F_HOST_TSO4
                | VIRTIO_NET_F_HOST_TSO6
                | VIRTIO_NET_F_GUEST_TSO4
                | VIRTIO_NET_F_GUEST_TSO6
        );
    }

    #[test]
    fn tx_prepends_ethernet_and_raises_offsets_by_14_with_overflow_check() {
        let l3 = make_ipv4_tcp(7, 100, 0x10, &[], b"hello", true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 40,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 3,
        };
        let prepared =
            prepare_tx_frames(VIRTIO_NET_F_CSUM, EXT_MSS, DST_MAC, SRC_MAC, hdr, &l3).unwrap();
        assert_eq!(prepared.path, TxPath::NeedsCsumPassThrough);
        assert_eq!(prepared.frames.len(), 1);
        let f = &prepared.frames[0];
        assert_eq!(f.hdr.hdr_len, 54);
        assert_eq!(f.hdr.csum_start, 34);
        assert_eq!(f.hdr.csum_offset, TCP_CSUM_OFFSET);
        assert_eq!(f.hdr.num_buffers, 0);
        assert_eq!(f.bytes.len(), VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + l3.len());
        let eth = EthernetHdr::decode(&f.bytes[VIRTIO_NET_HDR_LEN..]).unwrap();
        assert_eq!(eth, EthernetHdr::new(DST_MAC, SRC_MAC, ETH_TYPE_IPV4));
        assert_eq!(&f.bytes[MIN_UPSTREAM_NET_FRAME_LEN..], &l3[..]);

        // Overflow rejection for both hdr_len and csum_start.
        let mut overflow_hdr = hdr;
        overflow_hdr.hdr_len = u16::MAX - 5;
        assert!(matches!(
            prepare_tx_frames(
                VIRTIO_NET_F_CSUM,
                EXT_MSS,
                DST_MAC,
                SRC_MAC,
                overflow_hdr,
                &l3
            ),
            Err(UpstreamNetError::HeaderOffsetOverflow {
                field: "hdr_len",
                ..
            })
        ));
        overflow_hdr.hdr_len = 40;
        overflow_hdr.csum_start = u16::MAX - 13;
        assert!(matches!(
            prepare_tx_frames(
                VIRTIO_NET_F_CSUM,
                EXT_MSS,
                DST_MAC,
                SRC_MAC,
                overflow_hdr,
                &l3
            ),
            Err(UpstreamNetError::HeaderOffsetOverflow {
                field: "csum_start",
                ..
            })
        ));
    }

    #[test]
    fn tso4_and_tso6_passthrough_when_negotiated() {
        let payload = alloc::vec![0xAB; 4000];
        let l3_v4 = make_ipv4_tcp(42, 1000, 0x18, &[], &payload, true);
        let hdr_v4 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let p4 = prepare_tx_frames(
            VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4,
            EXT_MSS,
            DST_MAC,
            SRC_MAC,
            hdr_v4,
            &l3_v4,
        )
        .unwrap();
        assert_eq!(p4.path, TxPath::Tso4PassThrough);
        assert_eq!(p4.frames.len(), 1);
        assert_eq!(p4.frames[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(p4.frames[0].hdr.hdr_len, 54);
        assert_eq!(p4.frames[0].hdr.csum_start, 34);
        assert_eq!(p4.frames[0].hdr.gso_size, 1400);

        let l3_v6 = make_ipv6_tcp(5000, 0x18, &payload, true);
        let hdr_v6 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1400,
            csum_start: 40,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let p6 = prepare_tx_frames(
            VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO6,
            EXT_MSS,
            DST_MAC,
            SRC_MAC,
            hdr_v6,
            &l3_v6,
        )
        .unwrap();
        assert_eq!(p6.path, TxPath::Tso6PassThrough);
        assert_eq!(p6.frames.len(), 1);
        assert_eq!(p6.frames[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(p6.frames[0].hdr.hdr_len, 74);
        assert_eq!(p6.frames[0].hdr.csum_start, 54);
        assert_eq!(
            EthernetHdr::decode(&p6.frames[0].bytes[VIRTIO_NET_HDR_LEN..])
                .unwrap()
                .ethertype,
            ETH_TYPE_IPV6
        );
    }

    #[test]
    fn sw_gso_ipv4_splits_and_updates_id_len_seq_flags_and_checksums() {
        let mut payload = alloc::vec![0u8; 3001];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        // ACK | PSH | FIN | CWR = 0x10 | 0x08 | 0x01 | 0x80 = 0x99
        let l3 = make_ipv4_tcp(0xFFFE, 0xFFFF_FE00, 0x99, &[], &payload, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };

        // Even with HOST_TSO4 offered but WITHOUT VIRTIO_NET_F_CSUM, must fall back to SW GSO.
        let neg = negotiate_upstream_net_features(VIRTIO_NET_F_HOST_TSO4);
        let prepared = prepare_tx_frames(neg, EXT_MSS, DST_MAC, SRC_MAC, hdr, &l3).unwrap();
        assert_eq!(prepared.path, TxPath::SwGsoTcp4);
        assert_eq!(prepared.frames.len(), 3);

        let expected_lens = [1200usize, 1200, 601];
        let expected_ids = [0xFFFEu16, 0xFFFF, 0x0000];
        let expected_seqs = [0xFFFF_FE00u32, 0x0000_02B0, 0x0000_0760];
        let expected_flags = [0x90u8, 0x10, 0x19]; // CWR on 0 only; FIN|PSH on last only

        for i in 0..3 {
            let f = &prepared.frames[i];
            assert_eq!(f.hdr.flags, 0);
            assert_eq!(f.hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            let eth = EthernetHdr::decode(&f.bytes[VIRTIO_NET_HDR_LEN..]).unwrap();
            assert_eq!(eth.ethertype, ETH_TYPE_IPV4);
            let ip = &f.bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + 20];
            let tcp = &f.bytes[MIN_UPSTREAM_NET_FRAME_LEN + 20..];
            assert_eq!(
                u16::from_be_bytes([ip[2], ip[3]]) as usize,
                40 + expected_lens[i]
            );
            assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), expected_ids[i]);
            assert_eq!(
                u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                expected_seqs[i]
            );
            assert_eq!(tcp[13], expected_flags[i]);
            assert_eq!(&tcp[20..], &payload[i * 1200..i * 1200 + expected_lens[i]]);
            verify_ipv4_hdr_csum(ip);
            verify_ipv4_tcp_csum(ip, tcp);
        }
    }

    #[test]
    fn sw_gso_ipv6_splits_and_updates_payload_len_seq_flags_and_checksums() {
        let mut payload = alloc::vec![0u8; 2500];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 7) & 0xFF) as u8;
        }
        let l3 = make_ipv6_tcp(10_000, 0x99, &payload, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1000,
            csum_start: 40,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let prepared = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &l3).unwrap();
        assert_eq!(prepared.path, TxPath::SwGsoTcp6);
        assert_eq!(prepared.frames.len(), 3);

        let lens = [1000usize, 1000, 500];
        let flags = [0x90u8, 0x10, 0x19];
        for i in 0..3 {
            let f = &prepared.frames[i];
            assert_eq!(f.hdr.flags, 0);
            assert_eq!(f.hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            let eth = EthernetHdr::decode(&f.bytes[VIRTIO_NET_HDR_LEN..]).unwrap();
            assert_eq!(eth.ethertype, ETH_TYPE_IPV6);
            let ip = &f.bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + 40];
            let tcp = &f.bytes[MIN_UPSTREAM_NET_FRAME_LEN + 40..];
            assert_eq!(u16::from_be_bytes([ip[4], ip[5]]) as usize, 20 + lens[i]);
            assert_eq!(
                u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                10_000 + (i as u32) * 1000
            );
            assert_eq!(tcp[13], flags[i]);
            verify_ipv6_tcp_csum(ip, tcp);
        }
    }

    #[test]
    fn sw_gso_rejects_syn_rst_and_empty_payload() {
        let payload = alloc::vec![0x11; 2000];
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let syn_pkt = make_ipv4_tcp(1, 1, TCP_FLAG_SYN, &[], &payload, true);
        assert!(matches!(
            prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &syn_pkt),
            Err(UpstreamNetError::InvalidGsoTcpFlags(_))
        ));
        let rst_pkt = make_ipv4_tcp(1, 1, TCP_FLAG_RST, &[], &payload, true);
        assert!(matches!(
            prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &rst_pkt),
            Err(UpstreamNetError::InvalidGsoTcpFlags(_))
        ));
        let empty_pkt = make_ipv4_tcp(1, 1, 0x10, &[], &[], true);
        assert!(matches!(
            prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &empty_pkt),
            Err(UpstreamNetError::EmptyGsoPayload)
        ));
    }

    #[test]
    fn sw_checksum_completes_tcp_udp_and_udp_zero_becomes_ffff() {
        // TCP NEEDS_CSUM without HOST_CSUM
        let tcp_pkt = make_ipv4_tcp(5, 50, 0x18, &[], b"tcp-data!", true);
        let tcp_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 40,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let out_tcp = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, tcp_hdr, &tcp_pkt).unwrap();
        assert_eq!(out_tcp.path, TxPath::SwChecksum);
        assert_eq!(out_tcp.frames[0].hdr.flags, 0);
        let ip =
            &out_tcp.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + 20];
        let tcp = &out_tcp.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN + 20..];
        verify_ipv4_tcp_csum(ip, tcp);

        // UDP NEEDS_CSUM without HOST_CSUM
        let udp_pkt = make_ipv4_udp(b"dns-query", true);
        let udp_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: UDP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let out_udp = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, udp_hdr, &udp_pkt).unwrap();
        assert_eq!(out_udp.path, TxPath::SwChecksum);
        let u_ip =
            &out_udp.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + 20];
        let u_seg = &out_udp.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN + 20..];
        verify_ipv4_udp_csum(u_ip, u_seg);

        // Force UDP checksum == 0x0000 -> must become 0xFFFF.
        let mut zero_pkt = make_ipv4_udp(&[0x00, 0x00], false);
        let raw_csum = u16::from_be_bytes([
            zero_pkt[IPV4_MIN_HDR_LEN + 6],
            zero_pkt[IPV4_MIN_HDR_LEN + 7],
        ]);
        // Set payload word so the unfolded sum equals 0xFFFF, making ~sum == 0x0000.
        zero_pkt[IPV4_MIN_HDR_LEN + UDP_MIN_HDR_LEN..].copy_from_slice(&raw_csum.to_be_bytes());
        assert_eq!(
            udp_checksum_ipv4(&zero_pkt[..IPV4_MIN_HDR_LEN], &zero_pkt[IPV4_MIN_HDR_LEN..])
                .unwrap(),
            0xFFFF
        );
    }

    #[test]
    fn rx_strips_ethernet_lowers_offsets_and_rejects_malformed() {
        let l3 = make_ipv4_tcp(9, 10, 0x10, &[], b"rx-body", true);
        let hop2_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 54,
            gso_size: 0,
            csum_start: 34,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 1,
        };
        let mut raw = Vec::new();
        raw.extend_from_slice(&hop2_hdr.encode());
        raw.extend_from_slice(&EthernetHdr::new(SRC_MAC, DST_MAC, ETH_TYPE_IPV4).encode());
        raw.extend_from_slice(&l3);

        let decoded = decode_rx_frame(&raw, EXT_MSS).unwrap();
        assert_eq!(decoded.hdr.hdr_len, 40);
        assert_eq!(decoded.hdr.csum_start, 20);
        assert_eq!(decoded.hdr.num_buffers, 1);
        assert_eq!(decoded.eth.ethertype, ETH_TYPE_IPV4);
        assert_eq!(decoded.l3_payload, l3);

        // Underflow on csum_start < 14
        let bad_off_hdr = VirtioNetHdr {
            csum_start: 10,
            ..hop2_hdr
        };
        let mut bad_raw = raw.clone();
        bad_raw[..VIRTIO_NET_HDR_LEN].copy_from_slice(&bad_off_hdr.encode());
        assert!(matches!(
            decode_rx_frame(&bad_raw, EXT_MSS),
            Err(UpstreamNetError::HeaderOffsetUnderflow {
                field: "csum_start",
                value: 10
            })
        ));

        // Unsupported ethertype (ARP 0x0806)
        bad_raw = raw.clone();
        bad_raw[VIRTIO_NET_HDR_LEN + 12..VIRTIO_NET_HDR_LEN + 14]
            .copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(matches!(
            decode_rx_frame(&bad_raw, EXT_MSS),
            Err(UpstreamNetError::UnsupportedEtherType(0x0806))
        ));

        // Truncated frame
        assert!(matches!(
            decode_rx_frame(&raw[..10], EXT_MSS),
            Err(UpstreamNetError::TruncatedFrame { len: 10 })
        ));
    }

    #[test]
    fn bounce_driver_tx_rx_overlap_bounds_and_reset() {
        let mut frame = test_frame();
        let cfg = UpstreamNetConfig::new(3, 0, EXT_MSS, SRC_MAC, DST_MAC);
        let mut drv = UpstreamNetDriver::attach(cfg).unwrap();

        let payload = alloc::vec![0x55; 2500];
        let l3 = make_ipv4_tcp(100, 1, 0x18, &[], &payload, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };

        let summary = drv.submit_tx_frame(&mut frame, 0, hdr, &l3).unwrap();
        assert_eq!(summary.path, TxPath::SwGsoTcp4);
        assert_eq!(summary.req_ids.len(), 3);
        assert_eq!(drv.in_flight_desc_count(), 3);
        assert_eq!(frame.submitted_bounce_io.len(), 3);
        for d in &frame.submitted_bounce_io {
            assert_eq!(d.op, BounceIoOp::NetTx.as_u16());
            assert_eq!(d.lba, 0);
            assert_eq!(d.device_id, 3);
            assert_eq!(net_desc_id_device(d.req_id), 3);
        }

        // NetRx overlapping in-flight NetTx must be rejected.
        assert!(matches!(
            drv.submit_rx(&mut frame, 16, 1526),
            Err(UpstreamNetError::BounceBufferOverlap { .. })
        ));

        // Out-of-bounds NetRx rejected.
        assert!(matches!(
            drv.submit_rx(&mut frame, 0x3_FF00, 1526),
            Err(UpstreamNetError::BounceBufferOutOfBounds { .. })
        ));

        // Valid disjoint NetRx succeeds.
        let rx_offset = 0x1_0000usize;
        let _rx_id = drv.submit_rx(&mut frame, rx_offset, 2048).unwrap();
        let rx_desc = *frame.submitted_bounce_io.last().unwrap();
        assert_eq!(rx_desc.op, BounceIoOp::NetRx.as_u16());

        // Write a mock inbound Ethernet frame into bounce staging and complete Rx.
        let rx_l3 = make_ipv4_tcp(1, 2, 0x10, &[], b"from-nic", false);
        let rx_virtio = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        };
        let mut rx_wire = Vec::new();
        rx_wire.extend_from_slice(&rx_virtio.encode());
        rx_wire.extend_from_slice(&EthernetHdr::new(SRC_MAC, DST_MAC, ETH_TYPE_IPV4).encode());
        rx_wire.extend_from_slice(&rx_l3);
        frame
            .bounce_staging_view()
            .write_bytes(rx_offset, &rx_wire)
            .unwrap();
        frame.bounce_completions.push_back(BounceIoComp {
            req_id: rx_desc.req_id,
            status: HvStatus::Ok.as_u32(),
            bytes_done: rx_wire.len() as u32,
        });

        let polled = drv.poll_completions(&mut frame, 4).unwrap();
        assert_eq!(polled.completed.len(), 1);
        let mut out_l3 = alloc::vec![0u8; 2048];
        let (decoded_hdr, decoded_eth, decoded_len) = drv
            .read_rx_completion_into(&frame, &polled.completed[0], &mut out_l3)
            .unwrap();
        assert_eq!(decoded_hdr.flags, VIRTIO_NET_HDR_F_DATA_VALID);
        assert_eq!(decoded_eth.ethertype, ETH_TYPE_IPV4);
        assert_eq!(&out_l3[..decoded_len], &rx_l3[..]);

        // Reset aborts remaining 3 in-flight Tx descriptors and preserves ID monotonicity.
        let old_tx_id = frame.submitted_bounce_io[0].req_id;
        let aborted = drv.reset();
        assert_eq!(aborted.len(), 3);
        assert_eq!(drv.in_flight_desc_count(), 0);
        assert!(matches!(
            drv.handle_completion(BounceIoComp {
                req_id: old_tx_id,
                status: HvStatus::Ok.as_u32(),
                bytes_done: 100,
            }),
            NetCompletionMatch::Unmatched(_)
        ));
    }

    #[test]
    fn sw_gso_single_segment_preserves_fin_psh_cwr() {
        let payload = alloc::vec![0x33; 500];
        let l3 = make_ipv4_tcp(77, 900, 0x99, &[], &payload, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let prepared = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &l3).unwrap();
        assert_eq!(prepared.path, TxPath::SwGsoTcp4);
        assert_eq!(prepared.frames.len(), 1);
        let ip =
            &prepared.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + 20];
        let tcp = &prepared.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN + 20..];
        assert_eq!(tcp[13], 0x99);
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 77);
        verify_ipv4_hdr_csum(ip);
        verify_ipv4_tcp_csum(ip, tcp);
    }

    #[test]
    fn ipv4_gso_with_ip_and_tcp_options_passthrough_and_sw_gso() {
        let ip_opts = [0x01u8, 0x01, 0x01, 0x00]; // 4 bytes -> IHL = 6 (24 B)
        let tcp_opts = [0x01u8, 0x01, 0x08, 0x0A, 0, 0, 0, 1]; // 8 bytes -> data_off = 7 (28 B)
        let payload = alloc::vec![0x7E; 1500];
        let ip_hdr_len = 24usize;
        let tcp_hdr_len = 28usize;
        let total_len = ip_hdr_len + tcp_hdr_len + payload.len();
        let mut l3 = alloc::vec![0u8; total_len];
        l3[0] = 0x46;
        l3[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        l3[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        l3[8] = 64;
        l3[9] = IP_PROTO_TCP;
        l3[12..16].copy_from_slice(&SRC_IP4);
        l3[16..20].copy_from_slice(&DST_IP4);
        l3[20..24].copy_from_slice(&ip_opts);
        update_ipv4_header_checksum(&mut l3[..ip_hdr_len]).unwrap();

        let t = &mut l3[ip_hdr_len..];
        t[0..2].copy_from_slice(&50000u16.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[4..8].copy_from_slice(&42u32.to_be_bytes());
        t[12] = ((tcp_hdr_len / 4) as u8) << 4;
        t[13] = 0x18;
        t[TCP_MIN_HDR_LEN..tcp_hdr_len].copy_from_slice(&tcp_opts);
        t[tcp_hdr_len..].copy_from_slice(&payload);
        let pseudo = fold_ones_complement(pseudo_header_sum_ipv4(
            SRC_IP4,
            DST_IP4,
            IP_PROTO_TCP,
            (tcp_hdr_len + payload.len()) as u16,
        ));
        l3[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&(!pseudo).to_be_bytes());

        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: (ip_hdr_len + tcp_hdr_len) as u16,
            gso_size: 1000,
            csum_start: ip_hdr_len as u16,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };

        let pt = prepare_tx_frames(
            VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4,
            EXT_MSS,
            DST_MAC,
            SRC_MAC,
            hdr,
            &l3,
        )
        .unwrap();
        assert_eq!(pt.path, TxPath::Tso4PassThrough);
        assert_eq!(pt.frames[0].hdr.hdr_len, 52 + 14);
        assert_eq!(pt.frames[0].hdr.csum_start, 24 + 14);

        let sw = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &l3).unwrap();
        assert_eq!(sw.path, TxPath::SwGsoTcp4);
        assert_eq!(sw.frames.len(), 2);
        for seg in &sw.frames {
            let ip =
                &seg.bytes[MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + ip_hdr_len];
            let tcp = &seg.bytes[MIN_UPSTREAM_NET_FRAME_LEN + ip_hdr_len..];
            assert_eq!(&ip[20..24], &ip_opts);
            assert_eq!(&tcp[20..28], &tcp_opts);
            verify_ipv4_hdr_csum(ip);
            verify_ipv4_tcp_csum(ip, tcp);
        }
    }

    #[test]
    fn ipv6_udp_sw_checksum_and_zero_to_ffff() {
        let payload = b"ipv6-udp";
        let udp_len = UDP_MIN_HDR_LEN + payload.len();
        let mut pkt = alloc::vec![0u8; IPV6_HDR_LEN + udp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[6] = IP_PROTO_UDP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&SRC_IP6);
        pkt[24..40].copy_from_slice(&DST_IP6);
        pkt[IPV6_HDR_LEN..IPV6_HDR_LEN + 2].copy_from_slice(&4000u16.to_be_bytes());
        pkt[IPV6_HDR_LEN + 2..IPV6_HDR_LEN + 4].copy_from_slice(&53u16.to_be_bytes());
        pkt[IPV6_HDR_LEN + 4..IPV6_HDR_LEN + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[IPV6_HDR_LEN + UDP_MIN_HDR_LEN..].copy_from_slice(payload);

        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: IPV6_HDR_LEN as u16,
            csum_offset: UDP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let out = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr, &pkt).unwrap();
        assert_eq!(out.path, TxPath::SwChecksum);
        let ip = &out.frames[0].bytes
            [MIN_UPSTREAM_NET_FRAME_LEN..MIN_UPSTREAM_NET_FRAME_LEN + IPV6_HDR_LEN];
        assert_eq!(ip[6], IP_PROTO_UDP);
        let udp = &out.frames[0].bytes[MIN_UPSTREAM_NET_FRAME_LEN + IPV6_HDR_LEN..];
        let sum = ones_complement_sum_add(
            pseudo_header_sum_ipv6(SRC_IP6, DST_IP6, IP_PROTO_UDP, udp.len() as u32),
            udp,
        );
        assert_eq!(fold_ones_complement(sum), 0);

        // Force zero checksum -> 0xFFFF for IPv6 UDP.
        let mut z = alloc::vec![0u8; IPV6_HDR_LEN + UDP_MIN_HDR_LEN + 2];
        z[0] = 0x60;
        z[4..6].copy_from_slice(&10u16.to_be_bytes());
        z[6] = IP_PROTO_UDP;
        z[8..24].copy_from_slice(&SRC_IP6);
        z[24..40].copy_from_slice(&DST_IP6);
        z[IPV6_HDR_LEN + 4..IPV6_HDR_LEN + 6].copy_from_slice(&10u16.to_be_bytes());
        let base_csum = udp_checksum_ipv6(&z[..IPV6_HDR_LEN], &z[IPV6_HDR_LEN..]).unwrap();
        z[IPV6_HDR_LEN + UDP_MIN_HDR_LEN..].copy_from_slice(&base_csum.to_be_bytes());
        assert_eq!(
            udp_checksum_ipv6(&z[..IPV6_HDR_LEN], &z[IPV6_HDR_LEN..]).unwrap(),
            0xFFFF
        );
    }

    #[test]
    fn rx_ipv6_strip_syn_mss_clamp_and_truncated_drops() {
        // IPv6 SYN-ACK with MSS=9000 -> clamped to EXT_MSS (1460) and valid RFC 1624 checksum.
        let mss_opt = [TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0x23, 0x28]; // 9000
        let tcp_len = TCP_MIN_HDR_LEN + mss_opt.len();
        let mut l3 = alloc::vec![0u8; IPV6_HDR_LEN + tcp_len];
        l3[0] = 0x60;
        l3[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        l3[6] = IP_PROTO_TCP;
        l3[8..24].copy_from_slice(&SRC_IP6);
        l3[24..40].copy_from_slice(&DST_IP6);
        l3[IPV6_HDR_LEN + 12] = 0x60;
        l3[IPV6_HDR_LEN + 13] = TCP_FLAG_SYN | 0x10;
        l3[IPV6_HDR_LEN + TCP_MIN_HDR_LEN..].copy_from_slice(&mss_opt);
        let csum = tcp_checksum_ipv6(&l3[..IPV6_HDR_LEN], &l3[IPV6_HDR_LEN..]).unwrap();
        l3[IPV6_HDR_LEN + 16..IPV6_HDR_LEN + 18].copy_from_slice(&csum.to_be_bytes());

        let mut raw = Vec::new();
        raw.extend_from_slice(&VirtioNetHdr::default().encode());
        raw.extend_from_slice(&EthernetHdr::new(SRC_MAC, DST_MAC, ETH_TYPE_IPV6).encode());
        raw.extend_from_slice(&l3);

        let decoded = decode_rx_frame(&raw, EXT_MSS).unwrap();
        assert_eq!(decoded.eth.ethertype, ETH_TYPE_IPV6);
        let clamped_mss = u16::from_be_bytes([
            decoded.l3_payload[IPV6_HDR_LEN + 22],
            decoded.l3_payload[IPV6_HDR_LEN + 23],
        ]);
        // IPv6 headers are 60 B (40 B IPv6 + 20 B TCP), so MSS clamps to ext_mtu - 60 == 1440.
        assert_eq!(clamped_mss, EXT_MSS - 20);
        verify_ipv6_tcp_csum(
            &decoded.l3_payload[..IPV6_HDR_LEN],
            &decoded.l3_payload[IPV6_HDR_LEN..],
        );

        // Truncated IPv6 payload rejected.
        assert!(matches!(
            decode_rx_frame(&raw[..raw.len() - 4], EXT_MSS),
            Err(UpstreamNetError::InvalidPacket(
                NetDropReason::Ipv4LengthMismatch
            ))
        ));
    }

    #[test]
    fn bounce_driver_partial_submit_fifo_drain() {
        let mut frame = test_frame();
        frame.bounce_ring_cap = 2;
        let cfg = UpstreamNetConfig::new(5, 0, EXT_MSS, SRC_MAC, DST_MAC);
        let mut drv = UpstreamNetDriver::attach(cfg).unwrap();

        let payload = alloc::vec![0x99; 3500];
        let l3 = make_ipv4_tcp(1, 10, 0x18, &[], &payload, true);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };

        let summary = drv.submit_tx_frame(&mut frame, 0, hdr, &l3).unwrap();
        assert_eq!(summary.req_ids.len(), 3);
        assert_eq!(drv.in_flight_desc_count(), 2);
        assert_eq!(drv.pending_submit_count(), 1);

        // Free ring capacity and drain the remaining segment in FIFO order.
        frame.bounce_ring_cap = 8;
        let drained = drv.drain_pending(&mut frame).unwrap();
        assert_eq!(drained, 1);
        assert_eq!(drv.pending_submit_count(), 0);
        assert_eq!(drv.in_flight_desc_count(), 3);
    }

    #[test]
    fn tx_rejects_truncated_malformed_and_unsupported_ip_version() {
        assert!(matches!(
            prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, VirtioNetHdr::default(), &[]),
            Err(UpstreamNetError::InvalidPacket(
                NetDropReason::TruncatedHeader
            ))
        ));
        let bogus = [0x50u8; 20]; // IP version 5
        assert!(matches!(
            prepare_tx_frames(
                0,
                EXT_MSS,
                DST_MAC,
                SRC_MAC,
                VirtioNetHdr::default(),
                &bogus
            ),
            Err(UpstreamNetError::UnsupportedIpVersion(5))
        ));
    }

    #[test]
    fn preflight_rejects_gso_size_1_dos_before_allocation() {
        let mut frame = test_frame();
        let cfg = UpstreamNetConfig::new(7, 0, EXT_MSS, SRC_MAC, DST_MAC);
        let mut drv = UpstreamNetDriver::attach(cfg).unwrap();

        // Near-64 KiB IPv4 TCP packet with gso_size = 1 (65,495 segments).
        let payload_v4 = alloc::vec![0xAA; u16::MAX as usize - 40];
        let l3_v4 = make_ipv4_tcp(1, 1, 0x18, &[], &payload_v4, true);
        let hdr_v4 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let err_v4 = drv
            .submit_tx_frame(&mut frame, 0, hdr_v4, &l3_v4)
            .unwrap_err();
        assert_eq!(
            err_v4,
            UpstreamNetError::QueueFull {
                needed: payload_v4.len(),
                available: DEFAULT_MAX_NET_IN_FLIGHT_DESCS,
            }
        );
        assert_eq!(drv.in_flight_desc_count(), 0);
        assert_eq!(drv.pending_submit_count(), 0);
        assert!(frame.submitted_bounce_io.is_empty());
        assert_eq!(drv.stats().tx_dropped, 1);

        // Near-64 KiB IPv6 TCP packet with gso_size = 1 (65,475 segments).
        let payload_v6 = alloc::vec![0xBB; u16::MAX as usize - 60];
        let l3_v6 = make_ipv6_tcp(1, 0x18, &payload_v6, true);
        let hdr_v6 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1,
            csum_start: 40,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let err_v6 = drv
            .submit_tx_frame(&mut frame, 0, hdr_v6, &l3_v6)
            .unwrap_err();
        assert_eq!(
            err_v6,
            UpstreamNetError::QueueFull {
                needed: payload_v6.len(),
                available: DEFAULT_MAX_NET_IN_FLIGHT_DESCS,
            }
        );
        assert_eq!(drv.stats().tx_dropped, 2);

        // Even with max_in_flight_descs above segment count, small bounce staging
        // rejects in O(1) before prepare_tx_frames allocates.
        let mut big_q_cfg = cfg;
        big_q_cfg.max_in_flight_descs = 100_000;
        let mut big_q_drv = UpstreamNetDriver::attach(big_q_cfg).unwrap();
        let expected_wire =
            payload_v4.len() * (VIRTIO_NET_HDR_LEN + ETH_HDR_LEN + 40) + payload_v4.len();
        assert_eq!(
            big_q_drv.submit_tx_frame(&mut frame, 0, hdr_v4, &l3_v4),
            Err(UpstreamNetError::BounceBufferOutOfBounds {
                buf_offset: 0,
                len: expected_wire,
                staging_len: 0x4_0000,
            })
        );
        assert_eq!(big_q_drv.in_flight_desc_count(), 0);
        assert!(frame.submitted_bounce_io.is_empty());
        assert_eq!(big_q_drv.stats().tx_dropped, 1);
    }

    #[test]
    fn estimate_tx_plan_matches_prepare_tx_frames() {
        let payload = alloc::vec![0x42; 3001];
        let l3_v4 = make_ipv4_tcp(7, 100, 0x18, &[], &payload, true);
        let hdr_v4 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let est_sw4 = estimate_tx_plan(0, hdr_v4, &l3_v4).unwrap();
        let prep_sw4 = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr_v4, &l3_v4).unwrap();
        assert_eq!(est_sw4.segment_count, prep_sw4.frames.len());
        assert_eq!(
            est_sw4.total_wire_bytes,
            prep_sw4.frames.iter().map(|f| f.bytes.len()).sum::<usize>()
        );

        let tso4 = VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4;
        let est_pt4 = estimate_tx_plan(tso4, hdr_v4, &l3_v4).unwrap();
        let prep_pt4 = prepare_tx_frames(tso4, EXT_MSS, DST_MAC, SRC_MAC, hdr_v4, &l3_v4).unwrap();
        assert_eq!(est_pt4.segment_count, prep_pt4.frames.len());
        assert_eq!(
            est_pt4.total_wire_bytes,
            prep_pt4.frames.iter().map(|f| f.bytes.len()).sum::<usize>()
        );

        let l3_v6 = make_ipv6_tcp(10, 0x18, &payload, true);
        let hdr_v6 = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1000,
            csum_start: 40,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let est_sw6 = estimate_tx_plan(0, hdr_v6, &l3_v6).unwrap();
        let prep_sw6 = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, hdr_v6, &l3_v6).unwrap();
        assert_eq!(est_sw6.segment_count, prep_sw6.frames.len());
        assert_eq!(
            est_sw6.total_wire_bytes,
            prep_sw6.frames.iter().map(|f| f.bytes.len()).sum::<usize>()
        );
    }

    #[test]
    fn tx_vs_tx_overlap_is_rejected_without_clobbering() {
        let mut frame = test_frame();
        let cfg = UpstreamNetConfig::new(9, 0, EXT_MSS, SRC_MAC, DST_MAC);
        let mut drv = UpstreamNetDriver::attach(cfg).unwrap();

        let l3_a = make_ipv4_tcp(1, 10, 0x10, &[], b"first-frame-data", false);
        let l3_b = make_ipv4_tcp(2, 20, 0x10, &[], b"SECOND-CLOBBER!!", false);
        let plain = VirtioNetHdr::default();

        let summary_a = drv.submit_tx_frame(&mut frame, 0, plain, &l3_a).unwrap();
        assert_eq!(summary_a.req_ids.len(), 1);
        let staged_len = summary_a.bytes_total;
        let mut before = alloc::vec![0u8; staged_len];
        frame
            .bounce_staging_view()
            .read_bytes(0, &mut before)
            .unwrap();

        // Overlapping Tx descriptor at offset 16 must be rejected without writing to staging.
        assert!(matches!(
            drv.submit_tx_frame(&mut frame, 16, plain, &l3_b),
            Err(UpstreamNetError::BounceBufferOverlap {
                existing_kind: NetIoKind::Tx,
                new_kind: NetIoKind::Tx,
                ..
            })
        ));
        let mut after = alloc::vec![0u8; staged_len];
        frame
            .bounce_staging_view()
            .read_bytes(0, &mut after)
            .unwrap();
        assert_eq!(after, before);
        assert_eq!(drv.in_flight_desc_count(), 1);

        // Disjoint Tx descriptor succeeds.
        let summary_b = drv
            .submit_tx_frame(&mut frame, staged_len, plain, &l3_b)
            .unwrap();
        assert_eq!(summary_b.req_ids.len(), 1);
        assert_eq!(drv.in_flight_desc_count(), 2);
    }

    #[test]
    fn plain_and_sw_csum_preserve_zero_unused_offsets() {
        let l3_tcp = make_ipv4_tcp(3, 30, 0x10, &[], b"plain", false);
        let plain_hdr = VirtioNetHdr::default();
        let plain = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, plain_hdr, &l3_tcp).unwrap();
        assert_eq!(plain.path, TxPath::Plain);
        assert_eq!(plain.frames[0].hdr.hdr_len, 0);
        assert_eq!(plain.frames[0].hdr.csum_start, 0);
        assert_eq!(plain.frames[0].hdr.num_buffers, 0);

        let l3_udp = make_ipv4_udp(b"udp", true);
        let udp_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: UDP_CSUM_OFFSET,
            num_buffers: 0,
        };
        let sw = prepare_tx_frames(0, EXT_MSS, DST_MAC, SRC_MAC, udp_hdr, &l3_udp).unwrap();
        assert_eq!(sw.path, TxPath::SwChecksum);
        assert_eq!(sw.frames[0].hdr.hdr_len, 0);
        assert_eq!(sw.frames[0].hdr.csum_start, 0);
        assert_eq!(sw.frames[0].hdr.flags, 0);
    }
}
