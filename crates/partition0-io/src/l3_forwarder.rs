//! Per-agent L3 IPv4 forwarder, RFC 826 ARP neighbor cache, and fail-closed egress filter.
//!
//! Implements the Partition 0 L3 forwarding contract documented in
//! `docs/skyuos-design.md` §5 and §8 (`IO12`†):
//! - **Per-agent addressing & NAT/forwarding:** Every guest uses `10.0.2.2/30`
//!   (gateway `10.0.2.1`) internally. Outbound IPv4 packets are validated,
//!   egress-filtered, TTL-decremented, and translated either via bounded NAPT
//!   (single upstream IPv4 + per-flow port/ICMP-ID mapping table with strict
//!   remote-tuple pinning and per-agent quotas) or via static IP-per-agent
//!   bindings. Inbound packets are strictly demultiplexed back to their owning
//!   `AgentId` and rewritten to `10.0.2.2` without cross-agent leakage.
//! - **Checksums & offload preservation:** Recomputes RFC 791 IPv4 header
//!   checksums and updates TCP/UDP/ICMP checksums incrementally (RFC 1624,
//!   with UDP `0x0000` "no checksum" preservation and `0x0000 -> 0xFFFF`
//!   encoding). When `VIRTIO_NET_HDR_F_NEEDS_CSUM` is set (including
//!   `GSO_TCPV4` TSO super-segments), adjusts **only** the positive partial
//!   IPv4 pseudo-header sum for the rewritten IPv4 address so the L4 port
//!   change inside `l3[csum_start..]` is never double-counted.
//! - **Upstream neighbor resolution (RFC 826 ARP):** Bounded ARP cache with
//!   request/reply encoding & decoding, pending-frame queue with retry rate
//!   limiting, expiry, and strict anti-spoofing (unicast destination, L2/ARP
//!   sender MAC equality, non-multicast/non-zero sender MAC, exact gateway IP
//!   match, and reply-only-when-awaiting-request policy).
//! - **Fail-closed egress filter (§8):** Unconditionally blocks (even under
//!   `allow 0.0.0.0/0`) spoofed source IP (`!= 10.0.2.2`), cross-agent /
//!   guest-subnet / hairpin destinations, cloud metadata (`169.254.169.254/32`),
//!   Azure WireServer (`168.63.129.16/32`), all link-local (`169.254.0.0/16`),
//!   loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`), limited broadcast
//!   (`255.255.255.255/32`), unspecified (`0.0.0.0/8`), reserved `240.0.0.0/4`,
//!   and explicit deny rules; default-denies (overridable via scoped
//!   `allow_rules`) RFC 1918 / CGNAT / IETF / benchmark / TEST-NET / 6to4 relay
//!   ranges. Defaults to strict allow-list-only mode
//!   (`default_allow_public = false`); [`EgressPolicy::public_internet_only`]
//!   enables public internet egress while retaining all reserved/metadata/
//!   cross-agent blocks.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use crate::net_backend::{
    rfc1624_update_u16, VirtioNetHdr, IPV4_FRAG_MASK, IPV4_MIN_HDR_LEN, IP_PROTO_TCP,
    NET_MAX_PACKET_SIZE, TCP_CSUM_OFFSET, TCP_FLAG_SYN, TCP_MIN_HDR_LEN,
    VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_F_KNOWN_MASK, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
};
use crate::upstream_net::{
    fold_ones_complement, ipv4_header_checksum, ones_complement_sum_add, tcp_checksum_ipv4,
    udp_checksum_ipv4, update_ipv4_header_checksum, EthernetHdr, ETH_ADDR_LEN, ETH_HDR_LEN,
    IP_PROTO_UDP, UDP_CSUM_OFFSET, UDP_MIN_HDR_LEN,
};

#[inline]
const fn csum_matches(computed: u16, wire: u16) -> bool {
    computed == wire || (computed == 0 && wire == 0xFFFF) || (computed == 0xFFFF && wire == 0)
}

/// Default internal IPv4 address assigned to every guest microVM (§5).
pub const GUEST_IPV4_ADDR: [u8; 4] = [10, 0, 2, 2];

/// Default internal point-to-point gateway IPv4 address seen by every guest (§5).
pub const GUEST_GATEWAY_IPV4: [u8; 4] = [10, 0, 2, 1];

/// Prefix length of the internal guest point-to-point subnet (`10.0.2.0/30`).
pub const GUEST_IPV4_PREFIX_LEN: u8 = 30;

/// IPv4 protocol number for ICMP (`1`).
pub const IP_PROTO_ICMP: u8 = 1;

/// Minimum ICMPv4 Echo header length in bytes (type, code, checksum, id, seq).
pub const ICMP_MIN_HDR_LEN: usize = 8;

/// ICMPv4 Echo Reply message type (`0`).
pub const ICMP_ECHO_REPLY: u8 = 0;

/// ICMPv4 Echo Request message type (`8`).
pub const ICMP_ECHO_REQUEST: u8 = 8;

/// EtherType for Address Resolution Protocol (`0x0806`, RFC 826).
pub const ETH_TYPE_ARP: u16 = 0x0806;

/// Wire length of an Ethernet/IPv4 ARP packet in bytes (RFC 826).
pub const ARP_PKT_LEN: usize = 28;

/// Minimum wire length of an untagged Ethernet II frame carrying ARP (`14 + 28`).
pub const ARP_FRAME_LEN: usize = ETH_HDR_LEN + ARP_PKT_LEN;

/// ARP hardware type for IEEE 802.3 Ethernet (`1`).
pub const ARP_HTYPE_ETHERNET: u16 = 1;

/// ARP protocol type for IPv4 (`0x0800`).
pub const ARP_PTYPE_IPV4: u16 = 0x0800;

/// ARP hardware address length for Ethernet (`6`).
pub const ARP_HLEN_ETHERNET: u8 = 6;

/// ARP protocol address length for IPv4 (`4`).
pub const ARP_PLEN_IPV4: u8 = 4;

/// ARP opcode: Request (`1`).
pub const ARP_OP_REQUEST: u16 = 1;

/// ARP opcode: Reply (`2`).
pub const ARP_OP_REPLY: u16 = 2;

/// Ethernet broadcast MAC address (`FF:FF:FF:FF:FF:FF`).
pub const BROADCAST_MAC: [u8; ETH_ADDR_LEN] = [0xFF; ETH_ADDR_LEN];

/// Default global capacity of the NAPT translation table.
pub const DEFAULT_MAX_NAT_ENTRIES: usize = 1024;

/// Default maximum live NAPT entries allowed per agent (prevents starvation).
pub const DEFAULT_MAX_NAT_ENTRIES_PER_AGENT: usize = 256;

/// Default NAPT idle timeout for established TCP flows in nanoseconds (120 seconds).
pub const DEFAULT_NAT_IDLE_TIMEOUT_NS: u64 = 120_000_000_000;

/// Default NAPT idle timeout for UDP flows in nanoseconds (60 seconds).
pub const DEFAULT_NAT_UDP_IDLE_TIMEOUT_NS: u64 = 60_000_000_000;

/// Default NAPT idle timeout for ICMP Echo flows in nanoseconds (30 seconds).
pub const DEFAULT_NAT_ICMP_IDLE_TIMEOUT_NS: u64 = 30_000_000_000;

/// Default fast-teardown timeout after observing TCP `FIN` in both directions (4 seconds).
pub const DEFAULT_NAT_TCP_CLOSED_TIMEOUT_NS: u64 = 4_000_000_000;

/// Default moderate teardown timeout after observing TCP `RST` (10 seconds).
pub const DEFAULT_NAT_TCP_RST_TIMEOUT_NS: u64 = 10_000_000_000;

/// Default start of the ephemeral NAPT source port pool.
pub const DEFAULT_PORT_RANGE_START: u16 = 40_000;

/// Default inclusive end of the ephemeral NAPT source port pool.
pub const DEFAULT_PORT_RANGE_END: u16 = 60_000;

/// Default maximum entries retained in [`ArpCache`].
pub const DEFAULT_MAX_ARP_ENTRIES: usize = 64;

/// Default ARP cache entry lifetime in nanoseconds (60 seconds).
pub const DEFAULT_ARP_TTL_NS: u64 = 60_000_000_000;

/// Default minimum interval between consecutive ARP requests in nanoseconds (1 second).
pub const DEFAULT_ARP_RETRY_INTERVAL_NS: u64 = 1_000_000_000;

/// Default maximum packets queued globally awaiting upstream ARP resolution.
pub const DEFAULT_MAX_PENDING_ARP_FRAMES: usize = 64;

/// Default maximum packets queued per agent awaiting upstream ARP resolution.
pub const DEFAULT_MAX_PENDING_PER_AGENT: usize = 8;

/// Default maximum age of a pending ARP frame in nanoseconds (5 seconds).
pub const DEFAULT_PENDING_ARP_TTL_NS: u64 = 5_000_000_000;

/// IPv4 flags/fragment-offset mask rejecting reserved bit (`0x8000`), `MF`
/// (`0x2000`), and any nonzero fragment offset (`0x1FFF`), while allowing `DF` (`0x4000`).
pub const IPV4_RF_AND_FRAG_MASK: u16 = 0x8000 | IPV4_FRAG_MASK;

/// TCP `FIN` control bit (`0x01`).
const TCP_FLAG_FIN: u8 = 0x01;

/// TCP `RST` control bit (`0x04`).
const TCP_FLAG_RST: u8 = 0x04;

/// TCP `ACK` control bit (`0x10`).
const TCP_FLAG_ACK: u8 = 0x10;

/// Maximum forward window (16 MiB) accepted for inbound TCP `FIN` sequence
/// validation relative to `last_out_ack` (`rcv_nxt`), accommodating TCP window
/// scaling while blocking blind off-path spoofed `FIN`s.
const RFC5961_FIN_WINDOW: u32 = 1 << 24;

/// Number of distinct [`DropReason`] variants tracked in [`ForwarderStats::drops_by_reason`].
pub const DROP_REASON_COUNT: usize = 22;

/// Cloud instance metadata service IPv4 endpoint (`169.254.169.254/32`).
const METADATA_IPV4: [u8; 4] = [169, 254, 169, 254];

/// Azure WireServer / host fabric endpoint (`168.63.129.16/32`).
const AZURE_WIRESERVER_IPV4: [u8; 4] = [168, 63, 129, 16];

/// Opaque identifier of a tenant agent microVM partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId(pub u16);

/// Supported L4 protocols for forwarding, NAT, and egress filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L4Proto {
    /// Transmission Control Protocol (`6`).
    Tcp,
    /// User Datagram Protocol (`17`).
    Udp,
    /// Internet Control Message Protocol Echo Request/Reply (`1`).
    Icmp,
}

impl L4Proto {
    /// Converts an IPv4 header `protocol` byte into [`L4Proto`], if supported.
    pub const fn from_ip_proto(proto: u8) -> Option<Self> {
        match proto {
            IP_PROTO_TCP => Some(Self::Tcp),
            IP_PROTO_UDP => Some(Self::Udp),
            IP_PROTO_ICMP => Some(Self::Icmp),
            _ => None,
        }
    }

    /// Returns the wire IPv4 header `protocol` byte.
    pub const fn to_ip_proto(self) -> u8 {
        match self {
            Self::Tcp => IP_PROTO_TCP,
            Self::Udp => IP_PROTO_UDP,
            Self::Icmp => IP_PROTO_ICMP,
        }
    }
}

/// Validated IPv4 CIDR prefix (`addr/prefix_len`, with host bits normalized to zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: [u8; 4],
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Constructs a normalized IPv4 CIDR prefix. Returns `None` if `prefix_len > 32`.
    pub const fn new(addr: [u8; 4], prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = prefix_mask(prefix_len);
        let net = u32::from_be_bytes(addr) & mask;
        Some(Self {
            network: net.to_be_bytes(),
            prefix_len,
        })
    }

    /// Returns the normalized network address.
    pub const fn network(&self) -> [u8; 4] {
        self.network
    }

    /// Returns the prefix length (`0..=32`).
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` falls within this CIDR prefix.
    pub const fn contains(&self, ip: [u8; 4]) -> bool {
        let mask = prefix_mask(self.prefix_len);
        (u32::from_be_bytes(ip) & mask) == u32::from_be_bytes(self.network)
    }
}

#[inline]
const fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
const fn cidr_const(addr: [u8; 4], prefix_len: u8) -> Ipv4Cidr {
    let mask = prefix_mask(prefix_len);
    Ipv4Cidr {
        network: (u32::from_be_bytes(addr) & mask).to_be_bytes(),
        prefix_len,
    }
}

const CIDR_GUEST_SUBNET: Ipv4Cidr = cidr_const([10, 0, 2, 0], GUEST_IPV4_PREFIX_LEN);
const CIDR_UNSPECIFIED: Ipv4Cidr = cidr_const([0, 0, 0, 0], 8);
const CIDR_LOOPBACK: Ipv4Cidr = cidr_const([127, 0, 0, 0], 8);
const CIDR_LINK_LOCAL: Ipv4Cidr = cidr_const([169, 254, 0, 0], 16);
const CIDR_RFC1918_10: Ipv4Cidr = cidr_const([10, 0, 0, 0], 8);
const CIDR_RFC1918_172: Ipv4Cidr = cidr_const([172, 16, 0, 0], 12);
const CIDR_RFC1918_192: Ipv4Cidr = cidr_const([192, 168, 0, 0], 16);
const CIDR_CGNAT: Ipv4Cidr = cidr_const([100, 64, 0, 0], 10);
const CIDR_MULTICAST: Ipv4Cidr = cidr_const([224, 0, 0, 0], 4);
const CIDR_RESERVED_240: Ipv4Cidr = cidr_const([240, 0, 0, 0], 4);
const CIDR_IETF_PROTOCOL: Ipv4Cidr = cidr_const([192, 0, 0, 0], 24);
const CIDR_BENCHMARK: Ipv4Cidr = cidr_const([198, 18, 0, 0], 15);
const CIDR_TEST_NET_1: Ipv4Cidr = cidr_const([192, 0, 2, 0], 24);
const CIDR_TEST_NET_2: Ipv4Cidr = cidr_const([198, 51, 100, 0], 24);
const CIDR_TEST_NET_3: Ipv4Cidr = cidr_const([203, 0, 113, 0], 24);
const CIDR_RELAY_6TO4: Ipv4Cidr = cidr_const([192, 88, 99, 0], 24);
const CIDR_BROADCAST: Ipv4Cidr = cidr_const([255, 255, 255, 255], 32);

/// Inclusive destination L4 port range for egress rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortRange {
    /// Inclusive lower bound.
    pub start: u16,
    /// Inclusive upper bound.
    pub end: u16,
}

impl PortRange {
    /// Constructs a validated inclusive port range. Returns `None` if `start > end`.
    pub const fn new(start: u16, end: u16) -> Option<Self> {
        if start > end {
            return None;
        }
        Some(Self { start, end })
    }

    /// Constructs a single-port range.
    pub const fn exact(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Returns `true` if `port` lies within `[start, end]`.
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

/// Allow or deny rule evaluated by [`EgressPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EgressRule {
    /// Destination IPv4 CIDR prefix.
    pub cidr: Ipv4Cidr,
    /// Optional protocol constraint (`None` matches TCP, UDP, and ICMP).
    pub proto: Option<L4Proto>,
    /// Optional destination port constraint (matches only TCP/UDP when `Some`).
    pub dst_ports: Option<PortRange>,
}

impl EgressRule {
    /// Matches any supported protocol/port to `cidr`.
    pub const fn cidr_only(cidr: Ipv4Cidr) -> Self {
        Self {
            cidr,
            proto: None,
            dst_ports: None,
        }
    }

    /// Matches a specific protocol and destination port range to `cidr`.
    pub const fn new(cidr: Ipv4Cidr, proto: Option<L4Proto>, dst_ports: Option<PortRange>) -> Self {
        Self {
            cidr,
            proto,
            dst_ports,
        }
    }

    /// Returns `true` if this rule matches `(dst_ip, proto, dst_port)`.
    pub const fn matches(&self, dst_ip: [u8; 4], proto: L4Proto, dst_port: Option<u16>) -> bool {
        if !self.cidr.contains(dst_ip) {
            return false;
        }
        if let Some(required_proto) = self.proto {
            if required_proto as u8 != proto as u8 {
                return false;
            }
        }
        if let Some(range) = self.dst_ports {
            match dst_port {
                Some(port) => range.contains(port),
                None => false,
            }
        } else {
            true
        }
    }
}

/// Per-agent fail-closed IPv4 egress policy (§8).
///
/// Evaluation order (highest priority first):
/// 1. Unregistered agent (`UnknownAgent`) or spoofed source IP (`!= 10.0.2.2`,
///    `SpoofedSourceIp`).
/// 2. Cross-agent isolation: guest subnet `10.0.2.0/30`, the forwarder's own
///    NAPT external IP, or any other agent's static external IP
///    (`CrossAgentDestination`).
/// 3. Unconditionally blocked metadata and special-purpose ranges (never
///    overridable, even by `allow 0.0.0.0/0`): cloud metadata
///    (`169.254.169.254/32`) and Azure WireServer (`168.63.129.16/32`)
///    (`MetadataBlocked`), all link-local (`169.254.0.0/16`, `LinkLocalBlocked`),
///    loopback (`127.0.0.0/8`, `LoopbackBlocked`), multicast (`224.0.0.0/4`,
///    `MulticastBlocked`), broadcast (`255.255.255.255/32`, `BroadcastBlocked`),
///    unspecified (`0.0.0.0/8`), and reserved `240.0.0.0/4`.
/// 4. Explicit `deny_rules` (`ExplicitDeny`).
/// 5. Explicit `allow_rules` (allows matching flows, enabling scoped overrides
///    of default-denied RFC 1918 / CGNAT / TEST-NET / private VPC endpoints
///    such as a KMS/DNS proxy without weakening steps 1–4).
/// 6. Default-denied private/documentation ranges (`PrivateRfc1918Blocked`,
///    `RejectDetail::ReservedDestination`).
/// 7. If `default_allow_public` is `false` (the [`Default`]), drop with
///    `RejectDetail::DefaultDeny`. Otherwise enforce optional `allowed_protocols`
///    and `allowed_dst_ports` constraints (ICMP echo is denied when
///    `allowed_dst_ports` is set unless matched by `allow_rules`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Expected internal guest source IPv4 address (normally [`GUEST_IPV4_ADDR`]).
    pub expected_guest_ip: [u8; 4],
    /// When `false` (default), only destinations matching `allow_rules` may egress.
    pub default_allow_public: bool,
    /// Optional explicit deny rules (always override `allow_rules`).
    pub deny_rules: Vec<EgressRule>,
    /// Optional explicit allow rules (override default-deny and RFC 1918 /
    /// CGNAT / TEST-NET defaults, but never spoofed source IP, cross-agent
    /// isolation, the unconditional metadata/link-local/loopback/multicast/
    /// broadcast/0-8/240-4 tier, or `deny_rules`).
    pub allow_rules: Vec<EgressRule>,
    /// Optional protocol allow-list checked in `default_allow_public` mode.
    pub allowed_protocols: Option<Vec<L4Proto>>,
    /// Optional destination port allow-list checked for TCP/UDP in
    /// `default_allow_public` mode.
    pub allowed_dst_ports: Option<PortRange>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl EgressPolicy {
    /// Strict fail-closed policy: denies all egress unless explicitly matched by
    /// `allow_rules`.
    pub const fn deny_all() -> Self {
        Self {
            expected_guest_ip: GUEST_IPV4_ADDR,
            default_allow_public: false,
            deny_rules: Vec::new(),
            allow_rules: Vec::new(),
            allowed_protocols: None,
            allowed_dst_ports: None,
        }
    }

    /// Standard public-internet egress policy: allows non-reserved public IPv4
    /// destinations while blocking metadata, link-local, loopback, RFC 1918,
    /// CGNAT, multicast, broadcast, reserved ranges, cross-agent addresses, and
    /// spoofed source IPs.
    pub const fn public_internet_only() -> Self {
        Self {
            expected_guest_ip: GUEST_IPV4_ADDR,
            default_allow_public: true,
            deny_rules: Vec::new(),
            allow_rules: Vec::new(),
            allowed_protocols: None,
            allowed_dst_ports: None,
        }
    }

    /// Evaluates outbound policy against a parsed packet header.
    ///
    /// Cross-agent/hairpin address checks are performed by [`L3Forwarder`]
    /// right after the source-IP check so this method stays self-contained for
    /// unit inspection as well.
    pub fn evaluate(
        &self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: L4Proto,
        dst_port: Option<u16>,
    ) -> Result<(), DropReason> {
        self.evaluate_detailed(src_ip, dst_ip, proto, dst_port)
            .map_err(|(reason, _)| reason)
    }

    fn evaluate_detailed(
        &self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: L4Proto,
        dst_port: Option<u16>,
    ) -> Result<(), (DropReason, Option<RejectDetail>)> {
        if src_ip != self.expected_guest_ip {
            return Err((DropReason::SpoofedSourceIp, None));
        }
        if CIDR_GUEST_SUBNET.contains(dst_ip) {
            return Err((DropReason::CrossAgentDestination, None));
        }
        if let Some(err) = is_unconditionally_blocked_ip(dst_ip) {
            return Err(err);
        }
        if self
            .deny_rules
            .iter()
            .any(|rule| rule.matches(dst_ip, proto, dst_port))
        {
            return Err((DropReason::ExplicitDeny, None));
        }
        if self
            .allow_rules
            .iter()
            .any(|rule| rule.matches(dst_ip, proto, dst_port))
        {
            return Ok(());
        }
        if let Some(err) = classify_reserved_destination(dst_ip) {
            return Err(err);
        }
        if !self.default_allow_public {
            return Err((
                DropReason::PolicyOrFlowRejected,
                Some(RejectDetail::DefaultDeny),
            ));
        }
        if let Some(ref protos) = self.allowed_protocols {
            if !protos.contains(&proto) {
                return Err((
                    DropReason::PolicyOrFlowRejected,
                    Some(RejectDetail::ProtocolDenied),
                ));
            }
        }
        if let Some(port_range) = self.allowed_dst_ports {
            match proto {
                L4Proto::Tcp | L4Proto::Udp => match dst_port {
                    Some(port) if port_range.contains(port) => {}
                    _ => {
                        return Err((
                            DropReason::PolicyOrFlowRejected,
                            Some(RejectDetail::PortDenied),
                        ));
                    }
                },
                // Deny ICMP when a port allow-list is configured unless an
                // explicit `allow_rules` entry matched above (prevents ICMP
                // echo tunneling around port restrictions).
                L4Proto::Icmp => {
                    return Err((
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::ProtocolDenied),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Evaluates inbound policy for stateless `StaticIp` mode against the
    /// remote peer `(src_ip, proto, src_port)`.
    fn evaluate_inbound_detailed(
        &self,
        src_ip: [u8; 4],
        proto: L4Proto,
        remote_port: Option<u16>,
    ) -> Result<(), (DropReason, Option<RejectDetail>)> {
        if let Some(err) = is_unconditionally_blocked_ip(src_ip) {
            return Err(err);
        }
        if self
            .deny_rules
            .iter()
            .any(|rule| rule.matches(src_ip, proto, remote_port))
        {
            return Err((DropReason::ExplicitDeny, None));
        }
        if self
            .allow_rules
            .iter()
            .any(|rule| rule.matches(src_ip, proto, remote_port))
        {
            return Ok(());
        }
        if let Some(err) = classify_reserved_destination(src_ip) {
            return Err(err);
        }
        if !self.default_allow_public {
            return Err((
                DropReason::PolicyOrFlowRejected,
                Some(RejectDetail::DefaultDeny),
            ));
        }
        if let Some(ref protos) = self.allowed_protocols {
            if !protos.contains(&proto) {
                return Err((
                    DropReason::PolicyOrFlowRejected,
                    Some(RejectDetail::ProtocolDenied),
                ));
            }
        }
        if let Some(port_range) = self.allowed_dst_ports {
            match proto {
                L4Proto::Tcp | L4Proto::Udp => match remote_port {
                    Some(port) if port_range.contains(port) => {}
                    _ => {
                        return Err((
                            DropReason::PolicyOrFlowRejected,
                            Some(RejectDetail::PortDenied),
                        ));
                    }
                },
                L4Proto::Icmp => {
                    return Err((
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::ProtocolDenied),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Non-overridable reserved/metadata/link-local addresses blocked BEFORE
/// `allow_rules` so even `allow 0.0.0.0/0` can never reach them.
const fn is_unconditionally_blocked_ip(ip: [u8; 4]) -> Option<(DropReason, Option<RejectDetail>)> {
    let is_imds = ip[0] == METADATA_IPV4[0]
        && ip[1] == METADATA_IPV4[1]
        && ip[2] == METADATA_IPV4[2]
        && ip[3] == METADATA_IPV4[3];
    let is_azure = ip[0] == AZURE_WIRESERVER_IPV4[0]
        && ip[1] == AZURE_WIRESERVER_IPV4[1]
        && ip[2] == AZURE_WIRESERVER_IPV4[2]
        && ip[3] == AZURE_WIRESERVER_IPV4[3];
    if is_imds || is_azure {
        Some((DropReason::MetadataBlocked, None))
    } else if CIDR_BROADCAST.contains(ip) {
        Some((DropReason::BroadcastBlocked, None))
    } else if CIDR_MULTICAST.contains(ip) {
        Some((DropReason::MulticastBlocked, None))
    } else if CIDR_LINK_LOCAL.contains(ip) {
        Some((DropReason::LinkLocalBlocked, None))
    } else if CIDR_LOOPBACK.contains(ip) {
        Some((DropReason::LoopbackBlocked, None))
    } else if CIDR_UNSPECIFIED.contains(ip) || CIDR_RESERVED_240.contains(ip) {
        Some((
            DropReason::PolicyOrFlowRejected,
            Some(RejectDetail::ReservedDestination),
        ))
    } else {
        None
    }
}

/// Default-denied private and special-purpose ranges that explicit scoped
/// `allow_rules` may override (e.g., an internal VPC KMS or DNS proxy).
const fn classify_reserved_destination(ip: [u8; 4]) -> Option<(DropReason, Option<RejectDetail>)> {
    if CIDR_RFC1918_10.contains(ip)
        || CIDR_RFC1918_172.contains(ip)
        || CIDR_RFC1918_192.contains(ip)
        || CIDR_CGNAT.contains(ip)
    {
        Some((DropReason::PrivateRfc1918Blocked, None))
    } else if CIDR_IETF_PROTOCOL.contains(ip)
        || CIDR_BENCHMARK.contains(ip)
        || CIDR_TEST_NET_1.contains(ip)
        || CIDR_TEST_NET_2.contains(ip)
        || CIDR_TEST_NET_3.contains(ip)
        || CIDR_RELAY_6TO4.contains(ip)
    {
        Some((
            DropReason::PolicyOrFlowRejected,
            Some(RejectDetail::ReservedDestination),
        ))
    } else {
        None
    }
}

const fn is_invalid_external_ip(ip: [u8; 4]) -> bool {
    CIDR_GUEST_SUBNET.contains(ip) || is_unconditionally_blocked_ip(ip).is_some()
}

/// Deterministic drop reason recorded by [`L3Forwarder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DropReason {
    /// Agent is not registered with the forwarder.
    UnknownAgent = 0,
    /// Packet exceeded [`NET_MAX_PACKET_SIZE`].
    PacketTooLarge = 1,
    /// Packet was shorter than the minimum IPv4 or L4 header.
    TruncatedPacket = 2,
    /// Payload IP version field was not `4`.
    NotIpv4 = 3,
    /// Malformed IPv4 or L4 header length (`IHL < 5`, TCP `data_offset < 5`, bad UDP len).
    MalformedHeader = 4,
    /// IPv4 header carried options (`IHL > 5`), rejected as unsafe for L3 forwarding.
    Ipv4OptionsUnsupported = 5,
    /// IPv4 `total_length` did not match the packet slice length.
    LengthMismatch = 6,
    /// IPv4 packet was fragmented (`MF == 1` or fragment offset `!= 0`).
    FragmentedPacket = 7,
    /// IPv4 TTL was `<= 1` and expired during forwarding.
    TtlExpired = 8,
    /// Invalid `virtio_net_hdr` flags, `gso_type`, or checksum offsets.
    InvalidVirtioHeader = 9,
    /// Unsupported IPv4 L4 protocol or unsupported ICMPv4 message type/code.
    UnsupportedProtocol = 10,
    /// Outbound source IP did not match the agent's internal IP (`10.0.2.2`).
    SpoofedSourceIp = 11,
    /// Destination targets the guest subnet, forwarder NAPT IP, or another agent.
    CrossAgentDestination = 12,
    /// Destination targets the cloud metadata endpoint (`169.254.169.254`).
    MetadataBlocked = 13,
    /// Destination matched an explicit `deny_rules` entry.
    ExplicitDeny = 14,
    /// Destination is in link-local `169.254.0.0/16`.
    LinkLocalBlocked = 15,
    /// Destination is in loopback `127.0.0.0/8`.
    LoopbackBlocked = 16,
    /// Destination is in RFC 1918 or CGNAT (`100.64.0.0/10`).
    PrivateRfc1918Blocked = 17,
    /// Destination is in multicast `224.0.0.0/4`.
    MulticastBlocked = 18,
    /// Destination is limited broadcast `255.255.255.255`.
    BroadcastBlocked = 19,
    /// Catch-all for reserved prefixes, default-deny, protocol/port deny, NAT full,
    /// or unmatched inbound flow.
    PolicyOrFlowRejected = 20,
    /// IPv4 header checksum or completed L4 checksum verification failed.
    InvalidChecksum = 21,
}

impl DropReason {
    /// Returns the index into [`ForwarderStats::drops_by_reason`].
    pub const fn as_index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for DropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::UnknownAgent => "unregistered agent",
            Self::PacketTooLarge => "packet exceeds maximum L3 size",
            Self::TruncatedPacket => "truncated IPv4 or L4 header",
            Self::NotIpv4 => "packet is not IPv4",
            Self::MalformedHeader => "malformed IPv4 or L4 header",
            Self::Ipv4OptionsUnsupported => "IPv4 options are not permitted",
            Self::LengthMismatch => "IPv4 total_length does not match slice length",
            Self::FragmentedPacket => "fragmented IPv4 packet rejected",
            Self::TtlExpired => "IPv4 TTL expired",
            Self::InvalidVirtioHeader => "invalid virtio_net_hdr flags or offsets",
            Self::UnsupportedProtocol => "unsupported L4 protocol or ICMP type",
            Self::SpoofedSourceIp => "spoofed guest source IP",
            Self::CrossAgentDestination => "cross-agent or guest-subnet destination blocked",
            Self::MetadataBlocked => "cloud metadata endpoint 169.254.169.254 blocked",
            Self::ExplicitDeny => "blocked by explicit deny rule",
            Self::LinkLocalBlocked => "link-local 169.254.0.0/16 blocked",
            Self::LoopbackBlocked => "loopback 127.0.0.0/8 blocked",
            Self::PrivateRfc1918Blocked => "private RFC 1918 / CGNAT range blocked",
            Self::MulticastBlocked => "multicast 224.0.0.0/4 blocked",
            Self::BroadcastBlocked => "broadcast 255.255.255.255 blocked",
            Self::PolicyOrFlowRejected => "dropped by default-deny, quota, NAT, or flow lookup",
            Self::InvalidChecksum => "invalid IPv4 header or L4 checksum",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for DropReason {}

/// Additional fine-grained classification surfaced alongside [`DropReason::PolicyOrFlowRejected`]
/// for caller diagnostics and unit assertions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RejectDetail {
    /// Destination matched a reserved range (`0.0.0.0/8`, `240.0.0.0/4`, etc.).
    ReservedDestination,
    /// Destination did not match any `allow_rules` while `default_allow_public == false`.
    DefaultDeny,
    /// L4 protocol not permitted by `allowed_protocols`.
    ProtocolDenied,
    /// Destination port not permitted by `allowed_dst_ports`.
    PortDenied,
    /// Global NAPT table or per-agent quota is full even after idle eviction.
    NatTableFull,
    /// No active NAPT flow or static binding matched the inbound packet.
    NoMatchingFlow,
    /// Inbound packet had a spoofed or disallowed source IP.
    SpoofedInboundSource,
}

/// Configuration errors returned by [`L3Forwarder`] and [`ArpCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwarderError {
    /// Invalid forwarder or ARP configuration parameter.
    InvalidConfig(&'static str),
    /// Cache capacity exhausted (e.g., ARP cache full of static entries).
    CacheFull(&'static str),
    /// Attempted to register a static external IP already bound to another agent.
    DuplicateExternalIp {
        /// Conflicting external IPv4 address.
        ip: [u8; 4],
        /// Existing owner.
        existing: AgentId,
        /// Rejected new agent.
        requested: AgentId,
    },
    /// Attempted to bind an agent in the wrong forwarding mode.
    ModeMismatch(&'static str),
    /// Attempted to decode a malformed or truncated ARP frame.
    MalformedArp(&'static str),
}

impl fmt::Display for ForwarderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid forwarder config: {msg}"),
            Self::CacheFull(msg) => write!(f, "forwarder cache full: {msg}"),
            Self::DuplicateExternalIp {
                ip,
                existing,
                requested,
            } => write!(
                f,
                "external IP {}.{}.{}.{} already bound to {:?}, cannot assign to {:?}",
                ip[0], ip[1], ip[2], ip[3], existing, requested
            ),
            Self::ModeMismatch(msg) => write!(f, "forwarding mode mismatch: {msg}"),
            Self::MalformedArp(msg) => write!(f, "malformed ARP frame: {msg}"),
        }
    }
}

impl core::error::Error for ForwarderError {}

/// Address-translation mode for Partition 0's L3 forwarder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingMode {
    /// Shared upstream IPv4 address with bounded per-flow port / ICMP-ID NAT.
    Napt {
        /// Upstream host/NIC IPv4 address owned by Partition 0.
        external_ip: [u8; 4],
        /// Inclusive start of the ephemeral translated port pool (`>= 1`).
        port_range_start: u16,
        /// Inclusive end of the ephemeral translated port pool (`>= start`).
        port_range_end: u16,
    },
    /// One unique upstream IPv4 address per registered agent (no port rewrite).
    StaticIp,
}

/// Configuration parameters for [`L3Forwarder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwarderConfig {
    /// Translation mode (NAPT or static IP-per-agent).
    pub mode: ForwardingMode,
    /// Global maximum number of live NAPT flow entries.
    pub max_nat_entries: usize,
    /// Per-agent maximum number of live NAPT flow entries.
    pub max_nat_entries_per_agent: usize,
    /// Idle timeout for established TCP NAPT entries (and upper cap) in nanoseconds.
    pub nat_idle_timeout_ns: u64,
    /// Idle timeout for UDP NAPT entries in nanoseconds (capped by `nat_idle_timeout_ns`).
    pub nat_udp_idle_timeout_ns: u64,
    /// Idle timeout for ICMP Echo NAPT entries in nanoseconds (capped by `nat_idle_timeout_ns`).
    pub nat_icmp_idle_timeout_ns: u64,
    /// Fast-teardown timeout after observing TCP `FIN` in both directions (ns).
    pub nat_tcp_closed_timeout_ns: u64,
    /// Moderate teardown timeout after observing TCP `RST` (ns).
    pub nat_tcp_rst_timeout_ns: u64,
}

impl ForwarderConfig {
    /// Creates a NAPT configuration with default table bounds and timeouts.
    pub const fn napt(external_ip: [u8; 4]) -> Self {
        Self {
            mode: ForwardingMode::Napt {
                external_ip,
                port_range_start: DEFAULT_PORT_RANGE_START,
                port_range_end: DEFAULT_PORT_RANGE_END,
            },
            max_nat_entries: DEFAULT_MAX_NAT_ENTRIES,
            max_nat_entries_per_agent: DEFAULT_MAX_NAT_ENTRIES_PER_AGENT,
            nat_idle_timeout_ns: DEFAULT_NAT_IDLE_TIMEOUT_NS,
            nat_udp_idle_timeout_ns: DEFAULT_NAT_UDP_IDLE_TIMEOUT_NS,
            nat_icmp_idle_timeout_ns: DEFAULT_NAT_ICMP_IDLE_TIMEOUT_NS,
            nat_tcp_closed_timeout_ns: DEFAULT_NAT_TCP_CLOSED_TIMEOUT_NS,
            nat_tcp_rst_timeout_ns: DEFAULT_NAT_TCP_RST_TIMEOUT_NS,
        }
    }

    /// Creates a static IP-per-agent configuration.
    pub const fn static_ip() -> Self {
        Self {
            mode: ForwardingMode::StaticIp,
            max_nat_entries: 0,
            max_nat_entries_per_agent: 0,
            nat_idle_timeout_ns: 0,
            nat_udp_idle_timeout_ns: 0,
            nat_icmp_idle_timeout_ns: 0,
            nat_tcp_closed_timeout_ns: 0,
            nat_tcp_rst_timeout_ns: 0,
        }
    }

    /// Validates configuration invariants.
    pub const fn validate(&self) -> Result<(), ForwarderError> {
        match self.mode {
            ForwardingMode::Napt {
                external_ip,
                port_range_start,
                port_range_end,
            } => {
                if is_invalid_external_ip(external_ip) {
                    return Err(ForwarderError::InvalidConfig(
                        "NAPT external_ip must be a valid non-reserved unicast IPv4",
                    ));
                }
                if port_range_start == 0 || port_range_start > port_range_end {
                    return Err(ForwarderError::InvalidConfig(
                        "NAPT port range must satisfy 1 <= start <= end",
                    ));
                }
                if self.max_nat_entries == 0 || self.max_nat_entries_per_agent == 0 {
                    return Err(ForwarderError::InvalidConfig(
                        "NAPT table capacities must be nonzero",
                    ));
                }
                if self.max_nat_entries_per_agent > self.max_nat_entries {
                    return Err(ForwarderError::InvalidConfig(
                        "max_nat_entries_per_agent cannot exceed max_nat_entries",
                    ));
                }
                if self.nat_idle_timeout_ns == 0
                    || self.nat_udp_idle_timeout_ns == 0
                    || self.nat_icmp_idle_timeout_ns == 0
                    || self.nat_tcp_closed_timeout_ns == 0
                    || self.nat_tcp_rst_timeout_ns == 0
                {
                    return Err(ForwarderError::InvalidConfig(
                        "NAPT idle and teardown timeouts must be nonzero",
                    ));
                }
            }
            ForwardingMode::StaticIp => {}
        }
        Ok(())
    }
}

/// Cumulative counters tracked by [`L3Forwarder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwarderStats {
    /// Outbound packets accepted and translated.
    pub tx_forwarded: u64,
    /// Outbound packets dropped.
    pub tx_dropped: u64,
    /// Inbound packets accepted, reverse-translated, and routed to an agent.
    pub rx_delivered: u64,
    /// Inbound packets dropped.
    pub rx_dropped: u64,
    /// New NAPT flow entries created.
    pub nat_created: u64,
    /// Expired NAPT flow entries evicted.
    pub nat_evicted_idle: u64,
    /// NAPT flow entries evicted from the heaviest agent to preserve fairness.
    pub nat_evicted_fairness: u64,
    /// Outbound packets rejected due to NAT table or per-agent quota saturation.
    pub nat_table_full: u64,
    /// Packets dropped specifically because of cloud metadata (`169.254.169.254`
    /// or Azure WireServer `168.63.129.16`).
    pub metadata_blocked: u64,
    /// Packets dropped specifically because of cross-agent/guest-subnet targeting.
    pub cross_agent_blocked: u64,
    /// Packets dropped specifically because of default-deny policy.
    pub default_denied: u64,
    /// Packets dropped specifically because of protocol/port policy restrictions.
    pub proto_port_denied: u64,
    /// Packets dropped specifically because no inbound flow/binding matched.
    pub no_matching_flow: u64,
    /// Inbound packets dropped because their source IP was spoofed or non-routable.
    pub spoofed_inbound_blocked: u64,
    /// Drop counters indexed by [`DropReason::as_index`].
    pub drops_by_reason: [u64; DROP_REASON_COUNT],
}

impl Default for ForwarderStats {
    fn default() -> Self {
        Self {
            tx_forwarded: 0,
            tx_dropped: 0,
            rx_delivered: 0,
            rx_dropped: 0,
            nat_created: 0,
            nat_evicted_idle: 0,
            nat_evicted_fairness: 0,
            nat_table_full: 0,
            metadata_blocked: 0,
            cross_agent_blocked: 0,
            default_denied: 0,
            proto_port_denied: 0,
            no_matching_flow: 0,
            spoofed_inbound_blocked: 0,
            drops_by_reason: [0; DROP_REASON_COUNT],
        }
    }
}

/// Outbound flow lookup key inside the NAPT table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NatKey {
    /// Owning agent partition.
    pub agent_id: AgentId,
    /// L4 protocol (TCP, UDP, or ICMP Echo).
    pub proto: L4Proto,
    /// Guest internal source port or ICMP Echo identifier.
    pub guest_port: u16,
    /// Remote destination IPv4 address.
    pub remote_ip: [u8; 4],
    /// Remote destination port (`0` for ICMP Echo).
    pub remote_port: u16,
}

/// Inbound reverse-translation lookup key (`(proto, external_port)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ReverseNatKey {
    proto: L4Proto,
    external_port: u16,
}

/// Active NAPT translation entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatEntry {
    /// Owning agent partition.
    pub agent_id: AgentId,
    /// L4 protocol.
    pub proto: L4Proto,
    /// Guest internal source port or ICMP Echo identifier.
    pub guest_port: u16,
    /// Translated upstream source port or ICMP Echo identifier.
    pub external_port: u16,
    /// Pinned remote IPv4 address (inbound anti-spoofing check).
    pub remote_ip: [u8; 4],
    /// Pinned remote L4 port (`0` for ICMP Echo).
    pub remote_port: u16,
    /// Monotonic timestamp (ns) of the last outbound packet matched by this flow.
    pub last_seen_ns: u64,
    /// Explicit monotonic expiration deadline (ns) computed from the active
    /// protocol/TCP-teardown state.
    pub expiry_ns: u64,
    /// Whether an outbound TCP `FIN` has been observed on this flow.
    pub fin_out: bool,
    /// Whether an inbound TCP `FIN` has been observed on this flow (window-checked).
    pub fin_in: bool,
    /// Whether an outbound TCP `RST` has been observed on this flow.
    pub rst_out: bool,
    /// Whether a sequence-validated inbound TCP `RST` has been observed on this
    /// flow (cleared on any subsequent non-`RST` outbound segment).
    pub rst_in: bool,
    /// Last outbound TCP `ACK` number (`rcv_nxt`) used for RFC 5961 inbound
    /// `RST`/`FIN` validation.
    pub last_out_ack: Option<u32>,
    /// True when a TCP entry was created by a non-`SYN` outbound segment (uses
    /// the short closing timeout until an outbound `SYN` or pinned inbound reply).
    pub unconfirmed_non_syn: bool,
}

/// Outcome of processing an outbound guest L3 packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundOutcome {
    /// Packet passed validation/egress policy and was translated in place.
    Forward {
        /// Rewritten `virtio_net_hdr` (with `NEEDS_CSUM` preserved if set).
        hdr: VirtioNetHdr,
        /// Translated L3 IPv4 packet ready for upstream Ethernet framing.
        l3_payload: Vec<u8>,
        /// Translated upstream source IPv4 address.
        src_ip: [u8; 4],
        /// Destination IPv4 address.
        dst_ip: [u8; 4],
    },
    /// Packet was dropped deterministically.
    Dropped {
        /// Primary drop reason.
        reason: DropReason,
        /// Optional finer classification when `reason == DropReason::PolicyOrFlowRejected`.
        detail: Option<RejectDetail>,
    },
}

/// Outcome of processing an outbound guest L3 packet with ARP next-hop resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundArpOutcome {
    /// Ready to call `UpstreamNetDriver::submit_tx_frame_with_macs`.
    Send {
        /// Source MAC (Partition 0 upstream interface).
        eth_src: [u8; ETH_ADDR_LEN],
        /// Resolved gateway destination MAC.
        eth_dst: [u8; ETH_ADDR_LEN],
        /// Rewritten `virtio_net_hdr`.
        hdr: VirtioNetHdr,
        /// Translated L3 IPv4 packet.
        l3_payload: Vec<u8>,
    },
    /// Gateway MAC was missing/expired; frame was queued and caller should emit
    /// `request_frame` on the upstream interface if `Some`.
    AwaitingArp {
        /// ARP request Ethernet frame to emit (rate-limited).
        request_frame: Option<[u8; ARP_FRAME_LEN]>,
        /// Whether the frame was accepted into the bounded pending queue.
        queued: bool,
    },
    /// Packet was dropped before upstream transmission.
    Dropped {
        /// Primary drop reason.
        reason: DropReason,
        /// Optional finer classification.
        detail: Option<RejectDetail>,
    },
}

/// Outcome of processing an inbound upstream L3 packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundOutcome {
    /// Packet matched an active flow or static binding and is ready for `agent_id`.
    Deliver {
        /// Target agent partition.
        agent_id: AgentId,
        /// Rewritten `virtio_net_hdr` (with `NEEDS_CSUM` preserved if set).
        hdr: VirtioNetHdr,
        /// Reverse-translated L3 IPv4 packet with `dst_ip == 10.0.2.2`.
        l3_payload: Vec<u8>,
    },
    /// Packet was dropped deterministically.
    Dropped {
        /// Primary drop reason.
        reason: DropReason,
        /// Optional finer classification.
        detail: Option<RejectDetail>,
    },
}

/// Decoded RFC 826 ARP packet for Ethernet/IPv4 (28 bytes on wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    /// Operation (`ARP_OP_REQUEST = 1` or `ARP_OP_REPLY = 2`).
    pub op: u16,
    /// Sender hardware (MAC) address.
    pub sha: [u8; ETH_ADDR_LEN],
    /// Sender protocol (IPv4) address.
    pub spa: [u8; 4],
    /// Target hardware (MAC) address.
    pub tha: [u8; ETH_ADDR_LEN],
    /// Target protocol (IPv4) address.
    pub tpa: [u8; 4],
}

impl ArpPacket {
    /// Encodes this ARP packet into its 28-byte wire format.
    pub const fn encode(self) -> [u8; ARP_PKT_LEN] {
        let htype = ARP_HTYPE_ETHERNET.to_be_bytes();
        let ptype = ARP_PTYPE_IPV4.to_be_bytes();
        let op = self.op.to_be_bytes();
        [
            htype[0],
            htype[1],
            ptype[0],
            ptype[1],
            ARP_HLEN_ETHERNET,
            ARP_PLEN_IPV4,
            op[0],
            op[1],
            self.sha[0],
            self.sha[1],
            self.sha[2],
            self.sha[3],
            self.sha[4],
            self.sha[5],
            self.spa[0],
            self.spa[1],
            self.spa[2],
            self.spa[3],
            self.tha[0],
            self.tha[1],
            self.tha[2],
            self.tha[3],
            self.tha[4],
            self.tha[5],
            self.tpa[0],
            self.tpa[1],
            self.tpa[2],
            self.tpa[3],
        ]
    }

    /// Decodes and validates a 28-byte Ethernet/IPv4 ARP packet.
    pub fn decode(raw: &[u8]) -> Result<Self, ForwarderError> {
        if raw.len() < ARP_PKT_LEN {
            return Err(ForwarderError::MalformedArp("ARP packet shorter than 28 B"));
        }
        let htype = u16::from_be_bytes([raw[0], raw[1]]);
        let ptype = u16::from_be_bytes([raw[2], raw[3]]);
        let hlen = raw[4];
        let plen = raw[5];
        let op = u16::from_be_bytes([raw[6], raw[7]]);
        if htype != ARP_HTYPE_ETHERNET || ptype != ARP_PTYPE_IPV4 {
            return Err(ForwarderError::MalformedArp(
                "unsupported ARP hardware/protocol type",
            ));
        }
        if hlen != ARP_HLEN_ETHERNET || plen != ARP_PLEN_IPV4 {
            return Err(ForwarderError::MalformedArp(
                "unsupported ARP address lengths",
            ));
        }
        if op != ARP_OP_REQUEST && op != ARP_OP_REPLY {
            return Err(ForwarderError::MalformedArp("unsupported ARP opcode"));
        }
        Ok(Self {
            op,
            sha: [raw[8], raw[9], raw[10], raw[11], raw[12], raw[13]],
            spa: [raw[14], raw[15], raw[16], raw[17]],
            tha: [raw[18], raw[19], raw[20], raw[21], raw[22], raw[23]],
            tpa: [raw[24], raw[25], raw[26], raw[27]],
        })
    }
}

/// Builds a 42-byte Ethernet II ARP Request frame for `target_ip`.
pub const fn build_arp_request_frame(
    src_mac: [u8; ETH_ADDR_LEN],
    src_ip: [u8; 4],
    target_ip: [u8; 4],
) -> [u8; ARP_FRAME_LEN] {
    let eth = EthernetHdr::new(BROADCAST_MAC, src_mac, ETH_TYPE_ARP).encode();
    let arp = ArpPacket {
        op: ARP_OP_REQUEST,
        sha: src_mac,
        spa: src_ip,
        tha: [0; ETH_ADDR_LEN],
        tpa: target_ip,
    }
    .encode();
    concat_eth_arp(eth, arp)
}

/// Builds a 42-byte Ethernet II unicast ARP Reply frame.
pub const fn build_arp_reply_frame(
    src_mac: [u8; ETH_ADDR_LEN],
    src_ip: [u8; 4],
    target_mac: [u8; ETH_ADDR_LEN],
    target_ip: [u8; 4],
) -> [u8; ARP_FRAME_LEN] {
    let eth = EthernetHdr::new(target_mac, src_mac, ETH_TYPE_ARP).encode();
    let arp = ArpPacket {
        op: ARP_OP_REPLY,
        sha: src_mac,
        spa: src_ip,
        tha: target_mac,
        tpa: target_ip,
    }
    .encode();
    concat_eth_arp(eth, arp)
}

const fn concat_eth_arp(eth: [u8; ETH_HDR_LEN], arp: [u8; ARP_PKT_LEN]) -> [u8; ARP_FRAME_LEN] {
    let mut out = [0u8; ARP_FRAME_LEN];
    let mut i = 0;
    while i < ETH_HDR_LEN {
        out[i] = eth[i];
        i += 1;
    }
    let mut j = 0;
    while j < ARP_PKT_LEN {
        out[ETH_HDR_LEN + j] = arp[j];
        j += 1;
    }
    out
}

#[inline]
const fn is_valid_unicast_mac(mac: [u8; ETH_ADDR_LEN]) -> bool {
    let all_zero =
        mac[0] == 0 && mac[1] == 0 && mac[2] == 0 && mac[3] == 0 && mac[4] == 0 && mac[5] == 0;
    !all_zero && (mac[0] & 0x01) == 0
}

/// Configuration for [`ArpCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpConfig {
    /// Partition 0 upstream IPv4 address used as ARP SPA/TPA.
    pub local_ip: [u8; 4],
    /// Partition 0 upstream Ethernet MAC address.
    pub local_mac: [u8; ETH_ADDR_LEN],
    /// Expected upstream next-hop gateway IPv4 address.
    pub gateway_ip: [u8; 4],
    /// Maximum number of entries cached simultaneously.
    pub max_entries: usize,
    /// Dynamic entry TTL in nanoseconds.
    pub entry_ttl_ns: u64,
    /// Minimum spacing between ARP request retransmissions in nanoseconds.
    pub retry_interval_ns: u64,
    /// Maximum number of frames buffered globally while awaiting ARP resolution.
    pub max_pending_frames: usize,
    /// Maximum number of frames buffered per agent while awaiting ARP resolution.
    pub max_pending_per_agent: usize,
    /// Maximum age of a queued pending ARP frame in nanoseconds.
    pub pending_ttl_ns: u64,
    /// Age threshold (ns) at which a cached dynamic gateway entry triggers a
    /// proactive non-blocking ARP refresh (defaults to 75% of `entry_ttl_ns`).
    pub refresh_after_ns: u64,
}

impl ArpConfig {
    /// Creates an [`ArpConfig`] with default cache size, TTL, and retry timers.
    pub const fn new(
        local_ip: [u8; 4],
        local_mac: [u8; ETH_ADDR_LEN],
        gateway_ip: [u8; 4],
    ) -> Self {
        Self {
            local_ip,
            local_mac,
            gateway_ip,
            max_entries: DEFAULT_MAX_ARP_ENTRIES,
            entry_ttl_ns: DEFAULT_ARP_TTL_NS,
            retry_interval_ns: DEFAULT_ARP_RETRY_INTERVAL_NS,
            max_pending_frames: DEFAULT_MAX_PENDING_ARP_FRAMES,
            max_pending_per_agent: DEFAULT_MAX_PENDING_PER_AGENT,
            pending_ttl_ns: DEFAULT_PENDING_ARP_TTL_NS,
            refresh_after_ns: (DEFAULT_ARP_TTL_NS / 4) * 3,
        }
    }

    /// Validates ARP configuration invariants.
    pub const fn validate(&self) -> Result<(), ForwarderError> {
        if !is_valid_unicast_mac(self.local_mac) {
            return Err(ForwarderError::InvalidConfig(
                "ARP local_mac must be a valid unicast MAC",
            ));
        }
        if is_invalid_external_ip(self.local_ip) || is_invalid_external_ip(self.gateway_ip) {
            return Err(ForwarderError::InvalidConfig(
                "ARP local_ip and gateway_ip must be valid unicast IPv4 addresses",
            ));
        }
        if self.max_entries == 0 {
            return Err(ForwarderError::InvalidConfig(
                "ARP max_entries must be nonzero",
            ));
        }
        Ok(())
    }
}

/// Cached neighbor MAC entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpCacheEntry {
    /// Resolved Ethernet MAC address.
    pub mac: [u8; ETH_ADDR_LEN],
    /// Monotonic installation timestamp in nanoseconds.
    pub installed_ns: u64,
    /// If `true`, entry never expires via TTL aging.
    pub is_static: bool,
}

/// Queued outbound L3 packet awaiting upstream gateway ARP resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingArpFrame {
    /// Owning agent partition (used for per-agent quota and unregister purge).
    pub agent_id: AgentId,
    /// Monotonic enqueue timestamp in nanoseconds (used for pending TTL expiry).
    pub enqueued_ns: u64,
    /// Next-hop IPv4 address being resolved.
    pub next_hop_ip: [u8; 4],
    /// Translated Hop 1 `virtio_net_hdr`.
    pub hdr: VirtioNetHdr,
    /// Translated L3 IPv4 packet bytes.
    pub l3_payload: Vec<u8>,
}

/// Reason an inbound ARP frame was rejected by anti-spoofing validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArpDropReason {
    /// Frame shorter than 42 bytes or invalid ARP header fields.
    MalformedFrame,
    /// Ethernet EtherType was not `0x0806`.
    WrongEtherType,
    /// Ethernet destination was not our unicast MAC on an ARP reply.
    WrongEthernetDst,
    /// Sender MAC was zero, broadcast, multicast, or mismatched `eth.src`.
    InvalidSenderMac,
    /// ARP `tpa`/`tha` did not match our local IP/MAC.
    TargetMismatch,
    /// ARP `spa` did not match the expected gateway IP.
    UnexpectedSenderIp,
    /// ARP reply arrived while no request was pending for the gateway.
    UnsolicitedReply,
}

/// Cumulative counters tracked by [`ArpCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArpStats {
    /// Cache lookups served from an unexpired entry.
    pub hits: u64,
    /// Cache lookups that missed or found an expired entry.
    pub misses: u64,
    /// ARP request frames generated (including proactive refreshes).
    pub requests_sent: u64,
    /// Proactive gateway ARP refresh requests generated before TTL expiry.
    pub refresh_requests_sent: u64,
    /// Validated ARP replies installed.
    pub replies_accepted: u64,
    /// Pending frames drained after a reply resolved their next hop.
    pub pending_drained: u64,
    /// Pending frames dropped because the global or per-agent pending queue was full.
    pub pending_dropped: u64,
    /// Pending frames discarded after exceeding `pending_ttl_ns`.
    pub pending_expired: u64,
    /// Pending frames purged when their owning agent was unregistered.
    pub pending_purged: u64,
    /// Malformed or spoofed ARP frames rejected.
    pub dropped: u64,
    /// Expired dynamic entries evicted.
    pub expired: u64,
}

/// Result of resolving a next-hop IPv4 address in [`ArpCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArpResolveOutcome {
    /// Valid, unexpired MAC address found in cache.
    Hit([u8; ETH_ADDR_LEN]),
    /// Cache miss (or expired entry); caller should transmit `request_frame` if `Some`.
    Miss {
        /// Rate-limited ARP request frame to send upstream.
        request_frame: Option<[u8; ARP_FRAME_LEN]>,
        /// Whether the supplied pending frame was queued.
        queued: bool,
    },
}

/// Result of feeding an inbound Ethernet ARP frame into [`ArpCache::handle_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArpProcessOutcome {
    /// Accepted ARP reply installed `mac` and drained queued frames.
    Resolved {
        /// Resolved next-hop IPv4 address.
        ip: [u8; 4],
        /// Validated next-hop MAC address.
        mac: [u8; ETH_ADDR_LEN],
        /// Pending frames ready to send to `mac`.
        drained: Vec<PendingArpFrame>,
    },
    /// Valid ARP request targeting `local_ip`; caller should transmit reply frame.
    ReplyFrame([u8; ARP_FRAME_LEN]),
    /// ARP frame rejected by framing or anti-spoofing checks.
    Dropped(ArpDropReason),
}

/// Bounded RFC 826 ARP neighbor cache with strict anti-spoofing validation,
/// per-agent pending queue quotas, TTL expiry, and proactive refresh.
#[derive(Debug)]
pub struct ArpCache {
    config: ArpConfig,
    entries: BTreeMap<[u8; 4], ArpCacheEntry>,
    pending: VecDeque<PendingArpFrame>,
    awaiting_gateway_reply: bool,
    last_request_ns: Option<u64>,
    stats: ArpStats,
}

impl ArpCache {
    /// Creates a new validated [`ArpCache`].
    pub fn new(config: ArpConfig) -> Result<Self, ForwarderError> {
        config.validate()?;
        Ok(Self {
            config,
            entries: BTreeMap::new(),
            pending: VecDeque::new(),
            awaiting_gateway_reply: false,
            last_request_ns: None,
            stats: ArpStats::default(),
        })
    }

    /// Returns the ARP configuration.
    pub const fn config(&self) -> &ArpConfig {
        &self.config
    }

    /// Returns cumulative ARP counters.
    pub const fn stats(&self) -> ArpStats {
        self.stats
    }

    /// Returns the number of cached neighbor entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no neighbor entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of frames awaiting ARP resolution.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Inserts a permanent static neighbor entry (bypasses TTL aging).
    pub fn insert_static(
        &mut self,
        ip: [u8; 4],
        mac: [u8; ETH_ADDR_LEN],
        now_ns: u64,
    ) -> Result<(), ForwarderError> {
        if !is_valid_unicast_mac(mac) {
            return Err(ForwarderError::InvalidConfig(
                "static ARP mac must be a valid unicast MAC",
            ));
        }
        if is_invalid_external_ip(ip) {
            return Err(ForwarderError::InvalidConfig(
                "static ARP ip must be a valid unicast IPv4",
            ));
        }
        if !self.entries.contains_key(&ip) && self.entries.len() >= self.config.max_entries {
            self.evict_oldest_dynamic();
        }
        if !self.entries.contains_key(&ip) && self.entries.len() >= self.config.max_entries {
            return Err(ForwarderError::CacheFull("ARP cache full"));
        }
        self.entries.insert(
            ip,
            ArpCacheEntry {
                mac,
                installed_ns: now_ns,
                is_static: true,
            },
        );
        if ip == self.config.gateway_ip {
            self.awaiting_gateway_reply = false;
            self.last_request_ns = None;
        }
        Ok(())
    }

    /// Removes all expired dynamic cache entries relative to `now_ns`.
    pub fn expire(&mut self, now_ns: u64) -> usize {
        let ttl = self.config.entry_ttl_ns;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.is_static || now_ns.saturating_sub(entry.installed_ns) < ttl);
        let removed = before - self.entries.len();
        self.stats.expired = self.stats.expired.saturating_add(removed as u64);
        removed
    }

    /// Removes all queued pending ARP frames older than `pending_ttl_ns`.
    pub fn expire_pending(&mut self, now_ns: u64) -> usize {
        let ttl = self.config.pending_ttl_ns;
        let before = self.pending.len();
        self.pending
            .retain(|item| now_ns.saturating_sub(item.enqueued_ns) < ttl);
        let removed = before - self.pending.len();
        self.stats.pending_expired = self.stats.pending_expired.saturating_add(removed as u64);
        removed
    }

    /// Drops all queued pending ARP frames owned by `agent_id`.
    pub fn purge_agent(&mut self, agent_id: AgentId) -> usize {
        let before = self.pending.len();
        self.pending.retain(|item| item.agent_id != agent_id);
        let removed = before - self.pending.len();
        self.stats.pending_purged = self.stats.pending_purged.saturating_add(removed as u64);
        removed
    }

    /// Looks up an unexpired MAC address for `ip`.
    pub fn lookup(&mut self, ip: [u8; 4], now_ns: u64) -> Option<[u8; ETH_ADDR_LEN]> {
        self.expire(now_ns);
        self.entries.get(&ip).map(|e| e.mac)
    }

    /// Checks whether a cached dynamic gateway entry is approaching expiry
    /// (`age >= refresh_after_ns`) and emits a rate-limited ARP refresh request
    /// before the entry ages out and causes packet stalls.
    pub fn poll_refresh_request(&mut self, now_ns: u64) -> Option<[u8; ARP_FRAME_LEN]> {
        self.expire(now_ns);
        let entry = self.entries.get(&self.config.gateway_ip)?;
        if entry.is_static {
            return None;
        }
        let refresh_after = self.config.refresh_after_ns.min(self.config.entry_ttl_ns);
        if now_ns.saturating_sub(entry.installed_ns) < refresh_after {
            return None;
        }
        let req = self.maybe_emit_request(now_ns)?;
        self.stats.refresh_requests_sent = self.stats.refresh_requests_sent.saturating_add(1);
        Some(req)
    }

    fn lookup_gateway_hit(&mut self, now_ns: u64) -> Option<[u8; ETH_ADDR_LEN]> {
        self.expire(now_ns);
        self.expire_pending(now_ns);
        let mac = self.entries.get(&self.config.gateway_ip).map(|e| e.mac)?;
        self.stats.hits = self.stats.hits.saturating_add(1);
        Some(mac)
    }

    fn can_queue_for_agent(&mut self, agent_id: AgentId, now_ns: u64) -> bool {
        self.expire_pending(now_ns);
        if self.pending.len() >= self.config.max_pending_frames {
            return false;
        }
        let agent_queued = self
            .pending
            .iter()
            .filter(|item| item.agent_id == agent_id)
            .count();
        agent_queued < self.config.max_pending_per_agent
    }

    fn maybe_emit_request(&mut self, now_ns: u64) -> Option<[u8; ARP_FRAME_LEN]> {
        let should_send = match self.last_request_ns {
            None => true,
            Some(prev) => now_ns.saturating_sub(prev) >= self.config.retry_interval_ns,
        };
        if should_send {
            self.awaiting_gateway_reply = true;
            self.last_request_ns = Some(now_ns);
            self.stats.requests_sent = self.stats.requests_sent.saturating_add(1);
            Some(build_arp_request_frame(
                self.config.local_mac,
                self.config.local_ip,
                self.config.gateway_ip,
            ))
        } else {
            None
        }
    }

    fn drop_pending_and_maybe_request(&mut self, now_ns: u64) -> Option<[u8; ARP_FRAME_LEN]> {
        self.stats.misses = self.stats.misses.saturating_add(1);
        self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
        self.maybe_emit_request(now_ns)
    }

    fn enqueue_and_maybe_request(
        &mut self,
        agent_id: AgentId,
        now_ns: u64,
        hdr: VirtioNetHdr,
        l3_payload: Vec<u8>,
    ) -> (Option<[u8; ARP_FRAME_LEN]>, bool) {
        self.stats.misses = self.stats.misses.saturating_add(1);
        let queued = if self.can_queue_for_agent(agent_id, now_ns) {
            self.pending.push_back(PendingArpFrame {
                agent_id,
                enqueued_ns: now_ns,
                next_hop_ip: self.config.gateway_ip,
                hdr,
                l3_payload,
            });
            true
        } else {
            self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
            false
        };
        (self.maybe_emit_request(now_ns), queued)
    }

    /// Resolves the configured upstream gateway MAC address. On miss, emits a
    /// rate-limited ARP request frame and optionally queues `pending_frame`
    /// under `AgentId(0)`. Prefer [`Self::resolve_gateway_for_agent`] in
    /// multi-tenant paths.
    pub fn resolve_gateway(
        &mut self,
        now_ns: u64,
        pending_frame: Option<(VirtioNetHdr, Vec<u8>)>,
    ) -> ArpResolveOutcome {
        self.resolve_gateway_for_agent(AgentId(0), now_ns, pending_frame)
    }

    /// Multi-tenant gateway resolution enforcing per-agent pending queue
    /// sub-quotas and pending frame TTL expiry.
    pub fn resolve_gateway_for_agent(
        &mut self,
        agent_id: AgentId,
        now_ns: u64,
        pending_frame: Option<(VirtioNetHdr, Vec<u8>)>,
    ) -> ArpResolveOutcome {
        if let Some(mac) = self.lookup_gateway_hit(now_ns) {
            return ArpResolveOutcome::Hit(mac);
        }

        let (request_frame, queued) = match pending_frame {
            Some((hdr, l3_payload)) => {
                self.enqueue_and_maybe_request(agent_id, now_ns, hdr, l3_payload)
            }
            None => {
                self.stats.misses = self.stats.misses.saturating_add(1);
                (self.maybe_emit_request(now_ns), false)
            }
        };

        ArpResolveOutcome::Miss {
            request_frame,
            queued,
        }
    }

    /// Processes an inbound Ethernet frame carrying ARP (accepts trailing Ethernet
    /// padding beyond 42 bytes) with strict anti-spoofing checks.
    pub fn handle_frame(&mut self, raw_eth_frame: &[u8], now_ns: u64) -> ArpProcessOutcome {
        if raw_eth_frame.len() < ARP_FRAME_LEN {
            return self.record_drop(ArpDropReason::MalformedFrame);
        }
        let eth = match EthernetHdr::decode(&raw_eth_frame[..ETH_HDR_LEN]) {
            Ok(eth) => eth,
            Err(_) => return self.record_drop(ArpDropReason::MalformedFrame),
        };
        if eth.ethertype != ETH_TYPE_ARP {
            return self.record_drop(ArpDropReason::WrongEtherType);
        }
        let arp = match ArpPacket::decode(&raw_eth_frame[ETH_HDR_LEN..ARP_FRAME_LEN]) {
            Ok(pkt) => pkt,
            Err(_) => return self.record_drop(ArpDropReason::MalformedFrame),
        };

        // Sender MAC must be a valid unicast address matching the outer Ethernet src.
        if !is_valid_unicast_mac(arp.sha) || eth.src != arp.sha {
            return self.record_drop(ArpDropReason::InvalidSenderMac);
        }
        if arp.spa != self.config.gateway_ip {
            return self.record_drop(ArpDropReason::UnexpectedSenderIp);
        }

        match arp.op {
            ARP_OP_REPLY => {
                // Replies must be unicast to our exact MAC and target our local IP/MAC.
                if eth.dst != self.config.local_mac {
                    return self.record_drop(ArpDropReason::WrongEthernetDst);
                }
                if arp.tpa != self.config.local_ip || arp.tha != self.config.local_mac {
                    return self.record_drop(ArpDropReason::TargetMismatch);
                }
                if !self.awaiting_gateway_reply {
                    return self.record_drop(ArpDropReason::UnsolicitedReply);
                }

                self.expire(now_ns);
                self.expire_pending(now_ns);
                if !self.entries.contains_key(&arp.spa)
                    && self.entries.len() >= self.config.max_entries
                {
                    self.evict_oldest_dynamic();
                }
                if self.entries.contains_key(&arp.spa)
                    || self.entries.len() < self.config.max_entries
                {
                    self.entries.insert(
                        arp.spa,
                        ArpCacheEntry {
                            mac: arp.sha,
                            installed_ns: now_ns,
                            is_static: false,
                        },
                    );
                }
                self.awaiting_gateway_reply = false;
                self.last_request_ns = None;
                self.stats.replies_accepted = self.stats.replies_accepted.saturating_add(1);

                let drained = self.drain_pending_for(arp.spa);
                self.stats.pending_drained = self
                    .stats
                    .pending_drained
                    .saturating_add(drained.len() as u64);
                ArpProcessOutcome::Resolved {
                    ip: arp.spa,
                    mac: arp.sha,
                    drained,
                }
            }
            ARP_OP_REQUEST => {
                if arp.tpa != self.config.local_ip {
                    return self.record_drop(ArpDropReason::TargetMismatch);
                }
                if eth.dst != BROADCAST_MAC && eth.dst != self.config.local_mac {
                    return self.record_drop(ArpDropReason::WrongEthernetDst);
                }
                let reply = build_arp_reply_frame(
                    self.config.local_mac,
                    self.config.local_ip,
                    arp.sha,
                    arp.spa,
                );
                ArpProcessOutcome::ReplyFrame(reply)
            }
            _ => self.record_drop(ArpDropReason::MalformedFrame),
        }
    }

    /// Drains and returns all queued frames waiting on `ip`.
    pub fn drain_pending_for(&mut self, ip: [u8; 4]) -> Vec<PendingArpFrame> {
        let mut ready = Vec::new();
        let mut remaining = VecDeque::new();
        while let Some(item) = self.pending.pop_front() {
            if item.next_hop_ip == ip {
                ready.push(item);
            } else {
                remaining.push_back(item);
            }
        }
        self.pending = remaining;
        ready
    }

    fn record_drop(&mut self, reason: ArpDropReason) -> ArpProcessOutcome {
        self.stats.dropped = self.stats.dropped.saturating_add(1);
        ArpProcessOutcome::Dropped(reason)
    }

    fn evict_oldest_dynamic(&mut self) {
        let oldest = self
            .entries
            .iter()
            .filter(|(_, e)| !e.is_static)
            .min_by_key(|(_, e)| e.installed_ns)
            .map(|(ip, _)| *ip);
        if let Some(ip) = oldest {
            self.entries.remove(&ip);
        }
    }
}

/// Incrementally updates a completed (inverted) 16-bit Internet checksum for an
/// IPv4 address change (`old_ip -> new_ip`) using RFC 1624.
#[inline]
pub const fn rfc1624_update_ipv4_addr(old_csum: u16, old_ip: [u8; 4], new_ip: [u8; 4]) -> u16 {
    let old_hi = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_lo = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_hi = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_lo = u16::from_be_bytes([new_ip[2], new_ip[3]]);
    let c1 = rfc1624_update_u16(old_csum, old_hi, new_hi);
    rfc1624_update_u16(c1, old_lo, new_lo)
}

/// Incrementally updates an **uninverted** (positive) Virtio `NEEDS_CSUM` partial
/// IPv4 pseudo-header sum for an IPv4 address change (`old_ip -> new_ip`).
///
/// L4 port/ID rewrites are **inside** `l3[csum_start..]` and must **not** be
/// passed through this helper, or their delta would be double-counted when the
/// NIC or software completes the partial checksum.
#[inline]
pub const fn update_partial_csum_ipv4_addr(
    old_partial: u16,
    old_ip: [u8; 4],
    new_ip: [u8; 4],
) -> u16 {
    let old_hi = u16::from_be_bytes([old_ip[0], old_ip[1]]);
    let old_lo = u16::from_be_bytes([old_ip[2], old_ip[3]]);
    let new_hi = u16::from_be_bytes([new_ip[0], new_ip[1]]);
    let new_lo = u16::from_be_bytes([new_ip[2], new_ip[3]]);
    let mut sum = (old_partial as u32)
        + (!old_hi as u32)
        + (new_hi as u32)
        + (!old_lo as u32)
        + (new_lo as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

struct ParsedIpv4 {
    proto: L4Proto,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ttl: u8,
    src_port: u16,
    dst_port: u16,
    needs_csum: bool,
    tcp_flags: u8,
    tcp_seq: u32,
    tcp_ack: u32,
}

fn flow_timeout_for_cfg(
    cfg: &ForwarderConfig,
    proto: L4Proto,
    fin_out: bool,
    fin_in: bool,
    rst: bool,
    unconfirmed_non_syn: bool,
) -> u64 {
    let base = cfg.nat_idle_timeout_ns;
    match proto {
        L4Proto::Tcp => {
            if unconfirmed_non_syn || (fin_out && fin_in) {
                cfg.nat_tcp_closed_timeout_ns.min(base)
            } else if rst {
                cfg.nat_tcp_rst_timeout_ns.min(base)
            } else {
                // Established or half-closed (single FIN): keep full idle timeout.
                base
            }
        }
        L4Proto::Udp => cfg.nat_udp_idle_timeout_ns.min(base),
        L4Proto::Icmp => cfg.nat_icmp_idle_timeout_ns.min(base),
    }
}

#[derive(Clone, Debug)]
struct AgentState {
    policy: EgressPolicy,
    static_external_ip: Option<[u8; 4]>,
    nat_count: usize,
}

/// Multi-tenant Partition 0 L3 IPv4 forwarder combining NAT/static translation,
/// fail-closed egress filtering, anti-spoofing, and optional upstream ARP cache.
#[derive(Debug)]
pub struct L3Forwarder {
    config: ForwarderConfig,
    agents: BTreeMap<AgentId, AgentState>,
    static_ip_to_agent: BTreeMap<[u8; 4], AgentId>,
    nat_forward: BTreeMap<NatKey, NatEntry>,
    nat_reverse: BTreeMap<ReverseNatKey, NatKey>,
    next_port_offset: u16,
    next_nat_expiry_ns: u64,
    stats: ForwarderStats,
}

impl L3Forwarder {
    /// Creates a new validated [`L3Forwarder`].
    pub fn new(config: ForwarderConfig) -> Result<Self, ForwarderError> {
        config.validate()?;
        Ok(Self {
            config,
            agents: BTreeMap::new(),
            static_ip_to_agent: BTreeMap::new(),
            nat_forward: BTreeMap::new(),
            nat_reverse: BTreeMap::new(),
            next_port_offset: 0,
            next_nat_expiry_ns: u64::MAX,
            stats: ForwarderStats::default(),
        })
    }

    /// Returns the forwarder configuration.
    pub const fn config(&self) -> &ForwarderConfig {
        &self.config
    }

    /// Returns cumulative forwarding, NAT, and drop counters.
    pub const fn stats(&self) -> &ForwarderStats {
        &self.stats
    }

    /// Returns the number of live NAPT translation entries.
    pub fn nat_len(&self) -> usize {
        self.nat_forward.len()
    }

    /// Registers an agent in NAPT mode with its per-agent [`EgressPolicy`].
    ///
    /// If the agent is already registered and its policy changed, all active
    /// NAT entries for that agent are flushed immediately so revoked flows
    /// cannot continue receiving inbound traffic.
    pub fn register_agent(
        &mut self,
        agent_id: AgentId,
        policy: EgressPolicy,
    ) -> Result<(), ForwarderError> {
        if !matches!(self.config.mode, ForwardingMode::Napt { .. }) {
            return Err(ForwarderError::ModeMismatch(
                "register_agent requires NAPT mode; use register_agent_static",
            ));
        }
        let policy_changed = self
            .agents
            .get(&agent_id)
            .is_some_and(|existing| existing.policy != policy);
        if policy_changed {
            self.purge_agent_flows(agent_id);
        }
        let nat_count = self.agents.get(&agent_id).map_or(0, |a| a.nat_count);
        self.agents.insert(
            agent_id,
            AgentState {
                policy,
                static_external_ip: None,
                nat_count,
            },
        );
        Ok(())
    }

    /// Registers an agent in static-IP mode with a unique external IPv4 binding.
    pub fn register_agent_static(
        &mut self,
        agent_id: AgentId,
        external_ip: [u8; 4],
        policy: EgressPolicy,
    ) -> Result<(), ForwarderError> {
        if !matches!(self.config.mode, ForwardingMode::StaticIp) {
            return Err(ForwarderError::ModeMismatch(
                "register_agent_static requires StaticIp mode",
            ));
        }
        if is_invalid_external_ip(external_ip) {
            return Err(ForwarderError::InvalidConfig(
                "static external_ip must be a valid non-reserved unicast IPv4",
            ));
        }
        if let Some(&existing) = self.static_ip_to_agent.get(&external_ip) {
            if existing != agent_id {
                return Err(ForwarderError::DuplicateExternalIp {
                    ip: external_ip,
                    existing,
                    requested: agent_id,
                });
            }
        }
        if let Some(old) = self
            .agents
            .get(&agent_id)
            .and_then(|a| a.static_external_ip)
        {
            if old != external_ip {
                self.static_ip_to_agent.remove(&old);
            }
        }
        self.static_ip_to_agent.insert(external_ip, agent_id);
        self.agents.insert(
            agent_id,
            AgentState {
                policy,
                static_external_ip: Some(external_ip),
                nat_count: 0,
            },
        );
        Ok(())
    }

    /// Unregisters an agent and purges all of its active NAT entries and static bindings.
    pub fn unregister_agent(&mut self, agent_id: AgentId) {
        self.purge_agent_flows(agent_id);
        if let Some(state) = self.agents.remove(&agent_id) {
            if let Some(ip) = state.static_external_ip {
                self.static_ip_to_agent.remove(&ip);
            }
        }
    }

    /// Unregisters an agent, purging its NAT entries, static bindings, and any
    /// queued frames inside `arp`.
    pub fn unregister_agent_with_arp(&mut self, agent_id: AgentId, arp: &mut ArpCache) {
        self.unregister_agent(agent_id);
        let _ = arp.purge_agent(agent_id);
    }

    fn purge_agent_flows(&mut self, agent_id: AgentId) {
        let nat_forward = &mut self.nat_forward;
        let nat_reverse = &mut self.nat_reverse;
        nat_forward.retain(|_, entry| {
            if entry.agent_id == agent_id {
                nat_reverse.remove(&ReverseNatKey {
                    proto: entry.proto,
                    external_port: entry.external_port,
                });
                false
            } else {
                true
            }
        });
        if let Some(agent) = self.agents.get_mut(&agent_id) {
            agent.nat_count = 0;
        }
        if self.nat_forward.is_empty() {
            self.next_nat_expiry_ns = u64::MAX;
        }
    }

    /// Evicts all expired NAPT entries in place (O(1) fast path with zero heap
    /// allocation when nothing is due for expiry).
    pub fn expire_idle(&mut self, now_ns: u64) -> usize {
        if !matches!(self.config.mode, ForwardingMode::Napt { .. }) {
            return 0;
        }
        if self.nat_forward.is_empty() || now_ns < self.next_nat_expiry_ns {
            return 0;
        }
        let nat_forward = &mut self.nat_forward;
        let nat_reverse = &mut self.nat_reverse;
        let agents = &mut self.agents;
        let mut count = 0usize;
        let mut next_deadline = u64::MAX;
        nat_forward.retain(|_, entry| {
            if now_ns >= entry.expiry_ns {
                nat_reverse.remove(&ReverseNatKey {
                    proto: entry.proto,
                    external_port: entry.external_port,
                });
                if let Some(agent) = agents.get_mut(&entry.agent_id) {
                    agent.nat_count = agent.nat_count.saturating_sub(1);
                }
                count = count.saturating_add(1);
                false
            } else {
                if entry.expiry_ns < next_deadline {
                    next_deadline = entry.expiry_ns;
                }
                true
            }
        });
        self.next_nat_expiry_ns = next_deadline;
        self.stats.nat_evicted_idle = self.stats.nat_evicted_idle.saturating_add(count as u64);
        count
    }

    fn prepare_outbound_decision(
        &self,
        agent_id: AgentId,
        hdr: VirtioNetHdr,
        raw_l3_payload: &[u8],
    ) -> Result<ParsedIpv4, (DropReason, Option<RejectDetail>)> {
        let Some(agent) = self.agents.get(&agent_id) else {
            return Err((DropReason::UnknownAgent, None));
        };
        let parsed = parse_and_validate_ipv4(hdr, raw_l3_payload, true).map_err(|r| (r, None))?;
        if parsed.src_ip != agent.policy.expected_guest_ip {
            return Err((DropReason::SpoofedSourceIp, None));
        }
        if self.is_cross_agent_or_self_ip(parsed.dst_ip) {
            return Err((DropReason::CrossAgentDestination, None));
        }
        let dst_port_opt = if matches!(parsed.proto, L4Proto::Tcp | L4Proto::Udp) {
            Some(parsed.dst_port)
        } else {
            None
        };
        agent
            .policy
            .evaluate_detailed(parsed.src_ip, parsed.dst_ip, parsed.proto, dst_port_opt)?;
        Ok(parsed)
    }

    /// Validates, egress-filters, translates, and TTL-decrements an outbound packet
    /// originating from `agent_id`.
    pub fn forward_outbound(
        &mut self,
        agent_id: AgentId,
        hdr: VirtioNetHdr,
        raw_l3_payload: &[u8],
        now_ns: u64,
    ) -> OutboundOutcome {
        let parsed = match self.prepare_outbound_decision(agent_id, hdr, raw_l3_payload) {
            Ok(p) => p,
            Err((reason, detail)) => {
                let (reason, detail) = self.record_tx_drop(reason, detail);
                return OutboundOutcome::Dropped { reason, detail };
            }
        };

        let (ext_ip, ext_port) = match self.translate_outbound(agent_id, &parsed, now_ns) {
            Ok(pair) => pair,
            Err((reason, detail)) => {
                let (reason, detail) = self.record_tx_drop(reason, detail);
                return OutboundOutcome::Dropped { reason, detail };
            }
        };

        let mut buf = raw_l3_payload.to_vec();
        rewrite_ipv4_and_l4(&mut buf, &parsed, true, ext_ip, ext_port);

        self.stats.tx_forwarded = self.stats.tx_forwarded.saturating_add(1);
        OutboundOutcome::Forward {
            hdr,
            l3_payload: buf,
            src_ip: ext_ip,
            dst_ip: parsed.dst_ip,
        }
    }

    /// Validates, egress-filters, resolves the upstream gateway MAC via `arp`,
    /// and translates an outbound packet without allocating NAT entries or
    /// bumping `tx_forwarded` if the ARP pending queue drops the frame.
    pub fn forward_outbound_with_arp(
        &mut self,
        agent_id: AgentId,
        hdr: VirtioNetHdr,
        raw_l3_payload: &[u8],
        now_ns: u64,
        arp: &mut ArpCache,
    ) -> OutboundArpOutcome {
        let parsed = match self.prepare_outbound_decision(agent_id, hdr, raw_l3_payload) {
            Ok(p) => p,
            Err((reason, detail)) => {
                let (reason, detail) = self.record_tx_drop(reason, detail);
                return OutboundArpOutcome::Dropped { reason, detail };
            }
        };

        let eth_src = arp.config().local_mac;
        if let Some(eth_dst) = arp.lookup_gateway_hit(now_ns) {
            let (ext_ip, ext_port) = match self.translate_outbound(agent_id, &parsed, now_ns) {
                Ok(pair) => pair,
                Err((reason, detail)) => {
                    let (reason, detail) = self.record_tx_drop(reason, detail);
                    return OutboundArpOutcome::Dropped { reason, detail };
                }
            };
            let mut buf = raw_l3_payload.to_vec();
            rewrite_ipv4_and_l4(&mut buf, &parsed, true, ext_ip, ext_port);
            self.stats.tx_forwarded = self.stats.tx_forwarded.saturating_add(1);
            return OutboundArpOutcome::Send {
                eth_src,
                eth_dst,
                hdr,
                l3_payload: buf,
            };
        }

        // Cache miss: verify the pending queue can accept this agent's frame
        // before allocating NAT state or incrementing `tx_forwarded`.
        if !arp.can_queue_for_agent(agent_id, now_ns) {
            let request_frame = arp.drop_pending_and_maybe_request(now_ns);
            let _ = self.record_tx_drop(DropReason::PolicyOrFlowRejected, None);
            return OutboundArpOutcome::AwaitingArp {
                request_frame,
                queued: false,
            };
        }

        let (ext_ip, ext_port) = match self.translate_outbound(agent_id, &parsed, now_ns) {
            Ok(pair) => pair,
            Err((reason, detail)) => {
                let (reason, detail) = self.record_tx_drop(reason, detail);
                return OutboundArpOutcome::Dropped { reason, detail };
            }
        };
        let mut buf = raw_l3_payload.to_vec();
        rewrite_ipv4_and_l4(&mut buf, &parsed, true, ext_ip, ext_port);
        let (request_frame, queued) = arp.enqueue_and_maybe_request(agent_id, now_ns, hdr, buf);
        if queued {
            self.stats.tx_forwarded = self.stats.tx_forwarded.saturating_add(1);
        } else {
            let _ = self.record_tx_drop(DropReason::PolicyOrFlowRejected, None);
        }
        OutboundArpOutcome::AwaitingArp {
            request_frame,
            queued,
        }
    }

    fn translate_outbound(
        &mut self,
        agent_id: AgentId,
        parsed: &ParsedIpv4,
        now_ns: u64,
    ) -> Result<([u8; 4], u16), (DropReason, Option<RejectDetail>)> {
        match self.config.mode {
            ForwardingMode::Napt { external_ip, .. } => {
                let nat_key = NatKey {
                    agent_id,
                    proto: parsed.proto,
                    guest_port: parsed.src_port,
                    remote_ip: parsed.dst_ip,
                    remote_port: if matches!(parsed.proto, L4Proto::Icmp) {
                        0
                    } else {
                        parsed.dst_port
                    },
                };
                let fin = parsed.proto == L4Proto::Tcp && (parsed.tcp_flags & TCP_FLAG_FIN) != 0;
                let rst = parsed.proto == L4Proto::Tcp && (parsed.tcp_flags & TCP_FLAG_RST) != 0;
                let syn_reopen = parsed.proto == L4Proto::Tcp
                    && !fin
                    && !rst
                    && (parsed.tcp_flags & TCP_FLAG_SYN) != 0;
                let out_ack = (parsed.proto == L4Proto::Tcp
                    && (parsed.tcp_flags & TCP_FLAG_ACK) != 0)
                    .then_some(parsed.tcp_ack);
                match self.lookup_or_allocate_nat(nat_key, now_ns, fin, rst, syn_reopen, out_ack) {
                    Ok(port) => Ok((external_ip, port)),
                    Err(detail) => Err((DropReason::PolicyOrFlowRejected, Some(detail))),
                }
            }
            ForwardingMode::StaticIp => {
                let Some(ip) = self
                    .agents
                    .get(&agent_id)
                    .and_then(|a| a.static_external_ip)
                else {
                    return Err((DropReason::UnknownAgent, None));
                };
                Ok((ip, parsed.src_port))
            }
        }
    }

    /// Validates, demultiplexes, reverse-translates, and TTL-decrements an inbound
    /// upstream IPv4 packet back to its owning agent's `10.0.2.2` address.
    pub fn forward_inbound(
        &mut self,
        mut hdr: VirtioNetHdr,
        raw_l3_payload: &[u8],
        now_ns: u64,
    ) -> InboundOutcome {
        let parsed = match parse_and_validate_ipv4(hdr, raw_l3_payload, false) {
            Ok(p) => p,
            Err(reason) => {
                let (reason, detail) = self.record_rx_drop(reason, None);
                return InboundOutcome::Dropped { reason, detail };
            }
        };
        // Zero untrusted inbound hdr_len hints on non-GSO frames.
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
            hdr.hdr_len = 0;
        }

        // Reject spoofed/non-routable inbound source addresses (guest subnet,
        // link-local/metadata, Azure WireServer, unspecified, loopback,
        // multicast, broadcast, reserved 240/4, or another agent's bound IP).
        if CIDR_GUEST_SUBNET.contains(parsed.src_ip)
            || is_unconditionally_blocked_ip(parsed.src_ip).is_some()
            || self.is_cross_agent_or_self_ip(parsed.src_ip)
        {
            let (reason, detail) = self.record_rx_drop(
                DropReason::PolicyOrFlowRejected,
                Some(RejectDetail::SpoofedInboundSource),
            );
            return InboundOutcome::Dropped { reason, detail };
        }

        let (agent_id, guest_dst_ip, guest_dst_port) = match self.config.mode {
            ForwardingMode::Napt { external_ip, .. } => {
                if parsed.dst_ip != external_ip {
                    let (reason, detail) = self.record_rx_drop(
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::NoMatchingFlow),
                    );
                    return InboundOutcome::Dropped { reason, detail };
                }
                self.expire_idle(now_ns);
                let rev_key = ReverseNatKey {
                    proto: parsed.proto,
                    external_port: parsed.dst_port,
                };
                let Some(&fwd_key) = self.nat_reverse.get(&rev_key) else {
                    let (reason, detail) = self.record_rx_drop(
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::NoMatchingFlow),
                    );
                    return InboundOutcome::Dropped { reason, detail };
                };
                let Some(entry) = self.nat_forward.get_mut(&fwd_key) else {
                    let (reason, detail) = self.record_rx_drop(
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::NoMatchingFlow),
                    );
                    return InboundOutcome::Dropped { reason, detail };
                };
                // Strict remote-tuple pinning: prevent unsolicited injection onto
                // an agent's ephemeral port from another external host/port.
                let expected_remote_port = if matches!(parsed.proto, L4Proto::Icmp) {
                    0
                } else {
                    parsed.src_port
                };
                if entry.remote_ip != parsed.src_ip || entry.remote_port != expected_remote_port {
                    let (reason, detail) = self.record_rx_drop(
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::NoMatchingFlow),
                    );
                    return InboundOutcome::Dropped { reason, detail };
                }
                // Intentionally do NOT refresh `last_seen_ns` or extend `expiry_ns`
                // on inbound traffic so a remote host alone cannot pin a slot.
                // Confirm a stray non-SYN TCP flow once a pinned reply arrives.
                // RFC 5961 §3.2: honour inbound RST only when seq == last_out_ack;
                // honour inbound FIN only within a 16 MiB window of last_out_ack.
                let mut updated_deadline = None;
                if parsed.proto == L4Proto::Tcp {
                    entry.unconfirmed_non_syn = false;
                    let base = self.config.nat_idle_timeout_ns;
                    let was_both_fins = entry.fin_out && entry.fin_in;
                    let was_rst = entry.rst_out || entry.rst_in;
                    let fin_seq_ok = match entry.last_out_ack {
                        None => true,
                        Some(rcv_nxt) => parsed.tcp_seq.wrapping_sub(rcv_nxt) <= RFC5961_FIN_WINDOW,
                    };
                    let rst_seq_ok = match entry.last_out_ack {
                        None => true,
                        Some(rcv_nxt) => parsed.tcp_seq == rcv_nxt,
                    };
                    if (parsed.tcp_flags & TCP_FLAG_FIN) != 0 && fin_seq_ok {
                        entry.fin_in = true;
                    }
                    if (parsed.tcp_flags & TCP_FLAG_RST) != 0 && rst_seq_ok {
                        entry.rst_in = true;
                    }
                    let now_both_fins = entry.fin_out && entry.fin_in;
                    let now_rst = entry.rst_out || entry.rst_in;
                    if now_both_fins && !was_both_fins {
                        let closed_dl = now_ns
                            .saturating_add(self.config.nat_tcp_closed_timeout_ns.min(base))
                            .min(entry.expiry_ns);
                        entry.expiry_ns = closed_dl;
                        updated_deadline = Some(closed_dl);
                    } else if now_rst && !was_rst && !now_both_fins {
                        let rst_dl = now_ns
                            .saturating_add(self.config.nat_tcp_rst_timeout_ns.min(base))
                            .min(entry.expiry_ns);
                        entry.expiry_ns = rst_dl;
                        updated_deadline = Some(rst_dl);
                    }
                }
                let entry_agent = entry.agent_id;
                let entry_guest_port = entry.guest_port;
                if let Some(deadline) = updated_deadline {
                    self.next_nat_expiry_ns = self.next_nat_expiry_ns.min(deadline);
                }
                let guest_ip = self
                    .agents
                    .get(&entry_agent)
                    .map_or(GUEST_IPV4_ADDR, |a| a.policy.expected_guest_ip);
                (entry_agent, guest_ip, entry_guest_port)
            }
            ForwardingMode::StaticIp => {
                let Some(&agent_id) = self.static_ip_to_agent.get(&parsed.dst_ip) else {
                    let (reason, detail) = self.record_rx_drop(
                        DropReason::PolicyOrFlowRejected,
                        Some(RejectDetail::NoMatchingFlow),
                    );
                    return InboundOutcome::Dropped { reason, detail };
                };
                let Some(agent) = self.agents.get(&agent_id) else {
                    let (reason, detail) = self.record_rx_drop(DropReason::UnknownAgent, None);
                    return InboundOutcome::Dropped { reason, detail };
                };
                let remote_port = if matches!(parsed.proto, L4Proto::Tcp | L4Proto::Udp) {
                    Some(parsed.src_port)
                } else {
                    None
                };
                if let Err((reason, detail)) =
                    agent
                        .policy
                        .evaluate_inbound_detailed(parsed.src_ip, parsed.proto, remote_port)
                {
                    let (reason, detail) = self.record_rx_drop(reason, detail);
                    return InboundOutcome::Dropped { reason, detail };
                }
                (agent_id, agent.policy.expected_guest_ip, parsed.dst_port)
            }
        };

        let mut buf = raw_l3_payload.to_vec();
        rewrite_ipv4_and_l4(&mut buf, &parsed, false, guest_dst_ip, guest_dst_port);

        self.stats.rx_delivered = self.stats.rx_delivered.saturating_add(1);
        InboundOutcome::Deliver {
            agent_id,
            hdr,
            l3_payload: buf,
        }
    }

    fn is_cross_agent_or_self_ip(&self, ip: [u8; 4]) -> bool {
        if CIDR_GUEST_SUBNET.contains(ip) {
            return true;
        }
        match self.config.mode {
            ForwardingMode::Napt { external_ip, .. } => ip == external_ip,
            ForwardingMode::StaticIp => self.static_ip_to_agent.contains_key(&ip),
        }
    }

    fn lookup_or_allocate_nat(
        &mut self,
        key: NatKey,
        now_ns: u64,
        tcp_fin: bool,
        tcp_rst: bool,
        tcp_syn_reopen: bool,
        out_ack: Option<u32>,
    ) -> Result<u16, RejectDetail> {
        self.expire_idle(now_ns);

        let cfg = self.config;
        if let Some(existing) = self.nat_forward.get_mut(&key) {
            let proto = existing.proto;
            if tcp_syn_reopen {
                existing.fin_out = false;
                existing.fin_in = false;
                existing.rst_out = false;
                existing.rst_in = false;
                existing.unconfirmed_non_syn = false;
                existing.last_out_ack = out_ack;
            } else {
                if tcp_fin {
                    existing.fin_out = true;
                }
                if tcp_rst {
                    existing.rst_out = true;
                } else if proto == L4Proto::Tcp {
                    // A non-RST outbound packet from the guest proves the flow is
                    // still alive and clears any prior inbound RST teardown flag.
                    existing.rst_in = false;
                }
                if out_ack.is_some() {
                    existing.last_out_ack = out_ack;
                }
            }
            let timeout = flow_timeout_for_cfg(
                &cfg,
                proto,
                existing.fin_out,
                existing.fin_in,
                existing.rst_out || existing.rst_in,
                existing.unconfirmed_non_syn,
            );
            let new_expiry = now_ns.saturating_add(timeout);
            existing.last_seen_ns = now_ns;
            existing.expiry_ns = new_expiry;
            let ext_port = existing.external_port;
            self.next_nat_expiry_ns = self.next_nat_expiry_ns.min(new_expiry);
            return Ok(ext_port);
        }

        let agent_count = self.agents.get(&key.agent_id).map_or(0, |a| a.nat_count);
        if agent_count >= self.config.max_nat_entries_per_agent {
            self.stats.nat_table_full = self.stats.nat_table_full.saturating_add(1);
            return Err(RejectDetail::NatTableFull);
        }
        if self.nat_forward.len() >= self.config.max_nat_entries
            && !self.evict_oldest_from_heaviest_agent(agent_count)
        {
            self.stats.nat_table_full = self.stats.nat_table_full.saturating_add(1);
            return Err(RejectDetail::NatTableFull);
        }

        let ForwardingMode::Napt {
            port_range_start,
            port_range_end,
            ..
        } = self.config.mode
        else {
            return Err(RejectDetail::NatTableFull);
        };

        let span = u32::from(port_range_end - port_range_start) + 1;
        let mut chosen = None;
        for step in 0..span {
            let offset = (u32::from(self.next_port_offset) + step) % span;
            let candidate = port_range_start + (offset as u16);
            let rev_key = ReverseNatKey {
                proto: key.proto,
                external_port: candidate,
            };
            if !self.nat_reverse.contains_key(&rev_key) {
                chosen = Some(candidate);
                self.next_port_offset = ((offset + 1) % span) as u16;
                break;
            }
        }
        let Some(external_port) = chosen else {
            self.stats.nat_table_full = self.stats.nat_table_full.saturating_add(1);
            return Err(RejectDetail::NatTableFull);
        };

        let unconfirmed_non_syn = key.proto == L4Proto::Tcp && !tcp_syn_reopen;
        let timeout = flow_timeout_for_cfg(
            &self.config,
            key.proto,
            tcp_fin,
            false,
            tcp_rst,
            unconfirmed_non_syn,
        );
        let expiry_ns = now_ns.saturating_add(timeout);
        let entry = NatEntry {
            agent_id: key.agent_id,
            proto: key.proto,
            guest_port: key.guest_port,
            external_port,
            remote_ip: key.remote_ip,
            remote_port: key.remote_port,
            last_seen_ns: now_ns,
            expiry_ns,
            fin_out: tcp_fin,
            fin_in: false,
            rst_out: tcp_rst,
            rst_in: false,
            last_out_ack: out_ack,
            unconfirmed_non_syn,
        };
        self.next_nat_expiry_ns = self.next_nat_expiry_ns.min(expiry_ns);
        self.nat_forward.insert(key, entry);
        self.nat_reverse.insert(
            ReverseNatKey {
                proto: key.proto,
                external_port,
            },
            key,
        );
        if let Some(agent) = self.agents.get_mut(&key.agent_id) {
            agent.nat_count = agent.nat_count.saturating_add(1);
        }
        self.stats.nat_created = self.stats.nat_created.saturating_add(1);
        Ok(external_port)
    }

    /// Evicts a flow belonging to the agent with the largest `nat_count` strictly
    /// exceeding `requester_count + 1` (preventing `c` vs `c+1` ping-pong evictions).
    /// Prefers closing/unconfirmed flows -> ICMP/UDP -> established/half-closed TCP,
    /// oldest-first within each tier. Note: if the table is full and every active
    /// agent holds at most 1 flow, a new 0-flow agent receives `NatTableFull`.
    fn evict_oldest_from_heaviest_agent(&mut self, requester_count: usize) -> bool {
        let threshold = requester_count.saturating_add(1);
        let heaviest = self
            .agents
            .iter()
            .filter(|(_, state)| state.nat_count > threshold)
            .max_by_key(|(_, state)| state.nat_count)
            .map(|(id, _)| *id);
        let Some(victim_agent) = heaviest else {
            return false;
        };
        let victim_key = self
            .nat_forward
            .iter()
            .filter(|(_, entry)| entry.agent_id == victim_agent)
            .min_by_key(|(_, entry)| {
                let is_closing = (entry.fin_out && entry.fin_in)
                    || entry.rst_out
                    || entry.rst_in
                    || entry.unconfirmed_non_syn;
                let tier = if is_closing {
                    0u8
                } else if matches!(entry.proto, L4Proto::Icmp | L4Proto::Udp) {
                    1u8
                } else {
                    2u8
                };
                (tier, entry.last_seen_ns)
            })
            .map(|(key, _)| *key);
        let Some(key) = victim_key else {
            return false;
        };
        if let Some(entry) = self.nat_forward.remove(&key) {
            self.nat_reverse.remove(&ReverseNatKey {
                proto: entry.proto,
                external_port: entry.external_port,
            });
            if let Some(agent) = self.agents.get_mut(&entry.agent_id) {
                agent.nat_count = agent.nat_count.saturating_sub(1);
            }
            self.stats.nat_evicted_fairness = self.stats.nat_evicted_fairness.saturating_add(1);
            return true;
        }
        false
    }

    fn record_tx_drop(
        &mut self,
        reason: DropReason,
        detail: Option<RejectDetail>,
    ) -> (DropReason, Option<RejectDetail>) {
        self.stats.tx_dropped = self.stats.tx_dropped.saturating_add(1);
        self.record_drop_reason(reason, detail);
        (reason, detail)
    }

    fn record_rx_drop(
        &mut self,
        reason: DropReason,
        detail: Option<RejectDetail>,
    ) -> (DropReason, Option<RejectDetail>) {
        self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
        self.record_drop_reason(reason, detail);
        (reason, detail)
    }

    fn record_drop_reason(&mut self, reason: DropReason, detail: Option<RejectDetail>) {
        let idx = reason.as_index();
        self.stats.drops_by_reason[idx] = self.stats.drops_by_reason[idx].saturating_add(1);
        match reason {
            DropReason::MetadataBlocked => {
                self.stats.metadata_blocked = self.stats.metadata_blocked.saturating_add(1);
            }
            DropReason::CrossAgentDestination => {
                self.stats.cross_agent_blocked = self.stats.cross_agent_blocked.saturating_add(1);
            }
            DropReason::PolicyOrFlowRejected => match detail {
                Some(RejectDetail::DefaultDeny) => {
                    self.stats.default_denied = self.stats.default_denied.saturating_add(1);
                }
                Some(RejectDetail::ProtocolDenied | RejectDetail::PortDenied) => {
                    self.stats.proto_port_denied = self.stats.proto_port_denied.saturating_add(1);
                }
                Some(RejectDetail::NoMatchingFlow) => {
                    self.stats.no_matching_flow = self.stats.no_matching_flow.saturating_add(1);
                }
                Some(RejectDetail::SpoofedInboundSource) => {
                    self.stats.spoofed_inbound_blocked =
                        self.stats.spoofed_inbound_blocked.saturating_add(1);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn parse_and_validate_ipv4(
    hdr: VirtioNetHdr,
    payload: &[u8],
    outbound: bool,
) -> Result<ParsedIpv4, DropReason> {
    if payload.len() > NET_MAX_PACKET_SIZE {
        return Err(DropReason::PacketTooLarge);
    }
    if (hdr.flags & !VIRTIO_NET_HDR_F_KNOWN_MASK) != 0 {
        return Err(DropReason::InvalidVirtioHeader);
    }
    if outbound && (hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0 {
        return Err(DropReason::InvalidVirtioHeader);
    }
    if (hdr.flags & VIRTIO_NET_HDR_F_KNOWN_MASK) == VIRTIO_NET_HDR_F_KNOWN_MASK {
        return Err(DropReason::InvalidVirtioHeader);
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE && hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4 {
        return Err(DropReason::InvalidVirtioHeader);
    }

    if payload.len() < IPV4_MIN_HDR_LEN {
        return Err(DropReason::TruncatedPacket);
    }
    if (payload[0] >> 4) != 4 {
        return Err(DropReason::NotIpv4);
    }
    let ihl = usize::from(payload[0] & 0x0F) * 4;
    if ihl < IPV4_MIN_HDR_LEN {
        return Err(DropReason::MalformedHeader);
    }
    if ihl > IPV4_MIN_HDR_LEN {
        // Reject IPv4 options (source routing, record route, timestamp, etc.)
        // as unsafe for hardened L3 forwarding.
        return Err(DropReason::Ipv4OptionsUnsupported);
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len < IPV4_MIN_HDR_LEN || total_len != payload.len() {
        return Err(DropReason::LengthMismatch);
    }
    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    if (flags_frag & IPV4_RF_AND_FRAG_MASK) != 0 {
        return if (flags_frag & 0x8000) != 0 {
            Err(DropReason::MalformedHeader)
        } else {
            Err(DropReason::FragmentedPacket)
        };
    }
    let ttl = payload[8];
    if ttl <= 1 {
        return Err(DropReason::TtlExpired);
    }
    let Some(proto) = L4Proto::from_ip_proto(payload[9]) else {
        return Err(DropReason::UnsupportedProtocol);
    };

    // Validate IPv4 header checksum before policy evaluation, NAT allocation, or
    // rewriting so corrupted headers are never silently laundered into valid ones.
    let wire_ip_csum = u16::from_be_bytes([payload[10], payload[11]]);
    let computed_ip_csum = ipv4_header_checksum(&payload[..IPV4_MIN_HDR_LEN])
        .map_err(|_| DropReason::MalformedHeader)?;
    if !csum_matches(computed_ip_csum, wire_ip_csum) {
        return Err(DropReason::InvalidChecksum);
    }

    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
    let data_valid = (hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID) != 0;
    let verify_completed_l4 = !needs_csum && !data_valid;
    let l4 = &payload[IPV4_MIN_HDR_LEN..];

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
        if proto != L4Proto::Tcp {
            return Err(DropReason::InvalidVirtioHeader);
        }
        if outbound && !needs_csum {
            return Err(DropReason::InvalidVirtioHeader);
        }
    }

    let mut tcp_flags = 0u8;
    let mut tcp_seq = 0u32;
    let mut tcp_ack = 0u32;
    let (src_port, dst_port) = match proto {
        L4Proto::Tcp => {
            if l4.len() < TCP_MIN_HDR_LEN {
                return Err(DropReason::TruncatedPacket);
            }
            let tcp_hdr_len = usize::from(l4[12] >> 4) * 4;
            if tcp_hdr_len < TCP_MIN_HDR_LEN || tcp_hdr_len > l4.len() {
                return Err(DropReason::MalformedHeader);
            }
            let expected_hdr_len = IPV4_MIN_HDR_LEN + tcp_hdr_len;
            if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
                if usize::from(hdr.hdr_len) != expected_hdr_len || hdr.gso_size == 0 {
                    return Err(DropReason::InvalidVirtioHeader);
                }
            } else if hdr.gso_size != 0
                || (outbound && hdr.hdr_len != 0 && usize::from(hdr.hdr_len) != expected_hdr_len)
            {
                return Err(DropReason::InvalidVirtioHeader);
            }
            if needs_csum
                && (usize::from(hdr.csum_start) != IPV4_MIN_HDR_LEN
                    || hdr.csum_offset != TCP_CSUM_OFFSET)
            {
                return Err(DropReason::InvalidVirtioHeader);
            }
            if verify_completed_l4 {
                let wire_csum = u16::from_be_bytes([l4[16], l4[17]]);
                let computed = tcp_checksum_ipv4(&payload[..IPV4_MIN_HDR_LEN], l4)
                    .map_err(|_| DropReason::MalformedHeader)?;
                if !csum_matches(computed, wire_csum) {
                    return Err(DropReason::InvalidChecksum);
                }
            }
            tcp_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            tcp_ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            tcp_flags = l4[13];
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            )
        }
        L4Proto::Udp => {
            if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE || hdr.gso_size != 0 || hdr.hdr_len != 0 {
                return Err(DropReason::InvalidVirtioHeader);
            }
            if l4.len() < UDP_MIN_HDR_LEN {
                return Err(DropReason::TruncatedPacket);
            }
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < UDP_MIN_HDR_LEN || udp_len != l4.len() {
                return Err(DropReason::MalformedHeader);
            }
            if needs_csum
                && (usize::from(hdr.csum_start) != IPV4_MIN_HDR_LEN
                    || hdr.csum_offset != UDP_CSUM_OFFSET)
            {
                return Err(DropReason::InvalidVirtioHeader);
            }
            if verify_completed_l4 {
                let wire_csum = u16::from_be_bytes([l4[6], l4[7]]);
                // RFC 768: IPv4 UDP checksum 0x0000 means checksum absent/disabled.
                if wire_csum != 0 {
                    let computed = udp_checksum_ipv4(&payload[..IPV4_MIN_HDR_LEN], &l4[..udp_len])
                        .map_err(|_| DropReason::MalformedHeader)?;
                    if computed != wire_csum {
                        return Err(DropReason::InvalidChecksum);
                    }
                }
            }
            (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
            )
        }
        L4Proto::Icmp => {
            if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE
                || hdr.gso_size != 0
                || hdr.hdr_len != 0
                || needs_csum
            {
                return Err(DropReason::InvalidVirtioHeader);
            }
            if l4.len() < ICMP_MIN_HDR_LEN {
                return Err(DropReason::TruncatedPacket);
            }
            let expected_type = if outbound {
                ICMP_ECHO_REQUEST
            } else {
                ICMP_ECHO_REPLY
            };
            if l4[0] != expected_type || l4[1] != 0 {
                return Err(DropReason::UnsupportedProtocol);
            }
            if verify_completed_l4 {
                let wire_csum = u16::from_be_bytes([l4[2], l4[3]]);
                let mut sum = ones_complement_sum_add(0, &l4[..2]);
                sum = ones_complement_sum_add(sum, &l4[4..]);
                if !csum_matches(fold_ones_complement(sum), wire_csum) {
                    return Err(DropReason::InvalidChecksum);
                }
            }
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            (id, id)
        }
    };

    Ok(ParsedIpv4 {
        proto,
        src_ip: [payload[12], payload[13], payload[14], payload[15]],
        dst_ip: [payload[16], payload[17], payload[18], payload[19]],
        ttl,
        src_port,
        dst_port,
        needs_csum,
        tcp_flags,
        tcp_seq,
        tcp_ack,
    })
}

fn rewrite_ipv4_and_l4(
    buf: &mut [u8],
    parsed: &ParsedIpv4,
    outbound: bool,
    new_ip: [u8; 4],
    new_port: u16,
) {
    let old_ip = if outbound {
        parsed.src_ip
    } else {
        parsed.dst_ip
    };
    let old_port = if outbound {
        parsed.src_port
    } else {
        parsed.dst_port
    };

    // Decrement TTL and rewrite IPv4 address.
    buf[8] = parsed.ttl - 1;
    let ip_off = if outbound { 12 } else { 16 };
    buf[ip_off..ip_off + 4].copy_from_slice(&new_ip);
    if update_ipv4_header_checksum(&mut buf[..IPV4_MIN_HDR_LEN]).is_err() {
        debug_assert!(false, "buf length >= IPV4_MIN_HDR_LEN already validated");
    }

    let l4 = &mut buf[IPV4_MIN_HDR_LEN..];
    match parsed.proto {
        L4Proto::Tcp => {
            let port_off = if outbound { 0 } else { 2 };
            l4[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            let csum_off = usize::from(TCP_CSUM_OFFSET);
            let old_csum = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
            let new_csum = if parsed.needs_csum {
                // Adjust only the uninverted pseudo-header sum for the IP change.
                update_partial_csum_ipv4_addr(old_csum, old_ip, new_ip)
            } else {
                let c1 = rfc1624_update_ipv4_addr(old_csum, old_ip, new_ip);
                rfc1624_update_u16(c1, old_port, new_port)
            };
            l4[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
        }
        L4Proto::Udp => {
            let port_off = if outbound { 0 } else { 2 };
            l4[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            let csum_off = usize::from(UDP_CSUM_OFFSET);
            let old_csum = u16::from_be_bytes([l4[csum_off], l4[csum_off + 1]]);
            if parsed.needs_csum {
                let new_partial = update_partial_csum_ipv4_addr(old_csum, old_ip, new_ip);
                l4[csum_off..csum_off + 2].copy_from_slice(&new_partial.to_be_bytes());
            } else if old_csum != 0 {
                let c1 = rfc1624_update_ipv4_addr(old_csum, old_ip, new_ip);
                let mut new_csum = rfc1624_update_u16(c1, old_port, new_port);
                if new_csum == 0 {
                    new_csum = 0xFFFF;
                }
                l4[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
            }
        }
        L4Proto::Icmp => {
            // ICMP Echo checksum covers the ICMP header/data only (no IPv4 pseudo-header).
            l4[4..6].copy_from_slice(&new_port.to_be_bytes());
            let old_csum = u16::from_be_bytes([l4[2], l4[3]]);
            let new_csum = rfc1624_update_u16(old_csum, old_port, new_port);
            l4[2..4].copy_from_slice(&new_csum.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::upstream_net::{
        complete_needs_csum_in_place, internet_checksum, ipv4_header_checksum,
        pseudo_header_sum_ipv4, tcp_checksum_ipv4, udp_checksum_ipv4,
    };

    const EXT_IP: [u8; 4] = [93, 184, 216, 10];
    const EXT_IP_2: [u8; 4] = [93, 184, 216, 11];
    const REMOTE_IP: [u8; 4] = [1, 1, 1, 1];
    const REMOTE_IP_2: [u8; 4] = [8, 8, 8, 8];
    const GW_IP: [u8; 4] = [93, 184, 216, 1];
    const LOCAL_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const GW_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE];
    const SPOOF_MAC: [u8; 6] = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];

    fn build_ipv4_tcp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        payload: &[u8],
        needs_csum: bool,
    ) -> (VirtioNetHdr, Vec<u8>) {
        build_ipv4_tcp_flags(
            src_ip, dst_ip, src_port, dst_port, ttl, 0x18, payload, needs_csum,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_flags(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        tcp_flags: u8,
        payload: &[u8],
        needs_csum: bool,
    ) -> (VirtioNetHdr, Vec<u8>) {
        build_ipv4_tcp_seq(
            src_ip, dst_ip, src_port, dst_port, ttl, tcp_flags, 0, 0, payload, needs_csum,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_seq(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        tcp_flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
        needs_csum: bool,
    ) -> (VirtioNetHdr, Vec<u8>) {
        let tcp_len = TCP_MIN_HDR_LEN + payload.len();
        let total_len = IPV4_MIN_HDR_LEN + tcp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = IP_PROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = ipv4_header_checksum(&pkt[..20]).unwrap();
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = tcp_flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let hdr = if needs_csum {
            let psum = pseudo_header_sum_ipv4(src_ip, dst_ip, IP_PROTO_TCP, tcp_len as u16);
            let mut s = psum;
            while (s >> 16) != 0 {
                s = (s & 0xFFFF) + (s >> 16);
            }
            pkt[36..38].copy_from_slice(&(s as u16).to_be_bytes());
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: 20,
                csum_offset: TCP_CSUM_OFFSET,
                num_buffers: 0,
            }
        } else {
            let csum = tcp_checksum_ipv4(&pkt[..20], &pkt[20..]).unwrap();
            pkt[36..38].copy_from_slice(&csum.to_be_bytes());
            VirtioNetHdr::default()
        };
        (hdr, pkt)
    }

    fn build_ipv4_udp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        payload: &[u8],
        zero_csum: bool,
    ) -> (VirtioNetHdr, Vec<u8>) {
        let udp_len = UDP_MIN_HDR_LEN + payload.len();
        let total_len = IPV4_MIN_HDR_LEN + udp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = IP_PROTO_UDP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = ipv4_header_checksum(&pkt[..20]).unwrap();
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        if !zero_csum {
            let csum = udp_checksum_ipv4(&pkt[..20], &pkt[20..]).unwrap();
            pkt[26..28].copy_from_slice(&csum.to_be_bytes());
        }
        (VirtioNetHdr::default(), pkt)
    }

    fn build_ipv4_icmp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        icmp_type: u8,
        icmp_id: u16,
        seq: u16,
        ttl: u8,
        payload: &[u8],
    ) -> (VirtioNetHdr, Vec<u8>) {
        let icmp_len = ICMP_MIN_HDR_LEN + payload.len();
        let total_len = IPV4_MIN_HDR_LEN + icmp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = IP_PROTO_ICMP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = ipv4_header_checksum(&pkt[..20]).unwrap();
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20] = icmp_type;
        pkt[21] = 0;
        pkt[24..26].copy_from_slice(&icmp_id.to_be_bytes());
        pkt[26..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let csum = internet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&csum.to_be_bytes());
        (VirtioNetHdr::default(), pkt)
    }

    fn make_napt_fwd() -> L3Forwarder {
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(EXT_IP)).unwrap();
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();
        fwd.register_agent(AgentId(2), EgressPolicy::public_internet_only())
            .unwrap();
        fwd
    }

    #[test]
    fn napt_tcp_roundtrip_and_checksums() {
        let mut fwd = make_napt_fwd();
        let (hdr, pkt) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 51234, 443, 64, b"hello", false);

        let OutboundOutcome::Forward {
            l3_payload: out_pkt,
            src_ip,
            ..
        } = fwd.forward_outbound(AgentId(1), hdr, &pkt, 100)
        else {
            panic!("expected outbound forward");
        };
        assert_eq!(src_ip, EXT_IP);
        assert_eq!(&out_pkt[12..16], &EXT_IP);
        assert_eq!(out_pkt[8], 63);
        let ext_port = u16::from_be_bytes([out_pkt[20], out_pkt[21]]);
        assert!((DEFAULT_PORT_RANGE_START..=DEFAULT_PORT_RANGE_END).contains(&ext_port));
        assert_eq!(
            ipv4_header_checksum(&out_pkt[..20]).unwrap(),
            u16::from_be_bytes([out_pkt[10], out_pkt[11]])
        );
        assert_eq!(
            tcp_checksum_ipv4(&out_pkt[..20], &out_pkt[20..]).unwrap(),
            u16::from_be_bytes([out_pkt[36], out_pkt[37]])
        );

        // Reverse reply from remote host.
        let (in_hdr, in_pkt) =
            build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 55, b"world", false);
        let InboundOutcome::Deliver {
            agent_id,
            l3_payload: deliv,
            ..
        } = fwd.forward_inbound(in_hdr, &in_pkt, 200)
        else {
            panic!("expected inbound deliver");
        };
        assert_eq!(agent_id, AgentId(1));
        assert_eq!(&deliv[16..20], &GUEST_IPV4_ADDR);
        assert_eq!(u16::from_be_bytes([deliv[22], deliv[23]]), 51234);
        assert_eq!(deliv[8], 54);
        assert_eq!(
            ipv4_header_checksum(&deliv[..20]).unwrap(),
            u16::from_be_bytes([deliv[10], deliv[11]])
        );
        assert_eq!(
            tcp_checksum_ipv4(&deliv[..20], &deliv[20..]).unwrap(),
            u16::from_be_bytes([deliv[36], deliv[37]])
        );

        // Reply from a different remote IP or port must be dropped (no cross-host injection).
        let (spoof_hdr, spoof_pkt) =
            build_ipv4_tcp(REMOTE_IP_2, EXT_IP, 443, ext_port, 55, b"evil", false);
        assert!(matches!(
            fwd.forward_inbound(spoof_hdr, &spoof_pkt, 210),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NoMatchingFlow),
            }
        ));
    }

    #[test]
    fn napt_udp_roundtrip_and_zero_checksum_preserved() {
        let mut fwd = make_napt_fwd();
        let (hdr, pkt) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 5555, 53, 64, b"dnsq", false);
        let OutboundOutcome::Forward {
            l3_payload: out_pkt,
            ..
        } = fwd.forward_outbound(AgentId(1), hdr, &pkt, 100)
        else {
            panic!("expected forward");
        };
        let ext_port = u16::from_be_bytes([out_pkt[20], out_pkt[21]]);
        assert_eq!(
            udp_checksum_ipv4(&out_pkt[..20], &out_pkt[20..]).unwrap(),
            u16::from_be_bytes([out_pkt[26], out_pkt[27]])
        );

        let (in_hdr, in_pkt) = build_ipv4_udp(REMOTE_IP, EXT_IP, 53, ext_port, 60, b"dnsr", false);
        let InboundOutcome::Deliver {
            agent_id,
            l3_payload: deliv,
            ..
        } = fwd.forward_inbound(in_hdr, &in_pkt, 150)
        else {
            panic!("expected deliver");
        };
        assert_eq!(agent_id, AgentId(1));
        assert_eq!(u16::from_be_bytes([deliv[22], deliv[23]]), 5555);
        assert_eq!(
            udp_checksum_ipv4(&deliv[..20], &deliv[20..]).unwrap(),
            u16::from_be_bytes([deliv[26], deliv[27]])
        );

        // UDP checksum 0x0000 means disabled and stays 0x0000.
        let (zhdr, zpkt) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 5556, 53, 64, b"zero", true);
        let OutboundOutcome::Forward {
            l3_payload: zout, ..
        } = fwd.forward_outbound(AgentId(1), zhdr, &zpkt, 160)
        else {
            panic!("expected forward");
        };
        assert_eq!(&zout[26..28], &[0, 0]);
    }

    #[test]
    fn napt_icmp_echo_roundtrip() {
        let mut fwd = make_napt_fwd();
        let (hdr, pkt) = build_ipv4_icmp(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            ICMP_ECHO_REQUEST,
            0x1234,
            1,
            64,
            b"ping",
        );
        let OutboundOutcome::Forward {
            l3_payload: out_pkt,
            ..
        } = fwd.forward_outbound(AgentId(1), hdr, &pkt, 10)
        else {
            panic!("expected icmp forward");
        };
        let ext_id = u16::from_be_bytes([out_pkt[24], out_pkt[25]]);
        let mut check = out_pkt[20..].to_vec();
        let wire_csum = u16::from_be_bytes([check[2], check[3]]);
        check[2] = 0;
        check[3] = 0;
        assert_eq!(internet_checksum(&check), wire_csum);

        // Echo reply returns to Agent 1 with original ICMP ID 0x1234.
        let (rhdr, rpkt) =
            build_ipv4_icmp(REMOTE_IP, EXT_IP, ICMP_ECHO_REPLY, ext_id, 1, 50, b"ping");
        let InboundOutcome::Deliver {
            agent_id,
            l3_payload: deliv,
            ..
        } = fwd.forward_inbound(rhdr, &rpkt, 20)
        else {
            panic!("expected icmp deliver");
        };
        assert_eq!(agent_id, AgentId(1));
        assert_eq!(u16::from_be_bytes([deliv[24], deliv[25]]), 0x1234);
        assert_eq!(deliv[8], 49);
        let mut rcheck = deliv[20..].to_vec();
        let rwire = u16::from_be_bytes([rcheck[2], rcheck[3]]);
        rcheck[2] = 0;
        rcheck[3] = 0;
        assert_eq!(internet_checksum(&rcheck), rwire);

        // Outbound ICMP Echo Reply must be dropped.
        let (bad_hdr, bad_pkt) = build_ipv4_icmp(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            ICMP_ECHO_REPLY,
            0x1234,
            2,
            64,
            b"no",
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), bad_hdr, &bad_pkt, 30),
            OutboundOutcome::Dropped {
                reason: DropReason::UnsupportedProtocol,
                ..
            }
        ));
    }

    #[test]
    fn needs_csum_and_gso_partial_pseudo_header_preserved() {
        let mut fwd = make_napt_fwd();
        let payload = vec![0xABu8; 2000];
        let (mut hdr, pkt) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 40000, 443, 64, &payload, true);
        hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
        hdr.hdr_len = 40;
        hdr.gso_size = 1460;

        let OutboundOutcome::Forward {
            hdr: out_hdr,
            mut l3_payload,
            ..
        } = fwd.forward_outbound(AgentId(1), hdr, &pkt, 100)
        else {
            panic!("expected GSO forward");
        };
        assert_eq!(
            out_hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM,
            VIRTIO_NET_HDR_F_NEEDS_CSUM
        );
        // Expected partial sum equals pseudo-header for EXT_IP -> REMOTE_IP.
        let mut expected =
            pseudo_header_sum_ipv4(EXT_IP, REMOTE_IP, IP_PROTO_TCP, (20 + payload.len()) as u16);
        while (expected >> 16) != 0 {
            expected = (expected & 0xFFFF) + (expected >> 16);
        }
        assert_eq!(
            u16::from_be_bytes([l3_payload[36], l3_payload[37]]),
            expected as u16
        );

        // Verify completing the checksum matches tcp_checksum_ipv4.
        complete_needs_csum_in_place(&mut l3_payload, out_hdr).unwrap();
        let wire_csum = u16::from_be_bytes([l3_payload[36], l3_payload[37]]);
        assert_eq!(
            tcp_checksum_ipv4(&l3_payload[..20], &l3_payload[20..]).unwrap(),
            wire_csum
        );
    }

    #[test]
    fn static_ip_mode_isolates_agents_and_rejects_duplicates() {
        let mut fwd = L3Forwarder::new(ForwarderConfig::static_ip()).unwrap();
        fwd.register_agent_static(AgentId(1), EXT_IP, EgressPolicy::public_internet_only())
            .unwrap();
        assert!(matches!(
            fwd.register_agent_static(AgentId(2), EXT_IP, EgressPolicy::public_internet_only()),
            Err(ForwarderError::DuplicateExternalIp { .. })
        ));
        fwd.register_agent_static(AgentId(2), EXT_IP_2, EgressPolicy::public_internet_only())
            .unwrap();

        // Agent 1 cannot send to Agent 2's static external IP.
        let (hdr, pkt) = build_ipv4_tcp(GUEST_IPV4_ADDR, EXT_IP_2, 1234, 80, 64, b"x", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hdr, &pkt, 10),
            OutboundOutcome::Dropped {
                reason: DropReason::CrossAgentDestination,
                ..
            }
        ));

        // Outbound/inbound preserves ports in static IP mode.
        let (hdr2, pkt2) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 1234, 80, 64, b"ok", false);
        let OutboundOutcome::Forward { l3_payload, .. } =
            fwd.forward_outbound(AgentId(2), hdr2, &pkt2, 20)
        else {
            panic!("expected forward");
        };
        assert_eq!(&l3_payload[12..16], &EXT_IP_2);
        assert_eq!(u16::from_be_bytes([l3_payload[20], l3_payload[21]]), 1234);

        let (ihdr, ipkt) = build_ipv4_tcp(REMOTE_IP, EXT_IP_2, 80, 1234, 60, b"hi", false);
        let InboundOutcome::Deliver { agent_id, .. } = fwd.forward_inbound(ihdr, &ipkt, 30) else {
            panic!("expected deliver");
        };
        assert_eq!(agent_id, AgentId(2));
    }

    #[test]
    fn egress_filter_blocks_reserved_metadata_spoof_and_allows_override() {
        let mut fwd = make_napt_fwd();

        let cases: &[([u8; 4], [u8; 4], DropReason)] = &[
            ([10, 0, 2, 99], REMOTE_IP, DropReason::SpoofedSourceIp),
            (
                GUEST_IPV4_ADDR,
                [10, 0, 2, 1],
                DropReason::CrossAgentDestination,
            ),
            (
                GUEST_IPV4_ADDR,
                [10, 0, 2, 3],
                DropReason::CrossAgentDestination,
            ),
            (GUEST_IPV4_ADDR, EXT_IP, DropReason::CrossAgentDestination),
            (
                GUEST_IPV4_ADDR,
                [169, 254, 169, 254],
                DropReason::MetadataBlocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [169, 254, 1, 2],
                DropReason::LinkLocalBlocked,
            ),
            (GUEST_IPV4_ADDR, [127, 0, 0, 1], DropReason::LoopbackBlocked),
            (
                GUEST_IPV4_ADDR,
                [10, 20, 0, 5],
                DropReason::PrivateRfc1918Blocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [172, 16, 1, 1],
                DropReason::PrivateRfc1918Blocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [192, 168, 1, 1],
                DropReason::PrivateRfc1918Blocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [100, 64, 0, 1],
                DropReason::PrivateRfc1918Blocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [224, 0, 0, 1],
                DropReason::MulticastBlocked,
            ),
            (
                GUEST_IPV4_ADDR,
                [255, 255, 255, 255],
                DropReason::BroadcastBlocked,
            ),
        ];
        for (idx, &(src, dst, expected)) in cases.iter().enumerate() {
            let (hdr, pkt) = build_ipv4_tcp(src, dst, 2000 + idx as u16, 443, 64, b"a", false);
            assert!(
                matches!(
                    fwd.forward_outbound(AgentId(1), hdr, &pkt, 100),
                    OutboundOutcome::Dropped { reason, .. } if reason == expected
                ),
                "case {idx}: expected {expected:?} for {src:?} -> {dst:?}"
            );
        }
        assert_eq!(fwd.stats().metadata_blocked, 1);
        assert_eq!(fwd.stats().cross_agent_blocked, 3);

        // Strict default policy denies public IP unless explicitly allowed.
        let mut strict = EgressPolicy::deny_all();
        strict.allow_rules.push(EgressRule::new(
            Ipv4Cidr::new([10, 20, 0, 5], 32).unwrap(),
            Some(L4Proto::Tcp),
            Some(PortRange::exact(443)),
        ));
        // Even an overly broad allow rule must NEVER permit cloud metadata.
        strict.allow_rules.push(EgressRule::cidr_only(
            Ipv4Cidr::new([169, 254, 0, 0], 16).unwrap(),
        ));
        fwd.register_agent(AgentId(3), strict).unwrap();

        let (h1, p1) = build_ipv4_tcp(GUEST_IPV4_ADDR, [10, 20, 0, 5], 3000, 443, 64, b"ok", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(3), h1, &p1, 200),
            OutboundOutcome::Forward { .. }
        ));
        let (h2, p2) = build_ipv4_tcp(GUEST_IPV4_ADDR, [10, 20, 0, 5], 3001, 80, 64, b"no", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(3), h2, &p2, 200),
            OutboundOutcome::Dropped {
                reason: DropReason::PrivateRfc1918Blocked,
                ..
            }
        ));
        let (h_pub, p_pub) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 3003, 443, 64, b"no", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(3), h_pub, &p_pub, 200),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::DefaultDeny),
            }
        ));
        let (h3, p3) = build_ipv4_tcp(
            GUEST_IPV4_ADDR,
            [169, 254, 169, 254],
            3002,
            80,
            64,
            b"no",
            false,
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(3), h3, &p3, 200),
            OutboundOutcome::Dropped {
                reason: DropReason::MetadataBlocked,
                ..
            }
        ));
    }

    #[test]
    fn nat_saturation_and_idle_eviction() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.max_nat_entries = 2;
        cfg.max_nat_entries_per_agent = 2;
        cfg.nat_idle_timeout_ns = 1_000;
        let mut fwd = L3Forwarder::new(cfg).unwrap();
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();

        let (h1, p1) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 1001, 443, 64, b"1", false);
        let (h2, p2) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 1002, 443, 64, b"2", false);
        let (h3, p3) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 1003, 443, 64, b"3", false);

        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h1, &p1, 100),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h2, &p2, 600),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h3, &p3, 700),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NatTableFull),
            }
        ));
        assert_eq!(fwd.stats().nat_table_full, 1);

        // After flow 1 idles past 1_000 ns (1100 - 100 >= 1000), flow 3 succeeds.
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h3, &p3, 1_100),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.stats().nat_evicted_idle, 1);
        assert_eq!(fwd.nat_len(), 2);
    }

    #[test]
    fn arp_resolution_queue_expiry_and_anti_spoofing() {
        let mut cfg = ArpConfig::new(EXT_IP, LOCAL_MAC, GW_IP);
        cfg.entry_ttl_ns = 1_000;
        cfg.retry_interval_ns = 200;
        cfg.max_pending_frames = 2;
        let mut arp = ArpCache::new(cfg).unwrap();

        // Miss emits ARP request and queues frame.
        let r1 = arp.resolve_gateway(100, Some((VirtioNetHdr::default(), vec![1, 2, 3])));
        let ArpResolveOutcome::Miss {
            request_frame: Some(req),
            queued: true,
        } = r1
        else {
            panic!("expected arp request");
        };
        let req_eth = EthernetHdr::decode(&req[..ETH_HDR_LEN]).unwrap();
        assert_eq!(req_eth.dst, BROADCAST_MAC);
        assert_eq!(req_eth.src, LOCAL_MAC);
        assert_eq!(req_eth.ethertype, ETH_TYPE_ARP);

        // Second miss within retry interval suppresses duplicate request.
        let r2 = arp.resolve_gateway(150, Some((VirtioNetHdr::default(), vec![4, 5, 6])));
        assert!(matches!(
            r2,
            ArpResolveOutcome::Miss {
                request_frame: None,
                queued: true
            }
        ));

        // Third frame overflows bounded queue.
        let r3 = arp.resolve_gateway(160, Some((VirtioNetHdr::default(), vec![7])));
        assert!(matches!(
            r3,
            ArpResolveOutcome::Miss {
                request_frame: None,
                queued: false
            }
        ));

        // Spoofed reply from wrong IP is rejected.
        let wrong_ip = build_arp_reply_frame(GW_MAC, REMOTE_IP, LOCAL_MAC, EXT_IP);
        assert_eq!(
            arp.handle_frame(&wrong_ip, 170),
            ArpProcessOutcome::Dropped(ArpDropReason::UnexpectedSenderIp)
        );

        // Spoofed reply with mismatched L2 src MAC vs ARP SHA is rejected.
        let mut mismatched = build_arp_reply_frame(GW_MAC, GW_IP, LOCAL_MAC, EXT_IP);
        mismatched[6..12].copy_from_slice(&SPOOF_MAC);
        assert_eq!(
            arp.handle_frame(&mismatched, 175),
            ArpProcessOutcome::Dropped(ArpDropReason::InvalidSenderMac)
        );

        // Valid padded 60-byte reply installs gateway MAC and drains both queued frames.
        let mut valid_reply = build_arp_reply_frame(GW_MAC, GW_IP, LOCAL_MAC, EXT_IP).to_vec();
        valid_reply.resize(60, 0);
        let ArpProcessOutcome::Resolved { ip, mac, drained } = arp.handle_frame(&valid_reply, 200)
        else {
            panic!("expected valid ARP resolution");
        };
        assert_eq!(ip, GW_IP);
        assert_eq!(mac, GW_MAC);
        assert_eq!(drained.len(), 2);

        // Unsolicited reply while idle is rejected.
        assert_eq!(
            arp.handle_frame(&valid_reply, 250),
            ArpProcessOutcome::Dropped(ArpDropReason::UnsolicitedReply)
        );

        // Cache hit before expiry.
        assert_eq!(
            arp.resolve_gateway(500, None),
            ArpResolveOutcome::Hit(GW_MAC)
        );

        // Expires after entry_ttl_ns.
        assert!(matches!(
            arp.resolve_gateway(1_200, None),
            ArpResolveOutcome::Miss {
                request_frame: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn malformed_options_ttl_and_fragment_packets_dropped_safely() {
        let mut fwd = make_napt_fwd();

        // Empty / truncated.
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), VirtioNetHdr::default(), &[], 0),
            OutboundOutcome::Dropped {
                reason: DropReason::TruncatedPacket,
                ..
            }
        ));

        // Non-IPv4.
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), VirtioNetHdr::default(), &v6, 0),
            OutboundOutcome::Dropped {
                reason: DropReason::NotIpv4,
                ..
            }
        ));

        // IPv4 options (IHL = 6 = 24 bytes).
        let mut opts = vec![0u8; 44];
        opts[0] = 0x46;
        opts[2..4].copy_from_slice(&44u16.to_be_bytes());
        opts[8] = 64;
        opts[9] = IP_PROTO_TCP;
        opts[12..16].copy_from_slice(&GUEST_IPV4_ADDR);
        opts[16..20].copy_from_slice(&REMOTE_IP);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), VirtioNetHdr::default(), &opts, 0),
            OutboundOutcome::Dropped {
                reason: DropReason::Ipv4OptionsUnsupported,
                ..
            }
        ));

        // TTL = 1 expired outbound and inbound.
        let (thdr, tpkt) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 4000, 443, 1, b"x", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), thdr, &tpkt, 0),
            OutboundOutcome::Dropped {
                reason: DropReason::TtlExpired,
                ..
            }
        ));

        // Fragmented IPv4 packet.
        let (fhdr, mut fpkt) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 4001, 443, 64, b"x", false);
        fpkt[6] = 0x20; // MF = 1
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), fhdr, &fpkt, 0),
            OutboundOutcome::Dropped {
                reason: DropReason::FragmentedPacket,
                ..
            }
        ));
    }

    #[test]
    fn unregistered_agent_and_cross_agent_isolation() {
        let mut fwd = make_napt_fwd();
        let (hdr, pkt) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 9000, 443, 64, b"x", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(99), hdr, &pkt, 0),
            OutboundOutcome::Dropped {
                reason: DropReason::UnknownAgent,
                ..
            }
        ));

        // Two agents using the SAME guest source port 9000 get distinct external ports.
        let OutboundOutcome::Forward { l3_payload: o1, .. } =
            fwd.forward_outbound(AgentId(1), hdr, &pkt, 10)
        else {
            panic!("expected agent 1 forward");
        };
        let OutboundOutcome::Forward { l3_payload: o2, .. } =
            fwd.forward_outbound(AgentId(2), hdr, &pkt, 10)
        else {
            panic!("expected agent 2 forward");
        };
        let p1 = u16::from_be_bytes([o1[20], o1[21]]);
        let p2 = u16::from_be_bytes([o2[20], o2[21]]);
        assert_ne!(p1, p2);

        let (ih1, ip1) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, p1, 60, b"a1", false);
        let (ih2, ip2) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, p2, 60, b"a2", false);
        assert!(matches!(
            fwd.forward_inbound(ih1, &ip1, 20),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));
        assert!(matches!(
            fwd.forward_inbound(ih2, &ip2, 20),
            InboundOutcome::Deliver {
                agent_id: AgentId(2),
                ..
            }
        ));
    }

    #[test]
    fn forward_outbound_with_arp_miss_resolve_and_hit() {
        let mut fwd = make_napt_fwd();
        let mut arp = ArpCache::new(ArpConfig::new(EXT_IP, LOCAL_MAC, GW_IP)).unwrap();

        let (hdr, pkt) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 45000, 443, 64, b"first", false);
        // First outbound packet misses ARP cache and returns an ARP request ONCE (not suppressed).
        let OutboundArpOutcome::AwaitingArp {
            request_frame: Some(_),
            queued: true,
        } = fwd.forward_outbound_with_arp(AgentId(1), hdr, &pkt, 1_000, &mut arp)
        else {
            panic!("expected awaiting arp with request frame");
        };
        assert_eq!(arp.stats().misses, 1);
        assert_eq!(arp.stats().hits, 0);
        assert_eq!(arp.pending_len(), 1);

        // Gateway reply resolves cache and drains queued packet.
        let reply = build_arp_reply_frame(GW_MAC, GW_IP, LOCAL_MAC, EXT_IP);
        let ArpProcessOutcome::Resolved { mac, drained, .. } = arp.handle_frame(&reply, 1_050)
        else {
            panic!("expected resolved");
        };
        assert_eq!(mac, GW_MAC);
        assert_eq!(drained.len(), 1);

        // Next outbound packet hits cache directly.
        let (hdr2, pkt2) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 45000, 443, 64, b"second", false);
        let OutboundArpOutcome::Send {
            eth_src, eth_dst, ..
        } = fwd.forward_outbound_with_arp(AgentId(1), hdr2, &pkt2, 1_100, &mut arp)
        else {
            panic!("expected direct Send on cache hit");
        };
        assert_eq!(eth_src, LOCAL_MAC);
        assert_eq!(eth_dst, GW_MAC);
        assert_eq!(arp.stats().hits, 1);
        assert_eq!(arp.stats().misses, 1);

        // Valid ARP request from gateway targeting our local IP yields a unicast ARP reply.
        let req = build_arp_request_frame(GW_MAC, GW_IP, EXT_IP);
        let ArpProcessOutcome::ReplyFrame(rep_out) = arp.handle_frame(&req, 1_200) else {
            panic!("expected ReplyFrame");
        };
        let rep_eth = EthernetHdr::decode(&rep_out[..ETH_HDR_LEN]).unwrap();
        assert_eq!(rep_eth.dst, GW_MAC);
        assert_eq!(rep_eth.src, LOCAL_MAC);
        let rep_arp = ArpPacket::decode(&rep_out[ETH_HDR_LEN..ARP_FRAME_LEN]).unwrap();
        assert_eq!(rep_arp.op, ARP_OP_REPLY);
        assert_eq!(rep_arp.spa, EXT_IP);
        assert_eq!(rep_arp.tpa, GW_IP);
    }

    #[test]
    fn explicit_deny_overrides_allow_and_per_agent_nat_quota() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.max_nat_entries = 4;
        cfg.max_nat_entries_per_agent = 1;
        let mut fwd = L3Forwarder::new(cfg).unwrap();

        let mut p1 = EgressPolicy::public_internet_only();
        p1.allow_rules.push(EgressRule::cidr_only(
            Ipv4Cidr::new([10, 50, 0, 0], 16).unwrap(),
        ));
        p1.deny_rules.push(EgressRule::new(
            Ipv4Cidr::new([10, 50, 0, 9], 32).unwrap(),
            Some(L4Proto::Tcp),
            Some(PortRange::exact(443)),
        ));
        fwd.register_agent(AgentId(1), p1).unwrap();
        fwd.register_agent(AgentId(2), EgressPolicy::public_internet_only())
            .unwrap();

        // Explicit deny overrides explicit allow.
        let (hd, pd) = build_ipv4_tcp(GUEST_IPV4_ADDR, [10, 50, 0, 9], 5000, 443, 64, b"no", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hd, &pd, 10),
            OutboundOutcome::Dropped {
                reason: DropReason::ExplicitDeny,
                ..
            }
        ));

        // Agent 1 fills its quota of 1 entry; Agent 2 still succeeds.
        let (h1a, p1a) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5001, 443, 64, b"1a", false);
        let (h1b, p1b) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5002, 443, 64, b"1b", false);
        let (h2a, p2a) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5001, 443, 64, b"2a", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h1a, &p1a, 10),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), h1b, &p1b, 10),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NatTableFull),
            }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(2), h2a, &p2a, 10),
            OutboundOutcome::Forward { .. }
        ));
    }

    #[test]
    fn inbound_needs_csum_ttl_expiry_and_unregister_purge() {
        let mut fwd = make_napt_fwd();
        let (ohdr, opkt) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 6000, 443, 64, b"req", true);
        let OutboundOutcome::Forward {
            l3_payload: out_pkt,
            ..
        } = fwd.forward_outbound(AgentId(1), ohdr, &opkt, 100)
        else {
            panic!("expected outbound forward");
        };
        let ext_port = u16::from_be_bytes([out_pkt[20], out_pkt[21]]);

        // Inbound NEEDS_CSUM reply preserves partial checksum adjusted for dst IP.
        let (ihdr, ipkt) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 32, b"reply", true);
        let InboundOutcome::Deliver {
            agent_id,
            hdr: deliv_hdr,
            mut l3_payload,
        } = fwd.forward_inbound(ihdr, &ipkt, 200)
        else {
            panic!("expected inbound deliver");
        };
        assert_eq!(agent_id, AgentId(1));
        assert_eq!(
            deliv_hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM,
            VIRTIO_NET_HDR_F_NEEDS_CSUM
        );
        complete_needs_csum_in_place(&mut l3_payload, deliv_hdr).unwrap();
        assert_eq!(
            tcp_checksum_ipv4(&l3_payload[..20], &l3_payload[20..]).unwrap(),
            u16::from_be_bytes([l3_payload[36], l3_payload[37]])
        );

        // Inbound TTL == 1 is dropped.
        let (thdr, tpkt) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 1, b"die", false);
        assert!(matches!(
            fwd.forward_inbound(thdr, &tpkt, 210),
            InboundOutcome::Dropped {
                reason: DropReason::TtlExpired,
                ..
            }
        ));

        // Unregistering Agent 1 purges its NAT entries so late replies drop.
        fwd.unregister_agent(AgentId(1));
        assert_eq!(fwd.nat_len(), 0);
        let (lhdr, lpkt) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 32, b"late", false);
        assert!(matches!(
            fwd.forward_inbound(lhdr, &lpkt, 220),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NoMatchingFlow),
            }
        ));
    }

    #[test]
    fn corrupted_ipv4_and_l4_checksums_rejected_before_nat_or_rewrite() {
        let mut fwd = make_napt_fwd();

        // Outbound corrupted IPv4 header checksum drops before allocating NAT state.
        let (hdr, mut bad_ip_csum) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7000, 443, 64, b"hi", false);
        bad_ip_csum[11] ^= 0x01;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hdr, &bad_ip_csum, 10),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));
        assert_eq!(fwd.nat_len(), 0);

        // Outbound flipped IPv4 header bit (TTL 64 -> 63) without checksum update drops.
        let (hdr, mut bad_ip_bit) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7001, 443, 64, b"hi", false);
        bad_ip_bit[8] ^= 0x01;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hdr, &bad_ip_bit, 11),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));
        assert_eq!(fwd.nat_len(), 0);

        // Outbound bad TCP checksum (no NEEDS_CSUM / DATA_VALID) drops before NAT.
        let (hdr, mut bad_tcp_csum) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7002, 443, 64, b"hi", false);
        bad_tcp_csum[37] ^= 0x80;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hdr, &bad_tcp_csum, 12),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));
        assert_eq!(fwd.nat_len(), 0);

        // Outbound bad non-zero UDP checksum drops; 0x0000 checksum-absent is allowed (RFC 768).
        let (uhdr, mut bad_udp_csum) =
            build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 7003, 53, 64, b"q", false);
        bad_udp_csum[27] ^= 0x01;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), uhdr, &bad_udp_csum, 13),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));
        assert_eq!(fwd.nat_len(), 0);

        let (zhdr, zpkt) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 7004, 53, 64, b"q", true);
        let OutboundOutcome::Forward {
            l3_payload: zout, ..
        } = fwd.forward_outbound(AgentId(1), zhdr, &zpkt, 14)
        else {
            panic!("expected UDP 0x0000 checksum-absent outbound forward");
        };
        let z_ext_port = u16::from_be_bytes([zout[20], zout[21]]);

        // Inbound UDP 0x0000 checksum-absent is also allowed (RFC 768).
        let (izhdr, izpkt) = build_ipv4_udp(REMOTE_IP, EXT_IP, 53, z_ext_port, 50, b"r", true);
        assert!(matches!(
            fwd.forward_inbound(izhdr, &izpkt, 15),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));

        // Outbound bad ICMP checksum drops before NAT.
        let (ichdr, mut bad_icmp) = build_ipv4_icmp(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            ICMP_ECHO_REQUEST,
            0x42,
            1,
            64,
            b"p",
        );
        bad_icmp[23] ^= 0x01;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ichdr, &bad_icmp, 16),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));

        // Establish a valid TCP flow to verify inbound checksum rejection.
        let (ok_hdr, ok_pkt) =
            build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7005, 443, 64, b"ok", false);
        let OutboundOutcome::Forward {
            l3_payload: ok_out, ..
        } = fwd.forward_outbound(AgentId(1), ok_hdr, &ok_pkt, 20)
        else {
            panic!("expected valid TCP outbound forward");
        };
        let ext_port = u16::from_be_bytes([ok_out[20], ok_out[21]]);

        // Inbound flipped IPv4 header checksum drops.
        let (ihdr, mut in_bad_ip_csum) =
            build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 55, b"ok", false);
        in_bad_ip_csum[10] ^= 0x04;
        assert!(matches!(
            fwd.forward_inbound(ihdr, &in_bad_ip_csum, 21),
            InboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));

        // Inbound flipped IPv4 header bit (TTL) drops.
        let (ihdr, mut in_bad_ip_bit) =
            build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 55, b"ok", false);
        in_bad_ip_bit[8] ^= 0x02;
        assert!(matches!(
            fwd.forward_inbound(ihdr, &in_bad_ip_bit, 22),
            InboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));

        // Inbound bad TCP checksum drops when DATA_VALID is not set.
        let (ihdr, mut in_bad_tcp) =
            build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, ext_port, 55, b"ok", false);
        in_bad_tcp[36] ^= 0x01;
        assert!(matches!(
            fwd.forward_inbound(ihdr, &in_bad_tcp, 23),
            InboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));

        // Inbound DATA_VALID trusts L4 checksum, while still enforcing IPv4 header checksum.
        let dv_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            ..VirtioNetHdr::default()
        };
        assert!(matches!(
            fwd.forward_inbound(dv_hdr, &in_bad_tcp, 24),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));
        assert!(matches!(
            fwd.forward_inbound(dv_hdr, &in_bad_ip_csum, 25),
            InboundOutcome::Dropped {
                reason: DropReason::InvalidChecksum,
                ..
            }
        ));

        assert_eq!(
            fwd.stats().drops_by_reason[DropReason::InvalidChecksum.as_index()],
            9
        );
    }

    #[test]
    fn multi_agent_nat_fairness_prevents_starvation_and_port_wraparound() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.max_nat_entries = 8;
        cfg.max_nat_entries_per_agent = 4;
        cfg.mode = ForwardingMode::Napt {
            external_ip: EXT_IP,
            port_range_start: 40_000,
            port_range_end: 40_009,
        };
        let mut fwd = L3Forwarder::new(cfg).unwrap();
        for id in 1..=5 {
            fwd.register_agent(AgentId(id), EgressPolicy::public_internet_only())
                .unwrap();
        }

        // Agents 1 and 2 saturate the global table with 4 flows each (8 total).
        for port in 0..4u16 {
            let (h, p) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                1000 + port,
                443,
                64,
                b"1",
                false,
            );
            assert!(matches!(
                fwd.forward_outbound(AgentId(1), h, &p, 100 + u64::from(port)),
                OutboundOutcome::Forward { .. }
            ));
            let (h2, p2) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                2000 + port,
                443,
                64,
                b"2",
                false,
            );
            assert!(matches!(
                fwd.forward_outbound(AgentId(2), h2, &p2, 200 + u64::from(port)),
                OutboundOutcome::Forward { .. }
            ));
        }
        assert_eq!(fwd.nat_len(), 8);

        // Agent 1 cannot exceed its own per-agent quota.
        let (hx, px) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 1999, 443, 64, b"x", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), hx, &px, 250),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NatTableFull),
            }
        ));

        // Agents 3, 4, and 5 all succeed by evicting the oldest flows from the heaviest agents.
        for id in 3..=5u16 {
            let (h, p) =
                build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 3000 + id, 443, 64, b"n", false);
            assert!(matches!(
                fwd.forward_outbound(AgentId(id), h, &p, 300 + u64::from(id)),
                OutboundOutcome::Forward { .. }
            ));
        }
        assert_eq!(fwd.nat_len(), 8);
        assert_eq!(fwd.stats().nat_evicted_fairness, 3);

        // Port pool wraparound: verify exhaustion when port span < max_nat_entries.
        let mut pcfg = ForwarderConfig::napt(EXT_IP);
        pcfg.max_nat_entries = 4;
        pcfg.max_nat_entries_per_agent = 4;
        pcfg.mode = ForwardingMode::Napt {
            external_ip: EXT_IP,
            port_range_start: 50_000,
            port_range_end: 50_001,
        };
        let mut pfwd = L3Forwarder::new(pcfg).unwrap();
        pfwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();
        let (ha, pa) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 4001, 443, 64, b"a", false);
        let (hb, pb) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 4002, 443, 64, b"b", false);
        let (hc, pc) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 4003, 443, 64, b"c", false);
        assert!(matches!(
            pfwd.forward_outbound(AgentId(1), ha, &pa, 10),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            pfwd.forward_outbound(AgentId(1), hb, &pb, 20),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            pfwd.forward_outbound(AgentId(1), hc, &pc, 30),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NatTableFull),
            }
        ));
    }

    #[test]
    fn allow_all_never_overrides_reserved_and_public_blocks_testnets() {
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(EXT_IP)).unwrap();
        let mut allow_all = EgressPolicy::deny_all();
        allow_all.allow_rules.push(EgressRule::cidr_only(
            Ipv4Cidr::new([0, 0, 0, 0], 0).unwrap(),
        ));
        fwd.register_agent(AgentId(1), allow_all).unwrap();
        fwd.register_agent(AgentId(2), EgressPolicy::public_internet_only())
            .unwrap();

        let hard_blocked: &[([u8; 4], DropReason)] = &[
            ([255, 255, 255, 255], DropReason::BroadcastBlocked),
            ([224, 0, 0, 1], DropReason::MulticastBlocked),
            ([127, 0, 0, 1], DropReason::LoopbackBlocked),
            ([0, 0, 0, 1], DropReason::PolicyOrFlowRejected),
            ([240, 0, 0, 1], DropReason::PolicyOrFlowRejected),
            ([169, 254, 169, 253], DropReason::LinkLocalBlocked),
            ([169, 254, 169, 254], DropReason::MetadataBlocked),
            ([169, 254, 170, 2], DropReason::LinkLocalBlocked),
            ([168, 63, 129, 16], DropReason::MetadataBlocked),
        ];
        for (idx, &(dst, expected)) in hard_blocked.iter().enumerate() {
            let (h, p) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                dst,
                4100 + idx as u16,
                443,
                64,
                b"x",
                false,
            );
            assert!(
                matches!(
                    fwd.forward_outbound(AgentId(1), h, &p, 100),
                    OutboundOutcome::Dropped { reason, .. } if reason == expected
                ),
                "allow 0/0 leaked {dst:?}: expected {expected:?}"
            );
        }

        // public_internet_only blocks RFC 5737 TEST-NETs and 6to4 relay anycast.
        for (idx, &dst) in [
            [192, 0, 2, 1],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            [192, 88, 99, 1],
            [168, 63, 129, 16],
        ]
        .iter()
        .enumerate()
        {
            let (h, p) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                dst,
                4200 + idx as u16,
                443,
                64,
                b"x",
                false,
            );
            assert!(
                matches!(
                    fwd.forward_outbound(AgentId(2), h, &p, 100),
                    OutboundOutcome::Dropped { .. }
                ),
                "public_internet_only leaked reserved {dst:?}"
            );
        }
    }

    #[test]
    fn nat_outbound_only_refresh_policy_change_flush_fin_rst_and_per_proto_timeouts() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.nat_idle_timeout_ns = 10_000;
        cfg.nat_udp_idle_timeout_ns = 5_000;
        cfg.nat_icmp_idle_timeout_ns = 2_000;
        cfg.nat_tcp_closed_timeout_ns = 500;
        let mut fwd = L3Forwarder::new(cfg).unwrap();
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();

        // Inbound packets must NOT refresh last_seen_ns (remote cannot pin a slot).
        let (sy, sp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 5100, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), sy, &sp, 900),
            OutboundOutcome::Forward { .. }
        ));
        let (th, tp) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5100, 443, 64, b"a", false);
        let OutboundOutcome::Forward {
            l3_payload: tout, ..
        } = fwd.forward_outbound(AgentId(1), th, &tp, 1_000)
        else {
            panic!("expected tcp forward");
        };
        let t_ext = u16::from_be_bytes([tout[20], tout[21]]);
        let (irh, irp) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, t_ext, 50, b"keep", false);
        assert!(matches!(
            fwd.forward_inbound(irh, &irp, 9_000),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(11_000), 1);

        // Policy change flushes active flows immediately.
        let (th2, tp2) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5101, 443, 64, b"b", false);
        let OutboundOutcome::Forward {
            l3_payload: tout2, ..
        } = fwd.forward_outbound(AgentId(1), th2, &tp2, 12_000)
        else {
            panic!("expected tcp forward");
        };
        let t_ext2 = u16::from_be_bytes([tout2[20], tout2[21]]);
        fwd.register_agent(AgentId(1), EgressPolicy::deny_all())
            .unwrap();
        assert_eq!(fwd.nat_len(), 0);
        let (irh2, irp2) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, t_ext2, 50, b"late", false);
        assert!(matches!(
            fwd.forward_inbound(irh2, &irp2, 12_100),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NoMatchingFlow),
            }
        ));

        // Both FINs trigger fast teardown (500 ns), UDP expires at 5_000 ns, ICMP at 2_000 ns.
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();
        let (fsy, fsp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 5102, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), fsy, &fsp, 19_900),
            OutboundOutcome::Forward { .. }
        ));
        let (fh, fp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 5102, 443, 64, 0x11, b"", false);
        let (uh, up) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 5103, 53, 64, b"u", false);
        let (ih, ip) = build_ipv4_icmp(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            ICMP_ECHO_REQUEST,
            7,
            1,
            64,
            b"i",
        );
        let OutboundOutcome::Forward {
            l3_payload: fout, ..
        } = fwd.forward_outbound(AgentId(1), fh, &fp, 20_000)
        else {
            panic!("expected outbound FIN forward");
        };
        let fin_ext = u16::from_be_bytes([fout[20], fout[21]]);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), uh, &up, 20_000),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ih, &ip, 20_000),
            OutboundOutcome::Forward { .. }
        ));
        // Single outbound FIN is half-closed (not expired at +500 ns).
        assert_eq!(fwd.expire_idle(20_500), 0);
        // Once server replies with FIN, the 500 ns closing timer starts from now_ns.
        let (sfh, sfp) =
            build_ipv4_tcp_flags(REMOTE_IP, EXT_IP, 443, fin_ext, 50, 0x11, b"", false);
        assert!(matches!(
            fwd.forward_inbound(sfh, &sfp, 20_500),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(21_000), 1); // TCP both FINs
        assert_eq!(fwd.expire_idle(22_000), 1); // ICMP
        assert_eq!(fwd.expire_idle(25_000), 1); // UDP
        assert_eq!(fwd.nat_len(), 0);
    }

    #[test]
    fn static_ip_enforces_inbound_policy() {
        let mut fwd = L3Forwarder::new(ForwarderConfig::static_ip()).unwrap();
        fwd.register_agent_static(AgentId(1), EXT_IP, EgressPolicy::deny_all())
            .unwrap();
        let mut pub_443 = EgressPolicy::public_internet_only();
        pub_443.allowed_dst_ports = Some(PortRange::exact(443));
        fwd.register_agent_static(AgentId(2), EXT_IP_2, pub_443)
            .unwrap();

        // deny_all rejects unsolicited public and RFC 1918 inbound traffic.
        let (h1, p1) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, 8080, 50, b"no", false);
        assert!(matches!(
            fwd.forward_inbound(h1, &p1, 10),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::DefaultDeny),
            }
        ));
        let (h2, p2) = build_ipv4_tcp([10, 0, 5, 1], EXT_IP, 443, 8080, 50, b"no", false);
        assert!(matches!(
            fwd.forward_inbound(h2, &p2, 10),
            InboundOutcome::Dropped {
                reason: DropReason::PrivateRfc1918Blocked,
                ..
            }
        ));

        // Agent 2 permits remote src_port 443 but rejects 80.
        let (h3, p3) = build_ipv4_tcp(REMOTE_IP, EXT_IP_2, 443, 5000, 50, b"ok", false);
        assert!(matches!(
            fwd.forward_inbound(h3, &p3, 10),
            InboundOutcome::Deliver {
                agent_id: AgentId(2),
                ..
            }
        ));
        let (h4, p4) = build_ipv4_tcp(REMOTE_IP, EXT_IP_2, 80, 5000, 50, b"no", false);
        assert!(matches!(
            fwd.forward_inbound(h4, &p4, 10),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::PortDenied),
            }
        ));
    }

    #[test]
    fn arp_pending_fairness_expiry_purge_refresh_and_no_orphan_nat() {
        let mut fwd = make_napt_fwd();
        let mut acfg = ArpConfig::new(EXT_IP, LOCAL_MAC, GW_IP);
        acfg.entry_ttl_ns = 1_000;
        acfg.refresh_after_ns = 700;
        acfg.retry_interval_ns = 100;
        acfg.pending_ttl_ns = 300;
        acfg.max_pending_frames = 4;
        acfg.max_pending_per_agent = 1;
        let mut arp = ArpCache::new(acfg).unwrap();

        let (h1, p1) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 6100, 443, 64, b"1", false);
        let (h2, p2) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 6101, 443, 64, b"2", false);
        let (h3, p3) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 6102, 443, 64, b"3", false);

        // Agent 1 queues 1 frame; second frame hits per-agent quota WITHOUT
        // allocating a NAT entry or incrementing tx_forwarded!
        assert!(matches!(
            fwd.forward_outbound_with_arp(AgentId(1), h1, &p1, 100, &mut arp),
            OutboundArpOutcome::AwaitingArp { queued: true, .. }
        ));
        assert_eq!(fwd.nat_len(), 1);
        assert_eq!(fwd.stats().tx_forwarded, 1);

        assert!(matches!(
            fwd.forward_outbound_with_arp(AgentId(1), h2, &p2, 110, &mut arp),
            OutboundArpOutcome::AwaitingArp { queued: false, .. }
        ));
        assert_eq!(fwd.nat_len(), 1);
        assert_eq!(fwd.stats().tx_forwarded, 1);
        assert_eq!(fwd.stats().tx_dropped, 1);

        // Agent 2 still gets its own pending slot.
        assert!(matches!(
            fwd.forward_outbound_with_arp(AgentId(2), h3, &p3, 120, &mut arp),
            OutboundArpOutcome::AwaitingArp { queued: true, .. }
        ));
        assert_eq!(arp.pending_len(), 2);

        // Unregistering Agent 1 purges its pending frame and NAT entry.
        fwd.unregister_agent_with_arp(AgentId(1), &mut arp);
        assert_eq!(arp.pending_len(), 1);
        assert_eq!(arp.stats().pending_purged, 1);

        // Advancing past pending_ttl_ns expires Agent 2's stale pending frame.
        assert_eq!(arp.expire_pending(500), 1);
        assert_eq!(arp.pending_len(), 0);
        assert_eq!(arp.stats().pending_expired, 1);

        // Resolve gateway and verify proactive refresh fires at refresh_after_ns (700 ns).
        let reply = build_arp_reply_frame(GW_MAC, GW_IP, LOCAL_MAC, EXT_IP);
        assert!(matches!(
            arp.handle_frame(&reply, 600),
            ArpProcessOutcome::Resolved { .. }
        ));
        assert!(arp.poll_refresh_request(1_200).is_none());
        assert!(arp.poll_refresh_request(1_350).is_some());
        assert_eq!(arp.stats().refresh_requests_sent, 1);
    }

    #[test]
    fn icmp_port_policy_header_strictness_and_inbound_gso_data_valid() {
        let mut fwd = L3Forwarder::new(ForwarderConfig::napt(EXT_IP)).unwrap();
        let mut port_443 = EgressPolicy::public_internet_only();
        port_443.allowed_dst_ports = Some(PortRange::exact(443));
        fwd.register_agent(AgentId(1), port_443).unwrap();

        // ICMP echo cannot bypass allowed_dst_ports.
        let (ih, ip) = build_ipv4_icmp(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            ICMP_ECHO_REQUEST,
            1,
            1,
            64,
            b"t",
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ih, &ip, 10),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::ProtocolDenied),
            }
        ));

        // UDP trailing unchecksummed bytes rejected.
        let (uh, mut up) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 5500, 443, 64, b"ok", false);
        up.extend_from_slice(&[0xDE, 0xAD]);
        let new_len = up.len() as u16;
        up[2..4].copy_from_slice(&new_len.to_be_bytes());
        let ip_csum = ipv4_header_checksum(&up[..20]).unwrap();
        up[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), uh, &up, 11),
            OutboundOutcome::Dropped {
                reason: DropReason::MalformedHeader,
                ..
            }
        ));

        // IPv4 reserved flag bit (0x8000) rejected as MalformedHeader, while DF (0x4000) is accepted.
        let (rh, mut rp) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5501, 443, 64, b"x", false);
        rp[6] = 0x80;
        let ip_csum = ipv4_header_checksum(&rp[..20]).unwrap();
        rp[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), rh, &rp, 12),
            OutboundOutcome::Dropped {
                reason: DropReason::MalformedHeader,
                ..
            }
        ));

        let (dh, mut dp) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5502, 443, 64, b"x", false);
        dp[6] = 0x40; // DF
        let ip_csum = ipv4_header_checksum(&dp[..20]).unwrap();
        dp[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let OutboundOutcome::Forward {
            l3_payload: d_out, ..
        } = fwd.forward_outbound(AgentId(1), dh, &dp, 13)
        else {
            panic!("expected DF packet to forward");
        };
        let d_ext_port = u16::from_be_bytes([d_out[20], d_out[21]]);

        // TCP with GSO_NONE accepts hdr_len == ip+tcp (matching IO10/IO11), rejects
        // mismatched hdr_len and any nonzero gso_size.
        let (mut gh, gp) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 5503, 443, 64, b"x", false);
        gh.hdr_len = 40;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), gh, &gp, 14),
            OutboundOutcome::Forward { .. }
        ));
        gh.hdr_len = 39;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), gh, &gp, 15),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidVirtioHeader,
                ..
            }
        ));
        gh.hdr_len = 0;
        gh.gso_size = 1460;
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), gh, &gp, 16),
            OutboundOutcome::Dropped {
                reason: DropReason::InvalidVirtioHeader,
                ..
            }
        ));

        // Inbound GSO_TCPV4 with DATA_VALID delivers cleanly.
        let gso_payload = vec![0x55u8; 2000];
        let (mut g_in_hdr, g_in_pkt) =
            build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, d_ext_port, 50, &gso_payload, false);
        g_in_hdr.flags = VIRTIO_NET_HDR_F_DATA_VALID;
        g_in_hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
        g_in_hdr.hdr_len = 40;
        g_in_hdr.gso_size = 1460;
        assert!(matches!(
            fwd.forward_inbound(g_in_hdr, &g_in_pkt, 20),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));
    }

    #[test]
    fn incremental_checksum_matches_full_recompute_across_lengths_and_edges() {
        let mut fwd = make_napt_fwd();
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for i in 0..32u16 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (state as usize % 37) + (i as usize % 2); // mix odd & even lengths
            let payload = vec![(state >> 8) as u8; len];
            let src_port = 10_000 + i;
            let dst_port = if i % 3 == 0 { 80 } else { 443 };
            let (th, tp) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                src_port,
                dst_port,
                64,
                &payload,
                false,
            );
            let OutboundOutcome::Forward {
                l3_payload: tout, ..
            } = fwd.forward_outbound(AgentId(1), th, &tp, 100 + u64::from(i))
            else {
                panic!("expected tcp forward");
            };
            assert_eq!(
                tcp_checksum_ipv4(&tout[..20], &tout[20..]).unwrap(),
                u16::from_be_bytes([tout[36], tout[37]]),
                "TCP csum mismatch at iter {i} len {len}"
            );

            let (uh, up) = build_ipv4_udp(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                src_port,
                dst_port,
                64,
                &payload,
                false,
            );
            let OutboundOutcome::Forward {
                l3_payload: uout, ..
            } = fwd.forward_outbound(AgentId(1), uh, &up, 200 + u64::from(i))
            else {
                panic!("expected udp forward");
            };
            assert_eq!(
                udp_checksum_ipv4(&uout[..20], &uout[20..]).unwrap(),
                u16::from_be_bytes([uout[26], uout[27]]),
                "UDP csum mismatch at iter {i} len {len}"
            );
        }
    }

    #[test]
    fn tcp_half_close_late_server_fin_rst_and_syn_reopen() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.nat_idle_timeout_ns = 10_000;
        cfg.nat_tcp_closed_timeout_ns = 500;
        cfg.nat_tcp_rst_timeout_ns = 1_500;
        let mut fwd = L3Forwarder::new(cfg).unwrap();
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();

        // 1. Half-close: guest opens with SYN, sends FIN, server replies 2_000 ns later
        // (> 500 ns closing timeout) -> MUST still be delivered cleanly.
        let (sy1, sp1) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6200, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), sy1, &sp1, 900),
            OutboundOutcome::Forward { .. }
        ));
        let (fh, fp) = build_ipv4_tcp_flags(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6200,
            443,
            64,
            0x11,
            b"req",
            false,
        );
        let OutboundOutcome::Forward {
            l3_payload: fout, ..
        } = fwd.forward_outbound(AgentId(1), fh, &fp, 1_000)
        else {
            panic!("expected outbound FIN forward");
        };
        let f_ext = u16::from_be_bytes([fout[20], fout[21]]);
        assert_eq!(fwd.expire_idle(2_500), 0); // half-closed stays alive
        let (srh, srp) =
            build_ipv4_tcp_flags(REMOTE_IP, EXT_IP, 443, f_ext, 50, 0x18, b"resp", false);
        assert!(matches!(
            fwd.forward_inbound(srh, &srp, 3_000),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));
        // Server now sends FIN at t=3_500 -> both FINs seen -> 500 ns timer starts at now_ns (4_000).
        let (sfh, sfp) = build_ipv4_tcp_flags(REMOTE_IP, EXT_IP, 443, f_ext, 50, 0x11, b"", false);
        assert!(matches!(
            fwd.forward_inbound(sfh, &sfp, 3_500),
            InboundOutcome::Deliver {
                agent_id: AgentId(1),
                ..
            }
        ));
        assert_eq!(fwd.expire_idle(3_900), 0);
        // Reusing the 5-tuple after expiry (t=4_100) with a non-SYN ACK evicts the expired
        // entry and allocates a fresh unconfirmed entry (short 500 ns timeout).
        let (ah, ap) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6200, 443, 64, 0x10, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ah, &ap, 4_100),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.stats().nat_evicted_idle, 1);
        assert_eq!(fwd.stats().nat_created, 2);
        // Stray non-SYN ACK uses short timeout (500 ns -> expires at 4_600).
        assert_eq!(fwd.expire_idle(4_599), 0);
        assert_eq!(fwd.expire_idle(4_600), 1);

        // 2. Late server FIN on an idle established flow (> closing timeout since last outbound):
        // inbound data+FIN must NOT expire the flow immediately, and guest ACK/FIN 1 us later
        // must keep the exact same external port.
        let (sy2, sp2) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6201, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), sy2, &sp2, 19_900),
            OutboundOutcome::Forward { .. }
        ));
        let (oh2, op2) = build_ipv4_tcp_flags(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6201,
            443,
            64,
            0x18,
            b"get",
            false,
        );
        let OutboundOutcome::Forward {
            l3_payload: out2, ..
        } = fwd.forward_outbound(AgentId(1), oh2, &op2, 20_000)
        else {
            panic!("expected outbound forward");
        };
        let ext2 = u16::from_be_bytes([out2[20], out2[21]]);
        // Server sends data+FIN at t=25_000 (5_000 ns after last outbound, >> 500 ns closing timeout).
        let (lsfh, lsfp) =
            build_ipv4_tcp_flags(REMOTE_IP, EXT_IP, 443, ext2, 50, 0x19, b"bye", false);
        assert!(matches!(
            fwd.forward_inbound(lsfh, &lsfp, 25_000),
            InboundOutcome::Deliver { .. }
        ));
        // Guest ACK+FIN 1 us later (25_001) keeps the exact same external port (no re-mapping!).
        let (gfh, gfp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6201, 443, 64, 0x11, b"", false);
        let OutboundOutcome::Forward {
            l3_payload: gfout, ..
        } = fwd.forward_outbound(AgentId(1), gfh, &gfp, 25_001)
        else {
            panic!("expected guest ACK+FIN forward");
        };
        assert_eq!(u16::from_be_bytes([gfout[20], gfout[21]]), ext2);
        // Both FINs now seen: expires 500 ns from 25_001 (at 25_501), not before.
        assert_eq!(fwd.expire_idle(25_500), 0);
        assert_eq!(fwd.expire_idle(25_501), 1);

        // 3. RST after SYN uses moderate timeout (1_500 ns) from now_ns, and non-closing SYN clears closing flags.
        let (sy3, sp3) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6202, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), sy3, &sp3, 29_900),
            OutboundOutcome::Forward { .. }
        ));
        let (rh, rp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6202, 443, 64, 0x04, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), rh, &rp, 30_000),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.expire_idle(31_499), 0);
        let (sh, sp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 6202, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), sh, &sp, 31_499),
            OutboundOutcome::Forward { .. }
        ));
        // Cleared RST state -> survives past 31_500 and expires at 31_499 + 10_000.
        assert_eq!(fwd.expire_idle(33_500), 0);
        assert_eq!(fwd.expire_idle(41_499), 1);
    }

    #[test]
    fn rfc5961_spoofed_rst_fin_non_sticky_rst_and_default_timeouts() {
        let mut fwd = make_napt_fwd(); // Default timeouts: 120 s TCP, 4 s close, 10 s RST.
        const S: u64 = 1_000_000_000;

        // Open TCP flow with SYN, then outbound ACK with rcv_nxt = 5000.
        let (sy, sp) = build_ipv4_tcp_seq(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6300,
            443,
            64,
            0x02,
            100,
            0,
            b"",
            false,
        );
        let OutboundOutcome::Forward {
            l3_payload: syn_out,
            ..
        } = fwd.forward_outbound(AgentId(1), sy, &sp, 0)
        else {
            panic!("expected SYN forward");
        };
        let ext_port = u16::from_be_bytes([syn_out[20], syn_out[21]]);

        let (ack_h, ack_p) = build_ipv4_tcp_seq(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6300,
            443,
            64,
            0x10,
            101,
            5_000,
            b"",
            false,
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ack_h, &ack_p, S),
            OutboundOutcome::Forward { .. }
        ));

        // 1. Spoofed inbound RST with wrong seq (5001 != 5000) is ignored for teardown.
        let (srst_h, srst_p) = build_ipv4_tcp_seq(
            REMOTE_IP, EXT_IP, 443, ext_port, 50, 0x04, 5_001, 101, b"", false,
        );
        assert!(matches!(
            fwd.forward_inbound(srst_h, &srst_p, 2 * S),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(15 * S), 0); // NOT killed at 2s + 10s = 12s!

        // 2. Spoofed inbound FIN far outside 16 MiB window (5000 + 32 MiB) is ignored on half-close.
        let (ofin_h, ofin_p) = build_ipv4_tcp_seq(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6300,
            443,
            64,
            0x11,
            101,
            5_000,
            b"",
            false,
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ofin_h, &ofin_p, 16 * S),
            OutboundOutcome::Forward { .. }
        ));
        let (sfin_h, sfin_p) = build_ipv4_tcp_seq(
            REMOTE_IP,
            EXT_IP,
            443,
            ext_port,
            50,
            0x11,
            5_000u32.wrapping_add(1 << 25),
            102,
            b"",
            false,
        );
        assert!(matches!(
            fwd.forward_inbound(sfin_h, &sfin_p, 17 * S),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(25 * S), 0); // NOT black-holed at 17s + 4s = 21s!

        // 3. Valid RFC 5961 inbound RST (exact seq == rcv_nxt == 5000) sets 10 s timeout,
        // and a subsequent non-RST outbound packet clears rst_in and restores full 120 s timeout.
        let (vrst_h, vrst_p) = build_ipv4_tcp_seq(
            REMOTE_IP, EXT_IP, 443, ext_port, 50, 0x04, 5_000, 102, b"", false,
        );
        assert!(matches!(
            fwd.forward_inbound(vrst_h, &vrst_p, 26 * S),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(35 * S), 0);
        // Guest sends non-RST outbound packet at 35 s -> clears rst_in, restores 120 s timeout.
        let (ka_h, ka_p) = build_ipv4_tcp_seq(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6300,
            443,
            64,
            0x10,
            102,
            5_000,
            b"",
            false,
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), ka_h, &ka_p, 35 * S),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.expire_idle(50 * S), 0); // Survived past rst timeout!

        // 4. Valid in-window inbound FIN at 154.5 s MUST NOT extend expiry_ns (35s + 120s = 155s).
        let (vfin_h, vfin_p) = build_ipv4_tcp_seq(
            REMOTE_IP, EXT_IP, 443, ext_port, 50, 0x11, 5_000, 102, b"", false,
        );
        assert!(matches!(
            fwd.forward_inbound(vfin_h, &vfin_p, 154 * S + S / 2),
            InboundOutcome::Deliver { .. }
        ));
        assert_eq!(fwd.expire_idle(155 * S), 1);

        // 5. Stray non-SYN ACK after expiry creates an unconfirmed entry expiring in 4 s (not 120 s).
        let (stray_h, stray_p) = build_ipv4_tcp_seq(
            GUEST_IPV4_ADDR,
            REMOTE_IP,
            6300,
            443,
            64,
            0x10,
            102,
            5_001,
            b"",
            false,
        );
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), stray_h, &stray_p, 160 * S),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.expire_idle(163 * S), 0);
        assert_eq!(fwd.expire_idle(164 * S), 1);
    }

    #[test]
    fn fairness_eviction_avoids_ping_pong_and_prefers_closing_then_udp_icmp() {
        let mut cfg = ForwarderConfig::napt(EXT_IP);
        cfg.max_nat_entries = 5;
        cfg.max_nat_entries_per_agent = 5;
        let mut fwd = L3Forwarder::new(cfg).unwrap();
        fwd.register_agent(AgentId(1), EgressPolicy::public_internet_only())
            .unwrap();
        fwd.register_agent(AgentId(2), EgressPolicy::public_internet_only())
            .unwrap();

        // Agent 1 holds 3 flows (1 oldest established TCP, 1 UDP, 1 newer both-FINs closing TCP).
        let (t1s, t1sp) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 7100, 443, 64, 0x02, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), t1s, &t1sp, 90),
            OutboundOutcome::Forward { .. }
        ));
        let (t1h, t1p) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7100, 443, 64, b"t", false);
        let (u1h, u1p) = build_ipv4_udp(GUEST_IPV4_ADDR, REMOTE_IP, 7101, 53, 64, b"u", false);
        let (c1h, c1p) =
            build_ipv4_tcp_flags(GUEST_IPV4_ADDR, REMOTE_IP, 7102, 443, 64, 0x11, b"", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), t1h, &t1p, 100),
            OutboundOutcome::Forward { .. }
        ));
        assert!(matches!(
            fwd.forward_outbound(AgentId(1), u1h, &u1p, 200),
            OutboundOutcome::Forward { .. }
        ));
        let OutboundOutcome::Forward {
            l3_payload: c1out, ..
        } = fwd.forward_outbound(AgentId(1), c1h, &c1p, 300)
        else {
            panic!("expected closing tcp forward");
        };
        let c1_ext = u16::from_be_bytes([c1out[20], c1out[21]]);
        let (c1rh, c1rp) =
            build_ipv4_tcp_flags(REMOTE_IP, EXT_IP, 443, c1_ext, 50, 0x11, b"", false);
        assert!(matches!(
            fwd.forward_inbound(c1rh, &c1rp, 310),
            InboundOutcome::Deliver { .. }
        ));

        // Agent 2 holds 2 flows (table full: 3 vs 2). Because 3 is NOT > 2 + 1,
        // Agent 2 must NOT ping-pong evict Agent 1.
        for port in 0..2u16 {
            let (h, p) = build_ipv4_tcp(
                GUEST_IPV4_ADDR,
                REMOTE_IP,
                7200 + port,
                443,
                64,
                b"2",
                false,
            );
            assert!(matches!(
                fwd.forward_outbound(AgentId(2), h, &p, 400 + u64::from(port)),
                OutboundOutcome::Forward { .. }
            ));
        }
        let (h2x, p2x) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7299, 443, 64, b"x", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(2), h2x, &p2x, 410),
            OutboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NatTableFull),
            }
        ));
        assert_eq!(fwd.stats().nat_evicted_fairness, 0);

        // Agent 3 (0 flows) evicts from Agent 1 (3 > 0 + 1) and picks the newer closing TCP
        // flow (tier 0) ahead of UDP (tier 1) and older established TCP (tier 2)!
        fwd.register_agent(AgentId(3), EgressPolicy::public_internet_only())
            .unwrap();
        let (h3, p3) = build_ipv4_tcp(GUEST_IPV4_ADDR, REMOTE_IP, 7300, 443, 64, b"3", false);
        assert!(matches!(
            fwd.forward_outbound(AgentId(3), h3, &p3, 420),
            OutboundOutcome::Forward { .. }
        ));
        assert_eq!(fwd.stats().nat_evicted_fairness, 1);
        // Closing flow c1_ext must be gone; established TCP t1 and UDP u1 remain.
        let (late_h, late_p) = build_ipv4_tcp(REMOTE_IP, EXT_IP, 443, c1_ext, 50, b"gone", false);
        assert!(matches!(
            fwd.forward_inbound(late_h, &late_p, 430),
            InboundOutcome::Dropped {
                reason: DropReason::PolicyOrFlowRejected,
                detail: Some(RejectDetail::NoMatchingFlow),
            }
        ));
    }
}
