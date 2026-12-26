//! Receive-side IPv4/TCP Generic Receive Offload (GRO) coalescing for Partition 0.
//!
//! Implements the receive half of design §7.1 pipeline 3 (`IO13`): coalesces
//! strictly safe, in-order, contiguous IPv4/TCP segments arriving from an
//! upstream network interface into guest-facing Hop 1 super-segments
//! (`[12-byte virtio_net_hdr][IPv4][TCP][payload]`) bounded by the 64 KiB
//! `virtio-net` ring slot budget ([`MAX_GRO_PACKET_BYTES`]).
//!
//! # Safety & Bounds
//! - `#![no_std]` (`extern crate alloc`), `#![forbid(unsafe_code)]`, panic-free
//!   checked arithmetic and slice indexing throughout.
//! - Fixed global flow-table capacity (`max_flows`), per-agent flow sub-quota
//!   (`max_flows_per_agent`, evicting the offending or heaviest agent first),
//!   per-flow segment cap (`max_segments`), byte cap (`max_coalesced_bytes <=
//!   65_524`), idle timeout (`idle_timeout_ns`), and max-age cap (`max_age_ns`).
//!   `65_524 = ARENA_NET_SLOT_SIZE (65_536) - VIRTIO_NET_HDR_LEN (12)` fits
//!   inside IPv4 `total_len: u16`, `IO10`'s `NET_MAX_PACKET_SIZE`, and `VG04`'s
//!   `NET_TOKEN_BUF_SIZE`.
//! - Always verifies the incoming IPv4 header checksum, and when
//!   `virtio_net_hdr.flags == 0` verifies the incoming TCP checksum in software
//!   (accepting RFC 1071 `0x0000`/`0xFFFF` equivalence) before buffering or
//!   coalescing. Failed segments flush any matching buffered flow and pass
//!   through untouched.
//! - Coalescing requires exact match of `(agent_id, src_ip, dst_ip, src_port,
//!   dst_port)`, `virtio_net_hdr.flags`, IPv4 `tos` (DSCP + ECN), `ttl`, `DF`,
//!   TCP `ack`, `window`, `urg_ptr`, exact TCP options bytes (so changing
//!   `TSval`/`TSecr` or SACK blocks flushes), exact wrap-around-safe sequence
//!   contiguity (`next_seq == seg_seq`), and uniform segment size (`gso_size`).
//! - Emits coalesced `GSO_TCPV4` super-segments with `VIRTIO_NET_HDR_F_NEEDS_CSUM`
//!   and an uncomplemented IPv4 pseudo-header sum per Virtio 1.2 §5.1.6.2 / §5.1.6.4.1.
//! - IPv4 options, fragmented packets, non-TCP, non-IPv4, already-GSO frames,
//!   zero-payload packets, segments with `payload > ext_mss`, malformed packets,
//!   and TCP packets carrying `SYN`, `FIN`, `RST`, `URG`, `ECE`, or `CWR` are
//!   never coalesced (structurally valid matching flows are flushed first to
//!   preserve FIFO/sequence order).
//! - Single-segment flows are emitted untouched without GSO wrapping.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use hv_abi::ARENA_NET_SLOT_SIZE;

use crate::net_backend::{
    VirtioNetHdr, IPV4_FRAG_MASK, IPV4_MIN_HDR_LEN, IP_PROTO_TCP, TCP_CSUM_OFFSET, TCP_MIN_HDR_LEN,
    VIRTIO_NET_HDR_F_KNOWN_MASK, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN,
};
use crate::upstream_net::{
    decode_rx_frame_with_mtu, ipv4_header_checksum, pseudo_header_sum_ipv4, tcp_checksum_ipv4,
    update_ipv4_header_checksum, UpstreamNetError, TCP_FLAG_PSH,
};

/// TCP header `ACK` control bit (`0x10`).
pub const TCP_FLAG_ACK: u8 = 0x10;

/// TCP header `URG` control bit (`0x20`).
pub const TCP_FLAG_URG: u8 = 0x20;

/// TCP header `ECE` control bit (`0x40`).
pub const TCP_FLAG_ECE: u8 = 0x40;

/// IPv4 header Don't Fragment (`DF`) bit within the flags/fragment word.
const IPV4_FLAG_DF: u16 = 0x4000;

/// Maximum TCP header length in bytes (`data_offset = 15 -> 60 bytes`).
const TCP_MAX_HDR_LEN: usize = 60;

/// Maximum TCP options length in bytes (`60 - 20 = 40`).
const TCP_MAX_OPTS_LEN: usize = TCP_MAX_HDR_LEN - TCP_MIN_HDR_LEN;

/// Maximum IPv4 packet size (excluding the 12-byte `virtio_net_hdr`) that
/// fits within the 64 KiB `virtio-net` arena slot / `VG04` token buffer budget
/// (`65_536 - 12 = 65_524 <= u16::MAX`).
pub const MAX_GRO_PACKET_BYTES: usize = ARENA_NET_SLOT_SIZE - VIRTIO_NET_HDR_LEN;

/// Minimum valid `max_coalesced_bytes` (minimum IPv4 + TCP header + 1 data byte).
pub const MIN_GRO_PACKET_BYTES: usize = IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN + 1;

/// Default maximum number of concurrently tracked GRO flows across all agents.
pub const DEFAULT_GRO_MAX_FLOWS: usize = 64;

/// Default per-agent flow quota preventing one agent from evicting others.
pub const DEFAULT_GRO_MAX_FLOWS_PER_AGENT: usize = 16;

/// Default maximum number of segments merged into a single super-segment.
pub const DEFAULT_GRO_MAX_SEGMENTS: usize = 64;

/// Default idle timeout before flushing a buffered GRO flow (1 ms).
pub const DEFAULT_GRO_IDLE_TIMEOUT_NS: u64 = 1_000_000;

/// Default maximum age from the first buffered segment before flushing (5 ms),
/// preventing trickled traffic from holding buffered data indefinitely.
pub const DEFAULT_GRO_MAX_AGE_NS: u64 = 5_000_000;

/// Configuration for [`GroTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroConfig {
    /// Maximum number of concurrent flows held in the table across all agents (`>= 1`).
    pub max_flows: usize,
    /// Maximum concurrent flows held for a single `agent_id` (`>= 1`; capped at
    /// `max_flows`). When exceeded, only that agent's oldest flow is evicted.
    pub max_flows_per_agent: usize,
    /// Maximum IPv4 packet byte length for a coalesced super-segment
    /// (`MIN_GRO_PACKET_BYTES..=MAX_GRO_PACKET_BYTES`).
    pub max_coalesced_bytes: usize,
    /// Maximum number of segments merged into one super-segment (`>= 2`).
    pub max_segments: usize,
    /// Idle timeout in nanoseconds before [`GroTable::flush_expired`] (or a
    /// subsequent arrival on the same flow) flushes a buffered flow (`>= 1`).
    pub idle_timeout_ns: u64,
    /// Maximum flow age in nanoseconds measured from the first buffered segment
    /// (`>= 1`), ensuring trickled traffic is bounded even if inter-packet gaps
    /// stay below `idle_timeout_ns`.
    pub max_age_ns: u64,
    /// External path L3 MTU cap enforced when decoding upstream Ethernet frames
    /// (`>= MIN_EXT_MTU` and `>= ext_mss + 40`; defaults to `ext_mss + 40`).
    pub ext_mtu: u16,
    /// External path TCP MSS cap; segments with payload exceeding `ext_mss`
    /// bypass coalescing so emitted `gso_size` always satisfies `IO10`
    /// (`0 < gso_size <= ext_mss`).
    pub ext_mss: u16,
}

impl GroConfig {
    /// Constructs a configuration using repository defaults for the given `ext_mss`
    /// (`ext_mtu` defaults to `ext_mss + 40`).
    pub const fn new(ext_mss: u16) -> Self {
        Self {
            max_flows: DEFAULT_GRO_MAX_FLOWS,
            max_flows_per_agent: DEFAULT_GRO_MAX_FLOWS_PER_AGENT,
            max_coalesced_bytes: MAX_GRO_PACKET_BYTES,
            max_segments: DEFAULT_GRO_MAX_SEGMENTS,
            idle_timeout_ns: DEFAULT_GRO_IDLE_TIMEOUT_NS,
            max_age_ns: DEFAULT_GRO_MAX_AGE_NS,
            ext_mtu: ext_mss.saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16),
            ext_mss,
        }
    }

    /// Overrides `ext_mtu` independently from `ext_mss` (must satisfy
    /// `ext_mtu >= MIN_EXT_MTU` and `ext_mtu >= ext_mss + 40`).
    pub const fn with_ext_mtu(mut self, ext_mtu: u16) -> Self {
        self.ext_mtu = ext_mtu;
        self
    }

    /// Validates all configuration invariants.
    pub const fn validate(&self) -> Result<(), GroError> {
        if self.max_flows == 0 {
            return Err(GroError::InvalidMaxFlows);
        }
        if self.max_flows_per_agent == 0 {
            return Err(GroError::InvalidMaxFlowsPerAgent);
        }
        if self.max_coalesced_bytes < MIN_GRO_PACKET_BYTES
            || self.max_coalesced_bytes > MAX_GRO_PACKET_BYTES
        {
            return Err(GroError::InvalidMaxCoalescedBytes);
        }
        if self.max_segments < 2 {
            return Err(GroError::InvalidMaxSegments);
        }
        if self.idle_timeout_ns == 0 {
            return Err(GroError::InvalidIdleTimeout);
        }
        if self.max_age_ns == 0 {
            return Err(GroError::InvalidMaxAge);
        }
        if self.ext_mss == 0 {
            return Err(GroError::InvalidExtMss);
        }
        if self.ext_mtu < hv_abi::MIN_EXT_MTU
            || self.ext_mtu
                < self
                    .ext_mss
                    .saturating_add((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16)
        {
            return Err(GroError::InvalidExtMtu);
        }
        Ok(())
    }
}

/// Configuration validation errors returned by [`GroTable::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroError {
    /// `max_flows` was `0`.
    InvalidMaxFlows,
    /// `max_flows_per_agent` was `0`.
    InvalidMaxFlowsPerAgent,
    /// `max_coalesced_bytes` was outside `MIN_GRO_PACKET_BYTES..=MAX_GRO_PACKET_BYTES`.
    InvalidMaxCoalescedBytes,
    /// `max_segments` was less than `2`.
    InvalidMaxSegments,
    /// `idle_timeout_ns` was `0`.
    InvalidIdleTimeout,
    /// `max_age_ns` was `0`.
    InvalidMaxAge,
    /// `ext_mss` was `0`.
    InvalidExtMss,
    /// `ext_mtu` was below `MIN_EXT_MTU` (`576`) or smaller than `ext_mss + 40`.
    InvalidExtMtu,
}

impl fmt::Display for GroError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidMaxFlows => "GRO max_flows must be at least 1",
            Self::InvalidMaxFlowsPerAgent => "GRO max_flows_per_agent must be at least 1",
            Self::InvalidMaxCoalescedBytes => {
                "GRO max_coalesced_bytes must be within MIN_GRO_PACKET_BYTES..=MAX_GRO_PACKET_BYTES"
            }
            Self::InvalidMaxSegments => "GRO max_segments must be at least 2",
            Self::InvalidIdleTimeout => "GRO idle_timeout_ns must be at least 1",
            Self::InvalidMaxAge => "GRO max_age_ns must be at least 1",
            Self::InvalidExtMss => "GRO ext_mss must be at least 1",
            Self::InvalidExtMtu => "GRO ext_mtu must be at least max(576, ext_mss + 40)",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for GroError {}

/// Flow identifier scoping GRO state per destination agent and IPv4/TCP 4-tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroFlowKey {
    /// Destination agent / partition ID (`P0Frame::agent_ids()`).
    pub agent_id: u16,
    /// IPv4 source address.
    pub src_ip: [u8; 4],
    /// IPv4 destination address.
    pub dst_ip: [u8; 4],
    /// TCP source port.
    pub src_port: u16,
    /// TCP destination port.
    pub dst_port: u16,
}

impl GroFlowKey {
    /// Constructs a new flow key.
    pub const fn new(
        agent_id: u16,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Self {
        Self {
            agent_id,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        }
    }
}

/// Guest-facing Hop 1 packet emitted by [`GroTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroPacket {
    /// Destination agent / partition ID.
    pub agent_id: u16,
    /// Hop 1 `virtio_net_hdr` (`GSO_NONE` for single/pass-through, `GSO_TCPV4` for coalesced).
    pub hdr: VirtioNetHdr,
    /// IPv4 (or pass-through) L3 payload bytes without the 12-byte `virtio_net_hdr`.
    pub payload: Vec<u8>,
    /// Number of input segments represented by this output (`>= 2` when coalesced).
    pub segment_count: usize,
}

impl GroPacket {
    /// Returns `true` if this packet is a coalesced `GSO_TCPV4` super-segment.
    pub const fn is_coalesced(&self) -> bool {
        self.segment_count >= 2
    }

    /// Encodes this packet as a Hop 1 wire frame (`[12-byte virtio_net_hdr][payload]`).
    pub fn encode_hop1_frame(&self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(VIRTIO_NET_HDR_LEN + self.payload.len());
        frame.extend_from_slice(&self.hdr.encode());
        frame.extend_from_slice(&self.payload);
        frame
    }
}

/// Cumulative counters tracked by [`GroTable`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroStats {
    /// Total input packets handed to [`GroTable::ingest`].
    pub packets_in: u64,
    /// Input packets appended onto an existing buffered flow.
    pub packets_coalesced: u64,
    /// Coalesced `GSO_TCPV4` super-segments emitted (`segment_count >= 2`).
    pub super_segments_out: u64,
    /// Single-segment buffered flows emitted untouched (`segment_count == 1`).
    pub single_packets_out: u64,
    /// Ineligible or malformed packets passed through without coalescing.
    pub passthrough_packets: u64,
    /// Flows flushed because a segment carried `PSH`.
    pub flushes_psh: u64,
    /// Flows flushed due to header/ECN/TTL/DF/options/ack/window/flags mismatch.
    pub flushes_mismatch: u64,
    /// Flows flushed due to out-of-order, gap, or duplicate TCP sequence number.
    pub flushes_ooo_or_dup: u64,
    /// Flows flushed because a packet carried `SYN`/`FIN`/`RST`/`URG`/`ECE`/`CWR`
    /// or lacked `ACK`.
    pub flushes_control: u64,
    /// Flows flushed because a short trailing segment (or size change) arrived.
    pub flushes_short_segment: u64,
    /// Flows flushed because adding the next segment would exceed byte/segment limits.
    pub flushes_size_cap: u64,
    /// Flows flushed due to idle timeout expiration.
    pub flushes_timeout: u64,
    /// Flows flushed due to table-full eviction (`max_flows`).
    pub flushes_eviction: u64,
    /// Flows flushed by explicit `flush_all`, `flush_flow`, or `flush_agent` calls.
    pub flushes_explicit: u64,
}

/// Parsed metadata for a valid, unfragmented IPv4/TCP packet without IPv4 options.
struct ParsedTcp<'a> {
    key: GroFlowKey,
    ip_tos: u8,
    ip_ttl: u8,
    ip_df: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    tcp_options: &'a [u8],
    seq: u32,
    ack: u32,
    tcp_flags: u8,
    window: u16,
    urg_ptr: u16,
    tcp_payload: &'a [u8],
}

impl<'a> ParsedTcp<'a> {
    fn has_psh(&self) -> bool {
        (self.tcp_flags & TCP_FLAG_PSH) != 0
    }

    fn is_coalesce_flags(&self) -> bool {
        self.tcp_flags == TCP_FLAG_ACK || self.tcp_flags == (TCP_FLAG_ACK | TCP_FLAG_PSH)
    }
}

/// Active buffered flow state.
struct FlowEntry {
    orig_hdr: VirtioNetHdr,
    ip_tos: u8,
    ip_ttl: u8,
    ip_df: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    tcp_options: [u8; TCP_MAX_OPTS_LEN],
    tcp_options_len: u8,
    ack: u32,
    window: u16,
    urg_ptr: u16,
    next_seq: u32,
    gso_size: u16,
    accumulated_psh: bool,
    segment_count: usize,
    first_ts_ns: u64,
    last_ts_ns: u64,
    insert_seq: u64,
    buf: Vec<u8>,
}

impl FlowEntry {
    fn options(&self) -> &[u8] {
        &self.tcp_options[..usize::from(self.tcp_options_len)]
    }

    fn matches_headers(&self, hdr: VirtioNetHdr, seg: &ParsedTcp<'_>) -> bool {
        self.orig_hdr.flags == hdr.flags
            && self.ip_tos == seg.ip_tos
            && self.ip_ttl == seg.ip_ttl
            && self.ip_df == seg.ip_df
            && self.ip_hdr_len == seg.ip_hdr_len
            && self.tcp_hdr_len == seg.tcp_hdr_len
            && self.options() == seg.tcp_options
            && self.ack == seg.ack
            && self.window == seg.window
            && self.urg_ptr == seg.urg_ptr
    }

    fn into_packet(mut self, agent_id: u16, stats: &mut GroStats) -> GroPacket {
        if self.segment_count <= 1 {
            stats.single_packets_out = stats.single_packets_out.saturating_add(1);
            return GroPacket {
                agent_id,
                hdr: self.orig_hdr,
                payload: self.buf,
                segment_count: self.segment_count,
            };
        }

        let total_len = self.buf.len();
        let ip_len = self.ip_hdr_len;
        let tcp_len = self.tcp_hdr_len;
        let combined_hdr = ip_len + tcp_len;

        // Update IPv4 total_len and header checksum.
        let total_len_bytes = (total_len as u16).to_be_bytes();
        self.buf[2] = total_len_bytes[0];
        self.buf[3] = total_len_bytes[1];
        let _ = update_ipv4_header_checksum(&mut self.buf[..ip_len]);

        // Preserve PSH from the tail segment if any.
        if self.accumulated_psh {
            self.buf[ip_len + 13] |= TCP_FLAG_PSH;
        }

        // Virtio 1.2 §5.1.6.2 / §5.1.6.4.1 require NEEDS_CSUM whenever gso_type != NONE.
        let src = [self.buf[12], self.buf[13], self.buf[14], self.buf[15]];
        let dst = [self.buf[16], self.buf[17], self.buf[18], self.buf[19]];
        let l4_len = (total_len - ip_len) as u16;
        let mut sum = pseudo_header_sum_ipv4(src, dst, IP_PROTO_TCP, l4_len);
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let pseudo_bytes = (sum as u16).to_be_bytes();
        self.buf[ip_len + 16] = pseudo_bytes[0];
        self.buf[ip_len + 17] = pseudo_bytes[1];

        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: combined_hdr as u16,
            gso_size: self.gso_size,
            csum_start: ip_len as u16,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 1,
        };

        stats.super_segments_out = stats.super_segments_out.saturating_add(1);
        GroPacket {
            agent_id,
            hdr,
            payload: self.buf,
            segment_count: self.segment_count,
        }
    }
}

/// Fixed-capacity IPv4/TCP GRO coalescing engine.
pub struct GroTable {
    config: GroConfig,
    flows: BTreeMap<GroFlowKey, FlowEntry>,
    next_insert_seq: u64,
    stats: GroStats,
}

impl GroTable {
    /// Creates a new [`GroTable`] after validating `config`.
    pub fn new(config: GroConfig) -> Result<Self, GroError> {
        config.validate()?;
        Ok(Self {
            config,
            flows: BTreeMap::new(),
            next_insert_seq: 0,
            stats: GroStats::default(),
        })
    }

    /// Returns the active [`GroConfig`].
    pub const fn config(&self) -> GroConfig {
        self.config
    }

    /// Returns cumulative [`GroStats`].
    pub const fn stats(&self) -> GroStats {
        self.stats
    }

    /// Returns the number of currently buffered flows.
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Ingests a guest-facing Hop 1 packet (`hdr` + L3 `payload`) arriving at `now_ns`.
    ///
    /// Returns zero, one, or two emitted packets in strict FIFO/sequence order.
    pub fn ingest(
        &mut self,
        agent_id: u16,
        hdr: VirtioNetHdr,
        payload: &[u8],
        now_ns: u64,
    ) -> Vec<GroPacket> {
        let mut out = Vec::new();
        self.ingest_into(agent_id, hdr, payload, now_ns, &mut out);
        out
    }

    /// Appends emitted packets from ingesting `(agent_id, hdr, payload, now_ns)` into `out`.
    pub fn ingest_into(
        &mut self,
        agent_id: u16,
        hdr: VirtioNetHdr,
        payload: &[u8],
        now_ns: u64,
        out: &mut Vec<GroPacket>,
    ) {
        self.stats.packets_in = self.stats.packets_in.saturating_add(1);

        // Validate virtio_net_hdr eligibility: only GSO_NONE with valid non-conflicting
        // flags and gso_size == 0 may enter GRO. If an ineligible packet still carries
        // a valid unfragmented IPv4/TCP 4-tuple, flush any matching buffered flow first
        // so the older segment is never reordered behind the newer pass-through packet.
        if !hdr_eligible_for_gro(hdr) {
            if let Some((key, _)) = parse_ipv4_tcp_key(agent_id, payload) {
                self.flush_existing_for_passthrough(key, now_ns, out);
            }
            self.push_passthrough(agent_id, hdr, payload, out);
            return;
        }

        // Parse IPv4 + TCP strictly; reject IPv4 options, fragments, non-IPv4, non-TCP,
        // oversized packets, and malformed lengths. Flush any matching buffered flow
        // first if the packet still carries a valid unfragmented IPv4/TCP 4-tuple
        // (e.g. IPv4 options, reserved TCP bits, or mismatched hdr_len/csum_*).
        let Some(seg) = parse_ipv4_tcp(agent_id, hdr, payload) else {
            if let Some((key, _)) = parse_ipv4_tcp_key(agent_id, payload) {
                self.flush_existing_for_passthrough(key, now_ns, out);
            }
            self.push_passthrough(agent_id, hdr, payload, out);
            return;
        };

        // If the matching flow has already timed out, flush it before handling `seg`.
        if let Some(existing) = self.flows.get(&seg.key) {
            if self.is_expired(existing, now_ns) {
                self.flush_key_with(seg.key, out, |s| {
                    s.flushes_timeout = s.flushes_timeout.saturating_add(1);
                });
            }
        }

        // Control packets (SYN/FIN/RST/URG/ECE/CWR or missing ACK) flush any pending
        // flow for the same key and pass through immediately.
        if !seg.is_coalesce_flags() {
            if self.flows.contains_key(&seg.key) {
                self.flush_key_with(seg.key, out, |s| {
                    s.flushes_control = s.flushes_control.saturating_add(1);
                });
            }
            self.push_passthrough(agent_id, hdr, payload, out);
            return;
        }

        // Zero-payload packets or segments larger than `ext_mss` cannot be coalesced
        // into a valid GSO_TCPV4 super-segment (`IO10` enforces `0 < gso_size <= ext_mss`).
        // Flush any matching flow first to preserve ordering.
        let seg_payload_len = seg.tcp_payload.len();
        if seg_payload_len == 0 || seg_payload_len > usize::from(self.config.ext_mss) {
            if self.flows.contains_key(&seg.key) {
                self.flush_key_with(seg.key, out, |s| {
                    s.flushes_mismatch = s.flushes_mismatch.saturating_add(1);
                });
            }
            self.push_passthrough(agent_id, hdr, payload, out);
            return;
        }

        // If an active flow exists for this key, verify all coalescing preconditions.
        if let Some(entry) = self.flows.get(&seg.key) {
            enum Action {
                Coalesce,
                FlushMismatch,
                FlushOooOrDup,
                FlushShortSegment { emit_immediately: bool },
                FlushSizeCap,
            }

            let action = if !entry.matches_headers(hdr, &seg) {
                Action::FlushMismatch
            } else if seg.seq != entry.next_seq {
                Action::FlushOooOrDup
            } else {
                let gso_size = usize::from(entry.gso_size);
                if seg_payload_len < gso_size {
                    // Short trailing segment: flush uniform super-segment and emit tail after.
                    Action::FlushShortSegment {
                        emit_immediately: true,
                    }
                } else if seg_payload_len > gso_size {
                    // First segment was shorter than this one: flush it, buffer new segment.
                    Action::FlushShortSegment {
                        emit_immediately: false,
                    }
                } else if entry
                    .buf
                    .len()
                    .checked_add(seg_payload_len)
                    .is_none_or(|n| n > self.config.max_coalesced_bytes)
                {
                    Action::FlushSizeCap
                } else {
                    Action::Coalesce
                }
            };

            match action {
                Action::Coalesce => {
                    let flush_now = {
                        let Some(entry) = self.flows.get_mut(&seg.key) else {
                            return;
                        };
                        entry.buf.extend_from_slice(seg.tcp_payload);
                        entry.next_seq = entry.next_seq.wrapping_add(seg_payload_len as u32);
                        entry.segment_count = entry.segment_count.saturating_add(1);
                        entry.last_ts_ns = now_ns;
                        entry.accumulated_psh |= seg.has_psh();
                        self.stats.packets_coalesced =
                            self.stats.packets_coalesced.saturating_add(1);

                        if seg.has_psh() {
                            Some(FlushReason::Psh)
                        } else if entry.segment_count >= self.config.max_segments {
                            Some(FlushReason::SizeCap)
                        } else {
                            None
                        }
                    };
                    if let Some(reason) = flush_now {
                        self.flush_key_reason(seg.key, reason, out);
                    }
                    return;
                }
                Action::FlushMismatch => {
                    self.flush_key_with(seg.key, out, |s| {
                        s.flushes_mismatch = s.flushes_mismatch.saturating_add(1);
                    });
                }
                Action::FlushOooOrDup => {
                    self.flush_key_with(seg.key, out, |s| {
                        s.flushes_ooo_or_dup = s.flushes_ooo_or_dup.saturating_add(1);
                    });
                }
                Action::FlushShortSegment { emit_immediately } => {
                    self.flush_key_with(seg.key, out, |s| {
                        s.flushes_short_segment = s.flushes_short_segment.saturating_add(1);
                    });
                    if emit_immediately {
                        self.stats.single_packets_out =
                            self.stats.single_packets_out.saturating_add(1);
                        out.push(GroPacket {
                            agent_id,
                            hdr,
                            payload: payload.to_vec(),
                            segment_count: 1,
                        });
                        return;
                    }
                }
                Action::FlushSizeCap => {
                    self.flush_key_with(seg.key, out, |s| {
                        s.flushes_size_cap = s.flushes_size_cap.saturating_add(1);
                    });
                }
            }
        }

        // No active flow for this key. Do not buffer a standalone PSH segment.
        if seg.has_psh() {
            self.stats.single_packets_out = self.stats.single_packets_out.saturating_add(1);
            out.push(GroPacket {
                agent_id,
                hdr,
                payload: payload.to_vec(),
                segment_count: 1,
            });
            return;
        }

        // Also do not buffer if the single packet already exceeds max_coalesced_bytes.
        if payload.len() > self.config.max_coalesced_bytes {
            self.push_passthrough(agent_id, hdr, payload, out);
            return;
        }

        // Enforce per-agent flow quota first, then global capacity by evicting the
        // heaviest agent's oldest flow deterministically.
        self.evict_if_needed(agent_id, out);

        let mut tcp_options = [0u8; TCP_MAX_OPTS_LEN];
        let opt_len = seg.tcp_options.len();
        tcp_options[..opt_len].copy_from_slice(seg.tcp_options);

        let insert_seq = self.next_insert_seq;
        self.next_insert_seq = self.next_insert_seq.wrapping_add(1);

        let entry = FlowEntry {
            orig_hdr: hdr,
            ip_tos: seg.ip_tos,
            ip_ttl: seg.ip_ttl,
            ip_df: seg.ip_df,
            ip_hdr_len: seg.ip_hdr_len,
            tcp_hdr_len: seg.tcp_hdr_len,
            tcp_options,
            tcp_options_len: opt_len as u8,
            ack: seg.ack,
            window: seg.window,
            urg_ptr: seg.urg_ptr,
            next_seq: seg.seq.wrapping_add(seg_payload_len as u32),
            gso_size: seg_payload_len as u16,
            accumulated_psh: false,
            segment_count: 1,
            first_ts_ns: now_ns,
            last_ts_ns: now_ns,
            insert_seq,
            buf: payload.to_vec(),
        };
        self.flows.insert(seg.key, entry);
    }

    /// Convenience wrapper accepting a raw Hop 1 frame (`[12-byte virtio_net_hdr][IPv4...]`).
    ///
    /// Frames shorter than [`VIRTIO_NET_HDR_LEN`] are passed through untouched
    /// with a zeroed header so `IO10` handles the drop accounting uniformly.
    pub fn ingest_hop1_frame(
        &mut self,
        agent_id: u16,
        raw_frame: &[u8],
        now_ns: u64,
    ) -> Vec<GroPacket> {
        let Ok(raw_hdr) = raw_frame
            .get(..VIRTIO_NET_HDR_LEN)
            .ok_or(())
            .and_then(|s| <[u8; VIRTIO_NET_HDR_LEN]>::try_from(s).map_err(|_| ()))
        else {
            self.stats.packets_in = self.stats.packets_in.saturating_add(1);
            let mut out = Vec::with_capacity(1);
            self.push_passthrough(agent_id, VirtioNetHdr::default(), raw_frame, &mut out);
            return out;
        };
        let hdr = VirtioNetHdr::decode(&raw_hdr);
        self.ingest(agent_id, hdr, &raw_frame[VIRTIO_NET_HDR_LEN..], now_ns)
    }

    /// Decodes a Hop 2 upstream Ethernet Rx frame (`[12-byte virtio_net_hdr][14-byte Eth][L3...]`)
    /// using `IO11`'s [`decode_rx_frame_with_mtu`] (stripping `ETH_HDR_LEN`, lowering offsets by
    /// 14, validating against `config.ext_mtu`/`config.ext_mss`, and clamping MSS) and feeds the
    /// resulting Hop 1 L3 packet into [`Self::ingest`].
    pub fn ingest_upstream_eth_frame(
        &mut self,
        agent_id: u16,
        raw_eth_frame: &[u8],
        now_ns: u64,
    ) -> Result<Vec<GroPacket>, UpstreamNetError> {
        let decoded =
            decode_rx_frame_with_mtu(raw_eth_frame, self.config.ext_mtu, self.config.ext_mss)?;
        Ok(self.ingest(agent_id, decoded.hdr, &decoded.l3_payload, now_ns))
    }

    /// Flushes all flows whose idle duration (`now_ns - last_ts_ns`) is at least
    /// `config.idle_timeout_ns` or whose total age (`now_ns - first_ts_ns`) is at
    /// least `config.max_age_ns`, emitted in deterministic oldest-first order.
    pub fn flush_expired(&mut self, now_ns: u64) -> Vec<GroPacket> {
        let mut expired: Vec<(u64, u64, GroFlowKey)> = self
            .flows
            .iter()
            .filter(|(_, entry)| self.is_expired(entry, now_ns))
            .map(|(key, entry)| (entry.last_ts_ns, entry.insert_seq, *key))
            .collect();
        expired.sort_unstable();

        let mut out = Vec::with_capacity(expired.len());
        for (_, _, key) in expired {
            self.flush_key_with(key, &mut out, |s| {
                s.flushes_timeout = s.flushes_timeout.saturating_add(1);
            });
        }
        out
    }

    /// Flushes a single flow by key, if present.
    pub fn flush_flow(&mut self, key: GroFlowKey) -> Option<GroPacket> {
        let entry = self.flows.remove(&key)?;
        self.stats.flushes_explicit = self.stats.flushes_explicit.saturating_add(1);
        Some(entry.into_packet(key.agent_id, &mut self.stats))
    }

    /// Flushes all buffered flows belonging to `agent_id` in deterministic oldest-first order.
    pub fn flush_agent(&mut self, agent_id: u16) -> Vec<GroPacket> {
        let mut matching: Vec<(u64, u64, GroFlowKey)> = self
            .flows
            .iter()
            .filter(|(key, _)| key.agent_id == agent_id)
            .map(|(key, entry)| (entry.last_ts_ns, entry.insert_seq, *key))
            .collect();
        matching.sort_unstable();

        let mut out = Vec::with_capacity(matching.len());
        for (_, _, key) in matching {
            self.flush_key_with(key, &mut out, |s| {
                s.flushes_explicit = s.flushes_explicit.saturating_add(1);
            });
        }
        out
    }

    /// Flushes every buffered flow in deterministic oldest-first order.
    pub fn flush_all(&mut self) -> Vec<GroPacket> {
        let mut all: Vec<(u64, u64, GroFlowKey)> = self
            .flows
            .iter()
            .map(|(key, entry)| (entry.last_ts_ns, entry.insert_seq, *key))
            .collect();
        all.sort_unstable();

        let mut out = Vec::with_capacity(all.len());
        for (_, _, key) in all {
            self.flush_key_with(key, &mut out, |s| {
                s.flushes_explicit = s.flushes_explicit.saturating_add(1);
            });
        }
        out
    }

    fn is_expired(&self, entry: &FlowEntry, now_ns: u64) -> bool {
        now_ns.saturating_sub(entry.last_ts_ns) >= self.config.idle_timeout_ns
            || now_ns.saturating_sub(entry.first_ts_ns) >= self.config.max_age_ns
    }

    fn effective_max_flows_per_agent(&self) -> usize {
        self.config.max_flows_per_agent.min(self.config.max_flows)
    }

    fn evict_if_needed(&mut self, agent_id: u16, out: &mut Vec<GroPacket>) {
        let per_agent_cap = self.effective_max_flows_per_agent();
        let agent_flow_count = self
            .flows
            .keys()
            .filter(|key| key.agent_id == agent_id)
            .count();

        let victim = if agent_flow_count >= per_agent_cap {
            // Evict the offending agent's own oldest flow so it cannot evict others.
            self.oldest_flow_for_agent(agent_id)
        } else if self.flows.len() >= self.config.max_flows {
            // Global table is full: evict the oldest flow belonging to the heaviest
            // agent (breaking ties by oldest `(last_ts_ns, insert_seq)`).
            let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
            for key in self.flows.keys() {
                *counts.entry(key.agent_id).or_insert(0) += 1;
            }
            let max_count = counts.values().copied().max().unwrap_or(0);
            self.flows
                .iter()
                .filter(|(key, _)| counts.get(&key.agent_id).copied().unwrap_or(0) == max_count)
                .min_by_key(|(_, entry)| (entry.last_ts_ns, entry.insert_seq))
                .map(|(key, _)| *key)
        } else {
            None
        };

        if let Some(key) = victim {
            self.flush_key_with(key, out, |s| {
                s.flushes_eviction = s.flushes_eviction.saturating_add(1);
            });
        }
    }

    fn oldest_flow_for_agent(&self, agent_id: u16) -> Option<GroFlowKey> {
        self.flows
            .iter()
            .filter(|(key, _)| key.agent_id == agent_id)
            .min_by_key(|(_, entry)| (entry.last_ts_ns, entry.insert_seq))
            .map(|(key, _)| *key)
    }

    fn flush_key_reason(&mut self, key: GroFlowKey, reason: FlushReason, out: &mut Vec<GroPacket>) {
        self.flush_key_with(key, out, |s| match reason {
            FlushReason::Psh => s.flushes_psh = s.flushes_psh.saturating_add(1),
            FlushReason::SizeCap => s.flushes_size_cap = s.flushes_size_cap.saturating_add(1),
        });
    }

    fn flush_key_with<F>(&mut self, key: GroFlowKey, out: &mut Vec<GroPacket>, bump: F)
    where
        F: FnOnce(&mut GroStats),
    {
        if let Some(entry) = self.flows.remove(&key) {
            bump(&mut self.stats);
            out.push(entry.into_packet(key.agent_id, &mut self.stats));
        }
    }

    fn flush_existing_for_passthrough(
        &mut self,
        key: GroFlowKey,
        now_ns: u64,
        out: &mut Vec<GroPacket>,
    ) {
        let Some(existing) = self.flows.get(&key) else {
            return;
        };
        let expired = self.is_expired(existing, now_ns);
        self.flush_key_with(key, out, |s| {
            if expired {
                s.flushes_timeout = s.flushes_timeout.saturating_add(1);
            } else {
                s.flushes_mismatch = s.flushes_mismatch.saturating_add(1);
            }
        });
    }

    fn push_passthrough(
        &mut self,
        agent_id: u16,
        hdr: VirtioNetHdr,
        payload: &[u8],
        out: &mut Vec<GroPacket>,
    ) {
        self.stats.passthrough_packets = self.stats.passthrough_packets.saturating_add(1);
        out.push(GroPacket {
            agent_id,
            hdr,
            payload: payload.to_vec(),
            segment_count: 1,
        });
    }
}

#[derive(Clone, Copy)]
enum FlushReason {
    Psh,
    SizeCap,
}

/// Checks whether a `virtio_net_hdr` is safe to enter GRO coalescing.
const fn hdr_eligible_for_gro(hdr: VirtioNetHdr) -> bool {
    if (hdr.flags & !VIRTIO_NET_HDR_F_KNOWN_MASK) != 0 {
        return false;
    }
    // Reject conflicting NEEDS_CSUM | DATA_VALID.
    if (hdr.flags & VIRTIO_NET_HDR_F_KNOWN_MASK) == VIRTIO_NET_HDR_F_KNOWN_MASK {
        return false;
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE || hdr.gso_size != 0 {
        return false;
    }
    // Keep compatibility with VG04 single-buffer Rx.
    if hdr.num_buffers > 1 {
        return false;
    }
    true
}

/// Extracts the [`GroFlowKey`] and IPv4 header length from a structurally valid,
/// unfragmented IPv4/TCP packet (allowing IPv4 options and arbitrary TCP flags /
/// `virtio_net_hdr` fields so callers can flush matching flows before pass-through).
fn parse_ipv4_tcp_key(agent_id: u16, payload: &[u8]) -> Option<(GroFlowKey, usize)> {
    if payload.len() < IPV4_MIN_HDR_LEN {
        return None;
    }
    if (payload[0] >> 4) != 4 {
        return None;
    }
    let ip_hdr_len = usize::from(payload[0] & 0x0F) * 4;
    if ip_hdr_len < IPV4_MIN_HDR_LEN || ip_hdr_len > payload.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len != payload.len() || total_len < ip_hdr_len {
        return None;
    }
    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    if (flags_frag & IPV4_FRAG_MASK) != 0 {
        return None;
    }
    if payload[9] != IP_PROTO_TCP {
        return None;
    }
    let tcp_min_end = ip_hdr_len.checked_add(TCP_MIN_HDR_LEN)?;
    if tcp_min_end > payload.len() {
        return None;
    }
    let tcp_hdr = &payload[ip_hdr_len..];
    let src_ip = [payload[12], payload[13], payload[14], payload[15]];
    let dst_ip = [payload[16], payload[17], payload[18], payload[19]];
    let src_port = u16::from_be_bytes([tcp_hdr[0], tcp_hdr[1]]);
    let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
    Some((
        GroFlowKey::new(agent_id, src_ip, dst_ip, src_port, dst_port),
        ip_hdr_len,
    ))
}

/// Compares two RFC 1071 one's-complement checksums, treating `0x0000` and
/// `0xFFFF` as equivalent (`+0` / `-0`).
#[inline]
const fn csums_match_rfc1071(stored: u16, computed: u16) -> bool {
    stored == computed || (stored == 0 && computed == 0xFFFF) || (stored == 0xFFFF && computed == 0)
}

/// Strictly parses an unfragmented IPv4/TCP packet without IPv4 options.
///
/// Always verifies the IPv4 header checksum, and verifies the TCP checksum
/// in software whenever `hdr.flags == 0` (neither `DATA_VALID` nor `NEEDS_CSUM`).
/// Returns `None` for non-IPv4, IPv4 options, fragments, non-TCP, truncated
/// headers, length mismatches, checksum failures, or invalid `hdr_len`/`csum_*`
/// metadata.
fn parse_ipv4_tcp<'a>(
    agent_id: u16,
    hdr: VirtioNetHdr,
    payload: &'a [u8],
) -> Option<ParsedTcp<'a>> {
    if payload.len() > MAX_GRO_PACKET_BYTES {
        return None;
    }
    let (key, ip_hdr_len) = parse_ipv4_tcp_key(agent_id, payload)?;
    // Reject IPv4 options cleanly (pass through uncoalesced).
    if ip_hdr_len != IPV4_MIN_HDR_LEN {
        return None;
    }
    let stored_ip_csum = u16::from_be_bytes([payload[10], payload[11]]);
    let expected_ip_csum = ipv4_header_checksum(&payload[..ip_hdr_len]).ok()?;
    if !csums_match_rfc1071(stored_ip_csum, expected_ip_csum) {
        return None;
    }
    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    let ip_tos = payload[1];
    let ip_ttl = payload[8];
    let ip_df = (flags_frag & IPV4_FLAG_DF) != 0;

    let tcp_hdr = &payload[ip_hdr_len..];
    // Reject non-zero reserved/NS bits in byte 12 low nibble.
    if (tcp_hdr[12] & 0x0F) != 0 {
        return None;
    }
    let tcp_hdr_len = usize::from(tcp_hdr[12] >> 4) * 4;
    if !(TCP_MIN_HDR_LEN..=TCP_MAX_HDR_LEN).contains(&tcp_hdr_len) {
        return None;
    }
    let combined_hdr = ip_hdr_len.checked_add(tcp_hdr_len)?;
    if combined_hdr > payload.len() {
        return None;
    }
    if hdr.hdr_len != 0 && usize::from(hdr.hdr_len) != combined_hdr {
        return None;
    }
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0
        && (usize::from(hdr.csum_start) != ip_hdr_len || hdr.csum_offset != TCP_CSUM_OFFSET)
    {
        return None;
    }
    // When upstream neither verified (DATA_VALID) nor deferred (NEEDS_CSUM)
    // the L4 checksum, verify TCP checksum in software so corrupt bytes are
    // never laundered into a coalesced GSO_TCPV4 super-segment.
    if hdr.flags == 0 {
        let stored_tcp_csum = u16::from_be_bytes([tcp_hdr[16], tcp_hdr[17]]);
        let expected_tcp_csum =
            tcp_checksum_ipv4(&payload[..ip_hdr_len], &payload[ip_hdr_len..]).ok()?;
        if !csums_match_rfc1071(stored_tcp_csum, expected_tcp_csum) {
            return None;
        }
    }

    let seq = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let ack = u32::from_be_bytes([tcp_hdr[8], tcp_hdr[9], tcp_hdr[10], tcp_hdr[11]]);
    let tcp_flags = tcp_hdr[13];
    let window = u16::from_be_bytes([tcp_hdr[14], tcp_hdr[15]]);
    let urg_ptr = u16::from_be_bytes([tcp_hdr[18], tcp_hdr[19]]);
    let tcp_options = &payload[ip_hdr_len + TCP_MIN_HDR_LEN..combined_hdr];
    let tcp_payload = &payload[combined_hdr..];

    Some(ParsedTcp {
        key,
        ip_tos,
        ip_ttl,
        ip_df,
        ip_hdr_len,
        tcp_hdr_len,
        tcp_options,
        seq,
        ack,
        tcp_flags,
        window,
        urg_ptr,
        tcp_payload,
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::net_backend::{
        validate_and_clamp_frame, NetDirection, TCP_FLAG_SYN, VIRTIO_NET_HDR_F_DATA_VALID,
    };
    use crate::upstream_net::{
        fold_ones_complement, ones_complement_sum_add, segment_tcp_ipv4, EthernetHdr,
        ETH_TYPE_IPV4, IP_PROTO_UDP, TCP_FLAG_CWR, TCP_FLAG_FIN, TCP_FLAG_RST,
    };

    const EXT_MSS: u16 = 1460;
    const SRC_IP: [u8; 4] = [198, 51, 100, 10];
    const DST_IP: [u8; 4] = [10, 0, 2, 2];
    const SRC_PORT: u16 = 443;
    const DST_PORT: u16 = 50_000;

    #[derive(Clone)]
    struct SegSpec<'a> {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        tos: u8,
        ttl: u8,
        df: bool,
        ip_opts: &'a [u8],
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        urg_ptr: u16,
        tcp_opts: &'a [u8],
        payload: &'a [u8],
    }

    impl<'a> SegSpec<'a> {
        fn new(seq: u32, payload: &'a [u8]) -> Self {
            Self {
                src_ip: SRC_IP,
                dst_ip: DST_IP,
                src_port: SRC_PORT,
                dst_port: DST_PORT,
                tos: 0,
                ttl: 64,
                df: true,
                ip_opts: &[],
                seq,
                ack: 1000,
                flags: TCP_FLAG_ACK,
                window: 65_535,
                urg_ptr: 0,
                tcp_opts: &[],
                payload,
            }
        }

        fn build(&self) -> Vec<u8> {
            assert_eq!(self.ip_opts.len() % 4, 0);
            assert_eq!(self.tcp_opts.len() % 4, 0);
            let ip_hdr_len = IPV4_MIN_HDR_LEN + self.ip_opts.len();
            let tcp_hdr_len = TCP_MIN_HDR_LEN + self.tcp_opts.len();
            let total_len = ip_hdr_len + tcp_hdr_len + self.payload.len();
            let mut pkt = vec![0u8; total_len];

            pkt[0] = 0x40 | ((ip_hdr_len / 4) as u8);
            pkt[1] = self.tos;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
            let flags_frag: u16 = if self.df { IPV4_FLAG_DF } else { 0 };
            pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            pkt[8] = self.ttl;
            pkt[9] = IP_PROTO_TCP;
            pkt[12..16].copy_from_slice(&self.src_ip);
            pkt[16..20].copy_from_slice(&self.dst_ip);
            pkt[20..ip_hdr_len].copy_from_slice(self.ip_opts);
            update_ipv4_header_checksum(&mut pkt[..ip_hdr_len]).unwrap();

            let tcp = &mut pkt[ip_hdr_len..];
            tcp[0..2].copy_from_slice(&self.src_port.to_be_bytes());
            tcp[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&self.seq.to_be_bytes());
            tcp[8..12].copy_from_slice(&self.ack.to_be_bytes());
            tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
            tcp[13] = self.flags;
            tcp[14..16].copy_from_slice(&self.window.to_be_bytes());
            tcp[18..20].copy_from_slice(&self.urg_ptr.to_be_bytes());
            tcp[TCP_MIN_HDR_LEN..tcp_hdr_len].copy_from_slice(self.tcp_opts);
            tcp[tcp_hdr_len..].copy_from_slice(self.payload);

            let csum = tcp_checksum_ipv4(&pkt[..ip_hdr_len], &pkt[ip_hdr_len..]).unwrap();
            pkt[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&csum.to_be_bytes());
            pkt
        }
    }

    fn plain_hdr() -> VirtioNetHdr {
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        }
    }

    fn validate_with_io10_and_vg04(pkt: &GroPacket, ext_mss: u16) {
        let mut frame = pkt.encode_hop1_frame();
        validate_and_clamp_frame(NetDirection::Rx, ext_mss, &mut frame)
            .expect("IO10 validate_and_clamp_frame must accept GRO output");

        let vg_hdr = virtio_guest::VirtioNetHdr::decode(&frame[..VIRTIO_NET_HDR_LEN]).unwrap();
        vg_hdr
            .validate_rx(pkt.payload.len())
            .expect("VG04 validate_rx must accept GRO output");
    }

    fn verify_tcp_payload_bytes(pkt: &GroPacket) -> &[u8] {
        let ip_len = usize::from(pkt.payload[0] & 0x0F) * 4;
        let tcp_len = usize::from(pkt.payload[ip_len + 12] >> 4) * 4;
        &pkt.payload[ip_len + tcp_len..]
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert_eq!(
            GroTable::new(GroConfig {
                max_flows: 0,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxFlows)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                max_flows_per_agent: 0,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxFlowsPerAgent)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                max_coalesced_bytes: MIN_GRO_PACKET_BYTES - 1,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxCoalescedBytes)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                max_coalesced_bytes: MAX_GRO_PACKET_BYTES + 1,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxCoalescedBytes)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                max_segments: 1,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxSegments)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                idle_timeout_ns: 0,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidIdleTimeout)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                max_age_ns: 0,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidMaxAge)
        );
        assert_eq!(
            GroTable::new(GroConfig {
                ext_mss: 0,
                ..GroConfig::new(EXT_MSS)
            })
            .err(),
            Some(GroError::InvalidExtMss)
        );
    }

    #[test]
    fn coalesces_in_order_segments_and_roundtrips_io10_vg04_io11() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let data: Vec<u8> = (0..(4 * 1000)).map(|i| (i & 0xFF) as u8).collect();
        let mut emitted = Vec::new();

        for i in 0..4 {
            let chunk = &data[i * 1000..(i + 1) * 1000];
            let mut spec = SegSpec::new(100 + (i * 1000) as u32, chunk);
            if i == 3 {
                spec.flags = TCP_FLAG_ACK | TCP_FLAG_PSH;
            }
            emitted.extend(gro.ingest(1, plain_hdr(), &spec.build(), 100 + i as u64));
        }

        assert_eq!(gro.active_flows(), 0);
        assert_eq!(emitted.len(), 1);
        let super_seg = &emitted[0];
        assert!(super_seg.is_coalesced());
        assert_eq!(super_seg.segment_count, 4);
        assert_eq!(super_seg.hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(super_seg.hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(super_seg.hdr.hdr_len, 40);
        assert_eq!(super_seg.hdr.gso_size, 1000);
        assert_eq!(super_seg.hdr.csum_start, 20);
        assert_eq!(super_seg.hdr.csum_offset, TCP_CSUM_OFFSET);
        assert_eq!(super_seg.hdr.num_buffers, 1);
        assert_eq!(verify_tcp_payload_bytes(super_seg), data.as_slice());
        assert_eq!(super_seg.payload[20 + 13], TCP_FLAG_ACK | TCP_FLAG_PSH);

        // IPv4 total_len and header checksum must be valid.
        let ip_len = 20;
        let total_len = u16::from_be_bytes([super_seg.payload[2], super_seg.payload[3]]);
        assert_eq!(usize::from(total_len), 40 + data.len());
        assert_eq!(
            fold_ones_complement(ones_complement_sum_add(0, &super_seg.payload[..ip_len])),
            0
        );

        // Completing the Virtio 1.2 §5.1.6.2 partial checksum must equal full RFC 1071 TCP checksum.
        let completed_from_partial =
            fold_ones_complement(ones_complement_sum_add(0, &super_seg.payload[20..]));
        let expected_full_csum =
            tcp_checksum_ipv4(&super_seg.payload[..20], &super_seg.payload[20..]).unwrap();
        assert_eq!(completed_from_partial, expected_full_csum);

        // Passes IO10 and VG04 validators.
        validate_with_io10_and_vg04(super_seg, EXT_MSS);

        // Re-segmenting via IO11 reproduces the exact 4 original segments!
        let eth = EthernetHdr::new([2; 6], [1; 6], ETH_TYPE_IPV4);
        let re_segs = segment_tcp_ipv4(eth, super_seg.hdr, &super_seg.payload).unwrap();
        assert_eq!(re_segs.len(), 4);
        let mut reassembled = Vec::new();
        for (i, seg) in re_segs.iter().enumerate() {
            let tcp_off = VIRTIO_NET_HDR_LEN + 14 + 20;
            let seg_seq =
                u32::from_be_bytes(seg.bytes[tcp_off + 4..tcp_off + 8].try_into().unwrap());
            assert_eq!(seg_seq, 100 + (i * 1000) as u32);
            let flags = seg.bytes[tcp_off + 13];
            if i == 3 {
                assert_eq!(flags, TCP_FLAG_ACK | TCP_FLAG_PSH);
            } else {
                assert_eq!(flags, TCP_FLAG_ACK);
            }
            reassembled.extend_from_slice(&seg.bytes[tcp_off + 20..]);
        }
        assert_eq!(reassembled, data);

        let stats = gro.stats();
        assert_eq!(stats.packets_in, 4);
        assert_eq!(stats.packets_coalesced, 3);
        assert_eq!(stats.super_segments_out, 1);
        assert_eq!(stats.flushes_psh, 1);
    }

    #[test]
    fn bad_ipv4_checksum_flushes_and_passes_through_untouched() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let p1 = vec![0x11u8; 200];
        let p2 = vec![0x22u8; 200];

        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(100, &p1).build(), 0)
            .is_empty());

        let mut corrupt = SegSpec::new(300, &p2).build();
        corrupt[8] = corrupt[8].wrapping_sub(1); // mutate TTL without updating IPv4 checksum
        let orig_corrupt = corrupt.clone();

        let out = gro.ingest(1, plain_hdr(), &corrupt, 1);
        assert_eq!(out.len(), 2);
        assert!(!out[0].is_coalesced());
        assert_eq!(verify_tcp_payload_bytes(&out[0]), p1.as_slice());
        assert!(!out[1].is_coalesced());
        assert_eq!(out[1].payload, orig_corrupt);
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().flushes_mismatch, 1);
        assert_eq!(gro.stats().passthrough_packets, 1);

        // Also test flags == 0: corrupt IPv4 header must never be buffered or merged.
        let zero_hdr = VirtioNetHdr::default();
        let out = gro.ingest(1, zero_hdr, &corrupt, 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, orig_corrupt);
        assert_eq!(gro.active_flows(), 0);
    }

    #[test]
    fn bad_tcp_checksum_with_flags_zero_flushes_and_passes_through_untouched() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let zero_hdr = VirtioNetHdr::default();
        let p1 = vec![0xAAu8; 256];
        let p2 = vec![0xBBu8; 256];

        // Valid flags == 0 segment buffers cleanly.
        assert!(gro
            .ingest(1, zero_hdr, &SegSpec::new(1000, &p1).build(), 0)
            .is_empty());
        assert_eq!(gro.active_flows(), 1);

        // Flip a payload byte without updating the TCP checksum: must flush seg 1
        // and pass the corrupt segment through untouched (never laundered into GSO).
        let mut corrupt = SegSpec::new(1256, &p2).build();
        corrupt[40] ^= 0xFF;
        let orig_corrupt = corrupt.clone();

        let out = gro.ingest(1, zero_hdr, &corrupt, 1);
        assert_eq!(out.len(), 2);
        assert!(!out[0].is_coalesced());
        assert_eq!(verify_tcp_payload_bytes(&out[0]), p1.as_slice());
        assert!(!out[1].is_coalesced());
        assert_eq!(out[1].hdr, zero_hdr);
        assert_eq!(out[1].payload, orig_corrupt);
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().flushes_mismatch, 1);
        assert_eq!(gro.stats().passthrough_packets, 1);

        // Verify RFC 1071 0x0000 / 0xFFFF equivalence helper.
        assert!(csums_match_rfc1071(0x0000, 0xFFFF));
        assert!(csums_match_rfc1071(0xFFFF, 0x0000));
        assert!(csums_match_rfc1071(0x1234, 0x1234));
        assert!(!csums_match_rfc1071(0x1234, 0x1235));
    }

    #[test]
    fn valid_flags_zero_and_needs_csum_coalesce_and_mixed_flags_flush() {
        let a = vec![0x31u8; 300];
        let b = vec![0x32u8; 300];
        let ts: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 3];

        // Two valid flags == 0 segments with TCP options coalesce into NEEDS_CSUM GSO_TCPV4.
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let zero_hdr = VirtioNetHdr::default();
        let mut s1 = SegSpec::new(10, &a);
        s1.tcp_opts = &ts;
        let mut s2 = SegSpec::new(310, &b);
        s2.tcp_opts = &ts;
        s2.flags = TCP_FLAG_ACK | TCP_FLAG_PSH;
        assert!(gro.ingest(1, zero_hdr, &s1.build(), 0).is_empty());
        let out = gro.ingest(1, zero_hdr, &s2.build(), 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(out[0].hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(out[0].hdr.hdr_len, 52);
        assert_eq!(out[0].hdr.csum_start, 20);
        assert_eq!(out[0].hdr.csum_offset, TCP_CSUM_OFFSET);
        assert_eq!(out[0].hdr.num_buffers, 1);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);

        // Two NEEDS_CSUM segments coalesce; switching to flags == 0 flushes cleanly.
        let needs_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 40,
            gso_size: 0,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 1,
        };
        assert!(gro
            .ingest(1, needs_hdr, &SegSpec::new(1000, &a).build(), 2)
            .is_empty());
        assert!(gro
            .ingest(1, needs_hdr, &SegSpec::new(1300, &b).build(), 3)
            .is_empty());
        let mixed = gro.ingest(1, zero_hdr, &SegSpec::new(1600, &a).build(), 4);
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].segment_count, 2);
        assert_eq!(mixed[0].hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        validate_with_io10_and_vg04(&mixed[0], EXT_MSS);
    }

    #[test]
    fn single_segment_not_wrapped_in_gso() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let payload = vec![0x42u8; 200];
        let raw = SegSpec::new(500, &payload).build();
        let orig = plain_hdr();
        assert!(gro.ingest(7, orig, &raw, 100).is_empty());

        let flushed = gro.flush_all();
        assert_eq!(flushed.len(), 1);
        assert!(!flushed[0].is_coalesced());
        assert_eq!(flushed[0].segment_count, 1);
        assert_eq!(flushed[0].hdr, orig);
        assert_eq!(flushed[0].payload, raw);
        assert_eq!(gro.stats().single_packets_out, 1);
        assert_eq!(gro.stats().super_segments_out, 0);
    }

    #[test]
    fn tcp_u32_sequence_wraparound_coalesces_cleanly() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let p1 = vec![1u8; 100];
        let p2 = vec![2u8; 100];
        let p3 = vec![3u8; 100];

        let s1 = SegSpec::new(u32::MAX - 99, &p1); // ends exactly at 0
        let s2 = SegSpec::new(0, &p2); // wrapped to 0
        let mut s3 = SegSpec::new(100, &p3);
        s3.flags = TCP_FLAG_ACK | TCP_FLAG_PSH;

        assert!(gro.ingest(1, plain_hdr(), &s1.build(), 0).is_empty());
        assert!(gro.ingest(1, plain_hdr(), &s2.build(), 1).is_empty());
        let out = gro.ingest(1, plain_hdr(), &s3.build(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].segment_count, 3);
        assert_eq!(verify_tcp_payload_bytes(&out[0]).len(), 300);
        let seq = u32::from_be_bytes(out[0].payload[24..28].try_into().unwrap());
        assert_eq!(seq, u32::MAX - 99);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);
    }

    #[test]
    fn ooo_gap_and_duplicate_flush_pending_flow() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let p = vec![0x5Au8; 100];

        // Gap flushes pending flow.
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(1000, &p).build(), 0)
            .is_empty());
        let out = gro.ingest(1, plain_hdr(), &SegSpec::new(1200, &p).build(), 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].segment_count, 1);
        assert_eq!(gro.stats().flushes_ooo_or_dup, 1);

        // Duplicate flushes pending flow.
        let out = gro.ingest(1, plain_hdr(), &SegSpec::new(1200, &p).build(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].segment_count, 1);
        assert_eq!(gro.stats().flushes_ooo_or_dup, 2);

        let tail = gro.flush_all();
        assert_eq!(tail.len(), 1);
    }

    #[test]
    fn control_flags_flush_pending_and_passthrough() {
        for flag in [
            TCP_FLAG_SYN,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            TCP_FLAG_RST,
            TCP_FLAG_RST | TCP_FLAG_ACK,
            TCP_FLAG_URG | TCP_FLAG_ACK,
            TCP_FLAG_ECE | TCP_FLAG_ACK,
            TCP_FLAG_CWR | TCP_FLAG_ACK,
            0, // missing ACK
        ] {
            let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
            let p = vec![0x11u8; 64];
            assert!(gro
                .ingest(1, plain_hdr(), &SegSpec::new(10, &p).build(), 0)
                .is_empty());
            let mut ctrl = SegSpec::new(74, &p);
            ctrl.flags = flag;
            let out = gro.ingest(1, plain_hdr(), &ctrl.build(), 1);
            assert_eq!(
                out.len(),
                2,
                "flag {flag:#x} must flush pending then pass through"
            );
            assert_eq!(out[0].segment_count, 1);
            assert_eq!(out[1].payload[20 + 13], flag);
            assert_eq!(gro.active_flows(), 0);
            assert_eq!(gro.stats().flushes_control, 1);
            assert_eq!(gro.stats().passthrough_packets, 1);
        }
    }

    #[test]
    fn short_trailing_segment_flushes_super_segment_and_emits_after() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let full = vec![0xAAu8; 1000];
        let short = vec![0xBBu8; 300];

        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &full).build(), 0)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(1000, &full).build(), 1)
            .is_empty());
        let out = gro.ingest(1, plain_hdr(), &SegSpec::new(2000, &short).build(), 2);

        assert_eq!(out.len(), 2);
        assert!(out[0].is_coalesced());
        assert_eq!(out[0].segment_count, 2);
        assert_eq!(out[0].hdr.gso_size, 1000);
        assert_eq!(verify_tcp_payload_bytes(&out[0]).len(), 2000);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);

        assert!(!out[1].is_coalesced());
        assert_eq!(out[1].hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
        assert_eq!(verify_tcp_payload_bytes(&out[1]), short.as_slice());
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().flushes_short_segment, 1);
    }

    #[test]
    fn respects_max_coalesced_bytes_cap_at_64kib_slot_budget() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let seg_len = 1460usize;
        let seg_data = vec![0xCCu8; seg_len];
        // (65_524 - 40) / 1460 = 44 segments -> 40 + 44 * 1460 = 64_280 <= 65_524.
        let mut emitted = Vec::new();
        for i in 0..45u32 {
            emitted.extend(gro.ingest(
                1,
                plain_hdr(),
                &SegSpec::new(i * seg_len as u32, &seg_data).build(),
                i as u64,
            ));
        }
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].segment_count, 44);
        assert!(emitted[0].payload.len() <= MAX_GRO_PACKET_BYTES);
        assert!(emitted[0].payload.len() + VIRTIO_NET_HDR_LEN <= ARENA_NET_SLOT_SIZE);
        assert_eq!(gro.stats().flushes_size_cap, 1);
        validate_with_io10_and_vg04(&emitted[0], EXT_MSS);

        // Segment 45 remains buffered as a new flow.
        assert_eq!(gro.active_flows(), 1);
        let tail = gro.flush_all();
        assert_eq!(tail.len(), 1);
        assert!(!tail[0].is_coalesced());
    }

    #[test]
    fn mismatches_on_ecn_ttl_df_ack_window_flags_and_tcp_options_flush() {
        let p = vec![0x33u8; 200];

        // ECN mismatch
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut s1 = SegSpec::new(0, &p);
        s1.tos = 0x02; // ECT(0)
        let mut s2 = SegSpec::new(200, &p);
        s2.tos = 0x03; // CE
        assert!(gro.ingest(1, plain_hdr(), &s1.build(), 0).is_empty());
        assert_eq!(gro.ingest(1, plain_hdr(), &s2.build(), 1).len(), 1);
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // TTL mismatch
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut s2 = SegSpec::new(200, &p);
        s2.ttl = 63;
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert_eq!(gro.ingest(1, plain_hdr(), &s2.build(), 1).len(), 1);
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // DF mismatch
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut s2 = SegSpec::new(200, &p);
        s2.df = false;
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert_eq!(gro.ingest(1, plain_hdr(), &s2.build(), 1).len(), 1);
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // ACK mismatch
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut s2 = SegSpec::new(200, &p);
        s2.ack = 1001;
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert_eq!(gro.ingest(1, plain_hdr(), &s2.build(), 1).len(), 1);
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // Window mismatch
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut s2 = SegSpec::new(200, &p);
        s2.window = 32_768;
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert_eq!(gro.ingest(1, plain_hdr(), &s2.build(), 1).len(), 1);
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // virtio_net_hdr flags mismatch (DATA_VALID vs 0)
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let mut unverified_hdr = plain_hdr();
        unverified_hdr.flags = 0;
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert_eq!(
            gro.ingest(1, unverified_hdr, &SegSpec::new(200, &p).build(), 1)
                .len(),
            1
        );
        assert_eq!(gro.stats().flushes_mismatch, 1);

        // TCP timestamp option change (TSval changes) flushes; identical options coalesce!
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let ts_a: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 9];
        let ts_b: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 9];
        let mut s1 = SegSpec::new(0, &p);
        s1.tcp_opts = &ts_a;
        let mut s2 = SegSpec::new(200, &p);
        s2.tcp_opts = &ts_a;
        let mut s3 = SegSpec::new(400, &p);
        s3.tcp_opts = &ts_b;
        assert!(gro.ingest(1, plain_hdr(), &s1.build(), 0).is_empty());
        assert!(gro.ingest(1, plain_hdr(), &s2.build(), 1).is_empty());
        let out = gro.ingest(1, plain_hdr(), &s3.build(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].segment_count, 2);
        assert_eq!(out[0].hdr.hdr_len, 52);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);
    }

    #[test]
    fn idle_timeout_and_table_eviction_preserve_fifo_order() {
        let cfg = GroConfig {
            max_flows: 2,
            idle_timeout_ns: 500,
            ..GroConfig::new(EXT_MSS)
        };
        let mut gro = GroTable::new(cfg).unwrap();
        let p = vec![0x77u8; 100];

        let mut f1 = SegSpec::new(0, &p);
        f1.src_port = 1001;
        let mut f2 = SegSpec::new(0, &p);
        f2.src_port = 1002;
        let mut f3 = SegSpec::new(0, &p);
        f3.src_port = 1003;

        assert!(gro.ingest(1, plain_hdr(), &f1.build(), 100).is_empty());
        assert!(gro.ingest(1, plain_hdr(), &f2.build(), 200).is_empty());
        // Adding flow 3 evicts oldest flow 1.
        let evict = gro.ingest(1, plain_hdr(), &f3.build(), 300);
        assert_eq!(evict.len(), 1);
        assert_eq!(
            u16::from_be_bytes([evict[0].payload[20], evict[0].payload[21]]),
            1001
        );
        assert_eq!(gro.stats().flushes_eviction, 1);

        // At now_ns=700, only flow 2 (last_ts=200) has expired (700-200 == 500 >= 500).
        let exp = gro.flush_expired(700);
        assert_eq!(exp.len(), 1);
        assert_eq!(
            u16::from_be_bytes([exp[0].payload[20], exp[0].payload[21]]),
            1002
        );
        assert_eq!(gro.stats().flushes_timeout, 1);
        assert_eq!(gro.active_flows(), 1);
    }

    #[test]
    fn isolates_flows_by_agent_id() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let p = vec![0x22u8; 128];
        let s = SegSpec::new(100, &p);
        let raw = s.build();

        assert!(gro.ingest(1, plain_hdr(), &raw, 0).is_empty());
        assert!(gro.ingest(2, plain_hdr(), &raw, 0).is_empty());
        assert_eq!(gro.active_flows(), 2);

        let a1 = gro.flush_agent(1);
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].agent_id, 1);
        assert_eq!(gro.active_flows(), 1);
    }

    #[test]
    fn malformed_ipv4_opts_fragmented_udp_and_oversized_passthrough_safely() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let p = vec![0x99u8; 64];

        // IPv4 options pass through without panic.
        let mut opts_spec = SegSpec::new(0, &p);
        opts_spec.ip_opts = &[1, 1, 1, 0];
        let out = gro.ingest(1, plain_hdr(), &opts_spec.build(), 0);
        assert_eq!(out.len(), 1);
        assert!(!out[0].is_coalesced());

        // Fragmented IPv4 passes through.
        let mut frag = SegSpec::new(0, &p).build();
        frag[6] = 0x20; // MF = 1
        update_ipv4_header_checksum(&mut frag[..20]).unwrap();
        assert_eq!(gro.ingest(1, plain_hdr(), &frag, 1).len(), 1);

        // Non-TCP (UDP) passes through.
        let mut udp = SegSpec::new(0, &p).build();
        udp[9] = IP_PROTO_UDP;
        update_ipv4_header_checksum(&mut udp[..20]).unwrap();
        assert_eq!(gro.ingest(1, plain_hdr(), &udp, 2).len(), 1);

        // Truncated / empty / bad hop1 frame pass through without panic.
        assert_eq!(gro.ingest(1, plain_hdr(), &[], 3).len(), 1);
        assert_eq!(gro.ingest(1, plain_hdr(), &[0x45; 10], 4).len(), 1);
        assert_eq!(gro.ingest_hop1_frame(1, &[1, 2, 3], 5).len(), 1);

        // Already-GSO frame passes through.
        let gso_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1000,
            csum_start: 20,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 1,
        };
        assert_eq!(
            gro.ingest(1, gso_hdr, &SegSpec::new(0, &p).build(), 6)
                .len(),
            1
        );

        // Segment exceeding ext_mss passes through cleanly.
        let too_big = vec![0xEEu8; usize::from(EXT_MSS) + 1];
        assert_eq!(
            gro.ingest(1, plain_hdr(), &SegSpec::new(0, &too_big).build(), 7)
                .len(),
            1
        );

        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().passthrough_packets, 8);
    }

    #[test]
    fn ingest_upstream_eth_frame_lowers_offsets_and_coalesces() {
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        let eth = EthernetHdr::new([0x02; 6], [0x06; 6], ETH_TYPE_IPV4);
        let d1 = vec![0x12u8; 700];
        let d2 = vec![0x34u8; 700];
        let mut s2 = SegSpec::new(700, &d2);
        s2.flags = TCP_FLAG_ACK | TCP_FLAG_PSH;

        let hop2_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: (14 + 20 + 20) as u16,
            gso_size: 0,
            csum_start: (14 + 20) as u16,
            csum_offset: TCP_CSUM_OFFSET,
            num_buffers: 1,
        };
        let make_eth = |l3: Vec<u8>| {
            let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + 14 + l3.len());
            raw.extend_from_slice(&hop2_hdr.encode());
            raw.extend_from_slice(&eth.encode());
            raw.extend_from_slice(&l3);
            raw
        };

        assert!(gro
            .ingest_upstream_eth_frame(3, &make_eth(SegSpec::new(0, &d1).build()), 10)
            .unwrap()
            .is_empty());
        let out = gro
            .ingest_upstream_eth_frame(3, &make_eth(s2.build()), 11)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].is_coalesced());
        assert_eq!(out[0].agent_id, 3);
        assert_eq!(out[0].segment_count, 2);
        assert_eq!(out[0].hdr.hdr_len, 40);
        assert_eq!(out[0].hdr.csum_start, 20);
        assert_eq!(out[0].hdr.csum_offset, TCP_CSUM_OFFSET);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);
    }

    #[test]
    fn ineligible_same_flow_packet_flushes_buffered_flow_first() {
        let p1 = vec![0xAAu8; 200];
        let p2 = vec![0xBBu8; 200];
        let ineligible_hdrs = [
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 40,
                gso_size: 100,
                csum_start: 20,
                csum_offset: TCP_CSUM_OFFSET,
                num_buffers: 1,
            },
            VirtioNetHdr {
                num_buffers: 2,
                ..plain_hdr()
            },
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
                ..plain_hdr()
            },
            VirtioNetHdr {
                gso_size: 100,
                ..plain_hdr()
            },
            // Fails parse_ipv4_tcp (mismatched hdr_len), still carries valid 4-tuple.
            VirtioNetHdr {
                hdr_len: 44,
                ..plain_hdr()
            },
        ];

        for bad_hdr in ineligible_hdrs {
            let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
            assert!(gro
                .ingest(1, plain_hdr(), &SegSpec::new(1000, &p1).build(), 0)
                .is_empty());

            // Ineligible packet on a DIFFERENT flow must not disturb the buffered flow.
            let mut other = SegSpec::new(1200, &p2);
            other.src_port = SRC_PORT + 1;
            let other_out = gro.ingest(1, bad_hdr, &other.build(), 1);
            assert_eq!(other_out.len(), 1);
            assert_eq!(gro.active_flows(), 1);

            // Ineligible packet on the SAME flow must flush seq 1000 FIRST, then emit seq 1200.
            let out = gro.ingest(1, bad_hdr, &SegSpec::new(1200, &p2).build(), 2);
            assert_eq!(
                out.len(),
                2,
                "bad_hdr {bad_hdr:?} must flush buffered segment first"
            );
            let seq0 = u32::from_be_bytes(out[0].payload[24..28].try_into().unwrap());
            let seq1 = u32::from_be_bytes(out[1].payload[24..28].try_into().unwrap());
            assert_eq!(seq0, 1000);
            assert_eq!(seq1, 1200);
            assert_eq!(verify_tcp_payload_bytes(&out[0]), p1.as_slice());
            assert_eq!(verify_tcp_payload_bytes(&out[1]), p2.as_slice());
            assert_eq!(gro.active_flows(), 0);
            assert_eq!(gro.stats().flushes_mismatch, 1);
            assert_eq!(gro.stats().passthrough_packets, 2);
        }

        // Same-flow packet carrying IPv4 options also flushes seq 1000 first.
        let mut gro = GroTable::new(GroConfig::new(EXT_MSS)).unwrap();
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(1000, &p1).build(), 0)
            .is_empty());
        let mut opts = SegSpec::new(1200, &p2);
        opts.ip_opts = &[1, 1, 1, 0];
        let out = gro.ingest(1, plain_hdr(), &opts.build(), 1);
        assert_eq!(out.len(), 2);
        assert_eq!(
            u32::from_be_bytes(out[0].payload[24..28].try_into().unwrap()),
            1000
        );
        assert_eq!(verify_tcp_payload_bytes(&out[1]), p2.as_slice());
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().flushes_mismatch, 1);
    }

    #[test]
    fn per_agent_flow_quota_prevents_cross_agent_eviction() {
        let cfg = GroConfig {
            max_flows: 4,
            max_flows_per_agent: 2,
            ..GroConfig::new(EXT_MSS)
        };
        let mut gro = GroTable::new(cfg).unwrap();
        let p = vec![0x44u8; 64];

        // Agent 2 holds one quiet flow.
        let mut a2 = SegSpec::new(0, &p);
        a2.src_port = 9000;
        assert!(gro.ingest(2, plain_hdr(), &a2.build(), 10).is_empty());

        // Agent 1 sprays 4 flows: after hitting its quota of 2, only Agent 1's own
        // oldest flows are evicted; Agent 2's flow survives completely untouched.
        for port in 1000u16..1004 {
            let mut s = SegSpec::new(0, &p);
            s.src_port = port;
            let out = gro.ingest(1, plain_hdr(), &s.build(), 20 + u64::from(port));
            if port >= 1002 {
                assert_eq!(out.len(), 1);
                assert_eq!(out[0].agent_id, 1);
                let evicted_port = u16::from_be_bytes([out[0].payload[20], out[0].payload[21]]);
                assert_eq!(evicted_port, port - 2);
            } else {
                assert!(out.is_empty());
            }
        }
        assert_eq!(gro.active_flows(), 3);
        assert_eq!(gro.stats().flushes_eviction, 2);

        // Agent 3 fills the 4th global slot without evicting anyone.
        let mut a3 = SegSpec::new(0, &p);
        a3.src_port = 3000;
        assert!(gro.ingest(3, plain_hdr(), &a3.build(), 2000).is_empty());
        assert_eq!(gro.active_flows(), 4);

        // Agent 4 arrives with global table full: heaviest agent (Agent 1, 2 flows)
        // loses its oldest flow (port 1002), while Agents 2, 3, and 4 keep theirs.
        let mut a4 = SegSpec::new(0, &p);
        a4.src_port = 4000;
        let out = gro.ingest(4, plain_hdr(), &a4.build(), 2001);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].agent_id, 1);
        assert_eq!(
            u16::from_be_bytes([out[0].payload[20], out[0].payload[21]]),
            1002
        );
        assert_eq!(gro.flush_agent(2).len(), 1);
        assert_eq!(gro.flush_agent(3).len(), 1);
        assert_eq!(gro.flush_agent(4).len(), 1);
        assert_eq!(gro.active_flows(), 1);
    }

    #[test]
    fn max_age_timeout_flushes_trickled_flow() {
        let cfg = GroConfig {
            idle_timeout_ns: 1_000,
            max_age_ns: 2_500,
            ..GroConfig::new(EXT_MSS)
        };
        let mut gro = GroTable::new(cfg).unwrap();
        let p = vec![0x55u8; 100];

        // Arrive every 800 ns (< idle_timeout_ns = 1_000), refreshing last_ts_ns.
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(100, &p).build(), 800)
            .is_empty());
        assert!(gro.flush_expired(1_500).is_empty()); // idle 700 < 1_000, age 1_500 < 2_500
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(200, &p).build(), 1_600)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(300, &p).build(), 2_400)
            .is_empty());

        // At t = 2_500: idle is only 100 ns, but age == max_age_ns == 2_500 -> flushes!
        let exp = gro.flush_expired(2_500);
        assert_eq!(exp.len(), 1);
        assert_eq!(exp[0].segment_count, 4);
        assert_eq!(gro.stats().flushes_timeout, 1);
        validate_with_io10_and_vg04(&exp[0], EXT_MSS);

        // Also test lazy max-age flush inside ingest() during continuous trickling.
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(400, &p).build(), 3_000)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(500, &p).build(), 3_800)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(600, &p).build(), 4_600)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(700, &p).build(), 5_400)
            .is_empty());
        let lazy = gro.ingest(1, plain_hdr(), &SegSpec::new(800, &p).build(), 5_500);
        assert_eq!(lazy.len(), 1);
        assert_eq!(lazy[0].segment_count, 4);
        assert_eq!(gro.active_flows(), 1);
        assert_eq!(gro.stats().flushes_timeout, 2);

        // flush_expired emits in deterministic oldest-first order.
        let mut f_late = SegSpec::new(0, &p);
        f_late.src_port = 5002;
        assert!(gro
            .ingest(1, plain_hdr(), &f_late.build(), 5_600)
            .is_empty());
        let ordered = gro.flush_expired(10_000);
        assert_eq!(ordered.len(), 2);
        assert_eq!(
            u16::from_be_bytes([ordered[0].payload[20], ordered[0].payload[21]]),
            SRC_PORT
        );
        assert_eq!(
            u16::from_be_bytes([ordered[1].payload[20], ordered[1].payload[21]]),
            5002
        );
    }

    #[test]
    fn max_segments_cap_flushes_cleanly() {
        let cfg = GroConfig {
            max_segments: 3,
            ..GroConfig::new(EXT_MSS)
        };
        let mut gro = GroTable::new(cfg).unwrap();
        let p = vec![0x66u8; 200];

        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(0, &p).build(), 0)
            .is_empty());
        assert!(gro
            .ingest(1, plain_hdr(), &SegSpec::new(200, &p).build(), 1)
            .is_empty());
        let out = gro.ingest(1, plain_hdr(), &SegSpec::new(400, &p).build(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].segment_count, 3);
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(gro.stats().flushes_size_cap, 1);
        validate_with_io10_and_vg04(&out[0], EXT_MSS);
    }

    #[test]
    fn prng_roundtrip_gro_io10_vg04_io11() {
        struct Xorshift64(u64);
        impl Xorshift64 {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
        }

        let mut rng = Xorshift64(0x5EED_1013_CAFE_BABE);
        let mut gro = GroTable::new(GroConfig {
            max_flows: 8,
            max_flows_per_agent: 4,
            max_segments: 6,
            idle_timeout_ns: 500,
            max_age_ns: 1_500,
            ..GroConfig::new(EXT_MSS)
        })
        .unwrap();

        let eth = EthernetHdr::new([2; 6], [1; 6], ETH_TYPE_IPV4);
        let ts_a: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let ts_b: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 3, 0, 0, 0, 2];
        let mut next_seq = u32::MAX - 500; // exercise u32 wrap-around
        let mut input_bytes: Vec<(u32, u8, Vec<u8>)> = Vec::new();
        let mut output_bytes: Vec<(u32, u8, Vec<u8>)> = Vec::new();

        let mut record_outputs = |pkts: Vec<GroPacket>| {
            for pkt in pkts {
                validate_with_io10_and_vg04(&pkt, EXT_MSS);
                if pkt.is_coalesced() {
                    let segs = segment_tcp_ipv4(eth, pkt.hdr, &pkt.payload).unwrap();
                    assert_eq!(segs.len(), pkt.segment_count);
                    for seg in segs {
                        let tcp_off = VIRTIO_NET_HDR_LEN + 14 + 20;
                        let opt_len = (usize::from(seg.bytes[tcp_off + 12] >> 4) * 4) - 20;
                        let seq = u32::from_be_bytes(
                            seg.bytes[tcp_off + 4..tcp_off + 8].try_into().unwrap(),
                        );
                        let flags = seg.bytes[tcp_off + 13];
                        let data = seg.bytes[tcp_off + 20 + opt_len..].to_vec();
                        output_bytes.push((seq, flags, data));
                    }
                } else {
                    let tcp_off = 20;
                    let tcp_len = usize::from(pkt.payload[tcp_off + 12] >> 4) * 4;
                    let seq = u32::from_be_bytes(
                        pkt.payload[tcp_off + 4..tcp_off + 8].try_into().unwrap(),
                    );
                    let flags = pkt.payload[tcp_off + 13];
                    let data = pkt.payload[tcp_off + tcp_len..].to_vec();
                    output_bytes.push((seq, flags, data));
                }
            }
        };

        let mut now_ns = 0u64;
        for step in 0..120u64 {
            now_ns += rng.next_u64() % 400;
            let r = rng.next_u64();
            let seg_len = match r % 5 {
                0 => 128,
                1..=3 => 512,
                _ => 250,
            };
            let seq = match (r >> 8) % 10 {
                0 => next_seq.wrapping_sub(seg_len as u32), // dup/retransmit
                1 => next_seq.wrapping_add(64),             // gap
                _ => next_seq,
            };
            let flags = match (r >> 16) % 12 {
                0 => TCP_FLAG_ACK | TCP_FLAG_PSH,
                1 => TCP_FLAG_FIN | TCP_FLAG_ACK,
                _ => TCP_FLAG_ACK,
            };
            let opts: &[u8] = match (r >> 24) % 4 {
                0 => &ts_a,
                1 => &ts_b,
                _ => &[],
            };
            let hdr = match (r >> 32) % 3 {
                0 => VirtioNetHdr::default(),
                _ => plain_hdr(),
            };
            let payload: Vec<u8> = (0..seg_len)
                .map(|i| ((step as usize + i) & 0xFF) as u8)
                .collect();
            let mut spec = SegSpec::new(seq, &payload);
            spec.flags = flags;
            spec.tcp_opts = opts;
            let raw = spec.build();

            input_bytes.push((seq, flags, payload));
            let emitted = gro.ingest(1, hdr, &raw, now_ns);
            assert!(emitted.len() <= 2, "ingest must emit at most 2 packets");
            record_outputs(emitted);
            if seq == next_seq {
                next_seq = next_seq.wrapping_add(seg_len as u32);
            }
            if step % 17 == 0 {
                record_outputs(gro.flush_expired(now_ns));
            }
        }
        record_outputs(gro.flush_all());

        // Exact byte stream & sequence preservation across the entire randomized run.
        assert_eq!(gro.active_flows(), 0);
        let in_stream: Vec<u8> = input_bytes
            .iter()
            .flat_map(|(_, _, d)| d.iter().copied())
            .collect();
        let out_stream: Vec<u8> = output_bytes
            .iter()
            .flat_map(|(_, _, d)| d.iter().copied())
            .collect();
        assert_eq!(out_stream, in_stream);
    }
}
