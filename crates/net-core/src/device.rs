//! `smoltcp::phy::Device` (`Medium::Ip`) wrapper over [`NetTokenTransport`].
//!
//! Enforces the §7.1 MTU invariant: [`DeviceCapabilities::max_transmission_unit`] is strictly
//! `usize::from(ext_mtu)` (never `65_536`), so UDP, QUIC, and ICMP stacks never emit datagrams
//! larger than the external path MTU.
//!
//! In `NET02`, `smoltcp 0.14.0`'s `segmentation-offload` capability is advertised for TCPv4 up
//! to [`NET_MAX_PAYLOAD_LEN`] (`65_524` bytes), with `caps.checksum.tcp = Checksum::Rx` (as
//! asserted by `smoltcp::iface::Interface::new`) and `Checksum::Both` kept for IPv4, UDP, and
//! ICMPv4:
//! - Outbound TCP super-segments (`segmentation_offload_size.is_some()`) are prepared via
//!   [`prepare_tx_gso_tcpv4`] with `NEEDS_CSUM | GSO_TCPV4`, `gso_size <= ext_mss`, and the
//!   uncomplemented IPv4 pseudo-header sum (Virtio 1.2 §5.1.6.2).
//! - Outbound non-GSO TCP segments have their RFC 1071 checksum finalized in software via
//!   [`fill_tcp_checksum_ipv4`] (after MSS clamping) and emit [`VirtioNetHdr::plain`].
//! - Inbound `GSO_NONE` frames carrying `NEEDS_CSUM` have their partial checksum completed in
//!   software before entering `smoltcp`.
//! - Inbound `GSO_TCPV4` super-frames are validated against all §7.1 checks via
//!   [`validate_and_prepare_rx_gso_tcpv4`]; when `NEEDS_CSUM` is set, the TCP checksum is
//!   completed in software so `smoltcp`'s `Checksum::Rx` verifies it honestly, whereas
//!   `flags == 0` / `DATA_VALID` retain their wire checksum so corrupt frames are dropped.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::num::{NonZeroU16, NonZeroUsize};

use smoltcp::phy::{
    self, Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta,
    SegmentationCapabilities,
};
use smoltcp::time::Instant;
use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};
use virtio_guest::net::{
    VirtioNetHdr, NET_MAX_PAYLOAD_LEN, NET_RX_SLOTS, NET_TX_SLOTS, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
};

use crate::socket_ops::SocketAddrV4;

use crate::checksum::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fill_tcp_checksum_ipv4, tcp_payload_len,
    validate_ipv4_l3_frame,
};
use crate::config::{L3Config, L3ConfigError, IPV4_TCP_BASE_HDR_LEN, MIN_TCP_MSS};
use crate::gso::{prepare_tx_gso_tcpv4, validate_and_prepare_rx_gso_tcpv4};
use crate::transport::{NetTokenTransport, TransportError, TransportSlotCounts};
use hv_abi::MIN_EXT_MTU;

/// Offload metadata captured from an inbound [`VirtioNetHdr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxPacketMeta {
    /// Validated 12-byte Virtio header from the transport token.
    pub header: VirtioNetHdr,
    /// L3 payload length in bytes (excluding the 12-byte `VirtioNetHdr`).
    pub payload_len: usize,
}

/// Cumulative packet, drop, and notification counters maintained by [`NetDevice`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    /// Valid inbound packets delivered to `smoltcp`.
    pub rx_packets: u64,
    /// Valid inbound `GSO_TCPV4` super-segments delivered to `smoltcp`.
    pub rx_gso_segments: u64,
    /// Total L3 payload bytes delivered to `smoltcp`.
    pub rx_bytes: u64,
    /// Inbound TCP `SYN`/`SYN-ACK` packets whose MSS option was clamped to `ext_mss`.
    pub rx_mss_clamped: u64,
    /// Inbound frames dropped for having `payload_len == 0`.
    pub rx_dropped_empty: u64,
    /// Inbound frames dropped for exceeding `ext_mtu` (non-GSO) or [`NET_MAX_PAYLOAD_LEN`].
    pub rx_dropped_oversized: u64,
    /// Inbound frames dropped for failing `VirtioNetHdr::validate_rx`.
    pub rx_dropped_bad_hdr: u64,
    /// Inbound frames dropped for malformed IPv4 L3 framing.
    pub rx_dropped_malformed: u64,
    /// Inbound frames dropped for invalid `NEEDS_CSUM` partial checksum completion.
    pub rx_dropped_bad_csum: u64,
    /// Inbound `GSO_TCPV4` super-frames dropped for failing §7.1 validation checks.
    pub rx_dropped_bad_gso: u64,
    /// Legacy counter retained for compatibility (always `0` in `NET02`; non-TCPv4 GSO types
    /// are rejected earlier as `rx_dropped_bad_hdr` by `VirtioNetHdr::validate_rx`).
    pub rx_dropped_gso_unsupported: u64,
    /// Transport-level errors during Rx polling or payload copy.
    pub rx_transport_errors: u64,
    /// Errors encountered while reposting a consumed Rx token back to the ring.
    pub rx_repost_errors: u64,
    /// Outbound packets submitted to the transport.
    pub tx_packets: u64,
    /// Outbound `GSO_TCPV4` super-segments submitted to the transport.
    pub tx_gso_segments: u64,
    /// Total L3 payload bytes submitted to the transport.
    pub tx_bytes: u64,
    /// Outbound TCP `SYN`/`SYN-ACK` packets whose MSS option was clamped to `ext_mss`.
    pub tx_mss_clamped: u64,
    /// Outbound packets dropped for having `len == 0`.
    pub tx_dropped_empty: u64,
    /// Outbound packets dropped for exceeding `ext_mtu` (non-GSO), [`NET_MAX_PAYLOAD_LEN`]
    /// (GSO), or non-GSO TCP payload exceeding `ext_mss`.
    pub tx_dropped_oversized: u64,
    /// Outbound `GSO_TCPV4` super-segments dropped for failing §7.1 validation checks.
    pub tx_dropped_bad_gso: u64,
    /// Outbound non-GSO frames dropped for failing IPv4 L3 framing validation (incl. IPv6).
    pub tx_dropped_malformed: u64,
    /// Outbound attempts deferred because no Tx slot/descriptor was available.
    pub tx_busy: u64,
    /// Transport-level errors during Tx submission or reclaim.
    pub tx_transport_errors: u64,
    /// Completed Tx slots reclaimed from the transport.
    pub tx_reclaimed: u64,
}

/// `smoltcp` `Medium::Ip` device backed by a 64 KiB [`NetTokenTransport`].
///
/// Both scratch buffers (`65_524` bytes each for Rx and Tx) are heap-allocated once at
/// construction so guest kernel stacks never carry 64 KiB locals and the steady-state datapath
/// performs zero heap allocations.
///
/// Drop-safety invariant:
/// - [`NetDevice::receive`] copies the inbound payload into `rx_buf` and immediately
///   reposts the transport token *before* constructing [`NetRxToken`], so dropping an
///   unconsumed [`NetRxToken`] can never leak a DMA slot.
/// - [`NetDevice::transmit`] checks [`NetTokenTransport::can_transmit`] without reserving
///   a slot; only [`phy::TxToken::consume`] submits a Tx frame, so dropping an unconsumed
///   [`NetTxToken`] can never leak a DMA slot.
#[derive(Debug)]
pub struct NetDevice<T: NetTokenTransport> {
    transport: T,
    ext_mtu: u16,
    ext_mss: u16,
    rx_buf: Box<[u8]>,
    tx_buf: Box<[u8]>,
    stats: NetStats,
    last_rx_meta: Option<RxPacketMeta>,
    rx_notify_needed: bool,
    tx_notify_needed: bool,
    rx_tcp_peers: Vec<(SocketAddrV4, SocketAddrV4)>,
    tx_tcp_keepalives: Vec<(SocketAddrV4, SocketAddrV4)>,
}

impl<T: NetTokenTransport> NetDevice<T> {
    /// Creates a new [`NetDevice`] bounded by `ext_mtu` (interface MTU for IP/UDP/ICMP) and
    /// `ext_mss` (maximum TCP segment payload and advertised/accepted SYN MSS).
    ///
    /// Prefer [`Self::from_config`] or [`Self::try_new`] so invalid MTU/MSS bounds are
    /// rejected fail-closed.
    pub fn new(transport: T, ext_mtu: u16, ext_mss: u16) -> Self {
        let rx_buf = vec![0u8; NET_MAX_PAYLOAD_LEN].into_boxed_slice();
        let tx_buf = vec![0u8; NET_MAX_PAYLOAD_LEN].into_boxed_slice();
        Self {
            transport,
            ext_mtu,
            ext_mss,
            rx_buf,
            tx_buf,
            stats: NetStats::default(),
            last_rx_meta: None,
            rx_notify_needed: false,
            tx_notify_needed: false,
            rx_tcp_peers: Vec::new(),
            tx_tcp_keepalives: Vec::new(),
        }
    }

    /// Validates `ext_mtu >= MIN_EXT_MTU` and `MIN_TCP_MSS <= ext_mss <= ext_mtu - 40` before
    /// constructing a [`NetDevice`].
    pub fn try_new(transport: T, ext_mtu: u16, ext_mss: u16) -> Result<Self, L3ConfigError> {
        if ext_mtu < MIN_EXT_MTU {
            return Err(L3ConfigError::InvalidMtu {
                mtu: ext_mtu,
                min: MIN_EXT_MTU,
            });
        }
        let max_mss = ext_mtu.saturating_sub(IPV4_TCP_BASE_HDR_LEN);
        if !(MIN_TCP_MSS..=max_mss).contains(&ext_mss) {
            return Err(L3ConfigError::InvalidMss {
                mss: ext_mss,
                max: max_mss,
            });
        }
        Ok(Self::new(transport, ext_mtu, ext_mss))
    }

    /// Creates a new [`NetDevice`] configured directly from a validated [`L3Config`].
    pub fn from_config(transport: T, config: &L3Config) -> Self {
        Self::new(transport, config.ext_mtu(), config.ext_mss())
    }

    /// Returns the configured external path MTU (`ext_mtu`).
    pub const fn ext_mtu(&self) -> u16 {
        self.ext_mtu
    }

    /// Returns the configured external TCP MSS (`ext_mss`).
    pub const fn ext_mss(&self) -> u16 {
        self.ext_mss
    }

    /// Borrows the underlying [`NetTokenTransport`].
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying [`NetTokenTransport`].
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Returns cumulative packet and drop counters.
    pub const fn stats(&self) -> &NetStats {
        &self.stats
    }

    /// Returns offload metadata for the most recently accepted Rx frame (`NET02` hook).
    pub const fn last_rx_meta(&self) -> Option<RxPacketMeta> {
        self.last_rx_meta
    }

    /// Returns a snapshot of the underlying transport's Rx/Tx slot counts.
    pub fn slot_counts(&self) -> TransportSlotCounts {
        self.transport.slot_counts()
    }

    /// Pre-posts all free Rx buffers on the underlying transport and latches the notify flag.
    pub fn fill_rx(&mut self) -> Result<usize, TransportError> {
        let status = self.transport.fill_rx()?;
        if status.should_notify {
            self.rx_notify_needed = true;
        }
        Ok(status.posted)
    }

    /// Arms `EVENT_IDX` `avail.used_event` on both Rx and Tx rings and re-checks `used.idx`
    /// before entering `PollOrHalt`.
    ///
    /// Returns `true` if work is already pending and the caller must poll again instead of halting.
    pub fn recheck_before_halt(&self) -> Result<bool, TransportError> {
        self.transport.recheck_before_halt()
    }

    /// Reclaims completed Tx slots on the underlying transport.
    pub fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        let reclaimed = self.transport.reclaim_tx()?;
        self.stats.tx_reclaimed += reclaimed as u64;
        Ok(reclaimed)
    }

    /// Returns and clears whether an Rx ring `EVENT_IDX` doorbell should be rung.
    pub fn take_rx_notify(&mut self) -> bool {
        core::mem::replace(&mut self.rx_notify_needed, false)
    }

    /// Returns and clears whether a Tx ring `EVENT_IDX` doorbell should be rung.
    pub fn take_tx_notify(&mut self) -> bool {
        core::mem::replace(&mut self.tx_notify_needed, false)
    }

    /// Drains `(remote, local)` endpoints for validated inbound TCP ACK/data packets received
    /// since the previous call.
    pub fn take_rx_tcp_peers(&mut self) -> Vec<(SocketAddrV4, SocketAddrV4)> {
        core::mem::take(&mut self.rx_tcp_peers)
    }

    /// Drains `(local, remote)` endpoints for outbound 1-byte TCP keepalive probes submitted
    /// successfully since the previous call.
    pub fn take_tx_tcp_keepalives(&mut self) -> Vec<(SocketAddrV4, SocketAddrV4)> {
        core::mem::take(&mut self.tx_tcp_keepalives)
    }

    /// Unwraps and returns the underlying transport.
    pub fn into_transport(self) -> T {
        self.transport
    }

    fn reclaim_tx_quietly(&mut self) {
        match self.transport.reclaim_tx() {
            Ok(n) => self.stats.tx_reclaimed += n as u64,
            Err(_) => self.stats.tx_transport_errors += 1,
        }
    }

    fn repost_token(&mut self, token: T::RxToken) {
        match self.transport.repost_rx_token(token) {
            Ok(should_notify) => {
                if should_notify {
                    self.rx_notify_needed = true;
                }
            }
            Err(_) => {
                self.stats.rx_repost_errors += 1;
            }
        }
    }
}

/// Drop-safe `smoltcp::phy::RxToken` borrowing the device's already-copied Rx scratch buffer.
pub struct NetRxToken<'a> {
    buf: &'a [u8],
    meta: RxPacketMeta,
}

impl<'a> NetRxToken<'a> {
    /// Returns the validated [`VirtioNetHdr`] offload metadata for this packet (`NET02` hook).
    pub const fn rx_meta(&self) -> RxPacketMeta {
        self.meta
    }
}

impl<'a> phy::RxToken for NetRxToken<'a> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buf)
    }

    fn meta(&self) -> PacketMeta {
        let mut meta = PacketMeta::default();
        if self.meta.header.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 {
            meta.segmentation_offload_size = NonZeroU16::new(self.meta.header.gso_size);
        }
        meta
    }
}

/// Drop-safe `smoltcp::phy::TxToken` that validates bounds and submits either a plain L3 frame
/// (bounded by `ext_mtu`) or a `GSO_TCPV4` super-segment (bounded by [`NET_MAX_PAYLOAD_LEN`]).
///
/// If [`phy::TxToken::consume`] is called with `len == 0` or `len` above the active limit
/// (`ext_mtu` when `segmentation_offload_size` is `None`, or `NET_MAX_PAYLOAD_LEN` when `Some`),
/// it invokes `f(&mut [])`, increments the corresponding drop counter, and does **not** emit an
/// oversized or empty packet to the transport.
pub struct NetTxToken<'a, T: NetTokenTransport> {
    transport: &'a mut T,
    tx_buf: &'a mut [u8],
    ext_mtu: u16,
    ext_mss: u16,
    stats: &'a mut NetStats,
    tx_notify_needed: &'a mut bool,
    tx_tcp_keepalives: &'a mut Vec<(SocketAddrV4, SocketAddrV4)>,
    meta: PacketMeta,
}

impl<'a, T: NetTokenTransport> phy::TxToken for NetTxToken<'a, T> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mtu = usize::from(self.ext_mtu);
        let requested_gso = self.meta.segmentation_offload_size;
        let max_len = if requested_gso.is_some() {
            NET_MAX_PAYLOAD_LEN.min(self.tx_buf.len())
        } else {
            mtu.min(self.tx_buf.len()).min(NET_MAX_PAYLOAD_LEN)
        };
        if len == 0 {
            self.stats.tx_dropped_empty += 1;
            return f(&mut []);
        }
        if len > max_len {
            self.stats.tx_dropped_oversized += 1;
            return f(&mut []);
        }

        let buf = &mut self.tx_buf[..len];
        let result = f(buf);

        let (hdr, is_gso) = if let Some(gso_size) = requested_gso {
            match prepare_tx_gso_tcpv4(buf, gso_size.get(), self.ext_mss) {
                Ok(hdr) => (hdr, true),
                Err(_) => {
                    self.stats.tx_dropped_bad_gso += 1;
                    return result;
                }
            }
        } else {
            if validate_ipv4_l3_frame(buf).is_err() {
                self.stats.tx_dropped_malformed += 1;
                return result;
            }
            if matches!(clamp_tcp_mss_ipv4(buf, self.ext_mss), Ok(true)) {
                self.stats.tx_mss_clamped += 1;
            }
            if let Some(payload_len) = tcp_payload_len(buf) {
                if payload_len > usize::from(self.ext_mss) {
                    self.stats.tx_dropped_oversized += 1;
                    return result;
                }
            }
            // smoltcp leaves the TCP checksum zeroed when caps.checksum.tcp == Checksum::Rx;
            // finalize non-GSO TCP frames honestly before emitting VirtioNetHdr::plain().
            if fill_tcp_checksum_ipv4(buf).is_err() {
                self.stats.tx_dropped_malformed += 1;
                return result;
            }
            (VirtioNetHdr::plain(), false)
        };

        match self.transport.submit_tx(&hdr, buf) {
            Ok(should_notify) => {
                self.stats.tx_packets += 1;
                if is_gso {
                    self.stats.tx_gso_segments += 1;
                }
                self.stats.tx_bytes += len as u64;
                if should_notify {
                    *self.tx_notify_needed = true;
                }
                if !is_gso && self.tx_tcp_keepalives.len() < NET_TX_SLOTS {
                    if let Ok(ip) = Ipv4Packet::new_checked(&*buf) {
                        if ip.next_header() == IpProtocol::Tcp {
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                                if tcp.ack()
                                    && !tcp.syn()
                                    && !tcp.fin()
                                    && !tcp.rst()
                                    && tcp.payload() == [0]
                                {
                                    let src =
                                        SocketAddrV4::new(ip.src_addr().octets(), tcp.src_port());
                                    let dst =
                                        SocketAddrV4::new(ip.dst_addr().octets(), tcp.dst_port());
                                    self.tx_tcp_keepalives.push((src, dst));
                                }
                            }
                        }
                    }
                }
            }
            Err(TransportError::TxBusy) => {
                self.stats.tx_busy += 1;
            }
            Err(_) => {
                self.stats.tx_transport_errors += 1;
            }
        }
        result
    }

    fn set_meta(&mut self, meta: PacketMeta) {
        self.meta = meta;
    }
}

/// Upper bound on malformed/dropped Rx completions skipped in a single [`Device::receive`]
/// call so invalid frames cannot spin indefinitely (valid ingress frames remain drained by
/// `smoltcp`'s own ingress loop).
const MAX_RX_LOOP_ITERS: usize = NET_RX_SLOTS;

impl<T: NetTokenTransport> Device for NetDevice<T> {
    type RxToken<'a>
        = NetRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = NetTxToken<'a, T>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.reclaim_tx_quietly();
        if !self.transport.can_transmit() {
            // Preserve backpressure: do not dequeue an inbound frame when no Tx token is available
            // to satisfy smoltcp's paired (RxToken, TxToken) contract.
            return None;
        }

        let max_non_gso = usize::from(self.ext_mtu);
        let mut accepted = None;
        for _ in 0..MAX_RX_LOOP_ITERS {
            let (token, hdr, payload_len) = match self.transport.poll_rx_token() {
                Ok(Some(item)) => item,
                Ok(None) => return None,
                Err(_) => {
                    self.stats.rx_transport_errors += 1;
                    // On per-frame errors (e.g. malformed used.len/header), virtio-guest releases
                    // the slot to Free. Refill immediately so malformed completions cannot drain
                    // the Rx ring; bail out if refill itself fails (persistent DMA fault).
                    match self.transport.fill_rx() {
                        Ok(status) => {
                            if status.should_notify {
                                self.rx_notify_needed = true;
                            }
                            continue;
                        }
                        Err(_) => {
                            self.stats.rx_repost_errors += 1;
                            return None;
                        }
                    }
                }
            };

            if payload_len == 0 {
                self.stats.rx_dropped_empty += 1;
                self.repost_token(token);
                continue;
            }
            if payload_len > self.rx_buf.len() {
                self.stats.rx_dropped_oversized += 1;
                self.repost_token(token);
                continue;
            }
            if hdr.validate_rx(payload_len).is_err() {
                self.stats.rx_dropped_bad_hdr += 1;
                self.repost_token(token);
                continue;
            }
            let is_gso = hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4;
            if !is_gso && hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE {
                self.stats.rx_dropped_gso_unsupported += 1;
                self.repost_token(token);
                continue;
            }
            if !is_gso && payload_len > max_non_gso {
                self.stats.rx_dropped_oversized += 1;
                self.repost_token(token);
                continue;
            }

            let read_res =
                self.transport
                    .read_rx_payload(&token, 0, &mut self.rx_buf[..payload_len]);
            // Always repost immediately after copying out so the slot can never leak even if
            // validation below fails or smoltcp drops NetRxToken unconsumed.
            self.repost_token(token);
            if read_res.is_err() {
                self.stats.rx_transport_errors += 1;
                continue;
            }

            let pkt = &mut self.rx_buf[..payload_len];
            if is_gso {
                if validate_and_prepare_rx_gso_tcpv4(&hdr, pkt, self.ext_mss).is_err() {
                    self.stats.rx_dropped_bad_gso += 1;
                    continue;
                }
            } else {
                // Reachable for custom transports or odd csum_offset values even after validate_rx.
                if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0
                    && complete_partial_checksum(&hdr, pkt).is_err()
                {
                    self.stats.rx_dropped_bad_csum += 1;
                    continue;
                }
                if validate_ipv4_l3_frame(pkt).is_err() {
                    self.stats.rx_dropped_malformed += 1;
                    continue;
                }
                // Clamp inbound SYN/SYN-ACK MSS to ext_mss via RFC 1624 incremental checksum update
                // so smoltcp's effective send MSS stays <= ext_mss while UDP/ICMP keep full ext_mtu.
                if matches!(clamp_tcp_mss_ipv4(pkt, self.ext_mss), Ok(true)) {
                    self.stats.rx_mss_clamped += 1;
                }
            }

            accepted = Some((hdr, payload_len, is_gso));
            break;
        }

        let (hdr, payload_len, is_gso) = accepted?;
        if self.rx_tcp_peers.len() < NET_RX_SLOTS {
            if let Ok(ip) = Ipv4Packet::new_checked(&self.rx_buf[..payload_len]) {
                if ip.verify_checksum() && ip.next_header() == IpProtocol::Tcp {
                    let src_ip = ip.src_addr();
                    let dst_ip = ip.dst_addr();
                    if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                        if tcp.verify_checksum(&src_ip.into(), &dst_ip.into())
                            && !tcp.rst()
                            && (tcp.ack() || !tcp.payload().is_empty())
                        {
                            let src = SocketAddrV4::new(src_ip.octets(), tcp.src_port());
                            let dst = SocketAddrV4::new(dst_ip.octets(), tcp.dst_port());
                            self.rx_tcp_peers.push((src, dst));
                        }
                    }
                }
            }
        }
        let meta = RxPacketMeta {
            header: hdr,
            payload_len,
        };
        self.stats.rx_packets += 1;
        if is_gso {
            self.stats.rx_gso_segments += 1;
        }
        self.stats.rx_bytes += payload_len as u64;
        self.last_rx_meta = Some(meta);

        let rx = NetRxToken {
            buf: &self.rx_buf[..payload_len],
            meta,
        };
        let tx = NetTxToken {
            transport: &mut self.transport,
            tx_buf: &mut self.tx_buf,
            ext_mtu: self.ext_mtu,
            ext_mss: self.ext_mss,
            stats: &mut self.stats,
            tx_notify_needed: &mut self.tx_notify_needed,
            tx_tcp_keepalives: &mut self.tx_tcp_keepalives,
            meta: PacketMeta::default(),
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        self.reclaim_tx_quietly();
        if !self.transport.can_transmit() {
            self.stats.tx_busy += 1;
            return None;
        }
        Some(NetTxToken {
            transport: &mut self.transport,
            tx_buf: &mut self.tx_buf,
            ext_mtu: self.ext_mtu,
            ext_mss: self.ext_mss,
            stats: &mut self.stats,
            tx_notify_needed: &mut self.tx_notify_needed,
            tx_tcp_keepalives: &mut self.tx_tcp_keepalives,
            meta: PacketMeta::default(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        // CRITICAL §7.1 invariant: interface MTU is the external path MTU, NEVER 65_536.
        caps.max_transmission_unit = usize::from(self.ext_mtu);
        caps.max_burst_size = None;
        // smoltcp segmentation-offload requires !caps.checksum.tcp.tx(). IPv4, UDP, and ICMPv4
        // remain Checksum::Both; TCP verifies honestly in software on Rx and offloads/finalizes
        // in NetTxToken on Tx.
        let mut checksum = ChecksumCapabilities::default();
        checksum.tcp = Checksum::Rx;
        caps.checksum = checksum;
        let mut seg = SegmentationCapabilities::default();
        seg.tcpv4 = NonZeroUsize::new(NET_MAX_PAYLOAD_LEN);
        // proto-ipv6 is enabled only to work around an upstream smoltcp 0.14.0 cfg oversight
        // at src/iface/interface/mod.rs:217; SkyuOS M4 is strictly IPv4-only.
        seg.tcpv6 = None;
        caps.segmentation = seg;
        caps
    }
}
