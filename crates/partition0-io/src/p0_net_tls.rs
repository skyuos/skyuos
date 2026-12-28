//! Partition 0's own TCP/IP endpoint (`smoltcp`, `Medium::Ethernet`) and
//! `#![no_std]` `rustls` TLS 1.3 client.
//!
//! Used by `CK10` (object store client), `CK13` (attested coordinator client),
//! and `KM04` (KMS session with live TLS exporter binding). Those tasks wire
//! [`P0NetTransport`] to the `IO11` upstream virtio-net driver via
//! [`UpstreamNetDemux`].
//!
//! Design properties:
//! - Strictly `#![no_std]` + `extern crate alloc` and `#![forbid(unsafe_code)]`.
//! - Strict certificate validation via `rustls::client::WebPkiServerVerifier`
//!   (no skip-verify / dangerous-verifier bypass API).
//! - TLS 1.3 only (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`),
//!   Ed25519 and ECDSA-P256-SHA256 certificate chains only (see
//!   [`crate::p0_tls_crypto`] for the RSA/P-384 exclusion and §4.3/§7.3
//!   soft-backend design note).
//! - RFC 8446 §7.5 `export_keying_material`: `rustls 0.23` in `#![no_std]` only
//!   exposes `UnbufferedClientConnection` (which lacks `export_keying_material`),
//!   so each session clones `ClientConfig` with a per-session [`ExporterKeyLog`]
//!   that captures **only** `"EXPORTER_SECRET"` into a zeroizing slot (never
//!   traffic or handshake keys) and fails closed until handshake completion.
//! - Bounded socket table, bounded RX/TX ring queues, lazy-stamped connect/handshake/
//!   close timeouts, and progress-based TX-stall detection using cumulative ACKed
//!   bytes (healthy continuous uploads and idle established sessions never time out).
//! - Default ephemeral ports (`60001..=65535`) are disjoint from `L3Forwarder`'s
//!   agent NAPT pool (`40000..=60000`), with a DRBG-randomized starting port.
//! - Within-endpoint monotonic wall-clock high-water mark seeded from a
//!   configurable baseline floor ([`DEFAULT_P0_MIN_UNIX_SECS`], overridable via
//!   [`P0NetConfig::with_min_unix_secs`]). This resets if the endpoint is
//!   recreated; security-sensitive callers (`CK10`/`CK13`/`KM04`) MUST supply a
//!   trusted build/image or persisted/attested floor and MUST NOT rely on PKI
//!   validity timestamps alone under the CVM threat model.
//! - Zeroizes the `random_seed` immediately after seeding the DRBG, and zeroizes
//!   session plaintext/TLS buffers, scratch buffers, and exporter secrets on drop.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};

use p256::elliptic_curve::subtle::ConstantTimeEq;
use rustls::client::{Resumption, UnbufferedClientConnection, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, SecureRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{ClientConfig, KeyLog, RootCertStore};
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address,
    Ipv4Cidr as SmolIpv4Cidr,
};
use zeroize::{Zeroize, Zeroizing};

use crate::l3_forwarder::{
    ArpPacket, Ipv4Cidr, PortRange, ARP_FRAME_LEN, ARP_OP_REPLY, ARP_OP_REQUEST, BROADCAST_MAC,
    ETH_TYPE_ARP,
};
use crate::net_backend::{IPV4_MIN_HDR_LEN, IP_PROTO_TCP};
use crate::p0_tls_crypto::{
    derive_tls13_exporter, seed_global_bytes, P0TimeProvider, Tls13HashSuite, P0_SECURE_RANDOM,
};
use crate::upstream_net::{EthernetHdr, ETH_ADDR_LEN, ETH_HDR_LEN, ETH_TYPE_IPV4, IP_PROTO_UDP};

/// Default L3 IPv4 MTU (Ethernet frame limit is `mtu + ETH_HDR_LEN`).
pub const DEFAULT_P0_MTU: usize = 1500;
/// Minimum allowed L3 IPv4 MTU (RFC 791 / practical TCP baseline).
pub const MIN_P0_MTU: usize = 576;
/// Maximum allowed L3 IPv4 MTU.
pub const MAX_P0_MTU: usize = 9000;
/// Default maximum concurrent TCP/TLS sessions on [`P0NetEndpoint`].
pub const DEFAULT_P0_MAX_SESSIONS: usize = 16;
/// Hard upper bound on concurrent TCP/TLS sessions.
pub const MAX_P0_SESSIONS: usize = 256;
/// Default `smoltcp` TCP receive buffer size per session.
pub const DEFAULT_P0_TCP_RX_BUF_BYTES: usize = 65_536;
/// Default `smoltcp` TCP transmit buffer size per session.
pub const DEFAULT_P0_TCP_TX_BUF_BYTES: usize = 65_536;
/// Default incoming TLS ciphertext buffer size per session.
pub const DEFAULT_P0_TLS_IN_BUF_BYTES: usize = 32_768;
/// Default outgoing TLS ciphertext buffer size per session.
pub const DEFAULT_P0_TLS_OUT_BUF_BYTES: usize = 32_768;
/// Default decrypted plaintext receive buffer size per session.
pub const DEFAULT_P0_PLAINTEXT_RX_BUF_BYTES: usize = 65_536;
/// Default queued plaintext transmit buffer size per session.
pub const DEFAULT_P0_PLAINTEXT_TX_BUF_BYTES: usize = 65_536;
/// Minimum TLS ciphertext buffer size (holds one max RFC 8446 record + overhead).
pub const MIN_P0_TLS_BUF_BYTES: usize = 18_432;
/// Maximum plaintext bytes encrypted into a single TLS 1.3 record (RFC 8446 §5.1).
pub const MAX_TLS13_PLAINTEXT_RECORD_BYTES: usize = 16_384;
/// Default TCP connect (`SYN-SENT`) timeout in nanoseconds (10 s).
pub const DEFAULT_P0_TCP_CONNECT_TIMEOUT_NS: u64 = 10_000_000_000;
/// Default TLS 1.3 handshake timeout in nanoseconds (10 s).
pub const DEFAULT_P0_TLS_HANDSHAKE_TIMEOUT_NS: u64 = 10_000_000_000;
/// Default TCP TX-stall / close-drain timeout in nanoseconds (30 s).
pub const DEFAULT_P0_TCP_STALL_TIMEOUT_NS: u64 = 30_000_000_000;
/// Default start of the Partition 0 ephemeral TCP source-port range
/// (disjoint from `L3Forwarder`'s default agent NAPT range `40000..=60000`).
pub const DEFAULT_P0_EPHEMERAL_PORT_START: u16 = 60_001;
/// Default end of the Partition 0 ephemeral TCP source-port range.
pub const DEFAULT_P0_EPHEMERAL_PORT_END: u16 = 65_535;
/// Default bounded frame queue capacity on the `smoltcp` device adapter.
pub const DEFAULT_P0_FRAME_QUEUE_CAP: usize = 128;
/// Baseline minimum Unix epoch timestamp floor (`2025-01-01T00:00:00Z`) used to
/// seed [`P0NetEndpoint`]'s within-endpoint monotonic clock high-water mark.
///
/// This resets when an endpoint is recreated and does **not** provide
/// cross-restart rollback resistance. Callers performing security-sensitive TLS
/// (`CK10`/`CK13`/`KM04`) **must** supply a trusted image/build-time or
/// persisted/attested floor via [`P0NetConfig::with_min_unix_secs`].
pub const DEFAULT_P0_MIN_UNIX_SECS: u64 = 1_735_689_600;

const MIN_TCP_BUF_BYTES: usize = 2_048;
const MAX_BUF_BYTES: usize = 4 * 1024 * 1024;
const MIN_PLAINTEXT_BUF_BYTES: usize = 16_384;
const MAX_PROCESS_ITERS_PER_POLL: usize = 64;
const EXPORTER_KEY_LOG_LABEL: &str = "EXPORTER_SECRET";
const MAX_EXPORTER_SECRET_LEN: usize = 48;
const SEED_DERIVE_DOMAIN: &[u8] = b"skyuos/p0-net-smoltcp-seed/v1";

// ============================================================================
// Errors & identifiers
// ============================================================================

/// Opaque monotonic identifier for a TLS session owned by [`P0NetEndpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P0SessionId(pub u64);

/// Errors returned by Partition 0 networking and TLS 1.3 operations.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum P0NetError {
    /// Endpoint configuration failed validation.
    InvalidConfig(&'static str),
    /// Mandatory `random_seed` was all zeros.
    ZeroRandomSeed,
    /// TLS configuration or root-store setup failed.
    InvalidTlsConfig(String),
    /// Session table reached `max_sessions`.
    SessionLimitReached,
    /// No active or tracked session matches the supplied [`P0SessionId`].
    SessionNotFound,
    /// Operation cannot proceed because the session is closed.
    SessionClosed,
    /// No decrypted plaintext is currently available, or the TX buffer is full.
    WouldBlock,
    /// Handshake has not yet completed (also returned by `export_keying_material`).
    HandshakeNotComplete,
    /// TCP `SYN-SENT` or TX-stall timeout expired.
    TcpTimeout,
    /// TLS 1.3 handshake timeout expired.
    HandshakeTimeout,
    /// Peer reset or aborted the TCP connection.
    PeerReset,
    /// Peer closed the TCP stream without sending TLS `close_notify` (truncation).
    PeerClosedWithoutCloseNotify,
    /// Peer failed TLS handshake, certificate verification, or record authentication.
    TlsError(String),
    /// `server_name` is not a valid DNS name or IP address literal.
    InvalidServerName,
    /// Remote IPv4 address or port is invalid (e.g. port 0 or unspecified/broadcast IP).
    InvalidRemoteAddress,
    /// Invalid arguments passed to `export_keying_material`.
    InvalidExporterArgs(&'static str),
    /// Underlying L2 [`P0NetTransport`] returned an error.
    TransportError(&'static str),
    /// Ephemeral TCP port range is exhausted by active sessions.
    EphemeralPortsExhausted,
}

impl fmt::Display for P0NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid P0NetConfig: {msg}"),
            Self::ZeroRandomSeed => f.write_str("random_seed must not be all zeros"),
            Self::InvalidTlsConfig(msg) => write!(f, "invalid TLS config: {msg}"),
            Self::SessionLimitReached => f.write_str("P0 TLS session limit reached"),
            Self::SessionNotFound => f.write_str("P0 TLS session not found"),
            Self::SessionClosed => f.write_str("P0 TLS session is closed"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::HandshakeNotComplete => f.write_str("TLS handshake not complete"),
            Self::TcpTimeout => f.write_str("TCP timeout"),
            Self::HandshakeTimeout => f.write_str("TLS handshake timeout"),
            Self::PeerReset => f.write_str("TCP connection reset by peer"),
            Self::PeerClosedWithoutCloseNotify => {
                f.write_str("peer closed TCP stream without TLS close_notify")
            }
            Self::TlsError(msg) => write!(f, "TLS error: {msg}"),
            Self::InvalidServerName => f.write_str("invalid TLS server name"),
            Self::InvalidRemoteAddress => f.write_str("invalid remote IPv4 address or port"),
            Self::InvalidExporterArgs(msg) => write!(f, "invalid exporter args: {msg}"),
            Self::TransportError(msg) => write!(f, "L2 transport error: {msg}"),
            Self::EphemeralPortsExhausted => f.write_str("ephemeral TCP port range exhausted"),
        }
    }
}

impl core::error::Error for P0NetError {}

/// Lifecycle state of a session tracked by [`P0NetEndpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P0SessionState {
    /// TCP three-way handshake is in progress (`SYN-SENT`).
    Connecting,
    /// TCP is connected and the TLS 1.3 handshake is running.
    HandshakeInProgress,
    /// TLS 1.3 handshake completed; application data and exporter are available.
    Established,
    /// Peer sent TLS `close_notify` (buffered plaintext may still be drained).
    PeerClosing,
    /// Clean TLS/TCP shutdown completed.
    Closed,
    /// Terminal error (timeout, reset, bad cert, tampered record, truncation).
    Failed(P0NetError),
}

/// Summary returned from [`P0NetEndpoint::poll`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P0NetPollOutcome {
    /// Number of raw Ethernet frames pulled from [`P0NetTransport::recv_frame`].
    pub frames_rx: usize,
    /// Number of raw Ethernet frames delivered to [`P0NetTransport::send_frame`].
    pub frames_tx: usize,
    /// Number of occupied session slots after this poll.
    pub active_sessions: usize,
    /// Suggested maximum delay before calling `poll` again, in nanoseconds.
    pub next_poll_delay_ns: Option<u64>,
}

/// Cumulative counters for [`P0NetEndpoint`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P0NetStats {
    /// Total Ethernet frames received from transport.
    pub frames_rx: u64,
    /// Total Ethernet frames dropped because the internal RX queue was full.
    pub frames_rx_dropped: u64,
    /// Total Ethernet frames successfully transmitted to transport.
    pub frames_tx: u64,
    /// Total TLS sessions opened.
    pub sessions_opened: u64,
    /// Total TLS sessions that completed the handshake.
    pub handshakes_completed: u64,
    /// Total TLS sessions that failed (cert/record/timeout/reset).
    pub sessions_failed: u64,
    /// Total decrypted application-data bytes returned to callers.
    pub plaintext_bytes_rx: u64,
    /// Total plaintext application-data bytes accepted from callers.
    pub plaintext_bytes_tx: u64,
}

// ============================================================================
// Configuration (random_seed redacted in Debug, zeroized on Drop)
// ============================================================================

fn is_valid_unicast_mac(mac: [u8; ETH_ADDR_LEN]) -> bool {
    mac != [0u8; ETH_ADDR_LEN] && (mac[0] & 0x01) == 0
}

fn is_valid_host_ipv4(ip: [u8; 4]) -> bool {
    ip[0] != 0 && ip[0] != 127 && ip[0] < 224 && ip != [255, 255, 255, 255]
}

/// Validated configuration for [`P0NetEndpoint`].
///
/// `random_seed` is mandatory, must be non-zero, is redacted in `Debug` output,
/// and is zeroized when `P0NetConfig` is dropped.
#[derive(Clone)]
pub struct P0NetConfig {
    local_mac: [u8; ETH_ADDR_LEN],
    local_ipv4: [u8; 4],
    prefix_len: u8,
    gateway_ipv4: [u8; 4],
    mtu: usize,
    max_sessions: usize,
    tcp_rx_buf_bytes: usize,
    tcp_tx_buf_bytes: usize,
    tls_in_buf_bytes: usize,
    tls_out_buf_bytes: usize,
    plaintext_rx_buf_bytes: usize,
    plaintext_tx_buf_bytes: usize,
    tcp_connect_timeout_ns: u64,
    tls_handshake_timeout_ns: u64,
    tcp_stall_timeout_ns: u64,
    ephemeral_port_start: u16,
    ephemeral_port_end: u16,
    max_rx_queue_frames: usize,
    max_tx_queue_frames: usize,
    min_unix_secs: u64,
    random_seed: [u8; 32],
}

impl fmt::Debug for P0NetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P0NetConfig")
            .field("local_mac", &self.local_mac)
            .field("local_ipv4", &self.local_ipv4)
            .field("prefix_len", &self.prefix_len)
            .field("gateway_ipv4", &self.gateway_ipv4)
            .field("mtu", &self.mtu)
            .field("max_sessions", &self.max_sessions)
            .field("tcp_rx_buf_bytes", &self.tcp_rx_buf_bytes)
            .field("tcp_tx_buf_bytes", &self.tcp_tx_buf_bytes)
            .field("tls_in_buf_bytes", &self.tls_in_buf_bytes)
            .field("tls_out_buf_bytes", &self.tls_out_buf_bytes)
            .field("plaintext_rx_buf_bytes", &self.plaintext_rx_buf_bytes)
            .field("plaintext_tx_buf_bytes", &self.plaintext_tx_buf_bytes)
            .field("tcp_connect_timeout_ns", &self.tcp_connect_timeout_ns)
            .field("tls_handshake_timeout_ns", &self.tls_handshake_timeout_ns)
            .field("tcp_stall_timeout_ns", &self.tcp_stall_timeout_ns)
            .field("ephemeral_port_start", &self.ephemeral_port_start)
            .field("ephemeral_port_end", &self.ephemeral_port_end)
            .field("max_rx_queue_frames", &self.max_rx_queue_frames)
            .field("max_tx_queue_frames", &self.max_tx_queue_frames)
            .field("min_unix_secs", &self.min_unix_secs)
            .field("random_seed", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for P0NetConfig {
    fn zeroize(&mut self) {
        self.random_seed.zeroize();
    }
}

impl Drop for P0NetConfig {
    fn drop(&mut self) {
        self.random_seed.zeroize();
    }
}

impl P0NetConfig {
    /// Creates a new configuration with safe defaults and validates the addressing and seed.
    pub fn new(
        local_mac: [u8; ETH_ADDR_LEN],
        local_ipv4: [u8; 4],
        prefix_len: u8,
        gateway_ipv4: [u8; 4],
        random_seed: [u8; 32],
    ) -> Result<Self, P0NetError> {
        let cfg = Self {
            local_mac,
            local_ipv4,
            prefix_len,
            gateway_ipv4,
            mtu: DEFAULT_P0_MTU,
            max_sessions: DEFAULT_P0_MAX_SESSIONS,
            tcp_rx_buf_bytes: DEFAULT_P0_TCP_RX_BUF_BYTES,
            tcp_tx_buf_bytes: DEFAULT_P0_TCP_TX_BUF_BYTES,
            tls_in_buf_bytes: DEFAULT_P0_TLS_IN_BUF_BYTES,
            tls_out_buf_bytes: DEFAULT_P0_TLS_OUT_BUF_BYTES,
            plaintext_rx_buf_bytes: DEFAULT_P0_PLAINTEXT_RX_BUF_BYTES,
            plaintext_tx_buf_bytes: DEFAULT_P0_PLAINTEXT_TX_BUF_BYTES,
            tcp_connect_timeout_ns: DEFAULT_P0_TCP_CONNECT_TIMEOUT_NS,
            tls_handshake_timeout_ns: DEFAULT_P0_TLS_HANDSHAKE_TIMEOUT_NS,
            tcp_stall_timeout_ns: DEFAULT_P0_TCP_STALL_TIMEOUT_NS,
            ephemeral_port_start: DEFAULT_P0_EPHEMERAL_PORT_START,
            ephemeral_port_end: DEFAULT_P0_EPHEMERAL_PORT_END,
            max_rx_queue_frames: DEFAULT_P0_FRAME_QUEUE_CAP,
            max_tx_queue_frames: DEFAULT_P0_FRAME_QUEUE_CAP,
            min_unix_secs: DEFAULT_P0_MIN_UNIX_SECS,
            random_seed,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all fields; rejects zero `random_seed`, invalid MAC/IPs, or unbounded sizes.
    pub fn validate(&self) -> Result<(), P0NetError> {
        if bool::from(self.random_seed.ct_eq(&[0u8; 32])) {
            return Err(P0NetError::ZeroRandomSeed);
        }
        if !is_valid_unicast_mac(self.local_mac) {
            return Err(P0NetError::InvalidConfig(
                "local_mac must be a non-zero unicast address",
            ));
        }
        if self.prefix_len == 0 || self.prefix_len > 32 {
            return Err(P0NetError::InvalidConfig("prefix_len must be in 1..=32"));
        }
        if !is_valid_host_ipv4(self.local_ipv4) {
            return Err(P0NetError::InvalidConfig("invalid local_ipv4"));
        }
        if !is_valid_host_ipv4(self.gateway_ipv4) {
            return Err(P0NetError::InvalidConfig("invalid gateway_ipv4"));
        }
        if self.local_ipv4 == self.gateway_ipv4 {
            return Err(P0NetError::InvalidConfig(
                "gateway_ipv4 must differ from local_ipv4",
            ));
        }
        if self.mtu < MIN_P0_MTU || self.mtu > MAX_P0_MTU {
            return Err(P0NetError::InvalidConfig("mtu out of range"));
        }
        if self.max_sessions == 0 || self.max_sessions > MAX_P0_SESSIONS {
            return Err(P0NetError::InvalidConfig("max_sessions out of range"));
        }
        if self.tcp_rx_buf_bytes < MIN_TCP_BUF_BYTES || self.tcp_rx_buf_bytes > MAX_BUF_BYTES {
            return Err(P0NetError::InvalidConfig("tcp_rx_buf_bytes out of range"));
        }
        if self.tcp_tx_buf_bytes < MIN_TCP_BUF_BYTES || self.tcp_tx_buf_bytes > MAX_BUF_BYTES {
            return Err(P0NetError::InvalidConfig("tcp_tx_buf_bytes out of range"));
        }
        if self.tls_in_buf_bytes < MIN_P0_TLS_BUF_BYTES || self.tls_in_buf_bytes > MAX_BUF_BYTES {
            return Err(P0NetError::InvalidConfig("tls_in_buf_bytes out of range"));
        }
        if self.tls_out_buf_bytes < MIN_P0_TLS_BUF_BYTES || self.tls_out_buf_bytes > MAX_BUF_BYTES {
            return Err(P0NetError::InvalidConfig("tls_out_buf_bytes out of range"));
        }
        if self.plaintext_rx_buf_bytes < MIN_PLAINTEXT_BUF_BYTES
            || self.plaintext_rx_buf_bytes > MAX_BUF_BYTES
        {
            return Err(P0NetError::InvalidConfig(
                "plaintext_rx_buf_bytes out of range",
            ));
        }
        if self.plaintext_tx_buf_bytes < MIN_PLAINTEXT_BUF_BYTES
            || self.plaintext_tx_buf_bytes > MAX_BUF_BYTES
        {
            return Err(P0NetError::InvalidConfig(
                "plaintext_tx_buf_bytes out of range",
            ));
        }
        if self.tcp_connect_timeout_ns == 0
            || self.tls_handshake_timeout_ns == 0
            || self.tcp_stall_timeout_ns == 0
        {
            return Err(P0NetError::InvalidConfig("timeouts must be non-zero"));
        }
        if self.ephemeral_port_start == 0 || self.ephemeral_port_start > self.ephemeral_port_end {
            return Err(P0NetError::InvalidConfig("invalid ephemeral port range"));
        }
        if self.max_rx_queue_frames == 0 || self.max_tx_queue_frames == 0 {
            return Err(P0NetError::InvalidConfig(
                "frame queue capacities must be non-zero",
            ));
        }
        Ok(())
    }

    /// Sets the L3 IPv4 MTU.
    pub fn with_mtu(mut self, mtu: usize) -> Result<Self, P0NetError> {
        self.mtu = mtu;
        self.validate()?;
        Ok(self)
    }

    /// Sets the maximum concurrent TLS sessions.
    pub fn with_max_sessions(mut self, max_sessions: usize) -> Result<Self, P0NetError> {
        self.max_sessions = max_sessions;
        self.validate()?;
        Ok(self)
    }

    /// Sets TCP RX/TX socket ring buffer sizes.
    pub fn with_tcp_buffers(
        mut self,
        rx_bytes: usize,
        tx_bytes: usize,
    ) -> Result<Self, P0NetError> {
        self.tcp_rx_buf_bytes = rx_bytes;
        self.tcp_tx_buf_bytes = tx_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Sets TLS incoming/outgoing ciphertext buffer sizes.
    pub fn with_tls_buffers(
        mut self,
        in_bytes: usize,
        out_bytes: usize,
    ) -> Result<Self, P0NetError> {
        self.tls_in_buf_bytes = in_bytes;
        self.tls_out_buf_bytes = out_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Sets decrypted plaintext RX/TX buffer sizes.
    pub fn with_plaintext_buffers(
        mut self,
        rx_bytes: usize,
        tx_bytes: usize,
    ) -> Result<Self, P0NetError> {
        self.plaintext_rx_buf_bytes = rx_bytes;
        self.plaintext_tx_buf_bytes = tx_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Sets connect, handshake, and TX-stall timeouts in nanoseconds.
    pub fn with_timeouts(
        mut self,
        tcp_connect_timeout_ns: u64,
        tls_handshake_timeout_ns: u64,
        tcp_stall_timeout_ns: u64,
    ) -> Result<Self, P0NetError> {
        self.tcp_connect_timeout_ns = tcp_connect_timeout_ns;
        self.tls_handshake_timeout_ns = tls_handshake_timeout_ns;
        self.tcp_stall_timeout_ns = tcp_stall_timeout_ns;
        self.validate()?;
        Ok(self)
    }

    /// Sets the inclusive ephemeral TCP source-port range.
    pub fn with_ephemeral_ports(mut self, start: u16, end: u16) -> Result<Self, P0NetError> {
        self.ephemeral_port_start = start;
        self.ephemeral_port_end = end;
        self.validate()?;
        Ok(self)
    }

    /// Sets bounded RX/TX frame queue capacities on the `smoltcp` device adapter.
    pub fn with_frame_queue_caps(
        mut self,
        rx_frames: usize,
        tx_frames: usize,
    ) -> Result<Self, P0NetError> {
        self.max_rx_queue_frames = rx_frames;
        self.max_tx_queue_frames = tx_frames;
        self.validate()?;
        Ok(self)
    }

    /// Sets the minimum Unix epoch timestamp floor for within-endpoint monotonic
    /// clock clamping.
    ///
    /// Defaults to [`DEFAULT_P0_MIN_UNIX_SECS`] (`2025-01-01T00:00:00Z`), which is
    /// only a baseline floor and resets if the endpoint is recreated. Callers
    /// performing security-sensitive TLS (`CK10`/`CK13`/`KM04`) **must** supply a
    /// trusted image/build-time or persisted/attested floor here, and **must not**
    /// rely on X.509 validity timestamps alone under the CVM threat model where the
    /// host controls the clock.
    pub fn with_min_unix_secs(mut self, min_unix_secs: u64) -> Self {
        self.min_unix_secs = min_unix_secs;
        self
    }

    /// Configured minimum Unix epoch timestamp floor.
    pub fn min_unix_secs(&self) -> u64 {
        self.min_unix_secs
    }

    /// Local Ethernet MAC address.
    pub fn local_mac(&self) -> [u8; ETH_ADDR_LEN] {
        self.local_mac
    }

    /// Local IPv4 host address.
    pub fn local_ipv4(&self) -> [u8; 4] {
        self.local_ipv4
    }

    /// Local IPv4 prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Normalized local IPv4 CIDR prefix.
    pub fn local_cidr(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.local_ipv4, self.prefix_len)
            .expect("prefix_len validated to be in 1..=32")
    }

    /// Default IPv4 gateway address.
    pub fn gateway_ipv4(&self) -> [u8; 4] {
        self.gateway_ipv4
    }

    /// Configured L3 IPv4 MTU.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Maximum concurrent TLS sessions.
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }
}

// ============================================================================
// L2 transport trait & UpstreamNetDemux
// ============================================================================

/// L2 Ethernet II frame transport consumed by [`P0NetEndpoint`].
pub trait P0NetTransport {
    /// Attempts to transmit a raw Ethernet II frame (without `virtio_net_hdr`).
    ///
    /// Returns `Ok(true)` if accepted, or `Ok(false)` if the TX queue is full
    /// (the frame stays queued in [`P0NetEndpoint`] for the next `poll`).
    fn send_frame(&mut self, frame: &[u8]) -> Result<bool, P0NetError>;

    /// Pops the next inbound raw Ethernet II frame destined for Partition 0.
    fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, P0NetError>;
}

/// Reason a frame was dropped by [`UpstreamNetDemux`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemuxDropReason {
    /// Frame was shorter than an Ethernet II header.
    TruncatedEthernet,
    /// ARP frame was truncated or malformed.
    MalformedArp,
    /// ARP sender MAC was multicast/zero or mismatched Ethernet source MAC.
    InvalidArpSenderMac,
    /// ARP target did not match Partition 0 or agent NAPT addresses.
    UnmatchedArp,
    /// IPv4 packet was shorter than 20 bytes, wrong version, bad IHL, or truncated.
    MalformedIpv4,
    /// Ethernet destination MAC did not match Partition 0 or agent MAC.
    WrongEthernetDst,
    /// IPv4 destination did not match Partition 0 or agent NAPT/static addresses.
    UnmatchedIpv4Dst,
    /// Unsupported EtherType (neither ARP nor IPv4).
    UnsupportedEtherType,
}

/// Routing decision produced by [`UpstreamNetDemux::demux_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemuxDestination {
    /// Frame belongs to Partition 0's own [`P0NetEndpoint`].
    Partition0,
    /// Frame belongs to agent NAPT / static-IP traffic in `L3Forwarder`.
    AgentForwarder,
    /// ARP frame applies to both Partition 0 and `L3Forwarder` (shared IP/MAC mode).
    BothArp,
    /// Frame does not match any owned address or failed validation.
    Drop(DemuxDropReason),
}

/// Separates Partition 0's own L2 Ethernet traffic from agent NAPT traffic
/// managed by [`crate::l3_forwarder::L3Forwarder`].
///
/// The recommended deployment assigns Partition 0 a distinct local IPv4 address
/// (`p0_ip != agent_napt_ip`). When `p0_ip == agent_napt_ip` (shared-IP mode),
/// callers may also supply `agent_napt_ports` so inbound TCP/UDP segments
/// destined for NAPT ports route to `L3Forwarder` while all other ports route
/// to Partition 0.
#[derive(Clone, Debug)]
pub struct UpstreamNetDemux {
    p0_mac: [u8; ETH_ADDR_LEN],
    p0_ip: [u8; 4],
    gateway_ip: Option<[u8; 4]>,
    agent_mac: Option<[u8; ETH_ADDR_LEN]>,
    agent_napt_ip: Option<[u8; 4]>,
    agent_napt_ports: Option<PortRange>,
    agent_static_ips: Vec<[u8; 4]>,
}

impl UpstreamNetDemux {
    /// Creates a demux for Partition 0's MAC/IP and an optional agent NAPT interface.
    pub fn new(
        p0_mac: [u8; ETH_ADDR_LEN],
        p0_ip: [u8; 4],
        gateway_ip: Option<[u8; 4]>,
        agent_mac: Option<[u8; ETH_ADDR_LEN]>,
        agent_napt_ip: Option<[u8; 4]>,
    ) -> Self {
        Self {
            p0_mac,
            p0_ip,
            gateway_ip,
            agent_mac,
            agent_napt_ip,
            agent_napt_ports: None,
            agent_static_ips: Vec::new(),
        }
    }

    /// Configures the agent NAPT external port range (used in shared-IP mode).
    pub fn with_agent_napt_ports(mut self, range: PortRange) -> Self {
        self.agent_napt_ports = Some(range);
        self
    }

    /// Registers an additional agent static external IPv4 address routed to `L3Forwarder`.
    pub fn add_agent_static_ip(&mut self, ip: [u8; 4]) {
        if !self.agent_static_ips.contains(&ip) {
            self.agent_static_ips.push(ip);
        }
    }

    /// Returns `true` if `raw_eth_frame` should be delivered to Partition 0.
    pub fn is_for_p0(&self, raw_eth_frame: &[u8]) -> bool {
        matches!(
            self.demux_frame(raw_eth_frame),
            DemuxDestination::Partition0 | DemuxDestination::BothArp
        )
    }

    /// Classifies an inbound raw Ethernet II frame (without `virtio_net_hdr`).
    pub fn demux_frame(&self, raw_eth_frame: &[u8]) -> DemuxDestination {
        if raw_eth_frame.len() < ETH_HDR_LEN {
            return DemuxDestination::Drop(DemuxDropReason::TruncatedEthernet);
        }
        let Ok(eth) = EthernetHdr::decode(&raw_eth_frame[..ETH_HDR_LEN]) else {
            return DemuxDestination::Drop(DemuxDropReason::TruncatedEthernet);
        };

        match eth.ethertype {
            ETH_TYPE_ARP => self.demux_arp(eth, raw_eth_frame),
            ETH_TYPE_IPV4 => self.demux_ipv4(eth, &raw_eth_frame[ETH_HDR_LEN..]),
            _ => DemuxDestination::Drop(DemuxDropReason::UnsupportedEtherType),
        }
    }

    fn demux_arp(&self, eth: EthernetHdr, raw_eth_frame: &[u8]) -> DemuxDestination {
        if raw_eth_frame.len() < ARP_FRAME_LEN {
            return DemuxDestination::Drop(DemuxDropReason::MalformedArp);
        }
        let Ok(arp) = ArpPacket::decode(&raw_eth_frame[ETH_HDR_LEN..ARP_FRAME_LEN]) else {
            return DemuxDestination::Drop(DemuxDropReason::MalformedArp);
        };
        if !is_valid_unicast_mac(arp.sha) || eth.src != arp.sha {
            return DemuxDestination::Drop(DemuxDropReason::InvalidArpSenderMac);
        }

        let target_is_p0 = arp.tpa == self.p0_ip;
        let target_is_agent =
            self.agent_napt_ip == Some(arp.tpa) || self.agent_static_ips.contains(&arp.tpa);
        let dst_ok_for_p0 = eth.dst == BROADCAST_MAC || eth.dst == self.p0_mac;
        let dst_ok_for_agent =
            eth.dst == BROADCAST_MAC || self.agent_mac == Some(eth.dst) || eth.dst == self.p0_mac;

        match arp.op {
            ARP_OP_REQUEST => {
                if target_is_p0 && target_is_agent && dst_ok_for_p0 && dst_ok_for_agent {
                    DemuxDestination::BothArp
                } else if target_is_p0 && dst_ok_for_p0 {
                    DemuxDestination::Partition0
                } else if target_is_agent && dst_ok_for_agent {
                    DemuxDestination::AgentForwarder
                } else {
                    DemuxDestination::Drop(DemuxDropReason::UnmatchedArp)
                }
            }
            ARP_OP_REPLY => {
                if let Some(gw) = self.gateway_ip {
                    if arp.spa != gw {
                        // Still allow P0 to see direct on-link peer ARP replies targeting P0.
                        if target_is_p0 && eth.dst == self.p0_mac && arp.tha == self.p0_mac {
                            return DemuxDestination::Partition0;
                        }
                        return DemuxDestination::Drop(DemuxDropReason::UnmatchedArp);
                    }
                }
                let reply_for_p0 = target_is_p0 && eth.dst == self.p0_mac && arp.tha == self.p0_mac;
                let agent_mac = self.agent_mac.unwrap_or(self.p0_mac);
                let reply_for_agent =
                    target_is_agent && eth.dst == agent_mac && arp.tha == agent_mac;
                if reply_for_p0 && reply_for_agent {
                    DemuxDestination::BothArp
                } else if reply_for_p0 {
                    DemuxDestination::Partition0
                } else if reply_for_agent {
                    DemuxDestination::AgentForwarder
                } else {
                    DemuxDestination::Drop(DemuxDropReason::UnmatchedArp)
                }
            }
            _ => DemuxDestination::Drop(DemuxDropReason::MalformedArp),
        }
    }

    fn demux_ipv4(&self, eth: EthernetHdr, l3: &[u8]) -> DemuxDestination {
        if l3.len() < IPV4_MIN_HDR_LEN {
            return DemuxDestination::Drop(DemuxDropReason::MalformedIpv4);
        }
        let version = l3[0] >> 4;
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
        if version != 4 || ihl < IPV4_MIN_HDR_LEN || total_len < ihl || total_len > l3.len() {
            return DemuxDestination::Drop(DemuxDropReason::MalformedIpv4);
        }
        let dst_ip = [l3[16], l3[17], l3[18], l3[19]];
        let agent_mac = self.agent_mac.unwrap_or(self.p0_mac);
        let for_p0_mac = eth.dst == self.p0_mac;
        let for_agent_mac = eth.dst == agent_mac;

        if !for_p0_mac && !for_agent_mac {
            return DemuxDestination::Drop(DemuxDropReason::WrongEthernetDst);
        }

        let ip_is_p0 = dst_ip == self.p0_ip;
        let ip_is_agent_napt = self.agent_napt_ip == Some(dst_ip);
        let ip_is_agent_static = self.agent_static_ips.contains(&dst_ip);

        if ip_is_p0 && ip_is_agent_napt {
            // Shared-IP mode: inspect TCP/UDP destination port against agent NAPT range.
            if let Some(port_range) = self.agent_napt_ports {
                let proto = l3[9];
                if (proto == IP_PROTO_TCP || proto == IP_PROTO_UDP) && total_len >= ihl + 4 {
                    let dst_port = u16::from_be_bytes([l3[ihl + 2], l3[ihl + 3]]);
                    if port_range.contains(dst_port) && for_agent_mac {
                        return DemuxDestination::AgentForwarder;
                    }
                }
            }
            if for_p0_mac {
                return DemuxDestination::Partition0;
            }
        }

        if ip_is_p0 && for_p0_mac {
            DemuxDestination::Partition0
        } else if (ip_is_agent_napt || ip_is_agent_static) && for_agent_mac {
            DemuxDestination::AgentForwarder
        } else {
            DemuxDestination::Drop(DemuxDropReason::UnmatchedIpv4Dst)
        }
    }
}

// ============================================================================
// Strict TLS 1.3 client config + per-session EXPORTER_SECRET capture
// ============================================================================

/// Zero-`unsafe`, lock-guarded, zeroizing storage for a single TLS 1.3 `EXPORTER_SECRET`.
///
/// Captures strictly `"EXPORTER_SECRET"` (ignoring all traffic and handshake keys)
/// and redacts secrets in `Debug` output.
pub struct ExporterSecretSlot {
    lock: AtomicBool,
    set: AtomicBool,
    len: core::sync::atomic::AtomicUsize,
    words: [core::sync::atomic::AtomicU64; 6],
}

impl fmt::Debug for ExporterSecretSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExporterSecretSlot")
            .field("set", &self.set.load(Ordering::Acquire))
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Default for ExporterSecretSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl ExporterSecretSlot {
    /// Creates an empty slot.
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            set: AtomicBool::new(false),
            len: core::sync::atomic::AtomicUsize::new(0),
            words: [
                core::sync::atomic::AtomicU64::new(0),
                core::sync::atomic::AtomicU64::new(0),
                core::sync::atomic::AtomicU64::new(0),
                core::sync::atomic::AtomicU64::new(0),
                core::sync::atomic::AtomicU64::new(0),
                core::sync::atomic::AtomicU64::new(0),
            ],
        }
    }

    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
    }

    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    /// Stores the first valid 32-byte (SHA-256) or 48-byte (SHA-384) exporter secret.
    pub fn store_once(&self, secret: &[u8]) {
        if secret.len() != 32 && secret.len() != 48 {
            return;
        }
        self.acquire();
        if !self.set.load(Ordering::Relaxed) {
            for (i, word) in self.words.iter().enumerate() {
                let start = i * 8;
                let mut buf = [0u8; 8];
                if start < secret.len() {
                    let end = (start + 8).min(secret.len());
                    buf[..end - start].copy_from_slice(&secret[start..end]);
                }
                word.store(u64::from_le_bytes(buf), Ordering::Relaxed);
                buf.zeroize();
            }
            self.len.store(secret.len(), Ordering::Relaxed);
            self.set.store(true, Ordering::Release);
        }
        self.release();
    }

    /// Reads the captured exporter secret into a zeroizing buffer, if present.
    pub fn read(&self) -> Option<(Zeroizing<[u8; MAX_EXPORTER_SECRET_LEN]>, usize)> {
        if !self.set.load(Ordering::Acquire) {
            return None;
        }
        self.acquire();
        let out = if self.set.load(Ordering::Relaxed) {
            let len = self.len.load(Ordering::Relaxed);
            let mut bytes = Zeroizing::new([0u8; MAX_EXPORTER_SECRET_LEN]);
            for (i, word) in self.words.iter().enumerate() {
                let raw = word.load(Ordering::Relaxed).to_le_bytes();
                bytes[i * 8..(i + 1) * 8].copy_from_slice(&raw);
            }
            Some((bytes, len))
        } else {
            None
        };
        self.release();
        out
    }

    /// Zeroizes and clears the stored exporter secret.
    pub fn clear(&self) {
        self.acquire();
        for word in &self.words {
            word.store(0, Ordering::Relaxed);
        }
        self.len.store(0, Ordering::Relaxed);
        self.set.store(false, Ordering::Release);
        self.release();
    }
}

impl Drop for ExporterSecretSlot {
    fn drop(&mut self) {
        self.clear();
    }
}

/// [`rustls::KeyLog`] adapter that records **strictly** `"EXPORTER_SECRET"`.
#[derive(Debug)]
pub struct ExporterKeyLog(Arc<ExporterSecretSlot>);

impl ExporterKeyLog {
    /// Wraps an [`ExporterSecretSlot`].
    pub fn new(slot: Arc<ExporterSecretSlot>) -> Self {
        Self(slot)
    }
}

impl KeyLog for ExporterKeyLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == EXPORTER_KEY_LOG_LABEL {
            self.0.store_once(secret);
        }
    }

    fn will_log(&self, label: &str) -> bool {
        label == EXPORTER_KEY_LOG_LABEL
    }
}

/// Strict TLS 1.3 client configuration bound to a caller-injected [`P0TimeProvider`].
///
/// Always enforces [`WebPkiServerVerifier`] certificate chain, hostname/SAN, and
/// validity-period verification. No skip-verify or dangerous-verifier bypass exists.
///
/// ## Security Notes
/// - When paired with [`crate::p0_tls_crypto::p0_crypto_provider`], only **Ed25519**
///   and **ECDSA-P256-SHA256** certificate chains are supported (RSA and P-384 are
///   intentionally excluded; see [`crate::p0_tls_crypto`] module docs).
/// - [`P0NetEndpoint`] maintains a **within-endpoint** monotonic clock
///   high-water mark seeded from [`P0NetConfig::min_unix_secs`] (baseline
///   [`DEFAULT_P0_MIN_UNIX_SECS`]). It resets if the endpoint is recreated;
///   callers performing security-sensitive TLS (`CK10`/`CK13`/`KM04`) **must**
///   supply a trusted image/build-time or persisted/attested floor via
///   [`P0NetConfig::with_min_unix_secs`], and **must not** rely on X.509 validity
///   timestamps alone under the CVM threat model (always bind fresh server nonces
///   + hardware attestation reports).
/// - **mTLS timing caveat:** In `rustls`, client `may_send_application_data` can
///   become `true` right after the client finishes sending its `Certificate` /
///   `CertificateVerify` / `Finished` flight, before the server has verified it.
///   Callers using [`Self::with_client_auth`] should confirm server acceptance via
///   an authenticated server response alongside [`P0NetEndpoint::is_handshake_complete`]
///   and [`P0NetEndpoint::export_keying_material`].
#[derive(Clone, Debug)]
pub struct P0TlsConfig {
    client_config: ClientConfig,
    time_provider: Arc<P0TimeProvider>,
}

impl P0TlsConfig {
    /// Builds a strict TLS 1.3 client config anchored to `roots`.
    ///
    /// Session resumption is disabled by default so every connection executes a
    /// fresh full handshake with certificate validation and a fresh exporter secret.
    pub fn new(roots: RootCertStore, provider: Arc<CryptoProvider>) -> Result<Self, P0NetError> {
        let time_provider = Arc::new(P0TimeProvider::new());
        Self::with_time_provider(roots, provider, time_provider)
    }

    /// Builds a strict TLS 1.3 client config using a caller-supplied [`P0TimeProvider`].
    pub fn with_time_provider(
        roots: RootCertStore,
        provider: Arc<CryptoProvider>,
        time_provider: Arc<P0TimeProvider>,
    ) -> Result<Self, P0NetError> {
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| P0NetError::InvalidTlsConfig(format!("{e}")))?;

        let mut client_config = ClientConfig::builder_with_details(provider, time_provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| P0NetError::InvalidTlsConfig(format!("{e}")))?
            .with_webpki_verifier(verifier)
            .with_no_client_auth();
        client_config.resumption = Resumption::disabled();
        client_config.enable_secret_extraction = false;

        Ok(Self {
            client_config,
            time_provider,
        })
    }

    /// Builds a strict TLS 1.3 mutual-TLS client config using `cert_chain` and `key_der`.
    pub fn with_client_auth(
        roots: RootCertStore,
        provider: Arc<CryptoProvider>,
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Self, P0NetError> {
        let time_provider = Arc::new(P0TimeProvider::new());
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| P0NetError::InvalidTlsConfig(format!("{e}")))?;

        let mut client_config = ClientConfig::builder_with_details(provider, time_provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| P0NetError::InvalidTlsConfig(format!("{e}")))?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(cert_chain, key_der)
            .map_err(|e| P0NetError::InvalidTlsConfig(format!("{e}")))?;
        client_config.resumption = Resumption::disabled();
        client_config.enable_secret_extraction = false;

        Ok(Self {
            client_config,
            time_provider,
        })
    }

    /// Builds a strict TLS 1.3 client config trusting a single DER-encoded X.509
    /// root CA certificate using the supplied `CryptoProvider`.
    pub fn from_ca_der(ca_der: &[u8], provider: Arc<CryptoProvider>) -> Result<Self, P0NetError> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|e| P0NetError::InvalidTlsConfig(format!("invalid CA DER: {e}")))?;
        Self::new(roots, provider)
    }

    /// Builds a strict TLS 1.3 client config trusting the empty root set (fail-closed
    /// placeholder for confidential builds before provisioned root CA injection).
    pub fn empty_roots(provider: Arc<CryptoProvider>) -> Result<Self, P0NetError> {
        Self::new(RootCertStore::empty(), provider)
    }

    /// Configures ALPN protocols offered in `ClientHello`.
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.client_config.alpn_protocols = protocols;
        self
    }

    /// Borrows the underlying [`P0TimeProvider`].
    pub fn time_provider(&self) -> &Arc<P0TimeProvider> {
        &self.time_provider
    }
}

// ============================================================================
// smoltcp Medium::Ethernet device adapter with bounded RX/TX queues
// ============================================================================

struct SmoltTransportDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    max_rx_frames: usize,
    max_tx_frames: usize,
    frame_mtu: usize,
}

impl SmoltTransportDevice {
    fn new(ip_mtu: usize, max_rx_frames: usize, max_tx_frames: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(max_rx_frames.min(32)),
            tx_queue: VecDeque::with_capacity(max_tx_frames.min(32)),
            max_rx_frames,
            max_tx_frames,
            frame_mtu: ip_mtu + ETH_HDR_LEN,
        }
    }
}

struct P0RxToken(Vec<u8>);

impl RxToken for P0RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct P0TxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for P0TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0u8; len];
        let ret = f(&mut frame);
        self.tx_queue.push_back(frame);
        ret
    }
}

impl Device for SmoltTransportDevice {
    type RxToken<'a> = P0RxToken;
    type TxToken<'a> = P0TxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= self.max_tx_frames {
            return None;
        }
        let frame = self.rx_queue.pop_front()?;
        Some((
            P0RxToken(frame),
            P0TxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= self.max_tx_frames {
            return None;
        }
        Some(P0TxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.frame_mtu;
        caps
    }
}

// ============================================================================
// Per-session state (zeroized on Drop)
// ============================================================================

struct TlsSession {
    id: P0SessionId,
    local_port: u16,
    socket_handle: SocketHandle,
    conn: UnbufferedClientConnection,
    time_provider: Arc<P0TimeProvider>,
    exporter_secret: Arc<ExporterSecretSlot>,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    plaintext_rx: VecDeque<u8>,
    plaintext_tx: VecDeque<u8>,
    tls_scratch: Zeroizing<Vec<u8>>,
    tcp_established: bool,
    handshake_complete: bool,
    peer_close_notify: bool,
    peer_rst: bool,
    sent_close_notify: bool,
    pending_close_notify: bool,
    close_requested: bool,
    tcp_close_issued: bool,
    tls_closed: bool,
    terminal_error: Option<P0NetError>,
    /// Lazy-stamped on the first `poll(now_ns, _)` so unpolled setup time never expires early.
    connect_started_ns: Option<u64>,
    handshake_started_ns: Option<u64>,
    close_started_ns: Option<u64>,
    /// Cumulative bytes queued into `smoltcp`'s TCP send buffer.
    tx_bytes_queued_to_tcp: u64,
    /// Progress-based TX stall detector keyed off cumulative ACKed bytes.
    tx_stall_since_ns: Option<u64>,
    last_tx_bytes_acked: u64,
}

impl Zeroize for TlsSession {
    fn zeroize(&mut self) {
        self.incoming_tls.zeroize();
        self.outgoing_tls.zeroize();
        let (s1, s2) = self.plaintext_rx.as_mut_slices();
        s1.zeroize();
        s2.zeroize();
        self.plaintext_rx.clear();
        let (t1, t2) = self.plaintext_tx.as_mut_slices();
        t1.zeroize();
        t2.zeroize();
        self.plaintext_tx.clear();
        self.tls_scratch.zeroize();
        self.exporter_secret.clear();
    }
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl TlsSession {
    fn fail(&mut self, err: P0NetError) {
        if self.terminal_error.is_none() {
            self.terminal_error = Some(err);
            self.zeroize();
        }
    }

    /// Records a truncation failure immediately and zeroizes all secret/unauthenticated
    /// buffers, while preserving already-authenticated `plaintext_rx` bytes so
    /// [`P0NetEndpoint::read_plaintext`] delivers them before returning `err`.
    fn fail_preserving_authenticated_rx(&mut self, err: P0NetError) {
        if self.terminal_error.is_none() {
            self.terminal_error = Some(err);
            self.incoming_tls.zeroize();
            self.outgoing_tls.zeroize();
            let (t1, t2) = self.plaintext_tx.as_mut_slices();
            t1.zeroize();
            t2.zeroize();
            self.plaintext_tx.clear();
            self.tls_scratch.zeroize();
            self.exporter_secret.clear();
        }
    }

    fn state(&self) -> P0SessionState {
        if let Some(ref err) = self.terminal_error {
            P0SessionState::Failed(err.clone())
        } else if self.tls_closed {
            P0SessionState::Closed
        } else if self.peer_close_notify {
            P0SessionState::PeerClosing
        } else if self.handshake_complete {
            P0SessionState::Established
        } else if self.tcp_established {
            P0SessionState::HandshakeInProgress
        } else {
            P0SessionState::Connecting
        }
    }
}

fn ensure_scratch(buf: &mut Vec<u8>, min_len: usize) -> &mut [u8] {
    if buf.len() < min_len {
        buf.resize(min_len, 0);
    }
    &mut buf[..min_len]
}

// ============================================================================
// P0NetEndpoint
// ============================================================================

fn ns_to_instant(now_ns: u64) -> Instant {
    let micros = (now_ns / 1_000).min(i64::MAX as u64) as i64;
    Instant::from_micros(micros)
}

fn derive_smoltcp_seed(seed: &[u8; 32]) -> u64 {
    let mut h = Sha256::new();
    h.update(SEED_DERIVE_DOMAIN);
    h.update(seed);
    let digest = Zeroizing::new(h.finalize());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(out)
}

fn drain_deque_into(deque: &mut VecDeque<u8>, dst: &mut [u8]) -> usize {
    let n = dst.len().min(deque.len());
    if n == 0 {
        return 0;
    }
    let (s1, s2) = deque.as_slices();
    let first = n.min(s1.len());
    dst[..first].copy_from_slice(&s1[..first]);
    if first < n {
        dst[first..n].copy_from_slice(&s2[..n - first]);
    }
    let (m1, m2) = deque.as_mut_slices();
    let z1 = n.min(m1.len());
    m1[..z1].zeroize();
    if z1 < n {
        m2[..n - z1].zeroize();
    }
    deque.drain(..n);
    n
}

fn copy_deque_prefix_to_vec(deque: &mut VecDeque<u8>, out: &mut Vec<u8>, max_len: usize) {
    let n = max_len.min(deque.len());
    out.clear();
    if n == 0 {
        return;
    }
    out.reserve(n);
    let (s1, s2) = deque.as_slices();
    let first = n.min(s1.len());
    out.extend_from_slice(&s1[..first]);
    if first < n {
        out.extend_from_slice(&s2[..n - first]);
    }
    let (m1, m2) = deque.as_mut_slices();
    let z1 = n.min(m1.len());
    m1[..z1].zeroize();
    if z1 < n {
        m2[..n - z1].zeroize();
    }
    deque.drain(..n);
}

fn restore_deque_prefix(deque: &mut VecDeque<u8>, prefix: &[u8]) {
    if prefix.is_empty() {
        return;
    }
    let mut restored = VecDeque::with_capacity(prefix.len().saturating_add(deque.len()));
    restored.extend(prefix);
    let (s1, s2) = deque.as_slices();
    restored.extend(s1);
    restored.extend(s2);
    let (m1, m2) = deque.as_mut_slices();
    m1.zeroize();
    m2.zeroize();
    *deque = restored;
}

/// Partition 0's own TCP/IP + `#![no_std]` `rustls` TLS 1.3 client endpoint.
pub struct P0NetEndpoint<T: P0NetTransport> {
    config: P0NetConfig,
    transport: T,
    device: SmoltTransportDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    sessions: Vec<Option<TlsSession>>,
    next_session_id: u64,
    next_ephemeral_port: u16,
    last_now_ns: u64,
    high_water_unix_secs: u64,
    stats: P0NetStats,
}

impl<T: P0NetTransport> P0NetEndpoint<T> {
    /// Constructs a new Partition 0 TCP/IP + TLS 1.3 endpoint.
    ///
    /// Validates `config`, mixes its mandatory non-zero `random_seed` into the
    /// Partition 0 TLS DRBG, **immediately zeroizes** the seed copy stored in
    /// `config`, randomizes the starting ephemeral port offset via the DRBG,
    /// and configures a `smoltcp` `Medium::Ethernet` interface.
    pub fn new(mut config: P0NetConfig, transport: T) -> Result<Self, P0NetError> {
        config.validate()?;
        seed_global_bytes(&config.random_seed).map_err(|_| P0NetError::ZeroRandomSeed)?;
        let smoltcp_seed = derive_smoltcp_seed(&config.random_seed);
        // Zeroize the seed immediately so no long-lived copy remains in `P0NetEndpoint`.
        config.random_seed.zeroize();

        let mut device = SmoltTransportDevice::new(
            config.mtu,
            config.max_rx_queue_frames,
            config.max_tx_queue_frames,
        );

        let mut iface_cfg =
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(config.local_mac)));
        iface_cfg.random_seed = smoltcp_seed;

        let mut iface = Interface::new(iface_cfg, &mut device, Instant::from_micros(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(SmolIpv4Cidr::new(
                Ipv4Address::from_octets(config.local_ipv4),
                config.prefix_len,
            )));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from_octets(config.gateway_ipv4));

        let max_sessions = config.max_sessions;
        let mut sessions = Vec::with_capacity(max_sessions);
        sessions.resize_with(max_sessions, || None);

        let port_span = (config.ephemeral_port_end - config.ephemeral_port_start) as u32 + 1;
        let mut rand_port_bytes = [0u8; 4];
        let next_ephemeral_port =
            if port_span > 1 && P0_SECURE_RANDOM.fill(&mut rand_port_bytes).is_ok() {
                let offset = (u32::from_le_bytes(rand_port_bytes) % port_span) as u16;
                rand_port_bytes.zeroize();
                config.ephemeral_port_start.saturating_add(offset)
            } else {
                config.ephemeral_port_start
            };

        let high_water_unix_secs = config.min_unix_secs;

        Ok(Self {
            config,
            transport,
            device,
            iface,
            sockets: SocketSet::new(Vec::with_capacity(max_sessions)),
            sessions,
            next_session_id: 1,
            next_ephemeral_port,
            last_now_ns: 0,
            high_water_unix_secs,
            stats: P0NetStats::default(),
        })
    }

    /// Borrows the endpoint configuration.
    pub fn config(&self) -> &P0NetConfig {
        &self.config
    }

    /// Borrows the underlying L2 transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying L2 transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Returns cumulative endpoint counters.
    pub fn stats(&self) -> P0NetStats {
        self.stats
    }

    /// Returns the monotonic wall-clock high-water mark in Unix epoch seconds.
    pub fn high_water_unix_secs(&self) -> u64 {
        self.high_water_unix_secs
    }

    /// Returns the number of currently occupied session slots.
    pub fn active_session_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.is_some()).count()
    }

    fn alloc_slot_index(&self) -> Result<usize, P0NetError> {
        self.sessions
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(P0NetError::SessionLimitReached)
    }

    fn alloc_ephemeral_port(&mut self) -> Result<u16, P0NetError> {
        let start = self.config.ephemeral_port_start;
        let end = self.config.ephemeral_port_end;
        let span = (end - start) as usize + 1;
        for _ in 0..span {
            let candidate = self.next_ephemeral_port;
            self.next_ephemeral_port = if candidate >= end {
                start
            } else {
                candidate + 1
            };
            let in_use = self
                .sessions
                .iter()
                .flatten()
                .any(|s| s.local_port == candidate);
            if !in_use {
                return Ok(candidate);
            }
        }
        Err(P0NetError::EphemeralPortsExhausted)
    }

    fn find_session_idx(&self, session_id: P0SessionId) -> Result<usize, P0NetError> {
        self.sessions
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|s| s.id == session_id))
            .ok_or(P0NetError::SessionNotFound)
    }

    /// Opens a new non-blocking TCP + TLS 1.3 client session.
    ///
    /// `now_unix_secs` advances the endpoint's monotonic wall-clock high-water
    /// mark (never rolling backward below `min_unix_secs` or any previously
    /// observed timestamp) for X.509 `notBefore`/`notAfter` certificate checks.
    /// Call [`Self::poll`] to drive the TCP handshake, TLS 1.3 handshake, and
    /// application data transfer.
    pub fn connect_tls(
        &mut self,
        server_name: &str,
        remote_ipv4: [u8; 4],
        remote_port: u16,
        tls_config: &P0TlsConfig,
        now_unix_secs: u64,
    ) -> Result<P0SessionId, P0NetError> {
        if remote_port == 0 || !is_valid_host_ipv4(remote_ipv4) {
            return Err(P0NetError::InvalidRemoteAddress);
        }
        let parsed_server_name = ServerName::try_from(server_name)
            .map_err(|_| P0NetError::InvalidServerName)?
            .to_owned();

        let slot_idx = self.alloc_slot_index()?;
        let local_port = self.alloc_ephemeral_port()?;

        self.high_water_unix_secs = self.high_water_unix_secs.max(now_unix_secs);
        tls_config
            .time_provider
            .set_unix_secs(self.high_water_unix_secs);

        // Clone per session so each session gets its own isolated EXPORTER_SECRET slot.
        let exporter_secret = Arc::new(ExporterSecretSlot::new());
        let mut per_session_cfg = tls_config.client_config.clone();
        per_session_cfg.key_log = Arc::new(ExporterKeyLog::new(exporter_secret.clone()));

        let conn = UnbufferedClientConnection::new(Arc::new(per_session_cfg), parsed_server_name)
            .map_err(|e| P0NetError::TlsError(format!("{e}")))?;

        let rx_buf = TcpSocketBuffer::new(vec![0u8; self.config.tcp_rx_buf_bytes]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; self.config.tcp_tx_buf_bytes]);
        let mut socket = TcpSocket::new(rx_buf, tx_buf);
        // Disable smoltcp's receive-inactivity timeout so healthy idle TLS sessions stay alive;
        // we enforce connect, handshake, close, and cumulative-ACK TX-stall deadlines explicitly.
        socket.set_timeout(None);

        let remote = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(remote_ipv4)),
            remote_port,
        );
        socket
            .connect(self.iface.context(), remote, local_port)
            .map_err(|_| P0NetError::InvalidRemoteAddress)?;

        let socket_handle = self.sockets.add(socket);
        let id = P0SessionId(self.next_session_id);
        self.next_session_id = self.next_session_id.saturating_add(1);

        let session = TlsSession {
            id,
            local_port,
            socket_handle,
            conn,
            time_provider: tls_config.time_provider.clone(),
            exporter_secret,
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            plaintext_rx: VecDeque::new(),
            plaintext_tx: VecDeque::new(),
            tls_scratch: Zeroizing::new(Vec::new()),
            tcp_established: false,
            handshake_complete: false,
            peer_close_notify: false,
            peer_rst: false,
            sent_close_notify: false,
            pending_close_notify: false,
            close_requested: false,
            tcp_close_issued: false,
            tls_closed: false,
            terminal_error: None,
            connect_started_ns: None,
            handshake_started_ns: None,
            close_started_ns: None,
            tx_bytes_queued_to_tcp: 0,
            tx_stall_since_ns: None,
            last_tx_bytes_acked: 0,
        };

        self.sessions[slot_idx] = Some(session);
        self.stats.sessions_opened = self.stats.sessions_opened.saturating_add(1);
        Ok(id)
    }

    /// Drives inbound/outbound Ethernet frames, `smoltcp` TCP state machines,
    /// TLS 1.3 handshakes/records, and timeout checks.
    pub fn poll(
        &mut self,
        now_ns: u64,
        now_unix_secs: u64,
    ) -> Result<P0NetPollOutcome, P0NetError> {
        let now_ns = now_ns.max(self.last_now_ns);
        self.last_now_ns = now_ns;
        self.high_water_unix_secs = self.high_water_unix_secs.max(now_unix_secs);
        let clamped_unix_secs = self.high_water_unix_secs;
        let instant = ns_to_instant(now_ns);

        let mut outcome = P0NetPollOutcome::default();

        // 1. Drain inbound Ethernet frames from transport into bounded smoltcp RX queue.
        while self.device.rx_queue.len() < self.device.max_rx_frames {
            match self.transport.recv_frame()? {
                Some(frame) => {
                    self.device.rx_queue.push_back(frame);
                    outcome.frames_rx = outcome.frames_rx.saturating_add(1);
                    self.stats.frames_rx = self.stats.frames_rx.saturating_add(1);
                }
                None => break,
            }
        }
        // If transport still has frames while rx_queue is full, leave them in transport
        // (no silent frame loss when transport provides backpressure).

        // 2. Poll smoltcp interface to advance ARP/IPv4/TCP.
        let _ = self
            .iface
            .poll(instant, &mut self.device, &mut self.sockets);

        // 3. Flush queued TX frames from smoltcp into transport.
        outcome.frames_tx = outcome.frames_tx.saturating_add(self.flush_tx_frames()?);

        // 4. Drive each TLS session.
        let mut any_socket_io = false;
        let mut next_delay_ns: Option<u64> = None;
        for idx in 0..self.sessions.len() {
            if self.sessions[idx].is_none() {
                continue;
            }
            let (io_dirty, session_delay) = self.drive_session(idx, now_ns, clamped_unix_secs);
            any_socket_io |= io_dirty;
            if let Some(d) = session_delay {
                next_delay_ns = Some(next_delay_ns.map_or(d, |cur| cur.min(d)));
            }
        }

        // 5. Re-poll smoltcp if TLS produced outbound records or aborted/closed sockets.
        if any_socket_io {
            let _ = self
                .iface
                .poll(instant, &mut self.device, &mut self.sockets);
            outcome.frames_tx = outcome.frames_tx.saturating_add(self.flush_tx_frames()?);
        }

        if let Some(smol_delay) = self.iface.poll_delay(instant, &self.sockets) {
            let smol_ns = smol_delay.total_micros().saturating_mul(1_000);
            next_delay_ns = Some(next_delay_ns.map_or(smol_ns, |cur| cur.min(smol_ns)));
        }

        outcome.active_sessions = self.active_session_count();
        outcome.next_poll_delay_ns = next_delay_ns;
        Ok(outcome)
    }

    fn flush_tx_frames(&mut self) -> Result<usize, P0NetError> {
        let mut sent = 0usize;
        while let Some(front) = self.device.tx_queue.front() {
            if self.transport.send_frame(front)? {
                let _ = self.device.tx_queue.pop_front();
                sent = sent.saturating_add(1);
                self.stats.frames_tx = self.stats.frames_tx.saturating_add(1);
            } else {
                break;
            }
        }
        Ok(sent)
    }

    fn flush_outgoing_tls(session: &mut TlsSession, socket: &mut TcpSocket) -> bool {
        if session.outgoing_tls.is_empty() || !socket.can_send() {
            return false;
        }
        if let Ok(sent) = socket.send_slice(&session.outgoing_tls) {
            if sent > 0 {
                session.tx_bytes_queued_to_tcp =
                    session.tx_bytes_queued_to_tcp.saturating_add(sent as u64);
                // Zeroize bytes leaving the TLS buffer.
                session.outgoing_tls[..sent].zeroize();
                session.outgoing_tls.drain(..sent);
                return true;
            }
        }
        false
    }

    fn drive_session(
        &mut self,
        idx: usize,
        now_ns: u64,
        clamped_unix_secs: u64,
    ) -> (bool, Option<u64>) {
        let cfg_tls_in = self.config.tls_in_buf_bytes;
        let cfg_tls_out = self.config.tls_out_buf_bytes;
        let cfg_pt_rx = self.config.plaintext_rx_buf_bytes;
        let connect_timeout = self.config.tcp_connect_timeout_ns;
        let handshake_timeout = self.config.tls_handshake_timeout_ns;
        let stall_timeout = self.config.tcp_stall_timeout_ns;

        let mut io_dirty = false;
        let mut next_delay_ns: Option<u64> = None;

        let Some(session) = self.sessions[idx].as_mut() else {
            return (false, None);
        };
        if session.terminal_error.is_some() || session.tls_closed {
            return (false, None);
        }

        session.time_provider.set_unix_secs(clamped_unix_secs);
        let socket = self.sockets.get_mut::<TcpSocket>(session.socket_handle);

        // Stamp lazy connect deadline on first poll.
        let connect_start = *session.connect_started_ns.get_or_insert(now_ns);
        let sock_state = socket.state();

        // Detect TCP connection establishment.
        if !session.tcp_established
            && matches!(
                sock_state,
                tcp::State::Established | tcp::State::CloseWait | tcp::State::FinWait1
            )
        {
            session.tcp_established = true;
            session.handshake_started_ns = Some(now_ns);
        }

        // Handle connect timeout while in SYN-SENT.
        if !session.tcp_established {
            if sock_state == tcp::State::Closed {
                session.fail(P0NetError::PeerReset);
                self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
                return (false, None);
            }
            let elapsed = now_ns.saturating_sub(connect_start);
            if elapsed >= connect_timeout {
                socket.abort();
                session.fail(P0NetError::TcpTimeout);
                self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
                return (true, None);
            }
            return (false, Some(connect_timeout - elapsed));
        }

        // Check TLS handshake timeout before completion.
        if !session.handshake_complete {
            let hs_start = *session.handshake_started_ns.get_or_insert(now_ns);
            let elapsed = now_ns.saturating_sub(hs_start);
            if elapsed >= handshake_timeout {
                socket.abort();
                session.fail(P0NetError::HandshakeTimeout);
                self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
                return (true, None);
            }
            next_delay_ns = Some(handshake_timeout - elapsed);
        }

        // Flush any already-encoded TLS ciphertext into TCP socket.
        if Self::flush_outgoing_tls(session, socket) {
            io_dirty = true;
        }

        // Read inbound encrypted TLS records from TCP into session.incoming_tls.
        let in_avail = cfg_tls_in.saturating_sub(session.incoming_tls.len());
        if in_avail > 0 && socket.can_recv() {
            let old_len = session.incoming_tls.len();
            session.incoming_tls.resize(old_len + in_avail, 0);
            match socket.recv_slice(&mut session.incoming_tls[old_len..]) {
                Ok(n) => {
                    session.incoming_tls.truncate(old_len + n);
                }
                Err(_) => {
                    session.incoming_tls.truncate(old_len);
                }
            }
        }

        // Drive rustls UnbufferedClientConnection state machine.
        let mut newly_completed = false;
        let mut should_abort = false;
        let mut rx_backpressured = false;
        let mut hit_iter_cap = false;
        let mut pt_chunk = Zeroizing::new(Vec::new());

        for iter in 0..MAX_PROCESS_ITERS_PER_POLL {
            let mut total_discard = 0usize;
            let mut keep_going = false;

            let status = session
                .conn
                .process_tls_records(&mut session.incoming_tls[..]);
            total_discard = total_discard.saturating_add(status.discard);

            match status.state {
                Ok(ConnectionState::ReadTraffic(mut read_traffic)) => {
                    while let Some(next_len) = read_traffic.peek_len() {
                        if session.plaintext_rx.len().saturating_add(next_len.get()) > cfg_pt_rx {
                            // Apply backpressure: leave remaining records queued inside rustls.
                            rx_backpressured = true;
                            break;
                        }
                        match read_traffic.next_record() {
                            Some(Ok(record)) => {
                                total_discard = total_discard.saturating_add(record.discard);
                                session.plaintext_rx.extend(record.payload);
                                keep_going = true;
                            }
                            Some(Err(e)) => {
                                session.fail(P0NetError::TlsError(format!("{e}")));
                                self.stats.sessions_failed =
                                    self.stats.sessions_failed.saturating_add(1);
                                should_abort = true;
                                break;
                            }
                            None => break,
                        }
                    }
                }
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let out_avail = cfg_tls_out.saturating_sub(session.outgoing_tls.len());
                    if out_avail == 0 {
                        keep_going = false;
                    } else {
                        let scratch = ensure_scratch(&mut session.tls_scratch, out_avail);
                        match enc.encode(scratch) {
                            Ok(written) => {
                                session.outgoing_tls.extend_from_slice(&scratch[..written]);
                                scratch[..written].zeroize();
                                keep_going = true;
                            }
                            Err(EncodeError::InsufficientSize(_)) => {
                                keep_going = false;
                            }
                            Err(e) => {
                                session.fail(P0NetError::TlsError(format!("{e}")));
                                self.stats.sessions_failed =
                                    self.stats.sessions_failed.saturating_add(1);
                                should_abort = true;
                            }
                        }
                    }
                }
                Ok(ConnectionState::TransmitTlsData(mut transmit)) => {
                    if transmit.may_encrypt_app_data().is_some() && !session.handshake_complete {
                        session.handshake_complete = true;
                        newly_completed = true;
                    }
                    transmit.done();
                    io_dirty = true;
                    keep_going = true;
                }
                Ok(ConnectionState::WriteTraffic(mut write_traffic)) => {
                    if !session.handshake_complete {
                        session.handshake_complete = true;
                        newly_completed = true;
                    }

                    // Encrypt queued plaintext chunks if outgoing_tls has room.
                    if !session.plaintext_tx.is_empty() {
                        let out_avail = cfg_tls_out.saturating_sub(session.outgoing_tls.len());
                        if out_avail >= 64 {
                            let max_chunk = MAX_TLS13_PLAINTEXT_RECORD_BYTES
                                .min(session.plaintext_tx.len())
                                .min(out_avail.saturating_sub(32));
                            if max_chunk > 0 {
                                copy_deque_prefix_to_vec(
                                    &mut session.plaintext_tx,
                                    &mut pt_chunk,
                                    max_chunk,
                                );
                                let scratch = ensure_scratch(&mut session.tls_scratch, out_avail);
                                match write_traffic.encrypt(&pt_chunk, scratch) {
                                    Ok(written) => {
                                        session.outgoing_tls.extend_from_slice(&scratch[..written]);
                                        scratch[..written].zeroize();
                                        io_dirty = true;
                                        keep_going = !session.plaintext_tx.is_empty();
                                    }
                                    Err(_) => {
                                        // Restore plaintext to front if record didn't fit.
                                        restore_deque_prefix(&mut session.plaintext_tx, &pt_chunk);
                                        keep_going = false;
                                    }
                                }
                                pt_chunk.zeroize();
                                pt_chunk.clear();
                            }
                        }
                    }

                    // Once all queued plaintext is encrypted, emit close_notify if requested.
                    if session.plaintext_tx.is_empty()
                        && session.pending_close_notify
                        && !session.sent_close_notify
                    {
                        let out_avail = cfg_tls_out.saturating_sub(session.outgoing_tls.len());
                        if out_avail >= 64 {
                            let scratch = ensure_scratch(&mut session.tls_scratch, out_avail);
                            if let Ok(written) = write_traffic.queue_close_notify(scratch) {
                                session.outgoing_tls.extend_from_slice(&scratch[..written]);
                                scratch[..written].zeroize();
                                session.sent_close_notify = true;
                                session.pending_close_notify = false;
                                io_dirty = true;
                            }
                        }
                    }
                }
                Ok(ConnectionState::BlockedHandshake) => {
                    keep_going = false;
                }
                Ok(ConnectionState::PeerClosed) => {
                    session.peer_close_notify = true;
                    keep_going = false;
                }
                Ok(ConnectionState::Closed) => {
                    session.peer_close_notify = true;
                    keep_going = false;
                }
                Ok(_) => {
                    keep_going = false;
                }
                Err(e) => {
                    session.fail(P0NetError::TlsError(format!("{e}")));
                    self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
                    should_abort = true;
                }
            }

            if total_discard > 0 {
                let discard = total_discard.min(session.incoming_tls.len());
                session.incoming_tls[..discard].zeroize();
                session.incoming_tls.drain(..discard);
            }

            if should_abort || !keep_going {
                break;
            }
            if iter + 1 == MAX_PROCESS_ITERS_PER_POLL {
                hit_iter_cap = true;
            }
        }

        if newly_completed {
            self.stats.handshakes_completed = self.stats.handshakes_completed.saturating_add(1);
        }

        if should_abort {
            socket.abort();
            return (true, None);
        }

        // Flush any newly encoded TLS bytes into TCP.
        if Self::flush_outgoing_tls(session, socket) {
            io_dirty = true;
        }

        // Issue TCP FIN only after all plaintext, outgoing TLS bytes, and rustls
        // sendable_tls (including close_notify) have been flushed into TCP.
        if session.sent_close_notify
            && session.plaintext_tx.is_empty()
            && session.outgoing_tls.is_empty()
            && !session.conn.wants_write()
            && !session.tcp_close_issued
        {
            socket.close();
            session.tcp_close_issued = true;
            io_dirty = true;
        }

        let sock_state_after = socket.state();
        let tcp_done_recv = !socket.may_recv() && socket.recv_queue() == 0;
        if !session.tcp_close_issued && sock_state_after == tcp::State::Closed {
            session.peer_rst = true;
            session.plaintext_tx.clear();
            session.outgoing_tls.clear();
        }

        // On TCP RST, writes fail immediately (`session.peer_rst`), while any
        // already-received TCP/TLS bytes (including a queued `close_notify`) keep
        // decrypting until `tcp_done_recv`, `rx_backpressured`, and `hit_iter_cap` clear.
        if session.terminal_error.is_none()
            && !session.tls_closed
            && !session.peer_close_notify
            && tcp_done_recv
            && !rx_backpressured
            && !hit_iter_cap
        {
            socket.abort();
            session.fail_preserving_authenticated_rx(P0NetError::PeerClosedWithoutCloseNotify);
            self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
            return (true, None);
        }

        if hit_iter_cap {
            io_dirty = true;
            next_delay_ns = Some(0);
        }

        // If peer RST after sending TLS close_notify and caller requested close, finish cleanly.
        if session.terminal_error.is_none()
            && session.peer_rst
            && session.peer_close_notify
            && session.close_requested
            && !session.tls_closed
        {
            session.tls_closed = true;
            session.tx_stall_since_ns = None;
            session.close_started_ns = None;
            return (io_dirty, None);
        }

        // Transition to `Closed` only once both TLS close_notify directions have
        // completed AND TCP has completely drained all queued outbound bytes.
        if session.terminal_error.is_none()
            && session.sent_close_notify
            && session.peer_close_notify
            && session.tcp_close_issued
            && session.plaintext_tx.is_empty()
            && session.outgoing_tls.is_empty()
            && !session.conn.wants_write()
            && socket.send_queue() == 0
            && matches!(sock_state_after, tcp::State::Closed | tcp::State::TimeWait)
        {
            session.tls_closed = true;
            session.tx_stall_since_ns = None;
            session.close_started_ns = None;
            return (io_dirty, None);
        }

        // Progress-based TX stall timeout keyed off cumulative ACKed bytes so
        // continuous full-pipeline uploads never falsely time out while stalled
        // peers deterministically fail at `stall_timeout`. Skip once `peer_rst` is set.
        let tx_bytes_acked = session
            .tx_bytes_queued_to_tcp
            .saturating_sub(socket.send_queue() as u64);
        let has_pending_tx = socket.send_queue() > 0 || !session.outgoing_tls.is_empty();
        if has_pending_tx && !session.tls_closed && !session.peer_rst {
            match session.tx_stall_since_ns {
                None => {
                    session.tx_stall_since_ns = Some(now_ns);
                    session.last_tx_bytes_acked = tx_bytes_acked;
                    next_delay_ns =
                        Some(next_delay_ns.map_or(stall_timeout, |d| d.min(stall_timeout)));
                }
                Some(since) => {
                    if tx_bytes_acked > session.last_tx_bytes_acked {
                        session.tx_stall_since_ns = Some(now_ns);
                        session.last_tx_bytes_acked = tx_bytes_acked;
                        session.close_started_ns = session.close_started_ns.map(|_| now_ns);
                        next_delay_ns =
                            Some(next_delay_ns.map_or(stall_timeout, |d| d.min(stall_timeout)));
                    } else {
                        let elapsed = now_ns.saturating_sub(since);
                        if elapsed >= stall_timeout {
                            socket.abort();
                            session.fail(P0NetError::TcpTimeout);
                            self.stats.sessions_failed =
                                self.stats.sessions_failed.saturating_add(1);
                            return (true, None);
                        }
                        let rem = stall_timeout - elapsed;
                        next_delay_ns = Some(next_delay_ns.map_or(rem, |d| d.min(rem)));
                    }
                }
            }
        } else {
            session.tx_stall_since_ns = None;
            session.last_tx_bytes_acked = tx_bytes_acked;
        }

        // Bounded close timeout so a silent peer during close_notify/FIN wait (or
        // while draining queued plaintext_tx under RX backpressure) cannot pin a
        // session slot indefinitely.
        if session.close_requested && !session.tls_closed {
            let close_start = *session.close_started_ns.get_or_insert(now_ns);
            let elapsed = now_ns.saturating_sub(close_start);
            if elapsed >= stall_timeout {
                socket.abort();
                session.fail(P0NetError::TcpTimeout);
                self.stats.sessions_failed = self.stats.sessions_failed.saturating_add(1);
                return (true, None);
            }
            let rem = stall_timeout - elapsed;
            next_delay_ns = Some(next_delay_ns.map_or(rem, |d| d.min(rem)));
        }

        (io_dirty, next_delay_ns)
    }

    /// Returns `true` if the TLS 1.3 handshake for `session_id` has completed.
    ///
    /// Note: in mTLS (`P0TlsConfig::with_client_auth`), `rustls` may mark this
    /// `true` right after sending the client's `Finished` flight before the
    /// server finishes verifying the client certificate.
    pub fn is_handshake_complete(&self, session_id: P0SessionId) -> Result<bool, P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let session = self.sessions[idx]
            .as_ref()
            .ok_or(P0NetError::SessionNotFound)?;
        if let Some(ref err) = session.terminal_error {
            return Err(err.clone());
        }
        Ok(session.handshake_complete)
    }

    /// Returns the lifecycle state of `session_id`.
    pub fn session_state(&self, session_id: P0SessionId) -> Result<P0SessionState, P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let session = self.sessions[idx]
            .as_ref()
            .ok_or(P0NetError::SessionNotFound)?;
        Ok(session.state())
    }

    /// Queues plaintext application data for encryption and transmission on the next `poll`.
    ///
    /// Returns the number of bytes accepted (may be less than `data.len()` if the
    /// bounded TX buffer is nearly full). Returns [`P0NetError::WouldBlock`] when
    /// the TX buffer has zero free capacity.
    pub fn write_plaintext(
        &mut self,
        session_id: P0SessionId,
        data: &[u8],
    ) -> Result<usize, P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let cap = self.config.plaintext_tx_buf_bytes;
        let session = self.sessions[idx]
            .as_mut()
            .ok_or(P0NetError::SessionNotFound)?;

        if let Some(ref err) = session.terminal_error {
            return Err(err.clone());
        }
        if session.peer_rst {
            return Err(P0NetError::PeerClosedWithoutCloseNotify);
        }
        if session.tls_closed || session.close_requested {
            return Err(P0NetError::SessionClosed);
        }
        if !session.handshake_complete {
            return Err(P0NetError::HandshakeNotComplete);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let avail = cap.saturating_sub(session.plaintext_tx.len());
        if avail == 0 {
            return Err(P0NetError::WouldBlock);
        }
        let n = avail.min(data.len());
        session.plaintext_tx.extend(&data[..n]);
        self.stats.plaintext_bytes_tx = self.stats.plaintext_bytes_tx.saturating_add(n as u64);
        Ok(n)
    }

    /// Reads decrypted plaintext application data into `out`.
    ///
    /// - Returns `Ok(n)` with `n > 0` when decrypted bytes are delivered.
    /// - Returns `Ok(0)` only on clean TLS EOF (peer sent `close_notify` and all
    ///   buffered plaintext has been drained).
    /// - Returns `Err(P0NetError::WouldBlock)` when the session is still open and
    ///   no decrypted bytes are currently buffered.
    /// - Returns `Err(err)` on terminal errors (including
    ///   [`P0NetError::PeerClosedWithoutCloseNotify`] for truncated streams).
    pub fn read_plaintext(
        &mut self,
        session_id: P0SessionId,
        out: &mut [u8],
    ) -> Result<usize, P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let session = self.sessions[idx]
            .as_mut()
            .ok_or(P0NetError::SessionNotFound)?;

        if !session.plaintext_rx.is_empty() {
            let n = drain_deque_into(&mut session.plaintext_rx, out);
            self.stats.plaintext_bytes_rx = self.stats.plaintext_bytes_rx.saturating_add(n as u64);
            return Ok(n);
        }

        if let Some(ref err) = session.terminal_error {
            return Err(err.clone());
        }
        if session.peer_close_notify || session.tls_closed {
            return Ok(0);
        }
        Err(P0NetError::WouldBlock)
    }

    /// Exports RFC 8446 §7.5 TLS 1.3 keying material bound to the live session.
    ///
    /// **Fails closed** with [`P0NetError::HandshakeNotComplete`] before the
    /// handshake finishes, and fails on failed, closed, or unknown sessions.
    pub fn export_keying_material(
        &self,
        session_id: P0SessionId,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let session = self.sessions[idx]
            .as_ref()
            .ok_or(P0NetError::SessionNotFound)?;

        if let Some(ref err) = session.terminal_error {
            return Err(err.clone());
        }
        if !session.handshake_complete {
            return Err(P0NetError::HandshakeNotComplete);
        }
        if session.tls_closed {
            return Err(P0NetError::SessionClosed);
        }
        let negotiated = session
            .conn
            .negotiated_cipher_suite()
            .ok_or(P0NetError::HandshakeNotComplete)?;
        let hash_suite = Tls13HashSuite::from_cipher_suite(negotiated.suite())
            .ok_or(P0NetError::InvalidExporterArgs("unsupported cipher suite"))?;
        let (secret, secret_len) = session
            .exporter_secret
            .read()
            .ok_or(P0NetError::HandshakeNotComplete)?;
        if secret_len != hash_suite.hash_len() {
            return Err(P0NetError::InvalidExporterArgs(
                "exporter secret length mismatch",
            ));
        }

        derive_tls13_exporter(hash_suite, &secret[..secret_len], label, context, out)
            .map_err(P0NetError::InvalidExporterArgs)
    }

    /// Requests graceful shutdown of `session_id` (drains queued plaintext,
    /// emits TLS `close_notify`, and waits for TCP drain before transitioning
    /// to [`P0SessionState::Closed`]), or immediately aborts and reclaims the
    /// slot if handshaking, already closed, or failed.
    pub fn close(&mut self, session_id: P0SessionId) -> Result<(), P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        let reclaim_now = {
            let session = self.sessions[idx]
                .as_ref()
                .ok_or(P0NetError::SessionNotFound)?;
            session.terminal_error.is_some() || session.tls_closed || !session.handshake_complete
        };

        if reclaim_now {
            self.reclaim_slot(idx);
            return Ok(());
        }

        if let Some(session) = self.sessions[idx].as_mut() {
            session.close_requested = true;
            if !session.sent_close_notify {
                session.pending_close_notify = true;
            }
        }
        Ok(())
    }

    /// Immediately aborts (if still open), zeroizes, and frees `session_id`'s slot.
    pub fn remove_session(&mut self, session_id: P0SessionId) -> Result<(), P0NetError> {
        let idx = self.find_session_idx(session_id)?;
        self.reclaim_slot(idx);
        Ok(())
    }

    fn reclaim_slot(&mut self, idx: usize) {
        if let Some(mut session) = self.sessions[idx].take() {
            let socket = self.sockets.get_mut::<TcpSocket>(session.socket_handle);
            socket.abort();
            let _ = self.sockets.remove(session.socket_handle);
            session.zeroize();
        }
    }
}
