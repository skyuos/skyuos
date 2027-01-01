//! Point-to-point L3 networking over `smoltcp` (`Medium::Ip`) and 64 KiB `virtio-net` tokens.
//!
//! Implements `NET01-l3-interface` (design §5, §7.1):
//! - [`L3Config`] validates IPv4 address, prefix length, default gateway, `ext_mtu`, and
//!   `ext_mss` fail-closed from [`hv_abi::BootInfo`].
//! - [`NetTokenTransport`] abstracts Hop-1 64 KiB L3 frames (`VirtioNetHdr` + IPv4 payload,
//!   no Ethernet header), with [`VirtioNetAdapter`] bridging [`virtio_guest::VirtioNetDevice`].
//! - [`NetDevice`] implements [`smoltcp::phy::Device`] with [`smoltcp::phy::Medium::Ip`] and
//!   `max_transmission_unit == usize::from(ext_mtu)` (never `65_536`).
//! - [`L3Interface`] configures [`smoltcp::iface::Interface`] with the guest CIDR and default
//!   IPv4 gateway route for ICMPv4, UDP, and TCP sockets (raw sockets are omitted per §5).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod checksum;
pub mod config;
pub mod device;
pub mod gso;
pub mod iface;
pub mod socket_ops;
pub mod transport;

#[cfg(kani)]
mod parser_kani;

pub use checksum::{
    clamp_tcp_mss_ipv4, complete_partial_checksum, fill_tcp_checksum_ipv4, fold_checksum,
    fold_ones_complement, ipv4_header_checksum, ipv4_pseudo_header_sum, ones_complement_sum,
    tcp_payload_len, validate_ipv4_l3_frame, verify_ipv4_header_checksum, verify_l4_checksum,
    Ipv4HeaderInfo, PacketError, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, MAX_IPV4_HDR_LEN,
    MIN_IPV4_HDR_LEN, TCP_CSUM_OFFSET, UDP_CSUM_OFFSET,
};
pub use config::{L3Config, L3ConfigError, IPV4_TCP_BASE_HDR_LEN, MIN_TCP_MSS};
pub use device::{NetDevice, NetRxToken, NetStats, NetTxToken, RxPacketMeta};
pub use gso::{
    prepare_tx_gso_tcpv4, tcpv4_gso_partial_checksum, validate_and_prepare_rx_gso_tcpv4,
    validate_gso_tcpv4_hdr, GsoError, GsoFrameInfo, MAX_GSO_TCPV4_PAYLOAD_LEN, MAX_TCP_HDR_LEN,
    MIN_TCP_HDR_LEN, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
pub use iface::{instant_from_nanos, L3Interface};
pub use socket_ops::{
    max_udp_payload_len, PollOutcome, RecvFlags, SendFlags, ShutdownHow, SmoltcpSocketTable,
    SocketAddrV4, SocketError, SocketHandleId, SocketOps, SocketOption, SocketOptionValue,
    SocketReadiness, SocketStack, SocketTableConfig, AF_INET, AF_INET6, AF_UNSPEC,
    DEFAULT_EPHEMERAL_PORT_END, DEFAULT_EPHEMERAL_PORT_START, DEFAULT_MAX_EXTRA_LISTENER_SLOTS,
    DEFAULT_MAX_LISTEN_BACKLOG, DEFAULT_MAX_SOCKETS, DEFAULT_MTU_DISCOVER,
    DEFAULT_PENDING_CLOSE_TIMEOUT_NS, DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS, DEFAULT_TCP_KEEPALIVE_SECS,
    DEFAULT_TCP_RX_BUF_BYTES, DEFAULT_TCP_TIMEOUT_NS, DEFAULT_TCP_TX_BUF_BYTES,
    DEFAULT_UDP_RX_BUF_BYTES, DEFAULT_UDP_RX_PACKETS, DEFAULT_UDP_TX_BUF_BYTES,
    DEFAULT_UDP_TX_PACKETS, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLLRDHUP,
    EPOLLRDNORM, EPOLLWRNORM, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IPV4_UDP_BASE_HDR_LEN,
    IP_MTU_DISCOVER, IP_RECVERR, IP_TOS, IP_TTL, MAX_CONFIG_EXTRA_LISTENER_SLOTS,
    MAX_CONFIG_LISTEN_BACKLOG, MAX_CONFIG_RING_BYTES, MAX_CONFIG_SOCKETS, MAX_CONFIG_UDP_PACKETS,
    SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET,
    SOCK_STREAM, SOCK_TYPE_MASK, SOL_SOCKET, SO_BROADCAST, SO_ERROR, SO_KEEPALIVE, SO_LINGER,
    SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE, TCP_KEEPIDLE, TCP_MAXSEG,
    TCP_NODELAY,
};
pub use transport::{
    NetTokenTransport, RxFillStatus, TransportError, TransportSlotCounts, VirtioNetAdapter,
};
