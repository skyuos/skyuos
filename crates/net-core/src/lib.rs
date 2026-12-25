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
pub use transport::{
    NetTokenTransport, RxFillStatus, TransportError, TransportSlotCounts, VirtioNetAdapter,
};
