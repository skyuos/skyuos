//! Value-passing [`SocketOps`] trait and bounded `smoltcp` socket table for TCP and UDP.
//!
//! Implements `NET03-socket-ops` (design §4, §5, §7.1):
//! - Zero raw pointers, zero `unsafe`, and zero exposed `smoltcp` handles at the [`SocketOps`]
//!   boundary so `linux-abi` (`LX15-sockets`) can call into `net-core` strictly by value.
//! - Generation-checked [`SocketHandleId`] descriptors prevent closed/reused slots from aliasing
//!   stale file descriptors.
//! - Hard `max_sockets` cap on live user handles plus bounded per-socket TCP/UDP ring buffers
//!   and bounded per-listener backlog pools (`listener_slots + accept_queue <= backlog`).
//! - Strict UDP datagram sizing from `ext_mtu`: payloads exceeding `ext_mtu - 28` (IPv4 header +
//!   UDP header) are rejected with [`SocketError::MessageTooLong`] (`EMSGSIZE`) before touching
//!   the TX ring.
//! - Raw sockets (`SOCK_RAW`) are unconditionally rejected with [`SocketError::NotSupported`]
//!   (`EOPNOTSUPP`) per design §5.
//! - [`SocketOps::poll_readiness`] reports Linux-compatible `EPOLLIN` / `EPOLLOUT` /
//!   `EPOLLRDHUP` / `EPOLLHUP` / `EPOLLERR` bits (matching `linux-abi::wait_queue::PollEvents`)
//!   for `LX15`'s `EpollSource` integration.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use hv_abi::MIN_EXT_MTU;
use smoltcp::iface::{SocketHandle, SocketSet, SocketStorage};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Duration;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint, Ipv4Address};
use virtio_guest::net::NET_MAX_PAYLOAD_LEN;

use crate::checksum::{IP_PROTO_TCP, IP_PROTO_UDP};
use crate::config::{L3Config, IPV4_TCP_BASE_HDR_LEN, MIN_TCP_MSS};
use crate::device::NetDevice;
use crate::iface::{instant_from_nanos, L3Interface};
use crate::transport::NetTokenTransport;

/// Combined IPv4 (20 B) + UDP (8 B) base header length subtracted from `ext_mtu` to bound UDP
/// datagram payloads (design §7.1).
pub const IPV4_UDP_BASE_HDR_LEN: usize = 28;

/// Returns the maximum UDP payload length permitted by `ext_mtu`
/// (`min(ext_mtu, NET_MAX_PAYLOAD_LEN) - 28`).
///
/// Clamping against [`NET_MAX_PAYLOAD_LEN`] (`65_524`) ensures callers cannot reach the
/// 64 KiB transport buffer ceiling even if an unvalidated `ext_mtu > 65_524` is passed.
pub const fn max_udp_payload_len(ext_mtu: u16) -> usize {
    let capped = if (ext_mtu as usize) < NET_MAX_PAYLOAD_LEN {
        ext_mtu as usize
    } else {
        NET_MAX_PAYLOAD_LEN
    };
    capped.saturating_sub(IPV4_UDP_BASE_HDR_LEN)
}

// Linux x86-64 socket domain, type, flag, level, option, and shutdown constants.

/// Unspecified address family (`AF_UNSPEC`).
pub const AF_UNSPEC: i32 = 0;
/// IPv4 address family (`AF_INET`).
pub const AF_INET: i32 = 2;
/// IPv6 address family (`AF_INET6`).
pub const AF_INET6: i32 = 10;

/// Stream socket type (`SOCK_STREAM`, TCP).
pub const SOCK_STREAM: i32 = 1;
/// Datagram socket type (`SOCK_DGRAM`, UDP).
pub const SOCK_DGRAM: i32 = 2;
/// Raw socket type (`SOCK_RAW`, rejected with `EOPNOTSUPP`).
pub const SOCK_RAW: i32 = 3;
/// Sequenced packet socket type (`SOCK_SEQPACKET`, rejected with `EOPNOTSUPP`).
pub const SOCK_SEQPACKET: i32 = 5;
/// Bitmask extracting the base socket type from `socket(2)`'s `type` argument.
pub const SOCK_TYPE_MASK: i32 = 0x0f;
/// Non-blocking socket flag (`SOCK_NONBLOCK`).
pub const SOCK_NONBLOCK: i32 = 0o4000;
/// Close-on-exec socket flag (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: i32 = 0o2000000;

/// Socket-level option namespace (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// IP-level option namespace (`IPPROTO_IP`).
pub const IPPROTO_IP: i32 = 0;
/// TCP-level option namespace (`IPPROTO_TCP`).
pub const IPPROTO_TCP: i32 = IP_PROTO_TCP as i32;
/// UDP-level option namespace (`IPPROTO_UDP`).
pub const IPPROTO_UDP: i32 = IP_PROTO_UDP as i32;

/// `SO_REUSEADDR`.
pub const SO_REUSEADDR: i32 = 2;
/// `SO_TYPE`.
pub const SO_TYPE: i32 = 3;
/// `SO_ERROR`.
pub const SO_ERROR: i32 = 4;
/// `SO_BROADCAST`.
pub const SO_BROADCAST: i32 = 6;
/// `SO_SNDBUF`.
pub const SO_SNDBUF: i32 = 7;
/// `SO_RCVBUF`.
pub const SO_RCVBUF: i32 = 8;
/// `SO_KEEPALIVE`.
pub const SO_KEEPALIVE: i32 = 9;
/// `SO_LINGER`.
pub const SO_LINGER: i32 = 13;
/// `SO_REUSEPORT`.
pub const SO_REUSEPORT: i32 = 15;

/// `IP_TOS`.
pub const IP_TOS: i32 = 1;
/// `IP_TTL`.
pub const IP_TTL: i32 = 2;
/// `IP_MTU_DISCOVER`.
pub const IP_MTU_DISCOVER: i32 = 10;
/// `IP_RECVERR`.
pub const IP_RECVERR: i32 = 11;

/// `TCP_NODELAY`.
pub const TCP_NODELAY: i32 = 1;
/// `TCP_MAXSEG`.
pub const TCP_MAXSEG: i32 = 2;
/// `TCP_KEEPIDLE`.
pub const TCP_KEEPIDLE: i32 = 4;
/// `TCP_KEEPINTVL`.
pub const TCP_KEEPINTVL: i32 = 5;
/// `TCP_KEEPCNT`.
pub const TCP_KEEPCNT: i32 = 6;

/// `SHUT_RD`.
pub const SHUT_RD: i32 = 0;
/// `SHUT_WR`.
pub const SHUT_WR: i32 = 1;
/// `SHUT_RDWR`.
pub const SHUT_RDWR: i32 = 2;

// Linux `poll` / `epoll` readiness bit constants (matching `linux-abi::wait_queue`).

/// Data available to read (`POLLIN` / `EPOLLIN`).
pub const EPOLLIN: u32 = 0x0001;
/// Urgent / out-of-band data available (`POLLPRI` / `EPOLLPRI`).
pub const EPOLLPRI: u32 = 0x0002;
/// Write will not block (`POLLOUT` / `EPOLLOUT`).
pub const EPOLLOUT: u32 = 0x0004;
/// Error condition (`POLLERR` / `EPOLLERR`).
pub const EPOLLERR: u32 = 0x0008;
/// Hangup / connection closed (`POLLHUP` / `EPOLLHUP`).
pub const EPOLLHUP: u32 = 0x0010;
/// Normal data readable (`POLLRDNORM` / `EPOLLRDNORM`).
pub const EPOLLRDNORM: u32 = 0x0040;
/// Normal data writable (`POLLWRNORM` / `EPOLLWRNORM`).
pub const EPOLLWRNORM: u32 = 0x0100;
/// Peer closed its writing half (`POLLRDHUP` / `EPOLLRDHUP`).
pub const EPOLLRDHUP: u32 = 0x2000;

/// Default hard cap on open user socket handles in [`SocketTableConfig`].
pub const DEFAULT_MAX_SOCKETS: usize = 64;
/// Default hard cap on per-listener TCP backlog slots.
pub const DEFAULT_MAX_LISTEN_BACKLOG: usize = 16;
/// Default global budget for extra listener backlog sockets (beyond 1 reserved slot per handle).
pub const DEFAULT_MAX_EXTRA_LISTENER_SLOTS: usize = 128;
/// Default per-socket TCP RX ring buffer size in bytes.
pub const DEFAULT_TCP_RX_BUF_BYTES: usize = 16_384;
/// Default per-socket TCP TX ring buffer size in bytes.
pub const DEFAULT_TCP_TX_BUF_BYTES: usize = 16_384;
/// Default per-socket UDP RX payload ring buffer size in bytes.
pub const DEFAULT_UDP_RX_BUF_BYTES: usize = 16_384;
/// Default per-socket UDP TX payload ring buffer size in bytes.
pub const DEFAULT_UDP_TX_BUF_BYTES: usize = 16_384;
/// Default per-socket UDP RX datagram metadata queue depth.
pub const DEFAULT_UDP_RX_PACKETS: usize = 16;
/// Default per-socket UDP TX datagram metadata queue depth.
pub const DEFAULT_UDP_TX_PACKETS: usize = 16;
/// Default start of the ephemeral port range (disjoint from `IO12`'s `40_000..=60_000` NAPT range).
pub const DEFAULT_EPHEMERAL_PORT_START: u16 = 32_768;
/// Default inclusive end of the ephemeral port range.
pub const DEFAULT_EPHEMERAL_PORT_END: u16 = 39_999;
/// Default of `IP_MTU_DISCOVER` (`IP_PMTUDISC_WANT`).
pub const DEFAULT_MTU_DISCOVER: i32 = 1;
/// Default TCP keepalive interval in seconds when `SO_KEEPALIVE` is enabled.
pub const DEFAULT_TCP_KEEPALIVE_SECS: u32 = 7_200;
/// Default interval between TCP keepalive probes in seconds (`TCP_KEEPINTVL`).
pub const DEFAULT_TCP_KEEPINTVL_SECS: u32 = 75;
/// Default number of unacknowledged TCP keepalive probes before timeout (`TCP_KEEPCNT`).
pub const DEFAULT_TCP_KEEPCNT: u32 = 9;
/// Default TCP connection/retransmit timeout in nanoseconds (30 s).
pub const DEFAULT_TCP_TIMEOUT_NS: u64 = 30_000_000_000;
/// Default TCP listener `SynReceived` handshake timeout in nanoseconds (10 s).
pub const DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS: u64 = 10_000_000_000;
/// Default deadline for `pending_close` sockets waiting to flush FIN/RST (10 s).
pub const DEFAULT_PENDING_CLOSE_TIMEOUT_NS: u64 = 10_000_000_000;

/// Maximum permitted `SocketTableConfig::max_sockets` (bounds `slot as u32` casts).
pub const MAX_CONFIG_SOCKETS: usize = 65_536;
/// Maximum permitted `SocketTableConfig::max_listen_backlog`.
pub const MAX_CONFIG_LISTEN_BACKLOG: usize = 1_024;
/// Maximum permitted `SocketTableConfig::max_extra_listener_slots`.
pub const MAX_CONFIG_EXTRA_LISTENER_SLOTS: usize = 4_096;
/// Maximum permitted per-socket ring buffer capacity in bytes (fits safely in `i32`).
pub const MAX_CONFIG_RING_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted UDP packet metadata queue depth.
pub const MAX_CONFIG_UDP_PACKETS: usize = 4_096;

/// Bitmask of Linux `poll` / `epoll` readiness events for a socket.
///
/// The bit layout matches `linux-abi::wait_queue::PollEvents` exactly so `LX15` can convert
/// via `PollEvents::from_bits_truncate(readiness.bits())`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SocketReadiness(u32);

impl SocketReadiness {
    /// No readiness bits set.
    pub const EMPTY: Self = Self(0);
    /// `EPOLLIN` (`POLLIN`).
    pub const IN: Self = Self(EPOLLIN);
    /// `EPOLLPRI` (`POLLPRI`).
    pub const PRI: Self = Self(EPOLLPRI);
    /// `EPOLLOUT` (`POLLOUT`).
    pub const OUT: Self = Self(EPOLLOUT);
    /// `EPOLLERR` (`POLLERR`).
    pub const ERR: Self = Self(EPOLLERR);
    /// `EPOLLHUP` (`POLLHUP`).
    pub const HUP: Self = Self(EPOLLHUP);
    /// `EPOLLRDNORM` (`POLLRDNORM`).
    pub const RDNORM: Self = Self(EPOLLRDNORM);
    /// `EPOLLWRNORM` (`POLLWRNORM`).
    pub const WRNORM: Self = Self(EPOLLWRNORM);
    /// `EPOLLRDHUP` (`POLLRDHUP`).
    pub const RDHUP: Self = Self(EPOLLRDHUP);
    /// Standard readable mask (`EPOLLIN | EPOLLRDNORM`).
    pub const READABLE: Self = Self(EPOLLIN | EPOLLRDNORM);
    /// Standard writable mask (`EPOLLOUT | EPOLLWRNORM`).
    pub const WRITABLE: Self = Self(EPOLLOUT | EPOLLWRNORM);

    /// Wraps a raw Linux `poll` / `epoll` bitmask.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw Linux `poll` / `epoll` bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when no bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for SocketReadiness {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for SocketReadiness {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for SocketReadiness {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for SocketReadiness {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Generation-checked opaque socket handle returned by [`SocketOps`].
///
/// Closed and subsequently reused slots strictly increment their generation (skipping `0`) so
/// stale handles from closed descriptors can never alias newly allocated sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SocketHandleId {
    slot: u32,
    generation: u32,
}

impl SocketHandleId {
    /// Creates a handle from explicit slot index and generation.
    pub const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Returns the table slot index.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the slot generation counter.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Encodes `(generation << 32) | slot` into a compact `u64`.
    pub const fn to_u64(self) -> u64 {
        ((self.generation as u64) << 32) | (self.slot as u64)
    }

    /// Decodes a [`SocketHandleId`] packed with [`Self::to_u64`].
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            slot: raw as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

impl fmt::Display for SocketHandleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sock({}:g{})", self.slot, self.generation)
    }
}

/// Value-passing IPv4 socket endpoint (`ip:port`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SocketAddrV4 {
    /// IPv4 address octets in network byte order.
    pub ip: [u8; 4],
    /// Transport port in host byte order.
    pub port: u16,
}

impl SocketAddrV4 {
    /// Wildcard unspecified endpoint (`0.0.0.0:0`).
    pub const UNSPECIFIED: Self = Self {
        ip: [0, 0, 0, 0],
        port: 0,
    };

    /// Constructs a new [`SocketAddrV4`].
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }

    /// Returns `true` when `ip == [0, 0, 0, 0]`.
    pub const fn is_unspecified_ip(self) -> bool {
        self.ip[0] == 0 && self.ip[1] == 0 && self.ip[2] == 0 && self.ip[3] == 0
    }

    fn to_ip_endpoint(self) -> IpEndpoint {
        IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(self.ip)),
            self.port,
        )
    }

    fn to_listen_endpoint(self) -> IpListenEndpoint {
        let addr = if self.is_unspecified_ip() {
            None
        } else {
            Some(IpAddress::Ipv4(Ipv4Address::from_octets(self.ip)))
        };
        IpListenEndpoint {
            addr,
            port: self.port,
        }
    }

    fn from_ip_endpoint(ep: IpEndpoint) -> Option<Self> {
        #[allow(unreachable_patterns)]
        match ep.addr {
            IpAddress::Ipv4(v4) => Some(Self {
                ip: v4.octets(),
                port: ep.port,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for SocketAddrV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}:{}",
            self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port
        )
    }
}

/// Direction passed to [`SocketOps::shutdown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShutdownHow {
    /// Shut down further receives (`SHUT_RD`).
    Read,
    /// Shut down further sends (`SHUT_WR`).
    Write,
    /// Shut down both sends and receives (`SHUT_RDWR`).
    ReadWrite,
}

impl ShutdownHow {
    /// Decodes a Linux `shutdown(2)` `how` integer.
    pub const fn from_linux(how: i32) -> Option<Self> {
        match how {
            SHUT_RD => Some(Self::Read),
            SHUT_WR => Some(Self::Write),
            SHUT_RDWR => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

/// Flags passed to [`SocketOps::send`] and [`SocketOps::sendto`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SendFlags {
    /// Request non-blocking operation (`MSG_DONTWAIT`).
    pub dont_wait: bool,
    /// Suppress `SIGPIPE` on broken stream writes (`MSG_NOSIGNAL`).
    pub no_signal: bool,
}

/// Flags passed to [`SocketOps::recv`] and [`SocketOps::recvfrom`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecvFlags {
    /// Request non-blocking operation (`MSG_DONTWAIT`).
    pub dont_wait: bool,
    /// Peek at data without removing it from the receive queue (`MSG_PEEK`).
    pub peek: bool,
    /// For UDP, return the real datagram length even when truncated (`MSG_TRUNC`).
    pub trunc: bool,
}

/// Socket options supported by [`SocketOps::getsockopt`] and [`SocketOps::setsockopt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocketOption {
    /// `SOL_SOCKET` / `SO_REUSEADDR`.
    ReuseAddr,
    /// `SOL_SOCKET` / `SO_REUSEPORT`.
    ReusePort,
    /// `SOL_SOCKET` / `SO_ERROR` (read-only; clears pending error on read).
    Error,
    /// `SOL_SOCKET` / `SO_TYPE` (read-only).
    Type,
    /// `SOL_SOCKET` / `SO_KEEPALIVE`.
    KeepAlive,
    /// `SOL_SOCKET` / `SO_BROADCAST`.
    Broadcast,
    /// `SOL_SOCKET` / `SO_SNDBUF` (bounded ring capacity).
    SendBuf,
    /// `SOL_SOCKET` / `SO_RCVBUF` (bounded ring capacity).
    RecvBuf,
    /// `SOL_SOCKET` / `SO_LINGER`.
    Linger,
    /// `IPPROTO_IP` / `IP_TTL` (`1..=255`).
    IpTtl,
    /// `IPPROTO_IP` / `IP_TOS`. The value is kept, but packets don't carry it.
    IpTos,
    /// `IPPROTO_IP` / `IP_MTU_DISCOVER` (`0..=5`). The value is kept, but has no effect.
    IpMtuDiscover,
    /// `IPPROTO_IP` / `IP_RECVERR`. The value is kept, but no errors are queued.
    IpRecvErr,
    /// `IPPROTO_TCP` / `TCP_NODELAY`.
    TcpNoDelay,
    /// `IPPROTO_TCP` / `TCP_KEEPIDLE` (seconds).
    TcpKeepIdle,
    /// `IPPROTO_TCP` / `TCP_KEEPINTVL` (seconds).
    TcpKeepIntvl,
    /// `IPPROTO_TCP` / `TCP_KEEPCNT` (probe count).
    TcpKeepCnt,
    /// `IPPROTO_TCP` / `TCP_MAXSEG` (read-only; returns `ext_mss`).
    TcpMaxSeg,
}

impl SocketOption {
    /// Maps a Linux `(level, optname)` pair to a [`SocketOption`].
    pub const fn from_linux(level: i32, optname: i32) -> Option<Self> {
        match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR) => Some(Self::ReuseAddr),
            (SOL_SOCKET, SO_REUSEPORT) => Some(Self::ReusePort),
            (SOL_SOCKET, SO_ERROR) => Some(Self::Error),
            (SOL_SOCKET, SO_TYPE) => Some(Self::Type),
            (SOL_SOCKET, SO_KEEPALIVE) => Some(Self::KeepAlive),
            (SOL_SOCKET, SO_BROADCAST) => Some(Self::Broadcast),
            (SOL_SOCKET, SO_SNDBUF) => Some(Self::SendBuf),
            (SOL_SOCKET, SO_RCVBUF) => Some(Self::RecvBuf),
            (SOL_SOCKET, SO_LINGER) => Some(Self::Linger),
            (IPPROTO_IP, IP_TTL) => Some(Self::IpTtl),
            (IPPROTO_IP, IP_TOS) => Some(Self::IpTos),
            (IPPROTO_IP, IP_MTU_DISCOVER) => Some(Self::IpMtuDiscover),
            (IPPROTO_IP, IP_RECVERR) => Some(Self::IpRecvErr),
            (IPPROTO_TCP, TCP_NODELAY) => Some(Self::TcpNoDelay),
            (IPPROTO_TCP, TCP_KEEPIDLE) => Some(Self::TcpKeepIdle),
            (IPPROTO_TCP, TCP_KEEPINTVL) => Some(Self::TcpKeepIntvl),
            (IPPROTO_TCP, TCP_KEEPCNT) => Some(Self::TcpKeepCnt),
            (IPPROTO_TCP, TCP_MAXSEG) => Some(Self::TcpMaxSeg),
            _ => None,
        }
    }
}

/// Typed value returned by [`SocketOps::getsockopt`] and passed to [`SocketOps::setsockopt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocketOptionValue {
    /// Boolean flag option.
    Bool(bool),
    /// Signed 32-bit integer option (e.g. `SO_ERROR`, `SO_TYPE`, buffer sizes).
    Int(i32),
    /// Unsigned 32-bit integer option (e.g. `IP_TTL`, `TCP_KEEPIDLE`, `TCP_MAXSEG`).
    U32(u32),
    /// `SO_LINGER` payload (`l_onoff`, `l_linger`).
    Linger {
        /// Whether lingering on close is enabled.
        onoff: bool,
        /// Linger timeout in seconds (`0` sends RST on `close`).
        linger_secs: u32,
    },
}

impl SocketOptionValue {
    fn as_bool(self) -> Result<bool, SocketError> {
        match self {
            Self::Bool(v) => Ok(v),
            Self::Int(v) => Ok(v != 0),
            Self::U32(v) => Ok(v != 0),
            Self::Linger { .. } => Err(SocketError::InvalidArgument),
        }
    }

    /// Checks the value of an option that only keeps it, as Linux does, and returns what a socket
    /// of type TCP (`is_tcp`) then has. `old` is the value from before.
    pub fn kept(self, option: SocketOption, is_tcp: bool, old: i32) -> Result<i32, SocketError> {
        let Self::Int(value) = self else {
            return Err(SocketError::InvalidArgument);
        };
        // TCP sets these two bits of each packet itself.
        const ECN_MASK: i32 = 3;
        match option {
            SocketOption::IpTos if is_tcp => Ok((value & 0xFF & !ECN_MASK) | (old & ECN_MASK)),
            SocketOption::IpTos => Ok(value & 0xFF),
            SocketOption::IpMtuDiscover if !(0..=5).contains(&value) => {
                Err(SocketError::InvalidArgument)
            }
            SocketOption::IpMtuDiscover => Ok(value),
            SocketOption::IpRecvErr => Ok(i32::from(value != 0)),
            _ => Err(SocketError::NoProtocolOption),
        }
    }

    fn as_u32(self) -> Result<u32, SocketError> {
        match self {
            Self::U32(v) => Ok(v),
            Self::Int(v) if v >= 0 => Ok(v as u32),
            Self::Bool(v) => Ok(u32::from(v)),
            _ => Err(SocketError::InvalidArgument),
        }
    }
}

/// Typed socket error mapping cleanly to Linux x86-64 POSIX errno values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocketError {
    /// Invalid or closed/stale socket handle (`EBADF = 9`).
    BadFileDescriptor,
    /// Operation would block / ring buffer full or empty (`EAGAIN = 11`).
    WouldBlock,
    /// Operation denied (`EACCES = 13`).
    AccessDenied,
    /// Invalid argument or state transition (`EINVAL = 22`).
    InvalidArgument,
    /// System-wide file/socket table exhausted (`ENFILE = 23`).
    TooManySystemFiles,
    /// Hard `max_sockets` cap reached (`EMFILE = 24`).
    TooManyOpenFiles,
    /// Send on a socket whose write half is closed (`EPIPE = 32`).
    BrokenPipe,
    /// Connected datagram send without destination address (`EDESTADDRREQ = 89`).
    DestinationAddressRequired,
    /// UDP payload exceeds `ext_mtu - 28` or TX ring capacity (`EMSGSIZE = 90`).
    MessageTooLong,
    /// Unsupported or read-only socket option (`ENOPROTOOPT = 92`).
    NoProtocolOption,
    /// Protocol not supported for domain/type (`EPROTONOSUPPORT = 93`).
    ProtocolNotSupported,
    /// Operation or socket type not supported, including raw sockets (`EOPNOTSUPP = 95`).
    NotSupported,
    /// Address family not supported (`EAFNOSUPPORT = 97`).
    AddressFamilyNotSupported,
    /// Local address/port is already in use (`EADDRINUSE = 98`).
    AddressInUse,
    /// Local address is not available or ephemeral ports exhausted (`EADDRNOTAVAIL = 99`).
    AddressNotAvailable,
    /// Peer reset the TCP connection (`ECONNRESET = 104`).
    ConnectionReset,
    /// No internal socket buffer or backing slot space available (`ENOBUFS = 105`).
    NoBufferSpace,
    /// Socket is already connected (`EISCONN = 106`).
    AlreadyConnected,
    /// Socket is not connected (`ENOTCONN = 107`).
    NotConnected,
    /// Connection timed out (`ETIMEDOUT = 110`).
    TimedOut,
    /// Peer refused the connection (`ECONNREFUSED = 111`).
    ConnectionRefused,
    /// Non-blocking connect is already in progress (`EALREADY = 114`).
    AlreadyInProgress,
    /// Non-blocking connect initiated (`EINPROGRESS = 115`).
    InProgress,
}

impl SocketError {
    /// Returns the positive Linux x86-64 errno code matching this error.
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::BadFileDescriptor => 9,
            Self::WouldBlock => 11,
            Self::AccessDenied => 13,
            Self::InvalidArgument => 22,
            Self::TooManySystemFiles => 23,
            Self::TooManyOpenFiles => 24,
            Self::BrokenPipe => 32,
            Self::DestinationAddressRequired => 89,
            Self::MessageTooLong => 90,
            Self::NoProtocolOption => 92,
            Self::ProtocolNotSupported => 93,
            Self::NotSupported => 95,
            Self::AddressFamilyNotSupported => 97,
            Self::AddressInUse => 98,
            Self::AddressNotAvailable => 99,
            Self::ConnectionReset => 104,
            Self::NoBufferSpace => 105,
            Self::AlreadyConnected => 106,
            Self::NotConnected => 107,
            Self::TimedOut => 110,
            Self::ConnectionRefused => 111,
            Self::AlreadyInProgress => 114,
            Self::InProgress => 115,
        }
    }

    /// Encodes this error in Linux x86-64 syscall return format (`-errno as u64`).
    pub const fn to_linux_ret(self) -> u64 {
        -(self.to_errno() as i64) as u64
    }
}

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} ({})", self.to_errno())
    }
}

impl core::error::Error for SocketError {}

/// Value-passing socket operations trait consumed by `LX15-sockets`.
///
/// No method accepts raw pointers or exposes `smoltcp` types.
pub trait SocketOps {
    /// Opens a new TCP or UDP socket and returns its generation-checked handle.
    ///
    /// Raw sockets (`SOCK_RAW`) are rejected with [`SocketError::NotSupported`] (`EOPNOTSUPP`).
    fn socket(
        &mut self,
        domain: i32,
        sock_type: i32,
        protocol: i32,
    ) -> Result<SocketHandleId, SocketError>;

    /// Binds a socket to `addr`. A `port` of `0` allocates an ephemeral port.
    fn bind(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError>;

    /// Marks a TCP socket as passive with a bounded accept backlog.
    fn listen(&mut self, id: SocketHandleId, backlog: usize) -> Result<(), SocketError>;

    /// Accepts one established TCP connection from a listening socket.
    fn accept(&mut self, id: SocketHandleId)
        -> Result<(SocketHandleId, SocketAddrV4), SocketError>;

    /// Initiates a TCP connection (returning `Err(InProgress)` on non-blocking SYN) or sets the
    /// default peer endpoint on a UDP socket.
    fn connect(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError>;

    /// Writes bytes to a connected TCP or UDP socket.
    fn send(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
    ) -> Result<usize, SocketError>;

    /// Writes bytes to a socket, targeting `dest` for UDP when supplied.
    fn sendto(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError>;

    /// Reads bytes from a connected TCP socket or bound UDP socket.
    fn recv(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<usize, SocketError>;

    /// Reads bytes and, when available, the peer endpoint.
    fn recvfrom(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError>;

    /// Shuts down part or all of a full-duplex connection.
    fn shutdown(&mut self, id: SocketHandleId, how: ShutdownHow) -> Result<(), SocketError>;

    /// Closes a socket, releases its backing `smoltcp` resources, and invalidates the handle.
    fn close(&mut self, id: SocketHandleId) -> Result<(), SocketError>;

    /// Returns the local IPv4 address and port bound to `id`.
    fn getsockname(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError>;

    /// Returns the remote peer IPv4 address and port for a connected socket.
    fn getpeername(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError>;

    /// Reads a socket option. Reading [`SocketOption::Error`] clears the stored pending error.
    fn getsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
    ) -> Result<SocketOptionValue, SocketError>;

    /// Updates a writable socket option.
    fn setsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
        value: SocketOptionValue,
    ) -> Result<(), SocketError>;

    /// Returns Linux-compatible `EPOLL*` readiness bits for `id`.
    fn poll_readiness(&self, id: SocketHandleId) -> Result<SocketReadiness, SocketError>;

    /// Returns the maximum UDP payload length enforced by this stack (`ext_mtu - 28`).
    fn max_udp_payload_len(&self) -> usize;

    /// Returns `true` when this backend has no external NIC (loopback/local-only stub).
    fn is_loopback_only(&self) -> bool {
        false
    }
}

/// Bounded resource and ring-buffer configuration for [`SmoltcpSocketTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketTableConfig {
    /// External path MTU in bytes (must be in `MIN_EXT_MTU..=NET_MAX_PAYLOAD_LEN`).
    pub ext_mtu: u16,
    /// External TCP MSS in bytes (must be in `MIN_TCP_MSS..=ext_mtu - 40`).
    pub ext_mss: u16,
    /// Guest IPv4 address assigned to the L3 interface.
    pub local_ip: [u8; 4],
    /// Hard cap on simultaneously open user [`SocketHandleId`] descriptors.
    pub max_sockets: usize,
    /// Hard cap on per-listener TCP backlog slots (`slots + accept_queue`).
    pub max_listen_backlog: usize,
    /// Global budget for extra listener backlog sockets beyond 1 reserved backing slot per open
    /// user handle, preventing listener pools from starving `socket()`.
    pub max_extra_listener_slots: usize,
    /// Per-socket TCP receive ring buffer capacity in bytes.
    pub tcp_rx_buf_bytes: usize,
    /// Per-socket TCP transmit ring buffer capacity in bytes.
    pub tcp_tx_buf_bytes: usize,
    /// Per-socket UDP receive payload ring buffer capacity in bytes.
    pub udp_rx_buf_bytes: usize,
    /// Per-socket UDP transmit payload ring buffer capacity in bytes.
    pub udp_tx_buf_bytes: usize,
    /// Per-socket UDP receive datagram metadata queue capacity.
    pub udp_rx_packets: usize,
    /// Per-socket UDP transmit datagram metadata queue capacity.
    pub udp_tx_packets: usize,
    /// Inclusive ephemeral port range `(start, end)` (defaults to `32_768..=39_999`, disjoint
    /// from `IO12`'s `40_000..=60_000` NAPT range).
    pub ephemeral_port_range: (u16, u16),
    /// Seed used to pick the initial ephemeral port offset within `ephemeral_port_range`
    /// (populated from [`L3Config::random_seed`] by [`Self::from_l3_config`]; subsequent ports
    /// walk linearly from that offset).
    pub ephemeral_port_seed: u64,
    /// Default timeout for active TCP connections/connects in nanoseconds.
    pub tcp_timeout_ns: u64,
    /// Timeout for half-open `SynReceived` listener backing slots in nanoseconds.
    pub tcp_handshake_timeout_ns: u64,
    /// Maximum time a closed/aborted TCP socket may stay in `pending_close` awaiting FIN/RST
    /// completion in nanoseconds.
    pub pending_close_timeout_ns: u64,
}

impl SocketTableConfig {
    /// Creates a validated-ready default config derived from an [`L3Config`].
    pub const fn from_l3_config(cfg: &L3Config) -> Self {
        Self {
            ext_mtu: cfg.ext_mtu(),
            ext_mss: cfg.ext_mss(),
            local_ip: cfg.ipv4_addr().octets(),
            max_sockets: DEFAULT_MAX_SOCKETS,
            max_listen_backlog: DEFAULT_MAX_LISTEN_BACKLOG,
            max_extra_listener_slots: DEFAULT_MAX_EXTRA_LISTENER_SLOTS,
            tcp_rx_buf_bytes: DEFAULT_TCP_RX_BUF_BYTES,
            tcp_tx_buf_bytes: DEFAULT_TCP_TX_BUF_BYTES,
            udp_rx_buf_bytes: DEFAULT_UDP_RX_BUF_BYTES,
            udp_tx_buf_bytes: DEFAULT_UDP_TX_BUF_BYTES,
            udp_rx_packets: DEFAULT_UDP_RX_PACKETS,
            udp_tx_packets: DEFAULT_UDP_TX_PACKETS,
            ephemeral_port_range: (DEFAULT_EPHEMERAL_PORT_START, DEFAULT_EPHEMERAL_PORT_END),
            ephemeral_port_seed: cfg.random_seed(),
            tcp_timeout_ns: DEFAULT_TCP_TIMEOUT_NS,
            tcp_handshake_timeout_ns: DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS,
            pending_close_timeout_ns: DEFAULT_PENDING_CLOSE_TIMEOUT_NS,
        }
    }

    /// Returns the total cap on backing `smoltcp` sockets
    /// (`max_sockets + max_extra_listener_slots`).
    ///
    /// One backing slot is always reserved per unused user handle slot so listener pools
    /// cannot starve [`SmoltcpSocketTable::socket`].
    pub const fn max_backing_sockets(&self) -> usize {
        self.max_sockets
            .saturating_add(self.max_extra_listener_slots)
    }

    /// Validates all MTU, MSS, cap, ring-size, timeout, and ephemeral-port invariants fail-closed.
    pub fn validate(&self) -> Result<(), SocketError> {
        if self.ext_mtu < MIN_EXT_MTU || (self.ext_mtu as usize) > NET_MAX_PAYLOAD_LEN {
            return Err(SocketError::InvalidArgument);
        }
        let max_mss = self.ext_mtu.saturating_sub(IPV4_TCP_BASE_HDR_LEN);
        if !(MIN_TCP_MSS..=max_mss).contains(&self.ext_mss) {
            return Err(SocketError::InvalidArgument);
        }
        if self.max_sockets == 0
            || self.max_sockets > MAX_CONFIG_SOCKETS
            || self.max_listen_backlog == 0
            || self.max_listen_backlog > MAX_CONFIG_LISTEN_BACKLOG
            || self.max_extra_listener_slots > MAX_CONFIG_EXTRA_LISTENER_SLOTS
            || self.tcp_rx_buf_bytes == 0
            || self.tcp_rx_buf_bytes > MAX_CONFIG_RING_BYTES
            || self.tcp_tx_buf_bytes == 0
            || self.tcp_tx_buf_bytes > MAX_CONFIG_RING_BYTES
            || self.udp_rx_buf_bytes == 0
            || self.udp_rx_buf_bytes > MAX_CONFIG_RING_BYTES
            || self.udp_tx_buf_bytes == 0
            || self.udp_tx_buf_bytes > MAX_CONFIG_RING_BYTES
            || self.udp_rx_packets == 0
            || self.udp_rx_packets > MAX_CONFIG_UDP_PACKETS
            || self.udp_tx_packets == 0
            || self.udp_tx_packets > MAX_CONFIG_UDP_PACKETS
        {
            return Err(SocketError::InvalidArgument);
        }
        if self
            .max_sockets
            .checked_add(self.max_extra_listener_slots)
            .is_none()
        {
            return Err(SocketError::InvalidArgument);
        }
        if self.tcp_timeout_ns == 0
            || self.tcp_handshake_timeout_ns == 0
            || self.pending_close_timeout_ns == 0
        {
            return Err(SocketError::InvalidArgument);
        }
        let (start, end) = self.ephemeral_port_range;
        if start < 1024 || start > end {
            return Err(SocketError::InvalidArgument);
        }
        Ok(())
    }
}

/// Summary returned by [`SmoltcpSocketTable::poll`] and [`SocketStack::poll`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollOutcome {
    /// Whether `smoltcp` reported packet/socket state progress.
    pub socket_state_changed: bool,
    /// Suggested relative delay until the next poll timer expires, in nanoseconds.
    pub next_poll_delay_ns: Option<u64>,
    /// Whether the guest should notify the hypervisor of newly posted RX descriptors.
    pub rx_notify: bool,
    /// Whether the guest should notify the hypervisor of newly queued TX frames.
    pub tx_notify: bool,
    /// Live sockets whose [`SocketReadiness`] bitmask changed during this poll pass.
    ///
    /// **Edge-triggered (`EPOLLET`) caveat:** entries fire only on bit transitions
    /// (`old_readiness != new_readiness`). Newly arriving data on an already-`EPOLLIN` socket
    /// produces no additional entry, so `LX15` must drain `EPOLLET` sockets until `EAGAIN` (or
    /// track per-socket RX/TX activity separately).
    pub readiness_changes: Vec<(SocketHandleId, SocketReadiness)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketOptions {
    reuse_addr: bool,
    reuse_port: bool,
    keep_alive: bool,
    keep_idle_secs: u32,
    keep_intvl_secs: u32,
    keep_cnt: u32,
    broadcast: bool,
    linger_on: bool,
    linger_secs: u32,
    hop_limit: Option<u8>,
    tos: i32,
    mtu_discover: i32,
    recv_err: i32,
    nodelay: bool,
    tcp_timeout_ns: u64,
}

impl SocketOptions {
    const fn from_config(config: &SocketTableConfig) -> Self {
        Self {
            reuse_addr: false,
            reuse_port: false,
            keep_alive: false,
            keep_idle_secs: DEFAULT_TCP_KEEPALIVE_SECS,
            keep_intvl_secs: DEFAULT_TCP_KEEPINTVL_SECS,
            keep_cnt: DEFAULT_TCP_KEEPCNT,
            broadcast: false,
            linger_on: false,
            linger_secs: 0,
            hop_limit: None,
            tos: 0,
            mtu_discover: DEFAULT_MTU_DISCOVER,
            recv_err: 0,
            nodelay: false,
            tcp_timeout_ns: config.tcp_timeout_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingAccepted {
    handle: SocketHandle,
    local: SocketAddrV4,
    peer: SocketAddrV4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ListenerSlot {
    handle: SocketHandle,
    syn_received_at_ns: Option<u64>,
}

enum TcpRole {
    Active {
        handle: SocketHandle,
    },
    Listening {
        backlog: usize,
        endpoint: SocketAddrV4,
        slots: Vec<ListenerSlot>,
        accept_queue: VecDeque<PendingAccepted>,
    },
}

enum SocketProtocolState {
    Tcp {
        role: TcpRole,
        last_state: tcp::State,
        connecting: bool,
        connect_reported_complete: bool,
        was_connected: bool,
        peer_closed: bool,
        reset_detected: bool,
        timeout_armed: bool,
        timeout_started_ns: Option<u64>,
        last_send_queue: usize,
        last_recv_queue: usize,
        keepalive_idle_since_ns: Option<u64>,
        keepalive_probes_sent: u32,
        keepalive_last_probe_ns: Option<u64>,
        keepalive_next_probe_ns: Option<u64>,
        local_addr: Option<SocketAddrV4>,
        last_peer: Option<SocketAddrV4>,
    },
    Udp {
        handle: SocketHandle,
        local_addr: Option<SocketAddrV4>,
        connected_peer: Option<SocketAddrV4>,
    },
}

struct SocketEntry {
    generation: u32,
    nonblock: bool,
    options: SocketOptions,
    shutdown_rd: bool,
    shutdown_wr: bool,
    pending_error: Option<SocketError>,
    last_readiness: SocketReadiness,
    proto: SocketProtocolState,
}

impl SocketEntry {
    fn is_tcp(&self) -> bool {
        matches!(self.proto, SocketProtocolState::Tcp { .. })
    }

    fn bound_local_addr(&self) -> Option<SocketAddrV4> {
        match &self.proto {
            SocketProtocolState::Tcp {
                role: TcpRole::Listening { endpoint, .. },
                ..
            } => Some(*endpoint),
            SocketProtocolState::Tcp { local_addr, .. }
            | SocketProtocolState::Udp { local_addr, .. } => *local_addr,
        }
    }

    fn is_listening(&self) -> bool {
        matches!(
            self.proto,
            SocketProtocolState::Tcp {
                role: TcpRole::Listening { .. },
                ..
            }
        )
    }
}

struct PendingClose {
    handle: SocketHandle,
    abort: bool,
    first_seen_ns: Option<u64>,
    started_ns: Option<u64>,
    last_send_queue: usize,
    local: Option<SocketAddrV4>,
    remote: Option<SocketAddrV4>,
}

/// Bounded `smoltcp` socket table managing TCP and UDP sockets behind generation-checked handles.
pub struct SmoltcpSocketTable {
    config: SocketTableConfig,
    sockets: SocketSet<'static>,
    slots: Vec<Option<SocketEntry>>,
    generations: Vec<u32>,
    pending_close: VecDeque<PendingClose>,
    open_count: usize,
    backing_socket_count: usize,
    next_ephemeral_port: u16,
    /// Returns `true` if there is memory for the next connection to a listener.
    has_memory: fn() -> bool,
}

impl SmoltcpSocketTable {
    /// Creates a new bounded [`SmoltcpSocketTable`], validating `config` fail-closed.
    pub fn new(config: SocketTableConfig) -> Result<Self, SocketError> {
        config.validate()?;
        let max_backing = config.max_backing_sockets();
        let storage: Vec<SocketStorage<'static>> = Vec::with_capacity(max_backing);
        let mut slots = Vec::with_capacity(config.max_sockets);
        slots.resize_with(config.max_sockets, || None);
        let generations = vec![1u32; config.max_sockets];
        let (start, end) = config.ephemeral_port_range;
        let span = u64::from(end) - u64::from(start) + 1;
        let next_ephemeral_port = start + (config.ephemeral_port_seed % span) as u16;
        Ok(Self {
            config,
            sockets: SocketSet::new(storage),
            slots,
            generations,
            pending_close: VecDeque::new(),
            open_count: 0,
            backing_socket_count: 0,
            next_ephemeral_port,
            has_memory: || true,
        })
    }

    /// While `has_memory` returns `false`, listeners don't prepare for more connections than one
    /// that a new listener starts with. By default, there is always memory.
    pub fn set_memory_check(&mut self, has_memory: fn() -> bool) {
        self.has_memory = has_memory;
    }

    /// Creates a new [`SmoltcpSocketTable`] using defaults derived from `l3_config`.
    pub fn from_l3_config(l3_config: &L3Config) -> Result<Self, SocketError> {
        Self::new(SocketTableConfig::from_l3_config(l3_config))
    }

    /// Returns the immutable configuration for this socket table.
    pub const fn config(&self) -> &SocketTableConfig {
        &self.config
    }

    /// Returns the number of currently open user socket handles.
    pub const fn open_socket_count(&self) -> usize {
        self.open_count
    }

    /// Returns the number of backing `smoltcp` sockets currently allocated in the set.
    pub const fn backing_socket_count(&self) -> usize {
        self.backing_socket_count
    }

    /// Returns the number of closed/aborted TCP sockets still awaiting FIN/RST completion.
    pub fn pending_close_count(&self) -> usize {
        self.pending_close.len()
    }

    /// Returns the maximum UDP payload size (`min(ext_mtu, NET_MAX_PAYLOAD_LEN) - 28`).
    pub const fn max_udp_payload_len(&self) -> usize {
        max_udp_payload_len(self.config.ext_mtu)
    }

    /// Non-destructively peeks any pending socket error stored on `id`.
    pub fn peek_socket_error(
        &self,
        id: SocketHandleId,
    ) -> Result<Option<SocketError>, SocketError> {
        let entry = self.entry(id)?;
        Ok(entry.pending_error)
    }

    /// Returns whether `SOCK_NONBLOCK` was requested when creating `id`.
    pub fn is_nonblock(&self, id: SocketHandleId) -> Result<bool, SocketError> {
        Ok(self.entry(id)?.nonblock)
    }

    /// Polls `iface` + `device` at `now_ns`, reconciles TCP state transitions and listener pools,
    /// and collects readiness bit-transition deltas for `LX15` wakeup/epoll integration.
    ///
    /// Note: [`PollOutcome::readiness_changes`] fires only on bit transitions
    /// (`old_readiness != new_readiness`). See [`PollOutcome::readiness_changes`] for `EPOLLET`
    /// guidance.
    pub fn poll<T: NetTokenTransport>(
        &mut self,
        iface: &mut L3Interface,
        device: &mut NetDevice<T>,
        now_ns: u64,
    ) -> PollOutcome {
        let now = instant_from_nanos(now_ns);
        let mut armed_keepalive_slots = Vec::new();
        for (slot_idx, slot) in self.slots.iter().enumerate() {
            let Some(entry) = slot.as_ref() else {
                continue;
            };
            if !entry.options.keep_alive {
                continue;
            }
            if let SocketProtocolState::Tcp {
                role: TcpRole::Active { handle },
                last_state: tcp::State::Established,
                keepalive_probes_sent,
                keepalive_next_probe_ns: Some(due),
                ..
            } = entry.proto
            {
                if keepalive_probes_sent < entry.options.keep_cnt && now_ns >= due {
                    let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);
                    if sock.state() == tcp::State::Established && sock.send_queue() == 0 {
                        // One-shot smoltcp probe: line 1 sets keep_alive_at = Some(Instant(0));
                        // line 2 clears keep_alive while preserving keep_alive_at so iface.poll
                        // emits exactly one wire probe (cleared if an inbound ACK arrives first).
                        sock.set_keep_alive(Some(Duration::from_secs(1)));
                        sock.set_keep_alive(None);
                        armed_keepalive_slots.push(slot_idx);
                    }
                }
            }
        }
        let poll_res = iface.poll(now, device, &mut self.sockets);
        let socket_state_changed = !matches!(poll_res, smoltcp::iface::PollResult::None);
        let rx_notify = device.take_rx_notify();
        let tx_notify = device.take_tx_notify();
        let rx_tcp_peers = device.take_rx_tcp_peers();
        let tx_tcp_keepalives = device.take_tx_tcp_keepalives();

        self.reclaim_pending_close(now_ns);
        let readiness_changes = self.sync_all_state_at(
            Some(now_ns),
            &rx_tcp_peers,
            &tx_tcp_keepalives,
            &armed_keepalive_slots,
        );

        // Compute poll delay *after* state sync so a timing-out poll does not return a stale hint.
        let mut next_poll_delay_ns = iface
            .poll_delay(now, &self.sockets)
            .map(|d| d.total_micros().saturating_mul(1_000));
        let max_lifetime_ns = self.config.pending_close_timeout_ns.saturating_mul(3);
        let mut fold_delay = |deadline_ns: u64| {
            let rem = deadline_ns.saturating_sub(now_ns);
            next_poll_delay_ns = Some(next_poll_delay_ns.map_or(rem, |cur| cur.min(rem)));
        };
        for p in &self.pending_close {
            let start = p.started_ns.unwrap_or(now_ns);
            let first_seen = p.first_seen_ns.unwrap_or(now_ns);
            fold_delay(start.saturating_add(self.config.pending_close_timeout_ns));
            fold_delay(first_seen.saturating_add(max_lifetime_ns));
        }
        for entry in self.slots.iter().flatten() {
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    last_state,
                    timeout_armed,
                    timeout_started_ns,
                    keepalive_next_probe_ns,
                    ..
                } => {
                    if *timeout_armed {
                        let start = timeout_started_ns.unwrap_or(now_ns);
                        fold_delay(start.saturating_add(entry.options.tcp_timeout_ns));
                    }
                    if entry.options.keep_alive && *last_state == tcp::State::Established {
                        if let Some(due) = *keepalive_next_probe_ns {
                            if self.sockets.get::<tcp::Socket<'_>>(*handle).send_queue() == 0 {
                                fold_delay(due);
                            }
                        }
                    }
                }
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { slots, .. },
                    ..
                } => {
                    for s in slots {
                        if let Some(since) = s.syn_received_at_ns {
                            fold_delay(since.saturating_add(self.config.tcp_handshake_timeout_ns));
                        }
                    }
                }
                _ => {}
            }
        }

        PollOutcome {
            socket_state_changed,
            next_poll_delay_ns,
            rx_notify,
            tx_notify,
            readiness_changes,
        }
    }

    fn reclaim_pending_close(&mut self, now_ns: u64) {
        let max_lifetime_ns = self.config.pending_close_timeout_ns.saturating_mul(3);
        let count = self.pending_close.len();
        for _ in 0..count {
            let Some(mut pending) = self.pending_close.pop_front() else {
                break;
            };
            let (st, tuple_cleared, cur_send_q) = {
                let sock = self.sockets.get::<tcp::Socket<'_>>(pending.handle);
                (
                    sock.state(),
                    sock.remote_endpoint().is_none(),
                    sock.send_queue(),
                )
            };
            let first_seen = *pending.first_seen_ns.get_or_insert(now_ns);
            let start = *pending.started_ns.get_or_insert(now_ns);
            let start = if cur_send_q < pending.last_send_queue {
                pending.started_ns = Some(now_ns);
                pending.last_send_queue = cur_send_q;
                now_ns
            } else {
                pending.last_send_queue = cur_send_q;
                start
            };
            let rst_sent = pending.abort && st == tcp::State::Closed && tuple_cleared;
            let finished =
                !pending.abort && matches!(st, tcp::State::Closed | tcp::State::TimeWait);
            let idle_expired = now_ns.saturating_sub(start) >= self.config.pending_close_timeout_ns;
            let cap_expired = now_ns.saturating_sub(first_seen) >= max_lifetime_ns;
            if rst_sent || finished || idle_expired || cap_expired {
                self.remove_socket_handle(pending.handle);
            } else {
                self.pending_close.push_back(pending);
            }
        }
    }

    /// Reconciles TCP state transitions, listener accept queues, and readiness deltas without
    /// polling the L3 device or stamping/evaluating timeouts.
    pub fn sync_all_state(&mut self) -> Vec<(SocketHandleId, SocketReadiness)> {
        self.sync_all_state_at(None, &[], &[], &[])
    }

    fn sync_all_state_at(
        &mut self,
        poll_now_ns: Option<u64>,
        rx_tcp_peers: &[(SocketAddrV4, SocketAddrV4)],
        tx_tcp_keepalives: &[(SocketAddrV4, SocketAddrV4)],
        armed_keepalive_slots: &[usize],
    ) -> Vec<(SocketHandleId, SocketReadiness)> {
        let mut changes = Vec::new();
        for slot_idx in 0..self.slots.len() {
            let Some(id) = self.slots[slot_idx]
                .as_ref()
                .map(|e| SocketHandleId::new(slot_idx as u32, e.generation))
            else {
                continue;
            };
            let armed = armed_keepalive_slots.contains(&slot_idx);
            self.sync_slot_state_with_keepalive(
                slot_idx,
                poll_now_ns,
                rx_tcp_peers,
                tx_tcp_keepalives,
                armed,
            );
            let new_readiness = self.compute_readiness_slot(slot_idx);
            if let Some(entry) = self.slots[slot_idx].as_mut() {
                if entry.last_readiness != new_readiness {
                    entry.last_readiness = new_readiness;
                    changes.push((id, new_readiness));
                }
            }
        }
        changes
    }

    /// Opens a new TCP or UDP socket and returns its generation-checked [`SocketHandleId`].
    pub fn socket(
        &mut self,
        domain: i32,
        sock_type: i32,
        protocol: i32,
    ) -> Result<SocketHandleId, SocketError> {
        let valid_flags = SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC;
        if (sock_type & !valid_flags) != 0 {
            return Err(SocketError::InvalidArgument);
        }
        let base_type = sock_type & SOCK_TYPE_MASK;
        let nonblock = (sock_type & SOCK_NONBLOCK) != 0;

        // Design §5: raw sockets are unconditionally rejected with EOPNOTSUPP.
        if base_type == SOCK_RAW {
            return Err(SocketError::NotSupported);
        }
        if domain != AF_INET {
            return Err(SocketError::AddressFamilyNotSupported);
        }

        let is_tcp = match (base_type, protocol) {
            (SOCK_STREAM, 0) | (SOCK_STREAM, IPPROTO_TCP) => true,
            (SOCK_DGRAM, 0) | (SOCK_DGRAM, IPPROTO_UDP) => false,
            (SOCK_STREAM, _) | (SOCK_DGRAM, _) => {
                return Err(SocketError::ProtocolNotSupported);
            }
            _ => return Err(SocketError::NotSupported),
        };

        if self.open_count >= self.config.max_sockets {
            return Err(SocketError::TooManyOpenFiles);
        }
        let slot_idx = self.find_free_slot().ok_or(SocketError::TooManyOpenFiles)?;

        let default_opts = SocketOptions::from_config(&self.config);
        let handle = if is_tcp {
            self.add_tcp_socket(default_opts)?
        } else {
            self.add_udp_socket(default_opts)?
        };

        let generation = self.generations[slot_idx];
        let proto = if is_tcp {
            SocketProtocolState::Tcp {
                role: TcpRole::Active { handle },
                last_state: tcp::State::Closed,
                connecting: false,
                connect_reported_complete: false,
                was_connected: false,
                peer_closed: false,
                reset_detected: false,
                timeout_armed: false,
                timeout_started_ns: None,
                last_send_queue: 0,
                last_recv_queue: 0,
                keepalive_idle_since_ns: None,
                keepalive_probes_sent: 0,
                keepalive_last_probe_ns: None,
                keepalive_next_probe_ns: None,
                local_addr: None,
                last_peer: None,
            }
        } else {
            SocketProtocolState::Udp {
                handle,
                local_addr: None,
                connected_peer: None,
            }
        };

        let entry = SocketEntry {
            generation,
            nonblock,
            options: default_opts,
            shutdown_rd: false,
            shutdown_wr: false,
            pending_error: None,
            last_readiness: SocketReadiness::EMPTY,
            proto,
        };
        self.slots[slot_idx] = Some(entry);
        self.open_count += 1;
        let initial = self.compute_readiness_slot(slot_idx);
        if let Some(slot) = self.slots[slot_idx].as_mut() {
            slot.last_readiness = initial;
            debug_assert_eq!(slot.generation, generation);
        }
        Ok(SocketHandleId::new(slot_idx as u32, generation))
    }

    /// Binds a socket to `addr`. A port of `0` allocates an ephemeral port.
    pub fn bind(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        let (is_tcp, already_bound, reuse_addr) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => return Err(SocketError::InvalidArgument),
                SocketProtocolState::Tcp {
                    local_addr,
                    was_connected,
                    connecting,
                    ..
                } => {
                    if *was_connected || *connecting {
                        return Err(SocketError::InvalidArgument);
                    }
                    (true, local_addr.is_some(), entry.options.reuse_addr)
                }
                SocketProtocolState::Udp { local_addr, .. } => {
                    (false, local_addr.is_some(), entry.options.reuse_addr)
                }
            }
        };

        if already_bound {
            return Err(SocketError::InvalidArgument);
        }
        if !addr.is_unspecified_ip() && addr.ip != self.config.local_ip {
            return Err(SocketError::AddressNotAvailable);
        }

        let port = if addr.port == 0 {
            self.alloc_ephemeral_port(is_tcp, addr.ip)?
        } else {
            if self.has_port_conflict(is_tcp, addr, reuse_addr, Some(slot_idx)) {
                return Err(SocketError::AddressInUse);
            }
            addr.port
        };

        let resolved = SocketAddrV4::new(addr.ip, port);
        if is_tcp {
            if let Some(SocketEntry {
                proto: SocketProtocolState::Tcp { local_addr, .. },
                ..
            }) = self.slots[slot_idx].as_mut()
            {
                *local_addr = Some(resolved);
            }
        } else {
            let handle = match self.slots[slot_idx].as_ref() {
                Some(SocketEntry {
                    proto: SocketProtocolState::Udp { handle, .. },
                    ..
                }) => *handle,
                _ => return Err(SocketError::BadFileDescriptor),
            };
            let udp_sock = self.sockets.get_mut::<udp::Socket<'_>>(handle);
            udp_sock
                .bind(resolved.to_listen_endpoint())
                .map_err(|err| match err {
                    udp::BindError::InvalidState => SocketError::InvalidArgument,
                    udp::BindError::Unaddressable => SocketError::AddressNotAvailable,
                })?;
            if let Some(SocketEntry {
                proto: SocketProtocolState::Udp { local_addr, .. },
                ..
            }) = self.slots[slot_idx].as_mut()
            {
                *local_addr = Some(resolved);
            }
        }

        self.refresh_cached_readiness(slot_idx);
        Ok(())
    }

    /// Marks a TCP socket as passive listening with a bounded accept backlog.
    pub fn listen(&mut self, id: SocketHandleId, backlog: usize) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        let effective_backlog = backlog.max(1).min(self.config.max_listen_backlog);

        let (already_listening, needs_ephemeral, current_options, existing_local) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Udp { .. } => return Err(SocketError::NotSupported),
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => (true, false, entry.options, entry.bound_local_addr()),
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    connecting,
                    was_connected,
                    local_addr,
                    ..
                } => {
                    let st = self.sockets.get::<tcp::Socket<'_>>(*handle).state();
                    if *connecting || *was_connected || st != tcp::State::Closed {
                        return Err(SocketError::InvalidArgument);
                    }
                    (false, local_addr.is_none(), entry.options, *local_addr)
                }
            }
        };

        if already_listening {
            let mut to_remove = Vec::new();
            if let Some(SocketEntry {
                proto:
                    SocketProtocolState::Tcp {
                        role:
                            TcpRole::Listening {
                                backlog: b,
                                slots,
                                accept_queue,
                                ..
                            },
                        ..
                    },
                ..
            }) = self.slots[slot_idx].as_mut()
            {
                *b = effective_backlog;
                // Shrink idle `Listen` slots when backlog decreases; already-established
                // unaccepted children in `accept_queue` and in-flight `SynReceived` slots are
                // left intact until accepted, closed, or timed out.
                while slots.len() + accept_queue.len() > effective_backlog {
                    let Some(pos) = slots.iter().position(|s| {
                        self.sockets.get::<tcp::Socket<'_>>(s.handle).state() == tcp::State::Listen
                    }) else {
                        break;
                    };
                    let removed = slots.swap_remove(pos);
                    to_remove.push(removed.handle);
                }
            }
            for h in to_remove {
                self.remove_socket_handle(h);
            }
            self.sync_slot_state(slot_idx, None);
            self.refresh_cached_readiness(slot_idx);
            return Ok(());
        }

        let endpoint = if needs_ephemeral {
            let port = self.alloc_ephemeral_port(true, [0, 0, 0, 0])?;
            SocketAddrV4::new([0, 0, 0, 0], port)
        } else {
            let ep = existing_local.ok_or(SocketError::InvalidArgument)?;
            if self.has_listener_conflict(ep, Some(slot_idx)) {
                return Err(SocketError::AddressInUse);
            }
            ep
        };

        // Transition Active -> Listening, reusing the socket's existing backing handle as slot 0.
        let listen_ep = endpoint.to_listen_endpoint();
        let first_handle = match self.slots[slot_idx].as_ref() {
            Some(SocketEntry {
                proto:
                    SocketProtocolState::Tcp {
                        role: TcpRole::Active { handle },
                        ..
                    },
                ..
            }) => *handle,
            _ => return Err(SocketError::BadFileDescriptor),
        };
        {
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(first_handle);
            apply_tcp_listener_options(sock, current_options, self.config.tcp_handshake_timeout_ns);
            sock.listen(listen_ep).map_err(|err| match err {
                tcp::ListenError::InvalidState => SocketError::InvalidArgument,
                tcp::ListenError::Unaddressable => SocketError::AddressNotAvailable,
            })?;
        }

        let mut slots_vec = Vec::with_capacity(effective_backlog);
        slots_vec.push(ListenerSlot {
            handle: first_handle,
            syn_received_at_ns: None,
        });
        // Pre-populate remaining backlog slots using only the extra listener budget so we never
        // steal the 1-per-handle slots reserved for future `socket()` calls.
        while slots_vec.len() < effective_backlog {
            if !self.can_alloc_extra_listener_slot() || !(self.has_memory)() {
                break;
            }
            let h = match self.add_tcp_listener_extra_socket(current_options) {
                Ok(h) => h,
                Err(_) => break,
            };
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(h);
            if sock.listen(listen_ep).is_err() {
                self.remove_socket_handle(h);
                break;
            }
            slots_vec.push(ListenerSlot {
                handle: h,
                syn_received_at_ns: None,
            });
        }

        if let Some(entry) = self.slots[slot_idx].as_mut() {
            entry.proto = SocketProtocolState::Tcp {
                role: TcpRole::Listening {
                    backlog: effective_backlog,
                    endpoint,
                    slots: slots_vec,
                    accept_queue: VecDeque::new(),
                },
                last_state: tcp::State::Listen,
                connecting: false,
                connect_reported_complete: false,
                was_connected: false,
                peer_closed: false,
                reset_detected: false,
                timeout_armed: false,
                timeout_started_ns: None,
                last_send_queue: 0,
                last_recv_queue: 0,
                keepalive_idle_since_ns: None,
                keepalive_probes_sent: 0,
                keepalive_last_probe_ns: None,
                keepalive_next_probe_ns: None,
                local_addr: Some(endpoint),
                last_peer: None,
            };
        }

        self.refresh_cached_readiness(slot_idx);
        Ok(())
    }

    /// Accepts one established TCP connection from a listening socket.
    pub fn accept(
        &mut self,
        id: SocketHandleId,
    ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        if !self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_tcp()
        {
            return Err(SocketError::NotSupported);
        }
        if !self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_listening()
        {
            return Err(SocketError::InvalidArgument);
        }

        self.sync_slot_state(slot_idx, None);

        loop {
            let queue_empty = match self.slots[slot_idx].as_ref() {
                Some(SocketEntry {
                    proto:
                        SocketProtocolState::Tcp {
                            role: TcpRole::Listening { accept_queue, .. },
                            ..
                        },
                    ..
                }) => accept_queue.is_empty(),
                _ => return Err(SocketError::BadFileDescriptor),
            };
            if queue_empty {
                self.refresh_cached_readiness(slot_idx);
                return Err(SocketError::WouldBlock);
            }

            if self.open_count >= self.config.max_sockets {
                return Err(SocketError::TooManyOpenFiles);
            }
            let new_slot_idx = self.find_free_slot().ok_or(SocketError::TooManyOpenFiles)?;

            let (pending, listener_opts, listener_nonblock) = match self.slots[slot_idx].as_mut() {
                Some(entry) => match &mut entry.proto {
                    SocketProtocolState::Tcp {
                        role: TcpRole::Listening { accept_queue, .. },
                        ..
                    } => {
                        let Some(p) = accept_queue.pop_front() else {
                            return Err(SocketError::WouldBlock);
                        };
                        (p, entry.options, entry.nonblock)
                    }
                    _ => return Err(SocketError::BadFileDescriptor),
                },
                None => return Err(SocketError::BadFileDescriptor),
            };

            let st = self.sockets.get::<tcp::Socket<'_>>(pending.handle).state();
            if st == tcp::State::Closed {
                // Connection was reset before accept; discard it and refill the listener pool.
                self.remove_socket_handle(pending.handle);
                self.sync_slot_state(slot_idx, None);
                self.refresh_cached_readiness(slot_idx);
                continue;
            }

            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(pending.handle);
            apply_tcp_options(sock, listener_opts);
            let peer_closed = matches!(
                st,
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            );
            let generation = self.generations[new_slot_idx];
            self.slots[new_slot_idx] = Some(SocketEntry {
                generation,
                nonblock: listener_nonblock,
                options: listener_opts,
                shutdown_rd: false,
                shutdown_wr: false,
                pending_error: None,
                last_readiness: SocketReadiness::EMPTY,
                proto: SocketProtocolState::Tcp {
                    role: TcpRole::Active {
                        handle: pending.handle,
                    },
                    last_state: st,
                    connecting: false,
                    connect_reported_complete: true,
                    was_connected: true,
                    peer_closed,
                    reset_detected: false,
                    timeout_armed: false,
                    timeout_started_ns: None,
                    last_send_queue: 0,
                    last_recv_queue: 0,
                    keepalive_idle_since_ns: None,
                    keepalive_probes_sent: 0,
                    keepalive_last_probe_ns: None,
                    keepalive_next_probe_ns: None,
                    local_addr: Some(pending.local),
                    last_peer: Some(pending.peer),
                },
            });
            self.open_count += 1;

            self.refresh_cached_readiness(new_slot_idx);
            self.sync_slot_state(slot_idx, None);
            self.refresh_cached_readiness(slot_idx);
            return Ok((
                SocketHandleId::new(new_slot_idx as u32, generation),
                pending.peer,
            ));
        }
    }

    /// Initiates a TCP connection using `iface` for sequence-number entropy, or sets the default
    /// peer endpoint on a UDP socket.
    pub fn connect(
        &mut self,
        iface: &mut L3Interface,
        id: SocketHandleId,
        addr: SocketAddrV4,
    ) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        self.sync_slot_state(slot_idx, None);

        let is_tcp = self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_tcp();

        if !is_tcp {
            return self.connect_udp(slot_idx, addr);
        }

        if addr.port == 0 || addr.is_unspecified_ip() {
            return Err(SocketError::InvalidArgument);
        }

        let (handle, current_local, opts, connecting, reported, was_connected, pending_err, st) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => return Err(SocketError::InvalidArgument),
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    local_addr,
                    connecting,
                    connect_reported_complete,
                    was_connected,
                    ..
                } => {
                    let st = self.sockets.get::<tcp::Socket<'_>>(*handle).state();
                    (
                        *handle,
                        *local_addr,
                        entry.options,
                        *connecting,
                        *connect_reported_complete,
                        *was_connected,
                        entry.pending_error,
                        st,
                    )
                }
                SocketProtocolState::Udp { .. } => unreachable!(),
            }
        };

        if connecting {
            return match st {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    Err(SocketError::AlreadyInProgress)
                }
                tcp::State::Established | tcp::State::CloseWait => {
                    if let Some(entry) = self.slots[slot_idx].as_mut() {
                        if let SocketProtocolState::Tcp {
                            connecting,
                            connect_reported_complete,
                            ..
                        } = &mut entry.proto
                        {
                            *connecting = false;
                            *connect_reported_complete = true;
                        }
                        entry.pending_error = None;
                    }
                    self.refresh_cached_readiness(slot_idx);
                    Ok(())
                }
                tcp::State::Closed => {
                    let err = pending_err.unwrap_or(SocketError::ConnectionRefused);
                    if let Some(entry) = self.slots[slot_idx].as_mut() {
                        if let SocketProtocolState::Tcp { connecting, .. } = &mut entry.proto {
                            *connecting = false;
                        }
                        entry.pending_error = None;
                    }
                    self.refresh_cached_readiness(slot_idx);
                    Err(err)
                }
                _ => Err(SocketError::AlreadyConnected),
            };
        }

        if was_connected || reported {
            return Err(SocketError::AlreadyConnected);
        }

        let local_port = match current_local {
            Some(ep) => ep.port,
            None => self.alloc_ephemeral_port(true, self.config.local_ip)?,
        };
        let local_ip = match current_local {
            Some(ep) if !ep.is_unspecified_ip() => ep.ip,
            _ => self.config.local_ip,
        };
        let local_ep = SocketAddrV4::new(local_ip, local_port);

        if self.has_tcp_tuple_conflict(local_ep, addr, Some(slot_idx)) {
            return Err(SocketError::AddressNotAvailable);
        }

        {
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);
            apply_tcp_options(sock, opts);
            sock.connect(
                iface.interface_mut().context(),
                addr.to_ip_endpoint(),
                local_ep.to_listen_endpoint(),
            )
            .map_err(|err| match err {
                tcp::ConnectError::InvalidState => SocketError::InvalidArgument,
                tcp::ConnectError::Unaddressable => SocketError::AddressNotAvailable,
            })?;
        }

        if let Some(entry) = self.slots[slot_idx].as_mut() {
            entry.pending_error = None;
            if let SocketProtocolState::Tcp {
                last_state,
                connecting,
                connect_reported_complete,
                local_addr,
                last_peer,
                reset_detected,
                timeout_armed,
                timeout_started_ns,
                last_send_queue,
                last_recv_queue,
                ..
            } = &mut entry.proto
            {
                *last_state = tcp::State::SynSent;
                *connecting = true;
                *connect_reported_complete = false;
                *local_addr = Some(local_ep);
                *last_peer = Some(addr);
                *reset_detected = false;
                *timeout_armed = true;
                *timeout_started_ns = None;
                *last_send_queue = 0;
                *last_recv_queue = 0;
            }
        }
        self.refresh_cached_readiness(slot_idx);
        Err(SocketError::InProgress)
    }

    fn connect_udp(&mut self, slot_idx: usize, addr: SocketAddrV4) -> Result<(), SocketError> {
        if addr.is_unspecified_ip() && addr.port == 0 {
            if let Some(SocketEntry {
                proto: SocketProtocolState::Udp { connected_peer, .. },
                ..
            }) = self.slots[slot_idx].as_mut()
            {
                *connected_peer = None;
            }
            return Ok(());
        }
        if addr.port == 0 || addr.is_unspecified_ip() {
            return Err(SocketError::InvalidArgument);
        }

        self.ensure_udp_bound(slot_idx)?;
        if let Some(SocketEntry {
            proto: SocketProtocolState::Udp { connected_peer, .. },
            ..
        }) = self.slots[slot_idx].as_mut()
        {
            *connected_peer = Some(addr);
        }
        self.sync_slot_state(slot_idx, None);
        self.refresh_cached_readiness(slot_idx);
        Ok(())
    }

    /// Writes bytes to a connected TCP or UDP socket.
    pub fn send(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
    ) -> Result<usize, SocketError> {
        self.sendto(id, data, flags, None)
    }

    /// Writes bytes to a socket, honoring `dest` for UDP when supplied.
    pub fn sendto(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        _flags: SendFlags,
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        let slot_idx = self.validate_handle(id)?;
        self.sync_slot_state(slot_idx, None);

        let is_tcp = self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_tcp();

        let res = if is_tcp {
            self.send_tcp(slot_idx, data)
        } else {
            self.send_udp(slot_idx, data, dest)
        };
        self.refresh_cached_readiness(slot_idx);
        res
    }

    fn send_tcp(&mut self, slot_idx: usize, data: &[u8]) -> Result<usize, SocketError> {
        let (handle, shutdown_wr, was_connected, reset_detected, pending_err) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => return Err(SocketError::NotConnected),
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    was_connected,
                    reset_detected,
                    ..
                } => (
                    *handle,
                    entry.shutdown_wr,
                    *was_connected,
                    *reset_detected,
                    entry.pending_error,
                ),
                SocketProtocolState::Udp { .. } => unreachable!(),
            }
        };

        let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);
        let st = sock.state();
        if st == tcp::State::Closed {
            if reset_detected {
                return Err(SocketError::ConnectionReset);
            }
            if let Some(err) = pending_err {
                return Err(err);
            }
            if shutdown_wr || was_connected {
                return Err(SocketError::BrokenPipe);
            }
            return Err(SocketError::NotConnected);
        }
        if matches!(st, tcp::State::SynSent | tcp::State::SynReceived) {
            return Err(SocketError::WouldBlock);
        }
        if shutdown_wr
            || matches!(
                st,
                tcp::State::FinWait1
                    | tcp::State::FinWait2
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            )
        {
            return Err(SocketError::BrokenPipe);
        }
        if !sock.may_send() {
            return Err(SocketError::NotConnected);
        }
        if data.is_empty() {
            return Ok(0);
        }
        if !sock.can_send() {
            return Err(SocketError::WouldBlock);
        }
        let sent = match sock.send_slice(data) {
            Ok(0) => return Err(SocketError::WouldBlock),
            Ok(n) => n,
            Err(tcp::SendError::InvalidState) => {
                return if reset_detected {
                    Err(SocketError::ConnectionReset)
                } else {
                    Err(SocketError::BrokenPipe)
                };
            }
        };
        if let Some(SocketEntry {
            proto:
                SocketProtocolState::Tcp {
                    timeout_armed,
                    timeout_started_ns,
                    ..
                },
            ..
        }) = self.slots[slot_idx].as_mut()
        {
            if !*timeout_armed {
                *timeout_armed = true;
                *timeout_started_ns = None;
            }
        }
        Ok(sent)
    }

    fn send_udp(
        &mut self,
        slot_idx: usize,
        data: &[u8],
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        let (handle, shutdown_wr, connected_peer) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Udp {
                    handle,
                    connected_peer,
                    ..
                } => (*handle, entry.shutdown_wr, *connected_peer),
                SocketProtocolState::Tcp { .. } => unreachable!(),
            }
        };

        if shutdown_wr {
            return Err(SocketError::BrokenPipe);
        }

        let target = dest
            .or(connected_peer)
            .ok_or(SocketError::DestinationAddressRequired)?;
        if target.port == 0 || target.is_unspecified_ip() {
            return Err(SocketError::InvalidArgument);
        }

        // Strict §7.1 MTU check: reject UDP payloads > ext_mtu - 28 with EMSGSIZE.
        let max_udp = self.max_udp_payload_len();
        if data.len() > max_udp {
            return Err(SocketError::MessageTooLong);
        }

        self.ensure_udp_bound(slot_idx)?;

        let sock = self.sockets.get_mut::<udp::Socket<'_>>(handle);
        if data.len() > sock.payload_send_capacity() {
            return Err(SocketError::MessageTooLong);
        }
        match sock.send_slice(data, target.to_ip_endpoint()) {
            Ok(()) => Ok(data.len()),
            Err(udp::SendError::BufferFull) => Err(SocketError::WouldBlock),
            Err(udp::SendError::Unaddressable) => Err(SocketError::InvalidArgument),
        }
    }

    /// Reads bytes from a connected TCP socket or bound UDP socket.
    pub fn recv(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<usize, SocketError> {
        self.recvfrom(id, buf, flags).map(|(n, _)| n)
    }

    /// Reads bytes and, when available, the peer address.
    pub fn recvfrom(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        self.sync_slot_state(slot_idx, None);

        let is_tcp = self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_tcp();

        let res = if is_tcp {
            self.recv_tcp(slot_idx, buf, flags)
        } else {
            self.recv_udp(slot_idx, buf, flags)
        };
        self.refresh_cached_readiness(slot_idx);
        res
    }

    fn recv_tcp(
        &mut self,
        slot_idx: usize,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        let (
            handle,
            shutdown_rd,
            was_connected,
            peer_closed,
            reset_detected,
            last_peer,
            pending_err,
        ) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => return Err(SocketError::NotConnected),
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    was_connected,
                    peer_closed,
                    reset_detected,
                    last_peer,
                    ..
                } => (
                    *handle,
                    entry.shutdown_rd,
                    *was_connected,
                    *peer_closed,
                    *reset_detected,
                    *last_peer,
                    entry.pending_error,
                ),
                SocketProtocolState::Udp { .. } => unreachable!(),
            }
        };

        if shutdown_rd {
            return Ok((0, last_peer));
        }

        let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);
        let st = sock.state();
        let peer = sock
            .remote_endpoint()
            .and_then(SocketAddrV4::from_ip_endpoint)
            .or(last_peer);

        if sock.can_recv() {
            if buf.is_empty() {
                return Ok((0, peer));
            }
            let copied = if flags.peek {
                match sock.peek(buf.len()) {
                    Ok(src) => {
                        let n = src.len().min(buf.len());
                        buf[..n].copy_from_slice(&src[..n]);
                        n
                    }
                    Err(tcp::RecvError::Finished) => 0,
                    Err(tcp::RecvError::InvalidState) => return Err(SocketError::WouldBlock),
                }
            } else {
                match sock.recv_slice(buf) {
                    Ok(n) => n,
                    Err(tcp::RecvError::Finished) => 0,
                    Err(tcp::RecvError::InvalidState) => return Err(SocketError::WouldBlock),
                }
            };
            return Ok((copied, peer));
        }

        if matches!(st, tcp::State::SynSent | tcp::State::SynReceived) {
            return Err(SocketError::WouldBlock);
        }
        if st == tcp::State::Closed {
            if reset_detected {
                return Err(SocketError::ConnectionReset);
            }
            if let Some(err) = pending_err {
                return Err(err);
            }
            if was_connected || peer_closed {
                return Ok((0, peer));
            }
            return Err(SocketError::NotConnected);
        }
        if peer_closed
            || matches!(
                st,
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            )
        {
            return Ok((0, peer));
        }
        if !sock.may_recv() {
            return Err(SocketError::NotConnected);
        }
        Err(SocketError::WouldBlock)
    }

    fn recv_udp(
        &mut self,
        slot_idx: usize,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        let (handle, shutdown_rd, local_addr, connected_peer) = {
            let entry = self.slots[slot_idx]
                .as_ref()
                .ok_or(SocketError::BadFileDescriptor)?;
            match &entry.proto {
                SocketProtocolState::Udp {
                    handle,
                    local_addr,
                    connected_peer,
                } => (*handle, entry.shutdown_rd, *local_addr, *connected_peer),
                SocketProtocolState::Tcp { .. } => unreachable!(),
            }
        };

        if shutdown_rd {
            return Ok((0, connected_peer));
        }
        if local_addr.is_none() {
            return Err(SocketError::WouldBlock);
        }

        let sock = self.sockets.get_mut::<udp::Socket<'_>>(handle);
        if let Some(expected) = connected_peer {
            discard_mismatched_udp_head(sock, expected);
        }

        if flags.peek {
            let (payload, meta) = sock.peek().map_err(|_| SocketError::WouldBlock)?;
            let peer = SocketAddrV4::from_ip_endpoint(meta.endpoint);
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            let ret_len = if flags.trunc { payload.len() } else { copy_len };
            return Ok((ret_len, peer));
        }

        let (ret_len, peer) = {
            let (payload, meta) = sock.recv().map_err(|_| SocketError::WouldBlock)?;
            let peer = SocketAddrV4::from_ip_endpoint(meta.endpoint);
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            let ret_len = if flags.trunc { payload.len() } else { copy_len };
            (ret_len, peer)
        };
        if let Some(expected) = connected_peer {
            discard_mismatched_udp_head(sock, expected);
        }
        Ok((ret_len, peer))
    }

    /// Shuts down part or all of a full-duplex connection.
    pub fn shutdown(&mut self, id: SocketHandleId, how: ShutdownHow) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        self.sync_slot_state(slot_idx, None);

        let shut_rd = matches!(how, ShutdownHow::Read | ShutdownHow::ReadWrite);
        let shut_wr = matches!(how, ShutdownHow::Write | ShutdownHow::ReadWrite);

        let tcp_to_close = match self.slots[slot_idx].as_ref() {
            Some(entry) => match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { .. },
                    ..
                } => return Err(SocketError::NotConnected),
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    was_connected,
                    ..
                } => {
                    let st = self.sockets.get::<tcp::Socket<'_>>(*handle).state();
                    if !*was_connected
                        && matches!(
                            st,
                            tcp::State::Closed | tcp::State::SynSent | tcp::State::SynReceived
                        )
                    {
                        return Err(SocketError::NotConnected);
                    }
                    if shut_wr {
                        Some(*handle)
                    } else {
                        None
                    }
                }
                SocketProtocolState::Udp { connected_peer, .. } => {
                    if connected_peer.is_none() {
                        return Err(SocketError::NotConnected);
                    }
                    None
                }
            },
            None => return Err(SocketError::BadFileDescriptor),
        };

        if let Some(handle) = tcp_to_close {
            self.sockets.get_mut::<tcp::Socket<'_>>(handle).close();
        }
        if let Some(entry) = self.slots[slot_idx].as_mut() {
            if shut_rd {
                entry.shutdown_rd = true;
            }
            if shut_wr {
                entry.shutdown_wr = true;
            }
        }
        self.refresh_cached_readiness(slot_idx);
        Ok(())
    }

    /// Closes a socket, releases or queues its backing `smoltcp` handles, and bumps the slot
    /// generation (wrapping past `0`) so stale handles are rejected with
    /// [`SocketError::BadFileDescriptor`] until the `u32` generation wraps after `2^32 - 1` closes.
    pub fn close(&mut self, id: SocketHandleId) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        let entry = self.slots[slot_idx]
            .take()
            .ok_or(SocketError::BadFileDescriptor)?;
        self.open_count = self.open_count.saturating_sub(1);

        // Advance generation strictly (skipping 0) so reused slots do not alias stale handles.
        let next_gen = self.generations[slot_idx].wrapping_add(1);
        self.generations[slot_idx] = if next_gen == 0 { 1 } else { next_gen };

        let abort_on_close = entry.options.linger_on && entry.options.linger_secs == 0;
        match entry.proto {
            SocketProtocolState::Tcp {
                role,
                local_addr,
                last_peer,
                ..
            } => match role {
                TcpRole::Active { handle } => {
                    let (st, local, remote, send_q) = {
                        let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);
                        let prev = sock.state();
                        let sq = sock.send_queue();
                        let l = sock
                            .local_endpoint()
                            .and_then(SocketAddrV4::from_ip_endpoint)
                            .or(local_addr);
                        let r = sock
                            .remote_endpoint()
                            .and_then(SocketAddrV4::from_ip_endpoint)
                            .or(last_peer);
                        if abort_on_close {
                            sock.abort();
                        } else {
                            sock.close();
                        }
                        (prev, l, r, sq)
                    };
                    if abort_on_close && !matches!(st, tcp::State::Closed | tcp::State::Listen) {
                        self.pending_close.push_back(PendingClose {
                            handle,
                            abort: true,
                            first_seen_ns: None,
                            started_ns: None,
                            last_send_queue: send_q,
                            local,
                            remote,
                        });
                    } else if !abort_on_close
                        && matches!(
                            st,
                            tcp::State::SynReceived
                                | tcp::State::Established
                                | tcp::State::CloseWait
                                | tcp::State::FinWait1
                                | tcp::State::FinWait2
                                | tcp::State::Closing
                                | tcp::State::LastAck
                        )
                    {
                        self.pending_close.push_back(PendingClose {
                            handle,
                            abort: false,
                            first_seen_ns: None,
                            started_ns: None,
                            last_send_queue: send_q,
                            local,
                            remote,
                        });
                    } else {
                        self.remove_socket_handle(handle);
                    }
                }
                TcpRole::Listening {
                    slots,
                    accept_queue,
                    ..
                } => {
                    for s in slots {
                        let h = s.handle;
                        let (st, local, remote, send_q) = {
                            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(h);
                            let prev = sock.state();
                            let sq = sock.send_queue();
                            let l = sock
                                .local_endpoint()
                                .and_then(SocketAddrV4::from_ip_endpoint);
                            let r = sock
                                .remote_endpoint()
                                .and_then(SocketAddrV4::from_ip_endpoint);
                            sock.abort();
                            (prev, l, r, sq)
                        };
                        if matches!(st, tcp::State::Closed | tcp::State::Listen) {
                            self.remove_socket_handle(h);
                        } else {
                            self.pending_close.push_back(PendingClose {
                                handle: h,
                                abort: true,
                                first_seen_ns: None,
                                started_ns: None,
                                last_send_queue: send_q,
                                local,
                                remote,
                            });
                        }
                    }
                    for p in accept_queue {
                        let (st, send_q) = {
                            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(p.handle);
                            let prev = sock.state();
                            let sq = sock.send_queue();
                            sock.abort();
                            (prev, sq)
                        };
                        if st == tcp::State::Closed {
                            self.remove_socket_handle(p.handle);
                        } else {
                            self.pending_close.push_back(PendingClose {
                                handle: p.handle,
                                abort: true,
                                first_seen_ns: None,
                                started_ns: None,
                                last_send_queue: send_q,
                                local: Some(p.local),
                                remote: Some(p.peer),
                            });
                        }
                    }
                }
            },
            SocketProtocolState::Udp { handle, .. } => {
                self.sockets.get_mut::<udp::Socket<'_>>(handle).close();
                self.remove_socket_handle(handle);
            }
        }
        Ok(())
    }

    /// Returns the local IPv4 address and port bound to `id` (or `0.0.0.0:0` if unbound).
    pub fn getsockname(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        let entry = self.entry(id)?;
        Ok(entry
            .bound_local_addr()
            .unwrap_or(SocketAddrV4::UNSPECIFIED))
    }

    /// Returns the remote peer IPv4 address and port for a connected socket.
    pub fn getpeername(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        let entry = self.entry(id)?;
        match &entry.proto {
            SocketProtocolState::Tcp {
                role: TcpRole::Listening { .. },
                ..
            } => Err(SocketError::NotConnected),
            SocketProtocolState::Tcp {
                role: TcpRole::Active { handle },
                last_peer,
                was_connected,
                ..
            } => {
                let sock = self.sockets.get::<tcp::Socket<'_>>(*handle);
                if let Some(ep) = sock
                    .remote_endpoint()
                    .and_then(SocketAddrV4::from_ip_endpoint)
                {
                    return Ok(ep);
                }
                if *was_connected {
                    if let Some(peer) = last_peer {
                        return Ok(*peer);
                    }
                }
                Err(SocketError::NotConnected)
            }
            SocketProtocolState::Udp { connected_peer, .. } => {
                connected_peer.ok_or(SocketError::NotConnected)
            }
        }
    }

    /// Reads a socket option. Reading [`SocketOption::Error`] clears the stored pending error.
    pub fn getsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        let slot_idx = self.validate_handle(id)?;
        self.sync_slot_state(slot_idx, None);
        let entry = self.slots[slot_idx]
            .as_mut()
            .ok_or(SocketError::BadFileDescriptor)?;
        let is_tcp = entry.is_tcp();
        let val = match opt {
            SocketOption::ReuseAddr => SocketOptionValue::Bool(entry.options.reuse_addr),
            SocketOption::ReusePort => SocketOptionValue::Bool(entry.options.reuse_port),
            SocketOption::Broadcast => SocketOptionValue::Bool(entry.options.broadcast),
            SocketOption::KeepAlive => SocketOptionValue::Bool(entry.options.keep_alive),
            SocketOption::Error => {
                let err = entry.pending_error.take().map_or(0, SocketError::to_errno);
                SocketOptionValue::Int(err)
            }
            SocketOption::Type => {
                SocketOptionValue::Int(if is_tcp { SOCK_STREAM } else { SOCK_DGRAM })
            }
            SocketOption::SendBuf => SocketOptionValue::Int(if is_tcp {
                self.config.tcp_tx_buf_bytes.min(i32::MAX as usize) as i32
            } else {
                self.config.udp_tx_buf_bytes.min(i32::MAX as usize) as i32
            }),
            SocketOption::RecvBuf => SocketOptionValue::Int(if is_tcp {
                self.config.tcp_rx_buf_bytes.min(i32::MAX as usize) as i32
            } else {
                self.config.udp_rx_buf_bytes.min(i32::MAX as usize) as i32
            }),
            SocketOption::Linger => SocketOptionValue::Linger {
                onoff: entry.options.linger_on,
                linger_secs: entry.options.linger_secs,
            },
            SocketOption::IpTtl => {
                SocketOptionValue::U32(u32::from(entry.options.hop_limit.unwrap_or(64)))
            }
            SocketOption::IpTos => SocketOptionValue::Int(entry.options.tos),
            SocketOption::IpMtuDiscover => SocketOptionValue::Int(entry.options.mtu_discover),
            SocketOption::IpRecvErr => SocketOptionValue::Int(entry.options.recv_err),
            SocketOption::TcpNoDelay => {
                if !is_tcp {
                    return Err(SocketError::NoProtocolOption);
                }
                SocketOptionValue::Bool(entry.options.nodelay)
            }
            SocketOption::TcpKeepIdle => {
                if !is_tcp {
                    return Err(SocketError::NoProtocolOption);
                }
                SocketOptionValue::U32(entry.options.keep_idle_secs)
            }
            SocketOption::TcpKeepIntvl => {
                if !is_tcp {
                    return Err(SocketError::NoProtocolOption);
                }
                SocketOptionValue::U32(entry.options.keep_intvl_secs)
            }
            SocketOption::TcpKeepCnt => {
                if !is_tcp {
                    return Err(SocketError::NoProtocolOption);
                }
                SocketOptionValue::U32(entry.options.keep_cnt)
            }
            SocketOption::TcpMaxSeg => {
                if !is_tcp {
                    return Err(SocketError::NoProtocolOption);
                }
                SocketOptionValue::U32(u32::from(self.config.ext_mss))
            }
        };
        if opt == SocketOption::Error {
            self.refresh_cached_readiness(slot_idx);
        }
        Ok(val)
    }

    /// Updates a writable socket option.
    pub fn setsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
        value: SocketOptionValue,
    ) -> Result<(), SocketError> {
        let slot_idx = self.validate_handle(id)?;
        let is_tcp = self.slots[slot_idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)?
            .is_tcp();

        let (new_opts, prev_keep_alive) = {
            let entry = self.slots[slot_idx]
                .as_mut()
                .ok_or(SocketError::BadFileDescriptor)?;
            let prev_ka = entry.options.keep_alive;
            match opt {
                SocketOption::ReuseAddr => entry.options.reuse_addr = value.as_bool()?,
                SocketOption::ReusePort => entry.options.reuse_port = value.as_bool()?,
                SocketOption::Broadcast => entry.options.broadcast = value.as_bool()?,
                SocketOption::KeepAlive => entry.options.keep_alive = value.as_bool()?,
                SocketOption::Linger => match value {
                    SocketOptionValue::Linger { onoff, linger_secs } => {
                        entry.options.linger_on = onoff;
                        entry.options.linger_secs = linger_secs;
                    }
                    _ => return Err(SocketError::InvalidArgument),
                },
                SocketOption::IpTtl => {
                    let ttl = value.as_u32()?;
                    if ttl == 0 || ttl > 255 {
                        return Err(SocketError::InvalidArgument);
                    }
                    entry.options.hop_limit = Some(ttl as u8);
                }
                SocketOption::IpTos => {
                    entry.options.tos = value.kept(opt, is_tcp, entry.options.tos)?;
                }
                SocketOption::IpMtuDiscover => {
                    entry.options.mtu_discover = value.kept(opt, is_tcp, 0)?;
                }
                SocketOption::IpRecvErr => {
                    entry.options.recv_err = value.kept(opt, is_tcp, 0)?;
                }
                SocketOption::TcpNoDelay => {
                    if !is_tcp {
                        return Err(SocketError::NoProtocolOption);
                    }
                    entry.options.nodelay = value.as_bool()?;
                }
                SocketOption::TcpKeepIdle => {
                    if !is_tcp {
                        return Err(SocketError::NoProtocolOption);
                    }
                    let secs = value.as_u32()?;
                    if secs == 0 || secs > 32_767 {
                        return Err(SocketError::InvalidArgument);
                    }
                    entry.options.keep_idle_secs = secs;
                }
                SocketOption::TcpKeepIntvl => {
                    if !is_tcp {
                        return Err(SocketError::NoProtocolOption);
                    }
                    let secs = value.as_u32()?;
                    if secs == 0 || secs > 32_767 {
                        return Err(SocketError::InvalidArgument);
                    }
                    entry.options.keep_intvl_secs = secs;
                }
                SocketOption::TcpKeepCnt => {
                    if !is_tcp {
                        return Err(SocketError::NoProtocolOption);
                    }
                    let cnt = value.as_u32()?;
                    if cnt == 0 || cnt > 127 {
                        return Err(SocketError::InvalidArgument);
                    }
                    entry.options.keep_cnt = cnt;
                }
                SocketOption::SendBuf | SocketOption::RecvBuf => {
                    // Ring capacities are strictly bounded by SocketTableConfig; accept non-negative
                    // hints as no-ops while keeping buffers bounded.
                    let _ = value.as_u32()?;
                }
                SocketOption::Error | SocketOption::Type | SocketOption::TcpMaxSeg => {
                    return Err(SocketError::NoProtocolOption);
                }
            }
            (entry.options, prev_ka)
        };

        // Update active TCP keepalive timers when keepalive options change.
        if matches!(
            opt,
            SocketOption::KeepAlive
                | SocketOption::TcpKeepIdle
                | SocketOption::TcpKeepIntvl
                | SocketOption::TcpKeepCnt
        ) {
            if let Some(entry) = self.slots[slot_idx].as_mut() {
                if let SocketProtocolState::Tcp {
                    role: TcpRole::Active { .. },
                    keepalive_idle_since_ns,
                    keepalive_probes_sent,
                    keepalive_last_probe_ns,
                    keepalive_next_probe_ns,
                    ..
                } = &mut entry.proto
                {
                    if !new_opts.keep_alive || (opt == SocketOption::KeepAlive && !prev_keep_alive)
                    {
                        *keepalive_idle_since_ns = None;
                        *keepalive_probes_sent = 0;
                        *keepalive_last_probe_ns = None;
                        *keepalive_next_probe_ns = None;
                    } else if *keepalive_probes_sent == 0 {
                        if let Some(s) = *keepalive_idle_since_ns {
                            let idle_ns = u64::from(new_opts.keep_idle_secs.max(1))
                                .saturating_mul(1_000_000_000);
                            *keepalive_next_probe_ns = Some(s.saturating_add(idle_ns));
                        }
                    } else if let Some(lp) = *keepalive_last_probe_ns {
                        let intvl_ns = u64::from(new_opts.keep_intvl_secs.max(1))
                            .saturating_mul(1_000_000_000);
                        *keepalive_next_probe_ns = Some(lp.saturating_add(intvl_ns));
                    }
                }
            }
        }

        // Propagate live options into the backing smoltcp socket(s).
        match self.slots[slot_idx].as_ref().map(|e| &e.proto) {
            Some(SocketProtocolState::Tcp {
                role: TcpRole::Active { handle },
                ..
            }) => {
                let sock = self.sockets.get_mut::<tcp::Socket<'_>>(*handle);
                apply_tcp_options(sock, new_opts);
            }
            Some(SocketProtocolState::Tcp {
                role: TcpRole::Listening { slots, .. },
                ..
            }) => {
                for s in slots {
                    let sock = self.sockets.get_mut::<tcp::Socket<'_>>(s.handle);
                    apply_tcp_listener_options(
                        sock,
                        new_opts,
                        self.config.tcp_handshake_timeout_ns,
                    );
                }
            }
            Some(SocketProtocolState::Udp { handle, .. }) => {
                let sock = self.sockets.get_mut::<udp::Socket<'_>>(*handle);
                sock.set_hop_limit(new_opts.hop_limit);
            }
            None => {}
        }
        Ok(())
    }

    /// Returns Linux-compatible `EPOLL*` readiness bits for `id`.
    pub fn poll_readiness(&self, id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        let slot_idx = self.validate_handle(id)?;
        Ok(self.compute_readiness_slot(slot_idx))
    }

    fn compute_readiness_slot(&self, slot_idx: usize) -> SocketReadiness {
        let Some(entry) = self.slots[slot_idx].as_ref() else {
            return SocketReadiness::EMPTY;
        };
        let mut ev = SocketReadiness::EMPTY;
        if entry.pending_error.is_some() {
            ev |= SocketReadiness::ERR;
        }
        match &entry.proto {
            SocketProtocolState::Tcp {
                role:
                    TcpRole::Listening {
                        slots,
                        accept_queue,
                        ..
                    },
                ..
            } => {
                let has_ready = !accept_queue.is_empty()
                    || slots.iter().any(|s| {
                        is_acceptable_state(self.sockets.get::<tcp::Socket<'_>>(s.handle).state())
                    });
                if has_ready {
                    ev |= SocketReadiness::READABLE;
                }
                ev
            }
            SocketProtocolState::Tcp {
                role: TcpRole::Active { handle },
                connecting,
                was_connected,
                peer_closed,
                reset_detected,
                ..
            } => {
                let sock = self.sockets.get::<tcp::Socket<'_>>(*handle);
                let st = sock.state();
                match st {
                    tcp::State::SynSent | tcp::State::SynReceived => ev,
                    tcp::State::Established => {
                        if sock.can_recv() || entry.shutdown_rd {
                            ev |= SocketReadiness::READABLE;
                        }
                        if sock.can_send() && !entry.shutdown_wr {
                            ev |= SocketReadiness::WRITABLE;
                        }
                        if entry.shutdown_rd {
                            ev |= SocketReadiness::RDHUP;
                        }
                        if entry.shutdown_rd && entry.shutdown_wr {
                            ev |= SocketReadiness::HUP;
                        }
                        ev
                    }
                    tcp::State::CloseWait => {
                        ev |= SocketReadiness::READABLE | SocketReadiness::RDHUP;
                        if sock.can_send() && !entry.shutdown_wr {
                            ev |= SocketReadiness::WRITABLE;
                        }
                        if entry.shutdown_wr {
                            ev |= SocketReadiness::HUP;
                        }
                        ev
                    }
                    tcp::State::FinWait1 | tcp::State::FinWait2 => {
                        if sock.can_recv() || entry.shutdown_rd {
                            ev |= SocketReadiness::READABLE;
                        }
                        if entry.shutdown_rd {
                            ev |= SocketReadiness::RDHUP;
                        }
                        ev
                    }
                    tcp::State::Closing | tcp::State::LastAck | tcp::State::TimeWait => {
                        ev |= SocketReadiness::READABLE
                            | SocketReadiness::RDHUP
                            | SocketReadiness::HUP;
                        ev
                    }
                    tcp::State::Closed => {
                        if *reset_detected || entry.pending_error.is_some() {
                            ev |= SocketReadiness::READABLE
                                | SocketReadiness::WRITABLE
                                | SocketReadiness::HUP
                                | SocketReadiness::RDHUP;
                        } else if *was_connected || *peer_closed || *connecting {
                            ev |= SocketReadiness::READABLE
                                | SocketReadiness::WRITABLE
                                | SocketReadiness::RDHUP
                                | SocketReadiness::HUP;
                        } else {
                            ev |= SocketReadiness::HUP;
                        }
                        ev
                    }
                    tcp::State::Listen => ev,
                }
            }
            SocketProtocolState::Udp { handle, .. } => {
                let sock = self.sockets.get::<udp::Socket<'_>>(*handle);
                if sock.can_recv() || entry.shutdown_rd {
                    ev |= SocketReadiness::READABLE;
                }
                if sock.can_send() && !entry.shutdown_wr {
                    ev |= SocketReadiness::WRITABLE;
                }
                if entry.shutdown_rd {
                    ev |= SocketReadiness::RDHUP;
                }
                if entry.shutdown_rd && entry.shutdown_wr {
                    ev |= SocketReadiness::HUP;
                }
                ev
            }
        }
    }

    fn sync_slot_state(&mut self, slot_idx: usize, poll_now_ns: Option<u64>) {
        self.sync_slot_state_with_keepalive(slot_idx, poll_now_ns, &[], &[], false);
    }

    fn sync_slot_state_with_keepalive(
        &mut self,
        slot_idx: usize,
        poll_now_ns: Option<u64>,
        rx_tcp_peers: &[(SocketAddrV4, SocketAddrV4)],
        tx_tcp_keepalives: &[(SocketAddrV4, SocketAddrV4)],
        keepalive_armed: bool,
    ) {
        enum ListenerAction {
            None,
            Refill {
                endpoint: SocketAddrV4,
                backlog: usize,
                opts: SocketOptions,
            },
        }

        let handshake_timeout_ns = self.config.tcp_handshake_timeout_ns;
        let mut listener_action = ListenerAction::None;
        if let Some(entry) = self.slots[slot_idx].as_mut() {
            match &mut entry.proto {
                SocketProtocolState::Tcp {
                    role:
                        TcpRole::Listening {
                            backlog,
                            endpoint,
                            slots,
                            accept_queue,
                        },
                    ..
                } => {
                    let listen_ep = endpoint.to_listen_endpoint();
                    let mut idx = 0;
                    while idx < slots.len() {
                        let h = slots[idx].handle;
                        let sock = self.sockets.get_mut::<tcp::Socket<'_>>(h);
                        let st = sock.state();
                        if is_acceptable_state(st) {
                            // Clear the listener handshake timeout once established so unaccepted
                            // connections in accept_queue do not die after tcp_handshake_timeout_ns.
                            sock.set_timeout(None);
                            let local = sock
                                .local_endpoint()
                                .and_then(SocketAddrV4::from_ip_endpoint)
                                .unwrap_or(*endpoint);
                            let peer = sock
                                .remote_endpoint()
                                .and_then(SocketAddrV4::from_ip_endpoint)
                                .unwrap_or(SocketAddrV4::UNSPECIFIED);
                            slots.swap_remove(idx);
                            accept_queue.push_back(PendingAccepted {
                                handle: h,
                                local,
                                peer,
                            });
                            continue;
                        }
                        if st == tcp::State::SynReceived {
                            if let Some(now_ns) = poll_now_ns {
                                match slots[idx].syn_received_at_ns {
                                    None => slots[idx].syn_received_at_ns = Some(now_ns),
                                    Some(since)
                                        if now_ns.saturating_sub(since) >= handshake_timeout_ns =>
                                    {
                                        sock.abort();
                                        let _ = sock.listen(listen_ep);
                                        slots[idx].syn_received_at_ns = None;
                                    }
                                    Some(_) => {}
                                }
                            }
                        } else if st == tcp::State::Listen {
                            slots[idx].syn_received_at_ns = None;
                        } else if matches!(st, tcp::State::Closed | tcp::State::TimeWait) {
                            sock.abort();
                            let _ = sock.listen(listen_ep);
                            slots[idx].syn_received_at_ns = None;
                        }
                        idx += 1;
                    }
                    if slots.len() + accept_queue.len() < *backlog {
                        listener_action = ListenerAction::Refill {
                            endpoint: *endpoint,
                            backlog: *backlog,
                            opts: entry.options,
                        };
                    }
                }
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    last_state,
                    connecting,
                    was_connected,
                    peer_closed,
                    reset_detected,
                    timeout_armed,
                    timeout_started_ns,
                    last_send_queue,
                    last_recv_queue,
                    keepalive_idle_since_ns,
                    keepalive_probes_sent,
                    keepalive_last_probe_ns,
                    keepalive_next_probe_ns,
                    local_addr,
                    last_peer,
                    ..
                } => {
                    let (st, cur_send_q, cur_recv_q, local_ep, remote_ep, tuple_cleared) = {
                        let sock = self.sockets.get::<tcp::Socket<'_>>(*handle);
                        let lep = sock.local_endpoint();
                        let ep = sock.remote_endpoint();
                        (
                            sock.state(),
                            sock.send_queue(),
                            sock.recv_queue(),
                            lep.and_then(SocketAddrV4::from_ip_endpoint).or(*local_addr),
                            ep.and_then(SocketAddrV4::from_ip_endpoint),
                            ep.is_none(),
                        )
                    };
                    if let Some(ep) = remote_ep {
                        *last_peer = Some(ep);
                    }
                    if matches!(
                        st,
                        tcp::State::Established
                            | tcp::State::CloseWait
                            | tcp::State::FinWait1
                            | tcp::State::FinWait2
                            | tcp::State::Closing
                            | tcp::State::LastAck
                            | tcp::State::TimeWait
                    ) {
                        *was_connected = true;
                    }
                    if matches!(
                        st,
                        tcp::State::CloseWait
                            | tcp::State::Closing
                            | tcp::State::LastAck
                            | tcp::State::TimeWait
                    ) {
                        *peer_closed = true;
                    }

                    // Track and enforce TCP keepalive probes (KEEPIDLE -> KEEPINTVL * KEEPCNT).
                    let mut keepalive_aborted = false;
                    if let Some(now_ns) = poll_now_ns {
                        if entry.options.keep_alive && st == tcp::State::Established {
                            let idle_ns = u64::from(entry.options.keep_idle_secs.max(1))
                                .saturating_mul(1_000_000_000);
                            let intvl_ns = u64::from(entry.options.keep_intvl_secs.max(1))
                                .saturating_mul(1_000_000_000);
                            let peer_rx = remote_ep
                                .zip(local_ep)
                                .is_some_and(|(rem, loc)| rx_tcp_peers.contains(&(rem, loc)));
                            let activity = *last_state != tcp::State::Established
                                || cur_recv_q > *last_recv_queue
                                || cur_send_q < *last_send_queue
                                || peer_rx;
                            if activity || keepalive_idle_since_ns.is_none() {
                                *keepalive_idle_since_ns = Some(now_ns);
                                *keepalive_probes_sent = 0;
                                *keepalive_last_probe_ns = None;
                                *keepalive_next_probe_ns = Some(now_ns.saturating_add(idle_ns));
                            } else if cur_send_q > 0 {
                                // Do not abort or probe while outbound data awaits ACK; TCP's
                                // progress timeout governs active TX, and idle restarts on ACK.
                            } else if *keepalive_probes_sent >= entry.options.keep_cnt {
                                if keepalive_next_probe_ns.is_some_and(|due| now_ns >= due) {
                                    self.sockets.get_mut::<tcp::Socket<'_>>(*handle).abort();
                                    *reset_detected = true;
                                    entry.pending_error = Some(SocketError::TimedOut);
                                    *timeout_armed = false;
                                    *timeout_started_ns = None;
                                    *keepalive_idle_since_ns = None;
                                    *keepalive_probes_sent = 0;
                                    *keepalive_last_probe_ns = None;
                                    *keepalive_next_probe_ns = None;
                                    *last_send_queue = 0;
                                    *last_recv_queue = 0;
                                    *last_state = tcp::State::Closed;
                                    keepalive_aborted = true;
                                }
                            } else if keepalive_armed
                                && local_ep.zip(remote_ep).is_some_and(|(loc, rem)| {
                                    tx_tcp_keepalives.contains(&(loc, rem))
                                })
                            {
                                *keepalive_probes_sent = keepalive_probes_sent.saturating_add(1);
                                *keepalive_last_probe_ns = Some(now_ns);
                                *keepalive_next_probe_ns = Some(now_ns.saturating_add(intvl_ns));
                            }
                        } else {
                            *keepalive_idle_since_ns = None;
                            *keepalive_probes_sent = 0;
                            *keepalive_last_probe_ns = None;
                            *keepalive_next_probe_ns = None;
                        }
                    }

                    if keepalive_aborted {
                        // Fall through to refresh_cached_readiness so waiters wake with ETIMEDOUT.
                    } else if st == tcp::State::Closed && *last_state != tcp::State::Closed {
                        let timed_out = !tuple_cleared
                            || (*timeout_armed
                                && poll_now_ns.is_some_and(|now_ns| {
                                    timeout_started_ns.is_some_and(|start| {
                                        now_ns.saturating_sub(start) >= entry.options.tcp_timeout_ns
                                    })
                                }));
                        if !*was_connected && (*connecting || *last_state == tcp::State::SynSent) {
                            let err = if timed_out {
                                SocketError::TimedOut
                            } else {
                                SocketError::ConnectionRefused
                            };
                            *reset_detected = true;
                            entry.pending_error = Some(err);
                        } else if matches!(
                            *last_state,
                            tcp::State::Established
                                | tcp::State::SynReceived
                                | tcp::State::FinWait1
                                | tcp::State::FinWait2
                                | tcp::State::CloseWait
                                | tcp::State::Closing
                        ) {
                            let err = if timed_out {
                                SocketError::TimedOut
                            } else {
                                SocketError::ConnectionReset
                            };
                            *reset_detected = true;
                            entry.pending_error = Some(err);
                        }
                        *timeout_armed = false;
                        *timeout_started_ns = None;
                        *last_state = st;
                    } else if st == tcp::State::Closed {
                        *timeout_armed = false;
                        *timeout_started_ns = None;
                        *last_state = st;
                    } else if !needs_tcp_progress_timeout(st, cur_send_q) {
                        *timeout_armed = false;
                        *timeout_started_ns = None;
                        *last_send_queue = cur_send_q;
                        *last_recv_queue = cur_recv_q;
                        *last_state = st;
                    } else if let Some(now_ns) = poll_now_ns {
                        if !*timeout_armed || timeout_started_ns.is_none() {
                            *timeout_armed = true;
                            *timeout_started_ns = Some(now_ns);
                            *last_send_queue = cur_send_q;
                            *last_recv_queue = cur_recv_q;
                            *last_state = st;
                        } else if st != *last_state
                            || cur_send_q < *last_send_queue
                            || cur_recv_q > *last_recv_queue
                        {
                            *timeout_started_ns = Some(now_ns);
                            *last_send_queue = cur_send_q;
                            *last_recv_queue = cur_recv_q;
                            *last_state = st;
                        } else if timeout_started_ns.is_some_and(|start| {
                            now_ns.saturating_sub(start) >= entry.options.tcp_timeout_ns
                        }) {
                            self.sockets.get_mut::<tcp::Socket<'_>>(*handle).abort();
                            *reset_detected = true;
                            entry.pending_error = Some(SocketError::TimedOut);
                            *timeout_armed = false;
                            *timeout_started_ns = None;
                            *last_send_queue = 0;
                            *last_recv_queue = 0;
                            *last_state = tcp::State::Closed;
                        } else {
                            *last_send_queue = cur_send_q;
                            *last_recv_queue = cur_recv_q;
                            *last_state = st;
                        }
                    } else {
                        // Op-triggered sync outside poll(): never stamp or evaluate deadlines.
                        *timeout_armed = true;
                        *last_send_queue = cur_send_q;
                        *last_recv_queue = cur_recv_q;
                        *last_state = st;
                    }
                }
                SocketProtocolState::Udp {
                    handle,
                    connected_peer: Some(expected),
                    ..
                } => {
                    let sock = self.sockets.get_mut::<udp::Socket<'_>>(*handle);
                    discard_mismatched_udp_head(sock, *expected);
                }
                SocketProtocolState::Udp {
                    connected_peer: None,
                    ..
                } => {}
            }
        }

        if let ListenerAction::Refill {
            endpoint,
            backlog,
            opts,
        } = listener_action
        {
            let listen_ep = endpoint.to_listen_endpoint();
            while let Some(SocketEntry {
                proto:
                    SocketProtocolState::Tcp {
                        role:
                            TcpRole::Listening {
                                slots,
                                accept_queue,
                                ..
                            },
                        ..
                    },
                ..
            }) = self.slots[slot_idx].as_ref()
            {
                let current_total = slots.len() + accept_queue.len();
                if current_total >= backlog || !(self.has_memory)() {
                    break;
                }
                if !self.can_alloc_extra_listener_slot() {
                    if let Some(old) = self.pending_close.pop_front() {
                        self.remove_socket_handle(old.handle);
                    } else {
                        break;
                    }
                }
                if !self.can_alloc_extra_listener_slot() {
                    break;
                }
                let Ok(h) = self.add_tcp_listener_extra_socket(opts) else {
                    break;
                };
                let sock = self.sockets.get_mut::<tcp::Socket<'_>>(h);
                if sock.listen(listen_ep).is_err() {
                    self.remove_socket_handle(h);
                    break;
                }
                if let Some(SocketEntry {
                    proto:
                        SocketProtocolState::Tcp {
                            role: TcpRole::Listening { slots, .. },
                            ..
                        },
                    ..
                }) = self.slots[slot_idx].as_mut()
                {
                    slots.push(ListenerSlot {
                        handle: h,
                        syn_received_at_ns: None,
                    });
                } else {
                    self.remove_socket_handle(h);
                    break;
                }
            }
        }
    }

    fn refresh_cached_readiness(&mut self, slot_idx: usize) {
        let r = self.compute_readiness_slot(slot_idx);
        if let Some(entry) = self.slots[slot_idx].as_mut() {
            entry.last_readiness = r;
        }
    }

    fn ensure_udp_bound(&mut self, slot_idx: usize) -> Result<(), SocketError> {
        let (handle, local_addr) = match self.slots[slot_idx].as_ref() {
            Some(SocketEntry {
                proto:
                    SocketProtocolState::Udp {
                        handle, local_addr, ..
                    },
                ..
            }) => (*handle, *local_addr),
            _ => return Err(SocketError::BadFileDescriptor),
        };
        if local_addr.is_some() {
            return Ok(());
        }
        let port = self.alloc_ephemeral_port(false, [0, 0, 0, 0])?;
        let ep = SocketAddrV4::new([0, 0, 0, 0], port);
        self.sockets
            .get_mut::<udp::Socket<'_>>(handle)
            .bind(ep.to_listen_endpoint())
            .map_err(|_| SocketError::AddressNotAvailable)?;
        if let Some(SocketEntry {
            proto: SocketProtocolState::Udp { local_addr, .. },
            ..
        }) = self.slots[slot_idx].as_mut()
        {
            *local_addr = Some(ep);
        }
        Ok(())
    }

    fn can_alloc_extra_listener_slot(&self) -> bool {
        let reserved_for_future_handles = self.config.max_sockets.saturating_sub(self.open_count);
        self.backing_socket_count
            .saturating_add(1)
            .saturating_add(reserved_for_future_handles)
            <= self.config.max_backing_sockets()
    }

    fn reclaim_idle_listener_slot(&mut self) -> bool {
        for slot in &mut self.slots {
            let Some(entry) = slot.as_mut() else {
                continue;
            };
            let SocketProtocolState::Tcp {
                role: TcpRole::Listening { slots, .. },
                ..
            } = &mut entry.proto
            else {
                continue;
            };
            if slots.len() <= 1 {
                continue;
            }
            if let Some(pos) = slots.iter().position(|s| {
                self.sockets.get::<tcp::Socket<'_>>(s.handle).state() == tcp::State::Listen
            }) {
                let removed = slots.swap_remove(pos);
                let _ = self.sockets.remove(removed.handle);
                self.backing_socket_count = self.backing_socket_count.saturating_sub(1);
                return true;
            }
        }
        false
    }

    fn ensure_backing_slot_for_handle(&mut self) -> Result<(), SocketError> {
        if self.backing_socket_count < self.config.max_backing_sockets() {
            return Ok(());
        }
        if let Some(old) = self.pending_close.pop_front() {
            self.remove_socket_handle(old.handle);
            return Ok(());
        }
        if self.reclaim_idle_listener_slot() {
            return Ok(());
        }
        Err(SocketError::NoBufferSpace)
    }

    fn ensure_backing_slot_for_listener_extra(&mut self) -> Result<(), SocketError> {
        if self.can_alloc_extra_listener_slot() {
            return Ok(());
        }
        Err(SocketError::NoBufferSpace)
    }

    fn add_tcp_socket(&mut self, opts: SocketOptions) -> Result<SocketHandle, SocketError> {
        self.ensure_backing_slot_for_handle()?;
        let rx = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_rx_buf_bytes]);
        let tx = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_tx_buf_bytes]);
        let mut sock = tcp::Socket::new(rx, tx);
        apply_tcp_options(&mut sock, opts);
        let handle = self.sockets.add(sock);
        self.backing_socket_count += 1;
        Ok(handle)
    }

    fn add_tcp_listener_extra_socket(
        &mut self,
        opts: SocketOptions,
    ) -> Result<SocketHandle, SocketError> {
        self.ensure_backing_slot_for_listener_extra()?;
        let rx = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_rx_buf_bytes]);
        let tx = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_tx_buf_bytes]);
        let mut sock = tcp::Socket::new(rx, tx);
        apply_tcp_listener_options(&mut sock, opts, self.config.tcp_handshake_timeout_ns);
        let handle = self.sockets.add(sock);
        self.backing_socket_count += 1;
        Ok(handle)
    }

    fn add_udp_socket(&mut self, opts: SocketOptions) -> Result<SocketHandle, SocketError> {
        self.ensure_backing_slot_for_handle()?;
        let rx = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.config.udp_rx_packets],
            vec![0u8; self.config.udp_rx_buf_bytes],
        );
        let tx = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.config.udp_tx_packets],
            vec![0u8; self.config.udp_tx_buf_bytes],
        );
        let mut sock = udp::Socket::new(rx, tx);
        sock.set_hop_limit(opts.hop_limit);
        let handle = self.sockets.add(sock);
        self.backing_socket_count += 1;
        Ok(handle)
    }

    fn remove_socket_handle(&mut self, handle: SocketHandle) {
        let _ = self.sockets.remove(handle);
        self.backing_socket_count = self.backing_socket_count.saturating_sub(1);
    }

    fn find_free_slot(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }

    fn validate_handle(&self, id: SocketHandleId) -> Result<usize, SocketError> {
        if id.generation() == 0 {
            return Err(SocketError::BadFileDescriptor);
        }
        let idx = id.slot() as usize;
        let entry = self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(SocketError::BadFileDescriptor)?;
        if entry.generation != id.generation() {
            return Err(SocketError::BadFileDescriptor);
        }
        Ok(idx)
    }

    fn entry(&self, id: SocketHandleId) -> Result<&SocketEntry, SocketError> {
        let idx = self.validate_handle(id)?;
        self.slots[idx]
            .as_ref()
            .ok_or(SocketError::BadFileDescriptor)
    }

    fn alloc_ephemeral_port(&mut self, is_tcp: bool, ip: [u8; 4]) -> Result<u16, SocketError> {
        let (start, end) = self.config.ephemeral_port_range;
        let span = usize::from(end) - usize::from(start) + 1;
        for _ in 0..span {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port >= end { start } else { port + 1 };
            let candidate = SocketAddrV4::new(ip, port);
            if !self.has_port_conflict(is_tcp, candidate, false, None) {
                return Ok(port);
            }
        }
        Err(SocketError::AddressNotAvailable)
    }

    fn has_tcp_tuple_conflict(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        exclude_slot: Option<usize>,
    ) -> bool {
        let in_live = self.slots.iter().enumerate().any(|(idx, slot)| {
            if Some(idx) == exclude_slot {
                return false;
            }
            let Some(entry) = slot.as_ref() else {
                return false;
            };
            match &entry.proto {
                SocketProtocolState::Tcp {
                    role: TcpRole::Active { handle },
                    local_addr,
                    last_peer,
                    ..
                } => {
                    let st = self.sockets.get::<tcp::Socket<'_>>(*handle).state();
                    if st == tcp::State::Closed {
                        return false;
                    }
                    *local_addr == Some(local) && *last_peer == Some(remote)
                }
                SocketProtocolState::Tcp {
                    role: TcpRole::Listening { accept_queue, .. },
                    ..
                } => accept_queue
                    .iter()
                    .any(|p| p.local == local && p.peer == remote),
                SocketProtocolState::Udp { .. } => false,
            }
        });
        if in_live {
            return true;
        }
        self.pending_close
            .iter()
            .any(|p| p.local == Some(local) && p.remote == Some(remote))
    }

    fn has_port_conflict(
        &self,
        is_tcp: bool,
        addr: SocketAddrV4,
        reuse_addr: bool,
        exclude_slot: Option<usize>,
    ) -> bool {
        self.slots.iter().enumerate().any(|(idx, slot)| {
            if Some(idx) == exclude_slot {
                return false;
            }
            let Some(entry) = slot.as_ref() else {
                return false;
            };
            if entry.is_tcp() != is_tcp {
                return false;
            }
            let Some(bound) = entry.bound_local_addr() else {
                return false;
            };
            if bound.port != addr.port {
                return false;
            }
            let ip_overlap =
                bound.is_unspecified_ip() || addr.is_unspecified_ip() || bound.ip == addr.ip;
            if !ip_overlap {
                return false;
            }
            if reuse_addr && entry.options.reuse_addr && !entry.is_listening() {
                return false;
            }
            true
        })
    }

    fn has_listener_conflict(&self, addr: SocketAddrV4, exclude_slot: Option<usize>) -> bool {
        self.slots.iter().enumerate().any(|(idx, slot)| {
            if Some(idx) == exclude_slot {
                return false;
            }
            let Some(entry) = slot.as_ref() else {
                return false;
            };
            if !entry.is_listening() {
                return false;
            }
            let Some(bound) = entry.bound_local_addr() else {
                return false;
            };
            bound.port == addr.port
                && (bound.is_unspecified_ip() || addr.is_unspecified_ip() || bound.ip == addr.ip)
        })
    }
}

/// Complete single-stack owner bundling [`L3Interface`], [`NetDevice`], and
/// [`SmoltcpSocketTable`] so [`SocketOps`] can be implemented directly with zero extra arguments.
pub struct SocketStack<T: NetTokenTransport> {
    iface: L3Interface,
    device: NetDevice<T>,
    table: SmoltcpSocketTable,
}

impl<T: NetTokenTransport> SocketStack<T> {
    /// Creates a [`SocketStack`] from an initialized interface, device, and socket table config.
    pub fn new(
        iface: L3Interface,
        mut device: NetDevice<T>,
        config: SocketTableConfig,
    ) -> Result<Self, SocketError> {
        if device.ext_mtu() != config.ext_mtu
            || device.ext_mss() != config.ext_mss
            || iface.ipv4_addr().octets() != config.local_ip
        {
            return Err(SocketError::InvalidArgument);
        }
        let table = SmoltcpSocketTable::new(config)?;
        // Pre-post free Rx buffers so incoming packets never drop with `NoBuffer` on bring-up.
        let _ = device.fill_rx();
        Ok(Self {
            iface,
            device,
            table,
        })
    }

    /// Creates a [`SocketStack`] using default [`SocketTableConfig`] values derived from `iface`.
    pub fn from_interface(iface: L3Interface, device: NetDevice<T>) -> Result<Self, SocketError> {
        let config = SocketTableConfig::from_l3_config(iface.config());
        Self::new(iface, device, config)
    }

    /// See [`SmoltcpSocketTable::set_memory_check`].
    pub fn set_memory_check(&mut self, has_memory: fn() -> bool) {
        self.table.set_memory_check(has_memory);
    }

    /// Polls ingress/egress and reconciles socket readiness at `now_ns`.
    pub fn poll(&mut self, now_ns: u64) -> PollOutcome {
        let _ = self.device.fill_rx();
        let mut outcome = self.table.poll(&mut self.iface, &mut self.device, now_ns);
        if self.device.take_rx_notify() {
            outcome.rx_notify = true;
        }
        outcome
    }

    /// Pre-posts all free Rx buffers onto the underlying transport, returning `true` if a
    /// `VIRTIO_NET` doorbell notify is required.
    pub fn fill_rx(&mut self) -> bool {
        let _ = self.device.fill_rx();
        self.device.take_rx_notify()
    }

    /// Arms `avail.used_event` on both Rx and Tx rings and re-checks `used.idx` before halting.
    ///
    /// Returns `true` if work is already pending and the caller must poll again instead of halting.
    pub fn recheck_before_halt(&self) -> bool {
        self.device.recheck_before_halt().unwrap_or(false)
    }

    /// Borrows the underlying [`L3Interface`].
    pub const fn interface(&self) -> &L3Interface {
        &self.iface
    }

    /// Borrows the underlying [`NetDevice`].
    pub const fn device(&self) -> &NetDevice<T> {
        &self.device
    }

    /// Mutably borrows the underlying [`NetDevice`].
    pub fn device_mut(&mut self) -> &mut NetDevice<T> {
        &mut self.device
    }

    /// Borrows the underlying [`SmoltcpSocketTable`].
    pub const fn table(&self) -> &SmoltcpSocketTable {
        &self.table
    }

    /// Mutably borrows the underlying [`SmoltcpSocketTable`].
    pub fn table_mut(&mut self) -> &mut SmoltcpSocketTable {
        &mut self.table
    }
}

impl<T: NetTokenTransport> SocketOps for SocketStack<T> {
    fn socket(
        &mut self,
        domain: i32,
        sock_type: i32,
        protocol: i32,
    ) -> Result<SocketHandleId, SocketError> {
        self.table.socket(domain, sock_type, protocol)
    }

    fn bind(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        self.table.bind(id, addr)
    }

    fn listen(&mut self, id: SocketHandleId, backlog: usize) -> Result<(), SocketError> {
        self.table.listen(id, backlog)
    }

    fn accept(
        &mut self,
        id: SocketHandleId,
    ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        self.table.accept(id)
    }

    fn connect(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        self.table.connect(&mut self.iface, id, addr)
    }

    fn send(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
    ) -> Result<usize, SocketError> {
        self.table.send(id, data, flags)
    }

    fn sendto(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        self.table.sendto(id, data, flags, dest)
    }

    fn recv(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<usize, SocketError> {
        self.table.recv(id, buf, flags)
    }

    fn recvfrom(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        self.table.recvfrom(id, buf, flags)
    }

    fn shutdown(&mut self, id: SocketHandleId, how: ShutdownHow) -> Result<(), SocketError> {
        self.table.shutdown(id, how)
    }

    fn close(&mut self, id: SocketHandleId) -> Result<(), SocketError> {
        self.table.close(id)
    }

    fn getsockname(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.table.getsockname(id)
    }

    fn getpeername(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.table.getpeername(id)
    }

    fn getsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        self.table.getsockopt(id, opt)
    }

    fn setsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
        value: SocketOptionValue,
    ) -> Result<(), SocketError> {
        self.table.setsockopt(id, opt, value)
    }

    fn poll_readiness(&self, id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        self.table.poll_readiness(id)
    }

    fn max_udp_payload_len(&self) -> usize {
        self.table.max_udp_payload_len()
    }
}

fn is_acceptable_state(st: tcp::State) -> bool {
    matches!(
        st,
        tcp::State::Established
            | tcp::State::CloseWait
            | tcp::State::FinWait1
            | tcp::State::FinWait2
            | tcp::State::Closing
            | tcp::State::LastAck
    )
}

fn timeout_duration(timeout_ns: u64) -> Duration {
    Duration::from_micros((timeout_ns / 1_000).max(1))
}

fn needs_tcp_progress_timeout(st: tcp::State, send_queue: usize) -> bool {
    matches!(
        st,
        tcp::State::SynSent
            | tcp::State::SynReceived
            | tcp::State::FinWait1
            | tcp::State::Closing
            | tcp::State::LastAck
    ) || send_queue > 0
}

fn apply_tcp_options(sock: &mut tcp::Socket<'_>, opts: SocketOptions) {
    sock.set_nagle_enabled(!opts.nodelay);
    sock.set_hop_limit(opts.hop_limit);
    // Do not set smoltcp's receive-inactivity timeout on active sockets: it would kill
    // healthy idle Established connections. Progress timeouts are enforced in sync_slot_state
    // strictly for connecting, closing, and unacked-TX states.
    sock.set_timeout(None);
    // Keepalive probes are scheduled one-shot by SmoltcpSocketTable::poll so idle/intvl/cnt
    // never emit spurious t=0 probes or disconnect responsive idle peers.
    sock.set_keep_alive(None);
}

fn apply_tcp_listener_options(
    sock: &mut tcp::Socket<'_>,
    opts: SocketOptions,
    handshake_timeout_ns: u64,
) {
    sock.set_nagle_enabled(!opts.nodelay);
    sock.set_hop_limit(opts.hop_limit);
    sock.set_timeout(Some(timeout_duration(handshake_timeout_ns)));
    sock.set_keep_alive(None);
}

fn discard_mismatched_udp_head(sock: &mut udp::Socket<'_>, expected: SocketAddrV4) {
    while let Ok((_, meta)) = sock.peek() {
        if SocketAddrV4::from_ip_endpoint(meta.endpoint) == Some(expected) {
            break;
        }
        let _ = sock.recv();
    }
}
