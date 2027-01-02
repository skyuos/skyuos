//! Linux x86-64 socket syscalls over [`net_core::SocketOps`], integrated with [`WaitQueue`] and
//! [`EpollSource`](crate::epoll::EpollSource).
//!
//! Provides `#![no_std]` safe syscall helpers and a generic [`SocketTable<S>`] managing
//! [`OfdKind::Socket`] descriptors, refcounted OFD lifecycles (`dup`/`fork`/`execve` cloexec),
//! big-endian `sockaddr_in` encoding/decoding, `msghdr` scatter-gather I/O, socket options,
//! non-blocking (`-EAGAIN`/`-EINPROGRESS`) and blocking wait queues, and `epoll` readiness
//! propagation.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use net_core::{
    L3Config, NetTokenTransport, PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketAddrV4,
    SocketError, SocketHandleId, SocketOps, SocketOption, SocketOptionValue, SocketReadiness,
    SocketStack, SocketTableConfig,
};

pub use net_core::{
    AF_INET, AF_INET6, AF_UNSPEC, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IP_MTU_DISCOVER,
    IP_RECVERR, IP_TOS, IP_TTL, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOCK_TYPE_MASK, SOL_SOCKET, SO_BROADCAST,
    SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE,
    TCP_KEEPIDLE, TCP_MAXSEG, TCP_NODELAY,
};

use crate::epoll::EpollSource;
use crate::errno::Errno;
use crate::fd_table::{FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags};
use crate::heap::HeapRoom;
use crate::local_socket::{is_local_handle, is_loopback_or_unspec, LocalSocketState};
use crate::scheduler::Scheduler;
use crate::task::TaskId;
use crate::wait_queue::{
    NoopReadinessHook, ObjectIdAlloc, PollEvents, ReadinessHook, WaitQueue, WaitQueueId,
    WaitQueueIdAlloc, WaitQueueKind, WakeSummary, WatcherId,
};

/// Linux `MSG_PEEK`: peek at incoming data without consuming it.
pub const MSG_PEEK: u32 = 0x0002;
/// Linux `MSG_TRUNC`: return real datagram length even when truncated.
pub const MSG_TRUNC: u32 = 0x0020;
/// Linux `MSG_DONTWAIT`: request non-blocking operation for this call only.
pub const MSG_DONTWAIT: u32 = 0x0040;
/// Linux `MSG_ERRQUEUE`: receive an error from the queue that `IP_RECVERR` turns on.
pub const MSG_ERRQUEUE: u32 = 0x2000;
/// Linux `MSG_NOSIGNAL`: suppress `SIGPIPE` on broken stream writes.
pub const MSG_NOSIGNAL: u32 = 0x4000;

/// Valid flags accepted by `sendto`/`sendmsg`.
pub const MSG_VALID_SEND_MASK: u32 = MSG_DONTWAIT | MSG_NOSIGNAL;
/// Valid flags accepted by `recvfrom`/`recvmsg`.
pub const MSG_VALID_RECV_MASK: u32 = MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_ERRQUEUE;

/// Byte length of Linux x86-64 `struct sockaddr_in`.
pub const SOCKADDR_IN_SIZE: usize = 16;
/// Byte length of Linux x86-64 `struct msghdr`.
pub const MSGHDR_SIZE: usize = 56;
/// Byte length of Linux x86-64 `struct mmsghdr`, a `struct msghdr` with the bytes transferred.
pub const MMSGHDR_SIZE: usize = 64;
/// Most messages that one `sendmmsg` or `recvmmsg` transfers (`UIO_MAXIOV`).
pub const MAX_MMSG: usize = 1_024;
/// `IP_TTL` of a new socket.
pub const DEFAULT_IP_TTL: u32 = 64;
/// Byte length of Linux `struct linger`.
pub const LINGER_SIZE: usize = 8;

/// Maximum bytes copied per single socket I/O call.
pub const MAX_SOCKET_IO_BYTES: usize = 65_536;
/// Maximum `listen(2)` backlog accepted from user space (clamped by `net-core` internally).
pub const MAX_LISTEN_BACKLOG_ARG: usize = 1_024;
/// Maximum `iovec` entries allowed in `sendmsg`/`recvmsg` (matching `UIO_MAXIOV`).
pub const MAX_MSG_IOV: usize = 1_024;

/// Maximum simultaneously open user sockets in `agent-kernel`'s 4 MiB heap budget.
pub const AGENT_MAX_SOCKETS: usize = 32;
/// Maximum extra TCP listener backlog slots in `agent-kernel`'s 4 MiB heap budget.
pub const AGENT_MAX_EXTRA_LISTENER_SLOTS: usize = 32;
/// Maximum per-listener TCP backlog in `agent-kernel`.
pub const AGENT_MAX_LISTEN_BACKLOG: usize = 16;
/// Per-socket TCP receive/transmit ring buffer size in `agent-kernel` (8 KiB each = 16 KiB/socket).
pub const AGENT_TCP_BUF_BYTES: usize = 8 * 1024;
/// Per-socket UDP receive/transmit payload ring buffer size in `agent-kernel` (8 KiB each).
pub const AGENT_UDP_BUF_BYTES: usize = 8 * 1024;
/// Worst-case socket ring-buffer budget inside `ostd-hv`'s 4 MiB `DEFAULT_AGENT_HEAP_SIZE`.
pub const AGENT_SOCKET_RING_BUDGET_BYTES: usize = 1024 * 1024;

const _: () = {
    let max_backing = AGENT_MAX_SOCKETS + AGENT_MAX_EXTRA_LISTENER_SLOTS;
    assert!(max_backing * (AGENT_TCP_BUF_BYTES * 2) <= AGENT_SOCKET_RING_BUDGET_BYTES);
    assert!(max_backing * (AGENT_UDP_BUF_BYTES * 2) <= AGENT_SOCKET_RING_BUDGET_BYTES);
};

/// Returns a [`SocketTableConfig`] sized to fit comfortably within `agent-kernel`'s 4 MiB
/// `DEFAULT_AGENT_HEAP_SIZE` (worst-case `(32 + 32) * 16 KiB = 1 MiB` ring buffers).
pub const fn agent_socket_table_config(l3_cfg: &L3Config) -> SocketTableConfig {
    let base = SocketTableConfig::from_l3_config(l3_cfg);
    SocketTableConfig {
        max_sockets: AGENT_MAX_SOCKETS,
        max_listen_backlog: AGENT_MAX_LISTEN_BACKLOG,
        max_extra_listener_slots: AGENT_MAX_EXTRA_LISTENER_SLOTS,
        tcp_rx_buf_bytes: AGENT_TCP_BUF_BYTES,
        tcp_tx_buf_bytes: AGENT_TCP_BUF_BYTES,
        udp_rx_buf_bytes: AGENT_UDP_BUF_BYTES,
        udp_tx_buf_bytes: AGENT_UDP_BUF_BYTES,
        ..base
    }
}

/// Mask of valid `accept4(2)` flags.
pub const ACCEPT4_VALID_FLAGS: u32 = (SOCK_NONBLOCK | SOCK_CLOEXEC) as u32;

/// Extension trait combining [`SocketOps`] with stack polling for `AgentKernel`.
pub trait SocketPollOps: SocketOps {
    /// Polls ingress/egress and reconciles socket readiness at monotonic `now_ns`.
    fn poll(&mut self, now_ns: u64) -> PollOutcome;

    /// Returns the number of open socket handles currently tracked by the stack.
    fn open_socket_count(&self) -> usize;

    /// Returns the number of sockets currently waiting in pending-close teardown.
    fn pending_close_count(&self) -> usize;

    /// Pre-posts all free Rx buffers onto the transport, returning `true` if `EV_VIRTIO_NET`
    /// notification is required.
    fn fill_rx(&mut self) -> bool {
        false
    }

    /// Arms `avail.used_event` on both Rx and Tx rings and re-checks `used.idx` before halting.
    ///
    /// Returns `true` if work is already pending and the caller must poll again instead of halting.
    fn recheck_before_halt(&self) -> bool {
        false
    }
}

impl<T: NetTokenTransport> SocketPollOps for SocketStack<T> {
    fn poll(&mut self, now_ns: u64) -> PollOutcome {
        SocketStack::poll(self, now_ns)
    }

    fn open_socket_count(&self) -> usize {
        self.table().open_socket_count()
    }

    fn pending_close_count(&self) -> usize {
        self.table().pending_close_count()
    }

    fn fill_rx(&mut self) -> bool {
        SocketStack::fill_rx(self)
    }

    fn recheck_before_halt(&self) -> bool {
        SocketStack::recheck_before_halt(self)
    }
}

/// Owned type-erased [`SocketPollOps`] wrapper avoiding orphan-rule conflicts on `Box<dyn ...>`.
pub struct BoxedSocketStack(pub Box<dyn SocketPollOps>);

impl BoxedSocketStack {
    /// Wraps any `'static` [`SocketPollOps`] implementation.
    pub fn new<S: SocketPollOps + 'static>(inner: S) -> Self {
        Self(Box::new(inner))
    }
}

impl SocketOps for BoxedSocketStack {
    fn socket(
        &mut self,
        domain: i32,
        sock_type: i32,
        protocol: i32,
    ) -> Result<SocketHandleId, SocketError> {
        self.0.socket(domain, sock_type, protocol)
    }

    fn bind(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        self.0.bind(id, addr)
    }

    fn listen(&mut self, id: SocketHandleId, backlog: usize) -> Result<(), SocketError> {
        self.0.listen(id, backlog)
    }

    fn accept(
        &mut self,
        id: SocketHandleId,
    ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        self.0.accept(id)
    }

    fn connect(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        self.0.connect(id, addr)
    }

    fn send(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
    ) -> Result<usize, SocketError> {
        self.0.send(id, data, flags)
    }

    fn sendto(
        &mut self,
        id: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        self.0.sendto(id, data, flags, dest)
    }

    fn recv(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<usize, SocketError> {
        self.0.recv(id, buf, flags)
    }

    fn recvfrom(
        &mut self,
        id: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        self.0.recvfrom(id, buf, flags)
    }

    fn shutdown(&mut self, id: SocketHandleId, how: ShutdownHow) -> Result<(), SocketError> {
        self.0.shutdown(id, how)
    }

    fn close(&mut self, id: SocketHandleId) -> Result<(), SocketError> {
        self.0.close(id)
    }

    fn getsockname(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.0.getsockname(id)
    }

    fn getpeername(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.0.getpeername(id)
    }

    fn getsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        self.0.getsockopt(id, opt)
    }

    fn setsockopt(
        &mut self,
        id: SocketHandleId,
        opt: SocketOption,
        value: SocketOptionValue,
    ) -> Result<(), SocketError> {
        self.0.setsockopt(id, opt, value)
    }

    fn poll_readiness(&self, id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        self.0.poll_readiness(id)
    }

    fn max_udp_payload_len(&self) -> usize {
        self.0.max_udp_payload_len()
    }

    fn is_loopback_only(&self) -> bool {
        self.0.is_loopback_only()
    }
}

impl SocketPollOps for BoxedSocketStack {
    fn poll(&mut self, now_ns: u64) -> PollOutcome {
        self.0.poll(now_ns)
    }

    fn open_socket_count(&self) -> usize {
        self.0.open_socket_count()
    }

    fn pending_close_count(&self) -> usize {
        self.0.pending_close_count()
    }

    fn fill_rx(&mut self) -> bool {
        self.0.fill_rx()
    }

    fn recheck_before_halt(&self) -> bool {
        self.0.recheck_before_halt()
    }
}

/// Safe representation of Linux x86-64 `struct sockaddr_in`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SockAddrIn {
    /// Address family (`AF_INET = 2`, host byte order).
    pub family: u16,
    /// Port number in host byte order (encoded big-endian on the wire / ABI).
    pub port: u16,
    /// IPv4 address octets in network byte order.
    pub addr: [u8; 4],
}

impl SockAddrIn {
    /// Creates an `AF_INET` [`SockAddrIn`] from a [`SocketAddrV4`].
    pub const fn from_v4(v4: SocketAddrV4) -> Self {
        Self {
            family: AF_INET as u16,
            port: v4.port,
            addr: v4.ip,
        }
    }

    /// Encodes `self` into the 16-byte Linux `struct sockaddr_in` layout (`sin_port` big-endian).
    pub const fn to_bytes(self) -> [u8; SOCKADDR_IN_SIZE] {
        let fam = self.family.to_le_bytes();
        let port = self.port.to_be_bytes();
        [
            fam[0],
            fam[1],
            port[0],
            port[1],
            self.addr[0],
            self.addr[1],
            self.addr[2],
            self.addr[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    /// Decodes a Linux `struct sockaddr_in` from at least [`SOCKADDR_IN_SIZE`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < SOCKADDR_IN_SIZE {
            return Err(Errno::EINVAL);
        }
        let family = u16::from_le_bytes([bytes[0], bytes[1]]);
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let addr = [bytes[4], bytes[5], bytes[6], bytes[7]];
        Ok(Self { family, port, addr })
    }

    /// Validates `family == AF_INET` and returns the corresponding [`SocketAddrV4`].
    pub const fn to_v4(self) -> Result<SocketAddrV4, Errno> {
        if self.family != AF_INET as u16 {
            return Err(Errno::EAFNOSUPPORT);
        }
        Ok(SocketAddrV4::new(self.addr, self.port))
    }
}

/// Safe representation of Linux x86-64 `struct msghdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MsgHdr {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub msg_iov: u64,
    pub msg_iovlen: u64,
    pub msg_control: u64,
    pub msg_controllen: u64,
    pub msg_flags: i32,
}

impl MsgHdr {
    /// Decodes a 56-byte little-endian Linux x86-64 `struct msghdr`.
    pub fn from_le_bytes(bytes: [u8; MSGHDR_SIZE]) -> Self {
        let msg_name = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let msg_namelen = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let msg_iov = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let msg_iovlen = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let msg_control = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        let msg_controllen = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        let msg_flags = i32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        Self {
            msg_name,
            msg_namelen,
            msg_iov,
            msg_iovlen,
            msg_control,
            msg_controllen,
            msg_flags,
        }
    }

    /// Encodes `self` into the 56-byte little-endian Linux x86-64 `struct msghdr`.
    pub const fn to_le_bytes(self) -> [u8; MSGHDR_SIZE] {
        let name = self.msg_name.to_le_bytes();
        let namelen = self.msg_namelen.to_le_bytes();
        let iov = self.msg_iov.to_le_bytes();
        let iovlen = self.msg_iovlen.to_le_bytes();
        let ctrl = self.msg_control.to_le_bytes();
        let ctrllen = self.msg_controllen.to_le_bytes();
        let flags = self.msg_flags.to_le_bytes();
        [
            name[0], name[1], name[2], name[3], name[4], name[5], name[6], name[7], namelen[0],
            namelen[1], namelen[2], namelen[3], 0, 0, 0, 0, iov[0], iov[1], iov[2], iov[3], iov[4],
            iov[5], iov[6], iov[7], iovlen[0], iovlen[1], iovlen[2], iovlen[3], iovlen[4],
            iovlen[5], iovlen[6], iovlen[7], ctrl[0], ctrl[1], ctrl[2], ctrl[3], ctrl[4], ctrl[5],
            ctrl[6], ctrl[7], ctrllen[0], ctrllen[1], ctrllen[2], ctrllen[3], ctrllen[4],
            ctrllen[5], ctrllen[6], ctrllen[7], flags[0], flags[1], flags[2], flags[3], 0, 0, 0, 0,
        ]
    }
}

/// Decodes Linux `socket(2)` `type` argument into `(base_type, open_flags, fd_flags)`.
pub const fn parse_socket_type_flags(raw_type: i32) -> Result<(i32, OpenFlags, FdFlags), Errno> {
    let base_type = raw_type & SOCK_TYPE_MASK;
    let flag_bits = raw_type & !SOCK_TYPE_MASK;
    if (flag_bits & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut ofd_flags = OpenFlags::RDWR;
    if (flag_bits & SOCK_NONBLOCK) != 0 {
        ofd_flags = ofd_flags.union(OpenFlags::NONBLOCK);
    }
    let fd_flags = if (flag_bits & SOCK_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::EMPTY
    };
    Ok((base_type, ofd_flags, fd_flags))
}

/// Validates Linux `accept4(2)` flags into `(open_flags, fd_flags)`.
pub const fn parse_accept4_flags(flags: u32) -> Result<(OpenFlags, FdFlags), Errno> {
    if (flags & !ACCEPT4_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut ofd_flags = OpenFlags::RDWR;
    if (flags & (SOCK_NONBLOCK as u32)) != 0 {
        ofd_flags = ofd_flags.union(OpenFlags::NONBLOCK);
    }
    let fd_flags = if (flags & (SOCK_CLOEXEC as u32)) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::EMPTY
    };
    Ok((ofd_flags, fd_flags))
}

/// Encodes a [`SocketOptionValue`] into Linux `getsockopt(2)` wire bytes.
pub fn encode_sockopt_value(val: SocketOptionValue) -> Vec<u8> {
    match val {
        SocketOptionValue::Bool(b) => i32::from(b).to_le_bytes().to_vec(),
        SocketOptionValue::Int(i) => i.to_le_bytes().to_vec(),
        SocketOptionValue::U32(u) => u.to_le_bytes().to_vec(),
        SocketOptionValue::Linger { onoff, linger_secs } => {
            let mut out = [0u8; LINGER_SIZE];
            out[0..4].copy_from_slice(&i32::from(onoff).to_le_bytes());
            let secs = linger_secs.min(i32::MAX as u32) as i32;
            out[4..8].copy_from_slice(&secs.to_le_bytes());
            out.to_vec()
        }
    }
}

/// Decodes Linux `setsockopt(2)` wire bytes into a [`SocketOptionValue`] for `opt`.
pub fn decode_sockopt_value(opt: SocketOption, raw: &[u8]) -> Result<SocketOptionValue, Errno> {
    match opt {
        SocketOption::Linger => {
            if raw.len() < LINGER_SIZE {
                return Err(Errno::EINVAL);
            }
            let onoff = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
            let linger = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            if linger < 0 {
                return Err(Errno::EINVAL);
            }
            Ok(SocketOptionValue::Linger {
                onoff,
                linger_secs: linger as u32,
            })
        }
        SocketOption::ReuseAddr
        | SocketOption::ReusePort
        | SocketOption::KeepAlive
        | SocketOption::Broadcast
        | SocketOption::TcpNoDelay => {
            if raw.len() < 4 {
                return Err(Errno::EINVAL);
            }
            let v = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            Ok(SocketOptionValue::Bool(v != 0))
        }
        SocketOption::SendBuf | SocketOption::RecvBuf => {
            if raw.len() < 4 {
                return Err(Errno::EINVAL);
            }
            let v = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            Ok(SocketOptionValue::Int(v))
        }
        SocketOption::IpTtl
        | SocketOption::IpTos
        | SocketOption::IpMtuDiscover
        | SocketOption::IpRecvErr => {
            // These options may also be a single byte.
            let value = match *raw {
                [a, b, c, d, ..] => i32::from_le_bytes([a, b, c, d]),
                [byte, ..] => i32::from(byte),
                [] => 0,
            };
            Ok(match (opt, value) {
                (SocketOption::IpTtl, -1) => SocketOptionValue::U32(DEFAULT_IP_TTL),
                (SocketOption::IpTtl, _) => SocketOptionValue::U32(value as u32),
                _ => SocketOptionValue::Int(value),
            })
        }
        SocketOption::TcpKeepIdle | SocketOption::TcpKeepIntvl | SocketOption::TcpKeepCnt => {
            if raw.len() < 4 {
                return Err(Errno::EINVAL);
            }
            let v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            Ok(SocketOptionValue::U32(v))
        }
        SocketOption::Error | SocketOption::Type | SocketOption::TcpMaxSeg => {
            Err(Errno::ENOPROTOOPT)
        }
    }
}

/// Outcome of a potentially blocking socket operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOpOutcome<T> {
    /// Completed immediately with `T`.
    Ready(T),
    /// Would block on a blocking socket; current task was enqueued on the socket's [`WaitQueue`].
    Blocked,
}

/// Detailed receive result preserving datagram truncation state for `recvmsg(2)` / `recvfrom(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketRecvResult {
    /// Value returned to user space (`real_len` when UDP and input `MSG_TRUNC` is set, else `copy_len`).
    pub ret_len: usize,
    /// Number of bytes written into the caller's buffer (`<= buf.len()`).
    pub copy_len: usize,
    /// Peer address when available (UDP / connected sockets).
    pub peer: Option<SocketAddrV4>,
    /// `true` if a UDP datagram exceeded the caller's buffer capacity (regardless of input `MSG_TRUNC`).
    pub truncated: bool,
}

/// Per-socket kernel record wrapping a `net-core` [`SocketHandleId`] and its [`WaitQueue`].
#[derive(Debug)]
struct SocketEntry {
    handle: SocketHandleId,
    queue_id: WaitQueueId,
    wait_queue: WaitQueue,
    refcount: usize,
    last_readiness: PollEvents,
    sock_type: i32,
    connecting: bool,
}

/// Table owning socket descriptors' [`WaitQueue`]s, refcounts, and underlying `S: SocketOps`.
pub struct SocketTable<S: SocketOps> {
    ops: S,
    local: LocalSocketState,
    id_alloc: ObjectIdAlloc,
    queue_alloc: WaitQueueIdAlloc,
    entries: BTreeMap<ObjectId, SocketEntry>,
    handle_to_obj: BTreeMap<u64, ObjectId>,
    queue_to_obj: BTreeMap<WaitQueueId, ObjectId>,
    wildcard_mirrors: BTreeMap<ObjectId, SocketHandleId>,
    connected_peers: BTreeMap<ObjectId, SocketAddrV4>,
}

impl<S: SocketOps> SocketTable<S> {
    /// Creates an empty [`SocketTable`] wrapping `ops`.
    pub const fn new(ops: S) -> Self {
        Self {
            ops,
            local: LocalSocketState::new(),
            id_alloc: ObjectIdAlloc::new(),
            queue_alloc: WaitQueueIdAlloc::for_kind(WaitQueueKind::Socket),
            entries: BTreeMap::new(),
            handle_to_obj: BTreeMap::new(),
            queue_to_obj: BTreeMap::new(),
            wildcard_mirrors: BTreeMap::new(),
            connected_peers: BTreeMap::new(),
        }
    }

    /// Sets what tells how much of the kernel heap is free. Without room for data that stays in this
    /// machine, sending it fails with [`Errno::ENOBUFS`].
    pub(crate) fn set_heap(&mut self, heap: HeapRoom) {
        self.local.set_heap(heap);
    }

    /// Returns `true` if sending with socket `id` takes kernel heap, because the socket is on
    /// 127.0.0.1, or has to move to the network first.
    ///
    /// The buffers of a network socket have a fixed size. If it is bound to all addresses, it can
    /// send to 127.0.0.1 too, but this returns `false`, because only the call knows where it sends
    /// to. Then there is only the check that [`Self::set_heap`] is for.
    pub(crate) fn needs_heap_to_send(&self, id: ObjectId) -> bool {
        let entry = self.entries.get(&id);
        entry.is_some_and(|entry| is_local_handle(entry.handle))
    }

    /// Borrows the underlying [`SocketOps`] implementation.
    pub const fn ops(&self) -> &S {
        &self.ops
    }

    /// Mutably borrows the underlying [`SocketOps`] implementation.
    pub fn ops_mut(&mut self) -> &mut S {
        &mut self.ops
    }

    /// Returns the number of live socket OFD entries in this table.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no sockets are currently open.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the refcount of socket object `id`, if live.
    pub fn refcount(&self, id: ObjectId) -> Option<usize> {
        self.entries.get(&id).map(|e| e.refcount)
    }

    /// Returns `true` if `fd` refers to a socket with an in-flight TCP `connect`.
    pub fn is_connecting(&self, fds: &FDTable, fd: i32) -> Result<bool, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        Ok(self.entries.get(&id).ok_or(Errno::EBADF)?.connecting)
    }

    /// Removes `tid` from every socket wait queue (used on `EINTR` or cancellation so stale
    /// registrations cannot spuriously wake a task sleeping elsewhere).
    pub fn remove_waiter(&mut self, tid: TaskId) {
        for entry in self.entries.values_mut() {
            entry.wait_queue.remove_waiter(tid);
        }
    }

    /// Mutably borrows the [`WaitQueue`] associated with socket descriptor `fd`.
    pub fn wait_queue_mut_for_fd(
        &mut self,
        fds: &FDTable,
        fd: i32,
    ) -> Result<&mut WaitQueue, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let entry = self.entries.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(&mut entry.wait_queue)
    }

    /// Looks up `(ObjectId, OpenFlags)` for socket descriptor `fd` (`EBADF` / `ENOTSOCK`).
    pub fn lookup_fd(&self, fds: &FDTable, fd: i32) -> Result<(ObjectId, OpenFlags), Errno> {
        let ofd = fds.get(fd)?;
        let OfdKind::Socket(id) = ofd.kind else {
            return Err(Errno::ENOTSOCK);
        };
        if !self.entries.contains_key(&id) {
            return Err(Errno::EBADF);
        }
        Ok((id, ofd.flags()))
    }

    /// Returns the underlying [`SocketHandleId`] for `fd`.
    pub fn handle_for_fd(&self, fds: &FDTable, fd: i32) -> Result<SocketHandleId, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        Ok(self.entries.get(&id).ok_or(Errno::EBADF)?.handle)
    }

    /// Returns the [`WaitQueueId`] associated with socket descriptor `fd`.
    pub fn queue_id_for_fd(&self, fds: &FDTable, fd: i32) -> Result<WaitQueueId, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        Ok(self.entries.get(&id).ok_or(Errno::EBADF)?.queue_id)
    }

    fn poll_readiness_any(&self, handle: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        if is_local_handle(handle) {
            self.local.poll_readiness(handle)
        } else {
            self.ops.poll_readiness(handle)
        }
    }

    fn poll_readiness_obj(
        &self,
        obj_id: ObjectId,
        handle: SocketHandleId,
    ) -> Result<SocketReadiness, SocketError> {
        let mut sr = self.poll_readiness_any(handle)?;
        if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
            let is_dgram = self
                .entries
                .get(&obj_id)
                .is_some_and(|e| e.sock_type == SOCK_DGRAM);
            if is_dgram {
                let external_peer = self
                    .connected_peers
                    .get(&obj_id)
                    .is_some_and(|p| p.ip != [127, 0, 0, 1]);
                if let Ok(mr) = self.local.poll_readiness(mirror_h) {
                    if !external_peer {
                        sr |= mr;
                    } else if mr.contains(SocketReadiness::ERR) {
                        sr |= SocketReadiness::ERR;
                    }
                }
            } else if self.local.is_listening(mirror_h) {
                // For TCP, merge ONLY listener accept (READABLE) readiness from the mirror so
                // outgoing nonblocking connects never receive a false WRITABLE completion.
                if let Ok(mr) = self.local.poll_readiness(mirror_h) {
                    if mr.contains(SocketReadiness::READABLE) {
                        sr |= SocketReadiness::READABLE;
                    }
                }
            }
        }
        Ok(sr)
    }

    /// Drains readiness transitions recorded by local sockets (`127.0.0.1`) and
    /// notifies wait queues and `epoll` watchers immediately.
    pub fn drain_local_dirty<H: ReadinessHook + ?Sized>(
        &mut self,
        mut sched: Option<&mut Scheduler>,
        hook: &mut H,
    ) -> WakeSummary {
        let mut summary = WakeSummary::empty();
        let dirty = self.local.take_dirty();
        for handle in dirty {
            let Some(&obj_id) = self.handle_to_obj.get(&handle.to_u64()) else {
                continue;
            };
            let Some(entry_handle) = self.entries.get(&obj_id).map(|e| e.handle) else {
                continue;
            };
            let Ok(sr) = self.poll_readiness_obj(obj_id, entry_handle) else {
                continue;
            };
            let new_ready = PollEvents::from_bits_truncate(sr.bits());
            if let Some(entry) = self.entries.get_mut(&obj_id) {
                entry.last_readiness = new_ready;
                if let Some(sched) = sched.as_deref_mut() {
                    if !new_ready.is_empty() {
                        summary.extend(entry.wait_queue.notify_with_hook(sched, new_ready, hook));
                    }
                } else if !new_ready.is_empty() {
                    hook.on_ready(entry.queue_id, new_ready);
                }
            }
        }
        summary
    }

    fn promote_local_to_ops(
        &mut self,
        obj_id: ObjectId,
        protocol: i32,
        override_bind: Option<SocketAddrV4>,
    ) -> Result<SocketHandleId, Errno> {
        let old_handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        if !is_local_handle(old_handle) {
            return Ok(old_handle);
        }
        if !self.local.is_promotable_inet(old_handle) {
            return Err(Errno::EINVAL);
        }
        let Some((sock_type, local_addr)) = self.local.peek_for_promotion(old_handle) else {
            return Err(Errno::EBADF);
        };
        // Reject a second explicit bind before allocating a replacement socket.
        if override_bind.is_some() && local_addr.is_some() {
            return Err(Errno::EINVAL);
        }
        let opts = self.local.options_for_promotion(old_handle);
        let new_handle = self
            .ops
            .socket(AF_INET, sock_type, protocol)
            .map_err(Errno::from)?;
        for (opt, val) in &opts {
            if let Err(err) = self.ops.setsockopt(new_handle, *opt, *val) {
                let _ = self.ops.close(new_handle);
                return Err(Errno::from(err));
            }
        }
        if let Some(la) = override_bind.or(local_addr) {
            if let Err(err) = self.ops.bind(new_handle, la) {
                let _ = self.ops.close(new_handle);
                return Err(Errno::from(err));
            }
        }
        // When promoting a wildcard 0.0.0.0 bind to an external NIC, reserve and bind the
        // 127.0.0.1 loopback mirror BEFORE committing the swap so EADDRINUSE rolls back cleanly.
        let mirror_handle = if let Some(la) = override_bind.filter(|a| a.ip == [0, 0, 0, 0]) {
            let actual_port = self
                .ops
                .getsockname(new_handle)
                .map(|a| a.port)
                .unwrap_or(la.port);
            let mh = match self.local.create_inet(sock_type) {
                Ok(h) => h,
                Err(err) => {
                    let _ = self.ops.close(new_handle);
                    return Err(Errno::from(err));
                }
            };
            for (opt, val) in &opts {
                if is_for_mirror(*opt) {
                    if let Err(err) = self.local.setsockopt(mh, *opt, *val) {
                        let _ = self.local.close(mh);
                        let _ = self.ops.close(new_handle);
                        return Err(Errno::from(err));
                    }
                }
            }
            let lo = SocketAddrV4::new([127, 0, 0, 1], actual_port);
            if let Err(err) = self.local.bind(mh, lo) {
                let _ = self.local.close(mh);
                let _ = self.ops.close(new_handle);
                return Err(Errno::from(err));
            }
            Some(mh)
        } else {
            None
        };
        // All steps succeeded; commit swap and retire old local handle.
        let _ = self.local.remove_for_promotion(old_handle);
        self.handle_to_obj.remove(&old_handle.to_u64());
        self.handle_to_obj.insert(new_handle.to_u64(), obj_id);
        if let Some(mh) = mirror_handle {
            self.handle_to_obj.insert(mh.to_u64(), obj_id);
            self.wildcard_mirrors.insert(obj_id, mh);
        }
        if let Some(entry) = self.entries.get_mut(&obj_id) {
            entry.handle = new_handle;
        }
        Ok(new_handle)
    }

    /// Returns the error that the next call on a socket on all addresses has to return because of a
    /// datagram to 127.0.0.1, and forgets it. `ops` doesn't know about it.
    fn take_local_error(&mut self, id: ObjectId) -> Option<SocketError> {
        let mirror = *self.wildcard_mirrors.get(&id)?;
        self.local.take_error(mirror)
    }

    fn insert_entry(&mut self, handle: SocketHandleId, sock_type: i32) -> Result<ObjectId, Errno> {
        let obj_id = self.id_alloc.next_id()?;
        let queue_id = self.queue_alloc.next_id()?;
        let last_readiness = self
            .poll_readiness_any(handle)
            .map(|r| PollEvents::from_bits_truncate(r.bits()))
            .unwrap_or(PollEvents::EMPTY);
        let entry = SocketEntry {
            handle,
            queue_id,
            wait_queue: WaitQueue::new(queue_id),
            refcount: 1,
            last_readiness,
            sock_type,
            connecting: false,
        };
        self.handle_to_obj.insert(handle.to_u64(), obj_id);
        self.queue_to_obj.insert(queue_id, obj_id);
        self.entries.insert(obj_id, entry);
        Ok(obj_id)
    }

    fn remove_and_close_entry<H: ReadinessHook + ?Sized>(
        &mut self,
        obj_id: ObjectId,
        sched: Option<&mut Scheduler>,
        hook: &mut H,
    ) {
        self.connected_peers.remove(&obj_id);
        if let Some(mirror_h) = self.wildcard_mirrors.remove(&obj_id) {
            self.handle_to_obj.remove(&mirror_h.to_u64());
            let _ = self.local.close(mirror_h);
        }
        if let Some(mut entry) = self.entries.remove(&obj_id) {
            self.handle_to_obj.remove(&entry.handle.to_u64());
            self.queue_to_obj.remove(&entry.queue_id);
            let mut sched_opt = sched;
            if let Some(s) = sched_opt.as_deref_mut() {
                let _ = entry.wait_queue.notify_with_hook(s, PollEvents::HUP, hook);
            } else {
                hook.on_ready(entry.queue_id, PollEvents::HUP);
            }
            if is_local_handle(entry.handle) {
                let _ = self.local.close(entry.handle);
                let _ = self.drain_local_dirty(sched_opt, hook);
            } else {
                let _ = self.ops.close(entry.handle);
            }
        }
    }

    /// Increments the refcount for a socket OFD (called across `fork`/`clone` FD table copies).
    pub fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        let OfdKind::Socket(id) = ofd.kind else {
            return Err(Errno::EINVAL);
        };
        let entry = self.entries.get_mut(&id).ok_or(Errno::EBADF)?;
        entry.refcount = entry.refcount.checked_add(1).ok_or(Errno::ENFILE)?;
        Ok(())
    }

    /// Decrements the refcount for a socket OFD, closing the underlying socket when it reaches 0.
    pub fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        let mut hook = NoopReadinessHook;
        self.release_ofd_with_hook(ofd, None, &mut hook);
    }

    /// Like [`Self::release_ofd`], waking waiters/watchers with `POLLHUP` when refcount hits 0.
    pub fn release_ofd_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        ofd: &OpenFileDesc,
        sched: Option<&mut Scheduler>,
        hook: &mut H,
    ) {
        let OfdKind::Socket(id) = ofd.kind else {
            return;
        };
        let should_remove = match self.entries.get_mut(&id) {
            Some(entry) => {
                entry.refcount = entry.refcount.saturating_sub(1);
                entry.refcount == 0
            }
            None => false,
        };
        if should_remove {
            self.remove_and_close_entry(id, sched, hook);
        }
    }

    /// Closes socket descriptor `fd`, destroying the underlying socket only if it was the last ref.
    pub fn close_fd(&mut self, fds: &mut FDTable, fd: i32) -> Result<(), Errno> {
        let mut hook = NoopReadinessHook;
        self.close_fd_with_hook(fds, fd, None, &mut hook)
    }

    /// Like [`Self::close_fd`], waking any blocked tasks/epoll watchers on last-ref close.
    pub fn close_fd_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        sched: Option<&mut Scheduler>,
        hook: &mut H,
    ) -> Result<(), Errno> {
        let _ = self.lookup_fd(fds, fd)?;
        if let Some(closed_ofd) = fds.close(fd)? {
            self.release_ofd_with_hook(&closed_ofd, sched, hook);
        }
        Ok(())
    }

    /// Applies `PollOutcome::readiness_changes`, waking blocked tasks and notifying `epoll`.
    pub fn notify_readiness_changes<H: ReadinessHook + ?Sized>(
        &mut self,
        changes: &[(SocketHandleId, SocketReadiness)],
        sched: &mut Scheduler,
        hook: &mut H,
    ) -> WakeSummary {
        let mut summary = WakeSummary::empty();
        for &(handle, new_sr) in changes {
            let Some(&obj_id) = self.handle_to_obj.get(&handle.to_u64()) else {
                continue;
            };
            let Some(entry) = self.entries.get_mut(&obj_id) else {
                continue;
            };
            let new_ready = PollEvents::from_bits_truncate(new_sr.bits());
            entry.last_readiness = new_ready;
            if entry.connecting
                && new_ready.intersects(PollEvents::OUT | PollEvents::ERR | PollEvents::HUP)
            {
                entry.connecting = false;
            }
            if !new_ready.is_empty() {
                summary.extend(entry.wait_queue.notify_with_hook(sched, new_ready, hook));
            }
        }
        summary
    }

    /// Refreshes readiness of all live sockets and notifies waiters/watchers on any non-empty
    /// readiness or state transition.
    pub fn sync_all_readiness<H: ReadinessHook + ?Sized>(
        &mut self,
        sched: &mut Scheduler,
        hook: &mut H,
    ) -> WakeSummary {
        let mut summary = WakeSummary::empty();
        let handles: Vec<(ObjectId, SocketHandleId)> =
            self.entries.iter().map(|(&id, e)| (id, e.handle)).collect();
        for (obj_id, handle) in handles {
            let Ok(sr) = self.poll_readiness_any(handle) else {
                continue;
            };
            let new_ready = PollEvents::from_bits_truncate(sr.bits());
            if let Some(entry) = self.entries.get_mut(&obj_id) {
                let changed = new_ready != entry.last_readiness;
                entry.last_readiness = new_ready;
                if entry.connecting
                    && new_ready.intersects(PollEvents::OUT | PollEvents::ERR | PollEvents::HUP)
                {
                    entry.connecting = false;
                }
                if changed && !new_ready.is_empty() {
                    summary.extend(entry.wait_queue.notify_with_hook(sched, new_ready, hook));
                }
            }
        }
        summary
    }

    /// Implements Linux `socket(domain, type, protocol)`.
    pub fn sys_socket(
        &mut self,
        fds: &mut FDTable,
        domain: i32,
        raw_type: i32,
        protocol: i32,
    ) -> Result<i32, Errno> {
        let (base_type, ofd_flags, fd_flags) = parse_socket_type_flags(raw_type)?;
        let handle = if domain == AF_INET
            && (base_type == SOCK_STREAM || base_type == SOCK_DGRAM)
            && (protocol == 0
                || (base_type == SOCK_STREAM && protocol == IPPROTO_TCP)
                || (base_type == SOCK_DGRAM && protocol == IPPROTO_UDP))
        {
            self.local.create_inet(base_type).map_err(Errno::from)?
        } else {
            self.ops
                .socket(domain, base_type, protocol)
                .map_err(Errno::from)?
        };
        let obj_id = match self.insert_entry(handle, base_type) {
            Ok(id) => id,
            Err(err) => {
                if is_local_handle(handle) {
                    let _ = self.local.close(handle);
                } else {
                    let _ = self.ops.close(handle);
                }
                return Err(err);
            }
        };
        let ofd = OpenFileDesc::new(OfdKind::Socket(obj_id), ofd_flags);
        match fds.alloc(ofd, fd_flags) {
            Ok(fd) => Ok(fd),
            Err(err) => {
                let mut hook = NoopReadinessHook;
                self.remove_and_close_entry(obj_id, None, &mut hook);
                Err(err)
            }
        }
    }

    /// Implements Linux `bind(fd, addr)`.
    pub fn sys_bind(&mut self, fds: &FDTable, fd: i32, addr: SocketAddrV4) -> Result<(), Errno> {
        let (obj_id, _) = self.lookup_fd(fds, fd)?;
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        if is_local_handle(handle) {
            let keep_local = addr.ip == [127, 0, 0, 1]
                || (addr.ip == [0, 0, 0, 0] && self.ops.is_loopback_only());
            if keep_local {
                self.local.bind(handle, addr).map_err(Errno::from)
            } else {
                let _ = self.promote_local_to_ops(obj_id, 0, Some(addr))?;
                Ok(())
            }
        } else {
            self.ops.bind(handle, addr).map_err(Errno::from)
        }
    }

    /// Implements Linux `listen(fd, backlog)`.
    pub fn sys_listen(&mut self, fds: &FDTable, fd: i32, backlog: i32) -> Result<(), Errno> {
        let (obj_id, _) = self.lookup_fd(fds, fd)?;
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        let capped = if backlog < 0 {
            0
        } else {
            (backlog as usize).min(MAX_LISTEN_BACKLOG_ARG)
        };
        if is_local_handle(handle) {
            self.local.listen(handle, capped).map_err(Errno::from)
        } else {
            self.ops.listen(handle, capped).map_err(Errno::from)?;
            if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
                self.local.listen(mirror_h, capped).map_err(Errno::from)?;
            }
            Ok(())
        }
    }

    /// Implements Linux `accept4(fd, flags)` returning `(new_fd, peer_addr)` or `Blocked`.
    pub fn sys_accept4_for_task(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        flags: u32,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<(i32, SocketAddrV4)>, Errno> {
        let (ofd_flags, fd_flags) = parse_accept4_flags(flags)?;
        let (obj_id, listen_flags) = self.lookup_fd(fds, fd)?;
        if !fds.has_free_slot() {
            return Err(Errno::EMFILE);
        }
        let nonblock = listen_flags.contains(OpenFlags::NONBLOCK);
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        let accept_res = if is_local_handle(handle) {
            self.local.accept(handle)
        } else if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
            match self.local.accept(mirror_h) {
                Err(SocketError::WouldBlock) => self.ops.accept(handle),
                other => other,
            }
        } else {
            self.ops.accept(handle)
        };
        match accept_res {
            Ok((child_handle, peer)) => {
                let child_obj = match self.insert_entry(child_handle, SOCK_STREAM) {
                    Ok(id) => id,
                    Err(err) => {
                        if is_local_handle(child_handle) {
                            let _ = self.local.close(child_handle);
                        } else {
                            let _ = self.ops.close(child_handle);
                        }
                        return Err(err);
                    }
                };
                let ofd = OpenFileDesc::new(OfdKind::Socket(child_obj), ofd_flags);
                match fds.alloc(ofd, fd_flags) {
                    Ok(new_fd) => Ok(SocketOpOutcome::Ready((new_fd, peer))),
                    Err(err) => {
                        let mut hook = NoopReadinessHook;
                        self.remove_and_close_entry(child_obj, None, &mut hook);
                        Err(err)
                    }
                }
            }
            Err(SocketError::WouldBlock) if !nonblock => {
                if let Some(sched) = sched {
                    let entry = self.entries.get_mut(&obj_id).ok_or(Errno::EBADF)?;
                    entry.wait_queue.wait_current(
                        sched,
                        PollEvents::READABLE | PollEvents::ERR | PollEvents::HUP,
                    )?;
                    Ok(SocketOpOutcome::Blocked)
                } else {
                    Err(Errno::EAGAIN)
                }
            }
            Err(err) => Err(Errno::from(err)),
        }
    }

    /// Non-blocking convenience wrapper for `accept4(fd, flags)`.
    pub fn sys_accept4(
        &mut self,
        fds: &mut FDTable,
        fd: i32,
        flags: u32,
    ) -> Result<(i32, SocketAddrV4), Errno> {
        match self.sys_accept4_for_task(fds, fd, flags, None)? {
            SocketOpOutcome::Ready(res) => Ok(res),
            SocketOpOutcome::Blocked => Err(Errno::EAGAIN),
        }
    }

    /// Implements Linux `connect(fd, addr)` returning `Ready(())` or `Blocked`.
    pub fn sys_connect_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        addr: SocketAddrV4,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<()>, Errno> {
        let (obj_id, flags) = self.lookup_fd(fds, fd)?;
        let nonblock = flags.contains(OpenFlags::NONBLOCK);
        let is_dgram = self
            .entries
            .get(&obj_id)
            .is_some_and(|e| e.sock_type == SOCK_DGRAM);
        let addr = if is_dgram && addr.ip == [0, 0, 0, 0] && addr.port != 0 {
            SocketAddrV4::new([127, 0, 0, 1], addr.port)
        } else {
            addr
        };
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        let handle = if is_local_handle(handle) && !is_loopback_or_unspec(addr) {
            self.promote_local_to_ops(obj_id, 0, None)?
        } else {
            handle
        };
        let res = if is_local_handle(handle) {
            self.local.connect(handle, addr)
        } else {
            self.ops.connect(handle, addr)
        };
        if matches!(res, Ok(()) | Err(SocketError::InProgress)) {
            if is_dgram && addr.ip == [0, 0, 0, 0] && addr.port == 0 {
                self.connected_peers.remove(&obj_id);
                if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
                    self.local.set_connected_peer(mirror_h, None);
                }
            } else {
                self.connected_peers.insert(obj_id, addr);
                if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
                    if is_dgram {
                        self.local.set_connected_peer(mirror_h, Some(addr));
                    }
                }
            }
        }
        match res {
            Ok(()) => {
                if let Some(entry) = self.entries.get_mut(&obj_id) {
                    entry.connecting = false;
                }
                Ok(SocketOpOutcome::Ready(()))
            }
            Err(SocketError::InProgress) => {
                if let Some(entry) = self.entries.get_mut(&obj_id) {
                    entry.connecting = true;
                }
                if nonblock {
                    Err(Errno::EINPROGRESS)
                } else if let Some(sched) = sched {
                    let entry = self.entries.get_mut(&obj_id).ok_or(Errno::EBADF)?;
                    entry.wait_queue.wait_current(
                        sched,
                        PollEvents::WRITABLE | PollEvents::ERR | PollEvents::HUP,
                    )?;
                    Ok(SocketOpOutcome::Blocked)
                } else {
                    Err(Errno::EINPROGRESS)
                }
            }
            Err(err) => Err(Errno::from(err)),
        }
    }

    /// Polls completion of a blocked TCP `connect(fd)`.
    pub fn poll_connect_completion(
        &mut self,
        fds: &FDTable,
        fd: i32,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<()>, Errno> {
        let (obj_id, _) = self.lookup_fd(fds, fd)?;
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        let ready = PollEvents::from_bits_truncate(
            self.poll_readiness_any(handle).map_err(Errno::from)?.bits(),
        );
        if ready.intersects(PollEvents::OUT | PollEvents::ERR | PollEvents::HUP) {
            if let Some(entry) = self.entries.get_mut(&obj_id) {
                entry.connecting = false;
            }
            let so_err = if is_local_handle(handle) {
                self.local.getsockopt(handle, SocketOption::Error)
            } else {
                self.ops.getsockopt(handle, SocketOption::Error)
            }
            .map_err(Errno::from)?;
            if let SocketOptionValue::Int(code) = so_err {
                if code != 0 {
                    return Err(errno_from_i32(code));
                }
            }
            Ok(SocketOpOutcome::Ready(()))
        } else if let Some(sched) = sched {
            let entry = self.entries.get_mut(&obj_id).ok_or(Errno::EBADF)?;
            entry.wait_queue.wait_current(
                sched,
                PollEvents::WRITABLE | PollEvents::ERR | PollEvents::HUP,
            )?;
            Ok(SocketOpOutcome::Blocked)
        } else {
            Err(Errno::EINPROGRESS)
        }
    }

    /// Implements Linux `sendto(fd, data, msg_flags, dest)` with optional blocking wait.
    ///
    /// For blocking TCP sockets, this returns a partial byte count (`> 0`) if the socket's
    /// transmit ring fills after accepting a prefix of `data` (matching `pipe` writes); callers
    /// loop on short writes if full delivery is required.
    pub fn sys_sendto_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        data: &[u8],
        msg_flags: u32,
        dest: Option<SocketAddrV4>,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<usize>, Errno> {
        let (obj_id, ofd_flags) = self.lookup_fd(fds, fd)?;
        let nonblock = ofd_flags.contains(OpenFlags::NONBLOCK) || (msg_flags & MSG_DONTWAIT) != 0;
        let send_flags = SendFlags {
            dont_wait: nonblock,
            no_signal: (msg_flags & MSG_NOSIGNAL) != 0,
        };
        let (handle, is_dgram) = {
            let e = self.entries.get(&obj_id).ok_or(Errno::EBADF)?;
            (e.handle, e.sock_type == SOCK_DGRAM)
        };
        let dest = dest.map(|d| {
            if is_dgram && d.ip == [0, 0, 0, 0] && d.port != 0 {
                SocketAddrV4::new([127, 0, 0, 1], d.port)
            } else {
                d
            }
        });
        let handle = if is_local_handle(handle) && dest.is_some_and(|d| !is_loopback_or_unspec(d)) {
            self.promote_local_to_ops(obj_id, 0, None)?
        } else {
            handle
        };
        let effective_dest = dest.or_else(|| self.connected_peers.get(&obj_id).copied());
        let res = if is_local_handle(handle) {
            self.local.sendto(handle, data, send_flags, dest)
        } else if let Some(&mirror_h) = self
            .wildcard_mirrors
            .get(&obj_id)
            .filter(|_| effective_dest.is_some_and(|d| d.ip == [127, 0, 0, 1]))
        {
            self.local.sendto(mirror_h, data, send_flags, dest)
        } else {
            if effective_dest.is_some() {
                if let Some(error) = self.take_local_error(obj_id) {
                    return Err(Errno::from(error));
                }
            }
            self.ops.sendto(handle, data, send_flags, dest)
        };
        match res {
            Ok(n) => Ok(SocketOpOutcome::Ready(n)),
            Err(SocketError::WouldBlock) if !nonblock => {
                if let Some(sched) = sched {
                    let entry = self.entries.get_mut(&obj_id).ok_or(Errno::EBADF)?;
                    entry.wait_queue.wait_current(
                        sched,
                        PollEvents::WRITABLE | PollEvents::ERR | PollEvents::HUP,
                    )?;
                    Ok(SocketOpOutcome::Blocked)
                } else {
                    Err(Errno::EAGAIN)
                }
            }
            Err(err) => Err(Errno::from(err)),
        }
    }

    /// Implements Linux `recvfrom(fd, buf, msg_flags)` with optional blocking wait, returning
    /// exact truncation metadata so `recvmsg(2)` can populate `msghdr.msg_flags |= MSG_TRUNC`.
    pub fn sys_recvfrom_detailed_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        buf: &mut [u8],
        msg_flags: u32,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<SocketRecvResult>, Errno> {
        let (obj_id, ofd_flags) = self.lookup_fd(fds, fd)?;
        if msg_flags & MSG_ERRQUEUE != 0 {
            // No errors are ever queued, and this never waits for one.
            return Err(Errno::EAGAIN);
        }
        let nonblock = ofd_flags.contains(OpenFlags::NONBLOCK) || (msg_flags & MSG_DONTWAIT) != 0;
        let caller_trunc = (msg_flags & MSG_TRUNC) != 0;
        let (handle, is_dgram, is_record) = {
            let entry = self.entries.get(&obj_id).ok_or(Errno::EBADF)?;
            (
                entry.handle,
                entry.sock_type == SOCK_DGRAM,
                entry.sock_type == SOCK_DGRAM || entry.sock_type == 5,
            )
        };
        let recv_flags = RecvFlags {
            dont_wait: nonblock,
            peek: (msg_flags & MSG_PEEK) != 0,
            // Always request real record length for UDP/SEQPACKET so `recvmsg` reports `MSG_TRUNC`
            // even when the caller did not pass `MSG_TRUNC` as an input flag.
            trunc: is_record || caller_trunc,
        };
        let res = if is_local_handle(handle) {
            self.local.recvfrom(handle, buf, recv_flags)
        } else if let Some(error) = self.take_local_error(obj_id) {
            Err(error)
        } else if is_dgram {
            let external_peer = self
                .connected_peers
                .get(&obj_id)
                .is_some_and(|p| p.ip != [127, 0, 0, 1]);
            if !external_peer {
                if let Some(&mirror_h) = self.wildcard_mirrors.get(&obj_id) {
                    match self.local.recvfrom(mirror_h, buf, recv_flags) {
                        Err(SocketError::WouldBlock) => self.ops.recvfrom(handle, buf, recv_flags),
                        other => other,
                    }
                } else {
                    self.ops.recvfrom(handle, buf, recv_flags)
                }
            } else {
                self.ops.recvfrom(handle, buf, recv_flags)
            }
        } else {
            self.ops.recvfrom(handle, buf, recv_flags)
        };
        match res {
            Ok((real_len, peer)) => {
                let copy_len = real_len.min(buf.len());
                let truncated = is_record && real_len > buf.len();
                let ret_len = if is_record && caller_trunc {
                    real_len
                } else {
                    copy_len
                };
                Ok(SocketOpOutcome::Ready(SocketRecvResult {
                    ret_len,
                    copy_len,
                    peer,
                    truncated,
                }))
            }
            Err(SocketError::WouldBlock) if !nonblock => {
                if let Some(sched) = sched {
                    let entry = self.entries.get_mut(&obj_id).ok_or(Errno::EBADF)?;
                    entry.wait_queue.wait_current(
                        sched,
                        PollEvents::READABLE
                            | PollEvents::RDHUP
                            | PollEvents::ERR
                            | PollEvents::HUP,
                    )?;
                    Ok(SocketOpOutcome::Blocked)
                } else {
                    Err(Errno::EAGAIN)
                }
            }
            Err(err) => Err(Errno::from(err)),
        }
    }

    /// Implements Linux `recvfrom(fd, buf, msg_flags)` with optional blocking wait.
    pub fn sys_recvfrom_for_task(
        &mut self,
        fds: &FDTable,
        fd: i32,
        buf: &mut [u8],
        msg_flags: u32,
        sched: Option<&mut Scheduler>,
    ) -> Result<SocketOpOutcome<(usize, Option<SocketAddrV4>)>, Errno> {
        match self.sys_recvfrom_detailed_for_task(fds, fd, buf, msg_flags, sched)? {
            SocketOpOutcome::Ready(r) => Ok(SocketOpOutcome::Ready((r.ret_len, r.peer))),
            SocketOpOutcome::Blocked => Ok(SocketOpOutcome::Blocked),
        }
    }

    /// Implements Linux `shutdown(fd, how)`.
    pub fn sys_shutdown(&mut self, fds: &FDTable, fd: i32, how: i32) -> Result<(), Errno> {
        let mut noop = NoopReadinessHook;
        self.sys_shutdown_with_hook(fds, fd, how, None, &mut noop)
    }

    /// Implements Linux `shutdown(fd, how)`, waking blocked readers/writers and notifying `epoll`
    /// watchers on half- or full-duplex shutdown.
    pub fn sys_shutdown_with_hook<H: ReadinessHook + ?Sized>(
        &mut self,
        fds: &FDTable,
        fd: i32,
        how: i32,
        sched: Option<&mut Scheduler>,
        hook: &mut H,
    ) -> Result<(), Errno> {
        let (obj_id, _) = self.lookup_fd(fds, fd)?;
        let handle = self.entries.get(&obj_id).ok_or(Errno::EBADF)?.handle;
        let shut_how = ShutdownHow::from_linux(how).ok_or(Errno::EINVAL)?;
        if is_local_handle(handle) {
            self.local.shutdown(handle, shut_how).map_err(Errno::from)?;
        } else {
            self.ops.shutdown(handle, shut_how).map_err(Errno::from)?;
        }
        let mut wake_events = self
            .poll_readiness_any(handle)
            .map(|r| PollEvents::from_bits_truncate(r.bits()))
            .unwrap_or(PollEvents::EMPTY);
        match shut_how {
            ShutdownHow::Read => wake_events.insert(PollEvents::READABLE | PollEvents::RDHUP),
            ShutdownHow::Write => wake_events.insert(PollEvents::WRITABLE),
            ShutdownHow::ReadWrite => {
                wake_events.insert(PollEvents::READABLE | PollEvents::WRITABLE | PollEvents::HUP);
            }
        }
        let mut sched_opt = sched;
        if let Some(entry) = self.entries.get_mut(&obj_id) {
            entry.last_readiness = wake_events;
            if let Some(s) = sched_opt.as_deref_mut() {
                let _ = entry.wait_queue.notify_with_hook(s, wake_events, hook);
            } else {
                hook.on_ready(entry.queue_id, wake_events);
            }
        }
        if is_local_handle(handle) {
            let _ = self.drain_local_dirty(sched_opt, hook);
        }
        Ok(())
    }

    /// Implements Linux `getsockname(fd)`.
    pub fn sys_getsockname(&self, fds: &FDTable, fd: i32) -> Result<SocketAddrV4, Errno> {
        let handle = self.handle_for_fd(fds, fd)?;
        if is_local_handle(handle) {
            self.local.getsockname(handle).map_err(Errno::from)
        } else {
            self.ops.getsockname(handle).map_err(Errno::from)
        }
    }

    /// Implements Linux `getpeername(fd)`.
    pub fn sys_getpeername(&self, fds: &FDTable, fd: i32) -> Result<SocketAddrV4, Errno> {
        let handle = self.handle_for_fd(fds, fd)?;
        if is_local_handle(handle) {
            self.local.getpeername(handle).map_err(Errno::from)
        } else {
            self.ops.getpeername(handle).map_err(Errno::from)
        }
    }

    /// Implements Linux `setsockopt(fd, level, optname, raw_val)`.
    pub fn sys_setsockopt(
        &mut self,
        fds: &FDTable,
        fd: i32,
        level: i32,
        optname: i32,
        raw_val: &[u8],
    ) -> Result<(), Errno> {
        let handle = self.handle_for_fd(fds, fd)?;
        let opt = SocketOption::from_linux(level, optname).ok_or(Errno::ENOPROTOOPT)?;
        let val = decode_sockopt_value(opt, raw_val)?;
        if is_local_handle(handle) {
            return self.local.setsockopt(handle, opt, val).map_err(Errno::from);
        }
        self.ops.setsockopt(handle, opt, val).map_err(Errno::from)?;
        match self.mirror_for_fd(fds, fd)? {
            Some(mirror) if opt == SocketOption::IpRecvErr => {
                self.local.setsockopt(mirror, opt, val).map_err(Errno::from)
            }
            _ => Ok(()),
        }
    }

    /// Returns the socket on 127.0.0.1 that belongs to a socket on all addresses.
    fn mirror_for_fd(&self, fds: &FDTable, fd: i32) -> Result<Option<SocketHandleId>, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        Ok(self.wildcard_mirrors.get(&id).copied())
    }

    /// Implements Linux `getsockopt(fd, level, optname)` returning encoded Linux option bytes.
    pub fn sys_getsockopt(
        &mut self,
        fds: &FDTable,
        fd: i32,
        level: i32,
        optname: i32,
    ) -> Result<Vec<u8>, Errno> {
        let handle = self.handle_for_fd(fds, fd)?;
        let opt = SocketOption::from_linux(level, optname).ok_or(Errno::ENOPROTOOPT)?;
        let mut val = if is_local_handle(handle) {
            self.local.getsockopt(handle, opt)
        } else {
            self.ops.getsockopt(handle, opt)
        }
        .map_err(Errno::from)?;
        if opt == SocketOption::Error && val == SocketOptionValue::Int(0) {
            if let Some(mirror) = self.mirror_for_fd(fds, fd)? {
                val = self.local.getsockopt(mirror, opt).map_err(Errno::from)?;
            }
        }
        Ok(encode_sockopt_value(val))
    }

    /// Returns the socket type (`SOCK_STREAM` or `SOCK_DGRAM`) of descriptor `fd`.
    pub fn sock_type_for_fd(&self, fds: &FDTable, fd: i32) -> Result<i32, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        Ok(self.entries.get(&id).ok_or(Errno::EBADF)?.sock_type)
    }

    /// Returns a scratch buffer sized for scatter-gather reads/writes.
    pub fn allocate_io_buf(len: usize) -> Vec<u8> {
        vec![0u8; len.min(MAX_SOCKET_IO_BYTES)]
    }
}

/// Returns `true` for the options that change what a socket on 127.0.0.1 does.
fn is_for_mirror(option: SocketOption) -> bool {
    matches!(
        option,
        SocketOption::ReuseAddr | SocketOption::ReusePort | SocketOption::IpRecvErr
    )
}

impl<S: SocketPollOps> SocketTable<S> {
    /// Polls the underlying network stack at `now_ns`, wakes blocked tasks & `epoll` watchers,
    /// and returns the [`PollOutcome`] (so callers can ring `EV_VIRTIO_NET` doorbell and arm
    /// poll timers).
    pub fn poll_and_wake<H: ReadinessHook + ?Sized>(
        &mut self,
        now_ns: u64,
        sched: &mut Scheduler,
        hook: &mut H,
    ) -> PollOutcome {
        let _ = self.drain_local_dirty(Some(sched), hook);
        let outcome = self.ops.poll(now_ns);
        if !outcome.readiness_changes.is_empty() {
            let _ = self.notify_readiness_changes(&outcome.readiness_changes, sched, hook);
        } else if outcome.socket_state_changed {
            let _ = self.sync_all_readiness(sched, hook);
        }
        outcome
    }

    /// Returns `true` if there are any open sockets or pending-close teardown sockets.
    pub fn has_active_sockets(&self) -> bool {
        !self.entries.is_empty()
            || self.local.has_sockets()
            || self.ops.open_socket_count() > 0
            || self.ops.pending_close_count() > 0
    }

    /// Pre-posts all free Rx buffers on the underlying transport, returning `true` if an
    /// `EV_VIRTIO_NET` doorbell notify should be rung.
    pub fn fill_rx(&mut self) -> bool {
        self.ops.fill_rx()
    }

    /// Arms `avail.used_event` on both Rx and Tx rings and re-checks `used.idx` before halting.
    ///
    /// Returns `true` if work is already pending and the caller must poll again instead of halting.
    pub fn recheck_before_halt(&self) -> bool {
        self.ops.recheck_before_halt()
    }
}

impl<S: SocketOps> EpollSource for SocketTable<S> {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        matches!(kind, OfdKind::Socket(id) if self.entries.contains_key(&id))
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let entry = self.entries.get(&id).ok_or(Errno::EBADF)?;
        let sr = self
            .poll_readiness_obj(id, entry.handle)
            .map_err(Errno::from)?;
        Ok(PollEvents::from_bits_truncate(sr.bits()))
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let entry = self.entries.get_mut(&id).ok_or(Errno::EBADF)?;
        entry.wait_queue.attach_watcher(watcher_id, interest);
        Ok(entry.queue_id)
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        let (id, _) = self.lookup_fd(fds, fd)?;
        let entry = self.entries.get_mut(&id).ok_or(Errno::EBADF)?;
        Ok(entry.wait_queue.detach_watcher(watcher_id))
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        let Some(&obj_id) = self.queue_to_obj.get(&queue_id) else {
            return false;
        };
        let Some(entry) = self.entries.get_mut(&obj_id) else {
            return false;
        };
        entry.wait_queue.detach_watcher(watcher_id)
    }
}

/// Converts a positive Linux errno code returned via `SO_ERROR` to [`Errno`].
const fn errno_from_i32(code: i32) -> Errno {
    match code {
        1 => Errno::EPERM,
        4 => Errno::EINTR,
        5 => Errno::EIO,
        9 => Errno::EBADF,
        11 => Errno::EAGAIN,
        12 => Errno::ENOMEM,
        13 => Errno::EACCES,
        14 => Errno::EFAULT,
        22 => Errno::EINVAL,
        23 => Errno::ENFILE,
        24 => Errno::EMFILE,
        32 => Errno::EPIPE,
        88 => Errno::ENOTSOCK,
        89 => Errno::EDESTADDRREQ,
        90 => Errno::EMSGSIZE,
        92 => Errno::ENOPROTOOPT,
        93 => Errno::EPROTONOSUPPORT,
        95 => Errno::EOPNOTSUPP,
        97 => Errno::EAFNOSUPPORT,
        98 => Errno::EADDRINUSE,
        99 => Errno::EADDRNOTAVAIL,
        104 => Errno::ECONNRESET,
        105 => Errno::ENOBUFS,
        106 => Errno::EISCONN,
        107 => Errno::ENOTCONN,
        110 => Errno::ETIMEDOUT,
        111 => Errno::ECONNREFUSED,
        114 => Errno::EALREADY,
        115 => Errno::EINPROGRESS,
        _ => Errno::EIO,
    }
}
