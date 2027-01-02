//! In-kernel `127.0.0.1` loopback `AF_INET` TCP/UDP sockets.
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, panic-free backing store integrated directly into
//! [`SocketTable`](crate::socket_syscalls::SocketTable) so `epoll`, `poll`, `ppoll`, `read`,
//! `write`, `readv`, `writev`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `shutdown`, `close`,
//! `dup`, `fork`, `SOCK_NONBLOCK`, and `SOCK_CLOEXEC` work uniformly without requiring a live
//! external `virtio-net` NIC.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use net_core::{
    PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketAddrV4, SocketError, SocketHandleId,
    SocketOps, SocketOption, SocketOptionValue, SocketReadiness, DEFAULT_MTU_DISCOVER, SOCK_DGRAM,
    SOCK_STREAM,
};

use crate::heap::HeapRoom;
use crate::socket_syscalls::{SocketPollOps, DEFAULT_IP_TTL};

/// Local IPv4 loopback address (`127.0.0.1`).
pub const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];
/// Unspecified IPv4 address (`0.0.0.0`).
pub const UNSPEC_IP: [u8; 4] = [0, 0, 0, 0];
/// High bit marking [`SocketHandleId::slot`] values managed by [`LocalSocketState`].
pub const LOCAL_SLOT_BIT: u32 = 1u32 << 31;
/// Per-endpoint receive buffer capacity (64 KiB) for stream and datagram local sockets.
pub const LOCAL_BUF_CAP: usize = 65_536;
/// Start of the ephemeral loopback port range.
pub const EPHEMERAL_PORT_START: u16 = 49_152;
/// End of the ephemeral loopback port range.
pub const EPHEMERAL_PORT_END: u16 = 65_535;
/// Maximum `listen()` backlog retained per loopback TCP listener.
pub const MAX_LOCAL_BACKLOG: usize = 128;

/// Returns `true` if `handle` belongs to [`LocalSocketState`].
#[inline]
pub const fn is_local_handle(handle: SocketHandleId) -> bool {
    (handle.slot() & LOCAL_SLOT_BIT) != 0
}

/// Returns `true` if `addr` is `127.0.0.1` or `0.0.0.0`.
#[inline]
pub const fn is_loopback_or_unspec(addr: SocketAddrV4) -> bool {
    let ip = addr.ip;
    (ip[0] == LOOPBACK_IP[0]
        && ip[1] == LOOPBACK_IP[1]
        && ip[2] == LOOPBACK_IP[2]
        && ip[3] == LOOPBACK_IP[3])
        || (ip[0] == UNSPEC_IP[0]
            && ip[1] == UNSPEC_IP[1]
            && ip[2] == UNSPEC_IP[2]
            && ip[3] == UNSPEC_IP[3])
}

/// Returns `true` if `addr` is strictly `127.0.0.1`.
#[inline]
pub const fn is_loopback_ip(addr: SocketAddrV4) -> bool {
    let ip = addr.ip;
    ip[0] == LOOPBACK_IP[0]
        && ip[1] == LOOPBACK_IP[1]
        && ip[2] == LOOPBACK_IP[2]
        && ip[3] == LOOPBACK_IP[3]
}

/// Placeholder [`SocketPollOps`] used when an `AgentKernel` boots without an external `virtio-net`
/// device, allowing `127.0.0.1` loopback sockets to operate normally.
#[derive(Debug, Default)]
pub struct NoNicSocketOps;

impl SocketOps for NoNicSocketOps {
    fn socket(
        &mut self,
        _domain: i32,
        _sock_type: i32,
        _protocol: i32,
    ) -> Result<SocketHandleId, SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn bind(&mut self, _id: SocketHandleId, _addr: SocketAddrV4) -> Result<(), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn listen(&mut self, _id: SocketHandleId, _backlog: usize) -> Result<(), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn accept(
        &mut self,
        _id: SocketHandleId,
    ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn connect(&mut self, _id: SocketHandleId, _addr: SocketAddrV4) -> Result<(), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn send(
        &mut self,
        _id: SocketHandleId,
        _data: &[u8],
        _flags: SendFlags,
    ) -> Result<usize, SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn sendto(
        &mut self,
        _id: SocketHandleId,
        _data: &[u8],
        _flags: SendFlags,
        _dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn recv(
        &mut self,
        _id: SocketHandleId,
        _buf: &mut [u8],
        _flags: RecvFlags,
    ) -> Result<usize, SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn recvfrom(
        &mut self,
        _id: SocketHandleId,
        _buf: &mut [u8],
        _flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn shutdown(&mut self, _id: SocketHandleId, _how: ShutdownHow) -> Result<(), SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
        Err(SocketError::BadFileDescriptor)
    }

    fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        Err(SocketError::BadFileDescriptor)
    }

    fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        Err(SocketError::AddressNotAvailable)
    }

    fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        Err(SocketError::NotConnected)
    }

    fn setsockopt(
        &mut self,
        _id: SocketHandleId,
        _option: SocketOption,
        _value: SocketOptionValue,
    ) -> Result<(), SocketError> {
        Err(SocketError::NoProtocolOption)
    }

    fn getsockopt(
        &mut self,
        _id: SocketHandleId,
        _option: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        Err(SocketError::NoProtocolOption)
    }

    fn max_udp_payload_len(&self) -> usize {
        LOCAL_BUF_CAP
    }

    fn is_loopback_only(&self) -> bool {
        true
    }
}

impl SocketPollOps for NoNicSocketOps {
    fn poll(&mut self, _now_ns: u64) -> PollOutcome {
        PollOutcome::default()
    }

    fn open_socket_count(&self) -> usize {
        0
    }

    fn pending_close_count(&self) -> usize {
        0
    }
}

const STREAM_CHUNK_MAX: usize = 4096;

#[derive(Debug)]
struct StreamBuf {
    chunks: VecDeque<Vec<u8>>,
    front_off: usize,
    len: usize,
}

impl StreamBuf {
    const fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            front_off: 0,
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn heap_capacity(&self) -> usize {
        self.chunks.iter().map(Vec::capacity).sum()
    }

    fn try_extend_from_slice(&mut self, data: &[u8]) -> Result<usize, SocketError> {
        self.try_extend_inner(data, None)
    }

    fn try_extend_inner(
        &mut self,
        mut data: &[u8],
        #[allow(unused_variables)] mut fail_after_allocs: Option<&mut usize>,
    ) -> Result<usize, SocketError> {
        let mut written = 0usize;
        let finish_oom = |w: usize| {
            if w > 0 {
                Ok(w)
            } else {
                Err(SocketError::NoBufferSpace)
            }
        };
        while !data.is_empty() {
            let need_new = self
                .chunks
                .back()
                .is_none_or(|c| c.len() >= STREAM_CHUNK_MAX);
            if need_new {
                if let Some(rem) = fail_after_allocs.as_deref_mut() {
                    if *rem == 0 {
                        return finish_oom(written);
                    }
                    *rem -= 1;
                }
                let take = data.len().min(STREAM_CHUNK_MAX);
                let mut v = Vec::new();
                if v.try_reserve_exact(take).is_err() {
                    return finish_oom(written);
                }
                v.extend_from_slice(&data[..take]);
                if self.chunks.try_reserve(1).is_err() {
                    return finish_oom(written);
                }
                self.chunks.push_back(v);
                self.len = self.len.saturating_add(take);
                written = written.saturating_add(take);
                data = &data[take..];
            } else if let Some(back) = self.chunks.back_mut() {
                if let Some(rem) = fail_after_allocs.as_deref_mut() {
                    if *rem == 0 {
                        return finish_oom(written);
                    }
                    *rem -= 1;
                }
                let room = STREAM_CHUNK_MAX - back.len();
                let take = data.len().min(room);
                if back.try_reserve_exact(take).is_err() {
                    return finish_oom(written);
                }
                back.extend_from_slice(&data[..take]);
                self.len = self.len.saturating_add(take);
                written = written.saturating_add(take);
                data = &data[take..];
            }
        }
        Ok(written)
    }

    fn peek_into(&self, dst: &mut [u8]) -> usize {
        let mut written = 0;
        let want = dst.len().min(self.len);
        for (idx, chunk) in self.chunks.iter().enumerate() {
            if written >= want {
                break;
            }
            let start = if idx == 0 { self.front_off } else { 0 };
            let avail = chunk.len().saturating_sub(start);
            let n = avail.min(want - written);
            dst[written..written + n].copy_from_slice(&chunk[start..start + n]);
            written += n;
        }
        written
    }

    fn pop_into(&mut self, dst: &mut [u8]) -> usize {
        let mut written = 0;
        let want = dst.len().min(self.len);
        while written < want {
            let Some(front) = self.chunks.front() else {
                break;
            };
            let avail = front.len().saturating_sub(self.front_off);
            let n = avail.min(want - written);
            dst[written..written + n].copy_from_slice(&front[self.front_off..self.front_off + n]);
            self.front_off += n;
            self.len = self.len.saturating_sub(n);
            written += n;
            if self.front_off >= front.len() {
                let _ = self.chunks.pop_front();
                self.front_off = 0;
            }
        }
        if self.len == 0 {
            self.chunks = VecDeque::new();
            self.front_off = 0;
        }
        written
    }
}

#[derive(Debug)]
struct LocalSock {
    sock_type: i32,
    local_addr: Option<SocketAddrV4>,
    peer_addr: Option<SocketAddrV4>,
    peer_handle: Option<SocketHandleId>,
    listening: bool,
    backlog: usize,
    accept_queue: VecDeque<SocketHandleId>,
    rx_stream: StreamBuf,
    rx_dgram: VecDeque<(SocketAddrV4, Vec<u8>)>,
    rx_bytes: usize,
    shut_rd: bool,
    shut_wr: bool,
    peer_shut_wr: bool,
    peer_closed: bool,
    reuse_addr: bool,
    reuse_port: bool,
    keep_alive: bool,
    broadcast: bool,
    tcp_nodelay: bool,
    tcp_keep_idle: u32,
    ip_ttl: u32,
    rcvbuf: i32,
    sndbuf: i32,
    /// Error that the next call on the socket returns, as `SO_ERROR` does.
    so_error: Option<SocketError>,
    linger_onoff: bool,
    linger_secs: u32,
    set_options: Vec<(SocketOption, SocketOptionValue)>,
}

impl LocalSock {
    fn new(sock_type: i32) -> Self {
        Self {
            sock_type,
            local_addr: None,
            peer_addr: None,
            peer_handle: None,
            listening: false,
            backlog: 0,
            accept_queue: VecDeque::new(),
            rx_stream: StreamBuf::new(),
            rx_dgram: VecDeque::new(),
            rx_bytes: 0,
            shut_rd: false,
            shut_wr: false,
            peer_shut_wr: false,
            peer_closed: false,
            reuse_addr: false,
            reuse_port: false,
            keep_alive: false,
            broadcast: false,
            tcp_nodelay: false,
            tcp_keep_idle: 7200,
            ip_ttl: DEFAULT_IP_TTL,
            rcvbuf: LOCAL_BUF_CAP as i32,
            sndbuf: LOCAL_BUF_CAP as i32,
            so_error: None,
            linger_onoff: false,
            linger_secs: 0,
            set_options: Vec::new(),
        }
    }

    /// Returns the value of an option that is only kept.
    fn kept(&self, option: SocketOption) -> i32 {
        let mut options = self.set_options.iter();
        match options.find(|(o, _)| *o == option) {
            Some((_, SocketOptionValue::Int(value))) => *value,
            _ if option == SocketOption::IpMtuDiscover => DEFAULT_MTU_DISCOVER,
            _ => 0,
        }
    }

    fn key_of(handle: SocketHandleId) -> u64 {
        (u64::from(handle.generation()) << 32) | u64::from(handle.slot())
    }

    fn is_connected_stream(&self) -> bool {
        self.sock_type == SOCK_STREAM && (self.peer_handle.is_some() || self.peer_closed)
    }
}

/// Maximum queued datagrams per local `SOCK_DGRAM` socket (prevents zero-length dgram OOM).
pub const LOCAL_MAX_DGRAMS: usize = 64;
/// Fixed per-datagram accounting charge (bytes) covering tuple/Vec metadata.
pub const LOCAL_DGRAM_OVERHEAD: usize = 64;
/// Global memory cap (bytes) across all queued local datagrams.
pub const LOCAL_TOTAL_MEM_CAP: usize = 1024 * 1024;

/// Returns [`SocketError::NoBufferSpace`] unless `heap` has room to keep `len` bytes of data.
fn check_room(heap: HeapRoom, len: usize) -> Result<(), SocketError> {
    heap.check_for_paging(0, len)
        .map_err(|_| SocketError::NoBufferSpace)
}

/// Pure in-kernel table for `127.0.0.1` loopback TCP/UDP sockets.
#[derive(Debug)]
pub struct LocalSocketState {
    next_slot: u32,
    next_ephemeral_port: u16,
    sockets: BTreeMap<u64, LocalSock>,
    tcp_listeners: BTreeMap<u16, SocketHandleId>,
    udp_bindings: BTreeMap<u16, SocketHandleId>,
    dirty: Vec<SocketHandleId>,
    total_dgram_mem: usize,
    global_mem_waiters: BTreeMap<u64, usize>,
    /// How much of the kernel heap is free.
    heap: HeapRoom,
    #[cfg(test)]
    fail_next_stream_allocs: Option<usize>,
}

impl Default for LocalSocketState {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSocketState {
    /// Creates an empty [`LocalSocketState`].
    pub const fn new() -> Self {
        Self {
            next_slot: 1,
            next_ephemeral_port: EPHEMERAL_PORT_START,
            sockets: BTreeMap::new(),
            tcp_listeners: BTreeMap::new(),
            udp_bindings: BTreeMap::new(),
            dirty: Vec::new(),
            total_dgram_mem: 0,
            global_mem_waiters: BTreeMap::new(),
            heap: HeapRoom::UNLIMITED,
            #[cfg(test)]
            fail_next_stream_allocs: None,
        }
    }

    /// Sets what tells how much of the kernel heap is free. Without room for some data, sending it
    /// fails with [`SocketError::NoBufferSpace`].
    pub(crate) fn set_heap(&mut self, heap: HeapRoom) {
        self.heap = heap;
    }

    /// Returns `true` if any local sockets are currently open.
    pub fn has_sockets(&self) -> bool {
        !self.sockets.is_empty()
    }

    /// Returns the number of open local sockets.
    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    /// Returns `true` if no local sockets are open.
    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    /// Drains handles whose readiness changed since the last call.
    pub fn take_dirty(&mut self) -> Vec<SocketHandleId> {
        core::mem::take(&mut self.dirty)
    }

    /// Returns the currently allocated capacity (bytes) of `handle`'s stream receive buffer.
    pub fn stream_rx_capacity(&self, handle: SocketHandleId) -> usize {
        self.sockets
            .get(&LocalSock::key_of(handle))
            .map_or(0, |s| s.rx_stream.heap_capacity())
    }

    fn reclaim_sock_mem(&mut self, key: u64, s: &LocalSock) {
        self.global_mem_waiters.remove(&key);
        let mem_before = self.total_dgram_mem;
        let was_full = mem_before >= LOCAL_TOTAL_MEM_CAP;
        let free_before = LOCAL_TOTAL_MEM_CAP.saturating_sub(mem_before);
        self.total_dgram_mem = self
            .total_dgram_mem
            .saturating_sub(s.rx_stream.heap_capacity());
        for (_, p) in &s.rx_dgram {
            self.total_dgram_mem = self
                .total_dgram_mem
                .saturating_sub(p.len().saturating_add(LOCAL_DGRAM_OVERHEAD));
        }
        let free_after = LOCAL_TOTAL_MEM_CAP.saturating_sub(self.total_dgram_mem);
        let crossed_dgram_min =
            free_before < LOCAL_DGRAM_OVERHEAD && free_after >= LOCAL_DGRAM_OVERHEAD;
        if self.total_dgram_mem < mem_before
            && (was_full || crossed_dgram_min || !self.global_mem_waiters.is_empty())
        {
            self.notify_global_mem_available(was_full, crossed_dgram_min);
        }
    }

    fn mark_dirty(&mut self, handle: SocketHandleId) {
        if !self.dirty.contains(&handle) {
            self.dirty.push(handle);
        }
    }

    fn notify_global_mem_available(&mut self, was_full: bool, crossed_dgram_min: bool) {
        let mut to_wake: Vec<SocketHandleId> = Vec::new();
        let mut woken_waiter_keys: Vec<u64> = Vec::new();
        for (&k, &needed) in &self.global_mem_waiters {
            if self.total_dgram_mem.saturating_add(needed) > LOCAL_TOTAL_MEM_CAP {
                continue;
            }
            let Some(s) = self.sockets.get(&k) else {
                woken_waiter_keys.push(k);
                continue;
            };
            if s.shut_wr || s.peer_closed || s.listening {
                woken_waiter_keys.push(k);
                continue;
            }
            let peer_has_space = if s.sock_type == SOCK_STREAM {
                s.peer_handle
                    .and_then(|ph| self.sockets.get(&LocalSock::key_of(ph)))
                    .is_some_and(|p| p.rx_stream.len() < LOCAL_BUF_CAP)
            } else {
                true
            };
            if peer_has_space {
                woken_waiter_keys.push(k);
                to_wake.push(SocketHandleId::new(
                    (k & 0xFFFF_FFFF) as u32,
                    (k >> 32) as u32,
                ));
            }
        }
        for k in woken_waiter_keys {
            self.global_mem_waiters.remove(&k);
        }
        if was_full && self.total_dgram_mem < LOCAL_TOTAL_MEM_CAP {
            let stream_writers: Vec<SocketHandleId> = self
                .sockets
                .iter()
                .filter_map(|(&k, s)| {
                    if s.sock_type != SOCK_STREAM || s.shut_wr || s.peer_closed || s.listening {
                        return None;
                    }
                    let ph = s.peer_handle?;
                    let has_peer_space = self
                        .sockets
                        .get(&LocalSock::key_of(ph))
                        .is_some_and(|p| p.rx_stream.len() < LOCAL_BUF_CAP);
                    if has_peer_space {
                        Some(SocketHandleId::new(
                            (k & 0xFFFF_FFFF) as u32,
                            (k >> 32) as u32,
                        ))
                    } else {
                        None
                    }
                })
                .collect();
            to_wake.extend(stream_writers);
        }
        if crossed_dgram_min {
            let dgram_writers: Vec<SocketHandleId> = self
                .sockets
                .iter()
                .filter_map(|(&k, s)| {
                    if s.sock_type != SOCK_DGRAM || s.shut_wr || s.peer_closed || s.listening {
                        return None;
                    }
                    Some(SocketHandleId::new(
                        (k & 0xFFFF_FFFF) as u32,
                        (k >> 32) as u32,
                    ))
                })
                .collect();
            to_wake.extend(dgram_writers);
        }
        for h in to_wake {
            self.mark_dirty(h);
        }
    }

    fn alloc_handle(&mut self) -> SocketHandleId {
        let slot = self.next_slot & !LOCAL_SLOT_BIT;
        self.next_slot = self.next_slot.wrapping_add(1).max(1);
        SocketHandleId::new(slot | LOCAL_SLOT_BIT, 1)
    }

    fn is_port_in_use(
        &self,
        is_tcp: bool,
        port: u16,
        addr_ip: [u8; 4],
        exclude_key: u64,
        reuse_addr: bool,
    ) -> bool {
        if is_tcp {
            self.tcp_listeners.contains_key(&port)
                || self.sockets.iter().any(|(&k, other)| {
                    k != exclude_key
                        && other.sock_type == SOCK_STREAM
                        && other.local_addr.is_some_and(|la| {
                            la.port == port
                                && (la.ip == addr_ip
                                    || la.ip == [0, 0, 0, 0]
                                    || addr_ip == [0, 0, 0, 0])
                                && !(reuse_addr
                                    && !other.listening
                                    && (other.reuse_addr || other.is_connected_stream()))
                        })
                })
        } else {
            self.udp_bindings.contains_key(&port)
        }
    }

    fn alloc_ephemeral_port(
        &mut self,
        is_tcp: bool,
        addr_ip: [u8; 4],
        exclude_key: u64,
    ) -> Result<u16, SocketError> {
        let span = (EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) as usize + 1;
        for _ in 0..span {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port == EPHEMERAL_PORT_END {
                EPHEMERAL_PORT_START
            } else {
                port + 1
            };
            if !self.is_port_in_use(is_tcp, port, addr_ip, exclude_key, false) {
                return Ok(port);
            }
        }
        Err(SocketError::NoBufferSpace)
    }

    /// Allocates a single unbound `AF_INET` candidate handle.
    pub fn create_inet(&mut self, sock_type: i32) -> Result<SocketHandleId, SocketError> {
        if sock_type != SOCK_STREAM && sock_type != SOCK_DGRAM {
            return Err(SocketError::ProtocolNotSupported);
        }
        let h = self.alloc_handle();
        self.sockets
            .insert(LocalSock::key_of(h), LocalSock::new(sock_type));
        Ok(h)
    }

    /// Returns `true` if `handle` is an unbound `AF_INET` socket eligible for promotion to an
    /// external `net-core` socket.
    pub fn is_promotable_inet(&self, handle: SocketHandleId) -> bool {
        let Some(s) = self.sockets.get(&LocalSock::key_of(handle)) else {
            return false;
        };
        !s.listening && s.peer_handle.is_none() && s.peer_addr.is_none()
    }

    /// Inspects `(sock_type, local_addr)` without removing the local endpoint,
    /// allowing atomic promotion to an external NIC backend.
    pub fn peek_for_promotion(
        &self,
        handle: SocketHandleId,
    ) -> Option<(i32, Option<SocketAddrV4>)> {
        let s = self.sockets.get(&LocalSock::key_of(handle))?;
        Some((s.sock_type, s.local_addr))
    }

    /// Returns `true` if `handle` is currently a listening `SOCK_STREAM` socket.
    pub fn is_listening(&self, handle: SocketHandleId) -> bool {
        self.sockets
            .get(&LocalSock::key_of(handle))
            .is_some_and(|s| s.listening)
    }

    /// Updates the connected peer address filter on a local `SOCK_DGRAM` socket (used to sync
    /// connected wildcard UDP sockets with their loopback mirror).
    pub fn set_connected_peer(&mut self, handle: SocketHandleId, peer: Option<SocketAddrV4>) {
        if let Some(s) = self.sockets.get_mut(&LocalSock::key_of(handle)) {
            s.peer_addr = peer;
            self.mark_dirty(handle);
        }
    }

    /// Returns socket options explicitly configured on `handle` (in insertion/update order)
    /// so promotion to an external NIC backend can replay them before `bind`/`connect`.
    pub fn options_for_promotion(
        &self,
        handle: SocketHandleId,
    ) -> Vec<(SocketOption, SocketOptionValue)> {
        self.sockets
            .get(&LocalSock::key_of(handle))
            .map(|s| s.set_options.clone())
            .unwrap_or_default()
    }

    /// Removes and returns `(sock_type, local_addr)` when promoting an `AF_INET` socket
    /// to an external NIC backend.
    pub fn remove_for_promotion(
        &mut self,
        handle: SocketHandleId,
    ) -> Option<(i32, Option<SocketAddrV4>)> {
        let key = LocalSock::key_of(handle);
        let s = self.sockets.remove(&key)?;
        self.reclaim_sock_mem(key, &s);
        if let Some(la) = s.local_addr {
            if s.sock_type == SOCK_DGRAM {
                if self.udp_bindings.get(&la.port) == Some(&handle) {
                    self.udp_bindings.remove(&la.port);
                }
            } else if self.tcp_listeners.get(&la.port) == Some(&handle) {
                self.tcp_listeners.remove(&la.port);
            }
        }
        Some((s.sock_type, s.local_addr))
    }

    /// Binds a local `AF_INET` socket to `127.0.0.1` or `0.0.0.0`.
    pub fn bind(&mut self, handle: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
        if !is_loopback_or_unspec(addr) {
            return Err(SocketError::AddressNotAvailable);
        }
        let key = LocalSock::key_of(handle);
        let (sock_type, already_bound, reuse_addr) = {
            let s = self
                .sockets
                .get(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            (s.sock_type, s.local_addr.is_some(), s.reuse_addr)
        };
        if already_bound {
            return Err(SocketError::InvalidArgument);
        }
        let port = if addr.port == 0 {
            self.alloc_ephemeral_port(sock_type == SOCK_STREAM, addr.ip, key)?
        } else {
            if self.is_port_in_use(
                sock_type == SOCK_STREAM,
                addr.port,
                addr.ip,
                key,
                reuse_addr,
            ) {
                return Err(SocketError::AddressInUse);
            }
            addr.port
        };
        let bound = SocketAddrV4::new(addr.ip, port);
        if sock_type == SOCK_DGRAM {
            self.udp_bindings.insert(port, handle);
        }
        let s = self
            .sockets
            .get_mut(&key)
            .ok_or(SocketError::BadFileDescriptor)?;
        s.local_addr = Some(bound);
        Ok(())
    }

    /// Transitions a loopback `SOCK_STREAM` socket into the listening state.
    pub fn listen(&mut self, handle: SocketHandleId, backlog: usize) -> Result<(), SocketError> {
        let key = LocalSock::key_of(handle);
        let (sock_type, cur_addr, already_listening) = {
            let s = self
                .sockets
                .get(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            (s.sock_type, s.local_addr, s.listening)
        };
        if sock_type != SOCK_STREAM {
            return Err(SocketError::NotSupported);
        }
        if already_listening {
            let s = self
                .sockets
                .get_mut(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            s.backlog = backlog.clamp(1, MAX_LOCAL_BACKLOG);
            return Ok(());
        }
        let bound = match cur_addr {
            Some(a) => a,
            None => {
                let port = self.alloc_ephemeral_port(true, LOOPBACK_IP, key)?;
                SocketAddrV4::new(LOOPBACK_IP, port)
            }
        };
        if let Some(&owner) = self.tcp_listeners.get(&bound.port) {
            if owner != handle {
                return Err(SocketError::AddressInUse);
            }
        }
        self.tcp_listeners.insert(bound.port, handle);
        let s = self
            .sockets
            .get_mut(&key)
            .ok_or(SocketError::BadFileDescriptor)?;
        s.local_addr = Some(bound);
        s.listening = true;
        s.backlog = backlog.clamp(1, MAX_LOCAL_BACKLOG);
        Ok(())
    }

    /// Accepts a pending loopback TCP connection from listener `handle`.
    pub fn accept(
        &mut self,
        handle: SocketHandleId,
    ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        let key = LocalSock::key_of(handle);
        let child_h = {
            let s = self
                .sockets
                .get_mut(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            if !s.listening {
                return Err(SocketError::InvalidArgument);
            }
            s.accept_queue.pop_front().ok_or(SocketError::WouldBlock)?
        };
        let peer_addr = self
            .sockets
            .get(&LocalSock::key_of(child_h))
            .and_then(|c| c.peer_addr)
            .unwrap_or_else(|| SocketAddrV4::new(LOOPBACK_IP, 0));
        self.mark_dirty(handle);
        self.mark_dirty(child_h);
        Ok((child_h, peer_addr))
    }

    /// Connects a loopback `AF_INET` TCP or UDP socket to `127.0.0.1` / `0.0.0.0`.
    pub fn connect(
        &mut self,
        handle: SocketHandleId,
        addr: SocketAddrV4,
    ) -> Result<(), SocketError> {
        if !is_loopback_or_unspec(addr) {
            return Err(SocketError::AddressNotAvailable);
        }
        let key = LocalSock::key_of(handle);
        let (sock_type, cur_local, has_peer, listening) = {
            let s = self
                .sockets
                .get(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            (
                s.sock_type,
                s.local_addr,
                s.peer_handle.is_some(),
                s.listening,
            )
        };
        if listening {
            return Err(SocketError::InvalidArgument);
        }
        if has_peer {
            return Err(SocketError::AlreadyConnected);
        }
        if sock_type == SOCK_DGRAM && addr.ip == UNSPEC_IP && addr.port == 0 {
            if let Some(s) = self.sockets.get_mut(&key) {
                s.peer_addr = None;
            }
            self.mark_dirty(handle);
            return Ok(());
        }
        let target_addr = SocketAddrV4::new(LOOPBACK_IP, addr.port);
        if sock_type == SOCK_DGRAM {
            let local = match cur_local {
                Some(a) => a,
                None => {
                    let port = self.alloc_ephemeral_port(false, LOOPBACK_IP, key)?;
                    let a = SocketAddrV4::new(LOOPBACK_IP, port);
                    self.udp_bindings.insert(port, handle);
                    a
                }
            };
            let s = self
                .sockets
                .get_mut(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            s.local_addr = Some(local);
            s.peer_addr = Some(target_addr);
            return Ok(());
        }
        // SOCK_STREAM loopback connect: find listener by port.
        let listener_h = *self
            .tcp_listeners
            .get(&addr.port)
            .ok_or(SocketError::ConnectionRefused)?;
        let listener_key = LocalSock::key_of(listener_h);
        {
            let listener = self
                .sockets
                .get(&listener_key)
                .ok_or(SocketError::ConnectionRefused)?;
            if !listener.listening || listener.accept_queue.len() >= listener.backlog {
                return Err(SocketError::ConnectionRefused);
            }
        }
        let client_local = match cur_local {
            Some(a) => a,
            None => {
                let port = self.alloc_ephemeral_port(true, LOOPBACK_IP, key)?;
                SocketAddrV4::new(LOOPBACK_IP, port)
            }
        };
        let server_h = self.alloc_handle();
        let mut server_sock = LocalSock::new(SOCK_STREAM);
        server_sock.local_addr = Some(target_addr);
        server_sock.peer_addr = Some(client_local);
        server_sock.peer_handle = Some(handle);
        self.sockets
            .insert(LocalSock::key_of(server_h), server_sock);

        if let Some(client) = self.sockets.get_mut(&key) {
            client.local_addr = Some(client_local);
            client.peer_addr = Some(target_addr);
            client.peer_handle = Some(server_h);
        }
        if let Some(listener) = self.sockets.get_mut(&listener_key) {
            listener.accept_queue.push_back(server_h);
        }
        self.mark_dirty(listener_h);
        self.mark_dirty(handle);
        self.mark_dirty(server_h);
        Ok(())
    }

    /// Sends bytes over a loopback `AF_INET` socket.
    pub fn sendto(
        &mut self,
        handle: SocketHandleId,
        data: &[u8],
        flags: SendFlags,
        dest: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        let key = LocalSock::key_of(handle);
        let (sock_type, shut_wr, peer_h, peer_closed, peer_addr, local_addr) = {
            let s = self
                .sockets
                .get(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            (
                s.sock_type,
                s.shut_wr,
                s.peer_handle,
                s.peer_closed,
                s.peer_addr,
                s.local_addr,
            )
        };
        if shut_wr {
            return Err(SocketError::BrokenPipe);
        }
        if sock_type == SOCK_STREAM {
            if peer_closed {
                return Err(SocketError::BrokenPipe);
            }
            let target_h = peer_h.ok_or(SocketError::NotConnected)?;
            let target = self
                .sockets
                .get_mut(&LocalSock::key_of(target_h))
                .ok_or(SocketError::BrokenPipe)?;
            let avail = LOCAL_BUF_CAP.saturating_sub(target.rx_stream.len());
            let global_avail = LOCAL_TOTAL_MEM_CAP.saturating_sub(self.total_dgram_mem);
            let max_send = avail.min(global_avail);
            if max_send == 0 {
                if avail > 0 {
                    self.global_mem_waiters
                        .entry(key)
                        .and_modify(|cur| *cur = (*cur).min(1))
                        .or_insert(1);
                }
                return Err(SocketError::WouldBlock);
            }
            let n = data.len().min(max_send);
            check_room(self.heap, n)?;
            let cap_before = target.rx_stream.heap_capacity();
            #[cfg(test)]
            let written = {
                let mut hook = self.fail_next_stream_allocs.take();
                target
                    .rx_stream
                    .try_extend_inner(&data[..n], hook.as_mut())?
            };
            #[cfg(not(test))]
            let written = target.rx_stream.try_extend_from_slice(&data[..n])?;
            let cap_after = target.rx_stream.heap_capacity();
            let cap_delta = cap_after.saturating_sub(cap_before);
            self.total_dgram_mem = self.total_dgram_mem.saturating_add(cap_delta);
            self.mark_dirty(target_h);
            self.mark_dirty(handle);
            Ok(written)
        } else {
            if data.len() > LOCAL_BUF_CAP {
                return Err(SocketError::MessageTooLong);
            }
            let target_addr = match dest.or(peer_addr) {
                Some(a) => a,
                None => return Err(SocketError::DestinationAddressRequired),
            };
            if !is_loopback_or_unspec(target_addr) {
                return Err(SocketError::AddressNotAvailable);
            }
            let src_addr = match local_addr {
                Some(a) if a.ip == UNSPEC_IP => SocketAddrV4::new(LOOPBACK_IP, a.port),
                Some(a) => a,
                None => {
                    let port = self.alloc_ephemeral_port(false, LOOPBACK_IP, key)?;
                    let a = SocketAddrV4::new(LOOPBACK_IP, port);
                    self.udp_bindings.insert(port, handle);
                    if let Some(s) = self.sockets.get_mut(&key) {
                        s.local_addr = Some(a);
                    }
                    a
                }
            };
            if let Some(error) = self.take_error(handle) {
                return Err(error);
            }
            let charge = data.len().saturating_add(LOCAL_DGRAM_OVERHEAD);
            let target_h = self.udp_bindings.get(&target_addr.port).copied();
            let target = target_h.and_then(|h| self.sockets.get_mut(&LocalSock::key_of(h)));
            let (Some(target_h), Some(target)) = (target_h, target) else {
                self.refuse_datagram(handle, target_addr);
                return Ok(data.len());
            };
            // Connected AF_INET UDP filters out datagrams from unrelated senders before queueing
            // or marking readiness (matching net-core recv_udp semantics).
            if let Some(expected_peer) = target.peer_addr {
                if expected_peer != src_addr {
                    return Ok(data.len());
                }
            }
            let global_full = self.total_dgram_mem.saturating_add(charge) > LOCAL_TOTAL_MEM_CAP;
            if target.rx_dgram.len() >= LOCAL_MAX_DGRAMS
                || target.rx_bytes.saturating_add(data.len()) > LOCAL_BUF_CAP
                || global_full
            {
                // Linux drops what a receiver has no space for, and tells nobody.
                if !flags.dont_wait || !global_full {
                    return Ok(data.len());
                }
                self.global_mem_waiters
                    .entry(key)
                    .and_modify(|cur| *cur = (*cur).min(charge))
                    .or_insert(charge);
                return Err(SocketError::WouldBlock);
            }
            check_room(self.heap, charge)?;
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(data.len())
                .map_err(|_| SocketError::NoBufferSpace)?;
            payload.extend_from_slice(data);
            target
                .rx_dgram
                .try_reserve(1)
                .map_err(|_| SocketError::NoBufferSpace)?;
            target.rx_bytes = target.rx_bytes.saturating_add(data.len());
            self.total_dgram_mem = self.total_dgram_mem.saturating_add(charge);
            target.rx_dgram.push_back((src_addr, payload));
            self.mark_dirty(target_h);
            Ok(data.len())
        }
    }

    /// Receives bytes from a loopback `AF_INET` socket.
    pub fn recvfrom(
        &mut self,
        handle: SocketHandleId,
        buf: &mut [u8],
        flags: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        let key = LocalSock::key_of(handle);
        let peer_h = {
            let s = self
                .sockets
                .get_mut(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            if s.sock_type == SOCK_STREAM {
                if !s.is_connected_stream() {
                    return Err(SocketError::NotConnected);
                }
                if s.rx_stream.is_empty() {
                    if s.shut_rd || s.peer_shut_wr || s.peer_closed {
                        return Ok((0, None));
                    }
                    return Err(SocketError::WouldBlock);
                }
                let n = buf.len().min(s.rx_stream.len());
                let wake_global = if flags.peek {
                    let _ = s.rx_stream.peek_into(&mut buf[..n]);
                    None
                } else {
                    let cap_before = s.rx_stream.heap_capacity();
                    let _ = s.rx_stream.pop_into(&mut buf[..n]);
                    let cap_after = s.rx_stream.heap_capacity();
                    let cap_delta = cap_before.saturating_sub(cap_after);
                    let before = self.total_dgram_mem;
                    let was_full = before >= LOCAL_TOTAL_MEM_CAP;
                    let free_before = LOCAL_TOTAL_MEM_CAP.saturating_sub(before);
                    self.total_dgram_mem = before.saturating_sub(cap_delta);
                    let free_after = LOCAL_TOTAL_MEM_CAP.saturating_sub(self.total_dgram_mem);
                    let crossed_dgram_min =
                        free_before < LOCAL_DGRAM_OVERHEAD && free_after >= LOCAL_DGRAM_OVERHEAD;
                    let decreased = self.total_dgram_mem < before;
                    if decreased
                        && (was_full || crossed_dgram_min || !self.global_mem_waiters.is_empty())
                    {
                        Some((was_full, crossed_dgram_min))
                    } else {
                        None
                    }
                };
                let peer = s.peer_handle;
                let peer_addr = s.peer_addr;
                if let Some((wf, cdm)) = wake_global {
                    self.notify_global_mem_available(wf, cdm);
                }
                if !flags.peek {
                    self.mark_dirty(handle);
                    if let Some(p) = peer {
                        self.mark_dirty(p);
                    }
                }
                return Ok((n, peer_addr));
            } else {
                if let Some(error) = s.so_error.take() {
                    self.mark_dirty(handle);
                    return Err(error);
                }
                if s.shut_rd && s.rx_dgram.is_empty() {
                    return Ok((0, None));
                }
                // Drop any already-queued datagrams from unrelated senders when AF_INET UDP is
                // connected (handles packets arriving before connect/reconnect on both MSG_PEEK
                // and ordinary recvfrom).
                let mem_before = self.total_dgram_mem;
                let was_full = mem_before >= LOCAL_TOTAL_MEM_CAP;
                let free_before = LOCAL_TOTAL_MEM_CAP.saturating_sub(mem_before);
                if let Some(expected_peer) = s.peer_addr {
                    while let Some((src, _)) = s.rx_dgram.front() {
                        if *src == expected_peer {
                            break;
                        }
                        if let Some((_, p)) = s.rx_dgram.pop_front() {
                            s.rx_bytes = s.rx_bytes.saturating_sub(p.len());
                            self.total_dgram_mem = self
                                .total_dgram_mem
                                .saturating_sub(p.len().saturating_add(LOCAL_DGRAM_OVERHEAD));
                        }
                    }
                }
                let popped_opt = if flags.peek {
                    s.rx_dgram.front().map(|(a, p)| (*a, p.clone()))
                } else {
                    let popped = s.rx_dgram.pop_front();
                    if let Some((_, ref p)) = popped {
                        s.rx_bytes = s.rx_bytes.saturating_sub(p.len());
                        self.total_dgram_mem = self
                            .total_dgram_mem
                            .saturating_sub(p.len().saturating_add(LOCAL_DGRAM_OVERHEAD));
                    }
                    popped
                };
                let src_opt = popped_opt.as_ref().map(|(a, _)| *a);
                let peer = s.peer_handle;
                let free_after = LOCAL_TOTAL_MEM_CAP.saturating_sub(self.total_dgram_mem);
                let crossed_dgram_min =
                    free_before < LOCAL_DGRAM_OVERHEAD && free_after >= LOCAL_DGRAM_OVERHEAD;
                let decreased = self.total_dgram_mem < mem_before;
                let wake_global = decreased
                    && (was_full || crossed_dgram_min || !self.global_mem_waiters.is_empty());
                let Some((_, payload)) = popped_opt else {
                    if wake_global {
                        self.notify_global_mem_available(was_full, crossed_dgram_min);
                    }
                    return Err(SocketError::WouldBlock);
                };
                if wake_global {
                    self.notify_global_mem_available(was_full, crossed_dgram_min);
                }
                let copy_len = buf.len().min(payload.len());
                buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                let ret_len = if flags.trunc { payload.len() } else { copy_len };
                if !flags.peek {
                    self.mark_dirty(handle);
                    if let Some(p) = peer {
                        self.mark_dirty(p);
                    }
                }
                return Ok((ret_len, src_opt));
            }
        };
        #[allow(unreachable_code)]
        {
            let _ = peer_h;
            Err(SocketError::WouldBlock)
        }
    }

    /// Returns the error that the next call on the socket has to return, and forgets it.
    pub fn take_error(&mut self, handle: SocketHandleId) -> Option<SocketError> {
        let socket = self.sockets.get_mut(&LocalSock::key_of(handle))?;
        let error = socket.so_error.take()?;
        self.mark_dirty(handle);
        Some(error)
    }

    /// Notes that nobody listens at `target`, to which `handle` has sent a datagram.
    ///
    /// As on Linux, where an ICMP message says so, the sender only gets to know if it is
    /// connected to `target`, or if it is not connected and has `IP_RECVERR`.
    fn refuse_datagram(&mut self, handle: SocketHandleId, target: SocketAddrV4) {
        let Some(s) = self.sockets.get_mut(&LocalSock::key_of(handle)) else {
            return;
        };
        let gets_errors = match s.peer_addr {
            Some(peer) => peer == target,
            None => s.kept(SocketOption::IpRecvErr) != 0,
        };
        if gets_errors {
            s.so_error = Some(SocketError::ConnectionRefused);
            self.mark_dirty(handle);
        }
    }

    /// Shuts down read, write, or both halves of a local socket and notifies its peer.
    pub fn shutdown(
        &mut self,
        handle: SocketHandleId,
        how: ShutdownHow,
    ) -> Result<(), SocketError> {
        let key = LocalSock::key_of(handle);
        let peer_h = {
            let s = self
                .sockets
                .get_mut(&key)
                .ok_or(SocketError::BadFileDescriptor)?;
            match how {
                ShutdownHow::Read => s.shut_rd = true,
                ShutdownHow::Write => s.shut_wr = true,
                ShutdownHow::ReadWrite => {
                    s.shut_rd = true;
                    s.shut_wr = true;
                }
            }
            s.peer_handle
        };
        if let Some(ph) = peer_h {
            if matches!(how, ShutdownHow::Write | ShutdownHow::ReadWrite) {
                if let Some(peer) = self.sockets.get_mut(&LocalSock::key_of(ph)) {
                    peer.peer_shut_wr = true;
                }
            }
            self.mark_dirty(ph);
        }
        self.mark_dirty(handle);
        Ok(())
    }

    /// Closes a local socket, unregisters any port binding, and notifies its peer with EOF/HUP.
    pub fn close(&mut self, handle: SocketHandleId) -> Option<SocketHandleId> {
        let key = LocalSock::key_of(handle);
        let s = self.sockets.remove(&key)?;
        self.reclaim_sock_mem(key, &s);
        if let Some(la) = s.local_addr {
            if s.sock_type == SOCK_DGRAM {
                if self.udp_bindings.get(&la.port) == Some(&handle) {
                    self.udp_bindings.remove(&la.port);
                }
            } else if self.tcp_listeners.get(&la.port) == Some(&handle) {
                self.tcp_listeners.remove(&la.port);
            }
        }
        for queued in s.accept_queue {
            let _ = self.close(queued);
        }
        if let Some(ph) = s.peer_handle {
            if let Some(peer) = self.sockets.get_mut(&LocalSock::key_of(ph)) {
                peer.peer_handle = None;
                peer.peer_closed = true;
                peer.peer_shut_wr = true;
            }
            self.mark_dirty(ph);
            return Some(ph);
        }
        None
    }

    /// Computes live [`SocketReadiness`] for a local socket handle.
    pub fn poll_readiness(&self, handle: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        let s = self
            .sockets
            .get(&LocalSock::key_of(handle))
            .ok_or(SocketError::BadFileDescriptor)?;
        let mut r = SocketReadiness::EMPTY;
        if s.so_error.is_some() {
            r |= SocketReadiness::ERR;
        }
        if s.listening {
            if !s.accept_queue.is_empty() {
                r |= SocketReadiness::READABLE;
            }
            return Ok(r);
        }
        if s.sock_type == SOCK_STREAM {
            if !s.rx_stream.is_empty() || s.shut_rd || s.peer_shut_wr || s.peer_closed {
                r |= SocketReadiness::READABLE;
            }
            if s.peer_shut_wr || s.peer_closed {
                r |= SocketReadiness::RDHUP;
            }
            if s.peer_closed {
                r |= SocketReadiness::HUP;
            }
            let needed = self
                .global_mem_waiters
                .get(&LocalSock::key_of(handle))
                .copied()
                .unwrap_or(1);
            let peer_space = s
                .peer_handle
                .and_then(|ph| self.sockets.get(&LocalSock::key_of(ph)))
                .is_none_or(|p| p.rx_stream.len() < LOCAL_BUF_CAP);
            if !s.shut_wr
                && !s.peer_closed
                && self.total_dgram_mem.saturating_add(needed) <= LOCAL_TOTAL_MEM_CAP
                && peer_space
            {
                r |= SocketReadiness::WRITABLE;
            }
        } else {
            let has_readable_dgram = if let Some(expected_peer) = s.peer_addr {
                s.rx_dgram.iter().any(|(src, _)| *src == expected_peer)
            } else {
                !s.rx_dgram.is_empty()
            };
            if has_readable_dgram || s.shut_rd {
                r |= SocketReadiness::READABLE;
            }
            let min_needed = self
                .global_mem_waiters
                .get(&LocalSock::key_of(handle))
                .copied()
                .unwrap_or(LOCAL_DGRAM_OVERHEAD);
            if !s.shut_wr
                && (s.peer_closed
                    || self.total_dgram_mem.saturating_add(min_needed) <= LOCAL_TOTAL_MEM_CAP)
            {
                r |= SocketReadiness::WRITABLE;
            }
        }
        Ok(r)
    }

    /// Returns the local bound address (or `0.0.0.0:0` if unbound).
    pub fn getsockname(&self, handle: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        let s = self
            .sockets
            .get(&LocalSock::key_of(handle))
            .ok_or(SocketError::BadFileDescriptor)?;
        Ok(s.local_addr
            .unwrap_or_else(|| SocketAddrV4::new(UNSPEC_IP, 0)))
    }

    /// Returns the connected peer address.
    pub fn getpeername(&self, handle: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        let s = self
            .sockets
            .get(&LocalSock::key_of(handle))
            .ok_or(SocketError::BadFileDescriptor)?;
        s.peer_addr.ok_or(SocketError::NotConnected)
    }

    /// Stores supported socket options on a local socket.
    pub fn setsockopt(
        &mut self,
        handle: SocketHandleId,
        option: SocketOption,
        mut value: SocketOptionValue,
    ) -> Result<(), SocketError> {
        let s = self
            .sockets
            .get_mut(&LocalSock::key_of(handle))
            .ok_or(SocketError::BadFileDescriptor)?;
        let as_bool = |v: SocketOptionValue| -> Result<bool, SocketError> {
            match v {
                SocketOptionValue::Bool(b) => Ok(b),
                SocketOptionValue::Int(i) => Ok(i != 0),
                SocketOptionValue::U32(u) => Ok(u != 0),
                SocketOptionValue::Linger { .. } => Err(SocketError::InvalidArgument),
            }
        };
        let as_int = |v: SocketOptionValue| -> Result<i32, SocketError> {
            match v {
                SocketOptionValue::Int(i) => Ok(i),
                SocketOptionValue::Bool(b) => Ok(i32::from(b)),
                SocketOptionValue::U32(u) => {
                    i32::try_from(u).map_err(|_| SocketError::InvalidArgument)
                }
                SocketOptionValue::Linger { .. } => Err(SocketError::InvalidArgument),
            }
        };
        match option {
            SocketOption::ReuseAddr => s.reuse_addr = as_bool(value)?,
            SocketOption::ReusePort => s.reuse_port = as_bool(value)?,
            SocketOption::KeepAlive => s.keep_alive = as_bool(value)?,
            SocketOption::Broadcast => s.broadcast = as_bool(value)?,
            SocketOption::TcpNoDelay => s.tcp_nodelay = as_bool(value)?,
            SocketOption::SendBuf => {
                let n = as_int(value)?;
                if n <= 0 {
                    return Err(SocketError::InvalidArgument);
                }
                s.sndbuf = n.min(LOCAL_BUF_CAP as i32);
            }
            SocketOption::RecvBuf => {
                let n = as_int(value)?;
                if n <= 0 {
                    return Err(SocketError::InvalidArgument);
                }
                s.rcvbuf = n.min(LOCAL_BUF_CAP as i32);
            }
            SocketOption::IpTtl => {
                let n = as_int(value)?;
                if !(1..=255).contains(&n) {
                    return Err(SocketError::InvalidArgument);
                }
                s.ip_ttl = n as u32;
            }
            SocketOption::TcpKeepIdle => {
                let n = as_int(value)?;
                if n <= 0 {
                    return Err(SocketError::InvalidArgument);
                }
                s.tcp_keep_idle = n as u32;
            }
            SocketOption::TcpKeepIntvl => {
                if s.sock_type != SOCK_STREAM {
                    return Err(SocketError::NoProtocolOption);
                }
                let n = as_int(value)?;
                if !(1..=32_767).contains(&n) {
                    return Err(SocketError::InvalidArgument);
                }
            }
            SocketOption::TcpKeepCnt => {
                if s.sock_type != SOCK_STREAM {
                    return Err(SocketError::NoProtocolOption);
                }
                let n = as_int(value)?;
                if !(1..=127).contains(&n) {
                    return Err(SocketError::InvalidArgument);
                }
            }
            SocketOption::IpTos | SocketOption::IpMtuDiscover | SocketOption::IpRecvErr => {
                let is_tcp = s.sock_type == SOCK_STREAM;
                value = SocketOptionValue::Int(value.kept(option, is_tcp, s.kept(option))?);
            }
            SocketOption::Linger => match value {
                SocketOptionValue::Linger { onoff, linger_secs } => {
                    s.linger_onoff = onoff;
                    s.linger_secs = linger_secs;
                }
                _ => return Err(SocketError::InvalidArgument),
            },
            SocketOption::Error | SocketOption::Type | SocketOption::TcpMaxSeg => {
                return Err(SocketError::NoProtocolOption);
            }
        }
        if let Some(slot) = s.set_options.iter_mut().find(|(o, _)| *o == option) {
            slot.1 = value;
        } else {
            s.set_options.push((option, value));
        }
        Ok(())
    }

    /// Reads supported socket options from a local socket.
    pub fn getsockopt(
        &mut self,
        handle: SocketHandleId,
        option: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        let s = self
            .sockets
            .get_mut(&LocalSock::key_of(handle))
            .ok_or(SocketError::BadFileDescriptor)?;
        Ok(match option {
            SocketOption::ReuseAddr => SocketOptionValue::Bool(s.reuse_addr),
            SocketOption::ReusePort => SocketOptionValue::Bool(s.reuse_port),
            SocketOption::KeepAlive => SocketOptionValue::Bool(s.keep_alive),
            SocketOption::Broadcast => SocketOptionValue::Bool(s.broadcast),
            SocketOption::TcpNoDelay => SocketOptionValue::Bool(s.tcp_nodelay),
            SocketOption::SendBuf => SocketOptionValue::Int(s.sndbuf),
            SocketOption::RecvBuf => SocketOptionValue::Int(s.rcvbuf),
            SocketOption::IpTtl => SocketOptionValue::U32(s.ip_ttl),
            SocketOption::IpTos | SocketOption::IpMtuDiscover | SocketOption::IpRecvErr => {
                SocketOptionValue::Int(s.kept(option))
            }
            SocketOption::TcpKeepIdle => SocketOptionValue::U32(s.tcp_keep_idle),
            SocketOption::TcpKeepIntvl => {
                if s.sock_type != SOCK_STREAM {
                    return Err(SocketError::NoProtocolOption);
                }
                s.set_options
                    .iter()
                    .find(|(o, _)| *o == SocketOption::TcpKeepIntvl)
                    .map_or(SocketOptionValue::U32(75), |(_, v)| *v)
            }
            SocketOption::TcpKeepCnt => {
                if s.sock_type != SOCK_STREAM {
                    return Err(SocketError::NoProtocolOption);
                }
                s.set_options
                    .iter()
                    .find(|(o, _)| *o == SocketOption::TcpKeepCnt)
                    .map_or(SocketOptionValue::U32(9), |(_, v)| *v)
            }
            SocketOption::TcpMaxSeg => SocketOptionValue::U32(1460),
            SocketOption::Type => SocketOptionValue::Int(s.sock_type),
            SocketOption::Error => {
                let error = self.take_error(handle);
                SocketOptionValue::Int(error.map_or(0, SocketError::to_errno))
            }
            SocketOption::Linger => SocketOptionValue::Linger {
                onoff: s.linger_onoff,
                linger_secs: s.linger_secs,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_refused_datagram_is_an_error_of_the_next_call() {
        let refused = Err(SocketError::ConnectionRefused);
        let again = Err(SocketError::WouldBlock);
        let nobody = SocketAddrV4::new(LOOPBACK_IP, 7);
        let mut ls = LocalSocketState::new();
        let listener = ls.create_inet(SOCK_DGRAM).unwrap();
        let addr = SocketAddrV4::new(LOOPBACK_IP, 8);
        ls.bind(listener, addr).unwrap();
        let send = |ls: &mut LocalSocketState, s, to| {
            let flags = SendFlags {
                dont_wait: true,
                ..SendFlags::default()
            };
            ls.sendto(s, b"x", flags, to)
        };
        let receive = |ls: &mut LocalSocketState, s| {
            let flags = RecvFlags {
                dont_wait: true,
                ..RecvFlags::default()
            };
            ls.recvfrom(s, &mut [0; 4], flags).map(|(len, _)| len)
        };
        let error = |ls: &mut LocalSocketState, s| ls.getsockopt(s, SocketOption::Error).unwrap();
        let has_error = |ls: &LocalSocketState, s| {
            let readiness = ls.poll_readiness(s).unwrap();
            readiness.contains(SocketReadiness::ERR)
        };

        // A socket without a peer gets to know only with `IP_RECVERR`.
        let s = ls.create_inet(SOCK_DGRAM).unwrap();
        assert_eq!(send(&mut ls, s, Some(nobody)), Ok(1));
        assert_eq!(receive(&mut ls, s), again);
        let on = SocketOptionValue::Int(1);
        ls.setsockopt(s, SocketOption::IpRecvErr, on).unwrap();
        assert_eq!(send(&mut ls, s, Some(nobody)), Ok(1));
        assert!(has_error(&ls, s));
        assert_eq!(receive(&mut ls, s), refused);
        assert!(!has_error(&ls, s));

        // One that is connected gets to know about its peer, and only once.
        let s = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.connect(s, nobody).unwrap();
        for call in 0..3 {
            assert_eq!(send(&mut ls, s, None), Ok(1));
            match call {
                0 => assert_eq!(send(&mut ls, s, None), refused),
                1 => assert_eq!(receive(&mut ls, s), refused),
                _ => assert_eq!(error(&mut ls, s), SocketOptionValue::Int(111)),
            }
            assert_eq!(receive(&mut ls, s), again);
            assert_eq!(error(&mut ls, s), SocketOptionValue::Int(0));
        }
        ls.connect(s, addr).unwrap();
        assert_eq!(send(&mut ls, s, Some(nobody)), Ok(1));
        assert_eq!(receive(&mut ls, s), again);

        // Nobody gets to know that a receiver has no space.
        for _ in 0..=LOCAL_MAX_DGRAMS {
            assert_eq!(send(&mut ls, s, None), Ok(1));
        }
        let received = (0..).take_while(|_| receive(&mut ls, listener) == Ok(1));
        assert_eq!(received.count(), LOCAL_MAX_DGRAMS);
    }

    #[test]
    fn stream_buf_partial_commit_and_first_chunk_enobufs() {
        let mut buf = StreamBuf::new();
        let data: Vec<u8> = (0..8192).map(|i| (i & 0xFF) as u8).collect();

        // First-chunk allocation failure returns NoBufferSpace and writes nothing.
        let mut fail0 = 0usize;
        assert_eq!(
            buf.try_extend_inner(&data, Some(&mut fail0)),
            Err(SocketError::NoBufferSpace)
        );
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.heap_capacity(), 0);

        // Failing the second 4 KiB allocation commits exactly 4096 bytes (short write).
        let mut fail1 = 1usize;
        assert_eq!(buf.try_extend_inner(&data, Some(&mut fail1)), Ok(4096));
        assert_eq!(buf.len(), 4096);

        // Verify sendto-style accounting + retry of remaining 4096 yields exact 8 KiB (no dup).
        assert_eq!(buf.try_extend_from_slice(&data[4096..]), Ok(4096));
        assert_eq!(buf.len(), 8192);
        let mut out = vec![0u8; 8192];
        assert_eq!(buf.pop_into(&mut out), 8192);
        assert_eq!(out, data);
        assert_eq!(buf.heap_capacity(), 0);

        // End-to-end via LocalSocketState::sendto:
        let mut ls = LocalSocketState::new();
        let server = ls.create_inet(SOCK_STREAM).unwrap();
        ls.listen(server, 1).unwrap();
        let a = ls.create_inet(SOCK_STREAM).unwrap();
        let addr = ls.getsockname(server).unwrap();
        ls.connect(a, addr).unwrap();
        let (b, _) = ls.accept(server).unwrap();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        // First-chunk allocation failure returns NoBufferSpace with zero charge.
        ls.fail_next_stream_allocs = Some(0);
        assert_eq!(
            ls.sendto(a, &data, sf, None),
            Err(SocketError::NoBufferSpace)
        );
        assert_eq!(ls.total_dgram_mem, 0);
        assert_eq!(ls.stream_rx_capacity(b), 0);

        // Failing the second 4 KiB allocation returns Ok(4096), charges exactly 4096, and marks
        // both handles dirty.
        let _ = ls.take_dirty();
        ls.fail_next_stream_allocs = Some(1);
        assert_eq!(ls.sendto(a, &data, sf, None), Ok(4096));
        assert_eq!(ls.total_dgram_mem, 4096);
        let dirty = ls.take_dirty();
        assert!(dirty.contains(&a) && dirty.contains(&b));

        // Retrying remaining 4096 delivers exact 8 KiB with no duplicate prefix.
        assert_eq!(ls.sendto(a, &data[4096..], sf, None), Ok(4096));
        assert_eq!(ls.total_dgram_mem, ls.stream_rx_capacity(b));
        let mut rx_all = vec![0u8; 8192];
        assert_eq!(ls.recvfrom(b, &mut rx_all, rf).map(|got| got.0), Ok(8192));
        assert_eq!(rx_all, data);
        assert_eq!(ls.total_dgram_mem, 0);
        assert_eq!(ls.stream_rx_capacity(b), 0);

        // Split-offset mutation test: write 4096, partially read 1500 (advancing front_off
        // mid-chunk while keeping chunk capacity charged), then write 5000 with an injected
        // failure on the second chunk allocation, retry the remainder, and verify exact byte
        // stream and exact heap_capacity accounting throughout.
        let half = &data[..4096];
        assert_eq!(ls.sendto(a, half, sf, None), Ok(4096));
        let cap_after_first = ls.stream_rx_capacity(b);
        assert_eq!(ls.total_dgram_mem, cap_after_first);
        let mut head_part = vec![0u8; 1500];
        assert_eq!(
            ls.recvfrom(b, &mut head_part, rf).map(|got| got.0),
            Ok(1500)
        );
        assert_eq!(head_part, half[..1500]);
        // First chunk is still live because front_off == 1500 < 4096.
        assert_eq!(ls.total_dgram_mem, ls.stream_rx_capacity(b));
        assert!(ls.total_dgram_mem >= 4096);

        let second_write: Vec<u8> = (0..5000).map(|i| ((i * 3) & 0xFF) as u8).collect();
        // First chunk is already full (len == 4096), so appending needs a new chunk.
        // Inject failure on the second chunk allocation (after 1 succeeds).
        ls.fail_next_stream_allocs = Some(1);
        assert_eq!(ls.sendto(a, &second_write, sf, None), Ok(4096));
        assert_eq!(ls.total_dgram_mem, ls.stream_rx_capacity(b));
        // Retry remaining 904 bytes cleanly.
        assert_eq!(ls.sendto(a, &second_write[4096..], sf, None), Ok(904));
        assert_eq!(ls.total_dgram_mem, ls.stream_rx_capacity(b));

        // Drain full stream and assert exact byte sequence & zero leaked charge.
        let expected_len = (4096 - 1500) + second_write.len();
        let mut drained = vec![0u8; expected_len];
        assert_eq!(
            ls.recvfrom(b, &mut drained, rf).map(|got| got.0),
            Ok(expected_len)
        );
        assert_eq!(&drained[..2596], &half[1500..]);
        assert_eq!(&drained[2596..], second_write.as_slice());
        assert_eq!(ls.total_dgram_mem, 0);
        assert_eq!(ls.stream_rx_capacity(b), 0);

        // Verify small writes charge full heap_capacity rather than just queued byte len.
        assert_eq!(ls.sendto(a, b"x", sf, None), Ok(1));
        assert_eq!(ls.total_dgram_mem, ls.stream_rx_capacity(b));
        let mut one = [0u8; 1];
        assert_eq!(ls.recvfrom(b, &mut one, rf).map(|got| got.0), Ok(1));
        assert_eq!(ls.total_dgram_mem, 0);

        let _ = ls.close(a);
        let _ = ls.close(b);
    }
}
