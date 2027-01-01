//! Integration tests for `LX15-sockets`: Linux x86-64 socket syscalls over `SocketOps`,
//! `SmoltcpSocketTable` + in-memory L3 frame pipe, `epoll` integration, blocking wakeups,
//! `dup`/`fork` refcounting, `SOCK_CLOEXEC` across `execve`, negative errnos, and `AgentKernel`
//! syscall dispatch.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use frame_api::{EventMask, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use frame_mock::{MockConfig, MockFrame};
use hv_abi::{BootInfo, UserExitInfo, UserExitReason, UserRegs, INIT_CMDLINE_MAX, PAGE_SIZE};
use linux_abi::agent_kernel::{AgentKernel, AgentKernelConfig};
use linux_abi::epoll::{
    EpollEvent, EpollSource, EpollTable, EpollWaitOutcome, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN,
    EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, EPOLL_CTL_ADD,
};
use linux_abi::errno::Errno;
use linux_abi::fd_table::{
    FDTable, OfdKind, OpenFlags, FD_CLOEXEC, F_GETFD, F_GETFL, F_SETFL, O_NONBLOCK,
};
use linux_abi::pipe::PipeTable;
use linux_abi::scheduler::Scheduler;
use linux_abi::socket_syscalls::{
    decode_sockopt_value, encode_sockopt_value, parse_accept4_flags, parse_socket_type_flags,
    MsgHdr, SockAddrIn, SocketOpOutcome, SocketTable, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_TCP,
    IP_RECVERR, IP_TTL, LINGER_SIZE, MSGHDR_SIZE, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC,
    SHUT_RD, SHUT_RDWR, SHUT_WR, SOCKADDR_IN_SIZE, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_RAW, SOCK_STREAM, SOL_SOCKET, SO_ERROR, SO_KEEPALIVE, SO_RCVBUF, SO_REUSEADDR, SO_SNDBUF,
    SO_TYPE, TCP_KEEPIDLE, TCP_MAXSEG, TCP_NODELAY,
};
use linux_abi::syscall::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CLOSE, SYS_DUP, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL,
    SYS_EXIT_GROUP, SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_LISTEN, SYS_RECVFROM,
    SYS_RECVMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKET,
};
use linux_abi::task::{Task, TaskId, TaskState};
use linux_abi::wait_queue::{NoopReadinessHook, PollEvents};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, NetTokenTransport, RxFillStatus,
    SocketAddrV4, SocketOption, SocketOptionValue, SocketStack, TransportError,
    TransportSlotCounts,
};
use snapfs_core::{BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs};
use virtio_guest::net::VirtioNetHdr;

const CLIENT_IP: [u8; 4] = [10, 0, 2, 2];
const SERVER_IP: [u8; 4] = [10, 0, 2, 1];
const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = 1460;

type FrameQueue = Rc<RefCell<VecDeque<(VirtioNetHdr, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct FramePipe {
    a_to_b: FrameQueue,
    b_to_a: FrameQueue,
}

impl FramePipe {
    fn new_pair() -> (PipeTransport, PipeTransport) {
        let p = Self::default();
        let a = PipeTransport {
            tx: p.a_to_b.clone(),
            rx: p.b_to_a.clone(),
        };
        let b = PipeTransport {
            tx: p.b_to_a,
            rx: p.a_to_b,
        };
        (a, b)
    }
}

struct PipeTransport {
    tx: FrameQueue,
    rx: FrameQueue,
}

struct PipeRxToken {
    payload: Vec<u8>,
}

impl NetTokenTransport for PipeTransport {
    type RxToken = PipeRxToken;

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus {
            posted: 0,
            should_notify: false,
        })
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        let Some((hdr, payload)) = self.rx.borrow_mut().pop_front() else {
            return Ok(None);
        };
        let len = payload.len();
        Ok(Some((PipeRxToken { payload }, hdr, len)))
    }

    fn read_rx_payload(
        &self,
        token: &Self::RxToken,
        payload_off: usize,
        dst: &mut [u8],
    ) -> Result<(), TransportError> {
        let end = payload_off
            .checked_add(dst.len())
            .ok_or(TransportError::OutOfBounds)?;
        if end > token.payload.len() {
            return Err(TransportError::OutOfBounds);
        }
        dst.copy_from_slice(&token.payload[payload_off..end]);
        Ok(())
    }

    fn repost_rx_token(&mut self, _token: Self::RxToken) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn release_rx_token(&mut self, _token: Self::RxToken) -> Result<(), TransportError> {
        Ok(())
    }

    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError> {
        self.tx.borrow_mut().push_back((*header, payload.to_vec()));
        Ok(true)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        Ok(0)
    }

    fn can_transmit(&self) -> bool {
        true
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        TransportSlotCounts {
            rx_free: 16,
            rx_in_flight: 16,
            tx_free: 16,
            tx_in_flight: 0,
        }
    }
}

fn build_stack(
    local_ip: [u8; 4],
    gateway: [u8; 4],
    seed: u64,
    transport: PipeTransport,
) -> SocketStack<PipeTransport> {
    let cfg = L3Config::new(local_ip, 30, gateway, EXT_MTU, EXT_MSS, seed).unwrap();
    let mut dev = NetDevice::try_new(transport, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(cfg, &mut dev, instant_from_nanos(0)).unwrap();
    SocketStack::from_interface(iface, dev).unwrap()
}

fn make_pair() -> (
    SocketTable<SocketStack<PipeTransport>>,
    SocketTable<SocketStack<PipeTransport>>,
) {
    let (ta, tb) = FramePipe::new_pair();
    let client = SocketTable::new(build_stack(CLIENT_IP, SERVER_IP, 0x1111, ta));
    let server = SocketTable::new(build_stack(SERVER_IP, CLIENT_IP, 0x2222, tb));
    (client, server)
}

#[allow(clippy::too_many_arguments)]
fn pump_pair(
    now_ns: &mut u64,
    client: &mut SocketTable<SocketStack<PipeTransport>>,
    server: &mut SocketTable<SocketStack<PipeTransport>>,
    client_sched: &mut Scheduler,
    server_sched: &mut Scheduler,
    client_epolls: &mut EpollTable,
    server_epolls: &mut EpollTable,
    iters: usize,
) {
    for _ in 0..iters {
        *now_ns += 1_000_000;
        let _ = client.poll_and_wake(*now_ns, client_sched, client_epolls);
        let _ = client_epolls.flush_wakeups(client_sched);
        let _ = server.poll_and_wake(*now_ns, server_sched, server_epolls);
        let _ = server_epolls.flush_wakeups(server_sched);
    }
}

fn make_mock_frame() -> MockFrame {
    MockFrame::new(MockConfig {
        partition_id: 1,
        kernel_typed_len: 16 * 1024 * 1024,
        user_untyped_len: 16 * 1024 * 1024,
        ..MockConfig::default()
    })
}

fn spawn_task(sched: &mut Scheduler, id: u32) -> TaskId {
    let tid = TaskId::new(id).unwrap();
    let task = Task::new(tid, tid, 1, UserRegs::default()).unwrap();
    sched.spawn(task).unwrap()
}

#[test]
fn sockaddr_in_and_msghdr_and_sockopt_codecs() {
    let sa = SockAddrIn::from_v4(SocketAddrV4::new([10, 0, 2, 1], 8080));
    let raw = sa.to_bytes();
    assert_eq!(raw.len(), SOCKADDR_IN_SIZE);
    // sin_family = AF_INET (LE u16)
    assert_eq!(&raw[0..2], &(AF_INET as u16).to_le_bytes());
    // sin_port = 8080 (big-endian network order)
    assert_eq!(&raw[2..4], &8080u16.to_be_bytes());
    assert_eq!(&raw[4..8], &[10, 0, 2, 1]);
    assert_eq!(&raw[8..16], &[0; 8]);
    let decoded = SockAddrIn::from_bytes(&raw).unwrap();
    assert_eq!(decoded, sa);
    assert_eq!(
        decoded.to_v4().unwrap(),
        SocketAddrV4::new([10, 0, 2, 1], 8080)
    );

    // Short buffer -> EINVAL; non-AF_INET -> EAFNOSUPPORT.
    assert_eq!(SockAddrIn::from_bytes(&raw[..15]), Err(Errno::EINVAL));
    let mut bad_fam = raw;
    bad_fam[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
    assert_eq!(
        SockAddrIn::from_bytes(&bad_fam).unwrap().to_v4(),
        Err(Errno::EAFNOSUPPORT)
    );

    // msghdr round-trip
    let hdr = MsgHdr {
        msg_name: 0x1000,
        msg_namelen: 16,
        msg_iov: 0x2000,
        msg_iovlen: 2,
        msg_control: 0,
        msg_controllen: 0,
        msg_flags: MSG_NOSIGNAL as i32,
    };
    let hraw = hdr.to_le_bytes();
    assert_eq!(hraw.len(), MSGHDR_SIZE);
    assert_eq!(MsgHdr::from_le_bytes(hraw), hdr);

    // sockopt codecs
    assert_eq!(
        decode_sockopt_value(SocketOption::ReuseAddr, &1i32.to_le_bytes()).unwrap(),
        SocketOptionValue::Bool(true)
    );
    assert_eq!(
        decode_sockopt_value(SocketOption::TcpNoDelay, &0i32.to_le_bytes()).unwrap(),
        SocketOptionValue::Bool(false)
    );
    assert_eq!(
        decode_sockopt_value(SocketOption::ReuseAddr, &[1, 0]),
        Err(Errno::EINVAL)
    );
    let mut linger_raw = [0u8; LINGER_SIZE];
    linger_raw[0..4].copy_from_slice(&1i32.to_le_bytes());
    linger_raw[4..8].copy_from_slice(&5i32.to_le_bytes());
    assert_eq!(
        decode_sockopt_value(SocketOption::Linger, &linger_raw).unwrap(),
        SocketOptionValue::Linger {
            onoff: true,
            linger_secs: 5
        }
    );
    assert_eq!(
        encode_sockopt_value(SocketOptionValue::Linger {
            onoff: true,
            linger_secs: 5
        }),
        linger_raw
    );
    assert_eq!(
        decode_sockopt_value(SocketOption::Error, &0i32.to_le_bytes()),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        decode_sockopt_value(SocketOption::Type, &1i32.to_le_bytes()),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        decode_sockopt_value(SocketOption::TcpMaxSeg, &1460u32.to_le_bytes()),
        Err(Errno::ENOPROTOOPT)
    );

    // Flag parsing
    let (ty, ofd_fl, fd_fl) =
        parse_socket_type_flags(SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC).unwrap();
    assert_eq!(ty, SOCK_STREAM);
    assert!(ofd_fl.contains(OpenFlags::NONBLOCK));
    assert!(fd_fl.is_cloexec());
    assert_eq!(
        parse_socket_type_flags(SOCK_STREAM | 0x4000),
        Err(Errno::EINVAL)
    );
    assert_eq!(parse_accept4_flags(0x1000), Err(Errno::EINVAL));
}

#[test]
fn tcp_nonblocking_connect_epoll_data_and_shutdown_end_to_end() {
    let (mut client, mut server) = make_pair();
    let mut c_fds = FDTable::default();
    let mut s_fds = FDTable::default();
    let mut c_sched = Scheduler::default();
    let mut s_sched = Scheduler::default();
    let mut c_ep = EpollTable::new();
    let mut s_ep = EpollTable::new();
    let mut frame = make_mock_frame();
    let mut now_ns = 0u64;

    // Server socket: bind, listen, register on epoll.
    let srv_fd = server
        .sys_socket(
            &mut s_fds,
            AF_INET,
            SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
            0,
        )
        .unwrap();
    assert!(s_fds.get_fd_flags(srv_fd).unwrap().is_cloexec());
    server
        .sys_bind(&s_fds, srv_fd, SocketAddrV4::new(SERVER_IP, 9000))
        .unwrap();
    server.sys_listen(&s_fds, srv_fd, 4).unwrap();
    let s_epfd = s_ep.epoll_create1(&mut s_fds, 0).unwrap();
    s_ep.epoll_ctl(
        &s_fds,
        s_epfd,
        EPOLL_CTL_ADD,
        srv_fd,
        Some(EpollEvent::new(EPOLLIN, srv_fd as u64)),
        &mut server,
    )
    .unwrap();

    // Client socket: non-blocking connect -> EINPROGRESS, wait for EPOLLOUT via epoll.
    let cli_fd = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let c_epfd = c_ep.epoll_create1(&mut c_fds, 0).unwrap();
    c_ep.epoll_ctl(
        &c_fds,
        c_epfd,
        EPOLL_CTL_ADD,
        cli_fd,
        Some(EpollEvent::new(
            EPOLLOUT | EPOLLIN | EPOLLRDHUP,
            cli_fd as u64,
        )),
        &mut client,
    )
    .unwrap();
    let srv_addr = SocketAddrV4::new(SERVER_IP, 9000);
    assert_eq!(
        client.sys_connect_for_task(&c_fds, cli_fd, srv_addr, None),
        Err(Errno::EINPROGRESS)
    );
    assert!(client.is_connecting(&c_fds, cli_fd).unwrap());

    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );

    // Client epoll reports EPOLLOUT after handshake; SO_ERROR == 0.
    let mut evs = [EpollEvent::new(0, 0); 4];
    let c_ready = c_ep
        .epoll_pwait(
            &mut frame,
            &c_fds,
            &mut c_sched,
            c_epfd,
            &mut evs,
            4,
            0,
            None,
            &mut client,
        )
        .unwrap();
    assert_eq!(c_ready, EpollWaitOutcome::Ready(1));
    assert_ne!(evs[0].events & EPOLLOUT, 0);
    assert_eq!(evs[0].data, cli_fd as u64);
    assert!(!client.is_connecting(&c_fds, cli_fd).unwrap());
    let so_err = client
        .sys_getsockopt(&c_fds, cli_fd, SOL_SOCKET, SO_ERROR)
        .unwrap();
    assert_eq!(so_err, 0i32.to_le_bytes().to_vec());

    // Server epoll reports EPOLLIN on listening socket -> accept4 with SOCK_CLOEXEC|SOCK_NONBLOCK.
    let s_ready = s_ep
        .epoll_pwait(
            &mut frame,
            &s_fds,
            &mut s_sched,
            s_epfd,
            &mut evs,
            4,
            0,
            None,
            &mut server,
        )
        .unwrap();
    assert_eq!(s_ready, EpollWaitOutcome::Ready(1));
    assert_ne!(evs[0].events & EPOLLIN, 0);
    let (acc_fd, peer_addr) = server
        .sys_accept4(&mut s_fds, srv_fd, (SOCK_NONBLOCK | SOCK_CLOEXEC) as u32)
        .unwrap();
    assert_eq!(peer_addr.ip, CLIENT_IP);
    assert!(s_fds.get_fd_flags(acc_fd).unwrap().is_cloexec());
    assert!(s_fds
        .get(acc_fd)
        .unwrap()
        .flags()
        .contains(OpenFlags::NONBLOCK));

    // Verify getsockname / getpeername.
    assert_eq!(client.sys_getpeername(&c_fds, cli_fd).unwrap(), srv_addr);
    let cli_local = client.sys_getsockname(&c_fds, cli_fd).unwrap();
    assert_eq!(cli_local.ip, CLIENT_IP);
    assert_eq!(cli_local.port, peer_addr.port);
    assert_eq!(server.sys_getsockname(&s_fds, acc_fd).unwrap(), srv_addr);
    assert_eq!(server.sys_getpeername(&s_fds, acc_fd).unwrap(), cli_local);

    // Send data client -> server.
    let msg = b"hello over smoltcp L3 pipe!";
    let sent = client
        .sys_sendto_for_task(&c_fds, cli_fd, msg, MSG_NOSIGNAL, None, None)
        .unwrap();
    assert_eq!(sent, SocketOpOutcome::Ready(msg.len()));
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );

    // MSG_PEEK reads without consuming.
    let mut peek_buf = [0u8; 64];
    assert_eq!(
        server
            .sys_recvfrom_for_task(&s_fds, acc_fd, &mut peek_buf, MSG_PEEK, None)
            .unwrap(),
        SocketOpOutcome::Ready((msg.len(), Some(cli_local)))
    );
    assert_eq!(&peek_buf[..msg.len()], msg);

    // Normal recv drains payload, subsequent non-blocking recv returns EAGAIN.
    let mut rx_buf = [0u8; 64];
    assert_eq!(
        server
            .sys_recvfrom_for_task(&s_fds, acc_fd, &mut rx_buf, 0, None)
            .unwrap(),
        SocketOpOutcome::Ready((msg.len(), Some(cli_local)))
    );
    assert_eq!(&rx_buf[..msg.len()], msg);
    assert_eq!(
        server.sys_recvfrom_for_task(&s_fds, acc_fd, &mut rx_buf, MSG_DONTWAIT, None),
        Err(Errno::EAGAIN)
    );

    // Half-close client write half -> server sees EPOLLRDHUP + EOF (0 bytes).
    client.sys_shutdown(&c_fds, cli_fd, SHUT_WR).unwrap();
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );
    let s_acc_ep = s_ep.epoll_create1(&mut s_fds, 0).unwrap();
    s_ep.epoll_ctl(
        &s_fds,
        s_acc_ep,
        EPOLL_CTL_ADD,
        acc_fd,
        Some(EpollEvent::new(
            EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR,
            99,
        )),
        &mut server,
    )
    .unwrap();
    let s_eof_ev = s_ep
        .epoll_pwait(
            &mut frame,
            &s_fds,
            &mut s_sched,
            s_acc_ep,
            &mut evs,
            4,
            0,
            None,
            &mut server,
        )
        .unwrap();
    assert_eq!(s_eof_ev, EpollWaitOutcome::Ready(1));
    assert_ne!(evs[0].events & (EPOLLRDHUP | EPOLLIN | EPOLLHUP), 0);
    assert_eq!(
        server
            .sys_recvfrom_for_task(&s_fds, acc_fd, &mut rx_buf, 0, None)
            .unwrap(),
        SocketOpOutcome::Ready((0, Some(cli_local)))
    );

    // Verify options round-trip.
    server
        .sys_setsockopt(
            &s_fds,
            acc_fd,
            SOL_SOCKET,
            SO_KEEPALIVE,
            &1i32.to_le_bytes(),
        )
        .unwrap();
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, SOL_SOCKET, SO_KEEPALIVE)
            .unwrap(),
        1i32.to_le_bytes().to_vec()
    );
    server
        .sys_setsockopt(
            &s_fds,
            acc_fd,
            IPPROTO_TCP,
            TCP_NODELAY,
            &1i32.to_le_bytes(),
        )
        .unwrap();
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, IPPROTO_TCP, TCP_NODELAY)
            .unwrap(),
        1i32.to_le_bytes().to_vec()
    );
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, SOL_SOCKET, SO_TYPE)
            .unwrap(),
        SOCK_STREAM.to_le_bytes().to_vec()
    );
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, IPPROTO_TCP, TCP_MAXSEG)
            .unwrap(),
        u32::from(EXT_MSS).to_le_bytes().to_vec()
    );
    server
        .sys_setsockopt(
            &s_fds,
            acc_fd,
            IPPROTO_TCP,
            TCP_KEEPIDLE,
            &120u32.to_le_bytes(),
        )
        .unwrap();
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, IPPROTO_TCP, TCP_KEEPIDLE)
            .unwrap(),
        120u32.to_le_bytes().to_vec()
    );
    server
        .sys_setsockopt(&s_fds, acc_fd, IPPROTO_IP, IP_TTL, &42u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, IPPROTO_IP, IP_TTL)
            .unwrap(),
        42u32.to_le_bytes().to_vec()
    );
    // It may also be a byte, and -1 is the default.
    for (raw, ttl) in [(&[9][..], 9u32), (&[0xff; 4], 64)] {
        let set = server.sys_setsockopt(&s_fds, acc_fd, IPPROTO_IP, IP_TTL, raw);
        assert_eq!(set, Ok(()));
        let kept = server.sys_getsockopt(&s_fds, acc_fd, IPPROTO_IP, IP_TTL);
        assert_eq!(kept, Ok(ttl.to_le_bytes().to_vec()));
    }
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, SOL_SOCKET, SO_RCVBUF)
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, acc_fd, SOL_SOCKET, SO_SNDBUF)
            .unwrap()
            .len(),
        4
    );
    server
        .sys_setsockopt(
            &s_fds,
            srv_fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &1i32.to_le_bytes(),
        )
        .unwrap();
    assert_eq!(
        server
            .sys_getsockopt(&s_fds, srv_fd, SOL_SOCKET, SO_REUSEADDR)
            .unwrap(),
        1i32.to_le_bytes().to_vec()
    );

    // Clean shutdown and close.
    server.sys_shutdown(&s_fds, acc_fd, SHUT_RDWR).unwrap();
    let _ = client.sys_shutdown(&c_fds, cli_fd, SHUT_RD);
    server.close_fd(&mut s_fds, acc_fd).unwrap();
    server.close_fd(&mut s_fds, srv_fd).unwrap();
    client.close_fd(&mut c_fds, cli_fd).unwrap();
    assert!(server.is_empty());
    assert!(client.is_empty());
}

#[test]
fn udp_sendto_recvfrom_peek_trunc_and_dontwait() {
    let (mut client, mut server) = make_pair();
    let mut c_fds = FDTable::default();
    let mut s_fds = FDTable::default();
    let mut c_sched = Scheduler::default();
    let mut s_sched = Scheduler::default();
    let mut c_ep = EpollTable::new();
    let mut s_ep = EpollTable::new();
    let mut now_ns = 0u64;

    let s_fd = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let c_fd = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let s_addr = SocketAddrV4::new(SERVER_IP, 5353);
    let c_addr = SocketAddrV4::new(CLIENT_IP, 40000);
    server.sys_bind(&s_fds, s_fd, s_addr).unwrap();
    client.sys_bind(&c_fds, c_fd, c_addr).unwrap();

    assert_eq!(
        server
            .sys_getsockopt(&s_fds, s_fd, SOL_SOCKET, SO_TYPE)
            .unwrap(),
        SOCK_DGRAM.to_le_bytes().to_vec()
    );

    // Empty UDP recv -> EAGAIN.
    let mut buf = [0u8; 32];
    assert_eq!(
        server.sys_recvfrom_for_task(&s_fds, s_fd, &mut buf, 0, None),
        Err(Errno::EAGAIN)
    );

    // Send datagram client -> server.
    let payload = b"udp-datagram-payload";
    assert_eq!(
        client
            .sys_sendto_for_task(&c_fds, c_fd, payload, 0, Some(s_addr), None)
            .unwrap(),
        SocketOpOutcome::Ready(payload.len())
    );
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        4,
    );

    // MSG_PEEK | MSG_TRUNC with smaller buffer reports full payload length without consuming.
    let mut tiny = [0u8; 6];
    let (peek_len, peer) = match server
        .sys_recvfrom_for_task(&s_fds, s_fd, &mut tiny, MSG_PEEK | MSG_TRUNC, None)
        .unwrap()
    {
        SocketOpOutcome::Ready(r) => r,
        SocketOpOutcome::Blocked => panic!("unexpected block"),
    };
    assert_eq!(peek_len, payload.len());
    assert_eq!(&tiny, &payload[..6]);
    assert_eq!(peer, Some(c_addr));

    // Full recv consumes the datagram.
    let (got, peer2) = match server
        .sys_recvfrom_for_task(&s_fds, s_fd, &mut buf, 0, None)
        .unwrap()
    {
        SocketOpOutcome::Ready(r) => r,
        SocketOpOutcome::Blocked => panic!("unexpected block"),
    };
    assert_eq!(got, payload.len());
    assert_eq!(&buf[..got], payload);
    assert_eq!(peer2, Some(c_addr));

    // Second recv returns EAGAIN.
    assert_eq!(
        server.sys_recvfrom_for_task(&s_fds, s_fd, &mut buf, MSG_DONTWAIT, None),
        Err(Errno::EAGAIN)
    );
}

#[test]
fn a_udp_socket_on_all_addresses_hears_of_refused_datagrams() {
    let (mut table, _) = make_pair();
    let mut fds = FDTable::default();
    let nobody = SocketAddrV4::new([127, 0, 0, 1], 9);
    let ask = |table: &mut SocketTable<_>, fds: &FDTable, fd, on: i32| {
        table.sys_setsockopt(fds, fd, IPPROTO_IP, IP_RECVERR, &on.to_le_bytes())
    };
    // The program connects the socket, or sets the option before or after `bind`.
    for (connects, early, late) in [(true, 0, 0), (false, 1, 1), (false, 0, 1), (false, 1, 0)] {
        let kind = SOCK_DGRAM | SOCK_NONBLOCK;
        let fd = table.sys_socket(&mut fds, AF_INET, kind, 0).unwrap();
        ask(&mut table, &fds, fd, early).unwrap();
        let everywhere = SocketAddrV4::new([0; 4], 0);
        table.sys_bind(&fds, fd, everywhere).unwrap();
        if early != late {
            ask(&mut table, &fds, fd, late).unwrap();
        }
        let dest = (!connects).then_some(nobody);
        if connects {
            let done = table.sys_connect_for_task(&fds, fd, nobody, None);
            assert_eq!(done, Ok(SocketOpOutcome::Ready(())));
        }
        let hears = connects || late == 1;
        for receives in [false, true] {
            let sent = table.sys_sendto_for_task(&fds, fd, b"x", 0, dest, None);
            assert_eq!(sent, Ok(SocketOpOutcome::Ready(1)));
            let has_error = |table: &SocketTable<_>| {
                let ready = table.readiness_for_fd(&fds, fd).unwrap();
                ready.contains(PollEvents::ERR)
            };
            let error = |table: &mut SocketTable<_>| {
                let raw = table.sys_getsockopt(&fds, fd, SOL_SOCKET, SO_ERROR);
                i32::from_le_bytes(raw.unwrap().try_into().unwrap())
            };
            assert_eq!(has_error(&table), hears);
            if receives {
                let received = table.sys_recvfrom_for_task(&fds, fd, &mut [0; 4], 0, None);
                let (refused, nothing) = (Errno::ECONNREFUSED, Errno::EAGAIN);
                assert_eq!(received, Err(if hears { refused } else { nothing }));
            } else {
                assert_eq!(error(&mut table), if hears { 111 } else { 0 });
            }
            assert!(!has_error(&table));
            assert_eq!(error(&mut table), 0);
        }
    }
}

#[test]
fn a_refused_datagram_fails_the_next_call_also_for_another_host() {
    let (mut table, _) = make_pair();
    let mut fds = FDTable::default();
    let nobody = SocketAddrV4::new([127, 0, 0, 1], 9);
    let server = SocketAddrV4::new(SERVER_IP, 9);
    let refused = Err(Errno::ECONNREFUSED);
    for (connects, next) in [
        (false, "sendto"),
        (true, "sendto"),
        (true, "recvfrom"),
        (true, "SO_ERROR"),
    ] {
        let what = format!("connect {connects}, {next}");
        let kind = SOCK_DGRAM | SOCK_NONBLOCK;
        let fd = table.sys_socket(&mut fds, AF_INET, kind, 0).unwrap();
        let on = 1i32.to_le_bytes();
        table
            .sys_setsockopt(&fds, fd, IPPROTO_IP, IP_RECVERR, &on)
            .unwrap();
        let everywhere = SocketAddrV4::new([0; 4], 0);
        table.sys_bind(&fds, fd, everywhere).unwrap();
        let send = |table: &mut SocketTable<_>, dest| {
            let sent = table.sys_sendto_for_task(&fds, fd, b"x", 0, dest, None);
            sent.map(|sent| assert_eq!(sent, SocketOpOutcome::Ready(1)))
        };
        let error = |table: &mut SocketTable<_>| {
            let raw = table.sys_getsockopt(&fds, fd, SOL_SOCKET, SO_ERROR);
            i32::from_le_bytes(raw.unwrap().try_into().unwrap())
        };
        let has_error = |table: &SocketTable<_>| {
            let ready = table.readiness_for_fd(&fds, fd).unwrap();
            ready.contains(PollEvents::ERR)
        };
        assert_eq!(send(&mut table, Some(nobody)), Ok(()));
        // A call that fails for another reason leaves the error for the next one.
        assert_eq!(send(&mut table, None), Err(Errno::EDESTADDRREQ), "{what}");
        let dest = (!connects).then_some(server);
        if connects {
            let done = table.sys_connect_for_task(&fds, fd, server, None);
            assert_eq!(done, Ok(SocketOpOutcome::Ready(())), "{what}");
        }
        assert!(has_error(&table), "{what}");
        match next {
            "sendto" => assert_eq!(send(&mut table, dest), refused, "{what}"),
            "recvfrom" => {
                let received = table.sys_recvfrom_for_task(&fds, fd, &mut [0; 4], 0, None);
                assert_eq!(received.map(|_| ()), refused, "{what}");
            }
            _ => assert_eq!(error(&mut table), 111, "{what}"),
        }
        assert!(!has_error(&table), "{what}");
        assert_eq!(error(&mut table), 0, "{what}");
        assert_eq!(send(&mut table, dest), Ok(()), "{what}");
    }
}

#[test]
fn blocking_accept_and_recv_wakeup_and_dup_fork_cloexec_refcounting() {
    let (mut client, mut server) = make_pair();
    let mut c_fds = FDTable::default();
    let mut s_fds = FDTable::default();
    let mut c_sched = Scheduler::default();
    let mut s_sched = Scheduler::default();
    let mut c_ep = EpollTable::new();
    let mut s_ep = EpollTable::new();
    let mut frame = make_mock_frame();
    let mut now_ns = 0u64;

    let s_tid = spawn_task(&mut s_sched, 1);
    assert_eq!(s_sched.pick_next(&mut frame), Some(s_tid));

    // Blocking listen socket.
    let srv_fd = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_STREAM, 0)
        .unwrap();
    let s_addr = SocketAddrV4::new(SERVER_IP, 7777);
    server.sys_bind(&s_fds, srv_fd, s_addr).unwrap();
    server.sys_listen(&s_fds, srv_fd, 4).unwrap();

    // Blocking accept -> Blocked on WaitQueue.
    assert_eq!(
        server
            .sys_accept4_for_task(&mut s_fds, srv_fd, 0, Some(&mut s_sched))
            .unwrap(),
        SocketOpOutcome::Blocked
    );
    assert_eq!(s_sched.task(s_tid).unwrap().state, TaskState::Blocked);

    // Client initiates connect -> pumping wakes s_tid!
    let cli_fd = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    assert_eq!(
        client.sys_connect_for_task(&c_fds, cli_fd, s_addr, None),
        Err(Errno::EINPROGRESS)
    );
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );
    assert_eq!(s_sched.task(s_tid).unwrap().state, TaskState::Runnable);

    // Re-running accept succeeds.
    assert_eq!(s_sched.pick_next(&mut frame), Some(s_tid));
    let (acc_fd, _) = match server
        .sys_accept4_for_task(&mut s_fds, srv_fd, 0, Some(&mut s_sched))
        .unwrap()
    {
        SocketOpOutcome::Ready(r) => r,
        SocketOpOutcome::Blocked => panic!("accept should be ready"),
    };

    // Blocking recv -> Blocked on WaitQueue.
    let mut rx = [0u8; 32];
    assert_eq!(
        server
            .sys_recvfrom_for_task(&s_fds, acc_fd, &mut rx, 0, Some(&mut s_sched))
            .unwrap(),
        SocketOpOutcome::Blocked
    );
    assert_eq!(s_sched.task(s_tid).unwrap().state, TaskState::Blocked);

    // Client sends data -> pumping wakes s_tid!
    client
        .sys_sendto_for_task(&c_fds, cli_fd, b"wake!", 0, None, None)
        .unwrap();
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );
    assert_eq!(s_sched.task(s_tid).unwrap().state, TaskState::Runnable);
    let (got, _) = match server
        .sys_recvfrom_for_task(&s_fds, acc_fd, &mut rx, 0, None)
        .unwrap()
    {
        SocketOpOutcome::Ready(r) => r,
        SocketOpOutcome::Blocked => panic!("recv should be ready"),
    };
    assert_eq!(&rx[..got], b"wake!");

    // dup / O_NONBLOCK shared / fork refcount / SOCK_CLOEXEC across execve.
    let OfdKind::Socket(obj_id) = s_fds.get(acc_fd).unwrap().kind else {
        panic!("expected OfdKind::Socket");
    };
    let dup_fd = s_fds.dup(acc_fd).unwrap();
    // dup shares the same OFD -> toggling O_NONBLOCK via dup_fd is visible on acc_fd.
    let fl = s_fds.fcntl(dup_fd, F_GETFL, 0).unwrap();
    s_fds
        .fcntl(dup_fd, F_SETFL, fl | (O_NONBLOCK as u64))
        .unwrap();
    assert!(s_fds
        .get(acc_fd)
        .unwrap()
        .flags()
        .contains(OpenFlags::NONBLOCK));
    assert_eq!(server.refcount(obj_id), Some(1));

    // Fork retains OFD refcount.
    let acc_ofd = s_fds.get(acc_fd).unwrap().clone();
    server.retain_ofd(&acc_ofd).unwrap();
    assert_eq!(server.refcount(obj_id), Some(2));

    // Closing acc_fd leaves dup_fd and forked ref open!
    server.close_fd(&mut s_fds, acc_fd).unwrap();
    assert_eq!(server.refcount(obj_id), Some(2));
    // Closing dup_fd drops parent's OFD ref -> refcount 1 (forked child still alive).
    server.close_fd(&mut s_fds, dup_fd).unwrap();
    assert_eq!(server.refcount(obj_id), Some(1));
    // Releasing forked ref destroys the socket.
    let mut noop = NoopReadinessHook;
    server.release_ofd_with_hook(&acc_ofd, Some(&mut s_sched), &mut noop);
    assert_eq!(server.refcount(obj_id), None);

    // SOCK_CLOEXEC across execve (`close_on_exec`).
    let keep_fd = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM, 0)
        .unwrap();
    let clo_fd = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)
        .unwrap();
    assert_eq!(s_fds.fcntl(keep_fd, F_GETFD, 0).unwrap(), 0);
    assert_eq!(
        s_fds.fcntl(clo_fd, F_GETFD, 0).unwrap(),
        u64::from(FD_CLOEXEC)
    );
    let closed = s_fds.close_on_exec();
    assert!(s_fds.get(keep_fd).is_ok());
    assert_eq!(s_fds.get(clo_fd), Err(Errno::EBADF));
    for ofd in &closed {
        server.release_ofd(ofd);
    }
    assert_eq!(server.len(), 2); // srv_fd + keep_fd
}

#[test]
fn negative_errnos_and_epoll_et_oneshot() {
    let (mut client, mut server) = make_pair();
    let mut c_fds = FDTable::default();
    let mut s_fds = FDTable::default();
    let mut pipes = PipeTable::new();
    let mut c_sched = Scheduler::default();
    let mut s_sched = Scheduler::default();
    let mut c_ep = EpollTable::new();
    let mut s_ep = EpollTable::new();
    let mut frame = make_mock_frame();
    let mut now_ns = 0u64;

    // EAFNOSUPPORT, EOPNOTSUPP (SOCK_RAW), EINVAL (bad flags).
    assert_eq!(
        client.sys_socket(&mut c_fds, AF_INET6, SOCK_STREAM, 0),
        Err(Errno::EAFNOSUPPORT)
    );
    assert_eq!(
        client.sys_socket(&mut c_fds, AF_INET, SOCK_RAW, 0),
        Err(Errno::EOPNOTSUPP)
    );
    assert_eq!(
        client.sys_socket(&mut c_fds, AF_INET, SOCK_STREAM | 0x4000, 0),
        Err(Errno::EINVAL)
    );

    // EBADF on invalid FD, ENOTSOCK on pipe FD.
    assert_eq!(client.sys_listen(&c_fds, 99, 1), Err(Errno::EBADF));
    let [pr, _pw] = pipes.pipe2(&mut c_fds, 0).unwrap();
    assert_eq!(client.sys_listen(&c_fds, pr, 1), Err(Errno::ENOTSOCK));
    assert_eq!(client.sys_getsockname(&c_fds, pr), Err(Errno::ENOTSOCK));
    assert_eq!(
        client.sys_setsockopt(&c_fds, pr, SOL_SOCKET, SO_REUSEADDR, &1i32.to_le_bytes()),
        Err(Errno::ENOTSOCK)
    );

    // ENOTCONN / ENOPROTOOPT / EADDRINUSE.
    let s1 = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    assert_eq!(server.sys_getpeername(&s_fds, s1), Err(Errno::ENOTCONN));
    assert_eq!(
        server.sys_getsockopt(&s_fds, s1, SOL_SOCKET, 9999),
        Err(Errno::ENOPROTOOPT)
    );
    server
        .sys_bind(&s_fds, s1, SocketAddrV4::new(SERVER_IP, 8080))
        .unwrap();
    let s2 = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    assert_eq!(
        server.sys_bind(&s_fds, s2, SocketAddrV4::new(SERVER_IP, 8080)),
        Err(Errno::EADDRINUSE)
    );

    // EPOLLET + EPOLLONESHOT on UDP socket.
    let u_s = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let u_c = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let u_addr = SocketAddrV4::new(SERVER_IP, 6000);
    server.sys_bind(&s_fds, u_s, u_addr).unwrap();
    let epfd = s_ep.epoll_create1(&mut s_fds, 0).unwrap();
    s_ep.epoll_ctl(
        &s_fds,
        epfd,
        EPOLL_CTL_ADD,
        u_s,
        Some(EpollEvent::new(EPOLLIN | EPOLLET | EPOLLONESHOT, 42)),
        &mut server,
    )
    .unwrap();
    let mut evs = [EpollEvent::new(0, 0); 2];
    assert_eq!(
        s_ep.epoll_pwait(
            &mut frame,
            &s_fds,
            &mut s_sched,
            epfd,
            &mut evs,
            2,
            0,
            None,
            &mut server
        )
        .unwrap(),
        EpollWaitOutcome::Ready(0)
    );
    client
        .sys_sendto_for_task(&c_fds, u_c, b"ping", 0, Some(u_addr), None)
        .unwrap();
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        4,
    );
    assert_eq!(
        s_ep.epoll_pwait(
            &mut frame,
            &s_fds,
            &mut s_sched,
            epfd,
            &mut evs,
            2,
            0,
            None,
            &mut server
        )
        .unwrap(),
        EpollWaitOutcome::Ready(1)
    );
    assert_eq!(evs[0].data, 42);
    assert_ne!(evs[0].events & EPOLLIN, 0);
    // EPOLLONESHOT disarms after one delivery.
    assert_eq!(
        s_ep.epoll_pwait(
            &mut frame,
            &s_fds,
            &mut s_sched,
            epfd,
            &mut evs,
            2,
            0,
            None,
            &mut server
        )
        .unwrap(),
        EpollWaitOutcome::Ready(0)
    );
}

// ---------------------------------------------------------------------------
// Minimal in-memory BlockIo + MockFrame callback for AgentKernel syscall test
// ---------------------------------------------------------------------------

struct MemBlk {
    disk: Rc<RefCell<Vec<u8>>>,
    blocks: u64,
}

impl MemBlk {
    fn new(blocks: u64) -> Self {
        Self {
            disk: Rc::new(RefCell::new(vec![0u8; (blocks as usize) * 4096])),
            blocks,
        }
    }
    fn clone_handle(&self) -> Self {
        Self {
            disk: self.disk.clone(),
            blocks: self.blocks,
        }
    }
}

impl BlockIo for MemBlk {
    fn num_blocks(&self) -> u64 {
        self.blocks
    }
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let off = (start.get() as usize) * 4096;
        buf.copy_from_slice(&self.disk.borrow()[off..off + buf.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let off = (start.get() as usize) * 4096;
        self.disk.borrow_mut()[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

type RunCb = Box<dyn FnMut(u16, &mut UserRegs, &mut frame_mock::MockUserSpace) -> UserExitInfo>;

struct ScriptedUserSpace {
    inner: frame_mock::MockUserSpace,
    cb: RunCb,
}

impl VmSpaceOps for ScriptedUserSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        self.inner.untyped_ram_range()
    }
    fn map_untyped(
        &mut self,
        asid: u16,
        vaddr: u64,
        gpa: u64,
        prot: hv_abi::ProtFlags,
    ) -> Result<hv_abi::MmuProgress, frame_api::FrameError> {
        self.inner.map_untyped(asid, vaddr, gpa, prot)
    }
    fn map_batch(
        &mut self,
        asid: u16,
        ops: &[hv_abi::MmuOp],
    ) -> Result<hv_abi::MmuProgress, frame_api::FrameError> {
        self.inner.map_batch(asid, ops)
    }
    fn unmap(
        &mut self,
        asid: u16,
        vaddr: u64,
        len: u64,
    ) -> Result<hv_abi::MmuProgress, frame_api::FrameError> {
        self.inner.unmap(asid, vaddr, len)
    }
    fn run_user(
        &mut self,
        asid: u16,
        regs: &mut UserRegs,
    ) -> Result<UserExitInfo, frame_api::FrameError> {
        Ok((self.cb)(asid, regs, &mut self.inner))
    }
    fn copy_from_user(
        &self,
        asid: u16,
        vaddr: u64,
        dst: &mut [u8],
    ) -> Result<(), frame_api::FrameError> {
        self.inner.copy_from_user(asid, vaddr, dst)
    }
    fn copy_to_user(
        &mut self,
        asid: u16,
        vaddr: u64,
        src: &[u8],
    ) -> Result<(), frame_api::FrameError> {
        self.inner.copy_to_user(asid, vaddr, src)
    }
    fn protect(
        &mut self,
        asid: u16,
        vaddr: u64,
        len: u64,
        prot: hv_abi::ProtFlags,
    ) -> Result<hv_abi::MmuProgress, frame_api::FrameError> {
        self.inner.protect(asid, vaddr, len, prot)
    }
    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
        self.inner.read_untyped(gpa, dst)
    }
    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), frame_api::FrameError> {
        self.inner.write_untyped(gpa, src)
    }
    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), frame_api::FrameError> {
        self.inner.zero_untyped_page(gpa)
    }
    fn copy_untyped_page(
        &mut self,
        src_gpa: u64,
        dst_gpa: u64,
    ) -> Result<(), frame_api::FrameError> {
        self.inner.copy_untyped_page(src_gpa, dst_gpa)
    }
}

struct TestFrame {
    us: ScriptedUserSpace,
    dma: frame_mock::MockDmaRegion,
    boot_info: BootInfo,
    step: usize,
    pending_events: EventMask,
    dma_notifies: Vec<u32>,
}

impl VerifiedFrame for TestFrame {
    type UserSpace = ScriptedUserSpace;
    type DmaRegion = frame_mock::MockDmaRegion;

    fn boot_info(&self) -> &BootInfo {
        &self.boot_info
    }
    fn user_space(&self) -> &Self::UserSpace {
        &self.us
    }
    fn user_space_mut(&mut self) -> &mut Self::UserSpace {
        &mut self.us
    }
    fn dma_region(&self) -> &Self::DmaRegion {
        &self.dma
    }
    fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
        &mut self.dma
    }
    fn take_pending_events(&mut self) -> EventMask {
        let e = self.pending_events;
        self.pending_events = EventMask::EMPTY;
        e
    }
    fn set_events_masked(&mut self, _masked: bool) {}
    fn dma_notify(&mut self, dev_queue_mask: u32) {
        self.dma_notifies.push(dev_queue_mask);
    }
    fn arm_timer(&mut self, _deadline_ns: u64) {}
    fn monotonic_ns(&self) -> u64 {
        (self.step as u64) * 1_000_000
    }
    fn wall_clock_ns(&self) -> u64 {
        1_700_000_000_000_000_000
    }
    fn halt_until_event(&mut self) {
        self.step += 1;
    }
    fn ack_snapshot_commit(&mut self, _ack: &hv_abi::SnapAck) -> Result<(), frame_api::FrameError> {
        Ok(())
    }
}

fn minimal_elf(entry: u64) -> Vec<u8> {
    let mut e = vec![0u8; 4096];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2; // ELF64
    e[5] = 1; // LE
    e[6] = 1; // EV_CURRENT
    e[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    e[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    e[20..24].copy_from_slice(&1u32.to_le_bytes());
    e[24..32].copy_from_slice(&entry.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    e[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    e[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    e[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let p = 64;
    e[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    e[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    e[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
    e[p + 16..p + 24].copy_from_slice(&entry.to_le_bytes());
    e[p + 24..p + 32].copy_from_slice(&entry.to_le_bytes());
    e[p + 32..p + 40].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 40..p + 48].copy_from_slice(&4096u64.to_le_bytes());
    e[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    e
}

#[allow(clippy::too_many_arguments)]
fn syscall_exit(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    regs: &mut UserRegs,
) -> UserExitInfo {
    regs.rax = nr;
    regs.rdi = a0;
    regs.rsi = a1;
    regs.rdx = a2;
    regs.r10 = a3;
    regs.r8 = a4;
    regs.r9 = a5;
    UserExitInfo {
        reason: UserExitReason::Syscall as u32,
        vector: 0,
        fault_addr: 0,
        error_code: 0,
    }
}

#[test]
fn agent_kernel_dispatches_socket_syscalls_and_udp_echo_over_net_stack() {
    let total_blocks = 256u64;
    let log_blocks = 8u64;
    let layout = PoolLayout::new(total_blocks, log_blocks).unwrap();
    let blk = MemBlk::new(total_blocks);
    let blk_handle = blk.clone_handle();
    let mut fs = SnapFs::format(blk, layout, [0x22; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    let init_h = fs
        .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
        .unwrap();
    let elf = minimal_elf(0x40_0000);
    fs.write(init_h, 0, &elf, 1000).unwrap();
    fs.sync(1000).unwrap();
    drop(fs);

    let (client_transport, server_transport) = FramePipe::new_pair();
    let client_stack = build_stack(CLIENT_IP, SERVER_IP, 0xaaaa, client_transport);
    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0xbbbb, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let server_table_clone = server_table.clone();

    let inner = make_mock_frame();
    let mut bi = *inner.boot_info();
    bi.blk_capacity_sectors = total_blocks * 8;
    bi.ipv4_addr = CLIENT_IP;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = SERVER_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    bi.validate().unwrap();
    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);

    // Prepare peer UDP echo server on 10.0.2.1:5000.
    let mut peer_fds = FDTable::default();
    let peer_udp = server_table_clone
        .borrow_mut()
        .sys_socket(&mut peer_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let peer_addr = SocketAddrV4::new(SERVER_IP, 5000);
    server_table_clone
        .borrow_mut()
        .sys_bind(&peer_fds, peer_udp, peer_addr)
        .unwrap();

    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let udp_fd_c = udp_fd.clone();
    let got_echo = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let got_echo_c = got_echo.clone();
    let step_c = step_ctr.clone();

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let pump_peer_echo = || {
            let mut srv = server_table_clone.borrow_mut();
            let mut ps = Scheduler::default();
            let mut pep = EpollTable::new();
            for t in 1..=6u64 {
                let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
            }
            let mut buf = [0u8; 64];
            if let Ok(SocketOpOutcome::Ready((n, Some(from)))) =
                srv.sys_recvfrom_for_task(&peer_fds, peer_udp, &mut buf, 0, None)
            {
                let _ =
                    srv.sys_sendto_for_task(&peer_fds, peer_udp, &buf[..n], 0, Some(from), None);
                for t in 7..=12u64 {
                    let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                }
            }
        };
        let step = step_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match step {
            // Map RW scratch page at 0x500000
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            // socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            // bind(fd, 10.0.2.2:41234)
            2 => {
                let fd = regs.rax as i32;
                assert!(fd >= 3, "socket failed: {}", regs.rax as i64);
                udp_fd_c.store(fd, std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(SocketAddrV4::new(CLIENT_IP, 41234)).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // getsockname(fd) -> verify IP and big-endian port
            3 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 256, &cap).unwrap();
                syscall_exit(
                    SYS_GETSOCKNAME,
                    fd as u64,
                    scratch + 260,
                    scratch + 256,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // setsockopt(SO_REUSEADDR, 1)
            4 => {
                assert_eq!(regs.rax, 0);
                let mut sa_raw = [0u8; SOCKADDR_IN_SIZE];
                mem.copy_from_user(asid, scratch + 260, &mut sa_raw)
                    .unwrap();
                let sa = SockAddrIn::from_bytes(&sa_raw).unwrap();
                assert_eq!(sa.to_v4().unwrap(), SocketAddrV4::new(CLIENT_IP, 41234));
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                mem.copy_to_user(asid, scratch + 280, &1i32.to_le_bytes())
                    .unwrap();
                syscall_exit(
                    SYS_SETSOCKOPT,
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_REUSEADDR as u64,
                    scratch + 280,
                    4,
                    0,
                    regs,
                )
            }
            // getsockopt(SO_TYPE)
            5 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                mem.copy_to_user(asid, scratch + 300, &4u32.to_le_bytes())
                    .unwrap();
                syscall_exit(
                    SYS_GETSOCKOPT,
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_TYPE as u64,
                    scratch + 304,
                    scratch + 300,
                    0,
                    regs,
                )
            }
            // sendto peer -> returns 11 bytes sent
            6 => {
                assert_eq!(regs.rax, 0);
                let mut raw = [0u8; 4];
                mem.copy_from_user(asid, scratch + 304, &mut raw).unwrap();
                assert_eq!(i32::from_le_bytes(raw), SOCK_DGRAM);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(peer_addr).to_bytes();
                mem.copy_to_user(asid, scratch + 64, &sa).unwrap();
                mem.copy_to_user(asid, scratch + 128, b"ping-kernel")
                    .unwrap();
                syscall_exit(
                    SYS_SENDTO,
                    fd as u64,
                    scratch + 128,
                    11,
                    MSG_NOSIGNAL as u64,
                    scratch + 64,
                    SOCKADDR_IN_SIZE as u64,
                    regs,
                )
            }
            // Pump peer echo server and call recvfrom -> receives real echoed UDP packet!
            7 => {
                assert_eq!(regs.rax, 11);
                pump_peer_echo();
                // Trigger a kernel loop poll via getsockname first so RX frame is ingested.
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 256, &cap).unwrap();
                syscall_exit(
                    SYS_GETSOCKNAME,
                    fd as u64,
                    scratch + 260,
                    scratch + 256,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            8 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 256, &cap).unwrap();
                syscall_exit(
                    SYS_RECVFROM,
                    fd as u64,
                    scratch + 512,
                    64,
                    0,
                    scratch + 260,
                    scratch + 256,
                    regs,
                )
            }
            // Verify echoed bytes and peer address, then test dup / close / ENOTSOCK / epoll
            9 => {
                let n = regs.rax as usize;
                assert_eq!(n, 11, "recvfrom ret={}", regs.rax as i64);
                let mut out = vec![0u8; n];
                mem.copy_from_user(asid, scratch + 512, &mut out).unwrap();
                *got_echo_c.lock().unwrap() = out;
                let mut peer_raw = [0u8; SOCKADDR_IN_SIZE];
                mem.copy_from_user(asid, scratch + 260, &mut peer_raw)
                    .unwrap();
                assert_eq!(
                    SockAddrIn::from_bytes(&peer_raw).unwrap().to_v4().unwrap(),
                    peer_addr
                );
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_DUP, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            10 => {
                let dup_fd = regs.rax as i32;
                assert!(dup_fd >= 3);
                syscall_exit(SYS_CLOSE, dup_fd as u64, 0, 0, 0, 0, 0, regs)
            }
            11 => {
                assert_eq!(regs.rax, 0);
                syscall_exit(SYS_LISTEN, 1, 4, 0, 0, 0, 0, regs)
            }
            12 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_ACCEPT, 1, 0, 0, 0, 0, 0, regs)
            }
            13 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_ACCEPT4, 1, 0, 0, 0, 0, 0, regs)
            }
            14 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_SHUTDOWN, 1, SHUT_RDWR as u64, 0, 0, 0, 0, regs)
            }
            15 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_GETPEERNAME, 1, scratch, scratch + 256, 0, 0, 0, regs)
            }
            16 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                mem.copy_to_user(asid, scratch + 600, &[0u8; MSGHDR_SIZE])
                    .unwrap();
                syscall_exit(SYS_SENDMSG, 1, scratch + 600, 0, 0, 0, 0, regs)
            }
            17 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_RECVMSG, 1, scratch + 600, 0, 0, 0, 0, regs)
            }
            18 => {
                assert_eq!(regs.rax, Errno::ENOTSOCK.to_linux_ret());
                syscall_exit(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0, regs)
            }
            19 => {
                let epfd = regs.rax as i32;
                assert!(epfd >= 3);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let ev = EpollEvent::new(EPOLLOUT, fd as u64).to_le_bytes();
                mem.copy_to_user(asid, scratch + 700, &ev).unwrap();
                syscall_exit(
                    SYS_EPOLL_CTL,
                    epfd as u64,
                    EPOLL_CTL_ADD as u64,
                    fd as u64,
                    scratch + 700,
                    0,
                    0,
                    regs,
                )
            }
            20 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let frame = TestFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        dma_notifies: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let _ = UntypedSliceOps::len(frame.dma_region());
    struct TestEntropy(u8);
    impl linux_abi::EntropySource for TestEntropy {
        fn fill_bytes(
            &mut self,
            dst: &mut [u8],
            _mode: linux_abi::EntropyMode,
        ) -> Result<(), linux_abi::EntropyError> {
            for b in dst.iter_mut() {
                self.0 = self.0.wrapping_add(17);
                *b = self.0;
            }
            Ok(())
        }
        fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
            self.0 = seed[0];
            Ok(())
        }
    }
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, TestEntropy(1)).unwrap();
    kernel.attach_net(client_stack);
    let code = kernel.run().unwrap();
    assert_eq!(code, 0);
    assert_eq!(&*got_echo.lock().unwrap(), b"ping-kernel");
    assert!(kernel.sockets().unwrap().is_empty());
}

struct SeededTestEntropy(u8);

impl linux_abi::EntropySource for SeededTestEntropy {
    fn fill_bytes(
        &mut self,
        dst: &mut [u8],
        _mode: linux_abi::EntropyMode,
    ) -> Result<(), linux_abi::EntropyError> {
        for b in dst.iter_mut() {
            self.0 = self.0.wrapping_add(17);
            *b = self.0;
        }
        Ok(())
    }
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        self.0 = seed[0];
        Ok(())
    }
}

fn setup_kernel_fs_and_boot_info(total_blocks: u64, log_blocks: u64) -> (MemBlk, BootInfo) {
    let layout = PoolLayout::new(total_blocks, log_blocks).unwrap();
    let blk = MemBlk::new(total_blocks);
    let blk_handle = blk.clone_handle();
    let mut fs = SnapFs::format(blk, layout, [0x33; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    let init_h = fs
        .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
        .unwrap();
    let elf = minimal_elf(0x40_0000);
    fs.write(init_h, 0, &elf, 1000).unwrap();
    fs.sync(1000).unwrap();
    drop(fs);

    let inner = make_mock_frame();
    let mut bi = *inner.boot_info();
    bi.blk_capacity_sectors = total_blocks * 8;
    bi.ipv4_addr = CLIENT_IP;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = SERVER_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    bi.validate().unwrap();
    (blk_handle, bi)
}

#[allow(clippy::too_many_arguments)]
fn write_iov_and_msghdr(
    mem: &mut frame_mock::MockUserSpace,
    asid: u16,
    msg_va: u64,
    iov_va: u64,
    buf_va: u64,
    buf_len: u64,
    name_va: u64,
    name_len: u32,
) {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&buf_va.to_le_bytes());
    iov[8..16].copy_from_slice(&buf_len.to_le_bytes());
    mem.copy_to_user(asid, iov_va, &iov).unwrap();
    let hdr = MsgHdr {
        msg_name: name_va,
        msg_namelen: name_len,
        msg_iov: iov_va,
        msg_iovlen: 1,
        msg_control: 0,
        msg_controllen: 0,
        msg_flags: 0,
    };
    mem.copy_to_user(asid, msg_va, &hdr.to_le_bytes()).unwrap();
}

#[test]
fn recvmsg_trunc_immediate_and_getsockopt_short_optlen() {
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (client_transport, server_transport) = FramePipe::new_pair();
    let client_stack = build_stack(CLIENT_IP, SERVER_IP, 0xcccc, client_transport);
    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0xdddd, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let mut peer_fds = FDTable::default();
    let peer_udp = server_table
        .borrow_mut()
        .sys_socket(&mut peer_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let peer_addr = SocketAddrV4::new(SERVER_IP, 5555);
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 45555);
    server_table
        .borrow_mut()
        .sys_bind(&peer_fds, peer_udp, peer_addr)
        .unwrap();

    let payload = b"0123456789abcdef"; // 16 bytes
    let server_c = server_table.clone();
    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();

    let send_one_dgram = move |t_base: u64| {
        let mut srv = server_c.borrow_mut();
        let mut ps = Scheduler::default();
        let mut pep = EpollTable::new();
        srv.sys_sendto_for_task(&peer_fds, peer_udp, payload, 0, Some(cli_addr), None)
            .unwrap();
        for t in t_base..t_base + 4 {
            let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
        }
    };

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Blocker 2 regression: getsockopt(SO_TYPE) with 1-byte buffer updates *optlen to 1 (not 4).
            3 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                mem.copy_to_user(asid, scratch + 32, &1u32.to_le_bytes())
                    .unwrap();
                mem.copy_to_user(asid, scratch + 36, &[0xAAu8; 4]).unwrap();
                syscall_exit(
                    SYS_GETSOCKOPT,
                    fd as u64,
                    SOL_SOCKET as u64,
                    SO_TYPE as u64,
                    scratch + 36,
                    scratch + 32,
                    0,
                    regs,
                )
            }
            // Verify *optlen == 1 and only 1 byte copied; then queue a 16-byte datagram.
            4 => {
                assert_eq!(regs.rax, 0);
                let mut len_raw = [0u8; 4];
                mem.copy_from_user(asid, scratch + 32, &mut len_raw)
                    .unwrap();
                assert_eq!(u32::from_le_bytes(len_raw), 1);
                let mut val_raw = [0u8; 4];
                mem.copy_from_user(asid, scratch + 36, &mut val_raw)
                    .unwrap();
                assert_eq!(val_raw[0], SOCK_DGRAM as u8);
                assert_eq!(&val_raw[1..4], &[0xAA, 0xAA, 0xAA]);

                send_one_dgram(1);
                // Let kernel run loop poll RX via getsockname before immediate recvmsg.
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 64, &cap).unwrap();
                syscall_exit(
                    SYS_GETSOCKNAME,
                    fd as u64,
                    scratch + 68,
                    scratch + 64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Blocker 1a: immediate recvmsg WITHOUT input MSG_TRUNC, short 6-byte iovec.
            // Expect return == 6 AND output msghdr.msg_flags & MSG_TRUNC != 0.
            5 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                write_iov_and_msghdr(
                    mem,
                    asid,
                    scratch + 128,
                    scratch + 256,
                    scratch + 300,
                    6,
                    scratch + 360,
                    SOCKADDR_IN_SIZE as u32,
                );
                syscall_exit(SYS_RECVMSG, fd as u64, scratch + 128, 0, 0, 0, 0, regs)
            }
            // Verify immediate recvmsg without input MSG_TRUNC, then test WITH input MSG_TRUNC.
            6 => {
                assert_eq!(regs.rax, 6);
                let mut got = [0u8; 6];
                mem.copy_from_user(asid, scratch + 300, &mut got).unwrap();
                assert_eq!(&got, &payload[..6]);
                let mut hraw = [0u8; MSGHDR_SIZE];
                mem.copy_from_user(asid, scratch + 128, &mut hraw).unwrap();
                let hdr = MsgHdr::from_le_bytes(hraw);
                assert_ne!(hdr.msg_flags & (MSG_TRUNC as i32), 0);

                send_one_dgram(10);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 64, &cap).unwrap();
                syscall_exit(
                    SYS_GETSOCKNAME,
                    fd as u64,
                    scratch + 68,
                    scratch + 64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Blocker 1b: immediate recvmsg WITH input MSG_TRUNC, short 6-byte iovec.
            // Expect return == 16 (real untruncated length) AND output msg_flags & MSG_TRUNC != 0.
            7 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                mem.copy_to_user(asid, scratch + 300, &[0xBBu8; 16])
                    .unwrap();
                write_iov_and_msghdr(
                    mem,
                    asid,
                    scratch + 128,
                    scratch + 256,
                    scratch + 300,
                    6,
                    scratch + 360,
                    SOCKADDR_IN_SIZE as u32,
                );
                syscall_exit(
                    SYS_RECVMSG,
                    fd as u64,
                    scratch + 128,
                    MSG_TRUNC as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            8 => {
                assert_eq!(regs.rax, payload.len() as u64);
                let mut got = [0u8; 16];
                mem.copy_from_user(asid, scratch + 300, &mut got).unwrap();
                assert_eq!(&got[..6], &payload[..6]);
                assert_eq!(&got[6..16], &[0xBB; 10]);
                let mut hraw = [0u8; MSGHDR_SIZE];
                mem.copy_from_user(asid, scratch + 128, &mut hraw).unwrap();
                let hdr = MsgHdr::from_le_bytes(hraw);
                assert_ne!(hdr.msg_flags & (MSG_TRUNC as i32), 0);

                // Also verify recvfrom WITH input MSG_TRUNC returns real length (16) and copies 6 bytes.
                send_one_dgram(20);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let cap = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
                mem.copy_to_user(asid, scratch + 64, &cap).unwrap();
                syscall_exit(
                    SYS_GETSOCKNAME,
                    fd as u64,
                    scratch + 68,
                    scratch + 64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            9 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(
                    SYS_RECVFROM,
                    fd as u64,
                    scratch + 400,
                    6,
                    MSG_TRUNC as u64,
                    0,
                    0,
                    regs,
                )
            }
            10 => {
                assert_eq!(regs.rax, payload.len() as u64);
                let mut got = [0u8; 6];
                mem.copy_from_user(asid, scratch + 400, &mut got).unwrap();
                assert_eq!(&got, &payload[..6]);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = TestFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        dma_notifies: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(7)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn recvmsg_trunc_blocked_resume_sets_msg_trunc_flag() {
    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (client_transport, server_transport) = FramePipe::new_pair();
    let client_stack = build_stack(CLIENT_IP, SERVER_IP, 0xeeee, client_transport);
    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0xffff, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let mut peer_fds = FDTable::default();
    let peer_udp = server_table
        .borrow_mut()
        .sys_socket(&mut peer_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let peer_addr = SocketAddrV4::new(SERVER_IP, 5556);
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 45556);
    server_table
        .borrow_mut()
        .sys_bind(&peer_fds, peer_udp, peer_addr)
        .unwrap();

    let payload = b"blocked-trunc-msg!"; // 18 bytes
    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();
    let sent_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sent_flag_c = sent_flag.clone();

    struct SenderFrame {
        inner: TestFrame,
        sent: Arc<std::sync::atomic::AtomicBool>,
        server: Rc<RefCell<SocketTable<SocketStack<PipeTransport>>>>,
        peer_fds: FDTable,
        peer_udp: i32,
        cli_addr: SocketAddrV4,
        payload: &'static [u8],
    }

    impl VerifiedFrame for SenderFrame {
        type UserSpace = ScriptedUserSpace;
        type DmaRegion = frame_mock::MockDmaRegion;
        fn boot_info(&self) -> &BootInfo {
            self.inner.boot_info()
        }
        fn user_space(&self) -> &Self::UserSpace {
            self.inner.user_space()
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            self.inner.user_space_mut()
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            self.inner.dma_region()
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            self.inner.dma_region_mut()
        }
        fn take_pending_events(&mut self) -> EventMask {
            self.inner.take_pending_events()
        }
        fn set_events_masked(&mut self, masked: bool) {
            self.inner.set_events_masked(masked);
        }
        fn dma_notify(&mut self, dev_queue_mask: u32) {
            self.inner.dma_notify(dev_queue_mask);
        }
        fn arm_timer(&mut self, deadline_ns: u64) {
            self.inner.arm_timer(deadline_ns);
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
        fn wall_clock_ns(&self) -> u64 {
            self.inner.wall_clock_ns()
        }
        fn halt_until_event(&mut self) {
            self.inner.step += 1;
            if !self.sent.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let mut srv = self.server.borrow_mut();
                let mut ps = Scheduler::default();
                let mut pep = EpollTable::new();
                srv.sys_sendto_for_task(
                    &self.peer_fds,
                    self.peer_udp,
                    self.payload,
                    0,
                    Some(self.cli_addr),
                    None,
                )
                .unwrap();
                for t in 1..=4u64 {
                    let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                }
                self.inner.pending_events.insert(EventMask::VIRTIO_NET);
            }
        }
        fn ack_snapshot_commit(
            &mut self,
            ack: &hv_abi::SnapAck,
        ) -> Result<(), frame_api::FrameError> {
            self.inner.ack_snapshot_commit(ack)
        }
    }

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            // Blocking UDP socket (no SOCK_NONBLOCK).
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                SOCK_DGRAM as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Blocking recvmsg WITHOUT input MSG_TRUNC and short 5-byte iovec.
            // Parks in PendingSyscall::SocketRecvMsg until halt_until_event delivers datagram!
            3 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                write_iov_and_msghdr(
                    mem,
                    asid,
                    scratch + 128,
                    scratch + 256,
                    scratch + 300,
                    5,
                    scratch + 360,
                    SOCKADDR_IN_SIZE as u32,
                );
                syscall_exit(SYS_RECVMSG, fd as u64, scratch + 128, 0, 0, 0, 0, regs)
            }
            // Verify resumed recvmsg copied 5 bytes, returned 5, and set msghdr.msg_flags |= MSG_TRUNC!
            4 => {
                assert_eq!(regs.rax, 5);
                let mut got = [0u8; 5];
                mem.copy_from_user(asid, scratch + 300, &mut got).unwrap();
                assert_eq!(&got, &payload[..5]);
                let mut hraw = [0u8; MSGHDR_SIZE];
                mem.copy_from_user(asid, scratch + 128, &mut hraw).unwrap();
                let hdr = MsgHdr::from_le_bytes(hraw);
                assert_ne!(hdr.msg_flags & (MSG_TRUNC as i32), 0);
                assert_eq!(hdr.msg_namelen, SOCKADDR_IN_SIZE as u32);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = SenderFrame {
        inner: TestFrame {
            us: ScriptedUserSpace { inner: mock_us, cb },
            dma: mock_dma,
            boot_info: bi,
            step: 0,
            pending_events: EventMask::EMPTY,
            dma_notifies: Vec::new(),
        },
        sent: sent_flag_c,
        server: server_table,
        peer_fds,
        peer_udp,
        cli_addr,
        payload,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(9)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(sent_flag.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn p1_1_net_timer_deadline_armed_and_lost_syn_retransmits() {
    use linux_abi::agent_socket_table_config;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (client_transport, server_transport) = FramePipe::new_pair();
    let drop_first_syn = Arc::new(AtomicBool::new(true));
    let drop_c = drop_first_syn.clone();
    let c_tx_q = client_transport.tx.clone();
    let c_rx_q = client_transport.rx.clone();

    struct DroppingTransport {
        inner: PipeTransport,
        drop_next: Arc<AtomicBool>,
    }
    impl NetTokenTransport for DroppingTransport {
        type RxToken = PipeRxToken;
        fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
            self.inner.fill_rx()
        }
        fn poll_rx_token(
            &mut self,
        ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
            self.inner.poll_rx_token()
        }
        fn read_rx_payload(
            &self,
            token: &Self::RxToken,
            off: usize,
            dst: &mut [u8],
        ) -> Result<(), TransportError> {
            self.inner.read_rx_payload(token, off, dst)
        }
        fn repost_rx_token(&mut self, token: Self::RxToken) -> Result<bool, TransportError> {
            self.inner.repost_rx_token(token)
        }
        fn release_rx_token(&mut self, token: Self::RxToken) -> Result<(), TransportError> {
            self.inner.release_rx_token(token)
        }
        fn submit_tx(
            &mut self,
            header: &VirtioNetHdr,
            payload: &[u8],
        ) -> Result<bool, TransportError> {
            if self.drop_next.swap(false, Ordering::SeqCst) {
                return Ok(true); // silently drop first SYN!
            }
            self.inner.submit_tx(header, payload)
        }
        fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
            self.inner.reclaim_tx()
        }
        fn can_transmit(&self) -> bool {
            true
        }
        fn slot_counts(&self) -> TransportSlotCounts {
            self.inner.slot_counts()
        }
    }

    let c_cfg = L3Config::new(CLIENT_IP, 30, SERVER_IP, EXT_MTU, EXT_MSS, 0x1010).unwrap();
    let mut c_dev = NetDevice::try_new(
        DroppingTransport {
            inner: client_transport,
            drop_next: drop_c,
        },
        EXT_MTU,
        EXT_MSS,
    )
    .unwrap();
    let c_iface = L3Interface::new(c_cfg, &mut c_dev, instant_from_nanos(0)).unwrap();
    let client_stack = SocketStack::new(c_iface, c_dev, agent_socket_table_config(&c_cfg)).unwrap();

    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0x2020, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let mut s_fds = FDTable::default();
    let srv_fd = server_table
        .borrow_mut()
        .sys_socket(&mut s_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let srv_addr = SocketAddrV4::new(SERVER_IP, 9100);
    server_table
        .borrow_mut()
        .sys_bind(&s_fds, srv_fd, srv_addr)
        .unwrap();
    server_table
        .borrow_mut()
        .sys_listen(&s_fds, srv_fd, 4)
        .unwrap();

    struct TimerClockFrame {
        inner: TestFrame,
        clock_ns: Arc<AtomicU64>,
        armed_dl: Option<u64>,
        saw_net_timer_arm: bool,
        server: Rc<RefCell<SocketTable<SocketStack<PipeTransport>>>>,
        c_tx: FrameQueue,
        c_rx: FrameQueue,
        dma_events: Vec<u32>,
    }

    impl VerifiedFrame for TimerClockFrame {
        type UserSpace = ScriptedUserSpace;
        type DmaRegion = frame_mock::MockDmaRegion;
        fn boot_info(&self) -> &BootInfo {
            self.inner.boot_info()
        }
        fn user_space(&self) -> &Self::UserSpace {
            self.inner.user_space()
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            self.inner.user_space_mut()
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            self.inner.dma_region()
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            self.inner.dma_region_mut()
        }
        fn take_pending_events(&mut self) -> EventMask {
            self.inner.take_pending_events()
        }
        fn set_events_masked(&mut self, masked: bool) {
            self.inner.set_events_masked(masked);
        }
        fn dma_notify(&mut self, mask: u32) {
            self.dma_events.push(mask);
            self.inner.dma_notify(mask);
        }
        fn arm_timer(&mut self, dl: u64) {
            self.armed_dl = Some(dl);
            self.saw_net_timer_arm = true;
        }
        fn monotonic_ns(&self) -> u64 {
            self.clock_ns.load(Ordering::SeqCst)
        }
        fn wall_clock_ns(&self) -> u64 {
            1_700_000_000_000_000_000
        }
        fn halt_until_event(&mut self) {
            if let Some(dl) = self.armed_dl.take() {
                let now = self.clock_ns.load(Ordering::SeqCst);
                let next = dl.max(now + 1_000_000);
                self.clock_ns.store(next, Ordering::SeqCst);
                self.inner.pending_events.insert(EventMask::TIMER);
            } else {
                let now = self.clock_ns.fetch_add(1_000_000, Ordering::SeqCst);
                let _ = now;
            }
            if !self.c_tx.borrow().is_empty() {
                let mut srv = self.server.borrow_mut();
                let mut ps = Scheduler::default();
                let mut pep = EpollTable::new();
                let now = self.clock_ns.load(Ordering::SeqCst);
                let _ = srv.poll_and_wake(now, &mut ps, &mut pep);
                if !self.c_rx.borrow().is_empty() {
                    self.inner.pending_events.insert(EventMask::VIRTIO_NET);
                }
            }
        }
        fn ack_snapshot_commit(
            &mut self,
            ack: &hv_abi::SnapAck,
        ) -> Result<(), frame_api::FrameError> {
            self.inner.ack_snapshot_commit(ack)
        }
    }

    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cli_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let cli_fd_c = cli_fd.clone();
    let step_c = step_ctr.clone();
    let connected = Arc::new(AtomicBool::new(false));
    let connected_c = connected.clone();

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                SOCK_STREAM as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                cli_fd_c.store(fd, Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(srv_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    linux_abi::syscall::SYS_CONNECT,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            3 => {
                assert_eq!(regs.rax, 0, "connect after SYN retransmit failed");
                connected_c.store(true, Ordering::SeqCst);
                let fd = cli_fd_c.load(Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = TimerClockFrame {
        inner: TestFrame {
            us: ScriptedUserSpace { inner: mock_us, cb },
            dma: mock_dma,
            boot_info: bi,
            step: 0,
            pending_events: EventMask::EMPTY,
            dma_notifies: Vec::new(),
        },
        clock_ns: Arc::new(AtomicU64::new(0)),
        armed_dl: None,
        saw_net_timer_arm: false,
        server: server_table,
        c_tx: c_tx_q,
        c_rx: c_rx_q,
        dma_events: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(11)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(connected.load(Ordering::SeqCst));
    assert!(
        !drop_first_syn.load(Ordering::SeqCst),
        "first SYN should have been dropped"
    );
    assert!(
        kernel.frame().saw_net_timer_arm,
        "net timer deadline must be armed"
    );
    assert!(
        kernel
            .frame()
            .dma_events
            .contains(&EventMask::VIRTIO_NET.bits()),
        "dma_notify(EV_VIRTIO_NET) must fire"
    );
}

#[test]
fn p1_3_agent_socket_table_config_fits_in_4mib_heap() {
    use linux_abi::{agent_socket_table_config, AGENT_SOCKET_RING_BUDGET_BYTES};
    let cfg = L3Config::new(CLIENT_IP, 30, SERVER_IP, EXT_MTU, EXT_MSS, 0x4242).unwrap();
    let table_cfg = agent_socket_table_config(&cfg);
    table_cfg.validate().unwrap();
    let max_backing = table_cfg.max_backing_sockets();
    assert!(
        max_backing * (table_cfg.tcp_rx_buf_bytes + table_cfg.tcp_tx_buf_bytes)
            <= AGENT_SOCKET_RING_BUDGET_BYTES
    );
    assert!(
        max_backing * (table_cfg.udp_rx_buf_bytes + table_cfg.udp_tx_buf_bytes)
            <= AGENT_SOCKET_RING_BUDGET_BYTES
    );
    const {
        assert!(AGENT_SOCKET_RING_BUDGET_BYTES <= 1024 * 1024);
    }
}

#[test]
fn p1_4_udp_writev_readv_boundaries_and_p2_3_p2_7_p2_9_fstat_sock() {
    use linux_abi::syscall::{SYS_FSTAT, SYS_READV, SYS_WRITEV};

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (client_transport, server_transport) = FramePipe::new_pair();
    let client_stack = build_stack(CLIENT_IP, SERVER_IP, 0x3131, client_transport);
    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0x4141, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let mut s_fds = FDTable::default();
    let s_udp = server_table
        .borrow_mut()
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let srv_addr = SocketAddrV4::new(SERVER_IP, 6666);
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 46666);
    server_table
        .borrow_mut()
        .sys_bind(&s_fds, s_udp, srv_addr)
        .unwrap();

    let server_c = server_table.clone();
    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();

    let write_iovs =
        |mem: &mut frame_mock::MockUserSpace, asid: u16, base: u64, pairs: &[(u64, u64)]| {
            for (i, &(p, l)) in pairs.iter().enumerate() {
                let mut raw = [0u8; 16];
                raw[0..8].copy_from_slice(&p.to_le_bytes());
                raw[8..16].copy_from_slice(&l.to_le_bytes());
                mem.copy_to_user(asid, base + (i as u64) * 16, &raw)
                    .unwrap();
            }
        };

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Nit: fstat on socket returns S_IFSOCK (0o140_777).
            3 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_FSTAT, fd as u64, scratch + 1024, 0, 0, 0, 0, regs)
            }
            4 => {
                assert_eq!(regs.rax, 0);
                let mut mode_raw = [0u8; 4];
                mem.copy_from_user(asid, scratch + 1024 + 24, &mut mode_raw)
                    .unwrap();
                assert_eq!(u32::from_le_bytes(mode_raw) & 0o170_000, 0o140_000);
                // Connect UDP socket to peer for writev/readv.
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(srv_addr).to_bytes();
                mem.copy_to_user(asid, scratch + 32, &sa).unwrap();
                syscall_exit(
                    linux_abi::syscall::SYS_CONNECT,
                    fd as u64,
                    scratch + 32,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // P1-4: writev(["HDR!", "payload"]) sends ONE datagram "HDR!payload".
            5 => {
                assert_eq!(regs.rax, 0);
                mem.copy_to_user(asid, scratch + 64, b"HDR!").unwrap();
                mem.copy_to_user(asid, scratch + 80, b"payload").unwrap();
                write_iovs(
                    mem,
                    asid,
                    scratch + 128,
                    &[(scratch + 64, 4), (scratch + 80, 7)],
                );
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_WRITEV, fd as u64, scratch + 128, 2, 0, 0, 0, regs)
            }
            // Verify peer received exactly ONE datagram "HDR!payload", then send two 8-byte dgrams.
            6 => {
                assert_eq!(regs.rax, 11);
                let mut srv = server_c.borrow_mut();
                let mut ps = Scheduler::default();
                let mut pep = EpollTable::new();
                for t in 1..=4u64 {
                    let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                }
                let mut rx = [0u8; 32];
                let (n, _) = match srv
                    .sys_recvfrom_for_task(&s_fds, s_udp, &mut rx, 0, None)
                    .unwrap()
                {
                    SocketOpOutcome::Ready(r) => r,
                    SocketOpOutcome::Blocked => panic!("missing UDP datagram"),
                };
                assert_eq!(&rx[..n], b"HDR!payload");
                // Send two distinct 8-byte datagrams for readv boundary test!
                srv.sys_sendto_for_task(&s_fds, s_udp, b"AAAABBBB", 0, Some(cli_addr), None)
                    .unwrap();
                srv.sys_sendto_for_task(&s_fds, s_udp, b"CCCCDDDD", 0, Some(cli_addr), None)
                    .unwrap();
                for t in 5..=8u64 {
                    let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                }
                // P2-3: recvfrom with unmapped src_va returns EFAULT WITHOUT losing "AAAABBBB"!
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                mem.copy_to_user(
                    asid,
                    scratch + 200,
                    &(SOCKADDR_IN_SIZE as u32).to_le_bytes(),
                )
                .unwrap();
                syscall_exit(
                    SYS_RECVFROM,
                    fd as u64,
                    scratch + 256,
                    16,
                    0,
                    0xDEAD_0000,
                    scratch + 200,
                    regs,
                )
            }
            // Verify EFAULT, then readv([4, 4]) MUST return "AAAABBBB" (NOT "AAAACCCC")!
            7 => {
                assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                write_iovs(
                    mem,
                    asid,
                    scratch + 128,
                    &[(scratch + 300, 4), (scratch + 308, 4)],
                );
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_READV, fd as u64, scratch + 128, 2, 0, 0, 0, regs)
            }
            8 => {
                assert_eq!(regs.rax, 8);
                let mut a = [0u8; 4];
                let mut b = [0u8; 4];
                mem.copy_from_user(asid, scratch + 300, &mut a).unwrap();
                mem.copy_from_user(asid, scratch + 308, &mut b).unwrap();
                assert_eq!(&a, b"AAAA");
                assert_eq!(&b, b"BBBB");
                // Second datagram is still intact: "CCCCDDDD".
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_RECVFROM, fd as u64, scratch + 400, 16, 0, 0, 0, regs)
            }
            // P2-7: sendmsg with bad msg_control pointer must return EFAULT.
            9 => {
                assert_eq!(regs.rax, 8);
                let mut c = [0u8; 8];
                mem.copy_from_user(asid, scratch + 400, &mut c).unwrap();
                assert_eq!(&c, b"CCCCDDDD");
                let hdr = MsgHdr {
                    msg_name: 0,
                    msg_namelen: 0,
                    msg_iov: 0,
                    msg_iovlen: 0,
                    msg_control: 0xDEAD_1000,
                    msg_controllen: 16,
                    msg_flags: 0,
                };
                mem.copy_to_user(asid, scratch + 500, &hdr.to_le_bytes())
                    .unwrap();
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_SENDMSG, fd as u64, scratch + 500, 0, 0, 0, 0, regs)
            }
            // Close & exit.
            10 => {
                assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = TestFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        dma_notifies: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(13)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn p2_1_p2_2_p2_4_remove_waiter_shutdown_wake_and_accept_emfile() {
    let (mut client, mut server) = make_pair();
    let mut c_fds = FDTable::default();
    let mut s_fds = FDTable::new(5); // small limit to test EMFILE
    let mut c_sched = Scheduler::default();
    let mut s_sched = Scheduler::default();
    let mut c_ep = EpollTable::new();
    let mut s_ep = EpollTable::new();
    let mut frame = make_mock_frame();
    let mut now_ns = 0u64;

    // P2-1: remove_waiter clears stale socket waiter so later datagram cannot wake task.
    let c_tid = spawn_task(&mut c_sched, 1);
    assert_eq!(c_sched.pick_next(&mut frame), Some(c_tid));
    let u_c = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_DGRAM, 0)
        .unwrap();
    let u_s = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let u_c_addr = SocketAddrV4::new(CLIENT_IP, 47000);
    let u_s_addr = SocketAddrV4::new(SERVER_IP, 7000);
    client.sys_bind(&c_fds, u_c, u_c_addr).unwrap();
    server.sys_bind(&s_fds, u_s, u_s_addr).unwrap();
    let mut rx = [0u8; 16];
    assert_eq!(
        client
            .sys_recvfrom_for_task(&c_fds, u_c, &mut rx, 0, Some(&mut c_sched))
            .unwrap(),
        SocketOpOutcome::Blocked
    );
    client.remove_waiter(c_tid);
    server
        .sys_sendto_for_task(&s_fds, u_s, b"late", 0, Some(u_c_addr), None)
        .unwrap();
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        4,
    );
    assert_eq!(
        c_sched.task(c_tid).unwrap().state,
        TaskState::Blocked,
        "removed waiter must NOT be woken by later datagram"
    );

    // P2-2: shutdown(SHUT_RD) wakes a blocked connected UDP reader immediately.
    let c_tid2 = spawn_task(&mut c_sched, 2);
    assert_eq!(c_sched.pick_next(&mut frame), Some(c_tid2));
    let u_c2 = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_DGRAM, 0)
        .unwrap();
    client
        .sys_bind(&c_fds, u_c2, SocketAddrV4::new(CLIENT_IP, 47001))
        .unwrap();
    client
        .sys_connect_for_task(&c_fds, u_c2, u_s_addr, None)
        .unwrap();
    assert_eq!(
        client
            .sys_recvfrom_for_task(&c_fds, u_c2, &mut rx, 0, Some(&mut c_sched))
            .unwrap(),
        SocketOpOutcome::Blocked
    );
    assert_eq!(c_sched.task(c_tid2).unwrap().state, TaskState::Blocked);
    client
        .sys_shutdown_with_hook(&c_fds, u_c2, SHUT_RD, Some(&mut c_sched), &mut c_ep)
        .unwrap();
    assert_eq!(c_sched.task(c_tid2).unwrap().state, TaskState::Runnable);

    // P2-4: accept at EMFILE returns EMFILE without destroying the queued connection!
    let srv_fd = server
        .sys_socket(&mut s_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let srv_addr = SocketAddrV4::new(SERVER_IP, 8888);
    server.sys_bind(&s_fds, srv_fd, srv_addr).unwrap();
    server.sys_listen(&s_fds, srv_fd, 4).unwrap();
    let cli_tcp = client
        .sys_socket(&mut c_fds, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let _ = client.sys_connect_for_task(&c_fds, cli_tcp, srv_addr, None);
    pump_pair(
        &mut now_ns,
        &mut client,
        &mut server,
        &mut c_sched,
        &mut s_sched,
        &mut c_ep,
        &mut s_ep,
        8,
    );
    // Fill remaining FD slots so s_fds has zero free slots.
    let mut filler = Vec::new();
    while s_fds.has_free_slot() {
        filler.push(
            server
                .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM, 0)
                .unwrap(),
        );
    }
    assert_eq!(
        server.sys_accept4(&mut s_fds, srv_fd, 0),
        Err(Errno::EMFILE)
    );
    // Free one slot and retry accept: queued connection MUST still be intact!
    let freed = filler.pop().unwrap();
    server.close_fd(&mut s_fds, freed).unwrap();
    let (acc_fd, peer) = server.sys_accept4(&mut s_fds, srv_fd, 0).unwrap();
    assert_eq!(peer.ip, CLIENT_IP);
    server.close_fd(&mut s_fds, acc_fd).unwrap();
}

#[test]
fn p1_1_p1_2_virtio_net_adapter_five_datagrams_across_idle_halts() {
    use core::sync::atomic::{fence, Ordering};
    use hv_abi::{
        STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_RING, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET,
        VRING_AVAIL_USED_EVENT_OFFSET, VRING_DESC_OFFSET, VRING_USED_IDX_OFFSET,
        VRING_USED_RING_OFFSET,
    };
    use linux_abi::agent_socket_table_config;
    use net_core::VirtioNetAdapter;
    use std::sync::Mutex;
    use virtio_guest::event_idx::need_event;
    use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

    #[derive(Clone)]
    struct SharedDma(Arc<Mutex<Vec<u8>>>);
    impl UntypedSliceOps for SharedDma {
        fn len(&self) -> usize {
            self.0.lock().unwrap().len()
        }
        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
            let g = self.0.lock().unwrap();
            let end = off
                .checked_add(dst.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            dst.copy_from_slice(&g[off..end]);
            Ok(())
        }
        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), frame_api::FrameError> {
            let mut g = self.0.lock().unwrap();
            let end = off
                .checked_add(src.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            g[off..end].copy_from_slice(src);
            Ok(())
        }
        fn load_u16_acquire(&self, off: usize) -> Result<u16, frame_api::FrameError> {
            let mut b = [0u8; 2];
            self.read_bytes(off, &mut b)?;
            Ok(u16::from_le_bytes(b))
        }
        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())
        }
        fn load_u32_acquire(&self, off: usize) -> Result<u32, frame_api::FrameError> {
            let mut b = [0u8; 4];
            self.read_bytes(off, &mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())
        }
        fn fence_seq_cst(&self) {
            fence(Ordering::SeqCst);
        }
    }

    /// Builds a valid Hop-1 IPv4 + UDP L3 frame (no Ethernet header).
    fn build_ipv4_udp(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let ip_len = 20u16 + udp_len;
        let mut pkt = vec![0u8; ip_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        // IPv4 header checksum
        let mut sum = 0u32;
        for chunk in pkt[0..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        // UDP header (checksum 0 = omitted per RFC 768)
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    /// Minimal faithful Partition-0 RX ring producer enforcing `EVENT_IDX` (`avail.used_event`).
    struct EventIdxRxHost {
        dma: SharedDma,
        base: usize,
        next_avail: u16,
        used_idx: u16,
        irqs_raised: usize,
    }
    impl EventIdxRxHost {
        fn new(dma: SharedDma) -> Self {
            Self {
                dma,
                base: VIRTIO_NET_RX_RING.offset,
                next_avail: 0,
                used_idx: 0,
                irqs_raised: 0,
            }
        }
        /// Pops one guest-posted RX descriptor, writes `hdr + l3_pkt`, publishes `used.idx`,
        /// and returns `true` iff `avail.used_event` requests `EV_VIRTIO_NET`!
        fn deliver_rx(&mut self, l3_pkt: &[u8]) -> bool {
            let avail_idx = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_IDX_OFFSET)
                .unwrap();
            assert_ne!(
                avail_idx, self.next_avail,
                "RX ring empty (fill_rx was not called!)"
            );
            let ring_slot = (self.next_avail % 256) as usize;
            let head = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_RING_OFFSET + ring_slot * 2)
                .unwrap();
            let desc_off = self.base + VRING_DESC_OFFSET + (head as usize) * 16;
            let buf_addr = u64::from(self.dma.load_u32_acquire(desc_off).unwrap())
                | (u64::from(self.dma.load_u32_acquire(desc_off + 4).unwrap()) << 32);
            let buf_len = self.dma.load_u32_acquire(desc_off + 8).unwrap() as usize;
            let hdr = VirtioNetHdr::plain().encode();
            let total = hdr.len() + l3_pkt.len();
            assert!(total <= buf_len);
            self.dma.write_bytes(buf_addr as usize, &hdr).unwrap();
            self.dma
                .write_bytes((buf_addr as usize) + hdr.len(), l3_pkt)
                .unwrap();
            let used_slot = (self.used_idx % 256) as usize;
            let used_elem_off = self.base + VRING_USED_RING_OFFSET + used_slot * 8;
            self.dma
                .store_u32_release(used_elem_off, u32::from(head))
                .unwrap();
            self.dma
                .store_u32_release(used_elem_off + 4, total as u32)
                .unwrap();
            let old_used = self.used_idx;
            let new_used = old_used.wrapping_add(1);
            self.used_idx = new_used;
            self.next_avail = self.next_avail.wrapping_add(1);
            self.dma.fence_seq_cst();
            self.dma
                .store_u16_release(self.base + VRING_USED_IDX_OFFSET, new_used)
                .unwrap();
            self.dma.fence_seq_cst();
            let used_event = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_USED_EVENT_OFFSET)
                .unwrap();
            let notify = need_event(used_event, new_used, old_used);
            if notify {
                self.irqs_raised += 1;
            }
            notify
        }
    }

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let shared_dma = SharedDma(Arc::new(Mutex::new(vec![0u8; STATIC_DMA_ARENA_SIZE])));
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &shared_dma).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, shared_dma.clone());
    let l3_cfg = L3Config::new(CLIENT_IP, 30, SERVER_IP, EXT_MTU, EXT_MSS, 0x9999).unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    // Deliberately do NOT call fill_rx() manually: SocketStack::new + attach_net MUST do it!
    let client_stack = SocketStack::new(iface, device, agent_socket_table_config(&l3_cfg)).unwrap();

    let messages: [&[u8]; 5] = [b"dgram-1", b"dgram-2", b"dgram-3", b"dgram-4", b"dgram-5"];
    let host = EventIdxRxHost::new(shared_dma);
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 48000);

    struct VirtioHaltingFrame {
        inner: TestFrame,
        host: EventIdxRxHost,
        next_msg: usize,
        msgs: [&'static [u8]; 5],
        dst_ip: [u8; 4],
        dst_port: u16,
    }
    impl VerifiedFrame for VirtioHaltingFrame {
        type UserSpace = ScriptedUserSpace;
        type DmaRegion = frame_mock::MockDmaRegion;
        fn boot_info(&self) -> &BootInfo {
            self.inner.boot_info()
        }
        fn user_space(&self) -> &Self::UserSpace {
            self.inner.user_space()
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            self.inner.user_space_mut()
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            self.inner.dma_region()
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            self.inner.dma_region_mut()
        }
        fn take_pending_events(&mut self) -> EventMask {
            self.inner.take_pending_events()
        }
        fn set_events_masked(&mut self, masked: bool) {
            self.inner.set_events_masked(masked);
        }
        fn dma_notify(&mut self, mask: u32) {
            self.inner.dma_notify(mask);
        }
        fn arm_timer(&mut self, dl: u64) {
            self.inner.arm_timer(dl);
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
        fn wall_clock_ns(&self) -> u64 {
            self.inner.wall_clock_ns()
        }
        fn halt_until_event(&mut self) {
            self.inner.step += 1;
            if self.next_msg < self.msgs.len() {
                let pkt = build_ipv4_udp(
                    SERVER_IP,
                    5000,
                    self.dst_ip,
                    self.dst_port,
                    self.msgs[self.next_msg],
                );
                self.next_msg += 1;
                if self.host.deliver_rx(&pkt) {
                    self.inner.pending_events.insert(EventMask::VIRTIO_NET);
                }
            }
        }
        fn ack_snapshot_commit(
            &mut self,
            ack: &hv_abi::SnapAck,
        ) -> Result<(), frame_api::FrameError> {
            self.inner.ack_snapshot_commit(ack)
        }
    }

    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();
    let recv_c = received.clone();

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                SOCK_DGRAM as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            3..=7 => {
                if step >= 4 {
                    let n = regs.rax as usize;
                    let mut buf = vec![0u8; n];
                    mem.copy_from_user(asid, scratch + 128, &mut buf).unwrap();
                    recv_c.lock().unwrap().push(buf);
                }
                let fd = udp_fd_c.load(Ordering::SeqCst);
                syscall_exit(SYS_RECVFROM, fd as u64, scratch + 128, 64, 0, 0, 0, regs)
            }
            8 => {
                let n = regs.rax as usize;
                let mut buf = vec![0u8; n];
                mem.copy_from_user(asid, scratch + 128, &mut buf).unwrap();
                recv_c.lock().unwrap().push(buf);
                let fd = udp_fd_c.load(Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = VirtioHaltingFrame {
        inner: TestFrame {
            us: ScriptedUserSpace { inner: mock_us, cb },
            dma: mock_dma,
            boot_info: bi,
            step: 0,
            pending_events: EventMask::EMPTY,
            dma_notifies: Vec::new(),
        },
        host,
        next_msg: 0,
        msgs: messages,
        dst_ip: cli_addr.ip,
        dst_port: cli_addr.port,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(21)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
    let got = received.lock().unwrap();
    assert_eq!(
        got.len(),
        5,
        "all 5 datagrams must arrive across idle halts"
    );
    for (i, m) in messages.iter().enumerate() {
        assert_eq!(&got[i], m);
    }
    assert_eq!(
        kernel.frame().host.irqs_raised,
        5,
        "avail.used_event must be re-armed before every halt so all 5 datagrams raise EV_VIRTIO_NET"
    );
}

#[test]
fn p2_1_zero_delay_net_poll_floors_deadline_and_idle_step_drains_events() {
    use linux_abi::scheduler::IdleResult;
    use net_core::{
        PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketError, SocketHandleId, SocketOps,
        SocketReadiness,
    };

    struct ZeroDelayOps;
    impl SocketOps for ZeroDelayOps {
        fn socket(&mut self, _: i32, _: i32, _: i32) -> Result<SocketHandleId, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn bind(&mut self, _: SocketHandleId, _: SocketAddrV4) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn listen(&mut self, _: SocketHandleId, _: usize) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn accept(
            &mut self,
            _: SocketHandleId,
        ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn connect(&mut self, _: SocketHandleId, _: SocketAddrV4) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn send(
            &mut self,
            _: SocketHandleId,
            _: &[u8],
            _: SendFlags,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn sendto(
            &mut self,
            _: SocketHandleId,
            _: &[u8],
            _: SendFlags,
            _: Option<SocketAddrV4>,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn recv(
            &mut self,
            _: SocketHandleId,
            _: &mut [u8],
            _: RecvFlags,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn recvfrom(
            &mut self,
            _: SocketHandleId,
            _: &mut [u8],
            _: RecvFlags,
        ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn shutdown(&mut self, _: SocketHandleId, _: ShutdownHow) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn close(&mut self, _: SocketHandleId) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getsockname(&self, _: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getpeername(&self, _: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getsockopt(
            &mut self,
            _: SocketHandleId,
            _: SocketOption,
        ) -> Result<SocketOptionValue, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn setsockopt(
            &mut self,
            _: SocketHandleId,
            _: SocketOption,
            _: SocketOptionValue,
        ) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn poll_readiness(&self, _: SocketHandleId) -> Result<SocketReadiness, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn max_udp_payload_len(&self) -> usize {
            1400
        }
    }
    impl linux_abi::SocketPollOps for ZeroDelayOps {
        fn poll(&mut self, _now_ns: u64) -> PollOutcome {
            PollOutcome {
                next_poll_delay_ns: Some(0),
                ..PollOutcome::default()
            }
        }
        fn open_socket_count(&self) -> usize {
            1
        }
        fn pending_close_count(&self) -> usize {
            0
        }
    }

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = TestFrame {
        us: ScriptedUserSpace {
            inner: mock_us,
            cb: Box::new(|_, regs, _| syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)),
        },
        dma: mock_dma,
        boot_info: bi,
        step: 5,
        pending_events: EventMask::EMPTY,
        dma_notifies: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(22)).unwrap();
    kernel.attach_net(ZeroDelayOps);
    let now = kernel.frame().monotonic_ns();
    let _ = kernel.poll_network();
    assert_eq!(
        kernel.net_poll_deadline_ns(),
        Some(now + 1_000_000),
        "delay 0 must be floored to >= 1 ms"
    );

    // idle_step with an already-expired extra deadline must drain pending events.
    let mut sched = Scheduler::default();
    sched.set_extra_timer_deadline(Some(0));
    let mut mock = make_mock_frame();
    mock.inject_events(EventMask::SNAP_DOORBELL);
    match sched.idle_step(&mut mock) {
        IdleResult::Woken { events, .. } => {
            assert!(events.contains(EventMask::TIMER));
            assert!(events.contains(EventMask::SNAP_DOORBELL));
        }
        other => panic!("expected Woken with TIMER|SNAP_DOORBELL, got {other:?}"),
    }
}

#[test]
fn p2_2_zero_length_read_readv_writev_preserve_queue_and_send_nothing() {
    use linux_abi::syscall::{SYS_READ, SYS_READV, SYS_WRITEV};

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let (client_transport, server_transport) = FramePipe::new_pair();
    let client_stack = build_stack(CLIENT_IP, SERVER_IP, 0x5151, client_transport);
    let server_stack = build_stack(SERVER_IP, CLIENT_IP, 0x6161, server_transport);
    let server_table = Rc::new(RefCell::new(SocketTable::new(server_stack)));
    let mut s_fds = FDTable::default();
    let s_udp = server_table
        .borrow_mut()
        .sys_socket(&mut s_fds, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap();
    let srv_addr = SocketAddrV4::new(SERVER_IP, 6677);
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 46677);
    server_table
        .borrow_mut()
        .sys_bind(&s_fds, s_udp, srv_addr)
        .unwrap();

    let server_c = server_table.clone();
    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        let step = step_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match step {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            3 => {
                assert_eq!(regs.rax, 0);
                // Now that the client UDP socket is bound, queue "keep-me" for it.
                {
                    let mut srv = server_c.borrow_mut();
                    let mut ps = Scheduler::default();
                    let mut pep = EpollTable::new();
                    srv.sys_sendto_for_task(&s_fds, s_udp, b"keep-me", 0, Some(cli_addr), None)
                        .unwrap();
                    for t in 1..=4u64 {
                        let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                    }
                }
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(srv_addr).to_bytes();
                mem.copy_to_user(asid, scratch + 32, &sa).unwrap();
                syscall_exit(
                    linux_abi::syscall::SYS_CONNECT,
                    fd as u64,
                    scratch + 32,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            // Zero-length read(fd, buf, 0) -> 0 without consuming "keep-me".
            4 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_READ, fd as u64, scratch + 64, 0, 0, 0, 0, regs)
            }
            // Zero-length readv([0, 0]) -> 0 without consuming "keep-me".
            5 => {
                assert_eq!(regs.rax, 0);
                let zero_iov = [0u8; 32];
                mem.copy_to_user(asid, scratch + 128, &zero_iov).unwrap();
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_READV, fd as u64, scratch + 128, 2, 0, 0, 0, regs)
            }
            // Zero-length writev(iovcnt=0) -> 0 without sending an empty datagram.
            6 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_WRITEV, fd as u64, scratch + 128, 0, 0, 0, 0, regs)
            }
            // Zero-length writev([0, 0]) -> 0 without sending an empty datagram.
            7 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_WRITEV, fd as u64, scratch + 128, 2, 0, 0, 0, regs)
            }
            // Verify "keep-me" is still queued AND peer received zero datagrams.
            8 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_RECVFROM, fd as u64, scratch + 256, 32, 0, 0, 0, regs)
            }
            9 => {
                assert_eq!(regs.rax, 7);
                let mut got = [0u8; 7];
                mem.copy_from_user(asid, scratch + 256, &mut got).unwrap();
                assert_eq!(&got, b"keep-me");
                let mut srv = server_c.borrow_mut();
                let mut ps = Scheduler::default();
                let mut pep = EpollTable::new();
                for t in 5..=8u64 {
                    let _ = srv.poll_and_wake(t * 1_000_000, &mut ps, &mut pep);
                }
                let mut rx = [0u8; 16];
                assert_eq!(
                    srv.sys_recvfrom_for_task(&s_fds, s_udp, &mut rx, 0, None),
                    Err(Errno::EAGAIN),
                    "zero-length writev must NOT send empty datagram"
                );
                let fd = udp_fd_c.load(std::sync::atomic::Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = TestFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: mock_dma,
        boot_info: bi,
        step: 0,
        pending_events: EventMask::EMPTY,
        dma_notifies: Vec::new(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(200),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(23)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn p2_tx_full_rx_pending_recheck_halts_and_tx_used_event_armed() {
    use core::sync::atomic::{fence, Ordering};
    use hv_abi::{
        STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_RING, VIRTIO_NET_TX_RING, VRING_AVAIL_IDX_OFFSET,
        VRING_AVAIL_RING_OFFSET, VRING_AVAIL_USED_EVENT_OFFSET, VRING_DESC_OFFSET,
        VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };
    use net_core::VirtioNetAdapter;
    use std::sync::Mutex;
    use virtio_guest::event_idx::need_event;
    use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

    #[derive(Clone)]
    struct SharedDma(Arc<Mutex<Vec<u8>>>);
    impl UntypedSliceOps for SharedDma {
        fn len(&self) -> usize {
            self.0.lock().unwrap().len()
        }
        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
            let g = self.0.lock().unwrap();
            let end = off
                .checked_add(dst.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            dst.copy_from_slice(&g[off..end]);
            Ok(())
        }
        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), frame_api::FrameError> {
            let mut g = self.0.lock().unwrap();
            let end = off
                .checked_add(src.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            g[off..end].copy_from_slice(src);
            Ok(())
        }
        fn load_u16_acquire(&self, off: usize) -> Result<u16, frame_api::FrameError> {
            let mut b = [0u8; 2];
            self.read_bytes(off, &mut b)?;
            Ok(u16::from_le_bytes(b))
        }
        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())
        }
        fn load_u32_acquire(&self, off: usize) -> Result<u32, frame_api::FrameError> {
            let mut b = [0u8; 4];
            self.read_bytes(off, &mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())
        }
        fn fence_seq_cst(&self) {
            fence(Ordering::SeqCst);
        }
    }

    let dma = SharedDma(Arc::new(Mutex::new(vec![0u8; STATIC_DMA_ARENA_SIZE])));
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &dma).unwrap();
    let mut adapter = VirtioNetAdapter::new(net_dev, dma.clone());
    let _ = adapter.fill_rx().unwrap();

    // Fill the entire TX pool so can_transmit() becomes false.
    let hdr = VirtioNetHdr::plain();
    let pkt = [0x45u8; 28];
    let mut tx_sent = 0usize;
    while adapter.can_transmit() {
        let _ = adapter.submit_tx(&hdr, &pkt).unwrap();
        tx_sent += 1;
    }
    assert!(tx_sent > 0);
    assert!(!adapter.can_transmit());
    let tx_avail_idx = dma
        .load_u16_acquire(VIRTIO_NET_TX_RING.offset + VRING_AVAIL_IDX_OFFSET)
        .unwrap();
    assert_eq!(tx_avail_idx as usize, tx_sent);

    // Publish one completed RX descriptor while TX is completely full.
    let rx_base = VIRTIO_NET_RX_RING.offset;
    let rx_head = dma
        .load_u16_acquire(rx_base + VRING_AVAIL_RING_OFFSET)
        .unwrap();
    dma.store_u32_release(rx_base + VRING_USED_RING_OFFSET, u32::from(rx_head))
        .unwrap();
    dma.store_u32_release(rx_base + VRING_USED_RING_OFFSET + 4, 40)
        .unwrap();
    dma.fence_seq_cst();
    dma.store_u16_release(rx_base + VRING_USED_IDX_OFFSET, 1)
        .unwrap();

    // With TX full and NO TX completion, recheck_before_halt MUST return Ok(false) (safe to halt)
    // instead of spinning on RX work that NetDevice::receive() cannot dequeue without a TX slot.
    assert!(!adapter.recheck_before_halt().unwrap());
    // Both RX and TX avail.used_event must be armed to 0.
    let tx_base = VIRTIO_NET_TX_RING.offset;
    let tx_used_event = dma
        .load_u16_acquire(tx_base + VRING_AVAIL_USED_EVENT_OFFSET)
        .unwrap();
    let rx_used_event = dma
        .load_u16_acquire(rx_base + VRING_AVAIL_USED_EVENT_OFFSET)
        .unwrap();
    assert_eq!(tx_used_event, 0);
    assert_eq!(rx_used_event, 0);

    // Completing one TX descriptor satisfies need_event(tx_used_event, 1, 0) AND makes
    // recheck_before_halt() report true immediately!
    let tx_head = dma
        .load_u16_acquire(tx_base + VRING_AVAIL_RING_OFFSET)
        .unwrap();
    let desc_off = tx_base + VRING_DESC_OFFSET + (tx_head as usize) * 16;
    assert_eq!(
        dma.load_u32_acquire(desc_off + 8).unwrap() as usize,
        12 + pkt.len()
    );
    dma.store_u32_release(tx_base + VRING_USED_RING_OFFSET, u32::from(tx_head))
        .unwrap();
    dma.store_u32_release(tx_base + VRING_USED_RING_OFFSET + 4, 0)
        .unwrap();
    dma.fence_seq_cst();
    dma.store_u16_release(tx_base + VRING_USED_IDX_OFFSET, 1)
        .unwrap();
    assert!(need_event(tx_used_event, 1, 0));
    assert!(adapter.recheck_before_halt().unwrap());
    assert_eq!(adapter.reclaim_tx().unwrap(), 1);
    assert!(adapter.can_transmit());
}

#[test]
fn p2_agent_kernel_recheck_no_progress_halts_instead_of_spinning() {
    use net_core::{
        PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketError, SocketHandleId, SocketOps,
        SocketReadiness,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct StuckRecheckOps;
    impl SocketOps for StuckRecheckOps {
        fn socket(&mut self, _: i32, _: i32, _: i32) -> Result<SocketHandleId, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn bind(&mut self, _: SocketHandleId, _: SocketAddrV4) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn listen(&mut self, _: SocketHandleId, _: usize) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn accept(
            &mut self,
            _: SocketHandleId,
        ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn connect(&mut self, _: SocketHandleId, _: SocketAddrV4) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn send(
            &mut self,
            _: SocketHandleId,
            _: &[u8],
            _: SendFlags,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn sendto(
            &mut self,
            _: SocketHandleId,
            _: &[u8],
            _: SendFlags,
            _: Option<SocketAddrV4>,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn recv(
            &mut self,
            _: SocketHandleId,
            _: &mut [u8],
            _: RecvFlags,
        ) -> Result<usize, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn recvfrom(
            &mut self,
            _: SocketHandleId,
            _: &mut [u8],
            _: RecvFlags,
        ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn shutdown(&mut self, _: SocketHandleId, _: ShutdownHow) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn close(&mut self, _: SocketHandleId) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getsockname(&self, _: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getpeername(&self, _: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn getsockopt(
            &mut self,
            _: SocketHandleId,
            _: SocketOption,
        ) -> Result<SocketOptionValue, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn setsockopt(
            &mut self,
            _: SocketHandleId,
            _: SocketOption,
            _: SocketOptionValue,
        ) -> Result<(), SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn poll_readiness(&self, _: SocketHandleId) -> Result<SocketReadiness, SocketError> {
            Err(SocketError::InvalidArgument)
        }
        fn max_udp_payload_len(&self) -> usize {
            1400
        }
    }
    impl linux_abi::SocketPollOps for StuckRecheckOps {
        fn poll(&mut self, _now_ns: u64) -> PollOutcome {
            PollOutcome::default() // zero progress!
        }
        fn open_socket_count(&self) -> usize {
            1
        }
        fn pending_close_count(&self) -> usize {
            0
        }
        fn recheck_before_halt(&self) -> bool {
            true // always claims work pending!
        }
    }

    #[derive(Clone)]
    struct CountingDma {
        inner: frame_mock::MockDmaRegion,
        p2g_head_reads: Arc<AtomicUsize>,
    }
    impl UntypedSliceOps for CountingDma {
        fn len(&self) -> usize {
            self.inner.len()
        }
        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
            self.inner.read_bytes(off, dst)
        }
        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), frame_api::FrameError> {
            self.inner.write_bytes(off, src)
        }
        fn load_u16_acquire(&self, off: usize) -> Result<u16, frame_api::FrameError> {
            self.inner.load_u16_acquire(off)
        }
        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), frame_api::FrameError> {
            self.inner.store_u16_release(off, val)
        }
        fn load_u32_acquire(&self, off: usize) -> Result<u32, frame_api::FrameError> {
            if off == hv_abi::SNAP_CTRL_P2G_RING.offset {
                self.p2g_head_reads.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.load_u32_acquire(off)
        }
        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), frame_api::FrameError> {
            self.inner.store_u32_release(off, val)
        }
        fn fence_seq_cst(&self) {
            self.inner.fence_seq_cst();
        }
    }

    struct HaltCountingFrame {
        us: ScriptedUserSpace,
        dma: CountingDma,
        boot_info: BootInfo,
        step: usize,
        pending_events: EventMask,
        halts: Arc<AtomicUsize>,
        saw_doorbell: Arc<AtomicBool>,
        armed_timers: Arc<std::sync::Mutex<Vec<u64>>>,
    }
    impl VerifiedFrame for HaltCountingFrame {
        type UserSpace = ScriptedUserSpace;
        type DmaRegion = CountingDma;
        fn boot_info(&self) -> &BootInfo {
            &self.boot_info
        }
        fn user_space(&self) -> &Self::UserSpace {
            &self.us
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            &mut self.us
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            &self.dma
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            &mut self.dma
        }
        fn take_pending_events(&mut self) -> EventMask {
            let e = self.pending_events;
            self.pending_events = EventMask::EMPTY;
            if e.contains(EventMask::SNAP_DOORBELL) {
                self.saw_doorbell.store(true, Ordering::SeqCst);
            }
            e
        }
        fn set_events_masked(&mut self, _masked: bool) {}
        fn dma_notify(&mut self, _mask: u32) {}
        fn arm_timer(&mut self, dl: u64) {
            self.armed_timers.lock().unwrap().push(dl);
        }
        fn monotonic_ns(&self) -> u64 {
            (self.step as u64) * 1_000_000
        }
        fn wall_clock_ns(&self) -> u64 {
            1_700_000_000_000_000_000
        }
        fn halt_until_event(&mut self) {
            self.halts.fetch_add(1, Ordering::SeqCst);
            self.step += 1;
            self.pending_events.insert(EventMask::TIMER);
        }
        fn ack_snapshot_commit(
            &mut self,
            _ack: &hv_abi::SnapAck,
        ) -> Result<(), frame_api::FrameError> {
            Ok(())
        }
    }

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let step_ctr = Arc::new(AtomicUsize::new(0));
    let step_c = step_ctr.clone();
    // Sleep 2ms so the task wakes back into the run loop (exposing any double deferred doorbell)
    // and then exits cleanly.
    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        match step_c.fetch_add(1, Ordering::SeqCst) {
            0 => syscall_exit(9, 0x50_0000, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => {
                let mut ts = [0u8; 16];
                ts[8..16].copy_from_slice(&2_000_000i64.to_le_bytes());
                mem.copy_to_user(asid, 0x50_0000, &ts).unwrap();
                syscall_exit(35 /* SYS_NANOSLEEP */, 0x50_0000, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });
    let halts = Arc::new(AtomicUsize::new(0));
    let saw_doorbell = Arc::new(AtomicBool::new(false));
    let p2g_head_reads = Arc::new(AtomicUsize::new(0));
    let armed_timers = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let frame = HaltCountingFrame {
        us: ScriptedUserSpace { inner: mock_us, cb },
        dma: CountingDma {
            inner: mock_dma,
            p2g_head_reads: p2g_head_reads.clone(),
        },
        boot_info: bi,
        step: 0,
        pending_events: EventMask::SNAP_DOORBELL,
        halts: halts.clone(),
        saw_doorbell: saw_doorbell.clone(),
        armed_timers: armed_timers.clone(),
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(20),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(25)).unwrap();
    kernel.attach_net(StuckRecheckOps);
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(
        halts.load(Ordering::SeqCst) >= 1,
        "AgentKernel must halt rather than busy-spin when recheck poll makes no progress"
    );
    assert!(
        saw_doorbell.load(Ordering::SeqCst),
        "pending SNAP_DOORBELL must be drained even when recheck_before_halt returns true"
    );
    assert_eq!(
        p2g_head_reads.load(Ordering::SeqCst),
        1,
        "SNAP_DOORBELL must be serviced exactly once (not re-deferred and serviced twice)"
    );
    assert!(
        armed_timers.lock().unwrap().contains(&1_000_000),
        "hitting MAX_IDLE_NET_RECHECK_ITERS must arm a 1 ms fallback timer before idle_step (armed={:?})",
        *armed_timers.lock().unwrap()
    );
}

#[test]
fn p2_dropped_oversized_rx_frame_rearms_used_event_for_next_good_datagram() {
    use core::sync::atomic::{fence, Ordering};
    use hv_abi::{
        STATIC_DMA_ARENA_SIZE, VIRTIO_NET_RX_RING, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET,
        VRING_AVAIL_USED_EVENT_OFFSET, VRING_DESC_OFFSET, VRING_USED_IDX_OFFSET,
        VRING_USED_RING_OFFSET,
    };
    use linux_abi::agent_socket_table_config;
    use net_core::VirtioNetAdapter;
    use std::sync::Mutex;
    use virtio_guest::event_idx::need_event;
    use virtio_guest::net::{VirtioNetDevice, REQUIRED_NET_FEATURES};

    type PreRecheckHook = Arc<Mutex<Option<Box<dyn FnMut() + Send>>>>;

    #[derive(Clone)]
    struct SharedDma {
        buf: Arc<Mutex<Vec<u8>>>,
        on_recheck_fence: PreRecheckHook,
    }
    impl UntypedSliceOps for SharedDma {
        fn len(&self) -> usize {
            self.buf.lock().unwrap().len()
        }
        fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), frame_api::FrameError> {
            let g = self.buf.lock().unwrap();
            let end = off
                .checked_add(dst.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            dst.copy_from_slice(&g[off..end]);
            Ok(())
        }
        fn write_bytes(&self, off: usize, src: &[u8]) -> Result<(), frame_api::FrameError> {
            let mut g = self.buf.lock().unwrap();
            let end = off
                .checked_add(src.len())
                .ok_or(frame_api::FrameError::OutOfBounds)?;
            if end > g.len() {
                return Err(frame_api::FrameError::OutOfBounds);
            }
            g[off..end].copy_from_slice(src);
            Ok(())
        }
        fn load_u16_acquire(&self, off: usize) -> Result<u16, frame_api::FrameError> {
            let mut b = [0u8; 2];
            self.read_bytes(off, &mut b)?;
            Ok(u16::from_le_bytes(b))
        }
        fn store_u16_release(&self, off: usize, val: u16) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())?;
            // On the first avail.used_event write, inject the oversized frame right before
            // recheck_before_halt re-reads used.idx (simulating arrival between poll & recheck).
            if off == VIRTIO_NET_RX_RING.offset + VRING_AVAIL_USED_EVENT_OFFSET {
                if let Some(mut hook) = self.on_recheck_fence.lock().unwrap().take() {
                    hook();
                }
            }
            Ok(())
        }
        fn load_u32_acquire(&self, off: usize) -> Result<u32, frame_api::FrameError> {
            let mut b = [0u8; 4];
            self.read_bytes(off, &mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn store_u32_release(&self, off: usize, val: u32) -> Result<(), frame_api::FrameError> {
            self.write_bytes(off, &val.to_le_bytes())
        }
        fn fence_seq_cst(&self) {
            fence(Ordering::SeqCst);
        }
    }

    fn build_ipv4_udp(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let ip_len = 20u16 + udp_len;
        let mut pkt = vec![0u8; ip_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let mut sum = 0u32;
        for chunk in pkt[0..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[derive(Clone)]
    struct RxHost {
        dma: SharedDma,
        base: usize,
        next_avail: Arc<Mutex<u16>>,
        used_idx: Arc<Mutex<u16>>,
    }
    impl RxHost {
        fn deliver_rx(&self, l3_pkt: &[u8]) -> bool {
            let mut next_avail = self.next_avail.lock().unwrap();
            let mut used_idx = self.used_idx.lock().unwrap();
            let avail_idx = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_IDX_OFFSET)
                .unwrap();
            assert_ne!(avail_idx, *next_avail);
            let ring_slot = (*next_avail % 256) as usize;
            let head = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_RING_OFFSET + ring_slot * 2)
                .unwrap();
            let desc_off = self.base + VRING_DESC_OFFSET + (head as usize) * 16;
            let buf_addr = u64::from(self.dma.load_u32_acquire(desc_off).unwrap())
                | (u64::from(self.dma.load_u32_acquire(desc_off + 4).unwrap()) << 32);
            let hdr = VirtioNetHdr::plain().encode();
            let total = hdr.len() + l3_pkt.len();
            self.dma.write_bytes(buf_addr as usize, &hdr).unwrap();
            self.dma
                .write_bytes((buf_addr as usize) + hdr.len(), l3_pkt)
                .unwrap();
            let used_slot = (*used_idx % 256) as usize;
            let used_elem_off = self.base + VRING_USED_RING_OFFSET + used_slot * 8;
            self.dma
                .store_u32_release(used_elem_off, u32::from(head))
                .unwrap();
            self.dma
                .store_u32_release(used_elem_off + 4, total as u32)
                .unwrap();
            let old_used = *used_idx;
            let new_used = old_used.wrapping_add(1);
            *used_idx = new_used;
            *next_avail = next_avail.wrapping_add(1);
            self.dma.fence_seq_cst();
            self.dma
                .store_u16_release(self.base + VRING_USED_IDX_OFFSET, new_used)
                .unwrap();
            self.dma.fence_seq_cst();
            let used_event = self
                .dma
                .load_u16_acquire(self.base + VRING_AVAIL_USED_EVENT_OFFSET)
                .unwrap();
            need_event(used_event, new_used, old_used)
        }
    }

    let (blk_handle, bi) = setup_kernel_fs_and_boot_info(256, 8);
    let on_recheck_fence: PreRecheckHook = Arc::new(Mutex::new(None));
    let shared_dma = SharedDma {
        buf: Arc::new(Mutex::new(vec![0u8; STATIC_DMA_ARENA_SIZE])),
        on_recheck_fence: on_recheck_fence.clone(),
    };
    let net_dev = VirtioNetDevice::init_default(REQUIRED_NET_FEATURES, &shared_dma).unwrap();
    let adapter = VirtioNetAdapter::new(net_dev, shared_dma.clone());
    let l3_cfg = L3Config::new(CLIENT_IP, 30, SERVER_IP, EXT_MTU, EXT_MSS, 0x7777).unwrap();
    let mut device = NetDevice::try_new(adapter, EXT_MTU, EXT_MSS).unwrap();
    let iface = L3Interface::new(l3_cfg, &mut device, instant_from_nanos(0)).unwrap();
    let client_stack = SocketStack::new(iface, device, agent_socket_table_config(&l3_cfg)).unwrap();

    let host = RxHost {
        dma: shared_dma,
        base: VIRTIO_NET_RX_RING.offset,
        next_avail: Arc::new(Mutex::new(0)),
        used_idx: Arc::new(Mutex::new(0)),
    };
    let cli_addr = SocketAddrV4::new(CLIENT_IP, 48123);
    // Inject oversized 1628-byte non-GSO UDP frame strictly between poll_network() and
    // recheck_before_halt() so the idle recheck loop MUST consume it and re-arm used_event.
    let host_for_hook = host.clone();
    let dst_ip = cli_addr.ip;
    let dst_port = cli_addr.port;
    *on_recheck_fence.lock().unwrap() = Some(Box::new(move || {
        let big = build_ipv4_udp(SERVER_IP, 5000, dst_ip, dst_port, &vec![0xAB; 1600]);
        assert_eq!(big.len(), 1628);
        let _ = host_for_hook.deliver_rx(&big);
    }));

    struct DropThenGoodFrame {
        inner: TestFrame,
        host: RxHost,
        halt_phase: usize,
        dst_ip: [u8; 4],
        dst_port: u16,
        good_irq_raised: bool,
    }
    impl VerifiedFrame for DropThenGoodFrame {
        type UserSpace = ScriptedUserSpace;
        type DmaRegion = frame_mock::MockDmaRegion;
        fn boot_info(&self) -> &BootInfo {
            self.inner.boot_info()
        }
        fn user_space(&self) -> &Self::UserSpace {
            self.inner.user_space()
        }
        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            self.inner.user_space_mut()
        }
        fn dma_region(&self) -> &Self::DmaRegion {
            self.inner.dma_region()
        }
        fn dma_region_mut(&mut self) -> &mut Self::DmaRegion {
            self.inner.dma_region_mut()
        }
        fn take_pending_events(&mut self) -> EventMask {
            self.inner.take_pending_events()
        }
        fn set_events_masked(&mut self, masked: bool) {
            self.inner.set_events_masked(masked);
        }
        fn dma_notify(&mut self, mask: u32) {
            self.inner.dma_notify(mask);
        }
        fn arm_timer(&mut self, dl: u64) {
            self.inner.arm_timer(dl);
        }
        fn monotonic_ns(&self) -> u64 {
            self.inner.monotonic_ns()
        }
        fn wall_clock_ns(&self) -> u64 {
            self.inner.wall_clock_ns()
        }
        fn halt_until_event(&mut self) {
            self.inner.step += 1;
            if self.halt_phase == 0 {
                // Deliver a good datagram! If used_event was NOT re-armed after the dropped
                // frame consumed in the recheck loop, need_event() returns false and the guest
                // sleeps forever.
                let good =
                    build_ipv4_udp(SERVER_IP, 5000, self.dst_ip, self.dst_port, b"after-drop!");
                if self.host.deliver_rx(&good) {
                    self.good_irq_raised = true;
                    self.inner.pending_events.insert(EventMask::VIRTIO_NET);
                }
            }
            self.halt_phase += 1;
        }
        fn ack_snapshot_commit(
            &mut self,
            ack: &hv_abi::SnapAck,
        ) -> Result<(), frame_api::FrameError> {
            self.inner.ack_snapshot_commit(ack)
        }
    }

    let scratch = 0x50_0000u64;
    let step_ctr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let udp_fd = Arc::new(std::sync::atomic::AtomicI32::new(-1));
    let got_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let udp_fd_c = udp_fd.clone();
    let step_c = step_ctr.clone();
    let got_c = got_buf.clone();

    let cb: RunCb = Box::new(move |asid, regs, mem| -> UserExitInfo {
        match step_c.fetch_add(1, Ordering::SeqCst) {
            0 => syscall_exit(9, scratch, PAGE_SIZE, 3, 0x32, u64::MAX, 0, regs),
            1 => syscall_exit(
                SYS_SOCKET,
                AF_INET as u64,
                SOCK_DGRAM as u64,
                0,
                0,
                0,
                0,
                regs,
            ),
            2 => {
                let fd = regs.rax as i32;
                udp_fd_c.store(fd, Ordering::SeqCst);
                let sa = SockAddrIn::from_v4(cli_addr).to_bytes();
                mem.copy_to_user(asid, scratch, &sa).unwrap();
                syscall_exit(
                    SYS_BIND,
                    fd as u64,
                    scratch,
                    SOCKADDR_IN_SIZE as u64,
                    0,
                    0,
                    0,
                    regs,
                )
            }
            3 => {
                assert_eq!(regs.rax, 0);
                let fd = udp_fd_c.load(Ordering::SeqCst);
                syscall_exit(SYS_RECVFROM, fd as u64, scratch + 128, 64, 0, 0, 0, regs)
            }
            4 => {
                let n = regs.rax as usize;
                let mut buf = vec![0u8; n];
                mem.copy_from_user(asid, scratch + 128, &mut buf).unwrap();
                *got_c.lock().unwrap() = buf;
                let fd = udp_fd_c.load(Ordering::SeqCst);
                syscall_exit(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0, regs)
            }
            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
        }
    });

    let mock_us =
        frame_mock::MockUserSpace::new(bi.user_untyped_base, bi.user_untyped_len as usize, 2048);
    let mock_dma = frame_mock::MockDmaRegion::new(bi.dma_arena_len as usize);
    let frame = DropThenGoodFrame {
        inner: TestFrame {
            us: ScriptedUserSpace { inner: mock_us, cb },
            dma: mock_dma,
            boot_info: bi,
            step: 0,
            pending_events: EventMask::EMPTY,
            dma_notifies: Vec::new(),
        },
        host,
        halt_phase: 0,
        dst_ip: cli_addr.ip,
        dst_port: cli_addr.port,
        good_irq_raised: false,
    };
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(50),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk_handle, cfg, SeededTestEntropy(29)).unwrap();
    kernel.attach_net(client_stack);
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(
        kernel.frame().good_irq_raised,
        "used_event must be re-armed after consuming a dropped oversized frame"
    );
    assert_eq!(&*got_buf.lock().unwrap(), b"after-drop!");
}
