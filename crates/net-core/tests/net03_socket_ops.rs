#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use hv_abi::{
    BootInfo, BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, MIN_EXT_MTU, PAGE_SIZE,
    STATIC_DMA_ARENA_SIZE,
};
use net_core::{
    max_udp_payload_len, L3Config, L3Interface, NetDevice, NetTokenTransport, RecvFlags,
    RxFillStatus, SendFlags, ShutdownHow, SocketAddrV4, SocketError, SocketHandleId, SocketOps,
    SocketOption, SocketOptionValue, SocketReadiness, SocketStack, SocketTableConfig,
    TransportError, TransportSlotCounts, AF_INET, AF_INET6, AF_UNSPEC, DEFAULT_EPHEMERAL_PORT_END,
    DEFAULT_EPHEMERAL_PORT_START, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, IPPROTO_IP,
    IPPROTO_TCP, IPPROTO_UDP, IPV4_UDP_BASE_HDR_LEN, IP_TTL, SHUT_RD, SHUT_RDWR, SHUT_WR,
    SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET,
    SO_BROADCAST, SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT,
    SO_SNDBUF, SO_TYPE, TCP_KEEPIDLE, TCP_MAXSEG, TCP_NODELAY,
};
use virtio_guest::net::{VirtioNetHdr, NET_RX_SLOTS, NET_TX_SLOTS};

#[derive(Default)]
struct WireState {
    a_to_b: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    b_to_a: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    drop_a_tx: bool,
}

struct LoopbackTransport {
    wire: Rc<RefCell<WireState>>,
    is_a: bool,
    tx_in_flight: usize,
}

impl LoopbackTransport {
    fn pair() -> (Self, Self, Rc<RefCell<WireState>>) {
        let wire = Rc::new(RefCell::new(WireState::default()));
        let a = Self {
            wire: Rc::clone(&wire),
            is_a: true,
            tx_in_flight: 0,
        };
        let b = Self {
            wire: Rc::clone(&wire),
            is_a: false,
            tx_in_flight: 0,
        };
        (a, b, wire)
    }
}

impl NetTokenTransport for LoopbackTransport {
    type RxToken = Vec<u8>;

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus {
            posted: 0,
            should_notify: false,
        })
    }

    fn poll_rx_token(
        &mut self,
    ) -> Result<Option<(Self::RxToken, VirtioNetHdr, usize)>, TransportError> {
        let mut wire = self.wire.borrow_mut();
        let queue = if self.is_a {
            &mut wire.b_to_a
        } else {
            &mut wire.a_to_b
        };
        let Some((hdr, pkt)) = queue.pop_front() else {
            return Ok(None);
        };
        let len = pkt.len();
        Ok(Some((pkt, hdr, len)))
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
        if end > token.len() {
            return Err(TransportError::OutOfBounds);
        }
        dst.copy_from_slice(&token[payload_off..end]);
        Ok(())
    }

    fn repost_rx_token(&mut self, _token: Self::RxToken) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn release_rx_token(&mut self, _token: Self::RxToken) -> Result<(), TransportError> {
        Ok(())
    }

    fn submit_tx(&mut self, header: &VirtioNetHdr, payload: &[u8]) -> Result<bool, TransportError> {
        let mut wire = self.wire.borrow_mut();
        if self.is_a && wire.drop_a_tx {
            return Err(TransportError::TxBusy);
        }
        let queue = if self.is_a {
            &mut wire.a_to_b
        } else {
            &mut wire.b_to_a
        };
        queue.push_back((*header, payload.to_vec()));
        self.tx_in_flight += 1;
        Ok(true)
    }

    fn reclaim_tx(&mut self) -> Result<usize, TransportError> {
        let reclaimed = self.tx_in_flight;
        self.tx_in_flight = 0;
        Ok(reclaimed)
    }

    fn can_transmit(&self) -> bool {
        true
    }

    fn slot_counts(&self) -> TransportSlotCounts {
        let wire = self.wire.borrow();
        let rx_pending = if self.is_a {
            wire.b_to_a.len()
        } else {
            wire.a_to_b.len()
        };
        TransportSlotCounts {
            rx_free: NET_RX_SLOTS.saturating_sub(rx_pending),
            rx_in_flight: rx_pending,
            tx_free: NET_TX_SLOTS.saturating_sub(self.tx_in_flight),
            tx_in_flight: self.tx_in_flight,
        }
    }
}

fn boot_info_for(ip: [u8; 4], gateway: [u8; 4], ext_mtu: u16, ext_mss: u16) -> BootInfo {
    let mut bi = BootInfo::zeroed();
    bi.magic = BOOT_INFO_MAGIC;
    bi.version = BOOT_INFO_VERSION;
    bi.partition_id = 1;
    bi.ram_len = 64 * 1024 * 1024;
    bi.kernel_typed_base = 0;
    bi.kernel_typed_len = 8 * 1024 * 1024;
    bi.dma_arena_base = 16 * 1024 * 1024;
    bi.dma_arena_len = STATIC_DMA_ARENA_SIZE as u64;
    debug_assert_eq!(bi.dma_arena_base % LARGE_PAGE_SIZE, 0);
    bi.user_untyped_base = 32 * 1024 * 1024;
    bi.user_untyped_len = 32 * 1024 * 1024;
    bi.vcpu_shared_state_gpa = 8 * 1024 * 1024;
    debug_assert_eq!(bi.vcpu_shared_state_gpa % PAGE_SIZE, 0);
    bi.ipv4_addr = ip;
    bi.ipv4_prefix_len = 24;
    bi.ipv4_gateway = gateway;
    bi.ext_mtu = ext_mtu;
    bi.ext_mss = ext_mss;
    bi.tsc_mult = 1;
    bi.tsc_shift = 0;
    bi
}

const CLIENT_IP: [u8; 4] = [10, 0, 2, 2];
const SERVER_IP: [u8; 4] = [10, 0, 2, 3];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 1];

fn make_pair(
    ext_mtu: u16,
    ext_mss: u16,
    customize: impl Fn(&mut SocketTableConfig),
) -> (
    SocketStack<LoopbackTransport>,
    SocketStack<LoopbackTransport>,
    Rc<RefCell<WireState>>,
) {
    let (ta, tb, wire) = LoopbackTransport::pair();
    let cfg_a = L3Config::from_boot_info(
        &boot_info_for(CLIENT_IP, GATEWAY_IP, ext_mtu, ext_mss),
        0x1111_2222_3333_4444,
    )
    .unwrap();
    let cfg_b = L3Config::from_boot_info(
        &boot_info_for(SERVER_IP, GATEWAY_IP, ext_mtu, ext_mss),
        0x5555_6666_7777_8888,
    )
    .unwrap();

    let mut dev_a = NetDevice::from_config(ta, &cfg_a);
    let mut dev_b = NetDevice::from_config(tb, &cfg_b);
    let iface_a = L3Interface::new(cfg_a, &mut dev_a, net_core::instant_from_nanos(0)).unwrap();
    let iface_b = L3Interface::new(cfg_b, &mut dev_b, net_core::instant_from_nanos(0)).unwrap();

    let mut sock_cfg_a = SocketTableConfig::from_l3_config(iface_a.config());
    let mut sock_cfg_b = SocketTableConfig::from_l3_config(iface_b.config());
    customize(&mut sock_cfg_a);
    customize(&mut sock_cfg_b);

    let stack_a = SocketStack::new(iface_a, dev_a, sock_cfg_a).unwrap();
    let stack_b = SocketStack::new(iface_b, dev_b, sock_cfg_b).unwrap();
    (stack_a, stack_b, wire)
}

fn pump_pair(
    a: &mut SocketStack<LoopbackTransport>,
    b: &mut SocketStack<LoopbackTransport>,
    now_ns: &mut u64,
    rounds: usize,
) {
    for _ in 0..rounds {
        let _ = a.poll(*now_ns);
        let _ = b.poll(*now_ns);
        *now_ns += 1_000_000; // 1 ms step
    }
}

/// Generic helper proving `SocketOps` is completely free of `smoltcp` types and raw pointers.
fn open_tcp_via_trait<S: SocketOps>(stack: &mut S) -> SocketHandleId {
    stack
        .socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
        .unwrap()
}

#[test]
fn rejects_raw_sockets_and_invalid_families_or_protocols() {
    let (mut a, _, _) = make_pair(1500, 1460, |_| {});

    assert_eq!(
        a.socket(AF_INET, SOCK_RAW, 1),
        Err(SocketError::NotSupported)
    );
    assert_eq!(
        a.socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, 0),
        Err(SocketError::NotSupported)
    );
    assert_eq!(
        a.socket(AF_INET6, SOCK_RAW, 58),
        Err(SocketError::NotSupported)
    );
    assert_eq!(
        a.socket(AF_UNSPEC, SOCK_RAW, 0),
        Err(SocketError::NotSupported)
    );
    assert_eq!(SocketError::NotSupported.to_errno(), 95);

    assert_eq!(
        a.socket(AF_INET, SOCK_SEQPACKET, 0),
        Err(SocketError::NotSupported)
    );
    assert_eq!(
        a.socket(AF_INET6, SOCK_STREAM, 0),
        Err(SocketError::AddressFamilyNotSupported)
    );
    assert_eq!(SocketError::AddressFamilyNotSupported.to_errno(), 97);

    assert_eq!(
        a.socket(AF_INET, SOCK_STREAM, IPPROTO_UDP),
        Err(SocketError::ProtocolNotSupported)
    );
    assert_eq!(
        a.socket(AF_INET, SOCK_DGRAM, IPPROTO_TCP),
        Err(SocketError::ProtocolNotSupported)
    );
    assert_eq!(SocketError::ProtocolNotSupported.to_errno(), 93);

    assert_eq!(
        a.socket(AF_INET, SOCK_STREAM | 0x4000, 0),
        Err(SocketError::InvalidArgument)
    );
}

#[test]
fn stale_handle_rejected_after_close_and_slot_reuse() {
    let (mut a, _, _) = make_pair(1500, 1460, |cfg| {
        cfg.max_sockets = 2;
        cfg.max_listen_backlog = 2;
    });

    // Generation 0 is never valid.
    assert_eq!(
        a.poll_readiness(SocketHandleId::new(0, 0)),
        Err(SocketError::BadFileDescriptor)
    );

    let h1 = open_tcp_via_trait(&mut a);
    let packed = h1.to_u64();
    assert_eq!(SocketHandleId::from_u64(packed), h1);

    a.close(h1).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(
        a.bind(h1, SocketAddrV4::new([0, 0, 0, 0], 1234)),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(a.listen(h1, 1), Err(SocketError::BadFileDescriptor));
    assert_eq!(a.accept(h1), Err(SocketError::BadFileDescriptor));
    assert_eq!(
        a.connect(h1, SocketAddrV4::new(SERVER_IP, 80)),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(
        a.send(h1, b"x", SendFlags::default()),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(
        a.recv(h1, &mut buf, RecvFlags::default()),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(
        a.shutdown(h1, ShutdownHow::Write),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(a.close(h1), Err(SocketError::BadFileDescriptor));
    assert_eq!(a.getsockname(h1), Err(SocketError::BadFileDescriptor));
    assert_eq!(a.getpeername(h1), Err(SocketError::BadFileDescriptor));
    assert_eq!(
        a.getsockopt(h1, SocketOption::Error),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(
        a.setsockopt(h1, SocketOption::ReuseAddr, SocketOptionValue::Bool(true)),
        Err(SocketError::BadFileDescriptor)
    );
    assert_eq!(a.poll_readiness(h1), Err(SocketError::BadFileDescriptor));

    // Reusing the same slot strictly increments generation.
    let h2 = open_tcp_via_trait(&mut a);
    assert_eq!(h2.slot(), h1.slot());
    assert_ne!(h2.generation(), h1.generation());
    assert!(h2.generation() > h1.generation());

    // Old handle still fails while new handle works.
    assert_eq!(a.poll_readiness(h1), Err(SocketError::BadFileDescriptor));
    assert!(a.poll_readiness(h2).is_ok());
    assert_eq!(a.table().open_socket_count(), 1);
    a.close(h2).unwrap();
    assert_eq!(a.table().open_socket_count(), 0);
    assert_eq!(a.table().backing_socket_count(), 0);
}

#[test]
fn enforces_hard_max_sockets_cap_including_accept() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |cfg| {
        cfg.max_sockets = 2;
        cfg.max_listen_backlog = 2;
    });

    let srv = server.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    let filler = server.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    assert_eq!(
        server.socket(AF_INET, SOCK_DGRAM, 0),
        Err(SocketError::TooManyOpenFiles)
    );
    assert_eq!(SocketError::TooManyOpenFiles.to_errno(), 24);

    server
        .bind(srv, SocketAddrV4::new([0, 0, 0, 0], 8080))
        .unwrap();
    server.listen(srv, 1).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 8080)),
        Err(SocketError::InProgress)
    );

    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);

    // Server is at max_sockets=2: accept fails with EMFILE without losing the queued connection.
    assert_eq!(server.accept(srv), Err(SocketError::TooManyOpenFiles));
    assert!(server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::READABLE));

    server.close(filler).unwrap();
    let (accepted, peer) = server.accept(srv).unwrap();
    assert_eq!(peer.ip, CLIENT_IP);
    assert_eq!(peer.port, client.getsockname(cli).unwrap().port);

    assert_eq!(
        server.getsockname(accepted).unwrap(),
        SocketAddrV4::new(SERVER_IP, 8080)
    );
    assert_eq!(server.getpeername(accepted).unwrap(), peer);
    assert_eq!(
        client.getpeername(cli).unwrap(),
        SocketAddrV4::new(SERVER_IP, 8080)
    );
}

#[test]
fn tcp_handshake_data_peek_and_poll_readiness() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9000))
        .unwrap();
    server.listen(srv, 4).unwrap();
    assert!(server.poll_readiness(srv).unwrap().is_empty());

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(client.poll_readiness(cli).unwrap(), SocketReadiness::HUP);
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9000)),
        Err(SocketError::InProgress)
    );
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9000)),
        Err(SocketError::AlreadyInProgress)
    );
    assert!(client.poll_readiness(cli).unwrap().is_empty());

    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);

    // Non-blocking connect reports success once, then EISCONN.
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9000)),
        Ok(())
    );
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9000)),
        Err(SocketError::AlreadyConnected)
    );
    let cli_ready = client.poll_readiness(cli).unwrap();
    assert!(cli_ready.contains(SocketReadiness::OUT));
    assert!(!cli_ready.contains(SocketReadiness::IN));

    assert!(server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));
    let (conn, peer) = server.accept(srv).unwrap();
    assert_eq!(peer.ip, CLIENT_IP);
    assert!(!server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));

    // Stream 32 KiB client -> server (larger than 16 KiB ring, exercises chunking & flow control).
    let tx_data: Vec<u8> = (0..32_768usize)
        .map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8)
        .collect();
    let mut sent = 0usize;
    let mut rx_data = Vec::with_capacity(tx_data.len());
    let mut scratch = vec![0u8; 4096];

    // Check MSG_PEEK on first chunk.
    let first = client
        .send(cli, &tx_data[..128], SendFlags::default())
        .unwrap();
    assert_eq!(first, 128);
    sent += first;
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert!(server
        .poll_readiness(conn)
        .unwrap()
        .contains(SocketReadiness::IN));

    let peeked = server
        .recv(
            conn,
            &mut scratch[..64],
            RecvFlags {
                peek: true,
                ..RecvFlags::default()
            },
        )
        .unwrap();
    assert_eq!(peeked, 64);
    assert_eq!(&scratch[..64], &tx_data[..64]);

    let mut steps = 0;
    while rx_data.len() < tx_data.len() {
        assert!(
            steps < 500,
            "TCP transfer stalled at sent={sent}, recv={}",
            rx_data.len()
        );
        if sent < tx_data.len() {
            match client.send(cli, &tx_data[sent..], SendFlags::default()) {
                Ok(n) => sent += n,
                Err(SocketError::WouldBlock) => {}
                Err(e) => panic!("unexpected send error: {e:?}"),
            }
        }
        pump_pair(&mut client, &mut server, &mut now, 2);
        loop {
            match server.recv(conn, &mut scratch, RecvFlags::default()) {
                Ok(n) if n > 0 => rx_data.extend_from_slice(&scratch[..n]),
                Err(SocketError::WouldBlock) => break,
                other => panic!("unexpected recv result: {other:?}"),
            }
        }
        steps += 1;
    }
    assert_eq!(rx_data, tx_data);

    // Echo a reply server -> client using sendto/recvfrom.
    let reply = b"skyuos-tcp-ack";
    assert_eq!(
        server.send(conn, reply, SendFlags::default()).unwrap(),
        reply.len()
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    let (n, from) = client
        .recvfrom(cli, &mut scratch, RecvFlags::default())
        .unwrap();
    assert_eq!(&scratch[..n], reply);
    assert_eq!(from, Some(SocketAddrV4::new(SERVER_IP, 9000)));
}

#[test]
fn tcp_half_close_and_epipe_and_rdhup() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 7000))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 7000)),
        Err(SocketError::InProgress)
    );
    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    // Client shuts down write half (sends FIN).
    client.shutdown(cli, ShutdownHow::Write).unwrap();
    assert_eq!(
        client.send(cli, b"nope", SendFlags::default()),
        Err(SocketError::BrokenPipe)
    );
    assert_eq!(SocketError::BrokenPipe.to_errno(), 32);

    pump_pair(&mut client, &mut server, &mut now, 10);

    // Server sees EPOLLRDHUP + EPOLLIN and EOF (Ok(0)), but can still send back!
    let srv_ready = server.poll_readiness(conn).unwrap();
    assert_ne!(srv_ready.bits() & EPOLLRDHUP, 0);
    assert_ne!(srv_ready.bits() & EPOLLIN, 0);
    assert_ne!(srv_ready.bits() & EPOLLOUT, 0);

    let mut buf = [0u8; 64];
    assert_eq!(server.recv(conn, &mut buf, RecvFlags::default()), Ok(0));

    let msg = b"still-open-back-channel";
    assert_eq!(
        server.send(conn, msg, SendFlags::default()).unwrap(),
        msg.len()
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert_eq!(
        client.recv(cli, &mut buf, RecvFlags::default()),
        Ok(msg.len())
    );
    assert_eq!(&buf[..msg.len()], msg);

    // SHUT_RD forces EOF on local recv.
    client.shutdown(cli, ShutdownHow::Read).unwrap();
    assert_eq!(client.recv(cli, &mut buf, RecvFlags::default()), Ok(0));
}

#[test]
fn tcp_connection_refused_and_rst_error_transitions() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    // 1. Connection refused against closed port.
    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 4444)),
        Err(SocketError::InProgress)
    );
    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);

    let ready = client.poll_readiness(cli).unwrap();
    assert_ne!(ready.bits() & EPOLLERR, 0);
    assert_ne!(ready.bits() & EPOLLHUP, 0);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(
            SocketError::ConnectionRefused.to_errno()
        ))
    );
    // SO_ERROR clears on read.
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 4444)),
        Err(SocketError::ConnectionRefused)
    );

    // 2. Peer abort via SO_LINGER(onoff=true, linger=0) delivers RST -> ECONNRESET.
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 4445))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let cli2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli2, SocketAddrV4::new(SERVER_IP, 4445)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    server
        .setsockopt(
            conn,
            SocketOption::Linger,
            SocketOptionValue::Linger {
                onoff: true,
                linger_secs: 0,
            },
        )
        .unwrap();
    server.close(conn).unwrap();
    pump_pair(&mut client, &mut server, &mut now, 10);

    let r2 = client.poll_readiness(cli2).unwrap();
    assert_ne!(r2.bits() & EPOLLERR, 0);
    assert_ne!(r2.bits() & EPOLLHUP, 0);
    let mut buf = [0u8; 32];
    assert_eq!(
        client.recv(cli2, &mut buf, RecvFlags::default()),
        Err(SocketError::ConnectionReset)
    );
    assert_eq!(
        client.send(cli2, b"x", SendFlags::default()),
        Err(SocketError::ConnectionReset)
    );
    assert_eq!(
        client.getsockopt(cli2, SocketOption::Error),
        Ok(SocketOptionValue::Int(
            SocketError::ConnectionReset.to_errno()
        ))
    );
}

#[test]
fn tcp_listen_backlog_limit_enforced_and_replenishes() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 8181))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let c1 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    let c2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c1, SocketAddrV4::new(SERVER_IP, 8181)),
        Err(SocketError::InProgress)
    );
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8181)),
        Err(SocketError::InProgress)
    );

    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert!(server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));

    // Backlog of 2 is now full; 3rd client SYN gets refused (RST).
    let c3 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c3, SocketAddrV4::new(SERVER_IP, 8181)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(c3, SocketAddrV4::new(SERVER_IP, 8181)),
        Err(SocketError::ConnectionRefused)
    );

    // Accepting one frees a backlog slot so a new client connects cleanly.
    let (_a1, _) = server.accept(srv).unwrap();
    let c4 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c4, SocketAddrV4::new(SERVER_IP, 8181)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (_a2, _) = server.accept(srv).unwrap();
    let (_a3, _) = server.accept(srv).unwrap();
    assert_eq!(server.accept(srv), Err(SocketError::WouldBlock));
}

#[test]
fn udp_mtu_boundary_and_emsgsize_enforced() {
    for (mtu, mss) in [(1500u16, 1460u16), (MIN_EXT_MTU, 536u16)] {
        let max_payload = (mtu as usize) - IPV4_UDP_BASE_HDR_LEN;
        assert_eq!(max_udp_payload_len(mtu), max_payload);

        let (mut client, mut server, _) = make_pair(mtu, mss, |cfg| {
            cfg.udp_rx_buf_bytes = 4096;
            cfg.udp_tx_buf_bytes = 4096;
        });
        assert_eq!(client.max_udp_payload_len(), max_payload);

        let srv = server.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
        server
            .bind(srv, SocketAddrV4::new(SERVER_IP, 5353))
            .unwrap();
        let cli = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();

        let exact_payload: Vec<u8> = (0..max_payload).map(|i| (i & 0xff) as u8).collect();
        let too_big = vec![0xABu8; max_payload + 1];

        // Exact ext_mtu - 28 succeeds and arrives intact.
        assert_eq!(
            client.sendto(
                cli,
                &exact_payload,
                SendFlags::default(),
                Some(SocketAddrV4::new(SERVER_IP, 5353)),
            ),
            Ok(max_payload)
        );
        // ext_mtu - 27 is rejected fail-closed with EMSGSIZE.
        assert_eq!(
            client.sendto(
                cli,
                &too_big,
                SendFlags::default(),
                Some(SocketAddrV4::new(SERVER_IP, 5353)),
            ),
            Err(SocketError::MessageTooLong)
        );
        assert_eq!(SocketError::MessageTooLong.to_errno(), 90);

        let mut now = 0;
        pump_pair(&mut client, &mut server, &mut now, 6);
        assert!(server
            .poll_readiness(srv)
            .unwrap()
            .contains(SocketReadiness::IN));

        let mut rx_buf = vec![0u8; max_payload + 64];
        let (n, peer) = server
            .recvfrom(srv, &mut rx_buf, RecvFlags::default())
            .unwrap();
        assert_eq!(n, max_payload);
        assert_eq!(&rx_buf[..n], exact_payload.as_slice());
        assert_eq!(peer.unwrap().ip, CLIENT_IP);
        assert_eq!(peer.unwrap().port, client.getsockname(cli).unwrap().port);
    }
}

#[test]
fn udp_connected_peek_trunc_and_bind_conflicts() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    let srv = server.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    server
        .bind(srv, SocketAddrV4::new([0, 0, 0, 0], 6000))
        .unwrap();

    // Port conflict without SO_REUSEADDR fails with EADDRINUSE.
    let srv_dup = server.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    assert_eq!(
        server.bind(srv_dup, SocketAddrV4::new(SERVER_IP, 6000)),
        Err(SocketError::AddressInUse)
    );
    assert_eq!(SocketError::AddressInUse.to_errno(), 98);
    // Even with SO_REUSEADDR on only one side, conflict remains.
    server
        .setsockopt(
            srv_dup,
            SocketOption::ReuseAddr,
            SocketOptionValue::Bool(true),
        )
        .unwrap();
    assert_eq!(
        server.bind(srv_dup, SocketAddrV4::new(SERVER_IP, 6000)),
        Err(SocketError::AddressInUse)
    );
    // With SO_REUSEADDR on both sockets, bind succeeds.
    server
        .setsockopt(srv, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
        .unwrap();
    server
        .bind(srv_dup, SocketAddrV4::new(SERVER_IP, 6000))
        .unwrap();
    server.close(srv_dup).unwrap();

    let cli = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    assert_eq!(
        client.send(cli, b"missing-dst", SendFlags::default()),
        Err(SocketError::DestinationAddressRequired)
    );
    client
        .connect(cli, SocketAddrV4::new(SERVER_IP, 6000))
        .unwrap();
    assert_eq!(
        client.getpeername(cli),
        Ok(SocketAddrV4::new(SERVER_IP, 6000))
    );
    assert_eq!(client.send(cli, b"hello-udp", SendFlags::default()), Ok(9));

    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 6);

    // MSG_PEEK | MSG_TRUNC returns real length without dequeuing.
    let mut tiny = [0u8; 4];
    let (full_len, peer) = server
        .recvfrom(
            srv,
            &mut tiny,
            RecvFlags {
                peek: true,
                trunc: true,
                ..RecvFlags::default()
            },
        )
        .unwrap();
    assert_eq!(full_len, 9);
    assert_eq!(&tiny, b"hell");
    assert_eq!(peer.unwrap().ip, CLIENT_IP);

    // Full recv drains the datagram.
    let mut full = [0u8; 32];
    let (n, _) = server
        .recvfrom(srv, &mut full, RecvFlags::default())
        .unwrap();
    assert_eq!(&full[..n], b"hello-udp");
    assert_eq!(
        server.recvfrom(srv, &mut full, RecvFlags::default()),
        Err(SocketError::WouldBlock)
    );

    // Disconnect connected UDP via 0.0.0.0:0.
    client.connect(cli, SocketAddrV4::UNSPECIFIED).unwrap();
    assert_eq!(client.getpeername(cli), Err(SocketError::NotConnected));
}

#[test]
fn bounded_ring_backpressure_for_tcp_and_udp() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |cfg| {
        cfg.tcp_tx_buf_bytes = 256;
        cfg.tcp_rx_buf_bytes = 256;
        cfg.udp_tx_buf_bytes = 512;
        cfg.udp_rx_buf_bytes = 512;
        cfg.udp_tx_packets = 2;
        cfg.udp_rx_packets = 2;
    });

    // TCP TX ring backpressure.
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9100))
        .unwrap();
    server.listen(srv, 1).unwrap();
    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9100)),
        Err(SocketError::InProgress)
    );
    let mut now = 0;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    let chunk = [0x42u8; 200];
    assert_eq!(client.send(cli, &chunk, SendFlags::default()), Ok(200));
    // Remaining capacity is 56 bytes, so second write is partial.
    assert_eq!(client.send(cli, &chunk, SendFlags::default()), Ok(56));
    // TX ring is now full -> EAGAIN and EPOLLOUT cleared.
    assert_eq!(
        client.send(cli, &chunk, SendFlags::default()),
        Err(SocketError::WouldBlock)
    );
    assert!(!client
        .poll_readiness(cli)
        .unwrap()
        .contains(SocketReadiness::OUT));

    // Pump and drain server -> EPOLLOUT returns on client.
    pump_pair(&mut client, &mut server, &mut now, 10);
    let mut buf = [0u8; 512];
    let n = server.recv(conn, &mut buf, RecvFlags::default()).unwrap();
    assert_eq!(n, 256);
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert!(client
        .poll_readiness(cli)
        .unwrap()
        .contains(SocketReadiness::OUT));
    assert_eq!(client.send(cli, &chunk, SendFlags::default()), Ok(200));

    // UDP TX ring backpressure (packet cap = 2, byte cap = 512).
    let u = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    let dst = SocketAddrV4::new(SERVER_IP, 9200);
    // Larger than udp_tx_buf_bytes (512) even though <= ext_mtu - 28 (1472) -> EMSGSIZE.
    assert_eq!(
        client.sendto(u, &[1u8; 600], SendFlags::default(), Some(dst)),
        Err(SocketError::MessageTooLong)
    );
    wire.borrow_mut().drop_a_tx = true;
    assert_eq!(
        client.sendto(u, b"aa", SendFlags::default(), Some(dst)),
        Ok(2)
    );
    assert_eq!(
        client.sendto(u, b"bb", SendFlags::default(), Some(dst)),
        Ok(2)
    );
    // Packet metadata queue (cap 2) is full -> EAGAIN and EPOLLOUT cleared.
    assert_eq!(
        client.sendto(u, b"cc", SendFlags::default(), Some(dst)),
        Err(SocketError::WouldBlock)
    );
    assert!(!client
        .poll_readiness(u)
        .unwrap()
        .contains(SocketReadiness::OUT));
    wire.borrow_mut().drop_a_tx = false;
    pump_pair(&mut client, &mut server, &mut now, 4);
    assert!(client
        .poll_readiness(u)
        .unwrap()
        .contains(SocketReadiness::OUT));
}

#[test]
fn sockopts_config_validation_and_ephemeral_port_range() {
    // Default ephemeral port range is strictly disjoint from IO12's 40_000..=60_000 NAPT range.
    const { assert!(DEFAULT_EPHEMERAL_PORT_START >= 1024) };
    const { assert!(DEFAULT_EPHEMERAL_PORT_END < 40_000) };

    let (mut a, _, _) = make_pair(1500, 1460, |_| {});
    let tcp_id = a.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    let udp_id = a.socket(AF_INET, SOCK_DGRAM, 0).unwrap();

    // Linux option number decoding.
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_REUSEADDR),
        Some(SocketOption::ReuseAddr)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_REUSEPORT),
        Some(SocketOption::ReusePort)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_ERROR),
        Some(SocketOption::Error)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_TYPE),
        Some(SocketOption::Type)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_KEEPALIVE),
        Some(SocketOption::KeepAlive)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_BROADCAST),
        Some(SocketOption::Broadcast)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_SNDBUF),
        Some(SocketOption::SendBuf)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_RCVBUF),
        Some(SocketOption::RecvBuf)
    );
    assert_eq!(
        SocketOption::from_linux(SOL_SOCKET, SO_LINGER),
        Some(SocketOption::Linger)
    );
    assert_eq!(
        SocketOption::from_linux(IPPROTO_IP, IP_TTL),
        Some(SocketOption::IpTtl)
    );
    assert_eq!(
        SocketOption::from_linux(IPPROTO_TCP, TCP_NODELAY),
        Some(SocketOption::TcpNoDelay)
    );
    assert_eq!(
        SocketOption::from_linux(IPPROTO_TCP, TCP_KEEPIDLE),
        Some(SocketOption::TcpKeepIdle)
    );
    assert_eq!(
        SocketOption::from_linux(IPPROTO_TCP, TCP_MAXSEG),
        Some(SocketOption::TcpMaxSeg)
    );
    assert_eq!(ShutdownHow::from_linux(SHUT_RD), Some(ShutdownHow::Read));
    assert_eq!(ShutdownHow::from_linux(SHUT_WR), Some(ShutdownHow::Write));
    assert_eq!(
        ShutdownHow::from_linux(SHUT_RDWR),
        Some(ShutdownHow::ReadWrite)
    );
    assert_eq!(ShutdownHow::from_linux(99), None);

    assert_eq!(
        a.getsockopt(tcp_id, SocketOption::Type),
        Ok(SocketOptionValue::Int(SOCK_STREAM))
    );
    assert_eq!(
        a.getsockopt(udp_id, SocketOption::Type),
        Ok(SocketOptionValue::Int(SOCK_DGRAM))
    );
    assert_eq!(
        a.getsockopt(tcp_id, SocketOption::TcpMaxSeg),
        Ok(SocketOptionValue::U32(1460))
    );

    a.setsockopt(
        tcp_id,
        SocketOption::TcpNoDelay,
        SocketOptionValue::Bool(true),
    )
    .unwrap();
    assert_eq!(
        a.getsockopt(tcp_id, SocketOption::TcpNoDelay),
        Ok(SocketOptionValue::Bool(true))
    );
    a.setsockopt(
        tcp_id,
        SocketOption::KeepAlive,
        SocketOptionValue::Bool(true),
    )
    .unwrap();
    a.setsockopt(
        tcp_id,
        SocketOption::TcpKeepIdle,
        SocketOptionValue::U32(30),
    )
    .unwrap();
    assert_eq!(
        a.getsockopt(tcp_id, SocketOption::TcpKeepIdle),
        Ok(SocketOptionValue::U32(30))
    );
    a.setsockopt(tcp_id, SocketOption::IpTtl, SocketOptionValue::U32(42))
        .unwrap();
    assert_eq!(
        a.getsockopt(tcp_id, SocketOption::IpTtl),
        Ok(SocketOptionValue::U32(42))
    );
    assert_eq!(
        a.setsockopt(tcp_id, SocketOption::IpTtl, SocketOptionValue::U32(0)),
        Err(SocketError::InvalidArgument)
    );
    assert_eq!(
        a.setsockopt(tcp_id, SocketOption::IpTtl, SocketOptionValue::U32(256)),
        Err(SocketError::InvalidArgument)
    );
    assert_eq!(
        a.setsockopt(
            udp_id,
            SocketOption::TcpNoDelay,
            SocketOptionValue::Bool(true)
        ),
        Err(SocketError::NoProtocolOption)
    );
    assert_eq!(
        a.setsockopt(tcp_id, SocketOption::Error, SocketOptionValue::Int(0)),
        Err(SocketError::NoProtocolOption)
    );
    assert_eq!(
        a.setsockopt(
            tcp_id,
            SocketOption::TcpMaxSeg,
            SocketOptionValue::U32(1200)
        ),
        Err(SocketError::NoProtocolOption)
    );

    // Config validation rejects invalid bounds fail-closed.
    let mut bad = *a.table().config();
    bad.max_sockets = 0;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.ext_mtu = MIN_EXT_MTU - 1;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.ephemeral_port_range = (500, 1000);
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
}

#[test]
fn connected_udp_msg_peek_skips_wrong_peer_and_clears_readiness() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    let srv = server.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 7100))
        .unwrap();

    let good_peer = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(good_peer, SocketAddrV4::new(CLIENT_IP, 12001))
        .unwrap();
    let bad_peer = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(bad_peer, SocketAddrV4::new(CLIENT_IP, 12002))
        .unwrap();

    // Connect server socket strictly to good_peer.
    server
        .connect(srv, SocketAddrV4::new(CLIENT_IP, 12001))
        .unwrap();

    let srv_addr = SocketAddrV4::new(SERVER_IP, 7100);
    let mut now = 0;
    let mut buf = [0u8; 64];
    let peek_flags = RecvFlags {
        peek: true,
        ..RecvFlags::default()
    };

    // 1. Wrong-peer datagram alone must not leave spurious EPOLLIN readability.
    assert_eq!(
        client.sendto(
            bad_peer,
            b"wrong-only",
            SendFlags::default(),
            Some(srv_addr)
        ),
        Ok(10)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert!(!server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));
    assert_eq!(
        server.recvfrom(srv, &mut buf, peek_flags),
        Err(SocketError::WouldBlock)
    );

    // 2. Wrong-peer datagram followed by connected-peer datagram:
    //    MSG_PEEK must skip wrong-peer, return connected-peer without consuming it,
    //    repeat identically on a second MSG_PEEK, and normal recv must consume it.
    assert_eq!(
        client.sendto(
            bad_peer,
            b"wrong-head",
            SendFlags::default(),
            Some(srv_addr)
        ),
        Ok(10)
    );
    assert_eq!(
        client.sendto(
            good_peer,
            b"good-behind",
            SendFlags::default(),
            Some(srv_addr)
        ),
        Ok(11)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert!(server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));

    let (n1, peer1) = server.recvfrom(srv, &mut buf, peek_flags).unwrap();
    assert_eq!(&buf[..n1], b"good-behind");
    assert_eq!(peer1, Some(SocketAddrV4::new(CLIENT_IP, 12001)));

    // Repeated MSG_PEEK still returns the exact same connected-peer datagram.
    buf.fill(0);
    let (n2, peer2) = server.recvfrom(srv, &mut buf, peek_flags).unwrap();
    assert_eq!(&buf[..n2], b"good-behind");
    assert_eq!(peer2, Some(SocketAddrV4::new(CLIENT_IP, 12001)));

    // Normal recv consumes it and clears EPOLLIN.
    buf.fill(0);
    let (n3, peer3) = server
        .recvfrom(srv, &mut buf, RecvFlags::default())
        .unwrap();
    assert_eq!(&buf[..n3], b"good-behind");
    assert_eq!(peer3, Some(SocketAddrV4::new(CLIENT_IP, 12001)));
    assert!(!server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));
    assert_eq!(
        server.recvfrom(srv, &mut buf, RecvFlags::default()),
        Err(SocketError::WouldBlock)
    );

    // 3. Valid-peer datagram followed by wrong-peer datagram:
    //    recv consumes valid-peer and immediately discards trailing wrong-peer.
    assert_eq!(
        client.sendto(
            good_peer,
            b"good-first",
            SendFlags::default(),
            Some(srv_addr)
        ),
        Ok(10)
    );
    assert_eq!(
        client.sendto(
            bad_peer,
            b"wrong-tail",
            SendFlags::default(),
            Some(srv_addr)
        ),
        Ok(10)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    buf.fill(0);
    let (n4, peer4) = server
        .recvfrom(srv, &mut buf, RecvFlags::default())
        .unwrap();
    assert_eq!(&buf[..n4], b"good-first");
    assert_eq!(peer4, Some(SocketAddrV4::new(CLIENT_IP, 12001)));
    assert!(!server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));
}
