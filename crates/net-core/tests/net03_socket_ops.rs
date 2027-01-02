#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use hv_abi::{
    BootInfo, BOOT_INFO_MAGIC, BOOT_INFO_VERSION, LARGE_PAGE_SIZE, MIN_EXT_MTU, PAGE_SIZE,
    STATIC_DMA_ARENA_SIZE,
};
use net_core::{
    fold_checksum, ipv4_header_checksum, ipv4_pseudo_header_sum, max_udp_payload_len,
    ones_complement_sum, L3Config, L3Interface, NetDevice, NetTokenTransport, RecvFlags,
    RxFillStatus, SendFlags, ShutdownHow, SocketAddrV4, SocketError, SocketHandleId, SocketOps,
    SocketOption, SocketOptionValue, SocketReadiness, SocketStack, SocketTableConfig,
    TransportError, TransportSlotCounts, AF_INET, AF_INET6, AF_UNSPEC, DEFAULT_EPHEMERAL_PORT_END,
    DEFAULT_EPHEMERAL_PORT_START, DEFAULT_PENDING_CLOSE_TIMEOUT_NS,
    DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS, DEFAULT_TCP_TIMEOUT_NS, EPOLLERR, EPOLLHUP, EPOLLIN,
    EPOLLOUT, EPOLLRDHUP, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IPV4_UDP_BASE_HDR_LEN,
    IP_MTU_DISCOVER, IP_PROTO_TCP, IP_RECVERR, IP_TOS, IP_TTL, MAX_CONFIG_LISTEN_BACKLOG,
    MAX_CONFIG_SOCKETS, MIN_TCP_MSS, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, SO_BROADCAST, SO_ERROR,
    SO_KEEPALIVE, SO_LINGER, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE,
    TCP_KEEPIDLE, TCP_MAXSEG, TCP_NODELAY,
};
use virtio_guest::net::{VirtioNetHdr, NET_MAX_PAYLOAD_LEN, NET_RX_SLOTS, NET_TX_SLOTS};

#[derive(Default)]
struct WireState {
    a_to_b: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    b_to_a: VecDeque<(VirtioNetHdr, Vec<u8>)>,
    drop_a_tx: bool,
    drop_all: bool,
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
        if wire.drop_all {
            // Silently swallow packet like a blackhole peer.
            return Ok(true);
        }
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
        !(self.is_a && self.wire.borrow().drop_a_tx)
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
fn listeners_without_memory_wait_to_refill() {
    thread_local!(static ROOM: Cell<bool> = const { Cell::new(false) });
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    server.set_memory_check(|| ROOM.get());
    let addr = SocketAddrV4::new(SERVER_IP, 8181);
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server.bind(srv, addr).unwrap();
    server.listen(srv, 4).unwrap();

    let mut now = 0;
    let mut connect = |server: &mut SocketStack<LoopbackTransport>| {
        let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
        assert_eq!(client.connect(cli, addr), Err(SocketError::InProgress));
        pump_pair(&mut client, server, &mut now, 10);
        client.connect(cli, addr)
    };
    // A new listener can always take one connection. The next one is refused, also after `accept`.
    assert_eq!(connect(&mut server), Ok(()));
    assert_eq!(connect(&mut server), Err(SocketError::ConnectionRefused));
    server.accept(srv).unwrap();
    assert_eq!(connect(&mut server), Err(SocketError::ConnectionRefused));

    // The next poll with memory prepares for the whole backlog.
    ROOM.set(true);
    let _ = server.poll(20_000_000_000);
    ROOM.set(false);
    for _ in 0..4 {
        assert_eq!(connect(&mut server), Ok(()));
    }
    assert_eq!(connect(&mut server), Err(SocketError::ConnectionRefused));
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
    // Only kept, as Linux would keep them.
    let kept = [
        (IP_TOS, SocketOption::IpTos, 0),
        (IP_MTU_DISCOVER, SocketOption::IpMtuDiscover, 1),
        (IP_RECVERR, SocketOption::IpRecvErr, 0),
    ];
    for (number, option, default) in kept {
        assert_eq!(SocketOption::from_linux(IPPROTO_IP, number), Some(option));
        let value = Ok(SocketOptionValue::Int(default));
        assert_eq!(a.getsockopt(udp_id, option), value);
    }
    let invalid = Err(SocketError::InvalidArgument);
    for (id, option, value, kept) in [
        (tcp_id, SocketOption::IpTos, 0x1_13, Ok(0x10)),
        (udp_id, SocketOption::IpTos, 0x1_13, Ok(0x13)),
        (udp_id, SocketOption::IpMtuDiscover, 5, Ok(5)),
        (udp_id, SocketOption::IpMtuDiscover, 6, invalid),
        (udp_id, SocketOption::IpMtuDiscover, -1, invalid),
        (tcp_id, SocketOption::IpRecvErr, -1, Ok(1)),
    ] {
        let set = a.setsockopt(id, option, SocketOptionValue::Int(value));
        let result = set.and_then(|()| a.getsockopt(id, option));
        assert_eq!(result, kept.map(SocketOptionValue::Int));
    }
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

fn build_tcp_syn_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let ip_csum = ipv4_header_checksum(&pkt[..20]).unwrap();
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 B)
    pkt[33] = 0x02; // SYN
    pkt[34..36].copy_from_slice(&4096u16.to_be_bytes());

    let pseudo = ipv4_pseudo_header_sum(src, dst, IP_PROTO_TCP, 20);
    let tcp_csum = fold_checksum(ones_complement_sum(pseudo, &pkt[20..]));
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

#[test]
fn syn_flood_times_out_and_recovers_listener() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 8080))
        .unwrap();
    server.listen(srv, 16).unwrap();
    assert_eq!(server.table().backing_socket_count(), 16);

    // Inject 16 spoofed SYNs from unreplying peers to fill every listener slot with SynReceived.
    for i in 0..16u16 {
        let pkt = build_tcp_syn_ipv4(
            [10, 0, 2, 100 + i as u8],
            SERVER_IP,
            20_000 + i,
            8080,
            1000 + u32::from(i),
        );
        wire.borrow_mut()
            .a_to_b
            .push_back((VirtioNetHdr::plain(), pkt));
    }
    let mut now = 0u64;
    let _ = server.poll(now);
    // Drop the spoofed SYN-ACKs so none completes a handshake.
    wire.borrow_mut().b_to_a.clear();

    // While all 16 slots are stuck in SynReceived, a genuine client is refused.
    let c1 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c1, SocketAddrV4::new(SERVER_IP, 8080)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert_eq!(
        client.connect(c1, SocketAddrV4::new(SERVER_IP, 8080)),
        Err(SocketError::ConnectionRefused)
    );

    // Advance past tcp_handshake_timeout_ns so all 16 SynReceived slots abort and re-listen.
    now += DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS + 1_000_000;
    let _ = server.poll(now);

    let c2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8080)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8080)),
        Ok(())
    );
    let (accepted, peer) = server.accept(srv).unwrap();
    assert_eq!(peer.ip, CLIENT_IP);
    assert!(server
        .poll_readiness(accepted)
        .unwrap()
        .contains(SocketReadiness::OUT));
}

#[test]
fn tcp_connect_established_and_pending_close_timeouts() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let mut now = 0u64;

    // 1. connect() to a blackhole times out with ETIMEDOUT + EPOLLERR | EPOLLHUP.
    wire.borrow_mut().drop_all = true;
    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9999)),
        Err(SocketError::InProgress)
    );
    let out1 = client.poll(now);
    assert!(out1.next_poll_delay_ns.is_some());
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9999)),
        Err(SocketError::AlreadyInProgress)
    );
    now += DEFAULT_TCP_TIMEOUT_NS + 1_000_000;
    let out2 = client.poll(now);
    assert!(out2
        .readiness_changes
        .iter()
        .any(|(id, r)| { *id == cli && r.contains(SocketReadiness::ERR | SocketReadiness::HUP) }));
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9999)),
        Err(SocketError::TimedOut)
    );
    assert_eq!(SocketError::TimedOut.to_errno(), 110);
    assert_eq!(SocketError::TimedOut.to_linux_ret(), (-110i64) as u64);
    assert_eq!(SocketError::NoBufferSpace.to_errno(), 105);

    // 2. Established connection with vanished peer & unacked data times out with ETIMEDOUT.
    wire.borrow_mut().drop_all = false;
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9998))
        .unwrap();
    server.listen(srv, 2).unwrap();
    let cli2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli2, SocketAddrV4::new(SERVER_IP, 9998)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    wire.borrow_mut().drop_all = true;
    assert_eq!(client.send(cli2, b"vanished", SendFlags::default()), Ok(8));
    let _ = client.poll(now);
    now += DEFAULT_TCP_TIMEOUT_NS + 1_000_000;
    let _ = client.poll(now);
    assert_eq!(
        client.getsockopt(cli2, SocketOption::Error),
        Ok(SocketOptionValue::Int(SocketError::TimedOut.to_errno()))
    );
    // Reading SO_ERROR clears EPOLLERR.
    assert!(!client
        .poll_readiness(cli2)
        .unwrap()
        .contains(SocketReadiness::ERR));

    // 3. pending_close with silent peer is reclaimed automatically after deadline.
    wire.borrow_mut().drop_all = false;
    let _ = server.poll(now);
    let _ = client.poll(now);
    let cli_pc = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli_pc, SocketAddrV4::new(SERVER_IP, 9998)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn_pc, _) = server.accept(srv).unwrap();
    wire.borrow_mut().drop_all = true;
    server.close(conn_pc).unwrap();
    assert_eq!(server.table().pending_close_count(), 1);
    let _ = server.poll(now);
    assert_eq!(server.table().pending_close_count(), 1);
    now += DEFAULT_PENDING_CLOSE_TIMEOUT_NS + 1_000_000;
    let _ = server.poll(now);
    assert_eq!(server.table().pending_close_count(), 0);
    server.close(conn).unwrap();
    server.close(srv).unwrap();
    assert_eq!(server.table().backing_socket_count(), 0);

    // 4. Abort with TX busy stays in pending_close until RST can actually be sent.
    wire.borrow_mut().drop_all = false;
    let srv2 = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv2, SocketAddrV4::new(SERVER_IP, 9997))
        .unwrap();
    server.listen(srv2, 1).unwrap();
    let cli3 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli3, SocketAddrV4::new(SERVER_IP, 9997)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (_conn2, _) = server.accept(srv2).unwrap();
    client
        .setsockopt(
            cli3,
            SocketOption::Linger,
            SocketOptionValue::Linger {
                onoff: true,
                linger_secs: 0,
            },
        )
        .unwrap();
    wire.borrow_mut().drop_a_tx = true;
    client.close(cli3).unwrap();
    assert_eq!(client.table().pending_close_count(), 1);
    let _ = client.poll(now);
    // Still queued because TX was busy and RST could not be transmitted.
    assert_eq!(client.table().pending_close_count(), 1);
    wire.borrow_mut().drop_a_tx = false;
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 0);
}

#[test]
fn listener_pools_never_starve_socket_calls_both_orders() {
    // Order 1: 5 listeners with backlog=16 first, then fill all 64 user handle slots.
    let (mut a, _, _) = make_pair(1500, 1460, |_| {});
    for port in 0..5u16 {
        let l = a.socket(AF_INET, SOCK_STREAM, 0).unwrap();
        a.bind(l, SocketAddrV4::new([0, 0, 0, 0], 10_000 + port))
            .unwrap();
        a.listen(l, 16).unwrap();
    }
    for i in 5..64 {
        let ty = if i % 2 == 0 { SOCK_STREAM } else { SOCK_DGRAM };
        a.socket(AF_INET, ty, 0).unwrap();
    }
    assert_eq!(a.table().open_socket_count(), 64);
    assert_eq!(
        a.socket(AF_INET, SOCK_STREAM, 0),
        Err(SocketError::TooManyOpenFiles)
    );

    // Order 2: 59 regular sockets first, then 5 listeners with backlog=16.
    let (mut b, _, _) = make_pair(1500, 1460, |_| {});
    for _ in 0..59 {
        b.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    }
    for port in 0..5u16 {
        let l = b.socket(AF_INET, SOCK_STREAM, 0).unwrap();
        b.bind(l, SocketAddrV4::new([0, 0, 0, 0], 11_000 + port))
            .unwrap();
        b.listen(l, 16).unwrap();
    }
    assert_eq!(b.table().open_socket_count(), 64);
    // 59 UDP + 5*16 listener slots = 139 <= max_backing (64 + 128 = 192).
    assert_eq!(b.table().backing_socket_count(), 59 + 5 * 16);
}

#[test]
fn duplicate_tcp_4tuple_rejected_across_live_and_pending_close() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 8888))
        .unwrap();
    server.listen(srv, 4).unwrap();

    let c1 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    client
        .setsockopt(c1, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .bind(c1, SocketAddrV4::new(CLIENT_IP, 33_333))
        .unwrap();
    assert_eq!(
        client.connect(c1, SocketAddrV4::new(SERVER_IP, 8888)),
        Err(SocketError::InProgress)
    );

    // Live duplicate 4-tuple rejected even with SO_REUSEADDR on both sockets.
    let c2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    client
        .setsockopt(c2, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .bind(c2, SocketAddrV4::new(CLIENT_IP, 33_333))
        .unwrap();
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8888)),
        Err(SocketError::AddressNotAvailable)
    );

    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (_accepted, _) = server.accept(srv).unwrap();

    // Freeze packets so close leaves c1 in pending_close holding the 4-tuple.
    wire.borrow_mut().drop_all = true;
    client.close(c1).unwrap();
    assert_eq!(client.table().pending_close_count(), 1);
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8888)),
        Err(SocketError::AddressNotAvailable)
    );

    // First poll stamps lazy pending_close started_ns; once expired, the 4-tuple is free again.
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 1);
    now += DEFAULT_PENDING_CLOSE_TIMEOUT_NS + 1_000_000;
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 0);
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8888)),
        Err(SocketError::InProgress)
    );
}

#[test]
fn relisten_smaller_backlog_shrinks_listener_pool() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 8765))
        .unwrap();
    server.listen(srv, 16).unwrap();
    assert_eq!(server.table().backing_socket_count(), 16);

    server.listen(srv, 1).unwrap();
    assert_eq!(server.table().backing_socket_count(), 1);

    let c1 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c1, SocketAddrV4::new(SERVER_IP, 8765)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);

    let c2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8765)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(c2, SocketAddrV4::new(SERVER_IP, 8765)),
        Err(SocketError::ConnectionRefused)
    );
    let (_accepted, _) = server.accept(srv).unwrap();
    assert_eq!(server.accept(srv), Err(SocketError::WouldBlock));
}

#[test]
fn ext_mtu_above_net_max_payload_len_rejected_and_clamped() {
    assert_eq!(
        max_udp_payload_len(65_535),
        NET_MAX_PAYLOAD_LEN - IPV4_UDP_BASE_HDR_LEN
    );
    assert_eq!(
        max_udp_payload_len(NET_MAX_PAYLOAD_LEN as u16),
        NET_MAX_PAYLOAD_LEN - IPV4_UDP_BASE_HDR_LEN
    );

    let (a, _, _) = make_pair(1500, 1460, |_| {});
    let mut bad = *a.table().config();
    bad.ext_mtu = (NET_MAX_PAYLOAD_LEN + 1) as u16;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad.ext_mtu = 65_535;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));

    bad = *a.table().config();
    bad.ext_mss = MIN_TCP_MSS - 1;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.ext_mss = bad.ext_mtu - 39;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.max_sockets = MAX_CONFIG_SOCKETS + 1;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.max_listen_backlog = MAX_CONFIG_LISTEN_BACKLOG + 1;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.tcp_timeout_ns = 0;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.tcp_handshake_timeout_ns = 0;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
    bad = *a.table().config();
    bad.pending_close_timeout_ns = 0;
    assert_eq!(bad.validate(), Err(SocketError::InvalidArgument));
}

#[test]
fn poll_outcome_transitions_seed_shutdown_synsent_and_listener_abort() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});

    // Ephemeral port starting offset differs across seeds.
    let cfg1 = L3Config::from_boot_info(
        &boot_info_for(CLIENT_IP, GATEWAY_IP, 1500, 1460),
        0x0102_0304_0506_0708,
    )
    .unwrap();
    let cfg2 = L3Config::from_boot_info(
        &boot_info_for(CLIENT_IP, GATEWAY_IP, 1500, 1460),
        0x9999_AAAA_BBBB_CCCC,
    )
    .unwrap();
    let mut t1 = net_core::SmoltcpSocketTable::from_l3_config(&cfg1).unwrap();
    let mut t2 = net_core::SmoltcpSocketTable::from_l3_config(&cfg2).unwrap();
    let u1 = t1.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    let u2 = t2.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    t1.bind(u1, SocketAddrV4::UNSPECIFIED).unwrap();
    t2.bind(u2, SocketAddrV4::UNSPECIFIED).unwrap();
    assert_ne!(
        t1.getsockname(u1).unwrap().port,
        t2.getsockname(u2).unwrap().port
    );

    // shutdown(SHUT_WR) during SynSent returns ENOTCONN (no spurious ECONNREFUSED/EPOLLERR).
    let syn_cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(syn_cli, SocketAddrV4::new(SERVER_IP, 9500)),
        Err(SocketError::InProgress)
    );
    assert_eq!(
        client.shutdown(syn_cli, ShutdownHow::Write),
        Err(SocketError::NotConnected)
    );
    assert_eq!(
        client.getsockopt(syn_cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    assert!(!client
        .poll_readiness(syn_cli)
        .unwrap()
        .contains(SocketReadiness::ERR));
    client.close(syn_cli).unwrap();

    // PollOutcome.readiness_changes fires on bit transitions, not repeat data while readable.
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9501))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9501)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    let mut saw_srv_readable = false;
    for _ in 0..10 {
        let _ = client.poll(now);
        let out = server.poll(now);
        if out
            .readiness_changes
            .iter()
            .any(|(id, r)| *id == srv && r.contains(SocketReadiness::READABLE))
        {
            saw_srv_readable = true;
        }
        now += 1_000_000;
    }
    assert!(saw_srv_readable);
    let (conn, _) = server.accept(srv).unwrap();

    // First payload transitions conn to READABLE; second while already READABLE emits no dup.
    assert_eq!(client.send(cli, b"one", SendFlags::default()), Ok(3));
    let mut saw_conn_in = 0usize;
    for _ in 0..6 {
        let _ = client.poll(now);
        let out = server.poll(now);
        if out
            .readiness_changes
            .iter()
            .any(|(id, r)| *id == conn && r.contains(SocketReadiness::READABLE))
        {
            saw_conn_in += 1;
        }
        now += 1_000_000;
    }
    assert_eq!(saw_conn_in, 1);
    assert_eq!(client.send(cli, b"two", SendFlags::default()), Ok(3));
    for _ in 0..6 {
        let _ = client.poll(now);
        let out = server.poll(now);
        assert!(
            !out.readiness_changes.iter().any(|(id, _)| *id == conn),
            "already-READABLE socket should not emit duplicate transition"
        );
        now += 1_000_000;
    }

    // Graceful close defers removal until FIN completes, then drains backing to 0.
    client.close(cli).unwrap();
    server.close(conn).unwrap();
    assert!(client.table().pending_close_count() > 0 || server.table().pending_close_count() > 0);
    pump_pair(&mut client, &mut server, &mut now, 12);
    assert_eq!(client.table().pending_close_count(), 0);
    assert_eq!(server.table().pending_close_count(), 0);

    // Closing a listener with an unaccepted established child aborts it (peer sees ECONNRESET).
    let cli_q = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli_q, SocketAddrV4::new(SERVER_IP, 9501)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    server.close(srv).unwrap();
    pump_pair(&mut client, &mut server, &mut now, 10);
    let mut buf = [0u8; 8];
    assert_eq!(
        client.recv(cli_q, &mut buf, RecvFlags::default()),
        Err(SocketError::ConnectionReset)
    );

    // SocketStack::new rejects mismatched config.
    let (ta, _, _) = LoopbackTransport::pair();
    let cfg =
        L3Config::from_boot_info(&boot_info_for(CLIENT_IP, GATEWAY_IP, 1500, 1460), 0x42).unwrap();
    let mut dev = NetDevice::from_config(ta, &cfg);
    let iface = L3Interface::new(cfg, &mut dev, net_core::instant_from_nanos(0)).unwrap();
    let mut mismatch = SocketTableConfig::from_l3_config(iface.config());
    mismatch.local_ip = [10, 0, 2, 99];
    assert!(matches!(
        SocketStack::new(iface, dev, mismatch),
        Err(SocketError::InvalidArgument)
    ));
}

#[test]
fn idle_established_tcp_survives_past_tcp_timeout() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9600))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9600)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    // Idle cleanly for 2x tcp_timeout_ns (60 s) with zero packets exchanged.
    now += DEFAULT_TCP_TIMEOUT_NS * 2;
    let out_c = client.poll(now);
    let out_s = server.poll(now);
    assert!(out_c.readiness_changes.is_empty());
    assert!(out_s.readiness_changes.is_empty());
    for (stack, id) in [(&mut client, cli), (&mut server, conn)] {
        let ready = stack.poll_readiness(id).unwrap();
        assert!(ready.contains(SocketReadiness::OUT));
        assert!(!ready.contains(SocketReadiness::ERR));
        assert!(!ready.contains(SocketReadiness::HUP));
        assert_eq!(
            stack.getsockopt(id, SocketOption::Error),
            Ok(SocketOptionValue::Int(0))
        );
    }

    // Subsequent bidirectional send/recv must succeed cleanly (no stale remote_last_ts abort).
    let mut buf = [0u8; 64];
    assert_eq!(
        client.send(cli, b"after-idle", SendFlags::default()),
        Ok(10)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert_eq!(server.recv(conn, &mut buf, RecvFlags::default()), Ok(10));
    assert_eq!(&buf[..10], b"after-idle");

    assert_eq!(server.send(conn, b"pong-idle", SendFlags::default()), Ok(9));
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert_eq!(client.recv(cli, &mut buf, RecvFlags::default()), Ok(9));
    assert_eq!(&buf[..9], b"pong-idle");

    // Once a post-idle send is unacked against a blackhole, it still gets a full timeout window
    // stamped lazily on the first poll(now) after send().
    wire.borrow_mut().drop_all = true;
    assert_eq!(client.send(cli, b"blackhole", SendFlags::default()), Ok(9));
    let _ = client.poll(now);
    now += DEFAULT_TCP_TIMEOUT_NS - 1_000_000;
    let _ = client.poll(now);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    now += 2_000_000;
    let _ = client.poll(now);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(SocketError::TimedOut.to_errno()))
    );
}

#[test]
fn unaccepted_connection_survives_past_handshake_timeout() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9700))
        .unwrap();
    server.listen(srv, 4).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9700)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.send(cli, b"queued-before-accept", SendFlags::default()),
        Ok(20)
    );
    pump_pair(&mut client, &mut server, &mut now, 6);

    // Wait 15 s (> tcp_handshake_timeout_ns = 10 s) before calling accept().
    now += DEFAULT_TCP_HANDSHAKE_TIMEOUT_NS + 5_000_000_000;
    let _ = server.poll(now);
    let _ = client.poll(now);
    assert!(server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::READABLE));

    let (accepted, peer) = server.accept(srv).unwrap();
    assert_eq!(peer.ip, CLIENT_IP);
    let mut buf = [0u8; 64];
    assert_eq!(
        server.recv(accepted, &mut buf, RecvFlags::default()),
        Ok(20)
    );
    assert_eq!(&buf[..20], b"queued-before-accept");
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
}

#[test]
fn stale_clock_before_send_close_and_connect_refused() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9710))
        .unwrap();
    server.listen(srv, 2).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9710)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    // 1. Go 12 s unpolled (> pending_close_timeout_ns), then send + close -> peer gets payload + EOF.
    now += DEFAULT_PENDING_CLOSE_TIMEOUT_NS + 2_000_000_000;
    assert_eq!(client.send(cli, b"graceful", SendFlags::default()), Ok(8));
    client.close(cli).unwrap();
    pump_pair(&mut client, &mut server, &mut now, 12);

    let mut buf = [0u8; 32];
    assert_eq!(server.recv(conn, &mut buf, RecvFlags::default()), Ok(8));
    assert_eq!(&buf[..8], b"graceful");
    assert_eq!(server.recv(conn, &mut buf, RecvFlags::default()), Ok(0));

    // 2. Go 60 s unpolled (> tcp_timeout_ns), then connect to closed port -> ECONNREFUSED.
    now += DEFAULT_TCP_TIMEOUT_NS * 2;
    let cli2 = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli2, SocketAddrV4::new(SERVER_IP, 9799)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(cli2, SocketAddrV4::new(SERVER_IP, 9799)),
        Err(SocketError::ConnectionRefused)
    );
}

#[test]
fn pending_close_deadline_resets_on_send_queue_progress() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |cfg| {
        cfg.tcp_tx_buf_bytes = 4096;
        cfg.tcp_rx_buf_bytes = 1024;
    });
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9720))
        .unwrap();
    server.listen(srv, 1).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9720)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    // Queue more data than server RX window so part remains buffered in client TX.
    let payload = vec![0x5Au8; 3000];
    assert_eq!(client.send(cli, &payload, SendFlags::default()), Ok(3000));
    pump_pair(&mut client, &mut server, &mut now, 6);
    client.close(cli).unwrap();
    assert_eq!(client.table().pending_close_count(), 1);

    // Stamp pending_close start.
    let _ = client.poll(now);
    // Advance 8 s (< 10 s), drain some bytes on server so send_queue shrinks -> deadline resets.
    now += 8_000_000_000;
    let mut rx = vec![0u8; 1024];
    assert!(server.recv(conn, &mut rx, RecvFlags::default()).unwrap() > 0);
    pump_pair(&mut client, &mut server, &mut now, 6);
    assert_eq!(client.table().pending_close_count(), 1);

    // Freeze wire and advance 8 s more (16 s total from original close, but only 8 s since
    // send_queue progress): must STILL be alive in pending_close.
    wire.borrow_mut().drop_all = true;
    now += 8_000_000_000;
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 1);

    // Past 10 s without further progress -> reclaimed cleanly.
    now += 3_000_000_000;
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 0);
}

#[test]
fn extra_listener_budget_strictly_reserves_handle_slots() {
    let (mut a, _, _) = make_pair(1500, 1460, |cfg| {
        cfg.max_sockets = 4;
        cfg.max_listen_backlog = 16;
        cfg.max_extra_listener_slots = 2;
    });
    let l = a.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    a.bind(l, SocketAddrV4::new([0, 0, 0, 0], 12_345)).unwrap();
    a.listen(l, 16).unwrap();
    // 1 handle slot + at most 2 extra slots = 3 backing slots (leaving 3 reserved for future opens).
    assert_eq!(a.table().backing_socket_count(), 3);

    // All remaining 3 handle slots succeed without hitting ENOBUFS.
    let _s1 = a.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    let _s2 = a.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    let _s3 = a.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    assert_eq!(a.table().open_socket_count(), 4);
    assert_eq!(a.table().backing_socket_count(), 6);
    assert_eq!(
        a.socket(AF_INET, SOCK_DGRAM, 0),
        Err(SocketError::TooManyOpenFiles)
    );
}

#[test]
fn connected_udp_msg_peek_skips_multiple_wrong_peer_datagrams() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 7200))
        .unwrap();

    let good = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(good, SocketAddrV4::new(CLIENT_IP, 13000))
        .unwrap();
    let bad1 = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(bad1, SocketAddrV4::new(CLIENT_IP, 13001))
        .unwrap();
    let bad2 = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(bad2, SocketAddrV4::new(CLIENT_IP, 13002))
        .unwrap();
    let bad3 = client.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
    client
        .bind(bad3, SocketAddrV4::new(CLIENT_IP, 13003))
        .unwrap();

    server
        .connect(srv, SocketAddrV4::new(CLIENT_IP, 13000))
        .unwrap();

    let dst = SocketAddrV4::new(SERVER_IP, 7200);
    assert_eq!(
        client.sendto(bad1, b"bad-1", SendFlags::default(), Some(dst)),
        Ok(5)
    );
    assert_eq!(
        client.sendto(bad2, b"bad-2", SendFlags::default(), Some(dst)),
        Ok(5)
    );
    assert_eq!(
        client.sendto(bad3, b"bad-3", SendFlags::default(), Some(dst)),
        Ok(5)
    );
    assert_eq!(
        client.sendto(good, b"target", SendFlags::default(), Some(dst)),
        Ok(6)
    );

    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 6);

    let peek = RecvFlags {
        peek: true,
        ..RecvFlags::default()
    };
    let mut buf = [0u8; 32];
    let (n, peer) = server.recvfrom(srv, &mut buf, peek).unwrap();
    assert_eq!(&buf[..n], b"target");
    assert_eq!(peer, Some(SocketAddrV4::new(CLIENT_IP, 13000)));
    buf.fill(0);
    let (n2, _) = server
        .recvfrom(srv, &mut buf, RecvFlags::default())
        .unwrap();
    assert_eq!(&buf[..n2], b"target");
    assert!(!server
        .poll_readiness(srv)
        .unwrap()
        .contains(SocketReadiness::IN));
}

#[test]
fn op_triggered_sync_never_stamps_stale_deadlines() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |_| {});
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9800))
        .unwrap();
    server.listen(srv, 4).unwrap();

    // (a) Established idle 35 s -> send; send; poll must succeed (no ETIMEDOUT).
    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9800)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    now += DEFAULT_TCP_TIMEOUT_NS + 5_000_000_000;
    assert_eq!(client.send(cli, b"first", SendFlags::default()), Ok(5));
    assert_eq!(client.send(cli, b"second", SendFlags::default()), Ok(6));
    pump_pair(&mut client, &mut server, &mut now, 8);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    let mut buf = [0u8; 32];
    assert_eq!(server.recv(conn, &mut buf, RecvFlags::default()), Ok(11));
    assert_eq!(&buf[..11], b"firstsecond");

    // (b) Idle 60 s -> connect to open port -> getsockopt(SO_ERROR) -> poll succeeds.
    now += DEFAULT_TCP_TIMEOUT_NS * 2;
    let cli_open = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli_open, SocketAddrV4::new(SERVER_IP, 9800)),
        Err(SocketError::InProgress)
    );
    assert_eq!(
        client.getsockopt(cli_open, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(cli_open, SocketAddrV4::new(SERVER_IP, 9800)),
        Ok(())
    );

    // (c) Idle 60 s -> connect to closed port -> getsockopt(SO_ERROR) -> poll gives ECONNREFUSED.
    now += DEFAULT_TCP_TIMEOUT_NS * 2;
    let cli_closed = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli_closed, SocketAddrV4::new(SERVER_IP, 9899)),
        Err(SocketError::InProgress)
    );
    assert_eq!(
        client.getsockopt(cli_closed, SocketOption::Error),
        Ok(SocketOptionValue::Int(0))
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    assert_eq!(
        client.connect(cli_closed, SocketAddrV4::new(SERVER_IP, 9899)),
        Err(SocketError::ConnectionRefused)
    );
}

#[test]
fn pending_close_absolute_lifetime_caps_trickling_peer() {
    let (mut client, mut server, _) = make_pair(1500, 1460, |cfg| {
        cfg.tcp_tx_buf_bytes = 8192;
        cfg.tcp_rx_buf_bytes = 1024;
    });
    let srv = server.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    server
        .bind(srv, SocketAddrV4::new(SERVER_IP, 9810))
        .unwrap();
    server.listen(srv, 1).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9810)),
        Err(SocketError::InProgress)
    );
    let mut now = 0u64;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let (conn, _) = server.accept(srv).unwrap();

    let payload = vec![0x77u8; 6000];
    assert_eq!(client.send(cli, &payload, SendFlags::default()), Ok(6000));
    pump_pair(&mut client, &mut server, &mut now, 20);
    client.close(cli).unwrap();
    assert_eq!(client.table().pending_close_count(), 1);
    let _ = client.poll(now);

    // Peer trickles 512 B (half of its 1024 B RX window, bypassing SWS avoidance) every 5 s so
    // send_queue() keeps shrinking and resetting the 10 s idle-progress timer.
    // The 3 * pending_close_timeout_ns (30 s) absolute ceiling must still reclaim it.
    let mut chunk = [0u8; 512];
    for step in 0..5 {
        now += 5_000_000_000;
        let got = server.recv(conn, &mut chunk, RecvFlags::default()).unwrap();
        assert!(got > 0, "expected trickle read at step {step}");
        pump_pair(&mut client, &mut server, &mut now, 20);
        assert_eq!(
            client.table().pending_close_count(),
            1,
            "should stay alive at step {step} (< 30 s cap)"
        );
    }

    now += 6_000_000_000; // > 30 s total since first poll
    let _ = client.poll(now);
    assert_eq!(client.table().pending_close_count(), 0);
}

fn count_keepalive_probes(wire: &Rc<RefCell<WireState>>) -> usize {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};
    wire.borrow()
        .a_to_b
        .iter()
        .filter(|(_, pkt)| {
            let Ok(ip) = Ipv4Packet::new_checked(pkt.as_slice()) else {
                return false;
            };
            if ip.next_header() != IpProtocol::Tcp {
                return false;
            }
            let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                return false;
            };
            tcp.ack() && !tcp.syn() && !tcp.fin() && !tcp.rst() && tcp.payload() == [0]
        })
        .count()
}

#[test]
fn tcp_keepintvl_and_keepcnt_silent_peer_exact_wire_probes_and_timeout() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let mut now = 0u64;

    let listener = server.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    server
        .bind(listener, SocketAddrV4::new(SERVER_IP, 9100))
        .unwrap();
    server.listen(listener, 4).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9100)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 20);
    let (_conn, _peer) = server.accept(listener).unwrap();

    // Enable keepalive with idle=6s, intvl=1s, cnt=3 -> probes at 6s, 7s, 8s; timeout at 9s.
    client
        .setsockopt(cli, SocketOption::KeepAlive, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIdle, SocketOptionValue::U32(6))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIntvl, SocketOptionValue::U32(1))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepCnt, SocketOptionValue::U32(3))
        .unwrap();
    assert_eq!(
        client.getsockopt(cli, SocketOption::TcpKeepIntvl).unwrap(),
        SocketOptionValue::U32(1)
    );
    assert_eq!(
        client.getsockopt(cli, SocketOption::TcpKeepCnt).unwrap(),
        SocketOptionValue::U32(3)
    );

    wire.borrow_mut().a_to_b.clear();
    let t0 = now;
    let out0 = client.poll(t0);
    assert_eq!(count_keepalive_probes(&wire), 0, "no spurious probe at t=0");
    assert_eq!(out0.next_poll_delay_ns, Some(6_000_000_000));

    // Before idle expires (5s): still 0 probes, delay = 1s.
    let out5 = client.poll(t0 + 5_000_000_000);
    assert_eq!(count_keepalive_probes(&wire), 0);
    assert_eq!(out5.next_poll_delay_ns, Some(1_000_000_000));

    // Probes #1, #2, #3 fire at exact t=6s, 7s, 8s while SO_ERROR stays 0.
    for (idx, sec) in [(1usize, 6u64), (2, 7), (3, 8)] {
        let out = client.poll(t0 + sec * 1_000_000_000);
        assert_eq!(
            count_keepalive_probes(&wire),
            idx,
            "expected {idx} probe(s) at t={sec}s"
        );
        assert_eq!(
            client.getsockopt(cli, SocketOption::Error).unwrap(),
            SocketOptionValue::Int(0),
            "should not time out before t=9s"
        );
        assert_eq!(out.next_poll_delay_ns, Some(1_000_000_000));
    }

    // At t=9s: abort with ETIMEDOUT and emit NO 4th keepalive probe.
    let _ = client.poll(t0 + 9_000_000_000);
    assert_eq!(count_keepalive_probes(&wire), 3, "no 4th probe at t=9s");
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error).unwrap(),
        SocketOptionValue::Int(SocketError::TimedOut.to_errno())
    );
}

#[test]
fn tcp_keepintvl_and_keepcnt_responsive_peer_survives_and_exchanges_data() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let mut now = 0u64;

    let listener = server.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    server
        .bind(listener, SocketAddrV4::new(SERVER_IP, 9101))
        .unwrap();
    server.listen(listener, 4).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9101)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 20);
    let (conn, _peer) = server.accept(listener).unwrap();

    client
        .setsockopt(cli, SocketOption::KeepAlive, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIdle, SocketOptionValue::U32(2))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIntvl, SocketOptionValue::U32(1))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepCnt, SocketOptionValue::U32(3))
        .unwrap();

    wire.borrow_mut().a_to_b.clear();
    let mut seen_probes = 0usize;
    // Advance 12s (more than two 5s timeout windows) pumping both peers every 500ms.
    for _ in 0..24 {
        now += 500_000_000;
        let _ = client.poll(now);
        seen_probes += count_keepalive_probes(&wire);
        let _ = server.poll(now);
        let _ = client.poll(now);
        assert_eq!(
            client.getsockopt(cli, SocketOption::Error).unwrap(),
            SocketOptionValue::Int(0),
            "responsive idle peer must never time out at now={}ms",
            now / 1_000_000
        );
    }
    assert!(
        seen_probes >= 2,
        "expected keepalive probes to fire during idle window (saw {seen_probes})"
    );

    // Exchange payload across the surviving connection.
    assert_eq!(
        client.send(cli, b"still-alive", SendFlags::default()),
        Ok(11)
    );
    pump_pair(&mut client, &mut server, &mut now, 10);
    let mut rx = [0u8; 32];
    let n = server.recv(conn, &mut rx, RecvFlags::default()).unwrap();
    assert_eq!(&rx[..n], b"still-alive");
}

#[test]
fn tcp_keepalive_suspended_while_send_queue_nonempty_and_delayed_reply_survives() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let mut now = 0u64;

    let listener = server.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    server
        .bind(listener, SocketAddrV4::new(SERVER_IP, 9102))
        .unwrap();
    server.listen(listener, 4).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9102)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 20);
    let (conn, _peer) = server.accept(listener).unwrap();

    client
        .setsockopt(cli, SocketOption::KeepAlive, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIdle, SocketOptionValue::U32(6))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIntvl, SocketOptionValue::U32(1))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepCnt, SocketOptionValue::U32(3))
        .unwrap();

    wire.borrow_mut().a_to_b.clear();
    let t0 = now;
    let _ = client.poll(t0);
    for sec in [6u64, 7, 8] {
        let _ = client.poll(t0 + sec * 1_000_000_000);
    }
    assert_eq!(count_keepalive_probes(&wire), 3);

    // Queue 13 bytes at 8.999s (while send_queue > 0, keepalive deadline MUST suspend).
    assert_eq!(
        client.send(cli, b"pending-bytes", SendFlags::default()),
        Ok(13)
    );
    let _ = client.poll(t0 + 9_000_000_000);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error).unwrap(),
        SocketOptionValue::Int(0),
        "must not abort with ETIMEDOUT while send_queue > 0"
    );

    // Delayed peer reply drains data and keeps connection alive.
    now = t0 + 9_100_000_000;
    pump_pair(&mut client, &mut server, &mut now, 10);
    let mut rx = [0u8; 32];
    let n = server.recv(conn, &mut rx, RecvFlags::default()).unwrap();
    assert_eq!(&rx[..n], b"pending-bytes");
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error).unwrap(),
        SocketOptionValue::Int(0)
    );
}

#[test]
fn tcp_keepalive_local_recv_of_buffered_data_does_not_reset_timer() {
    let (mut client, mut server, wire) = make_pair(1500, 1460, |_| {});
    let mut now = 0u64;

    let listener = server.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    server
        .bind(listener, SocketAddrV4::new(SERVER_IP, 9103))
        .unwrap();
    server.listen(listener, 4).unwrap();

    let cli = client.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        client.connect(cli, SocketAddrV4::new(SERVER_IP, 9103)),
        Err(SocketError::InProgress)
    );
    pump_pair(&mut client, &mut server, &mut now, 20);
    let (conn, _peer) = server.accept(listener).unwrap();

    // Buffer "old data" on client BEFORE keepalive probes begin.
    assert_eq!(server.send(conn, b"old data", SendFlags::default()), Ok(8));
    pump_pair(&mut client, &mut server, &mut now, 10);

    client
        .setsockopt(cli, SocketOption::KeepAlive, SocketOptionValue::Bool(true))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIdle, SocketOptionValue::U32(6))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepIntvl, SocketOptionValue::U32(1))
        .unwrap();
    client
        .setsockopt(cli, SocketOption::TcpKeepCnt, SocketOptionValue::U32(3))
        .unwrap();

    wire.borrow_mut().a_to_b.clear();
    let t0 = now;
    let _ = client.poll(t0);
    for sec in [6u64, 7, 8] {
        let _ = client.poll(t0 + sec * 1_000_000_000);
    }
    assert_eq!(count_keepalive_probes(&wire), 3);

    // Reading 1 byte of already-buffered data locally must NOT reset the idle timer.
    let mut one = [0u8; 1];
    assert_eq!(client.recv(cli, &mut one, RecvFlags::default()), Ok(1));
    assert_eq!(&one, b"o");

    // At t=9s client MUST still abort with ETIMEDOUT.
    let _ = client.poll(t0 + 9_000_000_000);
    assert_eq!(
        client.getsockopt(cli, SocketOption::Error).unwrap(),
        SocketOptionValue::Int(SocketError::TimedOut.to_errno())
    );
}
