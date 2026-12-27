//! Focused host regression tests for LX32 runtime build ABI additions.

#![forbid(unsafe_code)]

use frame_mock::{MockConfig, MockFrame};
use hv_abi::UserRegs;
use linux_abi::errno::Errno;
use linux_abi::fd_table::FDTable;
use linux_abi::local_socket::{LocalSocketState, AF_UNIX};
use linux_abi::process::{CloneArgs, CLONE_CLEAR_SIGHAND, CLONE_SIGHAND, CLONE_VFORK, CLONE_VM};
use linux_abi::scheduler::{clock_gettime, Scheduler};
use linux_abi::socket_syscalls::SocketTable;
use linux_abi::task::{Task, TaskId};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, NetTokenTransport, RecvFlags,
    RxFillStatus, SendFlags, SocketReadiness, SocketStack, TransportError, TransportSlotCounts,
    AF_INET, IPPROTO_TCP, SOCK_CLOEXEC, SOCK_STREAM,
};
use virtio_guest::net::VirtioNetHdr;

const SOCK_SEQPACKET: i32 = 5;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;

struct NullTransport;

impl NetTokenTransport for NullTransport {
    type RxToken = ();

    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus::default())
    }

    fn poll_rx_token(&mut self) -> Result<Option<((), VirtioNetHdr, usize)>, TransportError> {
        Ok(None)
    }

    fn read_rx_payload(
        &self,
        _token: &(),
        _offset: usize,
        _dst: &mut [u8],
    ) -> Result<(), TransportError> {
        Ok(())
    }

    fn repost_rx_token(&mut self, _token: ()) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn release_rx_token(&mut self, _token: ()) -> Result<(), TransportError> {
        Ok(())
    }

    fn submit_tx(&mut self, _hdr: &VirtioNetHdr, _payload: &[u8]) -> Result<bool, TransportError> {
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
            rx_free: 0,
            rx_in_flight: 0,
            tx_free: 0,
            tx_in_flight: 0,
        }
    }
}

fn minimal_stack() -> SocketStack<NullTransport> {
    let cfg = L3Config::new([10, 0, 2, 2], 30, [10, 0, 2, 1], 1500, 1400, 0x1234).unwrap();
    let mut dev = NetDevice::try_new(NullTransport, 1500, 1400).unwrap();
    let iface = L3Interface::new(cfg, &mut dev, instant_from_nanos(0)).unwrap();
    SocketStack::from_interface(iface, dev).unwrap()
}

#[test]
fn clone_args_accepts_vfork_and_clear_sighand_and_rejects_conflict() {
    let valid = CloneArgs {
        flags: CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: 17, // SIGCHLD
        stack: 0x7000_0000,
        stack_size: 0x9000,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    assert_eq!(valid.validate(), Ok(()));

    let conflict = CloneArgs {
        flags: CLONE_VM | CLONE_SIGHAND | CLONE_CLEAR_SIGHAND,
        ..valid
    };
    assert_eq!(conflict.validate(), Err(Errno::EINVAL));
}

#[test]
fn unix_seqpacket_socketpair_delivers_data_and_eof_on_peer_close() {
    let mut ls = LocalSocketState::new();
    let (a, b) = ls.create_unix_pair(SOCK_SEQPACKET).unwrap();

    let sent = ls
        .sendto(b, b"errcode1", SendFlags::default(), None)
        .unwrap();
    assert_eq!(sent, 8);
    let mut buf = [0u8; 16];
    let (got, _) = ls.recvfrom(a, &mut buf, RecvFlags::default()).unwrap();
    assert_eq!(&buf[..got], b"errcode1");

    // Closing peer must mark readable + HUP and return 0 (EOF).
    assert_eq!(ls.close(b), Some(a));
    let readiness = ls.poll_readiness(a).unwrap();
    assert!(readiness.contains(SocketReadiness::READABLE));
    assert!(readiness.contains(SocketReadiness::HUP));
    let (eof, _) = ls.recvfrom(a, &mut buf, RecvFlags::default()).unwrap();
    assert_eq!(eof, 0);
}

#[test]
fn tcp_keepintvl_and_keepcnt_sockopts_validate_and_round_trip() {
    let mut fds = FDTable::new(16);
    let mut table = SocketTable::new(minimal_stack());
    let fd = table
        .sys_socket(&mut fds, AF_INET, SOCK_STREAM, IPPROTO_TCP)
        .unwrap();

    assert_eq!(
        table.sys_setsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPINTVL, &1i32.to_ne_bytes()),
        Ok(())
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPCNT, &10i32.to_ne_bytes()),
        Ok(())
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPINTVL, &0i32.to_ne_bytes()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPCNT, &128i32.to_ne_bytes()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPINTVL, &[1, 2]),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPINTVL)
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd, IPPROTO_TCP, TCP_KEEPCNT)
            .unwrap()
            .len(),
        4
    );

    // Also confirm SOCK_SEQPACKET|SOCK_CLOEXEC is accepted via sys_socketpair.
    let (s0, s1) = table
        .sys_socketpair(&mut fds, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)
        .unwrap();
    assert!(s0 >= 0 && s1 >= 0 && s0 != s1);
}

#[test]
fn clock_gettime_supports_coarse_and_boottime_clocks() {
    let mut frame = MockFrame::new(MockConfig::default());
    frame.advance_ns(12_345_678_901);
    assert_eq!(
        clock_gettime(&frame, 5).unwrap().tv_sec as u64,
        frame_api::VerifiedFrame::wall_clock_ns(&frame) / 1_000_000_000
    );
    assert_eq!(clock_gettime(&frame, 6).unwrap().tv_sec, 12);
    assert_eq!(clock_gettime(&frame, 7).unwrap().tv_sec, 12);
}

#[test]
fn scheduler_reports_current_quantum_expiration() {
    let mut frame = MockFrame::new(MockConfig::default());
    let mut sched = Scheduler::new(2_000_000);
    let t1_id = TaskId::new(1).unwrap();
    let t2_id = TaskId::new(2).unwrap();
    let t1 = Task::new(t1_id, t1_id, 1, UserRegs::default()).unwrap();
    let t2 = Task::new(t2_id, t2_id, 1, UserRegs::default()).unwrap();
    sched.spawn(t1).unwrap();
    sched.spawn(t2).unwrap();

    assert_eq!(sched.pick_next(&mut frame), Some(t1_id));
    assert!(!sched.current_quantum_expired(0));
    assert!(!sched.current_quantum_expired(1_999_999));
    assert!(sched.current_quantum_expired(2_000_000));
}
