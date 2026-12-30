//! Focused host regression tests for LX32 runtime build ABI additions and Astra review fixes.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use frame_api::{EventMask, FrameError, VerifiedFrame, VmSpaceOps};
use frame_mock::{MockConfig, MockDmaRegion, MockFrame, MockUserSpace};
use hv_abi::{
    BootInfo, MmuOp, MmuProgress, ProtFlags, SnapAck, UserExitInfo, UserExitReason, UserRegs,
    INIT_CMDLINE_MAX, PAGE_SIZE,
};
use linux_abi::agent_kernel::{AgentKernel, AgentKernelConfig};
use linux_abi::errno::Errno;
use linux_abi::fd_table::FDTable;
use linux_abi::file_locks::{
    flock_from_conflict, FileLockEntry, FileLockTable, FlockArg, LockOwner,
};
use linux_abi::local_socket::{LocalSocketState, AF_UNIX};
use linux_abi::process::{CloneArgs, CLONE_CLEAR_SIGHAND, CLONE_SIGHAND, CLONE_VFORK, CLONE_VM};
use linux_abi::scheduler::{clock_gettime, Scheduler};
use linux_abi::socket_syscalls::SocketTable;
use linux_abi::syscall::{
    SYS_CHMOD, SYS_CHOWN, SYS_CLOSE, SYS_EXECVE, SYS_EXIT, SYS_EXIT_GROUP, SYS_FCNTL, SYS_FLOCK,
    SYS_LSEEK, SYS_MMAP, SYS_NEWFSTATAT, SYS_OPENAT, SYS_READ, SYS_SCHED_YIELD, SYS_UTIMENSAT,
    SYS_VFORK, SYS_WAIT4, SYS_WRITE,
};
use linux_abi::task::{Task, TaskId};
use linux_abi::{EntropyError, EntropyMode, EntropySource};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, NetTokenTransport, RecvFlags,
    RxFillStatus, SendFlags, SocketReadiness, SocketStack, TransportError, TransportSlotCounts,
    AF_INET, IPPROTO_TCP, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_STREAM,
};
use snapfs_core::{
    BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, ObjHandle, PoolLayout, SnapFs,
};
use virtio_guest::net::VirtioNetHdr;

const SOCK_SEQPACKET: i32 = 5;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;
const AT_FDCWD: u64 = (-100i64) as u64;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;
const SCRATCH_VA: u64 = 0x0080_0000;
const MAP_PRIV_ANON_FIXED: u64 = 0x32;
const TOTAL_BLOCKS: u64 = 256;

struct NullTransport;

impl NetTokenTransport for NullTransport {
    type RxToken = ();
    fn fill_rx(&mut self) -> Result<RxFillStatus, TransportError> {
        Ok(RxFillStatus::default())
    }
    fn poll_rx_token(&mut self) -> Result<Option<((), VirtioNetHdr, usize)>, TransportError> {
        Ok(None)
    }
    fn read_rx_payload(&self, _: &(), _: usize, _: &mut [u8]) -> Result<(), TransportError> {
        Ok(())
    }
    fn repost_rx_token(&mut self, _: ()) -> Result<bool, TransportError> {
        Ok(false)
    }
    fn release_rx_token(&mut self, _: ()) -> Result<(), TransportError> {
        Ok(())
    }
    fn submit_tx(&mut self, _: &VirtioNetHdr, _: &[u8]) -> Result<bool, TransportError> {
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

type RunCb = Box<dyn FnMut(u16, &mut UserRegs, &mut MockUserSpace) -> UserExitInfo>;

struct ScriptedUserSpace {
    inner: MockUserSpace,
    cb: RunCb,
    clock_ns: Arc<AtomicU64>,
}

impl VmSpaceOps for ScriptedUserSpace {
    fn untyped_ram_range(&self) -> (u64, u64) {
        self.inner.untyped_ram_range()
    }
    fn map_untyped(
        &mut self,
        a: u16,
        v: u64,
        g: u64,
        p: ProtFlags,
    ) -> Result<MmuProgress, FrameError> {
        self.inner.map_untyped(a, v, g, p)
    }
    fn map_batch(&mut self, a: u16, ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
        self.inner.map_batch(a, ops)
    }
    fn unmap(&mut self, a: u16, v: u64, l: u64) -> Result<MmuProgress, FrameError> {
        self.inner.unmap(a, v, l)
    }
    fn run_user(&mut self, a: u16, regs: &mut UserRegs) -> Result<UserExitInfo, FrameError> {
        self.clock_ns.fetch_add(100_000, Ordering::SeqCst);
        Ok((self.cb)(a, regs, &mut self.inner))
    }
    fn copy_from_user(&self, a: u16, v: u64, d: &mut [u8]) -> Result<(), FrameError> {
        self.inner.copy_from_user(a, v, d)
    }
    fn copy_to_user(&mut self, a: u16, v: u64, s: &[u8]) -> Result<(), FrameError> {
        self.inner.copy_to_user(a, v, s)
    }
    fn protect(&mut self, a: u16, v: u64, l: u64, p: ProtFlags) -> Result<MmuProgress, FrameError> {
        self.inner.protect(a, v, l, p)
    }
    fn read_untyped(&self, gpa: u64, dst: &mut [u8]) -> Result<(), FrameError> {
        self.inner.read_untyped(gpa, dst)
    }
    fn write_untyped(&mut self, gpa: u64, src: &[u8]) -> Result<(), FrameError> {
        self.inner.write_untyped(gpa, src)
    }
    fn zero_untyped_page(&mut self, gpa: u64) -> Result<(), FrameError> {
        self.inner.zero_untyped_page(gpa)
    }
    fn copy_untyped_page(&mut self, src_gpa: u64, dst_gpa: u64) -> Result<(), FrameError> {
        self.inner.copy_untyped_page(src_gpa, dst_gpa)
    }
}

struct TestFrame {
    us: ScriptedUserSpace,
    dma: MockDmaRegion,
    boot_info: BootInfo,
    wall_base_ns: u64,
    step: usize,
}

impl VerifiedFrame for TestFrame {
    type UserSpace = ScriptedUserSpace;
    type DmaRegion = MockDmaRegion;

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
        EventMask::EMPTY
    }
    fn set_events_masked(&mut self, _masked: bool) {}
    fn dma_notify(&mut self, _dev_queue_mask: u32) {}
    fn arm_timer(&mut self, _deadline_ns: u64) {}
    fn monotonic_ns(&self) -> u64 {
        (self.step as u64) * 5_000_000 + self.us.clock_ns.load(Ordering::SeqCst)
    }
    fn wall_clock_ns(&self) -> u64 {
        self.wall_base_ns + self.monotonic_ns()
    }
    fn halt_until_event(&mut self) {
        self.step += 1;
    }
    fn ack_snapshot_commit(&mut self, _ack: &SnapAck) -> Result<(), FrameError> {
        Ok(())
    }
}

#[derive(Clone)]
struct SharedBlk(Rc<RefCell<Vec<u8>>>);

impl BlockIo for SharedBlk {
    fn num_blocks(&self) -> u64 {
        (self.0.borrow().len() / snapfs_core::BLOCK_SIZE) as u64
    }
    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        let off = (start.get() as usize) * snapfs_core::BLOCK_SIZE;
        buf.copy_from_slice(&self.0.borrow()[off..off + buf.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        let off = (start.get() as usize) * snapfs_core::BLOCK_SIZE;
        self.0.borrow_mut()[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockIoError> {
        Ok(())
    }
}

struct TestEntropy(u8);

impl EntropySource for TestEntropy {
    fn fill_bytes(&mut self, dst: &mut [u8], _mode: EntropyMode) -> Result<(), EntropyError> {
        for b in dst.iter_mut() {
            self.0 = self.0.wrapping_add(13);
            *b = self.0;
        }
        Ok(())
    }
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        self.0 = seed[0];
        Ok(())
    }
}

fn syscall_exit(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, regs: &mut UserRegs) -> UserExitInfo {
    regs.rax = nr;
    regs.rdi = a0;
    regs.rsi = a1;
    regs.rdx = a2;
    regs.r10 = a3;
    regs.r8 = 0;
    regs.r9 = 0;
    regs.rip += 2;
    UserExitInfo {
        reason: UserExitReason::Syscall as u32,
        fault_addr: 0,
        error_code: 0,
        vector: 0,
    }
}

fn make_elf64() -> Vec<u8> {
    let base = 0x0040_0000u64;
    let code = [0x0f, 0x05, 0xeb, 0xfe];
    let off = 0x1000usize;
    let mut out = vec![0u8; off + code.len()];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&(base + off as u64).to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = &mut out[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    ph[4..8].copy_from_slice(&5u32.to_le_bytes());
    ph[8..16].copy_from_slice(&(off as u64).to_le_bytes());
    ph[16..24].copy_from_slice(&(base + off as u64).to_le_bytes());
    ph[24..32].copy_from_slice(&(base + off as u64).to_le_bytes());
    ph[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[48..56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
    out[off..].copy_from_slice(&code);
    out
}

fn build_fs(files: &[(&str, &[u8])]) -> SharedBlk {
    let blk = SharedBlk(Rc::new(RefCell::new(vec![
        0u8;
        (TOTAL_BLOCKS as usize)
            * snapfs_core::BLOCK_SIZE
    ])));
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 0, false).unwrap();
    let root = fs.root();
    let dir_attr = CreateAttrs::new(0o040_755, 0, 0, 0);
    let file_attr = CreateAttrs::new(0o100_755, 0, 0, 0);
    for &(path, bytes) in files {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let mut cur = root;
        for &d in &parts[..parts.len() - 1] {
            cur = match fs.lookup_at(cur, d.as_bytes()) {
                Ok(e) => e.handle,
                Err(_) => fs.mkdir(cur, d.as_bytes(), dir_attr).unwrap(),
            };
        }
        let h = fs
            .create(cur, parts[parts.len() - 1].as_bytes(), file_attr)
            .unwrap();
        if !bytes.is_empty() {
            fs.write(h, 0, bytes, 0).unwrap();
        }
    }
    fs.sync(0).unwrap();
    blk
}

fn run_kernel(files: &[(&str, &[u8])], wall_base_ns: u64, cb: RunCb) -> i32 {
    let elf = make_elf64();
    let mut all: Vec<(&str, &[u8])> = vec![("/init", &elf)];
    all.extend_from_slice(files);
    let blk = build_fs(&all);
    let mock = MockFrame::new(MockConfig {
        partition_id: 1,
        kernel_typed_len: 16 * 1024 * 1024,
        user_untyped_len: 16 * 1024 * 1024,
        ..MockConfig::default()
    });
    let mut bi = *mock.boot_info();
    bi.blk_capacity_sectors = TOTAL_BLOCKS * 8;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    let cmd = b"/init\0";
    bi.init_cmdline_len = cmd.len() as u32;
    bi.init_cmdline[..cmd.len()].copy_from_slice(cmd);
    let (base, len) = mock.user_space().untyped_ram_range();
    let frame = TestFrame {
        us: ScriptedUserSpace {
            inner: MockUserSpace::new(base, len as usize, 2048),
            cb,
            clock_ns: Arc::new(AtomicU64::new(1_000_000)),
        },
        dma: mock.dma_region().clone(),
        boot_info: bi,
        wall_base_ns,
        step: 0,
    };
    let mut kernel = AgentKernel::boot(
        frame,
        blk,
        AgentKernelConfig {
            log_blocks: 8,
            max_steps: Some(2000),
            ..AgentKernelConfig::default()
        },
        TestEntropy(0x5e),
    )
    .unwrap();
    kernel.run().unwrap()
}

#[test]
fn clone_args_accepts_vfork_and_clear_sighand_and_rejects_conflict() {
    let valid = CloneArgs {
        flags: CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: 17,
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
fn unix_seqpacket_preserves_record_boundaries_truncates_and_signals_eof() {
    let mut ls = LocalSocketState::new();
    let (a, b) = ls.create_unix_pair(SOCK_SEQPACKET).unwrap();

    assert_eq!(ls.sendto(b, b"abc", SendFlags::default(), None).unwrap(), 3);
    assert_eq!(ls.sendto(b, b"def", SendFlags::default(), None).unwrap(), 3);

    // Short first read truncates and discards remainder ("c").
    let mut short = [0u8; 2];
    let (n1, _) = ls.recvfrom(a, &mut short, RecvFlags::default()).unwrap();
    assert_eq!((n1, &short[..n1]), (2, &b"ab"[..]));

    // Second read returns exact next record ("def").
    let mut buf = [0u8; 16];
    let (n2, _) = ls.recvfrom(a, &mut buf, RecvFlags::default()).unwrap();
    assert_eq!((n2, &buf[..n2]), (3, &b"def"[..]));

    // Closing peer must wake reader with READABLE|RDHUP|HUP and return 0 (EOF).
    assert_eq!(ls.close(b), Some(a));
    let readiness = ls.poll_readiness(a).unwrap();
    assert!(readiness.contains(SocketReadiness::READABLE));
    assert!(readiness.contains(SocketReadiness::RDHUP));
    assert!(readiness.contains(SocketReadiness::HUP));
    let (eof, _) = ls.recvfrom(a, &mut buf, RecvFlags::default()).unwrap();
    assert_eq!(eof, 0);
}

#[test]
fn tcp_keepintvl_and_keepcnt_persist_per_socket_and_reject_non_tcp() {
    let mut fds = FDTable::new(16);
    let mut table = SocketTable::new(minimal_stack());
    let fd_a = table
        .sys_socket(&mut fds, AF_INET, SOCK_STREAM, IPPROTO_TCP)
        .unwrap();
    let fd_b = table
        .sys_socket(&mut fds, AF_INET, SOCK_STREAM, IPPROTO_TCP)
        .unwrap();
    let fd_udp = table.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
    let (u0, _u1) = table
        .sys_socketpair(&mut fds, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)
        .unwrap();

    assert_eq!(
        table.sys_setsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPINTVL, &1i32.to_ne_bytes()),
        Ok(())
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPCNT, &10i32.to_ne_bytes()),
        Ok(())
    );
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPINTVL)
            .unwrap(),
        1i32.to_ne_bytes()
    );
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPCNT)
            .unwrap(),
        10i32.to_ne_bytes()
    );
    // Socket B keeps Linux defaults.
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd_b, IPPROTO_TCP, TCP_KEEPINTVL)
            .unwrap(),
        75i32.to_ne_bytes()
    );
    assert_eq!(
        table
            .sys_getsockopt(&fds, fd_b, IPPROTO_TCP, TCP_KEEPCNT)
            .unwrap(),
        9i32.to_ne_bytes()
    );
    // Out-of-range / short values rejected.
    assert_eq!(
        table.sys_setsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPINTVL, &0i32.to_ne_bytes()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPCNT, &128i32.to_ne_bytes()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        table.sys_setsockopt(&fds, fd_a, IPPROTO_TCP, TCP_KEEPINTVL, &[1, 2]),
        Err(Errno::EINVAL)
    );
    // Non-TCP sockets rejected with ENOPROTOOPT.
    assert_eq!(
        table.sys_setsockopt(
            &fds,
            fd_udp,
            IPPROTO_TCP,
            TCP_KEEPINTVL,
            &5i32.to_ne_bytes()
        ),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        table.sys_setsockopt(&fds, u0, IPPROTO_TCP, TCP_KEEPCNT, &5i32.to_ne_bytes()),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        table.sys_getsockopt(&fds, fd_udp, IPPROTO_TCP, TCP_KEEPINTVL),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        table.sys_getsockopt(&fds, u0, IPPROTO_TCP, TCP_KEEPCNT),
        Err(Errno::ENOPROTOOPT)
    );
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

#[test]
fn file_lock_table_conflicts_reports_holder_and_wakes_on_release() {
    let mut table = FileLockTable::new();
    let h: ObjHandle = ObjHandle::new(snapfs_core::ObjectId(7), 1);
    let p1 = LockOwner::Pid(TaskId::new(10).unwrap());
    let p2 = LockOwner::Pid(TaskId::new(20).unwrap());
    let ofd1_id = table.alloc_ofd_id();
    let ofd1 = LockOwner::Ofd(ofd1_id);
    let ofd2 = LockOwner::Ofd(table.alloc_ofd_id());
    let wtid = TaskId::new(20).unwrap();

    let l1 = FileLockEntry {
        owner: p1,
        exclusive: true,
        start: 100,
        end: 199,
        is_flock: false,
    };
    assert_eq!(table.try_set_lock(h, l1), Ok(vec![]));
    let probe = FileLockEntry {
        owner: p2,
        exclusive: false,
        start: 150,
        end: 250,
        is_flock: false,
    };
    let conflict = table.get_conflict(h, &probe).unwrap();
    let reported = flock_from_conflict(conflict);
    assert_eq!(
        (
            reported.l_type,
            reported.l_start,
            reported.l_len,
            reported.l_pid
        ),
        (1, 100, 100, 10)
    );

    let l_ofd = FileLockEntry {
        owner: ofd1,
        exclusive: true,
        start: 0,
        end: 9,
        is_flock: false,
    };
    assert_eq!(table.try_set_lock(h, l_ofd), Ok(vec![]));
    let linux_abi::file_locks::SetLockError::Conflict(ofd_conflict) = table
        .try_set_lock(
            h,
            FileLockEntry {
                owner: ofd2,
                ..l_ofd
            },
        )
        .unwrap_err()
    else {
        panic!("expected SetLockError::Conflict");
    };
    assert_eq!(flock_from_conflict(ofd_conflict).l_pid, -1);

    let fl1 = FileLockEntry {
        owner: ofd1,
        exclusive: true,
        start: 0,
        end: u64::MAX,
        is_flock: true,
    };
    assert_eq!(table.try_set_lock(h, fl1), Ok(vec![]));
    assert!(table
        .try_set_lock(h, FileLockEntry { owner: ofd2, ..fl1 },)
        .is_err());
    table.add_waiter(wtid, h).unwrap();
    assert_eq!(table.release_ofd(h, ofd1_id), vec![wtid]);
    assert!(table
        .try_set_lock(h, FileLockEntry { owner: ofd2, ..fl1 },)
        .is_ok());
}

#[test]
fn agent_kernel_flock_conflict_dup_close_wake_and_fcntl_getlk() {
    let step = Arc::new(AtomicUsize::new(0));
    let fd1 = Arc::new(AtomicUsize::new(0));
    let fd2 = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let f1 = fd1.clone();
    let f2 = fd2.clone();

    let code = run_kernel(
        &[("/lk", b"hello")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/lk\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        O_RDWR | O_CREAT,
                        0o644,
                        regs,
                    )
                }
                2 => {
                    f1.store(regs.rax as usize, Ordering::SeqCst);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                3 => {
                    f2.store(regs.rax as usize, Ordering::SeqCst);
                    syscall_exit(
                        SYS_FLOCK,
                        f1.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FLOCK,
                        f2.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, Errno::EAGAIN.to_linux_ret());
                    syscall_exit(
                        SYS_FLOCK,
                        f2.load(Ordering::SeqCst) as u64,
                        LOCK_SH | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(regs.rax, Errno::EAGAIN.to_linux_ret());
                    syscall_exit(
                        SYS_FLOCK,
                        f1.load(Ordering::SeqCst) as u64,
                        LOCK_UN,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FLOCK,
                        f2.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    let fl = FlockArg {
                        l_type: 1,
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &fl.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_FCNTL,
                        f2.load(Ordering::SeqCst) as u64,
                        37,
                        SCRATCH_VA + 64,
                        0,
                        regs,
                    )
                }
                9 => {
                    assert_eq!(regs.rax, 0);
                    let probe = FlockArg {
                        l_type: 1,
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &probe.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_FCNTL,
                        f1.load(Ordering::SeqCst) as u64,
                        36,
                        SCRATCH_VA + 128,
                        0,
                        regs,
                    )
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    let mut raw = [0u8; FlockArg::SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 128, &mut raw)
                        .unwrap();
                    let out = FlockArg::from_le_bytes(&raw).unwrap();
                    assert_eq!(
                        (out.l_type, out.l_start, out.l_len, out.l_pid),
                        (1, 0, 4, -1)
                    );
                    syscall_exit(SYS_CLOSE, f2.load(Ordering::SeqCst) as u64, 0, 0, 0, regs)
                }
                11 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FLOCK,
                        f1.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                12 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}

#[test]
fn agent_kernel_vfork_blocks_parent_until_child_exits_or_execs() {
    let step = Arc::new(AtomicUsize::new(0));
    let child_done = Arc::new(AtomicBool::new(false));
    let child_step = Arc::new(AtomicUsize::new(0));
    let parent_resumed_after_child = Arc::new(AtomicBool::new(false));
    let s = step.clone();
    let cd = child_done.clone();
    let cs = child_step.clone();
    let pr = parent_resumed_after_child.clone();

    let code = run_kernel(
        &[],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            // While parent is blocked in VforkWait, every callback belongs to the child.
            if cs.load(Ordering::SeqCst) > 0 && !cd.load(Ordering::SeqCst) {
                let ck = cs.fetch_add(1, Ordering::SeqCst);
                return match ck {
                    1 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs),
                    2 => {
                        mem.copy_to_user(asid, SCRATCH_VA, b"/nope\0").unwrap();
                        syscall_exit(
                            SYS_EXECVE,
                            SCRATCH_VA,
                            SCRATCH_VA + 64,
                            SCRATCH_VA + 64,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                        cd.store(true, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT, 7, 0, 0, 0, regs)
                    }
                };
            }
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &[0u8; 8]).unwrap();
                    syscall_exit(SYS_VFORK, 0, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, 0);
                    cs.store(1, Ordering::SeqCst);
                    syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs)
                }
                3 => {
                    assert!(
                        cd.load(Ordering::SeqCst),
                        "vfork parent resumed before child exited"
                    );
                    pr.store(true, Ordering::SeqCst);
                    let child_pid = regs.rax;
                    assert!(child_pid >= 2);
                    syscall_exit(SYS_WAIT4, child_pid, SCRATCH_VA + 128, 0, 0, regs)
                }
                4 => {
                    let mut ws = [0u8; 4];
                    mem.copy_from_user(asid, SCRATCH_VA + 128, &mut ws).unwrap();
                    assert_eq!((i32::from_le_bytes(ws) >> 8) & 0xFF, 7);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
    assert!(parent_resumed_after_child.load(Ordering::SeqCst));
}

#[test]
fn agent_kernel_utimensat_and_chmod_chown_use_wall_clock_ns() {
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();

    let code = run_kernel(
        &[("/ts", b"x")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/ts\0").unwrap();
                    syscall_exit(SYS_UTIMENSAT, AT_FDCWD, SCRATCH_VA, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 128,
                        0,
                        regs,
                    )
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    let mut st = [0u8; 144];
                    mem.copy_from_user(asid, SCRATCH_VA + 128, &mut st).unwrap();
                    let atime_sec = i64::from_le_bytes(st[72..80].try_into().unwrap()) as u64;
                    let mtime_sec = i64::from_le_bytes(st[88..96].try_into().unwrap()) as u64;
                    assert!(atime_sec >= 1_700_000_000, "atime_sec={atime_sec}");
                    assert!(mtime_sec >= 1_700_000_000, "mtime_sec={mtime_sec}");
                    let mut ts = [0u8; 32];
                    ts[0..8].copy_from_slice(&123i64.to_le_bytes());
                    ts[24..32].copy_from_slice(&UTIME_OMIT.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &ts).unwrap();
                    syscall_exit(
                        SYS_UTIMENSAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 64,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 128,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    let mut st = [0u8; 144];
                    mem.copy_from_user(asid, SCRATCH_VA + 128, &mut st).unwrap();
                    assert_eq!(i64::from_le_bytes(st[72..80].try_into().unwrap()), 123);
                    assert!(i64::from_le_bytes(st[88..96].try_into().unwrap()) >= 1_700_000_000);
                    let mut ts = [0u8; 32];
                    ts[8..16].copy_from_slice(&UTIME_NOW.to_le_bytes());
                    ts[24..32].copy_from_slice(&UTIME_OMIT.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &ts).unwrap();
                    syscall_exit(
                        SYS_UTIMENSAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 64,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_CHMOD, SCRATCH_VA, 0o600, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_CHOWN, SCRATCH_VA, 1000, 1000, 0, regs)
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 128,
                        0,
                        regs,
                    )
                }
                9 => {
                    assert_eq!(regs.rax, 0);
                    let mut st = [0u8; 144];
                    mem.copy_from_user(asid, SCRATCH_VA + 128, &mut st).unwrap();
                    assert!(i64::from_le_bytes(st[72..80].try_into().unwrap()) >= 1_700_000_000);
                    assert!(i64::from_le_bytes(st[104..112].try_into().unwrap()) >= 1_700_000_000);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}

#[test]
fn agent_kernel_short_write_and_short_read_on_second_chunk_fault() {
    let step = Arc::new(AtomicUsize::new(0));
    let fd_slot = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let fds = fd_slot.clone();
    let len_68k = 68 * 1024u64;
    let buf_va = SCRATCH_VA + 0x10_0000;

    let code = run_kernel(
        &[("/big", b"")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => syscall_exit(SYS_MMAP, buf_va, 64 * 1024, 3, MAP_PRIV_ANON_FIXED, regs),
                2 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/big\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                3 => {
                    let fd = regs.rax;
                    fds.store(fd as usize, Ordering::SeqCst);
                    syscall_exit(SYS_WRITE, fd, buf_va + 64 * 1024, 4096, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                    syscall_exit(
                        SYS_WRITE,
                        fds.load(Ordering::SeqCst) as u64,
                        buf_va,
                        len_68k,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, 64 * 1024);
                    syscall_exit(SYS_LSEEK, fds.load(Ordering::SeqCst) as u64, 0, 1, 0, regs)
                }
                6 => {
                    assert_eq!(regs.rax, 64 * 1024);
                    syscall_exit(SYS_LSEEK, fds.load(Ordering::SeqCst) as u64, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_READ,
                        fds.load(Ordering::SeqCst) as u64,
                        buf_va,
                        len_68k,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 64 * 1024);
                    syscall_exit(SYS_LSEEK, fds.load(Ordering::SeqCst) as u64, 0, 1, 0, regs)
                }
                9 => {
                    assert_eq!(regs.rax, 64 * 1024);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}

#[test]
fn file_lock_table_refcounts_ofd_across_fork() {
    let mut table = FileLockTable::new();
    let h = ObjHandle::new(snapfs_core::ObjectId(42), 1);
    let ofd1_id = table.alloc_ofd_id();
    let ofd2_id = table.alloc_ofd_id();
    let ofd1 = LockOwner::Ofd(ofd1_id);
    let ofd2 = LockOwner::Ofd(ofd2_id);
    let waiter = TaskId::new(9).unwrap();

    // Parent locks before fork; child inherits and retains refcount -> refcount = 2.
    let ex = FileLockEntry {
        owner: ofd1,
        exclusive: true,
        start: 0,
        end: u64::MAX,
        is_flock: true,
    };
    assert_eq!(table.try_set_lock(h, ex), Ok(vec![]));
    table.retain_ofd(ofd1_id);
    table.add_waiter(waiter, h).unwrap();

    // Child exiting drops refcount 2 -> 1; lock MUST still be held and waiter NOT woken.
    assert!(table.release_ofd(h, ofd1_id).is_empty());
    assert!(table
        .try_set_lock(h, FileLockEntry { owner: ofd2, ..ex })
        .is_err());

    // Parent exiting drops refcount 1 -> 0; lock releases and waiter wakes.
    assert_eq!(table.release_ofd(h, ofd1_id), vec![waiter]);
    assert!(table
        .try_set_lock(h, FileLockEntry { owner: ofd2, ..ex })
        .is_ok());
}

#[test]
fn agent_kernel_fork_preserves_flock_and_dup2_releases_posix_lock() {
    use linux_abi::syscall::{SYS_DUP2, SYS_FORK};
    let step = Arc::new(AtomicUsize::new(0));
    let child_done = Arc::new(AtomicBool::new(false));
    let fd1 = Arc::new(AtomicUsize::new(0));
    let fd2 = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let cd = child_done.clone();
    let f1 = fd1.clone();
    let f2 = fd2.clone();

    let code = run_kernel(
        &[("/f", b"data")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                // Forked child closes inherited fd1 and exits immediately.
                if !cd.swap(true, Ordering::SeqCst) {
                    return syscall_exit(
                        SYS_CLOSE,
                        f1.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        regs,
                    );
                }
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs);
            }
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/f\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                2 => {
                    f1.store(regs.rax as usize, Ordering::SeqCst);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                3 => {
                    f2.store(regs.rax as usize, Ordering::SeqCst);
                    // Acquire flock on fd1 BEFORE fork.
                    syscall_exit(
                        SYS_FLOCK,
                        f1.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, regs)
                }
                5 => {
                    let child = regs.rax;
                    assert!(child >= 2);
                    syscall_exit(SYS_WAIT4, child, SCRATCH_VA + 128, 0, 0, regs)
                }
                6 => {
                    // After child exited, parent MUST still hold flock on fd1 (fd2 gets EAGAIN).
                    syscall_exit(
                        SYS_FLOCK,
                        f2.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, Errno::EAGAIN.to_linux_ret());
                    // Set POSIX F_SETLK write lock on fd1.
                    let fl = FlockArg {
                        l_type: 1,
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &fl.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_FCNTL,
                        f1.load(Ordering::SeqCst) as u64,
                        6,
                        SCRATCH_VA + 64,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    // dup2(fd1, fd1) MUST be a no-op preserving the POSIX lock.
                    let fd = f1.load(Ordering::SeqCst) as u64;
                    syscall_exit(SYS_DUP2, fd, fd, 0, 0, regs)
                }
                9 => {
                    assert_eq!(regs.rax, f1.load(Ordering::SeqCst) as u64);
                    // F_OFD_GETLK on fd2 must still see conflict from PID 1's POSIX lock.
                    let probe = FlockArg {
                        l_type: 1,
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 160, &probe.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_FCNTL,
                        f2.load(Ordering::SeqCst) as u64,
                        36,
                        SCRATCH_VA + 160,
                        0,
                        regs,
                    )
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    let mut raw = [0u8; FlockArg::SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 160, &mut raw)
                        .unwrap();
                    assert_eq!(FlockArg::from_le_bytes(&raw).unwrap().l_type, 1);
                    // dup2(1, fd1) replaces fd1 and MUST drop PID 1's POSIX lock!
                    syscall_exit(SYS_DUP2, 1, f1.load(Ordering::SeqCst) as u64, 0, 0, regs)
                }
                11 => {
                    assert_eq!(regs.rax, f1.load(Ordering::SeqCst) as u64);
                    let probe = FlockArg {
                        l_type: 1,
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 160, &probe.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_FCNTL,
                        f2.load(Ordering::SeqCst) as u64,
                        36,
                        SCRATCH_VA + 160,
                        0,
                        regs,
                    )
                }
                12 => {
                    assert_eq!(regs.rax, 0);
                    let mut raw = [0u8; FlockArg::SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 160, &mut raw)
                        .unwrap();
                    assert_eq!(FlockArg::from_le_bytes(&raw).unwrap().l_type, 2); // F_UNLCK
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}

#[test]
fn agent_kernel_eof_read_checks_access_and_pwrite64_preserves_partial_at_max_size() {
    use linux_abi::syscall::{SYS_PREAD64, SYS_PWRITE64};
    const O_WRONLY: u64 = 1;
    let step = Arc::new(AtomicUsize::new(0));
    let fd_wo = Arc::new(AtomicUsize::new(0));
    let fd_rw = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let fwo = fd_wo.clone();
    let frw = fd_rw.clone();
    let buf_va = SCRATCH_VA + 0x10_0000;
    let max_off = snapfs_core::MAX_FILE_SIZE - 65_536;

    let code = run_kernel(
        &[("/e", b"")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => syscall_exit(SYS_MMAP, buf_va, 68 * 1024, 3, MAP_PRIV_ANON_FIXED, regs),
                2 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/e\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_WRONLY, 0, regs)
                }
                3 => {
                    let fd = regs.rax;
                    fwo.store(fd as usize, Ordering::SeqCst);
                    // EOF read on O_WRONLY must return EBADF, not 0.
                    syscall_exit(SYS_READ, fd, buf_va, 16, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, Errno::EBADF.to_linux_ret());
                    syscall_exit(
                        SYS_PREAD64,
                        fwo.load(Ordering::SeqCst) as u64,
                        buf_va,
                        16,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, Errno::EBADF.to_linux_ret());
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                6 => {
                    let fd = regs.rax;
                    frw.store(fd as usize, Ordering::SeqCst);
                    // EOF read on readable empty file returns 0.
                    syscall_exit(SYS_READ, fd, buf_va, 16, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    // 68 KiB pwrite64 at MAX_FILE_SIZE - 65536 commits 65536 instead of hiding behind EINVAL.
                    syscall_exit(
                        SYS_PWRITE64,
                        frw.load(Ordering::SeqCst) as u64,
                        buf_va,
                        68 * 1024,
                        max_off,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 65_536);
                    // First-chunk write past MAX_FILE_SIZE fails cleanly.
                    syscall_exit(
                        SYS_PWRITE64,
                        frw.load(Ordering::SeqCst) as u64,
                        buf_va,
                        64,
                        snapfs_core::MAX_FILE_SIZE,
                        regs,
                    )
                }
                9 => {
                    assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}

#[test]
fn unix_seqpacket_so_type_and_msg_trunc_via_socket_table() {
    use linux_abi::socket_syscalls::{SocketOpOutcome, MSG_TRUNC, SOL_SOCKET, SO_TYPE};
    let mut fds = FDTable::new(16);
    let mut table = SocketTable::new(minimal_stack());
    let (s0, s1) = table
        .sys_socketpair(&mut fds, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)
        .unwrap();

    // SO_TYPE must report SOCK_SEQPACKET (5), not SOCK_DGRAM (2).
    assert_eq!(
        table.sys_getsockopt(&fds, s0, SOL_SOCKET, SO_TYPE).unwrap(),
        5i32.to_ne_bytes()
    );

    // Send two 6-byte records and read into a 2-byte buffer without and with input MSG_TRUNC.
    assert!(matches!(
        table
            .sys_sendto_for_task(&fds, s1, b"abcdef", 0, None, None)
            .unwrap(),
        SocketOpOutcome::Ready(6)
    ));
    assert!(matches!(
        table
            .sys_sendto_for_task(&fds, s1, b"123456", 0, None, None)
            .unwrap(),
        SocketOpOutcome::Ready(6)
    ));

    let mut small = [0u8; 2];
    let SocketOpOutcome::Ready(r1) = table
        .sys_recvfrom_detailed_for_task(&fds, s0, &mut small, 0, None)
        .unwrap()
    else {
        panic!("expected Ready");
    };
    assert_eq!((r1.ret_len, r1.copy_len, r1.truncated), (2, 2, true));
    assert_eq!(&small, b"ab");

    let SocketOpOutcome::Ready(r2) = table
        .sys_recvfrom_detailed_for_task(&fds, s0, &mut small, MSG_TRUNC, None)
        .unwrap()
    else {
        panic!("expected Ready");
    };
    assert_eq!((r2.ret_len, r2.copy_len, r2.truncated), (6, 2, true));
    assert_eq!(&small, b"12");
}

#[test]
fn file_lock_table_flock_conversion_coalescing_and_enolck_bounds() {
    use linux_abi::file_locks::{FlockError, SetLockError, MAX_FILE_LOCKS};
    let mut table = FileLockTable::new();
    let h = ObjHandle::new(snapfs_core::ObjectId(99), 1);
    let a = LockOwner::Ofd(table.alloc_ofd_id());
    let b = LockOwner::Ofd(table.alloc_ofd_id());

    // (a) A & B both hold LOCK_SH; A's LOCK_EX drops A's LOCK_SH even on Conflict.
    assert_eq!(table.try_set_flock(h, a, false), Ok(vec![]));
    assert_eq!(table.try_set_flock(h, b, false), Ok(vec![]));
    assert!(matches!(
        table.try_set_flock(h, a, true),
        Err(FlockError::Conflict(_, _))
    ));
    // Because A's LOCK_SH was dropped, B's conversion to LOCK_EX succeeds immediately.
    assert_eq!(table.try_set_flock(h, b, true), Ok(vec![]));

    // (b) Reset and test two concurrent LOCK_SH holders both attempting blocking LOCK_EX.
    let _ = table.unlock(h, b, true, 0, u64::MAX);
    let ta = TaskId::new(1).unwrap();
    assert_eq!(table.try_set_flock(h, a, false), Ok(vec![]));
    assert_eq!(table.try_set_flock(h, b, false), Ok(vec![]));
    // A attempts LOCK_EX -> drops A's SH, blocks behind B's SH.
    assert!(matches!(
        table.try_set_flock(h, a, true),
        Err(FlockError::Conflict(_, _))
    ));
    table.add_waiter(ta, h).unwrap();
    // B attempts LOCK_EX -> drops B's SH, wakes A, and acquires EX cleanly (no deadlock!).
    let woken = table.try_set_flock(h, b, true).unwrap();
    assert_eq!(woken, vec![ta]);
    let _ = table.unlock(h, b, true, 0, u64::MAX);

    // Adjacent same-mode locks coalesce into a single record.
    let p = LockOwner::Pid(TaskId::new(5).unwrap());
    let h2 = ObjHandle::new(snapfs_core::ObjectId(100), 1);
    assert_eq!(
        table.try_set_lock(
            h2,
            FileLockEntry {
                owner: p,
                exclusive: true,
                start: 0,
                end: 9,
                is_flock: false,
            }
        ),
        Ok(vec![])
    );
    assert_eq!(
        table.try_set_lock(
            h2,
            FileLockEntry {
                owner: p,
                exclusive: true,
                start: 10,
                end: 19,
                is_flock: false,
            }
        ),
        Ok(vec![])
    );
    assert_eq!(table.total_locks(), 1);

    // Fill to MAX_FILE_LOCKS with non-adjacent ranges and verify ENOLCK without mutation.
    for i in 1..MAX_FILE_LOCKS {
        let base = (i as u64) * 100;
        table
            .try_set_lock(
                h2,
                FileLockEntry {
                    owner: p,
                    exclusive: true,
                    start: base,
                    end: base + 1,
                    is_flock: false,
                },
            )
            .unwrap();
    }
    assert_eq!(table.total_locks(), MAX_FILE_LOCKS);
    assert_eq!(
        table.try_set_lock(
            h2,
            FileLockEntry {
                owner: p,
                exclusive: true,
                start: 999_999,
                end: 999_999,
                is_flock: false,
            }
        ),
        Err(SetLockError::NoLocks)
    );
    assert_eq!(table.total_locks(), MAX_FILE_LOCKS);
    // Partial unlock splitting [0, 19] into [0, 4] + [10, 19] would exceed cap -> ENOLCK.
    assert_eq!(table.try_unlock(h2, p, false, 5, 9), Err(Errno::ENOLCK));
    assert_eq!(table.total_locks(), MAX_FILE_LOCKS);
}

#[test]
fn agent_kernel_flock_dir_and_blocked_waiter_eintr_on_signal() {
    use linux_abi::syscall::{SYS_FORK, SYS_KILL, SYS_RT_SIGACTION};
    const O_DIRECTORY: u64 = 0o200_000;
    const SIGUSR1: u64 = 10;
    let p_step = Arc::new(AtomicUsize::new(0));
    let c_step = Arc::new(AtomicUsize::new(0));
    let handler_ran = Arc::new(AtomicBool::new(false));
    let child_got_eintr = Arc::new(AtomicBool::new(false));
    let child_pid = Arc::new(AtomicUsize::new(0));
    let child_blocked = Arc::new(AtomicBool::new(false));
    let pfd1 = Arc::new(AtomicUsize::new(0));
    let pfd2 = Arc::new(AtomicUsize::new(0));
    let ps = p_step.clone();
    let cs = c_step.clone();
    let hr = handler_ran.clone();
    let ce = child_got_eintr.clone();
    let cp = child_pid.clone();
    let cb = child_blocked.clone();
    let f1 = pfd1.clone();
    let f2 = pfd2.clone();
    let handler_va = 0x0040_1008u64;

    let code = run_kernel(
        &[("/siglk", b"x")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                if regs.rip == handler_va {
                    assert_eq!(regs.rdi, SIGUSR1);
                    hr.store(true, Ordering::SeqCst);
                    return syscall_exit(15, 0, 0, 0, 0, regs); // SYS_RT_SIGRETURN
                }
                let ck = cs.fetch_add(1, Ordering::SeqCst);
                return match ck {
                    0 => {
                        // Install caught SIGUSR1 handler (no SA_RESTART; staged before fork).
                        syscall_exit(SYS_RT_SIGACTION, SIGUSR1, SCRATCH_VA + 256, 0, 8, regs)
                    }
                    1 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                    }
                    2 => {
                        let cfd = regs.rax;
                        cb.store(true, Ordering::SeqCst);
                        // Blocking flock(LOCK_EX) against parent's held LOCK_EX.
                        syscall_exit(SYS_FLOCK, cfd, LOCK_EX, 0, 0, regs)
                    }
                    3 => {
                        assert_eq!(regs.rax, Errno::EINTR.to_linux_ret());
                        ce.store(true, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 98, 0, 0, 0, regs),
                };
            }
            let k = ps.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                // Verify flock works on OfdKind::Dir too, and stage sigaction before fork.
                1 => {
                    const SA_RESTORER: u64 = 0x0400_0000;
                    let mut sa = [0u8; 32];
                    sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                    sa[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
                    sa[16..24].copy_from_slice(&0x0040_1010u64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 256, &sa).unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"/\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 128, O_DIRECTORY, 0, regs)
                }
                2 => {
                    let d1 = regs.rax;
                    f1.store(d1 as usize, Ordering::SeqCst);
                    syscall_exit(SYS_FLOCK, d1, LOCK_EX | LOCK_NB, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 128, O_DIRECTORY, 0, regs)
                }
                4 => {
                    let d2 = regs.rax;
                    syscall_exit(SYS_FLOCK, d2, LOCK_EX | LOCK_NB, 0, 0, regs)
                }
                5 => {
                    assert_eq!(regs.rax, Errno::EAGAIN.to_linux_ret());
                    // Open /siglk on two independent fds and lock fd1 before forking child.
                    mem.copy_to_user(asid, SCRATCH_VA, b"/siglk\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                6 => {
                    let fd = regs.rax;
                    f1.store(fd as usize, Ordering::SeqCst);
                    syscall_exit(SYS_FLOCK, fd, LOCK_EX | LOCK_NB, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                8 => {
                    f2.store(regs.rax as usize, Ordering::SeqCst);
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, regs)
                }
                9 => {
                    let pid = regs.rax;
                    cp.store(pid as usize, Ordering::SeqCst);
                    syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs)
                }
                _ => {
                    if !cb.load(Ordering::SeqCst) {
                        return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                    }
                    if k == 10 {
                        return syscall_exit(
                            SYS_KILL,
                            cp.load(Ordering::SeqCst) as u64,
                            SIGUSR1,
                            0,
                            0,
                            regs,
                        );
                    }
                    if k > 40 {
                        return syscall_exit(SYS_EXIT_GROUP, 96, 0, 0, 0, regs);
                    }
                    if !ce.load(Ordering::SeqCst) && !hr.load(Ordering::SeqCst) {
                        return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                    }
                    if regs.rax == Errno::EAGAIN.to_linux_ret() {
                        return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs);
                    }
                    // After child woke with EINTR/handler, verify parent still holds LOCK_EX.
                    syscall_exit(
                        SYS_FLOCK,
                        f2.load(Ordering::SeqCst) as u64,
                        LOCK_EX | LOCK_NB,
                        0,
                        0,
                        regs,
                    )
                }
            }
        }),
    );
    assert_eq!(code, 0);
    assert!(child_got_eintr.load(Ordering::SeqCst) || handler_ran.load(Ordering::SeqCst));
}

#[test]
fn file_lock_table_waiter_cap_and_dead_ofd_liveness() {
    use linux_abi::file_locks::MAX_LOCK_WAITERS;
    let mut table = FileLockTable::new();
    let h = ObjHandle::new(snapfs_core::ObjectId(202), 1);

    // 64 distinct waiters succeed; 65th fails with ENOLCK without changing waiter count.
    for i in 1..=MAX_LOCK_WAITERS {
        let tid = TaskId::new(i as u32).unwrap();
        assert_eq!(table.add_waiter(tid, h), Ok(()));
    }
    assert_eq!(table.waiter_count(), MAX_LOCK_WAITERS);
    assert_eq!(
        table.add_waiter(TaskId::new(MAX_LOCK_WAITERS as u32 + 1).unwrap(), h),
        Err(Errno::ENOLCK)
    );
    assert_eq!(table.waiter_count(), MAX_LOCK_WAITERS);

    // is_ofd_live tracks live OFD references accurately across retain/release.
    let id = table.alloc_ofd_id();
    assert!(!table.is_ofd_live(0));
    assert!(table.is_ofd_live(id));
    table.retain_ofd(id);
    assert!(table.release_ofd(h, id).is_empty());
    assert!(table.is_ofd_live(id));
    let _ = table.release_ofd(h, id);
    assert!(!table.is_ofd_live(id));
}

#[test]
fn agent_kernel_closed_ofd_waiter_returns_ebadf_without_leaking_lock() {
    use linux_abi::process::{CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD};
    use linux_abi::syscall::SYS_CLONE;

    let step = Arc::new(AtomicUsize::new(0));
    let fd_p = Arc::new(AtomicUsize::new(0));
    let fd_w = Arc::new(AtomicUsize::new(0));
    let fd_check = Arc::new(AtomicUsize::new(0));
    let worker_blocked = Arc::new(AtomicBool::new(false));
    let worker_got_ebadf = Arc::new(AtomicBool::new(false));
    let s = step.clone();
    let fp = fd_p.clone();
    let fw = fd_w.clone();
    let fc = fd_check.clone();
    let wb = worker_blocked.clone();
    let we = worker_got_ebadf.clone();
    let worker_stack = SCRATCH_VA + 0x2000;
    let worker_step = Arc::new(AtomicUsize::new(0));
    let ws = worker_step.clone();

    let code = run_kernel(
        &[("/d", b"x")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            // Worker thread runs on stack [SCRATCH_VA + 0x1000 ..= SCRATCH_VA + 0x2000].
            if regs.rsp >= SCRATCH_VA + 0x1000 && regs.rsp <= worker_stack {
                let wk = ws.fetch_add(1, Ordering::SeqCst);
                return match wk {
                    0 => {
                        wb.store(true, Ordering::SeqCst);
                        // Block on fd_w against parent's LOCK_EX on fd_p.
                        syscall_exit(
                            SYS_FLOCK,
                            fw.load(Ordering::SeqCst) as u64,
                            LOCK_EX,
                            0,
                            0,
                            regs,
                        )
                    }
                    1 => {
                        assert_eq!(regs.rax, Errno::EBADF.to_linux_ret());
                        we.store(true, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT, 99, 0, 0, 0, regs),
                };
            }
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE * 2,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/d\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                2 => {
                    let fd = regs.rax;
                    fp.store(fd as usize, Ordering::SeqCst);
                    syscall_exit(SYS_FLOCK, fd, LOCK_EX | LOCK_NB, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                4 => {
                    fw.store(regs.rax as usize, Ordering::SeqCst);
                    let flags = CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
                    syscall_exit(SYS_CLONE, flags, worker_stack, 0, 0, regs)
                }
                5 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs),
                _ => {
                    if !wb.load(Ordering::SeqCst) {
                        return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                    }
                    static PHASE: AtomicUsize = AtomicUsize::new(0);
                    match PHASE.load(Ordering::SeqCst) {
                        0 => {
                            PHASE.store(1, Ordering::SeqCst);
                            // Close fd_w while worker is blocked on it (drops ofd_refs to 0).
                            syscall_exit(SYS_CLOSE, fw.load(Ordering::SeqCst) as u64, 0, 0, 0, regs)
                        }
                        1 => {
                            assert_eq!(regs.rax, 0);
                            PHASE.store(2, Ordering::SeqCst);
                            // Unlock fd_p so worker resumes and sees dead OFD -> -EBADF.
                            syscall_exit(
                                SYS_FLOCK,
                                fp.load(Ordering::SeqCst) as u64,
                                LOCK_UN,
                                0,
                                0,
                                regs,
                            )
                        }
                        2 => {
                            if !we.load(Ordering::SeqCst) {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                            }
                            PHASE.store(3, Ordering::SeqCst);
                            // Fresh open must acquire LOCK_EX | LOCK_NB (no zombie lock leaked).
                            syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                        }
                        3 => {
                            let fd = regs.rax;
                            fc.store(fd as usize, Ordering::SeqCst);
                            PHASE.store(4, Ordering::SeqCst);
                            syscall_exit(SYS_FLOCK, fd, LOCK_EX | LOCK_NB, 0, 0, regs)
                        }
                        _ => {
                            assert_eq!(regs.rax, 0);
                            syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                        }
                    }
                }
            }
        }),
    );
    assert_eq!(code, 0);
    assert!(worker_got_ebadf.load(Ordering::SeqCst));
}

#[test]
fn agent_kernel_vfork_parent_terminated_by_sigkill_while_child_yields() {
    use linux_abi::syscall::{SYS_FORK, SYS_KILL};
    const SIGKILL: u64 = 9;
    let init_step = Arc::new(AtomicUsize::new(0));
    let mid_step = Arc::new(AtomicUsize::new(0));
    let grandchild_sent_kill = Arc::new(AtomicBool::new(false));
    let mid_pid = Arc::new(AtomicUsize::new(0));
    let mid_resumed = Arc::new(AtomicBool::new(false));
    let ist = init_step.clone();
    let mst = mid_step.clone();
    let gk = grandchild_sent_kill.clone();
    let mp = mid_pid.clone();
    let mr = mid_resumed.clone();

    let code = run_kernel(
        &[],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            // PID 1 (init) forks PID 2 (mid) and waits for PID 2 to be killed by SIGKILL.
            if asid == 1 {
                let k = ist.fetch_add(1, Ordering::SeqCst);
                return match k {
                    0 => syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        regs,
                    ),
                    1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, regs),
                    2 => {
                        let pid2 = regs.rax;
                        assert!(pid2 >= 2);
                        mp.store(pid2 as usize, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, pid2, SCRATCH_VA, 0, 0, regs)
                    }
                    3 => {
                        let mut ws = [0u8; 4];
                        mem.copy_from_user(asid, SCRATCH_VA, &mut ws).unwrap();
                        let status = i32::from_le_bytes(ws);
                        // WTERMSIG(status) == 9 (SIGKILL) and !WIFEXITED.
                        assert_eq!(status & 0x7F, 9, "expected SIGKILL, got status={status:#x}");
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
                };
            }
            // asid == 2 is shared between PID 2 (mid) and PID 3 (vfork child).
            let m = mst.fetch_add(1, Ordering::SeqCst);
            match m {
                0 => syscall_exit(SYS_VFORK, 0, 0, 0, 0, regs),
                1 => {
                    // First return after vfork is PID 3 (rax == 0); send SIGKILL to PID 2 (mid).
                    assert_eq!(regs.rax, 0);
                    gk.store(true, Ordering::SeqCst);
                    syscall_exit(
                        SYS_KILL,
                        mp.load(Ordering::SeqCst) as u64,
                        SIGKILL,
                        0,
                        0,
                        regs,
                    )
                }
                2 => {
                    // PID 3 yields/exits cleanly after killing PID 2.
                    syscall_exit(SYS_EXIT, 0, 0, 0, 0, regs)
                }
                _ => {
                    mr.store(true, Ordering::SeqCst);
                    syscall_exit(SYS_EXIT_GROUP, 98, 0, 0, 0, regs)
                }
            }
        }),
    );
    assert_eq!(code, 0);
    assert!(grandchild_sent_kill.load(Ordering::SeqCst));
    assert!(!mid_resumed.load(Ordering::SeqCst));
}

#[test]
fn agent_kernel_closed_posix_f_setlkw_waiter_returns_ebadf_with_surviving_dup() {
    use linux_abi::process::{CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD};
    use linux_abi::syscall::{SYS_CLONE, SYS_DUP};

    let step = Arc::new(AtomicUsize::new(0));
    let worker_step = Arc::new(AtomicUsize::new(0));
    let fd_p = Arc::new(AtomicUsize::new(0));
    let fd_w = Arc::new(AtomicUsize::new(0));
    let worker_blocked = Arc::new(AtomicBool::new(false));
    let worker_got_ebadf = Arc::new(AtomicBool::new(false));
    let s = step.clone();
    let ws = worker_step.clone();
    let fp = fd_p.clone();
    let fw = fd_w.clone();
    let wb = worker_blocked.clone();
    let we = worker_got_ebadf.clone();
    let worker_stack = SCRATCH_VA + 0x2000;

    let code = run_kernel(
        &[("/p", b"abcd")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            // Worker thread runs on [SCRATCH_VA + 0x1000 ..= SCRATCH_VA + 0x2000].
            if regs.rsp >= SCRATCH_VA + 0x1000 && regs.rsp <= worker_stack {
                let wk = ws.fetch_add(1, Ordering::SeqCst);
                return match wk {
                    0 => {
                        wb.store(true, Ordering::SeqCst);
                        // Block in POSIX F_SETLKW write lock on bytes [0..4) using fd_w
                        // (even though a dup keeps the OFD globally alive!).
                        syscall_exit(
                            SYS_FCNTL,
                            fw.load(Ordering::SeqCst) as u64,
                            7, // F_SETLKW
                            SCRATCH_VA + 128,
                            0,
                            regs,
                        )
                    }
                    1 => {
                        assert_eq!(regs.rax, Errno::EBADF.to_linux_ret());
                        we.store(true, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT, 99, 0, 0, 0, regs),
                };
            }
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE * 2,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/p\0").unwrap();
                    let fl = FlockArg {
                        l_type: 1, // F_WRLCK
                        l_whence: 0,
                        l_start: 0,
                        l_len: 4,
                        l_pid: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &fl.to_le_bytes())
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                2 => {
                    let fd = regs.rax;
                    fp.store(fd as usize, Ordering::SeqCst);
                    // Holder takes F_OFD_SETLK write lock on [0..4).
                    syscall_exit(SYS_FCNTL, fd, 37, SCRATCH_VA + 128, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                4 => {
                    let fd = regs.rax;
                    fw.store(fd as usize, Ordering::SeqCst);
                    // Dup fd_w so its OFD remains globally live after closing fd_w!
                    syscall_exit(SYS_DUP, fd, 0, 0, 0, regs)
                }
                5 => {
                    assert!(regs.rax >= 3);
                    let flags = CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
                    syscall_exit(SYS_CLONE, flags, worker_stack, 0, 0, regs)
                }
                6 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs),
                _ => {
                    if !wb.load(Ordering::SeqCst) {
                        return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                    }
                    static POS_PHASE: AtomicUsize = AtomicUsize::new(0);
                    match POS_PHASE.load(Ordering::SeqCst) {
                        0 => {
                            POS_PHASE.store(1, Ordering::SeqCst);
                            // Close fd_w while surviving dup keeps its OFD alive globally.
                            syscall_exit(SYS_CLOSE, fw.load(Ordering::SeqCst) as u64, 0, 0, 0, regs)
                        }
                        1 => {
                            assert_eq!(regs.rax, 0);
                            POS_PHASE.store(2, Ordering::SeqCst);
                            let un = FlockArg {
                                l_type: 2, // F_UNLCK
                                l_whence: 0,
                                l_start: 0,
                                l_len: 4,
                                l_pid: 0,
                            };
                            mem.copy_to_user(asid, SCRATCH_VA + 192, &un.to_le_bytes())
                                .unwrap();
                            // Unlock fd_p so worker resumes and MUST fail with -EBADF.
                            syscall_exit(
                                SYS_FCNTL,
                                fp.load(Ordering::SeqCst) as u64,
                                37,
                                SCRATCH_VA + 192,
                                0,
                                regs,
                            )
                        }
                        2 => {
                            if !we.load(Ordering::SeqCst) {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, regs);
                            }
                            POS_PHASE.store(3, Ordering::SeqCst);
                            // Fresh open must acquire F_OFD_SETLK write lock on [0..4) cleanly.
                            syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                        }
                        3 => {
                            let fresh_fd = regs.rax;
                            POS_PHASE.store(4, Ordering::SeqCst);
                            syscall_exit(SYS_FCNTL, fresh_fd, 37, SCRATCH_VA + 128, 0, regs)
                        }
                        _ => {
                            assert_eq!(regs.rax, 0);
                            syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                        }
                    }
                }
            }
        }),
    );
    assert_eq!(code, 0);
    assert!(worker_got_ebadf.load(Ordering::SeqCst));
}

#[test]
fn agent_kernel_fork_shares_file_position_and_status_flags() {
    use linux_abi::fd_table::{F_GETFL, F_SETFL, O_NONBLOCK};
    use linux_abi::syscall::SYS_FORK;
    const BUF: u64 = SCRATCH_VA + 64;
    const OUT: u64 = SCRATCH_VA + 128;
    const SEEK_SET: u64 = 0;
    const SEEK_CUR: u64 = 1;
    let (mut parent_step, mut child_step) = (0, 0);
    let mut fd = 0;
    let nonblock = u64::from(O_NONBLOCK);

    let code = run_kernel(
        &[("/f", b"")],
        1_700_000_000_000_000_000,
        Box::new(move |asid, regs, mem| {
            let step = if asid == 1 {
                &mut parent_step
            } else {
                &mut child_step
            };
            *step += 1;
            let rax = regs.rax;
            let mut out = [0u8; 12];
            match (asid, *step) {
                (1, 1) => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    regs,
                ),
                (1, 2) => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/f\0").unwrap();
                    mem.copy_to_user(asid, BUF, b"aaaabbbbcccc").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, O_RDWR, 0, regs)
                }
                (1, 3) => {
                    fd = rax;
                    syscall_exit(SYS_WRITE, fd, BUF, 4, 0, regs)
                }
                (1, 4) => syscall_exit(SYS_FORK, 0, 0, 0, 0, regs),
                (1, 5) => syscall_exit(SYS_WAIT4, rax, 0, 0, 0, regs),

                // The child writes after the parent's data, moves the position back,
                // reads, sets a status flag and closes its descriptor.
                (2, 1) => syscall_exit(SYS_WRITE, fd, BUF + 4, 4, 0, regs),
                (2, 2) => syscall_exit(SYS_LSEEK, fd, 2, SEEK_SET, 0, regs),
                (2, 3) => syscall_exit(SYS_READ, fd, OUT, 3, 0, regs),
                (2, 4) => {
                    assert_eq!(rax, 3);
                    mem.copy_from_user(asid, OUT, &mut out[..3]).unwrap();
                    assert_eq!(&out[..3], b"aab");
                    syscall_exit(SYS_FCNTL, fd, F_SETFL as u64, nonblock, 0, regs)
                }
                (2, 5) => syscall_exit(SYS_CLOSE, fd, 0, 0, 0, regs),
                (2, 6) => {
                    assert_eq!(rax, 0);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }

                // The parent continues from where the child stopped.
                (1, 6) => syscall_exit(SYS_LSEEK, fd, 0, SEEK_CUR, 0, regs),
                (1, 7) => {
                    assert_eq!(rax, 5);
                    syscall_exit(SYS_FCNTL, fd, F_GETFL as u64, 0, 0, regs)
                }
                (1, 8) => {
                    assert_eq!(rax, O_RDWR | nonblock);
                    syscall_exit(SYS_READ, fd, OUT, 12, 0, regs)
                }
                (1, 9) => {
                    assert_eq!(rax, 3);
                    syscall_exit(SYS_WRITE, fd, BUF + 8, 4, 0, regs)
                }
                (1, 10) => syscall_exit(SYS_LSEEK, fd, 0, SEEK_SET, 0, regs),
                (1, 11) => syscall_exit(SYS_READ, fd, OUT, 12, 0, regs),
                (1, 12) => {
                    assert_eq!(rax, 12);
                    mem.copy_from_user(asid, OUT, &mut out).unwrap();
                    assert_eq!(&out, b"aaaabbbbcccc");
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, regs),
            }
        }),
    );
    assert_eq!(code, 0);
}
