//! Integration tests for `LX31a-runtime-prereqs`:
//! - Lazy zero-frame 512 MiB `PROT_NONE | MAP_NORESERVE` reservations, `mprotect`, `MADV_DONTNEED`,
//!   CoW `fork`, and O(1) `teardown_step`.
//! - Full 5-domain `AgentKernel` smoke suite (files, processes, threads + futex + rseq, timers +
//!   `poll`/`ppoll`, and TCP/UDP sockets over `LX15` `SocketStack`) plus Python 3.12 / Node.js 22
//!   startup syscalls (`getcwd`, `chdir`, `newfstatat`, `access`/`faccessat`/`faccessat2`,
//!   `readlink`/`readlinkat`, `ioctl`, `madvise`, `capget`, `prctl`, `sched_getaffinity`,
//!   `sched_yield`, `getrusage`, `sigaltstack`).
//! - `rseq` abort on signal delivery (`SIGSEGV` on malformed `rseq_cs`).
//! - `PT_INTERP` dynamic `ET_DYN` ELF load (`AT_BASE`, `AT_ENTRY`, `AT_PHDR`, `AT_RANDOM`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use frame_api::{EventMask, FrameError, VerifiedFrame, VmSpaceOps};
use frame_mock::{MockConfig, MockDmaRegion, MockFrame, MockUserSpace};
use hv_abi::{
    BootInfo, MmuOp, MmuProgress, ProtFlags, SnapAck, UserExitInfo, UserExitReason, UserRegs,
    INIT_CMDLINE_MAX, PAGE_SIZE,
};
use linux_abi::agent_kernel::{AgentKernel, AgentKernelConfig};
use linux_abi::errno::Errno;
use linux_abi::execve::{
    load_elf_image, ExecveParams, AT_BASE, AT_ENTRY, AT_PHDR, AT_RANDOM, DEFAULT_INTERP_LOAD_BIAS,
    DEFAULT_PIE_LOAD_BIAS, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC,
    EM_X86_64, ET_DYN, ET_EXEC, EV_CURRENT, PF_R, PF_X, PT_INTERP, PT_LOAD, USER_STACK_TOP,
};
use linux_abi::fd_table::{FD_CLOEXEC, F_GETFD, F_GETFL, O_CREAT, O_NONBLOCK, O_RDWR};
use linux_abi::file_mmap::FilePageCache;
use linux_abi::frame_alloc::FrameAllocator;
use linux_abi::futex_rseq::{RSEQ_ABI_SIZE, RSEQ_FLAG_UNREGISTER};
use linux_abi::page_fault::{resolve_page_fault, PF_ERR_USER, PF_ERR_WRITE};
use linux_abi::process::{
    CloneArgs, Credentials, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_SIGHAND,
    CLONE_THREAD, CLONE_VM,
};
use linux_abi::runtime_syscalls::{
    PollFd, _LINUX_CAPABILITY_VERSION_3, AT_EACCESS, CAP_DATA_SIZE, CAP_HEADER_SIZE, FIOCLEX,
    FIONBIO, FIONCLEX, F_OK, MADV_DONTNEED, MADV_FREE, MADV_NORMAL, POLLFD_SIZE, PR_GET_DUMPABLE,
    PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_VMA,
    PR_SET_VMA_ANON_NAME, RUSAGE_CHILDREN, RUSAGE_SELF, RUSAGE_THREAD, R_OK, SIGSTACK_SIZE,
    TASK_COMM_LEN, TCGETS, TIOCGWINSZ, W_OK, X_OK,
};
use linux_abi::scheduler::{TimeSpec, CLOCK_MONOTONIC};
use linux_abi::signals::{SIGUSR1, SS_DISABLE};
use linux_abi::socket_syscalls::{SockAddrIn, AF_INET, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM};
use linux_abi::syscall::{
    SYS_ACCESS, SYS_CAPGET, SYS_CHDIR, SYS_CLOCK_GETTIME, SYS_CLONE3, SYS_CLOSE, SYS_CONNECT,
    SYS_EVENTFD2, SYS_EXIT, SYS_EXIT_GROUP, SYS_FACCESSAT, SYS_FACCESSAT2, SYS_FCNTL, SYS_FORK,
    SYS_GETCWD, SYS_GETRUSAGE, SYS_IOCTL, SYS_KILL, SYS_MADVISE, SYS_MKDIRAT, SYS_MMAP,
    SYS_MPROTECT, SYS_MUNMAP, SYS_NANOSLEEP, SYS_NEWFSTATAT, SYS_OPENAT, SYS_PIPE2, SYS_POLL,
    SYS_PPOLL, SYS_PRCTL, SYS_READLINK, SYS_READLINKAT, SYS_RECVFROM, SYS_RSEQ,
    SYS_SCHED_GETAFFINITY, SYS_SCHED_YIELD, SYS_SENDTO, SYS_SIGALTSTACK, SYS_SOCKET, SYS_WAIT4,
    SYS_WRITE,
};
use linux_abi::vm_mappings::{MmapFlags, PageSlot, VmMapSet};
use linux_abi::wait_queue::{POLLIN, POLLNVAL};
use linux_abi::{
    EntropyError, EntropyMode, EntropySource, RUSAGE_SIZE, STAT_SIZE_BYTES, S_IFMT, S_IFREG,
};
use net_core::{
    instant_from_nanos, L3Config, L3Interface, NetDevice, NetTokenTransport, PollOutcome,
    RecvFlags, RxFillStatus, SendFlags, ShutdownHow, SocketAddrV4, SocketError, SocketHandleId,
    SocketOps, SocketOption, SocketOptionValue, SocketReadiness, SocketStack, TransportError,
    TransportSlotCounts,
};
use snapfs_core::{BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs};
use virtio_guest::net::VirtioNetHdr;

const CLIENT_IP: [u8; 4] = [10, 0, 2, 2];
const SERVER_IP: [u8; 4] = [10, 0, 2, 1];
const EXT_MTU: u16 = 1500;
const EXT_MSS: u16 = 1460;
const AT_FDCWD: u64 = (-100i64) as u64;
const SCRATCH_VA: u64 = 0x0080_0000;
const MAP_PRIV_ANON: u64 = 0x22;
const MAP_PRIV_ANON_FIXED: u64 = 0x32;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_STACK: u64 = 0x2_0000;
const RSEQ_SIG: u64 = 0x5305_3053;
const TOTAL_BLOCKS: u64 = 256;

type FrameQueue = Rc<RefCell<VecDeque<(VirtioNetHdr, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct FramePipe {
    a_to_b: FrameQueue,
    b_to_a: FrameQueue,
}

impl FramePipe {
    fn new_pair() -> (PipeTransport, PipeTransport) {
        let p = Self::default();
        (
            PipeTransport {
                tx: p.a_to_b.clone(),
                rx: p.b_to_a.clone(),
            },
            PipeTransport {
                tx: p.b_to_a,
                rx: p.a_to_b,
            },
        )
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

struct SharedPeer {
    stack: SocketStack<PipeTransport>,
    tcp_listen: SocketHandleId,
    tcp_conn: Option<SocketHandleId>,
    udp_sock: SocketHandleId,
    got_tcp: Arc<Mutex<Vec<u8>>>,
    got_udp: Arc<Mutex<Vec<u8>>>,
}

impl SharedPeer {
    fn new(tr: PipeTransport, got_tcp: Arc<Mutex<Vec<u8>>>, got_udp: Arc<Mutex<Vec<u8>>>) -> Self {
        let mut stack = build_stack(SERVER_IP, CLIENT_IP, 0x2222, tr);
        let tcp_listen = stack.socket(AF_INET, SOCK_STREAM, 0).unwrap();
        stack
            .bind(tcp_listen, SocketAddrV4::new(SERVER_IP, 9000))
            .unwrap();
        stack.listen(tcp_listen, 4).unwrap();
        let udp_sock = stack.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
        stack
            .bind(udp_sock, SocketAddrV4::new(SERVER_IP, 9001))
            .unwrap();
        Self {
            stack,
            tcp_listen,
            tcp_conn: None,
            udp_sock,
            got_tcp,
            got_udp,
        }
    }

    fn pump(&mut self, now_ns: u64) {
        let _ = self.stack.poll(now_ns);
        if self.tcp_conn.is_none() {
            if let Ok((c, _)) = self.stack.accept(self.tcp_listen) {
                self.tcp_conn = Some(c);
            }
        }
        if let Some(c) = self.tcp_conn {
            let mut buf = [0u8; 256];
            if let Ok(n) = self.stack.recv(c, &mut buf, RecvFlags::default()) {
                if n > 0 {
                    self.got_tcp.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = self.stack.send(c, &buf[..n], SendFlags::default());
                }
            }
        }
        let mut buf = [0u8; 256];
        if let Ok((n, Some(from))) =
            self.stack
                .recvfrom(self.udp_sock, &mut buf, RecvFlags::default())
        {
            if n > 0 {
                self.got_udp.lock().unwrap().extend_from_slice(&buf[..n]);
                let _ =
                    self.stack
                        .sendto(self.udp_sock, &buf[..n], SendFlags::default(), Some(from));
            }
        }
        let _ = self.stack.poll(now_ns);
    }
}

struct ClientNetStack {
    inner: SocketStack<PipeTransport>,
    peer: SharedPeer,
    now_ns: u64,
}

impl ClientNetStack {
    fn sync_peer(&mut self) {
        let _ = self.inner.poll(self.now_ns);
        self.peer.pump(self.now_ns);
        let _ = self.inner.poll(self.now_ns);
    }
}

impl linux_abi::SocketPollOps for ClientNetStack {
    fn poll(&mut self, now_ns: u64) -> PollOutcome {
        self.now_ns = now_ns;
        let out = self.inner.poll(now_ns);
        self.peer.pump(now_ns);
        let out2 = self.inner.poll(now_ns);
        let mut rc = out.readiness_changes;
        rc.extend(out2.readiness_changes);
        PollOutcome {
            socket_state_changed: out.socket_state_changed || out2.socket_state_changed,
            next_poll_delay_ns: out2.next_poll_delay_ns.or(out.next_poll_delay_ns),
            rx_notify: out.rx_notify || out2.rx_notify,
            tx_notify: out.tx_notify || out2.tx_notify,
            readiness_changes: rc,
        }
    }

    fn open_socket_count(&self) -> usize {
        self.inner.open_socket_count()
    }

    fn pending_close_count(&self) -> usize {
        self.inner.pending_close_count()
    }
}

impl SocketOps for ClientNetStack {
    fn socket(&mut self, d: i32, t: i32, p: i32) -> Result<SocketHandleId, SocketError> {
        self.inner.socket(d, t, p)
    }
    fn bind(&mut self, h: SocketHandleId, a: SocketAddrV4) -> Result<(), SocketError> {
        self.inner.bind(h, a)
    }
    fn listen(&mut self, h: SocketHandleId, b: usize) -> Result<(), SocketError> {
        self.inner.listen(h, b)
    }
    fn accept(&mut self, h: SocketHandleId) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
        self.inner.accept(h)
    }
    fn connect(&mut self, h: SocketHandleId, a: SocketAddrV4) -> Result<(), SocketError> {
        let r = self.inner.connect(h, a);
        self.sync_peer();
        r
    }
    fn send(&mut self, h: SocketHandleId, buf: &[u8], f: SendFlags) -> Result<usize, SocketError> {
        let r = self.inner.send(h, buf, f);
        self.sync_peer();
        r
    }
    fn sendto(
        &mut self,
        h: SocketHandleId,
        buf: &[u8],
        f: SendFlags,
        to: Option<SocketAddrV4>,
    ) -> Result<usize, SocketError> {
        let r = self.inner.sendto(h, buf, f, to);
        self.sync_peer();
        r
    }
    fn recv(
        &mut self,
        h: SocketHandleId,
        buf: &mut [u8],
        f: RecvFlags,
    ) -> Result<usize, SocketError> {
        self.sync_peer();
        self.inner.recv(h, buf, f)
    }
    fn recvfrom(
        &mut self,
        h: SocketHandleId,
        buf: &mut [u8],
        f: RecvFlags,
    ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
        self.sync_peer();
        self.inner.recvfrom(h, buf, f)
    }
    fn shutdown(&mut self, h: SocketHandleId, how: ShutdownHow) -> Result<(), SocketError> {
        self.inner.shutdown(h, how)
    }
    fn close(&mut self, h: SocketHandleId) -> Result<(), SocketError> {
        self.inner.close(h)
    }
    fn getsockname(&self, h: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.inner.getsockname(h)
    }
    fn getpeername(&self, h: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
        self.inner.getpeername(h)
    }
    fn getsockopt(
        &mut self,
        h: SocketHandleId,
        o: SocketOption,
    ) -> Result<SocketOptionValue, SocketError> {
        self.inner.getsockopt(h, o)
    }
    fn setsockopt(
        &mut self,
        h: SocketHandleId,
        o: SocketOption,
        v: SocketOptionValue,
    ) -> Result<(), SocketError> {
        self.inner.setsockopt(h, o, v)
    }
    fn poll_readiness(&self, h: SocketHandleId) -> Result<SocketReadiness, SocketError> {
        self.inner.poll_readiness(h)
    }
    fn max_udp_payload_len(&self) -> usize {
        self.inner.max_udp_payload_len()
    }
}

#[derive(Clone)]
struct MemBlk {
    disk: Rc<RefCell<Vec<u8>>>,
    blocks: u64,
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
        self.clock_ns.fetch_add(1_000_000, Ordering::SeqCst);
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
        (self.step as u64) * 1_000_000 + self.us.clock_ns.load(Ordering::SeqCst) + 1_000_000
    }
    fn wall_clock_ns(&self) -> u64 {
        1_700_000_000_000_000_000
    }
    fn halt_until_event(&mut self) {
        self.step += 1;
    }
    fn ack_snapshot_commit(&mut self, _ack: &SnapAck) -> Result<(), FrameError> {
        Ok(())
    }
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

fn make_elf64(
    e_type: u16,
    e_entry: u64,
    phdrs: &[(u32, u32, u64, u64, u64, u64, u64)],
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000 + payload.len()];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    buf[20..24].copy_from_slice(&(EV_CURRENT as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&e_entry.to_le_bytes());
    buf[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (i, &(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align)) in
        phdrs.iter().enumerate()
    {
        let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
        buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&p_align.to_le_bytes());
    }
    buf[0x1000..].copy_from_slice(payload);
    buf
}

fn build_snapfs(files: &[(&str, &[u8])]) -> MemBlk {
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let blk = MemBlk {
        disk: Rc::new(RefCell::new(vec![0u8; (TOTAL_BLOCKS as usize) * 4096])),
        blocks: TOTAL_BLOCKS,
    };
    let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 1000, false).unwrap();
    let root = fs.root();
    for &(path, bytes) in files {
        let name = path.trim_start_matches('/').as_bytes();
        let h = fs
            .create(root, name, CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        if !bytes.is_empty() {
            fs.write(h, 0, bytes, 1000).unwrap();
        }
    }
    fs.sync(1000).unwrap();
    blk
}

fn make_test_frame(cmdline: &[u8], cb: RunCb) -> TestFrame {
    let mock = MockFrame::new(MockConfig {
        partition_id: 1,
        kernel_typed_len: 16 * 1024 * 1024,
        user_untyped_len: 16 * 1024 * 1024,
        ..MockConfig::default()
    });
    let mut bi = *mock.boot_info();
    bi.blk_capacity_sectors = TOTAL_BLOCKS * 8;
    bi.ipv4_addr = CLIENT_IP;
    bi.ipv4_prefix_len = 30;
    bi.ipv4_gateway = SERVER_IP;
    bi.ext_mtu = EXT_MTU;
    bi.ext_mss = EXT_MSS;
    bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
    bi.init_cmdline_len = cmdline.len() as u32;
    bi.init_cmdline[..cmdline.len()].copy_from_slice(cmdline);
    bi.validate().unwrap();
    let (base, len) = mock.user_space().untyped_ram_range();
    let mock_us = MockUserSpace::new(base, len as usize, 2048);
    let dma = mock.dma_region().clone();
    TestFrame {
        us: ScriptedUserSpace {
            inner: mock_us,
            cb,
            clock_ns: Arc::new(AtomicU64::new(0)),
        },
        dma,
        boot_info: bi,
        step: 0,
    }
}

#[test]
fn lazy_prot_none_512m_mprotect_fault_madvise_dontneed_and_fork() {
    let mut frame = MockFrame::new(MockConfig {
        user_untyped_len: 1024 * 1024, // Only 1 MiB physical RAM!
        pt_quota_frames: 256,
        ..MockConfig::default()
    });
    let (base, len) = frame.user_space().untyped_ram_range();
    let mut alloc = FrameAllocator::new(base, len).unwrap();
    let free_before = alloc.free_pages();
    let mut vmas = VmMapSet::new();

    let huge = 512 * 1024 * 1024u64;
    let flags = MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::NORESERVE;
    let addr = vmas
        .mmap(
            frame.user_space_mut(),
            &mut alloc,
            1,
            0,
            huge,
            ProtFlags::NONE,
            flags,
        )
        .unwrap();
    assert_eq!(
        alloc.free_pages(),
        free_before,
        "PROT_NONE must use 0 physical frames"
    );
    assert!(vmas.find(addr).unwrap().is_sparse());

    // Promote 8 KiB subrange to RW without allocating frames yet.
    let sub = addr + PAGE_SIZE;
    let rw = ProtFlags::READ.union(ProtFlags::WRITE);
    vmas.mprotect(frame.user_space_mut(), 1, sub, 2 * PAGE_SIZE, rw)
        .unwrap();
    assert_eq!(alloc.free_pages(), free_before);
    assert_eq!(vmas.len(), 3);

    // Fault first page of promoted subrange -> allocates exactly 1 physical frame.
    let _ = resolve_page_fault(
        frame.user_space_mut(),
        &mut alloc,
        &mut vmas,
        1,
        sub,
        PF_ERR_USER | PF_ERR_WRITE,
    )
    .unwrap();
    assert_eq!(alloc.free_pages(), free_before - 1);
    frame
        .user_space_mut()
        .copy_to_user(1, sub, &[0xAB; 16])
        .unwrap();

    // Fork CoW shares sparse 512 MiB tails with 0 frame cost and dense 8 KiB middle.
    let mut child_vmas = VmMapSet::new();
    vmas.share_cow_into(frame.user_space_mut(), &mut alloc, 1, 2, &mut child_vmas)
        .unwrap();
    assert_eq!(alloc.free_pages(), free_before - 1);
    assert_eq!(
        vmas.find(sub).unwrap().page_slot(sub),
        child_vmas.find(sub).unwrap().page_slot(sub)
    );
    assert!(child_vmas.find(addr).unwrap().is_sparse());

    // Tear down child quickly (sparse tails drop in O(1)).
    let mut steps = 0;
    while !child_vmas
        .teardown_step(frame.user_space_mut(), &mut alloc, 2)
        .unwrap()
    {
        steps += 1;
        assert!(steps < 10, "sparse teardown must be O(1)");
    }
    assert_eq!(alloc.free_pages(), free_before - 1);

    // MADV_DONTNEED releases and scrubs the parent's frame back to DemandZero + sparse.
    vmas.madvise_dontneed(frame.user_space_mut(), &mut alloc, 1, sub, 2 * PAGE_SIZE)
        .unwrap();
    assert_eq!(alloc.free_pages(), free_before);
    assert_eq!(vmas.page_slot(sub).unwrap().2, PageSlot::DemandZero);
    assert!(vmas.find(sub).unwrap().is_sparse());

    // Re-fault yields zeroed memory.
    let _ = resolve_page_fault(
        frame.user_space_mut(),
        &mut alloc,
        &mut vmas,
        1,
        sub,
        PF_ERR_USER | PF_ERR_WRITE,
    )
    .unwrap();
    let mut check = [0xFFu8; 16];
    frame
        .user_space()
        .copy_from_user(1, sub, &mut check)
        .unwrap();
    assert_eq!(check, [0u8; 16]);

    vmas.teardown(frame.user_space_mut(), &mut alloc, 1)
        .unwrap();
    assert_eq!(alloc.free_pages(), free_before);
}

#[test]
fn agent_kernel_5_domain_and_startup_syscalls_smoke() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);

    let (client_tr, peer_tr) = FramePipe::new_pair();
    let got_tcp = Arc::new(Mutex::new(Vec::new()));
    let got_udp = Arc::new(Mutex::new(Vec::new()));
    let peer = SharedPeer::new(peer_tr, got_tcp.clone(), got_udp.clone());
    let client_stack = ClientNetStack {
        inner: build_stack(CLIENT_IP, SERVER_IP, 0x1111, client_tr),
        peer,
        now_ns: 0,
    };

    let step = Arc::new(AtomicUsize::new(0));
    let pfd0 = Arc::new(AtomicI32::new(-1));
    let pfd1 = Arc::new(AtomicI32::new(-1));
    let efd = Arc::new(AtomicI32::new(-1));
    let tcp_fd = Arc::new(AtomicI32::new(-1));
    let udp_fd = Arc::new(AtomicI32::new(-1));
    let huge_va = Arc::new(AtomicU64::new(0));
    let child_pid = Arc::new(AtomicI32::new(0));

    let s = step.clone();
    let p0 = pfd0.clone();
    let p1 = pfd1.clone();
    let ef = efd.clone();
    let tf = tcp_fd.clone();
    let uf = udp_fd.clone();
    let hv = huge_va.clone();
    let cp = child_pid.clone();

    let child_step = AtomicUsize::new(0);
    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                let ck = child_step.fetch_add(1, Ordering::SeqCst);
                return match ck {
                    0 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_RSEQ,
                            SCRATCH_VA + 1024,
                            RSEQ_ABI_SIZE as u64,
                            RSEQ_FLAG_UNREGISTER as u64,
                            RSEQ_SIG,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_EXIT_GROUP, 11, 0, 0, 0, 0, 0, regs)
                    }
                };
            }
            // Non-leader thread executes on stack [SCRATCH_VA+0x2000, SCRATCH_VA+0x3000].
            if regs.rsp >= SCRATCH_VA + 0x2000 && regs.rsp <= SCRATCH_VA + 0x3000 {
                assert_eq!(regs.rax, 0);
                return syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, 0, regs);
            }
            let k = s.fetch_add(1, Ordering::SeqCst);
            match k {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    0x4000,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                // Domain 1 (files): getcwd("/") -> mkdirat -> chdir -> openat -> write -> close -> newfstatat -> access -> readlink
                1 => {
                    assert_eq!(regs.rax, SCRATCH_VA);
                    syscall_exit(SYS_GETCWD, SCRATCH_VA, 64, 0, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, 2);
                    let mut b = [0u8; 2];
                    mem.copy_from_user(asid, SCRATCH_VA, &mut b).unwrap();
                    assert_eq!(&b, b"/\0");
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/d\0").unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 64, 0o755, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 64, 0, 0, 0, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"f.txt\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"hello").unwrap();
                    p0.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_WRITE, fd as u64, SCRATCH_VA + 128, 5, 0, 0, 0, regs)
                }
                6 => {
                    assert_eq!(regs.rax, 5);
                    syscall_exit(
                        SYS_CLOSE,
                        p0.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 256,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    let mut st = [0u8; STAT_SIZE_BYTES];
                    mem.copy_from_user(asid, SCRATCH_VA + 256, &mut st).unwrap();
                    let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
                    let size = i64::from_le_bytes(st[48..56].try_into().unwrap());
                    assert_eq!(mode & S_IFMT, S_IFREG);
                    assert_eq!(size, 5);
                    syscall_exit(
                        SYS_ACCESS,
                        SCRATCH_VA + 64,
                        (R_OK | W_OK) as u64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                9 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FACCESSAT,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        F_OK as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FACCESSAT2,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        X_OK as u64,
                        AT_EACCESS as u64,
                        0,
                        0,
                        regs,
                    )
                }
                11 => {
                    assert_eq!(regs.rax, Errno::EACCES.to_linux_ret());
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/proc/self/exe\0")
                        .unwrap();
                    syscall_exit(
                        SYS_READLINK,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 512,
                        64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                12 => {
                    let n = regs.rax as usize;
                    assert!(n > 0);
                    let mut b = vec![0u8; n];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut b).unwrap();
                    assert_eq!(&b, b"/init");
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/proc/self/fd/1\0")
                        .unwrap();
                    syscall_exit(
                        SYS_READLINKAT,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 512,
                        64,
                        0,
                        0,
                        regs,
                    )
                }
                // Startup misc: pipe2 + ioctl + capget + prctl + sched_getaffinity + sched_yield + getrusage + sigaltstack
                13 => {
                    assert!(regs.rax > 0);
                    syscall_exit(SYS_PIPE2, SCRATCH_VA + 600, 0, 0, 0, 0, 0, regs)
                }
                14 => {
                    assert_eq!(regs.rax, 0);
                    let mut fds = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 600, &mut fds)
                        .unwrap();
                    p0.store(
                        i32::from_le_bytes(fds[0..4].try_into().unwrap()),
                        Ordering::SeqCst,
                    );
                    p1.store(
                        i32::from_le_bytes(fds[4..8].try_into().unwrap()),
                        Ordering::SeqCst,
                    );
                    syscall_exit(
                        SYS_IOCTL,
                        p0.load(Ordering::SeqCst) as u64,
                        TCGETS,
                        SCRATCH_VA + 620,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                15 => {
                    assert_eq!(regs.rax, Errno::ENOTTY.to_linux_ret());
                    syscall_exit(
                        SYS_IOCTL,
                        p0.load(Ordering::SeqCst) as u64,
                        TIOCGWINSZ,
                        SCRATCH_VA + 620,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                16 => {
                    assert_eq!(regs.rax, Errno::ENOTTY.to_linux_ret());
                    syscall_exit(
                        SYS_IOCTL,
                        p0.load(Ordering::SeqCst) as u64,
                        FIOCLEX,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                17 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FCNTL,
                        p0.load(Ordering::SeqCst) as u64,
                        F_GETFD as u64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                18 => {
                    assert_ne!(regs.rax as u32 & FD_CLOEXEC, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 620, &1i32.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_IOCTL,
                        p0.load(Ordering::SeqCst) as u64,
                        FIONBIO,
                        SCRATCH_VA + 620,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                19 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_FCNTL,
                        p0.load(Ordering::SeqCst) as u64,
                        F_GETFL as u64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                20 => {
                    assert_ne!(regs.rax as u32 & O_NONBLOCK, 0);
                    syscall_exit(
                        SYS_IOCTL,
                        p0.load(Ordering::SeqCst) as u64,
                        FIONCLEX,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                21 => {
                    assert_eq!(regs.rax, 0);
                    let mut hdr = [0u8; CAP_HEADER_SIZE];
                    hdr[0..4].copy_from_slice(&_LINUX_CAPABILITY_VERSION_3.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 640, &hdr).unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 648, &[0xFF; 2 * CAP_DATA_SIZE])
                        .unwrap();
                    syscall_exit(
                        SYS_CAPGET,
                        SCRATCH_VA + 640,
                        SCRATCH_VA + 648,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                22 => {
                    assert_eq!(regs.rax, 0);
                    let mut data = [0u8; 2 * CAP_DATA_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 648, &mut data)
                        .unwrap();
                    assert!(data.iter().all(|&b| b == 0));
                    mem.copy_to_user(asid, SCRATCH_VA + 680, b"py-worker\0")
                        .unwrap();
                    syscall_exit(SYS_PRCTL, PR_SET_NAME, SCRATCH_VA + 680, 0, 0, 0, 0, regs)
                }
                23 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_PRCTL, PR_GET_NAME, SCRATCH_VA + 700, 0, 0, 0, 0, regs)
                }
                24 => {
                    assert_eq!(regs.rax, 0);
                    let mut comm = [0u8; TASK_COMM_LEN];
                    mem.copy_from_user(asid, SCRATCH_VA + 700, &mut comm)
                        .unwrap();
                    assert!(comm.starts_with(b"py-worker\0"));
                    syscall_exit(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0, regs)
                }
                25 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_PRCTL, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0, regs)
                }
                26 => {
                    assert_eq!(regs.rax, 1);
                    syscall_exit(SYS_PRCTL, PR_GET_DUMPABLE, 0, 0, 0, 0, 0, regs)
                }
                27 => {
                    assert_eq!(regs.rax, 1);
                    syscall_exit(
                        SYS_PRCTL,
                        PR_SET_VMA,
                        PR_SET_VMA_ANON_NAME,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                28 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_SCHED_GETAFFINITY, 0, 8, SCRATCH_VA + 720, 0, 0, 0, regs)
                }
                29 => {
                    assert_eq!(regs.rax, 8);
                    let mut mask = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 720, &mut mask)
                        .unwrap();
                    assert_eq!(mask[0], 1);
                    syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0, regs)
                }
                30 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_SELF as u64,
                        SCRATCH_VA + 740,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                31 => {
                    assert_eq!(regs.rax, 0);
                    let mut ru = [0u8; RUSAGE_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 740, &mut ru).unwrap();
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_THREAD as u64,
                        SCRATCH_VA + 740,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                32 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_CHILDREN as u64,
                        SCRATCH_VA + 740,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                33 => {
                    assert_eq!(regs.rax, 0);
                    let mut ss = [0u8; SIGSTACK_SIZE];
                    ss[0..8].copy_from_slice(&0x9000_0000u64.to_le_bytes());
                    ss[16..24].copy_from_slice(&8192u64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 900, &ss).unwrap();
                    syscall_exit(
                        SYS_SIGALTSTACK,
                        SCRATCH_VA + 900,
                        SCRATCH_VA + 924,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                34 => {
                    assert_eq!(regs.rax, 0);
                    let mut old = [0u8; SIGSTACK_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 924, &mut old)
                        .unwrap();
                    assert_eq!(
                        i32::from_le_bytes(old[8..12].try_into().unwrap()),
                        SS_DISABLE
                    );
                    // Domain 2 (VM): 512 MiB PROT_NONE | MAP_NORESERVE + mprotect + MADV_DONTNEED
                    syscall_exit(
                        SYS_MMAP,
                        0,
                        512 * 1024 * 1024,
                        0,
                        MAP_PRIV_ANON | MAP_NORESERVE,
                        u64::MAX,
                        0,
                        regs,
                    )
                }
                35 => {
                    assert!(regs.rax > 0);
                    hv.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(
                        SYS_MPROTECT,
                        regs.rax + PAGE_SIZE,
                        PAGE_SIZE,
                        3,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                36 => {
                    assert_eq!(regs.rax, 0);
                    let va = hv.load(Ordering::SeqCst) + PAGE_SIZE;
                    syscall_exit(
                        SYS_MADVISE,
                        va,
                        PAGE_SIZE,
                        MADV_DONTNEED as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                37 => {
                    assert_eq!(regs.rax, 0);
                    let va = hv.load(Ordering::SeqCst) + PAGE_SIZE;
                    syscall_exit(
                        SYS_MADVISE,
                        va,
                        PAGE_SIZE,
                        MADV_NORMAL as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                38 => {
                    assert_eq!(regs.rax, 0);
                    let va = hv.load(Ordering::SeqCst) + PAGE_SIZE;
                    syscall_exit(SYS_MADVISE, va, PAGE_SIZE, MADV_FREE as u64, 0, 0, 0, regs)
                }
                39 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_MUNMAP,
                        hv.load(Ordering::SeqCst),
                        512 * 1024 * 1024,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                40 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_MMAP,
                        0,
                        8192,
                        3,
                        MAP_PRIV_ANON | MAP_STACK | MAP_POPULATE,
                        u64::MAX,
                        0,
                        regs,
                    )
                }
                // Domain 3 (timers + poll/ppoll)
                41 => {
                    assert!(regs.rax > 0);
                    syscall_exit(
                        SYS_CLOCK_GETTIME,
                        CLOCK_MONOTONIC as u64,
                        SCRATCH_VA + 960,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                42 => {
                    assert_eq!(regs.rax, 0);
                    let ts = TimeSpec {
                        tv_sec: 0,
                        tv_nsec: 1_000_000,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 960, &ts.to_le_bytes())
                        .unwrap();
                    syscall_exit(SYS_NANOSLEEP, SCRATCH_VA + 960, 0, 0, 0, 0, 0, regs)
                }
                43 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_EVENTFD2, 1, 0, 0, 0, 0, 0, regs)
                }
                44 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    ef.store(fd, Ordering::SeqCst);
                    let pfds = [
                        PollFd {
                            fd,
                            events: POLLIN as i16,
                            revents: 0,
                        },
                        PollFd {
                            fd: -1,
                            events: POLLIN as i16,
                            revents: 0x55,
                        },
                        PollFd {
                            fd: 999,
                            events: POLLIN as i16,
                            revents: 0,
                        },
                    ];
                    let mut raw = [0u8; 3 * POLLFD_SIZE];
                    for (i, p) in pfds.iter().enumerate() {
                        raw[i * POLLFD_SIZE..(i + 1) * POLLFD_SIZE]
                            .copy_from_slice(&p.to_le_bytes());
                    }
                    mem.copy_to_user(asid, SCRATCH_VA + 1000, &raw).unwrap();
                    syscall_exit(SYS_POLL, SCRATCH_VA + 1000, 3, 0, 0, 0, 0, regs)
                }
                45 => {
                    assert_eq!(regs.rax, 2);
                    let mut raw = [0u8; 3 * POLLFD_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 1000, &mut raw)
                        .unwrap();
                    let r0 = PollFd::from_le_bytes(raw[0..8].try_into().unwrap());
                    let r1 = PollFd::from_le_bytes(raw[8..16].try_into().unwrap());
                    let r2 = PollFd::from_le_bytes(raw[16..24].try_into().unwrap());
                    assert_eq!(r0.fd, ef.load(Ordering::SeqCst));
                    assert_eq!(r0.events, POLLIN as i16);
                    assert_ne!(r0.revents & POLLIN as i16, 0);
                    assert_eq!(r1.fd, -1);
                    assert_eq!(r1.events, POLLIN as i16);
                    assert_eq!(r1.revents, 0);
                    assert_eq!(r2.fd, 999);
                    assert_ne!(r2.revents & POLLNVAL as i16, 0);
                    let p = PollFd {
                        fd: p0.load(Ordering::SeqCst),
                        events: POLLIN as i16,
                        revents: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 1000, &p.to_le_bytes())
                        .unwrap();
                    let ts = TimeSpec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 960, &ts.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_PPOLL,
                        SCRATCH_VA + 1000,
                        1,
                        SCRATCH_VA + 960,
                        0,
                        8,
                        0,
                        regs,
                    )
                }
                // Domain 4 (processes + threads + rseq)
                46 => {
                    assert_eq!(regs.rax, 0);
                    let rs = [0u8; RSEQ_ABI_SIZE as usize];
                    mem.copy_to_user(asid, SCRATCH_VA + 1024, &rs).unwrap();
                    syscall_exit(
                        SYS_RSEQ,
                        SCRATCH_VA + 1024,
                        RSEQ_ABI_SIZE as u64,
                        0,
                        RSEQ_SIG,
                        0,
                        0,
                        regs,
                    )
                }
                47 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs)
                }
                48 => {
                    if regs.rax == 0 {
                        syscall_exit(
                            SYS_RSEQ,
                            SCRATCH_VA + 1024,
                            RSEQ_ABI_SIZE as u64,
                            RSEQ_FLAG_UNREGISTER as u64,
                            RSEQ_SIG,
                            0,
                            0,
                            regs,
                        )
                    } else {
                        cp.store(regs.rax as i32, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, regs.rax, SCRATCH_VA + 1100, 0, 0, 0, 0, regs)
                    }
                }
                49 => {
                    if asid != 1 {
                        assert_eq!(regs.rax, 0);
                        return syscall_exit(SYS_EXIT_GROUP, 11, 0, 0, 0, 0, 0, regs);
                    }
                    let child = cp.load(Ordering::SeqCst) as u64;
                    assert_eq!(regs.rax, child);
                    let mut ws = [0u8; 4];
                    mem.copy_from_user(asid, SCRATCH_VA + 1100, &mut ws)
                        .unwrap();
                    assert_eq!((i32::from_le_bytes(ws) >> 8) & 0xFF, 11);
                    let ca = CloneArgs {
                        flags: CLONE_VM
                            | CLONE_FILES
                            | CLONE_SIGHAND
                            | CLONE_THREAD
                            | CLONE_CHILD_SETTID
                            | CLONE_CHILD_CLEARTID,
                        pidfd: 0,
                        child_tid: SCRATCH_VA + 1120,
                        parent_tid: 0,
                        exit_signal: 0,
                        stack: SCRATCH_VA + 0x2000,
                        stack_size: 0x1000,
                        tls: 0,
                        set_tid: 0,
                        set_tid_size: 0,
                        cgroup: 0,
                    };
                    let mut cab = [0u8; 88];
                    cab[0..8].copy_from_slice(&ca.flags.to_le_bytes());
                    cab[16..24].copy_from_slice(&ca.child_tid.to_le_bytes());
                    cab[40..48].copy_from_slice(&ca.stack.to_le_bytes());
                    cab[48..56].copy_from_slice(&ca.stack_size.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 1200, &cab).unwrap();
                    syscall_exit(SYS_CLONE3, SCRATCH_VA + 1200, 88, 0, 0, 0, 0, regs)
                }
                50 => {
                    // Thread exits immediately; parent continues to sockets.
                    if regs.rax == 0 {
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, 0, regs)
                    } else {
                        syscall_exit(
                            SYS_SOCKET,
                            AF_INET as u64,
                            (SOCK_STREAM | SOCK_NONBLOCK) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                }
                // Domain 5 (sockets: TCP + UDP over SocketStack)
                51 => {
                    if regs.rax == 0 {
                        return syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, 0, regs);
                    }
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    tf.store(fd, Ordering::SeqCst);
                    let sa = SockAddrIn::from_v4(SocketAddrV4::new(SERVER_IP, 9000));
                    mem.copy_to_user(asid, SCRATCH_VA + 1400, &sa.to_bytes())
                        .unwrap();
                    syscall_exit(SYS_CONNECT, fd as u64, SCRATCH_VA + 1400, 16, 0, 0, 0, regs)
                }
                52 => {
                    assert!(regs.rax == 0 || regs.rax == Errno::EINPROGRESS.to_linux_ret());
                    syscall_exit(
                        SYS_SOCKET,
                        AF_INET as u64,
                        (SOCK_DGRAM | SOCK_NONBLOCK) as u64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                53 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    uf.store(fd, Ordering::SeqCst);
                    let sa = SockAddrIn::from_v4(SocketAddrV4::new(SERVER_IP, 9001));
                    mem.copy_to_user(asid, SCRATCH_VA + 1420, &sa.to_bytes())
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 1440, b"lx31-udp")
                        .unwrap();
                    syscall_exit(
                        SYS_SENDTO,
                        fd as u64,
                        SCRATCH_VA + 1440,
                        8,
                        0,
                        SCRATCH_VA + 1420,
                        16,
                        regs,
                    )
                }
                54 => {
                    assert_eq!(regs.rax, 8);
                    syscall_exit(
                        SYS_RECVFROM,
                        uf.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 1460,
                        16,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                55 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 1460, &mut b).unwrap();
                    assert_eq!(&b, b"lx31-udp");
                    mem.copy_to_user(asid, SCRATCH_VA + 1500, b"lx31-tcp")
                        .unwrap();
                    syscall_exit(
                        SYS_SENDTO,
                        tf.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 1500,
                        8,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                56 => {
                    assert_eq!(regs.rax, 8);
                    syscall_exit(
                        SYS_RECVFROM,
                        tf.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 1520,
                        16,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                57 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 1520, &mut b).unwrap();
                    assert_eq!(&b, b"lx31-tcp");
                    syscall_exit(
                        SYS_CLOSE,
                        p0.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                58 => syscall_exit(
                    SYS_CLOSE,
                    p1.load(Ordering::SeqCst) as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                    regs,
                ),
                59 => syscall_exit(
                    SYS_CLOSE,
                    ef.load(Ordering::SeqCst) as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                    regs,
                ),
                60 => syscall_exit(
                    SYS_CLOSE,
                    tf.load(Ordering::SeqCst) as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                    regs,
                ),
                61 => syscall_exit(
                    SYS_CLOSE,
                    uf.load(Ordering::SeqCst) as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                    regs,
                ),
                _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
            }
        }),
    );

    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(300),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(7)).unwrap();
    kernel.attach_net(client_stack);
    let code = kernel.run().unwrap();
    assert_eq!(code, 0);
    assert_eq!(&*got_udp.lock().unwrap(), b"lx31-udp");
    assert_eq!(&*got_tcp.lock().unwrap(), b"lx31-tcp");
}

#[test]
fn agent_kernel_rseq_abort_on_signal_delivers_sigsegv() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let pstep = Arc::new(AtomicUsize::new(0));
    let cstep = Arc::new(AtomicUsize::new(0));
    let ps = pstep.clone();
    let cs = cstep.clone();
    let child_pid = Arc::new(AtomicU64::new(0));
    let cp = child_pid.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid == 1 {
                match ps.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    ),
                    1 => {
                        assert_eq!(regs.rax, SCRATCH_VA);
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        let child = regs.rax;
                        cp.store(child, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, child, SCRATCH_VA + 64, 0, 0, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(regs.rax, cp.load(Ordering::SeqCst));
                        let mut ws = [0u8; 4];
                        mem.copy_from_user(asid, SCRATCH_VA + 64, &mut ws).unwrap();
                        let status = i32::from_le_bytes(ws);
                        assert_eq!(
                            status & 0x7F,
                            11,
                            "child must be killed by SIGSEGV, got status={status:#x}"
                        );
                        syscall_exit(SYS_EXIT_GROUP, 139, 0, 0, 0, 0, 0, regs)
                    }
                }
            } else {
                let child_va = SCRATCH_VA + 0x2000;
                match cs.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        child_va,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    ),
                    1 => {
                        assert_eq!(regs.rax, child_va);
                        let rs = [0u8; RSEQ_ABI_SIZE as usize];
                        mem.copy_to_user(asid, child_va, &rs).unwrap();
                        syscall_exit(
                            SYS_RSEQ,
                            child_va,
                            RSEQ_ABI_SIZE as u64,
                            0,
                            RSEQ_SIG,
                            0,
                            0,
                            regs,
                        )
                    }
                    2 => {
                        assert_eq!(regs.rax, 0);
                        // Corrupt rseq_cs AFTER registration to trigger abort error on signal delivery.
                        mem.copy_to_user(asid, child_va + 8, &0x1234_5679u64.to_le_bytes())
                            .unwrap();
                        syscall_exit(
                            SYS_KILL,
                            cp.load(Ordering::SeqCst).max(2),
                            SIGUSR1 as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 1, 0, 0, 0, 0, 0, regs),
                }
            }
        }),
    );

    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(3)).unwrap();
    let code = kernel.run().unwrap();
    assert_eq!(
        code, 139,
        "malformed rseq_cs on signal delivery must terminate child with SIGSEGV"
    );
}

#[test]
fn agent_kernel_pt_interp_dynamic_elf_load() {
    let interp_path = b"/ld.so\0";
    let ld_elf = make_elf64(
        ET_DYN,
        0x200,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0, 0x400, 0x400, 0x1000)],
        &[0x90; 0x400],
    );
    let mut payload = vec![0x90u8; 0x400];
    payload[..interp_path.len()].copy_from_slice(interp_path);
    let main_elf = make_elf64(
        ET_DYN,
        0x1300,
        &[
            (
                PT_INTERP,
                PF_R,
                0x1000,
                0x1000,
                interp_path.len() as u64,
                interp_path.len() as u64,
                1,
            ),
            (PT_LOAD, PF_R | PF_X, 0, 0, 0x1400, 0x1400, 0x1000),
        ],
        &payload,
    );

    let blk = build_snapfs(&[("/ld.so", &ld_elf), ("/app", &main_elf)]);
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let mut fs = SnapFs::open(blk, layout, None, 16, false)
        .unwrap()
        .expect("mount SnapFS");
    let app_handle = fs.lookup_path(b"/app").unwrap();

    let mut frame = MockFrame::new(MockConfig {
        user_untyped_len: 4 * 1024 * 1024,
        pt_quota_frames: 256,
        ..MockConfig::default()
    });
    let (base, len) = frame.user_space().untyped_ram_range();
    let mut alloc = FrameAllocator::new(base, len).unwrap();
    let mut cache = FilePageCache::new(16);
    let creds = Credentials {
        uid: 0,
        gid: 0,
        euid: 0,
        egid: 0,
    };
    let params = ExecveParams::new(b"/app", &[b"/app"], &[], creds, [0x5A; 16]);
    let (_vmas, info) = load_elf_image(
        frame.user_space_mut(),
        &mut alloc,
        &mut cache,
        &mut fs,
        1,
        app_handle.handle,
        &params,
    )
    .unwrap();

    assert_eq!(info.entry_rip, DEFAULT_INTERP_LOAD_BIAS + 0x200);
    assert_eq!(info.main_entry, DEFAULT_PIE_LOAD_BIAS + 0x1300);
    assert_eq!(info.interp_base, DEFAULT_INTERP_LOAD_BIAS);

    let read_len = (USER_STACK_TOP - info.rsp).min(4096) as usize;
    let mut stk_exact = vec![0u8; read_len];
    frame
        .user_space()
        .copy_from_user(1, info.rsp, &mut stk_exact)
        .unwrap();
    let words: Vec<u64> = stk_exact
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect();
    let mut found = [false; 4];
    for pair in words.windows(2) {
        match pair[0] {
            AT_BASE => found[0] = pair[1] == DEFAULT_INTERP_LOAD_BIAS,
            AT_ENTRY => found[1] = pair[1] == DEFAULT_PIE_LOAD_BIAS + 0x1300,
            AT_PHDR => found[2] = pair[1] == DEFAULT_PIE_LOAD_BIAS + ELF64_EHDR_SIZE as u64,
            AT_RANDOM => found[3] = pair[1] != 0,
            _ => {}
        }
    }
    assert!(
        found.iter().all(|&x| x),
        "missing expected auxv entries: {found:?}"
    );
}

#[test]
fn lx31a_dirfd_per_process_cwd_clone_fs_and_pseudo_cwd() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let pstep = Arc::new(AtomicUsize::new(0));
    let cstep = Arc::new(AtomicUsize::new(0));
    let ps = pstep.clone();
    let cs = cstep.clone();
    let dir_fd = Arc::new(AtomicI32::new(-1));
    let df = dir_fd.clone();
    let child_pid = Arc::new(AtomicU64::new(0));
    let cp = child_pid.clone();
    let thread_chdired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tc = thread_chdired.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid == 1 {
                match ps.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        0x4000,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    ),
                    1 => {
                        assert_eq!(regs.rax, SCRATCH_VA);
                        mem.copy_to_user(asid, SCRATCH_VA, b"/sub\0").unwrap();
                        syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                    }
                    2 => {
                        assert_eq!(regs.rax, 0);
                        // Open /sub with O_DIRECTORY (0o200000) and verify dirfd in *at syscalls.
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD,
                            SCRATCH_VA,
                            0o20_0000u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    3 => {
                        let fd = regs.rax as i32;
                        assert!(fd >= 3);
                        df.store(fd, Ordering::SeqCst);
                        mem.copy_to_user(asid, SCRATCH_VA + 16, b"item\0").unwrap();
                        syscall_exit(
                            SYS_OPENAT,
                            fd as u64,
                            SCRATCH_VA + 16,
                            (O_RDWR | O_CREAT) as u64,
                            0o644,
                            0,
                            0,
                            regs,
                        )
                    }
                    4 => {
                        let f = regs.rax as i32;
                        assert!(f >= 3);
                        syscall_exit(SYS_CLOSE, f as u64, 0, 0, 0, 0, 0, regs)
                    }
                    5 => {
                        // newfstatat relative to dirfd
                        syscall_exit(
                            SYS_NEWFSTATAT,
                            df.load(Ordering::SeqCst) as u64,
                            SCRATCH_VA + 16,
                            SCRATCH_VA + 128,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    6 => {
                        assert_eq!(regs.rax, 0);
                        // newfstatat AT_EMPTY_PATH on dirfd must report S_IFDIR (0o040000)
                        mem.copy_to_user(asid, SCRATCH_VA + 32, b"\0").unwrap();
                        syscall_exit(
                            SYS_NEWFSTATAT,
                            df.load(Ordering::SeqCst) as u64,
                            SCRATCH_VA + 32,
                            SCRATCH_VA + 128,
                            0x1000,
                            0,
                            0,
                            regs,
                        )
                    }
                    7 => {
                        assert_eq!(regs.rax, 0);
                        let mut st = [0u8; STAT_SIZE_BYTES];
                        mem.copy_from_user(asid, SCRATCH_VA + 128, &mut st).unwrap();
                        let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
                        assert_eq!(
                            mode & S_IFMT,
                            0o040_000,
                            "dirfd AT_EMPTY_PATH must be S_IFDIR"
                        );
                        // faccessat AT_EMPTY_PATH on dirfd must succeed
                        syscall_exit(
                            SYS_FACCESSAT2,
                            df.load(Ordering::SeqCst) as u64,
                            SCRATCH_VA + 32,
                            F_OK as u64,
                            0x1000,
                            0,
                            0,
                            regs,
                        )
                    }
                    8 => {
                        assert_eq!(regs.rax, 0);
                        // readlinkat relative to dirfd on regular file returns EINVAL
                        syscall_exit(
                            SYS_READLINKAT,
                            df.load(Ordering::SeqCst) as u64,
                            SCRATCH_VA + 16,
                            SCRATCH_VA + 512,
                            64,
                            0,
                            0,
                            regs,
                        )
                    }
                    9 => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        // Fork child that chdirs to /sub; parent cwd must stay "/".
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs)
                    }
                    10 => {
                        let pid = regs.rax;
                        cp.store(pid, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, pid, SCRATCH_VA + 256, 0, 0, 0, 0, regs)
                    }
                    11 => {
                        assert_eq!(regs.rax, cp.load(Ordering::SeqCst));
                        let mut ws = [0u8; 4];
                        mem.copy_from_user(asid, SCRATCH_VA + 256, &mut ws).unwrap();
                        assert_eq!((i32::from_le_bytes(ws) >> 8) & 0xFF, 0);
                        syscall_exit(SYS_GETCWD, SCRATCH_VA + 300, 64, 0, 0, 0, 0, regs)
                    }
                    12 => {
                        assert_eq!(regs.rax, 2, "parent cwd must stay / after fork child chdir");
                        let mut b = [0u8; 2];
                        mem.copy_from_user(asid, SCRATCH_VA + 300, &mut b).unwrap();
                        assert_eq!(&b, b"/\0");
                        // chdir("/proc") + relative newfstatat("self/exe") + chdir("/dev/null") -> ENOTDIR
                        mem.copy_to_user(asid, SCRATCH_VA + 400, b"/proc\0")
                            .unwrap();
                        syscall_exit(SYS_CHDIR, SCRATCH_VA + 400, 0, 0, 0, 0, 0, regs)
                    }
                    13 => {
                        assert_eq!(regs.rax, 0);
                        mem.copy_to_user(asid, SCRATCH_VA + 416, b"self/exe\0")
                            .unwrap();
                        syscall_exit(
                            SYS_NEWFSTATAT,
                            AT_FDCWD,
                            SCRATCH_VA + 416,
                            SCRATCH_VA + 128,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    14 => {
                        assert_eq!(regs.rax, 0);
                        mem.copy_to_user(asid, SCRATCH_VA + 432, b"/dev/null\0")
                            .unwrap();
                        syscall_exit(SYS_CHDIR, SCRATCH_VA + 432, 0, 0, 0, 0, 0, regs)
                    }
                    15 => {
                        assert_eq!(regs.rax, Errno::ENOTDIR.to_linux_ret());
                        // Spawn CLONE_FS child (shares cwd) -> chdir("/sub") updates parent too!
                        let ca = CloneArgs {
                            flags: linux_abi::process::CLONE_FS
                                | linux_abi::process::CLONE_FILES
                                | linux_abi::process::CLONE_SIGHAND
                                | CLONE_VM
                                | CLONE_THREAD,
                            pidfd: 0,
                            child_tid: 0,
                            parent_tid: 0,
                            exit_signal: 0,
                            stack: SCRATCH_VA + 0x2000,
                            stack_size: 0x1000,
                            tls: 0,
                            set_tid: 0,
                            set_tid_size: 0,
                            cgroup: 0,
                        };
                        let mut cab = [0u8; 88];
                        cab[0..8].copy_from_slice(&ca.flags.to_le_bytes());
                        cab[40..48].copy_from_slice(&ca.stack.to_le_bytes());
                        cab[48..56].copy_from_slice(&ca.stack_size.to_le_bytes());
                        mem.copy_to_user(asid, SCRATCH_VA + 600, &cab).unwrap();
                        syscall_exit(SYS_CLONE3, SCRATCH_VA + 600, 88, 0, 0, 0, 0, regs)
                    }
                    n => {
                        if regs.rsp >= SCRATCH_VA + 0x2000 && regs.rsp <= SCRATCH_VA + 0x3000 {
                            if !tc.load(Ordering::SeqCst) {
                                tc.store(true, Ordering::SeqCst);
                                return syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs);
                            }
                            assert_eq!(regs.rax, 0);
                            return syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, 0, regs);
                        }
                        if !tc.load(Ordering::SeqCst) {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0, regs);
                        }
                        if regs.rax != 5 {
                            if n > 40 {
                                panic!(
                                    "timed out waiting for CLONE_FS thread chdir; last rax={}",
                                    regs.rax
                                );
                            }
                            return syscall_exit(
                                SYS_GETCWD,
                                SCRATCH_VA + 300,
                                64,
                                0,
                                0,
                                0,
                                0,
                                regs,
                            );
                        }
                        let mut b = [0u8; 5];
                        mem.copy_from_user(asid, SCRATCH_VA + 300, &mut b).unwrap();
                        assert_eq!(&b, b"/sub\0");
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                    }
                }
            } else {
                match cs.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                    }
                }
            }
        }),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(120),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(5)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_ppoll_sigmask_immediate_wake_and_sa_onstack_restore() {
    use linux_abi::signals::{SA_ONSTACK, SA_RESTORER, SIG_SETMASK};
    use linux_abi::syscall::{SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let alt_base = 0x00A0_0000u64;
    let alt_size = 0x4000u64;
    let handler_va = 0x0040_1000u64;
    let restorer_va = 0x0040_1000u64;
    let sigusr1_bit = 1u64 << (SIGUSR1 - 1);
    let saw_handler = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sh = saw_handler.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    0x2000,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    assert_eq!(regs.rax, SCRATCH_VA);
                    syscall_exit(
                        SYS_MMAP,
                        alt_base,
                        alt_size,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    )
                }
                2 => {
                    assert_eq!(regs.rax, alt_base);
                    let mut ss = [0u8; SIGSTACK_SIZE];
                    ss[0..8].copy_from_slice(&alt_base.to_le_bytes());
                    ss[16..24].copy_from_slice(&alt_size.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA, &ss).unwrap();
                    syscall_exit(SYS_SIGALTSTACK, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    // Install SIGUSR1 handler with SA_ONSTACK | SA_RESTORER.
                    let mut sa = [0u8; 32];
                    sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                    sa[8..16].copy_from_slice(&(SA_ONSTACK | SA_RESTORER).to_le_bytes());
                    sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &sa).unwrap();
                    syscall_exit(
                        SYS_RT_SIGACTION,
                        SIGUSR1 as u64,
                        SCRATCH_VA + 64,
                        0,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    // Block SIGUSR1.
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &sigusr1_bit.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_RT_SIGPROCMASK,
                        SIG_SETMASK as u64,
                        SCRATCH_VA + 128,
                        0,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    // Raise SIGUSR1 while blocked (stays pending).
                    syscall_exit(SYS_KILL, 1, SIGUSR1 as u64, 0, 0, 0, 0, regs)
                }
                6 => {
                    assert_eq!(regs.rax, 0);
                    // Open pipe so ppoll has a non-ready fd.
                    syscall_exit(SYS_PIPE2, SCRATCH_VA + 160, 0, 0, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    let mut fds = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 160, &mut fds)
                        .unwrap();
                    let rfd = i32::from_le_bytes(fds[0..4].try_into().unwrap());
                    let pfd = PollFd {
                        fd: rfd,
                        events: POLLIN as i16,
                        revents: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 200, &pfd.to_le_bytes())
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 220, &0u64.to_le_bytes())
                        .unwrap();
                    // ppoll with timeout = NULL and sigmask = 0 must wake IMMEDIATELY with -EINTR!
                    syscall_exit(
                        SYS_PPOLL,
                        SCRATCH_VA + 200,
                        1,
                        0,
                        SCRATCH_VA + 220,
                        8,
                        0,
                        regs,
                    )
                }
                8 => {
                    // We are now inside the SA_ONSTACK SIGUSR1 handler!
                    assert!(
                    regs.rsp >= alt_base && regs.rsp < alt_base + alt_size,
                    "SA_ONSTACK handler rsp={:#x} must be inside alt stack [{alt_base:#x}, {:#x})",
                    regs.rsp,
                    alt_base + alt_size
                );
                    assert_eq!(regs.rdi, SIGUSR1 as u64);
                    sh.store(true, Ordering::SeqCst);
                    // Attempting to change sigaltstack while on alt stack must return EPERM.
                    syscall_exit(
                        SYS_SIGALTSTACK,
                        SCRATCH_VA,
                        SCRATCH_VA + 300,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                9 => {
                    assert_eq!(regs.rax, Errno::EPERM.to_linux_ret());
                    // Query old_ss (ss_va == 0) must report SS_ONSTACK.
                    syscall_exit(SYS_SIGALTSTACK, 0, SCRATCH_VA + 300, 0, 0, 0, 0, regs)
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    let mut old = [0u8; SIGSTACK_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA + 300, &mut old)
                        .unwrap();
                    let flags = i32::from_le_bytes(old[8..12].try_into().unwrap());
                    assert_ne!(flags & linux_abi::SS_ONSTACK, 0);
                    // Simulate handler `ret` popping pretcode so `sa_restorer` sees frame_va + 8.
                    regs.rsp += 8;
                    syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, 0, regs)
                }
                11 => {
                    assert_eq!(regs.rax, Errno::EINTR.to_linux_ret());
                    // Confirm SIGUSR1 is blocked again after rt_sigreturn.
                    syscall_exit(
                        SYS_RT_SIGPROCMASK,
                        SIG_SETMASK as u64,
                        0,
                        SCRATCH_VA + 360,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                _ => {
                    assert_eq!(regs.rax, 0);
                    let mut cur = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 360, &mut cur)
                        .unwrap();
                    assert_eq!(
                        u64::from_le_bytes(cur),
                        sigusr1_bit,
                        "ppoll original sigmask must be restored after handler returns"
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(11)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(saw_handler.load(Ordering::SeqCst));
}

#[test]
fn lx31a_map_denywrite_unfaulted_file_mmap_erange_and_madvise_enomem() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let data = vec![0xAAu8; 8192];
    let blk = build_snapfs(&[("/init", &init_elf), ("/buf", &data)]);
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let fbuf_va = Arc::new(AtomicU64::new(0));
    let fv = fbuf_va.clone();
    let bfd = Arc::new(AtomicI32::new(-1));
    let bf = bfd.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    assert_eq!(regs.rax, SCRATCH_VA);
                    // getcwd(buf, 0) must return ERANGE.
                    syscall_exit(SYS_GETCWD, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, Errno::ERANGE.to_linux_ret());
                    // madvise on unmapped range must return ENOMEM even for hint-only MADV_NORMAL.
                    syscall_exit(
                        SYS_MADVISE,
                        0x2000_0000,
                        PAGE_SIZE,
                        MADV_NORMAL as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                3 => {
                    assert_eq!(regs.rax, Errno::ENOMEM.to_linux_ret());
                    mem.copy_to_user(asid, SCRATCH_VA, b"/buf\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        O_RDWR as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    bf.store(fd, Ordering::SeqCst);
                    // MAP_DENYWRITE (0x0800) on file-backed MAP_PRIVATE mapping must succeed.
                    syscall_exit(SYS_MMAP, 0, 8192, 3, 0x02 | 0x0800, fd as u64, 0, regs)
                }
                5 => {
                    assert!(regs.rax > 0);
                    fv.store(regs.rax, Ordering::SeqCst);
                    // Write newfstatat output directly into unfaulted MAP_PRIVATE file-backed page!
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        regs.rax,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(
                        regs.rax, 0,
                        "newfstatat into unfaulted file-mmap must succeed"
                    );
                    // Write getrusage output directly into second unfaulted file-mmap page!
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_SELF as u64,
                        fv.load(Ordering::SeqCst) + PAGE_SIZE,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(
                        regs.rax, 0,
                        "getrusage into unfaulted file-mmap must succeed"
                    );
                    let mut ru = [0u8; RUSAGE_SIZE];
                    mem.copy_from_user(asid, fv.load(Ordering::SeqCst) + PAGE_SIZE, &mut ru)
                        .unwrap();
                    let tv_sec = i64::from_le_bytes(ru[0..8].try_into().unwrap());
                    let tv_usec = i64::from_le_bytes(ru[8..16].try_into().unwrap());
                    assert!(tv_sec >= 0 && (0..1_000_000).contains(&tv_usec));
                    syscall_exit(
                        SYS_CLOSE,
                        bf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(60),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(9)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_pseudo_cwd_no_leak_into_snapfs() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    assert_eq!(regs.rax, SCRATCH_VA);
                    mem.copy_to_user(asid, SCRATCH_VA, b"/pd\0").unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"f\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert!(regs.rax >= 3);
                    syscall_exit(SYS_CLOSE, regs.rax, 0, 0, 0, 0, 0, regs)
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"/proc\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 32, 0, 0, 0, 0, 0, regs)
                }
                6 => {
                    assert_eq!(regs.rax, 0);
                    // unlink("f") from /proc must fail with ENOENT and NOT delete /pd/f!
                    syscall_exit(
                        linux_abi::syscall::SYS_UNLINKAT,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                    // openat("f", O_CREAT | O_RDWR) from /proc must fail with ENOENT.
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                    // mkdirat("sub2") from /proc must fail with EROFS.
                    mem.copy_to_user(asid, SCRATCH_VA + 48, b"sub2\0").unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 48, 0o755, 0, 0, 0, regs)
                }
                9 => {
                    assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                    // Relative "self/exe" via newfstatat works; "../pd/f" escapes /proc to /pd/f.
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"../pd/f\0")
                        .unwrap();
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 128,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                10 => {
                    assert_eq!(regs.rax, 0, "/pd/f must still exist after /proc ops");
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"/\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 80, 0, 0, 0, 0, 0, regs)
                }
                11 => {
                    assert_eq!(regs.rax, 0);
                    // Confirm relative "proc/self/exe" from "/" works via classify_at_path.
                    mem.copy_to_user(asid, SCRATCH_VA + 96, b"proc/self/exe\0")
                        .unwrap();
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA + 96,
                        SCRATCH_VA + 128,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                _ => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(50),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(21)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_relative_execve_uses_cwd_and_resets_altstack() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let sub_elf = make_elf64(
        ET_EXEC,
        0x40_2000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_2000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let root_elf = make_elf64(
        ET_EXEC,
        0x40_3000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_3000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );

    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let blk = MemBlk {
        disk: Rc::new(RefCell::new(vec![0u8; (TOTAL_BLOCKS as usize) * 4096])),
        blocks: TOTAL_BLOCKS,
    };
    {
        let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 1000, false).unwrap();
        let root = fs.root();
        let ih = fs
            .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(ih, 0, &init_elf, 1000).unwrap();
        let rh = fs
            .create(root, b"run", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(rh, 0, &root_elf, 1000).unwrap();
        let sub = fs
            .mkdir(root, b"sub", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let sh = fs
            .create(sub, b"run", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(sh, 0, &sub_elf, 1000).unwrap();
        fs.sync(1000).unwrap();
    }

    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    // Install alt_stack so we can verify execve resets it to SS_DISABLE.
                    let mut ss = [0u8; SIGSTACK_SIZE];
                    ss[0..8].copy_from_slice(&0x00A0_0000u64.to_le_bytes());
                    ss[16..24].copy_from_slice(&0x4000u64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA, &ss).unwrap();
                    syscall_exit(SYS_SIGALTSTACK, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"/sub\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 16, 0, 0, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"./run\0").unwrap();
                    syscall_exit(
                        linux_abi::syscall::SYS_EXECVE,
                        SCRATCH_VA + 32,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    // Must have executed /sub/run (entry 0x40_2000), NOT /run (0x40_3000)!
                    assert_eq!(regs.rip, 0x40_2000, "relative execve must run /sub/run");
                    syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, SCRATCH_VA);
                    syscall_exit(SYS_SIGALTSTACK, 0, SCRATCH_VA, 0, 0, 0, 0, regs)
                }
                _ => {
                    assert_eq!(regs.rax, 0);
                    let mut old = [0u8; SIGSTACK_SIZE];
                    mem.copy_from_user(asid, SCRATCH_VA, &mut old).unwrap();
                    assert_eq!(
                        i32::from_le_bytes(old[8..12].try_into().unwrap()),
                        SS_DISABLE,
                        "execve must reset sigaltstack to SS_DISABLE"
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(40),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(23)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_nested_altstack_overflow_sigsegv_preserves_canary() {
    use linux_abi::signals::{SA_NODEFER, SA_ONSTACK, SA_RESTORER};
    use linux_abi::syscall::SYS_RT_SIGACTION;

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let pstep = Arc::new(AtomicUsize::new(0));
    let cstep = Arc::new(AtomicUsize::new(0));
    let ps = pstep.clone();
    let cs = cstep.clone();
    let child_pid = Arc::new(AtomicU64::new(0));
    let cp = child_pid.clone();
    let canary_va = 0x00B0_0000u64;
    let alt_base = 0x00B0_1000u64;
    let alt_size = 0x1000u64;

    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid == 1 {
                match ps.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs),
                    2 => {
                        cp.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, regs.rax, SCRATCH_VA + 64, 0, 0, 0, 0, regs)
                    }
                    _ => {
                        let mut ws = [0u8; 4];
                        mem.copy_from_user(asid, SCRATCH_VA + 64, &mut ws).unwrap();
                        assert_eq!(i32::from_le_bytes(ws) & 0x7F, 11);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                    }
                }
            } else {
                match cs.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        canary_va,
                        0x2000,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    ),
                    1 => {
                        // Fill canary page below alt_base with 0xCC.
                        mem.copy_to_user(asid, canary_va, &[0xCCu8; 64]).unwrap();
                        let mut ss = [0u8; SIGSTACK_SIZE];
                        ss[0..8].copy_from_slice(&alt_base.to_le_bytes());
                        ss[16..24].copy_from_slice(&alt_size.to_le_bytes());
                        mem.copy_to_user(asid, alt_base, &ss).unwrap();
                        syscall_exit(SYS_SIGALTSTACK, alt_base, 0, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        assert_eq!(regs.rax, 0);
                        let mut sa = [0u8; 32];
                        sa[0..8].copy_from_slice(&0x0040_1000u64.to_le_bytes());
                        sa[8..16].copy_from_slice(
                            &(SA_ONSTACK | SA_NODEFER | SA_RESTORER).to_le_bytes(),
                        );
                        sa[16..24].copy_from_slice(&0x0040_1000u64.to_le_bytes());
                        mem.copy_to_user(asid, alt_base + 64, &sa).unwrap();
                        syscall_exit(
                            SYS_RT_SIGACTION,
                            SIGUSR1 as u64,
                            alt_base + 64,
                            0,
                            8,
                            0,
                            0,
                            regs,
                        )
                    }
                    3 => {
                        assert_eq!(regs.rax, 0);
                        // Place rsp inside alt_stack right near `alt_base` so a nested frame overflows!
                        regs.rsp = alt_base + 0x100;
                        syscall_exit(
                            SYS_KILL,
                            cp.load(Ordering::SeqCst).max(2),
                            SIGUSR1 as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        // Canary below alt_base must NEVER be touched!
                        let mut c = [0u8; 64];
                        mem.copy_from_user(asid, canary_va, &mut c).unwrap();
                        assert!(
                            c.iter().all(|&b| b == 0xCC),
                            "nested altstack overflow corrupted canary!"
                        );
                        syscall_exit(SYS_EXIT_GROUP, 1, 0, 0, 0, 0, 0, regs)
                    }
                }
            }
        }),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(60),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(29)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_ppoll_zero_timeout_pending_signal_eintr() {
    use linux_abi::signals::{SA_RESTORER, SIG_SETMASK};
    use linux_abi::syscall::{SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let sigusr1_bit = 1u64 << (SIGUSR1 - 1);

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    let mut sa = [0u8; 32];
                    sa[0..8].copy_from_slice(&0x0040_1000u64.to_le_bytes());
                    sa[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
                    sa[16..24].copy_from_slice(&0x0040_1000u64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA, &sa).unwrap();
                    syscall_exit(
                        SYS_RT_SIGACTION,
                        SIGUSR1 as u64,
                        SCRATCH_VA,
                        0,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                2 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &sigusr1_bit.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_RT_SIGPROCMASK,
                        SIG_SETMASK as u64,
                        SCRATCH_VA + 64,
                        0,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                3 => syscall_exit(SYS_KILL, 1, SIGUSR1 as u64, 0, 0, 0, 0, regs),
                4 => syscall_exit(SYS_PIPE2, SCRATCH_VA + 96, 0, 0, 0, 0, 0, regs),
                5 => {
                    let mut fds = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 96, &mut fds).unwrap();
                    let rfd = i32::from_le_bytes(fds[0..4].try_into().unwrap());
                    let pfd = PollFd {
                        fd: rfd,
                        events: POLLIN as i16,
                        revents: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &pfd.to_le_bytes())
                        .unwrap();
                    let zero_ts = TimeSpec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 144, &zero_ts.to_le_bytes())
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 160, &0u64.to_le_bytes())
                        .unwrap();
                    // Zero timeout ppoll with deliverable pending signal under temp mask -> EINTR + handler!
                    syscall_exit(
                        SYS_PPOLL,
                        SCRATCH_VA + 128,
                        1,
                        SCRATCH_VA + 144,
                        SCRATCH_VA + 160,
                        8,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(
                        regs.rdi, SIGUSR1 as u64,
                        "ppoll zero-timeout must invoke handler"
                    );
                    regs.rsp += 8;
                    syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, Errno::EINTR.to_linux_ret());
                    syscall_exit(
                        SYS_RT_SIGPROCMASK,
                        SIG_SETMASK as u64,
                        0,
                        SCRATCH_VA + 200,
                        8,
                        0,
                        0,
                        regs,
                    )
                }
                _ => {
                    let mut cur = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 200, &mut cur)
                        .unwrap();
                    assert_eq!(u64::from_le_bytes(cur), sigusr1_bit);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(60),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(31)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_rename_dest_dev_shm_trailing_slash_and_statx() {
    use linux_abi::syscall::{SYS_RENAME, SYS_RENAMEAT, SYS_STATX, SYS_UNLINKAT};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let blk = MemBlk {
        disk: Rc::new(RefCell::new(vec![0u8; (TOTAL_BLOCKS as usize) * 4096])),
        blocks: TOTAL_BLOCKS,
    };
    {
        let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 1000, false).unwrap();
        let root = fs.root();
        let ih = fs
            .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(ih, 0, &init_elf, 1000).unwrap();
        let _dev = fs
            .mkdir(root, b"dev", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.sync(1000).unwrap();
    }
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let real_dfd = Arc::new(AtomicI32::new(-1));
    let rd = real_dfd.clone();
    let shm_fd = Arc::new(AtomicI32::new(-1));
    let sf = shm_fd.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    // statx on relative "proc/self/stat" from "/" succeeds.
                    mem.copy_to_user(asid, SCRATCH_VA, b"proc/self/stat\0")
                        .unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA,
                        0,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                2 => {
                    assert_eq!(regs.rax, 0);
                    // Trailing slash on non-dir pseudo node "/dev/null/" -> ENOTDIR.
                    mem.copy_to_user(asid, SCRATCH_VA, b"/dev/null/\0").unwrap();
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        SCRATCH_VA + 512,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                3 => {
                    assert_eq!(regs.rax, Errno::ENOTDIR.to_linux_ret());
                    // Create /pd, /pd/r1, /pd/r2, /pd/f and open /pd as dirfd.
                    mem.copy_to_user(asid, SCRATCH_VA, b"/pd\0").unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA,
                        0o20_0000u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rd.store(fd, Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"r1\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        fd as u64,
                        SCRATCH_VA + 16,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                6 => syscall_exit(SYS_CLOSE, regs.rax, 0, 0, 0, 0, 0, regs),
                7 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"r2\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 32,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                8 => syscall_exit(SYS_CLOSE, regs.rax, 0, 0, 0, 0, 0, regs),
                9 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 48, b"f\0").unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 48,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                10 => syscall_exit(SYS_CLOSE, regs.rax, 0, 0, 0, 0, 0, regs),
                11 => {
                    // chdir("/pd") then chdir("/dev"); unlink("f") -> ENOENT leaving /pd/f intact!
                    syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                12 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/dev\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 64, 0, 0, 0, 0, 0, regs)
                }
                13 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_UNLINKAT, AT_FDCWD, SCRATCH_VA + 48, 0, 0, 0, 0, regs)
                }
                14 => {
                    assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                    // Create real SnapFS /dev/shm/x and write/read it!
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"/dev/shm\0")
                        .unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 64, 0o755, 0, 0, 0, regs)
                }
                15 => {
                    assert_eq!(regs.rax, Errno::EEXIST.to_linux_ret());
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 80, 0o755, 0, 0, 0, regs)
                }
                16 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, b"/dev/shm/x\0")
                        .unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 96,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                17 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3, "real SnapFS /dev/shm/x open must succeed");
                    sf.store(fd, Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"shm-ok").unwrap();
                    syscall_exit(SYS_WRITE, fd as u64, SCRATCH_VA + 128, 6, 0, 0, 0, regs)
                }
                18 => {
                    assert_eq!(regs.rax, 6);
                    syscall_exit(
                        SYS_CLOSE,
                        sf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                19 => {
                    // chdir("/proc"); statx AT_EMPTY_PATH succeeds; rename & renameat into /proc fail!
                    mem.copy_to_user(asid, SCRATCH_VA + 144, b"/proc\0")
                        .unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 144, 0, 0, 0, 0, 0, regs)
                }
                20 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 160, b"\0").unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 160,
                        0x1000,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                21 => {
                    assert_eq!(regs.rax, 0, "statx AT_EMPTY_PATH in /proc must succeed");
                    mem.copy_to_user(asid, SCRATCH_VA + 176, b"/pd/r1\0")
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 192, b"g\0").unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 176,
                        SCRATCH_VA + 192,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                22 => {
                    assert_eq!(
                        regs.rax,
                        Errno::ENOENT.to_linux_ret(),
                        "rename(/pd/r1, g) from /proc must fail closed"
                    );
                    mem.copy_to_user(asid, SCRATCH_VA + 208, b"g2\0").unwrap();
                    syscall_exit(
                        SYS_RENAMEAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 32,
                        AT_FDCWD,
                        SCRATCH_VA + 208,
                        0,
                        0,
                        regs,
                    )
                }
                23 => {
                    assert_eq!(
                        regs.rax,
                        Errno::ENOENT.to_linux_ret(),
                        "renameat(realdirfd, r2, AT_FDCWD, g2) from /proc must fail closed"
                    );
                    // Confirm /pd/r1, /pd/r2, and /pd/f still exist.
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 16,
                        SCRATCH_VA + 512,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                24 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 32,
                        SCRATCH_VA + 512,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                25 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        rd.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 48,
                        SCRATCH_VA + 512,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                _ => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(37)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_execve_renamed_cwd_and_edge_errors() {
    use linux_abi::syscall::{SYS_EXECVE, SYS_RENAME};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let sub_elf = make_elf64(
        ET_EXEC,
        0x40_2000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_2000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let blk = MemBlk {
        disk: Rc::new(RefCell::new(vec![0u8; (TOTAL_BLOCKS as usize) * 4096])),
        blocks: TOTAL_BLOCKS,
    };
    {
        let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 1000, false).unwrap();
        let root = fs.root();
        let ih = fs
            .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(ih, 0, &init_elf, 1000).unwrap();
        let sub = fs
            .mkdir(root, b"sub", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let sh = fs
            .create(sub, b"run", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(sh, 0, &sub_elf, 1000).unwrap();
        fs.sync(1000).unwrap();
    }

    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    // Non-existent intermediate component must fail with ENOENT (no lexical collapse!).
                    mem.copy_to_user(asid, SCRATCH_VA, b"/sub/nodir/../run\0")
                        .unwrap();
                    syscall_exit(SYS_EXECVE, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                    // Trailing slash on regular executable must fail with ENOTDIR.
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"/sub/run/\0")
                        .unwrap();
                    syscall_exit(SYS_EXECVE, SCRATCH_VA + 32, 0, 0, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, Errno::ENOTDIR.to_linux_ret());
                    // chdir("/sub"), rename("/sub", "/moved"), then execve("./run") via cwd_handle!
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/sub\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 64, 0, 0, 0, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"/moved\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 80,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, b"./run\0").unwrap();
                    syscall_exit(SYS_EXECVE, SCRATCH_VA + 96, 0, 0, 0, 0, 0, regs)
                }
                _ => {
                    assert_eq!(
                        regs.rip, 0x40_2000,
                        "relative execve after cwd rename must resolve via cwd_handle"
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(40),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(41)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_getrusage_surviving_thread_reap_and_grandchild() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let pstep = Arc::new(AtomicUsize::new(0));
    let ps = pstep.clone();
    let t_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let td = t_done.clone();
    let child_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cd = child_done.clone();
    let child_pid = Arc::new(AtomicU64::new(0));
    let cp = child_pid.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                // Child exits cleanly with status 0.
                cd.store(true, Ordering::SeqCst);
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs);
            }
            // Non-leader thread executes on stack [SCRATCH_VA+0x2000, SCRATCH_VA+0x3000].
            if regs.rsp >= SCRATCH_VA + 0x2000 && regs.rsp <= SCRATCH_VA + 0x3000 {
                if !td.load(Ordering::SeqCst) {
                    td.store(true, Ordering::SeqCst);
                    let pid = cp.load(Ordering::SeqCst);
                    return syscall_exit(SYS_WAIT4, pid, SCRATCH_VA + 64, 0, 0, 0, 0, regs);
                }
                if regs.rax != 0 {
                    // Surviving non-leader thread reaped child after leader exited; query RUSAGE_CHILDREN!
                    return syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_CHILDREN as u64,
                        SCRATCH_VA + 128,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    );
                }
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs);
            }
            match ps.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    0x4000,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs),
                2 => {
                    cp.store(regs.rax, Ordering::SeqCst);
                    // Map a fresh non-CoW page for CloneArgs after fork.
                    syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA + 0x4000,
                        PAGE_SIZE,
                        3,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        0,
                        regs,
                    )
                }
                3 => {
                    assert_eq!(regs.rax, SCRATCH_VA + 0x4000);
                    let ca = CloneArgs {
                        flags: CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD,
                        pidfd: 0,
                        child_tid: 0,
                        parent_tid: 0,
                        exit_signal: 0,
                        stack: SCRATCH_VA + 0x2000,
                        stack_size: 0x1000,
                        tls: 0,
                        set_tid: 0,
                        set_tid_size: 0,
                        cgroup: 0,
                    };
                    let mut cab = [0u8; 88];
                    cab[0..8].copy_from_slice(&ca.flags.to_le_bytes());
                    cab[40..48].copy_from_slice(&ca.stack.to_le_bytes());
                    cab[48..56].copy_from_slice(&ca.stack_size.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 0x4000, &cab).unwrap();
                    syscall_exit(SYS_CLONE3, SCRATCH_VA + 0x4000, 88, 0, 0, 0, 0, regs)
                }
                _ => {
                    // Leader exits immediately while non-leader thread lives to reap child!
                    syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(43)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
    assert!(child_done.load(Ordering::SeqCst));
    assert!(t_done.load(Ordering::SeqCst));
}

#[test]
fn lx31a_getrusage_nonzero_monotonic_and_post_reap_only() {
    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let pstep = Arc::new(AtomicUsize::new(0));
    let ps = pstep.clone();
    let child_pid = Arc::new(AtomicU64::new(0));
    let cp = child_pid.clone();
    let child_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cd = child_done.clone();
    let self_before = Arc::new(AtomicU64::new(0));
    let sb = self_before.clone();

    let read_ru_us = |asid: u16, va: u64, mem: &dyn VmSpaceOps| -> u64 {
        let mut ru = [0u8; RUSAGE_SIZE];
        mem.copy_from_user(asid, va, &mut ru).unwrap();
        let sec = i64::from_le_bytes(ru[0..8].try_into().unwrap()) as u64;
        let usec = i64::from_le_bytes(ru[8..16].try_into().unwrap()) as u64;
        sec * 1_000_000 + usec
    };

    let frame = make_test_frame(
        b"/init\0",
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                if !cd.swap(true, Ordering::SeqCst) {
                    return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0, regs);
                }
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs);
            }
            match ps.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, 0, regs),
                2 => {
                    cp.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0, regs)
                }
                3 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0, regs),
                4 => syscall_exit(
                    SYS_GETRUSAGE,
                    RUSAGE_SELF as u64,
                    SCRATCH_VA,
                    0,
                    0,
                    0,
                    0,
                    regs,
                ),
                5 => {
                    let s_us = read_ru_us(asid, SCRATCH_VA, mem);
                    assert!(s_us > 0, "RUSAGE_SELF must be > 0, got {s_us}");
                    sb.store(s_us, Ordering::SeqCst);
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_CHILDREN as u64,
                        SCRATCH_VA,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                6 => {
                    let c_pre = read_ru_us(asid, SCRATCH_VA, mem);
                    assert_eq!(
                        c_pre, 0,
                        "RUSAGE_CHILDREN must be 0 before wait4 reaps child"
                    );
                    syscall_exit(
                        SYS_WAIT4,
                        cp.load(Ordering::SeqCst),
                        SCRATCH_VA + 64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, cp.load(Ordering::SeqCst));
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_CHILDREN as u64,
                        SCRATCH_VA,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                8 => {
                    let c_post = read_ru_us(asid, SCRATCH_VA, mem);
                    assert!(
                        c_post > 0,
                        "RUSAGE_CHILDREN must be > 0 after wait4 reaps child, got {c_post}"
                    );
                    syscall_exit(
                        SYS_GETRUSAGE,
                        RUSAGE_SELF as u64,
                        SCRATCH_VA,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                _ => {
                    let s_after = read_ru_us(asid, SCRATCH_VA, mem);
                    assert!(
                        s_after >= sb.load(Ordering::SeqCst),
                        "RUSAGE_SELF must remain monotonic: {s_after} < {}",
                        sb.load(Ordering::SeqCst)
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(53)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_dev_cross_tree_rename_both_directions_with_decoy() {
    use linux_abi::syscall::{SYS_READ, SYS_RENAME, SYS_STATX};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    let layout = PoolLayout::new(TOTAL_BLOCKS, 8).unwrap();
    let blk = MemBlk {
        disk: Rc::new(RefCell::new(vec![0u8; (TOTAL_BLOCKS as usize) * 4096])),
        blocks: TOTAL_BLOCKS,
    };
    {
        let mut fs = SnapFs::format(blk.clone(), layout, [0x42; 32], 16, 1000, false).unwrap();
        let root = fs.root();
        let ih = fs
            .create(root, b"init", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        fs.write(ih, 0, &init_elf, 1000).unwrap();
        // Real /dev/shm/x
        let dev = fs
            .mkdir(root, b"dev", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let dshm = fs
            .mkdir(dev, b"shm", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let dx = fs
            .create(dshm, b"x", CreateAttrs::new(0o644, 0, 0, 1000))
            .unwrap();
        fs.write(dx, 0, b"real-dev", 1000).unwrap();
        // Decoy /shm/x
        let shm = fs
            .mkdir(root, b"shm", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let sx = fs
            .create(shm, b"x", CreateAttrs::new(0o644, 0, 0, 1000))
            .unwrap();
        fs.write(sx, 0, b"decoy-ok", 1000).unwrap();
        // /q/a for cross-tree absolute -> relative rename
        let q = fs
            .mkdir(root, b"q", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        let qa = fs
            .create(q, b"a", CreateAttrs::new(0o644, 0, 0, 1000))
            .unwrap();
        fs.write(qa, 0, b"from-q-a", 1000).unwrap();
        fs.sync(1000).unwrap();
    }

    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let rfd = Arc::new(AtomicI32::new(-1));
    let rf = rfd.clone();
    let dev_x_ino = Arc::new(AtomicU64::new(0));
    let dxi = dev_x_ino.clone();
    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    // mkdir("/dev/null") from `/` must fail closed with EEXIST!
                    mem.copy_to_user(asid, SCRATCH_VA + 160, b"/dev/null\0")
                        .unwrap();
                    syscall_exit(
                        SYS_MKDIRAT,
                        AT_FDCWD,
                        SCRATCH_VA + 160,
                        0o755,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                2 => {
                    assert_eq!(regs.rax, Errno::EEXIST.to_linux_ret());
                    // mkdir("/proc/zz") from `/` must fail closed with EROFS!
                    mem.copy_to_user(asid, SCRATCH_VA + 176, b"/proc/zz\0")
                        .unwrap();
                    syscall_exit(
                        SYS_MKDIRAT,
                        AT_FDCWD,
                        SCRATCH_VA + 176,
                        0o755,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                3 => {
                    assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                    // Record exact inode of /dev/shm/x via absolute statx.
                    mem.copy_to_user(asid, SCRATCH_VA + 192, b"/dev/shm/x\0")
                        .unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 192,
                        0,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    dxi.store(
                        u64::from_le_bytes(stx[32..40].try_into().unwrap()),
                        Ordering::SeqCst,
                    );
                    mem.copy_to_user(asid, SCRATCH_VA, b"/dev\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    // Verify statx("shm/x") from /dev returns /dev/shm/x's inode (NOT decoy /shm/x!).
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"shm/x\0").unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        0,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(regs.rax, 0);
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    let rel_ino = u64::from_le_bytes(stx[32..40].try_into().unwrap());
                    assert_eq!(
                        rel_ino,
                        dxi.load(Ordering::SeqCst),
                        "statx(shm/x) from /dev must return /dev/shm/x inode, not decoy /shm/x"
                    );
                    // Direction 1: rename("shm/x", "../moved") moves /dev/shm/x -> /moved.
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"../moved\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 16,
                        SCRATCH_VA + 32,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 48, b"/moved\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 48, 0, 0, 0, 0, regs)
                }
                8 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rf.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_READ, fd as u64, SCRATCH_VA + 256, 8, 0, 0, 0, regs)
                }
                9 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 256, &mut b).unwrap();
                    assert_eq!(
                        &b, b"real-dev",
                        "rename(shm/x, ../moved) must move /dev/shm/x"
                    );
                    syscall_exit(
                        SYS_CLOSE,
                        rf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                10 => {
                    // Verify decoy /shm/x is untouched.
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/shm/x\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 64, 0, 0, 0, 0, regs)
                }
                11 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rf.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_READ, fd as u64, SCRATCH_VA + 256, 8, 0, 0, 0, regs)
                }
                12 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 256, &mut b).unwrap();
                    assert_eq!(&b, b"decoy-ok", "decoy /shm/x must remain untouched");
                    syscall_exit(
                        SYS_CLOSE,
                        rf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                13 => {
                    // Direction 2: rename("../moved", "shm/back") moves /moved -> /dev/shm/back.
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"shm/back\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 32,
                        SCRATCH_VA + 80,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                14 => {
                    assert_eq!(regs.rax, 0);
                    // Direction 3: rename("shm/back", "/q/z") (relative /dev -> absolute /q/z).
                    mem.copy_to_user(asid, SCRATCH_VA + 112, b"/q/z\0").unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 80,
                        SCRATCH_VA + 112,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                15 => {
                    assert_eq!(regs.rax, 0);
                    // Direction 4: rename("/q/a", "shm/n") (absolute /q/a -> relative /dev/shm/n).
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"/q/a\0").unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 144, b"shm/n\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 128,
                        SCRATCH_VA + 144,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                16 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 208, b"/dev/shm/n\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 208, 0, 0, 0, 0, regs)
                }
                17 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rf.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_READ, fd as u64, SCRATCH_VA + 256, 8, 0, 0, 0, regs)
                }
                18 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 256, &mut b).unwrap();
                    assert_eq!(&b, b"from-q-a");
                    syscall_exit(
                        SYS_CLOSE,
                        rf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                19 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 112, b"/q/z\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 112, 0, 0, 0, 0, regs)
                }
                20 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rf.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_READ, fd as u64, SCRATCH_VA + 256, 8, 0, 0, 0, regs)
                }
                21 => {
                    assert_eq!(regs.rax, 8);
                    let mut b = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA + 256, &mut b).unwrap();
                    assert_eq!(&b, b"real-dev");
                    syscall_exit(
                        SYS_CLOSE,
                        rf.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs),
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(47)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}

#[test]
fn lx31a_fable_round4_regressions() {
    use linux_abi::syscall::{SYS_RENAME, SYS_RMDIR, SYS_STATX, SYS_TRUNCATE, SYS_UNLINKAT};

    let init_elf = make_elf64(
        ET_EXEC,
        0x40_1000,
        &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 4, 4, 0x1000)],
        b"\x0f\x05\xc3\x00",
    );
    // Bare disk with NO `/dev` directory initially.
    let blk = build_snapfs(&[("/init", &init_elf)]);
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let real_dfd = Arc::new(AtomicI32::new(-1));
    let rd = real_dfd.clone();
    let dev_x_ino = Arc::new(AtomicU64::new(0));
    let dxi = dev_x_ino.clone();

    let frame = make_test_frame(
        b"/init\0",
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    3,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    0,
                    regs,
                ),
                1 => {
                    // mkdir("/dev") on bare disk without `/dev` succeeds (`mkdir -p /dev/shm`).
                    mem.copy_to_user(asid, SCRATCH_VA, b"/dev\0").unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                }
                2 => {
                    assert_eq!(
                        regs.rax, 0,
                        "mkdir(/dev) must succeed when no real /dev exists"
                    );
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"/dev/shm\0")
                        .unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 16, 0o755, 0, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    // Second mkdir("/dev") now returns EEXIST.
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, Errno::EEXIST.to_linux_ret());
                    // Open /dev/shm as a real dirfd and test mkdirat(real_dfd, "/proc/zz") -> EROFS.
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        0o20_0000u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 3);
                    rd.store(fd, Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"/proc/zz\0")
                        .unwrap();
                    syscall_exit(
                        SYS_MKDIRAT,
                        fd as u64,
                        SCRATCH_VA + 32,
                        0o755,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(
                        regs.rax,
                        Errno::EROFS.to_linux_ret(),
                        "mkdirat(real_dfd, /proc/zz) must fail closed with EROFS"
                    );
                    // Mutating guards on /proc from `/`.
                    mem.copy_to_user(asid, SCRATCH_VA + 48, b"/proc/self/stat\0")
                        .unwrap();
                    syscall_exit(SYS_TRUNCATE, SCRATCH_VA + 48, 0, 0, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                    syscall_exit(SYS_UNLINKAT, AT_FDCWD, SCRATCH_VA + 48, 0, 0, 0, 0, regs)
                }
                8 => {
                    assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"/proc\0").unwrap();
                    syscall_exit(SYS_RMDIR, SCRATCH_VA + 64, 0, 0, 0, 0, 0, regs)
                }
                9 => {
                    assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                    // Create /dev/shm/d, /dev/shm/x, and /w.
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"/dev/shm/d\0")
                        .unwrap();
                    syscall_exit(SYS_MKDIRAT, AT_FDCWD, SCRATCH_VA + 80, 0o755, 0, 0, 0, regs)
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, b"/dev/shm/x\0")
                        .unwrap();
                    syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD,
                        SCRATCH_VA + 96,
                        (O_RDWR | O_CREAT) as u64,
                        0o644,
                        0,
                        0,
                        regs,
                    )
                }
                11 => syscall_exit(SYS_CLOSE, regs.rax, 0, 0, 0, 0, 0, regs),
                12 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 112, b"/w\0").unwrap();
                    syscall_exit(
                        SYS_MKDIRAT,
                        AT_FDCWD,
                        SCRATCH_VA + 112,
                        0o755,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                13 => syscall_exit(
                    SYS_STATX,
                    AT_FDCWD,
                    SCRATCH_VA + 96,
                    0,
                    0x07ff,
                    SCRATCH_VA + 512,
                    0,
                    regs,
                ),
                14 => {
                    assert_eq!(regs.rax, 0);
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    dxi.store(
                        u64::from_le_bytes(stx[32..40].try_into().unwrap()),
                        Ordering::SeqCst,
                    );
                    // chdir("/dev"): invalid rename paths must fail cleanly.
                    syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, 0, regs)
                }
                15 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"shm/d/.\0")
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 144, b"/w/d1\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 128,
                        SCRATCH_VA + 144,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                16 => {
                    assert_eq!(
                        regs.rax,
                        Errno::EINVAL.to_linux_ret(),
                        "rename(shm/d/., /w/d1) must fail with EINVAL"
                    );
                    mem.copy_to_user(asid, SCRATCH_VA + 160, b"shm/nodir/../x\0")
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 176, b"/w/x1\0")
                        .unwrap();
                    syscall_exit(
                        SYS_RENAME,
                        SCRATCH_VA + 160,
                        SCRATCH_VA + 176,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                17 => {
                    assert_eq!(
                        regs.rax,
                        Errno::ENOENT.to_linux_ret(),
                        "rename(shm/nodir/../x, /w/x1) must fail with ENOENT"
                    );
                    // chdir("/proc"); statx("../dev/shm/x") must resolve /dev/shm/x from root!
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 64, 0, 0, 0, 0, 0, regs)
                }
                18 => {
                    assert_eq!(regs.rax, 0);
                    // Pre-fill statx output buffer with sentinel pattern and verify invalid flag
                    // on escaped `../dev/shm/x` from `/proc` returns -EINVAL without touching it.
                    mem.copy_to_user(asid, SCRATCH_VA + 192, b"../dev/shm/x\0")
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 512, &[0xA5u8; 256])
                        .unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 192,
                        0x8000_0000,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                19 => {
                    assert_eq!(
                        regs.rax,
                        Errno::EINVAL.to_linux_ret(),
                        "statx(../dev/shm/x, 0x80000000) from /proc must return -EINVAL"
                    );
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    assert!(
                        stx.iter().all(|&b| b == 0xA5),
                        "statx invalid flag must leave output buffer untouched"
                    );
                    // Also verify invalid flag on a pseudo node (`/proc`) returns -EINVAL untouched.
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 64,
                        0x8000_0000,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                20 => {
                    assert_eq!(
                        regs.rax,
                        Errno::EINVAL.to_linux_ret(),
                        "statx(/proc, 0x80000000) must return -EINVAL"
                    );
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    assert!(
                        stx.iter().all(|&b| b == 0xA5),
                        "statx invalid flag on /proc must leave output buffer untouched"
                    );
                    // Now the valid call must succeed and return /dev/shm/x's exact inode.
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 192,
                        0,
                        0x07ff,
                        SCRATCH_VA + 512,
                        0,
                        regs,
                    )
                }
                _ => {
                    assert_eq!(regs.rax, 0, "statx(../dev/shm/x) from /proc must succeed");
                    let mut stx = [0u8; 256];
                    mem.copy_from_user(asid, SCRATCH_VA + 512, &mut stx)
                        .unwrap();
                    assert_eq!(
                        u64::from_le_bytes(stx[32..40].try_into().unwrap()),
                        dxi.load(Ordering::SeqCst)
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
    let cfg = AgentKernelConfig {
        log_blocks: 8,
        max_steps: Some(80),
        ..AgentKernelConfig::default()
    };
    let mut kernel = AgentKernel::boot(frame, blk, cfg, TestEntropy(59)).unwrap();
    assert_eq!(kernel.run().unwrap(), 0);
}
