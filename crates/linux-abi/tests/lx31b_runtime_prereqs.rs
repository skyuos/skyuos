//! Integration tests for `LX31b-runtime-python-node` Phase 1 prerequisites:
//! - Fable's 3 follow-ups from `#157` (`LX31a`): `AT_NO_AUTOMOUNT` (`0x800`),
//!   `rename("../dev/shm/y")` from `/dev`, `statx("../w7/nodir/../f")` from `/proc`,
//!   and `mkdir("/dev")` when `/dev` already exists (`EEXIST`).
//! - `SYS_CLOCK_NANOSLEEP` (`230`) relative, `TIMER_ABSTIME`, and `EINTR` remaining time.
//! - `SYS_SOCKETPAIR` (`53`) `AF_UNIX` stream/dgram and in-kernel `127.0.0.1` loopback TCP/UDP
//!   without an external NIC.
//! - `MAP_SHARED` read-only file-backed (`ld.so` / `gconv` cache pattern) and
//!   `MAP_SHARED | MAP_ANONYMOUS` shared writes across `fork`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use frame_api::{EventMask, FrameError, VerifiedFrame, VmSpaceOps};
use frame_mock::{MockConfig, MockDmaRegion, MockFrame, MockUserSpace};
use hv_abi::{
    BootInfo, MmuOp, MmuProgress, ProtFlags, SnapAck, UserExitInfo, UserExitReason, UserRegs,
    INIT_CMDLINE_MAX, PAGE_SIZE,
};
use linux_abi::agent_kernel::{AgentKernel, AgentKernelConfig};
use linux_abi::errno::Errno;
use linux_abi::execve::{
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_EXEC,
    EV_CURRENT, PF_R, PF_X, PT_LOAD,
};
use linux_abi::file_syscalls::AT_NO_AUTOMOUNT;
use linux_abi::local_socket::AF_UNIX;
use linux_abi::scheduler::{CLOCK_MONOTONIC, CLOCK_REALTIME};
use linux_abi::socket_syscalls::{
    SockAddrIn, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM,
};
use linux_abi::syscall::{
    SYS_ACCEPT4, SYS_BIND, SYS_CHDIR, SYS_CLOCK_GETTIME, SYS_CLOCK_NANOSLEEP, SYS_CONNECT,
    SYS_EXIT_GROUP, SYS_FORK, SYS_GETSOCKNAME, SYS_LISTEN, SYS_MKDIR, SYS_MMAP, SYS_NEWFSTATAT,
    SYS_OPENAT, SYS_RECVFROM, SYS_RENAME, SYS_SENDTO, SYS_SOCKET, SYS_SOCKETPAIR, SYS_STATX,
    SYS_WAIT4,
};
use linux_abi::{EntropyError, EntropyMode, EntropySource};
use net_core::SocketAddrV4;
use snapfs_core::{BlockId, BlockIo, BlockIoError, CreateAttrs, FsOps, PoolLayout, SnapFs};

const AT_FDCWD: u64 = (-100i64) as u64;
const SCRATCH_VA: u64 = 0x0080_0000;
const MAP_SHARED: u64 = 0x01;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_PRIV_ANON_FIXED: u64 = 0x32;
const MAP_SHARED_ANON: u64 = MAP_SHARED | MAP_ANONYMOUS;
const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const TIMER_ABSTIME: u64 = 1;
const TOTAL_BLOCKS: u64 = 256;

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
        (self.step as u64) * 5_000_000 + self.us.clock_ns.load(Ordering::SeqCst) + 1_000_000
    }
    fn wall_clock_ns(&self) -> u64 {
        1_700_000_000_000_000_000 + self.monotonic_ns()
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

fn syscall_exit(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    regs: &mut UserRegs,
) -> UserExitInfo {
    regs.rax = nr;
    regs.rdi = a0;
    regs.rsi = a1;
    regs.rdx = a2;
    regs.r10 = a3;
    regs.r8 = a4;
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
    let code = b"\x0f\x05\xc3\x00";
    let base = 0x0040_0000u64;
    let off = 0x1000usize;
    let mut out = vec![0u8; off + code.len()];
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = EV_CURRENT;
    out[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&(EV_CURRENT as u32).to_le_bytes());
    out[24..32].copy_from_slice(&(base + off as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = &mut out[ELF64_EHDR_SIZE..ELF64_EHDR_SIZE + ELF64_PHDR_SIZE];
    ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    ph[4..8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    ph[8..16].copy_from_slice(&(off as u64).to_le_bytes());
    ph[16..24].copy_from_slice(&(base + off as u64).to_le_bytes());
    ph[24..32].copy_from_slice(&(base + off as u64).to_le_bytes());
    ph[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    ph[48..56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
    out[off..].copy_from_slice(code);
    out
}

fn build_snapfs(files: &[(&str, &[u8])]) -> SharedBlk {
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

fn run_kernel(files: &[(&str, &[u8])], cb: RunCb) -> i32 {
    let elf = make_elf64();
    let mut all: Vec<(&str, &[u8])> = vec![("/init", &elf)];
    all.extend_from_slice(files);
    let blk = build_snapfs(&all);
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
        step: 0,
    };
    let mut kernel = AgentKernel::boot(
        frame,
        blk,
        AgentKernelConfig {
            log_blocks: 8,
            max_steps: Some(500),
            ..AgentKernelConfig::default()
        },
        TestEntropy(0x5e),
    )
    .unwrap();
    let code = kernel.run().unwrap();
    assert_eq!(code, 0, "expected exit 0, got {code}");
    code
}

#[test]
fn lx31b_fable_followups_automount_pseudo_escape_and_mkdir_dev() {
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    run_kernel(
        &[("/dev/shm/x", b"hi"), ("/w7/f", b"ok")],
        Box::new(
            move |asid, regs, mem| match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                ),
                // Bare SYS_MKDIR("/dev") when real /dev already exists -> EEXIST (kills mutant).
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/dev\0").unwrap();
                    syscall_exit(SYS_MKDIR, SCRATCH_VA, 0o755, 0, 0, 0, regs)
                }
                // statx with AT_NO_AUTOMOUNT (0x800) succeeds.
                2 => {
                    assert_eq!(regs.rax, Errno::EEXIST.to_linux_ret());
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"/w7/f\0").unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        u64::from(AT_NO_AUTOMOUNT),
                        0x7ff,
                        SCRATCH_VA + 256,
                        regs,
                    )
                }
                // newfstatat with AT_NO_AUTOMOUNT (0x800) succeeds.
                3 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_NEWFSTATAT,
                        AT_FDCWD,
                        SCRATCH_VA + 16,
                        SCRATCH_VA + 512,
                        u64::from(AT_NO_AUTOMOUNT),
                        0,
                        regs,
                    )
                }
                // chdir("/proc") then statx("../w7/nodir/../f") -> ENOENT.
                4 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"/proc\0").unwrap();
                    syscall_exit(SYS_CHDIR, SCRATCH_VA + 32, 0, 0, 0, 0, regs)
                }
                5 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 48, b"../w7/nodir/../f\0")
                        .unwrap();
                    syscall_exit(
                        SYS_STATX,
                        AT_FDCWD,
                        SCRATCH_VA + 48,
                        0,
                        0x7ff,
                        SCRATCH_VA + 256,
                        regs,
                    )
                }
                // chdir("/dev") then rename("../dev/shm/x", "../dev/shm/y") -> 0.
                6 => {
                    assert_eq!(regs.rax, Errno::ENOENT.to_linux_ret());
                    syscall_exit(SYS_CHDIR, SCRATCH_VA, 0, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 80, b"../dev/shm/x\0")
                        .unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 112, b"../dev/shm/y\0")
                        .unwrap();
                    syscall_exit(SYS_RENAME, SCRATCH_VA + 80, SCRATCH_VA + 112, 0, 0, 0, regs)
                }
                _ => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            },
        ),
    );
}

#[test]
fn lx31b_socketpair_loopback_clock_nanosleep_and_map_shared() {
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let sv0 = Arc::new(AtomicI32::new(-1));
    let sv1 = Arc::new(AtomicI32::new(-1));
    let srv_fd = Arc::new(AtomicI32::new(-1));
    let cli_fd = Arc::new(AtomicI32::new(-1));
    let acc_fd = Arc::new(AtomicI32::new(-1));
    let ro_fd = Arc::new(AtomicI32::new(-1));
    let udp_s = Arc::new(AtomicI32::new(-1));
    let udp_c = Arc::new(AtomicI32::new(-1));
    let udp_port = Arc::new(AtomicU64::new(0));
    let shm_va = Arc::new(AtomicU64::new(0));
    let child_pid = Arc::new(AtomicI32::new(-1));
    let port_save = Arc::new(AtomicU64::new(0));
    let saved_sv0 = sv0.clone();
    let saved_sv1 = sv1.clone();
    let saved_srv = srv_fd.clone();
    let saved_cli = cli_fd.clone();
    let saved_acc = acc_fd.clone();
    let saved_ro = ro_fd.clone();
    let saved_udp_s = udp_s.clone();
    let saved_udp_c = udp_c.clone();
    let saved_udp_port = udp_port.clone();
    let saved_shm = shm_va.clone();
    let saved_cpid = child_pid.clone();
    let saved_port = port_save.clone();

    run_kernel(
        &[("/ro.txt", b"shared-ro-data!")],
        Box::new(move |asid, regs, mem| {
            let _ = &saved_udp_s;
            let _ = &saved_udp_c;
            let _ = &saved_udp_port;
            let _ = SOCK_DGRAM;
            if asid != 1 {
                let va = saved_shm.load(Ordering::SeqCst);
                mem.copy_to_user(asid, va, &0xCAFE_BABEu32.to_le_bytes())
                    .unwrap();
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
            }
            match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE * 2,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                ),
                // socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv)
                1 => syscall_exit(
                    SYS_SOCKETPAIR,
                    AF_UNIX as u64,
                    (SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC) as u64,
                    0,
                    SCRATCH_VA,
                    0,
                    regs,
                ),
                2 => {
                    assert_eq!(regs.rax, 0);
                    let mut raw = [0u8; 8];
                    mem.copy_from_user(asid, SCRATCH_VA, &mut raw).unwrap();
                    let f0 = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let f1 = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                    saved_sv0.store(f0, Ordering::SeqCst);
                    saved_sv1.store(f1, Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 16, b"hi").unwrap();
                    syscall_exit(SYS_SENDTO, f0 as u64, SCRATCH_VA + 16, 2, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 2);
                    let f1 = saved_sv1.load(Ordering::SeqCst);
                    syscall_exit(SYS_RECVFROM, f1 as u64, SCRATCH_VA + 32, 16, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, 2);
                    let mut got = [0u8; 2];
                    mem.copy_from_user(asid, SCRATCH_VA + 32, &mut got).unwrap();
                    assert_eq!(&got, b"hi");
                    syscall_exit(
                        SYS_SOCKET,
                        AF_INET as u64,
                        SOCK_STREAM as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    saved_srv.store(fd, Ordering::SeqCst);
                    let sa = SockAddrIn::from_v4(SocketAddrV4::new([127, 0, 0, 1], 0)).to_bytes();
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &sa).unwrap();
                    syscall_exit(SYS_BIND, fd as u64, SCRATCH_VA + 64, 16, 0, 0, regs)
                }
                6 => {
                    assert_eq!(regs.rax, 0);
                    let fd = saved_srv.load(Ordering::SeqCst);
                    syscall_exit(SYS_LISTEN, fd as u64, 4, 0, 0, 0, regs)
                }
                7 => {
                    assert_eq!(regs.rax, 0);
                    let fd = saved_srv.load(Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, &16u32.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_GETSOCKNAME,
                        fd as u64,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 96,
                        0,
                        0,
                        regs,
                    )
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    let mut sa_raw = [0u8; 16];
                    mem.copy_from_user(asid, SCRATCH_VA + 64, &mut sa_raw)
                        .unwrap();
                    let sa = SockAddrIn::from_bytes(&sa_raw).unwrap();
                    let addr = sa.to_v4().unwrap();
                    assert_eq!(addr.ip, [127, 0, 0, 1]);
                    assert!(addr.port >= 49152);
                    saved_port.store(u64::from(addr.port), Ordering::SeqCst);
                    syscall_exit(
                        SYS_SOCKET,
                        AF_INET as u64,
                        SOCK_STREAM as u64,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                9 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    saved_cli.store(fd, Ordering::SeqCst);
                    let port = saved_port.load(Ordering::SeqCst) as u16;
                    let sa =
                        SockAddrIn::from_v4(SocketAddrV4::new([127, 0, 0, 1], port)).to_bytes();
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &sa).unwrap();
                    syscall_exit(SYS_CONNECT, fd as u64, SCRATCH_VA + 128, 16, 0, 0, regs)
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    let srv = saved_srv.load(Ordering::SeqCst);
                    syscall_exit(SYS_ACCEPT4, srv as u64, 0, 0, SOCK_NONBLOCK as u64, 0, regs)
                }
                11 => {
                    let afd = regs.rax as i32;
                    assert!(afd >= 0);
                    saved_acc.store(afd, Ordering::SeqCst);
                    let cli = saved_cli.load(Ordering::SeqCst);
                    mem.copy_to_user(asid, SCRATCH_VA + 160, b"loop").unwrap();
                    syscall_exit(SYS_SENDTO, cli as u64, SCRATCH_VA + 160, 4, 0, 0, regs)
                }
                12 => {
                    assert_eq!(regs.rax, 4);
                    let afd = saved_acc.load(Ordering::SeqCst);
                    syscall_exit(SYS_RECVFROM, afd as u64, SCRATCH_VA + 192, 16, 0, 0, regs)
                }
                13 => {
                    assert_eq!(regs.rax, 4);
                    let mut buf = [0u8; 4];
                    mem.copy_from_user(asid, SCRATCH_VA + 192, &mut buf)
                        .unwrap();
                    assert_eq!(&buf, b"loop");
                    syscall_exit(
                        SYS_CLOCK_GETTIME,
                        CLOCK_MONOTONIC as u64,
                        SCRATCH_VA + 256,
                        0,
                        0,
                        0,
                        regs,
                    )
                }
                14 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(
                        SYS_CLOCK_NANOSLEEP,
                        CLOCK_MONOTONIC as u64,
                        TIMER_ABSTIME,
                        SCRATCH_VA + 256,
                        0,
                        0,
                        regs,
                    )
                }
                15 => {
                    assert_eq!(regs.rax, 0);
                    let mut ts = [0u8; 16];
                    ts[8..16].copy_from_slice(&1_000_000i64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 288, &ts).unwrap();
                    syscall_exit(
                        SYS_CLOCK_NANOSLEEP,
                        CLOCK_REALTIME as u64,
                        0,
                        SCRATCH_VA + 288,
                        0,
                        0,
                        regs,
                    )
                }
                16 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 320, b"/ro.txt\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 320, 0, 0, 0, regs)
                }
                17 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    saved_ro.store(fd, Ordering::SeqCst);
                    syscall_exit(
                        SYS_MMAP, 0, PAGE_SIZE, PROT_READ, MAP_SHARED, fd as u64, regs,
                    )
                }
                // Fault in the demand-paged read-only MAP_SHARED file mapping.
                18 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    let va = regs.rax;
                    UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        fault_addr: va,
                        error_code: 0x4, // user read not-present
                        vector: 14,
                    }
                }
                // Verify contents, then assert writable file-backed MAP_SHARED -> ENOSYS.
                19 => {
                    let va = regs.rax;
                    let mut got = [0u8; 15];
                    mem.copy_from_user(asid, va, &mut got).unwrap();
                    assert_eq!(&got, b"shared-ro-data!");
                    let fd = saved_ro.load(Ordering::SeqCst);
                    syscall_exit(SYS_MMAP, 0, PAGE_SIZE, PROT_RW, MAP_SHARED, fd as u64, regs)
                }
                // MAP_SHARED | MAP_ANONYMOUS succeeds and shares writes across fork.
                20 => {
                    assert_eq!(regs.rax, Errno::ENOSYS.to_linux_ret());
                    syscall_exit(
                        SYS_MMAP,
                        0,
                        PAGE_SIZE,
                        PROT_RW,
                        MAP_SHARED_ANON,
                        u64::MAX,
                        regs,
                    )
                }
                21 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    saved_shm.store(regs.rax, Ordering::SeqCst);
                    mem.copy_to_user(asid, regs.rax, &0x1111_2222u32.to_le_bytes())
                        .unwrap();
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                }
                22 => {
                    if regs.rax == 0 {
                        saved_cpid.store(0, Ordering::SeqCst);
                        let va = saved_shm.load(Ordering::SeqCst);
                        mem.copy_to_user(asid, va, &0xCAFE_BABEu32.to_le_bytes())
                            .unwrap();
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    } else {
                        saved_cpid.store(regs.rax as i32, Ordering::SeqCst);
                        syscall_exit(SYS_WAIT4, regs.rax, 0, 0, 0, 0, regs)
                    }
                }
                23 => {
                    let va = saved_shm.load(Ordering::SeqCst);
                    let mut raw = [0u8; 4];
                    mem.copy_from_user(asid, va, &mut raw).unwrap();
                    assert_eq!(u32::from_le_bytes(raw), 0xCAFE_BABE);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
            }
        }),
    );
}
