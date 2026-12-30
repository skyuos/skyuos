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
use linux_abi::fd_table::O_DIRECTORY;
use linux_abi::file_syscalls::AT_NO_AUTOMOUNT;
use linux_abi::local_socket::AF_UNIX;
use linux_abi::scheduler::{CLOCK_MONOTONIC, CLOCK_REALTIME};
use linux_abi::socket_syscalls::{
    SockAddrIn, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM,
};
use linux_abi::syscall::{
    SYS_ACCEPT4, SYS_ACCESS, SYS_BIND, SYS_CHDIR, SYS_CHMOD, SYS_CHOWN, SYS_CLOCK_GETTIME,
    SYS_CLOCK_NANOSLEEP, SYS_CLOSE, SYS_CONNECT, SYS_CREAT, SYS_EPOLL_CREATE, SYS_EXECVE,
    SYS_EXIT_GROUP, SYS_FCHDIR, SYS_FGETXATTR, SYS_FLISTXATTR, SYS_FORK, SYS_FREMOVEXATTR,
    SYS_FSETXATTR, SYS_FSTAT, SYS_GETCWD, SYS_GETGROUPS, SYS_GETPID, SYS_GETRESGID, SYS_GETRESUID,
    SYS_GETSOCKNAME, SYS_GETXATTR, SYS_LGETXATTR, SYS_LINK, SYS_LINKAT, SYS_LISTEN, SYS_LISTXATTR,
    SYS_LLISTXATTR, SYS_LREMOVEXATTR, SYS_LSEEK, SYS_LSETXATTR, SYS_MKDIR, SYS_MMAP,
    SYS_NEWFSTATAT, SYS_OPEN, SYS_OPENAT, SYS_PIPE, SYS_READ, SYS_READLINK, SYS_RECVFROM,
    SYS_REMOVEXATTR, SYS_RENAME, SYS_RMDIR, SYS_SENDTO, SYS_SETGID, SYS_SETGROUPS, SYS_SETPGID,
    SYS_SETRESGID, SYS_SETREUID, SYS_SETUID, SYS_SETXATTR, SYS_SOCKET, SYS_SOCKETPAIR, SYS_STATX,
    SYS_SYMLINK, SYS_SYMLINKAT, SYS_UMASK, SYS_UNLINK, SYS_WAIT4,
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
            max_steps: Some(4000),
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

/// One scripted system call and what it must return. Strings are copied to user memory.
struct Call {
    nr: u64,
    args: Vec<Arg>,
    want: Result<u64, Errno>,
    /// What it must have written to `OUT_VA`.
    out: &'static [u8],
}

#[derive(Clone, Copy)]
enum Arg {
    Num(u64),
    Str(&'static str),
}

const OUT_VA: u64 = SCRATCH_VA + 2048;

fn call(nr: u64, args: &[Arg], want: Result<u64, Errno>) -> Call {
    Call {
        nr,
        args: args.to_vec(),
        want,
        out: b"",
    }
}

fn run_calls(files: &[(&str, &[u8])], calls: Vec<Call>) {
    let mut done = 0;
    let total = calls.len();
    let count = Rc::new(RefCell::new(0));
    let seen = count.clone();
    run_kernel(
        files,
        Box::new(move |asid, regs, mem| {
            if done > 0 {
                let last: &Call = &calls[done - 1];
                let want = last.want.unwrap_or_else(|e| e.to_linux_ret());
                assert_eq!(regs.rax, want, "call {} (nr {})", done - 1, last.nr);
                let mut out = vec![0u8; last.out.len()];
                mem.copy_from_user(asid, OUT_VA, &mut out).unwrap();
                assert_eq!(out, last.out, "output of call {}", done - 1);
            }
            *seen.borrow_mut() = done;
            let Some(next) = calls.get(done) else {
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
            };
            done += 1;
            let mut args = [0u64; 5];
            let mut va = SCRATCH_VA;
            for (slot, arg) in args.iter_mut().zip(&next.args) {
                *slot = match *arg {
                    Arg::Num(n) => n,
                    Arg::Str(s) => {
                        let at = va;
                        mem.copy_to_user(asid, at, s.as_bytes()).unwrap();
                        mem.copy_to_user(asid, at + s.len() as u64, b"\0").unwrap();
                        va += s.len() as u64 + 1;
                        at
                    }
                };
            }
            let [a0, a1, a2, a3, a4] = args;
            syscall_exit(next.nr, a0, a1, a2, a3, a4, regs)
        }),
    );
    assert_eq!(*count.borrow(), total);
}

#[test]
fn small_calls_through_the_dispatcher() {
    use Arg::{Num, Str};
    let keep = u64::from(u32::MAX);
    let eperm = Err(Errno::EPERM);
    let cwd_is = |path: &'static [u8]| Call {
        out: path,
        ..call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Ok(path.len() as u64))
    };
    let ids_are = |nr, ids: &'static [u8]| Call {
        out: ids,
        ..call(nr, &[0, 4, 8].map(|i| Num(OUT_VA + i)), Ok(0))
    };
    let args = [SCRATCH_VA, PAGE_SIZE, PROT_RW, MAP_PRIV_ANON_FIXED].map(Num);
    let dir = u64::from(O_DIRECTORY);
    let group = u64::from(u32::from_le_bytes(*b"aaaa"));
    run_calls(
        &[("/a/b/c/f", b"data"), ("/shared", b"")],
        vec![
            call(SYS_MMAP, &args, Ok(SCRATCH_VA)),
            // `creat` makes an empty file that can only be written.
            call(SYS_UMASK, &[Num(0o077)], Ok(0o022)),
            call(SYS_CREAT, &[Str("/a/b/c/f"), Num(0o666)], Ok(3)),
            call(SYS_READ, &[Num(3), Num(OUT_VA), Num(4)], Err(Errno::EBADF)),
            call(SYS_LSEEK, &[Num(3), Num(0), Num(2)], Ok(0)),
            call(SYS_FCHDIR, &[Num(3)], Err(Errno::ENOTDIR)),
            call(SYS_FCHDIR, &[Num(9)], Err(Errno::EBADF)),
            call(SYS_CLOSE, &[Num(3)], Ok(0)),
            call(SYS_UMASK, &[Num(0o022)], Ok(0o077)),
            // The current directory keeps its real path, also when a directory above it moves.
            call(SYS_OPEN, &[Str("/a/b/c"), Num(dir)], Ok(3)),
            call(SYS_FCHDIR, &[Num(3)], Ok(0)),
            cwd_is(b"/a/b/c\0"),
            call(SYS_RENAME, &[Str("/a/b"), Str("/a/new")], Ok(0)),
            cwd_is(b"/a/new/c\0"),
            call(SYS_RENAME, &[Str("/a/new"), Str("/top")], Ok(0)),
            call(SYS_CHDIR, &[Str(".")], Ok(0)),
            cwd_is(b"/top/c\0"),
            // `..` is the parent that the directory has now.
            call(SYS_RENAME, &[Str("/top/c"), Str("/a/c")], Ok(0)),
            call(SYS_CHDIR, &[Str("..")], Ok(0)),
            cwd_is(b"/a\0"),
            call(SYS_RENAME, &[Str("c"), Str("/top/c")], Ok(0)),
            call(SYS_CHDIR, &[Str("/")], Ok(0)),
            call(SYS_RENAME, &[Str("/top"), Str("/b")], Ok(0)),
            call(SYS_FCHDIR, &[Num(3)], Ok(0)),
            cwd_is(b"/b/c\0"),
            call(SYS_UNLINK, &[Str("f")], Ok(0)),
            call(SYS_RMDIR, &[Str("/b/c")], Ok(0)),
            call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Err(Errno::ENOENT)),
            // Without a path, a process can still go elsewhere or come back.
            call(SYS_CHDIR, &[Str("/a")], Ok(0)),
            cwd_is(b"/a\0"),
            call(SYS_FCHDIR, &[Num(3)], Ok(0)),
            call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Err(Errno::ENOENT)),
            // Linux would go to the old parent. SnapFS doesn't keep it.
            call(SYS_CHDIR, &[Str("..")], Err(Errno::ENOENT)),
            call(SYS_CLOSE, &[Num(3)], Ok(0)),
            call(SYS_OPEN, &[Str("/proc/self/fd"), Num(dir)], Ok(3)),
            call(SYS_FCHDIR, &[Num(3)], Ok(0)),
            cwd_is(b"/proc/self/fd\0"),
            call(SYS_CHDIR, &[Str("/")], Ok(0)),
            call(SYS_CLOSE, &[Num(3)], Ok(0)),
            // Older forms of calls that take flags.
            Call {
                out: b"\x03\0\0\0\x04\0\0\0",
                ..call(SYS_PIPE, &[Num(OUT_VA), Num(u64::MAX)], Ok(0))
            },
            call(SYS_EPOLL_CREATE, &[Num(0)], Err(Errno::EINVAL)),
            call(SYS_EPOLL_CREATE, &[Num(1)], Ok(5)),
            // The first process leads its session, so it stays in its process group.
            call(SYS_SETPGID, &[Num(0), Num(0)], eperm),
            // `access` also looks at the other groups of a process.
            call(SYS_CHOWN, &[Str("/shared"), Num(9), Num(group)], Ok(0)),
            call(SYS_CHMOD, &[Str("/shared"), Num(0o640)], Ok(0)),
            // New files belong to the effective user, and root can't be had back.
            call(SYS_SETGROUPS, &[Num(2), Str("bbbbaaaa")], Ok(0)),
            call(SYS_GETGROUPS, &[Num(0), Num(0)], Ok(2)),
            call(SYS_GETGROUPS, &[Num(1), Num(OUT_VA)], Err(Errno::EINVAL)),
            Call {
                out: b"aaaabbbb",
                ..call(SYS_GETGROUPS, &[Num(8), Num(OUT_VA)], Ok(2))
            },
            call(SYS_SETGROUPS, &[Num(1025), Num(OUT_VA)], Err(Errno::EINVAL)),
            call(SYS_SETRESGID, &[Num(5), Num(6), Num(keep)], Ok(0)),
            ids_are(SYS_GETRESGID, b"\x05\0\0\0\x06\0\0\0\0\0\0\0"),
            call(SYS_SETREUID, &[Num(1), Num(2)], Ok(0)),
            ids_are(SYS_GETRESUID, b"\x01\0\0\0\x02\0\0\0\x02\0\0\0"),
            call(SYS_ACCESS, &[Str("/shared"), Num(4)], Ok(0)),
            call(SYS_ACCESS, &[Str("/shared"), Num(2)], Err(Errno::EACCES)),
            call(SYS_SETUID, &[Num(0)], eperm),
            call(SYS_SETGROUPS, &[Num(0), Num(0)], eperm),
            call(SYS_SETGID, &[Num(5)], Ok(0)),
            call(SYS_CREAT, &[Str("/mine"), Num(0o600)], Ok(6)),
            call(SYS_FSTAT, &[Num(6), Num(OUT_VA - 28)], Ok(0)),
            Call {
                out: b"\x02\0\0\0\x05\0\0\0",
                ..call(SYS_GETPID, &[], Ok(1))
            },
        ],
    );
}

/// `getcwd` finds the path that the directory has now, and `..` its parent, whatever the path was
/// when the directory was entered.
#[test]
fn the_working_directory_follows_renames() {
    use Arg::{Num, Str};
    let cwd_is = |path: &'static [u8]| Call {
        out: path,
        ..call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Ok(path.len() as u64))
    };
    let cwd_fails = |err| call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Err(err));
    let chdir = |path| call(SYS_CHDIR, &[Str(path)], Ok(0));
    let rename = |old, new| call(SYS_RENAME, &[Str(old), Str(new)], Ok(0));
    let opens = |path, fd| call(SYS_OPEN, &[Str(path), Num(0)], Ok(fd));
    let args = [SCRATCH_VA, PAGE_SIZE, PROT_RW, MAP_PRIV_ANON_FIXED].map(Num);
    let mut calls = vec![
        call(SYS_MMAP, &args, Ok(SCRATCH_VA)),
        // Names of `/dev` and `/proc` in another directory are ordinary ones.
        chdir("/x"),
        rename("/x", "/y/x"),
        chdir("../proc"),
        cwd_is(b"/y/proc\0"),
        opens("mine", 3),
        // From the root directory, they are not.
        chdir("/a/x"),
        rename("/a/x", "/x"),
        chdir("../proc"),
        cwd_is(b"/proc\0"),
        opens("uptime", 4),
        chdir("self/../../a/../y/proc"),
        cwd_is(b"/y/proc\0"),
        chdir("/x"),
        rename("/x", "/a/x"),
        rename("/a/x", "/x"),
        chdir("../dev"),
        cwd_is(b"/dev\0"),
        opens("null", 5),
        // Each directory that a `..` leaves must exist.
        call(SYS_CHDIR, &[Str("/missing/../a")], Err(Errno::ENOENT)),
        call(SYS_CHDIR, &[Str("/proc/missing")], Err(Errno::ENOENT)),
        call(SYS_CHDIR, &[Str("/dev/null")], Err(Errno::ENOTDIR)),
        chdir("/dev/shm"),
        cwd_is(b"/dev/shm\0"),
        // A link at the old path does not hide the new one.
        chdir("/x"),
        rename("/x", "/y/new"),
        call(SYS_SYMLINK, &[Str("y/new"), Str("/x")], Ok(0)),
        cwd_is(b"/y/new\0"),
        call(SYS_UNLINK, &[Str("/x")], Ok(0)),
        // `/proc/self/exe` starts from the present path too.
        call(SYS_LINK, &[Str("/init"), Str("run")], Ok(0)),
        rename("/y", "/z"),
    ];
    // A process gets out of a directory with a path too long for `getcwd`.
    let name: &'static str = Box::leak("n".repeat(255).into_boxed_str());
    for _ in 0..16 {
        calls.push(call(SYS_MKDIR, &[Str(name), Num(0o755)], Ok(0)));
        calls.push(chdir(name));
    }
    calls.push(cwd_fails(Errno::ENAMETOOLONG));
    calls.push(chdir(".."));
    calls.push(cwd_fails(Errno::ERANGE));
    calls.extend((0..15).map(|_| chdir("..")));
    calls.extend([
        cwd_is(b"/z/new\0"),
        call(SYS_EXECVE, &[Str("run"), Num(0), Num(0)], Ok(0)),
        call(SYS_MMAP, &args, Ok(SCRATCH_VA)),
        Call {
            out: b"/z/new/run",
            ..call(
                SYS_READLINK,
                &[Str("/proc/self/exe"), Num(OUT_VA), Num(64)],
                Ok(10),
            )
        },
    ]);
    let files = ["/x/f", "/a/x/f", "/y/proc/mine", "/dev/shm/f"];
    run_calls(&files.map(|path| (path, b"".as_slice())), calls);
}

#[test]
fn links_xattrs_and_real_paths_through_the_dispatcher() {
    use Arg::{Num, Str};
    let map = || {
        let args = [SCRATCH_VA, PAGE_SIZE, PROT_RW, MAP_PRIV_ANON_FIXED].map(Num);
        call(SYS_MMAP, &args, Ok(SCRATCH_VA))
    };
    let cwd_is = |path: &'static [u8]| Call {
        out: path,
        ..call(SYS_GETCWD, &[Num(OUT_VA), Num(64)], Ok(path.len() as u64))
    };
    let cwd = Num(AT_FDCWD);
    let mut calls = vec![
        map(),
        call(SYS_SYMLINK, &[Str("real/dir"), Str("/link")], Ok(0)),
        call(SYS_SYMLINKAT, &[Str("/init"), cwd, Str("prog")], Ok(0)),
        call(
            SYS_SYMLINK,
            &[Str("x"), Str("/dev/null")],
            Err(Errno::EEXIST),
        ),
        call(SYS_SYMLINK, &[Str("x"), Str("/proc/x")], Err(Errno::EROFS)),
        // `getcwd` returns the real path, and `..` leaves the real directory.
        call(SYS_CHDIR, &[Str("link")], Ok(0)),
        cwd_is(b"/real/dir\0"),
        call(SYS_LINK, &[Str("f"), Str("../hard")], Ok(0)),
        call(SYS_UNLINK, &[Str("/real/dir/f")], Ok(0)),
        call(
            SYS_LINKAT,
            &[cwd, Str("../../prog"), cwd, Str("p"), Num(0)],
            Ok(0),
        ),
        call(
            SYS_LINK,
            &[Str("/proc/uptime"), Str("n")],
            Err(Errno::EXDEV),
        ),
        call(SYS_LINK, &[Str("/dir"), Str("n")], Err(Errno::ENOENT)),
        call(SYS_CHDIR, &[Str("..")], Ok(0)),
        cwd_is(b"/real\0"),
        call(SYS_CHDIR, &[Str("hard")], Err(Errno::ENOTDIR)),
        call(SYS_CHDIR, &[Str("../link/../../proc")], Ok(0)),
        cwd_is(b"/proc\0"),
        call(SYS_SYMLINK, &[Str("x"), Str("../made")], Ok(0)),
        call(SYS_CHDIR, &[Str("../link")], Ok(0)),
        cwd_is(b"/real/dir\0"),
    ];
    for nr in [SYS_LISTXATTR, SYS_LLISTXATTR] {
        for (path, want) in [
            ("/real", Ok(0)),
            ("p", Ok(0)),
            ("/dev/null", Ok(0)),
            ("/proc/none", Err(Errno::ENOENT)),
            ("none", Err(Errno::ENOENT)),
        ] {
            calls.push(call(nr, &[Str(path), Num(OUT_VA), Num(64)], want));
        }
    }
    // Only the calls that follow links notice that `/made` is broken.
    for (nr, want) in [
        (SYS_LISTXATTR, Err(Errno::ENOENT)),
        (SYS_LLISTXATTR, Ok(0)),
        (SYS_GETXATTR, Err(Errno::ENOENT)),
        (SYS_LGETXATTR, Err(Errno::EOPNOTSUPP)),
        (SYS_SETXATTR, Err(Errno::ENOENT)),
        (SYS_LSETXATTR, Err(Errno::EOPNOTSUPP)),
        (SYS_REMOVEXATTR, Err(Errno::ENOENT)),
        (SYS_LREMOVEXATTR, Err(Errno::EOPNOTSUPP)),
    ] {
        calls.push(call(nr, &[Str("/made"), Str("user.a")], want));
    }
    for (nr, fd, want) in [
        (SYS_FLISTXATTR, 0, Ok(0)),
        (SYS_FLISTXATTR, 77, Err(Errno::EBADF)),
        (SYS_FGETXATTR, 0, Err(Errno::EOPNOTSUPP)),
        (SYS_FSETXATTR, 0, Err(Errno::EOPNOTSUPP)),
        (SYS_FREMOVEXATTR, 0, Err(Errno::EOPNOTSUPP)),
    ] {
        calls.push(call(nr, &[Num(fd), Str("user.a")], want));
    }
    // The arguments are checked although no attribute can be set.
    let long_name: &'static str = Box::leak("n".repeat(256).into_boxed_str());
    for (name, value, size, flags, want) in [
        (Str(&long_name[1..]), OUT_VA, 2048, 3, Errno::EOPNOTSUPP),
        (Str(long_name), OUT_VA, 1, 0, Errno::ERANGE),
        (Str(""), OUT_VA, 1, 0, Errno::ERANGE),
        (Num(0), OUT_VA, 1, 0, Errno::EFAULT),
        (Str("user.a"), 0, 1, 0, Errno::EFAULT),
        (Str("user.a"), 0, 65_536, 0, Errno::EFAULT),
        (Str("user.a"), 0, 65_537, 0, Errno::E2BIG),
        (Str("user.a"), OUT_VA, 1, 4, Errno::EINVAL),
    ] {
        let args = [Str("/real"), name, Num(value), Num(size), Num(flags)];
        calls.push(call(SYS_SETXATTR, &args, Err(want)));
    }
    calls.push(call(
        SYS_GETXATTR,
        &[Str("/real"), Str(""), Num(0), Num(0)],
        Err(Errno::ERANGE),
    ));
    calls.extend([
        call(SYS_CHDIR, &[Str("/real")], Ok(0)),
        call(SYS_EXECVE, &[Str("../prog"), Num(0), Num(0)], Ok(0)),
        map(),
        Call {
            out: b"/init",
            ..call(
                SYS_READLINK,
                &[Str("/proc/self/exe"), Num(OUT_VA), Num(64)],
                Ok(5),
            )
        },
    ]);
    run_calls(&[("/real/dir/f", b"data")], calls);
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

#[test]
fn lx31b_child_first_unfaulted_file_fork_mprotect_shared_and_madvise_dontfork() {
    use linux_abi::syscall::{SYS_MADVISE, SYS_MPROTECT};

    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let ro_fd = Arc::new(AtomicI32::new(-1));
    let priv_va = Arc::new(AtomicU64::new(0));
    let shared_va = Arc::new(AtomicU64::new(0));
    let child_step = Arc::new(AtomicUsize::new(0));
    let saved_fd = ro_fd.clone();
    let saved_priv = priv_va.clone();
    let saved_shared = shared_va.clone();
    let saved_cstep = child_step.clone();

    run_kernel(
        &[("/ro.txt", b"shared-ro-data!")],
        Box::new(move |asid, regs, mem| {
            // Child faults and reads BOTH unfaulted file mappings first (kills PRRT_kwDOWXqvDs7JON6F).
            if asid != 1 {
                return match saved_cstep.fetch_add(1, Ordering::SeqCst) {
                    0 => UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        fault_addr: saved_priv.load(Ordering::SeqCst),
                        error_code: 0x4,
                        vector: 14,
                    },
                    1 => {
                        let mut got = [0u8; 15];
                        mem.copy_from_user(asid, saved_priv.load(Ordering::SeqCst), &mut got)
                            .unwrap();
                        assert_eq!(&got, b"shared-ro-data!");
                        UserExitInfo {
                            reason: UserExitReason::PageFault as u32,
                            fault_addr: saved_shared.load(Ordering::SeqCst),
                            error_code: 0x4,
                            vector: 14,
                        }
                    }
                    _ => {
                        let mut got = [0u8; 15];
                        mem.copy_from_user(asid, saved_shared.load(Ordering::SeqCst), &mut got)
                            .unwrap();
                        assert_eq!(&got, b"shared-ro-data!");
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                };
            }
            match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/ro.txt\0").unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, 0, 0, 0, regs)
                }
                // Map /ro.txt MAP_PRIVATE (RO), untouched.
                2 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    saved_fd.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_MMAP, 0, PAGE_SIZE, PROT_READ, 0x02, fd as u64, regs)
                }
                // Map /ro.txt MAP_SHARED (RO), untouched.
                3 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    saved_priv.store(regs.rax, Ordering::SeqCst);
                    let fd = saved_fd.load(Ordering::SeqCst);
                    syscall_exit(
                        SYS_MMAP, 0, PAGE_SIZE, PROT_READ, MAP_SHARED, fd as u64, regs,
                    )
                }
                // mprotect(PROT_READ | PROT_WRITE) on RO MAP_SHARED file VMA -> ENOSYS (kills PRRT_kwDOWXqvDs7JON6T).
                4 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    saved_shared.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_MPROTECT, regs.rax, PAGE_SIZE, PROT_RW, 0, 0, regs)
                }
                // MADV_DONTFORK (10) -> EINVAL (kills PRRT_kwDOWXqvDs7JON6c).
                5 => {
                    assert_eq!(regs.rax, Errno::EACCES.to_linux_ret());
                    syscall_exit(SYS_MADVISE, SCRATCH_VA, PAGE_SIZE, 10, 0, 0, regs)
                }
                // MADV_DOFORK (11) -> EINVAL.
                6 => {
                    assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                    syscall_exit(SYS_MADVISE, SCRATCH_VA, PAGE_SIZE, 11, 0, 0, regs)
                }
                // Fork before parent touches either file mapping.
                7 => {
                    assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                }
                8 => syscall_exit(SYS_WAIT4, regs.rax, SCRATCH_VA + 64, 0, 0, 0, regs),
                _ => {
                    let mut st = [0u8; 4];
                    mem.copy_from_user(asid, SCRATCH_VA + 64, &mut st).unwrap();
                    assert_eq!(
                        i32::from_le_bytes(st),
                        0,
                        "child must read both unfaulted file mappings without SIGSEGV"
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );
}

#[test]
fn lx31b_loopback_udp_and_clock_nanosleep_eintr_rem() {
    use linux_abi::signals::{SigAction, SIGUSR1};
    use linux_abi::syscall::{SYS_KILL, SYS_RT_SIGACTION};

    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let child_step = Arc::new(AtomicUsize::new(0));
    let cstep = child_step.clone();
    let udp_s = Arc::new(AtomicI32::new(-1));
    let udp_c = Arc::new(AtomicI32::new(-1));
    let udp_port = Arc::new(AtomicU64::new(0));
    let child_tid = Arc::new(AtomicU64::new(0));
    let us = udp_s.clone();
    let uc = udp_c.clone();
    let up = udp_port.clone();
    let ct = child_tid.clone();

    run_kernel(
        &[],
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                return match cstep.fetch_add(1, Ordering::SeqCst) {
                    // Register SIGUSR1 handler with SA_RESTORER so EINTR returns with rem.
                    0 => syscall_exit(
                        SYS_RT_SIGACTION,
                        u64::from(SIGUSR1),
                        SCRATCH_VA + 512,
                        0,
                        8,
                        0,
                        regs,
                    ),
                    // Sleep 5 seconds (interrupted by parent SIGUSR1).
                    1 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_CLOCK_NANOSLEEP,
                            CLOCK_MONOTONIC as u64,
                            0,
                            SCRATCH_VA + 560,
                            SCRATCH_VA + 584,
                            0,
                            regs,
                        )
                    }
                    // Handler returns immediately into rt_sigreturn / check rem_va in frame.
                    _ => {
                        let mut rem = [0u8; 16];
                        mem.copy_from_user(asid, SCRATCH_VA + 584, &mut rem)
                            .unwrap();
                        let rem_sec = i64::from_le_bytes(rem[0..8].try_into().unwrap());
                        let rem_ns = i64::from_le_bytes(rem[8..16].try_into().unwrap());
                        assert!(
                            rem_sec > 0 || rem_ns > 0,
                            "expected nonzero remaining time after EINTR, got ({rem_sec}, {rem_ns})"
                        );
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                };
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
                // Create loopback UDP server.
                1 => syscall_exit(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, regs),
                2 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    us.store(fd, Ordering::SeqCst);
                    let sa = SockAddrIn::from_v4(SocketAddrV4::new([127, 0, 0, 1], 0)).to_bytes();
                    mem.copy_to_user(asid, SCRATCH_VA + 64, &sa).unwrap();
                    syscall_exit(SYS_BIND, fd as u64, SCRATCH_VA + 64, 16, 0, 0, regs)
                }
                3 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, &16u32.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_GETSOCKNAME,
                        us.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 64,
                        SCRATCH_VA + 96,
                        0,
                        0,
                        regs,
                    )
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    let mut raw = [0u8; 16];
                    mem.copy_from_user(asid, SCRATCH_VA + 64, &mut raw).unwrap();
                    let addr = SockAddrIn::from_bytes(&raw).unwrap().to_v4().unwrap();
                    assert_eq!(addr.ip, [127, 0, 0, 1]);
                    up.store(u64::from(addr.port), Ordering::SeqCst);
                    syscall_exit(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, regs)
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    uc.store(fd, Ordering::SeqCst);
                    let port = up.load(Ordering::SeqCst) as u16;
                    let sa =
                        SockAddrIn::from_v4(SocketAddrV4::new([127, 0, 0, 1], port)).to_bytes();
                    mem.copy_to_user(asid, SCRATCH_VA + 128, &sa).unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 160, b"udp-ok").unwrap();
                    let info = syscall_exit(
                        SYS_SENDTO,
                        fd as u64,
                        SCRATCH_VA + 160,
                        6,
                        0,
                        SCRATCH_VA + 128,
                        regs,
                    );
                    regs.r9 = 16;
                    info
                }
                6 => {
                    assert_eq!(regs.rax, 6);
                    syscall_exit(
                        SYS_RECVFROM,
                        us.load(Ordering::SeqCst) as u64,
                        SCRATCH_VA + 192,
                        16,
                        0,
                        0,
                        regs,
                    )
                }
                7 => {
                    assert_eq!(regs.rax, 6);
                    let mut got = [0u8; 6];
                    mem.copy_from_user(asid, SCRATCH_VA + 192, &mut got)
                        .unwrap();
                    assert_eq!(&got, b"udp-ok");
                    // Pre-populate SigAction + sleep timespecs before fork (CoW-safe).
                    let act = SigAction {
                        sa_handler: 0x0040_1000,
                        sa_flags: linux_abi::signals::SigFlags::RESTORER.bits(),
                        sa_restorer: 0x0040_1002,
                        sa_mask: linux_abi::signals::SigSet::from_raw(0),
                    };
                    mem.copy_to_user(asid, SCRATCH_VA + 512, &act.to_le_bytes())
                        .unwrap();
                    let mut ts_child = [0u8; 16];
                    ts_child[0..8].copy_from_slice(&5i64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 560, &ts_child).unwrap();
                    mem.copy_to_user(asid, SCRATCH_VA + 584, &[0u8; 16])
                        .unwrap();
                    let mut ts_parent = [0u8; 16];
                    ts_parent[8..16].copy_from_slice(&1_000_000i64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 224, &ts_parent)
                        .unwrap();
                    // Fork child for signal-interrupted clock_nanosleep.
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                }
                8 => {
                    ct.store(regs.rax, Ordering::SeqCst);
                    // Wait one short sleep so child enters clock_nanosleep.
                    syscall_exit(
                        SYS_CLOCK_NANOSLEEP,
                        CLOCK_MONOTONIC as u64,
                        0,
                        SCRATCH_VA + 224,
                        0,
                        0,
                        regs,
                    )
                }
                9 => syscall_exit(
                    SYS_KILL,
                    ct.load(Ordering::SeqCst),
                    u64::from(SIGUSR1),
                    0,
                    0,
                    0,
                    regs,
                ),
                10 => {
                    assert_eq!(regs.rax, 0);
                    syscall_exit(SYS_WAIT4, ct.load(Ordering::SeqCst), 0, 0, 0, 0, regs)
                }
                _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
            }
        }),
    );
}

#[test]
fn lx31b_wildcard_bind_uses_nic_and_failed_promotion_preserves_local() {
    use linux_abi::fd_table::FDTable;
    use linux_abi::socket_syscalls::{
        BoxedSocketStack, SocketOpOutcome, SocketPollOps, SocketTable,
    };
    use linux_abi::wait_queue::PollEvents;
    use linux_abi::EpollSource;
    use net_core::{
        PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketError, SocketHandleId, SocketOps,
        SocketOption, SocketOptionValue, SocketReadiness,
    };
    use std::cell::RefCell;

    struct RecordingNic {
        next_slot: u16,
        fail_bind: bool,
        fail_setsockopt: bool,
        events: Rc<RefCell<Vec<String>>>,
        bound: Vec<(SocketHandleId, SocketAddrV4)>,
        listened: Vec<SocketHandleId>,
    }

    use std::rc::Rc;

    impl RecordingNic {
        fn new(fail_bind: bool, fail_setsockopt: bool, events: Rc<RefCell<Vec<String>>>) -> Self {
            Self {
                next_slot: 1,
                fail_bind,
                fail_setsockopt,
                events,
                bound: Vec::new(),
                listened: Vec::new(),
            }
        }
    }

    impl SocketOps for RecordingNic {
        fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
            let h = SocketHandleId::new(u32::from(self.next_slot), 1);
            self.next_slot += 1;
            self.events.borrow_mut().push("socket".to_string());
            Ok(h)
        }
        fn bind(&mut self, id: SocketHandleId, addr: SocketAddrV4) -> Result<(), SocketError> {
            self.events
                .borrow_mut()
                .push(format!("bind({:?}:{})", addr.ip, addr.port));
            if self.fail_bind {
                return Err(SocketError::AddressNotAvailable);
            }
            self.bound.push((id, addr));
            Ok(())
        }
        fn listen(&mut self, id: SocketHandleId, backlog: usize) -> Result<(), SocketError> {
            self.events.borrow_mut().push(format!("listen({backlog})"));
            self.listened.push(id);
            Ok(())
        }
        fn accept(
            &mut self,
            _id: SocketHandleId,
        ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
            Err(SocketError::WouldBlock)
        }
        fn connect(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
            Err(SocketError::WouldBlock)
        }
        fn send(
            &mut self,
            _id: SocketHandleId,
            b: &[u8],
            _f: SendFlags,
        ) -> Result<usize, SocketError> {
            Ok(b.len())
        }
        fn recv(
            &mut self,
            _id: SocketHandleId,
            _b: &mut [u8],
            _f: RecvFlags,
        ) -> Result<usize, SocketError> {
            Err(SocketError::WouldBlock)
        }
        fn sendto(
            &mut self,
            _id: SocketHandleId,
            b: &[u8],
            _f: SendFlags,
            _d: Option<SocketAddrV4>,
        ) -> Result<usize, SocketError> {
            Ok(b.len())
        }
        fn recvfrom(
            &mut self,
            _id: SocketHandleId,
            _b: &mut [u8],
            _f: RecvFlags,
        ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
            Err(SocketError::WouldBlock)
        }
        fn shutdown(&mut self, _id: SocketHandleId, _h: ShutdownHow) -> Result<(), SocketError> {
            Ok(())
        }
        fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
            self.events.borrow_mut().push("close".to_string());
            Ok(())
        }
        fn getsockname(&self, id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            self.bound
                .iter()
                .find(|(h, _)| *h == id)
                .map(|(_, a)| *a)
                .ok_or(SocketError::InvalidArgument)
        }
        fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
            Err(SocketError::NotConnected)
        }
        fn setsockopt(
            &mut self,
            _id: SocketHandleId,
            o: SocketOption,
            v: SocketOptionValue,
        ) -> Result<(), SocketError> {
            self.events
                .borrow_mut()
                .push(format!("setsockopt({o:?}={v:?})"));
            if self.fail_setsockopt {
                return Err(SocketError::InvalidArgument);
            }
            Ok(())
        }
        fn getsockopt(
            &mut self,
            _id: SocketHandleId,
            _o: SocketOption,
        ) -> Result<SocketOptionValue, SocketError> {
            Err(SocketError::NoProtocolOption)
        }
        fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
            Ok(SocketReadiness::EMPTY)
        }
        fn max_udp_payload_len(&self) -> usize {
            1472
        }
    }

    impl SocketPollOps for RecordingNic {
        fn poll(&mut self, _now_ns: u64) -> PollOutcome {
            PollOutcome::default()
        }
        fn open_socket_count(&self) -> usize {
            self.bound.len()
        }
        fn pending_close_count(&self) -> usize {
            0
        }
    }

    // 1. Wildcard 0.0.0.0 bind with NIC replays SO_REUSEADDR before bind, records actual NIC
    //    bind/listen calls, AND accepts a 127.0.0.1 loopback client (kills PRRT_kwDOWXqvDs7JOcKR & PRRT_kwDOWXqvDs7JOcKU).
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut fds = FDTable::new(32);
    let mut tbl = SocketTable::new(BoxedSocketStack::new(RecordingNic::new(
        false,
        false,
        log.clone(),
    )));
    let srv = tbl.sys_socket(&mut fds, AF_INET, SOCK_STREAM, 0).unwrap();
    tbl.sys_setsockopt(&fds, srv, 1, 2, &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(
        tbl.sys_getsockopt(&fds, srv, 1, 2).unwrap(),
        1i32.to_le_bytes()
    );
    tbl.sys_bind(&fds, srv, SocketAddrV4::new([0, 0, 0, 0], 8080))
        .unwrap();
    tbl.sys_listen(&fds, srv, 4).unwrap();
    assert_eq!(
        *log.borrow(),
        vec![
            "socket",
            "setsockopt(ReuseAddr=Bool(true))",
            "bind([0, 0, 0, 0]:8080)",
            "listen(4)"
        ]
    );
    // Loopback client connects to 127.0.0.1:8080 and server readiness + accept4 succeed.
    let cli = tbl.sys_socket(&mut fds, AF_INET, SOCK_STREAM, 0).unwrap();
    let conn = tbl
        .sys_connect_for_task(&fds, cli, SocketAddrV4::new([127, 0, 0, 1], 8080), None)
        .unwrap();
    assert!(matches!(conn, SocketOpOutcome::Ready(())));
    assert!(tbl
        .readiness_for_fd(&fds, srv)
        .unwrap()
        .contains(PollEvents::READABLE));
    let acc = tbl.sys_accept4_for_task(&mut fds, srv, 0, None).unwrap();
    assert!(matches!(acc, SocketOpOutcome::Ready((_new_fd, _peer))));

    // 2. Second explicit bind on an already-bound local UDP socket with a healthy NIC MUST fail
    //    with EINVAL without calling backend socket/bind, keeping original port & queued datagram (kills PRRT_kwDOWXqvDs7JOcKT).
    let log2 = Rc::new(RefCell::new(Vec::new()));
    let mut fds2 = FDTable::new(32);
    let mut tbl2 = SocketTable::new(BoxedSocketStack::new(RecordingNic::new(
        false,
        false,
        log2.clone(),
    )));
    let u = tbl2.sys_socket(&mut fds2, AF_INET, SOCK_DGRAM, 0).unwrap();
    tbl2.sys_bind(&fds2, u, SocketAddrV4::new([127, 0, 0, 1], 0))
        .unwrap();
    let local_addr = tbl2.sys_getsockname(&fds2, u).unwrap();
    let peer = tbl2.sys_socket(&mut fds2, AF_INET, SOCK_DGRAM, 0).unwrap();
    tbl2.sys_bind(&fds2, peer, SocketAddrV4::new([127, 0, 0, 1], 0))
        .unwrap();
    assert!(matches!(
        tbl2.sys_sendto_for_task(&fds2, peer, b"kept", 0, Some(local_addr), None)
            .unwrap(),
        SocketOpOutcome::Ready(4)
    ));
    assert_eq!(
        tbl2.sys_bind(&fds2, u, SocketAddrV4::new([0, 0, 0, 0], 8081)),
        Err(Errno::EINVAL)
    );
    assert!(
        log2.borrow().is_empty(),
        "second bind must not allocate a replacement backend socket"
    );
    assert_eq!(tbl2.sys_getsockname(&fds2, u).unwrap(), local_addr);
    let mut rx = [0u8; 8];
    match tbl2
        .sys_recvfrom_for_task(&fds2, u, &mut rx, 0, None)
        .unwrap()
    {
        SocketOpOutcome::Ready((rn, _)) => assert_eq!(&rx[..rn], b"kept"),
        _ => panic!("expected queued datagram to survive rejected second bind"),
    }

    // 3. Option copy failure closes replacement and preserves local endpoint (kills PRRT_kwDOWXqvDs7JOcKU rollback).
    let log3 = Rc::new(RefCell::new(Vec::new()));
    let mut fds3 = FDTable::new(32);
    let mut tbl3 = SocketTable::new(BoxedSocketStack::new(RecordingNic::new(
        false,
        true,
        log3.clone(),
    )));
    let s3 = tbl3.sys_socket(&mut fds3, AF_INET, SOCK_STREAM, 0).unwrap();
    tbl3.sys_setsockopt(&fds3, s3, 1, 2, &1i32.to_le_bytes())
        .unwrap();
    assert!(tbl3
        .sys_bind(&fds3, s3, SocketAddrV4::new([0, 0, 0, 0], 9090))
        .is_err());
    assert_eq!(
        *log3.borrow(),
        vec!["socket", "setsockopt(ReuseAddr=Bool(true))", "close"]
    );
    assert_eq!(
        tbl3.sys_getsockopt(&fds3, s3, 1, 2).unwrap(),
        1i32.to_le_bytes()
    );

    // 4. Wildcard UDP mirror: send -> READABLE -> MSG_PEEK -> truncated recvfrom -> readiness
    //    clears (EAGAIN) -> loopback reply preserves source 127.0.0.1:9091 (kills PRRT_kwDOWXqvDs7JOtP1).
    let log4 = Rc::new(RefCell::new(Vec::new()));
    let mut fds4 = FDTable::new(32);
    let mut tbl4 = SocketTable::new(BoxedSocketStack::new(RecordingNic::new(false, false, log4)));
    let ws = tbl4.sys_socket(&mut fds4, AF_INET, SOCK_DGRAM, 0).unwrap();
    tbl4.sys_bind(&fds4, ws, SocketAddrV4::new([0, 0, 0, 0], 9091))
        .unwrap();
    let cl = tbl4.sys_socket(&mut fds4, AF_INET, SOCK_DGRAM, 0).unwrap();
    tbl4.sys_bind(&fds4, cl, SocketAddrV4::new([127, 0, 0, 1], 0))
        .unwrap();
    let cl_addr = tbl4.sys_getsockname(&fds4, cl).unwrap();
    assert!(matches!(
        tbl4.sys_sendto_for_task(
            &fds4,
            cl,
            b"hey",
            0,
            Some(SocketAddrV4::new([127, 0, 0, 1], 9091)),
            None
        )
        .unwrap(),
        SocketOpOutcome::Ready(3)
    ));
    assert!(tbl4
        .readiness_for_fd(&fds4, ws)
        .unwrap()
        .contains(PollEvents::READABLE));
    // MSG_PEEK (2) preserves datagram.
    let mut peek_buf = [0u8; 8];
    let pk = tbl4
        .sys_recvfrom_for_task(&fds4, ws, &mut peek_buf, 2 | 0x40, None)
        .unwrap();
    match pk {
        SocketOpOutcome::Ready((n, Some(from))) => {
            assert_eq!(&peek_buf[..n], b"hey");
            assert_eq!(from, cl_addr);
        }
        _ => panic!("expected MSG_PEEK Ready from wildcard UDP mirror"),
    }
    // Truncated nonblocking recvfrom (MSG_DONTWAIT=0x40) drains datagram and clears READABLE.
    let mut short_buf = [0u8; 2];
    let tr = tbl4
        .sys_recvfrom_detailed_for_task(&fds4, ws, &mut short_buf, 0x40, None)
        .unwrap();
    match tr {
        SocketOpOutcome::Ready(r) => {
            assert_eq!(r.copy_len, 2);
            assert_eq!(&short_buf[..2], b"he");
            assert!(r.truncated);
            assert_eq!(r.peer, Some(cl_addr));
        }
        _ => panic!("expected truncated Ready from wildcard UDP mirror"),
    }
    assert!(
        !tbl4
            .readiness_for_fd(&fds4, ws)
            .unwrap()
            .contains(PollEvents::READABLE),
        "READABLE must clear after consuming datagram"
    );
    assert_eq!(
        tbl4.sys_recvfrom_for_task(&fds4, ws, &mut peek_buf, 0x40, None),
        Err(Errno::EAGAIN)
    );
    // Reply to loopback client routes via bound mirror (source stays 127.0.0.1:9091).
    assert!(matches!(
        tbl4.sys_sendto_for_task(&fds4, ws, b"yo", 0, Some(cl_addr), None)
            .unwrap(),
        SocketOpOutcome::Ready(2)
    ));
    let mut rep = [0u8; 8];
    match tbl4
        .sys_recvfrom_for_task(&fds4, cl, &mut rep, 0x40, None)
        .unwrap()
    {
        SocketOpOutcome::Ready((n, Some(from))) => {
            assert_eq!(&rep[..n], b"yo");
            assert_eq!(from, SocketAddrV4::new([127, 0, 0, 1], 9091));
        }
        _ => panic!("expected loopback reply from 127.0.0.1:9091"),
    }

    // 5. Loopback conflict on 127.0.0.1:9092 fails wildcard 0.0.0.0:9092 with EADDRINUSE,
    //    rolls back NIC handle, lets FD2 bind 0.0.0.0:9093, and keeps FD1 accepting (kills PRRT_kwDOWXqvDs7JOtP4).
    let log5 = Rc::new(RefCell::new(Vec::new()));
    let mut fds5 = FDTable::new(32);
    let mut tbl5 = SocketTable::new(BoxedSocketStack::new(RecordingNic::new(
        false,
        false,
        log5.clone(),
    )));
    let l1 = tbl5.sys_socket(&mut fds5, AF_INET, SOCK_STREAM, 0).unwrap();
    tbl5.sys_bind(&fds5, l1, SocketAddrV4::new([127, 0, 0, 1], 9092))
        .unwrap();
    tbl5.sys_listen(&fds5, l1, 4).unwrap();
    let l2 = tbl5.sys_socket(&mut fds5, AF_INET, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        tbl5.sys_bind(&fds5, l2, SocketAddrV4::new([0, 0, 0, 0], 9092)),
        Err(Errno::EADDRINUSE)
    );
    assert!(
        log5.borrow().iter().any(|e| e == "close"),
        "failed wildcard mirror must close replacement NIC handle"
    );
    // l2 can still bind a free port and listen.
    tbl5.sys_bind(&fds5, l2, SocketAddrV4::new([0, 0, 0, 0], 9093))
        .unwrap();
    tbl5.sys_listen(&fds5, l2, 4).unwrap();
    // l1 still accepts connections cleanly.
    let c5 = tbl5.sys_socket(&mut fds5, AF_INET, SOCK_STREAM, 0).unwrap();
    assert!(matches!(
        tbl5.sys_connect_for_task(&fds5, c5, SocketAddrV4::new([127, 0, 0, 1], 9092), None)
            .unwrap(),
        SocketOpOutcome::Ready(())
    ));
    assert!(matches!(
        tbl5.sys_accept4_for_task(&mut fds5, l1, 0, None).unwrap(),
        SocketOpOutcome::Ready(_)
    ));
}

#[test]
fn lx31b_live_xsave_ctx_limit_refuses_65th_and_reuses_after_exit() {
    use linux_abi::process::{CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM};
    use linux_abi::syscall::{SYS_CLONE, SYS_EXIT};

    let clone_attempts = Arc::new(AtomicUsize::new(0));
    let saw_eagain = Arc::new(AtomicUsize::new(0));
    let exited_one = Arc::new(AtomicUsize::new(0));
    let phase = Arc::new(AtomicUsize::new(0));
    let mmap_done = Arc::new(AtomicUsize::new(0));
    let ca = clone_attempts.clone();
    let eagain = saw_eagain.clone();
    let ex = exited_one.clone();
    let ph = phase.clone();
    let md = mmap_done.clone();

    let clone_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let child_stack = SCRATCH_VA + PAGE_SIZE * 2 - 16;

    run_kernel(
        &[],
        Box::new(move |_asid, regs, _mem| {
            let p = ph.load(Ordering::SeqCst);
            // Child threads run on `child_stack` while parent retains its initial stack.
            if regs.rsp == child_stack {
                if p == 1
                    && ex
                        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    return syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs);
                }
                if p >= 2 {
                    return syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs);
                }
                return syscall_exit(24, 0, 0, 0, 0, 0, regs); // sched_yield
            }
            // Parent path.
            if md
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE * 2,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                );
            }
            match p {
                0 => {
                    let prev_attempts = ca.load(Ordering::SeqCst);
                    if prev_attempts > 0 {
                        if prev_attempts == 64 {
                            // 64th clone (65th live context) MUST fail with EAGAIN.
                            assert_eq!(regs.rax, Errno::EAGAIN.to_linux_ret());
                            eagain.store(1, Ordering::SeqCst);
                            ph.store(1, Ordering::SeqCst);
                            return syscall_exit(24, 0, 0, 0, 0, 0, regs);
                        }
                        assert!(
                            regs.rax > 0 && regs.rax < 0x8000_0000_0000,
                            "expected clone #{prev_attempts} to succeed, got {}",
                            regs.rax
                        );
                    }
                    ca.fetch_add(1, Ordering::SeqCst);
                    syscall_exit(SYS_CLONE, clone_flags, child_stack, 0, 0, 0, regs)
                }
                1 => {
                    if ex.load(Ordering::SeqCst) == 0 {
                        return syscall_exit(24, 0, 0, 0, 0, 0, regs);
                    }
                    ph.store(2, Ordering::SeqCst);
                    // One child exited and freed a context slot; retry clone MUST succeed!
                    syscall_exit(SYS_CLONE, clone_flags, child_stack, 0, 0, 0, regs)
                }
                _ => {
                    assert_eq!(eagain.load(Ordering::SeqCst), 1);
                    assert!(
                        regs.rax > 0 && regs.rax < 0x8000_0000_0000,
                        "expected clone reuse success after exit, got {}",
                        regs.rax
                    );
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );
}

#[test]
fn lx31b_fable_dgram_caps_tcp_dup_bind_nofollow_dotdot_root_fault_ptrs_and_shared_madv() {
    use linux_abi::local_socket::{LocalSocketState, LOCAL_MAX_DGRAMS, LOCAL_TOTAL_MEM_CAP};
    use linux_abi::misc_syscalls::O_NOFOLLOW;
    use linux_abi::syscall::{SYS_MADVISE, SYS_MPROTECT, SYS_WRITE, SYS_WRITEV};
    use net_core::{RecvFlags, SendFlags, SocketError, SocketOption, SocketOptionValue};

    // 1. P1-3: zero-length datagram count cap (64) + global memory cap (2 MiB) across sockets.
    let mut ls = LocalSocketState::new();
    let rx = ls.create_inet(SOCK_DGRAM).unwrap();
    ls.bind(rx, SocketAddrV4::new([127, 0, 0, 1], 7001))
        .unwrap();
    let tx = ls.create_inet(SOCK_DGRAM).unwrap();
    ls.bind(tx, SocketAddrV4::new([127, 0, 0, 1], 0)).unwrap();
    let no_send = SendFlags {
        dont_wait: true,
        no_signal: false,
    };
    let no_recv = RecvFlags {
        dont_wait: true,
        peek: false,
        trunc: false,
    };
    for _ in 0..LOCAL_MAX_DGRAMS {
        assert_eq!(
            ls.sendto(
                tx,
                b"",
                no_send,
                Some(SocketAddrV4::new([127, 0, 0, 1], 7001))
            ),
            Ok(0)
        );
    }
    assert_eq!(
        ls.sendto(
            tx,
            b"",
            no_send,
            Some(SocketAddrV4::new([127, 0, 0, 1], 7001))
        ),
        Err(SocketError::WouldBlock)
    );
    let mut dummy = [0u8; 4];
    assert!(ls.recvfrom(rx, &mut dummy, no_recv).is_ok());
    assert_eq!(
        ls.sendto(
            tx,
            b"",
            no_send,
            Some(SocketAddrV4::new([127, 0, 0, 1], 7001))
        ),
        Ok(0)
    );
    let _ = ls.close(rx);
    let _ = ls.close(tx);

    // Fill global 2 MiB datagram budget across multiple sockets (each holds <= 64 KiB).
    let mut receivers = Vec::new();
    let chunk = vec![0x5Au8; 64 * 1024];
    let sender = ls.create_inet(SOCK_DGRAM).unwrap();
    ls.bind(sender, SocketAddrV4::new([127, 0, 0, 1], 0))
        .unwrap();
    let mut hit_global_cap = false;
    for i in 0..40u16 {
        let r = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(r, SocketAddrV4::new([127, 0, 0, 1], 7100 + i))
            .unwrap();
        receivers.push(r);
        match ls.sendto(
            sender,
            &chunk,
            no_send,
            Some(SocketAddrV4::new([127, 0, 0, 1], 7100 + i)),
        ) {
            Ok(_) => {}
            Err(SocketError::WouldBlock) => {
                hit_global_cap = true;
                break;
            }
            Err(e) => panic!("unexpected global cap error: {e:?}"),
        }
    }
    assert!(
        hit_global_cap,
        "expected LOCAL_TOTAL_MEM_CAP ({LOCAL_TOTAL_MEM_CAP}) to reject further datagrams"
    );
    for r in receivers {
        let _ = ls.close(r);
    }
    // After closing receivers, memory charge is reclaimed and sends succeed again.
    let r_after = ls.create_inet(SOCK_DGRAM).unwrap();
    ls.bind(r_after, SocketAddrV4::new([127, 0, 0, 1], 7999))
        .unwrap();
    assert_eq!(
        ls.sendto(
            sender,
            b"ok",
            no_send,
            Some(SocketAddrV4::new([127, 0, 0, 1], 7999))
        ),
        Ok(2)
    );

    // 2. Duplicate TCP bind returns AddressInUse unless SO_REUSEADDR allows on non-listening pair.
    let t1 = ls.create_inet(SOCK_STREAM).unwrap();
    ls.bind(t1, SocketAddrV4::new([127, 0, 0, 1], 8123))
        .unwrap();
    let t2 = ls.create_inet(SOCK_STREAM).unwrap();
    assert_eq!(
        ls.bind(t2, SocketAddrV4::new([127, 0, 0, 1], 8123)),
        Err(SocketError::AddressInUse)
    );
    assert_eq!(
        ls.bind(t2, SocketAddrV4::new([0, 0, 0, 0], 8123)),
        Err(SocketError::AddressInUse)
    );
    ls.setsockopt(t1, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
        .unwrap();
    ls.setsockopt(t2, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
        .unwrap();
    assert!(ls.bind(t2, SocketAddrV4::new([127, 0, 0, 1], 8123)).is_ok());

    // 2a. Ephemeral port allocator skips already-bound non-listening TCP port (kills PRRT_kwDOWXqvDs7JO-8B).
    let mut ls_eph = LocalSocketState::new();
    let ta = ls_eph.create_inet(SOCK_STREAM).unwrap();
    ls_eph
        .bind(ta, SocketAddrV4::new([127, 0, 0, 1], 49152))
        .unwrap();
    let tb = ls_eph.create_inet(SOCK_STREAM).unwrap();
    ls_eph
        .bind(tb, SocketAddrV4::new([127, 0, 0, 1], 0))
        .unwrap();
    let port_b = ls_eph.getsockname(tb).unwrap().port;
    assert_ne!(
        port_b, 49152,
        "ephemeral allocator must skip already-bound TCP port 49152"
    );
    assert!(ls_eph.listen(ta, 4).is_ok());
    assert!(ls_eph.listen(tb, 4).is_ok());

    // 2c. Wildcard TCP outbound bind(0.0.0.0:8100)->connect(10.0.0.2:8000)->recvfrom reads NIC, not mirror (kills PRRT_kwDOWXqvDs7JO-7_).
    {
        use linux_abi::fd_table::FDTable;
        use linux_abi::socket_syscalls::{
            BoxedSocketStack, SocketOpOutcome, SocketPollOps, SocketTable,
        };
        use net_core::{
            PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketHandleId, SocketOps,
            SocketReadiness,
        };
        struct OutboundTcpNic;
        impl SocketOps for OutboundTcpNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                Ok(SocketHandleId::new(1, 1))
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(
                &mut self,
                _id: SocketHandleId,
                _a: SocketAddrV4,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                b[0] = b'Z';
                Ok(1)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
                _d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                b[0] = b'Z';
                Ok((1, Some(SocketAddrV4::new([10, 0, 0, 2], 8000))))
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 8100))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([10, 0, 0, 2], 8000))
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                Ok(SocketReadiness::EMPTY)
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for OutboundTcpNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        let mut fds_t = FDTable::new(16);
        let mut tbl_t = SocketTable::new(BoxedSocketStack::new(OutboundTcpNic));
        let s_t = tbl_t
            .sys_socket(&mut fds_t, AF_INET, SOCK_STREAM, 0)
            .unwrap();
        tbl_t
            .sys_bind(&fds_t, s_t, SocketAddrV4::new([0, 0, 0, 0], 8100))
            .unwrap();
        assert!(matches!(
            tbl_t
                .sys_connect_for_task(&fds_t, s_t, SocketAddrV4::new([10, 0, 0, 2], 8000), None)
                .unwrap(),
            SocketOpOutcome::Ready(())
        ));
        let mut rx_t = [0u8; 4];
        match tbl_t
            .sys_recvfrom_for_task(&fds_t, s_t, &mut rx_t, 0x40, None)
            .unwrap()
        {
            SocketOpOutcome::Ready((n, _)) => assert_eq!(&rx_t[..n], b"Z"),
            _ => panic!("expected NIC recvfrom byte on outbound wildcard TCP socket"),
        }
    }

    // 2b. O_NOFOLLOW on a symlink returns ELOOP via sys_openat.
    {
        use linux_abi::fd_table::FDTable;
        use linux_abi::file_syscalls::{sys_openat, FsContext};
        use linux_abi::task::Task;
        use snapfs_core::{
            CreateAttrs, DirEntry, DirEntryKind, FileAttr, FsError, FsOps, ObjHandle, ObjectId,
            ReaddirPage, SetAttr, TxgCommitResult,
        };
        struct SymStubFs(ObjHandle);
        impl FsOps for SymStubFs {
            fn root(&self) -> ObjHandle {
                self.0
            }
            fn lookup_at(&mut self, _dir: ObjHandle, _name: &[u8]) -> Result<DirEntry, FsError> {
                Ok(DirEntry {
                    name: b"sym".to_vec(),
                    handle: ObjHandle::new(ObjectId(2), 1),
                    kind: DirEntryKind::Symlink,
                })
            }
            fn lookup_path_at_nofollow(
                &mut self,
                _base: ObjHandle,
                _path: &[u8],
            ) -> Result<DirEntry, FsError> {
                Ok(DirEntry {
                    name: b"sym".to_vec(),
                    handle: ObjHandle::new(ObjectId(2), 1),
                    kind: DirEntryKind::Symlink,
                })
            }
            fn getattr(&mut self, _h: ObjHandle) -> Result<FileAttr, FsError> {
                Err(FsError::NotFound)
            }
            fn setattr(&mut self, _h: ObjHandle, _a: SetAttr) -> Result<FileAttr, FsError> {
                Err(FsError::NotFound)
            }
            fn parent_dir(&mut self, _dir: ObjHandle) -> Result<ObjHandle, FsError> {
                Ok(self.0)
            }
            fn readlink(&mut self, _h: ObjHandle) -> Result<Vec<u8>, FsError> {
                Ok(b"/target".to_vec())
            }
            fn readdir(
                &mut self,
                _d: ObjHandle,
                _c: Option<&[u8]>,
                _m: usize,
            ) -> Result<ReaddirPage, FsError> {
                Err(FsError::NotDirectory)
            }
            fn read(&mut self, _h: ObjHandle, _o: u64, _b: &mut [u8]) -> Result<usize, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn write(
                &mut self,
                _h: ObjHandle,
                _o: u64,
                _d: &[u8],
                _n: u64,
            ) -> Result<usize, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn truncate(&mut self, _h: ObjHandle, _s: u64, _n: u64) -> Result<(), FsError> {
                Err(FsError::InvalidArgument)
            }
            fn create(
                &mut self,
                _d: ObjHandle,
                _name: &[u8],
                _m: CreateAttrs,
            ) -> Result<ObjHandle, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn mkdir(
                &mut self,
                _d: ObjHandle,
                _name: &[u8],
                _m: CreateAttrs,
            ) -> Result<ObjHandle, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn symlink(
                &mut self,
                _d: ObjHandle,
                _name: &[u8],
                _t: &[u8],
                _m: CreateAttrs,
            ) -> Result<ObjHandle, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn link(
                &mut self,
                _h: ObjHandle,
                _d: ObjHandle,
                _name: &[u8],
                _n: u64,
            ) -> Result<(), FsError> {
                Err(FsError::InvalidArgument)
            }
            fn unlink(&mut self, _d: ObjHandle, _name: &[u8], _n: u64) -> Result<(), FsError> {
                Err(FsError::InvalidArgument)
            }
            fn rmdir(&mut self, _d: ObjHandle, _name: &[u8], _n: u64) -> Result<(), FsError> {
                Err(FsError::InvalidArgument)
            }
            fn rename(
                &mut self,
                _sd: ObjHandle,
                _sn: &[u8],
                _dd: ObjHandle,
                _dn: &[u8],
                _n: u64,
            ) -> Result<(), FsError> {
                Err(FsError::InvalidArgument)
            }
            fn fsync(&mut self, _h: ObjHandle, _n: u64) -> Result<TxgCommitResult, FsError> {
                Err(FsError::InvalidArgument)
            }
            fn sync(&mut self, _n: u64) -> Result<TxgCommitResult, FsError> {
                Err(FsError::InvalidArgument)
            }
        }
        let mut mock = MockFrame::new(MockConfig::default());
        let asid = 1u16;
        let va = 0x1000_0000u64;
        let (gpa, _) = mock.user_space().untyped_ram_range();
        mock.user_space_mut()
            .map_untyped(
                asid,
                va,
                gpa,
                hv_abi::ProtFlags::from_bits(PROT_RW as u32).unwrap(),
            )
            .unwrap();
        mock.user_space_mut()
            .copy_to_user(asid, va, b"/sym\0")
            .unwrap();
        let task = Task::new(
            linux_abi::task::TaskId::new(1).unwrap(),
            linux_abi::task::TaskId::new(1).unwrap(),
            asid,
            Default::default(),
        )
        .unwrap();
        let root = ObjHandle::new(ObjectId(1), 1);
        let mut fs = SymStubFs(root);
        let mut fds = FDTable::new(16);
        let mut ctx = FsContext::new(root);
        let err = sys_openat(
            &mut mock,
            &task,
            &mut fds,
            &mut fs,
            &mut ctx,
            AT_FDCWD as i32,
            va,
            O_NOFOLLOW,
            0,
        );
        assert_eq!(err, Err(Errno::ELOOP));
    }

    // 3. Kernel-level checks: write(-1, bad_ptr, 1)==EBADF, open("../init") & mkdir("../q") from /,
    //    O_NOFOLLOW -> ELOOP, writev/newfstatat from unfaulted file mapping, and
    //    MAP_SHARED|MAP_ANON PROT_NONE -> mprotect(RW) -> MADV_DONTNEED -> fork shares frame.
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let cstep = Arc::new(AtomicUsize::new(0));
    let cs = cstep.clone();
    let ro_fd = Arc::new(AtomicI32::new(-1));
    let ro_va = Arc::new(AtomicU64::new(0));
    let shm_va = Arc::new(AtomicU64::new(0));
    let rf = ro_fd.clone();
    let rv = ro_va.clone();
    let sv = shm_va.clone();

    run_kernel(
        &[("/ro_path.txt", b"/init\0")],
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                let va = sv.load(Ordering::SeqCst);
                let mut b = [0u8; 4];
                mem.copy_from_user(asid, va, &mut b).unwrap();
                assert_eq!(u32::from_le_bytes(b), 0x1234_5678);
                mem.copy_to_user(asid, va, &0x8765_4321u32.to_le_bytes())
                    .unwrap();
                let _ = cs.fetch_add(1, Ordering::SeqCst);
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
            }
            match s.fetch_add(1, Ordering::SeqCst) {
                // write(-1, bad_ptr, 1) -> EBADF (not EFAULT).
                0 => syscall_exit(SYS_WRITE, u64::MAX, 0xdead_beef, 1, 0, 0, regs),
                1 => {
                    assert_eq!(regs.rax, Errno::EBADF.to_linux_ret());
                    syscall_exit(
                        SYS_MMAP,
                        SCRATCH_VA,
                        PAGE_SIZE,
                        PROT_RW,
                        MAP_PRIV_ANON_FIXED,
                        0,
                        regs,
                    )
                }
                // open("../init") from / -> succeeds!
                2 => {
                    mem.copy_to_user(asid, SCRATCH_VA + 64, b"../init\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 64, 0, 0, 0, regs)
                }
                // mkdir("../q") from / -> succeeds!
                3 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    mem.copy_to_user(asid, SCRATCH_VA + 96, b"../q\0").unwrap();
                    syscall_exit(
                        linux_abi::syscall::SYS_MKDIRAT,
                        AT_FDCWD,
                        SCRATCH_VA + 96,
                        0o755,
                        0,
                        0,
                        regs,
                    )
                }
                // Open /ro_path.txt (contains "/init\0") and map it untouched.
                4 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 128, b"/ro_path.txt\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 128, 0, 0, 0, regs)
                }
                5 => {
                    let fd = regs.rax as i32;
                    assert!(fd >= 0);
                    rf.store(fd, Ordering::SeqCst);
                    syscall_exit(SYS_MMAP, 0, PAGE_SIZE, PROT_READ, 0x02, fd as u64, regs)
                }
                // newfstatat with path pointer into untouched file mapping.
                6 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    rv.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(
                        linux_abi::syscall::SYS_NEWFSTATAT,
                        AT_FDCWD,
                        regs.rax,
                        SCRATCH_VA + 256,
                        0,
                        0,
                        regs,
                    )
                }
                // writev to stdout with iov_base pointing into untouched file mapping.
                7 => {
                    assert_eq!(regs.rax, 0);
                    let mut iov = [0u8; 16];
                    iov[0..8].copy_from_slice(&rv.load(Ordering::SeqCst).to_le_bytes());
                    iov[8..16].copy_from_slice(&5u64.to_le_bytes());
                    mem.copy_to_user(asid, SCRATCH_VA + 512, &iov).unwrap();
                    syscall_exit(SYS_WRITEV, 1, SCRATCH_VA + 512, 1, 0, 0, regs)
                }
                // P2-7: MAP_SHARED | MAP_ANON with PROT_NONE -> mprotect(RW) -> write -> MADV_DONTNEED -> fork.
                8 => {
                    assert_eq!(regs.rax, 5);
                    syscall_exit(SYS_MMAP, 0, PAGE_SIZE, 0, MAP_SHARED_ANON, u64::MAX, regs)
                }
                9 => {
                    assert!(regs.rax < 0x8000_0000_0000);
                    sv.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_MPROTECT, regs.rax, PAGE_SIZE, PROT_RW, 0, 0, regs)
                }
                10 => {
                    assert_eq!(regs.rax, 0);
                    let va = sv.load(Ordering::SeqCst);
                    // Fault in page before writing.
                    UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        fault_addr: va,
                        error_code: 0x6, // user write not-present
                        vector: 14,
                    }
                }
                11 => {
                    let va = sv.load(Ordering::SeqCst);
                    mem.copy_to_user(asid, va, &0x1234_5678u32.to_le_bytes())
                        .unwrap();
                    syscall_exit(
                        SYS_MADVISE,
                        va,
                        PAGE_SIZE,
                        4, /* MADV_DONTNEED */
                        0,
                        0,
                        regs,
                    )
                }
                12 => {
                    assert_eq!(regs.rax, 0);
                    // MADV_DONTNEED on MAP_SHARED must NOT zero the page.
                    let va = sv.load(Ordering::SeqCst);
                    let mut b = [0u8; 4];
                    mem.copy_from_user(asid, va, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 0x1234_5678);
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                }
                13 => syscall_exit(SYS_WAIT4, regs.rax, 0, 0, 0, 0, regs),
                _ => {
                    // Child's write MUST be visible to parent (shared frame after PROT_NONE->mprotect->fork).
                    let va = sv.load(Ordering::SeqCst);
                    let mut b = [0u8; 4];
                    mem.copy_from_user(asid, va, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 0x8765_4321);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );
}

#[test]
fn lx31b_round6_astra_and_fable_regressions() {
    use linux_abi::fd_table::FDTable;
    use linux_abi::local_socket::{LocalSocketState, LOCAL_MAX_DGRAMS, LOCAL_TOTAL_MEM_CAP};
    use linux_abi::socket_syscalls::{
        BoxedSocketStack, SocketOpOutcome, SocketPollOps, SocketTable,
    };
    use linux_abi::syscall::{SYS_MKDIR, SYS_MPROTECT, SYS_PWRITE64};
    use linux_abi::wait_queue::PollEvents;
    use linux_abi::EpollSource;
    use net_core::{
        PollOutcome, RecvFlags, SendFlags, ShutdownHow, SocketError, SocketHandleId, SocketOps,
        SocketOption, SocketOptionValue, SocketReadiness,
    };
    use std::cell::Cell;
    use std::rc::Rc;

    // 1. Fable P1-2: AF_UNIX stream bytes charged against LOCAL_TOTAL_MEM_CAP and reclaimed on close.
    {
        let mut ls = LocalSocketState::new();
        let mut pairs = Vec::new();
        let chunk = vec![0xAAu8; 64 * 1024];
        let no_send = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let mut hit_cap = false;
        for _ in 0..40 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            pairs.push((a, b));
            match ls.sendto(a, &chunk, no_send, None) {
                Ok(n) if n == chunk.len() => {}
                Ok(_) | Err(SocketError::WouldBlock) => {
                    hit_cap = true;
                    break;
                }
                Err(e) => panic!("unexpected stream cap error: {e:?}"),
            }
        }
        assert!(
            hit_cap,
            "expected stream bytes to hit LOCAL_TOTAL_MEM_CAP ({LOCAL_TOTAL_MEM_CAP})"
        );
        for (a, b) in pairs {
            let _ = ls.close(a);
            let _ = ls.close(b);
        }
        let (a2, b2) = ls.create_unix_pair(SOCK_STREAM).unwrap();
        assert_eq!(ls.sendto(a2, b"ok", no_send, None), Ok(2));
        let _ = ls.close(a2);
        let _ = ls.close(b2);
    }

    // 2. Fable P2-1: blocking AF_INET UDP sendto drops cleanly (Ok(len)) instead of hanging at >64 datagrams.
    {
        let mut ls = LocalSocketState::new();
        let rx = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(rx, SocketAddrV4::new([127, 0, 0, 1], 9200))
            .unwrap();
        let tx = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(tx, SocketAddrV4::new([127, 0, 0, 1], 0)).unwrap();
        let blocking_send = SendFlags {
            dont_wait: false,
            no_signal: false,
        };
        for _ in 0..(LOCAL_MAX_DGRAMS + 10) {
            assert_eq!(
                ls.sendto(
                    tx,
                    b"x",
                    blocking_send,
                    Some(SocketAddrV4::new([127, 0, 0, 1], 9200))
                ),
                Ok(1)
            );
        }
    }

    // 3. Fable P2-2: SO_REUSEADDR bind succeeds over an accepted/connected non-listening TCP socket.
    {
        let mut ls = LocalSocketState::new();
        let srv = ls.create_inet(SOCK_STREAM).unwrap();
        ls.setsockopt(srv, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
            .unwrap();
        ls.bind(srv, SocketAddrV4::new([127, 0, 0, 1], 9210))
            .unwrap();
        ls.listen(srv, 4).unwrap();
        let cli = ls.create_inet(SOCK_STREAM).unwrap();
        ls.connect(cli, SocketAddrV4::new([127, 0, 0, 1], 9210))
            .unwrap();
        let (acc, _) = ls.accept(srv).unwrap();
        let _ = ls.close(srv);
        let srv2 = ls.create_inet(SOCK_STREAM).unwrap();
        ls.setsockopt(srv2, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
            .unwrap();
        assert!(ls
            .bind(srv2, SocketAddrV4::new([127, 0, 0, 1], 9210))
            .is_ok());
        assert!(ls.listen(srv2, 4).is_ok());
        let _ = ls.close(acc);
        let _ = ls.close(cli);
        let _ = ls.close(srv2);
    }

    // 4. Astra PRRT_kwDOWXqvDs7JPTWC: nonblocking wildcard TCP connect InProgress must NOT report WRITABLE
    //    until NIC becomes writable.
    {
        let nic_writable = Rc::new(Cell::new(false));
        struct HandshakeNic {
            writable: Rc<Cell<bool>>,
            next: u32,
        }
        impl SocketOps for HandshakeNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                let h = SocketHandleId::new(self.next, 1);
                self.next += 1;
                Ok(h)
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(
                &mut self,
                _id: SocketHandleId,
                _a: SocketAddrV4,
            ) -> Result<(), SocketError> {
                Err(SocketError::InProgress)
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
                _d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 8100))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Err(SocketError::NotConnected)
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                if self.writable.get() {
                    Ok(SocketReadiness::WRITABLE)
                } else {
                    Ok(SocketReadiness::EMPTY)
                }
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for HandshakeNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(HandshakeNic {
            writable: nic_writable.clone(),
            next: 1,
        }));
        let fd = tbl
            .sys_socket(&mut fds, AF_INET, SOCK_STREAM | 0x800, 0)
            .unwrap();
        tbl.sys_bind(&fds, fd, SocketAddrV4::new([0, 0, 0, 0], 8100))
            .unwrap();
        assert_eq!(
            tbl.sys_connect_for_task(&fds, fd, SocketAddrV4::new([10, 0, 0, 2], 8000), None),
            Err(Errno::EINPROGRESS)
        );
        assert!(
            !tbl.readiness_for_fd(&fds, fd)
                .unwrap()
                .contains(PollEvents::WRITABLE),
            "mirror WRITABLE must NOT fire during nonblocking TCP handshake"
        );
        nic_writable.set(true);
        assert!(tbl
            .readiness_for_fd(&fds, fd)
            .unwrap()
            .contains(PollEvents::WRITABLE));
    }

    // 5. Astra PRRT_kwDOWXqvDs7JPTWE: connected UDP peer filtering on wildcard-external and local-only sockets.
    {
        struct QuietUdpNic;
        impl SocketOps for QuietUdpNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                Ok(SocketHandleId::new(1, 1))
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(
                &mut self,
                _id: SocketHandleId,
                _a: SocketAddrV4,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
                _d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 8880))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([10, 0, 0, 2], 8000))
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                Ok(SocketReadiness::EMPTY)
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for QuietUdpNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(QuietUdpNic));
        let u = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, u, SocketAddrV4::new([0, 0, 0, 0], 8880))
            .unwrap();
        assert!(matches!(
            tbl.sys_connect_for_task(&fds, u, SocketAddrV4::new([10, 0, 0, 2], 8000), None)
                .unwrap(),
            SocketOpOutcome::Ready(())
        ));
        let rogue = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, rogue, SocketAddrV4::new([127, 0, 0, 1], 8882))
            .unwrap();
        let _ = tbl
            .sys_sendto_for_task(
                &fds,
                rogue,
                b"rogue",
                0x40,
                Some(SocketAddrV4::new([127, 0, 0, 1], 8880)),
                None,
            )
            .unwrap();
        assert!(!tbl
            .readiness_for_fd(&fds, u)
            .unwrap()
            .contains(PollEvents::READABLE));
        let mut buf = [0u8; 16];
        assert_eq!(
            tbl.sys_recvfrom_for_task(&fds, u, &mut buf, 0x40, None),
            Err(Errno::EAGAIN)
        );

        let mut ls = LocalSocketState::new();
        let rx = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(rx, SocketAddrV4::new([127, 0, 0, 1], 8890))
            .unwrap();
        let s_bad = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(s_bad, SocketAddrV4::new([127, 0, 0, 1], 8882))
            .unwrap();
        let s_ok = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(s_ok, SocketAddrV4::new([127, 0, 0, 1], 8881))
            .unwrap();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        ls.sendto(
            s_bad,
            b"bad",
            sf,
            Some(SocketAddrV4::new([127, 0, 0, 1], 8890)),
        )
        .unwrap();
        ls.sendto(
            s_ok,
            b"good",
            sf,
            Some(SocketAddrV4::new([127, 0, 0, 1], 8890)),
        )
        .unwrap();
        ls.connect(rx, SocketAddrV4::new([127, 0, 0, 1], 8881))
            .unwrap();
        let rf_peek = RecvFlags {
            dont_wait: true,
            peek: true,
            trunc: false,
        };
        let (pn, pfrom) = ls.recvfrom(rx, &mut buf, rf_peek).unwrap();
        assert_eq!(&buf[..pn], b"good");
        assert_eq!(pfrom, Some(SocketAddrV4::new([127, 0, 0, 1], 8881)));
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let (n, from) = ls.recvfrom(rx, &mut buf, rf).unwrap();
        assert_eq!(&buf[..n], b"good");
        assert_eq!(from, Some(SocketAddrV4::new([127, 0, 0, 1], 8881)));
    }

    // 6. Astra PRRT_kwDOWXqvDs7JPTWB + Fable P2-3: mixed & untouched MAP_SHARED|MAP_ANON fork + mkdir/pwrite64 faulting ptrs.
    let step = Arc::new(AtomicUsize::new(0));
    let s = step.clone();
    let va_mixed = Arc::new(AtomicU64::new(0));
    let va_untouched = Arc::new(AtomicU64::new(0));
    let ro_va = Arc::new(AtomicU64::new(0));
    let vm = va_mixed.clone();
    let vu = va_untouched.clone();
    let rv = ro_va.clone();

    let child_faulted = Arc::new(AtomicUsize::new(0));
    let cf = child_faulted.clone();

    run_kernel(
        &[("/dir_name.txt", b"/p23dir\0"), ("/out.txt", b"")],
        Box::new(move |asid, regs, mem| {
            if asid != 1 {
                let m = vm.load(Ordering::SeqCst);
                let u = vu.load(Ordering::SeqCst);
                if cf.fetch_add(1, Ordering::SeqCst) == 0 {
                    return UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        fault_addr: m + PAGE_SIZE,
                        error_code: 0x6,
                        vector: 14,
                    };
                }
                mem.copy_to_user(asid, m, &42u32.to_le_bytes()).unwrap();
                mem.copy_to_user(asid, m + PAGE_SIZE, &43u32.to_le_bytes())
                    .unwrap();
                mem.copy_to_user(asid, u, &77u32.to_le_bytes()).unwrap();
                mem.copy_to_user(asid, u + PAGE_SIZE, &88u32.to_le_bytes())
                    .unwrap();
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
            }
            match s.fetch_add(1, Ordering::SeqCst) {
                0 => syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                ),
                1 => {
                    mem.copy_to_user(asid, SCRATCH_VA, b"/dir_name.txt\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA, 0, 0, 0, regs)
                }
                2 => {
                    let fd = regs.rax as i32;
                    syscall_exit(SYS_MMAP, 0, PAGE_SIZE, PROT_READ, 0x02, fd as u64, regs)
                }
                3 => {
                    rv.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_MKDIR, regs.rax, 0o755, 0, 0, 0, regs)
                }
                4 => {
                    assert_eq!(regs.rax, 0);
                    mem.copy_to_user(asid, SCRATCH_VA + 32, b"/out.txt\0")
                        .unwrap();
                    syscall_exit(SYS_OPENAT, AT_FDCWD, SCRATCH_VA + 32, 2, 0, 0, regs)
                }
                5 => {
                    let fd = regs.rax as i32;
                    syscall_exit(
                        SYS_PWRITE64,
                        fd as u64,
                        rv.load(Ordering::SeqCst),
                        7,
                        0,
                        0,
                        regs,
                    )
                }
                6 => {
                    assert_eq!(regs.rax, 7);
                    syscall_exit(
                        SYS_MMAP,
                        0,
                        PAGE_SIZE * 2,
                        0,
                        MAP_SHARED_ANON,
                        u64::MAX,
                        regs,
                    )
                }
                7 => {
                    vm.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_MPROTECT, regs.rax, PAGE_SIZE * 2, PROT_RW, 0, 0, regs)
                }
                8 => {
                    assert_eq!(regs.rax, 0);
                    UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        fault_addr: vm.load(Ordering::SeqCst),
                        error_code: 0x6,
                        vector: 14,
                    }
                }
                9 => syscall_exit(
                    SYS_MMAP,
                    0,
                    PAGE_SIZE * 2,
                    PROT_RW,
                    MAP_SHARED_ANON,
                    u64::MAX,
                    regs,
                ),
                10 => {
                    vu.store(regs.rax, Ordering::SeqCst);
                    syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                }
                11 => syscall_exit(SYS_WAIT4, regs.rax, 0, 0, 0, 0, regs),
                12 => UserExitInfo {
                    reason: UserExitReason::PageFault as u32,
                    fault_addr: vm.load(Ordering::SeqCst) + PAGE_SIZE,
                    error_code: 0x4,
                    vector: 14,
                },
                _ => {
                    let m = vm.load(Ordering::SeqCst);
                    let u = vu.load(Ordering::SeqCst);
                    let mut b = [0u8; 4];
                    mem.copy_from_user(asid, m, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 42);
                    mem.copy_from_user(asid, m + PAGE_SIZE, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 43);
                    mem.copy_from_user(asid, u, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 77);
                    mem.copy_from_user(asid, u + PAGE_SIZE, &mut b).unwrap();
                    assert_eq!(u32::from_le_bytes(b), 88);
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            }
        }),
    );

    // 7. Astra PRRT_kwDOWXqvDs7JPmvh: fill 32 socketpairs with 64 KiB each, verify an empty pair
    //    returns WouldBlock AND is NOT WRITABLE, then reading 1 byte from another pair puts the
    //    empty pair's writer in take_dirty(), restores WRITABLE, and lets its retry succeed.
    {
        let mut ls = LocalSocketState::new();
        let chunk = vec![0x42u8; 64 * 1024];
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let mut full_pairs = Vec::new();
        for _ in 0..32 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &chunk, sf, None), Ok(chunk.len()));
            full_pairs.push((a, b));
        }
        let (empty_w, empty_r) = ls.create_unix_pair(SOCK_STREAM).unwrap();
        let _ = ls.take_dirty();
        assert_eq!(
            ls.sendto(empty_w, b"z", sf, None),
            Err(SocketError::WouldBlock)
        );
        assert!(
            !ls.poll_readiness(empty_w)
                .unwrap()
                .contains(SocketReadiness::WRITABLE),
            "empty pair writer must NOT report WRITABLE when global budget is full"
        );
        let mut one = [0u8; 1];
        assert_eq!(ls.recvfrom(full_pairs[0].1, &mut one, rf), Ok((1, None)));
        // Reading 1 byte leaves the 4096-byte chunk allocated (heap_capacity still charged),
        // so global budget is still full until the chunk is completely drained.
        assert!(!ls
            .poll_readiness(empty_w)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        let mut rest_of_chunk = vec![0u8; 4095];
        assert_eq!(
            ls.recvfrom(full_pairs[0].1, &mut rest_of_chunk, rf),
            Ok((4095, None))
        );
        let dirty = ls.take_dirty();
        assert!(
            dirty.contains(&empty_w),
            "empty pair writer must be marked dirty after draining a full 4 KiB chunk frees global budget"
        );
        assert!(ls
            .poll_readiness(empty_w)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        assert_eq!(ls.sendto(empty_w, b"z", sf, None), Ok(1));
        assert_eq!(ls.recvfrom(empty_r, &mut one, rf), Ok((1, None)));
        assert_eq!(one[0], b'z');
    }

    // 8. UDP mirror polish: wildcard UDP connected to 0.0.0.0:9300 normalizes to 127.0.0.1:9300
    //    and sendto(None) routes through the bound loopback mirror.
    {
        struct NoopNic;
        impl SocketOps for NoopNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                Ok(SocketHandleId::new(1, 1))
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(
                &mut self,
                _id: SocketHandleId,
                _a: SocketAddrV4,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                _b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                panic!("expected mirror route, not NIC send");
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                _b: &[u8],
                _f: SendFlags,
                _d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                panic!("expected mirror route, not NIC sendto");
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 9301))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Err(SocketError::NotConnected)
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                Ok(SocketReadiness::EMPTY)
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for NoopNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(NoopNic));
        let srv = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, srv, SocketAddrV4::new([127, 0, 0, 1], 9300))
            .unwrap();
        let cli = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, cli, SocketAddrV4::new([0, 0, 0, 0], 9301))
            .unwrap();
        assert!(matches!(
            tbl.sys_connect_for_task(&fds, cli, SocketAddrV4::new([0, 0, 0, 0], 9300), None)
                .unwrap(),
            SocketOpOutcome::Ready(())
        ));
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, cli, b"hi", 0x40, None, None)
                .unwrap(),
            SocketOpOutcome::Ready(2)
        ));
        let mut rx = [0u8; 8];
        match tbl
            .sys_recvfrom_for_task(&fds, srv, &mut rx, 0x40, None)
            .unwrap()
        {
            SocketOpOutcome::Ready((n, Some(from))) => {
                assert_eq!(&rx[..n], b"hi");
                assert_eq!(from, SocketAddrV4::new([127, 0, 0, 1], 9301));
            }
            _ => panic!("expected mirror sendto(None) datagram on 127.0.0.1:9300"),
        }
    }

    // 9. Fable #1038 P1-1: fill & drain 64 open AF_UNIX stream pairs and verify capacity() == 0 when empty.
    {
        let mut ls = LocalSocketState::new();
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut drain_buf = vec![0u8; 64 * 1024];
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let mut pairs = Vec::new();
        for _ in 0..64 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &chunk, sf, None), Ok(chunk.len()));
            assert_eq!(ls.recvfrom(b, &mut drain_buf, rf), Ok((chunk.len(), None)));
            assert_eq!(
                ls.stream_rx_capacity(b),
                0,
                "drained rx_stream must release its 64 KiB allocation"
            );
            pairs.push((a, b));
        }
        for (a, b) in pairs {
            let _ = ls.close(a);
            let _ = ls.close(b);
        }
    }

    // 10. Fable #1038 P2-1: connected UDP client accepts reply from 0.0.0.0-bound local server.
    {
        let mut ls = LocalSocketState::new();
        let srv = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(srv, SocketAddrV4::new([0, 0, 0, 0], 9400)).unwrap();
        let cli = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(cli, SocketAddrV4::new([127, 0, 0, 1], 9401))
            .unwrap();
        ls.connect(cli, SocketAddrV4::new([127, 0, 0, 1], 9400))
            .unwrap();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        assert_eq!(
            ls.sendto(
                srv,
                b"reply",
                sf,
                Some(SocketAddrV4::new([127, 0, 0, 1], 9401))
            ),
            Ok(5)
        );
        let mut b = [0u8; 8];
        let (n, from) = ls.recvfrom(cli, &mut b, rf).unwrap();
        assert_eq!(&b[..n], b"reply");
        assert_eq!(from, Some(SocketAddrV4::new([127, 0, 0, 1], 9400)));
    }

    // 11. Fable #1038 P2-2: SO_REUSEADDR rebind succeeds after client closes while accepted fd stays open.
    {
        let mut ls = LocalSocketState::new();
        let srv = ls.create_inet(SOCK_STREAM).unwrap();
        ls.setsockopt(srv, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
            .unwrap();
        ls.bind(srv, SocketAddrV4::new([127, 0, 0, 1], 9410))
            .unwrap();
        ls.listen(srv, 4).unwrap();
        let cli = ls.create_inet(SOCK_STREAM).unwrap();
        ls.connect(cli, SocketAddrV4::new([127, 0, 0, 1], 9410))
            .unwrap();
        let (acc, _) = ls.accept(srv).unwrap();
        let _ = ls.close(srv);
        let _ = ls.close(cli); // peer closes while `acc` remains open on 9410
        let srv2 = ls.create_inet(SOCK_STREAM).unwrap();
        ls.setsockopt(srv2, SocketOption::ReuseAddr, SocketOptionValue::Bool(true))
            .unwrap();
        assert!(ls
            .bind(srv2, SocketAddrV4::new([127, 0, 0, 1], 9410))
            .is_ok());
        assert!(ls.listen(srv2, 4).is_ok());
        let _ = ls.close(acc);
        let _ = ls.close(srv2);
    }

    // 12. Astra PRRT_kwDOWXqvDs7JP1-0: fill streams to LOCAL_TOTAL_MEM_CAP - 32, attempt 1-byte
    //     AF_UNIX datagram (needs 65 bytes), verify WouldBlock & !WRITABLE, drain 64 bytes from a
    //     stream, verify sender is woken via take_dirty() and retry succeeds.
    {
        let mut ls = LocalSocketState::new();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let full_chunk = vec![0x33u8; 64 * 1024];
        let mut streams = Vec::new();
        for _ in 0..31 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &full_chunk, sf, None), Ok(full_chunk.len()));
            streams.push((a, b));
        }
        let (last_a, last_b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
        let tail = vec![0x44u8; 64 * 1024 - 32];
        assert_eq!(ls.sendto(last_a, &tail, sf, None), Ok(tail.len()));
        streams.push((last_a, last_b));

        let (dg_tx, dg_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let _ = ls.take_dirty();
        assert_eq!(
            ls.sendto(dg_tx, b"a", sf, None),
            Err(SocketError::WouldBlock)
        );
        assert!(
            !ls.poll_readiness(dg_tx)
                .unwrap()
                .contains(SocketReadiness::WRITABLE),
            "AF_UNIX dgram sender must clear WRITABLE when its 65-byte charge exceeds remaining 32 bytes"
        );
        let mut drain64 = [0u8; 64];
        assert_eq!(ls.recvfrom(streams[0].1, &mut drain64, rf), Ok((64, None)));
        // 64 bytes leaves the 4096-byte chunk allocated (heap_capacity still charged).
        assert!(!ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        let mut drain_rest = vec![0u8; 4096 - 64];
        assert_eq!(
            ls.recvfrom(streams[0].1, &mut drain_rest, rf),
            Ok((4096 - 64, None))
        );
        let dirty = ls.take_dirty();
        assert!(
            dirty.contains(&dg_tx),
            "AF_UNIX dgram waiter must wake via take_dirty() after stream drains a full 4 KiB chunk"
        );
        assert!(ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        assert_eq!(ls.sendto(dg_tx, b"a", sf, None), Ok(1));
        let mut out = [0u8; 4];
        assert_eq!(ls.recvfrom(dg_rx, &mut out, rf), Ok((1, None)));
        assert_eq!(out[0], b'a');
    }

    // 13. Astra PRRT_kwDOWXqvDs7JP1-2: UDP normalizes nonzero 0.0.0.0:P -> 127.0.0.1:P BEFORE
    //     backend dispatch (both connect and sendto), while preserving 0.0.0.0:0 disconnect.
    {
        use std::cell::RefCell;
        let seen = Rc::new(RefCell::new(Vec::<(String, SocketAddrV4)>::new()));
        struct RecordingUdpNic {
            seen: Rc<RefCell<Vec<(String, SocketAddrV4)>>>,
            next: u32,
        }
        impl SocketOps for RecordingUdpNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                let h = SocketHandleId::new(self.next, 1);
                self.next += 1;
                Ok(h)
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(&mut self, _id: SocketHandleId, a: SocketAddrV4) -> Result<(), SocketError> {
                self.seen.borrow_mut().push(("connect".to_string(), a));
                Ok(())
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
                d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                if let Some(a) = d {
                    self.seen.borrow_mut().push(("sendto".to_string(), a));
                }
                Ok(b.len())
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 9501))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Err(SocketError::NotConnected)
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                Ok(SocketReadiness::EMPTY)
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for RecordingUdpNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(RecordingUdpNic {
            seen: seen.clone(),
            next: 1,
        }));
        let u = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, u, SocketAddrV4::new([0, 0, 0, 0], 9501))
            .unwrap();
        // connect(0.0.0.0:9500) must pass 127.0.0.1:9500 to backend.
        let _ = tbl
            .sys_connect_for_task(&fds, u, SocketAddrV4::new([0, 0, 0, 0], 9500), None)
            .unwrap();
        // connect(0.0.0.0:0) preserves disconnect semantics.
        let _ = tbl
            .sys_connect_for_task(&fds, u, SocketAddrV4::new([0, 0, 0, 0], 0), None)
            .unwrap();
        // sendto(..., 0.0.0.0:9502) passes 127.0.0.1:9502 through mirror (never 0.0.0.0).
        let srv = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, srv, SocketAddrV4::new([127, 0, 0, 1], 9502))
            .unwrap();
        let _ = tbl
            .sys_sendto_for_task(
                &fds,
                u,
                b"ok",
                0x40,
                Some(SocketAddrV4::new([0, 0, 0, 0], 9502)),
                None,
            )
            .unwrap();
        let log = seen.borrow();
        assert_eq!(
            log[0],
            (
                "connect".to_string(),
                SocketAddrV4::new([127, 0, 0, 1], 9500)
            )
        );
        assert_eq!(
            log[1],
            ("connect".to_string(), SocketAddrV4::new([0, 0, 0, 0], 0))
        );
    }

    // 14. Astra PRRT_kwDOWXqvDs7JQEN8: larger write must not overwrite smaller waiter charge, and
    //     a smaller send succeeding must not erase a sleeping waiter on the same socket.
    {
        let mut ls = LocalSocketState::new();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let full_chunk = vec![0x33u8; 64 * 1024];
        let mut streams = Vec::new();
        for _ in 0..31 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &full_chunk, sf, None), Ok(full_chunk.len()));
            streams.push((a, b));
        }
        let (last_a, last_b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
        let (pad_tx, pad_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let tail = vec![0x44u8; 64 * 1024 - 1248]; // 1248 B free
        assert_eq!(ls.sendto(last_a, &tail, sf, None), Ok(tail.len()));
        streams.push((last_a, last_b));
        // Reserve 64 B + 64 B + 1088 B = 1216 B in datagrams -> 32 B free.
        assert_eq!(ls.sendto(pad_tx, b"", sf, None), Ok(0));
        assert_eq!(ls.sendto(pad_tx, b"", sf, None), Ok(0));
        let pad_big = vec![0x77u8; 1024];
        assert_eq!(ls.sendto(pad_tx, &pad_big, sf, None), Ok(1024));

        let (dg_tx, dg_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let _ = ls.take_dirty();
        // Writer A needs 65 B; writer B needs 1088 B on the same socket.
        assert_eq!(
            ls.sendto(dg_tx, b"a", sf, None),
            Err(SocketError::WouldBlock)
        );
        let big = vec![0x55u8; 1024];
        assert_eq!(
            ls.sendto(dg_tx, &big, sf, None),
            Err(SocketError::WouldBlock)
        );
        assert!(!ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        // Drain one 0-byte dgram (frees 64 B -> 96 B free: enough for writer A's 65 B, NOT B's 1088 B).
        let mut drain_buf = [0u8; 1024];
        assert_eq!(ls.recvfrom(pad_rx, &mut drain_buf, rf), Ok((0, None)));
        let dirty = ls.take_dirty();
        assert!(
            dirty.contains(&dg_tx),
            "writer A (65 B charge) must wake even after writer B (1088 B) blocked on same socket"
        );
        assert!(ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        assert_eq!(ls.sendto(dg_tx, b"a", sf, None), Ok(1));
        let mut out = [0u8; 4];
        assert_eq!(ls.recvfrom(dg_rx, &mut out, rf), Ok((1, None)));
        // Tighten (PRRT_kwDOWXqvDs7JQgJO): start with 160 B free, block a 1024 B send (1088 B
        // charge), succeed a 1 B send (65 B charge -> 95 B free, >= LOCAL_DGRAM_OVERHEAD so
        // crossed_dgram_min does not fire), drain 1088 B, and assert only the waiter wakes (not an
        // unrelated fresh AF_UNIX dgram pair).
        let (dg2_tx, _dg2_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let (unrelated_tx, _unrelated_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        assert_eq!(ls.recvfrom(pad_rx, &mut drain_buf, rf), Ok((0, None))); // 160 B free
        assert_eq!(
            ls.sendto(dg2_tx, &big, sf, None),
            Err(SocketError::WouldBlock)
        );
        assert_eq!(ls.sendto(dg2_tx, b"x", sf, None), Ok(1)); // 95 B free
        let _ = ls.take_dirty();
        assert_eq!(ls.recvfrom(pad_rx, &mut drain_buf, rf), Ok((1024, None)));
        let dirty2 = ls.take_dirty();
        assert!(
            dirty2.contains(&dg2_tx),
            "smaller send succeeding must not erase larger waiter on the same socket"
        );
        assert!(
            !dirty2.contains(&unrelated_tx),
            "unrelated fresh dgram pair must not be woken when free space was already >= LOCAL_DGRAM_OVERHEAD"
        );
    }

    // 15. Astra PRRT_kwDOWXqvDs7JQEN_: poll-only EPOLLOUT watcher with zero prior sends wakes when
    //     free global space crosses LOCAL_DGRAM_OVERHEAD.
    {
        let mut ls = LocalSocketState::new();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let full_chunk = vec![0x66u8; 64 * 1024];
        let mut streams = Vec::new();
        for _ in 0..31 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &full_chunk, sf, None), Ok(full_chunk.len()));
            streams.push((a, b));
        }
        let (last_a, last_b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
        let tail = vec![0x77u8; 64 * 1024 - 32]; // 32 B free (< LOCAL_DGRAM_OVERHEAD = 64)
        assert_eq!(ls.sendto(last_a, &tail, sf, None), Ok(tail.len()));
        streams.push((last_a, last_b));

        // Fresh AF_UNIX dgram socket with ZERO prior sends.
        let (dg_tx, _dg_rx) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let _ = ls.take_dirty();
        assert!(
            !ls.poll_readiness(dg_tx)
                .unwrap()
                .contains(SocketReadiness::WRITABLE),
            "fresh dgram socket must not be WRITABLE with only 32 B free"
        );
        let mut drain64 = [0u8; 64];
        assert_eq!(ls.recvfrom(streams[0].1, &mut drain64, rf), Ok((64, None)));
        assert!(!ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        let mut drain_rest = vec![0u8; 4096 - 64];
        assert_eq!(
            ls.recvfrom(streams[0].1, &mut drain_rest, rf),
            Ok((4096 - 64, None))
        );
        let dirty = ls.take_dirty();
        assert!(
            dirty.contains(&dg_tx),
            "poll-only dgram socket must wake via take_dirty() when free space crosses LOCAL_DGRAM_OVERHEAD"
        );
        assert!(ls
            .poll_readiness(dg_tx)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
    }

    // 16. Astra PRRT_kwDOWXqvDs7JQEOC: UDP disconnect sentinel 0.0.0.0:0 clears peer_addr while
    //     keeping local binding on both 127.0.0.1-bound and 0.0.0.0-bound clients.
    {
        struct DisconnectNic;
        impl SocketOps for DisconnectNic {
            fn socket(&mut self, _d: i32, _t: i32, _p: i32) -> Result<SocketHandleId, SocketError> {
                Ok(SocketHandleId::new(1, 1))
            }
            fn bind(&mut self, _id: SocketHandleId, _a: SocketAddrV4) -> Result<(), SocketError> {
                Ok(())
            }
            fn listen(&mut self, _id: SocketHandleId, _b: usize) -> Result<(), SocketError> {
                Ok(())
            }
            fn accept(
                &mut self,
                _id: SocketHandleId,
            ) -> Result<(SocketHandleId, SocketAddrV4), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn connect(
                &mut self,
                _id: SocketHandleId,
                _a: SocketAddrV4,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn send(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recv(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<usize, SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn sendto(
                &mut self,
                _id: SocketHandleId,
                b: &[u8],
                _f: SendFlags,
                _d: Option<SocketAddrV4>,
            ) -> Result<usize, SocketError> {
                Ok(b.len())
            }
            fn recvfrom(
                &mut self,
                _id: SocketHandleId,
                _b: &mut [u8],
                _f: RecvFlags,
            ) -> Result<(usize, Option<SocketAddrV4>), SocketError> {
                Err(SocketError::WouldBlock)
            }
            fn shutdown(
                &mut self,
                _id: SocketHandleId,
                _h: ShutdownHow,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn close(&mut self, _id: SocketHandleId) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockname(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Ok(SocketAddrV4::new([0, 0, 0, 0], 9602))
            }
            fn getpeername(&self, _id: SocketHandleId) -> Result<SocketAddrV4, SocketError> {
                Err(SocketError::NotConnected)
            }
            fn setsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
                _v: SocketOptionValue,
            ) -> Result<(), SocketError> {
                Ok(())
            }
            fn getsockopt(
                &mut self,
                _id: SocketHandleId,
                _o: SocketOption,
            ) -> Result<SocketOptionValue, SocketError> {
                Err(SocketError::NoProtocolOption)
            }
            fn poll_readiness(&self, _id: SocketHandleId) -> Result<SocketReadiness, SocketError> {
                Ok(SocketReadiness::EMPTY)
            }
            fn max_udp_payload_len(&self) -> usize {
                1472
            }
        }
        impl SocketPollOps for DisconnectNic {
            fn poll(&mut self, _now_ns: u64) -> PollOutcome {
                PollOutcome::default()
            }
            fn open_socket_count(&self) -> usize {
                1
            }
            fn pending_close_count(&self) -> usize {
                0
            }
        }
        // (a) 127.0.0.1-bound local-only client
        let mut ls = LocalSocketState::new();
        let srv = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(srv, SocketAddrV4::new([127, 0, 0, 1], 9600))
            .unwrap();
        let c_lo = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(c_lo, SocketAddrV4::new([127, 0, 0, 1], 9601))
            .unwrap();
        ls.connect(c_lo, SocketAddrV4::new([0, 0, 0, 0], 9600))
            .unwrap();
        ls.connect(c_lo, SocketAddrV4::new([0, 0, 0, 0], 0))
            .unwrap();
        assert_eq!(ls.getpeername(c_lo), Err(SocketError::NotConnected));
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        assert_eq!(
            ls.sendto(
                srv,
                b"ok1",
                sf,
                Some(SocketAddrV4::new([127, 0, 0, 1], 9601))
            ),
            Ok(3)
        );
        let mut b = [0u8; 8];
        let (n, from) = ls.recvfrom(c_lo, &mut b, rf).unwrap();
        assert_eq!(&b[..n], b"ok1");
        assert_eq!(from, Some(SocketAddrV4::new([127, 0, 0, 1], 9600)));

        // (b) 0.0.0.0-bound wildcard client via SocketTable
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(DisconnectNic));
        let srv_w = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, srv_w, SocketAddrV4::new([127, 0, 0, 1], 9600))
            .unwrap();
        let c_wc = tbl.sys_socket(&mut fds, AF_INET, SOCK_DGRAM, 0).unwrap();
        tbl.sys_bind(&fds, c_wc, SocketAddrV4::new([0, 0, 0, 0], 9602))
            .unwrap();
        let _ = tbl
            .sys_connect_for_task(&fds, c_wc, SocketAddrV4::new([0, 0, 0, 0], 9600), None)
            .unwrap();
        let _ = tbl
            .sys_connect_for_task(&fds, c_wc, SocketAddrV4::new([0, 0, 0, 0], 0), None)
            .unwrap();
        assert_eq!(tbl.sys_getpeername(&fds, c_wc), Err(Errno::ENOTCONN));
        let _ = tbl
            .sys_sendto_for_task(
                &fds,
                srv_w,
                b"ok2",
                0x40,
                Some(SocketAddrV4::new([127, 0, 0, 1], 9602)),
                None,
            )
            .unwrap();
        match tbl
            .sys_recvfrom_for_task(&fds, c_wc, &mut b, 0x40, None)
            .unwrap()
        {
            SocketOpOutcome::Ready((n, Some(from))) => {
                assert_eq!(&b[..n], b"ok2");
                assert_eq!(from, SocketAddrV4::new([127, 0, 0, 1], 9600));
            }
            _ => panic!("expected reply on disconnected wildcard UDP client"),
        }
    }

    // 17. Astra PRRT_kwDOWXqvDs7JQQCr: full AF_UNIX dgram pair -> block 2nd sender -> close receiver
    //     with hook + poll_and_wake -> blocked sender wakes and retry observes ECONNRESET.
    {
        use linux_abi::local_socket::NoNicSocketOps;
        use linux_abi::task::{Task, TaskId};
        use linux_abi::wait_queue::NoopReadinessHook;
        use linux_abi::Scheduler;
        let mut frame = MockFrame::new(MockConfig::default());
        let mut sched = Scheduler::new(10_000_000);
        let tid = TaskId::new(1).unwrap();
        let t = Task::new(tid, tid, 1, Default::default()).unwrap();
        sched.spawn(t).unwrap();
        let _ = sched.pick_next(&mut frame);

        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(NoNicSocketOps));
        let (tx, rx) = tbl
            .sys_socketpair(&mut fds, AF_UNIX, SOCK_DGRAM, 0)
            .unwrap();
        let full = vec![0x5Au8; 64 * 1024];
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, tx, &full, 0, None, Some(&mut sched))
                .unwrap(),
            SocketOpOutcome::Ready(65536)
        ));
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, tx, b"z", 0, None, Some(&mut sched))
                .unwrap(),
            SocketOpOutcome::Blocked
        ));
        let mut hook = NoopReadinessHook;
        tbl.close_fd_with_hook(&mut fds, rx, Some(&mut sched), &mut hook)
            .unwrap();
        let _ = tbl.poll_and_wake(1_000, &mut sched, &mut hook);
        assert_eq!(
            sched.pick_next(&mut frame),
            Some(tid),
            "blocked AF_UNIX dgram sender must wake on peer close"
        );
        assert_eq!(
            tbl.sys_sendto_for_task(&fds, tx, b"z", 0, None, None),
            Err(Errno::ECONNRESET)
        );
    }

    // 18. Astra PRRT_kwDOWXqvDs7JQQCv: peer SHUT_RD / SHUT_RDWR wakes blocked AF_UNIX stream & dgram
    //     writers (-> EPIPE) and rejects fresh sends on empty pairs (-> EPIPE, receiver reads EOF).
    for (sock_type, shut_how) in [
        (SOCK_STREAM, 0 /* SHUT_RD */),
        (SOCK_STREAM, 2 /* SHUT_RDWR */),
        (SOCK_DGRAM, 0 /* SHUT_RD */),
        (SOCK_DGRAM, 2 /* SHUT_RDWR */),
    ] {
        use linux_abi::local_socket::NoNicSocketOps;
        use linux_abi::task::{Task, TaskId};
        use linux_abi::wait_queue::NoopReadinessHook;
        use linux_abi::Scheduler;
        let mut frame = MockFrame::new(MockConfig::default());
        let mut sched = Scheduler::new(10_000_000);
        let tid = TaskId::new(1).unwrap();
        let t = Task::new(tid, tid, 1, Default::default()).unwrap();
        sched.spawn(t).unwrap();
        let _ = sched.pick_next(&mut frame);

        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(NoNicSocketOps));
        let (tx, rx) = tbl.sys_socketpair(&mut fds, AF_UNIX, sock_type, 0).unwrap();
        let full = vec![0x6Bu8; 64 * 1024];
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, tx, &full, 0, None, Some(&mut sched))
                .unwrap(),
            SocketOpOutcome::Ready(65536)
        ));
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, tx, b"z", 0, None, Some(&mut sched))
                .unwrap(),
            SocketOpOutcome::Blocked
        ));
        let mut hook = NoopReadinessHook;
        tbl.sys_shutdown_with_hook(&fds, rx, shut_how, Some(&mut sched), &mut hook)
            .unwrap();
        let _ = tbl.poll_and_wake(2_000, &mut sched, &mut hook);
        assert_eq!(
            sched.pick_next(&mut frame),
            Some(tid),
            "blocked AF_UNIX writer ({sock_type}) must wake on peer {shut_how:?}"
        );
        assert_eq!(
            tbl.sys_sendto_for_task(&fds, tx, b"z", 0, None, None),
            Err(Errno::EPIPE)
        );

        // Fresh empty pair: SHUT_RD immediately makes send return EPIPE and receiver read EOF.
        let (tx2, rx2) = tbl.sys_socketpair(&mut fds, AF_UNIX, sock_type, 0).unwrap();
        tbl.sys_shutdown_with_hook(&fds, rx2, shut_how, None, &mut hook)
            .unwrap();
        assert_eq!(
            tbl.sys_sendto_for_task(&fds, tx2, b"nope", 0, None, None),
            Err(Errno::EPIPE)
        );
        let mut eof_buf = [0u8; 8];
        assert!(matches!(
            tbl.sys_recvfrom_for_task(&fds, rx2, &mut eof_buf, 0, None)
                .unwrap(),
            SocketOpOutcome::Ready((0, None))
        ));
    }

    // 19. Astra PRRT_kwDOWXqvDs7JQgJL: EPOLLIN-only watchers stay idle on peer SHUT_RD (both
    //     AF_UNIX SOCK_STREAM and SOCK_DGRAM), still receive data from B -> A, and stay idle on
    //     empty AF_UNIX dgram pair after close(B).
    for sock_type in [SOCK_STREAM, SOCK_DGRAM] {
        use linux_abi::local_socket::NoNicSocketOps;
        use linux_abi::wait_queue::NoopReadinessHook;
        let mut fds = FDTable::new(16);
        let mut tbl = SocketTable::new(BoxedSocketStack::new(NoNicSocketOps));
        let (a, b) = tbl.sys_socketpair(&mut fds, AF_UNIX, sock_type, 0).unwrap();
        let mut hook = NoopReadinessHook;
        tbl.sys_shutdown_with_hook(&fds, b, 0 /* SHUT_RD */, None, &mut hook)
            .unwrap();
        for _ in 0..2 {
            let ev = tbl.readiness_for_fd(&fds, a).unwrap();
            assert!(
                !ev.contains(PollEvents::READABLE)
                    && !ev.contains(PollEvents::ERR)
                    && !ev.contains(PollEvents::HUP),
                "EPOLLIN-only watcher ({sock_type}) must not wake on peer SHUT_RD, got {ev:?}"
            );
        }
        assert!(matches!(
            tbl.sys_sendto_for_task(&fds, b, b"k", 0, None, None)
                .unwrap(),
            SocketOpOutcome::Ready(1)
        ));
        assert!(tbl
            .readiness_for_fd(&fds, a)
            .unwrap()
            .contains(PollEvents::READABLE));
        let mut ch = [0u8; 4];
        match tbl
            .sys_recvfrom_for_task(&fds, a, &mut ch, 0, None)
            .unwrap()
        {
            SocketOpOutcome::Ready((1, None)) => assert_eq!(ch[0], b'k'),
            other => panic!("expected 1 byte from B->A, got {other:?}"),
        }
        if sock_type == SOCK_DGRAM {
            tbl.close_fd_with_hook(&mut fds, b, None, &mut hook)
                .unwrap();
            let ev = tbl.readiness_for_fd(&fds, a).unwrap();
            assert!(
                !ev.contains(PollEvents::READABLE)
                    && !ev.contains(PollEvents::ERR)
                    && !ev.contains(PollEvents::HUP),
                "empty AF_UNIX dgram EPOLLIN-only watcher must stay idle after close(B), got {ev:?}"
            );
        }
    }

    // 20. Fable #1048 P1-2: chunked StreamBuf never doubles 64 KiB -> 128 KiB on 65535 + 1 writes;
    //     total heap capacity across 32+ pairs stays <= LOCAL_TOTAL_MEM_CAP and drops to 0 on drain.
    {
        let mut ls = LocalSocketState::new();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let big = vec![0xABu8; 65535];
        let mut pairs = Vec::new();
        let mut total_cap = 0usize;
        for _ in 0..32 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &big, sf, None), Ok(65535));
            assert_eq!(ls.sendto(a, b"!", sf, None), Ok(1));
            total_cap += ls.stream_rx_capacity(b);
            pairs.push((a, b));
        }
        assert!(
            total_cap <= LOCAL_TOTAL_MEM_CAP,
            "total chunked StreamBuf heap capacity ({total_cap}) must not exceed LOCAL_TOTAL_MEM_CAP ({LOCAL_TOTAL_MEM_CAP})"
        );
        let mut drain = vec![0u8; 65536];
        for (a, b) in pairs {
            assert_eq!(ls.recvfrom(b, &mut drain, rf), Ok((65536, None)));
            assert_eq!(drain[65535], b'!');
            assert_eq!(ls.stream_rx_capacity(b), 0);
            let _ = ls.close(a);
            let _ = ls.close(b);
        }
    }

    // 21. Fable #1048 P2-1: remove_for_promotion reclaims queued memory and waiters.
    {
        let mut ls = LocalSocketState::new();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let u_rx = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(u_rx, SocketAddrV4::new([127, 0, 0, 1], 9700))
            .unwrap();
        let u_tx = ls.create_inet(SOCK_DGRAM).unwrap();
        ls.bind(u_tx, SocketAddrV4::new([127, 0, 0, 1], 9701))
            .unwrap();
        let chunk = vec![0xCDu8; 64 * 1024];
        // Fill streams almost to cap, then queue a datagram on u_rx and promote u_rx.
        let mut streams = Vec::new();
        for _ in 0..31 {
            let (a, b) = ls.create_unix_pair(SOCK_STREAM).unwrap();
            assert_eq!(ls.sendto(a, &chunk, sf, None), Ok(chunk.len()));
            streams.push((a, b));
        }
        let payload = vec![0xEFu8; 4096];
        assert_eq!(
            ls.sendto(
                u_tx,
                &payload,
                sf,
                Some(SocketAddrV4::new([127, 0, 0, 1], 9700))
            ),
            Ok(4096)
        );
        let (waiter_a, _waiter_b) = ls.create_unix_pair(SOCK_DGRAM).unwrap();
        let full_dgram = vec![0x11u8; 64 * 1024 - 1024];
        assert_eq!(
            ls.sendto(waiter_a, &full_dgram, sf, None),
            Err(SocketError::WouldBlock)
        );
        let _ = ls.take_dirty();
        assert!(ls.remove_for_promotion(u_rx).is_some());
        assert!(
            ls.take_dirty().contains(&waiter_a),
            "promoting a socket with queued datagrams must reclaim memory and wake waiters"
        );
        for (a, b) in streams {
            let _ = ls.close(a);
            let _ = ls.close(b);
        }
    }

    // 22. Astra PRRT_kwDOWXqvDs7JQ8Nv: loopback TCP peer SHUT_RD keeps normal enqueue, delivery,
    //     capacity accounting, backpressure, and wakeups (AF_UNIX keeps EPIPE per check #18).
    {
        let mut ls = LocalSocketState::new();
        let srv = ls.create_inet(SOCK_STREAM).unwrap();
        ls.bind(srv, SocketAddrV4::new([127, 0, 0, 1], 9710))
            .unwrap();
        ls.listen(srv, 4).unwrap();
        let cli = ls.create_inet(SOCK_STREAM).unwrap();
        ls.connect(cli, SocketAddrV4::new([127, 0, 0, 1], 9710))
            .unwrap();
        let (acc, _) = ls.accept(srv).unwrap();
        ls.shutdown(acc, ShutdownHow::Read).unwrap();
        let sf = SendFlags {
            dont_wait: true,
            no_signal: false,
        };
        let rf = RecvFlags {
            dont_wait: true,
            peek: false,
            trunc: false,
        };
        let mut buf = [0u8; 16];
        // Empty read right after SHUT_RD returns EOF (0).
        assert_eq!(ls.recvfrom(acc, &mut buf, rf), Ok((0, None)));
        // Subsequent send enqueues normally and recv delivers all 9 bytes.
        assert_eq!(ls.sendto(cli, b"delivered", sf, None), Ok(9));
        let (n, _) = ls.recvfrom(acc, &mut buf, rf).unwrap();
        assert_eq!(&buf[..n], b"delivered");

        // Full-queue backpressure after peer SHUT_RD: fresh nonblocking send returns WouldBlock,
        // and draining wakes the writer so retrying succeeds.
        let full = vec![0x7Au8; 64 * 1024];
        assert_eq!(ls.sendto(cli, &full, sf, None), Ok(65536));
        let _ = ls.take_dirty();
        assert_eq!(ls.sendto(cli, b"z", sf, None), Err(SocketError::WouldBlock));
        assert!(!ls
            .poll_readiness(cli)
            .unwrap()
            .contains(SocketReadiness::WRITABLE));
        let mut drain = [0u8; 4];
        assert_eq!(ls.recvfrom(acc, &mut drain, rf).unwrap().0, 4);
        assert!(ls.take_dirty().contains(&cli));
        assert_eq!(ls.sendto(cli, b"z", sf, None), Ok(1));

        let _ = ls.close(acc);
        let _ = ls.close(cli);
        let _ = ls.close(srv);
    }
}

/// A call that takes a directory descriptor and a path.
struct AtCall {
    nr: u64,
    /// Index into the files opened so far, or `None` for `AT_FDCWD`.
    dir: Option<usize>,
    path: &'static str,
    arg: u64,
    want: AtResult,
}

enum AtResult {
    Done,
    Fails(Errno),
    /// Returns a descriptor of a file of this type (`S_IFMT` bits).
    Opens(u32),
}

/// Runs `calls` in the guest and checks each result.
fn run_at_calls(calls: Vec<AtCall>) {
    const PATH_VA: u64 = SCRATCH_VA;
    const EMPTY_VA: u64 = SCRATCH_VA + 1024;
    const STAT_VA: u64 = SCRATCH_VA + 2048;
    const AT_EMPTY_PATH: u64 = 0x1000;

    let mut step = 0usize;
    let mut opened: Vec<u64> = Vec::new();
    let mut stat_pending = false;
    run_kernel(
        &[],
        Box::new(move |asid, regs, mem| {
            if step == 0 {
                step = 1;
                return syscall_exit(
                    SYS_MMAP,
                    SCRATCH_VA,
                    PAGE_SIZE,
                    PROT_RW,
                    MAP_PRIV_ANON_FIXED,
                    0,
                    regs,
                );
            }
            // The call before this one, whose result is in `rax`.
            if let Some(call) = step.checked_sub(2).map(|i| &calls[i]) {
                match call.want {
                    AtResult::Done => assert_eq!(regs.rax, 0, "{}", call.path),
                    AtResult::Fails(errno) => {
                        assert_eq!(regs.rax, errno.to_linux_ret(), "{}", call.path);
                    }
                    AtResult::Opens(_) if !stat_pending => {
                        assert!(regs.rax < 1024, "{}: {:#x}", call.path, regs.rax);
                        opened.push(regs.rax);
                        stat_pending = true;
                        mem.copy_to_user(asid, EMPTY_VA, b"\0").unwrap();
                        return syscall_exit(
                            linux_abi::syscall::SYS_NEWFSTATAT,
                            regs.rax,
                            EMPTY_VA,
                            STAT_VA,
                            AT_EMPTY_PATH,
                            0,
                            regs,
                        );
                    }
                    AtResult::Opens(file_type) => {
                        stat_pending = false;
                        assert_eq!(regs.rax, 0, "{}", call.path);
                        let mut mode = [0u8; 4];
                        mem.copy_from_user(asid, STAT_VA + 24, &mut mode).unwrap();
                        let mode = u32::from_le_bytes(mode);
                        assert_eq!(mode & 0o170_000, file_type, "{}", call.path);
                    }
                }
            }
            step += 1;
            let Some(call) = calls.get(step - 2) else {
                return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
            };
            let dir = call.dir.map_or(AT_FDCWD, |i| opened[i]);
            let mut path = call.path.as_bytes().to_vec();
            path.push(0);
            mem.copy_to_user(asid, PATH_VA, &path).unwrap();
            if call.nr == linux_abi::syscall::SYS_RENAMEAT2 {
                // Both names are `path`: what is tested here fails before the rename.
                return syscall_exit(call.nr, dir, PATH_VA, dir, PATH_VA, 0, regs);
            }
            syscall_exit(call.nr, dir, PATH_VA, call.arg, 0o755, 0, regs)
        }),
    );
}

#[test]
fn paths_relative_to_a_directory_descriptor_reach_dev_and_proc() {
    use linux_abi::syscall::{SYS_MKDIRAT, SYS_RENAMEAT2, SYS_UNLINKAT};
    use AtResult::{Done, Fails, Opens};

    const DIR: u32 = 0o040_000;
    const FILE: u32 = 0o100_000;
    const DEVICE: u32 = 0o020_000;
    const CREATE: u64 = 0o102; // O_CREAT | O_RDWR

    let call = |nr, dir, path, arg, want| AtCall {
        nr,
        dir,
        path,
        arg,
        want,
    };
    let open = |dir, path, want| call(SYS_OPENAT, dir, path, 0, want);
    let create = |dir, path, want| call(SYS_OPENAT, dir, path, CREATE, want);
    let mkdir = |dir, path, want| call(SYS_MKDIRAT, dir, path, 0o755, want);

    let (low, root, proc, shm) = (Some(0), Some(1), Some(2), Some(3));
    run_at_calls(vec![
        mkdir(None, "/a", Done),
        mkdir(None, "/a/b", Done),
        open(None, "/a/b", Opens(DIR)),
        open(None, "/", Opens(DIR)),
        open(None, "/proc", Opens(DIR)),
        // `/dev` also exists on SnapFS, for what is no device.
        mkdir(root, "dev", Done),
        mkdir(root, "dev", Fails(Errno::EEXIST)),
        mkdir(low, "../../dev/shm", Done),
        open(low, "../../dev/shm", Opens(DIR)),
        // Devices and `/proc` files, not new files with their names.
        create(low, "../../dev/null", Opens(DEVICE)),
        create(low, "../../../dev/./null", Opens(DEVICE)),
        create(root, "dev/null", Opens(DEVICE)),
        create(root, "a/../dev/zero", Opens(DEVICE)),
        create(shm, "../null", Opens(DEVICE)),
        open(low, "../../proc/self/stat", Opens(FILE)),
        open(root, "proc/self/stat", Opens(FILE)),
        open(proc, "self/stat", Opens(FILE)),
        open(proc, "self/../../dev/null", Opens(DEVICE)),
        open(shm, "..", Opens(DIR)),
        // Nothing there can be made, moved or removed.
        create(low, "../../proc/new", Fails(Errno::ENOENT)),
        create(proc, "new", Fails(Errno::ENOENT)),
        mkdir(low, "../../dev/null", Fails(Errno::EEXIST)),
        mkdir(proc, "new", Fails(Errno::EROFS)),
        call(SYS_UNLINKAT, low, "../../dev/null", 0, Fails(Errno::EROFS)),
        call(SYS_RENAMEAT2, root, "dev/null", 0, Fails(Errno::EROFS)),
        // Other paths still go to SnapFS.
        create(shm, "x", Opens(FILE)),
        open(None, "/dev/shm/x", Opens(FILE)),
        create(shm, "../shm/y", Opens(FILE)),
        create(low, "null", Opens(FILE)),
        create(low, "../dev", Opens(FILE)),
        open(None, "/a/dev", Opens(FILE)),
        open(low, "../../a", Opens(DIR)),
        // A `..` leaves a directory that must be there.
        open(low, "../missing/../../dev", Fails(Errno::ENOENT)),
        open(root, "missing/../dev/null", Fails(Errno::ENOENT)),
        open(root, "a/dev/../../dev/null", Fails(Errno::ENOTDIR)),
        open(root, "dev/null/../zero", Fails(Errno::ENOTDIR)),
        open(root, "dev/missing/../null", Fails(Errno::ENOENT)),
        create(root, "missing/../dev/new", Fails(Errno::ENOENT)),
        mkdir(root, "missing/../dev/null", Fails(Errno::ENOENT)),
        open(proc, "../missing/../dev/null", Fails(Errno::ENOTDIR)),
        open(proc, "self/missing/../stat", Fails(Errno::ENOENT)),
        open(None, "/missing/../dev/null", Fails(Errno::ENOENT)),
        open(None, "missing/../dev/null", Fails(Errno::ENOENT)),
        open(None, "/a/dev/../../dev/null", Fails(Errno::ENOTDIR)),
        open(None, "/a/b/../../dev/null", Opens(DEVICE)),
        open(None, "a/b/../../dev/shm/../null", Opens(DEVICE)),
        open(None, "/proc/self/fd/../stat", Opens(FILE)),
        // Leaving `/proc` through its descriptor is not supported.
        open(proc, "../a", Fails(Errno::ENOTDIR)),
    ]);
}
