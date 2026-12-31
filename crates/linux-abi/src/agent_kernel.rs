//! Safe guest agent kernel uniting `VerifiedFrame`, `VirtioBlk`, `SnapFs`,
//! `execve`, `KernelLoop`, `Scheduler`, and the full `linux-abi` syscall table (`LX18`).
//!
//! Strictly `#![no_std]` (`extern crate alloc`) and `#![forbid(unsafe_code)]`.
//! Bare-metal entry glue lives in `crates/ostd-hv/src/bin/agent-kernel.rs`.

mod message_batches;
mod path_calls;
mod proc_calls;
mod unix_calls;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;
use core::mem::offset_of;
use path_calls::Caller;
use unix_calls::UnixIo;

use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
use hv_abi::arena::{
    snap_ctrl_g2p_slot_offset, SnapCtrlRingHeader, SNAP_CTRL_G2P_RING, SNAP_CTRL_G2P_SLOTS,
    SNAP_CTRL_G2P_SLOT_SIZE, SNAP_CTRL_P2G_DATA, SNAP_CTRL_P2G_DATA_LEN, SNAP_CTRL_P2G_RING,
    SNAP_CTRL_P2G_SLOTS,
};
use hv_abi::snap_ctrl::{SnapAck, SnapAckStatus, SNAP_LINEAGE_ID_LEN};
use hv_abi::{
    ArenaRegion, BootInfo, BootInfoError, ProtFlags, UserRegs, INIT_CMDLINE_MAX, PAGE_SIZE,
};
use net_core::{AF_INET, SOCK_STREAM};
use snapfs_core::{
    boot_hold_id_seed_with_nonce, encode_g2p_revoke_slot, read_p2g_slot, BlockId, BlockIo,
    BlockIoError, CheckpointAck, CheckpointError, CheckpointStep, CreateAttrs, DirEntry,
    DirEntryKind, FilePlace, FsError, FsOps, NameChange, ObjHandle, PoolLayout, ReadRequest,
    RingRead, SnapFs, SnapReleaseApplied, UberblockError, WriteRequest, DEFAULT_LOG_BLOCKS,
};
use virtio_guest::{BlkTransport, VirtioBlk, VirtioBlkError, VIRTIO_BLK_SECTORS_PER_BLOCK};

use crate::console::{
    init_stdio_fds, mask_exit_status, sys_exit, sys_exit_group, sys_exit_group_init, sys_exit_init,
    sys_read_stdin, sys_write_stdio, sys_writev_stdio, ConsoleRingWriter, IoVec, IOVEC_SIZE,
    UIO_MAXIOV,
};
use crate::epoll::{EpollEvent, EpollSource, EpollTable, EpollWaitOutcome, EPOLL_EVENT_SIZE};
use crate::errno::Errno;
use crate::event_objects::EventObjects;
use crate::execve::{execve_elf_file, load_elf_image, ExecveParams, DEFAULT_RFLAGS, MAX_ARGS};
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, DEFAULT_MAX_FDS, O_ACCMODE,
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOCTTY, O_TRUNC, O_WRONLY,
};
use crate::file_locks::{
    flock_from_conflict, FileLockEntry, FileLockTable, FlockArg, FlockError, LockOwner,
    SetLockError,
};
use crate::file_mmap::{
    mmap_file, munmap_file, resolve_file_page_fault, FileFaultOutcome, FilePageCache, MmapArgs,
    DEFAULT_FILE_PAGE_CACHE_CAPACITY,
};
use crate::file_syscalls::{
    sys_fdatasync, sys_fsync, sys_ftruncate, sys_getdents64, sys_linkat, sys_lseek, sys_mkdirat,
    sys_pread64, sys_pwrite64, sys_read_file, sys_readv_file, sys_symlinkat, sys_unlinkat,
    sys_write_file, sys_writev_file, FsContext, AT_FDCWD, AT_REMOVEDIR,
};
use crate::frame_alloc::FrameAllocator;
use crate::futex_rseq::{
    read_user_timespec, read_user_u64, rseq_preempt_abort_if_in_cs_with_cow,
    sys_arch_prctl_with_cow, sys_futex_with_key_resolver, sys_get_robust_list_with_cow,
    sys_rseq_with_cow, sys_set_robust_list, sys_set_tid_address,
    wake_cleared_child_tids_with_key_resolver, walk_robust_list_on_exit_with_cow_key_resolver,
    FutexKey, FutexTable, RseqTable, FUTEX_CMD_MASK, FUTEX_WAIT, FUTEX_WAIT_BITSET,
    SYS_GET_ROBUST_LIST, SYS_SET_ROBUST_LIST,
};
use crate::inotify::{
    FileEvent, IN_ACCESS, IN_ATTRIB, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE,
    IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO, IN_MOVE_SELF,
    IN_ONLYDIR, IN_OPEN,
};
use crate::line_discipline::TERMIOS2_SIZE;
use crate::local_socket::NoNicSocketOps;
use crate::misc_syscalls::{
    generate_boot_id, sys_getcpu, sys_getegid, sys_geteuid, sys_getgid, sys_getpgid, sys_getpgrp,
    sys_getpid, sys_getppid, sys_getrandom, sys_getresgid, sys_getresuid, sys_getrlimit,
    sys_getsid, sys_gettid, sys_getuid, sys_prlimit64, sys_setpgid, sys_setrlimit, sys_setsid,
    sys_sysinfo, sys_umask, sys_uname, EntropyError, EntropyIoOutcome, EntropyMode, EntropySource,
    MiscProcessState, PseudoFs, PseudoNode, UtsName,
};
use crate::page_fault::{resolve_page_fault, resolve_page_fault_with_rip, PageFaultOutcome};
use crate::pipe::{PipeTable, MAX_TOTAL_PIPE_BYTES};
use crate::proc_files::FdPlace;
use crate::process::{
    copy_clone_args_from_user, ensure_user_writable_with_cow, init_pid, AddrSpaceId, CloneArgs,
    Credentials, ExitOutcome, ExitStatus, FdTableId, IdSet, OfdRefHook, ProcessTable, ThreadGroup,
    CLONE_CLEAR_SIGHAND, CLONE_FS, CLONE_VFORK, CLONE_VM, MAX_GROUPS, SIGSEGV,
};
use crate::process_timers::{
    alarm_seconds, itimerval_from_le_bytes, itimerval_to_le_bytes, ProcessTimers, TimerEvent,
    ITIMERVAL_SIZE, ITIMER_REAL, SIGEVENT_SIZE,
};
use crate::pty::{
    clear_terminals, ioctl_sizes, PtyEffect, PtyEnd, PtySide, PtyTable, ReadWait, Readiness,
    TIOCGPTPEER,
};
use crate::run_loop::{EventDisposition, EventHandler, KernelLoop, PageFaultHandler, StepOutcome};
use crate::runtime_syscalls::{
    classify_madvise, decode_sigstack, disabled_sigstack, encode_sigstack, on_alt_stack,
    preserve_escape_snapfs_path, sys_capget, sys_getrusage, sys_ioctl, sys_sched_getaffinity,
    validate_new_sigstack, FsInfoId, FsInfoTable, PollFd, ResolvedPathKind, TaskRuntimeState,
    ThreadGroupRusage, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, MAX_POLL_FDS, POLLFD_SIZE,
    PR_GET_DUMPABLE, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_SET_DUMPABLE, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_VMA, PR_SET_VMA_ANON_NAME, SIGSTACK_SIZE, SS_ONSTACK,
    TASK_COMM_LEN,
};
use crate::scheduler::{
    clock_gettime, IdleResult, Scheduler, SleepOutcome, TimeSpec, CLOCK_MONOTONIC,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_THREAD_CPUTIME_ID, DEFAULT_QUANTUM_NS,
    NSEC_PER_SEC,
};
use crate::script::{find_program, read_script_head};
use crate::signals::{
    deliver_pending_signal_with_xsave_and_hook, discard_ignored_signals, discard_timer_signals,
    has_signal_to_take, kill_with_outcome, rewind_to_syscall, send_signal_group,
    send_signal_process_group, send_signal_task, sys_rt_sigaction, sys_rt_sigprocmask,
    sys_rt_sigreturn_with_xsave, take_waited_signal, tgkill_with_outcome, tkill_with_outcome,
    SigInfo, SigSet, SignalDelivery, SignalSendOutcome, SignalTable, SigreturnError, SIGBUS,
    SIGCONT, SIGHUP, SIGPIPE, SIGSET_SIZE,
};
use crate::socket_syscalls::{
    BoxedSocketStack, MsgHdr, SockAddrIn, SocketOpOutcome, SocketPollOps, SocketTable, MAX_MSG_IOV,
    MAX_SOCKET_IO_BYTES, MSGHDR_SIZE, MSG_NOSIGNAL, MSG_TRUNC, MSG_VALID_RECV_MASK,
    MSG_VALID_SEND_MASK, SOCKADDR_IN_SIZE,
};
use crate::syscall::{
    SyscallArgs, SyscallHandler, SyscallOutcome, SYS_ACCEPT, SYS_ACCEPT4, SYS_ACCESS, SYS_ALARM,
    SYS_ARCH_PRCTL, SYS_BIND, SYS_BRK, SYS_CAPGET, SYS_CHDIR, SYS_CHMOD, SYS_CHOWN,
    SYS_CLOCK_GETRES, SYS_CLOCK_GETTIME, SYS_CLOCK_NANOSLEEP, SYS_CLONE, SYS_CLONE3, SYS_CLOSE,
    SYS_CONNECT, SYS_CREAT, SYS_DUP, SYS_DUP2, SYS_DUP3, SYS_EPOLL_CREATE, SYS_EPOLL_CREATE1,
    SYS_EPOLL_CTL, SYS_EPOLL_PWAIT, SYS_EPOLL_WAIT, SYS_EVENTFD2, SYS_EXECVE, SYS_EXIT,
    SYS_EXIT_GROUP, SYS_FACCESSAT, SYS_FACCESSAT2, SYS_FALLOCATE, SYS_FCHDIR, SYS_FCHMOD,
    SYS_FCHMODAT, SYS_FCHOWN, SYS_FCHOWNAT, SYS_FCNTL, SYS_FDATASYNC, SYS_FGETXATTR,
    SYS_FLISTXATTR, SYS_FLOCK, SYS_FORK, SYS_FREMOVEXATTR, SYS_FSETXATTR, SYS_FSTAT, SYS_FSYNC,
    SYS_FTRUNCATE, SYS_FUTEX, SYS_GETCPU, SYS_GETCWD, SYS_GETDENTS64, SYS_GETEGID, SYS_GETEUID,
    SYS_GETGID, SYS_GETGROUPS, SYS_GETITIMER, SYS_GETPEERNAME, SYS_GETPGID, SYS_GETPGRP,
    SYS_GETPID, SYS_GETPPID, SYS_GETRANDOM, SYS_GETRESGID, SYS_GETRESUID, SYS_GETRLIMIT,
    SYS_GETRUSAGE, SYS_GETSID, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_GETTID, SYS_GETTIMEOFDAY,
    SYS_GETUID, SYS_GETXATTR, SYS_INOTIFY_ADD_WATCH, SYS_INOTIFY_INIT, SYS_INOTIFY_INIT1,
    SYS_INOTIFY_RM_WATCH, SYS_IOCTL, SYS_KILL, SYS_LCHOWN, SYS_LGETXATTR, SYS_LINK, SYS_LINKAT,
    SYS_LISTEN, SYS_LISTXATTR, SYS_LLISTXATTR, SYS_LREMOVEXATTR, SYS_LSEEK, SYS_LSETXATTR,
    SYS_LSTAT, SYS_MADVISE, SYS_MKDIR, SYS_MKDIRAT, SYS_MMAP, SYS_MPROTECT, SYS_MSYNC, SYS_MUNMAP,
    SYS_NANOSLEEP, SYS_NEWFSTATAT, SYS_OPEN, SYS_OPENAT, SYS_PAUSE, SYS_PIPE, SYS_PIPE2, SYS_POLL,
    SYS_PPOLL, SYS_PRCTL, SYS_PREAD64, SYS_PRLIMIT64, SYS_PSELECT6, SYS_PWRITE64, SYS_READ,
    SYS_READLINK, SYS_READLINKAT, SYS_READV, SYS_RECVFROM, SYS_RECVMMSG, SYS_RECVMSG,
    SYS_REMOVEXATTR, SYS_RENAME, SYS_RENAMEAT, SYS_RENAMEAT2, SYS_RMDIR, SYS_RSEQ,
    SYS_RT_SIGACTION, SYS_RT_SIGPENDING, SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN, SYS_RT_SIGSUSPEND,
    SYS_RT_SIGTIMEDWAIT, SYS_SCHED_GETAFFINITY, SYS_SCHED_YIELD, SYS_SELECT, SYS_SENDMMSG,
    SYS_SENDMSG, SYS_SENDTO, SYS_SETGID, SYS_SETGROUPS, SYS_SETITIMER, SYS_SETPGID, SYS_SETREGID,
    SYS_SETRESGID, SYS_SETRESUID, SYS_SETREUID, SYS_SETRLIMIT, SYS_SETSID, SYS_SETSOCKOPT,
    SYS_SETUID, SYS_SETXATTR, SYS_SET_TID_ADDRESS, SYS_SHUTDOWN, SYS_SIGALTSTACK, SYS_SOCKET,
    SYS_SOCKETPAIR, SYS_STAT, SYS_STATX, SYS_SYMLINK, SYS_SYMLINKAT, SYS_SYSINFO, SYS_TGKILL,
    SYS_TIME, SYS_TIMERFD_CREATE, SYS_TIMERFD_GETTIME, SYS_TIMERFD_SETTIME, SYS_TIMER_CREATE,
    SYS_TIMER_DELETE, SYS_TIMER_GETOVERRUN, SYS_TIMER_GETTIME, SYS_TIMER_SETTIME, SYS_TKILL,
    SYS_TRUNCATE, SYS_UMASK, SYS_UNAME, SYS_UNLINK, SYS_UNLINKAT, SYS_UTIMENSAT, SYS_VFORK,
    SYS_WAIT4, SYS_WRITE, SYS_WRITEV,
};
use crate::task::{Task, TaskId, TaskState};
use crate::timerfd::{ITimerSpec, TimerFdTable, ITIMERSPEC_SIZE};
use crate::unix_socket::AF_UNIX;
use crate::user_copy::{
    copy_cstr_from_user, copy_from_user_chunked, copy_to_user_chunked, validate_user_range,
};
use crate::vm_mappings::{MmapFlags, Program, VmMapSet};
use crate::wait_queue::{
    IoResult, PollEvents, WaitQueueId, WatcherId, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
};

/// Default SnapFS block cache capacity (in 4 KiB blocks) for [`AgentKernel`].
pub const DEFAULT_SNAPFS_CACHE_CAPACITY: usize = 64;

/// Minimum delay floor (1 ms) applied to `PollOutcome::next_poll_delay_ns` so a full TX ring
/// reporting delay `0` cannot busy-spin `idle_step` or preempt every user instruction.
const MIN_NET_POLL_DELAY_NS: u64 = 1_000_000;

/// Maximum buffered `SnapRevoke` notices retained while `SNAP_CTRL_G2P_RING` is full.
const MAX_PENDING_SNAP_REVOKES: usize = 128;

const SNAP_CTRL_G2P_HEAD_OFF: usize =
    SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, head);
const SNAP_CTRL_G2P_TAIL_OFF: usize =
    SNAP_CTRL_G2P_RING.offset + offset_of!(SnapCtrlRingHeader, tail);
const SNAP_CTRL_P2G_HEAD_OFF: usize =
    SNAP_CTRL_P2G_RING.offset + offset_of!(SnapCtrlRingHeader, head);
const SNAP_CTRL_P2G_TAIL_OFF: usize =
    SNAP_CTRL_P2G_RING.offset + offset_of!(SnapCtrlRingHeader, tail);

/// Summary returned by [`AgentKernel::service_snap_doorbell`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapDoorbellReport {
    /// Active send holds released by drained `SnapRelease` records.
    pub releases_applied: usize,
    /// Valid `SnapRelease` records ignored (unknown, stale boot-nonce, duplicate, or read-only).
    pub releases_ignored: usize,
    /// Malformed `SNAP_CTRL_P2G_RING` slots skipped fail-closed.
    pub decode_errors: usize,
    /// Whether reading or validating `SNAP_CTRL_P2G_RING` failed closed.
    pub p2g_ring_error: bool,
    /// Whether `SNAP_CTRL_G2P_RING` was full or corrupt and blocked publishing a new ack.
    pub g2p_ring_blocked: bool,
    /// Number of `SnapRevoke` records published into `SNAP_CTRL_G2P_RING`.
    pub revokes_published: usize,
    /// Number of `SnapRevoke` records dropped because `MAX_PENDING_SNAP_REVOKES` was full.
    pub revokes_dropped: usize,
    /// Outcome of the `SnapAck` publication for this doorbell, if one was attempted.
    pub ack_status: Option<SnapAckStatus>,
    /// Error returned by `SnapFs` during release draining or checkpoint commit, if any.
    pub checkpoint_error: Option<CheckpointError>,
    /// Error returned by `VerifiedFrame::ack_snapshot_commit`, if any.
    pub ack_error: Option<FrameError>,
}

/// Linux `MAP_ANONYMOUS` flag (`0x20`).
const MAP_ANONYMOUS: u32 = 0x20;
const MS_ASYNC: i32 = 1;
const MS_INVALIDATE: i32 = 2;
const MS_SYNC: i32 = 4;

/// `fallocate` mode that leaves the size of the file as it is.
const FALLOC_FL_KEEP_SIZE: i32 = 1;

/// Linux `MAP_SHARED` flag (`0x01`).
const MAP_SHARED: u32 = 0x01;
/// Linux `MAP_PRIVATE` flag (`0x02`).
const MAP_PRIVATE: u32 = 0x02;
/// Linux `MAP_FIXED` flag (`0x10`).
const MAP_FIXED: u32 = 0x10;
/// Linux `MAP_FIXED_NOREPLACE` flag (`0x100000`).
const MAP_FIXED_NOREPLACE: u32 = 0x10_0000;
/// Linux `MAP_DENYWRITE` flag (`0x0800`, accepted and ignored).
const MAP_DENYWRITE: u32 = 0x0800;
/// Linux `MAP_NORESERVE` flag (`0x4000`).
const MAP_NORESERVE: u32 = 0x4000;
/// Linux `MAP_POPULATE` flag (`0x8000`).
const MAP_POPULATE: u32 = 0x8000;
/// Linux `MAP_STACK` flag (`0x20000`).
const MAP_STACK: u32 = 0x2_0000;

/// The flags of `setxattr`.
const XATTR_CREATE: u32 = 0x1;
const XATTR_REPLACE: u32 = 0x2;
/// Longest name of an extended attribute.
const XATTR_NAME_MAX: usize = 255;
/// Largest value of an extended attribute, in bytes.
const XATTR_SIZE_MAX: u64 = 64 * 1024;

/// Linux `PROT_READ` / `PROT_WRITE` / `PROT_EXEC` bits.
const PROT_READ: u32 = 0x1;
const PROT_WRITE: u32 = 0x2;
const PROT_EXEC: u32 = 0x4;
const PROT_VALID_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// Default `struct timeval` byte size (`tv_sec: i64`, `tv_usec: i64`).
const TIMEVAL_SIZE: usize = 16;

/// Maximum path length accepted when resolving `init` or `execve` paths.
const MAX_EXEC_PATH_LEN: usize = 4096;

/// Error returned when validating and parsing [`BootInfo::init_cmdline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdlineError {
    /// `init_cmdline_len` is zero.
    Empty,
    /// `init_cmdline_len` exceeds [`INIT_CMDLINE_MAX`].
    TooLong,
    /// Trailing bytes in `init_cmdline[init_cmdline_len..]` are nonzero.
    NonZeroTrailing,
    /// Contains an empty argument (e.g., leading NUL or consecutive `\0\0`).
    EmptyArgument,
    /// Contains more than [`MAX_ARGS`] arguments.
    TooManyArgs,
    /// An argument is not valid UTF-8.
    InvalidUtf8,
    /// Executable path (`argv[0]`) is not absolute (must start with `/`).
    RelativeExecPath,
    /// Executable path contains invalid components (`.` / `..` / trailing `/`).
    InvalidExecPath,
}

impl fmt::Display for CmdlineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("init_cmdline is empty"),
            Self::TooLong => f.write_str("init_cmdline exceeds INIT_CMDLINE_MAX"),
            Self::NonZeroTrailing => f.write_str("init_cmdline has nonzero trailing bytes"),
            Self::EmptyArgument => f.write_str("init_cmdline contains an empty argument"),
            Self::TooManyArgs => f.write_str("init_cmdline contains too many arguments"),
            Self::InvalidUtf8 => f.write_str("init_cmdline contains invalid UTF-8"),
            Self::RelativeExecPath => f.write_str("init_cmdline executable path must be absolute"),
            Self::InvalidExecPath => f.write_str("init_cmdline executable path is malformed"),
        }
    }
}

impl core::error::Error for CmdlineError {}

/// Validated executable path and `argv` vector parsed from [`BootInfo::init_cmdline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCmdline {
    /// Absolute path to the `init` executable inside the SnapFS root volume.
    pub path: Vec<u8>,
    /// Full `argv` vector (`argv[0] == path`).
    pub argv: Vec<Vec<u8>>,
}

/// Strictly parses [`BootInfo::init_cmdline`] into an executable path and `argv`.
///
/// Rejects empty, oversized, malformed, non-UTF-8, or relative `init` command
/// lines cleanly with no silent hardcoded fallback.
pub fn parse_init_cmdline(boot_info: &BootInfo) -> Result<ParsedCmdline, CmdlineError> {
    let raw_len = usize::try_from(boot_info.init_cmdline_len).map_err(|_| CmdlineError::TooLong)?;
    if raw_len == 0 {
        return Err(CmdlineError::Empty);
    }
    if raw_len > INIT_CMDLINE_MAX {
        return Err(CmdlineError::TooLong);
    }
    if boot_info.init_cmdline[raw_len..].iter().any(|&b| b != 0) {
        return Err(CmdlineError::NonZeroTrailing);
    }

    let mut slice = &boot_info.init_cmdline[..raw_len];
    if let Some(stripped) = slice.strip_suffix(b"\0") {
        slice = stripped;
    }
    if slice.is_empty() {
        return Err(CmdlineError::Empty);
    }

    let mut argv = Vec::new();
    for part in slice.split(|&b| b == 0) {
        if part.is_empty() {
            return Err(CmdlineError::EmptyArgument);
        }
        if core::str::from_utf8(part).is_err() {
            return Err(CmdlineError::InvalidUtf8);
        }
        if argv.len() >= MAX_ARGS {
            return Err(CmdlineError::TooManyArgs);
        }
        argv.push(part.to_vec());
    }

    if argv.is_empty() {
        return Err(CmdlineError::Empty);
    }

    validate_abs_exec_path(&argv[0])?;

    Ok(ParsedCmdline {
        path: argv[0].clone(),
        argv,
    })
}

fn validate_abs_exec_path(path: &[u8]) -> Result<(), CmdlineError> {
    if path.is_empty() || path[0] != b'/' {
        return Err(CmdlineError::RelativeExecPath);
    }
    if path.len() == 1 || path.ends_with(b"/") {
        return Err(CmdlineError::InvalidExecPath);
    }
    for comp in path[1..].split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." || comp == b".." || comp.contains(&0) {
            return Err(CmdlineError::InvalidExecPath);
        }
    }
    Ok(())
}

/// Fail-closed [`EntropySource`] used when no hardware entropy generator has been wired.
///
/// Always returns [`EntropyError::WouldBlock`] rather than emitting predictable bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnseededEntropy;

impl EntropySource for UnseededEntropy {
    fn fill_bytes(&mut self, _dst: &mut [u8], _mode: EntropyMode) -> Result<(), EntropyError> {
        Err(EntropyError::WouldBlock)
    }

    fn reseed(&mut self, _seed: [u8; 32]) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
}

/// Errors returned while booting or running [`AgentKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentKernelError {
    /// `BootInfo` failed structural validation.
    InvalidBootInfo(BootInfoError),
    /// `BootInfo::init_cmdline` failed parsing or validation.
    BadCmdline(CmdlineError),
    /// `virtio-blk` initialization failed (missing required feature, invalid capacity/region).
    VirtioBlk(VirtioBlkError),
    /// `PoolLayout` derived from the block device capacity and `log_blocks` is invalid.
    InvalidLayout(UberblockError),
    /// No valid SnapFS uberblock was found on the root volume.
    MissingRootVolume,
    /// SnapFS mount or `init` executable lookup failed.
    SnapFs(FsError),
    /// Frame/allocator error while setting up `init`.
    Frame(FrameError),
    /// Entropy source failed while generating `AT_RANDOM` or `boot_id`.
    Entropy(EntropyError),
    /// Loading `init` ELF or registering PID 1 failed.
    InitLoad(Errno),
    /// Step budget expired before `init` exited.
    StepLimitExceeded { steps: usize },
}

impl fmt::Display for AgentKernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBootInfo(e) => write!(f, "invalid BootInfo: {e:?}"),
            Self::BadCmdline(e) => write!(f, "invalid init_cmdline: {e}"),
            Self::VirtioBlk(e) => write!(f, "virtio-blk error: {e}"),
            Self::InvalidLayout(e) => write!(f, "invalid SnapFS layout: {e:?}"),
            Self::MissingRootVolume => f.write_str("no valid SnapFS root volume found"),
            Self::SnapFs(e) => write!(f, "SnapFS error: {e:?}"),
            Self::Frame(e) => write!(f, "frame error: {e}"),
            Self::Entropy(e) => write!(f, "entropy error: {e:?}"),
            Self::InitLoad(e) => write!(f, "failed to load init: {e}"),
            Self::StepLimitExceeded { steps } => {
                write!(f, "agent kernel hit step limit ({steps})")
            }
        }
    }
}

impl core::error::Error for AgentKernelError {}

/// Adapter bridging [`virtio_guest::VirtioBlk`] over disjoint `D: UntypedSliceOps`
/// and `T: BlkTransport` handles to [`snapfs_core::BlockIo`], supporting optional
/// read-only protection.
pub struct VirtioBlkBlockIo<D, T> {
    inner: VirtioBlk<D, T>,
    read_only: bool,
}

impl<D: UntypedSliceOps, T: BlkTransport> fmt::Debug for VirtioBlkBlockIo<D, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtioBlkBlockIo")
            .field("capacity_sectors", &self.inner.capacity_sectors())
            .field("num_blocks", &self.inner.num_blocks())
            .field("read_only", &self.read_only)
            .finish()
    }
}

impl<D: UntypedSliceOps, T: BlkTransport> VirtioBlkBlockIo<D, T> {
    /// Initializes a [`VirtioBlkBlockIo`] using the standard `hv_abi` `virtio-blk`
    /// ring/data DMA regions and [`virtio_guest::DEFAULT_BLK_SLOT_DATA_LEN`].
    pub fn new(
        dma: D,
        transport: T,
        offered_features: u64,
        capacity_sectors: u64,
        read_only: bool,
    ) -> Result<Self, VirtioBlkError> {
        let inner = VirtioBlk::new(dma, transport, offered_features, capacity_sectors)?;
        Ok(Self { inner, read_only })
    }

    /// Initializes a [`VirtioBlkBlockIo`] with explicit DMA regions, slot data
    /// length, and notify mask.
    #[allow(clippy::too_many_arguments)]
    pub fn with_regions(
        dma: D,
        transport: T,
        ring_region: ArenaRegion,
        data_region: ArenaRegion,
        slot_data_len: usize,
        offered_features: u64,
        capacity_sectors: u64,
        queue_mask: u32,
        read_only: bool,
    ) -> Result<Self, VirtioBlkError> {
        let inner = VirtioBlk::with_regions(
            dma,
            transport,
            ring_region,
            data_region,
            slot_data_len,
            offered_features,
            capacity_sectors,
            queue_mask,
        )?;
        Ok(Self { inner, read_only })
    }

    /// Returns the validated device capacity in 512-byte sectors.
    pub const fn capacity_sectors(&self) -> u64 {
        self.inner.capacity_sectors()
    }

    /// Returns whether this block device adapter rejects writes.
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the exact negotiated Virtio feature bits.
    pub const fn negotiated_features(&self) -> u64 {
        self.inner.negotiated_features()
    }

    /// Returns the number of requests currently in flight.
    pub const fn in_flight_count(&self) -> usize {
        self.inner.in_flight_count()
    }
}

impl<D: UntypedSliceOps, T: BlkTransport> BlockIo for VirtioBlkBlockIo<D, T> {
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
        self.inner.read_blocks(start, buf)
    }

    fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
        if self.read_only {
            return Err(BlockIoError::NotSupported);
        }
        self.inner.write_blocks(start, buf)
    }

    fn flush(&mut self) -> Result<(), BlockIoError> {
        if self.read_only {
            return Ok(());
        }
        self.inner.flush()
    }

    fn read_batch(&mut self, reqs: &mut [ReadRequest<'_>]) -> Result<(), BlockIoError> {
        self.inner.read_batch(reqs)
    }

    fn write_batch(&mut self, reqs: &[WriteRequest<'_>]) -> Result<(), BlockIoError> {
        if self.read_only {
            return Err(BlockIoError::NotSupported);
        }
        self.inner.write_batch(reqs)
    }
}

/// Configuration controlling [`AgentKernel::boot`] and [`AgentKernel::run`].
#[derive(Clone, Debug)]
pub struct AgentKernelConfig {
    /// SnapFS intent log length in 4 KiB blocks.
    pub log_blocks: u64,
    /// SnapFS internal block cache capacity in 4 KiB blocks.
    pub snapfs_cache_capacity: usize,
    /// `FilePageCache` capacity in 4 KiB frames.
    pub file_page_cache_capacity: usize,
    /// Optional `HvCall::DmaNotify` bitmask for `CONSOLE_RING` writes and exit status.
    pub console_notify_mask: Option<u32>,
    /// Mount the root SnapFS volume read-only (refuses mutations with `EROFS`).
    ///
    /// Callers passing a [`VirtioBlkBlockIo`] must pass the same `read_only` flag
    /// to both so raw block writes and VFS mutation checks agree.
    pub read_only: bool,
    /// Optional fresh session log key for `SnapFs::open_with_session_key`.
    pub session_log_key: Option<[u8; 32]>,
    /// Guest snapshot lineage identifier placed in emitted `SnapAck` records.
    pub lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
    /// Optional per-boot `u32` nonce/epoch used to seed `CheckpointStep` hold IDs.
    ///
    /// When `None`, [`AgentKernel::boot`] draws a fresh `u32` from the caller's
    /// [`EntropySource`] so restarts at the same committed TXG never collide
    /// with stale `SnapRelease` IDs.
    pub snap_boot_nonce: Option<u32>,
    /// Environment variables passed to `init`.
    pub envp: Vec<Vec<u8>>,
    /// Optional cap on `KernelLoop` transitions (`None` = unbounded production loop).
    pub max_steps: Option<usize>,
    /// `uname(2)` identity exposed to guest processes.
    pub uts: UtsName,
    /// Global pipe ring-buffer byte budget (default [`MAX_TOTAL_PIPE_BYTES`] = 1 MiB).
    pub max_total_pipe_bytes: usize,
}

impl Default for AgentKernelConfig {
    fn default() -> Self {
        Self {
            log_blocks: DEFAULT_LOG_BLOCKS,
            snapfs_cache_capacity: DEFAULT_SNAPFS_CACHE_CAPACITY,
            file_page_cache_capacity: DEFAULT_FILE_PAGE_CACHE_CAPACITY,
            console_notify_mask: None,
            read_only: false,
            session_log_key: None,
            lineage_id: [0u8; SNAP_LINEAGE_ID_LEN],
            snap_boot_nonce: None,
            envp: Vec::new(),
            max_steps: None,
            uts: UtsName::skyuos_default(),
            max_total_pipe_bytes: MAX_TOTAL_PIPE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingEpollWait {
    epfd: i32,
    events_va: u64,
    maxevents: i32,
    sigmask: Option<u64>,
    deadline_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct PendingPollWait {
    fds_va: u64,
    nfds: usize,
    deadline_ns: Option<u64>,
    saved_sigmask: Option<u64>,
}

#[derive(Clone, Debug)]
struct PendingSelectWait {
    nfds: usize,
    read_va: u64,
    write_va: u64,
    except_va: u64,
    read_bits: Vec<u8>,
    write_bits: Vec<u8>,
    except_bits: Vec<u8>,
    deadline_ns: Option<u64>,
    saved_sigmask: Option<u64>,
}

#[derive(Clone, Debug)]
enum PendingSyscall {
    EpollWait(PendingEpollWait),
    Poll(PendingPollWait),
    Select(PendingSelectWait),
    VforkWait {
        child_tid: TaskId,
    },
    FileLock {
        fd: i32,
        ofd_lock_id: u64,
        handle: ObjHandle,
        owner: LockOwner,
        exclusive: bool,
        start: u64,
        end: u64,
        is_flock: bool,
    },
    PipeRead {
        fd: i32,
        buf_va: u64,
        len: usize,
    },
    PipeWrite {
        fd: i32,
        buf_va: u64,
        len: usize,
    },
    EventFdRead {
        fd: i32,
        buf_va: u64,
    },
    TimerFdRead {
        fd: i32,
        buf_va: u64,
    },
    InotifyRead {
        fd: i32,
        buf_va: u64,
        len: usize,
    },
    TimerFdReadV {
        fd: i32,
        iov_slices: Vec<(u64, usize)>,
    },
    TerminalIo(TerminalIo),
    UnixIo(Box<UnixIo>),
    Wait4 {
        pid: i32,
        wstatus_ptr: u64,
        options: u32,
        rusage_ptr: u64,
    },
    SocketAccept {
        fd: i32,
        addr_va: u64,
        addrlen_va: u64,
        flags: u32,
    },
    SocketConnect {
        fd: i32,
    },
    SocketSend {
        fd: i32,
        buf_va: u64,
        len: usize,
        msg_flags: u32,
        dest: Option<net_core::SocketAddrV4>,
    },
    SocketRecv {
        fd: i32,
        buf_va: u64,
        len: usize,
        msg_flags: u32,
        src_va: u64,
        srclen_va: u64,
    },
    SocketSendMsg {
        fd: i32,
        msg_va: u64,
        msg_flags: u32,
    },
    SocketRecvMsg {
        fd: i32,
        msg_va: u64,
        msg_flags: u32,
    },
    SocketReadV {
        fd: i32,
        iov_va: u64,
        iovcnt: i32,
    },
    SocketWriteV {
        fd: i32,
        iov_va: u64,
        iovcnt: i32,
    },
    Sleep {
        deadline_mono_ns: u64,
        rem_va: u64,
    },
    /// `rt_sigsuspend`, which has replaced `saved_sigmask`, or `pause`, which replaces nothing.
    SigSuspend {
        saved_sigmask: Option<u64>,
    },
    SigTimedWait {
        set: SigSet,
        info_va: u64,
        deadline_ns: Option<u64>,
    },
    /// A signal has ended `wait` with `EINTR`. The wait goes on, with the signal mask that it
    /// had, unless a handler runs.
    Interrupted {
        wait: Box<PendingSyscall>,
        sigmask: u64,
    },
    /// A signal has ended the call, which runs again from its start.
    Retry,
}

/// A read from a terminal, or a write to it, that may have to wait.
#[derive(Clone, Debug)]
struct TerminalIo {
    fd: i32,
    end: PtyEnd,
    is_read: bool,
    iovs: Vec<(u64, usize)>,
    /// Number of bytes that are written already.
    done: usize,
    wait: ReadWait,
}

/// Returns `true` if the system call `nr` runs again after a handler with `SA_RESTART` has
/// interrupted it. `regs` still has its arguments.
///
/// As on Linux, the calls with a timeout and those that wait for a signal don't. Neither does
/// `connect`, which would fail because the connection is already being made.
fn restarts_after_handler(nr: u64, regs: &UserRegs) -> bool {
    match nr {
        SYS_READ | SYS_READV | SYS_WRITE | SYS_WRITEV | SYS_WAIT4 | SYS_ACCEPT | SYS_ACCEPT4
        | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMSG | SYS_RECVMSG | SYS_SENDMMSG | SYS_RECVMMSG
        | SYS_FCNTL | SYS_FLOCK | SYS_IOCTL => true,
        SYS_FUTEX => regs.r10 == 0 && restarts_without_handler(nr, regs),
        _ => false,
    }
}

/// Returns `true` if the futex call `nr` can run again after a signal without a handler, such as
/// `SIGSTOP`. A wait with a relative timeout would start over.
fn restarts_without_handler(nr: u64, regs: &UserRegs) -> bool {
    nr == SYS_FUTEX
        && match regs.rsi as u32 & FUTEX_CMD_MASK {
            FUTEX_WAIT => regs.r10 == 0,
            FUTEX_WAIT_BITSET => true,
            _ => false,
        }
}

/// Safe guest agent kernel managing the root `SnapFs` volume, processes,
/// address spaces, IPC objects, signals, timers, and `init` lifecycle.
///
/// Owns disjoint `frame: F` (user address space + console/control DMA) and
/// `fs: SnapFs<B>` (`virtio-blk` DMA + doorbell transport) with zero `RefCell`
/// aliasing and zero `unsafe`.
pub struct AgentKernel<F: VerifiedFrame, B: BlockIo, E: EntropySource = UnseededEntropy> {
    frame: F,
    fs: SnapFs<B>,
    fs_ctx: FsContext,
    pseudo_fs: PseudoFs,
    frame_alloc: FrameAllocator,
    file_cache: FilePageCache,
    procs: ProcessTable,
    sched: Scheduler,
    signals: SignalTable,
    pipes: PipeTable,
    events: EventObjects,
    process_timers: ProcessTimers,
    epolls: EpollTable,
    sockets: Option<SocketTable<BoxedSocketStack>>,
    net_poll_deadline_ns: Option<u64>,
    /// Number of the last system call of any thread.
    last_syscall_nr: u64,
    futexes: FutexTable,
    rseqs: RseqTable,
    misc: MiscProcessState,
    task_runtime: BTreeMap<TaskId, TaskRuntimeState>,
    tg_rusage: BTreeMap<TaskId, ThreadGroupRusage>,
    /// How long programs have run, all together.
    busy_ns: u64,
    fs_infos: FsInfoTable,
    entropy: E,
    console: ConsoleRingWriter,
    init_cmdline: ParsedCmdline,
    pending_syscall: BTreeMap<TaskId, PendingSyscall>,
    file_locks: FileLockTable,
    deferred_events: EventMask,
    snap_lineage_id: [u8; SNAP_LINEAGE_ID_LEN],
    pending_snap_ack: Option<SnapAck>,
    pending_snap_revokes: VecDeque<hv_abi::snap_ctrl::SnapRevoke>,
    total_revokes_dropped: usize,
    g2p_head_shadow: Option<u32>,
    p2g_tail_shadow: Option<u32>,
    last_snap_report: Option<SnapDoorbellReport>,
    read_only: bool,
    max_steps: Option<usize>,
    init_exit_code: Option<i32>,
    init_exit_published: bool,
    next_xsave_ctx_id: u64,
}

impl<F: VerifiedFrame, B: BlockIo, E: EntropySource> AgentKernel<F, B, E> {
    /// Boots an [`AgentKernel`] from disjoint `frame` and block device `blk`,
    /// mounting the root `SnapFs` volume, initializing stdio descriptors, and
    /// loading `init` from SnapFS as PID 1.
    pub fn boot(
        mut frame: F,
        blk: B,
        config: AgentKernelConfig,
        mut entropy: E,
    ) -> Result<Self, AgentKernelError> {
        frame
            .boot_info()
            .validate()
            .map_err(AgentKernelError::InvalidBootInfo)?;
        let cmdline =
            parse_init_cmdline(frame.boot_info()).map_err(AgentKernelError::BadCmdline)?;
        let capacity_sectors = frame.boot_info().blk_capacity_sectors;

        let total_blocks = capacity_sectors / VIRTIO_BLK_SECTORS_PER_BLOCK;
        let layout = PoolLayout::new(total_blocks, config.log_blocks)
            .map_err(AgentKernelError::InvalidLayout)?;

        let mut fs = match (config.read_only, config.session_log_key) {
            (false, Some(session_key)) => {
                let now_ns = frame.wall_clock_ns();
                SnapFs::open_with_session_key(
                    blk,
                    layout,
                    None,
                    session_key,
                    config.snapfs_cache_capacity,
                    false,
                    now_ns,
                )
            }
            _ => SnapFs::open(blk, layout, None, config.snapfs_cache_capacity, false),
        }
        .map_err(AgentKernelError::SnapFs)?
        .ok_or(AgentKernelError::MissingRootVolume)?;
        if !config.read_only {
            fs.recover_unlinked(frame.wall_clock_ns())
                .map_err(AgentKernelError::SnapFs)?;
            // Without it, only programs that need shared memory fail.
            let _ = prepare_dev_shm(&mut fs, frame.wall_clock_ns());
            fs.keep_unlinked();
            fs.collect_name_changes(true);
        }

        let fs_ctx = FsContext::from_fs(&fs);
        let root_handle = fs_ctx.root();
        let mut init_argv = cmdline.argv.clone();
        let init_file = find_program(&cmdline.path, &mut init_argv, |path| {
            if !path.starts_with(b"/") {
                return Err(Errno::EINVAL);
            }
            let (entry, place) = fs.lookup_place_at(root_handle, path, true)?;
            let head = read_script_head(&mut fs, entry.handle)?;
            Ok(((entry.handle, place), head))
        });
        let (init_handle, init_place) = init_file.map_err(AgentKernelError::InitLoad)?;

        let mut frame_alloc =
            FrameAllocator::from_vm_space(frame.user_space()).map_err(AgentKernelError::Frame)?;
        let mut file_cache = FilePageCache::new(config.file_page_cache_capacity);

        // Draw cryptographically fresh randomness for AT_RANDOM and boot_id (no fallback).
        let mut random16 = [0u8; 16];
        entropy
            .fill_bytes(&mut random16, EntropyMode::NonBlock)
            .map_err(AgentKernelError::Entropy)?;
        let boot_id = generate_boot_id(&mut entropy).map_err(AgentKernelError::InitLoad)?;

        if !config.read_only {
            let snap_boot_nonce = match config.snap_boot_nonce {
                Some(nonce) => nonce,
                None => {
                    let mut nonce_bytes = [0u8; 4];
                    entropy
                        .fill_bytes(&mut nonce_bytes, EntropyMode::NonBlock)
                        .map_err(AgentKernelError::Entropy)?;
                    u32::from_le_bytes(nonce_bytes)
                }
            };
            let reserve = frame.boot_info().hold_reserve_blocks;
            let try_lz4 = fs.try_lz4();
            let step = if reserve > 0 {
                let seed = boot_hold_id_seed_with_nonce(snap_boot_nonce);
                CheckpointStep::with_hold_id_seed(
                    config.lineage_id,
                    reserve,
                    fs.pool(),
                    seed,
                    try_lz4,
                )
                .map_err(|_| AgentKernelError::SnapFs(FsError::InvalidArgument))?
            } else {
                CheckpointStep::for_pool_with_nonce(
                    config.lineage_id,
                    fs.pool(),
                    snap_boot_nonce,
                    try_lz4,
                )
            };
            fs.attach_checkpoint_step(step);
        }

        let argv_slices: Vec<&[u8]> = init_argv.iter().map(Vec::as_slice).collect();
        let envp_slices: Vec<&[u8]> = config.envp.iter().map(Vec::as_slice).collect();
        let exec_params = ExecveParams::new(
            &cmdline.path,
            &argv_slices,
            &envp_slices,
            Credentials::default(),
            random16,
        );

        let mut procs = ProcessTable::new();
        let init_asid: u16 = 1;
        let (mut init_vmas, image) = load_elf_image(
            frame.user_space_mut(),
            &mut frame_alloc,
            &mut file_cache,
            &mut fs,
            init_asid,
            init_handle,
            &exec_params,
        )
        .map_err(AgentKernelError::InitLoad)?;
        init_vmas.set_program(Program {
            file: init_handle,
            place: init_place,
        });

        let mut fds = FDTable::new(DEFAULT_MAX_FDS);
        init_stdio_fds(&mut fds).map_err(AgentKernelError::InitLoad)?;
        let init_regs = UserRegs {
            rip: image.entry_rip,
            rsp: image.rsp,
            rflags: DEFAULT_RFLAGS,
            ..UserRegs::default()
        };
        let init_tid = procs
            .register_init(init_asid, init_vmas, fds, init_regs)
            .map_err(AgentKernelError::InitLoad)?;

        let mut sched = Scheduler::new(DEFAULT_QUANTUM_NS);
        if let Some(rec) = procs.process(init_tid) {
            sched
                .spawn(rec.task.clone())
                .map_err(AgentKernelError::InitLoad)?;
        }

        let console = match config.console_notify_mask {
            Some(mask) => ConsoleRingWriter::with_notify_mask(mask),
            None => ConsoleRingWriter::new(),
        };

        let (fs_infos, init_fs_info) = FsInfoTable::new(fs_ctx.root());
        let mut task_runtime = BTreeMap::new();
        let mut init_rt = TaskRuntimeState::new(b"init", init_fs_info);
        init_rt.xsave_ctx_id = 1;
        task_runtime.insert(init_tid, init_rt);
        // `handle_syscall` takes care of them.
        fs.report_exits(true);

        Ok(Self {
            frame,
            fs,
            fs_ctx,
            pseudo_fs: PseudoFs::new(),
            frame_alloc,
            file_cache,
            procs,
            sched,
            signals: SignalTable::new(),
            pipes: PipeTable::with_max_total_bytes(config.max_total_pipe_bytes),
            events: EventObjects::default(),
            process_timers: ProcessTimers::default(),
            last_syscall_nr: 0,
            epolls: EpollTable::new(),
            sockets: Some(SocketTable::new(BoxedSocketStack::new(NoNicSocketOps))),
            net_poll_deadline_ns: None,
            futexes: FutexTable::new(),
            rseqs: RseqTable::new(),
            misc: MiscProcessState::with_config(config.uts, boot_id),
            task_runtime,
            tg_rusage: BTreeMap::new(),
            busy_ns: 0,
            fs_infos,
            entropy,
            console,
            init_cmdline: cmdline,
            pending_syscall: BTreeMap::new(),
            file_locks: FileLockTable::new(),
            deferred_events: EventMask::EMPTY,
            snap_lineage_id: config.lineage_id,
            pending_snap_ack: None,
            pending_snap_revokes: VecDeque::new(),
            total_revokes_dropped: 0,
            g2p_head_shadow: None,
            p2g_tail_shadow: None,
            last_snap_report: None,
            read_only: config.read_only,
            max_steps: config.max_steps,
            init_exit_code: None,
            init_exit_published: false,
            next_xsave_ctx_id: 2,
        })
    }

    /// Attaches a network socket stack (`SocketStack<T>` or mock) to this kernel.
    pub fn attach_net<S: SocketPollOps + 'static>(&mut self, stack: S) {
        let mut table = SocketTable::new(BoxedSocketStack::new(stack));
        let notify = table.fill_rx();
        self.sockets = Some(table);
        self.net_poll_deadline_ns = None;
        self.sync_extra_timer_deadline();
        if notify {
            self.frame.dma_notify(EventMask::VIRTIO_NET.bits());
        }
    }

    fn sync_extra_timer_deadline(&mut self) {
        self.sched.set_extra_timer_deadline(next_timer_deadline(
            self.net_poll_deadline_ns,
            &self.events.timerfds,
            &self.process_timers,
        ));
    }

    /// Handles the `timerfd` and process timers that have expired by `now_ns`.
    fn expire_timers(&mut self, now_ns: u64) {
        let _ =
            self.events
                .timerfds
                .expire_due_with_hook(now_ns, &mut self.sched, &mut self.epolls);
        let _ = self.epolls.flush_wakeups(&mut self.sched);
        let sent = self
            .process_timers
            .expire(now_ns, &mut self.procs, &mut self.signals);
        for outcome in sent {
            wake_signaled_tasks(
                &mut self.procs,
                &self.signals,
                &mut self.futexes,
                &mut self.sched,
                &self.pending_syscall,
                outcome,
            );
        }
        self.sync_extra_timer_deadline();
    }

    /// Borrows the attached [`SocketTable`], if guest networking is configured.
    pub const fn sockets(&self) -> Option<&SocketTable<BoxedSocketStack>> {
        self.sockets.as_ref()
    }

    /// Mutably borrows the attached [`SocketTable`], if guest networking is configured.
    pub fn sockets_mut(&mut self) -> Option<&mut SocketTable<BoxedSocketStack>> {
        self.sockets.as_mut()
    }

    /// Returns the next absolute monotonic poll deadline reported by `net-core`, if any.
    pub const fn net_poll_deadline_ns(&self) -> Option<u64> {
        self.net_poll_deadline_ns
    }

    /// Polls the attached network stack (if any), wakes blocked socket waiters and `epoll`
    /// watchers, updates the scheduler's external net timer deadline from
    /// [`net_core::PollOutcome::next_poll_delay_ns`] (floored at 1 ms to avoid busy-spins on a
    /// full TX ring), and rings `EV_VIRTIO_NET` when RX/TX descriptors need device notification.
    pub fn poll_network(&mut self) -> Option<net_core::PollOutcome> {
        let now_ns = self.frame.monotonic_ns();
        let outcome = {
            let sockets = self.sockets.as_mut()?;
            let outcome = sockets.poll_and_wake(now_ns, &mut self.sched, &mut self.epolls);
            let _ = self.epolls.flush_wakeups(&mut self.sched);
            let dl = if sockets.has_active_sockets() {
                outcome
                    .next_poll_delay_ns
                    .map(|d| now_ns.saturating_add(d.max(MIN_NET_POLL_DELAY_NS)))
            } else {
                None
            };
            self.net_poll_deadline_ns = dl;
            outcome
        };
        self.sync_extra_timer_deadline();
        if outcome.rx_notify || outcome.tx_notify {
            self.frame.dma_notify(EventMask::VIRTIO_NET.bits());
        }
        Some(outcome)
    }

    /// Borrows the underlying [`VerifiedFrame`].
    pub const fn frame(&self) -> &F {
        &self.frame
    }

    /// Mutably borrows the underlying [`VerifiedFrame`].
    pub fn frame_mut(&mut self) -> &mut F {
        &mut self.frame
    }

    /// Borrows the mounted root [`SnapFs`] volume.
    pub const fn fs(&self) -> &SnapFs<B> {
        &self.fs
    }

    /// Mutably borrows the mounted root [`SnapFs`] volume.
    pub fn fs_mut(&mut self) -> &mut SnapFs<B> {
        &mut self.fs
    }

    /// Returns `init`'s parsed command line.
    pub fn init_cmdline(&self) -> &ParsedCmdline {
        &self.init_cmdline
    }

    /// Returns `init`'s exit code once PID 1 has terminated.
    pub const fn init_exit_code(&self) -> Option<i32> {
        self.init_exit_code
    }

    /// Consumes this [`AgentKernel`] and returns the inner [`VerifiedFrame`].
    pub fn into_frame(self) -> F {
        self.frame
    }

    /// Returns the number of `SnapRevoke` records currently buffered awaiting
    /// space in `SNAP_CTRL_G2P_RING`.
    pub fn pending_snap_revokes_len(&self) -> usize {
        self.pending_snap_revokes.len()
    }

    /// Returns `true` if a `SnapAck` could not be published due to a full
    /// `SNAP_CTRL_G2P_RING` and is awaiting retry on the next doorbell.
    pub const fn has_pending_snap_ack(&self) -> bool {
        self.pending_snap_ack.is_some()
    }

    /// Returns the cumulative number of `SnapRevoke` records dropped because
    /// `MAX_PENDING_SNAP_REVOKES` was full.
    pub const fn total_revokes_dropped(&self) -> usize {
        self.total_revokes_dropped
    }

    /// Returns the summary of the most recent [`Self::service_snap_doorbell`] call.
    pub const fn last_snap_report(&self) -> Option<SnapDoorbellReport> {
        self.last_snap_report
    }

    /// Processes an `EV_SNAP_DOORBELL` event:
    /// 1. Drains and applies all pending `SnapRelease` records from a private
    ///    copy of `SNAP_CTRL_P2G_DATA` (handling wrap-around, rejecting malformed
    ///    records fail-closed without corrupting holds, and ignoring unknown,
    ///    stale boot-nonce, or duplicate `hold_id`s idempotently). On any drain
    ///    error, sets `p2g_ring_error = true` so no new hold is committed over a
    ///    possibly lost release.
    /// 2. Collects any `SnapRevoke` notices buffered from non-doorbell commits
    ///    and flushes queued revocations into `SNAP_CTRL_G2P_RING` first (never
    ///    reserving a slot for `SnapAck` at the expense of stalling revocations).
    ///    Note: `frame_api::VerifiedFrame` has no revoke-only notify hypercall
    ///    (`HvCall::SnapCommitAck` is reserved for `SnapAck`), so Partition 0
    ///    observes non-doorbell `SnapRevoke` slots when polling `G2P` or on the
    ///    next `SnapAck`.
    /// 3. If a previous `SnapAck` was deferred (due to queued revocations or
    ///    `G2P` ring-full `FrameError::InvalidState`), retries it only once
    ///    `pending_snap_revokes` is completely drained.
    /// 4. Otherwise, when `pending_snap_revokes` is empty and `SNAP_CTRL_G2P_RING`
    ///    has free space and valid cursors:
    ///    - Read-only mode: never writes to the block device; publishes (or
    ///      defers) `SnapAck::skipped(lineage_id)`.
    ///    - `p2g_ring_error` or `checkpoint_for_send` `Err`: logs a diagnostic
    ///      to `CONSOLE_RING` and publishes (or defers) `SnapAck::skipped` so
    ///      Partition 0 does not hang waiting for an ack.
    ///    - Release-only clean doorbell: emits (or defers) `SnapAck::skipped`
    ///      instead of re-holding the same clean uberblock.
    ///    - Read-write mode: runs `SnapFs::checkpoint_for_send`, queues emitted
    ///      `SnapRevoke` notices, flushes all revocations into `G2P` first, and
    ///      publishes `SnapAck` only when `pending_snap_revokes` is empty
    ///      (otherwise deferring `SnapAck` in `pending_snap_ack` for retry).
    pub fn service_snap_doorbell(&mut self) -> SnapDoorbellReport {
        let mut report = SnapDoorbellReport::default();

        // Always drain P2G releases first so Partition 0 can free holds even if G2P is full.
        self.drain_p2g_releases(&mut report);

        // Collect any revocations emitted by non-doorbell commits (`fsync`/`sync`/write reclaim).
        let fs_revokes = self.fs.take_pending_revokes();
        self.queue_snap_revokes(fs_revokes, &mut report);

        // Always drain revocations first (reserve = 0) so revokes never deadlock behind a 1-slot ring.
        report.revokes_published += self.flush_pending_snap_revokes_with_reserve(0);

        // If a prior SnapAck was deferred, retry it only once all revocations are flushed.
        if let Some(pending_ack) = self.pending_snap_ack.take() {
            self.publish_or_defer_snap_ack(pending_ack, &mut report);
            self.last_snap_report = Some(report);
            return report;
        }

        // Do not commit a new TXG/hold while revocations remain queued or G2P is full/corrupt.
        if !self.pending_snap_revokes.is_empty() {
            report.g2p_ring_blocked = true;
            self.last_snap_report = Some(report);
            return report;
        }
        match self.g2p_ring_free_slots() {
            Ok(free) if free > 0 => {}
            Ok(_) | Err(_) => {
                report.g2p_ring_blocked = true;
                self.last_snap_report = Some(report);
                return report;
            }
        }

        if self.read_only {
            let skipped = SnapAck::skipped(self.snap_lineage_id);
            self.publish_or_defer_snap_ack(skipped, &mut report);
            self.last_snap_report = Some(report);
            return report;
        }

        if report.p2g_ring_error {
            // Avoid placing a new hold while P2G release state is unreadable or corrupt;
            // still emit Skipped + diagnostic so Partition 0 does not stall indefinitely.
            self.emit_snap_diag(b"snap-doorbell: p2g ring error\n");
            let skipped = SnapAck::skipped(self.snap_lineage_id);
            self.publish_or_defer_snap_ack(skipped, &mut report);
            self.last_snap_report = Some(report);
            return report;
        }

        // A checkpoint includes what processes wrote to shared mappings of files.
        let now_ns = self.frame.wall_clock_ns();
        let shared = &mut self.file_cache.shared;
        let space = self.frame.user_space_mut();
        if shared
            .save(&mut self.procs, space, &mut self.fs, now_ns, None)
            .is_err()
        {
            self.emit_snap_diag(b"snap-doorbell: shared pages not saved\n");
            let skipped = SnapAck::skipped(self.snap_lineage_id);
            self.publish_or_defer_snap_ack(skipped, &mut report);
            self.last_snap_report = Some(report);
            return report;
        }

        // If this doorbell only drained SnapRelease entries while the pool is clean,
        // emit `Skipped` rather than immediately re-holding the same clean uberblock
        // (preventing a `SnapAck` <-> `SnapRelease` ping-pong loop on an idle guest).
        if !self.fs.pool().is_dirty()
            && (report.releases_applied > 0 || report.releases_ignored > 0)
        {
            let skipped = SnapAck::skipped(self.snap_lineage_id);
            self.publish_or_defer_snap_ack(skipped, &mut report);
            self.last_snap_report = Some(report);
            return report;
        }

        match self.fs.checkpoint_for_send(now_ns, false) {
            Ok(ack) => {
                let extra_revokes = self.fs.take_pending_revokes();
                match &ack {
                    CheckpointAck::Committed { revocations, .. } => {
                        self.queue_snap_revokes(revocations.iter().copied(), &mut report);
                    }
                    CheckpointAck::Skipped { .. } => {}
                }
                self.queue_snap_revokes(extra_revokes, &mut report);

                // Strictly publish all SnapRevoke records BEFORE SnapAck; defer SnapAck if any remain.
                self.publish_or_defer_snap_ack(*ack.ack(), &mut report);
            }
            Err(err) => {
                report.checkpoint_error = Some(err);
                self.emit_snap_diag(b"snap-doorbell: checkpoint error\n");
                let extra_revokes = self.fs.take_pending_revokes();
                self.queue_snap_revokes(extra_revokes, &mut report);
                let skipped = SnapAck::skipped(self.snap_lineage_id);
                self.publish_or_defer_snap_ack(skipped, &mut report);
            }
        }

        self.last_snap_report = Some(report);
        report
    }

    fn service_deferred_snap_doorbell(&mut self) {
        if self.deferred_events.contains(EventMask::SNAP_DOORBELL) {
            self.deferred_events.remove(EventMask::SNAP_DOORBELL);
            let _ = self.service_snap_doorbell();
        }
    }

    fn emit_snap_diag(&mut self, msg: &[u8]) {
        let _ = self.console.write_to_frame(&mut self.frame, msg);
    }

    fn load_p2g_tail_shadow(&mut self) -> Result<u32, FrameError> {
        if let Some(tail) = self.p2g_tail_shadow {
            return Ok(tail);
        }
        let tail = self
            .frame
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_TAIL_OFF)?;
        self.p2g_tail_shadow = Some(tail);
        Ok(tail)
    }

    fn load_g2p_head_shadow(&mut self) -> Result<u32, FrameError> {
        if let Some(head) = self.g2p_head_shadow {
            return Ok(head);
        }
        let head = self
            .frame
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_G2P_HEAD_OFF)?;
        self.g2p_head_shadow = Some(head);
        Ok(head)
    }

    fn drain_p2g_releases(&mut self, report: &mut SnapDoorbellReport) {
        let Ok(p2g_tail) = self.load_p2g_tail_shadow() else {
            report.p2g_ring_error = true;
            return;
        };
        let Ok(p2g_head) = self
            .frame
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_HEAD_OFF)
        else {
            report.p2g_ring_error = true;
            return;
        };

        let used = p2g_head.wrapping_sub(p2g_tail);
        if used == 0 {
            return;
        }
        if used > SNAP_CTRL_P2G_SLOTS as u32 {
            // Hostile/corrupt producer cursor: fail closed without mutating holds or tail.
            report.p2g_ring_error = true;
            return;
        }

        let mut p2g_copy = [0u8; SNAP_CTRL_P2G_DATA_LEN];
        if self
            .frame
            .dma_region()
            .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
            .is_err()
        {
            report.p2g_ring_error = true;
            return;
        }

        let mut next_tail = p2g_tail;
        if self.read_only {
            while next_tail != p2g_head {
                match read_p2g_slot(&p2g_copy, p2g_head, next_tail) {
                    Ok((RingRead::Record(_), advanced)) => {
                        report.releases_ignored += 1;
                        next_tail = advanced;
                    }
                    Ok((RingRead::CorruptSlot(_), advanced)) => {
                        report.decode_errors += 1;
                        next_tail = advanced;
                    }
                    Err(_) => {
                        report.p2g_ring_error = true;
                        break;
                    }
                }
            }
        } else {
            let now_ns = self.frame.wall_clock_ns();
            match self.fs.handle_snap_doorbell(
                &p2g_copy,
                p2g_head,
                &mut next_tail,
                false,
                now_ns,
                false,
            ) {
                Ok(res) => {
                    for applied in res.releases {
                        match applied {
                            SnapReleaseApplied::Released { .. } => report.releases_applied += 1,
                            SnapReleaseApplied::IgnoredUnknownHold { .. } => {
                                report.releases_ignored += 1;
                            }
                        }
                    }
                    report.decode_errors = res.decode_errors.len();
                }
                Err(err) => {
                    report.checkpoint_error = Some(err);
                    // Fail closed so subsequent code does not commit a new hold over a lost release.
                    report.p2g_ring_error = true;
                }
            }
        }

        if next_tail != p2g_tail {
            self.p2g_tail_shadow = Some(next_tail);
            let _ = self
                .frame
                .dma_region()
                .store_u32_release(SNAP_CTRL_P2G_TAIL_OFF, next_tail);
        }
    }

    fn g2p_ring_free_slots(&mut self) -> Result<usize, FrameError> {
        let head = self.load_g2p_head_shadow()?;
        let tail = self
            .frame
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_G2P_TAIL_OFF)?;
        let used = head.wrapping_sub(tail);
        if used > SNAP_CTRL_G2P_SLOTS as u32 {
            return Err(FrameError::InvalidState);
        }
        Ok(SNAP_CTRL_G2P_SLOTS.saturating_sub(used as usize))
    }

    fn queue_snap_revokes(
        &mut self,
        revokes: impl IntoIterator<Item = hv_abi::snap_ctrl::SnapRevoke>,
        report: &mut SnapDoorbellReport,
    ) {
        for rev in revokes {
            if self.pending_snap_revokes.len() < MAX_PENDING_SNAP_REVOKES {
                self.pending_snap_revokes.push_back(rev);
            } else {
                // Fail-safe per §6.3 step 4: reused blocks fail phys_blake3 in Partition 0.
                report.revokes_dropped += 1;
                self.total_revokes_dropped = self.total_revokes_dropped.saturating_add(1);
            }
        }
    }

    fn collect_and_flush_snap_revokes(&mut self, reserve: usize) {
        let fs_revokes = self.fs.take_pending_revokes();
        if !fs_revokes.is_empty() {
            let mut scratch = SnapDoorbellReport::default();
            self.queue_snap_revokes(fs_revokes, &mut scratch);
        }
        let _ = self.flush_pending_snap_revokes_with_reserve(reserve);
    }

    fn flush_pending_snap_revokes_with_reserve(&mut self, reserve: usize) -> usize {
        if self.pending_snap_revokes.is_empty() {
            return 0;
        }
        let Ok(mut head) = self.load_g2p_head_shadow() else {
            return 0;
        };
        let mut published = 0usize;
        let dma = self.frame.dma_region();
        let Ok(tail) = dma.load_u32_acquire(SNAP_CTRL_G2P_TAIL_OFF) else {
            return 0;
        };
        let used = head.wrapping_sub(tail);
        if used > SNAP_CTRL_G2P_SLOTS as u32 {
            return 0;
        }
        let mut free = SNAP_CTRL_G2P_SLOTS.saturating_sub(used as usize);
        while free > reserve {
            let Some(revoke) = self.pending_snap_revokes.front().copied() else {
                break;
            };
            let mut slot = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
            encode_g2p_revoke_slot(&revoke, &mut slot);
            let slot_off = snap_ctrl_g2p_slot_offset(head);
            if dma.write_bytes(slot_off, &slot).is_err() {
                break;
            }
            let next_head = head.wrapping_add(1);
            if dma
                .store_u32_release(SNAP_CTRL_G2P_HEAD_OFF, next_head)
                .is_err()
            {
                break;
            }
            let _ = self.pending_snap_revokes.pop_front();
            head = next_head;
            self.g2p_head_shadow = Some(next_head);
            free -= 1;
            published += 1;
        }
        published
    }

    fn cancel_hold_on_fs(&mut self, hold_id: u64) {
        if hold_id == 0 {
            return;
        }
        if let Some(mut step) = self.fs.detach_checkpoint_step() {
            let _ = step.cancel_hold(hold_id, self.fs.pool_mut());
            self.fs.attach_checkpoint_step(step);
        }
    }

    fn publish_or_defer_snap_ack(&mut self, ack: SnapAck, report: &mut SnapDoorbellReport) {
        report.revokes_published += self.flush_pending_snap_revokes_with_reserve(0);
        if !self.pending_snap_revokes.is_empty() {
            // Strict revoke-before-ack ordering: defer SnapAck until every queued
            // SnapRevoke has been published into SNAP_CTRL_G2P_RING.
            self.pending_snap_ack = Some(ack);
            report.g2p_ring_blocked = true;
            return;
        }
        let _ = self.publish_snap_ack(ack, report);
    }

    fn publish_snap_ack(&mut self, ack: SnapAck, report: &mut SnapDoorbellReport) -> bool {
        let prev_head = self.load_g2p_head_shadow().ok();
        match self.frame.ack_snapshot_commit(&ack) {
            Ok(()) => {
                if let Some(h) = prev_head {
                    self.g2p_head_shadow = Some(h.wrapping_add(1));
                }
                report.ack_status = Some(ack.status);
                true
            }
            Err(FrameError::InvalidState) => {
                // Ring was full before `head` advanced; retain for retry on next doorbell.
                self.pending_snap_ack = Some(ack);
                report.g2p_ring_blocked = true;
                report.ack_error = Some(FrameError::InvalidState);
                false
            }
            Err(
                err @ (FrameError::InvalidRecord | FrameError::OutOfBounds | FrameError::Unaligned),
            ) => {
                // Guaranteed pre-advance publish failure: cancel newly placed hold so it does not leak.
                if ack.status == SnapAckStatus::Committed {
                    self.cancel_hold_on_fs(ack.hold_id);
                }
                report.ack_error = Some(err);
                self.emit_snap_diag(b"snap-doorbell: ack publish error\n");
                false
            }
            Err(err) => {
                // Potentially post-advance hypercall error (`VerifiedFrame` has no `renotify_snapshot_commit`):
                // do NOT re-queue (avoid double-publishing) and do NOT cancel the hold (P0 may have seen it).
                // Advance the private head shadow only if shared `head` stepped by exactly +1.
                if let Some(h) = prev_head {
                    let expected = h.wrapping_add(1);
                    if self
                        .frame
                        .dma_region()
                        .load_u32_acquire(SNAP_CTRL_G2P_HEAD_OFF)
                        == Ok(expected)
                    {
                        self.g2p_head_shadow = Some(expected);
                    }
                }
                report.ack_error = Some(err);
                self.emit_snap_diag(b"snap-doorbell: ack notify error\n");
                false
            }
        }
    }

    /// Runs the cooperative single-vCPU scheduling and syscall loop until
    /// `init` (PID 1) exits or faults fatally, publishing its exit status once
    /// to `CONSOLE_RING` before returning.
    pub fn run(&mut self) -> Result<i32, AgentKernelError> {
        let mut steps = 0usize;

        while self.init_exit_code.is_none() {
            if let Some(limit) = self.max_steps {
                if steps >= limit {
                    return Err(AgentKernelError::StepLimitExceeded { steps });
                }
            }

            if self.procs.pending_teardown_count() > 0 {
                let _ = self
                    .procs
                    .step_teardown(self.frame.user_space_mut(), &mut self.frame_alloc);
                if self.procs.pending_teardown_count() == 0 {
                    self.release_unused_files();
                }
            }

            let now_ns = self.frame.monotonic_ns();
            let _ = self.futexes.expire_timeouts(now_ns, &mut self.sched);
            let _ = self.sched.wake_expired(now_ns);
            self.expire_timers(now_ns);
            if self.deferred_events.contains(EventMask::TIMER) {
                // A system call took the event of the armed timer. Without a new one, nothing
                // would interrupt a program that makes no more calls.
                self.deferred_events.remove(EventMask::TIMER);
                if self.sched.current_id().is_some() {
                    self.sched.reprogram_timer(&mut self.frame);
                }
            }
            let net_active = self
                .sockets
                .as_ref()
                .is_some_and(SocketTable::has_active_sockets);
            if net_active || self.deferred_events.contains(EventMask::VIRTIO_NET) {
                self.deferred_events.remove(EventMask::VIRTIO_NET);
                let _ = self.poll_network();
            } else if self.net_poll_deadline_ns.is_some() {
                self.net_poll_deadline_ns = None;
                self.sync_extra_timer_deadline();
            }

            let tid = if let Some(current) = self.sched.current_id() {
                current
            } else {
                let picked = self.sched.pick_next(&mut self.frame);
                match picked {
                    Some(tid) => tid,
                    None => {
                        let init_alive = self.procs.thread_group(init_pid()).is_some_and(|g| {
                            !g.zombie
                                && g.threads.iter().any(|&t| {
                                    self.procs.process(t).is_some_and(|r| !r.task.is_terminal())
                                })
                        });
                        if !init_alive {
                            let code = self.init_exit_code.unwrap_or(0);
                            self.publish_init_exit_once(code);
                            return Ok(code);
                        }
                        // §7.1: Arm `avail.used_event` on both virtio-net RX/TX rings and re-check
                        // `used.idx` after the SeqCst fence before halting so subsequent packets
                        // always raise `EV_VIRTIO_NET`. Drain pending events so snapshot doorbells
                        // are serviced exactly once and never starved. Re-loop (up to a bounded
                        // cap) so consuming a dropped frame (e.g., oversized non-GSO datagram)
                        // re-arms `used_event` before `idle_step`, while a stuck/corrupt ring
                        // still halts instead of busy-spinning.
                        const MAX_IDLE_NET_RECHECK_ITERS: u32 = 128;
                        let mut rechecks = 0u32;
                        let mut woke_task = false;
                        while rechecks < MAX_IDLE_NET_RECHECK_ITERS
                            && self
                                .sockets
                                .as_ref()
                                .is_some_and(SocketTable::recheck_before_halt)
                        {
                            let pending = self.frame.take_pending_events();
                            if pending.contains(EventMask::SNAP_DOORBELL) {
                                let _ = self.service_snap_doorbell();
                            }
                            if pending.contains(EventMask::TIMER) {
                                let t_now = self.frame.monotonic_ns();
                                let _ = self.sched.wake_expired(t_now);
                                self.expire_timers(t_now);
                            }
                            let _ = self.poll_network();
                            if self.sched.runnable_count() > 0 {
                                woke_task = true;
                                break;
                            }
                            rechecks += 1;
                        }
                        if woke_task {
                            steps += 1;
                            continue;
                        }
                        if rechecks >= MAX_IDLE_NET_RECHECK_ITERS {
                            let dl = self
                                .frame
                                .monotonic_ns()
                                .saturating_add(MIN_NET_POLL_DELAY_NS);
                            let dl = self.net_poll_deadline_ns.map_or(dl, |d| d.min(dl));
                            self.net_poll_deadline_ns = Some(dl);
                            self.sync_extra_timer_deadline();
                        }
                        if let IdleResult::Woken { events, .. } =
                            self.sched.idle_step(&mut self.frame)
                        {
                            if events.contains(EventMask::SNAP_DOORBELL) {
                                let _ = self.service_snap_doorbell();
                            }
                            if events.contains(EventMask::TIMER) {
                                self.expire_timers(self.frame.monotonic_ns());
                            }
                            if events.contains(EventMask::VIRTIO_NET)
                                || (events.contains(EventMask::TIMER)
                                    && self
                                        .net_poll_deadline_ns
                                        .is_some_and(|d| self.frame.monotonic_ns() >= d))
                            {
                                let _ = self.poll_network();
                            }
                        }
                        steps += 1;
                        continue;
                    }
                }
            };

            let (parent_tgid, group_tgid) = match self.procs.process(tid) {
                Some(r) => (Some(r.ppid), r.task.tgid),
                None => (None, tid),
            };
            let Some(mut task) = self.procs.process(tid).map(|r| r.task.clone()) else {
                let _ = self.sched.remove_task(tid);
                self.pending_syscall.remove(&tid);
                steps += 1;
                continue;
            };

            if task.state == TaskState::Blocked {
                let has_pending_syscall = self.pending_syscall.contains_key(&tid);
                let sched_wake_rax = self.sched.task(tid).and_then(|t| {
                    if t.state == TaskState::Runnable {
                        Some(t.regs.rax)
                    } else {
                        None
                    }
                });
                if has_pending_syscall || sched_wake_rax.is_some() {
                    // Scheduler selected this task because its timer, futex, wait queue,
                    // child exit, or signal woke it.
                    task.state = TaskState::Runnable;
                    if !has_pending_syscall {
                        if let Some(wake_rax) = sched_wake_rax {
                            // Preserve completed FUTEX_WAIT (-ETIMEDOUT / 0) or nanosleep (0)
                            // return value written directly onto Scheduler's task copy.
                            task.regs.rax = wake_rax;
                        }
                    }
                    if let Some(rec) = self.procs.process_mut(tid) {
                        rec.task.state = TaskState::Runnable;
                        if !has_pending_syscall {
                            rec.task.regs.rax = task.regs.rax;
                        }
                    }
                }
            }

            if !task.is_runnable() {
                if self.sched.current_id() == Some(tid) {
                    let _ = self.sched.block_current();
                }
                steps += 1;
                continue;
            }

            // Complete any pending blocked syscall (`epoll_wait`, `read`/`write(pipe)`,
            // `read(eventfd)`, `wait4`) BEFORE delivering a pending signal handler frame so
            // the handler frame's `rax` is never overwritten by a resumed syscall return value.
            let mut interrupted = None;
            let mut pending = self.pending_syscall.remove(&tid);
            if let Some(PendingSyscall::Interrupted { wait, sigmask }) = pending {
                interrupted = Some((*wait, sigmask));
                pending = None;
            }
            if let Some(pending) = pending {
                let sigmask = self.procs.sigmask(tid).unwrap_or(0);
                let signals = self.signals.pending_mask(tid, group_tgid).bits();
                let wait = match &pending {
                    // It checks again if the caller is in the foreground.
                    PendingSyscall::TerminalIo(_) => Some(PendingSyscall::Retry),
                    _ => ((signals & !sigmask) != 0).then(|| pending.clone()),
                };
                let resume_res = self.resume_pending_syscall(&mut task, pending);
                self.settle_terminals();
                if self.settle_unix_sockets() {
                    self.release_unused_files();
                }
                self.service_deferred_snap_doorbell();
                self.collect_and_flush_snap_revokes(0);
                match resume_res {
                    Ok(Some(ret)) => {
                        task.regs.rax = match self.finish_message(&task, ret) {
                            Ok(ret) => ret,
                            Err(errno) => errno.to_linux_ret(),
                        };
                        if let Some(rec) = self.procs.process_mut(tid) {
                            rec.task = task.clone();
                        }
                        if let Some(st) = self.sched.task_mut(tid) {
                            *st = task.clone();
                        }
                    }
                    Ok(None) => {
                        if let Some(rec) = self.procs.process_mut(tid) {
                            rec.task.state = TaskState::Blocked;
                        }
                        if self.sched.current_id() == Some(tid) {
                            let _ = self.sched.block_current();
                        }
                        steps += 1;
                        continue;
                    }
                    Err(errno) => {
                        // Cancel any wait registration left behind by the non-ready probe
                        // inside `resume_pending_syscall` so future readiness/exit events
                        // cannot spuriously wake `tid` while it sleeps elsewhere.
                        self.pipes.remove_waiter(tid);
                        self.events.remove_waiter(tid);
                        self.epolls.remove_waiter(tid);
                        if let Some(sockets) = self.sockets.as_mut() {
                            sockets.remove_waiter(tid);
                        }
                        self.procs.cancel_waiter(tid);
                        task.regs.rax = errno.to_linux_ret();
                        task.state = TaskState::Runnable;
                        if let Some(rec) = self.procs.process_mut(tid) {
                            rec.task = task.clone();
                        }
                        if let Some(st) = self.sched.task_mut(tid) {
                            *st = task.clone();
                        }
                        if errno == Errno::EINTR {
                            interrupted = wait.map(|wait| (wait, sigmask));
                        }
                        if errno == Errno::EPIPE {
                            let runtime = self.task_runtime.get(&tid);
                            if let Some(nr) = runtime.and_then(|rt| rt.blocked_syscall) {
                                self.signal_broken_pipe(&task, nr);
                            }
                        }
                        // N1: If `resume_pending_syscall` re-parked `tid` inside `sched`
                        // before returning `EINTR`, re-enqueue it and let the next iteration
                        // pick `tid` cleanly (never fall through with `current_id != Some(tid)`).
                        if self.sched.current_id() != Some(tid) {
                            if let Some((wait, sigmask)) = interrupted {
                                let wait = Box::new(wait);
                                self.pending_syscall
                                    .insert(tid, PendingSyscall::Interrupted { wait, sigmask });
                            }
                            let _ = self.sched.enqueue(tid);
                            steps += 1;
                            continue;
                        }
                    }
                }
            }

            let pre_ctid_keys = if !self.signals.pending_mask(tid, group_tgid).is_empty() {
                snapshot_clear_child_tid_keys(&self.procs, tid, true)
            } else {
                BTreeMap::new()
            };
            // The call that the thread is blocked in, if a signal has just ended it.
            let interrupted_nr = self
                .task_runtime
                .get_mut(&tid)
                .and_then(|rt| rt.blocked_syscall.take())
                .filter(|_| task.regs.rax == Errno::EINTR.to_linux_ret());
            let restart_nr = interrupted_nr.filter(|&nr| match &interrupted {
                Some((PendingSyscall::UnixIo(io), _)) => io.restarts_after_handler(),
                _ => restarts_after_handler(nr, &task.regs),
            });
            self.signals.set_restart_nr(restart_nr);
            let delivery = self.try_deliver_pending_signal(tid);
            self.signals.set_restart_nr(None);
            let is_handled = matches!(
                delivery,
                Some(
                    SignalDelivery::HandlerInvoked { .. }
                        | SignalDelivery::Terminated { .. }
                        | SignalDelivery::Faulted { .. }
                )
            );
            let mut resumes_wait = false;
            if !is_handled {
                if let Some((wait, sigmask)) = interrupted {
                    let _ = self.procs.set_sigmask(tid, sigmask);
                    self.pending_syscall.insert(tid, wait);
                    if let Some(rt) = self.task_runtime.get_mut(&tid) {
                        rt.blocked_syscall = interrupted_nr;
                    }
                    resumes_wait = true;
                } else if let Some(nr) =
                    interrupted_nr.filter(|&nr| restarts_without_handler(nr, &task.regs))
                {
                    let tasks = [
                        self.procs.process_mut(tid).map(|rec| &mut rec.task),
                        self.sched.task_mut(tid),
                    ];
                    for task in tasks.into_iter().flatten() {
                        rewind_to_syscall(&mut task.regs, nr);
                    }
                }
            }
            if let Some(delivery) = delivery {
                match delivery {
                    SignalDelivery::Terminated { exit_outcome, .. }
                    | SignalDelivery::Faulted { exit_outcome, .. } => {
                        self.handle_exit_outcome(
                            exit_outcome,
                            parent_tgid,
                            group_tgid,
                            &pre_ctid_keys,
                        );
                        steps += 1;
                        continue;
                    }
                    SignalDelivery::Stopped {
                        stopped_tids,
                        parent_notify,
                        woken_waiters,
                        ..
                    } => {
                        for stid in stopped_tids {
                            if stid == tid && self.sched.current_id() == Some(stid) {
                                let _ = self.sched.block_current();
                            } else {
                                let _ = self.sched.block_task(stid);
                            }
                            if let Some(st) = self.sched.task_mut(stid) {
                                if !st.is_terminal() {
                                    st.state = TaskState::Blocked;
                                }
                            }
                        }
                        wake_tasks(&mut self.procs, &mut self.sched, woken_waiters);
                        if let Some((notify_ppid, _sig)) = parent_notify {
                            wake_task_for_deliverable_signal(
                                &mut self.procs,
                                &self.signals,
                                &mut self.futexes,
                                &mut self.sched,
                                &self.pending_syscall,
                                notify_ppid,
                            );
                        }
                        steps += 1;
                        continue;
                    }
                    SignalDelivery::Continued {
                        woken_tids,
                        parent_notify,
                        woken_waiters,
                        ..
                    } => {
                        let woken = woken_tids.into_iter().chain(woken_waiters);
                        wake_tasks(&mut self.procs, &mut self.sched, woken);
                        if let Some((notify_ppid, _sig)) = parent_notify {
                            wake_task_for_deliverable_signal(
                                &mut self.procs,
                                &self.signals,
                                &mut self.futexes,
                                &mut self.sched,
                                &self.pending_syscall,
                                notify_ppid,
                            );
                        }
                    }
                    SignalDelivery::HandlerInvoked { .. } | SignalDelivery::None => {}
                }
                if let Some(updated) = self.procs.process(tid).map(|r| r.task.clone()) {
                    task = updated;
                }
            }
            if resumes_wait {
                steps += 1;
                continue;
            }

            let (step_outcome, rt_sigreturn_exit) = self.step_task(&mut task)?;
            steps += 1;

            if let Some((exit_outcome, exit_ppid, exit_tgid, exit_ctid_keys)) = rt_sigreturn_exit {
                self.handle_exit_outcome(exit_outcome, exit_ppid, exit_tgid, &exit_ctid_keys);
                continue;
            }
            // Rebind `tid` after `step_task` so non-leader `execve` promotion (`old_tid -> tgid`)
            // applies to every subsequent lookup and writeback in this iteration.
            let tid = task.tid;

            // P1-A: Preserve `Blocked` set directly on either `ProcessTable` (`wait4`) or
            // `Scheduler` (`nanosleep`, `FUTEX_WAIT`, blocking pipes/eventfd/epoll) instead
            // of clobbering it back to `Runnable` from the stale local clone.
            let proc_blocked = self
                .procs
                .process(tid)
                .is_some_and(|r| r.task.state == TaskState::Blocked);
            let sched_blocked = self
                .sched
                .task(tid)
                .is_some_and(|t| t.state == TaskState::Blocked);
            let sched_deselected = self.sched.current_id() != Some(tid);
            if (proc_blocked || sched_blocked || sched_deselected)
                && task.state == TaskState::Runnable
            {
                task.state = TaskState::Blocked;
            }
            if let Some(rec) = self.procs.process_mut(tid) {
                rec.task = task.clone();
            }
            if let Some(st) = self.sched.task_mut(tid) {
                *st = task.clone();
            }
            let was_syscall = matches!(
                step_outcome,
                StepOutcome::Syscall { .. } | StepOutcome::Yield
            );
            if was_syscall && task.state == TaskState::Blocked {
                if let Some(rt) = self.task_runtime.get_mut(&tid) {
                    rt.blocked_syscall = Some(self.last_syscall_nr);
                }
            }

            match step_outcome {
                StepOutcome::Syscall { .. } => {
                    if let TaskState::Exited(code) = task.state {
                        self.handle_task_exit(tid, code, false);
                    } else if self.sched.current_id() == Some(tid)
                        && self.sched.runnable_count() > 1
                        && self
                            .sched
                            .current_quantum_expired(self.frame.monotonic_ns())
                    {
                        if self.check_rseq_abort(tid).is_err() {
                            self.terminate_task_by_signal(tid, SIGSEGV);
                        } else {
                            let _ = self.sched.preempt_current();
                        }
                    }
                }
                StepOutcome::PageFaultHandled { .. } => {
                    if let TaskState::Exited(code) = task.state {
                        self.handle_task_exit(tid, code, false);
                    } else if self.sched.current_id() == Some(tid)
                        && self.sched.runnable_count() > 1
                        && self
                            .sched
                            .current_quantum_expired(self.frame.monotonic_ns())
                    {
                        if self.check_rseq_abort(tid).is_err() {
                            self.terminate_task_by_signal(tid, SIGSEGV);
                        } else {
                            let _ = self.sched.preempt_current();
                        }
                    }
                }
                StepOutcome::ExitGroup(code) => {
                    self.handle_task_exit(tid, code, true);
                }
                StepOutcome::Yield => {
                    if self.sched.current_id() == Some(tid) {
                        if task.state == TaskState::Blocked {
                            let _ = self.sched.block_current();
                        } else {
                            let _ = self.sched.yield_current();
                        }
                    }
                }
                StepOutcome::EventsHandled { disposition, .. } => {
                    if disposition == EventDisposition::Preempt {
                        if self.check_rseq_abort(tid).is_err() {
                            self.terminate_task_by_signal(tid, SIGSEGV);
                        } else {
                            let _ = self.sched.preempt_current();
                        }
                    }
                }
                StepOutcome::PageFaultFatal { errno, .. } => {
                    let sig = if errno == Errno::EIO || errno == Errno::ENOENT {
                        SIGBUS
                    } else {
                        SIGSEGV
                    };
                    self.terminate_task_by_signal(tid, sig);
                }
                StepOutcome::Exception { .. } => {
                    self.terminate_task_by_signal(tid, SIGSEGV);
                }
                StepOutcome::Stopped(state) => match state {
                    TaskState::Exited(code) => self.handle_task_exit(tid, code, false),
                    TaskState::Faulted { .. } => self.terminate_task_by_signal(tid, SIGSEGV),
                    TaskState::Blocked => {
                        if self.sched.current_id() == Some(tid) {
                            let _ = self.sched.block_current();
                        }
                    }
                    TaskState::Runnable => {}
                },
            }
        }

        let code = self.init_exit_code.unwrap_or(0);
        self.publish_init_exit_once(code);
        Ok(code)
    }

    fn resume_pending_syscall(
        &mut self,
        task: &mut Task,
        pending: PendingSyscall,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let asid = task.asid();
        let (as_id, fd_id, blocked_mask) = {
            let rec = self.procs.process(tid).ok_or(Errno::ESRCH)?;
            (rec.addr_space, rec.fd_table, rec.sigmask)
        };
        // Only unmasked deliverable signals may interrupt a still-blocked syscall.
        let has_signal = (self.signals.pending_mask(tid, task.tgid).bits() & !blocked_mask) != 0;
        match pending {
            PendingSyscall::Interrupted { .. } => Err(Errno::EINTR),
            PendingSyscall::Retry if has_signal => Err(Errno::EINTR),
            PendingSyscall::Retry => {
                let rt = self.task_runtime.get_mut(&tid).ok_or(Errno::ESRCH)?;
                let nr = rt.blocked_syscall.take().ok_or(Errno::EINTR)?;
                rewind_to_syscall(&mut task.regs, nr);
                Ok(Some(nr))
            }
            PendingSyscall::TerminalIo(io) => {
                let mut latch = EventLatchingFrame {
                    inner: &mut self.frame,
                    deferred_events: &mut self.deferred_events,
                };
                let kernel = TerminalKernel {
                    procs: &mut self.procs,
                    frame_alloc: &mut self.frame_alloc,
                    file_cache: &mut self.file_cache,
                    fs: &mut self.fs,
                    ptys: &mut self.events.ptys,
                    sched: &mut self.sched,
                    pending_syscall: &mut self.pending_syscall,
                };
                kernel.run_io(&mut latch, task, io, has_signal)
            }
            PendingSyscall::UnixIo(io) => self.resume_unix_io(task, *io, has_signal),
            PendingSyscall::EpollWait(wait) => {
                self.resume_pending_epoll(task, as_id, wait, has_signal)
            }
            PendingSyscall::Poll(wait) => self.resume_pending_poll(task, as_id, wait, has_signal),
            PendingSyscall::Select(wait) => {
                self.resume_pending_select(task, as_id, wait, has_signal)
            }
            PendingSyscall::PipeRead { fd, buf_va, len } => {
                // Fault destination pages BEFORE consuming any bytes from the pipe.
                ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    buf_va,
                    len,
                )?;
                let mut kbuf = vec![0u8; len];
                let res = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.pipes.read_fd_for_task_with_hook(
                        fds,
                        fd,
                        &mut kbuf,
                        &mut self.sched,
                        &mut self.epolls,
                    )?
                };
                let _ = self.epolls.flush_wakeups(&mut self.sched);
                match res.0 {
                    IoResult::Completed(got) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        copy_to_user_chunked(
                            &mut latch,
                            asid,
                            buf_va,
                            &kbuf[..got],
                            |_, _| Ok(()),
                        )?;
                        Ok(Some(got as u64))
                    }
                    IoResult::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::PipeRead { fd, buf_va, len });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::PipeWrite { fd, buf_va, len } => {
                let mut kbuf = vec![0u8; len];
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    copy_from_user_chunked(&mut latch, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                }
                let res = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.pipes
                        .write_fd_for_task_with_hook(
                            fds,
                            fd,
                            &kbuf,
                            &mut self.sched,
                            &mut self.epolls,
                        )
                        .map_err(|e| e.errno)?
                };
                let _ = self.epolls.flush_wakeups(&mut self.sched);
                match res.0 {
                    IoResult::Completed(written) => Ok(Some(written as u64)),
                    IoResult::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::PipeWrite { fd, buf_va, len });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::EventFdRead { fd, buf_va } => {
                // Fault destination pages BEFORE consuming the eventfd counter.
                ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    buf_va,
                    8,
                )?;
                let mut kbuf = [0u8; 8];
                let res = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.events.eventfds.read_fd_for_task_with_hook(
                        fds,
                        fd,
                        &mut kbuf,
                        &mut self.sched,
                        &mut self.epolls,
                    )?
                };
                let _ = self.epolls.flush_wakeups(&mut self.sched);
                match res.0 {
                    IoResult::Completed(got) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        copy_to_user_chunked(
                            &mut latch,
                            asid,
                            buf_va,
                            &kbuf[..got],
                            |_, _| Ok(()),
                        )?;
                        Ok(Some(got as u64))
                    }
                    IoResult::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::EventFdRead { fd, buf_va });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::TimerFdRead { fd, buf_va } => {
                ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    buf_va,
                    8,
                )?;
                let now_ns = self.frame.monotonic_ns();
                let mut kbuf = [0u8; 8];
                let res = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.events.timerfds.read_fd_for_task_with_hook(
                        fds,
                        fd,
                        &mut kbuf,
                        now_ns,
                        &mut self.sched,
                        &mut self.epolls,
                    )?
                };
                let _ = self.epolls.flush_wakeups(&mut self.sched);
                self.sync_extra_timer_deadline();
                match res.0 {
                    IoResult::Completed(got) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        copy_to_user_chunked(
                            &mut latch,
                            asid,
                            buf_va,
                            &kbuf[..got],
                            |_, _| Ok(()),
                        )?;
                        Ok(Some(got as u64))
                    }
                    IoResult::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::TimerFdRead { fd, buf_va });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::InotifyRead { fd, buf_va, len } => {
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let OfdKind::Inotify(id) = fds.get(fd)?.kind else {
                    return Err(Errno::EBADF);
                };
                let inotify = &mut self.events.inotify;
                inotify.wait_queue_mut(id)?.remove_waiter(tid);
                let len = match inotify.readable_len(id, len) {
                    Err(Errno::EAGAIN) if has_signal => return Err(Errno::EINTR),
                    Err(Errno::EAGAIN) => {
                        let queue = inotify.wait_queue_mut(id)?;
                        queue.wait_current(&mut self.sched, PollEvents::IN)?;
                        self.pending_syscall
                            .insert(tid, PendingSyscall::InotifyRead { fd, buf_va, len });
                        task.state = TaskState::Blocked;
                        return Ok(None);
                    }
                    other => other?,
                };
                ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    buf_va,
                    len,
                )?;
                let events = self.events.inotify.read(id, len)?;
                let mut latch = EventLatchingFrame {
                    inner: &mut self.frame,
                    deferred_events: &mut self.deferred_events,
                };
                copy_to_user_chunked(&mut latch, asid, buf_va, &events, |_, _| Ok(()))?;
                Ok(Some(len as u64))
            }
            PendingSyscall::TimerFdReadV { fd, iov_slices } => {
                for &(va, len) in &iov_slices {
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        va,
                        len,
                    )?;
                }
                let now_ns = self.frame.monotonic_ns();
                let mut kbuf = [0u8; 8];
                let res = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.events.timerfds.read_fd_for_task_with_hook(
                        fds,
                        fd,
                        &mut kbuf,
                        now_ns,
                        &mut self.sched,
                        &mut self.epolls,
                    )?
                };
                let _ = self.epolls.flush_wakeups(&mut self.sched);
                self.sync_extra_timer_deadline();
                match res.0 {
                    IoResult::Completed(got) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        let mut pos = 0usize;
                        for &(va, len) in &iov_slices {
                            if pos >= got {
                                break;
                            }
                            let n = len.min(got - pos);
                            copy_to_user_chunked(
                                &mut latch,
                                asid,
                                va,
                                &kbuf[pos..pos + n],
                                |_, _| Ok(()),
                            )?;
                            pos += n;
                        }
                        Ok(Some(got as u64))
                    }
                    IoResult::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::TimerFdReadV { fd, iov_slices });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::VforkWait { child_tid } => {
                let sigkill_pending = (self.signals.pending_mask(tid, task.tgid).bits()
                    & (1u64 << (crate::process::SIGKILL - 1)))
                    != 0;
                if sigkill_pending {
                    if let Some(rt) = self.task_runtime.get_mut(&child_tid) {
                        if rt.vfork_parent == Some(tid) {
                            rt.vfork_parent = None;
                        }
                    }
                    return Err(Errno::EINTR);
                }
                let still_waiting = self
                    .task_runtime
                    .get(&child_tid)
                    .is_some_and(|rt| rt.vfork_parent == Some(tid));
                if still_waiting {
                    self.pending_syscall
                        .insert(tid, PendingSyscall::VforkWait { child_tid });
                    task.state = TaskState::Blocked;
                    Ok(None)
                } else {
                    Ok(Some(u64::from(child_tid.get())))
                }
            }
            PendingSyscall::FileLock {
                fd,
                ofd_lock_id,
                handle,
                owner,
                exclusive,
                start,
                end,
                is_flock,
            } => {
                let fd_still_valid = match owner {
                    LockOwner::Ofd(id) => self.file_locks.is_ofd_live(id),
                    LockOwner::Pid(_) => self.procs.fd_table(fd_id).is_some_and(|(fds, _)| {
                        fds.get(fd).is_ok_and(|o| {
                            o.kind == OfdKind::File(handle)
                                && ofd_lock_id != 0
                                && o.lock_id == ofd_lock_id
                        })
                    }),
                };
                if !fd_still_valid {
                    self.file_locks.remove_waiter(tid);
                    return Err(Errno::EBADF);
                }
                let res: Result<Vec<TaskId>, (Vec<TaskId>, bool)> = if is_flock {
                    match self.file_locks.try_set_flock(handle, owner, exclusive) {
                        Ok(w) => Ok(w),
                        Err(FlockError::Conflict(_, w)) => Err((w, false)),
                        Err(FlockError::NoLocks(w)) => Err((w, true)),
                    }
                } else {
                    let req = FileLockEntry {
                        owner,
                        exclusive,
                        start,
                        end,
                        is_flock: false,
                    };
                    match self.file_locks.try_set_lock(handle, req) {
                        Ok(w) => Ok(w),
                        Err(SetLockError::Conflict(_)) => Err((Vec::new(), false)),
                        Err(SetLockError::NoLocks) => Err((Vec::new(), true)),
                    }
                };
                match res {
                    Ok(woken) => {
                        for wtid in woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        Ok(Some(0))
                    }
                    Err((dropped_woken, is_nolock)) => {
                        for wtid in dropped_woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        if is_nolock {
                            self.file_locks.remove_waiter(tid);
                            return Err(Errno::ENOLCK);
                        }
                        if has_signal {
                            self.file_locks.remove_waiter(tid);
                            return Err(Errno::EINTR);
                        }
                        if is_flock {
                            self.file_locks.add_waiter(tid, handle)?;
                        } else {
                            let req = FileLockEntry {
                                owner,
                                exclusive,
                                start,
                                end,
                                is_flock: false,
                            };
                            if self.file_locks.would_deadlock(handle, &req) {
                                self.file_locks.remove_waiter(tid);
                                return Err(Errno::EDEADLK);
                            }
                            self.file_locks.add_waiter_for_lock(tid, handle, req)?;
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::FileLock {
                                fd,
                                ofd_lock_id,
                                handle,
                                owner,
                                exclusive,
                                start,
                                end,
                                is_flock,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::Wait4 {
                pid,
                wstatus_ptr,
                options,
                rusage_ptr,
            } => {
                let outcome = self.procs.sys_wait4(
                    self.frame.user_space_mut(),
                    &mut self.frame_alloc,
                    &mut self.sched,
                    tid,
                    pid,
                    wstatus_ptr,
                    options,
                    rusage_ptr,
                )?;
                match outcome {
                    SyscallOutcome::Return(ret) => {
                        if let Some(child_tid) = TaskId::new(ret as u32) {
                            let tgid = self.procs.process(tid).map_or(tid, |r| r.task.tgid);
                            count_reaped_child(&self.procs, &mut self.tg_rusage, tgid, child_tid);
                        }
                        Ok(Some(ret))
                    }
                    SyscallOutcome::Yield(_) => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::Wait4 {
                                pid,
                                wstatus_ptr,
                                options,
                                rusage_ptr,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                    SyscallOutcome::Exit(c) | SyscallOutcome::ExitGroup(c) => {
                        task.state = TaskState::Exited(c);
                        Ok(Some(c as u64))
                    }
                }
            }
            PendingSyscall::SocketAccept {
                fd,
                addr_va,
                addrlen_va,
                flags,
            } => {
                // P2-3: Fault sockaddr/addrlen output pages BEFORE dequeuing a connection.
                if addr_va != 0 {
                    if addrlen_va == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut len_bytes = [0u8; 4];
                    {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        copy_from_user_chunked(
                            &mut latch,
                            asid,
                            addrlen_va,
                            &mut len_bytes,
                            |_, _| Ok(()),
                        )?;
                    }
                    let user_cap = i32::from_le_bytes(len_bytes);
                    if user_cap < 0 {
                        return Err(Errno::EINVAL);
                    }
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        addrlen_va,
                        4,
                    )?;
                    let copy_len = (user_cap as usize).min(SOCKADDR_IN_SIZE);
                    if copy_len > 0 {
                        ensure_user_writable_any(
                            &mut self.frame,
                            &mut self.procs,
                            &mut self.frame_alloc,
                            &mut self.file_cache,
                            &mut self.fs,
                            as_id,
                            asid,
                            addr_va,
                            copy_len,
                        )?;
                    }
                }
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_accept4_for_task(fds, fd, flags, Some(&mut self.sched))?
                };
                match res {
                    SocketOpOutcome::Ready((new_fd, peer)) => {
                        if addr_va != 0 {
                            let mut latch = EventLatchingFrame {
                                inner: &mut self.frame,
                                deferred_events: &mut self.deferred_events,
                            };
                            if let Err(e) =
                                write_sockaddr_to_user(&mut latch, asid, addr_va, addrlen_va, peer)
                            {
                                if let (Some(sockets), Some((fds, _))) =
                                    (self.sockets.as_mut(), self.procs.fd_table_mut(fd_id))
                                {
                                    let _ = sockets.close_fd_with_hook(
                                        fds,
                                        new_fd,
                                        Some(&mut self.sched),
                                        &mut self.epolls,
                                    );
                                    let _ = self.epolls.flush_wakeups(&mut self.sched);
                                }
                                return Err(e);
                            }
                        }
                        Ok(Some(new_fd as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketAccept {
                                fd,
                                addr_va,
                                addrlen_va,
                                flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketConnect { fd } => {
                // P1-2: Poll before probing/parking so wakeups are never overwritten by Blocked.
                let _ = self.poll_network();
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.poll_connect_completion(fds, fd, Some(&mut self.sched))?
                };
                match res {
                    SocketOpOutcome::Ready(()) => Ok(Some(0)),
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::SocketConnect { fd });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketSend {
                fd,
                buf_va,
                len,
                msg_flags,
                dest,
            } => {
                let mut kbuf = vec![0u8; len];
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    copy_from_user_chunked(&mut latch, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                }
                // P1-2: Poll before attempting/parking; never poll AFTER parking.
                let _ = self.poll_network();
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_sendto_for_task(
                        fds,
                        fd,
                        &kbuf,
                        msg_flags,
                        dest,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(n) => {
                        let _ = self.poll_network();
                        Ok(Some(n as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketSend {
                                fd,
                                buf_va,
                                len,
                                msg_flags,
                                dest,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketRecv {
                fd,
                buf_va,
                len,
                msg_flags,
                src_va,
                srclen_va,
            } => {
                // P2-3: Fault data buffer AND sockaddr/addrlen outputs BEFORE consuming datagram.
                if len > 0 {
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        buf_va,
                        len,
                    )?;
                }
                if src_va != 0 {
                    if srclen_va == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut len_bytes = [0u8; 4];
                    {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        copy_from_user_chunked(
                            &mut latch,
                            asid,
                            srclen_va,
                            &mut len_bytes,
                            |_, _| Ok(()),
                        )?;
                    }
                    let user_cap = i32::from_le_bytes(len_bytes);
                    if user_cap < 0 {
                        return Err(Errno::EINVAL);
                    }
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        srclen_va,
                        4,
                    )?;
                    let copy_len = (user_cap as usize).min(SOCKADDR_IN_SIZE);
                    if copy_len > 0 {
                        ensure_user_writable_any(
                            &mut self.frame,
                            &mut self.procs,
                            &mut self.frame_alloc,
                            &mut self.file_cache,
                            &mut self.fs,
                            as_id,
                            asid,
                            src_va,
                            copy_len,
                        )?;
                    }
                }
                let mut kbuf = vec![0u8; len];
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_recvfrom_for_task(
                        fds,
                        fd,
                        &mut kbuf,
                        msg_flags,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready((got, peer)) => {
                        let copy_len = got.min(len);
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        if copy_len > 0 {
                            copy_to_user_chunked(
                                &mut latch,
                                asid,
                                buf_va,
                                &kbuf[..copy_len],
                                |_, _| Ok(()),
                            )?;
                        }
                        if let (true, Some(p)) = (src_va != 0, peer) {
                            write_sockaddr_to_user(&mut latch, asid, src_va, srclen_va, p)?;
                        }
                        Ok(Some(got as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketRecv {
                                fd,
                                buf_va,
                                len,
                                msg_flags,
                                src_va,
                                srclen_va,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketSendMsg {
                fd,
                msg_va,
                msg_flags,
            } => {
                let mut raw_msg = [0u8; MSGHDR_SIZE];
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    copy_from_user_chunked(&mut latch, asid, msg_va, &mut raw_msg, |_, _| Ok(()))?;
                }
                let hdr = MsgHdr::from_le_bytes(raw_msg);
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    validate_msg_control(&mut latch, asid, hdr.msg_control, hdr.msg_controllen)?;
                }
                let dest = if hdr.msg_name != 0 {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    Some(read_sockaddr_from_user(
                        &mut latch,
                        asid,
                        hdr.msg_name,
                        hdr.msg_namelen,
                    )?)
                } else {
                    None
                };
                let iovs = {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    read_msg_iovecs(&mut latch, asid, hdr.msg_iov, hdr.msg_iovlen)?
                };
                let mut payload = Vec::new();
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    for iov in &iovs {
                        let avail = MAX_SOCKET_IO_BYTES.saturating_sub(payload.len());
                        if avail == 0 {
                            break;
                        }
                        let l = usize::try_from(iov.iov_len)
                            .map_err(|_| Errno::EINVAL)?
                            .min(avail);
                        if l == 0 {
                            continue;
                        }
                        let start = payload.len();
                        payload.resize(start + l, 0);
                        copy_from_user_chunked(
                            &mut latch,
                            asid,
                            iov.iov_base,
                            &mut payload[start..],
                            |_, _| Ok(()),
                        )?;
                    }
                }
                // P1-2: Poll before attempting/parking; never poll AFTER parking.
                let _ = self.poll_network();
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_sendto_for_task(
                        fds,
                        fd,
                        &payload,
                        msg_flags,
                        dest,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(n) => {
                        let _ = self.poll_network();
                        Ok(Some(n as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketSendMsg {
                                fd,
                                msg_va,
                                msg_flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketRecvMsg {
                fd,
                msg_va,
                msg_flags,
            } => {
                // P2-3: Fault msghdr, msg_name, and capped iovec pages BEFORE consuming datagram.
                ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    msg_va,
                    MSGHDR_SIZE,
                )?;
                let mut raw_msg = [0u8; MSGHDR_SIZE];
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    copy_from_user_chunked(&mut latch, asid, msg_va, &mut raw_msg, |_, _| Ok(()))?;
                }
                let mut hdr = MsgHdr::from_le_bytes(raw_msg);
                if hdr.msg_name != 0 {
                    let name_cap = (hdr.msg_namelen as usize).min(SOCKADDR_IN_SIZE);
                    if name_cap > 0 {
                        ensure_user_writable_any(
                            &mut self.frame,
                            &mut self.procs,
                            &mut self.frame_alloc,
                            &mut self.file_cache,
                            &mut self.fs,
                            as_id,
                            asid,
                            hdr.msg_name,
                            name_cap,
                        )?;
                    }
                }
                let iovs = {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    read_msg_iovecs(&mut latch, asid, hdr.msg_iov, hdr.msg_iovlen)?
                };
                // P2-9: Cap faulted/validated iovec bytes at MAX_SOCKET_IO_BYTES.
                let mut total_cap = 0usize;
                for iov in &iovs {
                    let avail = MAX_SOCKET_IO_BYTES.saturating_sub(total_cap);
                    if avail == 0 {
                        break;
                    }
                    let l = usize::try_from(iov.iov_len)
                        .map_err(|_| Errno::EINVAL)?
                        .min(avail);
                    if l > 0 {
                        ensure_user_writable_any(
                            &mut self.frame,
                            &mut self.procs,
                            &mut self.frame_alloc,
                            &mut self.file_cache,
                            &mut self.fs,
                            as_id,
                            asid,
                            iov.iov_base,
                            l,
                        )?;
                        total_cap = total_cap.saturating_add(l);
                    }
                }
                let mut kbuf = vec![0u8; total_cap];
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_recvfrom_detailed_for_task(
                        fds,
                        fd,
                        &mut kbuf,
                        msg_flags,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(r) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        let mut rem = &kbuf[..r.copy_len];
                        for iov in &iovs {
                            if rem.is_empty() {
                                break;
                            }
                            let l = usize::try_from(iov.iov_len)
                                .map_err(|_| Errno::EINVAL)?
                                .min(rem.len());
                            if l > 0 {
                                copy_to_user_chunked(
                                    &mut latch,
                                    asid,
                                    iov.iov_base,
                                    &rem[..l],
                                    |_, _| Ok(()),
                                )?;
                                rem = &rem[l..];
                            }
                        }
                        if let (true, Some(p)) = (hdr.msg_name != 0, r.peer) {
                            let encoded = SockAddrIn::from_v4(p).to_bytes();
                            let cap = (hdr.msg_namelen as usize).min(SOCKADDR_IN_SIZE);
                            if cap > 0 {
                                copy_to_user_chunked(
                                    &mut latch,
                                    asid,
                                    hdr.msg_name,
                                    &encoded[..cap],
                                    |_, _| Ok(()),
                                )?;
                            }
                            hdr.msg_namelen = SOCKADDR_IN_SIZE as u32;
                        }
                        hdr.msg_controllen = 0;
                        hdr.msg_flags = if r.truncated { MSG_TRUNC as i32 } else { 0 };
                        copy_to_user_chunked(
                            &mut latch,
                            asid,
                            msg_va,
                            &hdr.to_le_bytes(),
                            |_, _| Ok(()),
                        )?;
                        Ok(Some(r.ret_len as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketRecvMsg {
                                fd,
                                msg_va,
                                msg_flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketReadV { fd, iov_va, iovcnt } => {
                let iovs = {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    read_msg_iovecs(&mut latch, asid, iov_va, iovcnt.max(0) as u64)?
                };
                let mut total_cap = 0usize;
                for iov in &iovs {
                    let avail = MAX_SOCKET_IO_BYTES.saturating_sub(total_cap);
                    if avail == 0 {
                        break;
                    }
                    let l = usize::try_from(iov.iov_len)
                        .map_err(|_| Errno::EINVAL)?
                        .min(avail);
                    if l > 0 {
                        ensure_user_writable_any(
                            &mut self.frame,
                            &mut self.procs,
                            &mut self.frame_alloc,
                            &mut self.file_cache,
                            &mut self.fs,
                            as_id,
                            asid,
                            iov.iov_base,
                            l,
                        )?;
                        total_cap = total_cap.saturating_add(l);
                    }
                }
                if total_cap == 0 {
                    return Ok(Some(0));
                }
                let mut kbuf = vec![0u8; total_cap];
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_recvfrom_detailed_for_task(
                        fds,
                        fd,
                        &mut kbuf,
                        0,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(r) => {
                        let mut latch = EventLatchingFrame {
                            inner: &mut self.frame,
                            deferred_events: &mut self.deferred_events,
                        };
                        let mut rem = &kbuf[..r.copy_len];
                        for iov in &iovs {
                            if rem.is_empty() {
                                break;
                            }
                            let l = usize::try_from(iov.iov_len)
                                .map_err(|_| Errno::EINVAL)?
                                .min(rem.len());
                            if l > 0 {
                                copy_to_user_chunked(
                                    &mut latch,
                                    asid,
                                    iov.iov_base,
                                    &rem[..l],
                                    |_, _| Ok(()),
                                )?;
                                rem = &rem[l..];
                            }
                        }
                        Ok(Some(r.copy_len as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::SocketReadV { fd, iov_va, iovcnt });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SocketWriteV { fd, iov_va, iovcnt } => {
                let iovs = {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    read_msg_iovecs(&mut latch, asid, iov_va, iovcnt.max(0) as u64)?
                };
                let mut payload = Vec::new();
                {
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    for iov in &iovs {
                        let avail = MAX_SOCKET_IO_BYTES.saturating_sub(payload.len());
                        if avail == 0 {
                            break;
                        }
                        let l = usize::try_from(iov.iov_len)
                            .map_err(|_| Errno::EINVAL)?
                            .min(avail);
                        if l == 0 {
                            continue;
                        }
                        let start = payload.len();
                        payload.resize(start + l, 0);
                        copy_from_user_chunked(
                            &mut latch,
                            asid,
                            iov.iov_base,
                            &mut payload[start..],
                            |_, _| Ok(()),
                        )?;
                    }
                }
                if payload.is_empty() {
                    return Ok(Some(0));
                }
                // P1-2: Poll before attempting/parking; never poll AFTER parking.
                let _ = self.poll_network();
                let res = {
                    let sockets = self.sockets.as_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_sendto_for_task(
                        fds,
                        fd,
                        &payload,
                        0,
                        None,
                        Some(&mut self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(n) => {
                        let _ = self.poll_network();
                        Ok(Some(n as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        if has_signal {
                            return Err(Errno::EINTR);
                        }
                        self.pending_syscall
                            .insert(tid, PendingSyscall::SocketWriteV { fd, iov_va, iovcnt });
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::Sleep {
                deadline_mono_ns,
                rem_va,
            } => {
                let now = self.frame.monotonic_ns();
                if now >= deadline_mono_ns {
                    self.sched.cancel_sleep(tid);
                    return Ok(Some(0));
                }
                if has_signal {
                    self.sched.cancel_sleep(tid);
                    if rem_va != 0 {
                        let rem = TimeSpec::from_ns(deadline_mono_ns.saturating_sub(now));
                        let mut raw = [0u8; 16];
                        raw[0..8].copy_from_slice(&rem.tv_sec.to_le_bytes());
                        raw[8..16].copy_from_slice(&rem.tv_nsec.to_le_bytes());
                        if let Some((_, vmas, _)) = self.procs.addr_space_mut(as_id) {
                            let _ = ensure_user_writable_with_cow(
                                self.frame.user_space_mut(),
                                &mut self.frame_alloc,
                                vmas,
                                asid,
                                rem_va,
                                16,
                            );
                        }
                        let _ = self.frame.user_space_mut().copy_to_user(asid, rem_va, &raw);
                    }
                    return Err(Errno::EINTR);
                }
                let rem = TimeSpec::from_ns(deadline_mono_ns.saturating_sub(now));
                match self.sched.nanosleep(&mut self.frame, tid, rem)? {
                    SleepOutcome::Immediate => Ok(Some(0)),
                    SleepOutcome::Sleeping { .. } => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::Sleep {
                                deadline_mono_ns,
                                rem_va,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
            PendingSyscall::SigSuspend { saved_sigmask } => {
                discard_ignored_signals(&mut self.procs, &mut self.signals, tid);
                if has_signal_to_take(&self.procs, &self.signals, tid) {
                    // The mask comes back once the handler has run.
                    if let Some(rt) = self.task_runtime.get_mut(&tid) {
                        rt.pending_sigmask_restore = saved_sigmask;
                    }
                    return Err(Errno::EINTR);
                }
                self.pending_syscall
                    .insert(tid, PendingSyscall::SigSuspend { saved_sigmask });
                task.state = TaskState::Blocked;
                Ok(None)
            }
            PendingSyscall::SigTimedWait {
                set,
                info_va,
                deadline_ns,
            } => {
                self.signals.set_waited(tid, SigSet::EMPTY);
                self.sched.cancel_sleep(tid);
                if let Some(taken) =
                    take_waited_signal(&mut self.procs, &mut self.signals, tid, set)
                {
                    write_siginfo(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        info_va,
                        taken.info,
                    )?;
                    return Ok(Some(u64::from(taken.sig)));
                }
                let left = deadline_ns.map(|at| at.saturating_sub(self.frame.monotonic_ns()));
                if left == Some(0) {
                    return Err(Errno::EAGAIN);
                }
                if has_signal {
                    return Err(Errno::EINTR);
                }
                self.signals.set_waited(tid, set);
                if let Some(left) = left {
                    self.sched.sleep_timeout(
                        &mut self.frame,
                        tid,
                        TimeSpec::from_ns(left),
                        Errno::EAGAIN,
                    )?;
                }
                self.pending_syscall.insert(
                    tid,
                    PendingSyscall::SigTimedWait {
                        set,
                        info_va,
                        deadline_ns,
                    },
                );
                task.state = TaskState::Blocked;
                Ok(None)
            }
        }
    }

    fn resume_pending_epoll(
        &mut self,
        task: &mut Task,
        as_id: AddrSpaceId,
        wait: PendingEpollWait,
        has_signal: bool,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let asid = task.asid();
        let fd_id = self.procs.process(tid).ok_or(Errno::ESRCH)?.fd_table;
        let now_ns = self.frame.monotonic_ns();
        let timed_out = wait.deadline_ns.is_some_and(|d| now_ns >= d);
        let cap = (wait.maxevents as usize).min(crate::epoll::MAX_EPOLL_EVENTS as usize);
        let mut ev_buf = vec![EpollEvent::new(0, 0); cap];
        let outcome = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            let mut src = CombinedEpollSource {
                pipes: &mut self.pipes,
                events: &mut self.events,
                sockets: self.sockets.as_mut(),
            };
            self.epolls.epoll_pwait(
                &mut self.frame,
                fds,
                &mut self.sched,
                wait.epfd,
                &mut ev_buf,
                wait.maxevents,
                0,
                wait.sigmask,
                &mut src,
            )?
        };
        match outcome {
            EpollWaitOutcome::Ready(n) if n > 0 || timed_out => {
                if n > 0 {
                    let mut raw = Vec::with_capacity(n * EPOLL_EVENT_SIZE);
                    for ev in &ev_buf[..n] {
                        raw.extend_from_slice(&ev.to_le_bytes());
                    }
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        wait.events_va,
                        raw.len(),
                    )?;
                    let mut latch = EventLatchingFrame {
                        inner: &mut self.frame,
                        deferred_events: &mut self.deferred_events,
                    };
                    copy_to_user_chunked(&mut latch, asid, wait.events_va, &raw, |_, _| Ok(()))?;
                }
                Ok(Some(n as u64))
            }
            EpollWaitOutcome::Ready(_)
            | EpollWaitOutcome::Blocked
            | EpollWaitOutcome::BlockedUntil { .. } => {
                if has_signal {
                    return Err(Errno::EINTR);
                }
                let remaining_ms = match wait.deadline_ns {
                    None => -1,
                    Some(d) => {
                        let rem_ns = d.saturating_sub(now_ns);
                        let ms = rem_ns.div_ceil(1_000_000);
                        ms.clamp(1, i32::MAX as u64) as i32
                    }
                };
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let mut src = CombinedEpollSource {
                    pipes: &mut self.pipes,
                    events: &mut self.events,
                    sockets: self.sockets.as_mut(),
                };
                let reblock = self.epolls.epoll_pwait(
                    &mut self.frame,
                    fds,
                    &mut self.sched,
                    wait.epfd,
                    &mut ev_buf,
                    wait.maxevents,
                    remaining_ms,
                    wait.sigmask,
                    &mut src,
                )?;
                match reblock {
                    EpollWaitOutcome::Ready(n) => {
                        if n > 0 {
                            let mut raw = Vec::with_capacity(n * EPOLL_EVENT_SIZE);
                            for ev in &ev_buf[..n] {
                                raw.extend_from_slice(&ev.to_le_bytes());
                            }
                            ensure_user_writable_any(
                                &mut self.frame,
                                &mut self.procs,
                                &mut self.frame_alloc,
                                &mut self.file_cache,
                                &mut self.fs,
                                as_id,
                                asid,
                                wait.events_va,
                                raw.len(),
                            )?;
                            let mut latch = EventLatchingFrame {
                                inner: &mut self.frame,
                                deferred_events: &mut self.deferred_events,
                            };
                            copy_to_user_chunked(
                                &mut latch,
                                asid,
                                wait.events_va,
                                &raw,
                                |_, _| Ok(()),
                            )?;
                        }
                        Ok(Some(n as u64))
                    }
                    EpollWaitOutcome::Blocked => {
                        self.pending_syscall
                            .insert(tid, PendingSyscall::EpollWait(wait));
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                    EpollWaitOutcome::BlockedUntil { deadline_ns } => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::EpollWait(PendingEpollWait {
                                deadline_ns: Some(deadline_ns),
                                ..wait
                            }),
                        );
                        task.state = TaskState::Blocked;
                        Ok(None)
                    }
                }
            }
        }
    }

    fn publish_init_exit_once(&mut self, status: i32) {
        let masked = mask_exit_status(status);
        if self.init_exit_code.is_none() {
            self.init_exit_code = Some(masked);
        }
        if !self.init_exit_published {
            let _ = self
                .console
                .publish_exit_status_to_frame(&mut self.frame, masked);
            self.init_exit_published = true;
        }
    }

    fn handle_task_exit(&mut self, tid: TaskId, code: i32, is_group: bool) {
        let masked = mask_exit_status(code);
        let (is_init, parent_tgid, group_tgid) = match self.procs.process(tid) {
            Some(r) => (r.task.tgid == init_pid(), Some(r.ppid), r.task.tgid),
            None => (false, None, tid),
        };

        if is_init
            && (is_group
                || self
                    .procs
                    .thread_group(init_pid())
                    .is_none_or(|g| g.threads.len() <= 1))
        {
            self.publish_init_exit_once(masked);
        }

        // Perform bounded robust-futex wake while the exiting task's address space is still live.
        walk_robust_lists_for_exit(
            &mut self.procs,
            &mut self.futexes,
            &mut self.frame,
            &mut self.frame_alloc,
            &mut self.sched,
            tid,
            is_group,
        );

        let ctid_keys = snapshot_clear_child_tid_keys(&self.procs, tid, is_group);
        let mut hook = KernelOfdHook {
            pseudo_fs: &mut self.pseudo_fs,
            pipes: &mut self.pipes,
            events: &mut self.events,
            epolls: &mut self.epolls,
            sockets: self.sockets.as_mut(),
            sched: &mut self.sched,
            file_locks: &mut self.file_locks,
        };
        let exit_outcome = if is_group {
            self.procs.exit_group_with_hooks(
                self.frame.user_space_mut(),
                &mut self.frame_alloc,
                tid,
                masked,
                &mut hook,
            )
        } else {
            self.procs.exit_with_hooks(
                self.frame.user_space_mut(),
                &mut self.frame_alloc,
                tid,
                masked,
                &mut hook,
            )
        };
        if let Ok(outcome) = exit_outcome {
            self.handle_exit_outcome(outcome, parent_tgid, group_tgid, &ctid_keys);
        } else {
            let _ = self.sched.remove_task(tid);
            self.pending_syscall.remove(&tid);
        }
    }

    /// Sends a signal from the kernel itself to all processes of a group.
    fn signal_process_group(&mut self, pgid: TaskId, sig: u32) {
        let sent = send_signal_process_group(&mut self.procs, &mut self.signals, pgid, sig);
        self.wake_signaled(sent);
    }

    fn wake_signaled(&mut self, sent: SignalSendOutcome) {
        wake_signaled_tasks(
            &mut self.procs,
            &self.signals,
            &mut self.futexes,
            &mut self.sched,
            &self.pending_syscall,
            sent,
        );
    }

    /// Sends `SIGPIPE` to `task`, whose call `nr` has failed with `EPIPE`, if it wrote to a pipe
    /// or to a stream socket and did not ask for no signal.
    fn signal_broken_pipe(&mut self, task: &Task, nr: u64) {
        let flags = match nr {
            SYS_WRITE | SYS_WRITEV => 0,
            SYS_SENDTO | SYS_SENDMMSG => task.regs.r10 as u32,
            SYS_SENDMSG => task.regs.rdx as u32,
            _ => return,
        };
        let Some(rec) = self.procs.process(task.tid) else {
            return;
        };
        let info = SigInfo::for_kill(SIGPIPE, task.tgid, rec.creds.uid);
        let Some((fds, _)) = self.procs.fd_table(rec.fd_table) else {
            return;
        };
        let fd = task.regs.rdi as i32;
        let is_stream = match fds.get(fd).map(|ofd| ofd.kind) {
            Ok(OfdKind::Pipe(_)) => true,
            Ok(OfdKind::Socket(_)) => self
                .sockets
                .as_ref()
                .is_some_and(|sockets| sockets.sock_type_for_fd(fds, fd) == Ok(SOCK_STREAM)),
            Ok(OfdKind::Unix(id)) => self.events.unix.is_stream(id),
            _ => false,
        };
        if !is_stream || flags & MSG_NOSIGNAL != 0 {
            return;
        }
        let (procs, signals) = (&mut self.procs, &mut self.signals);
        if let Ok(sent) = send_signal_task(procs, signals, task.tid, SIGPIPE, info) {
            self.wake_signaled(sent);
        }
    }

    /// Sends the signals and wakes the tasks that the last calls on terminals have caused.
    fn settle_terminals(&mut self) {
        if self.events.ptys.is_empty() {
            return;
        }
        for effect in self.events.ptys.take_effects() {
            match effect {
                PtyEffect::Signal { group, sig } => self.signal_process_group(group, sig),
                PtyEffect::HangUp {
                    index,
                    session,
                    foreground,
                } => {
                    self.pseudo_fs.remove_terminal(index);
                    if let Some(sid) = session {
                        self.hang_up_session(sid, index, foreground);
                    }
                }
            }
        }
        self.events.ptys.wake(&mut self.sched, &mut self.epolls);
        let _ = self.epolls.flush_wakeups(&mut self.sched);
    }

    /// Takes the controlling terminal `index`, which is gone, away from the session `sid`, and
    /// tells the leader of that.
    fn hang_up_session(&mut self, sid: TaskId, index: u32, foreground: Option<TaskId>) {
        clear_terminals(&mut self.procs, sid, index);
        let Some(leader) = self.procs.thread_group_mut(sid) else {
            return;
        };
        leader.hung_up_group = foreground;
        for sig in [SIGHUP, SIGCONT] {
            let info = SigInfo::for_kernel(sig);
            let sent = send_signal_group(&mut self.procs, &mut self.signals, sid, sig, info);
            if let Ok(sent) = sent {
                self.wake_signaled(sent);
            }
        }
    }

    fn handle_exit_outcome(
        &mut self,
        outcome: ExitOutcome,
        parent_tgid: Option<TaskId>,
        group_tgid: TaskId,
        ctid_keys: &BTreeMap<(u16, u64), FutexKey>,
    ) {
        let init_tid = init_pid();
        let _ = self.epolls.flush_wakeups(&mut self.sched);
        if !outcome.cleared_child_tids.is_empty() {
            let _ = wake_cleared_child_tids_with_key_resolver(
                &mut self.futexes,
                &outcome.cleared_child_tids,
                &mut self.sched,
                |asid, uaddr| {
                    ctid_keys
                        .get(&(asid, uaddr))
                        .copied()
                        .unwrap_or_else(|| FutexKey::private(asid, uaddr))
                },
            );
        }
        let mut exited_cpu_ns = 0u64;
        for exited_tid in &outcome.terminated_tids {
            let _ = self.sched.remove_task(*exited_tid);
            self.pending_syscall.remove(exited_tid);
            self.file_locks.remove_waiter(*exited_tid);
            self.rseqs.remove_task(*exited_tid);
            if let Some(rt) = self.task_runtime.remove(exited_tid) {
                if let Some(vfork_parent) = rt.vfork_parent {
                    let _ = self.sched.enqueue(vfork_parent);
                }
                self.frame
                    .user_space_mut()
                    .release_task_xsave(rt.xsave_ctx_id);
                self.fs_infos.release(rt.fs_info);
                exited_cpu_ns = exited_cpu_ns.saturating_add(rt.user_cpu_ns);
                if *exited_tid == group_tgid {
                    let group = self.procs.thread_group_mut(group_tgid);
                    if let Some(leader) = group.and_then(|group| group.ended_leader.as_mut()) {
                        leader.comm = rt.comm;
                    }
                }
            }
            self.signals.release_task(*exited_tid);
        }
        if exited_cpu_ns > 0 {
            let grp = self.tg_rusage.entry(group_tgid).or_default();
            grp.exited_threads_cpu_ns = grp.exited_threads_cpu_ns.saturating_add(exited_cpu_ns);
        }
        if outcome.group_became_zombie {
            for wtid in self.file_locks.release_all_pid(group_tgid) {
                let _ = self.sched.enqueue(wtid);
            }
            let _ = parent_tgid;
            self.misc.remove_thread_group(group_tgid);
            self.process_timers.remove_group(group_tgid);
            self.signals.release_group(group_tgid);
            if group_tgid == init_tid {
                let code = match outcome.status {
                    ExitStatus::Exited(c) => c,
                    ExitStatus::Signaled { sig, .. } => 128 + (sig as i32),
                };
                self.publish_init_exit_once(code);
            } else {
                // Wake only the exact waiter TIDs matched by `ProcessTable::wake_matching_waiters`
                // so a sibling thread blocked in e.g. a pipe read is not disturbed.
                wake_tasks(&mut self.procs, &mut self.sched, outcome.woken_waiters);
                if let Some(ppid) = parent_tgid {
                    let (si_code, si_status) = match outcome.status {
                        ExitStatus::Exited(c) => (1, c),                     // CLD_EXITED
                        ExitStatus::Signaled { sig, .. } => (2, sig as i32), // CLD_KILLED
                    };
                    let info =
                        crate::signals::SigInfo::for_child(group_tgid, 0, si_code, si_status);
                    if let Ok(sig_out) = crate::signals::send_signal_group(
                        &mut self.procs,
                        &mut self.signals,
                        ppid,
                        crate::process::SIGCHLD,
                        info,
                    ) {
                        for wtid in sig_out.wake_tids {
                            wake_task_for_deliverable_signal(
                                &mut self.procs,
                                &self.signals,
                                &mut self.futexes,
                                &mut self.sched,
                                &self.pending_syscall,
                                wtid,
                            );
                        }
                    }
                }
            }
            // Nobody waits for some processes.
            let procs = &self.procs;
            (self.tg_rusage).retain(|&tgid, _| procs.thread_group(tgid).is_some());
            // The process has closed its files by now.
            self.settle_terminals();
            let ptys = &mut self.events.ptys;
            ptys.leave_session(&mut self.procs, group_tgid);
            self.settle_terminals();
            self.settle_unix_sockets();
            for pgid in outcome.orphaned_groups {
                let is_stopped = |(&tgid, tg): (&TaskId, &ThreadGroup)| {
                    tg.pgid == pgid && self.signals.is_group_stopped(tgid)
                };
                if self.procs.thread_groups().any(is_stopped) {
                    self.signal_process_group(pgid, SIGHUP);
                    self.signal_process_group(pgid, SIGCONT);
                }
            }
        }
        let _ = self
            .file_cache
            .evict_unreferenced(self.frame.user_space_mut(), &mut self.frame_alloc);
        self.release_unused_files();
    }

    /// Saves and frees pages of files that no process has mapped any more, and then files that
    /// have no name and that no process uses.
    fn release_unused_files(&mut self) {
        let now_ns = self.frame.wall_clock_ns();
        self.file_cache.shared.release_unmapped(
            &mut self.procs,
            self.frame.user_space_mut(),
            &mut self.frame_alloc,
            &mut self.fs,
            now_ns,
        );
        self.free_unlinked_files();
        self.finish_file_changes();
    }

    /// Applies the renames of a call to open files, and reports to `inotify` what the call did.
    fn finish_file_changes(&mut self) {
        let changes = self.fs.take_name_changes();
        for change in &changes {
            if let NameChange::Moved { from, to, file, .. } = change {
                self.procs.follow_rename(*file, from, to);
                for sent in self.events.unix.files_in_messages() {
                    if matches!(sent.kind, OfdKind::File(moved) | OfdKind::Dir(moved) if moved == *file)
                    {
                        sent.follow_rename(from, to);
                    }
                }
            }
        }
        if !self.events.inotify.has_watches() {
            return;
        }
        let mut log = self.events.inotify.take_log();
        for change in changes {
            match change {
                NameChange::Created { place, file, kind } => {
                    // Opening a new file with `O_TRUNC` does not change it.
                    log.retain(|e| e.file != Some(file) || e.event != IN_MODIFY);
                    self.send_file_event(FileEvent::in_dir(IN_CREATE, place, kind));
                }
                NameChange::Linked { place, file, kind } => {
                    self.send_file_event(FileEvent::new(IN_ATTRIB, file, None, false));
                    self.send_file_event(FileEvent::in_dir(IN_CREATE, place, kind));
                }
                NameChange::Removed { place, file, kind } => {
                    if kind != DirEntryKind::Directory {
                        self.send_file_event(FileEvent::new(IN_ATTRIB, file, None, false));
                    }
                    self.report_deleted(file);
                    self.send_file_event(FileEvent::in_dir(IN_DELETE, place, kind));
                }
                NameChange::Moved {
                    from,
                    to,
                    file,
                    kind,
                    replaced,
                } => {
                    let cookie = self.events.inotify.next_cookie();
                    for (event, place) in [(IN_MOVED_FROM, from), (IN_MOVED_TO, to)] {
                        let mut event = FileEvent::in_dir(event, place, kind);
                        event.cookie = cookie;
                        self.send_file_event(event);
                    }
                    if let Some(old) = replaced {
                        // Only a directory can replace a directory.
                        let is_dir = kind == DirEntryKind::Directory;
                        self.send_file_event(FileEvent::new(IN_ATTRIB, old, None, is_dir));
                    }
                    self.send_file_event(FileEvent::new(IN_MOVE_SELF, file, None, false));
                    if let Some(old) = replaced {
                        self.report_deleted(old);
                    }
                }
            }
        }
        for event in log {
            self.send_file_event(event);
        }
        for file in self.events.inotify.unlinked_files() {
            self.report_deleted(file);
        }
        let _ = self.epolls.flush_wakeups(&mut self.sched);
    }

    /// Reports `event` to the watches of the file and of its directory.
    fn send_file_event(&mut self, mut event: FileEvent) {
        let inotify = &mut self.events.inotify;
        if let (Some(file), None, true) = (event.file, &event.place, event.is_dir) {
            // It was opened by a path without its name.
            let parent = self.fs.parent_dir(file);
            if parent.is_ok_and(|dir| dir != file && inotify.is_watched_for(dir, event.event)) {
                event.place = self.fs.dir_place(file).unwrap_or(None);
            }
        }
        if let (Some(file), Some(place), true) = (event.file, &event.place, event.by_open_file) {
            if inotify.is_watched_for(place.dir, IN_EXCL_UNLINK)
                || inotify.is_watched_for(file, IN_EXCL_UNLINK)
            {
                let named = self.fs.lookup_at(place.dir, &place.name);
                event.unlinked = !named.is_ok_and(|entry| entry.handle == file);
            }
        }
        inotify.send(&event, &mut self.sched, &mut self.epolls);
    }

    /// Reports that `file` was deleted, if it was. If it only has no name any more, that waits
    /// until no process uses it.
    fn report_deleted(&mut self, file: ObjHandle) {
        let inotify = &mut self.events.inotify;
        if !inotify.is_watched(file) {
            return;
        }
        match self.fs.getattr(file) {
            Err(_) => inotify.file_deleted(file, &mut self.sched, &mut self.epolls),
            Ok(attr) if attr.nlink == 0 => inotify.add_unlinked(file),
            Ok(_) => {}
        }
    }

    /// Frees the files that have no name any more and that no process has open or mapped.
    fn free_unlinked_files(&mut self) {
        if !self.fs.has_unlinked() {
            return;
        }
        let sockets = &self.events.unix;
        let in_messages = sockets
            .files_in_messages()
            .filter_map(|file| match file.kind {
                OfdKind::File(handle) => Some(handle),
                _ => None,
            });
        let in_use = self.procs.files_in_use().chain(in_messages).collect();
        // The call that led here has done its work, so there is no one to give an
        // error to. After an I/O error, SnapFS fails every later call.
        let _ = self.fs.reap_unlinked(self.frame.wall_clock_ns(), &in_use);
    }

    fn terminate_task_by_signal(&mut self, tid: TaskId, sig: u32) {
        let (parent_tgid, group_tgid) = match self.procs.process(tid) {
            Some(r) => (Some(r.ppid), r.task.tgid),
            None => (None, tid),
        };
        walk_robust_lists_for_exit(
            &mut self.procs,
            &mut self.futexes,
            &mut self.frame,
            &mut self.frame_alloc,
            &mut self.sched,
            tid,
            true,
        );
        let ctid_keys = snapshot_clear_child_tid_keys(&self.procs, tid, true);
        let mut hook = KernelOfdHook {
            pseudo_fs: &mut self.pseudo_fs,
            pipes: &mut self.pipes,
            events: &mut self.events,
            epolls: &mut self.epolls,
            sockets: self.sockets.as_mut(),
            sched: &mut self.sched,
            file_locks: &mut self.file_locks,
        };
        let outcome = self.procs.terminate_by_signal(
            self.frame.user_space_mut(),
            &mut self.frame_alloc,
            group_tgid,
            sig,
            false,
            &mut hook,
        );
        if let Ok(exit_outcome) = outcome {
            self.handle_exit_outcome(exit_outcome, parent_tgid, group_tgid, &ctid_keys);
        } else {
            let is_init = group_tgid == init_pid();
            if is_init {
                self.publish_init_exit_once(128 + (sig as i32));
            }
            let _ = self.sched.remove_task(tid);
            self.pending_syscall.remove(&tid);
        }
    }

    fn resume_pending_select(
        &mut self,
        task: &mut Task,
        as_id: AddrSpaceId,
        wait: PendingSelectWait,
        has_signal: bool,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let asid = task.asid();
        let fd_id = self
            .procs
            .process(tid)
            .map(|r| r.fd_table)
            .ok_or(Errno::EBADF)?;
        if let Some((fds, _)) = self.procs.fd_table(fd_id) {
            detach_poll_waiters(
                fds,
                &mut self.pipes,
                &mut self.events,
                &mut self.epolls,
                self.sockets.as_mut(),
                tid,
            );
        }
        if has_signal {
            if let Some(saved) = wait.saved_sigmask {
                if let Some(rt) = self.task_runtime.get_mut(&tid) {
                    rt.pending_sigmask_restore = Some(saved);
                } else {
                    let _ = self.procs.set_sigmask(tid, saved);
                }
            }
            return Err(Errno::EINTR);
        }
        if self.sockets.is_some() {
            let _ = self.poll_network();
        }
        let mut pfds = build_select_pollfds(
            wait.nfds,
            &wait.read_bits,
            &wait.write_bits,
            &wait.except_bits,
        );
        let ready = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            eval_poll_fds(
                fds,
                &self.pipes,
                &self.events,
                &self.epolls,
                self.sockets.as_ref(),
                &mut pfds,
            )
        };
        let now = self.frame.monotonic_ns();
        let nbytes = wait.nfds.div_ceil(8);
        if ready > 0 || wait.deadline_ns.is_some_and(|dl| dl <= now) {
            if let Some(saved) = wait.saved_sigmask {
                let _ = self.procs.set_sigmask(tid, saved);
            }
            let (out_r, out_w, out_e, total) = build_select_output(nbytes, &pfds)?;
            if nbytes > 0 {
                if wait.read_va != 0 {
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        wait.read_va,
                        nbytes,
                    )?;
                    self.frame
                        .user_space_mut()
                        .copy_to_user(asid, wait.read_va, &out_r)
                        .map_err(Errno::from)?;
                }
                if wait.write_va != 0 {
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        wait.write_va,
                        nbytes,
                    )?;
                    self.frame
                        .user_space_mut()
                        .copy_to_user(asid, wait.write_va, &out_w)
                        .map_err(Errno::from)?;
                }
                if wait.except_va != 0 {
                    ensure_user_writable_any(
                        &mut self.frame,
                        &mut self.procs,
                        &mut self.frame_alloc,
                        &mut self.file_cache,
                        &mut self.fs,
                        as_id,
                        asid,
                        wait.except_va,
                        nbytes,
                    )?;
                    self.frame
                        .user_space_mut()
                        .copy_to_user(asid, wait.except_va, &out_e)
                        .map_err(Errno::from)?;
                }
            }
            return Ok(Some(total as u64));
        }
        if let Some((fds, _)) = self.procs.fd_table(fd_id) {
            attach_poll_waiters(
                fds,
                &mut self.pipes,
                &mut self.events,
                &mut self.epolls,
                self.sockets.as_mut(),
                &pfds,
                tid,
            );
        }
        if let Some(dl) = wait.deadline_ns {
            let rem = dl.saturating_sub(now);
            let ts = TimeSpec {
                tv_sec: (rem / NSEC_PER_SEC) as i64,
                tv_nsec: (rem % NSEC_PER_SEC) as i64,
            };
            let _ = self
                .sched
                .sleep_timeout(&mut self.frame, tid, ts, Errno::ETIMEDOUT);
        }
        self.pending_syscall
            .insert(tid, PendingSyscall::Select(wait));
        task.state = TaskState::Blocked;
        Ok(None)
    }

    fn resume_pending_poll(
        &mut self,
        task: &mut Task,
        as_id: AddrSpaceId,
        wait: PendingPollWait,
        has_signal: bool,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let asid = task.asid();
        // Detach wait-queue registrations for this poll waiter before re-evaluating.
        if let Some((fds, _)) = self.procs.fd_table(
            self.procs
                .process(tid)
                .map(|r| r.fd_table)
                .ok_or(Errno::EBADF)?,
        ) {
            detach_poll_waiters(
                fds,
                &mut self.pipes,
                &mut self.events,
                &mut self.epolls,
                self.sockets.as_mut(),
                tid,
            );
        }
        let restore_sigmask = |procs: &mut ProcessTable| {
            if let Some(saved) = wait.saved_sigmask {
                let _ = procs.set_sigmask(tid, saved);
            }
        };
        if has_signal {
            // Keep `saved_sigmask` on the task so signal delivery stores it into `uc_sigmask`
            // and `rt_sigreturn` restores the original mask *after* the handler finishes.
            if let Some(saved) = wait.saved_sigmask {
                if let Some(rt) = self.task_runtime.get_mut(&tid) {
                    rt.pending_sigmask_restore = Some(saved);
                } else {
                    let _ = self.procs.set_sigmask(tid, saved);
                }
            }
            return Err(Errno::EINTR);
        }
        let fd_id = self
            .procs
            .process(tid)
            .map(|r| r.fd_table)
            .ok_or(Errno::EBADF)?;
        let total = wait.nfds.checked_mul(POLLFD_SIZE).ok_or(Errno::EINVAL)?;
        if self.sockets.is_some() {
            let _ = self.poll_network();
        }
        let mut raw = alloc::vec![0u8; total];
        if total > 0 {
            self.frame
                .user_space()
                .copy_from_user(asid, wait.fds_va, &mut raw)
                .map_err(|e| {
                    restore_sigmask(&mut self.procs);
                    Errno::from(e)
                })?;
        }
        let mut pfds = Vec::with_capacity(wait.nfds);
        for chunk in raw.as_chunks::<POLLFD_SIZE>().0 {
            pfds.push(PollFd::from_le_bytes(chunk));
        }
        let ready = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            eval_poll_fds(
                fds,
                &self.pipes,
                &self.events,
                &self.epolls,
                self.sockets.as_ref(),
                &mut pfds,
            )
        };
        let now = self.frame.monotonic_ns();
        let timed_out = wait.deadline_ns.is_some_and(|dl| now >= dl);
        if ready > 0 || timed_out {
            // Write ONLY the 2-byte `revents` field per entry (offset +6) so `fd`/`events` are untouched.
            for (i, pfd) in pfds.iter().enumerate() {
                let Some(revents_va) = wait.fds_va.checked_add((i * POLLFD_SIZE + 6) as u64) else {
                    restore_sigmask(&mut self.procs);
                    return Err(Errno::EFAULT);
                };
                if let Err(err) = ensure_user_writable_any(
                    &mut self.frame,
                    &mut self.procs,
                    &mut self.frame_alloc,
                    &mut self.file_cache,
                    &mut self.fs,
                    as_id,
                    asid,
                    revents_va,
                    2,
                ) {
                    restore_sigmask(&mut self.procs);
                    return Err(err);
                }
                if let Err(err) = self.frame.user_space_mut().copy_to_user(
                    asid,
                    revents_va,
                    &pfd.revents.to_le_bytes(),
                ) {
                    restore_sigmask(&mut self.procs);
                    return Err(Errno::from(err));
                }
            }
            restore_sigmask(&mut self.procs);
            return Ok(Some(ready as u64));
        }
        // Re-park on wait queues + remaining deadline.
        if let Some((fds, _)) = self.procs.fd_table(fd_id) {
            attach_poll_waiters(
                fds,
                &mut self.pipes,
                &mut self.events,
                &mut self.epolls,
                self.sockets.as_mut(),
                &pfds,
                tid,
            );
        }
        if let Some(deadline_ns) = wait.deadline_ns {
            let rem = deadline_ns.saturating_sub(now);
            let ts = TimeSpec {
                tv_sec: (rem / NSEC_PER_SEC) as i64,
                tv_nsec: (rem % NSEC_PER_SEC) as i64,
            };
            let _ = self
                .sched
                .sleep_timeout(&mut self.frame, tid, ts, Errno::ETIMEDOUT);
        } else {
            let _ = self.sched.block_task(tid);
        }
        self.pending_syscall.insert(tid, PendingSyscall::Poll(wait));
        task.state = TaskState::Blocked;
        Ok(None)
    }

    fn check_rseq_abort(&mut self, tid: TaskId) -> Result<(), Errno> {
        let (as_id, mut task_copy) = match self.procs.process(tid) {
            Some(r) => (r.addr_space, r.task.clone()),
            None => return Ok(()),
        };
        let res = {
            let mut tmp_vmas = match self.procs.addr_space_mut(as_id) {
                Some((_, vmas, _)) => core::mem::take(vmas),
                None => return Ok(()),
            };
            let inner = rseq_preempt_abort_if_in_cs_with_cow(
                &self.rseqs,
                self.frame.user_space_mut(),
                &mut self.frame_alloc,
                &mut tmp_vmas,
                &mut task_copy,
            );
            if let Some((_, vmas, _)) = self.procs.addr_space_mut(as_id) {
                *vmas = tmp_vmas;
            }
            inner
        };
        if let Ok(true) = res {
            if let Some(rec) = self.procs.process_mut(tid) {
                rec.task.regs.rip = task_copy.regs.rip;
            }
            if let Some(st) = self.sched.task_mut(tid) {
                st.regs.rip = task_copy.regs.rip;
            }
        }
        res.map(|_| ())
    }

    fn try_deliver_pending_signal(&mut self, tid: TaskId) -> Option<SignalDelivery> {
        let (tgid, sigmask) = self.procs.process(tid).map(|r| (r.task.tgid, r.sigmask))?;
        let pending = self.signals.pending_mask(tid, tgid).bits();
        let uncatchable = (1u64 << (9 - 1)) | (1u64 << (19 - 1));
        let saved_override = self
            .task_runtime
            .get_mut(&tid)
            .and_then(|rt| rt.pending_sigmask_restore.take());
        let alt_stack = self.task_runtime.get(&tid).map(|rt| rt.alt_stack);
        let xsave_ctx_id = self.task_runtime.get(&tid).map_or(0, |rt| rt.xsave_ctx_id);
        if (pending & (!sigmask | uncatchable)) != 0 && self.check_rseq_abort(tid).is_err() {
            walk_robust_lists_for_exit(
                &mut self.procs,
                &mut self.futexes,
                &mut self.frame,
                &mut self.frame_alloc,
                &mut self.sched,
                tid,
                true,
            );
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut self.pseudo_fs,
                pipes: &mut self.pipes,
                events: &mut self.events,
                epolls: &mut self.epolls,
                sockets: self.sockets.as_mut(),
                sched: &mut self.sched,
                file_locks: &mut self.file_locks,
            };
            if let Ok(exit_outcome) = self.procs.terminate_by_signal(
                self.frame.user_space_mut(),
                &mut self.frame_alloc,
                tgid,
                SIGSEGV,
                false,
                &mut hook,
            ) {
                return Some(SignalDelivery::Terminated {
                    sig: SIGSEGV,
                    core_dump: false,
                    exit_outcome,
                });
            }
        }
        let futexes_ref = &mut self.futexes;
        let mut hook = KernelOfdHook {
            pseudo_fs: &mut self.pseudo_fs,
            pipes: &mut self.pipes,
            events: &mut self.events,
            epolls: &mut self.epolls,
            sockets: self.sockets.as_mut(),
            sched: &mut self.sched,
            file_locks: &mut self.file_locks,
        };
        let delivered = deliver_pending_signal_with_xsave_and_hook(
            &mut self.frame,
            &mut self.procs,
            &mut self.signals,
            tid,
            &mut self.frame_alloc,
            &mut hook,
            alt_stack,
            saved_override,
            xsave_ctx_id,
            |procs, frame, alloc, h, tgid| {
                walk_robust_lists_for_exit(procs, futexes_ref, frame, alloc, h.sched, tgid, true);
            },
        )
        .ok();
        // If no user handler was invoked, restore any deferred `ppoll` signal mask immediately.
        if let Some(orig_mask) = saved_override {
            if !matches!(delivered, Some(SignalDelivery::HandlerInvoked { .. })) {
                let _ = self.procs.set_sigmask(tid, orig_mask);
            }
        }
        delivered
    }

    #[allow(clippy::type_complexity)]
    fn step_task(
        &mut self,
        task: &mut Task,
    ) -> Result<
        (
            StepOutcome,
            Option<(
                ExitOutcome,
                Option<TaskId>,
                TaskId,
                BTreeMap<(u16, u64), FutexKey>,
            )>,
        ),
        AgentKernelError,
    > {
        let captured_fault: Cell<Option<(u64, u64)>> = Cell::new(None);
        let captured_events: Cell<Option<EventMask>> = Cell::new(None);
        let mut pending_exit: Option<(
            ExitOutcome,
            Option<TaskId>,
            TaskId,
            BTreeMap<(u16, u64), FutexKey>,
        )> = None;
        let step_start_ns = self.frame.monotonic_ns();
        let step_tid = task.tid;
        let ctx_id = self
            .task_runtime
            .get(&step_tid)
            .map_or(0, |rt| rt.xsave_ctx_id);
        self.frame.user_space_mut().set_current_task_ctx(ctx_id);

        let raw_outcome = {
            let mut kloop = KernelLoop::new(
                KernelSyscallDispatch {
                    fs: &mut self.fs,
                    fs_ctx: &mut self.fs_ctx,
                    pseudo_fs: &mut self.pseudo_fs,
                    frame_alloc: &mut self.frame_alloc,
                    file_cache: &mut self.file_cache,
                    procs: &mut self.procs,
                    sched: &mut self.sched,
                    file_locks: &mut self.file_locks,
                    signals: &mut self.signals,
                    pipes: &mut self.pipes,
                    events: &mut self.events,
                    process_timers: &mut self.process_timers,
                    last_syscall_nr: &mut self.last_syscall_nr,
                    epolls: &mut self.epolls,
                    sockets: self.sockets.as_mut(),
                    net_poll_deadline_ns: &mut self.net_poll_deadline_ns,
                    futexes: &mut self.futexes,
                    rseqs: &mut self.rseqs,
                    misc: &mut self.misc,
                    task_runtime: &mut self.task_runtime,
                    tg_rusage: &mut self.tg_rusage,
                    busy_ns: self.busy_ns,
                    fs_infos: &mut self.fs_infos,
                    entropy: &mut self.entropy,
                    console: &self.console,
                    pending_syscall: &mut self.pending_syscall,
                    pending_exit: &mut pending_exit,
                    read_only: self.read_only,
                    init_exit_published: &mut self.init_exit_published,
                    next_xsave_ctx_id: &mut self.next_xsave_ctx_id,
                },
                CaptureFaultHandler(&captured_fault),
                CaptureEventHandler(&captured_events),
            );
            let mut latch = EventLatchingFrame {
                inner: &mut self.frame,
                deferred_events: &mut self.deferred_events,
            };
            kloop
                .step_once(&mut latch, task)
                .map_err(AgentKernelError::Frame)?
        };
        let step_elapsed = self.frame.monotonic_ns().saturating_sub(step_start_ns);
        if step_elapsed > 0 {
            self.busy_ns = self.busy_ns.saturating_add(step_elapsed);
            if let Some(rt) = self.task_runtime.get_mut(&task.tid) {
                rt.user_cpu_ns = rt.user_cpu_ns.saturating_add(step_elapsed);
            }
        }

        let result = if pending_exit.is_some() {
            (raw_outcome, pending_exit)
        } else if let Some((fault_addr, error_code)) = captured_fault.get() {
            let res = resolve_fault_with_state(
                &mut self.procs,
                &mut self.frame_alloc,
                &mut self.file_cache,
                &mut self.fs,
                &mut self.frame,
                task,
                fault_addr,
                error_code,
            );
            match res {
                Ok(()) => (
                    StepOutcome::PageFaultHandled {
                        fault_addr,
                        error_code,
                    },
                    None,
                ),
                Err(errno) => {
                    task.state = TaskState::Faulted {
                        fault_addr,
                        error_code,
                    };
                    (
                        StepOutcome::PageFaultFatal {
                            fault_addr,
                            error_code,
                            errno,
                        },
                        None,
                    )
                }
            }
        } else if let Some(events) = captured_events.get() {
            if events.contains(EventMask::SNAP_DOORBELL) {
                self.deferred_events.insert(EventMask::SNAP_DOORBELL);
            }
            if events.contains(EventMask::VIRTIO_NET) {
                self.deferred_events.insert(EventMask::VIRTIO_NET);
            }
            let disposition = self.sched.handle_events(&mut self.frame, task, events);
            (
                StepOutcome::EventsHandled {
                    events,
                    disposition,
                },
                None,
            )
        } else {
            (raw_outcome, None)
        };

        let has_closed = self.settle_unix_sockets();
        if let StepOutcome::Syscall { nr, ret } = result.0 {
            if ret == Errno::EPIPE.to_linux_ret() {
                self.signal_broken_pipe(task, nr);
            }
            if has_closed || may_drop_a_file(nr) {
                self.release_unused_files();
            } else {
                self.finish_file_changes();
            }
        }

        self.settle_terminals();

        // Always service any EV_SNAP_DOORBELL latched during PendingEvent or in-syscall
        // preempt points (copy_*_user_chunked, file_syscalls, getrandom, console wait),
        // and flush non-doorbell SnapRevoke notices across all step_task outcomes.
        self.service_deferred_snap_doorbell();
        self.collect_and_flush_snap_revokes(0);
        Ok(result)
    }
}

/// Returns `true` for the system calls that can leave a file without a name, or
/// close or unmap one. [`AgentKernel::handle_exit_outcome`] covers exiting tasks.
const fn may_drop_a_file(nr: u64) -> bool {
    matches!(
        nr,
        SYS_UNLINK
            | SYS_UNLINKAT
            | SYS_RENAME
            | SYS_RENAMEAT
            | SYS_RENAMEAT2
            | SYS_CLOSE
            | SYS_DUP2
            | SYS_DUP3
            | SYS_MMAP
            | SYS_MUNMAP
            | SYS_EXECVE
    )
}

/// Wraps `&mut F` so every in-syscall preempt-point `take_pending_events()` call
/// latches drained bits into `deferred_events` instead of dropping edge-triggered
/// events such as `EV_SNAP_DOORBELL`.
struct EventLatchingFrame<'a, F: VerifiedFrame> {
    inner: &'a mut F,
    deferred_events: &'a mut EventMask,
}

impl<F: VerifiedFrame> VerifiedFrame for EventLatchingFrame<'_, F> {
    type UserSpace = F::UserSpace;
    type DmaRegion = F::DmaRegion;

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
        let events = self.inner.take_pending_events();
        self.deferred_events.insert(events);
        events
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
        self.inner.halt_until_event();
    }

    fn ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError> {
        self.inner.ack_snapshot_commit(ack)
    }
}

/// Like [`resolve_file_page_fault`], but commits first if SnapFS has too little space. That gives
/// back the blocks of files deleted since the last commit.
#[allow(clippy::too_many_arguments)]
fn resolve_file_fault_with_commit<F: VerifiedFrame, B: BlockIo>(
    frame: &mut F,
    frame_alloc: &mut FrameAllocator,
    vmas: &mut VmMapSet,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    asid: u16,
    fault_addr: u64,
    error_code: u64,
) -> Result<FileFaultOutcome, Errno> {
    let mut resolve = |frame: &mut F, fs: &mut SnapFs<B>| {
        resolve_file_page_fault(
            frame.user_space_mut(),
            frame_alloc,
            vmas,
            file_cache,
            fs,
            asid,
            fault_addr,
            error_code,
        )
    };
    match resolve(frame, fs) {
        Err(Errno::ENOSPC) => {
            fs.sync(frame.wall_clock_ns()).map_err(Errno::from)?;
            resolve(frame, fs)
        }
        res => res,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_fault_with_state<F: VerifiedFrame, B: BlockIo>(
    procs: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    frame: &mut F,
    task: &mut Task,
    fault_addr: u64,
    error_code: u64,
) -> Result<(), Errno> {
    let Some(rec) = procs.process(task.tid) else {
        return Err(Errno::ESRCH);
    };
    let as_id = rec.addr_space;
    let (asid, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EFAULT)?;
    let is_file_backed = vmas
        .find(fault_addr)
        .is_some_and(|v| v.file_backing.is_some());

    if is_file_backed {
        match resolve_file_fault_with_commit(
            frame,
            frame_alloc,
            vmas,
            file_cache,
            fs,
            asid,
            fault_addr,
            error_code,
        ) {
            Ok(FileFaultOutcome::Sigbus { .. }) | Err(Errno::ENOSPC) => Err(Errno::EIO),
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        match resolve_page_fault_with_rip(
            frame.user_space_mut(),
            frame_alloc,
            vmas,
            asid,
            fault_addr,
            error_code,
            Some(task.regs.rip),
        ) {
            Ok(
                PageFaultOutcome::DemandZero { .. }
                | PageFaultOutcome::CowCopied { .. }
                | PageFaultOutcome::CowUpgraded { .. },
            ) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

struct CaptureFaultHandler<'a>(&'a Cell<Option<(u64, u64)>>);

impl<F: VerifiedFrame> PageFaultHandler<F> for CaptureFaultHandler<'_> {
    fn handle_page_fault(
        &mut self,
        _frame: &mut F,
        _task: &mut Task,
        fault_addr: u64,
        error_code: u64,
    ) -> Result<(), Errno> {
        self.0.set(Some((fault_addr, error_code)));
        Ok(())
    }
}

struct CaptureEventHandler<'a>(&'a Cell<Option<EventMask>>);

impl<F: VerifiedFrame> EventHandler<F> for CaptureEventHandler<'_> {
    fn handle_events(
        &mut self,
        _frame: &mut F,
        _task: &mut Task,
        events: EventMask,
    ) -> EventDisposition {
        self.0.set(Some(events));
        EventDisposition::Continue
    }
}

/// Makes `/dev/shm` an empty directory, which it is after a start of Linux. `shm_open` and
/// `sem_open` keep their files there. Directories in it stay.
fn prepare_dev_shm<S: FsOps>(fs: &mut S, now_ns: u64) -> Result<(), FsError> {
    let mut dir = fs.root();
    for (name, mode) in [(b"dev".as_slice(), 0o755), (b"shm", 0o1777)] {
        dir = match fs.lookup_at(dir, name) {
            Ok(entry) if entry.kind == DirEntryKind::Directory => entry.handle,
            Ok(_) => return Err(FsError::NotDirectory),
            Err(FsError::NotFound) => fs.mkdir(dir, name, CreateAttrs::new(mode, 0, 0, now_ns))?,
            Err(err) => return Err(err),
        };
    }
    let mut cursor = None;
    loop {
        let page = fs.readdir(dir, cursor.as_deref(), 64)?;
        for entry in page.entries {
            if entry.kind != DirEntryKind::Directory {
                fs.unlink(dir, &entry.name, now_ns)?;
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(());
        }
    }
}

/// Parses Linux `PROT_*` bits into `hv_abi::ProtFlags`.
fn parse_prot_flags(prot: u32) -> Result<ProtFlags, Errno> {
    if (prot & !PROT_VALID_MASK) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut out = ProtFlags::NONE;
    if (prot & PROT_READ) != 0 {
        out = out.union(ProtFlags::READ);
    }
    if (prot & PROT_WRITE) != 0 {
        out = out.union(ProtFlags::WRITE);
    }
    if (prot & PROT_EXEC) != 0 {
        out = out.union(ProtFlags::EXEC);
    }
    Ok(out)
}

/// Adds how long the child has run to what its parent knows, once `wait4` has removed the child.
fn count_reaped_child(
    procs: &ProcessTable,
    usage: &mut BTreeMap<TaskId, ThreadGroupRusage>,
    parent: TaskId,
    child: TaskId,
) {
    // `wait4` also reports children that have stopped or gone on.
    if procs.thread_group(child).is_some() {
        return;
    }
    if let Some(ended) = usage.remove(&child) {
        let parent = usage.entry(parent).or_default();
        parent.reaped_children_cpu_ns = parent
            .reaped_children_cpu_ns
            .saturating_add(ended.exited_threads_cpu_ns)
            .saturating_add(ended.reaped_children_cpu_ns);
    }
}

/// Parses Linux `MAP_*` bits into `MmapFlags` and `is_anon`.
fn parse_mmap_flags(raw: u32) -> Result<(MmapFlags, bool), Errno> {
    let is_shared = (raw & MAP_SHARED) != 0;
    let is_private = (raw & MAP_PRIVATE) != 0;
    if is_shared == is_private {
        return Err(Errno::EINVAL);
    }
    let is_anon = (raw & MAP_ANONYMOUS) != 0;
    let mut flags = if is_shared {
        MmapFlags::SHARED
    } else {
        MmapFlags::PRIVATE
    };
    if is_anon {
        flags |= MmapFlags::ANONYMOUS;
    }
    if (raw & MAP_FIXED) != 0 {
        flags |= MmapFlags::FIXED;
    }
    if (raw & MAP_FIXED_NOREPLACE) != 0 {
        flags |= MmapFlags::FIXED_NOREPLACE;
    }
    if (raw & MAP_NORESERVE) != 0 {
        flags |= MmapFlags::NORESERVE;
    }
    if (raw & MAP_POPULATE) != 0 {
        flags |= MmapFlags::POPULATE;
    }
    if (raw & MAP_STACK) != 0 {
        flags |= MmapFlags::STACK;
    }
    let known = MAP_SHARED
        | MAP_PRIVATE
        | MAP_ANONYMOUS
        | MAP_FIXED
        | MAP_FIXED_NOREPLACE
        | MAP_DENYWRITE
        | MAP_NORESERVE
        | MAP_POPULATE
        | MAP_STACK;
    if (raw & !known) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok((flags, is_anon))
}

/// Returns the files whose shared mappings `msync(addr, len, flags)` has to save.
fn files_to_msync(
    vmas: &VmMapSet,
    addr: u64,
    len: u64,
    flags: i32,
) -> Result<BTreeSet<ObjHandle>, Errno> {
    let is_async = flags & MS_ASYNC != 0;
    let is_sync = flags & MS_SYNC != 0;
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || (is_async && is_sync)
        || !addr.is_multiple_of(PAGE_SIZE)
    {
        return Err(Errno::EINVAL);
    }
    let len = crate::vm_mappings::align_up_page(len).ok_or(Errno::ENOMEM)?;
    let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
    if len == 0 {
        return Ok(BTreeSet::new());
    }
    vmas.verify_covered(addr, end)?;
    if !is_sync {
        // All processes see each other's changes at once, and the kernel saves them later.
        return Ok(BTreeSet::new());
    }
    let mapped = vmas.iter().filter(|vma| vma.overlaps(addr, end));
    let shared = mapped.filter(|vma| vma.is_shared_file());
    Ok(shared
        .filter_map(|vma| Some(vma.file_backing?.handle))
        .collect())
}

/// Checks `fallocate(fd, mode, offset, len)` and that there is enough space. Returns the file and
/// its new size if that changes.
///
/// SnapFS writes all data to new blocks, so it can't set blocks aside for a file. A later write
/// can still fail if something else has used the space by then.
fn check_fallocate<F: VerifiedFrame, S: FsOps>(
    frame: &F,
    fds: &FDTable,
    fs: &mut S,
    fd: i32,
    mode: i32,
    offset: i64,
    len: i64,
) -> Result<Option<(ObjHandle, u64)>, Errno> {
    let ofd = fds.get(fd)?;
    if offset < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    if mode & !FALLOC_FL_KEEP_SIZE != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if !ofd.flags().is_writable() {
        return Err(Errno::EBADF);
    }
    let file = match ofd.kind {
        OfdKind::File(file) => file,
        OfdKind::Pipe(_) => return Err(Errno::ESPIPE),
        _ => return Err(Errno::ENODEV),
    };
    let end = offset.checked_add(len).ok_or(Errno::EFBIG)? as u64;
    let attr = fs.getattr(file).map_err(Errno::from)?;
    let missing = end.div_ceil(PAGE_SIZE).saturating_sub(attr.used_blocks);
    let blocks = (len as u64).div_ceil(PAGE_SIZE).min(missing);
    // One indirect block for each 64 blocks of data, and a few more above those.
    let needed = blocks + blocks / 32;
    if fs.free_blocks() < needed {
        // A commit gives back the blocks of files deleted since the last one.
        fs.sync(frame.wall_clock_ns()).map_err(Errno::from)?;
        if fs.free_blocks() < needed {
            return Err(Errno::ENOSPC);
        }
    }
    Ok((end > attr.size && mode & FALLOC_FL_KEEP_SIZE == 0).then_some((file, end)))
}

fn build_select_pollfds(
    nfds: usize,
    read_bits: &[u8],
    write_bits: &[u8],
    except_bits: &[u8],
) -> Vec<PollFd> {
    let mut pfds = Vec::new();
    for fd in 0..nfds {
        let byte = fd / 8;
        let bit = 1u8 << (fd % 8);
        let mut ev = 0i16;
        if read_bits.get(byte).is_some_and(|b| (b & bit) != 0) {
            ev |= POLLIN as i16;
        }
        if write_bits.get(byte).is_some_and(|b| (b & bit) != 0) {
            ev |= POLLOUT as i16;
        }
        if except_bits.get(byte).is_some_and(|b| (b & bit) != 0) {
            ev |= 0x0002i16; // POLLPRI
        }
        if ev != 0 {
            pfds.push(PollFd {
                fd: fd as i32,
                events: ev,
                revents: 0,
            });
        }
    }
    pfds
}

type SelectOutput = (Vec<u8>, Vec<u8>, Vec<u8>, usize);

fn build_select_output(nbytes: usize, pfds: &[PollFd]) -> Result<SelectOutput, Errno> {
    let mut out_r = alloc::vec![0u8; nbytes];
    let mut out_w = alloc::vec![0u8; nbytes];
    let mut out_e = alloc::vec![0u8; nbytes];
    let mut total = 0usize;
    for pfd in pfds {
        let rev = pfd.revents as u16 as u32;
        if (rev & POLLNVAL) != 0 {
            return Err(Errno::EBADF);
        }
        let fd = pfd.fd as usize;
        let byte = fd / 8;
        let bit = 1u8 << (fd % 8);
        let req = pfd.events as u16 as u32;
        if (req & POLLIN) != 0 && (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
            out_r[byte] |= bit;
            total += 1;
        }
        if (req & POLLOUT) != 0 && (rev & (POLLOUT | POLLHUP | POLLERR)) != 0 {
            out_w[byte] |= bit;
            total += 1;
        }
        if (req & 0x0002u32) != 0 && (rev & (0x0002u32 | POLLERR)) != 0 {
            out_e[byte] |= bit;
            total += 1;
        }
    }
    Ok((out_r, out_w, out_e, total))
}

fn eval_poll_fds(
    fds: &FDTable,
    pipes: &PipeTable,
    events: &EventObjects,
    epolls: &EpollTable,
    sockets: Option<&SocketTable<BoxedSocketStack>>,
    pfds: &mut [PollFd],
) -> usize {
    let mut ready_count = 0usize;
    for pfd in pfds.iter_mut() {
        pfd.revents = 0;
        if pfd.fd < 0 {
            continue;
        }
        let Ok(ofd) = fds.get(pfd.fd) else {
            pfd.revents = POLLNVAL as i16;
            ready_count += 1;
            continue;
        };
        let avail = match ofd.kind {
            OfdKind::Stdin => PollEvents::from_bits_truncate(POLLIN),
            OfdKind::Stdout | OfdKind::Stderr => PollEvents::from_bits_truncate(POLLOUT),
            OfdKind::File(_) | OfdKind::Dir(_) | OfdKind::Custom(_) => {
                PollEvents::from_bits_truncate(POLLIN | POLLOUT)
            }
            OfdKind::Pipe(_) => pipes
                .readiness_for_fd(fds, pfd.fd)
                .unwrap_or(PollEvents::from_bits_truncate(POLLERR)),
            OfdKind::EventFd(_)
            | OfdKind::TimerFd(_)
            | OfdKind::Inotify(_)
            | OfdKind::Pty(_)
            | OfdKind::Unix(_) => events
                .readiness_for_fd(fds, pfd.fd)
                .unwrap_or(PollEvents::from_bits_truncate(POLLERR)),
            OfdKind::Epoll(_) => epolls
                .readiness_for_fd(fds, pfd.fd)
                .unwrap_or(PollEvents::from_bits_truncate(POLLERR)),
            OfdKind::Socket(_) => sockets
                .map(|s| {
                    s.readiness_for_fd(fds, pfd.fd)
                        .unwrap_or(PollEvents::from_bits_truncate(POLLERR))
                })
                .unwrap_or(PollEvents::from_bits_truncate(POLLERR)),
        };
        let req = (pfd.events as u16 as u32) | POLLERR | POLLHUP | POLLNVAL;
        let rev = avail.bits() & req;
        if rev != 0 {
            pfd.revents = rev as i16;
            ready_count += 1;
        }
    }
    ready_count
}

#[allow(clippy::too_many_arguments)]
fn attach_poll_waiters(
    fds: &FDTable,
    pipes: &mut PipeTable,
    events: &mut EventObjects,
    epolls: &mut EpollTable,
    sockets: Option<&mut SocketTable<BoxedSocketStack>>,
    pfds: &[PollFd],
    tid: TaskId,
) {
    let mut sockets = sockets;
    for pfd in pfds {
        if pfd.fd < 0 {
            continue;
        }
        let Ok(ofd) = fds.get(pfd.fd) else {
            continue;
        };
        let interest =
            PollEvents::from_bits_truncate((pfd.events as u16 as u32) | POLLERR | POLLHUP);
        match ofd.kind {
            OfdKind::Pipe(_) => {
                if let Ok(q) = pipes.wait_queue_mut_for_fd(fds, pfd.fd) {
                    q.add_waiter(tid, interest);
                }
            }
            kind if EventObjects::owns_kind(kind) => {
                if let Ok(q) = events.wait_queue_mut_for_fd(fds, pfd.fd) {
                    q.add_waiter(tid, interest);
                }
            }
            OfdKind::Epoll(_) => {
                if let Ok(q) = epolls.wait_queue_mut_for_fd(fds, pfd.fd) {
                    q.add_waiter(tid, interest);
                }
            }
            OfdKind::Socket(_) => {
                if let Some(s) = sockets.as_deref_mut() {
                    if let Ok(q) = s.wait_queue_mut_for_fd(fds, pfd.fd) {
                        q.add_waiter(tid, interest);
                    }
                }
            }
            _ => {}
        }
    }
}

fn detach_poll_waiters(
    _fds: &FDTable,
    pipes: &mut PipeTable,
    events: &mut EventObjects,
    epolls: &mut EpollTable,
    sockets: Option<&mut SocketTable<BoxedSocketStack>>,
    tid: TaskId,
) {
    pipes.remove_waiter(tid);
    events.remove_waiter(tid);
    epolls.remove_waiter(tid);
    if let Some(s) = sockets {
        s.remove_waiter(tid);
    }
}

struct KernelOfdHook<'a> {
    pseudo_fs: &'a mut PseudoFs,
    pipes: &'a mut PipeTable,
    events: &'a mut EventObjects,
    epolls: &'a mut EpollTable,
    sockets: Option<&'a mut SocketTable<BoxedSocketStack>>,
    sched: &'a mut Scheduler,
    file_locks: &'a mut FileLockTable,
}

impl OfdRefHook for KernelOfdHook<'_> {
    fn retain_ofd(&mut self, ofd: &OpenFileDesc) -> Result<(), Errno> {
        match ofd.kind {
            OfdKind::Pipe(_) => self.pipes.retain_ofd(ofd),
            OfdKind::EventFd(_)
            | OfdKind::TimerFd(_)
            | OfdKind::Inotify(_)
            | OfdKind::Pty(_)
            | OfdKind::Unix(_) => self.events.retain_ofd(ofd),
            OfdKind::Epoll(_) => self.epolls.retain_ofd(ofd),
            OfdKind::Socket(_) => {
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                sockets.retain_ofd(ofd)
            }
            OfdKind::Custom(_) => self.pseudo_fs.retain_ofd(ofd),
            OfdKind::File(_) | OfdKind::Dir(_) => {
                self.file_locks.retain_ofd(ofd.lock_id);
                Ok(())
            }
            OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => Ok(()),
        }
    }

    fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        match ofd.kind {
            OfdKind::Pipe(_) => {
                let _ = self
                    .pipes
                    .release_ofd_with_hook(ofd, self.sched, self.epolls);
                let _ = self.epolls.flush_wakeups(self.sched);
            }
            OfdKind::EventFd(_)
            | OfdKind::TimerFd(_)
            | OfdKind::Inotify(_)
            | OfdKind::Pty(_)
            | OfdKind::Unix(_) => {
                self.events.release_ofd(ofd);
            }
            OfdKind::Epoll(_) => {
                let mut src = CombinedEpollSource {
                    pipes: self.pipes,
                    events: self.events,
                    sockets: self.sockets.as_deref_mut(),
                };
                let _ = self.epolls.release_ofd(ofd, &mut src);
            }
            OfdKind::Socket(_) => {
                if let Some(sockets) = self.sockets.as_deref_mut() {
                    sockets.release_ofd_with_hook(ofd, Some(self.sched), self.epolls);
                    let _ = self.epolls.flush_wakeups(self.sched);
                }
            }
            OfdKind::Custom(_) => self.pseudo_fs.release_ofd(ofd),
            OfdKind::File(handle) | OfdKind::Dir(handle) => {
                for wtid in self.file_locks.release_ofd(handle, ofd.lock_id) {
                    let _ = self.sched.enqueue(wtid);
                }
                if !self.file_locks.is_ofd_live(ofd.lock_id) {
                    let event = if ofd.flags().is_writable() {
                        IN_CLOSE_WRITE
                    } else {
                        IN_CLOSE_NOWRITE
                    };
                    self.events.inotify.log_open_file(event, ofd);
                }
            }
            OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => {}
        }
    }
}

struct CombinedEpollSource<'a> {
    pipes: &'a mut PipeTable,
    events: &'a mut EventObjects,
    sockets: Option<&'a mut SocketTable<BoxedSocketStack>>,
}

impl EpollSource for CombinedEpollSource<'_> {
    fn owns_kind(&self, kind: OfdKind) -> bool {
        matches!(kind, OfdKind::Pipe(_))
            || EventObjects::owns_kind(kind)
            || (matches!(kind, OfdKind::Socket(_))
                && self.sockets.as_ref().is_some_and(|s| s.owns_kind(kind)))
    }

    fn readiness_for_fd(&self, fds: &FDTable, fd: i32) -> Result<PollEvents, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::Pipe(_) => self.pipes.readiness_for_fd(fds, fd),
            kind if EventObjects::owns_kind(kind) => self.events.readiness_for_fd(fds, fd),
            OfdKind::Socket(_) => self
                .sockets
                .as_ref()
                .ok_or(Errno::ENODEV)?
                .readiness_for_fd(fds, fd),
            _ => Err(Errno::EINVAL),
        }
    }

    fn attach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
        interest: PollEvents,
    ) -> Result<WaitQueueId, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::Pipe(_) => self.pipes.attach_watcher(fds, fd, watcher_id, interest),
            kind if EventObjects::owns_kind(kind) => {
                self.events.attach_watcher(fds, fd, watcher_id, interest)
            }
            OfdKind::Socket(_) => self
                .sockets
                .as_deref_mut()
                .ok_or(Errno::ENODEV)?
                .attach_watcher(fds, fd, watcher_id, interest),
            _ => Err(Errno::EINVAL),
        }
    }

    fn detach_watcher(
        &mut self,
        fds: &FDTable,
        fd: i32,
        watcher_id: WatcherId,
    ) -> Result<bool, Errno> {
        match fds.get(fd)?.kind {
            OfdKind::Pipe(_) => self.pipes.detach_watcher(fds, fd, watcher_id),
            kind if EventObjects::owns_kind(kind) => {
                self.events.detach_watcher(fds, fd, watcher_id)
            }
            OfdKind::Socket(_) => self
                .sockets
                .as_deref_mut()
                .ok_or(Errno::ENODEV)?
                .detach_watcher(fds, fd, watcher_id),
            _ => Err(Errno::EINVAL),
        }
    }

    fn detach_watcher_by_queue(&mut self, queue_id: WaitQueueId, watcher_id: WatcherId) -> bool {
        self.pipes.detach_watcher_by_queue(queue_id, watcher_id)
            || self.events.detach_watcher_by_queue(queue_id, watcher_id)
            || self
                .sockets
                .as_deref_mut()
                .is_some_and(|s| s.detach_watcher_by_queue(queue_id, watcher_id))
    }
}

/// Reads a validated Linux `struct sockaddr_in` from user memory.
fn read_sockaddr_from_user<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    addr_va: u64,
    addrlen: u32,
) -> Result<net_core::SocketAddrV4, Errno> {
    if addr_va == 0 {
        return Err(Errno::EFAULT);
    }
    if (addrlen as usize) < SOCKADDR_IN_SIZE {
        return Err(Errno::EINVAL);
    }
    let mut raw = [0u8; SOCKADDR_IN_SIZE];
    copy_from_user_chunked(frame, asid, addr_va, &mut raw, |_, _| Ok(()))?;
    SockAddrIn::from_bytes(&raw)?.to_v4()
}

/// Writes a Linux `struct sockaddr_in` and its true length (`16`) to user memory.
fn write_sockaddr_to_user<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    addr_va: u64,
    addrlen_va: u64,
    addr: net_core::SocketAddrV4,
) -> Result<(), Errno> {
    if addr_va == 0 {
        return Ok(());
    }
    if addrlen_va == 0 {
        return Err(Errno::EFAULT);
    }
    let mut len_bytes = [0u8; 4];
    copy_from_user_chunked(frame, asid, addrlen_va, &mut len_bytes, |_, _| Ok(()))?;
    let user_cap = i32::from_le_bytes(len_bytes);
    if user_cap < 0 {
        return Err(Errno::EINVAL);
    }
    let encoded = SockAddrIn::from_v4(addr).to_bytes();
    let copy_len = (user_cap as usize).min(SOCKADDR_IN_SIZE);
    if copy_len > 0 {
        copy_to_user_chunked(frame, asid, addr_va, &encoded[..copy_len], |_, _| Ok(()))?;
    }
    let full_len = (SOCKADDR_IN_SIZE as u32).to_le_bytes();
    copy_to_user_chunked(frame, asid, addrlen_va, &full_len, |_, _| Ok(()))?;
    Ok(())
}

/// Reads an array of `struct iovec` entries for `sendmsg`/`recvmsg`.
fn read_msg_iovecs<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    iov_va: u64,
    iovcnt: u64,
) -> Result<Vec<IoVec>, Errno> {
    let count = usize::try_from(iovcnt).map_err(|_| Errno::EINVAL)?;
    if count > MAX_MSG_IOV {
        return Err(Errno::EINVAL);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut raw = [0u8; 16];
        let ptr = iov_va.checked_add((i as u64) * 16).ok_or(Errno::EFAULT)?;
        copy_from_user_chunked(frame, asid, ptr, &mut raw, |_, _| Ok(()))?;
        let iov_base = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let iov_len = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        out.push(IoVec { iov_base, iov_len });
    }
    Ok(out)
}

/// Validates `msghdr.msg_control` readability when `msg_controllen > 0` (`EFAULT` on bad
/// pointer, `EINVAL` on oversized control buffer).
fn validate_msg_control<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    ctrl_va: u64,
    ctrl_len: u64,
) -> Result<(), Errno> {
    if ctrl_len == 0 {
        return Ok(());
    }
    let len = usize::try_from(ctrl_len).map_err(|_| Errno::EINVAL)?;
    if len > MAX_SOCKET_IO_BYTES {
        return Err(Errno::EINVAL);
    }
    if ctrl_va == 0 {
        return Err(Errno::EFAULT);
    }
    let mut scratch = vec![0u8; len];
    copy_from_user_chunked(frame, asid, ctrl_va, &mut scratch, |_, _| Ok(()))?;
    Ok(())
}

/// Faults in every page of `[user_va, user_va + len)` for writing (handling
/// anonymous `DemandZero`/`CoW` pages AND file-backed `MAP_PRIVATE` CoW/demand
/// pages) so subsequent `copy_to_user_chunked` writes never hit false `-EFAULT`
/// or discard already-consumed IPC state.
#[allow(clippy::too_many_arguments)]
fn ensure_user_writable_any<F: VerifiedFrame, B: BlockIo>(
    frame: &mut F,
    procs: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    as_id: AddrSpaceId,
    asid: u16,
    user_va: u64,
    len: usize,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range(user_va, len)?;
    let last_byte = user_va + (len as u64 - 1);
    let mut page_va = user_va & !(PAGE_SIZE - 1);
    let last_page = last_byte & !(PAGE_SIZE - 1);
    let (_, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EFAULT)?;
    while page_va <= last_page {
        let (prot, has_file_backing, slot) = {
            let vma = vmas.find(page_va).ok_or(Errno::EFAULT)?;
            let slot = vma.page_slot(page_va).ok_or(Errno::EFAULT)?;
            (vma.prot, vma.file_backing.is_some(), slot)
        };
        if !prot.contains(ProtFlags::WRITE) {
            return Err(Errno::EFAULT);
        }
        if has_file_backing {
            match slot {
                crate::vm_mappings::PageSlot::Present { cow: false, .. } => {}
                crate::vm_mappings::PageSlot::Present { cow: true, .. } => {
                    if let FileFaultOutcome::Sigbus { .. } = resolve_file_fault_with_commit(
                        frame,
                        frame_alloc,
                        vmas,
                        file_cache,
                        fs,
                        asid,
                        page_va,
                        0x07, // present | write | user
                    )? {
                        return Err(Errno::EFAULT);
                    }
                }
                crate::vm_mappings::PageSlot::DemandZero => {
                    if let FileFaultOutcome::Sigbus { .. } = resolve_file_fault_with_commit(
                        frame,
                        frame_alloc,
                        vmas,
                        file_cache,
                        fs,
                        asid,
                        page_va,
                        0x06, // write | user
                    )? {
                        return Err(Errno::EFAULT);
                    }
                }
            }
        } else {
            ensure_user_writable_with_cow(
                frame.user_space_mut(),
                frame_alloc,
                vmas,
                asid,
                page_va,
                1,
            )?;
        }
        match page_va.checked_add(PAGE_SIZE) {
            Some(next) => page_va = next,
            None => break,
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn ensure_user_readable_any<F: VerifiedFrame, B: BlockIo>(
    frame: &mut F,
    procs: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    as_id: AddrSpaceId,
    asid: u16,
    user_va: u64,
    len: usize,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range(user_va, len)?;
    let last_byte = user_va + (len as u64 - 1);
    let mut page_va = user_va & !(PAGE_SIZE - 1);
    let last_page = last_byte & !(PAGE_SIZE - 1);
    let (_, vmas, _) = procs.addr_space_mut(as_id).ok_or(Errno::EFAULT)?;
    while page_va <= last_page {
        let (prot, has_file_backing, slot) = {
            let vma = vmas.find(page_va).ok_or(Errno::EFAULT)?;
            let slot = vma.page_slot(page_va).ok_or(Errno::EFAULT)?;
            (vma.prot, vma.file_backing.is_some(), slot)
        };
        if !prot.contains(ProtFlags::READ) {
            return Err(Errno::EFAULT);
        }
        if matches!(slot, crate::vm_mappings::PageSlot::DemandZero) {
            if has_file_backing {
                if let FileFaultOutcome::Sigbus { .. } = resolve_file_fault_with_commit(
                    frame,
                    frame_alloc,
                    vmas,
                    file_cache,
                    fs,
                    asid,
                    page_va,
                    0x04, // read | user
                )? {
                    return Err(Errno::EFAULT);
                }
            } else {
                resolve_page_fault(
                    frame.user_space_mut(),
                    frame_alloc,
                    vmas,
                    asid,
                    page_va,
                    0x04, // read | user
                )?;
            }
        }
        match page_va.checked_add(PAGE_SIZE) {
            Some(next) => page_va = next,
            None => break,
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_cstr_from_user_faulting<F: VerifiedFrame, B: BlockIo>(
    frame: &mut F,
    procs: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    as_id: AddrSpaceId,
    asid: u16,
    user_va: u64,
    max_len: usize,
) -> Result<Vec<u8>, Errno> {
    if user_va == 0 {
        return Err(Errno::EFAULT);
    }
    let mut out = Vec::new();
    let mut cur = user_va;
    let mut buf = [0u8; 64];
    while out.len() <= max_len {
        let page_rem = (PAGE_SIZE - (cur & (PAGE_SIZE - 1))) as usize;
        let max_rem = (max_len + 1) - out.len();
        let take = page_rem.min(max_rem).min(buf.len());
        ensure_user_readable_any(
            frame,
            procs,
            frame_alloc,
            file_cache,
            fs,
            as_id,
            asid,
            cur,
            take,
        )?;
        frame
            .user_space()
            .copy_from_user(asid, cur, &mut buf[..take])
            .map_err(Errno::from)?;
        if let Some(nul) = buf[..take].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..nul]);
            return Ok(out);
        }
        out.extend_from_slice(&buf[..take]);
        cur = cur.checked_add(take as u64).ok_or(Errno::EFAULT)?;
    }
    Err(Errno::ENAMETOOLONG)
}

/// Walks every dying thread's registered robust futex list using the live `VmMapSet` key
/// resolver (preserving `FutexKey::SharedAnon`) strictly before group teardown unmaps memory.
fn walk_robust_lists_for_exit<F: VerifiedFrame>(
    procs: &mut ProcessTable,
    futexes: &mut FutexTable,
    frame: &mut F,
    frame_alloc: &mut FrameAllocator,
    sched: &mut Scheduler,
    tid: TaskId,
    is_group: bool,
) {
    let group_tgid = procs.process(tid).map_or(tid, |r| r.task.tgid);
    let robust_tids: Vec<(TaskId, AddrSpaceId)> = if is_group {
        procs
            .thread_group(group_tgid)
            .map(|g| {
                g.threads
                    .iter()
                    .filter_map(|&t| procs.process(t).map(|r| (t, r.addr_space)))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        procs
            .process(tid)
            .map(|r| alloc::vec![(tid, r.addr_space)])
            .unwrap_or_default()
    };
    for (rtid, ras_id) in robust_tids {
        let Some(mut task_copy) = procs
            .process(rtid)
            .filter(|r| r.task.robust_list_head != 0)
            .map(|r| r.task.clone())
        else {
            continue;
        };
        let Some(mut tmp_vmas) = procs
            .addr_space_mut(ras_id)
            .map(|(_, vmas, _)| core::mem::take(vmas))
        else {
            continue;
        };
        let _ = walk_robust_list_on_exit_with_cow_key_resolver(
            futexes,
            frame.user_space_mut(),
            frame_alloc,
            &mut tmp_vmas,
            sched,
            &mut task_copy,
            |vmas, asid, uaddr| {
                vmas.shared_futex_key(uaddr)
                    .unwrap_or(FutexKey::private(asid, uaddr))
            },
        );
        if let Some((_, vmas, _)) = procs.addr_space_mut(ras_id) {
            *vmas = tmp_vmas;
        }
        if let Some(rec) = procs.process_mut(rtid) {
            rec.task.robust_list_head = task_copy.robust_list_head;
        }
    }
}

/// Pre-resolves `(asid, clear_child_tid) -> FutexKey` while exiting task `VmMapSet`s are still live
/// so `wake_cleared_child_tids_with_key_resolver` preserves `FutexKey::SharedAnon` after teardown.
fn snapshot_clear_child_tid_keys(
    procs: &ProcessTable,
    tid: TaskId,
    is_group: bool,
) -> BTreeMap<(u16, u64), FutexKey> {
    let mut out = BTreeMap::new();
    let Some(rec) = procs.process(tid) else {
        return out;
    };
    let tgid = rec.task.tgid;
    let tids: Vec<TaskId> = if is_group {
        procs
            .thread_group(tgid)
            .map_or_else(|| vec![tid], |g| g.threads.iter().copied().collect())
    } else {
        vec![tid]
    };
    for t in tids {
        let Some(r) = procs.process(t) else {
            continue;
        };
        let ctid = r.task.clear_child_tid;
        if ctid == 0 {
            continue;
        }
        let asid = r.task.asid();
        let key = procs
            .addr_space(r.addr_space)
            .and_then(|(_, vmas, _)| vmas.shared_futex_key(ctid))
            .unwrap_or(FutexKey::private(asid, ctid));
        out.insert((asid, ctid), key);
    }
    out
}

/// Returns when the next timer expires, apart from those of sleeping tasks.
fn next_timer_deadline(
    net_poll_deadline_ns: Option<u64>,
    timerfds: &TimerFdTable,
    process_timers: &ProcessTimers,
) -> Option<u64> {
    let deadlines = [
        net_poll_deadline_ns,
        timerfds.next_deadline_ns(),
        process_timers.next_deadline_ns(),
    ];
    deadlines.into_iter().flatten().min()
}

/// Returns how far the wall clock is ahead of the monotonic clock, which shows `now_ns`.
fn wall_clock_offset_ns<F: VerifiedFrame>(frame: &F, now_ns: u64) -> Result<i64, Errno> {
    let wall_ns = clock_gettime(frame, CLOCK_REALTIME)?
        .to_ns_u128()
        .unwrap_or(now_ns as u128);
    Ok((wall_ns as i128 - now_ns as i128) as i64)
}

/// Writes `info` to `info_va`, unless that is NULL.
#[allow(clippy::too_many_arguments)]
fn write_siginfo<F: VerifiedFrame, B: BlockIo>(
    frame: &mut F,
    procs: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
    file_cache: &mut FilePageCache,
    fs: &mut SnapFs<B>,
    as_id: AddrSpaceId,
    asid: u16,
    info_va: u64,
    info: SigInfo,
) -> Result<(), Errno> {
    if info_va == 0 {
        return Ok(());
    }
    let raw = info.to_le_bytes();
    ensure_user_writable_any(
        frame,
        procs,
        frame_alloc,
        file_cache,
        fs,
        as_id,
        asid,
        info_va,
        raw.len(),
    )?;
    frame
        .user_space_mut()
        .copy_to_user(asid, info_va, &raw)
        .map_err(Errno::from)
}

/// Wakes a blocked task for an ordinary deliverable signal (including parent `SIGCHLD`),
/// calling `FutexTable::interrupt_waiter` while the scheduler task is still `Blocked` so
/// futex queues, sleep timers, enqueue, and `-EINTR` are updated atomically.
fn wake_task_for_deliverable_signal(
    procs: &mut ProcessTable,
    signals: &SignalTable,
    futexes: &mut FutexTable,
    sched: &mut Scheduler,
    pending_syscall: &BTreeMap<TaskId, PendingSyscall>,
    wtid: TaskId,
) {
    // N3: Never wake a blocked task for a masked signal.
    if !has_signal_to_take(procs, signals, wtid) {
        return;
    }
    // Never wake or inject `-EINTR` into a job-control-stopped task (it is frozen at an
    // ordinary instruction, not in an interruptible syscall wait; pending signals remain
    // queued until `SIGCONT` resumes the group).
    if procs
        .process(wtid)
        .is_some_and(|r| signals.is_group_stopped(r.task.tgid))
    {
        return;
    }
    // Prefer `FutexTable::interrupt_waiter` so futex queues, `tid_to_key`,
    // sleep timer, enqueue, and `-EINTR` are all handled atomically.
    if futexes.interrupt_waiter(wtid, sched) {
        if let Some(rec) = procs.process_mut(wtid) {
            rec.task.state = TaskState::Runnable;
            rec.task.regs.rax = Errno::EINTR.to_linux_ret();
        }
        return;
    }
    let is_pending_syscall = pending_syscall.contains_key(&wtid);
    let was_blocked = sched
        .task(wtid)
        .is_some_and(|st| st.state == TaskState::Blocked)
        || procs
            .process(wtid)
            .is_some_and(|rec| rec.task.state == TaskState::Blocked);
    if was_blocked && !is_pending_syscall {
        sched.cancel_sleep(wtid);
    }
    if let Some(rec) = procs.process_mut(wtid) {
        if rec.task.state == TaskState::Blocked {
            rec.task.state = TaskState::Runnable;
            if !is_pending_syscall {
                rec.task.regs.rax = Errno::EINTR.to_linux_ret();
            }
        }
    }
    if let Some(st) = sched.task_mut(wtid) {
        if st.state == TaskState::Blocked {
            st.state = TaskState::Runnable;
            if !is_pending_syscall {
                st.regs.rax = Errno::EINTR.to_linux_ret();
            }
        }
    }
    if was_blocked {
        let _ = sched.enqueue(wtid);
    }
}

/// Makes blocked tasks run again, without interrupting the call that they are blocked in.
fn wake_tasks(
    procs: &mut ProcessTable,
    sched: &mut Scheduler,
    tids: impl IntoIterator<Item = TaskId>,
) {
    for tid in tids {
        let task = procs.process_mut(tid).map(|rec| &mut rec.task);
        for task in task.into_iter().chain(sched.task_mut(tid)) {
            if task.state == TaskState::Blocked {
                task.state = TaskState::Runnable;
            }
        }
        let _ = sched.enqueue(tid);
    }
}

/// Wakes the tasks that a signal resumes or interrupts.
fn wake_signaled_tasks(
    procs: &mut ProcessTable,
    signals: &SignalTable,
    futexes: &mut FutexTable,
    sched: &mut Scheduler,
    pending_syscall: &BTreeMap<TaskId, PendingSyscall>,
    outcome: SignalSendOutcome,
) {
    // Job-control resumes (`SIGCONT`, or `SIGKILL` on a stopped group) must re-enqueue
    // stopped tasks unconditionally, even when `SIGCONT` is blocked in `sigmask`, without
    // injecting `-EINTR` or disturbing unrelated waiters.
    let resumed = outcome.resumed_tids.into_iter();
    wake_tasks(procs, sched, resumed.chain(outcome.woken_waiters));
    let parents = outcome.parent_notifications.into_iter().map(|(tid, _)| tid);
    for wtid in outcome.wake_tids.into_iter().chain(parents) {
        wake_task_for_deliverable_signal(procs, signals, futexes, sched, pending_syscall, wtid);
    }
}

/// Most bytes that go to a terminal at once.
const TERMINAL_WRITE_CHUNK: usize = 2048;

/// The parts of the kernel that reading and writing a terminal needs.
struct TerminalKernel<'a, B: BlockIo> {
    procs: &'a mut ProcessTable,
    frame_alloc: &'a mut FrameAllocator,
    file_cache: &'a mut FilePageCache,
    fs: &'a mut SnapFs<B>,
    ptys: &'a mut PtyTable,
    sched: &'a mut Scheduler,
    pending_syscall: &'a mut BTreeMap<TaskId, PendingSyscall>,
}

impl<B: BlockIo> TerminalKernel<'_, B> {
    /// Goes on with `io`. Returns `None` if it has to wait. `interrupted` is set if a signal ends
    /// the wait.
    fn run_io<F: VerifiedFrame>(
        mut self,
        frame: &mut F,
        task: &mut Task,
        mut io: TerminalIo,
        interrupted: bool,
    ) -> Result<Option<u64>, Errno> {
        let tid = task.tid;
        let nonblock = {
            let fd_table = self.procs.process(tid).ok_or(Errno::ESRCH)?.fd_table;
            let (fds, _) = self.procs.fd_table(fd_table).ok_or(Errno::EBADF)?;
            let ofd = fds.get(io.fd)?;
            // Another thread may have closed the file during the wait.
            if ofd.kind != OfdKind::Pty(io.end) {
                return Err(Errno::EBADF);
            }
            ofd.flags().contains(OpenFlags::NONBLOCK)
        };
        self.ptys.wait_queue_mut(io.end)?.remove_waiter(tid);
        let result = if io.is_read {
            self.read(frame, task, &mut io, nonblock, interrupted)
        } else {
            self.write(frame, task, &mut io, nonblock, interrupted)
        };
        if result != Ok(None) {
            return result;
        }
        let events = if io.is_read {
            PollEvents::READABLE
        } else {
            PollEvents::WRITABLE
        };
        self.ptys
            .wait_queue_mut(io.end)?
            .add_waiter(tid, events | PollEvents::HUP);
        if let Some(deadline_ns) = io.wait.deadline_ns {
            let rem = deadline_ns.saturating_sub(frame.monotonic_ns());
            let ts = TimeSpec {
                tv_sec: (rem / NSEC_PER_SEC) as i64,
                tv_nsec: (rem % NSEC_PER_SEC) as i64,
            };
            let sched = &mut *self.sched;
            sched.sleep_timeout(frame, tid, ts, Errno::ETIMEDOUT)?;
        } else {
            self.sched.block_task(tid)?;
        }
        self.pending_syscall
            .insert(tid, PendingSyscall::TerminalIo(io));
        task.state = TaskState::Blocked;
        Ok(None)
    }

    fn read<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        io: &mut TerminalIo,
        nonblock: bool,
        interrupted: bool,
    ) -> Result<Option<u64>, Errno> {
        let max = io
            .iovs
            .iter()
            .fold(0, |sum: usize, &(_, len)| sum.saturating_add(len));
        let now_ns = frame.monotonic_ns();
        let ptys = &mut *self.ptys;
        let ready = ptys.prepare_read(io.end, max, &mut io.wait, now_ns, nonblock, interrupted)?;
        if ready == Readiness::Wait {
            return Ok(None);
        }
        let as_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.addr_space;
        let mut left = max.min(ptys.readable_len(io.end));
        for &(va, len) in &io.iovs {
            let len = len.min(left);
            ensure_user_writable_any(
                frame,
                self.procs,
                self.frame_alloc,
                self.file_cache,
                self.fs,
                as_id,
                task.asid(),
                va,
                len,
            )?;
            left -= len;
        }
        let data = self.ptys.read(io.end, max);
        let mut left = &data[..];
        for &(va, len) in &io.iovs {
            let (now, later) = left.split_at(len.min(left.len()));
            copy_to_user_chunked(frame, task.asid(), va, now, |_, _| Ok(()))?;
            left = later;
        }
        Ok(Some(data.len() as u64))
    }

    fn write<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        io: &mut TerminalIo,
        nonblock: bool,
        interrupted: bool,
    ) -> Result<Option<u64>, Errno> {
        let as_id = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.addr_space;
        let mut buf = [0u8; TERMINAL_WRITE_CHUNK];
        let stopped = loop {
            // Find what comes after the bytes that are written already.
            let mut skip = io.done;
            let rest = io.iovs.iter().find_map(|&(va, len)| {
                if skip < len {
                    return Some((va.saturating_add(skip as u64), len - skip));
                }
                skip -= len;
                None
            });
            let Some((va, len)) = rest else {
                return Ok(Some(io.done as u64));
            };
            let chunk = &mut buf[..len.min(TERMINAL_WRITE_CHUNK)];
            let copied = ensure_user_readable_any(
                frame,
                self.procs,
                self.frame_alloc,
                self.file_cache,
                self.fs,
                as_id,
                task.asid(),
                va,
                chunk.len(),
            )
            .and_then(|()| copy_from_user_chunked(frame, task.asid(), va, chunk, |_, _| Ok(())));
            match copied.and_then(|_| self.ptys.write(io.end, chunk)) {
                Ok(0) if interrupted => break Errno::EINTR,
                Ok(0) if nonblock => break Errno::EAGAIN,
                Ok(0) => return Ok(None),
                Ok(count) => io.done += count,
                Err(err) => break err,
            }
        };
        match io.done {
            0 => Err(stopped),
            done => Ok(Some(done as u64)),
        }
    }
}

type PendingExit = (
    ExitOutcome,
    Option<TaskId>,
    TaskId,
    BTreeMap<(u16, u64), FutexKey>,
);

struct KernelSyscallDispatch<'a, B: BlockIo, E: EntropySource> {
    fs: &'a mut SnapFs<B>,
    fs_ctx: &'a mut FsContext,
    pseudo_fs: &'a mut PseudoFs,
    frame_alloc: &'a mut FrameAllocator,
    file_cache: &'a mut FilePageCache,
    procs: &'a mut ProcessTable,
    sched: &'a mut Scheduler,
    file_locks: &'a mut FileLockTable,
    signals: &'a mut SignalTable,
    pipes: &'a mut PipeTable,
    events: &'a mut EventObjects,
    process_timers: &'a mut ProcessTimers,
    last_syscall_nr: &'a mut u64,
    epolls: &'a mut EpollTable,
    sockets: Option<&'a mut SocketTable<BoxedSocketStack>>,
    net_poll_deadline_ns: &'a mut Option<u64>,
    futexes: &'a mut FutexTable,
    rseqs: &'a mut RseqTable,
    misc: &'a mut MiscProcessState,
    task_runtime: &'a mut BTreeMap<TaskId, TaskRuntimeState>,
    tg_rusage: &'a mut BTreeMap<TaskId, ThreadGroupRusage>,
    busy_ns: u64,
    fs_infos: &'a mut FsInfoTable,
    entropy: &'a mut E,
    console: &'a ConsoleRingWriter,
    pending_syscall: &'a mut BTreeMap<TaskId, PendingSyscall>,
    pending_exit: &'a mut Option<PendingExit>,
    read_only: bool,
    init_exit_published: &'a mut bool,
    next_xsave_ctx_id: &'a mut u64,
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    /// Returns the time that the threads of a process have run, also those that have ended.
    fn process_cpu_ns(&self, tgid: TaskId) -> u64 {
        let ended = self.tg_rusage.get(&tgid);
        let ended_ns = ended.map_or(0, |usage| usage.exited_threads_cpu_ns);
        let group = self.procs.thread_group(tgid);
        let threads = group.into_iter().flat_map(|group| &group.threads);
        threads.fold(ended_ns, |sum, &tid| {
            sum.saturating_add(self.thread_cpu_ns(tid))
        })
    }

    /// Records the runtime state of a new thread, and when it started.
    fn record_start(&mut self, now_ns: u64, tid: TaskId, mut runtime: TaskRuntimeState) {
        runtime.start_ns = now_ns;
        self.task_runtime.insert(tid, runtime);
        // A thread that is not the first one doesn't have the ID of its process.
        if let Some(group) = self.procs.thread_group_mut(tid) {
            group.start_ns = now_ns;
        }
    }

    fn thread_cpu_ns(&self, tid: TaskId) -> u64 {
        self.task_runtime.get(&tid).map_or(0, |rt| rt.user_cpu_ns)
    }

    /// Reads any clock, also those that measure how long a process or a thread has run.
    fn read_clock<F: VerifiedFrame>(
        &self,
        frame: &F,
        task: &Task,
        clock_id: i32,
    ) -> Result<TimeSpec, Errno> {
        let (is_thread, id) = match clock_id {
            CLOCK_PROCESS_CPUTIME_ID => (false, 0),
            CLOCK_THREAD_CPUTIME_ID => (true, 0),
            // `clock_getcpuclockid` and `pthread_getcpuclockid` make such a number of an ID.
            ..0 if clock_id & 3 != 3 => (clock_id & 4 != 0, !(clock_id >> 3)),
            _ => return clock_gettime(frame, clock_id),
        };
        let own = if is_thread { task.tid } else { task.tgid };
        let id = match id {
            0 => own,
            _ => TaskId::new(id as u32).ok_or(Errno::EINVAL)?,
        };
        let tgid = if is_thread { task.tgid } else { id };
        let group = self.procs.thread_group(tgid).ok_or(Errno::EINVAL)?;
        Ok(TimeSpec::from_ns(if !is_thread {
            self.process_cpu_ns(id)
        } else if group.threads.contains(&id) {
            self.thread_cpu_ns(id)
        } else {
            return Err(Errno::EINVAL);
        }))
    }

    fn ensure_writable<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        user_va: u64,
        len: usize,
    ) -> Result<(), Errno> {
        ensure_user_writable_any(
            frame,
            self.procs,
            self.frame_alloc,
            self.file_cache,
            self.fs,
            as_id,
            asid,
            user_va,
            len,
        )
    }

    fn ensure_readable<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        user_va: u64,
        len: usize,
    ) -> Result<(), Errno> {
        ensure_user_readable_any(
            frame,
            self.procs,
            self.frame_alloc,
            self.file_cache,
            self.fs,
            as_id,
            asid,
            user_va,
            len,
        )
    }

    fn copy_cstr_faulting<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        user_va: u64,
        max_len: usize,
    ) -> Result<Vec<u8>, Errno> {
        copy_cstr_from_user_faulting(
            frame,
            self.procs,
            self.frame_alloc,
            self.file_cache,
            self.fs,
            as_id,
            asid,
            user_va,
            max_len,
        )
    }

    /// Makes `dir` the current directory. `path` is its path as far as it is known: see
    /// [`FsInfo::cwd_path`](crate::runtime_syscalls::FsInfo::cwd_path).
    fn set_cwd(&mut self, fs_info_id: FsInfoId, dir: ObjHandle, path: Vec<u8>) {
        self.fs_ctx.set_cwd(dir);
        if let Some(fi) = self.fs_infos.get_mut(fs_info_id) {
            fi.cwd_handle = dir;
            fi.cwd_path = path;
            fi.pseudo_cwd = None;
        }
    }

    /// Makes a directory of `/dev` or `/proc` the current one.
    fn set_pseudo_cwd(&mut self, fs_info_id: FsInfoId, node: PseudoNode, path: Vec<u8>) {
        let root = self.fs_ctx.root();
        let dir = if node == PseudoNode::DevDir {
            self.fs
                .lookup_path(b"/dev")
                .ok()
                .filter(|e| e.kind == DirEntryKind::Directory)
                .map_or(root, |e| e.handle)
        } else {
            root
        };
        self.set_cwd(fs_info_id, dir, path);
        if let Some(fi) = self.fs_infos.get_mut(fs_info_id) {
            fi.pseudo_cwd = Some(node);
        }
    }

    /// Returns the path of the current directory, given the stored one, which can be out of date.
    fn current_cwd_path(
        &mut self,
        stored: Vec<u8>,
        pseudo_cwd: Option<PseudoNode>,
        fs_info_id: FsInfoId,
    ) -> Result<Vec<u8>, Errno> {
        if pseudo_cwd.is_some() {
            return Ok(stored);
        }
        let (root, cwd) = (self.fs_ctx.root(), self.fs_ctx.cwd());
        if let Ok((entry, real)) = self.fs.lookup_real_path(root, b"/", &stored) {
            if entry.handle == cwd {
                return Ok(real);
            }
        }
        let path = self.fs.dir_path(cwd).map_err(Errno::from)?;
        if let Some(fi) = self.fs_infos.get_mut(fs_info_id) {
            fi.cwd_path.clone_from(&path);
        }
        Ok(path)
    }

    fn is_signal_deliverable(&self, tid: TaskId) -> bool {
        has_signal_to_take(self.procs, self.signals, tid)
    }

    fn apply_signal_send_outcome(&mut self, outcome: SignalSendOutcome) {
        wake_signaled_tasks(
            self.procs,
            self.signals,
            self.futexes,
            self.sched,
            self.pending_syscall,
            outcome,
        );
    }

    fn sync_extra_timer_deadline(&mut self) {
        self.sched.set_extra_timer_deadline(next_timer_deadline(
            *self.net_poll_deadline_ns,
            &self.events.timerfds,
            self.process_timers,
        ));
    }

    /// Reads `N` bytes of user memory.
    fn read_user<F: VerifiedFrame, const N: usize>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        va: u64,
    ) -> Result<[u8; N], Errno> {
        let mut raw = [0u8; N];
        self.ensure_readable(frame, as_id, asid, va, N)?;
        copy_from_user_chunked(frame, asid, va, &mut raw, |_, _| Ok(()))?;
        Ok(raw)
    }

    /// Writes `raw` to user memory.
    fn write_user<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        va: u64,
        raw: &[u8],
    ) -> Result<(), Errno> {
        self.ensure_writable(frame, as_id, asid, va, raw.len())?;
        copy_to_user_chunked(frame, asid, va, raw, |_, _| Ok(()))?;
        Ok(())
    }

    /// Waits until a signal ends the program or has a handler, as `pause` does. `mask` replaces
    /// the signal mask until then, as in `rt_sigsuspend`.
    fn wait_for_signal(
        &mut self,
        task: &mut Task,
        fs_info_id: FsInfoId,
        mask: Option<SigSet>,
    ) -> Result<SyscallOutcome, Errno> {
        let tid = task.tid;
        let saved_sigmask = match mask {
            Some(mask) => {
                let old = self.procs.sigmask(tid)?;
                self.procs.set_sigmask(tid, mask.with_blockable().bits())?;
                Some(old)
            }
            None => None,
        };
        discard_ignored_signals(self.procs, self.signals, tid);
        if self.is_signal_deliverable(tid) {
            self.task_runtime
                .entry(tid)
                .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                .pending_sigmask_restore = saved_sigmask;
            return Err(Errno::EINTR);
        }
        self.sched.block_task(tid)?;
        self.pending_syscall
            .insert(tid, PendingSyscall::SigSuspend { saved_sigmask });
        task.state = TaskState::Blocked;
        Ok(SyscallOutcome::Yield(0))
    }

    /// Reads and validates a user `struct iovec[iovcnt]` array.
    fn read_iovecs<F: VerifiedFrame>(
        frame: &mut F,
        asid: u16,
        iov_va: u64,
        iovcnt: i32,
    ) -> Result<Vec<IoVec>, Errno> {
        if iovcnt < 0 || iovcnt > UIO_MAXIOV as i32 {
            return Err(Errno::EINVAL);
        }
        let count = iovcnt as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let total_bytes = count.checked_mul(IOVEC_SIZE).ok_or(Errno::EINVAL)?;
        let mut raw = vec![0u8; total_bytes];
        copy_from_user_chunked(frame, asid, iov_va, &mut raw, |_, _| Ok(()))?;
        let mut out = Vec::with_capacity(count);
        for chunk in raw.as_chunks::<IOVEC_SIZE>().0 {
            let base = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let len = u64::from_le_bytes([
                chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                chunk[15],
            ]);
            out.push(IoVec {
                iov_base: base,
                iov_len: len,
            });
        }
        Ok(out)
    }

    fn release_ofd(&mut self, ofd: &OpenFileDesc) {
        let mut hook = KernelOfdHook {
            pseudo_fs: self.pseudo_fs,
            pipes: self.pipes,
            events: self.events,
            epolls: self.epolls,
            sockets: self.sockets.as_deref_mut(),
            sched: self.sched,
            file_locks: self.file_locks,
        };
        hook.release_ofd(ofd);
    }

    fn pipe_read_wake(
        &mut self,
        fd_id: FdTableId,
        fd: i32,
        dst: &mut [u8],
    ) -> Result<usize, Errno> {
        let (got, _) = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            self.pipes
                .read_fd_and_wake_with_hook(fds, fd, dst, self.sched, self.epolls)?
        };
        let _ = self.epolls.flush_wakeups(self.sched);
        Ok(got)
    }

    fn pipe_write_wake(&mut self, fd_id: FdTableId, fd: i32, src: &[u8]) -> Result<usize, Errno> {
        let (written, _) = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            self.pipes
                .write_fd_and_wake_with_hook(fds, fd, src, self.sched, self.epolls)
                .map_err(|e| e.errno)?
        };
        let _ = self.epolls.flush_wakeups(self.sched);
        Ok(written)
    }

    fn eventfd_read_wake(
        &mut self,
        fd_id: FdTableId,
        fd: i32,
        dst: &mut [u8; 8],
    ) -> Result<usize, Errno> {
        let (got, _) = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            self.events.eventfds.read_fd_and_wake_with_hook(
                fds,
                fd,
                dst,
                self.sched,
                self.epolls,
            )?
        };
        let _ = self.epolls.flush_wakeups(self.sched);
        Ok(got)
    }

    fn eventfd_write_wake(
        &mut self,
        fd_id: FdTableId,
        fd: i32,
        src: &[u8; 8],
    ) -> Result<usize, Errno> {
        let (written, _) = {
            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
            self.events.eventfds.write_fd_and_wake_with_hook(
                fds,
                fd,
                src,
                self.sched,
                self.epolls,
            )?
        };
        let _ = self.epolls.flush_wakeups(self.sched);
        Ok(written)
    }

    /// Notes for `inotify` what a call that has returned `ret` did to the file behind its
    /// descriptor. Calls that take a path do that themselves.
    fn log_descriptor_events(&mut self, tid: TaskId, args: &SyscallArgs, ret: u64) {
        if !self.events.inotify.has_watches() {
            return;
        }
        let mut fd = args.args[0] as i32;
        let mut truncated = false;
        let event = match args.nr {
            SYS_READ | SYS_READV | SYS_PREAD64 if ret > 0 => IN_ACCESS,
            SYS_WRITE | SYS_WRITEV | SYS_PWRITE64 if ret > 0 => IN_MODIFY,
            SYS_GETDENTS64 => IN_ACCESS,
            SYS_FALLOCATE | SYS_FTRUNCATE => IN_MODIFY,
            SYS_FCHMOD | SYS_FCHOWN => IN_ATTRIB,
            SYS_OPEN | SYS_OPENAT | SYS_CREAT => {
                fd = ret as i32;
                truncated = match args.nr {
                    SYS_OPEN => args.args[1] as u32 & O_TRUNC != 0,
                    SYS_OPENAT => args.args[2] as u32 & O_TRUNC != 0,
                    _ => true,
                };
                IN_OPEN
            }
            _ => return,
        };
        let fd_id = self.procs.process(tid).map(|rec| rec.fd_table);
        let Some((fds, _)) = fd_id.and_then(|id| self.procs.fd_table(id)) else {
            return;
        };
        let Ok(ofd) = fds.get(fd) else {
            return;
        };
        if matches!(args.nr, SYS_FTRUNCATE | SYS_FCHMOD | SYS_FCHOWN) {
            // To Linux, these are changes to the file and not uses of the open file.
            if let Some(event) = FileEvent::of_open_file(event, ofd) {
                self.events.inotify.log(event);
            }
            return;
        }
        self.events.inotify.log_open_file(event, ofd);
        if truncated && ofd.flags().is_writable() {
            self.events.inotify.log_open_file(IN_MODIFY, ofd);
        }
    }

    /// Reads events from the `inotify` object `id`, or blocks.
    #[allow(clippy::too_many_arguments)]
    fn read_inotify<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        as_id: AddrSpaceId,
        fd_id: FdTableId,
        fd: i32,
        id: ObjectId,
        buf_va: u64,
        len: usize,
    ) -> Result<SyscallOutcome, Errno> {
        let len = match self.events.inotify.readable_len(id, len) {
            Err(Errno::EAGAIN) => {
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                if fds.get(fd)?.flags().contains(OpenFlags::NONBLOCK) {
                    return Err(Errno::EAGAIN);
                }
                let queue = self.events.inotify.wait_queue_mut(id)?;
                queue.wait_current(self.sched, PollEvents::IN)?;
                self.pending_syscall
                    .insert(task.tid, PendingSyscall::InotifyRead { fd, buf_va, len });
                task.state = TaskState::Blocked;
                return Ok(SyscallOutcome::Yield(0));
            }
            other => other?,
        };
        self.ensure_writable(frame, as_id, task.asid(), buf_va, len)?;
        let events = self.events.inotify.read(id, len)?;
        copy_to_user_chunked(frame, task.asid(), buf_va, &events, |_, _| Ok(()))?;
        Ok(SyscallOutcome::Return(len as u64))
    }

    /// Reads from a terminal, or writes to it.
    #[allow(clippy::too_many_arguments)]
    fn start_terminal_io<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        fd_id: FdTableId,
        fd: i32,
        end: PtyEnd,
        is_read: bool,
        iovs: Vec<(u64, usize)>,
    ) -> Result<SyscallOutcome, Errno> {
        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
        let flags = fds.get(fd)?.flags();
        if !(if is_read {
            flags.is_readable()
        } else {
            flags.is_writable()
        }) {
            return Err(Errno::EBADF);
        }
        let ptys = &mut self.events.ptys;
        let access = ptys.check_access(self.procs, self.signals, task.tid, end, is_read);
        self.retry_in_foreground(task.tid, access)?;
        let io = TerminalIo {
            fd,
            end,
            is_read,
            iovs,
            done: 0,
            wait: ReadWait::default(),
        };
        let kernel = TerminalKernel {
            procs: self.procs,
            frame_alloc: self.frame_alloc,
            file_cache: self.file_cache,
            fs: self.fs,
            ptys: &mut self.events.ptys,
            sched: self.sched,
            pending_syscall: self.pending_syscall,
        };
        Ok(match kernel.run_io(frame, task, io, false)? {
            Some(count) => SyscallOutcome::Return(count),
            None => SyscallOutcome::Yield(0),
        })
    }

    /// Makes the current call start over after the signal that `access` stands for, if it is
    /// [`Errno::EINTR`]. See [`PtyTable::check_access`].
    fn retry_in_foreground(&mut self, tid: TaskId, access: Result<(), Errno>) -> Result<(), Errno> {
        if access == Err(Errno::EINTR) {
            let retry = PendingSyscall::Interrupted {
                wait: Box::new(PendingSyscall::Retry),
                sigmask: self.procs.sigmask(tid)?,
            };
            self.pending_syscall.insert(tid, retry);
            if let Some(rt) = self.task_runtime.get_mut(&tid) {
                rt.blocked_syscall = Some(*self.last_syscall_nr);
            }
        }
        access
    }

    /// Returns the file in `/dev/pts` that `fd` refers to, if it does.
    fn open_terminal_node(&self, fd_id: FdTableId, fd: i32) -> Result<Option<PseudoNode>, Errno> {
        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
        let node = self.pseudo_fs.node_for_ofd(fds.get(fd)?);
        Ok(node.filter(|node| matches!(node, PseudoNode::DevPts(_))))
    }

    /// Opens one of the terminal files in `/dev`.
    fn open_terminal(
        &mut self,
        task: &Task,
        fd_id: FdTableId,
        node: PseudoNode,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        if !OpenFlags::from_bits_truncate(flags).is_valid_access_mode() {
            return Err(Errno::EINVAL);
        }
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
            return Err(Errno::EEXIST);
        }
        if flags & O_DIRECTORY != 0 {
            return Err(Errno::ENOTDIR);
        }
        let index = match node {
            PseudoNode::DevPts(index) => index,
            PseudoNode::DevTty => self.terminal_of(task.tgid).ok_or(Errno::ENXIO)?.0,
            _ => {
                let index = self.events.ptys.open_master()?;
                let euid = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.creds.euid;
                self.pseudo_fs.add_terminal(index, euid);
                let side = PtySide::Master;
                return self.add_terminal_fd(fd_id, PtyEnd { index, side }, flags);
            }
        };
        self.open_slave(task, fd_id, index, flags)
    }

    fn open_slave(
        &mut self,
        task: &Task,
        fd_id: FdTableId,
        index: u32,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        let privileged = self.procs.process(task.tid).ok_or(Errno::ESRCH)?.creds.euid == 0;
        self.events.ptys.open_slave(index, privileged)?;
        let side = PtySide::Slave;
        let outcome = self.add_terminal_fd(fd_id, PtyEnd { index, side }, flags)?;
        if flags & O_NOCTTY == 0 && OpenFlags::from_bits_truncate(flags).is_readable() {
            let ptys = &mut self.events.ptys;
            ptys.adopt_opened_slave(self.procs, task.tgid, index);
        }
        Ok(outcome)
    }

    fn add_terminal_fd(
        &mut self,
        fd_id: FdTableId,
        end: PtyEnd,
        flags: u32,
    ) -> Result<SyscallOutcome, Errno> {
        let ofd = OpenFileDesc::new(OfdKind::Pty(end), OpenFlags::from_bits_truncate(flags));
        let fd_flags = if flags & O_CLOEXEC != 0 {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        };
        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
        match fds.alloc(ofd, fd_flags) {
            Ok(fd) => Ok(SyscallOutcome::Return(fd as u64)),
            Err(err) => {
                self.events.ptys.release(end);
                Err(err)
            }
        }
    }

    /// Runs an ioctl on a terminal.
    #[allow(clippy::too_many_arguments)]
    fn terminal_ioctl<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &Task,
        as_id: AddrSpaceId,
        fd_id: FdTableId,
        fd: i32,
        end: PtyEnd,
        cmd: u32,
        arg: u64,
    ) -> Result<SyscallOutcome, Errno> {
        if cmd == TIOCGPTPEER && end.side == PtySide::Master {
            return self.open_slave(task, fd_id, end.index, arg as u32);
        }
        let asid = task.asid();
        let (input, output) = ioctl_sizes(cmd);
        let mut data = [0u8; TERMIOS2_SIZE];
        self.ensure_readable(frame, as_id, asid, arg, input)?;
        copy_from_user_chunked(frame, asid, arg, &mut data[..input], |_, _| Ok(()))?;
        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
        let readable = fds.get(fd)?.flags().is_readable();
        let result = self.events.ptys.ioctl(
            self.procs,
            self.signals,
            task.tid,
            end,
            readable,
            cmd,
            arg,
            &mut data,
        );
        self.retry_in_foreground(task.tid, result)?;
        self.write_user(frame, as_id, asid, arg, &data[..output])?;
        Ok(SyscallOutcome::Return(0))
    }

    fn check_rw(&self) -> Result<(), Errno> {
        if self.read_only {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }

    fn copy_str_vec<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        arr_va: u64,
        max_items: usize,
    ) -> Result<Vec<Vec<u8>>, Errno> {
        if arr_va == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for i in 0..max_items {
            let entry_va = arr_va
                .checked_add((i as u64).checked_mul(8).ok_or(Errno::EFAULT)?)
                .ok_or(Errno::EFAULT)?;
            self.ensure_readable(frame, as_id, asid, entry_va, 8)?;
            let ptr = read_user_u64(frame.user_space(), asid, entry_va)?;
            if ptr == 0 {
                return Ok(out);
            }
            let s = self.copy_cstr_faulting(frame, as_id, asid, ptr, MAX_EXEC_PATH_LEN)?;
            out.push(s);
        }
        Err(Errno::E2BIG)
    }

    fn poll_net<F: VerifiedFrame>(&mut self, frame: &mut F) {
        let now_ns = frame.monotonic_ns();
        let outcome = if let Some(sockets) = self.sockets.as_deref_mut() {
            let outcome = sockets.poll_and_wake(now_ns, self.sched, self.epolls);
            let _ = self.epolls.flush_wakeups(self.sched);
            let dl = if sockets.has_active_sockets() {
                outcome
                    .next_poll_delay_ns
                    .map(|d| now_ns.saturating_add(d.max(MIN_NET_POLL_DELAY_NS)))
            } else {
                None
            };
            *self.net_poll_deadline_ns = dl;
            self.sched.set_extra_timer_deadline(dl);
            Some(outcome)
        } else {
            None
        };
        if let Some(o) = outcome {
            if o.rx_notify || o.tx_notify {
                frame.dma_notify(EventMask::VIRTIO_NET.bits());
            }
        }
    }

    /// Validates and faults both `*addrlen_va` (4 B) and `addr_va` (`min(*addrlen_va, 16)` B)
    /// for writing BEFORE accepting a connection or consuming a datagram (`P2-3`).
    #[allow(clippy::too_many_arguments)]
    fn preflight_sockaddr_out<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        as_id: AddrSpaceId,
        asid: u16,
        addr_va: u64,
        addrlen_va: u64,
    ) -> Result<(), Errno> {
        if addr_va == 0 {
            return Ok(());
        }
        if addrlen_va == 0 {
            return Err(Errno::EFAULT);
        }
        let mut len_bytes = [0u8; 4];
        copy_from_user_chunked(frame, asid, addrlen_va, &mut len_bytes, |_, _| Ok(()))?;
        let user_cap = i32::from_le_bytes(len_bytes);
        if user_cap < 0 {
            return Err(Errno::EINVAL);
        }
        self.ensure_writable(frame, as_id, asid, addrlen_va, 4)?;
        let copy_len = (user_cap as usize).min(SOCKADDR_IN_SIZE);
        if copy_len > 0 {
            self.ensure_writable(frame, as_id, asid, addr_va, copy_len)?;
        }
        Ok(())
    }

    fn close_fd_dispatch(&mut self, fd_id: FdTableId, tgid: TaskId, fd: i32) -> Result<u64, Errno> {
        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
        let kind = fds.get(fd)?.kind;
        match kind {
            OfdKind::File(handle) => {
                let closed = fds.close(fd)?;
                for wtid in self.file_locks.release_pid(handle, tgid) {
                    let _ = self.sched.enqueue(wtid);
                }
                if let Some(ofd) = closed {
                    self.release_ofd(&ofd);
                }
            }
            OfdKind::Dir(_) | OfdKind::Inotify(_) | OfdKind::Pty(_) | OfdKind::Unix(_) => {
                if let Some(ofd) = fds.close(fd)? {
                    self.release_ofd(&ofd);
                }
            }
            OfdKind::Pipe(_) => {
                let _ = self
                    .pipes
                    .close_fd_with_hook(fds, fd, self.sched, self.epolls)?;
                let _ = self.epolls.flush_wakeups(self.sched);
            }
            OfdKind::EventFd(_) => {
                let _ = self.events.eventfds.close_fd(fds, fd)?;
            }
            OfdKind::TimerFd(_) => {
                let _ = self.events.timerfds.close_fd(fds, fd)?;
                self.sync_extra_timer_deadline();
            }
            OfdKind::Epoll(_) => {
                let mut src = CombinedEpollSource {
                    pipes: self.pipes,
                    events: self.events,
                    sockets: self.sockets.as_deref_mut(),
                };
                let _ = self.epolls.close_fd(fds, fd, &mut src)?;
            }
            OfdKind::Socket(_) => {
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                sockets.close_fd_with_hook(fds, fd, Some(self.sched), self.epolls)?;
                let _ = self.epolls.flush_wakeups(self.sched);
            }
            OfdKind::Custom(_) => {
                let _ = self.pseudo_fs.try_close_fd(fds, fd)?;
            }
            OfdKind::Stdin | OfdKind::Stdout | OfdKind::Stderr => {
                let _ = fds.close(fd)?;
            }
        }
        Ok(0)
    }

    /// Saves what processes have written to shared mappings of `file`, before a call that reads or
    /// changes it.
    fn save_shared_pages<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        file: Option<ObjHandle>,
    ) -> Result<(), Errno> {
        let now_ns = frame.wall_clock_ns();
        let shared = &mut self.file_cache.shared;
        shared.save(self.procs, frame.user_space_mut(), self.fs, now_ns, file)
    }

    /// Prepares for a write to `file`. Returns its size if processes have shared mappings of it,
    /// for [`Self::finish_file_write`].
    fn prepare_file_write<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        file: ObjHandle,
    ) -> Result<Option<u64>, Errno> {
        if !self.file_cache.shared.has_pages_of(file) {
            return Ok(None);
        }
        self.save_shared_pages(frame, Some(file))?;
        let attr = self.fs.getattr(file).map_err(Errno::from)?;
        Ok(Some(attr.size))
    }

    /// Updates memory after `written` bytes that end at offset `end` were written to `file`.
    fn finish_file_write<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        file: ObjHandle,
        old_size: Option<u64>,
        written: u64,
        end: u64,
    ) {
        self.invalidate_file_cache_for_handle(frame, file);
        if let Some(old_size) = old_size {
            // A write behind the old end also fills the gap with zeros.
            let start = end.saturating_sub(written).min(old_size);
            let shared = &mut self.file_cache.shared;
            let _ = shared.reload(frame.user_space_mut(), self.fs, file, start, end);
        }
    }

    /// Updates memory after the size of `file` was set.
    fn finish_file_resize<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        file: ObjHandle,
        old_size: Option<u64>,
    ) {
        self.invalidate_file_cache_for_handle(frame, file);
        let Some(old_size) = old_size else { return };
        if let Ok(attr) = self.fs.getattr(file) {
            let _ = self.file_cache.shared.resize(
                self.procs,
                frame.user_space_mut(),
                self.frame_alloc,
                self.fs,
                file,
                old_size,
                attr.size,
            );
        }
    }

    /// Saves what processes have written to shared mappings of the file of `fd`. Fails if changes
    /// of a process that is gone were lost.
    fn save_for_fsync<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        fd_id: FdTableId,
        fd: i32,
    ) -> Result<(), Errno> {
        let Some(file) = self.regular_file(fd_id, fd) else {
            return Ok(());
        };
        self.save_shared_pages(frame, Some(file))?;
        self.file_cache.shared.take_error(file)
    }

    /// Returns the regular file that `fd` refers to.
    fn regular_file(&self, fd_id: FdTableId, fd: i32) -> Option<ObjHandle> {
        match self.procs.fd_table(fd_id)?.0.get(fd).ok()?.kind {
            OfdKind::File(handle) => Some(handle),
            _ => None,
        }
    }

    /// Returns the offset of `fd`.
    fn file_offset(&self, fd_id: FdTableId, fd: i32) -> u64 {
        let fds = self.procs.fd_table(fd_id).map(|(fds, _)| fds);
        fds.and_then(|fds| Some(fds.get(fd).ok()?.offset()))
            .unwrap_or(0)
    }

    fn invalidate_file_cache_for_handle<F: VerifiedFrame>(&mut self, frame: &mut F, h: ObjHandle) {
        let _ = self
            .file_cache
            .invalidate_file(h, frame.user_space_mut(), self.frame_alloc);
    }

    /// Returns the number of the controlling terminal of `tgid`, and its foreground process group.
    fn terminal_of(&self, tgid: TaskId) -> Option<(u32, Option<TaskId>)> {
        let index = self.procs.thread_group(tgid)?.terminal?;
        Some((index, self.events.ptys.foreground(index)))
    }
}

impl<F: VerifiedFrame, B: BlockIo, E: EntropySource> SyscallHandler<F>
    for KernelSyscallDispatch<'_, B, E>
{
    fn handle_syscall(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        let mut result = self.run_syscall(frame, task, args);
        if matches!(result, Err(Errno::LeavesFs)) {
            // Nothing has happened yet. Without the reports, `classify_at_path` finds the link.
            self.fs.report_exits(false);
            result = self.run_syscall(frame, task, args);
            self.fs.report_exits(true);
        }
        let outcome = result?;
        if let SyscallOutcome::Return(ret) = outcome {
            self.log_descriptor_events(task.tid, args, ret);
        }
        Ok(outcome)
    }
}

impl<B: BlockIo, E: EntropySource> KernelSyscallDispatch<'_, B, E> {
    fn run_syscall<F: VerifiedFrame>(
        &mut self,
        frame: &mut F,
        task: &mut Task,
        args: &SyscallArgs,
    ) -> Result<SyscallOutcome, Errno> {
        let tid = task.tid;
        *self.last_syscall_nr = args.nr;
        // Sync live register frame and task pointers into ProcessTable before any
        // ProcessTable-backed syscall (`fork`, `clone`, `clone3`, `rt_sigreturn`, etc.).
        let (as_id, fd_id, sighand_id, creds, ppid) = {
            let rec = self.procs.process_mut(tid).ok_or(Errno::ESRCH)?;
            rec.task.regs = task.regs;
            rec.task.clear_child_tid = task.clear_child_tid;
            rec.task.robust_list_head = task.robust_list_head;
            (
                rec.addr_space,
                rec.fd_table,
                rec.sighand,
                rec.creds,
                rec.ppid,
            )
        };
        let asid = task.asid();
        let (cwd_path, pseudo_cwd, fs_info_id) = {
            let fi_id = self
                .task_runtime
                .get(&tid)
                .map_or(crate::runtime_syscalls::FsInfoId(1), |rt| rt.fs_info);
            if let Some(fi) = self.fs_infos.get(fi_id) {
                self.fs_ctx.set_cwd(fi.cwd_handle);
                self.fs_ctx.set_umask(fi.umask);
                (fi.cwd_path.clone(), fi.pseudo_cwd, fi_id)
            } else {
                (alloc::vec![b'/'], None, fi_id)
            }
        };
        self.fs_ctx.set_credentials(creds.euid, creds.egid);
        let caller = Caller {
            tid,
            tgid: task.tgid,
            addr_space: as_id,
            fd_table: fd_id,
            cwd_path: &cwd_path,
            pseudo_cwd,
        };

        match args.nr {
            // --- Exit / Process termination ---
            SYS_EXIT => {
                let status = args.args[0] as i32;
                let last_init_thread = task.tgid == init_pid()
                    && self
                        .procs
                        .thread_group(init_pid())
                        .is_none_or(|g| g.threads.len() <= 1);
                if last_init_thread && !*self.init_exit_published {
                    let outcome =
                        sys_exit_init(frame, task, self.console, status).map_err(Errno::from)?;
                    *self.init_exit_published = true;
                    return Ok(outcome);
                }
                Ok(sys_exit(task, status))
            }
            SYS_EXIT_GROUP => {
                let status = args.args[0] as i32;
                if task.tgid == init_pid() && !*self.init_exit_published {
                    let outcome = sys_exit_group_init(frame, task, self.console, status)
                        .map_err(Errno::from)?;
                    *self.init_exit_published = true;
                    return Ok(outcome);
                }
                Ok(sys_exit_group(task, status))
            }

            // --- Read / Write / Vector I/O routed by OfdKind ---
            SYS_READ => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                let n = match kind {
                    OfdKind::Stdin => {
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        sys_read_stdin(fds, fd, buf_va, len)?
                    }
                    OfdKind::File(handle) => {
                        let readable = self
                            .procs
                            .fd_table(fd_id)
                            .ok_or(Errno::EBADF)?
                            .0
                            .get(fd)?
                            .flags()
                            .is_readable();
                        if !readable {
                            return Err(Errno::EBADF);
                        }
                        if len == 0 {
                            0
                        } else {
                            self.save_shared_pages(frame, Some(handle))?;
                            let file_size = self.fs.getattr(handle).map_err(Errno::from)?.size;
                            let mut total = 0u64;
                            let mut rem_len = len;
                            let mut cur_va = buf_va;
                            while rem_len > 0 {
                                let off = self
                                    .procs
                                    .fd_table(fd_id)
                                    .ok_or(Errno::EBADF)?
                                    .0
                                    .get(fd)?
                                    .offset();
                                let avail = usize::try_from(file_size.saturating_sub(off))
                                    .unwrap_or(usize::MAX);
                                if avail == 0 {
                                    break;
                                }
                                let chunk =
                                    rem_len.min(avail).min(crate::file_syscalls::MAX_IO_CHUNK);
                                if let Err(err) =
                                    self.ensure_writable(frame, as_id, asid, cur_va, chunk)
                                {
                                    if total > 0 {
                                        break;
                                    }
                                    return Err(err);
                                }
                                let (fds, _) =
                                    self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                                let got = match sys_read_file(
                                    frame, task, fds, self.fs, fd, cur_va, chunk,
                                ) {
                                    Ok(g) => g,
                                    Err(err) => {
                                        if total > 0 {
                                            break;
                                        }
                                        return Err(err);
                                    }
                                };
                                if got == 0 {
                                    break;
                                }
                                total = total.saturating_add(got);
                                cur_va = cur_va.saturating_add(got);
                                rem_len = rem_len.saturating_sub(got as usize);
                                if (got as usize) < chunk {
                                    break;
                                }
                            }
                            total
                        }
                    }
                    OfdKind::Pipe(_) => {
                        let chunk = len.min(64 * 1024);
                        self.ensure_writable(frame, as_id, asid, buf_va, chunk)?;
                        let mut kbuf = vec![0u8; chunk];
                        let res = {
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            self.pipes.read_fd_for_task_with_hook(
                                fds,
                                fd,
                                &mut kbuf,
                                self.sched,
                                self.epolls,
                            )?
                        };
                        let _ = self.epolls.flush_wakeups(self.sched);
                        match res.0 {
                            IoResult::Completed(got) => {
                                copy_to_user_chunked(frame, asid, buf_va, &kbuf[..got], |_, _| {
                                    Ok(())
                                })?;
                                got as u64
                            }
                            IoResult::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::PipeRead {
                                        fd,
                                        buf_va,
                                        len: chunk,
                                    },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::EventFd(_) => {
                        if len < 8 {
                            return Err(Errno::EINVAL);
                        }
                        self.ensure_writable(frame, as_id, asid, buf_va, 8)?;
                        let mut kbuf = [0u8; 8];
                        let res = {
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            self.events.eventfds.read_fd_for_task_with_hook(
                                fds,
                                fd,
                                &mut kbuf,
                                self.sched,
                                self.epolls,
                            )?
                        };
                        let _ = self.epolls.flush_wakeups(self.sched);
                        match res.0 {
                            IoResult::Completed(got) => {
                                copy_to_user_chunked(frame, asid, buf_va, &kbuf[..got], |_, _| {
                                    Ok(())
                                })?;
                                got as u64
                            }
                            IoResult::Blocked => {
                                self.pending_syscall
                                    .insert(tid, PendingSyscall::EventFdRead { fd, buf_va });
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Inotify(id) => {
                        return self.read_inotify(frame, task, as_id, fd_id, fd, id, buf_va, len);
                    }
                    OfdKind::TimerFd(_) => {
                        if len < 8 {
                            return Err(Errno::EINVAL);
                        }
                        self.ensure_writable(frame, as_id, asid, buf_va, 8)?;
                        let now_ns = frame.monotonic_ns();
                        let mut kbuf = [0u8; 8];
                        let res = {
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            self.events.timerfds.read_fd_for_task_with_hook(
                                fds,
                                fd,
                                &mut kbuf,
                                now_ns,
                                self.sched,
                                self.epolls,
                            )?
                        };
                        let _ = self.epolls.flush_wakeups(self.sched);
                        self.sync_extra_timer_deadline();
                        match res.0 {
                            IoResult::Completed(got) => {
                                copy_to_user_chunked(frame, asid, buf_va, &kbuf[..got], |_, _| {
                                    Ok(())
                                })?;
                                got as u64
                            }
                            IoResult::Blocked => {
                                self.pending_syscall
                                    .insert(tid, PendingSyscall::TimerFdRead { fd, buf_va });
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Custom(_) => {
                        self.read_pseudo(frame, task, &caller, (fd, buf_va, len), None)?
                    }
                    OfdKind::Socket(_) => {
                        let chunk = len.min(MAX_SOCKET_IO_BYTES);
                        if chunk == 0 {
                            return Ok(SyscallOutcome::Return(0));
                        }
                        self.ensure_writable(frame, as_id, asid, buf_va, chunk)?;
                        let mut kbuf = vec![0u8; chunk];
                        let res = {
                            let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            sockets.sys_recvfrom_for_task(
                                fds,
                                fd,
                                &mut kbuf,
                                0,
                                Some(self.sched),
                            )?
                        };
                        match res {
                            SocketOpOutcome::Ready((got, _)) => {
                                if got > 0 {
                                    copy_to_user_chunked(
                                        frame,
                                        asid,
                                        buf_va,
                                        &kbuf[..got.min(chunk)],
                                        |_, _| Ok(()),
                                    )?;
                                }
                                got as u64
                            }
                            SocketOpOutcome::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::SocketRecv {
                                        fd,
                                        buf_va,
                                        len: chunk,
                                        msg_flags: 0,
                                        src_va: 0,
                                        srclen_va: 0,
                                    },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Pty(end) => {
                        let iovs = vec![(buf_va, len)];
                        return self.start_terminal_io(frame, task, fd_id, fd, end, true, iovs);
                    }
                    OfdKind::Unix(id) => {
                        let iovs = vec![(buf_va, len)];
                        return self.read_or_write_unix(frame, task, fd, id, true, iovs);
                    }
                    OfdKind::Dir(_) => return Err(Errno::EISDIR),
                    OfdKind::Stdout | OfdKind::Stderr | OfdKind::Epoll(_) => {
                        return Err(Errno::EBADF)
                    }
                };
                Ok(SyscallOutcome::Return(n))
            }
            SYS_WRITE => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                let n = match kind {
                    OfdKind::Stdout | OfdKind::Stderr => {
                        self.ensure_readable(frame, as_id, asid, buf_va, len)?;
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        sys_write_stdio(frame, task, fds, self.console, fd, buf_va, len)?
                    }
                    OfdKind::File(handle) => {
                        self.check_rw()?;
                        let (is_append, can_write) = {
                            let ofd = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?.0.get(fd)?;
                            (
                                ofd.flags().contains(crate::fd_table::OpenFlags::APPEND),
                                ofd.flags().is_writable(),
                            )
                        };
                        if !can_write {
                            return Err(Errno::EBADF);
                        }
                        if len == 0 {
                            0
                        } else if is_append {
                            let to_stage = len.min(crate::file_syscalls::MAX_APPEND_STAGE_BYTES);
                            let mut off = 0usize;
                            let mut valid_len = 0usize;
                            while off < to_stage {
                                let chunk =
                                    (to_stage - off).min(crate::file_syscalls::MAX_IO_CHUNK);
                                if let Err(err) = self.ensure_readable(
                                    frame,
                                    as_id,
                                    asid,
                                    buf_va.saturating_add(off as u64),
                                    chunk,
                                ) {
                                    if valid_len > 0 {
                                        break;
                                    }
                                    return Err(err);
                                }
                                valid_len += chunk;
                                off += chunk;
                            }
                            let old_size = self.prepare_file_write(frame, handle)?;
                            let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                            let written =
                                sys_write_file(frame, task, fds, self.fs, fd, buf_va, valid_len)?;
                            let end = self.file_offset(fd_id, fd);
                            self.finish_file_write(frame, handle, old_size, written, end);
                            written
                        } else {
                            let old_size = self.prepare_file_write(frame, handle)?;
                            let mut total = 0u64;
                            let mut rem = len;
                            let mut cur_va = buf_va;
                            while rem > 0 {
                                let chunk = rem.min(crate::file_syscalls::MAX_IO_CHUNK);
                                if let Err(err) =
                                    self.ensure_readable(frame, as_id, asid, cur_va, chunk)
                                {
                                    if total > 0 {
                                        break;
                                    }
                                    return Err(err);
                                }
                                let (fds, _) =
                                    self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                                let w = match sys_write_file(
                                    frame, task, fds, self.fs, fd, cur_va, chunk,
                                ) {
                                    Ok(w) => w,
                                    Err(err) => {
                                        if total > 0 {
                                            break;
                                        }
                                        return Err(err);
                                    }
                                };
                                total = total.saturating_add(w);
                                cur_va = cur_va.saturating_add(w);
                                rem = rem.saturating_sub(w as usize);
                                if (w as usize) < chunk {
                                    break;
                                }
                            }
                            if total > 0 {
                                let end = self.file_offset(fd_id, fd);
                                self.finish_file_write(frame, handle, old_size, total, end);
                            }
                            total
                        }
                    }
                    OfdKind::Pipe(_) => {
                        let chunk = len.min(64 * 1024);
                        self.ensure_readable(frame, as_id, asid, buf_va, chunk)?;
                        let mut kbuf = vec![0u8; chunk];
                        copy_from_user_chunked(frame, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                        let res = {
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            self.pipes
                                .write_fd_for_task_with_hook(
                                    fds,
                                    fd,
                                    &kbuf,
                                    self.sched,
                                    self.epolls,
                                )
                                .map_err(|e| e.errno)?
                        };
                        let _ = self.epolls.flush_wakeups(self.sched);
                        match res.0 {
                            IoResult::Completed(written) => written as u64,
                            IoResult::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::PipeWrite {
                                        fd,
                                        buf_va,
                                        len: chunk,
                                    },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::EventFd(_) => {
                        if len < 8 {
                            return Err(Errno::EINVAL);
                        }
                        self.ensure_readable(frame, as_id, asid, buf_va, 8)?;
                        let mut kbuf = [0u8; 8];
                        copy_from_user_chunked(frame, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                        self.eventfd_write_wake(fd_id, fd, &kbuf)? as u64
                    }
                    OfdKind::Custom(_) => {
                        self.write_pseudo(frame, task, &caller, (fd, buf_va, len))?
                    }
                    OfdKind::Socket(_) => {
                        let chunk = len.min(MAX_SOCKET_IO_BYTES);
                        self.ensure_readable(frame, as_id, asid, buf_va, chunk)?;
                        let mut kbuf = vec![0u8; chunk];
                        copy_from_user_chunked(frame, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                        // P1-2: Poll BEFORE attempting/parking; never poll after parking.
                        self.poll_net(frame);
                        let res = {
                            let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            sockets.sys_sendto_for_task(
                                fds,
                                fd,
                                &kbuf,
                                0,
                                None,
                                Some(self.sched),
                            )?
                        };
                        match res {
                            SocketOpOutcome::Ready(written) => {
                                self.poll_net(frame);
                                written as u64
                            }
                            SocketOpOutcome::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::SocketSend {
                                        fd,
                                        buf_va,
                                        len: chunk,
                                        msg_flags: 0,
                                        dest: None,
                                    },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Pty(end) => {
                        let iovs = vec![(buf_va, len)];
                        return self.start_terminal_io(frame, task, fd_id, fd, end, false, iovs);
                    }
                    OfdKind::Unix(id) => {
                        let iovs = vec![(buf_va, len)];
                        return self.read_or_write_unix(frame, task, fd, id, false, iovs);
                    }
                    OfdKind::Dir(_) => return Err(Errno::EISDIR),
                    OfdKind::Stdin
                    | OfdKind::Epoll(_)
                    | OfdKind::TimerFd(_)
                    | OfdKind::Inotify(_) => return Err(Errno::EBADF),
                };
                Ok(SyscallOutcome::Return(n))
            }
            SYS_READV => {
                let fd = args.args[0] as i32;
                let iov_va = args.args[1];
                let iovcnt = args.args[2] as i32;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                let n = match kind {
                    OfdKind::Stdin => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            let _ = sys_read_stdin(fds, fd, iov.iov_base, l)?;
                        }
                        0
                    }
                    OfdKind::File(handle) => {
                        self.save_shared_pages(frame, Some(handle))?;
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        sys_readv_file(frame, task, fds, self.fs, fd, iov_va, iovcnt)?
                    }
                    OfdKind::Pipe(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            self.ensure_writable(frame, as_id, asid, iov.iov_base, l)?;
                        }
                        let mut total = 0u64;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            if l == 0 {
                                continue;
                            }
                            let chunk = l.min(64 * 1024);
                            let mut kbuf = vec![0u8; chunk];
                            let read_res = self.pipe_read_wake(fd_id, fd, &mut kbuf);
                            match read_res {
                                Ok(got) => {
                                    if got == 0 {
                                        break;
                                    }
                                    copy_to_user_chunked(
                                        frame,
                                        asid,
                                        iov.iov_base,
                                        &kbuf[..got],
                                        |_, _| Ok(()),
                                    )?;
                                    total = total.saturating_add(got as u64);
                                    if got < chunk {
                                        break;
                                    }
                                }
                                Err(Errno::EAGAIN) if total > 0 => break,
                                Err(e) => return Err(e),
                            }
                        }
                        total
                    }
                    OfdKind::EventFd(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let target = iovs.iter().find(|v| v.iov_len > 0).ok_or(Errno::EINVAL)?;
                        if target.iov_len < 8 {
                            return Err(Errno::EINVAL);
                        }
                        self.ensure_writable(frame, as_id, asid, target.iov_base, 8)?;
                        let mut kbuf = [0u8; 8];
                        let got = self.eventfd_read_wake(fd_id, fd, &mut kbuf)?;
                        copy_to_user_chunked(
                            frame,
                            asid,
                            target.iov_base,
                            &kbuf[..got],
                            |_, _| Ok(()),
                        )?;
                        got as u64
                    }
                    OfdKind::Inotify(id) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        // A read may return less than there is room for.
                        let first = iovs.iter().find(|v| v.iov_len > 0);
                        let (buf_va, len) = first.map_or((0, 0), |v| (v.iov_base, v.iov_len));
                        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
                        return self.read_inotify(frame, task, as_id, fd_id, fd, id, buf_va, len);
                    }
                    OfdKind::TimerFd(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let mut iov_slices: Vec<(u64, usize)> = Vec::new();
                        let mut covered = 0usize;
                        for v in &iovs {
                            if v.iov_len == 0 {
                                continue;
                            }
                            let need = 8 - covered;
                            let take = usize::try_from(v.iov_len).unwrap_or(need).min(need);
                            iov_slices.push((v.iov_base, take));
                            covered += take;
                            if covered >= 8 {
                                break;
                            }
                        }
                        if covered < 8 {
                            return Err(Errno::EINVAL);
                        }
                        for &(va, slen) in &iov_slices {
                            self.ensure_writable(frame, as_id, asid, va, slen)?;
                        }
                        let now_ns = frame.monotonic_ns();
                        let mut kbuf = [0u8; 8];
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        let res = self.events.timerfds.read_fd_for_task_with_hook(
                            fds,
                            fd,
                            &mut kbuf,
                            now_ns,
                            self.sched,
                            self.epolls,
                        )?;
                        let _ = self.epolls.flush_wakeups(self.sched);
                        let IoResult::Completed(got) = res.0 else {
                            self.pending_syscall
                                .insert(tid, PendingSyscall::TimerFdReadV { fd, iov_slices });
                            task.state = TaskState::Blocked;
                            return Ok(SyscallOutcome::Yield(0));
                        };
                        let mut pos = 0usize;
                        for &(va, slen) in &iov_slices {
                            if pos >= got {
                                break;
                            }
                            let n = slen.min(got - pos);
                            copy_to_user_chunked(frame, asid, va, &kbuf[pos..pos + n], |_, _| {
                                Ok(())
                            })?;
                            pos += n;
                        }
                        got as u64
                    }
                    OfdKind::Custom(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let mut total = 0u64;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            let buf = (fd, iov.iov_base, l);
                            match self.read_pseudo(frame, task, &caller, buf, None) {
                                Ok(n) => {
                                    total = total.saturating_add(n);
                                    if n < l as u64 {
                                        break;
                                    }
                                }
                                Err(_) if total > 0 => break,
                                Err(err) => return Err(err),
                            }
                        }
                        total
                    }
                    OfdKind::Socket(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        // P2-9: Cap faulted/validated iovec bytes at MAX_SOCKET_IO_BYTES.
                        let mut total_cap = 0usize;
                        for iov in &iovs {
                            let avail = MAX_SOCKET_IO_BYTES.saturating_sub(total_cap);
                            if avail == 0 {
                                break;
                            }
                            let l = usize::try_from(iov.iov_len)
                                .map_err(|_| Errno::EINVAL)?
                                .min(avail);
                            if l > 0 {
                                self.ensure_writable(frame, as_id, asid, iov.iov_base, l)?;
                                total_cap = total_cap.saturating_add(l);
                            }
                        }
                        if total_cap == 0 {
                            return Ok(SyscallOutcome::Return(0));
                        }
                        let mut kbuf = vec![0u8; total_cap];
                        let res = {
                            let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            sockets.sys_recvfrom_detailed_for_task(
                                fds,
                                fd,
                                &mut kbuf,
                                0,
                                Some(self.sched),
                            )?
                        };
                        match res {
                            SocketOpOutcome::Ready(r) => {
                                let mut rem = &kbuf[..r.copy_len];
                                for iov in &iovs {
                                    if rem.is_empty() {
                                        break;
                                    }
                                    let l = usize::try_from(iov.iov_len)
                                        .map_err(|_| Errno::EINVAL)?
                                        .min(rem.len());
                                    if l > 0 {
                                        copy_to_user_chunked(
                                            frame,
                                            asid,
                                            iov.iov_base,
                                            &rem[..l],
                                            |_, _| Ok(()),
                                        )?;
                                        rem = &rem[l..];
                                    }
                                }
                                r.copy_len as u64
                            }
                            SocketOpOutcome::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::SocketReadV { fd, iov_va, iovcnt },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Pty(end) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let iovs = iovs.iter().map(|v| (v.iov_base, v.iov_len as usize));
                        let iovs = iovs.collect();
                        return self.start_terminal_io(frame, task, fd_id, fd, end, true, iovs);
                    }
                    OfdKind::Unix(id) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let iovs: Vec<_> = iovs
                            .iter()
                            .map(|v| (v.iov_base, v.iov_len as usize))
                            .collect();
                        if iovs.iter().all(|&(_, len)| len == 0) {
                            return Ok(SyscallOutcome::Return(0));
                        }
                        return self.read_or_write_unix(frame, task, fd, id, true, iovs);
                    }
                    OfdKind::Dir(_) => return Err(Errno::EISDIR),
                    OfdKind::Stdout | OfdKind::Stderr | OfdKind::Epoll(_) => {
                        return Err(Errno::EBADF)
                    }
                };
                Ok(SyscallOutcome::Return(n))
            }
            SYS_WRITEV => {
                let fd = args.args[0] as i32;
                let iov_va = args.args[1];
                let iovcnt = args.args[2] as i32;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                if !(0..=1024).contains(&iovcnt) {
                    return Err(Errno::EINVAL);
                }
                if iovcnt > 0 {
                    let iov_bytes = (iovcnt as usize).saturating_mul(16);
                    self.ensure_readable(frame, as_id, asid, iov_va, iov_bytes)?;
                    let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                    for iov in &iovs {
                        let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                        if l > 0 {
                            self.ensure_readable(frame, as_id, asid, iov.iov_base, l)?;
                        }
                    }
                }
                let n = match kind {
                    OfdKind::Stdout | OfdKind::Stderr => {
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        sys_writev_stdio(frame, task, fds, self.console, fd, iov_va, iovcnt)?
                    }
                    OfdKind::File(handle) => {
                        self.check_rw()?;
                        let old_size = self.prepare_file_write(frame, handle)?;
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        let written =
                            sys_writev_file(frame, task, fds, self.fs, fd, iov_va, iovcnt)?;
                        let end = self.file_offset(fd_id, fd);
                        self.finish_file_write(frame, handle, old_size, written, end);
                        written
                    }
                    OfdKind::Pipe(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let mut total = 0u64;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            if l == 0 {
                                continue;
                            }
                            let chunk = l.min(64 * 1024);
                            let mut kbuf = vec![0u8; chunk];
                            copy_from_user_chunked(
                                frame,
                                asid,
                                iov.iov_base,
                                &mut kbuf,
                                |_, _| Ok(()),
                            )?;
                            let write_res = self.pipe_write_wake(fd_id, fd, &kbuf);
                            match write_res {
                                Ok(written) => {
                                    total = total.saturating_add(written as u64);
                                    if written < chunk {
                                        break;
                                    }
                                }
                                Err(Errno::EAGAIN) if total > 0 => break,
                                Err(e) => return Err(e),
                            }
                        }
                        total
                    }
                    OfdKind::EventFd(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let target = iovs.iter().find(|v| v.iov_len > 0).ok_or(Errno::EINVAL)?;
                        if target.iov_len < 8 {
                            return Err(Errno::EINVAL);
                        }
                        let mut kbuf = [0u8; 8];
                        copy_from_user_chunked(frame, asid, target.iov_base, &mut kbuf, |_, _| {
                            Ok(())
                        })?;
                        self.eventfd_write_wake(fd_id, fd, &kbuf)? as u64
                    }
                    OfdKind::Custom(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let mut total = 0u64;
                        for iov in &iovs {
                            let l = usize::try_from(iov.iov_len).map_err(|_| Errno::EINVAL)?;
                            let buf = (fd, iov.iov_base, l);
                            match self.write_pseudo(frame, task, &caller, buf) {
                                Ok(n) => {
                                    total = total.saturating_add(n);
                                    if n < l as u64 {
                                        break;
                                    }
                                }
                                Err(_) if total > 0 => break,
                                Err(err) => return Err(err),
                            }
                        }
                        total
                    }
                    OfdKind::Socket(_) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let mut payload = Vec::new();
                        for iov in &iovs {
                            let avail = MAX_SOCKET_IO_BYTES.saturating_sub(payload.len());
                            if avail == 0 {
                                break;
                            }
                            let l = usize::try_from(iov.iov_len)
                                .map_err(|_| Errno::EINVAL)?
                                .min(avail);
                            if l == 0 {
                                continue;
                            }
                            let start = payload.len();
                            payload.resize(start + l, 0);
                            copy_from_user_chunked(
                                frame,
                                asid,
                                iov.iov_base,
                                &mut payload[start..],
                                |_, _| Ok(()),
                            )?;
                        }
                        if payload.is_empty() {
                            return Ok(SyscallOutcome::Return(0));
                        }
                        // P1-2: Poll BEFORE attempting/parking; never poll after parking.
                        self.poll_net(frame);
                        let res = {
                            let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                            let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                            sockets.sys_sendto_for_task(
                                fds,
                                fd,
                                &payload,
                                0,
                                None,
                                Some(self.sched),
                            )?
                        };
                        match res {
                            SocketOpOutcome::Ready(written) => {
                                self.poll_net(frame);
                                written as u64
                            }
                            SocketOpOutcome::Blocked => {
                                self.pending_syscall.insert(
                                    tid,
                                    PendingSyscall::SocketWriteV { fd, iov_va, iovcnt },
                                );
                                task.state = TaskState::Blocked;
                                return Ok(SyscallOutcome::Yield(0));
                            }
                        }
                    }
                    OfdKind::Pty(end) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let iovs = iovs.iter().map(|v| (v.iov_base, v.iov_len as usize));
                        let iovs = iovs.collect();
                        return self.start_terminal_io(frame, task, fd_id, fd, end, false, iovs);
                    }
                    OfdKind::Unix(id) => {
                        let iovs = Self::read_iovecs(frame, asid, iov_va, iovcnt)?;
                        let iovs: Vec<_> = iovs
                            .iter()
                            .map(|v| (v.iov_base, v.iov_len as usize))
                            .collect();
                        if iovs.iter().all(|&(_, len)| len == 0) {
                            return Ok(SyscallOutcome::Return(0));
                        }
                        return self.read_or_write_unix(frame, task, fd, id, false, iovs);
                    }
                    OfdKind::Dir(_) => return Err(Errno::EISDIR),
                    OfdKind::Stdin
                    | OfdKind::Epoll(_)
                    | OfdKind::TimerFd(_)
                    | OfdKind::Inotify(_) => return Err(Errno::EBADF),
                };
                Ok(SyscallOutcome::Return(n))
            }
            SYS_PREAD64 => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let offset = args.args[3] as i64;
                if offset < 0 {
                    return Err(Errno::EINVAL);
                }
                let ofd = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?.0.get(fd)?;
                let (kind, readable) = (ofd.kind, ofd.flags().is_readable());
                let handle = match kind {
                    OfdKind::File(handle) => handle,
                    OfdKind::Custom(_) => {
                        let buf = (fd, buf_va, len);
                        let read = self.read_pseudo(frame, task, &caller, buf, Some(offset as u64));
                        return Ok(SyscallOutcome::Return(read?));
                    }
                    _ => return Err(Errno::ESPIPE),
                };
                if !readable {
                    return Err(Errno::EBADF);
                }
                if len == 0 {
                    return Ok(SyscallOutcome::Return(0));
                }
                self.save_shared_pages(frame, Some(handle))?;
                let file_size = self.fs.getattr(handle).map_err(Errno::from)?.size;
                let mut total = 0u64;
                let mut rem_len = len;
                let mut cur_va = buf_va;
                let mut cur_off = offset as u64;
                while rem_len > 0 {
                    let avail =
                        usize::try_from(file_size.saturating_sub(cur_off)).unwrap_or(usize::MAX);
                    if avail == 0 {
                        break;
                    }
                    let chunk = rem_len.min(avail).min(crate::file_syscalls::MAX_IO_CHUNK);
                    if let Err(err) = self.ensure_writable(frame, as_id, asid, cur_va, chunk) {
                        if total > 0 {
                            break;
                        }
                        return Err(err);
                    }
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    let got = match sys_pread64(
                        frame,
                        task,
                        fds,
                        self.fs,
                        fd,
                        cur_va,
                        chunk,
                        cur_off as i64,
                    ) {
                        Ok(g) => g,
                        Err(err) => {
                            if total > 0 {
                                break;
                            }
                            return Err(err);
                        }
                    };
                    if got == 0 {
                        break;
                    }
                    total = total.saturating_add(got);
                    cur_va = cur_va.saturating_add(got);
                    cur_off = cur_off.saturating_add(got);
                    rem_len = rem_len.saturating_sub(got as usize);
                    if (got as usize) < chunk {
                        break;
                    }
                }
                Ok(SyscallOutcome::Return(total))
            }
            SYS_PWRITE64 => {
                self.check_rw()?;
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let offset = args.args[3] as i64;
                if offset < 0 {
                    return Err(Errno::EINVAL);
                }
                let (handle, can_write) = {
                    let ofd = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?.0.get(fd)?;
                    let OfdKind::File(handle) = ofd.kind else {
                        return Err(Errno::ESPIPE);
                    };
                    (handle, ofd.flags().is_writable())
                };
                if !can_write {
                    return Err(Errno::EBADF);
                }
                if len == 0 {
                    return Ok(SyscallOutcome::Return(0));
                }
                let old_size = self.prepare_file_write(frame, handle)?;
                let mut total = 0u64;
                let mut rem = len;
                let mut cur_va = buf_va;
                let mut cur_off = offset as u64;
                while rem > 0 {
                    let chunk = rem.min(crate::file_syscalls::MAX_IO_CHUNK);
                    if let Err(err) = self.ensure_readable(frame, as_id, asid, cur_va, chunk) {
                        if total > 0 {
                            break;
                        }
                        return Err(err);
                    }
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    let w = match sys_pwrite64(
                        frame,
                        task,
                        fds,
                        self.fs,
                        fd,
                        cur_va,
                        chunk,
                        cur_off as i64,
                    ) {
                        Ok(w) => w,
                        Err(err) => {
                            if total > 0 {
                                break;
                            }
                            return Err(err);
                        }
                    };
                    total = total.saturating_add(w);
                    cur_va = cur_va.saturating_add(w);
                    cur_off = cur_off.saturating_add(w);
                    rem = rem.saturating_sub(w as usize);
                    if (w as usize) < chunk {
                        break;
                    }
                }
                if total > 0 {
                    self.finish_file_write(frame, handle, old_size, total, cur_off);
                }
                Ok(SyscallOutcome::Return(total))
            }

            // --- File / Directory operations ---
            SYS_OPEN | SYS_OPENAT | SYS_CREAT => self.open_call(frame, task, &caller, args),
            SYS_CLOSE => {
                let n = self.close_fd_dispatch(fd_id, task.tgid, args.args[0] as i32)?;
                Ok(SyscallOutcome::Return(n))
            }
            SYS_LSEEK => {
                let fd = args.args[0] as i32;
                let offset = args.args[1] as i64;
                let whence = args.args[2] as i32;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                let pos = match kind {
                    OfdKind::Custom(_) => {
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        self.pseudo_fs
                            .try_lseek_fd(fds, fd, offset, whence)?
                            .ok_or(Errno::ESPIPE)?
                    }
                    OfdKind::File(_) | OfdKind::Dir(_) => {
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        sys_lseek(fds, self.fs, fd, offset, whence)?
                    }
                    _ => return Err(Errno::ESPIPE),
                };
                Ok(SyscallOutcome::Return(pos))
            }
            SYS_STAT | SYS_LSTAT | SYS_FSTAT | SYS_NEWFSTATAT | SYS_STATX => {
                self.stat_call(frame, task, &caller, args)
            }
            SYS_GETDENTS64 => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let buf_len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let kind = self
                    .procs
                    .fd_table(fd_id)
                    .ok_or(Errno::EBADF)?
                    .0
                    .get(fd)?
                    .kind;
                let n = match kind {
                    OfdKind::Custom(_) => {
                        self.list_pseudo(frame, task, &caller, (fd, buf_va, buf_len))?
                    }
                    _ => {
                        if buf_len > 0 {
                            self.ensure_writable(frame, as_id, asid, buf_va, buf_len)?;
                        }
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        sys_getdents64(frame, task, fds, self.fs, fd, buf_va, buf_len)?
                    }
                };
                Ok(SyscallOutcome::Return(n))
            }
            SYS_FSYNC => {
                self.save_for_fsync(frame, fd_id, args.args[0] as i32)?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_fsync(
                    frame,
                    fds,
                    self.fs,
                    args.args[0] as i32,
                )?))
            }
            SYS_FDATASYNC => {
                self.save_for_fsync(frame, fd_id, args.args[0] as i32)?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_fdatasync(
                    frame,
                    fds,
                    self.fs,
                    args.args[0] as i32,
                )?))
            }
            SYS_TRUNCATE => self.truncate_call(frame, task, &caller, args.args[0], args.args[1]),
            SYS_FTRUNCATE => {
                self.check_rw()?;
                let fd = args.args[0] as i32;
                let file = self.regular_file(fd_id, fd);
                let old_size = match file {
                    Some(file) => self.prepare_file_write(frame, file)?,
                    None => None,
                };
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let n = sys_ftruncate(frame, fds, self.fs, fd, args.args[1] as i64)?;
                if let Some(file) = file {
                    self.finish_file_resize(frame, file, old_size);
                }
                Ok(SyscallOutcome::Return(n))
            }
            SYS_FALLOCATE => {
                self.check_rw()?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let [fd, mode, offset, len, ..] = args.args;
                let new_size = check_fallocate(
                    frame,
                    fds,
                    self.fs,
                    fd as i32,
                    mode as i32,
                    offset as i64,
                    len as i64,
                )?;
                if let Some((file, size)) = new_size {
                    let old_size = self.prepare_file_write(frame, file)?;
                    self.fs
                        .truncate(file, size, frame.wall_clock_ns())
                        .map_err(Errno::from)?;
                    self.finish_file_resize(frame, file, old_size);
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_MKDIR => {
                self.check_rw()?;
                {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[0],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    self.guard_pseudo_mut_path(
                        &caller,
                        AT_FDCWD,
                        &raw,
                        Errno::EEXIST,
                        Errno::EROFS,
                        true,
                    )?;
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_mkdirat(
                    frame,
                    task,
                    fds,
                    self.fs,
                    self.fs_ctx,
                    AT_FDCWD,
                    args.args[0],
                    args.args[1] as u32,
                )?))
            }
            SYS_MKDIRAT => {
                self.check_rw()?;
                {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[1],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    self.guard_pseudo_mut_path(
                        &caller,
                        args.args[0] as i32,
                        &raw,
                        Errno::EEXIST,
                        Errno::EROFS,
                        true,
                    )?;
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_mkdirat(
                    frame,
                    task,
                    fds,
                    self.fs,
                    self.fs_ctx,
                    args.args[0] as i32,
                    args.args[1],
                    args.args[2] as u32,
                )?))
            }
            SYS_UNLINK => {
                self.check_rw()?;
                {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[0],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    self.guard_pseudo_mut_path(
                        &caller,
                        AT_FDCWD,
                        &raw,
                        Errno::EROFS,
                        Errno::ENOENT,
                        false,
                    )?;
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_unlinkat(
                    frame,
                    task,
                    fds,
                    self.fs,
                    self.fs_ctx,
                    AT_FDCWD,
                    args.args[0],
                    0,
                )?))
            }
            SYS_RMDIR => {
                self.check_rw()?;
                {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[0],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    self.guard_pseudo_mut_path(
                        &caller,
                        AT_FDCWD,
                        &raw,
                        Errno::EROFS,
                        Errno::ENOENT,
                        false,
                    )?;
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_unlinkat(
                    frame,
                    task,
                    fds,
                    self.fs,
                    self.fs_ctx,
                    AT_FDCWD,
                    args.args[0],
                    AT_REMOVEDIR,
                )?))
            }
            SYS_UNLINKAT => {
                self.check_rw()?;
                {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[1],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    self.guard_pseudo_mut_path(
                        &caller,
                        args.args[0] as i32,
                        &raw,
                        Errno::EROFS,
                        Errno::ENOENT,
                        false,
                    )?;
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(sys_unlinkat(
                    frame,
                    task,
                    fds,
                    self.fs,
                    self.fs_ctx,
                    args.args[0] as i32,
                    args.args[1],
                    args.args[2] as u32,
                )?))
            }
            SYS_SYMLINK | SYS_SYMLINKAT => {
                self.check_rw()?;
                let (target_va, dirfd, path_va) = if args.nr == SYS_SYMLINK {
                    (args.args[0], AT_FDCWD, args.args[1])
                } else {
                    (args.args[0], args.args[1] as i32, args.args[2])
                };
                let target =
                    self.copy_cstr_faulting(frame, as_id, asid, target_va, MAX_EXEC_PATH_LEN)?;
                let path =
                    self.copy_cstr_faulting(frame, as_id, asid, path_va, MAX_EXEC_PATH_LEN)?;
                self.guard_pseudo_mut_path(
                    &caller,
                    dirfd,
                    &path,
                    Errno::EEXIST,
                    Errno::EROFS,
                    false,
                )?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let now_ns = frame.wall_clock_ns();
                Ok(SyscallOutcome::Return(sys_symlinkat(
                    fds,
                    self.fs,
                    self.fs_ctx,
                    &target,
                    dirfd,
                    &path,
                    now_ns,
                )?))
            }
            SYS_LINK | SYS_LINKAT => {
                self.check_rw()?;
                let (olddirfd, oldpath_va, newdirfd, newpath_va, flags) = if args.nr == SYS_LINK {
                    (AT_FDCWD, args.args[0], AT_FDCWD, args.args[1], 0)
                } else {
                    (
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as i32,
                        args.args[3],
                        args.args[4] as u32,
                    )
                };
                let oldpath =
                    self.copy_cstr_faulting(frame, as_id, asid, oldpath_va, MAX_EXEC_PATH_LEN)?;
                let newpath =
                    self.copy_cstr_faulting(frame, as_id, asid, newpath_va, MAX_EXEC_PATH_LEN)?;
                for (dirfd, path, pseudo_err, missing_err) in [
                    (olddirfd, &oldpath, Errno::EXDEV, Errno::ENOENT),
                    (newdirfd, &newpath, Errno::EEXIST, Errno::EROFS),
                ] {
                    if !path.is_empty() {
                        self.guard_pseudo_mut_path(
                            &caller,
                            dirfd,
                            path,
                            pseudo_err,
                            missing_err,
                            false,
                        )?;
                    }
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let now_ns = frame.wall_clock_ns();
                Ok(SyscallOutcome::Return(sys_linkat(
                    fds,
                    self.fs,
                    self.fs_ctx,
                    olddirfd,
                    &oldpath,
                    newdirfd,
                    &newpath,
                    flags,
                    now_ns,
                )?))
            }
            SYS_SETXATTR | SYS_LSETXATTR | SYS_FSETXATTR | SYS_GETXATTR | SYS_LGETXATTR
            | SYS_FGETXATTR | SYS_LISTXATTR | SYS_LLISTXATTR | SYS_FLISTXATTR | SYS_REMOVEXATTR
            | SYS_LREMOVEXATTR | SYS_FREMOVEXATTR => {
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                if matches!(
                    args.nr,
                    SYS_FSETXATTR | SYS_FGETXATTR | SYS_FLISTXATTR | SYS_FREMOVEXATTR
                ) {
                    fds.get(args.args[0] as i32)?;
                } else {
                    let raw = self.copy_cstr_faulting(
                        frame,
                        as_id,
                        asid,
                        args.args[0],
                        MAX_EXEC_PATH_LEN,
                    )?;
                    let follow = !matches!(
                        args.nr,
                        SYS_LSETXATTR | SYS_LGETXATTR | SYS_LLISTXATTR | SYS_LREMOVEXATTR
                    );
                    self.find_snapfs_file(&caller, AT_FDCWD, &raw, follow)?;
                }
                // SnapFS has no extended attributes, so every list is empty.
                if matches!(args.nr, SYS_LISTXATTR | SYS_LLISTXATTR | SYS_FLISTXATTR) {
                    return Ok(SyscallOutcome::Return(0));
                }
                let sets = matches!(args.nr, SYS_SETXATTR | SYS_LSETXATTR | SYS_FSETXATTR);
                if sets && args.args[4] as u32 & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
                    return Err(Errno::EINVAL);
                }
                let name_va = args.args[1];
                match self.copy_cstr_faulting(frame, as_id, asid, name_va, XATTR_NAME_MAX) {
                    Ok(name) if !name.is_empty() => {}
                    Ok(_) | Err(Errno::ENAMETOOLONG) => return Err(Errno::ERANGE),
                    Err(err) => return Err(err),
                }
                if sets {
                    let size = args.args[3];
                    if size > XATTR_SIZE_MAX {
                        return Err(Errno::E2BIG);
                    }
                    self.ensure_readable(frame, as_id, asid, args.args[2], size as usize)?;
                }
                Err(Errno::EOPNOTSUPP)
            }
            SYS_RENAME | SYS_RENAMEAT | SYS_RENAMEAT2 => {
                self.check_rw()?;
                let (olddirfd, oldpath_va, newdirfd, newpath_va, rflags) = if args.nr == SYS_RENAME
                {
                    (AT_FDCWD, args.args[0], AT_FDCWD, args.args[1], 0u32)
                } else {
                    (
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as i32,
                        args.args[3],
                        if args.nr == SYS_RENAMEAT2 {
                            args.args[4] as u32
                        } else {
                            0u32
                        },
                    )
                };
                let _ =
                    self.copy_cstr_faulting(frame, as_id, asid, oldpath_va, MAX_EXEC_PATH_LEN)?;
                let _ =
                    self.copy_cstr_faulting(frame, as_id, asid, newpath_va, MAX_EXEC_PATH_LEN)?;
                let mut resolve_operand = |dfd, path_va| {
                    let path =
                        copy_cstr_from_user(frame.user_space(), asid, path_va, MAX_EXEC_PATH_LEN)?;
                    self.find_name_to_change(&caller, dfd, path)
                };
                let (old_base, old_path) = resolve_operand(olddirfd, oldpath_va)?;
                let (new_base, new_path) = resolve_operand(newdirfd, newpath_va)?;
                let now_wall = frame.wall_clock_ns();
                Ok(SyscallOutcome::Return(
                    crate::file_syscalls::renameat2_with_bases(
                        self.fs, old_base, &old_path, new_base, &new_path, rflags, now_wall,
                    )?,
                ))
            }
            // --- dup / fcntl ---
            SYS_DUP => {
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                Ok(SyscallOutcome::Return(fds.dup(args.args[0] as i32)? as u64))
            }
            SYS_DUP2 => {
                let oldfd = args.args[0] as i32;
                let newfd = args.args[1] as i32;
                let (new_fd, replaced, replaced_file) = {
                    let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    let prev_file = if oldfd != newfd {
                        fds.get(newfd).ok().and_then(|o| match o.kind {
                            OfdKind::File(h) => Some(h),
                            _ => None,
                        })
                    } else {
                        None
                    };
                    let (nf, rep) = fds.dup2_replacing(oldfd, newfd)?;
                    (nf, rep, prev_file)
                };
                if let Some(h) = replaced_file {
                    for wtid in self.file_locks.release_pid(h, task.tgid) {
                        let _ = self.sched.enqueue(wtid);
                    }
                }
                if let Some(ofd) = replaced {
                    self.release_ofd(&ofd);
                }
                Ok(SyscallOutcome::Return(new_fd as u64))
            }
            SYS_DUP3 => {
                let oldfd = args.args[0] as i32;
                let newfd = args.args[1] as i32;
                let flags = args.args[2] as u32;
                let (new_fd, replaced, replaced_file) = {
                    let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    let prev_file = if oldfd != newfd {
                        fds.get(newfd).ok().and_then(|o| match o.kind {
                            OfdKind::File(h) => Some(h),
                            _ => None,
                        })
                    } else {
                        None
                    };
                    let (nf, rep) = fds.dup3_replacing(oldfd, newfd, flags)?;
                    (nf, rep, prev_file)
                };
                if let Some(h) = replaced_file {
                    for wtid in self.file_locks.release_pid(h, task.tgid) {
                        let _ = self.sched.enqueue(wtid);
                    }
                }
                if let Some(ofd) = replaced {
                    self.release_ofd(&ofd);
                }
                Ok(SyscallOutcome::Return(new_fd as u64))
            }
            SYS_FCNTL => {
                let fd = args.args[0] as i32;
                let cmd = args.args[1] as i32;
                let arg = args.args[2];
                match cmd {
                    5 | 6 | 7 | 36 | 37 | 38 => {
                        let is_ofd = matches!(cmd, 36..=38);
                        let is_get = matches!(cmd, 5 | 36);
                        let is_wait = matches!(cmd, 7 | 38);
                        self.ensure_readable(frame, as_id, asid, arg, FlockArg::SIZE)?;
                        let mut raw = [0u8; FlockArg::SIZE];
                        copy_from_user_chunked(frame, asid, arg, &mut raw, |_, _| Ok(()))?;
                        let fl = FlockArg::from_le_bytes(&raw)?;
                        if is_ofd && fl.l_pid != 0 {
                            return Err(Errno::EINVAL);
                        }
                        let (handle, cur_off, can_read, can_write, lock_id) = {
                            let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                            let ofd = fds.get_mut(fd)?;
                            let OfdKind::File(h) = ofd.kind else {
                                return Err(Errno::EBADF);
                            };
                            if ofd.lock_id == 0 {
                                ofd.lock_id = self.file_locks.alloc_ofd_id();
                            }
                            (
                                h,
                                ofd.offset(),
                                ofd.flags().is_readable(),
                                ofd.flags().is_writable(),
                                ofd.lock_id,
                            )
                        };
                        if !is_get {
                            if fl.l_type == 0 && !can_read {
                                return Err(Errno::EBADF);
                            }
                            if fl.l_type == 1 && !can_write {
                                return Err(Errno::EBADF);
                            }
                        }
                        let file_size = self.fs.getattr(handle).map_or(0, |a| a.size);
                        let (start, end) = fl.resolve_range(cur_off, file_size)?;
                        let owner = if is_ofd {
                            LockOwner::Ofd(lock_id)
                        } else {
                            LockOwner::Pid(task.tgid)
                        };
                        if is_get {
                            if fl.l_type == 2 {
                                return Err(Errno::EINVAL);
                            }
                            let probe = FileLockEntry {
                                owner,
                                exclusive: fl.l_type == 1,
                                start,
                                end,
                                is_flock: false,
                            };
                            let out = match self.file_locks.get_conflict(handle, &probe) {
                                Some(conflict) => flock_from_conflict(conflict),
                                None => FlockArg { l_type: 2, ..fl },
                            };
                            self.ensure_writable(frame, as_id, asid, arg, FlockArg::SIZE)?;
                            copy_to_user_chunked(frame, asid, arg, &out.to_le_bytes(), |_, _| {
                                Ok(())
                            })?;
                            Ok(SyscallOutcome::Return(0))
                        } else if fl.l_type == 2 {
                            for wtid in self
                                .file_locks
                                .try_unlock(handle, owner, false, start, end)?
                            {
                                let _ = self.sched.enqueue(wtid);
                            }
                            Ok(SyscallOutcome::Return(0))
                        } else {
                            let req = FileLockEntry {
                                owner,
                                exclusive: fl.l_type == 1,
                                start,
                                end,
                                is_flock: false,
                            };
                            match self.file_locks.try_set_lock(handle, req) {
                                Ok(woken) => {
                                    for wtid in woken {
                                        let _ = self.sched.enqueue(wtid);
                                    }
                                    Ok(SyscallOutcome::Return(0))
                                }
                                Err(SetLockError::NoLocks) => Err(Errno::ENOLCK),
                                Err(SetLockError::Conflict(_)) if is_wait => {
                                    if self.file_locks.would_deadlock(handle, &req) {
                                        return Err(Errno::EDEADLK);
                                    }
                                    self.file_locks.add_waiter_for_lock(tid, handle, req)?;
                                    self.pending_syscall.insert(
                                        tid,
                                        PendingSyscall::FileLock {
                                            fd,
                                            ofd_lock_id: lock_id,
                                            handle,
                                            owner,
                                            exclusive: req.exclusive,
                                            start,
                                            end,
                                            is_flock: false,
                                        },
                                    );
                                    task.state = TaskState::Blocked;
                                    Ok(SyscallOutcome::Yield(0))
                                }
                                Err(SetLockError::Conflict(_)) => Err(Errno::EAGAIN),
                            }
                        }
                    }
                    _ => {
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        let ret = fds.fcntl(fd, cmd, arg)?;
                        Ok(SyscallOutcome::Return(ret))
                    }
                }
            }
            SYS_FLOCK => {
                let fd = args.args[0] as i32;
                let op = args.args[1] as i32;
                // Accept LOCK_SH (1), LOCK_EX (2), LOCK_UN (8), with optional LOCK_NB (4).
                let nonblock = (op & 4) != 0;
                let base = op & !4;
                if !matches!(base, 1 | 2 | 8) {
                    return Err(Errno::EINVAL);
                }
                let (handle, lock_id) = {
                    let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    let ofd = fds.get_mut(fd)?;
                    let (OfdKind::File(h) | OfdKind::Dir(h)) = ofd.kind else {
                        return Err(Errno::EBADF);
                    };
                    if ofd.lock_id == 0 {
                        ofd.lock_id = self.file_locks.alloc_ofd_id();
                    }
                    (h, ofd.lock_id)
                };
                let owner = LockOwner::Ofd(lock_id);
                if base == 8 {
                    for wtid in self.file_locks.unlock(handle, owner, true, 0, u64::MAX) {
                        let _ = self.sched.enqueue(wtid);
                    }
                    return Ok(SyscallOutcome::Return(0));
                }
                let exclusive = base == 2;
                match self.file_locks.try_set_flock(handle, owner, exclusive) {
                    Ok(woken) => {
                        for wtid in woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        Ok(SyscallOutcome::Return(0))
                    }
                    Err(FlockError::NoLocks(dropped_woken)) => {
                        for wtid in dropped_woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        Err(Errno::ENOLCK)
                    }
                    Err(FlockError::Conflict(_, dropped_woken)) if nonblock => {
                        for wtid in dropped_woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        Err(Errno::EAGAIN)
                    }
                    Err(FlockError::Conflict(_, dropped_woken)) => {
                        for wtid in dropped_woken {
                            let _ = self.sched.enqueue(wtid);
                        }
                        self.file_locks.add_waiter(tid, handle)?;
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::FileLock {
                                fd,
                                ofd_lock_id: lock_id,
                                handle,
                                owner,
                                exclusive,
                                start: 0,
                                end: u64::MAX,
                                is_flock: true,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }

            // --- IPC: pipe2 / eventfd2 / epoll ---
            SYS_PIPE | SYS_PIPE2 => {
                let pair_va = args.args[0];
                let flags = if args.nr == SYS_PIPE {
                    0
                } else {
                    args.args[1] as u32
                };
                self.ensure_writable(frame, as_id, asid, pair_va, 8)?;
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let pair = self.pipes.pipe2(fds, flags)?;
                let mut raw = [0u8; 8];
                raw[0..4].copy_from_slice(&pair[0].to_le_bytes());
                raw[4..8].copy_from_slice(&pair[1].to_le_bytes());
                if let Err(e) = copy_to_user_chunked(frame, asid, pair_va, &raw, |_, _| Ok(())) {
                    let _ = self.pipes.close_fd(fds, pair[0], self.sched);
                    let _ = self.pipes.close_fd(fds, pair[1], self.sched);
                    return Err(e);
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_EVENTFD2 => {
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let fd =
                    self.events
                        .eventfds
                        .eventfd2(fds, args.args[0] as u32, args.args[1] as u32)?;
                Ok(SyscallOutcome::Return(fd as u64))
            }
            SYS_INOTIFY_INIT | SYS_INOTIFY_INIT1 => {
                let flags = if args.nr == SYS_INOTIFY_INIT1 {
                    args.args[0] as u32
                } else {
                    0
                };
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let fd = self.events.inotify.init(fds, flags)?;
                Ok(SyscallOutcome::Return(fd as u64))
            }
            SYS_INOTIFY_ADD_WATCH => {
                let fd = args.args[0] as i32;
                let mask = args.args[2] as u32;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                self.events.inotify.check_watch(fds, fd, mask)?;
                let path_va = args.args[1];
                let path =
                    self.copy_cstr_faulting(frame, as_id, asid, path_va, MAX_EXEC_PATH_LEN)?;
                let follow = mask & IN_DONT_FOLLOW == 0;
                let (entry, _) = self
                    .find_snapfs_file(&caller, AT_FDCWD, &path, follow)?
                    .ok_or(Errno::EACCES)?;
                if mask & IN_ONLYDIR != 0 && entry.kind != DirEntryKind::Directory {
                    return Err(Errno::ENOTDIR);
                }
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let inotify = &mut self.events.inotify;
                let watch = inotify.add_watch(fds, fd, entry.handle, mask)?;
                Ok(SyscallOutcome::Return(watch as u64))
            }
            SYS_INOTIFY_RM_WATCH => {
                let (fd, watch) = (args.args[0] as i32, args.args[1] as i32);
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let inotify = &mut self.events.inotify;
                inotify.remove_watch(fds, fd, watch, self.sched, self.epolls)?;
                let _ = self.epolls.flush_wakeups(self.sched);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIMERFD_CREATE => {
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let fd = self.events.timerfds.timerfd_create(
                    fds,
                    args.args[0] as i32,
                    args.args[1] as u32,
                )?;
                Ok(SyscallOutcome::Return(fd as u64))
            }
            SYS_TIMERFD_SETTIME => {
                let fd = args.args[0] as i32;
                let flags = args.args[1] as u32;
                let new_va = args.args[2];
                let old_va = args.args[3];
                self.ensure_readable(frame, as_id, asid, new_va, ITIMERSPEC_SIZE)?;
                let mut raw = [0u8; ITIMERSPEC_SIZE];
                copy_from_user_chunked(frame, asid, new_va, &mut raw, |_, _| Ok(()))?;
                let new_spec = ITimerSpec::from_le_bytes(&raw);
                if old_va != 0 {
                    self.ensure_writable(frame, as_id, asid, old_va, ITIMERSPEC_SIZE)?;
                }
                let now_ns = frame.monotonic_ns();
                let wall_offset_ns = wall_clock_offset_ns(frame, now_ns)?;
                let (old_spec, _) = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.events.timerfds.timerfd_settime_with_hook(
                        fds,
                        fd,
                        flags,
                        new_spec,
                        now_ns,
                        wall_offset_ns,
                        self.sched,
                        self.epolls,
                    )?
                };
                let _ = self.epolls.flush_wakeups(self.sched);
                self.sync_extra_timer_deadline();
                if old_va != 0 {
                    copy_to_user_chunked(frame, asid, old_va, &old_spec.to_le_bytes(), |_, _| {
                        Ok(())
                    })?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIMERFD_GETTIME => {
                let fd = args.args[0] as i32;
                let cur_va = args.args[1];
                self.ensure_writable(frame, as_id, asid, cur_va, ITIMERSPEC_SIZE)?;
                let now_ns = frame.monotonic_ns();
                let cur_spec = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    self.events.timerfds.timerfd_gettime(fds, fd, now_ns)?
                };
                copy_to_user_chunked(frame, asid, cur_va, &cur_spec.to_le_bytes(), |_, _| Ok(()))?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_EPOLL_CREATE | SYS_EPOLL_CREATE1 => {
                let flags = if args.nr == SYS_EPOLL_CREATE1 {
                    args.args[0] as u32
                } else if args.args[0] as i32 > 0 {
                    // The size hint has had no effect since Linux 2.6.8.
                    0
                } else {
                    return Err(Errno::EINVAL);
                };
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let fd = self.epolls.epoll_create1(fds, flags)?;
                Ok(SyscallOutcome::Return(fd as u64))
            }
            SYS_EPOLL_CTL => {
                let ev = if args.args[3] == 0 {
                    None
                } else {
                    let mut raw = [0u8; EPOLL_EVENT_SIZE];
                    copy_from_user_chunked(frame, asid, args.args[3], &mut raw, |_, _| Ok(()))?;
                    Some(EpollEvent::from_le_bytes(raw))
                };
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let mut src = CombinedEpollSource {
                    pipes: self.pipes,
                    events: self.events,
                    sockets: self.sockets.as_deref_mut(),
                };
                self.epolls.epoll_ctl(
                    fds,
                    args.args[0] as i32,
                    args.args[1] as i32,
                    args.args[2] as i32,
                    ev,
                    &mut src,
                )?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
                let epfd = args.args[0] as i32;
                let events_va = args.args[1];
                let maxevents = args.args[2] as i32;
                let timeout_ms = args.args[3] as i32;
                let sigmask = if args.nr == SYS_EPOLL_PWAIT && args.args[4] != 0 {
                    Some(read_user_u64(frame.user_space(), asid, args.args[4])?)
                } else {
                    None
                };
                if maxevents <= 0 {
                    return Err(Errno::EINVAL);
                }
                let cap = (maxevents as usize).min(crate::epoll::MAX_EPOLL_EVENTS as usize);
                let mut ev_buf = vec![EpollEvent::new(0, 0); cap];
                let outcome = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    let mut src = CombinedEpollSource {
                        pipes: self.pipes,
                        events: self.events,
                        sockets: self.sockets.as_deref_mut(),
                    };
                    self.epolls.epoll_pwait(
                        frame,
                        fds,
                        self.sched,
                        epfd,
                        &mut ev_buf,
                        maxevents,
                        timeout_ms,
                        sigmask,
                        &mut src,
                    )?
                };
                match outcome {
                    EpollWaitOutcome::Ready(n) => {
                        let mut raw = Vec::with_capacity(n * EPOLL_EVENT_SIZE);
                        for ev in &ev_buf[..n] {
                            raw.extend_from_slice(&ev.to_le_bytes());
                        }
                        if !raw.is_empty() {
                            self.ensure_writable(frame, as_id, asid, events_va, raw.len())?;
                            copy_to_user_chunked(frame, asid, events_va, &raw, |_, _| Ok(()))?;
                        }
                        Ok(SyscallOutcome::Return(n as u64))
                    }
                    EpollWaitOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::EpollWait(PendingEpollWait {
                                epfd,
                                events_va,
                                maxevents,
                                sigmask,
                                deadline_ns: None,
                            }),
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                    EpollWaitOutcome::BlockedUntil { deadline_ns } => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::EpollWait(PendingEpollWait {
                                epfd,
                                events_va,
                                maxevents,
                                sigmask,
                                deadline_ns: Some(deadline_ns),
                            }),
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }

            // --- Memory management: mmap / mprotect / munmap / brk ---
            SYS_MMAP => {
                let addr = args.args[0];
                let len = args.args[1];
                let prot = parse_prot_flags(args.args[2] as u32)?;
                let (flags, is_anon) = parse_mmap_flags(args.args[3] as u32)?;
                let fd = args.args[4] as i32;
                let offset = args.args[5];
                let mapped = if is_anon {
                    let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                    vmas.mmap(
                        frame.user_space_mut(),
                        self.frame_alloc,
                        asid,
                        addr,
                        len,
                        prot,
                        flags,
                    )?
                } else {
                    let mut tmp_vmas = {
                        let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                        core::mem::take(vmas)
                    };
                    let res = {
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        mmap_file(
                            frame.user_space_mut(),
                            self.frame_alloc,
                            &mut tmp_vmas,
                            fds,
                            asid,
                            &MmapArgs {
                                addr,
                                len,
                                prot,
                                flags,
                                fd,
                                offset,
                            },
                        )
                    };
                    if let Some((_, vmas, _)) = self.procs.addr_space_mut(as_id) {
                        *vmas = tmp_vmas;
                    }
                    res?
                };
                Ok(SyscallOutcome::Return(mapped))
            }
            SYS_MPROTECT => {
                let prot = parse_prot_flags(args.args[2] as u32)?;
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                vmas.mprotect(
                    frame.user_space_mut(),
                    asid,
                    args.args[0],
                    args.args[1],
                    prot,
                )?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_MUNMAP => {
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                munmap_file(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    vmas,
                    self.file_cache,
                    asid,
                    args.args[0],
                    args.args[1],
                )?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_BRK => {
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                let new_brk =
                    vmas.brk(frame.user_space_mut(), self.frame_alloc, asid, args.args[0])?;
                Ok(SyscallOutcome::Return(new_brk))
            }

            // --- Networking: sockets (`LX15`) ---
            SYS_SOCKET | SYS_SOCKETPAIR if args.args[0] as i32 == AF_UNIX => {
                let [_, sock_type, protocol, pair_va, ..] = args.args;
                let pair_va = (args.nr == SYS_SOCKETPAIR).then_some(pair_va);
                self.open_unix(
                    frame,
                    task,
                    fd_id,
                    sock_type as i32,
                    protocol as i32,
                    pair_va,
                )
            }
            SYS_BIND | SYS_LISTEN | SYS_CONNECT | SYS_ACCEPT | SYS_ACCEPT4 | SYS_SENDTO
            | SYS_SENDMSG | SYS_RECVFROM | SYS_RECVMSG | SYS_SHUTDOWN | SYS_GETSOCKNAME
            | SYS_GETPEERNAME | SYS_SETSOCKOPT | SYS_GETSOCKOPT
                if self.unix_socket(fd_id, args.args[0]) != Ok(None) =>
            {
                let id = self.unix_socket(fd_id, args.args[0])?.ok_or(Errno::EBADF)?;
                self.unix_call(frame, task, &caller, id, args)
            }
            SYS_SOCKET => {
                let domain = args.args[0] as i32;
                let sock_type = args.args[1] as i32;
                let protocol = args.args[2] as i32;
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let fd = sockets.sys_socket(fds, domain, sock_type, protocol)?;
                Ok(SyscallOutcome::Return(fd as u64))
            }
            // Only `AF_UNIX` has them.
            SYS_SOCKETPAIR if args.args[0] as i32 == AF_INET => Err(Errno::EOPNOTSUPP),
            SYS_SOCKETPAIR => Err(Errno::EAFNOSUPPORT),
            SYS_BIND => {
                let fd = args.args[0] as i32;
                let addr_va = args.args[1];
                let addrlen = args.args[2] as u32;
                let addr = read_sockaddr_from_user(frame, asid, addr_va, addrlen)?;
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                sockets.sys_bind(fds, fd, addr)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_LISTEN => {
                let fd = args.args[0] as i32;
                let backlog = args.args[1] as i32;
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                sockets.sys_listen(fds, fd, backlog)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_CONNECT => {
                let fd = args.args[0] as i32;
                let addr_va = args.args[1];
                let addrlen = args.args[2] as u32;
                let addr = read_sockaddr_from_user(frame, asid, addr_va, addrlen)?;
                // P1-2: Poll BEFORE attempting/parking; never poll after parking so a wakeup
                // from the trailing poll cannot be overwritten by the stale Blocked task clone.
                self.poll_net(frame);
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_connect_for_task(fds, fd, addr, Some(self.sched))?
                };
                match res {
                    SocketOpOutcome::Ready(()) => {
                        self.poll_net(frame);
                        Ok(SyscallOutcome::Return(0))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall
                            .insert(tid, PendingSyscall::SocketConnect { fd });
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_ACCEPT | SYS_ACCEPT4 => {
                let fd = args.args[0] as i32;
                let addr_va = args.args[1];
                let addrlen_va = args.args[2];
                let flags = if args.nr == SYS_ACCEPT4 {
                    args.args[3] as u32
                } else {
                    0
                };
                // P2-3: Fault both *addrlen_va and addr_va BEFORE dequeuing a connection.
                self.preflight_sockaddr_out(frame, as_id, asid, addr_va, addrlen_va)?;
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_accept4_for_task(fds, fd, flags, Some(self.sched))?
                };
                match res {
                    SocketOpOutcome::Ready((new_fd, peer)) => {
                        if addr_va != 0 {
                            if let Err(e) =
                                write_sockaddr_to_user(frame, asid, addr_va, addrlen_va, peer)
                            {
                                if let (Some(sockets), Some((fds, _))) =
                                    (self.sockets.as_deref_mut(), self.procs.fd_table_mut(fd_id))
                                {
                                    let _ = sockets.close_fd_with_hook(
                                        fds,
                                        new_fd,
                                        Some(self.sched),
                                        self.epolls,
                                    );
                                    let _ = self.epolls.flush_wakeups(self.sched);
                                }
                                return Err(e);
                            }
                        }
                        Ok(SyscallOutcome::Return(new_fd as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketAccept {
                                fd,
                                addr_va,
                                addrlen_va,
                                flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_SENDTO => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let msg_flags = args.args[3] as u32;
                if (msg_flags & !MSG_VALID_SEND_MASK) != 0 {
                    return Err(Errno::EOPNOTSUPP);
                }
                let dest_va = args.args[4];
                let dest_len = args.args[5] as u32;
                let dest = if dest_va != 0 {
                    self.ensure_readable(frame, as_id, asid, dest_va, dest_len as usize)?;
                    Some(read_sockaddr_from_user(frame, asid, dest_va, dest_len)?)
                } else {
                    None
                };
                let chunk = len.min(MAX_SOCKET_IO_BYTES);
                if chunk > 0 {
                    self.ensure_readable(frame, as_id, asid, buf_va, chunk)?;
                }
                let mut kbuf = vec![0u8; chunk];
                if chunk > 0 {
                    copy_from_user_chunked(frame, asid, buf_va, &mut kbuf, |_, _| Ok(()))?;
                }
                // P1-2: Poll BEFORE attempting/parking so an ACK already in the ring wakes space
                // without risking a lost wakeup on a trailing poll.
                self.poll_net(frame);
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_sendto_for_task(
                        fds,
                        fd,
                        &kbuf,
                        msg_flags,
                        dest,
                        Some(self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(n) => {
                        self.poll_net(frame);
                        Ok(SyscallOutcome::Return(n as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketSend {
                                fd,
                                buf_va,
                                len: chunk,
                                msg_flags,
                                dest,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_RECVFROM => {
                let fd = args.args[0] as i32;
                let buf_va = args.args[1];
                let len = usize::try_from(args.args[2]).map_err(|_| Errno::EINVAL)?;
                let msg_flags = args.args[3] as u32;
                if (msg_flags & !MSG_VALID_RECV_MASK) != 0 {
                    return Err(Errno::EOPNOTSUPP);
                }
                let src_va = args.args[4];
                let srclen_va = args.args[5];
                let chunk = len.min(MAX_SOCKET_IO_BYTES);
                // P2-3: Fault data buffer AND sockaddr/addrlen outputs BEFORE consuming datagram.
                if chunk > 0 {
                    self.ensure_writable(frame, as_id, asid, buf_va, chunk)?;
                }
                self.preflight_sockaddr_out(frame, as_id, asid, src_va, srclen_va)?;
                let mut kbuf = vec![0u8; chunk];
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_recvfrom_for_task(
                        fds,
                        fd,
                        &mut kbuf,
                        msg_flags,
                        Some(self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready((got, peer)) => {
                        let copy_len = got.min(chunk);
                        if copy_len > 0 {
                            copy_to_user_chunked(
                                frame,
                                asid,
                                buf_va,
                                &kbuf[..copy_len],
                                |_, _| Ok(()),
                            )?;
                        }
                        if let (true, Some(p)) = (src_va != 0, peer) {
                            write_sockaddr_to_user(frame, asid, src_va, srclen_va, p)?;
                        }
                        Ok(SyscallOutcome::Return(got as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketRecv {
                                fd,
                                buf_va,
                                len: chunk,
                                msg_flags,
                                src_va,
                                srclen_va,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_SENDMSG => {
                let fd = args.args[0] as i32;
                let msg_va = args.args[1];
                let msg_flags = args.args[2] as u32;
                if (msg_flags & !MSG_VALID_SEND_MASK) != 0 {
                    return Err(Errno::EOPNOTSUPP);
                }
                if msg_va == 0 {
                    return Err(Errno::EFAULT);
                }
                let raw_msg = self.read_user(frame, as_id, asid, msg_va)?;
                let hdr = MsgHdr::from_le_bytes(raw_msg);
                validate_msg_control(frame, asid, hdr.msg_control, hdr.msg_controllen)?;
                let dest = if hdr.msg_name != 0 {
                    Some(read_sockaddr_from_user(
                        frame,
                        asid,
                        hdr.msg_name,
                        hdr.msg_namelen,
                    )?)
                } else {
                    None
                };
                let iovs_len = (hdr.msg_iovlen as usize).min(MAX_MSG_IOV) * 16;
                self.ensure_readable(frame, as_id, asid, hdr.msg_iov, iovs_len)?;
                let iovs = read_msg_iovecs(frame, asid, hdr.msg_iov, hdr.msg_iovlen)?;
                let mut payload = Vec::new();
                for iov in &iovs {
                    let avail = MAX_SOCKET_IO_BYTES.saturating_sub(payload.len());
                    if avail == 0 {
                        break;
                    }
                    let l = usize::try_from(iov.iov_len)
                        .map_err(|_| Errno::EINVAL)?
                        .min(avail);
                    if l == 0 {
                        continue;
                    }
                    self.ensure_readable(frame, as_id, asid, iov.iov_base, l)?;
                    let start = payload.len();
                    payload.resize(start + l, 0);
                    copy_from_user_chunked(
                        frame,
                        asid,
                        iov.iov_base,
                        &mut payload[start..],
                        |_, _| Ok(()),
                    )?;
                }
                // P1-2: Poll BEFORE attempting/parking; never poll after parking.
                self.poll_net(frame);
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_sendto_for_task(
                        fds,
                        fd,
                        &payload,
                        msg_flags,
                        dest,
                        Some(self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(n) => {
                        self.poll_net(frame);
                        Ok(SyscallOutcome::Return(n as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketSendMsg {
                                fd,
                                msg_va,
                                msg_flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_RECVMSG => {
                let fd = args.args[0] as i32;
                let msg_va = args.args[1];
                let msg_flags = args.args[2] as u32;
                if (msg_flags & !MSG_VALID_RECV_MASK) != 0 {
                    return Err(Errno::EOPNOTSUPP);
                }
                if msg_va == 0 {
                    return Err(Errno::EFAULT);
                }
                // P2-3: Fault msghdr, msg_name, and capped iovec pages BEFORE consuming datagram.
                self.ensure_writable(frame, as_id, asid, msg_va, MSGHDR_SIZE)?;
                let mut raw_msg = [0u8; MSGHDR_SIZE];
                copy_from_user_chunked(frame, asid, msg_va, &mut raw_msg, |_, _| Ok(()))?;
                let mut hdr = MsgHdr::from_le_bytes(raw_msg);
                if hdr.msg_name != 0 {
                    let name_cap = (hdr.msg_namelen as usize).min(SOCKADDR_IN_SIZE);
                    if name_cap > 0 {
                        self.ensure_writable(frame, as_id, asid, hdr.msg_name, name_cap)?;
                    }
                }
                let iovs_len = (hdr.msg_iovlen as usize).min(MAX_MSG_IOV) * 16;
                self.ensure_readable(frame, as_id, asid, hdr.msg_iov, iovs_len)?;
                let iovs = read_msg_iovecs(frame, asid, hdr.msg_iov, hdr.msg_iovlen)?;
                // P2-9: Cap faulted/validated iovec bytes at MAX_SOCKET_IO_BYTES.
                let mut total_cap = 0usize;
                for iov in &iovs {
                    let avail = MAX_SOCKET_IO_BYTES.saturating_sub(total_cap);
                    if avail == 0 {
                        break;
                    }
                    let l = usize::try_from(iov.iov_len)
                        .map_err(|_| Errno::EINVAL)?
                        .min(avail);
                    if l > 0 {
                        self.ensure_writable(frame, as_id, asid, iov.iov_base, l)?;
                        total_cap = total_cap.saturating_add(l);
                    }
                }
                let mut kbuf = vec![0u8; total_cap];
                let res = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_recvfrom_detailed_for_task(
                        fds,
                        fd,
                        &mut kbuf,
                        msg_flags,
                        Some(self.sched),
                    )?
                };
                match res {
                    SocketOpOutcome::Ready(r) => {
                        let mut rem = &kbuf[..r.copy_len];
                        for iov in &iovs {
                            if rem.is_empty() {
                                break;
                            }
                            let l = usize::try_from(iov.iov_len)
                                .map_err(|_| Errno::EINVAL)?
                                .min(rem.len());
                            if l > 0 {
                                copy_to_user_chunked(
                                    frame,
                                    asid,
                                    iov.iov_base,
                                    &rem[..l],
                                    |_, _| Ok(()),
                                )?;
                                rem = &rem[l..];
                            }
                        }
                        if let (true, Some(p)) = (hdr.msg_name != 0, r.peer) {
                            let encoded = SockAddrIn::from_v4(p).to_bytes();
                            let cap = (hdr.msg_namelen as usize).min(SOCKADDR_IN_SIZE);
                            if cap > 0 {
                                copy_to_user_chunked(
                                    frame,
                                    asid,
                                    hdr.msg_name,
                                    &encoded[..cap],
                                    |_, _| Ok(()),
                                )?;
                            }
                            hdr.msg_namelen = SOCKADDR_IN_SIZE as u32;
                        }
                        hdr.msg_controllen = 0;
                        hdr.msg_flags = if r.truncated { MSG_TRUNC as i32 } else { 0 };
                        copy_to_user_chunked(frame, asid, msg_va, &hdr.to_le_bytes(), |_, _| {
                            Ok(())
                        })?;
                        Ok(SyscallOutcome::Return(r.ret_len as u64))
                    }
                    SocketOpOutcome::Blocked => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::SocketRecvMsg {
                                fd,
                                msg_va,
                                msg_flags,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_SENDMMSG | SYS_RECVMMSG => self.transfer_messages(frame, task, args),
            SYS_SHUTDOWN => {
                let fd = args.args[0] as i32;
                let how = args.args[1] as i32;
                {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    // P2-2: Wake blocked readers/writers and notify epoll watchers on shutdown.
                    sockets.sys_shutdown_with_hook(fds, fd, how, Some(self.sched), self.epolls)?;
                    let _ = self.epolls.flush_wakeups(self.sched);
                }
                self.poll_net(frame);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETSOCKNAME => {
                let fd = args.args[0] as i32;
                let addr_va = args.args[1];
                let addrlen_va = args.args[2];
                if addr_va == 0 || addrlen_va == 0 {
                    return Err(Errno::EFAULT);
                }
                self.preflight_sockaddr_out(frame, as_id, asid, addr_va, addrlen_va)?;
                let addr = {
                    let sockets = self.sockets.as_deref().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_getsockname(fds, fd)?
                };
                write_sockaddr_to_user(frame, asid, addr_va, addrlen_va, addr)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETPEERNAME => {
                let fd = args.args[0] as i32;
                let addr_va = args.args[1];
                let addrlen_va = args.args[2];
                if addr_va == 0 || addrlen_va == 0 {
                    return Err(Errno::EFAULT);
                }
                self.preflight_sockaddr_out(frame, as_id, asid, addr_va, addrlen_va)?;
                let addr = {
                    let sockets = self.sockets.as_deref().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_getpeername(fds, fd)?
                };
                write_sockaddr_to_user(frame, asid, addr_va, addrlen_va, addr)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_SETSOCKOPT => {
                let fd = args.args[0] as i32;
                let level = args.args[1] as i32;
                let optname = args.args[2] as i32;
                let optval_va = args.args[3];
                let optlen = args.args[4] as u32;
                if optlen > 64 {
                    return Err(Errno::EINVAL);
                }
                let mut raw = vec![0u8; optlen as usize];
                if optlen > 0 {
                    if optval_va == 0 {
                        return Err(Errno::EFAULT);
                    }
                    self.ensure_readable(frame, as_id, asid, optval_va, raw.len())?;
                    copy_from_user_chunked(frame, asid, optval_va, &mut raw, |_, _| Ok(()))?;
                }
                let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                sockets.sys_setsockopt(fds, fd, level, optname, &raw)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETSOCKOPT => {
                let fd = args.args[0] as i32;
                let level = args.args[1] as i32;
                let optname = args.args[2] as i32;
                let optval_va = args.args[3];
                let optlen_va = args.args[4];
                if optval_va == 0 || optlen_va == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut len_bytes = [0u8; 4];
                copy_from_user_chunked(frame, asid, optlen_va, &mut len_bytes, |_, _| Ok(()))?;
                let user_cap = i32::from_le_bytes(len_bytes);
                if user_cap < 0 {
                    return Err(Errno::EINVAL);
                }
                let encoded = {
                    let sockets = self.sockets.as_deref_mut().ok_or(Errno::ENODEV)?;
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    sockets.sys_getsockopt(fds, fd, level, optname)?
                };
                let copy_len = (user_cap as usize).min(encoded.len());
                if copy_len > 0 {
                    self.ensure_writable(frame, as_id, asid, optval_va, copy_len)?;
                    copy_to_user_chunked(frame, asid, optval_va, &encoded[..copy_len], |_, _| {
                        Ok(())
                    })?;
                }
                let out_len = (copy_len as u32).to_le_bytes();
                self.ensure_writable(frame, as_id, asid, optlen_va, 4)?;
                copy_to_user_chunked(frame, asid, optlen_va, &out_len, |_, _| Ok(()))?;
                Ok(SyscallOutcome::Return(0))
            }

            // --- Process lifecycle: fork / vfork / clone / clone3 / execve / wait4 ---
            SYS_FORK | SYS_VFORK => {
                if self.task_runtime.len() >= 64 {
                    return Err(Errno::EAGAIN);
                }
                let is_vfork = args.nr == SYS_VFORK;
                let clone_args = if is_vfork {
                    CloneArgs {
                        flags: CLONE_VM | CLONE_VFORK,
                        exit_signal: crate::process::SIGCHLD as u64,
                        ..CloneArgs::fork()
                    }
                } else {
                    CloneArgs::fork()
                };
                let mut hook = KernelOfdHook {
                    pseudo_fs: self.pseudo_fs,
                    pipes: self.pipes,
                    events: self.events,
                    epolls: self.epolls,
                    sockets: self.sockets.as_deref_mut(),
                    sched: self.sched,
                    file_locks: self.file_locks,
                };
                let child_tid = self.procs.clone3_with_hooks(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    tid,
                    &clone_args,
                    &mut hook,
                )?;
                if let Some(child_rec) = self.procs.process(child_tid) {
                    let child_tgid = child_rec.task.tgid;
                    let child_sighand = child_rec.sighand;
                    let child_task = child_rec.task.clone();
                    self.misc.inherit_on_fork(task.tgid, child_tgid);
                    if !is_vfork {
                        self.rseqs.inherit(tid, child_tid);
                    } else {
                        self.rseqs.remove_task(child_tid);
                    }
                    self.signals.fork_sighand(sighand_id, child_sighand);
                    let child_fs = self.fs_infos.clone_entry(fs_info_id);
                    let mut rt = self
                        .task_runtime
                        .get(&tid)
                        .cloned()
                        .unwrap_or_else(|| TaskRuntimeState::new(b"init", child_fs));
                    rt.fs_info = child_fs;
                    if is_vfork {
                        rt.alt_stack = disabled_sigstack();
                    }
                    rt.pending_sigmask_restore = None;
                    rt.user_cpu_ns = 0;
                    rt.vfork_parent = is_vfork.then_some(tid);
                    let parent_ctx_id = rt.xsave_ctx_id;
                    rt.xsave_ctx_id = *self.next_xsave_ctx_id;
                    *self.next_xsave_ctx_id = self.next_xsave_ctx_id.wrapping_add(1).max(1);
                    frame
                        .user_space_mut()
                        .clone_task_xsave(parent_ctx_id, rt.xsave_ctx_id);
                    self.record_start(frame.monotonic_ns(), child_tid, rt);
                    self.sched.spawn(child_task)?;
                }
                if is_vfork {
                    self.pending_syscall
                        .insert(tid, PendingSyscall::VforkWait { child_tid });
                    task.state = TaskState::Blocked;
                    Ok(SyscallOutcome::Yield(0))
                } else {
                    Ok(SyscallOutcome::Return(u64::from(child_tid.get())))
                }
            }
            SYS_CLONE => {
                if self.task_runtime.len() >= 64 {
                    return Err(Errno::EAGAIN);
                }
                let raw_flags = args.args[0];
                let exit_signal = raw_flags & 0xFF;
                let flags = raw_flags & !0xFF;
                let child_stack = args.args[1];
                let clone_args = CloneArgs {
                    flags,
                    pidfd: 0,
                    child_tid: args.args[3],
                    parent_tid: args.args[2],
                    exit_signal,
                    stack: if child_stack != 0 {
                        child_stack.saturating_sub(PAGE_SIZE)
                    } else {
                        0
                    },
                    stack_size: if child_stack != 0 { PAGE_SIZE } else { 0 },
                    tls: args.args[4],
                    set_tid: 0,
                    set_tid_size: 0,
                    cgroup: 0,
                };
                let mut hook = KernelOfdHook {
                    pseudo_fs: self.pseudo_fs,
                    pipes: self.pipes,
                    events: self.events,
                    epolls: self.epolls,
                    sockets: self.sockets.as_deref_mut(),
                    sched: self.sched,
                    file_locks: self.file_locks,
                };
                let child_tid = self.procs.clone3_with_hooks(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    tid,
                    &clone_args,
                    &mut hook,
                )?;
                let is_vfork = (flags & CLONE_VFORK) != 0;
                if let Some(child_rec) = self.procs.process(child_tid) {
                    let child_tgid = child_rec.task.tgid;
                    let child_sighand = child_rec.sighand;
                    let child_task = child_rec.task.clone();
                    if (flags & CLONE_VM) == 0 {
                        self.misc.inherit_on_fork(task.tgid, child_tgid);
                        self.rseqs.inherit(tid, child_tid);
                    } else {
                        self.rseqs.remove_task(child_tid);
                    }
                    let child_fs = if (flags & CLONE_FS) != 0 {
                        self.fs_infos.retain(fs_info_id);
                        fs_info_id
                    } else {
                        self.fs_infos.clone_entry(fs_info_id)
                    };
                    let mut rt = self
                        .task_runtime
                        .get(&tid)
                        .cloned()
                        .unwrap_or_else(|| TaskRuntimeState::new(b"init", child_fs));
                    rt.fs_info = child_fs;
                    if (flags & CLONE_VM) != 0 {
                        rt.alt_stack = disabled_sigstack();
                    }
                    rt.pending_sigmask_restore = None;
                    rt.user_cpu_ns = 0;
                    rt.vfork_parent = is_vfork.then_some(tid);
                    let parent_ctx_id = rt.xsave_ctx_id;
                    rt.xsave_ctx_id = *self.next_xsave_ctx_id;
                    *self.next_xsave_ctx_id = self.next_xsave_ctx_id.wrapping_add(1).max(1);
                    frame
                        .user_space_mut()
                        .clone_task_xsave(parent_ctx_id, rt.xsave_ctx_id);
                    self.record_start(frame.monotonic_ns(), child_tid, rt);
                    if child_sighand != sighand_id {
                        self.signals.fork_sighand(sighand_id, child_sighand);
                        if (flags & CLONE_CLEAR_SIGHAND) != 0 {
                            self.signals.reset_on_exec(child_sighand);
                        }
                    }
                    self.sched.spawn(child_task)?;
                }
                if is_vfork {
                    self.pending_syscall
                        .insert(tid, PendingSyscall::VforkWait { child_tid });
                    task.state = TaskState::Blocked;
                    Ok(SyscallOutcome::Yield(0))
                } else {
                    Ok(SyscallOutcome::Return(u64::from(child_tid.get())))
                }
            }
            SYS_CLONE3 => {
                if self.task_runtime.len() >= 64 {
                    return Err(Errno::EAGAIN);
                }
                let clone_args =
                    copy_clone_args_from_user(frame, asid, args.args[0], args.args[1], |_, _| {
                        Ok(())
                    })?;
                let mut hook = KernelOfdHook {
                    pseudo_fs: self.pseudo_fs,
                    pipes: self.pipes,
                    events: self.events,
                    epolls: self.epolls,
                    sockets: self.sockets.as_deref_mut(),
                    sched: self.sched,
                    file_locks: self.file_locks,
                };
                let child_tid = self.procs.clone3_with_hooks(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    tid,
                    &clone_args,
                    &mut hook,
                )?;
                let is_vfork = (clone_args.flags & CLONE_VFORK) != 0;
                if let Some(child_rec) = self.procs.process(child_tid) {
                    let child_tgid = child_rec.task.tgid;
                    let child_sighand = child_rec.sighand;
                    let child_task = child_rec.task.clone();
                    if (clone_args.flags & CLONE_VM) == 0 {
                        self.misc.inherit_on_fork(task.tgid, child_tgid);
                        self.rseqs.inherit(tid, child_tid);
                    } else {
                        self.rseqs.remove_task(child_tid);
                    }
                    let child_fs = if (clone_args.flags & CLONE_FS) != 0 {
                        self.fs_infos.retain(fs_info_id);
                        fs_info_id
                    } else {
                        self.fs_infos.clone_entry(fs_info_id)
                    };
                    let mut rt = self
                        .task_runtime
                        .get(&tid)
                        .cloned()
                        .unwrap_or_else(|| TaskRuntimeState::new(b"init", child_fs));
                    rt.fs_info = child_fs;
                    if (clone_args.flags & CLONE_VM) != 0 {
                        rt.alt_stack = disabled_sigstack();
                    }
                    rt.pending_sigmask_restore = None;
                    rt.user_cpu_ns = 0;
                    rt.vfork_parent = is_vfork.then_some(tid);
                    let parent_ctx_id = rt.xsave_ctx_id;
                    rt.xsave_ctx_id = *self.next_xsave_ctx_id;
                    *self.next_xsave_ctx_id = self.next_xsave_ctx_id.wrapping_add(1).max(1);
                    frame
                        .user_space_mut()
                        .clone_task_xsave(parent_ctx_id, rt.xsave_ctx_id);
                    self.record_start(frame.monotonic_ns(), child_tid, rt);
                    if child_sighand != sighand_id {
                        self.signals.fork_sighand(sighand_id, child_sighand);
                        if (clone_args.flags & CLONE_CLEAR_SIGHAND) != 0 {
                            self.signals.reset_on_exec(child_sighand);
                        }
                    }
                    self.sched.spawn(child_task)?;
                }
                if is_vfork {
                    self.pending_syscall
                        .insert(tid, PendingSyscall::VforkWait { child_tid });
                    task.state = TaskState::Blocked;
                    Ok(SyscallOutcome::Yield(0))
                } else {
                    Ok(SyscallOutcome::Return(u64::from(child_tid.get())))
                }
            }
            SYS_EXECVE => {
                self.save_shared_pages(frame, None)?;
                let raw_path =
                    self.copy_cstr_faulting(frame, as_id, asid, args.args[0], MAX_EXEC_PATH_LEN)?;
                let mut argv = self.copy_str_vec(frame, as_id, asid, args.args[1], MAX_ARGS)?;
                let envp = self.copy_str_vec(frame, as_id, asid, args.args[2], MAX_ARGS)?;
                let program = self.find_program(&caller, &raw_path, &mut argv)?;
                let argv_refs: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
                let envp_refs: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
                let mut random16 = [0u8; 16];
                self.entropy
                    .fill_bytes(&mut random16, EntropyMode::NonBlock)
                    .map_err(Errno::from)?;
                let params = ExecveParams::new(&raw_path, &argv_refs, &envp_refs, creds, random16);
                let detached = self.procs.detach_shared_addr_space(tid)?;
                let (exec_as_id, exec_asid) = match detached {
                    Some((_, _, new_as_id, new_asid)) => {
                        let _ = task.set_asid(new_asid);
                        (new_as_id, new_asid)
                    }
                    None => (as_id, asid),
                };
                let res = {
                    let _ = self.procs.addr_space_mut(exec_as_id).ok_or(Errno::EINVAL)?;
                    let _ = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                    let mut old_vmas = {
                        let (_, vmas, _) =
                            self.procs.addr_space_mut(exec_as_id).ok_or(Errno::EINVAL)?;
                        core::mem::take(vmas)
                    };
                    let (inner, cloexec_files) = {
                        let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                        let mut cloexec_files = Vec::new();
                        for fd in 0..(fds.max_fds() as i32) {
                            if fds.get_fd_flags(fd).is_ok_and(|f| f.is_cloexec()) {
                                if let Ok(ofd) = fds.get(fd) {
                                    if let OfdKind::File(h) = ofd.kind {
                                        cloexec_files.push(h);
                                    }
                                }
                            }
                        }
                        let inner = execve_elf_file(
                            frame.user_space_mut(),
                            self.frame_alloc,
                            self.file_cache,
                            self.fs,
                            task,
                            &mut old_vmas,
                            fds,
                            exec_asid,
                            program.file,
                            &params,
                        );
                        (inner, cloexec_files)
                    };
                    if inner.is_ok() {
                        old_vmas.set_program(program);
                    }
                    if let Some((_, vmas, _)) = self.procs.addr_space_mut(exec_as_id) {
                        *vmas = old_vmas;
                    }
                    inner.map(|ok| (ok, cloexec_files))
                };
                let (res, cloexec_files) = match res {
                    Ok(ok) => ok,
                    Err(e) => {
                        if let Some((old_as_id, old_asid, new_as_id, new_asid)) = detached {
                            self.procs.restore_shared_addr_space(
                                tid, old_as_id, old_asid, new_as_id, new_asid,
                            );
                            let _ = task.set_asid(old_asid);
                        }
                        return Err(e.errno());
                    }
                };
                if let Some((old_asid, mut pending_vmas)) = res.pending_teardown {
                    let _ =
                        pending_vmas.teardown(frame.user_space_mut(), self.frame_alloc, old_asid);
                }
                // Multithreaded `execve` sibling teardown: terminate and reap all sibling threads
                // in the same `tgid` (works from both group leader and non-leader threads, promoting
                // a surviving non-leader's TID to `tgid` so `gettid() == getpid()`).
                let de_thread = {
                    let mut hook = KernelOfdHook {
                        pseudo_fs: self.pseudo_fs,
                        pipes: self.pipes,
                        events: self.events,
                        epolls: self.epolls,
                        sockets: self.sockets.as_deref_mut(),
                        sched: self.sched,
                        file_locks: self.file_locks,
                    };
                    self.procs.exec_de_thread(
                        frame.user_space_mut(),
                        self.frame_alloc,
                        tid,
                        &mut hook,
                    )?
                };
                for sib in de_thread.removed_tids {
                    let _ = self.sched.remove_task(sib);
                    self.pending_syscall.remove(&sib);
                    let _ = self.futexes.interrupt_waiter(sib, self.sched);
                    self.pipes.remove_waiter(sib);
                    self.events.remove_waiter(sib);
                    self.epolls.remove_waiter(sib);
                    if let Some(sockets) = self.sockets.as_deref_mut() {
                        sockets.remove_waiter(sib);
                    }
                    self.file_locks.remove_waiter(sib);
                    self.procs.cancel_waiter(sib);
                    self.rseqs.remove_task(sib);
                    self.signals.release_task(sib);
                    if let Some(sib_rt) = self.task_runtime.remove(&sib) {
                        frame
                            .user_space_mut()
                            .release_task_xsave(sib_rt.xsave_ctx_id);
                        self.fs_infos.release(sib_rt.fs_info);
                        let usage = self.tg_rusage.entry(task.tgid).or_default();
                        usage.exited_threads_cpu_ns =
                            (usage.exited_threads_cpu_ns).saturating_add(sib_rt.user_cpu_ns);
                    }
                }
                let mut tid = tid;
                if let Some(old_tid) = de_thread.promoted_from {
                    let new_tid = de_thread.surviving_tid;
                    task.tid = new_tid;
                    self.sched.promote_task_id(old_tid, new_tid, task.clone());
                    self.pending_syscall.remove(&old_tid);
                    self.rseqs.remove_task(old_tid);
                    self.signals.move_task_queue(old_tid, new_tid);
                    if let Some(rt) = self.task_runtime.remove(&old_tid) {
                        self.task_runtime.insert(new_tid, rt);
                    }
                    tid = new_tid;
                }
                for h in cloexec_files {
                    for wtid in self.file_locks.release_pid(h, task.tgid) {
                        let _ = self.sched.enqueue(wtid);
                    }
                }
                for closed_ofd in &res.cloexec_closed {
                    self.release_ofd(closed_ofd);
                }
                self.signals.reset_on_exec(sighand_id);
                self.process_timers.delete_on_exec(task.tgid);
                discard_timer_signals(self.procs, self.signals, task.tgid);
                if let Some(tg) = self.procs.thread_group_mut(task.tgid) {
                    tg.has_execed = true;
                    tg.ended_leader = None;
                }
                if let Some(rec) = self.procs.process_mut(tid) {
                    rec.creds.suid = rec.creds.euid;
                    rec.creds.sgid = rec.creds.egid;
                }
                self.rseqs.remove_task(tid);
                let wake_parent = if let Some(rt) = self.task_runtime.get_mut(&tid) {
                    rt.alt_stack = disabled_sigstack();
                    rt.pending_sigmask_restore = None;
                    // A script gives the process its own name, not that of the interpreter.
                    let name = raw_path.rsplit(|&byte| byte == b'/').next();
                    rt.set_comm(name.unwrap_or(&raw_path));
                    frame.user_space_mut().reset_task_xsave(rt.xsave_ctx_id);
                    rt.vfork_parent.take()
                } else {
                    None
                };
                if let Some(parent_tid) = wake_parent {
                    let _ = self.sched.enqueue(parent_tid);
                }
                self.pending_syscall.remove(&tid);
                if let Some(_err) = res.teardown_error {
                    return Err(Errno::EIO);
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_WAIT4 => {
                let pid = args.args[0] as i32;
                let wstatus_ptr = args.args[1];
                let options = args.args[2] as u32;
                let rusage_ptr = args.args[3];
                let outcome = self.procs.sys_wait4(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    self.sched,
                    tid,
                    pid,
                    wstatus_ptr,
                    options,
                    rusage_ptr,
                )?;
                if let SyscallOutcome::Return(reaped) = outcome {
                    if let Some(child_tid) = TaskId::new(reaped as u32) {
                        count_reaped_child(self.procs, self.tg_rusage, task.tgid, child_tid);
                    }
                }
                if matches!(outcome, SyscallOutcome::Yield(_)) {
                    self.pending_syscall.insert(
                        tid,
                        PendingSyscall::Wait4 {
                            pid,
                            wstatus_ptr,
                            options,
                            rusage_ptr,
                        },
                    );
                    task.state = TaskState::Blocked;
                }
                Ok(outcome)
            }

            // --- Futex / TLS / rseq / robust list ---
            SYS_SET_TID_ADDRESS => Ok(SyscallOutcome::Return(sys_set_tid_address(
                task,
                args.args[0],
            ))),
            SYS_FUTEX => {
                let uaddr = args.args[0];
                let op = args.args[1] as u32;
                let uaddr2 = args.args[4];
                let private = (op & crate::futex_rseq::FUTEX_PRIVATE_FLAG) != 0;
                let (k1, k2) = if private {
                    (None, None)
                } else {
                    let vmas_opt = self.procs.addr_space(as_id).map(|(_, v, _)| v);
                    (
                        vmas_opt.and_then(|v| v.shared_futex_key(uaddr)),
                        vmas_opt.and_then(|v| v.shared_futex_key(uaddr2)),
                    )
                };
                sys_futex_with_key_resolver(
                    self.futexes,
                    frame,
                    self.sched,
                    tid,
                    asid,
                    uaddr,
                    op,
                    args.args[2] as u32,
                    args.args[3],
                    uaddr2,
                    args.args[5] as u32,
                    |_, addr| {
                        if addr == uaddr {
                            k1
                        } else if addr == uaddr2 {
                            k2
                        } else {
                            None
                        }
                    },
                )
            }
            SYS_ARCH_PRCTL => {
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                let ret = sys_arch_prctl_with_cow(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    vmas,
                    task,
                    args.args[0] as u32,
                    args.args[1],
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_RSEQ => {
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                let ret = sys_rseq_with_cow(
                    self.rseqs,
                    frame.user_space_mut(),
                    self.frame_alloc,
                    vmas,
                    task,
                    args.args[0],
                    args.args[1] as u32,
                    args.args[2] as u32,
                    args.args[3] as u32,
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_SET_ROBUST_LIST => Ok(SyscallOutcome::Return(sys_set_robust_list(
                task,
                args.args[0],
                args.args[1] as usize,
            )?)),
            SYS_GET_ROBUST_LIST => {
                let target_pid = args.args[0] as i32;
                let target_task = if target_pid == 0 {
                    Some(task.clone())
                } else {
                    TaskId::new(target_pid as u32)
                        .and_then(|t| self.procs.process(t).map(|r| r.task.clone()))
                };
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                let ret = sys_get_robust_list_with_cow(
                    frame.user_space_mut(),
                    self.frame_alloc,
                    vmas,
                    task,
                    target_task.as_ref(),
                    target_pid,
                    args.args[1],
                    args.args[2],
                )?;
                Ok(SyscallOutcome::Return(ret))
            }

            // --- Signals ---
            SYS_RT_SIGACTION => {
                let ret = sys_rt_sigaction(
                    frame,
                    self.procs,
                    self.signals,
                    self.frame_alloc,
                    tid,
                    args.args[0] as i32,
                    args.args[1],
                    args.args[2],
                    args.args[3] as usize,
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_RT_SIGPROCMASK => {
                let ret = sys_rt_sigprocmask(
                    frame,
                    self.procs,
                    self.frame_alloc,
                    tid,
                    args.args[0] as i32,
                    args.args[1],
                    args.args[2],
                    args.args[3] as usize,
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_RT_SIGPENDING => {
                let len = usize::try_from(args.args[1]).map_err(|_| Errno::EINVAL)?;
                if len > SIGSET_SIZE {
                    return Err(Errno::EINVAL);
                }
                let blocked = SigSet::from_raw(self.procs.sigmask(tid)?);
                let pending = self.signals.pending_mask(tid, task.tgid);
                let raw = pending.intersection(blocked).to_le_bytes();
                self.write_user(frame, as_id, asid, args.args[0], &raw[..len])?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_PAUSE => self.wait_for_signal(task, fs_info_id, None),
            SYS_RT_SIGSUSPEND => {
                if args.args[1] != SIGSET_SIZE as u64 {
                    return Err(Errno::EINVAL);
                }
                let mask = self.read_user(frame, as_id, asid, args.args[0])?;
                self.wait_for_signal(task, fs_info_id, Some(SigSet::from_le_bytes(mask)))
            }
            SYS_RT_SIGTIMEDWAIT => {
                let [set_va, info_va, timeout_va, set_len, ..] = args.args;
                if set_len != SIGSET_SIZE as u64 {
                    return Err(Errno::EINVAL);
                }
                let set = SigSet::from_le_bytes(self.read_user(frame, as_id, asid, set_va)?);
                let set = set.with_blockable();
                let timeout = if timeout_va == 0 {
                    None
                } else {
                    let raw = self.read_user(frame, as_id, asid, timeout_va)?;
                    let timeout = TimeSpec::from_le_bytes(raw);
                    timeout.validate()?;
                    Some(timeout)
                };
                if let Some(taken) = take_waited_signal(self.procs, self.signals, tid, set) {
                    write_siginfo(
                        frame,
                        self.procs,
                        self.frame_alloc,
                        self.file_cache,
                        self.fs,
                        as_id,
                        asid,
                        info_va,
                        taken.info,
                    )?;
                    return Ok(SyscallOutcome::Return(u64::from(taken.sig)));
                }
                if timeout.is_some_and(TimeSpec::is_zero) {
                    return Err(Errno::EAGAIN);
                }
                if self.is_signal_deliverable(tid) {
                    return Err(Errno::EINTR);
                }
                let deadline_ns = match timeout {
                    Some(timeout) => {
                        let (slept, _) =
                            self.sched
                                .sleep_timeout(frame, tid, timeout, Errno::EAGAIN)?;
                        let SleepOutcome::Sleeping { deadline_ns } = slept else {
                            return Err(Errno::EAGAIN);
                        };
                        Some(deadline_ns)
                    }
                    None => {
                        self.sched.block_task(tid)?;
                        None
                    }
                };
                self.signals.set_waited(tid, set);
                self.pending_syscall.insert(
                    tid,
                    PendingSyscall::SigTimedWait {
                        set,
                        info_va,
                        deadline_ns,
                    },
                );
                task.state = TaskState::Blocked;
                Ok(SyscallOutcome::Yield(0))
            }
            SYS_RT_SIGRETURN => {
                let group_tgid = task.tgid;
                let ctid_keys = snapshot_clear_child_tid_keys(self.procs, tid, true);
                let xsave_ctx_id = self.task_runtime.get(&tid).map_or(0, |rt| rt.xsave_ctx_id);
                match sys_rt_sigreturn_with_xsave(frame, self.procs, tid, xsave_ctx_id) {
                    Ok(_) => {}
                    Err(SigreturnError::BadFrame(_)) => {
                        walk_robust_lists_for_exit(
                            self.procs,
                            self.futexes,
                            frame,
                            self.frame_alloc,
                            self.sched,
                            tid,
                            true,
                        );
                        let mut hook = KernelOfdHook {
                            pseudo_fs: self.pseudo_fs,
                            pipes: self.pipes,
                            events: self.events,
                            epolls: self.epolls,
                            sockets: self.sockets.as_deref_mut(),
                            sched: self.sched,
                            file_locks: self.file_locks,
                        };
                        let exit_outcome = self.procs.terminate_by_signal(
                            frame.user_space_mut(),
                            self.frame_alloc,
                            group_tgid,
                            SIGSEGV,
                            true,
                            &mut hook,
                        )?;
                        *self.pending_exit =
                            Some((exit_outcome, Some(ppid), group_tgid, ctid_keys));
                        return Ok(SyscallOutcome::Return(0));
                    }
                    Err(SigreturnError::NoSuchTask) => return Err(Errno::ESRCH),
                }
                if let Some(updated) = self.procs.process(tid) {
                    task.regs = updated.task.regs;
                    task.state = updated.task.state;
                }
                Ok(SyscallOutcome::Return(task.regs.rax))
            }
            SYS_KILL => {
                let outcome = kill_with_outcome(
                    self.procs,
                    self.signals,
                    tid,
                    args.args[0] as i32,
                    args.args[1] as i32,
                )?;
                self.apply_signal_send_outcome(outcome);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TKILL => {
                let outcome = tkill_with_outcome(
                    self.procs,
                    self.signals,
                    tid,
                    args.args[0] as i32,
                    args.args[1] as i32,
                )?;
                self.apply_signal_send_outcome(outcome);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TGKILL => {
                let outcome = tgkill_with_outcome(
                    self.procs,
                    self.signals,
                    tid,
                    args.args[0] as i32,
                    args.args[1] as i32,
                    args.args[2] as i32,
                )?;
                self.apply_signal_send_outcome(outcome);
                Ok(SyscallOutcome::Return(0))
            }

            // --- Timers / Clocks ---
            SYS_ALARM => {
                let timeout = ITimerSpec {
                    it_interval: TimeSpec::ZERO,
                    it_value: TimeSpec::new(i64::from(args.args[0] as u32), 0),
                };
                let now_ns = frame.monotonic_ns();
                let old = self.process_timers.set_real(task.tgid, timeout, now_ns)?;
                self.sync_extra_timer_deadline();
                Ok(SyscallOutcome::Return(alarm_seconds(old.it_value)))
            }
            SYS_GETITIMER => {
                if args.args[0] as i32 != ITIMER_REAL {
                    return Err(Errno::EINVAL);
                }
                let left = self.process_timers.real(task.tgid, frame.monotonic_ns());
                let raw = itimerval_to_le_bytes(left);
                self.write_user(frame, as_id, asid, args.args[1], &raw)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_SETITIMER => {
                let [which, new_va, old_va, ..] = args.args;
                // Linux disarms the timer if there is no new value.
                let new = if new_va == 0 {
                    ITimerSpec::ZERO
                } else {
                    let raw: [u8; ITIMERVAL_SIZE] = self.read_user(frame, as_id, asid, new_va)?;
                    itimerval_from_le_bytes(&raw)?
                };
                if which as i32 != ITIMER_REAL {
                    return Err(Errno::EINVAL);
                }
                let now_ns = frame.monotonic_ns();
                let old = self.process_timers.set_real(task.tgid, new, now_ns)?;
                self.sync_extra_timer_deadline();
                if old_va != 0 {
                    let raw = itimerval_to_le_bytes(old);
                    self.write_user(frame, as_id, asid, old_va, &raw)?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIMER_CREATE => {
                let [clock_id, event_va, id_va, ..] = args.args;
                let event = if event_va == 0 {
                    TimerEvent::default_for(task.tgid)
                } else {
                    let raw: [u8; SIGEVENT_SIZE] = self.read_user(frame, as_id, asid, event_va)?;
                    TimerEvent::from_le_bytes(&raw, self.procs, task.tgid)?
                };
                let id = self
                    .process_timers
                    .create(task.tgid, clock_id as i32, event)?;
                let written = self.write_user(frame, as_id, asid, id_va, &id.to_le_bytes());
                if written.is_err() {
                    self.process_timers.delete(task.tgid, id)?;
                }
                written.map(|()| SyscallOutcome::Return(0))
            }
            SYS_TIMER_SETTIME => {
                let [id, flags, new_va, old_va, ..] = args.args;
                if new_va == 0 {
                    return Err(Errno::EINVAL);
                }
                let raw: [u8; ITIMERSPEC_SIZE] = self.read_user(frame, as_id, asid, new_va)?;
                let now_ns = frame.monotonic_ns();
                let old = self.process_timers.settime(
                    task.tgid,
                    id as i32,
                    flags as u32,
                    ITimerSpec::from_le_bytes(&raw),
                    now_ns,
                    wall_clock_offset_ns(frame, now_ns)?,
                )?;
                self.sync_extra_timer_deadline();
                if old_va != 0 {
                    self.write_user(frame, as_id, asid, old_va, &old.to_le_bytes())?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIMER_GETTIME => {
                let now_ns = frame.monotonic_ns();
                let id = args.args[0] as i32;
                let left = self.process_timers.gettime(task.tgid, id, now_ns)?;
                self.write_user(frame, as_id, asid, args.args[1], &left.to_le_bytes())?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIMER_GETOVERRUN => {
                let id = args.args[0] as i32;
                let count = self.process_timers.overrun(task.tgid, id, self.signals)?;
                Ok(SyscallOutcome::Return(count as u64))
            }
            SYS_TIMER_DELETE => {
                self.process_timers.delete(task.tgid, args.args[0] as i32)?;
                self.sync_extra_timer_deadline();
                Ok(SyscallOutcome::Return(0))
            }
            SYS_CLOCK_GETTIME => {
                let ts = self.read_clock(frame, task, args.args[0] as i32)?;
                self.ensure_writable(frame, as_id, asid, args.args[1], 16)?;
                copy_to_user_chunked(frame, asid, args.args[1], &ts.to_le_bytes(), |_, _| Ok(()))?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_CLOCK_GETRES => {
                self.read_clock(frame, task, args.args[0] as i32)?;
                if args.args[1] != 0 {
                    let ts = TimeSpec::from_ns(1).to_le_bytes();
                    self.ensure_writable(frame, as_id, asid, args.args[1], ts.len())?;
                    copy_to_user_chunked(frame, asid, args.args[1], &ts, |_, _| Ok(()))?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETTIMEOFDAY => {
                if args.args[0] != 0 {
                    let ts = clock_gettime(frame, CLOCK_REALTIME)?;
                    let mut raw = [0u8; TIMEVAL_SIZE];
                    raw[0..8].copy_from_slice(&ts.tv_sec.to_le_bytes());
                    raw[8..16].copy_from_slice(&(ts.tv_nsec / 1000).to_le_bytes());
                    self.ensure_writable(frame, as_id, asid, args.args[0], TIMEVAL_SIZE)?;
                    copy_to_user_chunked(frame, asid, args.args[0], &raw, |_, _| Ok(()))?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_TIME => {
                // A C library without a vDSO uses this for `time`.
                let now = clock_gettime(frame, CLOCK_REALTIME)?.tv_sec;
                if args.args[0] != 0 {
                    self.write_user(frame, as_id, asid, args.args[0], &now.to_le_bytes())?;
                }
                Ok(SyscallOutcome::Return(now as u64))
            }
            SYS_NANOSLEEP => {
                let ts: TimeSpec = read_user_timespec(frame.user_space(), asid, args.args[0])?;
                let rem_va = args.args[1];
                let now = frame.monotonic_ns();
                match self.sched.nanosleep(frame, tid, ts)? {
                    SleepOutcome::Immediate => Ok(SyscallOutcome::Return(0)),
                    SleepOutcome::Sleeping { deadline_ns } => {
                        let _ = now;
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::Sleep {
                                deadline_mono_ns: deadline_ns,
                                rem_va,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }
            SYS_CLOCK_NANOSLEEP => {
                const TIMER_ABSTIME: u32 = 1;
                let clock_id = args.args[0] as i32;
                let flags = args.args[1] as u32;
                let req_va = args.args[2];
                let rem_va = args.args[3];
                if clock_id != CLOCK_REALTIME && clock_id != CLOCK_MONOTONIC {
                    return Err(Errno::EINVAL);
                }
                if (flags & !TIMER_ABSTIME) != 0 {
                    return Err(Errno::EINVAL);
                }
                let req: TimeSpec = read_user_timespec(frame.user_space(), asid, req_va)?;
                let req_ns_u128 = req.to_ns_u128()?;
                let is_abs = (flags & TIMER_ABSTIME) != 0;
                let dur = if is_abs {
                    let cur_ns = if clock_id == CLOCK_REALTIME {
                        frame.wall_clock_ns()
                    } else {
                        frame.monotonic_ns()
                    };
                    if req_ns_u128 <= u128::from(cur_ns) {
                        return Ok(SyscallOutcome::Return(0));
                    }
                    let delta = (req_ns_u128 - u128::from(cur_ns)).min(u128::from(u64::MAX)) as u64;
                    TimeSpec::from_ns(delta)
                } else {
                    req
                };
                let saved_rem = if is_abs { 0 } else { rem_va };
                match self.sched.nanosleep(frame, tid, dur)? {
                    SleepOutcome::Immediate => Ok(SyscallOutcome::Return(0)),
                    SleepOutcome::Sleeping { deadline_ns } => {
                        self.pending_syscall.insert(
                            tid,
                            PendingSyscall::Sleep {
                                deadline_mono_ns: deadline_ns,
                                rem_va: saved_rem,
                            },
                        );
                        task.state = TaskState::Blocked;
                        Ok(SyscallOutcome::Yield(0))
                    }
                }
            }

            // --- Identity / Misc / Resource limits / Entropy ---
            SYS_GETPID => Ok(SyscallOutcome::Return(sys_getpid(task))),
            SYS_GETTID => Ok(SyscallOutcome::Return(sys_gettid(task))),
            SYS_GETPPID => Ok(SyscallOutcome::Return(sys_getppid(self.procs, tid)?)),
            SYS_GETUID => Ok(SyscallOutcome::Return(sys_getuid(&creds))),
            SYS_GETEUID => Ok(SyscallOutcome::Return(sys_geteuid(&creds))),
            SYS_GETGID => Ok(SyscallOutcome::Return(sys_getgid(&creds))),
            SYS_GETEGID => Ok(SyscallOutcome::Return(sys_getegid(&creds))),
            SYS_GETRESUID => Ok(SyscallOutcome::Return(sys_getresuid(
                frame,
                asid,
                &creds,
                args.args[0],
                args.args[1],
                args.args[2],
            )?)),
            SYS_GETRESGID => Ok(SyscallOutcome::Return(sys_getresgid(
                frame,
                asid,
                &creds,
                args.args[0],
                args.args[1],
                args.args[2],
            )?)),
            SYS_GETPGRP => Ok(SyscallOutcome::Return(sys_getpgrp(self.procs, tid)?)),
            SYS_GETPGID => Ok(SyscallOutcome::Return(sys_getpgid(
                self.procs,
                tid,
                args.args[0] as i32,
            )?)),
            SYS_SETPGID => Ok(SyscallOutcome::Return(sys_setpgid(
                self.procs,
                tid,
                args.args[0] as i32,
                args.args[1] as i32,
            )?)),
            SYS_GETSID => Ok(SyscallOutcome::Return(sys_getsid(
                self.procs,
                tid,
                args.args[0] as i32,
            )?)),
            SYS_SETSID => Ok(SyscallOutcome::Return(sys_setsid(self.procs, tid)?)),
            SYS_SETUID | SYS_SETREUID | SYS_SETRESUID | SYS_SETGID | SYS_SETREGID
            | SYS_SETRESGID => {
                let [a, b, c] = [args.args[0], args.args[1], args.args[2]].map(|id| id as u32);
                let privileged = creds.euid == 0;
                let is_user = matches!(args.nr, SYS_SETUID | SYS_SETREUID | SYS_SETRESUID);
                let ids = if is_user {
                    creds.user_ids()
                } else {
                    creds.group_ids()
                };
                let ids = match args.nr {
                    SYS_SETUID | SYS_SETGID => ids.set(a, privileged)?,
                    SYS_SETREUID | SYS_SETREGID => ids.set_real_effective(a, b, privileged)?,
                    _ => ids.set_all(a, b, c, privileged)?,
                };
                self.procs.process_mut(tid).ok_or(Errno::ESRCH)?.creds = if is_user {
                    creds.with_user_ids(ids)
                } else {
                    creds.with_group_ids(ids)
                };
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETGROUPS => {
                let groups = self.procs.process(tid).ok_or(Errno::ESRCH)?.groups.clone();
                let size = args.args[0] as i32;
                if size < 0 || (size > 0 && (size as usize) < groups.len()) {
                    return Err(Errno::EINVAL);
                }
                if size > 0 && !groups.is_empty() {
                    let raw: Vec<u8> = groups.iter().flat_map(|gid| gid.to_le_bytes()).collect();
                    self.ensure_writable(frame, as_id, asid, args.args[1], raw.len())?;
                    copy_to_user_chunked(frame, asid, args.args[1], &raw, |_, _| Ok(()))?;
                }
                Ok(SyscallOutcome::Return(groups.len() as u64))
            }
            SYS_SETGROUPS => {
                if creds.euid != 0 {
                    return Err(Errno::EPERM);
                }
                let count = args.args[0] as u32 as usize;
                if count > MAX_GROUPS {
                    return Err(Errno::EINVAL);
                }
                let mut raw = vec![0u8; count * 4];
                if count > 0 {
                    self.ensure_readable(frame, as_id, asid, args.args[1], raw.len())?;
                    copy_from_user_chunked(frame, asid, args.args[1], &mut raw, |_, _| Ok(()))?;
                }
                let mut groups: Vec<u32> = raw
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|gid| u32::from_le_bytes(*gid))
                    .collect();
                if groups.contains(&IdSet::KEEP) {
                    return Err(Errno::EINVAL);
                }
                groups.sort_unstable();
                self.procs.process_mut(tid).ok_or(Errno::ESRCH)?.groups = groups.into();
                Ok(SyscallOutcome::Return(0))
            }
            SYS_UMASK => {
                let old = sys_umask(self.fs_ctx, args.args[0] as u32);
                if let Some(fi) = self.fs_infos.get_mut(fs_info_id) {
                    fi.umask = self.fs_ctx.umask();
                }
                Ok(SyscallOutcome::Return(old))
            }
            SYS_FCHMOD => {
                let fd = args.args[0] as i32;
                let mode = args.args[1] as u32;
                if let Some(node) = self.open_terminal_node(fd_id, fd)? {
                    self.pseudo_fs.set_mode(node, mode);
                    return Ok(SyscallOutcome::Return(0));
                }
                self.check_rw()?;
                let handle = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    match fds.get(fd)?.kind {
                        OfdKind::File(h) | OfdKind::Dir(h) => h,
                        OfdKind::Unix(id) => {
                            self.events.unix.set_mode(id, mode)?;
                            return Ok(SyscallOutcome::Return(0));
                        }
                        _ => return Ok(SyscallOutcome::Return(0)),
                    }
                };
                let cur = self.fs.getattr(handle).map_err(Errno::from)?;
                let attr = snapfs_core::SetAttr {
                    mode: Some((cur.mode & 0o170000) | (mode & 0o7777)),
                    uid: None,
                    gid: None,
                    flags: None,
                    atime_ns: None,
                    mtime_ns: None,
                    ctime_ns: Some(frame.wall_clock_ns()),
                };
                let _ = self.fs.setattr(handle, attr).map_err(Errno::from)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_CHMOD | SYS_FCHMODAT => {
                let (dirfd, path_va, mode) = if args.nr == SYS_CHMOD {
                    (AT_FDCWD, args.args[0], args.args[1] as u32)
                } else {
                    (args.args[0] as i32, args.args[1], args.args[2] as u32)
                };
                let raw =
                    self.copy_cstr_faulting(frame, as_id, asid, path_va, MAX_EXEC_PATH_LEN)?;
                if let Some(node) = self.find_terminal_node(&caller, dirfd, &raw, true)? {
                    self.pseudo_fs.set_mode(node, mode);
                    return Ok(SyscallOutcome::Return(0));
                }
                self.check_rw()?;
                let (entry, place) = self
                    .find_snapfs_file(&caller, dirfd, &raw, true)?
                    .ok_or(Errno::EROFS)?;
                let handle = entry.handle;
                let cur = self.fs.getattr(handle).map_err(Errno::from)?;
                let attr = snapfs_core::SetAttr {
                    mode: Some((cur.mode & 0o170000) | (mode & 0o7777)),
                    uid: None,
                    gid: None,
                    flags: None,
                    atime_ns: None,
                    mtime_ns: None,
                    ctime_ns: Some(frame.wall_clock_ns()),
                };
                let _ = self.fs.setattr(handle, attr).map_err(Errno::from)?;
                let event = FileEvent::of_entry(IN_ATTRIB, &entry, place);
                self.events.inotify.log(event);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_FCHOWN => {
                let fd = args.args[0] as i32;
                let uid = args.args[1] as u32;
                let gid = args.args[2] as u32;
                if let Some(node) = self.open_terminal_node(fd_id, fd)? {
                    self.pseudo_fs.set_owner(node, uid, gid);
                    return Ok(SyscallOutcome::Return(0));
                }
                self.check_rw()?;
                let handle = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    match fds.get(fd)?.kind {
                        OfdKind::File(h) | OfdKind::Dir(h) => h,
                        _ => return Ok(SyscallOutcome::Return(0)),
                    }
                };
                let attr = snapfs_core::SetAttr {
                    mode: None,
                    uid: (uid != u32::MAX).then_some(uid),
                    gid: (gid != u32::MAX).then_some(gid),
                    flags: None,
                    atime_ns: None,
                    mtime_ns: None,
                    ctime_ns: Some(frame.wall_clock_ns()),
                };
                let _ = self.fs.setattr(handle, attr).map_err(Errno::from)?;
                Ok(SyscallOutcome::Return(0))
            }
            SYS_CHOWN | SYS_LCHOWN | SYS_FCHOWNAT => {
                let (dirfd, path_va, uid, gid, flags) = if args.nr == SYS_FCHOWNAT {
                    (
                        args.args[0] as i32,
                        args.args[1],
                        args.args[2] as u32,
                        args.args[3] as u32,
                        args.args[4] as u32,
                    )
                } else {
                    (
                        AT_FDCWD,
                        args.args[0],
                        args.args[1] as u32,
                        args.args[2] as u32,
                        if args.nr == SYS_LCHOWN {
                            0x100u32 // AT_SYMLINK_NOFOLLOW
                        } else {
                            0u32
                        },
                    )
                };
                let raw =
                    self.copy_cstr_faulting(frame, as_id, asid, path_va, MAX_EXEC_PATH_LEN)?;
                let of_open_file =
                    raw.is_empty() && (flags & crate::file_syscalls::AT_EMPTY_PATH) != 0;
                let follow = flags & 0x100u32 == 0;
                let terminal = if !of_open_file {
                    self.find_terminal_node(&caller, dirfd, &raw, follow)?
                } else if dirfd != AT_FDCWD {
                    self.open_terminal_node(fd_id, dirfd)?
                } else {
                    None
                };
                if let Some(node) = terminal {
                    self.pseudo_fs.set_owner(node, uid, gid);
                    return Ok(SyscallOutcome::Return(0));
                }
                self.check_rw()?;
                let event = if of_open_file {
                    if dirfd == AT_FDCWD {
                        FileEvent::new(IN_ATTRIB, self.fs_ctx.cwd(), None, true)
                    } else {
                        let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                        match FileEvent::of_open_file(IN_ATTRIB, fds.get(dirfd)?) {
                            Some(event) => event,
                            None => return Ok(SyscallOutcome::Return(0)),
                        }
                    }
                } else {
                    let (entry, place) = self
                        .find_snapfs_file(&caller, dirfd, &raw, follow)?
                        .ok_or(Errno::EROFS)?;
                    FileEvent::of_entry(IN_ATTRIB, &entry, place)
                };
                let handle = event.file.ok_or(Errno::EBADF)?;
                let attr = snapfs_core::SetAttr {
                    mode: None,
                    uid: (uid != u32::MAX).then_some(uid),
                    gid: (gid != u32::MAX).then_some(gid),
                    flags: None,
                    atime_ns: None,
                    mtime_ns: None,
                    ctime_ns: Some(frame.wall_clock_ns()),
                };
                self.fs.setattr(handle, attr).map_err(Errno::from)?;
                self.events.inotify.log(event);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_UTIMENSAT => {
                const UTIME_NOW: i64 = 0x3fff_ffff;
                const UTIME_OMIT: i64 = 0x3fff_fffe;
                self.check_rw()?;
                let dirfd = args.args[0] as i32;
                let path_va = args.args[1];
                let times_va = args.args[2];
                let flags = args.args[3] as u32;
                let now_ns = frame.wall_clock_ns();
                let (atime_ns, mtime_ns) = if times_va == 0 {
                    (Some(now_ns), Some(now_ns))
                } else {
                    self.ensure_readable(frame, as_id, asid, times_va, 32)?;
                    let mut raw_ts = [0u8; 32];
                    copy_from_user_chunked(frame, asid, times_va, &mut raw_ts, |_, _| Ok(()))?;
                    let parse_ts = |b: &[u8]| -> Result<Option<u64>, Errno> {
                        let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
                        let nsec = i64::from_le_bytes(b[8..16].try_into().unwrap());
                        if nsec == UTIME_OMIT {
                            return Ok(None);
                        }
                        if nsec == UTIME_NOW {
                            return Ok(Some(now_ns));
                        }
                        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                            return Err(Errno::EINVAL);
                        }
                        let total = (sec as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(nsec as u64);
                        Ok(Some(total))
                    };
                    (parse_ts(&raw_ts[0..16])?, parse_ts(&raw_ts[16..32])?)
                };
                if atime_ns.is_none() && mtime_ns.is_none() {
                    return Ok(SyscallOutcome::Return(0));
                }
                let changed = match (atime_ns, mtime_ns) {
                    (Some(_), None) => IN_ACCESS,
                    (None, Some(_)) => IN_MODIFY,
                    _ => IN_ATTRIB,
                };
                let event = if path_va == 0 {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    match FileEvent::of_open_file(changed, fds.get(dirfd)?) {
                        Some(event) => event,
                        None => return Ok(SyscallOutcome::Return(0)),
                    }
                } else {
                    let raw =
                        self.copy_cstr_faulting(frame, as_id, asid, path_va, MAX_EXEC_PATH_LEN)?;
                    let follow = flags & 0x100u32 == 0;
                    let (entry, place) = self
                        .find_snapfs_file(&caller, dirfd, &raw, follow)?
                        .ok_or(Errno::EROFS)?;
                    FileEvent::of_entry(changed, &entry, place)
                };
                let handle = event.file.ok_or(Errno::EBADF)?;
                let attr = snapfs_core::SetAttr {
                    mode: None,
                    uid: None,
                    gid: None,
                    flags: None,
                    atime_ns,
                    mtime_ns,
                    ctime_ns: Some(now_ns),
                };
                self.fs.setattr(handle, attr).map_err(Errno::from)?;
                self.events.inotify.log(event);
                Ok(SyscallOutcome::Return(0))
            }
            SYS_UNAME => {
                self.ensure_writable(
                    frame,
                    as_id,
                    asid,
                    args.args[0],
                    crate::misc_syscalls::UTSNAME_SIZE,
                )?;
                Ok(SyscallOutcome::Return(sys_uname(
                    frame,
                    asid,
                    args.args[0],
                    self.misc.uts(),
                )?))
            }
            SYS_SYSINFO => {
                let total = (self.frame_alloc.total_pages() as u64) * PAGE_SIZE;
                let free = (self.frame_alloc.free_pages() as u64) * PAGE_SIZE;
                let proc_count = self.procs.thread_group_count();
                self.ensure_writable(
                    frame,
                    as_id,
                    asid,
                    args.args[0],
                    crate::misc_syscalls::SYSINFO_SIZE,
                )?;
                Ok(SyscallOutcome::Return(sys_sysinfo(
                    frame,
                    asid,
                    args.args[0],
                    total,
                    free,
                    proc_count,
                )?))
            }
            SYS_GETRLIMIT => Ok(SyscallOutcome::Return(sys_getrlimit(
                frame,
                self.procs,
                self.misc,
                tid,
                args.args[0] as u32,
                args.args[1],
            )?)),
            SYS_SETRLIMIT => Ok(SyscallOutcome::Return(sys_setrlimit(
                frame,
                self.procs,
                self.misc,
                tid,
                args.args[0] as u32,
                args.args[1],
            )?)),
            SYS_PRLIMIT64 => Ok(SyscallOutcome::Return(sys_prlimit64(
                frame,
                self.procs,
                self.misc,
                tid,
                args.args[0] as i32,
                args.args[1] as u32,
                args.args[2],
                args.args[3],
            )?)),
            SYS_GETCPU => Ok(SyscallOutcome::Return(sys_getcpu(
                frame,
                asid,
                args.args[0],
                args.args[1],
                args.args[2],
            )?)),
            SYS_GETRANDOM => {
                let len = usize::try_from(args.args[1]).map_err(|_| Errno::EINVAL)?;
                self.ensure_writable(frame, as_id, asid, args.args[0], len)?;
                let outcome = sys_getrandom(
                    frame,
                    asid,
                    args.args[0],
                    len,
                    args.args[2] as u32,
                    self.entropy,
                )?;
                match outcome {
                    EntropyIoOutcome::Copied(n) => Ok(SyscallOutcome::Return(n)),
                    EntropyIoOutcome::WouldBlock => Err(Errno::EAGAIN),
                }
            }

            // --- LX31a runtime syscalls (Python/Node startup & smoke suites) ---
            SYS_GETCWD => {
                let buf_va = args.args[0];
                let size = usize::try_from(args.args[1]).map_err(|_| Errno::ERANGE)?;
                if size == 0 {
                    return Err(Errno::ERANGE);
                }
                let cwd_path = self.current_cwd_path(cwd_path, pseudo_cwd, fs_info_id)?;
                let needed = cwd_path.len().checked_add(1).ok_or(Errno::ERANGE)?;
                if needed > size {
                    return Err(Errno::ERANGE);
                }
                validate_user_range(buf_va, needed)?;
                self.ensure_writable(frame, as_id, asid, buf_va, needed)?;
                let mut out = cwd_path;
                out.push(0);
                frame
                    .user_space_mut()
                    .copy_to_user(asid, buf_va, &out)
                    .map_err(Errno::from)?;
                Ok(SyscallOutcome::Return(needed as u64))
            }
            SYS_CHDIR => self.change_dir(frame, task, &caller, fs_info_id, args.args[0]),
            SYS_FCHDIR => {
                let fd = args.args[0] as i32;
                self.change_dir_to_open(FdPlace { table: fd_id, fd }, fs_info_id)
            }
            SYS_ACCESS | SYS_FACCESSAT | SYS_FACCESSAT2 => {
                self.access_call(frame, task, &caller, args)
            }
            SYS_READLINK | SYS_READLINKAT => self.readlink_call(frame, task, &caller, args),
            SYS_IOCTL => {
                let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                let kind = fds.get(args.args[0] as i32)?.kind;
                if let (OfdKind::Inotify(id), FIONREAD) = (kind, args.args[1]) {
                    let unread = self.events.inotify.unread_bytes(id)? as u32;
                    self.ensure_writable(frame, as_id, asid, args.args[2], 4)?;
                    let bytes = unread.to_le_bytes();
                    copy_to_user_chunked(frame, asid, args.args[2], &bytes, |_, _| Ok(()))?;
                    return Ok(SyscallOutcome::Return(0));
                }
                if let OfdKind::Pty(end) = kind {
                    let (fd, cmd, arg) = (args.args[0] as i32, args.args[1], args.args[2]);
                    if ![FIOCLEX, FIONCLEX, FIONBIO].contains(&cmd) {
                        return self
                            .terminal_ioctl(frame, task, as_id, fd_id, fd, end, cmd as u32, arg);
                    }
                }
                if let OfdKind::Unix(id) = kind {
                    let (cmd, arg) = (args.args[1], args.args[2]);
                    if ![FIOCLEX, FIONCLEX, FIONBIO].contains(&cmd) {
                        return self.unix_ioctl(frame, task, id, cmd as u32, arg);
                    }
                }
                let (fds, _) = self.procs.fd_table_mut(fd_id).ok_or(Errno::EBADF)?;
                let ret = sys_ioctl(
                    frame,
                    fds,
                    asid,
                    args.args[0] as i32,
                    args.args[1],
                    args.args[2],
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_MSYNC => {
                let files = {
                    let (_, vmas, _) = self.procs.addr_space(as_id).ok_or(Errno::EINVAL)?;
                    files_to_msync(vmas, args.args[0], args.args[1], args.args[2] as i32)?
                };
                for file in files {
                    self.save_shared_pages(frame, Some(file))?;
                    self.file_cache.shared.take_error(file)?;
                    self.fs
                        .fsync(file, frame.wall_clock_ns())
                        .map_err(Errno::from)?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_MADVISE => {
                let addr = args.args[0];
                let len = args.args[1];
                let advice = args.args[2] as i32;
                let is_dontneed = classify_madvise(advice)?;
                if !addr.is_multiple_of(PAGE_SIZE) {
                    return Err(Errno::EINVAL);
                }
                if len == 0 {
                    return Ok(SyscallOutcome::Return(0));
                }
                let rem = len & (PAGE_SIZE - 1);
                let aligned_len = if rem == 0 {
                    len
                } else {
                    len.checked_add(PAGE_SIZE - rem).ok_or(Errno::EINVAL)?
                };
                let end = addr.checked_add(aligned_len).ok_or(Errno::ENOMEM)?;
                if end > hv_abi::USER_VA_LIMIT {
                    return Err(Errno::ENOMEM);
                }
                let (_, vmas, _) = self.procs.addr_space_mut(as_id).ok_or(Errno::EINVAL)?;
                vmas.verify_covered(addr, end)?;
                if is_dontneed {
                    vmas.madvise_dontneed(
                        frame.user_space_mut(),
                        self.frame_alloc,
                        asid,
                        addr,
                        len,
                    )?;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_SCHED_YIELD => Ok(SyscallOutcome::Yield(0)),
            SYS_SCHED_GETAFFINITY => {
                let pid = args.args[0] as i32;
                let cpusetsize = args.args[1];
                let mask_va = args.args[2];
                let ret = sys_sched_getaffinity(
                    frame,
                    asid,
                    tid,
                    task.tgid,
                    pid,
                    cpusetsize,
                    mask_va,
                    |f, va, len| {
                        ensure_user_writable_any(
                            f,
                            self.procs,
                            self.frame_alloc,
                            self.file_cache,
                            self.fs,
                            as_id,
                            asid,
                            va,
                            len,
                        )
                    },
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_CAPGET => {
                let hdr_va = args.args[0];
                let data_va = args.args[1];
                let ret = sys_capget(frame, asid, hdr_va, data_va, |f, va, len| {
                    ensure_user_writable_any(
                        f,
                        self.procs,
                        self.frame_alloc,
                        self.file_cache,
                        self.fs,
                        as_id,
                        asid,
                        va,
                        len,
                    )
                })?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_PRCTL => {
                let option = args.args[0];
                let arg2 = args.args[1];
                let arg3 = args.args[2];
                let arg4 = args.args[3];
                let arg5 = args.args[4];
                match option {
                    PR_SET_NAME => {
                        let name = self.copy_cstr_faulting(frame, as_id, asid, arg2, 64)?;
                        self.task_runtime
                            .entry(tid)
                            .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                            .set_comm(&name);
                        Ok(SyscallOutcome::Return(0))
                    }
                    PR_GET_NAME => {
                        validate_user_range(arg2, TASK_COMM_LEN)?;
                        self.ensure_writable(frame, as_id, asid, arg2, TASK_COMM_LEN)?;
                        let comm = self
                            .task_runtime
                            .get(&tid)
                            .map_or([0u8; TASK_COMM_LEN], |rt| rt.comm);
                        frame
                            .user_space_mut()
                            .copy_to_user(asid, arg2, &comm)
                            .map_err(Errno::from)?;
                        Ok(SyscallOutcome::Return(0))
                    }
                    PR_GET_DUMPABLE => {
                        let d = self.task_runtime.get(&tid).is_none_or(|rt| rt.dumpable);
                        Ok(SyscallOutcome::Return(u64::from(d)))
                    }
                    PR_SET_DUMPABLE => {
                        if arg2 != 0 && arg2 != 1 {
                            return Err(Errno::EINVAL);
                        }
                        self.task_runtime
                            .entry(tid)
                            .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                            .dumpable = arg2 == 1;
                        Ok(SyscallOutcome::Return(0))
                    }
                    PR_SET_NO_NEW_PRIVS => {
                        if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                            return Err(Errno::EINVAL);
                        }
                        self.task_runtime
                            .entry(tid)
                            .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                            .no_new_privs = true;
                        Ok(SyscallOutcome::Return(0))
                    }
                    PR_GET_NO_NEW_PRIVS => {
                        let nnp = self
                            .task_runtime
                            .get(&tid)
                            .is_some_and(|rt| rt.no_new_privs);
                        Ok(SyscallOutcome::Return(u64::from(nnp)))
                    }
                    PR_SET_VMA => {
                        if arg2 != PR_SET_VMA_ANON_NAME {
                            return Err(Errno::EINVAL);
                        }
                        Ok(SyscallOutcome::Return(0))
                    }
                    _ => Err(Errno::EINVAL),
                }
            }
            SYS_SIGALTSTACK => {
                let ss_va = args.args[0];
                let old_ss_va = args.args[1];
                let mut old_ss = self
                    .task_runtime
                    .get(&tid)
                    .map_or(disabled_sigstack(), |rt| rt.alt_stack);
                let currently_on = on_alt_stack(task.regs.rsp, old_ss);
                if currently_on {
                    old_ss.ss_flags |= SS_ONSTACK;
                }
                let parsed_new = if ss_va != 0 {
                    if currently_on {
                        return Err(Errno::EPERM);
                    }
                    validate_user_range(ss_va, SIGSTACK_SIZE)?;
                    let mut buf = [0u8; SIGSTACK_SIZE];
                    frame
                        .user_space()
                        .copy_from_user(asid, ss_va, &mut buf)
                        .map_err(Errno::from)?;
                    Some(validate_new_sigstack(decode_sigstack(&buf))?)
                } else {
                    None
                };
                if old_ss_va != 0 {
                    validate_user_range(old_ss_va, SIGSTACK_SIZE)?;
                    self.ensure_writable(frame, as_id, asid, old_ss_va, SIGSTACK_SIZE)?;
                    let enc = encode_sigstack(old_ss);
                    frame
                        .user_space_mut()
                        .copy_to_user(asid, old_ss_va, &enc)
                        .map_err(Errno::from)?;
                }
                if let Some(new_ss) = parsed_new {
                    self.task_runtime
                        .entry(tid)
                        .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                        .alt_stack = new_ss;
                }
                Ok(SyscallOutcome::Return(0))
            }
            SYS_GETRUSAGE => {
                let who = args.args[0] as i32;
                let usage_va = args.args[1];
                let thread_ns = self.thread_cpu_ns(tid);
                let grp_ru = self.tg_rusage.get(&task.tgid).copied().unwrap_or_default();
                let self_ns = self.process_cpu_ns(task.tgid);
                let children_ns = grp_ru.reaped_children_cpu_ns;
                let ret = sys_getrusage(
                    frame,
                    asid,
                    who,
                    usage_va,
                    self_ns,
                    thread_ns,
                    children_ns,
                    |f, va, len| {
                        ensure_user_writable_any(
                            f,
                            self.procs,
                            self.frame_alloc,
                            self.file_cache,
                            self.fs,
                            as_id,
                            asid,
                            va,
                            len,
                        )
                    },
                )?;
                Ok(SyscallOutcome::Return(ret))
            }
            SYS_POLL | SYS_PPOLL => {
                let fds_va = args.args[0];
                let nfds = usize::try_from(args.args[1]).map_err(|_| Errno::EINVAL)?;
                if nfds > MAX_POLL_FDS {
                    return Err(Errno::EINVAL);
                }
                let now = frame.monotonic_ns();
                let (deadline_ns, temp_sigmask) = if args.nr == SYS_POLL {
                    let timeout_ms = args.args[2] as i32;
                    let dl = if timeout_ms < 0 {
                        None
                    } else {
                        Some(now.saturating_add((timeout_ms as u64).saturating_mul(1_000_000)))
                    };
                    (dl, None)
                } else {
                    let ts_va = args.args[2];
                    let sigmask_va = args.args[3];
                    let sigsetsize = args.args[4];
                    if sigmask_va != 0 && sigsetsize != SIGSET_SIZE as u64 {
                        return Err(Errno::EINVAL);
                    }
                    let dl = if ts_va == 0 {
                        None
                    } else {
                        let ts = read_user_timespec(frame.user_space(), asid, ts_va)?;
                        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
                            return Err(Errno::EINVAL);
                        }
                        let dur = (ts.tv_sec as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(ts.tv_nsec as u64);
                        Some(now.saturating_add(dur))
                    };
                    let mask = if sigmask_va != 0 {
                        Some(read_user_u64(frame.user_space(), asid, sigmask_va)?)
                    } else {
                        None
                    };
                    (dl, mask)
                };

                let total = nfds.checked_mul(POLLFD_SIZE).ok_or(Errno::EINVAL)?;
                let mut raw = alloc::vec![0u8; total];
                if total > 0 {
                    validate_user_range(fds_va, total)?;
                    frame
                        .user_space()
                        .copy_from_user(asid, fds_va, &mut raw)
                        .map_err(Errno::from)?;
                }
                let mut pfds = Vec::with_capacity(nfds);
                for chunk in raw.as_chunks::<POLLFD_SIZE>().0 {
                    pfds.push(PollFd::from_le_bytes(chunk));
                }
                self.poll_net(frame);
                let ready = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    eval_poll_fds(
                        fds,
                        self.pipes,
                        self.events,
                        self.epolls,
                        self.sockets.as_deref(),
                        &mut pfds,
                    )
                };
                if ready > 0 || deadline_ns.is_some_and(|dl| dl <= now) {
                    if ready == 0 {
                        if let Some(new_mask) = temp_sigmask {
                            let old = self.procs.process(tid).map(|r| r.sigmask).unwrap_or(0);
                            let _ = self.procs.set_sigmask(tid, new_mask);
                            if self.is_signal_deliverable(tid) {
                                self.task_runtime
                                    .entry(tid)
                                    .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                                    .pending_sigmask_restore = Some(old);
                                return Err(Errno::EINTR);
                            }
                            let _ = self.procs.set_sigmask(tid, old);
                        }
                    }
                    // Write ONLY the 2-byte `revents` field per entry (offset +6).
                    for (i, pfd) in pfds.iter().enumerate() {
                        let revents_va = fds_va
                            .checked_add((i * POLLFD_SIZE + 6) as u64)
                            .ok_or(Errno::EFAULT)?;
                        self.ensure_writable(frame, as_id, asid, revents_va, 2)?;
                        frame
                            .user_space_mut()
                            .copy_to_user(asid, revents_va, &pfd.revents.to_le_bytes())
                            .map_err(Errno::from)?;
                    }
                    return Ok(SyscallOutcome::Return(ready as u64));
                }
                let saved_sigmask = if let Some(new_mask) = temp_sigmask {
                    let old = self.procs.process(tid).map(|r| r.sigmask).unwrap_or(0);
                    let _ = self.procs.set_sigmask(tid, new_mask);
                    // Check immediately if a signal is already pending/deliverable under `new_mask`
                    // before parking (prevents infinite-timeout ppoll hangs).
                    if self.is_signal_deliverable(tid) {
                        self.task_runtime
                            .entry(tid)
                            .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                            .pending_sigmask_restore = Some(old);
                        return Err(Errno::EINTR);
                    }
                    Some(old)
                } else {
                    None
                };
                if let Some((fds, _)) = self.procs.fd_table(fd_id) {
                    attach_poll_waiters(
                        fds,
                        self.pipes,
                        self.events,
                        self.epolls,
                        self.sockets.as_deref_mut(),
                        &pfds,
                        tid,
                    );
                }
                if let Some(dl) = deadline_ns {
                    let rem = dl.saturating_sub(now);
                    let ts = TimeSpec {
                        tv_sec: (rem / NSEC_PER_SEC) as i64,
                        tv_nsec: (rem % NSEC_PER_SEC) as i64,
                    };
                    let _ = self.sched.sleep_timeout(frame, tid, ts, Errno::ETIMEDOUT);
                } else {
                    let _ = self.sched.block_task(tid);
                }
                self.pending_syscall.insert(
                    tid,
                    PendingSyscall::Poll(PendingPollWait {
                        fds_va,
                        nfds,
                        deadline_ns,
                        saved_sigmask,
                    }),
                );
                task.state = TaskState::Blocked;
                Ok(SyscallOutcome::Yield(0))
            }
            SYS_SELECT | SYS_PSELECT6 => {
                let raw_nfds = args.args[0] as i32;
                if !(0..=1024).contains(&raw_nfds) {
                    return Err(Errno::EINVAL);
                }
                let nfds = raw_nfds as usize;
                let read_va = args.args[1];
                let write_va = args.args[2];
                let except_va = args.args[3];
                let timeout_va = args.args[4];
                let now = frame.monotonic_ns();
                let (deadline_ns, temp_sigmask) = if args.nr == SYS_SELECT {
                    let dl = if timeout_va == 0 {
                        None
                    } else {
                        self.ensure_readable(frame, as_id, asid, timeout_va, 16)?;
                        let mut raw_tv = [0u8; 16];
                        copy_from_user_chunked(
                            frame,
                            asid,
                            timeout_va,
                            &mut raw_tv,
                            |_, _| Ok(()),
                        )?;
                        let sec = i64::from_le_bytes(raw_tv[0..8].try_into().unwrap());
                        let usec = i64::from_le_bytes(raw_tv[8..16].try_into().unwrap());
                        if sec < 0 || !(0..1_000_000).contains(&usec) {
                            return Err(Errno::EINVAL);
                        }
                        let dur = (sec as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add((usec as u64).saturating_mul(1_000));
                        Some(now.saturating_add(dur))
                    };
                    (dl, None)
                } else {
                    let dl = if timeout_va == 0 {
                        None
                    } else {
                        self.ensure_readable(frame, as_id, asid, timeout_va, 16)?;
                        let ts = read_user_timespec(frame.user_space(), asid, timeout_va)?;
                        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
                            return Err(Errno::EINVAL);
                        }
                        let dur = (ts.tv_sec as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(ts.tv_nsec as u64);
                        Some(now.saturating_add(dur))
                    };
                    let sigpack_va = args.args[5];
                    let mask = if sigpack_va != 0 {
                        self.ensure_readable(frame, as_id, asid, sigpack_va, 16)?;
                        let mut pack = [0u8; 16];
                        copy_from_user_chunked(frame, asid, sigpack_va, &mut pack, |_, _| Ok(()))?;
                        let ss_va = u64::from_le_bytes(pack[0..8].try_into().unwrap());
                        let ss_len = u64::from_le_bytes(pack[8..16].try_into().unwrap());
                        if ss_va != 0 {
                            if ss_len != SIGSET_SIZE as u64 {
                                return Err(Errno::EINVAL);
                            }
                            Some(read_user_u64(frame.user_space(), asid, ss_va)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    (dl, mask)
                };

                let nbytes = nfds.div_ceil(8);
                let mut read_bits = alloc::vec![0u8; nbytes];
                let mut write_bits = alloc::vec![0u8; nbytes];
                let mut except_bits = alloc::vec![0u8; nbytes];
                if nbytes > 0 {
                    if read_va != 0 {
                        self.ensure_readable(frame, as_id, asid, read_va, nbytes)?;
                        copy_from_user_chunked(
                            frame,
                            asid,
                            read_va,
                            &mut read_bits,
                            |_, _| Ok(()),
                        )?;
                    }
                    if write_va != 0 {
                        self.ensure_readable(frame, as_id, asid, write_va, nbytes)?;
                        copy_from_user_chunked(frame, asid, write_va, &mut write_bits, |_, _| {
                            Ok(())
                        })?;
                    }
                    if except_va != 0 {
                        self.ensure_readable(frame, as_id, asid, except_va, nbytes)?;
                        copy_from_user_chunked(
                            frame,
                            asid,
                            except_va,
                            &mut except_bits,
                            |_, _| Ok(()),
                        )?;
                    }
                }

                self.poll_net(frame);
                let mut pfds = build_select_pollfds(nfds, &read_bits, &write_bits, &except_bits);
                let ready = {
                    let (fds, _) = self.procs.fd_table(fd_id).ok_or(Errno::EBADF)?;
                    eval_poll_fds(
                        fds,
                        self.pipes,
                        self.events,
                        self.epolls,
                        self.sockets.as_deref(),
                        &mut pfds,
                    )
                };
                if ready > 0 || deadline_ns.is_some_and(|dl| dl <= now) {
                    if ready == 0 {
                        if let Some(new_mask) = temp_sigmask {
                            let old = self.procs.process(tid).map(|r| r.sigmask).unwrap_or(0);
                            let _ = self.procs.set_sigmask(tid, new_mask);
                            if self.is_signal_deliverable(tid) {
                                self.task_runtime
                                    .entry(tid)
                                    .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                                    .pending_sigmask_restore = Some(old);
                                return Err(Errno::EINTR);
                            }
                            let _ = self.procs.set_sigmask(tid, old);
                        }
                    }
                    let (out_r, out_w, out_e, total) = build_select_output(nbytes, &pfds)?;
                    if nbytes > 0 {
                        if read_va != 0 {
                            self.ensure_writable(frame, as_id, asid, read_va, nbytes)?;
                            copy_to_user_chunked(frame, asid, read_va, &out_r, |_, _| Ok(()))?;
                        }
                        if write_va != 0 {
                            self.ensure_writable(frame, as_id, asid, write_va, nbytes)?;
                            copy_to_user_chunked(frame, asid, write_va, &out_w, |_, _| Ok(()))?;
                        }
                        if except_va != 0 {
                            self.ensure_writable(frame, as_id, asid, except_va, nbytes)?;
                            copy_to_user_chunked(frame, asid, except_va, &out_e, |_, _| Ok(()))?;
                        }
                    }
                    return Ok(SyscallOutcome::Return(total as u64));
                }

                let saved_sigmask = if let Some(new_mask) = temp_sigmask {
                    let old = self.procs.process(tid).map(|r| r.sigmask).unwrap_or(0);
                    let _ = self.procs.set_sigmask(tid, new_mask);
                    if self.is_signal_deliverable(tid) {
                        self.task_runtime
                            .entry(tid)
                            .or_insert_with(|| TaskRuntimeState::new(b"init", fs_info_id))
                            .pending_sigmask_restore = Some(old);
                        return Err(Errno::EINTR);
                    }
                    Some(old)
                } else {
                    None
                };
                if let Some((fds, _)) = self.procs.fd_table(fd_id) {
                    attach_poll_waiters(
                        fds,
                        self.pipes,
                        self.events,
                        self.epolls,
                        self.sockets.as_deref_mut(),
                        &pfds,
                        tid,
                    );
                }
                if let Some(dl) = deadline_ns {
                    let rem = dl.saturating_sub(now);
                    let ts = TimeSpec {
                        tv_sec: (rem / NSEC_PER_SEC) as i64,
                        tv_nsec: (rem % NSEC_PER_SEC) as i64,
                    };
                    let _ = self.sched.sleep_timeout(frame, tid, ts, Errno::ETIMEDOUT);
                } else {
                    let _ = self.sched.block_task(tid);
                }
                self.pending_syscall.insert(
                    tid,
                    PendingSyscall::Select(PendingSelectWait {
                        nfds,
                        read_va,
                        write_va,
                        except_va,
                        read_bits,
                        write_bits,
                        except_bits,
                        deadline_ns,
                        saved_sigmask,
                    }),
                );
                task.state = TaskState::Blocked;
                Ok(SyscallOutcome::Yield(0))
            }
            _ => Err(Errno::ENOSYS),
        }
    }
}

/// Boots and runs an [`AgentKernel`] with explicit disjoint `frame`, `blk`,
/// configuration, and entropy source.
pub fn run_agent_kernel_with<F: VerifiedFrame, B: BlockIo, E: EntropySource>(
    frame: F,
    blk: B,
    config: AgentKernelConfig,
    entropy: E,
) -> Result<i32, AgentKernelError> {
    let mut kernel = AgentKernel::boot(frame, blk, config, entropy)?;
    kernel.run()
}

/// Boots and runs an [`AgentKernel`] with an attached network socket stack.
pub fn run_agent_kernel_with_net<
    F: VerifiedFrame,
    B: BlockIo,
    E: EntropySource,
    S: SocketPollOps + 'static,
>(
    frame: F,
    blk: B,
    config: AgentKernelConfig,
    entropy: E,
    net: Option<S>,
) -> Result<i32, AgentKernelError> {
    let mut kernel = AgentKernel::boot(frame, blk, config, entropy)?;
    if let Some(stack) = net {
        kernel.attach_net(stack);
    }
    kernel.run()
}

/// Boots and runs an [`AgentKernel`] with default configuration and fail-closed
/// [`UnseededEntropy`] (production bare-metal callers should supply a hardware-seeded
/// [`EntropySource`] via [`run_agent_kernel_with`]).
pub fn run_agent_kernel<F: VerifiedFrame, B: BlockIo>(
    frame: F,
    blk: B,
) -> Result<i32, AgentKernelError> {
    run_agent_kernel_with(frame, blk, AgentKernelConfig::default(), UnseededEntropy)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::format;
    use alloc::rc::Rc;
    use alloc::string::String;
    use core::cell::RefCell;
    use core::mem::offset_of;
    use std::boxed::Box;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use frame_api::{UntypedSliceOps, VerifiedFrame, VmSpaceOps};
    use frame_mock::{MockConfig, MockDmaRegion, MockFrame};
    use hv_abi::arena::{
        ConsoleRingHeader, CONSOLE_RING, CONSOLE_RING_DATA, CONSOLE_RING_DATA_LEN,
    };
    use hv_abi::{
        BootInfo, UserExitInfo, UserExitReason, UserRegs, INIT_CMDLINE_MAX, PAGE_SIZE,
        VIRTIO_BLK_RING, VRING_AVAIL_IDX_OFFSET, VRING_AVAIL_RING_OFFSET, VRING_DESC_OFFSET,
        VRING_DESC_SIZE, VRING_USED_ELEM_SIZE, VRING_USED_IDX_OFFSET, VRING_USED_RING_OFFSET,
    };
    use net_core::SOCK_DGRAM;
    use snapfs_core::{CreateAttrs, FsOps, PoolLayout, SnapFs, BLOCK_SIZE};
    use virtio_guest::{
        Desc, REQUIRED_BLK_FEATURES, RING_MASK, VIRTIO_BLK_NOTIFY_MASK, VIRTIO_BLK_REQ_HDR_SIZE,
        VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
    };

    use super::*;
    use crate::console::{STDERR_FD, STDOUT_FD};
    use crate::execve::{
        ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_EXEC, EV_CURRENT, PF_R, PF_W, PF_X,
        PT_LOAD,
    };
    use crate::fd_table::{O_APPEND, O_CREAT, O_RDONLY, O_RDWR};
    use crate::file_syscalls::{
        AT_EMPTY_PATH, SEEK_SET, STATX_BASIC_STATS, STATX_SIZE_BYTES, STAT_SIZE_BYTES, S_IFDIR,
        S_IFLNK, S_IFMT, S_IFREG,
    };
    use crate::inotify::{
        INOTIFY_EVENT_SIZE, IN_ALL_EVENTS, IN_DELETE_SELF, IN_IGNORED, IN_ISDIR, IN_MASK_ADD,
        IN_MASK_CREATE, IN_NONBLOCK,
    };
    use crate::misc_syscalls::{DeterministicEntropySource, O_NOFOLLOW, S_IFCHR, UTSNAME_SIZE};
    use crate::process::{wexitstatus, wifexited};
    use crate::pty::{
        MAX_PTYS, TCFLSH, TCGETS, TCSETS, TCXONC, TIOCEXCL, TIOCGDEV, TIOCGETD, TIOCGEXCL,
        TIOCGPGRP, TIOCGPKT, TIOCGPTLCK, TIOCGPTN, TIOCGSID, TIOCGWINSZ, TIOCINQ, TIOCNOTTY,
        TIOCNXCL, TIOCPKT, TIOCSCTTY, TIOCSETD, TIOCSIG, TIOCSPGRP, TIOCSPTLCK, TIOCSTI,
        TIOCSWINSZ,
    };
    use crate::scheduler::CLOCK_MONOTONIC;
    use crate::signals::{SA_RESTART, SA_RESTORER, SIGINT, SIGTTIN, SIGTTOU, SIGUSR1, SIGWINCH};
    use crate::unix_socket::{SOCK_SEQPACKET, SO_PASSCRED, SO_PEERCRED, SO_RCVTIMEO};

    const TEST_LOG_BLOCKS: u64 = 8;
    const TEST_TOTAL_BLOCKS: u64 = 256;
    const TEST_SCRATCH_VA: u64 = 0x5000_0000;
    const MAP_PRIVATE_ANON_FIXED: u64 = 0x32;
    const CONSOLE_HEAD_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, head);
    const CONSOLE_TAIL_OFF: usize = CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, tail);
    const CONSOLE_EXIT_VALID_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status_valid);
    const CONSOLE_EXIT_STATUS_OFF: usize =
        CONSOLE_RING.offset + offset_of!(ConsoleRingHeader, exit_status);

    struct MemBlockIo {
        disk: Rc<RefCell<Vec<u8>>>,
        num_blocks: u64,
    }

    impl BlockIo for MemBlockIo {
        fn num_blocks(&self) -> u64 {
            self.num_blocks
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            snapfs_core::validate_block_range(self.num_blocks, start, buf.len())?;
            let off = (start.get() as usize) * BLOCK_SIZE;
            buf.copy_from_slice(&self.disk.borrow()[off..off + buf.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            snapfs_core::validate_block_range(self.num_blocks, start, buf.len())?;
            let off = (start.get() as usize) * BLOCK_SIZE;
            self.disk.borrow_mut()[off..off + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    struct TestBlkTransport {
        dma: MockDmaRegion,
        disk: Rc<RefCell<Vec<u8>>>,
        used_idx: u16,
        avail_idx: u16,
        ring_base: usize,
        inject_io_err: bool,
        notify_count: Rc<RefCell<usize>>,
        halt_count: Rc<RefCell<usize>>,
    }

    impl TestBlkTransport {
        fn process_virtio_blk(&mut self) {
            let dma = &self.dma;
            let Ok(cur_avail) = dma.load_u16_acquire(self.ring_base + VRING_AVAIL_IDX_OFFSET)
            else {
                return;
            };
            while self.avail_idx != cur_avail {
                let slot = usize::from(self.avail_idx & RING_MASK);
                let head = dma
                    .load_u16_acquire(self.ring_base + VRING_AVAIL_RING_OFFSET + slot * 2)
                    .unwrap();
                self.avail_idx = self.avail_idx.wrapping_add(1);

                let d0 = self.read_desc(head);
                let mut hdr_raw = [0u8; VIRTIO_BLK_REQ_HDR_SIZE];
                dma.read_bytes(d0.addr as usize, &mut hdr_raw).unwrap();
                let req_type = u32::from_le_bytes([hdr_raw[0], hdr_raw[1], hdr_raw[2], hdr_raw[3]]);
                let sector = u64::from_le_bytes([
                    hdr_raw[8],
                    hdr_raw[9],
                    hdr_raw[10],
                    hdr_raw[11],
                    hdr_raw[12],
                    hdr_raw[13],
                    hdr_raw[14],
                    hdr_raw[15],
                ]);

                let mut status = VIRTIO_BLK_S_OK;
                let mut used_len = 1u32;
                let status_addr: usize;

                if req_type == VIRTIO_BLK_T_FLUSH {
                    let d1 = self.read_desc(d0.next);
                    status_addr = d1.addr as usize;
                    if self.inject_io_err {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                } else {
                    let d1 = self.read_desc(d0.next);
                    let d2 = self.read_desc(d1.next);
                    status_addr = d2.addr as usize;
                    let byte_off = (sector as usize) * 512;
                    let data_len = d1.len as usize;
                    if self.inject_io_err {
                        status = VIRTIO_BLK_S_IOERR;
                    } else if req_type == VIRTIO_BLK_T_IN {
                        let slice = self.disk.borrow();
                        dma.write_bytes(d1.addr as usize, &slice[byte_off..byte_off + data_len])
                            .unwrap();
                        used_len = (data_len + 1) as u32;
                    } else if req_type == VIRTIO_BLK_T_OUT {
                        let mut tmp = vec![0u8; data_len];
                        dma.read_bytes(d1.addr as usize, &mut tmp).unwrap();
                        self.disk.borrow_mut()[byte_off..byte_off + data_len].copy_from_slice(&tmp);
                        used_len = 1;
                    }
                }

                dma.write_bytes(status_addr, &[status]).unwrap();
                let u_slot = usize::from(self.used_idx & RING_MASK);
                let u_off = self.ring_base + VRING_USED_RING_OFFSET + u_slot * VRING_USED_ELEM_SIZE;
                dma.store_u32_release(u_off, u32::from(head)).unwrap();
                dma.store_u32_release(u_off + 4, used_len).unwrap();
                dma.fence_seq_cst();
                self.used_idx = self.used_idx.wrapping_add(1);
                dma.store_u16_release(self.ring_base + VRING_USED_IDX_OFFSET, self.used_idx)
                    .unwrap();
            }
        }

        fn read_desc(&self, idx: u16) -> Desc {
            let off = self.ring_base + VRING_DESC_OFFSET + usize::from(idx) * VRING_DESC_SIZE;
            let mut raw = [0u8; VRING_DESC_SIZE];
            self.dma.read_bytes(off, &mut raw).unwrap();
            Desc::from_le_bytes(raw)
        }
    }

    impl BlkTransport for TestBlkTransport {
        fn notify(&mut self, dev_queue_mask: u32) {
            *self.notify_count.borrow_mut() += 1;
            if (dev_queue_mask & VIRTIO_BLK_NOTIFY_MASK) != 0 {
                self.process_virtio_blk();
            }
        }

        fn wait(&mut self) {
            *self.halt_count.borrow_mut() += 1;
            self.process_virtio_blk();
        }
    }

    struct TestFrame {
        inner: MockFrame,
        boot_info: BootInfo,
        halt_inject: Option<EventMask>,
        halt_count: usize,
        inject_ack_error: Option<(FrameError, bool)>,
        preempt_inject: Option<(Arc<std::sync::atomic::AtomicBool>, EventMask)>,
        /// Set by user code that computes until the armed timer interrupts it.
        computing: Arc<std::sync::atomic::AtomicBool>,
    }

    impl TestFrame {
        fn new(cmdline: &[u8], total_blocks: u64) -> Self {
            let cfg = MockConfig {
                partition_id: 1,
                kernel_typed_len: 16 * 1024 * 1024,
                user_untyped_len: 16 * 1024 * 1024,
                ..MockConfig::default()
            };
            let inner = MockFrame::new(cfg);
            let mut bi = *inner.boot_info();
            bi.blk_capacity_sectors = total_blocks * VIRTIO_BLK_SECTORS_PER_BLOCK;
            bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
            let len = cmdline.len().min(INIT_CMDLINE_MAX);
            bi.init_cmdline_len = len as u32;
            bi.init_cmdline[..len].copy_from_slice(&cmdline[..len]);
            Self {
                inner,
                boot_info: bi,
                halt_inject: None,
                halt_count: 0,
                inject_ack_error: None,
                preempt_inject: None,
                computing: Arc::default(),
            }
        }
    }

    impl VerifiedFrame for TestFrame {
        type UserSpace = <MockFrame as VerifiedFrame>::UserSpace;
        type DmaRegion = <MockFrame as VerifiedFrame>::DmaRegion;

        fn boot_info(&self) -> &BootInfo {
            &self.boot_info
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
            let is_computing = self.computing.swap(false, Ordering::SeqCst);
            if is_computing {
                self.inner.halt_until_event();
            }
            let mut events = self.inner.take_pending_events();
            assert!(!is_computing || !events.is_empty(), "nothing interrupts it");
            if let Some((armed, mask)) = &self.preempt_inject {
                if armed.swap(false, Ordering::SeqCst) {
                    events.insert(*mask);
                }
            }
            events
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
            self.halt_count += 1;
            if let Some(mask) = self.halt_inject.take() {
                self.inner.inject_events(mask);
            }
            self.inner.halt_until_event();
        }

        fn ack_snapshot_commit(&mut self, ack: &hv_abi::SnapAck) -> Result<(), FrameError> {
            if let Some((err, advance_head_first)) = self.inject_ack_error.take() {
                if advance_head_first {
                    let _ = self.inner.ack_snapshot_commit(ack);
                }
                return Err(err);
            }
            self.inner.ack_snapshot_commit(ack)
        }
    }

    fn make_blk(
        disk: Rc<RefCell<Vec<u8>>>,
        offered_features: u64,
        read_only: bool,
        inject_io_err: bool,
    ) -> (
        VirtioBlkBlockIo<MockDmaRegion, TestBlkTransport>,
        Rc<RefCell<usize>>,
    ) {
        let total_blocks = (disk.borrow().len() / BLOCK_SIZE) as u64;
        let dma = MockDmaRegion::new(hv_abi::STATIC_DMA_ARENA_SIZE);
        let notify_count = Rc::new(RefCell::new(0usize));
        let transport = TestBlkTransport {
            dma: dma.clone(),
            disk,
            used_idx: 0,
            avail_idx: 0,
            ring_base: VIRTIO_BLK_RING.offset,
            inject_io_err,
            notify_count: Rc::clone(&notify_count),
            halt_count: Rc::new(RefCell::new(0usize)),
        };
        let blk = VirtioBlkBlockIo::new(
            dma,
            transport,
            offered_features,
            total_blocks * VIRTIO_BLK_SECTORS_PER_BLOCK,
            read_only,
        )
        .unwrap();
        (blk, notify_count)
    }

    fn make_static_elf64(text_bytes: &[u8], data_bytes: &[u8], bss_size: usize) -> Vec<u8> {
        let mut elf = vec![0u8; 0x3000];
        let entry = 0x40_1000u64;
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let p0 = 64usize;
        elf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[p0 + 4..p0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        elf[p0 + 8..p0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[p0 + 16..p0 + 24].copy_from_slice(&entry.to_le_bytes());
        elf[p0 + 24..p0 + 32].copy_from_slice(&entry.to_le_bytes());
        elf[p0 + 32..p0 + 40].copy_from_slice(&(text_bytes.len().max(16) as u64).to_le_bytes());
        elf[p0 + 40..p0 + 48].copy_from_slice(&(text_bytes.len().max(16) as u64).to_le_bytes());
        elf[p0 + 48..p0 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

        let data_sz = data_bytes.len().max(16);
        let mem_sz = data_sz + bss_size;
        let p1 = 64 + 56;
        elf[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[p1 + 4..p1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        elf[p1 + 8..p1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
        elf[p1 + 16..p1 + 24].copy_from_slice(&0x40_2000u64.to_le_bytes());
        elf[p1 + 24..p1 + 32].copy_from_slice(&0x40_2000u64.to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(data_sz as u64).to_le_bytes());
        elf[p1 + 40..p1 + 48].copy_from_slice(&(mem_sz as u64).to_le_bytes());
        elf[p1 + 48..p1 + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());

        elf[0x1000..0x1000 + text_bytes.len()].copy_from_slice(text_bytes);
        elf[0x2000..0x2000 + data_bytes.len()].copy_from_slice(data_bytes);
        elf
    }

    fn build_root_snapfs_image(files: &[(&str, &[u8])]) -> (Rc<RefCell<Vec<u8>>>, PoolLayout) {
        let disk = Rc::new(RefCell::new(vec![
            0u8;
            (TEST_TOTAL_BLOCKS as usize) * BLOCK_SIZE
        ]));
        let layout = PoolLayout::new(TEST_TOTAL_BLOCKS, TEST_LOG_BLOCKS).unwrap();
        let io = MemBlockIo {
            disk: Rc::clone(&disk),
            num_blocks: TEST_TOTAL_BLOCKS,
        };
        let mut fs = SnapFs::format(io, layout, [0x11; 32], 32, 1000, false).unwrap();
        let root = fs.root();
        let bin_dir = fs
            .mkdir(root, b"bin", CreateAttrs::new(0o755, 0, 0, 1000))
            .unwrap();
        for (path, content) in files {
            let (parent, name) = if let Some(rest) = path.strip_prefix("/bin/") {
                (bin_dir, rest.as_bytes())
            } else {
                (root, path.trim_start_matches('/').as_bytes())
            };
            let h = fs
                .create(parent, name, CreateAttrs::new(0o755, 0, 0, 1000))
                .unwrap();
            if !content.is_empty() {
                fs.write(h, 0, content, 1000).unwrap();
            }
        }
        // Full TXG checkpoint so read-only mounts open cleanly without replaying dirty intent log.
        fs.sync(1000).unwrap();
        (disk, layout)
    }

    fn read_console_output(frame: &TestFrame) -> Vec<u8> {
        let dma = frame.dma_region();
        let tail = dma.load_u32_acquire(CONSOLE_TAIL_OFF).unwrap() as usize;
        let head = dma.load_u32_acquire(CONSOLE_HEAD_OFF).unwrap() as usize;
        let used = head.wrapping_sub(tail);
        let mut out = vec![0u8; used];
        for (i, slot) in out.iter_mut().enumerate() {
            let off = CONSOLE_RING_DATA.offset + ((tail + i) & (CONSOLE_RING_DATA_LEN - 1));
            let mut b = [0u8; 1];
            dma.read_bytes(off, &mut b).unwrap();
            *slot = b[0];
        }
        out
    }

    fn read_exit_status(frame: &TestFrame) -> (u32, i32) {
        let dma = frame.dma_region();
        let valid = dma.load_u32_acquire(CONSOLE_EXIT_VALID_OFF).unwrap();
        let status = dma.load_u32_acquire(CONSOLE_EXIT_STATUS_OFF).unwrap() as i32;
        (valid, status)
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
        UserExitInfo {
            reason: UserExitReason::Syscall as u32,
            vector: 0,
            fault_addr: 0,
            error_code: 0,
        }
    }

    fn test_config(log_blocks: u64, read_only: bool) -> AgentKernelConfig {
        AgentKernelConfig {
            log_blocks,
            read_only,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        }
    }

    #[test]
    fn parse_init_cmdline_valid_and_negative_cases() {
        let mut bi = BootInfo::zeroed();
        let set_cmd = |bi: &mut BootInfo, s: &[u8]| {
            bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
            bi.init_cmdline_len = s.len() as u32;
            bi.init_cmdline[..s.len()].copy_from_slice(s);
        };

        set_cmd(&mut bi, b"/bin/init");
        let p = parse_init_cmdline(&bi).unwrap();
        assert_eq!(p.path, b"/bin/init");
        assert_eq!(p.argv, vec![b"/bin/init".to_vec()]);

        set_cmd(&mut bi, b"/bin/init\0--mode\0fast\0");
        let p = parse_init_cmdline(&bi).unwrap();
        assert_eq!(p.path, b"/bin/init");
        assert_eq!(
            p.argv,
            vec![b"/bin/init".to_vec(), b"--mode".to_vec(), b"fast".to_vec()]
        );

        bi.init_cmdline_len = 0;
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::Empty));
        set_cmd(&mut bi, b"\0");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::Empty));
        set_cmd(&mut bi, b"/bin/init");
        bi.init_cmdline[20] = b'x';
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::NonZeroTrailing));
        bi.init_cmdline = [0u8; INIT_CMDLINE_MAX];
        bi.init_cmdline_len = (INIT_CMDLINE_MAX + 1) as u32;
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::TooLong));
        set_cmd(&mut bi, b"/bin/init\0\0arg");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::EmptyArgument));
        set_cmd(&mut bi, b"/bin/init\0\xff\0");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::InvalidUtf8));
        set_cmd(&mut bi, b"bin/init");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::RelativeExecPath));
        set_cmd(&mut bi, b"/bin/../init");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::InvalidExecPath));
        set_cmd(&mut bi, b"/bin/init/");
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::InvalidExecPath));
    }

    #[test]
    fn boot_and_run_init_stdio_snapfs_mmap_ipc_and_exit_group() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"hello-elf-data", 64);
        let (disk, layout) = build_root_snapfs_image(&[
            ("/bin/init", &init_elf),
            ("/seed.txt", b"seed-payload-from-snapfs"),
        ]);
        let mut frame = TestFrame::new(b"/bin/init\0--ok\0", TEST_TOTAL_BLOCKS);
        let (blk, notify_count) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);

        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let scratch = TEST_SCRATCH_VA;
        let data_fd = Arc::new(AtomicUsize::new(0));
        let data_fd_cb = Arc::clone(&data_fd);
        let seed_fd = Arc::new(AtomicUsize::new(0));
        let seed_fd_cb = Arc::clone(&seed_fd);
        let mmap_va = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let mmap_va_cb = Arc::clone(&mmap_va);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                let _ = asid;
                let n = step_cb.fetch_add(1, Ordering::SeqCst);
                match n {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => {
                        assert_eq!(regs.rax, scratch);
                        syscall_exit(SYS_UNAME, scratch, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_WRITE, STDOUT_FD as u64, scratch, 5, 0, 0, regs)
                    }
                    3 => {
                        assert_eq!(regs.rax, 5);
                        syscall_exit(
                            SYS_WRITE,
                            STDERR_FD as u64,
                            scratch + UTSNAME_SIZE as u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    4 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                    }
                    5 => {
                        assert_eq!(regs.rax, 1);
                        syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs)
                    }
                    6 => {
                        assert_eq!(regs.rax, 1);
                        syscall_exit(
                            SYS_CLOCK_GETTIME,
                            CLOCK_MONOTONIC as u64,
                            scratch,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    7 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_GETRANDOM, scratch, 16, 0, 0, 0, regs)
                    }
                    8 => {
                        assert_eq!(regs.rax, 16);
                        syscall_exit(SYS_BRK, 0, 0, 0, 0, 0, regs)
                    }
                    9 => {
                        assert!(regs.rax >= 0x40_3000);
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            scratch + 256,
                            O_RDONLY as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    10 => {
                        let fd = regs.rax as usize;
                        assert!(fd >= 3);
                        seed_fd_cb.store(fd, Ordering::SeqCst);
                        syscall_exit(SYS_READ, fd as u64, scratch + 512, 64, 0, 0, regs)
                    }
                    11 => {
                        assert_eq!(regs.rax, 24);
                        syscall_exit(
                            SYS_FSTAT,
                            seed_fd_cb.load(Ordering::SeqCst) as u64,
                            scratch + 1024,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    12 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_STATX,
                            AT_FDCWD as u64,
                            scratch + 256,
                            0,
                            STATX_BASIC_STATS as u64,
                            scratch + 1280,
                            regs,
                        )
                    }
                    13 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_MMAP,
                            0,
                            PAGE_SIZE,
                            3,
                            0x02,
                            seed_fd_cb.load(Ordering::SeqCst) as u64,
                            regs,
                        )
                    }
                    14 => {
                        let va = regs.rax;
                        assert!(va >= PAGE_SIZE);
                        mmap_va_cb.store(va, Ordering::SeqCst);
                        UserExitInfo {
                            reason: UserExitReason::PageFault as u32,
                            vector: 14,
                            fault_addr: va,
                            error_code: 0x06,
                        }
                    }
                    15 => syscall_exit(
                        SYS_MUNMAP,
                        mmap_va_cb.load(Ordering::SeqCst),
                        PAGE_SIZE,
                        0,
                        0,
                        0,
                        regs,
                    ),
                    16 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_CLOSE,
                            seed_fd_cb.load(Ordering::SeqCst) as u64,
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
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            scratch + 320,
                            (O_CREAT | O_RDWR) as u64,
                            0o644,
                            0,
                            regs,
                        )
                    }
                    18 => {
                        let fd = regs.rax as usize;
                        data_fd_cb.store(fd, Ordering::SeqCst);
                        syscall_exit(SYS_WRITE, fd as u64, scratch + 512, 24, 0, 0, regs)
                    }
                    19 => {
                        assert_eq!(regs.rax, 24);
                        syscall_exit(
                            SYS_FSYNC,
                            data_fd_cb.load(Ordering::SeqCst) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    20 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_LSEEK,
                            data_fd_cb.load(Ordering::SeqCst) as u64,
                            0,
                            SEEK_SET as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    21 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(
                            SYS_CLOSE,
                            data_fd_cb.load(Ordering::SeqCst) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    22 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_PIPE2, scratch + 1600, 0, 0, 0, 0, regs)
                    }
                    23 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_WRITE, STDOUT_FD as u64, scratch + 512, 4, 0, 0, regs)
                    }
                    _ => {
                        let _ = (
                            pipe_r_cb.load(Ordering::SeqCst),
                            pipe_w_cb.load(Ordering::SeqCst),
                            STAT_SIZE_BYTES,
                            STATX_SIZE_BYTES,
                        );
                        syscall_exit(SYS_EXIT_GROUP, 42, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let rng = DeterministicEntropySource::from_u64(0xDEAD_BEEF_1234_5678);
        let mut kernel =
            AgentKernel::boot(frame, blk, test_config(TEST_LOG_BLOCKS, false), rng).unwrap();
        assert_eq!(
            kernel.init_cmdline().argv,
            vec![b"/bin/init".to_vec(), b"--ok".to_vec()]
        );

        let mut steps = 0usize;
        while kernel.init_exit_code().is_none() {
            let cur = step.load(Ordering::SeqCst);
            if cur == 9 {
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch + 256, b"/seed.txt\0").unwrap();
                vm.copy_to_user(1, scratch + 320, b"/out.txt\0").unwrap();
            }
            if cur == 15 {
                let mut buf = [0u8; 24];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, mmap_va.load(Ordering::SeqCst), &mut buf)
                    .unwrap();
                assert_eq!(&buf, b"seed-payload-from-snapfs");
            }
            if cur == 23 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 1600, &mut pair)
                    .unwrap();
                let r = i32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]) as usize;
                let w = i32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]) as usize;
                assert!(r >= 3 && w >= 3 && r != w);
                pipe_r.store(r, Ordering::SeqCst);
                pipe_w.store(w, Ordering::SeqCst);
            }
            let prev_max = kernel.max_steps;
            kernel.max_steps = Some(1);
            let _ = kernel.run();
            kernel.max_steps = prev_max;
            steps += 1;
            assert!(steps < 64, "test exceeded expected step count");
        }

        assert_eq!(kernel.init_exit_code(), Some(42));
        let frame = kernel.into_frame();
        assert_eq!(read_console_output(&frame), b"Linuxseed");
        assert_eq!(read_exit_status(&frame), (1, 42));
        assert!(*notify_count.borrow() > 0);

        let ro_io = MemBlockIo {
            disk,
            num_blocks: TEST_TOTAL_BLOCKS,
        };
        let mut reopened = SnapFs::open(ro_io, layout, None, 16, false)
            .unwrap()
            .unwrap();
        let root = reopened.root();
        let out_entry = reopened.lookup_at(root, b"out.txt").unwrap();
        let mut persisted = [0u8; 24];
        let n = reopened.read(out_entry.handle, 0, &mut persisted).unwrap();
        assert_eq!(n, 24);
        assert_eq!(&persisted, b"seed-payload-from-snapfs");
    }

    #[test]
    fn a_writable_boot_frees_files_that_a_crash_left_unlinked() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
        for session_log_key in [None, Some([0x33; 32])] {
            let (disk, layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let io = || MemBlockIo {
                disk: Rc::clone(&disk),
                num_blocks: TEST_TOTAL_BLOCKS,
            };
            let mount = || {
                SnapFs::open(io(), layout, None, 16, false)
                    .unwrap()
                    .unwrap()
            };

            // The crash comes after the intent log has the `unlink`, before a commit.
            let mut fs =
                SnapFs::open_with_session_key(io(), layout, None, [0x22; 32], 16, false, 1)
                    .unwrap()
                    .unwrap();
            let meta = CreateAttrs::new(0o100_644, 0, 0, 2);
            let gone = fs.create_path(b"/gone", meta).unwrap();
            fs.write(gone, 0, &[7; BLOCK_SIZE], 3).unwrap();
            fs.sync(4).unwrap();
            fs.unlink_path(b"/gone", 5).unwrap();
            assert!(!fs.fsync(fs.root(), 6).unwrap().wrote_uberblock);
            drop(fs);
            assert_eq!(mount().pool().objset().unlinked_count(), 1);

            let frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);
            let config = AgentKernelConfig {
                session_log_key,
                ..test_config(TEST_LOG_BLOCKS, false)
            };
            let rng = DeterministicEntropySource::from_u64(7);
            drop(AgentKernel::boot(frame, blk, config, rng).unwrap());
            assert_eq!(mount().pool().objset().unlinked_count(), 0);
        }
    }

    #[test]
    fn unlinked_files_live_until_no_process_uses_them() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
        let data: Vec<u8> = (0..5 * BLOCK_SIZE).map(|i| (i % 251) as u8).collect();
        let (disk, _) = build_root_snapfs_image(&[
            ("/bin/init", &init_elf),
            ("/data", &data),
            ("/old", b"old"),
            ("/new", b"new"),
        ]);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(|_, regs| {
                let [nr, a0, a1, a2, a3] = [regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10];
                syscall_exit(nr, a0, a1, a2, a3, regs.r8, regs)
            })));
        let config = test_config(TEST_LOG_BLOCKS, false);
        let rng = DeterministicEntropySource::from_u64(7);
        let mut kernel = AgentKernel::boot(frame, blk, config, rng).unwrap();
        let mut task = kernel.procs.process(init_pid()).unwrap().task.clone();

        let scratch = TEST_SCRATCH_VA;
        let (path, path2, buf) = (scratch, scratch + 64, scratch + 128);
        let mut run = |kernel: &mut AgentKernel<_, _, _>, nr: u64, args: &[u64]| -> u64 {
            let mut a = [0u64; 5];
            a[..args.len()].copy_from_slice(args);
            task.regs.rax = nr;
            [
                task.regs.rdi,
                task.regs.rsi,
                task.regs.rdx,
                task.regs.r10,
                task.regs.r8,
            ] = a;
            kernel.step_task(&mut task).unwrap();
            task.regs.rax
        };
        let map = [scratch, PAGE_SIZE, 3, MAP_PRIVATE_ANON_FIXED, 0];
        assert_eq!(run(&mut kernel, SYS_MMAP, &map), scratch);
        let put = |kernel: &mut AgentKernel<TestFrame, _, _>, va: u64, s: &[u8]| {
            let us = kernel.frame.user_space_mut();
            us.copy_to_user(1, va, s).unwrap();
        };
        let get = |kernel: &AgentKernel<TestFrame, _, _>, va: u64| {
            let mut out = [0u8; 8];
            let us = kernel.frame.user_space();
            us.copy_from_user(1, va, &mut out).unwrap();
            u64::from_le_bytes(out)
        };
        let enoent = Errno::ENOENT.to_linux_ret();
        let rdwr = u64::from(O_RDWR);

        // Two descriptors and a mapping keep `/data`.
        put(&mut kernel, path, b"/data\0");
        let fd = run(&mut kernel, SYS_OPEN, &[path, rdwr, 0]);
        let fd2 = run(&mut kernel, SYS_DUP, &[fd]);
        let va = run(&mut kernel, SYS_MMAP, &[0, 5 * PAGE_SIZE, 1, 2, fd]);
        assert_eq!(va % PAGE_SIZE, 0);
        let file = kernel.fs.lookup_path(b"/data").unwrap().handle;
        assert_eq!(run(&mut kernel, SYS_UNLINK, &[path]), 0);
        assert_eq!(run(&mut kernel, SYS_OPEN, &[path, rdwr, 0]), enoent);
        assert_eq!(run(&mut kernel, SYS_FSTAT, &[fd, buf]), 0);
        assert_eq!(get(&kernel, buf + 16), 0, "st_nlink");
        assert_eq!(get(&kernel, buf + 48), data.len() as u64, "st_size");
        put(&mut kernel, buf, b"changed!");
        assert_eq!(run(&mut kernel, SYS_PWRITE64, &[fd, buf, 8, 0]), 8);
        assert_eq!(run(&mut kernel, SYS_CLOSE, &[fd]), 0);
        assert_eq!(run(&mut kernel, SYS_PREAD64, &[fd2, buf + 8, 8, 0]), 8);
        assert_eq!(get(&kernel, buf + 8), u64::from_le_bytes(*b"changed!"));
        assert_eq!(run(&mut kernel, SYS_CLOSE, &[fd2]), 0);
        assert!(kernel.fs.has_unlinked());

        // Nothing has touched page 4 yet, so this reads it from the file.
        put(&mut kernel, path2, b"/copy\0");
        let flags = u64::from(O_RDWR | O_CREAT);
        let copy = run(&mut kernel, SYS_OPEN, &[path2, flags, 0o600]);
        let from = va + 4 * PAGE_SIZE;
        assert_eq!(run(&mut kernel, SYS_PWRITE64, &[copy, from, 8, 0]), 8);
        assert_eq!(run(&mut kernel, SYS_PREAD64, &[copy, buf, 8, 0]), 8);
        assert_eq!(get(&kernel, buf).to_le_bytes(), data[4 * BLOCK_SIZE..][..8]);
        assert_eq!(run(&mut kernel, SYS_CLOSE, &[copy]), 0);
        assert!(kernel.fs.has_unlinked());
        assert_eq!(run(&mut kernel, SYS_MUNMAP, &[va, 5 * PAGE_SIZE]), 0);
        assert!(!kernel.fs.has_unlinked());
        assert_eq!(kernel.fs.getattr(file), Err(FsError::NotFound));

        // A file that `rename` replaces, until `dup2` replaces its descriptor.
        put(&mut kernel, path, b"/old\0");
        put(&mut kernel, path2, b"/new\0");
        let fd = run(&mut kernel, SYS_OPEN, &[path, rdwr, 0]);
        assert_eq!(run(&mut kernel, SYS_RENAME, &[path2, path]), 0);
        assert_eq!(run(&mut kernel, SYS_PREAD64, &[fd, buf, 3, 0]), 3);
        assert_eq!(get(&kernel, buf).to_le_bytes()[..3], *b"old");
        assert!(kernel.fs.has_unlinked());
        assert_eq!(run(&mut kernel, SYS_DUP2, &[0, fd]), fd);
        assert!(!kernel.fs.has_unlinked());

        // `execve` closes the descriptor.
        let cloexec = u64::from(O_RDWR | crate::fd_table::O_CLOEXEC);
        assert!(run(&mut kernel, SYS_OPEN, &[path, cloexec, 0]) < 64);
        assert_eq!(run(&mut kernel, SYS_UNLINK, &[path]), 0);
        assert!(kernel.fs.has_unlinked());
        put(&mut kernel, path, b"/bin/init\0");
        assert_eq!(run(&mut kernel, SYS_EXECVE, &[path, 0, 0]), 0);
        assert!(!kernel.fs.has_unlinked());

        // The end of the process does so too.
        assert_eq!(run(&mut kernel, SYS_MMAP, &map), scratch);
        put(&mut kernel, path, b"/copy\0");
        assert!(run(&mut kernel, SYS_OPEN, &[path, rdwr, 0]) < 64);
        assert_eq!(run(&mut kernel, SYS_UNLINK, &[path]), 0);
        assert!(kernel.fs.has_unlinked());
        kernel.handle_task_exit(init_pid(), 0, true);
        assert!(!kernel.fs.has_unlinked());
        assert_eq!(kernel.fs.pool().objset().unlinked_count(), 0);
    }

    type TestBlk = VirtioBlkBlockIo<MockDmaRegion, TestBlkTransport>;
    type TestKernel = AgentKernel<TestFrame, TestBlk, DeterministicEntropySource>;

    /// A kernel that runs one call at a time of the current process, whose memory is used as a
    /// program would.
    struct Stepped {
        kernel: TestKernel,
        /// The current process.
        task: Task,
        disk: Rc<RefCell<Vec<u8>>>,
        /// The arguments that `init` was started with.
        first_argv: Vec<String>,
    }

    impl Stepped {
        /// Boots with `files` and one page of memory at [`TEST_SCRATCH_VA`].
        fn boot(files: &[(&str, &[u8])]) -> Self {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
            let mut all: Vec<(&str, &[u8])> = vec![("/bin/init", &init_elf)];
            all.extend(files);
            let (disk, _) = build_root_snapfs_image(&all);
            Self::boot_from(disk)
        }

        fn boot_from(disk: Rc<RefCell<Vec<u8>>>) -> Self {
            Self::boot_with(disk, b"/bin/init\0")
        }

        fn boot_with(disk: Rc<RefCell<Vec<u8>>>, cmdline: &[u8]) -> Self {
            let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);
            let mut frame = TestFrame::new(cmdline, TEST_TOTAL_BLOCKS);
            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(|_, regs| {
                    let [nr, a0, a1, a2, a3] = [regs.rax, regs.rdi, regs.rsi, regs.rdx, regs.r10];
                    syscall_exit(nr, a0, a1, a2, a3, regs.r8, regs)
                })));
            let config = test_config(TEST_LOG_BLOCKS, false);
            let rng = DeterministicEntropySource::from_u64(7);
            let kernel = AgentKernel::boot(frame, blk, config, rng).unwrap();
            let task = kernel.procs.process(init_pid()).unwrap().task.clone();
            let mut this = Self {
                kernel,
                task,
                disk,
                first_argv: Vec::new(),
            };
            this.first_argv = this.argv();
            this.map_scratch();
            this
        }

        fn call(&mut self, nr: u64, args: &[u64]) -> Result<u64, i64> {
            let mut a = [0u64; 5];
            a[..args.len()].copy_from_slice(args);
            let regs = &mut self.task.regs;
            regs.rax = nr;
            [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8] = a;
            self.kernel.step_task(&mut self.task).unwrap();
            if let Some(rec) = self.kernel.procs.process_mut(self.task.tid) {
                rec.task = self.task.clone();
            }
            match self.task.regs.rax as i64 {
                err @ -4095..=-1 => Err(-err),
                ret => Ok(ret as u64),
            }
        }

        /// Forks the current process and returns the child.
        fn fork(&mut self) -> Task {
            let tid = TaskId::new(self.call(SYS_FORK, &[]).unwrap() as u32).unwrap();
            self.kernel.procs.process(tid).unwrap().task.clone()
        }

        /// Makes `other` the current process, and the other way round.
        fn switch(&mut self, other: &mut Task) {
            core::mem::swap(&mut self.task, other);
        }

        /// Reads a file as SnapFS has it.
        fn contents(&mut self, path: &str) -> Vec<u8> {
            let file = self.kernel.fs.lookup_path(path.as_bytes()).unwrap().handle;
            let mut bytes = vec![0; 1 << 20];
            let len = self.kernel.fs.read(file, 0, &mut bytes).unwrap();
            bytes.truncate(len);
            bytes
        }

        /// Opens `path` for reading and writing, with more `flags`.
        fn open(&mut self, path: &str, flags: u32) -> u64 {
            let path = [path.as_bytes(), b"\0"].concat();
            self.store(TEST_SCRATCH_VA, &path).unwrap();
            let flags = u64::from(O_RDWR | flags);
            self.call(SYS_OPEN, &[TEST_SCRATCH_VA, flags, 0o600])
                .unwrap()
        }

        fn fault(&mut self, va: u64, error_code: u64) -> Result<(), Errno> {
            let k = &mut self.kernel;
            resolve_fault_with_state(
                &mut k.procs,
                &mut k.frame_alloc,
                &mut k.file_cache,
                &mut k.fs,
                &mut k.frame,
                &mut self.task,
                va,
                error_code,
            )
        }

        /// Writes `bytes`, which are all in one page.
        fn store(&mut self, va: u64, bytes: &[u8]) -> Result<(), Errno> {
            let mut code = 6;
            loop {
                let us = self.kernel.frame.user_space_mut();
                if us.copy_to_user(self.task.asid(), va, bytes).is_ok() {
                    return Ok(());
                }
                if us.copy_from_user(self.task.asid(), va, &mut [0]).is_ok() {
                    code = 7;
                }
                self.fault(va, code)?;
            }
        }

        /// Reads `len` bytes, which are all in one page.
        fn load(&mut self, va: u64, len: usize) -> Result<Vec<u8>, Errno> {
            let mut bytes = vec![0; len];
            loop {
                let us = self.kernel.frame.user_space();
                if us.copy_from_user(self.task.asid(), va, &mut bytes).is_ok() {
                    return Ok(bytes);
                }
                self.fault(va, 4)?;
            }
        }

        /// Stores `path` and returns its address. Paths with different `slot` don't overwrite
        /// each other.
        fn path(&mut self, slot: u64, path: &str) -> u64 {
            let va = TEST_SCRATCH_VA + 256 * slot;
            self.store(va, &[path.as_bytes(), b"\0"].concat()).unwrap();
            va
        }

        /// Makes the directory `dir` with the file `f`.
        fn make_dir(&mut self, dir: &str, f: &str) {
            let path = self.path(0, dir);
            assert_eq!(self.call(SYS_MKDIR, &[path, 0o755]), Ok(0));
            let fd = self.open(&std::format!("{dir}/{f}"), O_CREAT);
            assert_eq!(self.call(SYS_WRITE, &[fd, path, 3]), Ok(3));
            assert_eq!(self.call(SYS_CLOSE, &[fd]), Ok(0));
        }

        /// Makes the scheduler run the current process, so that its calls can block.
        fn schedule(&mut self) {
            let k = &mut self.kernel;
            while k.sched.pick_next(&mut k.frame) != Some(self.task.tid) {
                assert!(k.sched.yield_current().is_some());
            }
        }

        /// Watches `path` for all events and `flags`.
        fn watch(&mut self, inotify: u64, path: &str, flags: u32) -> Result<u64, i64> {
            let args = [
                inotify,
                self.path(0, path),
                u64::from(IN_ALL_EVENTS | flags),
            ];
            self.call(SYS_INOTIFY_ADD_WATCH, &args)
        }

        /// Reads the events of the non-blocking descriptor `inotify` as watch, event and name.
        fn events(&mut self, inotify: u64) -> Vec<(i32, u32, std::string::String)> {
            let buf = TEST_SCRATCH_VA + 1024;
            let mut events = Vec::new();
            loop {
                let len = match self.call(SYS_READ, &[inotify, buf, 2048]) {
                    Ok(len) => len as usize,
                    Err(errno) => {
                        assert_eq!(errno, Errno::EAGAIN as i64);
                        return events;
                    }
                };
                let bytes = self.load(buf, len).unwrap();
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    let word =
                        |i: usize| u32::from_le_bytes(rest[4 * i..][..4].try_into().unwrap());
                    let (event, renamed) = (word(1), word(2) != 0);
                    assert_eq!(renamed, event & (IN_MOVED_FROM | IN_MOVED_TO) != 0);
                    let name = rest[INOTIFY_EVENT_SIZE..][..word(3) as usize].split(|&b| b == 0);
                    let name = std::str::from_utf8(name.clone().next().unwrap()).unwrap();
                    events.push((word(0) as i32, event, name.into()));
                    rest = &rest[INOTIFY_EVENT_SIZE + word(3) as usize..];
                }
            }
        }
    }

    #[test]
    fn inotify_reports_what_calls_do() {
        let mut p = Stepped::boot(&[]);
        p.make_dir("/dir", "old");
        let fd = p
            .call(SYS_INOTIFY_INIT1, &[u64::from(IN_NONBLOCK)])
            .unwrap();
        assert_eq!(p.watch(fd, "/dir", 0), Ok(1));
        assert_eq!(p.watch(fd, "/dir/old", 0), Ok(2));
        let buf = TEST_SCRATCH_VA + 1024;
        let check = |p: &mut Stepped, want: &[(i32, u32, &str)]| {
            let got = p.events(fd);
            let got: Vec<_> = got.iter().map(|(w, e, n)| (*w, *e, n.as_str())).collect();
            assert_eq!(got, want);
        };

        // The expected events are what Linux 6.18 gives for the same calls.
        let new = p.open("/dir/new", O_CREAT | O_TRUNC);
        check(&mut p, &[(1, IN_CREATE, "new"), (1, IN_OPEN, "new")]);
        for _ in 0..2 {
            assert_eq!(p.call(SYS_WRITE, &[new, buf, 5]), Ok(5));
        }
        assert_eq!(p.call(SYS_WRITE, &[new, buf, 0]), Ok(0));
        check(&mut p, &[(1, IN_MODIFY, "new")]);
        assert_eq!(p.call(SYS_PREAD64, &[new, buf, 5, 0]), Ok(5));
        assert_eq!(p.call(SYS_PREAD64, &[new, buf, 5, 10]), Ok(0));
        assert_eq!(p.call(SYS_FCHMOD, &[new, 0o600]), Ok(0));
        assert_eq!(p.call(SYS_FTRUNCATE, &[new, 0]), Ok(0));
        let want = [
            (1, IN_ACCESS, "new"),
            (1, IN_ATTRIB, "new"),
            (1, IN_MODIFY, "new"),
        ];
        check(&mut p, &want);

        let old = p.open("/dir/old", O_TRUNC);
        let want = [
            (1, IN_OPEN, "old"),
            (2, IN_OPEN, ""),
            (1, IN_MODIFY, "old"),
            (2, IN_MODIFY, ""),
        ];
        check(&mut p, &want);
        let path = p.path(0, "/dir/old");
        let root = p.path(1, "/");
        assert_eq!(p.call(SYS_TRUNCATE, &[path, 9]), Ok(0));
        assert_eq!(p.call(SYS_CHMOD, &[path, 0o600]), Ok(0));
        assert_eq!(p.call(SYS_CHOWN, &[path, 0, 0]), Ok(0));
        // Only the modification time, only the access time, and both.
        const OMIT: i64 = 0x3fff_fffe;
        for (atime, mtime) in [(OMIT, 0), (0, OMIT), (0, 0)] {
            let times = [1, atime, 1, mtime].map(i64::to_le_bytes).concat();
            p.store(buf, &times).unwrap();
            assert_eq!(p.call(SYS_UTIMENSAT, &[root, path, buf, 0]), Ok(0));
        }
        let mut want = Vec::new();
        for event in [
            IN_MODIFY, IN_ATTRIB, IN_ATTRIB, IN_MODIFY, IN_ACCESS, IN_ATTRIB,
        ] {
            want.extend([(1, event, "old"), (2, event, "")]);
        }
        check(&mut p, &want);

        let link = p.path(1, "/dir/link");
        assert_eq!(p.call(SYS_LINK, &[path, link]), Ok(0));
        assert_eq!(p.call(SYS_UNLINK, &[path]), Ok(0));
        let want = [
            (2, IN_ATTRIB, ""),
            (1, IN_CREATE, "link"),
            (2, IN_ATTRIB, ""),
            (1, IN_DELETE, "old"),
        ];
        check(&mut p, &want);
        // The last name goes while the file is open.
        assert_eq!(p.call(SYS_UNLINK, &[link]), Ok(0));
        check(&mut p, &[(2, IN_ATTRIB, ""), (1, IN_DELETE, "link")]);
        assert_eq!(p.call(SYS_CLOSE, &[old]), Ok(0));
        let want = [
            (1, IN_CLOSE_WRITE, "old"),
            (2, IN_CLOSE_WRITE, ""),
            (2, IN_DELETE_SELF, ""),
            (2, IN_IGNORED, ""),
        ];
        check(&mut p, &want);

        let sub = p.path(0, "/dir/sub");
        assert_eq!(p.call(SYS_MKDIR, &[sub, 0o755]), Ok(0));
        assert_eq!(p.watch(fd, "/dir/sub", 0), Ok(3));
        let flags = u64::from(crate::fd_table::O_DIRECTORY);
        let dir = p.call(SYS_OPEN, &[sub, flags, 0]).unwrap();
        assert!(p.call(SYS_GETDENTS64, &[dir, buf, 1024]).is_ok());
        assert_eq!(p.call(SYS_CLOSE, &[dir]), Ok(0));
        assert_eq!(p.call(SYS_RMDIR, &[sub]), Ok(0));
        let want = [
            (1, IN_CREATE | IN_ISDIR, "sub"),
            (1, IN_OPEN | IN_ISDIR, "sub"),
            (3, IN_OPEN | IN_ISDIR, ""),
            (1, IN_ACCESS | IN_ISDIR, "sub"),
            (3, IN_ACCESS | IN_ISDIR, ""),
            (1, IN_CLOSE_NOWRITE | IN_ISDIR, "sub"),
            (3, IN_CLOSE_NOWRITE | IN_ISDIR, ""),
            (3, IN_DELETE_SELF, ""),
            (3, IN_IGNORED, ""),
            (1, IN_DELETE | IN_ISDIR, "sub"),
        ];
        check(&mut p, &want);
        assert_eq!(p.call(SYS_CLOSE, &[new]), Ok(0));
        check(&mut p, &[(1, IN_CLOSE_WRITE, "new")]);
        assert!(p.kernel.events.inotify.unlinked_files().is_empty());
    }

    #[test]
    fn inotify_knows_the_new_names_of_open_files() {
        let mut p = Stepped::boot(&[]);
        p.make_dir("/a", "log");
        p.make_dir("/b", "log");
        let fd = p
            .call(SYS_INOTIFY_INIT1, &[u64::from(IN_NONBLOCK)])
            .unwrap();
        let log = p.open("/a/log", 0);
        let replaced = p.open("/b/log", 0);
        // The rename comes before the watches.
        let paths = [p.path(0, "/a/log"), p.path(1, "/b/log.1")];
        assert_eq!(p.call(SYS_RENAME, &paths), Ok(0));
        assert_eq!(p.watch(fd, "/a", 0), Ok(1));
        assert_eq!(p.watch(fd, "/b", 0), Ok(2));
        let mut child = p.fork();
        assert_eq!(p.call(SYS_WRITE, &[log, TEST_SCRATCH_VA, 1]), Ok(1));
        assert_eq!(p.events(fd), [(2, IN_MODIFY, "log.1".into())]);

        // The child has the same open file, so it is closed when both have closed it.
        assert_eq!(p.call(SYS_CLOSE, &[log]), Ok(0));
        let paths = [p.path(0, "/b/log.1"), p.path(1, "/b/log")];
        assert_eq!(p.call(SYS_RENAME, &paths), Ok(0));
        let want = [
            (2, IN_MOVED_FROM, "log.1".into()),
            (2, IN_MOVED_TO, "log".into()),
        ];
        assert_eq!(p.events(fd), want);
        p.switch(&mut child);
        assert_eq!(p.call(SYS_CLOSE, &[log]), Ok(0));
        assert_eq!(p.call(SYS_CLOSE, &[replaced]), Ok(0));
        p.switch(&mut child);
        assert_eq!(p.events(fd), [(2, IN_CLOSE_WRITE, "log".into())]);

        // This one has lost its name, which only counts with `IN_EXCL_UNLINK`.
        assert_eq!(p.call(SYS_WRITE, &[replaced, TEST_SCRATCH_VA, 1]), Ok(1));
        assert_eq!(p.events(fd), [(2, IN_MODIFY, "log".into())]);
        assert_eq!(p.watch(fd, "/b", IN_EXCL_UNLINK), Ok(2));
        assert_eq!(p.call(SYS_WRITE, &[replaced, TEST_SCRATCH_VA, 1]), Ok(1));
        assert_eq!(p.call(SYS_CLOSE, &[replaced]), Ok(0));
        assert_eq!(p.events(fd), []);
        let log = p.open("/b/log", 0);
        assert_eq!(p.call(SYS_CLOSE, &[log]), Ok(0));
        let want = [
            (2, IN_OPEN, "log".into()),
            (2, IN_CLOSE_WRITE, "log".into()),
        ];
        assert_eq!(p.events(fd), want);
    }

    #[test]
    fn inotify_finds_the_names_of_directories() {
        let mut p = Stepped::boot(&[]);
        p.make_dir("/dir", "f");
        p.make_dir("/dir/sub", "f");
        let fd = p
            .call(SYS_INOTIFY_INIT1, &[u64::from(IN_NONBLOCK)])
            .unwrap();
        assert_eq!(p.watch(fd, "/dir", 0), Ok(1));
        let sub = p.path(0, "/dir/sub");
        assert_eq!(p.call(SYS_CHDIR, &[sub]), Ok(0));
        let dot = p.path(0, ".");
        let dir = p.call(SYS_OPEN, &[dot, 0, 0]).unwrap();
        assert_eq!(p.call(SYS_CHMOD, &[dot, 0o700]), Ok(0));
        assert_eq!(p.call(SYS_FCHMOD, &[dir, 0o700]), Ok(0));
        let paths = [p.path(0, "/dir/sub"), p.path(1, "/dir/renamed")];
        assert_eq!(p.call(SYS_RENAME, &paths), Ok(0));
        assert_eq!(p.call(SYS_CLOSE, &[dir]), Ok(0));
        let want = [
            (IN_OPEN, "sub"),
            (IN_ATTRIB, "sub"),
            (IN_MOVED_FROM, "sub"),
            (IN_MOVED_TO, "renamed"),
            (IN_CLOSE_NOWRITE, "renamed"),
        ];
        let want = want.map(|(event, name)| (1, event | IN_ISDIR, name.into()));
        assert_eq!(p.events(fd), want);
    }

    #[test]
    fn inotify_checks_arguments() {
        let mut p = Stepped::boot(&[]);
        p.make_dir("/dir", "f");
        let err = |errno: Errno| Err(errno as i64);
        assert_eq!(p.call(SYS_INOTIFY_INIT1, &[1]), err(Errno::EINVAL));
        let fd = p.call(SYS_INOTIFY_INIT, &[]).unwrap();
        let file = p.open("/dir/f", 0);
        assert_eq!(p.watch(file, "/dir", 0), err(Errno::EINVAL));
        assert_eq!(p.watch(99, "/dir", 0), err(Errno::EBADF));
        assert_eq!(p.watch(fd, "/none", 0), err(Errno::ENOENT));
        assert_eq!(p.watch(fd, "/proc/self", 0), err(Errno::EACCES));
        assert_eq!(p.watch(fd, "/dir/f", IN_ONLYDIR), err(Errno::ENOTDIR));
        let both = IN_MASK_ADD | IN_MASK_CREATE;
        assert_eq!(p.watch(fd, "/dir", both), err(Errno::EINVAL));
        let args = [fd, p.path(0, "/dir"), 0];
        assert_eq!(p.call(SYS_INOTIFY_ADD_WATCH, &args), err(Errno::EINVAL));

        let link = [p.path(0, "/dir"), p.path(1, "/link")];
        assert_eq!(p.call(SYS_SYMLINK, &link), Ok(0));
        assert_eq!(p.watch(fd, "/dir", IN_ONLYDIR), Ok(1));
        assert_eq!(p.watch(fd, "/link", 0), Ok(1));
        assert_eq!(p.watch(fd, "/link", IN_DONT_FOLLOW), Ok(2));
        assert_eq!(p.watch(fd, "/dir", IN_MASK_CREATE), err(Errno::EEXIST));
        assert_eq!(p.call(SYS_INOTIFY_RM_WATCH, &[fd, 1]), Ok(0));
        assert_eq!(p.call(SYS_INOTIFY_RM_WATCH, &[fd, 1]), err(Errno::EINVAL));
        assert_eq!(p.watch(fd, "/dir", 0), Ok(3));

        assert_eq!(
            p.call(SYS_WRITE, &[fd, TEST_SCRATCH_VA, 1]),
            err(Errno::EBADF)
        );
        // The unread event is `IN_IGNORED`, which has no name.
        let size = TEST_SCRATCH_VA + 512;
        assert_eq!(p.call(SYS_IOCTL, &[fd, FIONREAD, size]), Ok(0));
        assert_eq!(p.load(size, 4).unwrap(), 16u32.to_le_bytes());
        assert_eq!(p.call(SYS_READ, &[fd, size, 15]), err(Errno::EINVAL));
        assert_eq!(p.call(SYS_READ, &[fd, size, 16]), Ok(16));
    }

    #[test]
    fn inotify_wakes_those_who_wait() {
        let mut p = Stepped::boot(&[("/f", &[0; BLOCK_SIZE])]);
        let fd = p.call(SYS_INOTIFY_INIT, &[]).unwrap();
        let file = p.open("/f", 0);
        let map = p.call(SYS_MMAP, &[0, PAGE_SIZE, 3, 1, file]).unwrap();
        assert_eq!(p.watch(fd, "/f", 0), Ok(1));
        let mut child = p.fork();

        // `epoll_wait` and `poll` without a timeout, and a read that blocks.
        let epoll = p.call(SYS_EPOLL_CREATE1, &[0]).unwrap();
        let event = TEST_SCRATCH_VA + 512;
        p.store(event, &[1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(p.call(SYS_EPOLL_CTL, &[epoll, 1, fd, event]), Ok(0));
        assert_eq!(p.call(SYS_EPOLL_WAIT, &[epoll, event, 1, 0]), Ok(0));
        let pollfd = TEST_SCRATCH_VA + 600;
        p.store(pollfd, &[fd as u8, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(p.call(SYS_POLL, &[pollfd, 1, 0]), Ok(0));
        let buf = TEST_SCRATCH_VA + 1024;
        p.schedule();
        assert_eq!(p.call(SYS_READ, &[fd, buf, 1024]), Ok(0));
        assert_eq!(p.task.state, TaskState::Blocked);
        let blocked = p.task.tid;
        let state = |p: &Stepped| p.kernel.sched.task(blocked).unwrap().state;
        assert_eq!(state(&p), TaskState::Blocked);

        // Saving a shared mapping is no change, as in Linux.
        p.switch(&mut child);
        p.store(map, b"x").unwrap();
        assert_eq!(p.call(SYS_MSYNC, &[map, PAGE_SIZE, 4]), Ok(0));
        assert_eq!(state(&p), TaskState::Blocked);
        assert_eq!(p.call(SYS_FTRUNCATE, &[file, 1]), Ok(0));
        assert_eq!(state(&p), TaskState::Runnable);
        p.switch(&mut child);

        p.task.state = TaskState::Runnable;
        let pending = p.kernel.pending_syscall.remove(&blocked).unwrap();
        assert_eq!(p.call(SYS_POLL, &[pollfd, 1, 0]), Ok(1));
        assert_eq!(p.call(SYS_EPOLL_WAIT, &[epoll, event, 1, 0]), Ok(1));
        let read = p.kernel.resume_pending_syscall(&mut p.task, pending);
        assert_eq!(read, Ok(Some(16)));
        let got = p.load(buf, 8).unwrap();
        assert_eq!(got, [1u32, IN_MODIFY].map(u32::to_le_bytes).concat());
        assert_eq!(p.call(SYS_EPOLL_WAIT, &[epoll, event, 1, 0]), Ok(0));
    }

    #[test]
    fn shared_file_maps_and_calls_see_the_same_contents() {
        const PAGES: u64 = 40;
        const LEN: u64 = PAGES * PAGE_SIZE;
        for seed in 0..12u64 {
            let mut p = Stepped::boot(&[("/data", &[7; 70_000])]);
            let mut model = vec![7u8; 70_000];
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut next = move |below: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 11) % below
            };
            let fd = p.open("/data", 0);
            let append = p.open("/data", O_APPEND);
            let buf = TEST_SCRATCH_VA;
            let shared = |p: &mut Stepped| p.call(SYS_MMAP, &[0, LEN, 3, 1, fd]).unwrap();
            let mut maps = [shared(&mut p), shared(&mut p)];
            for step in 0..600 {
                let what = std::format!("seed {seed}, step {step}");
                let size = model.len() as u64;
                let len = 1 + next(300);
                let offset = next(LEN);
                let len = len.min(PAGE_SIZE - offset % PAGE_SIZE) as usize;
                let map = maps[next(2) as usize];
                let bytes = vec![step as u8; len];
                match next(25) {
                    // The rest of the last page can be used too, but is not part of the file.
                    0..=7 => {
                        let res = p.store(map + offset, &bytes);
                        assert_eq!(res.is_ok(), offset / PAGE_SIZE < size.div_ceil(PAGE_SIZE));
                        for i in (offset as usize..model.len()).take(len) {
                            model[i] = step as u8;
                        }
                    }
                    8..=11 if offset + (len as u64) <= size => {
                        let got = p.load(map + offset, len).unwrap();
                        assert_eq!(got, model[offset as usize..][..len], "{what}");
                    }
                    8..=11 => {
                        let res = p.load(map + offset, 1);
                        let inside = offset / PAGE_SIZE < size.div_ceil(PAGE_SIZE);
                        assert_eq!(res.is_ok(), inside, "{what}");
                    }
                    12 | 13 => {
                        let got = p.call(SYS_PREAD64, &[fd, buf, len as u64, offset]).unwrap();
                        let want = model.get(offset as usize..).unwrap_or(&[]);
                        assert_eq!(got as usize, want.len().min(len), "{what}");
                        assert_eq!(p.load(buf, got as usize).unwrap(), want[..got as usize]);
                    }
                    14 | 15 => {
                        p.store(buf, &bytes).unwrap();
                        let at = if next(4) == 0 {
                            p.call(SYS_WRITE, &[append, buf, len as u64]).unwrap();
                            model.len()
                        } else {
                            let args = [fd, buf, len as u64, offset];
                            assert_eq!(p.call(SYS_PWRITE64, &args), Ok(len as u64));
                            offset as usize
                        };
                        model.resize(model.len().max(at + len), 0);
                        model[at..at + len].copy_from_slice(&bytes);
                    }
                    16 => {
                        assert_eq!(p.call(SYS_FTRUNCATE, &[fd, offset]), Ok(0));
                        model.resize(offset as usize, 0);
                    }
                    17 => assert_eq!(p.call(SYS_MSYNC, &[map, LEN, 4]), Ok(0)),
                    // The kernel writes a result to the mapping.
                    24 if offset + 2 <= size && len >= 2 => {
                        assert_eq!(p.call(SYS_GETCWD, &[map + offset, 2]), Ok(2), "{what}");
                        model[offset as usize..][..2].copy_from_slice(b"/\0");
                    }
                    24 => {}
                    // The buffer of the call is part of the mapping too.
                    20..=23 => {
                        let from = next(size + 1);
                        let bytes = &model[from as usize..];
                        let bytes = bytes[..bytes.len().min(len)].to_vec();
                        let (nr, buf, at) = if next(2) == 0 {
                            (SYS_PREAD64, map + offset, from)
                        } else {
                            (SYS_PWRITE64, map + from, offset)
                        };
                        let count = bytes.len() as u64;
                        if offset + count > size
                            || from % PAGE_SIZE + count > PAGE_SIZE && nr == SYS_PWRITE64
                        {
                            continue;
                        }
                        let res = p.call(nr, &[fd, buf, count, at]);
                        assert_eq!(res, Ok(count), "{what}");
                        model[offset as usize..][..bytes.len()].copy_from_slice(&bytes);
                    }
                    18 => {
                        let private = p.call(SYS_MMAP, &[0, LEN, 3, 2, fd]).unwrap();
                        if offset + (len as u64) <= size {
                            let got = p.load(private + offset, len).unwrap();
                            assert_eq!(got, model[offset as usize..][..len], "{what}");
                            p.store(private + offset, &[0xFF]).unwrap();
                        }
                        assert_eq!(p.call(SYS_MUNMAP, &[private, LEN]), Ok(0));
                    }
                    _ => {
                        let i = next(2) as usize;
                        assert_eq!(p.call(SYS_MUNMAP, &[maps[i], LEN]), Ok(0));
                        maps[i] = shared(&mut p);
                    }
                }
            }
            for map in maps {
                assert_eq!(p.call(SYS_MUNMAP, &[map, LEN]), Ok(0));
            }
            // Nothing is left in memory, and SnapFS has all of it.
            let file = p.kernel.fs.lookup_path(b"/data").unwrap().handle;
            assert!(!p.kernel.file_cache.shared.has_pages_of(file));
            let mut end = vec![0; model.len() + 1];
            assert_eq!(p.kernel.fs.read(file, 0, &mut end), Ok(model.len()));
            assert!(end[..model.len()] == model[..], "seed {seed}");
        }
    }

    /// Arguments of `mmap` for a new mapping of `pages` pages of `fd` with `MAP_SHARED`.
    fn map_shared(pages: u64, fd: u64) -> [u64; 5] {
        [0, pages * PAGE_SIZE, 3, 1, fd]
    }

    #[test]
    fn processes_share_what_they_write_to_a_file_map() {
        let mut p = Stepped::boot(&[("/data", &[7; 3 * BLOCK_SIZE])]);
        let fd = p.open("/data", 0);
        let map = p.call(SYS_MMAP, &map_shared(3, fd)).unwrap();
        p.store(map, b"before").unwrap();
        let mut other = p.fork();

        // The child sees the changes from before and after the fork, and the parent sees its own.
        p.switch(&mut other);
        assert_eq!(p.load(map, 7).unwrap(), b"before\x07");
        p.store(map, b"child!").unwrap();
        p.store(map + PAGE_SIZE, b"second").unwrap();
        p.switch(&mut other);
        assert_eq!(p.load(map, 6).unwrap(), b"child!");
        assert_eq!(p.load(map + PAGE_SIZE, 6).unwrap(), b"second");
        p.store(map + PAGE_SIZE, b"parent").unwrap();
        p.switch(&mut other);
        assert_eq!(p.load(map + PAGE_SIZE, 6).unwrap(), b"parent");

        // Futexes work through different mappings of a file.
        let own = p.call(SYS_MMAP, &map_shared(3, fd)).unwrap();
        assert_ne!(own, map);
        p.store(own + 8, &5u32.to_le_bytes()).unwrap();
        assert_eq!(p.call(SYS_FUTEX, &[own + 8, 0, 4, 0]), Err(11), "EAGAIN");
        let _ = p.call(SYS_FUTEX, &[own + 8, 0, 5, 0]);
        p.switch(&mut other);
        assert_eq!(p.call(SYS_FUTEX, &[map + 12, 1, 9]), Ok(0));
        assert_eq!(p.call(SYS_FUTEX, &[map + 8, 1, 9]), Ok(1));

        // What a process wrote is saved when it ends, also after the file was closed.
        let mut writer = p.fork();
        p.switch(&mut writer);
        let new = p.open("/new", O_CREAT);
        assert_eq!(p.call(SYS_FTRUNCATE, &[new, 5000]), Ok(0));
        let own = p.call(SYS_MMAP, &map_shared(2, new)).unwrap();
        assert_eq!(p.call(SYS_CLOSE, &[new]), Ok(0));
        p.store(own + 4990, b"0123456789abcdef").unwrap();
        assert_eq!(p.contents("/new"), [0; 5000]);
        p.kernel.handle_task_exit(p.task.tid, 0, true);
        let new = p.contents("/new");
        assert_eq!(new.len(), 5000);
        assert_eq!(new[4990..], *b"0123456789");
    }

    #[test]
    fn a_robust_mutex_in_a_file_map_tells_that_its_owner_died() {
        let mut p = Stepped::boot(&[("/data", &[0; BLOCK_SIZE])]);
        let fd = p.open("/data", 0);
        let map = p.call(SYS_MMAP, &map_shared(1, fd)).unwrap();
        let mut owner = p.fork();
        p.switch(&mut owner);
        // The list has one mutex, whose futex is 8 bytes behind its list entry.
        let (head, entry) = (TEST_SCRATCH_VA, map + 64);
        p.store(head, &entry.to_le_bytes()).unwrap();
        p.store(head + 8, &8u64.to_le_bytes()).unwrap();
        p.store(head + 16, &0u64.to_le_bytes()).unwrap();
        p.store(entry, &head.to_le_bytes()).unwrap();
        let tid = p.task.tid.get();
        p.store(entry + 8, &tid.to_le_bytes()).unwrap();
        assert_eq!(p.call(SYS_SET_ROBUST_LIST, &[head, 24]), Ok(0));
        assert_eq!(p.call(SYS_MSYNC, &[map, PAGE_SIZE, 4]), Ok(0));
        // The kernel marks the mutex, and that is a change to the file too.
        p.kernel.terminate_task_by_signal(p.task.tid, 9);
        p.switch(&mut owner);
        let owner_died = 0x4000_0000u32.to_le_bytes();
        assert_eq!(p.load(entry + 8, 4).unwrap(), owner_died);
        assert_eq!(p.call(SYS_MUNMAP, &[map, PAGE_SIZE]), Ok(0));
        assert_eq!(p.contents("/data")[64 + 8..][..4], owner_died);
    }

    #[test]
    fn file_maps_reach_the_disk_when_a_program_or_a_snapshot_asks() {
        let mut p = Stepped::boot(&[("/data", &[7; 2 * BLOCK_SIZE])]);
        let fd = p.open("/data", 0);
        let map = p.call(SYS_MMAP, &map_shared(2, fd)).unwrap();
        let einval = Err(22);
        for (addr, len, flags, want) in [
            (map, PAGE_SIZE, 8, einval),
            (map, PAGE_SIZE, 1 | 4, einval),
            (map + 1, PAGE_SIZE, 4, einval),
            (map, 9 * PAGE_SIZE, 4, Err(12)),
            (map, 0, 4, Ok(0)),
        ] {
            assert_eq!(p.call(SYS_MSYNC, &[addr, len, flags]), want);
        }
        type Save = fn(&mut Stepped, u64, u64);
        let saves: [(&[u8], Save); 4] = [
            (b"msync", |p, _, map| {
                assert_eq!(p.call(SYS_MSYNC, &[map, 1, 4]), Ok(0));
            }),
            (b"fsync", |p, fd, _| {
                assert_eq!(p.call(SYS_FSYNC, &[fd]), Ok(0));
            }),
            (b"fdata", |p, fd, _| {
                assert_eq!(p.call(SYS_FDATASYNC, &[fd]), Ok(0));
            }),
            (b"snap!", |p, _, _| {
                let report = p.kernel.service_snap_doorbell();
                assert!(report.checkpoint_error.is_none());
            }),
        ];
        for (text, save) in saves {
            p.store(map + PAGE_SIZE - 2, &text[..2]).unwrap();
            p.store(map + PAGE_SIZE, &text[2..]).unwrap();
            // Another process has write access too, and keeps the contents after the save.
            save(&mut p, fd, map);
            assert_eq!(p.contents("/data")[BLOCK_SIZE - 2..][..5], *text);
            let disk = Rc::new(RefCell::new(p.disk.borrow().clone()));
            let after_crash = Stepped::boot_from(disk).contents("/data");
            assert_eq!(after_crash[BLOCK_SIZE - 2..][..5], *text);
        }
    }

    #[test]
    fn a_full_disk_fails_the_access_and_not_the_save() {
        let mut p = Stepped::boot(&[]);
        let fd = p.open("/map", O_CREAT);
        const PAGES: u64 = 40;
        assert_eq!(p.call(SYS_FTRUNCATE, &[fd, PAGES * PAGE_SIZE]), Ok(0));
        let map = p.call(SYS_MMAP, &map_shared(PAGES, fd)).unwrap();
        let first: Vec<u64> = (0..PAGES / 2).collect();
        for i in &first {
            p.store(map + i * PAGE_SIZE, &[1]).unwrap();
        }
        // Fill the disk with another file. That can't take the space of the changed pages.
        let fill = p.open("/fill", O_CREAT);
        let mut offset = 0;
        let enospc = loop {
            let args = [fill, TEST_SCRATCH_VA, PAGE_SIZE, offset];
            match p.call(SYS_PWRITE64, &args) {
                Ok(n) => offset += n,
                Err(err) => break err,
            }
        };
        assert_eq!(enospc, 28);
        assert_eq!(p.call(SYS_FALLOCATE, &[fill, 0, 0, 1 << 20]), Err(28));
        let failed =
            (PAGES / 2..PAGES).find_map(|i| Some((i, p.store(map + i * PAGE_SIZE, &[2]).err()?)));
        let (failed, err) = failed.expect("no space for all pages");
        assert_eq!(err, Errno::EIO, "SIGBUS");
        assert_eq!(p.load(map + failed * PAGE_SIZE, 1).unwrap(), [0]);

        assert_eq!(p.call(SYS_MSYNC, &[map, PAGES * PAGE_SIZE, 4]), Ok(0));
        let saved = p.contents("/map");
        let bytes: Vec<u8> = saved.iter().step_by(BLOCK_SIZE).copied().collect();
        for (i, &byte) in bytes.iter().enumerate() {
            let want = match i as u64 {
                i if i < PAGES / 2 => 1,
                i if i < failed => 2,
                _ => 0,
            };
            assert_eq!(byte, want, "page {i}");
        }
        // With the other file gone, there is enough again.
        assert_eq!(p.call(SYS_FTRUNCATE, &[fill, 0]), Ok(0));
        for i in 0..PAGES {
            p.store(map + i * PAGE_SIZE, &[3]).unwrap();
        }
        assert_eq!(p.call(SYS_MUNMAP, &[map, PAGES * PAGE_SIZE]), Ok(0));
        assert!(p
            .contents("/map")
            .iter()
            .step_by(BLOCK_SIZE)
            .all(|&b| b == 3));
    }

    #[test]
    fn access_behind_the_end_of_a_mapped_file_is_an_error() {
        let mut p = Stepped::boot(&[("/data", &[7; 3 * BLOCK_SIZE])]);
        let fd = p.open("/data", 0);
        let map = p.call(SYS_MMAP, &map_shared(4, fd)).unwrap();
        for i in 0..3 {
            p.store(map + i * PAGE_SIZE, b"x").unwrap();
        }
        assert_eq!(p.load(map + 3 * PAGE_SIZE, 1), Err(Errno::EIO));
        let mut other = p.fork();
        assert_eq!(p.call(SYS_FTRUNCATE, &[fd, PAGE_SIZE + 1]), Ok(0));
        for _ in 0..2 {
            p.switch(&mut other);
            assert_eq!(p.load(map + 2 * PAGE_SIZE, 1), Err(Errno::EIO));
            assert_eq!(p.load(map + PAGE_SIZE, 3).unwrap(), [b'x', 0, 0]);
        }
        // Growing the file again gives zeros, and `O_TRUNC` empties it.
        assert_eq!(p.call(SYS_FTRUNCATE, &[fd, 4 * PAGE_SIZE]), Ok(0));
        assert_eq!(p.load(map + 2 * PAGE_SIZE, 1).unwrap(), [0]);
        p.open("/data", O_TRUNC);
        assert_eq!(p.load(map, 1), Err(Errno::EIO));
    }

    #[test]
    fn a_writable_and_executable_file_map_has_one_access_at_a_time() {
        let mut p = Stepped::boot(&[("/code", &[0x90; BLOCK_SIZE])]);
        let fd = p.open("/code", 0);
        let map = p.call(SYS_MMAP, &[0, PAGE_SIZE, 7, 1, fd]).unwrap();
        const EXECUTE: u64 = 0x14;
        for i in 0..3u8 {
            p.store(map, &[0xC3, i]).unwrap();
            p.fault(map, EXECUTE | 1).unwrap();
            let space = p.kernel.frame.user_space_mut();
            assert!(space.copy_to_user(1, map, &[0]).is_err());
            assert_eq!(p.load(map, 2).unwrap(), [0xC3, i]);
        }
        assert_eq!(p.fault(map, EXECUTE | 1), Err(Errno::EACCES));
        assert_eq!(p.call(SYS_MUNMAP, &[map, PAGE_SIZE]), Ok(0));
        assert_eq!(p.contents("/code")[..3], [0xC3, 2, 0x90]);
    }

    #[test]
    fn fallocate_grows_files_and_rejects_what_it_cannot_do() {
        let mut p = Stepped::boot(&[("/data", b"abc")]);
        let fd = p.open("/data", 0);
        let read_only = p.call(SYS_OPEN, &[TEST_SCRATCH_VA, 0, 0]).unwrap();
        let (efbig, espipe, einval, ebadf) = (Err(27), Err(29), Err(22), Err(9));
        let pipes = TEST_SCRATCH_VA + 512;
        assert_eq!(p.call(SYS_PIPE, &[pipes]), Ok(0));
        let ends = p.load(pipes + 4, 4).unwrap();
        let pipe = u64::from(u32::from_le_bytes(ends.try_into().unwrap()));
        const KEEP_SIZE: u64 = 1;
        const PUNCH_HOLE: u64 = 2;
        for (args, want, size) in [
            ([fd, KEEP_SIZE, 0, 9000], Ok(0), 3),
            ([fd, 0, 0, 2], Ok(0), 3),
            ([fd, 0, 1000, 24], Ok(0), 1024),
            ([fd, 0, 0, 0], einval, 1024),
            ([fd, 0, u64::MAX, 5], einval, 1024),
            ([fd, 0, i64::MAX as u64, 5], efbig, 1024),
            ([fd, KEEP_SIZE | PUNCH_HOLE, 0, 5], Err(95), 1024),
            ([fd, 0, 0, 1 << 40], Err(28), 1024),
            ([read_only, 0, 0, 5], ebadf, 1024),
            ([pipe, 0, 0, 5], espipe, 1024),
            ([60, 0, 0, 5], ebadf, 1024),
        ] {
            assert_eq!(p.call(SYS_FALLOCATE, &args), want, "{args:?}");
            assert_eq!(p.contents("/data").len(), size, "{args:?}");
        }
        assert_eq!(p.contents("/data")[..5], *b"abc\0\0");
    }

    #[test]
    fn dev_shm_exists_and_is_empty_after_a_start() {
        let mut p = Stepped::boot(&[]);
        let fd = p.open("/dev/shm/x", O_CREAT);
        assert_eq!(p.call(SYS_PWRITE64, &[fd, TEST_SCRATCH_VA, 9, 0]), Ok(9));
        p.open("/keep", O_CREAT);
        let keep_dir = TEST_SCRATCH_VA + 512;
        p.store(keep_dir, b"/dev/shm/dir\0").unwrap();
        assert_eq!(p.call(SYS_MKDIR, &[keep_dir, 0o700]), Ok(0));
        assert_eq!(p.call(SYS_FSYNC, &[fd]), Ok(0));
        p.kernel.fs.sync(1).unwrap();
        let shm = p.kernel.fs.stat_path(b"/dev/shm").unwrap();
        assert_eq!(shm.mode & 0o7777, 0o1777);

        let mut p = Stepped::boot_from(Rc::clone(&p.disk));
        let gone = Err(FsError::NotFound);
        assert_eq!(p.kernel.fs.stat_path(b"/dev/shm/x").map(|_| ()), gone);
        assert!(p.kernel.fs.stat_path(b"/keep").is_ok());
        assert_eq!(
            p.kernel.fs.stat_path(b"/dev/shm").unwrap().handle,
            shm.handle
        );
        assert!(p.kernel.fs.stat_path(b"/dev/shm/dir").is_ok());
    }

    #[test]
    fn read_only_mount_rejects_mutations_and_allows_reads() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"ro", 0);
        let (disk, _layout) =
            build_root_snapfs_image(&[("/bin/init", &init_elf), ("/ro.txt", b"immutable")]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, true, false);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let scratch = TEST_SCRATCH_VA;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD as u64,
                        scratch,
                        (O_CREAT | O_RDWR) as u64,
                        0o644,
                        0,
                        regs,
                    ),
                    2 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(SYS_MKDIRAT, AT_FDCWD as u64, scratch, 0o755, 0, 0, regs)
                    }
                    3 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(SYS_UNLINKAT, AT_FDCWD as u64, scratch, 0, 0, 0, regs)
                    }
                    4 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(SYS_TRUNCATE, scratch, 0, 0, 0, 0, regs)
                    }
                    5 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            scratch,
                            O_RDONLY as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    6 => syscall_exit(SYS_READ, regs.rax, scratch + 64, 16, 0, 0, regs),
                    _ => {
                        assert_eq!(regs.rax, 9);
                        syscall_exit(SYS_EXIT, 7, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let rng = DeterministicEntropySource::from_u64(99);
        let mut kernel =
            AgentKernel::boot(frame, blk, test_config(TEST_LOG_BLOCKS, true), rng).unwrap();
        let mut staged = false;
        let mut read_buf = [0u8; 9];
        for _ in 0..16 {
            if !staged && step.load(Ordering::SeqCst) == 1 {
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch, b"/ro.txt\0")
                    .unwrap();
                staged = true;
            }
            if step.load(Ordering::SeqCst) == 7 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 64, &mut read_buf)
                    .unwrap();
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(7));
        assert_eq!(&read_buf, b"immutable");
        let frame = kernel.into_frame();
        assert_eq!(read_exit_status(&frame), (1, 7));

        let (mut ro_blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, true, false);
        assert!(ro_blk.is_read_only());
        assert_eq!(
            ro_blk.write_blocks(BlockId::new(0), &[0u8; BLOCK_SIZE]),
            Err(BlockIoError::NotSupported)
        );
    }

    #[test]
    fn file_mmap_past_eof_terminates_init_with_sigbus() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
        let (disk, _layout) =
            build_root_snapfs_image(&[("/bin/init", &init_elf), ("/tiny.txt", b"a")]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let scratch = TEST_SCRATCH_VA;
        let mmap_va = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let mmap_va_cb = Arc::clone(&mmap_va);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD as u64,
                        scratch,
                        O_RDONLY as u64,
                        0,
                        0,
                        regs,
                    ),
                    2 => syscall_exit(SYS_MMAP, 0, 2 * PAGE_SIZE, 1, 0x02, regs.rax, regs),
                    _ => {
                        let va = regs.rax;
                        mmap_va_cb.store(va, Ordering::SeqCst);
                        UserExitInfo {
                            reason: UserExitReason::PageFault as u32,
                            vector: 14,
                            fault_addr: va + PAGE_SIZE,
                            error_code: 0x04,
                        }
                    }
                }
            })));

        let rng = DeterministicEntropySource::from_u64(7);
        let mut kernel =
            AgentKernel::boot(frame, blk, test_config(TEST_LOG_BLOCKS, false), rng).unwrap();
        let mut staged = false;
        for _ in 0..16 {
            if !staged && step.load(Ordering::SeqCst) == 1 {
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch, b"/tiny.txt\0")
                    .unwrap();
                staged = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(128 + SIGBUS as i32));
        let frame = kernel.into_frame();
        assert_eq!(read_exit_status(&frame), (1, 128 + SIGBUS as i32));
    }

    #[test]
    fn fork_wait4_and_nanosleep_work_end_to_end() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"f", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let parent_step = Arc::new(AtomicUsize::new(0));
        let parent_step_cb = Arc::clone(&parent_step);
        let child_exited = Arc::new(AtomicUsize::new(0));
        let child_exited_cb = Arc::clone(&child_exited);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    child_exited_cb.store(1, Ordering::SeqCst);
                    return syscall_exit(SYS_EXIT_GROUP, 19, 0, 0, 0, 0, regs);
                }
                let s = parent_step_cb.load(Ordering::SeqCst);
                match s {
                    0 => {
                        parent_step_cb.store(1, Ordering::SeqCst);
                        syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        )
                    }
                    1 => {
                        parent_step_cb.store(2, Ordering::SeqCst);
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        // First call blocks and yields 0; after child exits, retry wait4 and reap it.
                        if child_exited_cb.load(Ordering::SeqCst) == 0 {
                            assert!(regs.rax >= 2);
                        } else {
                            parent_step_cb.store(3, Ordering::SeqCst);
                        }
                        syscall_exit(SYS_WAIT4, u64::MAX, scratch, 0, 0, 0, regs)
                    }
                    3 => {
                        assert!(regs.rax >= 2);
                        parent_step_cb.store(4, Ordering::SeqCst);
                        syscall_exit(SYS_NANOSLEEP, scratch + 64, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                }
            })));

        let rng = DeterministicEntropySource::from_u64(42);
        let mut kernel =
            AgentKernel::boot(frame, blk, test_config(TEST_LOG_BLOCKS, false), rng).unwrap();
        let mut ws_captured = None;
        for _ in 0..32 {
            if ws_captured.is_none() && parent_step.load(Ordering::SeqCst) == 4 {
                let mut ws_raw = [0u8; 4];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut ws_raw)
                    .unwrap();
                ws_captured = Some(i32::from_le_bytes(ws_raw));
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        let ws = ws_captured.expect("wait4 status captured before exit");
        assert!(wifexited(ws));
        assert_eq!(wexitstatus(ws), 19);
        let frame = kernel.into_frame();
        assert_eq!(read_exit_status(&frame), (1, 0));
    }

    #[test]
    fn negative_boot_paths_fail_closed() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"ok", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);

        let mut bad_bi_frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        bad_bi_frame.boot_info.magic = 0;
        let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);
        assert!(matches!(
            AgentKernel::boot(
                bad_bi_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(1),
            ),
            Err(AgentKernelError::InvalidBootInfo(_))
        ));

        let bad_cmd_frame = TestFrame::new(b"", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);
        assert_eq!(
            AgentKernel::boot(
                bad_cmd_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(2),
            )
            .err(),
            Some(AgentKernelError::BadCmdline(CmdlineError::Empty))
        );

        let dma = MockDmaRegion::new(hv_abi::STATIC_DMA_ARENA_SIZE);
        let transport = TestBlkTransport {
            dma: dma.clone(),
            disk: Rc::clone(&disk),
            used_idx: 0,
            avail_idx: 0,
            ring_base: VIRTIO_BLK_RING.offset,
            inject_io_err: false,
            notify_count: Rc::new(RefCell::new(0usize)),
            halt_count: Rc::new(RefCell::new(0usize)),
        };
        assert!(VirtioBlkBlockIo::new(
            dma,
            transport,
            0,
            TEST_TOTAL_BLOCKS * VIRTIO_BLK_SECTORS_PER_BLOCK,
            false,
        )
        .is_err());

        let empty_disk = Rc::new(RefCell::new(vec![
            0u8;
            (TEST_TOTAL_BLOCKS as usize) * BLOCK_SIZE
        ]));
        let empty_frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(empty_disk, REQUIRED_BLK_FEATURES, false, false);
        assert_eq!(
            AgentKernel::boot(
                empty_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(4),
            )
            .err(),
            Some(AgentKernelError::MissingRootVolume)
        );

        let missing_frame = TestFrame::new(b"/bin/nope\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, false);
        assert_eq!(
            AgentKernel::boot(
                missing_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(5),
            )
            .err(),
            Some(AgentKernelError::InitLoad(Errno::ENOENT))
        );

        let (bad_elf_disk, _) = build_root_snapfs_image(&[("/bin/init", b"not-an-elf-binary")]);
        let bad_elf_frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(bad_elf_disk, REQUIRED_BLK_FEATURES, false, false);
        assert_eq!(
            AgentKernel::boot(
                bad_elf_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(6),
            )
            .err(),
            Some(AgentKernelError::InitLoad(Errno::ENOEXEC))
        );

        let ioerr_frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(Rc::clone(&disk), REQUIRED_BLK_FEATURES, false, true);
        assert!(matches!(
            AgentKernel::boot(
                ioerr_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(7),
            ),
            Err(AgentKernelError::SnapFs(_))
        ));

        let unseeded_frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        assert_eq!(
            run_agent_kernel_with(
                unseeded_frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                UnseededEntropy,
            ),
            Err(AgentKernelError::Entropy(EntropyError::WouldBlock))
        );
    }

    #[test]
    fn fork_syncs_live_regs_and_bad_rt_sigreturn_terminates_init() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"s", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let parent_step = Arc::new(AtomicUsize::new(0));
        let parent_step_cb = Arc::clone(&parent_step);
        let child_saw_r12 = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let child_saw_r12_cb = Arc::clone(&child_saw_r12);

        let child_ran = Arc::new(AtomicUsize::new(0));
        let child_ran_cb = Arc::clone(&child_ran);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    child_saw_r12_cb.store(regs.r12, Ordering::SeqCst);
                    child_ran_cb.store(1, Ordering::SeqCst);
                    return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                }
                match parent_step_cb.load(Ordering::SeqCst) {
                    0 => {
                        parent_step_cb.store(1, Ordering::SeqCst);
                        // Mutate r12 live before fork; child must inherit this value.
                        regs.r12 = 0xCAFE_BABE_1122_3344;
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    1 => {
                        if child_ran_cb.load(Ordering::SeqCst) == 0 {
                            syscall_exit(SYS_WAIT4, u64::MAX, 0, 0, 0, 0, regs)
                        } else {
                            parent_step_cb.store(2, Ordering::SeqCst);
                            // Invalid rt_sigreturn frame must kill init with SIGSEGV (139).
                            syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs)
                        }
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(11),
        )
        .unwrap();
        let exit_code = kernel.run().unwrap();
        assert_eq!(child_saw_r12.load(Ordering::SeqCst), 0xCAFE_BABE_1122_3344);
        assert_eq!(exit_code, 128 + SIGSEGV as i32);
        let frame = kernel.into_frame();
        assert_eq!(read_exit_status(&frame), (1, 128 + SIGSEGV as i32));
    }

    #[test]
    fn execve_returns_zero_and_cloexec_and_dup2_release_pipe_ofds() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"e", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let scratch = TEST_SCRATCH_VA;
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let pipe2_r = Arc::new(AtomicUsize::new(0));
        let pipe2_r_cb = Arc::clone(&pipe2_r);
        let pipe2_w = Arc::new(AtomicUsize::new(0));
        let pipe2_w_cb = Arc::clone(&pipe2_w);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    // Create pipe 1 (read end normal, write end will be dup'd with O_CLOEXEC onto fd 10).
                    1 => syscall_exit(SYS_PIPE2, scratch + 64, 0, 0, 0, 0, regs),
                    2 => {
                        let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_DUP3, w, 10, 0x80000 /* O_CLOEXEC */, 0, 0, regs)
                    }
                    // Close original write end; only cloexec fd 10 keeps write end alive.
                    3 => {
                        let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_CLOSE, w, 0, 0, 0, 0, regs)
                    }
                    // Create pipe 2 and overwrite fd 11 (dup2) after dup3-ing pipe2 write end onto fd 11.
                    4 => syscall_exit(SYS_PIPE2, scratch + 128, 0, 0, 0, 0, regs),
                    5 => {
                        let w2 = pipe2_w_cb.load(Ordering::SeqCst) as u64;
                        // dup2(STDOUT_FD, w2) replaces pipe2's only write end with stdout -> pipe2 read end hits EOF!
                        syscall_exit(SYS_DUP2, STDOUT_FD as u64, w2, 0, 0, 0, regs)
                    }
                    // Verify reading pipe2 read end returns EOF (0) because dup2 released evicted write OFD.
                    6 => {
                        let r2 = pipe2_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, r2, scratch + 256, 8, 0, 0, regs)
                    }
                    // Execve /bin/init (argv/envp NULL) — must leave rax == 0 and close O_CLOEXEC fd 10.
                    7 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_EXECVE, scratch, 0, 0, 0, 0, regs)
                    }
                    // After execve, rax MUST be 0 (not entry_rip) and pipe 1 read end must observe EOF (0).
                    8 => {
                        assert_eq!(regs.rax, 0, "execve must not overwrite rax with entry_rip");
                        syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        )
                    }
                    9 => {
                        let r1 = pipe_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, r1, scratch + 256, 8, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(
                            regs.rax, 0,
                            "O_CLOEXEC pipe write end must be released on execve"
                        );
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(22),
        )
        .unwrap();
        let mut path_staged = false;
        for _ in 0..32 {
            let cur = step.load(Ordering::SeqCst);
            if !path_staged && cur == 1 {
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch, b"/bin/init\0")
                    .unwrap();
                path_staged = true;
            }
            if cur == 2 && pipe_r.load(Ordering::SeqCst) == 0 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 64, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
            }
            if cur == 5 && pipe2_r.load(Ordering::SeqCst) == 0 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut pair)
                    .unwrap();
                pipe2_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe2_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
    }

    #[test]
    fn mt_init_exit_waits_for_last_thread_and_releases_leader_tgid() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"m", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_step = Arc::new(AtomicUsize::new(0));
        let worker_step_cb = Arc::clone(&worker_step);
        let scratch = TEST_SCRATCH_VA;
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                let _ = asid;
                if regs.r13 == 0xDEAD_BEEF
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    worker_started_cb.store(2, Ordering::SeqCst);
                    match worker_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs),
                        _ => syscall_exit(SYS_EXIT, 33, 0, 0, 0, 0, regs),
                    }
                } else {
                    if regs.r13 == 0xDEAD_BEEF {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => {
                            regs.r13 = 0xDEAD_BEEF;
                            syscall_exit(SYS_CLONE, clone_flags, scratch + PAGE_SIZE, 0, 0, 0, regs)
                        }
                        // Leader calls SYS_EXIT(5) while worker thread is still alive:
                        // must NOT publish init exit status yet!
                        _ => syscall_exit(SYS_EXIT, 5, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(33),
        )
        .unwrap();
        let mut leader_exited_checked = false;
        for _ in 0..32 {
            if !leader_exited_checked
                && leader_step.load(Ordering::SeqCst) >= 3
                && worker_step.load(Ordering::SeqCst) < 2
            {
                assert_eq!(
                    kernel.init_exit_code(),
                    None,
                    "leader SYS_EXIT must not publish init exit while worker thread is alive"
                );
                assert_eq!(read_exit_status(kernel.frame()).0, 0);
                leader_exited_checked = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert!(
            leader_exited_checked,
            "leader must exit before worker finishes"
        );
        let exit_code = kernel
            .init_exit_code()
            .expect("worker exit must terminate init");
        // Worker exited last with status 33 (not leader's 5), and leader tgid (1) was released.
        assert_eq!(exit_code, 33);
        let init_tid = init_pid();
        assert!(kernel
            .procs
            .thread_group(init_tid)
            .is_none_or(|g| g.zombie && g.threads.is_empty()));
        assert!(kernel.signals.group_pending(init_tid).is_none());
        let frame = kernel.into_frame();
        assert_eq!(read_exit_status(&frame), (1, 33));
    }

    #[test]
    fn pipe_eventfd_efault_preserves_data_and_readv_writev_route_pipe() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"p", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let scratch = TEST_SCRATCH_VA;
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let efd = Arc::new(AtomicUsize::new(0));
        let efd_cb = Arc::clone(&efd);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                    2 => syscall_exit(SYS_EVENTFD2, 7, 0, 0, 0, 0, regs),
                    // writev 2 iovecs ("hel" + "lo") into pipe write end
                    3 => {
                        efd_cb.store(regs.rax as usize, Ordering::SeqCst);
                        let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_WRITEV, w, scratch + 64, 2, 0, 0, regs)
                    }
                    // SYS_READ with unmapped buf_va on pipe must return EFAULT without consuming bytes.
                    4 => {
                        assert_eq!(regs.rax, 5);
                        let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, r, 0x9000_0000, 5, 0, 0, regs)
                    }
                    // SYS_READV with valid iovecs must still read all 5 bytes ("hello").
                    5 => {
                        assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                        let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READV, r, scratch + 128, 2, 0, 0, regs)
                    }
                    // SYS_READ with unmapped buf_va on eventfd must return EFAULT without consuming counter 7.
                    6 => {
                        assert_eq!(regs.rax, 5);
                        let e = efd_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, e, 0x9000_0000, 8, 0, 0, regs)
                    }
                    // Valid read on eventfd must still read 7.
                    7 => {
                        assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                        let e = efd_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, e, scratch + 256, 8, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(regs.rax, 8);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(44),
        )
        .unwrap();
        let mut staged = false;
        let mut read_out = [0u8; 5];
        let mut efd_out = [0u8; 8];
        for _ in 0..24 {
            let cur = step.load(Ordering::SeqCst);
            if cur == 2 && pipe_r.load(Ordering::SeqCst) == 0 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
            }
            if !staged && cur == 3 {
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch + 300, b"hello").unwrap();
                let mut iovs = [0u8; 32];
                iovs[0..8].copy_from_slice(&(scratch + 300).to_le_bytes());
                iovs[8..16].copy_from_slice(&3u64.to_le_bytes());
                iovs[16..24].copy_from_slice(&(scratch + 303).to_le_bytes());
                iovs[24..32].copy_from_slice(&2u64.to_le_bytes());
                vm.copy_to_user(1, scratch + 64, &iovs).unwrap();

                let mut riovs = [0u8; 32];
                riovs[0..8].copy_from_slice(&(scratch + 400).to_le_bytes());
                riovs[8..16].copy_from_slice(&2u64.to_le_bytes());
                riovs[16..24].copy_from_slice(&(scratch + 402).to_le_bytes());
                riovs[24..32].copy_from_slice(&3u64.to_le_bytes());
                vm.copy_to_user(1, scratch + 128, &riovs).unwrap();
                staged = true;
            }
            if cur == 6 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 400, &mut read_out)
                    .unwrap();
            }
            if cur == 8 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 256, &mut efd_out)
                    .unwrap();
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(&read_out, b"hello");
        assert_eq!(u64::from_le_bytes(efd_out), 7);
    }

    #[test]
    fn blocked_epoll_wait_resumes_and_delivers_ready_event() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"w", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_done = Arc::new(AtomicUsize::new(0));
        let worker_done_cb = Arc::clone(&worker_done);
        let scratch = TEST_SCRATCH_VA;
        let efd = Arc::new(AtomicUsize::new(0));
        let efd_cb = Arc::clone(&efd);
        let epfd = Arc::new(AtomicUsize::new(0));
        let epfd_cb = Arc::clone(&epfd);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                // Cloned worker enters with `regs.r13 == 0xE011` and `regs.rax == 0`.
                // The leader returns from `SYS_CLONE` with `regs.rax == child_tid > 0` and clears `r13`.
                if regs.r13 == 0xE011
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    if worker_done_cb.swap(1, Ordering::SeqCst) == 0 {
                        worker_started_cb.store(2, Ordering::SeqCst);
                        let e = efd_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_WRITE, e, scratch + 64, 8, 0, 0, regs)
                    } else {
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                    }
                } else {
                    if regs.r13 == 0xE011 {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_EVENTFD2, 0, 0, 0, 0, 0, regs),
                        2 => {
                            efd_cb.store(regs.rax as usize, Ordering::SeqCst);
                            syscall_exit(SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, regs)
                        }
                        3 => {
                            let ep = regs.rax as usize;
                            epfd_cb.store(ep, Ordering::SeqCst);
                            let e = efd_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(
                                SYS_EPOLL_CTL,
                                ep as u64,
                                crate::epoll::EPOLL_CTL_ADD as u64,
                                e,
                                scratch + 128,
                                0,
                                regs,
                            )
                        }
                        4 => {
                            assert_eq!(regs.rax, 0);
                            regs.r13 = 0xE011;
                            syscall_exit(SYS_CLONE, clone_flags, scratch + PAGE_SIZE, 0, 0, 0, regs)
                        }
                        5 => {
                            let ep = epfd_cb.load(Ordering::SeqCst) as u64;
                            // Blocks until worker writes 1 to eventfd, then MUST return rax == 1 with event data!
                            syscall_exit(SYS_EPOLL_WAIT, ep, scratch + 256, 4, u64::MAX, 0, regs)
                        }
                        6 => {
                            assert_eq!(regs.rax, 1, "resumed epoll_wait must return 1 ready event");
                            syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(55),
        )
        .unwrap();
        let mut staged = false;
        let mut ev_raw = [0u8; EPOLL_EVENT_SIZE];
        let mut captured = false;
        for _ in 0..32 {
            let cur = leader_step.load(Ordering::SeqCst);
            if !staged && cur == 3 {
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch + 64, &1u64.to_le_bytes())
                    .unwrap();
                let ev = EpollEvent::new(crate::epoll::EPOLLIN, 0x1234_5678_9ABC_DEF0);
                vm.copy_to_user(1, scratch + 128, &ev.to_le_bytes())
                    .unwrap();
                staged = true;
            }
            if !captured && cur == 7 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 256, &mut ev_raw)
                    .unwrap();
                captured = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert!(
            captured,
            "epoll_event must be copied to events_va on resume"
        );
        assert_eq!(kernel.init_exit_code(), Some(0));
        let got_ev = EpollEvent::from_le_bytes(ev_raw);
        assert_eq!(got_ev.data, 0x1234_5678_9ABC_DEF0);
        assert!((got_ev.events & crate::epoll::EPOLLIN) != 0);
    }

    #[test]
    fn cow_page_writes_via_clock_gettime_uname_and_pipe_read_succeed_after_fork() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"c", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                }
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        3 * PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                    2 => {
                        let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_WRITE, w, scratch + 64, 5, 0, 0, regs)
                    }
                    // Fork marks all 3 pages of `scratch` CoW.
                    3 => {
                        assert_eq!(regs.rax, 5);
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    // Write into CoW page 0 via clock_gettime, page 1 via uname, page 2 via pipe read.
                    4 => syscall_exit(
                        SYS_CLOCK_GETTIME,
                        CLOCK_MONOTONIC as u64,
                        scratch + 128,
                        0,
                        0,
                        0,
                        regs,
                    ),
                    5 => {
                        assert_eq!(
                            regs.rax, 0,
                            "clock_gettime must fault CoW page without EFAULT"
                        );
                        syscall_exit(SYS_UNAME, scratch + PAGE_SIZE, 0, 0, 0, 0, regs)
                    }
                    6 => {
                        assert_eq!(regs.rax, 0, "uname must fault CoW page without EFAULT");
                        let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, r, scratch + 2 * PAGE_SIZE, 5, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(
                            regs.rax, 5,
                            "pipe read into CoW page must return all 5 bytes without losing data"
                        );
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(66),
        )
        .unwrap();
        let mut staged = false;
        let mut got_pipe = [0u8; 5];
        for _ in 0..32 {
            let cur = step.load(Ordering::SeqCst);
            if !staged && cur == 2 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, b"CoW!!")
                    .unwrap();
                staged = true;
            }
            if cur == 7 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 2 * PAGE_SIZE, &mut got_pipe)
                    .unwrap();
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(&got_pipe, b"CoW!!");
    }

    #[test]
    fn blocking_pipe_read_wakes_on_write_and_kill_wakes_blocked_task() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"b", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_done = Arc::new(AtomicUsize::new(0));
        let worker_done_cb = Arc::clone(&worker_done);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.r13 == 0xB10C
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    if worker_done_cb.swap(1, Ordering::SeqCst) == 0 {
                        worker_started_cb.store(2, Ordering::SeqCst);
                        let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_WRITE, w, scratch + 64, 4, 0, 0, regs)
                    } else {
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                    }
                } else {
                    if regs.r13 == 0xB10C {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                        2 => {
                            regs.r13 = 0xB10C;
                            syscall_exit(SYS_CLONE, clone_flags, scratch + PAGE_SIZE, 0, 0, 0, regs)
                        }
                        3 => {
                            // Blocks on empty pipe until worker writes "wake"; resumes returning 4.
                            let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_READ, r, scratch + 128, 4, 0, 0, regs)
                        }
                        4 => {
                            assert_eq!(regs.rax, 4, "blocking pipe read must return 4 after wake");
                            syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(77),
        )
        .unwrap();
        let mut staged = false;
        let mut got = [0u8; 4];
        for _ in 0..32 {
            let cur = leader_step.load(Ordering::SeqCst);
            if !staged && cur == 2 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, b"wake")
                    .unwrap();
                staged = true;
            }
            if cur == 5 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut got)
                    .unwrap();
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(&got, b"wake");
    }

    #[test]
    fn erofs_matrix_and_dev_null_allowed_on_read_only_root() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"r", 0);
        let (disk, _layout) =
            build_root_snapfs_image(&[("/bin/init", &init_elf), ("/ro.txt", b"readonly")]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, true, false);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let ro_fd = Arc::new(AtomicUsize::new(0));
        let ro_fd_cb = Arc::clone(&ro_fd);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    // /dev/null opened O_WRONLY MUST succeed even on a read-only root.
                    1 => syscall_exit(
                        SYS_OPENAT,
                        AT_FDCWD as u64,
                        scratch,
                        1, /* O_WRONLY */
                        0,
                        0,
                        regs,
                    ),
                    2 => {
                        assert!(regs.rax >= 3, "/dev/null O_WRONLY must succeed on ro root");
                        syscall_exit(SYS_WRITE, regs.rax, scratch + 64, 4, 0, 0, regs)
                    }
                    3 => {
                        assert_eq!(regs.rax, 4);
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            scratch + 64,
                            O_RDONLY as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    4 => {
                        ro_fd_cb.store(regs.rax as usize, Ordering::SeqCst);
                        syscall_exit(SYS_PWRITE64, regs.rax, scratch + 64, 4, 0, 0, regs)
                    }
                    5 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(
                            SYS_FTRUNCATE,
                            ro_fd_cb.load(Ordering::SeqCst) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    6 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(
                            SYS_RENAMEAT2,
                            AT_FDCWD as u64,
                            scratch + 64,
                            AT_FDCWD as u64,
                            scratch + 128,
                            0,
                            regs,
                        )
                    }
                    7 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(SYS_UNLINK, scratch + 64, 0, 0, 0, 0, regs)
                    }
                    8 => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            scratch + 64,
                            O_TRUNC as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        assert_eq!(regs.rax, Errno::EROFS.to_linux_ret());
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, true),
            DeterministicEntropySource::from_u64(88),
        )
        .unwrap();
        let mut staged = false;
        for _ in 0..24 {
            if !staged && step.load(Ordering::SeqCst) == 1 {
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch, b"/dev/null\0").unwrap();
                vm.copy_to_user(1, scratch + 64, b"/ro.txt\0").unwrap();
                vm.copy_to_user(1, scratch + 128, b"/ro2.txt\0").unwrap();
                staged = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
    }

    #[test]
    fn arg_validation_cmdline_dot_and_unknown_syscall() {
        let mut bi = BootInfo::zeroed();
        let dot_cmd = b"/bin/./init";
        bi.init_cmdline_len = dot_cmd.len() as u32;
        bi.init_cmdline[..dot_cmd.len()].copy_from_slice(dot_cmd);
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::InvalidExecPath));

        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"a", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    // Unknown syscall returns ENOSYS.
                    1 => syscall_exit(999, 0, 0, 0, 0, 0, regs),
                    // epoll_wait with maxevents == 0 returns EINVAL.
                    2 => {
                        assert_eq!(regs.rax, Errno::ENOSYS.to_linux_ret());
                        syscall_exit(SYS_EPOLL_WAIT, 99, scratch, 0, 0, 0, regs)
                    }
                    // eventfd read with len < 8 returns EINVAL.
                    3 => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        syscall_exit(SYS_EVENTFD2, 0, 0, 0, 0, 0, regs)
                    }
                    4 => syscall_exit(SYS_READ, regs.rax, scratch, 4, 0, 0, regs),
                    // writev with iovcnt > UIO_MAXIOV returns EINVAL.
                    5 => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        syscall_exit(
                            SYS_WRITEV,
                            STDOUT_FD as u64,
                            scratch,
                            (UIO_MAXIOV + 1) as u64,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(91),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
    }

    #[test]
    fn nanosleep_nonzero_blocks_and_wakes_at_deadline() {
        assert_eq!(AgentKernelConfig::default().max_steps, None);

        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"n", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    // 1 ms non-zero nanosleep MUST block and wake cleanly at deadline returning 0.
                    1 => syscall_exit(SYS_NANOSLEEP, scratch, 0, 0, 0, 0, regs),
                    2 => {
                        assert_eq!(regs.rax, 0, "nanosleep(>0) must return 0 after waking");
                        syscall_exit(SYS_EXIT_GROUP, 17, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(101),
        )
        .unwrap();
        let mut staged = false;
        let mut saw_blocked = false;
        for _ in 0..16 {
            if !staged && step.load(Ordering::SeqCst) == 1 {
                let ts = TimeSpec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000, // 1 ms
                };
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch, &ts.to_le_bytes())
                    .unwrap();
                staged = true;
            }
            if step.load(Ordering::SeqCst) == 2 && !saw_blocked {
                let tid = init_pid();
                assert_eq!(
                    kernel.sched.task(tid).map(|t| t.state),
                    Some(TaskState::Blocked),
                    "nanosleep(>0) must remain Blocked in scheduler until deadline"
                );
                assert_eq!(
                    kernel.procs.process(tid).map(|r| r.task.state),
                    Some(TaskState::Blocked),
                    "nanosleep(>0) must remain Blocked in ProcessTable until deadline"
                );
                saw_blocked = true;
                // Advance monotonic clock past the 1 ms deadline.
                kernel.frame_mut().inner.advance_ns(2_000_000);
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            match kernel.run() {
                Err(AgentKernelError::StepLimitExceeded { steps: 1 }) => {}
                Ok(code) => {
                    assert_eq!(code, 17);
                    break;
                }
                other => panic!("unexpected run result: {other:?}"),
            }
        }
        assert!(saw_blocked, "task must actually block during nanosleep(>0)");
        assert_eq!(kernel.init_exit_code(), Some(17));
    }

    #[test]
    fn clone_cleartid_futex_wait_wakes_joiner_on_worker_exit() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"j", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let child_tid_val = Arc::new(AtomicUsize::new(0));
        let child_tid_val_cb = Arc::clone(&child_tid_val);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_CHILD_SETTID
            | crate::process::CLONE_CHILD_CLEARTID;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.r13 == 0xF073
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    worker_started_cb.store(2, Ordering::SeqCst);
                    syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                } else {
                    if regs.r13 == 0xF073 {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => {
                            regs.r13 = 0xF073;
                            // `child_tid` ptr = `scratch` (args[3] for x86-64 SYS_CLONE).
                            syscall_exit(
                                SYS_CLONE,
                                clone_flags,
                                scratch + PAGE_SIZE,
                                0,
                                scratch,
                                0,
                                regs,
                            )
                        }
                        2 => {
                            let ctid = regs.rax as usize;
                            assert!(ctid >= 2);
                            child_tid_val_cb.store(ctid, Ordering::SeqCst);
                            // FUTEX_WAIT_PRIVATE on `scratch` expecting `ctid`: blocks until worker exits and clears word to 0.
                            syscall_exit(
                                SYS_FUTEX,
                                scratch,
                                0x80, /* FUTEX_WAIT | FUTEX_PRIVATE_FLAG */
                                ctid as u64,
                                0,
                                0,
                                regs,
                            )
                        }
                        3 => {
                            assert_eq!(regs.rax, 0, "FUTEX_WAIT joiner must wake with 0");
                            syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(102),
        )
        .unwrap();
        let mut saw_futex_blocked = false;
        let mut final_ctid_word = u32::MAX;
        for _ in 0..32 {
            if !saw_futex_blocked
                && leader_step.load(Ordering::SeqCst) == 3
                && worker_started.load(Ordering::SeqCst) == 0
            {
                assert_eq!(
                    kernel.sched.task(init_pid()).map(|t| t.state),
                    Some(TaskState::Blocked),
                    "FUTEX_WAIT must stay Blocked in scheduler until worker exits"
                );
                saw_futex_blocked = true;
            }
            if leader_step.load(Ordering::SeqCst) == 4 && final_ctid_word == u32::MAX {
                let mut raw = [0u8; 4];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut raw)
                    .unwrap();
                final_ctid_word = u32::from_le_bytes(raw);
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert!(
            saw_futex_blocked,
            "leader must actually block in FUTEX_WAIT"
        );
        assert_eq!(
            final_ctid_word, 0,
            "worker exit must clear clear_child_tid word"
        );
        assert_eq!(kernel.init_exit_code(), Some(0));
    }

    #[test]
    fn signals_wake_blocked_wait4_and_report_exact_wstatus() {
        // Test SIGKILL (0x9), SIGTERM (0xf), and SIGUSR1 (0xa) child termination wstatus values.
        for (sig, expected_ws) in [(9u64, 0x09i32), (15u64, 0x0fi32), (10u64, 0x0ai32)] {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"k", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let parent_step = Arc::new(AtomicUsize::new(0));
            let parent_step_cb = Arc::clone(&parent_step);
            let child_pid = Arc::new(AtomicUsize::new(0));
            let child_pid_cb = Arc::clone(&child_pid);
            let child_step = Arc::new(AtomicUsize::new(0));
            let child_step_cb = Arc::clone(&child_step);

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |asid, regs| {
                    if asid != 1 {
                        // Child sleeps for 10 seconds until killed by parent's SYS_KILL.
                        let _ = child_step_cb.fetch_add(1, Ordering::SeqCst);
                        return syscall_exit(SYS_NANOSLEEP, scratch + 64, 0, 0, 0, 0, regs);
                    }
                    match parent_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                        2 => {
                            let cpid = regs.rax as usize;
                            child_pid_cb.store(cpid, Ordering::SeqCst);
                            syscall_exit(SYS_KILL, cpid as u64, sig, 0, 0, 0, regs)
                        }
                        3 => {
                            assert_eq!(regs.rax, 0);
                            syscall_exit(SYS_WAIT4, u64::MAX, scratch, 0, 0, 0, regs)
                        }
                        4 => {
                            assert_eq!(regs.rax as usize, child_pid_cb.load(Ordering::SeqCst));
                            syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(103 + sig),
            )
            .unwrap();
            let mut staged = false;
            let mut ws_got = None;
            for _ in 0..32 {
                if !staged && parent_step.load(Ordering::SeqCst) == 1 {
                    let ts = TimeSpec {
                        tv_sec: 10,
                        tv_nsec: 0,
                    };
                    kernel
                        .frame_mut()
                        .user_space_mut()
                        .copy_to_user(1, scratch + 64, &ts.to_le_bytes())
                        .unwrap();
                    staged = true;
                }
                if parent_step.load(Ordering::SeqCst) == 5 && ws_got.is_none() {
                    let mut raw = [0u8; 4];
                    kernel
                        .frame()
                        .user_space()
                        .copy_from_user(1, scratch, &mut raw)
                        .unwrap();
                    ws_got = Some(i32::from_le_bytes(raw));
                }
                if kernel.init_exit_code().is_some() {
                    break;
                }
                kernel.max_steps = Some(1);
                let _ = kernel.run();
            }
            assert_eq!(kernel.init_exit_code(), Some(0));
            assert_eq!(
                ws_got,
                Some(expected_ws),
                "unexpected wait4 wstatus for signal {sig}"
            );
        }
    }

    #[test]
    fn blocking_eventfd_read_and_pipe_write_wake_properly() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"v", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let efd = Arc::new(AtomicUsize::new(0));
        let efd_cb = Arc::clone(&efd);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.r13 == 0xEFD0
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                        let e = efd_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_WRITE, e, scratch + 64, 8, 0, 0, regs)
                    } else {
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                    }
                } else {
                    if regs.r13 == 0xEFD0 {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_EVENTFD2, 0, 0, 0, 0, 0, regs),
                        2 => {
                            efd_cb.store(regs.rax as usize, Ordering::SeqCst);
                            regs.r13 = 0xEFD0;
                            syscall_exit(SYS_CLONE, clone_flags, scratch + PAGE_SIZE, 0, 0, 0, regs)
                        }
                        3 => {
                            // Blocks on counter==0 until worker writes 42; resumes returning 8.
                            let e = efd_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_READ, e, scratch + 128, 8, 0, 0, regs)
                        }
                        4 => {
                            assert_eq!(
                                regs.rax, 8,
                                "blocking eventfd read must return 8 after wake"
                            );
                            syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(104),
        )
        .unwrap();
        let mut staged = false;
        let mut got_val = 0u64;
        for _ in 0..32 {
            if !staged && leader_step.load(Ordering::SeqCst) == 2 {
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, &42u64.to_le_bytes())
                    .unwrap();
                staged = true;
            }
            if leader_step.load(Ordering::SeqCst) == 5 && got_val == 0 {
                let mut raw = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut raw)
                    .unwrap();
                got_val = u64::from_le_bytes(raw);
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(got_val, 42);
    }

    #[test]
    fn config_defaults_pipe2_efault_rollback_mmap_flags_and_cmdline_max_len() {
        // Cmdline length > INIT_CMDLINE_MAX rejected with TooLong.
        let mut bi = BootInfo::zeroed();
        bi.init_cmdline_len = (INIT_CMDLINE_MAX + 1) as u32;
        bi.init_cmdline.fill(b'a');
        bi.init_cmdline[0] = b'/';
        assert_eq!(parse_init_cmdline(&bi), Err(CmdlineError::TooLong));

        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"f", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                match step_cb.fetch_add(1, Ordering::SeqCst) {
                    // MAP_SHARED | MAP_ANONYMOUS (0x21) succeeds; MAP_SHARED | MAP_PRIVATE (0x23) fails with EINVAL.
                    0 => syscall_exit(SYS_MMAP, scratch, PAGE_SIZE, 3, 0x23, 0, regs),
                    // pipe2 into unmapped user address returns EFAULT and leaks zero FDs.
                    1 => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        syscall_exit(SYS_PIPE2, 0x9000_0000, 0, 0, 0, 0, regs)
                    }
                    // Verify next pipe2 gets fd 3 & 4 (no leak from failed pipe2).
                    2 => {
                        assert_eq!(regs.rax, Errno::EFAULT.to_linux_ret());
                        syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        )
                    }
                    3 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                    _ => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(105),
        )
        .unwrap();
        let mut pair_got = [0u8; 8];
        for _ in 0..16 {
            if step.load(Ordering::SeqCst) == 4 {
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair_got)
                    .unwrap();
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(i32::from_le_bytes(pair_got[0..4].try_into().unwrap()), 3);
        assert_eq!(i32::from_le_bytes(pair_got[4..8].try_into().unwrap()), 4);
    }

    #[test]
    fn futex_wait_timeout_and_explicit_wake_return_exact_values() {
        // Part A: timed FUTEX_WAIT_PRIVATE expiry observes -ETIMEDOUT (-110).
        {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"t", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let step = Arc::new(AtomicUsize::new(0));
            let step_cb = Arc::clone(&step);

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |_, regs| {
                    match step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        // FUTEX_WAIT_PRIVATE on zero word with 1 ms timeout.
                        1 => syscall_exit(
                            SYS_FUTEX,
                            scratch,
                            0x80, /* FUTEX_WAIT | FUTEX_PRIVATE_FLAG */
                            0,
                            scratch + 64,
                            0,
                            regs,
                        ),
                        2 => {
                            assert_eq!(
                                regs.rax,
                                Errno::ETIMEDOUT.to_linux_ret(),
                                "expired FUTEX_WAIT_PRIVATE must observe -ETIMEDOUT (-110)"
                            );
                            syscall_exit(SYS_EXIT_GROUP, 11, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(110),
            )
            .unwrap();
            let mut staged = false;
            let mut advanced = false;
            for _ in 0..16 {
                if !staged && step.load(Ordering::SeqCst) == 1 {
                    let ts = TimeSpec {
                        tv_sec: 0,
                        tv_nsec: 1_000_000, // 1 ms
                    };
                    kernel
                        .frame_mut()
                        .user_space_mut()
                        .copy_to_user(1, scratch + 64, &ts.to_le_bytes())
                        .unwrap();
                    staged = true;
                }
                if !advanced && step.load(Ordering::SeqCst) == 2 {
                    assert_eq!(
                        kernel.sched.task(init_pid()).map(|t| t.state),
                        Some(TaskState::Blocked)
                    );
                    kernel.frame_mut().inner.advance_ns(2_000_000);
                    advanced = true;
                }
                if kernel.init_exit_code().is_some() {
                    break;
                }
                kernel.max_steps = Some(1);
                match kernel.run() {
                    Err(AgentKernelError::StepLimitExceeded { steps: 1 }) => {}
                    Ok(code) => {
                        assert_eq!(code, 11);
                        break;
                    }
                    other => panic!("unexpected run result: {other:?}"),
                }
            }
            assert!(advanced);
            assert_eq!(kernel.init_exit_code(), Some(11));
        }

        // Part B: explicit FUTEX_WAKE_PRIVATE wakes waiter with rax == 0.
        {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"w", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let leader_step = Arc::new(AtomicUsize::new(0));
            let leader_step_cb = Arc::clone(&leader_step);
            let worker_started = Arc::new(AtomicUsize::new(0));
            let worker_started_cb = Arc::clone(&worker_started);
            let clone_flags = crate::process::CLONE_VM
                | crate::process::CLONE_FS
                | crate::process::CLONE_FILES
                | crate::process::CLONE_SIGHAND
                | crate::process::CLONE_THREAD;

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |_, regs| {
                    if regs.r13 == 0xF075
                        && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                    {
                        if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                            syscall_exit(
                                SYS_FUTEX, scratch,
                                0x81, /* FUTEX_WAKE | FUTEX_PRIVATE_FLAG */
                                1, 0, 0, regs,
                            )
                        } else {
                            assert_eq!(regs.rax, 1, "FUTEX_WAKE must report 1 woken waiter");
                            syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                        }
                    } else {
                        if regs.r13 == 0xF075 {
                            regs.r13 = 0;
                        }
                        match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                            0 => syscall_exit(
                                SYS_MMAP,
                                scratch,
                                PAGE_SIZE,
                                3,
                                MAP_PRIVATE_ANON_FIXED,
                                0,
                                regs,
                            ),
                            1 => {
                                regs.r13 = 0xF075;
                                syscall_exit(
                                    SYS_CLONE,
                                    clone_flags,
                                    scratch + PAGE_SIZE,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            2 => syscall_exit(
                                SYS_FUTEX, scratch,
                                0x80, /* FUTEX_WAIT | FUTEX_PRIVATE_FLAG */
                                0, 0, 0, regs,
                            ),
                            3 => {
                                assert_eq!(
                                    regs.rax, 0,
                                    "explicit FUTEX_WAKE must observe rax == 0"
                                );
                                syscall_exit(SYS_EXIT_GROUP, 22, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                        }
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(111),
            )
            .unwrap();
            assert_eq!(kernel.run().unwrap(), 22);
        }
    }

    #[test]
    fn clone_thread_worker_wait4_wakes_without_disturbing_leader_pipe_read() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"u", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_step = Arc::new(AtomicUsize::new(0));
        let worker_step_cb = Arc::clone(&worker_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let child_pid = Arc::new(AtomicUsize::new(0));
        let child_pid_cb = Arc::clone(&child_pid);
        let worker_reaped = Arc::new(AtomicUsize::new(0));
        let worker_reaped_cb = Arc::clone(&worker_reaped);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                // Forked grandchild (separate ASID) exits immediately with status 19.
                if asid != 1 {
                    return syscall_exit(SYS_EXIT_GROUP, 19, 0, 0, 0, 0, regs);
                }
                if regs.r13 == 0xB077
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    worker_started_cb.store(2, Ordering::SeqCst);
                    match worker_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                        1 => {
                            let cpid = regs.rax as usize;
                            child_pid_cb.store(cpid, Ordering::SeqCst);
                            syscall_exit(SYS_WAIT4, cpid as u64, scratch + 128, 0, 0, 0, regs)
                        }
                        2 => {
                            assert_eq!(
                                regs.rax as usize,
                                child_pid_cb.load(Ordering::SeqCst),
                                "worker must wake and receive exact child PID"
                            );
                            worker_reaped_cb.store(1, Ordering::SeqCst);
                            // Now write "go" to pipe so leader finishes cleanly.
                            let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_WRITE, w, scratch + 64, 2, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs),
                    }
                } else {
                    if regs.r13 == 0xB077 {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                        2 => {
                            regs.r13 = 0xB077;
                            syscall_exit(SYS_CLONE, clone_flags, scratch + PAGE_SIZE, 0, 0, 0, regs)
                        }
                        3 => {
                            // Blocks on empty pipe; must remain undisturbed when grandchild exits.
                            let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_READ, r, scratch + 256, 2, 0, 0, regs)
                        }
                        4 => {
                            assert_eq!(regs.rax, 2);
                            assert_eq!(worker_reaped_cb.load(Ordering::SeqCst), 1);
                            syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(112),
        )
        .unwrap();
        let mut staged = false;
        let mut wstatus_got = None;
        for _ in 0..48 {
            if !staged && leader_step.load(Ordering::SeqCst) == 2 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, b"go")
                    .unwrap();
                staged = true;
            }
            if wstatus_got.is_none() && worker_reaped.load(Ordering::SeqCst) == 1 {
                let mut raw = [0u8; 4];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut raw)
                    .unwrap();
                wstatus_got = Some(i32::from_le_bytes(raw));
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        let ws = wstatus_got.expect("worker must reap grandchild");
        assert!(wifexited(ws));
        assert_eq!(wexitstatus(ws), 19);
    }

    #[test]
    fn n1_unmasked_sigusr1_interrupts_blocked_pipe_eventfd_and_wait4_with_eintr() {
        // Test all 3 blocked PendingSyscall paths: pipe read, eventfd read, and wait4.
        // Each installs a SIGUSR1 handler, blocks, receives SIGUSR1 from a sibling thread,
        // runs the handler, executes rt_sigreturn, observes rax == -EINTR, and exits 0.
        #[derive(Clone, Copy)]
        enum Kind {
            PipeRead,
            EventFdRead,
            Wait4,
        }
        for kind in [Kind::PipeRead, Kind::EventFdRead, Kind::Wait4] {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"i", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let handler_va = 0x0040_5000u64;
            let restorer_va = 0x0040_6000u64;
            let leader_step = Arc::new(AtomicUsize::new(0));
            let leader_step_cb = Arc::clone(&leader_step);
            let worker_started = Arc::new(AtomicUsize::new(0));
            let worker_started_cb = Arc::clone(&worker_started);
            let fd_slot = Arc::new(AtomicUsize::new(0));
            let fd_slot_cb = Arc::clone(&fd_slot);
            let handler_ran = Arc::new(AtomicUsize::new(0));
            let handler_ran_cb = Arc::clone(&handler_ran);
            let clone_flags = crate::process::CLONE_VM
                | crate::process::CLONE_FS
                | crate::process::CLONE_FILES
                | crate::process::CLONE_SIGHAND
                | crate::process::CLONE_THREAD;

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |asid, regs| {
                    // Grandchild (for Wait4 case) sleeps forever so Wait4 stays blocked.
                    if asid != 1 {
                        return syscall_exit(SYS_NANOSLEEP, scratch + 256, 0, 0, 0, 0, regs);
                    }
                    // Signal handler invocation: simulate `ret` popping `pretcode` before `rt_sigreturn`.
                    if regs.rip == handler_va {
                        handler_ran_cb.store(1, Ordering::SeqCst);
                        regs.rsp = regs.rsp.wrapping_add(8);
                        return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                    }
                    if regs.r13 == 0x5160
                        && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                    {
                        if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                            // Send SIGUSR1 (10) directly to leader TID 1 via tgkill(1, 1, 10).
                            syscall_exit(SYS_TGKILL, 1, 1, 10, 0, 0, regs)
                        } else {
                            syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                        }
                    } else {
                        if regs.r13 == 0x5160 {
                            regs.r13 = 0;
                        }
                        match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                            0 => syscall_exit(
                                SYS_MMAP,
                                scratch,
                                2 * PAGE_SIZE,
                                3,
                                MAP_PRIVATE_ANON_FIXED,
                                0,
                                regs,
                            ),
                            1 => {
                                // Install SIGUSR1 handler with SA_RESTORER (0x0400_0000).
                                syscall_exit(SYS_RT_SIGACTION, 10, scratch, 0, 8, 0, regs)
                            }
                            2 => {
                                assert_eq!(regs.rax, 0);
                                match kind {
                                    Kind::PipeRead => {
                                        syscall_exit(SYS_PIPE2, scratch + 64, 0, 0, 0, 0, regs)
                                    }
                                    Kind::EventFdRead => {
                                        syscall_exit(SYS_EVENTFD2, 0, 0, 0, 0, 0, regs)
                                    }
                                    Kind::Wait4 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                                }
                            }
                            3 => {
                                if matches!(kind, Kind::EventFdRead) {
                                    fd_slot_cb.store(regs.rax as usize, Ordering::SeqCst);
                                }
                                regs.r13 = 0x5160;
                                syscall_exit(
                                    SYS_CLONE,
                                    clone_flags,
                                    scratch + 2 * PAGE_SIZE,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            4 => match kind {
                                Kind::PipeRead | Kind::EventFdRead => {
                                    let fd = fd_slot_cb.load(Ordering::SeqCst) as u64;
                                    syscall_exit(SYS_READ, fd, scratch + 128, 8, 0, 0, regs)
                                }
                                Kind::Wait4 => {
                                    syscall_exit(SYS_WAIT4, u64::MAX, scratch + 128, 0, 0, 0, regs)
                                }
                            },
                            5 => {
                                assert_eq!(
                                    regs.rax,
                                    Errno::EINTR.to_linux_ret(),
                                    "interrupted blocked syscall must observe -EINTR after rt_sigreturn"
                                );
                                syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                        }
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(120),
            )
            .unwrap();
            let mut staged = false;
            let mut pipe_captured = false;
            for _ in 0..48 {
                if !staged && leader_step.load(Ordering::SeqCst) == 1 {
                    // struct sigaction { sa_handler: u64, sa_flags: u64, sa_restorer: u64, sa_mask: u64 }
                    let mut sa = [0u8; 32];
                    sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                    sa[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes()); // SA_RESTORER
                    sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                    let ts = TimeSpec {
                        tv_sec: 100,
                        tv_nsec: 0,
                    };
                    let vm = kernel.frame_mut().user_space_mut();
                    vm.copy_to_user(1, scratch, &sa).unwrap();
                    vm.copy_to_user(1, scratch + 256, &ts.to_le_bytes())
                        .unwrap();
                    staged = true;
                }
                if matches!(kind, Kind::PipeRead)
                    && !pipe_captured
                    && leader_step.load(Ordering::SeqCst) == 3
                {
                    let mut pair = [0u8; 8];
                    kernel
                        .frame()
                        .user_space()
                        .copy_from_user(1, scratch + 64, &mut pair)
                        .unwrap();
                    fd_slot.store(
                        i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                        Ordering::SeqCst,
                    );
                    pipe_captured = true;
                }
                if kernel.init_exit_code().is_some() {
                    break;
                }
                kernel.max_steps = Some(1);
                let _ = kernel.run();
            }
            assert_eq!(
                handler_ran.load(Ordering::SeqCst),
                1,
                "SIGUSR1 handler must execute"
            );
            assert_eq!(kernel.init_exit_code(), Some(0));
        }
    }

    #[test]
    fn n3_masked_signal_does_not_wake_nanosleep_and_unmasked_returns_eintr() {
        // Part A: masked SIGUSR1 MUST NOT cut nanosleep short; task sleeps until clock advances and returns 0.
        {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"m", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let leader_step = Arc::new(AtomicUsize::new(0));
            let leader_step_cb = Arc::clone(&leader_step);
            let worker_started = Arc::new(AtomicUsize::new(0));
            let worker_started_cb = Arc::clone(&worker_started);
            let signal_sent = Arc::new(AtomicUsize::new(0));
            let signal_sent_cb = Arc::clone(&signal_sent);
            let clone_flags = crate::process::CLONE_VM
                | crate::process::CLONE_FS
                | crate::process::CLONE_FILES
                | crate::process::CLONE_SIGHAND
                | crate::process::CLONE_THREAD;

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |_, regs| {
                    if regs.r13 == 0xAA11
                        && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                    {
                        if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                            signal_sent_cb.store(1, Ordering::SeqCst);
                            syscall_exit(SYS_TGKILL, 1, 1, 10, 0, 0, regs)
                        } else {
                            syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                        }
                    } else {
                        if regs.r13 == 0xAA11 {
                            regs.r13 = 0;
                        }
                        match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                            0 => syscall_exit(
                                SYS_MMAP,
                                scratch,
                                2 * PAGE_SIZE,
                                3,
                                MAP_PRIVATE_ANON_FIXED,
                                0,
                                regs,
                            ),
                            // Block SIGUSR1 (bit 9) via rt_sigprocmask(SIG_BLOCK = 0).
                            1 => syscall_exit(SYS_RT_SIGPROCMASK, 0, scratch + 64, 0, 8, 0, regs),
                            2 => {
                                assert_eq!(regs.rax, 0);
                                regs.r13 = 0xAA11;
                                syscall_exit(
                                    SYS_CLONE,
                                    clone_flags,
                                    scratch + 2 * PAGE_SIZE,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            3 => syscall_exit(SYS_NANOSLEEP, scratch, 0, 0, 0, 0, regs),
                            4 => {
                                assert_eq!(
                                    regs.rax, 0,
                                    "nanosleep must return 0 after real deadline"
                                );
                                syscall_exit(SYS_EXIT_GROUP, 31, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                        }
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(130),
            )
            .unwrap();
            let mut staged = false;
            let mut verified_still_sleeping = false;
            for _ in 0..32 {
                if !staged && leader_step.load(Ordering::SeqCst) == 1 {
                    let ts = TimeSpec {
                        tv_sec: 1,
                        tv_nsec: 0,
                    };
                    let mask = 1u64 << (10 - 1); // SIGUSR1
                    let vm = kernel.frame_mut().user_space_mut();
                    vm.copy_to_user(1, scratch, &ts.to_le_bytes()).unwrap();
                    vm.copy_to_user(1, scratch + 64, &mask.to_le_bytes())
                        .unwrap();
                    staged = true;
                }
                if !verified_still_sleeping
                    && leader_step.load(Ordering::SeqCst) == 4
                    && signal_sent.load(Ordering::SeqCst) == 1
                {
                    // Even AFTER masked SIGUSR1 was sent, leader MUST still be Blocked!
                    assert_eq!(
                        kernel.sched.task(init_pid()).map(|t| t.state),
                        Some(TaskState::Blocked),
                        "masked SIGUSR1 must NOT wake nanosleep early"
                    );
                    verified_still_sleeping = true;
                    kernel.frame_mut().inner.advance_ns(2_000_000_000);
                }
                if kernel.init_exit_code().is_some() {
                    break;
                }
                kernel.max_steps = Some(1);
                let _ = kernel.run();
            }
            assert!(verified_still_sleeping);
            assert_eq!(kernel.init_exit_code(), Some(31));
        }

        // Part B: unmasked handled SIGUSR1 wakes nanosleep with rax == -EINTR (-4).
        {
            let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"u", 0);
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
            let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let scratch = TEST_SCRATCH_VA;
            let handler_va = 0x0040_5000u64;
            let restorer_va = 0x0040_6000u64;
            let leader_step = Arc::new(AtomicUsize::new(0));
            let leader_step_cb = Arc::clone(&leader_step);
            let worker_started = Arc::new(AtomicUsize::new(0));
            let worker_started_cb = Arc::clone(&worker_started);
            let clone_flags = crate::process::CLONE_VM
                | crate::process::CLONE_FS
                | crate::process::CLONE_FILES
                | crate::process::CLONE_SIGHAND
                | crate::process::CLONE_THREAD;

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |_, regs| {
                    if regs.rip == handler_va {
                        regs.rsp = regs.rsp.wrapping_add(8);
                        return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                    }
                    if regs.r13 == 0xAA22
                        && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                    {
                        if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                            syscall_exit(SYS_TGKILL, 1, 1, 10, 0, 0, regs)
                        } else {
                            syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                        }
                    } else {
                        if regs.r13 == 0xAA22 {
                            regs.r13 = 0;
                        }
                        match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                            0 => syscall_exit(
                                SYS_MMAP,
                                scratch,
                                2 * PAGE_SIZE,
                                3,
                                MAP_PRIVATE_ANON_FIXED,
                                0,
                                regs,
                            ),
                            1 => syscall_exit(SYS_RT_SIGACTION, 10, scratch + 64, 0, 8, 0, regs),
                            2 => {
                                assert_eq!(regs.rax, 0);
                                regs.r13 = 0xAA22;
                                syscall_exit(
                                    SYS_CLONE,
                                    clone_flags,
                                    scratch + 2 * PAGE_SIZE,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            3 => syscall_exit(SYS_NANOSLEEP, scratch, 0, 0, 0, 0, regs),
                            4 => {
                                assert_eq!(
                                    regs.rax,
                                    Errno::EINTR.to_linux_ret(),
                                    "unmasked handled SIGUSR1 must interrupt nanosleep with -EINTR"
                                );
                                syscall_exit(SYS_EXIT_GROUP, 41, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                        }
                    }
                })));

            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                test_config(TEST_LOG_BLOCKS, false),
                DeterministicEntropySource::from_u64(131),
            )
            .unwrap();
            let mut staged = false;
            for _ in 0..32 {
                if !staged && leader_step.load(Ordering::SeqCst) == 1 {
                    let ts = TimeSpec {
                        tv_sec: 100,
                        tv_nsec: 0,
                    };
                    let mut sa = [0u8; 32];
                    sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                    sa[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
                    sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                    let vm = kernel.frame_mut().user_space_mut();
                    vm.copy_to_user(1, scratch, &ts.to_le_bytes()).unwrap();
                    vm.copy_to_user(1, scratch + 64, &sa).unwrap();
                    staged = true;
                }
                if kernel.init_exit_code().is_some() {
                    break;
                }
                kernel.max_steps = Some(1);
                let _ = kernel.run();
            }
            assert_eq!(kernel.init_exit_code(), Some(41));
        }
    }

    #[test]
    fn blocking_pipe_write_wakes_when_reader_drains() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"p", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.r13 == 0x919E
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                        let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                        syscall_exit(SYS_READ, r, scratch + 256, 64, 0, 0, regs)
                    } else {
                        assert_eq!(regs.rax, 64);
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                    }
                } else {
                    if regs.r13 == 0x919E {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            17 * PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_PIPE2, scratch, 0, 0, 0, 0, regs),
                        // Fill pipe completely (65536 bytes).
                        2 => {
                            let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_WRITE, w, scratch + 64, 65_536, 0, 0, regs)
                        }
                        3 => {
                            assert_eq!(regs.rax, 65_536);
                            regs.r13 = 0x919E;
                            syscall_exit(
                                SYS_CLONE,
                                clone_flags,
                                scratch + 17 * PAGE_SIZE,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        // Pipe is full: this 16-byte write MUST block until worker drains 64 bytes.
                        4 => {
                            let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_WRITE, w, scratch + 64, 16, 0, 0, regs)
                        }
                        5 => {
                            assert_eq!(
                                regs.rax, 16,
                                "blocked pipe write must wake and write 16 bytes"
                            );
                            syscall_exit(SYS_EXIT_GROUP, 51, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(140),
        )
        .unwrap();
        let mut staged = false;
        for _ in 0..32 {
            if !staged && leader_step.load(Ordering::SeqCst) == 2 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                staged = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(51));
    }

    #[test]
    fn eintr_cancels_pipe_waiter_so_unrelated_sleep_is_undisturbed() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"c", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_step = Arc::new(AtomicUsize::new(0));
        let worker_step_cb = Arc::clone(&worker_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let pipe_r = Arc::new(AtomicUsize::new(0));
        let pipe_r_cb = Arc::clone(&pipe_r);
        let pipe_w = Arc::new(AtomicUsize::new(0));
        let pipe_w_cb = Arc::clone(&pipe_w);
        let leader_sleeping = Arc::new(AtomicUsize::new(0));
        let leader_sleeping_cb = Arc::clone(&leader_sleeping);
        let old_pipe_fed = Arc::new(AtomicUsize::new(0));
        let old_pipe_fed_cb = Arc::clone(&old_pipe_fed);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.rip == handler_va {
                    regs.rsp = regs.rsp.wrapping_add(8);
                    return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                }
                if regs.r13 == 0xC1EA
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    worker_started_cb.store(2, Ordering::SeqCst);
                    match worker_step_cb.load(Ordering::SeqCst) {
                        // Step 0: interrupt leader's blocked pipe read with SIGUSR1.
                        0 => {
                            worker_step_cb.store(1, Ordering::SeqCst);
                            syscall_exit(SYS_TGKILL, 1, 1, 10, 0, 0, regs)
                        }
                        // Step 1: once leader is sleeping on unrelated nanosleep, write to old pipe.
                        1 => {
                            if leader_sleeping_cb.load(Ordering::SeqCst) == 0 {
                                syscall_exit(SYS_NANOSLEEP, scratch + 320, 0, 0, 0, 0, regs)
                            } else {
                                worker_step_cb.store(2, Ordering::SeqCst);
                                old_pipe_fed_cb.store(1, Ordering::SeqCst);
                                let w = pipe_w_cb.load(Ordering::SeqCst) as u64;
                                syscall_exit(SYS_WRITE, w, scratch + 128, 4, 0, 0, regs)
                            }
                        }
                        _ => syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs),
                    }
                } else {
                    if regs.r13 == 0xC1EA {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            2 * PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_RT_SIGACTION, 10, scratch, 0, 8, 0, regs),
                        2 => syscall_exit(SYS_PIPE2, scratch + 64, 0, 0, 0, 0, regs),
                        3 => {
                            regs.r13 = 0xC1EA;
                            syscall_exit(
                                SYS_CLONE,
                                clone_flags,
                                scratch + 2 * PAGE_SIZE,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        4 => {
                            let r = pipe_r_cb.load(Ordering::SeqCst) as u64;
                            syscall_exit(SYS_READ, r, scratch + 192, 4, 0, 0, regs)
                        }
                        5 => {
                            assert_eq!(regs.rax, Errno::EINTR.to_linux_ret());
                            leader_sleeping_cb.store(1, Ordering::SeqCst);
                            // Unrelated 10s sleep: writing to the old interrupted pipe MUST NOT wake it.
                            syscall_exit(SYS_NANOSLEEP, scratch + 256, 0, 0, 0, 0, regs)
                        }
                        6 => {
                            assert_eq!(
                                regs.rax, 0,
                                "unrelated nanosleep must return 0 after deadline"
                            );
                            syscall_exit(SYS_EXIT_GROUP, 61, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(150),
        )
        .unwrap();
        let mut staged = false;
        let mut pipe_captured = false;
        let mut checked_cancelled = false;
        let mut checked_undisturbed = false;
        for _ in 0..64 {
            if !staged && leader_step.load(Ordering::SeqCst) == 1 {
                let mut sa = [0u8; 32];
                sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
                sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                let long_ts = TimeSpec {
                    tv_sec: 10,
                    tv_nsec: 0,
                };
                let short_ts = TimeSpec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000, // 1 ms yield so leader runs immediately
                };
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch, &sa).unwrap();
                vm.copy_to_user(1, scratch + 128, b"late").unwrap();
                vm.copy_to_user(1, scratch + 256, &long_ts.to_le_bytes())
                    .unwrap();
                vm.copy_to_user(1, scratch + 320, &short_ts.to_le_bytes())
                    .unwrap();
                staged = true;
            }
            if !pipe_captured && leader_step.load(Ordering::SeqCst) == 3 {
                let mut pair = [0u8; 8];
                kernel
                    .frame()
                    .user_space()
                    .copy_from_user(1, scratch + 64, &mut pair)
                    .unwrap();
                pipe_r.store(
                    i32::from_le_bytes(pair[0..4].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_w.store(
                    i32::from_le_bytes(pair[4..8].try_into().unwrap()) as usize,
                    Ordering::SeqCst,
                );
                pipe_captured = true;
            }
            if !checked_cancelled
                && leader_sleeping.load(Ordering::SeqCst) == 1
                && leader_step.load(Ordering::SeqCst) == 6
            {
                assert_eq!(
                    kernel.pipes.total_waiters(),
                    0,
                    "EINTR must cancel pipe waiter registration"
                );
                checked_cancelled = true;
                // Wake worker (1 ms sleep) without reaching leader's 10 s deadline.
                kernel.frame_mut().inner.advance_ns(2_000_000);
            }
            if !checked_undisturbed
                && old_pipe_fed.load(Ordering::SeqCst) == 1
                && leader_step.load(Ordering::SeqCst) == 6
            {
                assert_eq!(
                    kernel.sched.task(init_pid()).map(|t| t.state),
                    Some(TaskState::Blocked),
                    "old pipe write must NOT disturb unrelated nanosleep"
                );
                checked_undisturbed = true;
                kernel.frame_mut().inner.advance_ns(11_000_000_000);
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert!(
            checked_cancelled && checked_undisturbed,
            "checked_cancelled={checked_cancelled} checked_undisturbed={checked_undisturbed}"
        );
        assert_eq!(kernel.init_exit_code(), Some(61));
    }

    #[test]
    fn futex_wait_interrupted_by_sigusr1_clears_total_waiters_and_returns_eintr() {
        let init_elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;
        let leader_step = Arc::new(AtomicUsize::new(0));
        let leader_step_cb = Arc::clone(&leader_step);
        let worker_started = Arc::new(AtomicUsize::new(0));
        let worker_started_cb = Arc::clone(&worker_started);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_FS
            | crate::process::CLONE_FILES
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_THREAD;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_, regs| {
                if regs.rip == handler_va {
                    regs.rsp = regs.rsp.wrapping_add(8);
                    return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                }
                if regs.r13 == 0xF100
                    && (regs.rax == 0 || worker_started_cb.load(Ordering::SeqCst) == 2)
                {
                    if worker_started_cb.swap(2, Ordering::SeqCst) != 2 {
                        syscall_exit(SYS_TGKILL, 1, 1, 10, 0, 0, regs)
                    } else {
                        syscall_exit(SYS_EXIT, 0, 0, 0, 0, 0, regs)
                    }
                } else {
                    if regs.r13 == 0xF100 {
                        regs.r13 = 0;
                    }
                    match leader_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            2 * PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_RT_SIGACTION, 10, scratch + 64, 0, 8, 0, regs),
                        2 => {
                            assert_eq!(regs.rax, 0);
                            regs.r13 = 0xF100;
                            syscall_exit(
                                SYS_CLONE,
                                clone_flags,
                                scratch + 2 * PAGE_SIZE,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        3 => syscall_exit(
                            SYS_FUTEX, scratch, 0x80, /* FUTEX_WAIT | FUTEX_PRIVATE_FLAG */
                            0, 0, 0, regs,
                        ),
                        4 => {
                            assert_eq!(
                                regs.rax,
                                Errno::EINTR.to_linux_ret(),
                                "signal-interrupted FUTEX_WAIT must observe -EINTR"
                            );
                            syscall_exit(SYS_EXIT_GROUP, 71, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(151),
        )
        .unwrap();
        let mut staged = false;
        for _ in 0..32 {
            if !staged && leader_step.load(Ordering::SeqCst) == 1 {
                let mut sa = [0u8; 32];
                sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
                sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, &sa)
                    .unwrap();
                staged = true;
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(
            kernel.futexes.total_waiters(),
            0,
            "FutexTable::interrupt_waiter must dequeue waiter and leave total_waiters == 0"
        );
        assert_eq!(kernel.init_exit_code(), Some(71));

        // Part 2: Parent blocked in FUTEX_WAIT_PRIVATE with a 1s timeout interrupted by
        // SIGCHLD emitted when a forked child stops itself via tkill(gettid, SIGSTOP).
        let (disk2, _layout2) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame2 = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk2, _) = make_blk(disk2, REQUIRED_BLK_FEATURES, false, false);
        let p_step = Arc::new(AtomicUsize::new(0));
        let p_step_cb = Arc::clone(&p_step);
        let parent_queued = Arc::new(AtomicUsize::new(0));
        let parent_queued_cb = Arc::clone(&parent_queued);
        let sigchld_ran = Arc::new(AtomicUsize::new(0));
        let sigchld_ran_cb = Arc::clone(&sigchld_ran);
        let saw_eintr = Arc::new(AtomicUsize::new(0));
        let saw_eintr_cb = Arc::clone(&saw_eintr);
        let child_tid_seen = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let child_tid_seen_cb = Arc::clone(&child_tid_seen);

        frame2
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    if regs.r13 == 0 {
                        if parent_queued_cb.load(Ordering::SeqCst) == 0 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        regs.r13 = 1;
                        return syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs);
                    }
                    if regs.r13 == 1 {
                        regs.r13 = 2;
                        return syscall_exit(
                            SYS_TKILL,
                            regs.rax,
                            crate::signals::SIGSTOP as u64,
                            0,
                            0,
                            0,
                            regs,
                        );
                    }
                    return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                }
                if regs.rip == handler_va {
                    sigchld_ran_cb.store(1, Ordering::SeqCst);
                    regs.rsp = regs.rsp.wrapping_add(8);
                    return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                }
                match p_step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        2 * PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(
                        SYS_RT_SIGACTION,
                        crate::process::SIGCHLD as u64,
                        scratch + 64,
                        0,
                        8,
                        0,
                        regs,
                    ),
                    2 => {
                        assert_eq!(regs.rax, 0);
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    3 => {
                        assert!(regs.rax > 1);
                        child_tid_seen_cb.store(regs.rax, Ordering::SeqCst);
                        // Block on zero futex word with a 1-second timeout.
                        syscall_exit(
                            SYS_FUTEX,
                            scratch,
                            0x80, /* FUTEX_WAIT | FUTEX_PRIVATE_FLAG */
                            0,
                            scratch + 128,
                            0,
                            regs,
                        )
                    }
                    4 => {
                        assert_eq!(sigchld_ran_cb.load(Ordering::SeqCst), 1);
                        assert_eq!(
                            regs.rax,
                            Errno::EINTR.to_linux_ret(),
                            "SIGCHLD-interrupted FUTEX_WAIT_PRIVATE must observe -EINTR"
                        );
                        saw_eintr_cb.store(1, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT_GROUP, 72, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                }
            })));

        let mut kernel2 = AgentKernel::boot(
            frame2,
            blk2,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(152),
        )
        .unwrap();
        let mut staged2 = false;
        let mut checked_zero_after_stop = false;
        for _ in 0..200 {
            if !staged2 && p_step.load(Ordering::SeqCst) == 1 {
                let mut sa = [0u8; 32];
                sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
                sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                let timeout = TimeSpec {
                    tv_sec: 1,
                    tv_nsec: 0,
                };
                let vm = kernel2.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch + 64, &sa).unwrap();
                vm.copy_to_user(1, scratch + 128, &timeout.to_le_bytes())
                    .unwrap();
                staged2 = true;
            }
            if parent_queued.load(Ordering::SeqCst) == 0 && kernel2.futexes.total_waiters() == 1 {
                parent_queued.store(1, Ordering::SeqCst);
            }
            if !checked_zero_after_stop {
                let cid_raw = child_tid_seen.load(Ordering::SeqCst) as u32;
                if let Some(cid) = TaskId::new(cid_raw) {
                    if kernel2.signals.is_group_stopped(cid) {
                        assert_eq!(
                            kernel2.futexes.total_waiters(),
                            0,
                            "SIGCHLD on child stop must interrupt parent futex wait and clear total_waiters before any subsequent wake"
                        );
                        checked_zero_after_stop = true;
                    }
                }
            }
            if kernel2.init_exit_code().is_some() {
                break;
            }
            kernel2.max_steps = Some(1);
            let _ = kernel2.run();
        }
        assert!(checked_zero_after_stop);
        assert_eq!(sigchld_ran.load(Ordering::SeqCst), 1);
        assert_eq!(saw_eintr.load(Ordering::SeqCst), 1);
        assert_eq!(kernel2.init_exit_code(), Some(72));
    }

    #[test]
    fn stopped_parent_keeps_rax_when_child_stops_and_sends_sigchld() {
        let init_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init\0", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);

        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;

        let init_stage = Arc::new(AtomicUsize::new(0));
        let init_stage_cb = Arc::clone(&init_stage);
        let parent_tid = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let parent_tid_cb = Arc::clone(&parent_tid);
        let child_tid = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let child_tid_cb = Arc::clone(&child_tid);
        let parent_ready = Arc::new(AtomicUsize::new(0));
        let parent_ready_cb = Arc::clone(&parent_ready);
        let parent_stopped_flag = Arc::new(AtomicUsize::new(0));
        let parent_stopped_flag_cb = Arc::clone(&parent_stopped_flag);
        let child_stopped_checked = Arc::new(AtomicUsize::new(0));
        let child_stopped_checked_cb = Arc::clone(&child_stopped_checked);
        let child_cont_sent = Arc::new(AtomicUsize::new(0));
        let child_cont_sent_cb = Arc::clone(&child_cont_sent);
        let child_cont_checked = Arc::new(AtomicUsize::new(0));
        let child_cont_checked_cb = Arc::clone(&child_cont_checked);
        let parent_cont_sent = Arc::new(AtomicUsize::new(0));
        let parent_cont_sent_cb = Arc::clone(&parent_cont_sent);
        let sigchld_ran = Arc::new(AtomicUsize::new(0));
        let sigchld_ran_cb = Arc::clone(&sigchld_ran);
        let parent_exited_clean = Arc::new(AtomicUsize::new(0));
        let parent_exited_clean_cb = Arc::clone(&parent_exited_clean);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                // `asid == 1` = init; otherwise `regs.r15 == 2` = child, else parent.
                if asid != 1 && regs.r15 != 2 {
                    if regs.rip == handler_va {
                        sigchld_ran_cb.fetch_add(1, Ordering::SeqCst);
                        regs.rsp = regs.rsp.wrapping_add(8);
                        return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                    }
                    match regs.r13 {
                        0 => {
                            // Install SIGCHLD handler with SA_RESTORER (no SA_NOCLDSTOP).
                            regs.r13 = 1;
                            return syscall_exit(
                                SYS_RT_SIGACTION,
                                crate::process::SIGCHLD as u64,
                                scratch + 64,
                                0,
                                8,
                                0,
                                regs,
                            );
                        }
                        1 => {
                            assert_eq!(regs.rax, 0);
                            regs.r13 = 2;
                            return syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs);
                        }
                        2 => {
                            if regs.rax == 0 {
                                // Child process.
                                regs.r15 = 2;
                                regs.r13 = 0;
                                return syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs);
                            }
                            child_tid_cb.store(regs.rax, Ordering::SeqCst);
                            regs.r13 = 3;
                            parent_ready_cb.store(1, Ordering::SeqCst);
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        _ => {
                            // Parent must never observe -EINTR on sched_yield after SIGSTOP/SIGCONT.
                            assert_eq!(
                                regs.rax, 0,
                                "stopped parent must resume with rax == 0, not {}",
                                regs.rax as i64
                            );
                            if parent_cont_sent_cb.load(Ordering::SeqCst) == 1
                                && sigchld_ran_cb.load(Ordering::SeqCst) >= 1
                            {
                                parent_exited_clean_cb.store(1, Ordering::SeqCst);
                                return syscall_exit(SYS_EXIT_GROUP, 42, 0, 0, 0, 0, regs);
                            }
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                    }
                }
                if asid != 1 && regs.r15 == 2 {
                    // Child process: wait until parent is stopped, then self-SIGSTOP; after
                    // SIGCONT, exit cleanly.
                    match regs.r13 {
                        0 => {
                            child_tid_cb.store(regs.rax, Ordering::SeqCst);
                            regs.r13 = 1;
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        1 => {
                            if parent_stopped_flag_cb.load(Ordering::SeqCst) == 0 {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                            }
                            regs.r13 = 2;
                            return syscall_exit(
                                SYS_TKILL,
                                child_tid_cb.load(Ordering::SeqCst),
                                crate::signals::SIGSTOP as u64,
                                0,
                                0,
                                0,
                                regs,
                            );
                        }
                        _ => {
                            if child_cont_checked_cb.load(Ordering::SeqCst) == 0 {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                            }
                            return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                        }
                    }
                }
                // Init process (`asid == 1`).
                match init_stage_cb.load(Ordering::SeqCst) {
                    0 => {
                        init_stage_cb.store(1, Ordering::SeqCst);
                        syscall_exit(
                            SYS_MMAP,
                            scratch,
                            2 * PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        )
                    }
                    1 => {
                        init_stage_cb.store(2, Ordering::SeqCst);
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        parent_tid_cb.store(regs.rax, Ordering::SeqCst);
                        init_stage_cb.store(3, Ordering::SeqCst);
                        syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                    }
                    3 => {
                        if parent_ready_cb.load(Ordering::SeqCst) == 0 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        init_stage_cb.store(4, Ordering::SeqCst);
                        syscall_exit(
                            SYS_TKILL,
                            parent_tid_cb.load(Ordering::SeqCst),
                            crate::signals::SIGSTOP as u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    4 => {
                        if child_stopped_checked_cb.load(Ordering::SeqCst) == 0 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        init_stage_cb.store(5, Ordering::SeqCst);
                        child_cont_sent_cb.store(1, Ordering::SeqCst);
                        syscall_exit(
                            SYS_TKILL,
                            child_tid_cb.load(Ordering::SeqCst),
                            crate::signals::SIGCONT as u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    5 => {
                        if child_cont_checked_cb.load(Ordering::SeqCst) == 0 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        init_stage_cb.store(6, Ordering::SeqCst);
                        parent_cont_sent_cb.store(1, Ordering::SeqCst);
                        syscall_exit(
                            SYS_TKILL,
                            parent_tid_cb.load(Ordering::SeqCst),
                            crate::signals::SIGCONT as u64,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    6 => {
                        if parent_exited_clean_cb.load(Ordering::SeqCst) == 0 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        init_stage_cb.store(7, Ordering::SeqCst);
                        syscall_exit(
                            SYS_WAIT4,
                            parent_tid_cb.load(Ordering::SeqCst),
                            scratch + 128,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => {
                        assert_eq!(regs.rax, parent_tid_cb.load(Ordering::SeqCst));
                        syscall_exit(SYS_EXIT_GROUP, 73, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(153),
        )
        .unwrap();
        let mut staged = false;
        let mut wstatus_read = None;
        for _ in 0..400 {
            if !staged && init_stage.load(Ordering::SeqCst) == 1 {
                let mut sa = [0u8; 32];
                sa[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
                sa[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_to_user(1, scratch + 64, &sa)
                    .unwrap();
                staged = true;
            }
            if let Some(ptid) = TaskId::new(parent_tid.load(Ordering::SeqCst) as u32) {
                if parent_stopped_flag.load(Ordering::SeqCst) == 0
                    && kernel.signals.is_group_stopped(ptid)
                {
                    assert_eq!(
                        kernel.procs.process(ptid).unwrap().task.state,
                        TaskState::Blocked
                    );
                    parent_stopped_flag.store(1, Ordering::SeqCst);
                }
                if parent_stopped_flag.load(Ordering::SeqCst) == 1
                    && child_stopped_checked.load(Ordering::SeqCst) == 0
                {
                    if let Some(ctid) = TaskId::new(child_tid.load(Ordering::SeqCst) as u32) {
                        if kernel.signals.is_group_stopped(ctid) {
                            assert!(
                                kernel.signals.is_group_stopped(ptid),
                                "child SIGSTOP must not resume stopped parent"
                            );
                            let prec = kernel.procs.process(ptid).unwrap();
                            assert_eq!(prec.task.state, TaskState::Blocked);
                            assert_eq!(
                                prec.task.regs.rax, 0,
                                "child SIGSTOP SIGCHLD must not overwrite stopped parent rax"
                            );
                            assert_eq!(
                                kernel.sched.task(ptid).unwrap().regs.rax,
                                0,
                                "child SIGSTOP SIGCHLD must not overwrite stopped parent sched rax"
                            );
                            child_stopped_checked.store(1, Ordering::SeqCst);
                        }
                    }
                }
                if child_cont_sent.load(Ordering::SeqCst) == 1
                    && child_cont_checked.load(Ordering::SeqCst) == 0
                {
                    if let Some(ctid) = TaskId::new(child_tid.load(Ordering::SeqCst) as u32) {
                        if !kernel.signals.is_group_stopped(ctid) {
                            assert!(
                                kernel.signals.is_group_stopped(ptid),
                                "child SIGCONT must not resume stopped parent"
                            );
                            let prec = kernel.procs.process(ptid).unwrap();
                            assert_eq!(prec.task.state, TaskState::Blocked);
                            assert_eq!(
                                prec.task.regs.rax, 0,
                                "child SIGCONT SIGCHLD must not overwrite stopped parent rax"
                            );
                            assert_eq!(
                                kernel.sched.task(ptid).unwrap().regs.rax,
                                0,
                                "child SIGCONT SIGCHLD must not overwrite stopped parent sched rax"
                            );
                            child_cont_checked.store(1, Ordering::SeqCst);
                        }
                    }
                }
            }
            if wstatus_read.is_none()
                && kernel.init_exit_code().is_none()
                && init_stage.load(Ordering::SeqCst) == 7
            {
                let mut wstatus_bytes = [0u8; 4];
                if kernel
                    .frame_mut()
                    .user_space_mut()
                    .copy_from_user(1, scratch + 128, &mut wstatus_bytes)
                    .is_ok()
                {
                    let val = i32::from_le_bytes(wstatus_bytes);
                    if val != 0 {
                        wstatus_read = Some(val);
                    }
                }
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(parent_stopped_flag.load(Ordering::SeqCst), 1);
        assert_eq!(child_stopped_checked.load(Ordering::SeqCst), 1);
        assert_eq!(child_cont_checked.load(Ordering::SeqCst), 1);
        assert!(sigchld_ran.load(Ordering::SeqCst) >= 1);
        assert_eq!(parent_exited_clean.load(Ordering::SeqCst), 1);
        let ptid = TaskId::new(parent_tid.load(Ordering::SeqCst) as u32).unwrap();
        let wstatus = wstatus_read.expect("expected wait4 wstatus before init exit");
        assert_eq!(
            wstatus,
            42 << 8,
            "parent {ptid:?} must exit 42 cleanly, got wstatus={wstatus:#x}"
        );
        assert_eq!(kernel.init_exit_code(), Some(73));
    }

    fn test_snap_lineage() -> [u8; SNAP_LINEAGE_ID_LEN] {
        [
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E,
            0x8F, 0x90,
        ]
    }

    fn write_p2g_raw_slot(frame: &TestFrame, idx: u32, raw: &[u8; 32]) {
        let off = hv_abi::arena::snap_ctrl_p2g_slot_offset(idx);
        frame.dma_region().write_bytes(off, raw).unwrap();
    }

    fn push_p2g_raw_slot(frame: &TestFrame, raw: &[u8; 32]) -> u32 {
        let dma = frame.dma_region();
        let head = dma.load_u32_acquire(SNAP_CTRL_P2G_HEAD_OFF).unwrap();
        write_p2g_raw_slot(frame, head, raw);
        let next_head = head.wrapping_add(1);
        dma.store_u32_release(SNAP_CTRL_P2G_HEAD_OFF, next_head)
            .unwrap();
        next_head
    }

    fn push_p2g_release(
        frame: &TestFrame,
        outcome: hv_abi::snap_ctrl::SnapReleaseOutcome,
        hold_id: u64,
    ) -> u32 {
        let raw = hv_abi::snap_ctrl::SnapRelease { outcome, hold_id }.encode();
        push_p2g_raw_slot(frame, &raw)
    }

    fn drain_g2p_records(frame: &TestFrame) -> Vec<snapfs_core::G2pRecord> {
        let dma = frame.dma_region();
        let head = dma.load_u32_acquire(SNAP_CTRL_G2P_HEAD_OFF).unwrap();
        let mut tail = dma.load_u32_acquire(SNAP_CTRL_G2P_TAIL_OFF).unwrap();
        let mut out = Vec::new();
        while tail != head {
            let off = snap_ctrl_g2p_slot_offset(tail);
            let mut raw = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
            dma.read_bytes(off, &mut raw).unwrap();
            out.push(snapfs_core::decode_g2p_slot(&raw).unwrap());
            tail = tail.wrapping_add(1);
        }
        dma.store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, tail).unwrap();
        out
    }

    #[test]
    fn snap_doorbell_rw_commits_txg_places_hold_and_acks() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    0 => UserExitInfo {
                        reason: UserExitReason::PendingEvent as u32,
                        vector: 0,
                        fault_addr: 0,
                        error_code: 0,
                    },
                    _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                }
            })));
        frame.inner.inject_events(EventMask::SNAP_DOORBELL);

        let nonce = 0x1234_5678u32;
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(nonce),
            max_steps: Some(16),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A01),
        )
        .unwrap();

        // Dirty the volume before the user PendingEvent triggers EV_SNAP_DOORBELL.
        let root = kernel.fs().root();
        let h = kernel
            .fs_mut()
            .create(root, b"dirty.txt", CreateAttrs::new(0o644, 0, 0, 1000))
            .unwrap();
        kernel
            .fs_mut()
            .write(h, 0, b"checkpoint-data", 1000)
            .unwrap();

        let code = kernel.run().unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            1
        );

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 1);
        match records[0] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Committed);
                assert_eq!(ack.lineage_id, test_snap_lineage());
                assert!(ack.txg >= 1);
                assert_eq!(ack.hold_id, boot_hold_id_seed_with_nonce(nonce));
                assert!(snapfs_core::BlkPtr::decode(&ack.root_blkptr).is_ok());
            }
            other => panic!("expected Committed SnapAck, got {other:?}"),
        }
    }

    #[test]
    fn snap_doorbell_two_active_holds_third_skips_without_exceeding_max() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let nonce = 0x0000_BEEFu32;
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(nonce),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A02),
        )
        .unwrap();

        let root = kernel.fs().root();
        let f1 = kernel
            .fs_mut()
            .create(root, b"d1", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(f1, 0, b"one", 100).unwrap();
        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            1
        );

        kernel.fs_mut().write(f1, 0, b"two", 200).unwrap();
        let r2 = kernel.service_snap_doorbell();
        assert_eq!(r2.ack_status, Some(SnapAckStatus::Committed));
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            snapfs_core::MAX_SEND_HOLDS
        );

        kernel.fs_mut().write(f1, 0, b"three", 300).unwrap();
        let r3 = kernel.service_snap_doorbell();
        assert_eq!(r3.ack_status, Some(SnapAckStatus::Skipped));
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            snapfs_core::MAX_SEND_HOLDS
        );

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 3);
        match records[2] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Skipped);
                assert_eq!(ack.lineage_id, test_snap_lineage());
                assert_eq!(ack.txg, 0);
                assert_eq!(ack.hold_id, 0);
                assert_eq!(ack.root_blkptr, [0u8; 64]);
            }
            other => panic!("expected Skipped SnapAck, got {other:?}"),
        }
    }

    #[test]
    fn snap_doorbell_read_only_never_writes_and_posts_skipped() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let before_disk = disk.borrow().clone();
        let (blk, notify) = make_blk(
            disk.clone(),
            virtio_guest::REQUIRED_BLK_FEATURES,
            true,
            false,
        );
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                if step_cb.fetch_add(1, Ordering::SeqCst) == 0 {
                    UserExitInfo {
                        reason: UserExitReason::PendingEvent as u32,
                        vector: 0,
                        fault_addr: 0,
                        error_code: 0,
                    }
                } else {
                    syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                }
            })));

        // Queue 1 valid SnapRelease + 1 malformed record before doorbell arrives.
        push_p2g_release(&frame, hv_abi::snap_ctrl::SnapReleaseOutcome::Staged, 42);
        let mut bad = [0u8; 32];
        bad[0] = 0xFF;
        push_p2g_raw_slot(&frame, &bad);
        frame.inner.inject_events(EventMask::SNAP_DOORBELL);

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            read_only: true,
            lineage_id: test_snap_lineage(),
            max_steps: Some(16),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A03),
        )
        .unwrap();
        let notifies_before = *notify.borrow();

        assert_eq!(kernel.run().unwrap(), 0);
        // Read-only doorbell must NOT issue any block writes or alter the backing disk.
        assert_eq!(*disk.borrow(), before_disk);
        assert_eq!(*notify.borrow(), notifies_before);
        assert!(kernel.fs().checkpoint_step().is_none());

        let report = kernel.last_snap_report().unwrap();
        assert_eq!(report.releases_ignored, 1);
        assert_eq!(report.decode_errors, 1);
        assert_eq!(report.ack_status, Some(SnapAckStatus::Skipped));
        assert!(!report.p2g_ring_error);
        assert!(report.checkpoint_error.is_none());

        let p2g_head = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_HEAD_OFF)
            .unwrap();
        let p2g_tail = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_TAIL_OFF)
            .unwrap();
        assert_eq!(p2g_head, p2g_tail);

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0],
            snapfs_core::G2pRecord::Ack(SnapAck::skipped(test_snap_lineage()))
        );
    }

    #[test]
    fn snap_doorbell_release_apply_duplicate_stale_nonce_malformed_and_corrupt_cursor() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let nonce = 0xABCD_0001u32;
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(nonce),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A04),
        )
        .unwrap();

        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"rel", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(fh, 0, b"v1", 100).unwrap();
        let _ = kernel.service_snap_doorbell();
        let h1 = match drain_g2p_records(kernel.frame())[0] {
            snapfs_core::G2pRecord::Ack(ack) => ack.hold_id,
            other => panic!("expected Ack, got {other:?}"),
        };

        // Release h1 once -> applied, active == 0.
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            h1,
        );
        let r = kernel.service_snap_doorbell();
        assert_eq!(r.releases_applied, 1);
        assert_eq!(r.decode_errors, 0);
        let _ = drain_g2p_records(kernel.frame());

        // Duplicate release of h1 -> ignored idempotently.
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            h1,
        );
        let r = kernel.service_snap_doorbell();
        assert_eq!(r.releases_applied, 0);
        assert_eq!(r.releases_ignored, 1);
        let _ = drain_g2p_records(kernel.frame());

        // Place h2 on a dirty write.
        kernel.fs_mut().write(fh, 0, b"v2", 200).unwrap();
        let _ = kernel.service_snap_doorbell();
        let h2 = match drain_g2p_records(kernel.frame())[0] {
            snapfs_core::G2pRecord::Ack(ack) => ack.hold_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            1
        );

        // Stale boot-nonce release + 3 malformed records (bad tag, bad outcome, nonzero reserved).
        let stale_id = boot_hold_id_seed_with_nonce(0x9999_8888);
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            stale_id,
        );
        let mut bad_tag = hv_abi::snap_ctrl::SnapRelease {
            outcome: hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            hold_id: h2,
        }
        .encode();
        bad_tag[0] = 0x01;
        push_p2g_raw_slot(kernel.frame(), &bad_tag);
        let mut bad_outcome = hv_abi::snap_ctrl::SnapRelease {
            outcome: hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            hold_id: h2,
        }
        .encode();
        bad_outcome[1] = 9;
        push_p2g_raw_slot(kernel.frame(), &bad_outcome);
        let mut bad_rsv = hv_abi::snap_ctrl::SnapRelease {
            outcome: hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            hold_id: h2,
        }
        .encode();
        bad_rsv[31] = 1;
        push_p2g_raw_slot(kernel.frame(), &bad_rsv);

        let r = kernel.service_snap_doorbell();
        assert_eq!(r.releases_applied, 0);
        assert_eq!(r.releases_ignored, 1);
        assert_eq!(r.decode_errors, 3);
        assert!(!r.p2g_ring_error);
        // Malformed records and stale hold_id must NOT release h2.
        assert!(kernel
            .fs()
            .checkpoint_step()
            .unwrap()
            .holds()
            .holds()
            .iter()
            .any(|h| h.hold_id() == h2));
        let _ = drain_g2p_records(kernel.frame());

        // Hostile/corrupt P2G head-tail distance (> 128) fails closed without touching tail or holds.
        let saved_head = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_HEAD_OFF)
            .unwrap();
        let saved_tail = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_P2G_TAIL_OFF)
            .unwrap();
        kernel
            .frame()
            .dma_region()
            .store_u32_release(
                SNAP_CTRL_P2G_HEAD_OFF,
                saved_tail.wrapping_add(SNAP_CTRL_P2G_SLOTS as u32 + 1),
            )
            .unwrap();
        let r_corrupt = kernel.service_snap_doorbell();
        assert!(r_corrupt.p2g_ring_error);
        assert_eq!(r_corrupt.ack_status, Some(SnapAckStatus::Skipped));
        assert!(
            std::string::String::from_utf8_lossy(&read_console_output(kernel.frame()))
                .contains("p2g ring error")
        );
        assert_eq!(
            drain_g2p_records(kernel.frame()),
            vec![snapfs_core::G2pRecord::Ack(SnapAck::skipped(
                test_snap_lineage()
            ))]
        );
        assert_eq!(
            kernel
                .frame()
                .dma_region()
                .load_u32_acquire(SNAP_CTRL_P2G_TAIL_OFF)
                .unwrap(),
            saved_tail
        );
        assert!(kernel
            .fs()
            .checkpoint_step()
            .unwrap()
            .holds()
            .holds()
            .iter()
            .any(|h| h.hold_id() == h2));

        // Restore valid cursor, release h2 cleanly.
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_P2G_HEAD_OFF, saved_head)
            .unwrap();
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Cancelled,
            h2,
        );
        let r_ok = kernel.service_snap_doorbell();
        assert_eq!(r_ok.releases_applied, 1);
        assert!(!r_ok.p2g_ring_error);
        assert!(!kernel
            .fs()
            .checkpoint_step()
            .unwrap()
            .holds()
            .holds()
            .iter()
            .any(|h| h.hold_id() == h2));
    }

    #[test]
    fn snap_doorbell_p2g_and_g2p_ring_wraparound() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x55AA_1122),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A05),
        )
        .unwrap();

        // Start both P2G and G2P near u32::MAX to test both slot-index and u32 wrap-around.
        let p2g_start = u32::MAX - 2;
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_P2G_HEAD_OFF, p2g_start)
            .unwrap();
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_P2G_TAIL_OFF, p2g_start)
            .unwrap();

        let g2p_start = u32::MAX - 2;
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_HEAD_OFF, g2p_start)
            .unwrap();
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, g2p_start)
            .unwrap();

        // Drain > 128 P2G slots (140 total) in batches, wrapping past u32::MAX and slot 127->0.
        let mut total_ignored = 0usize;
        for batch in 0..5 {
            for i in 0..28u64 {
                push_p2g_release(
                    kernel.frame(),
                    hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
                    0x7000_0000 + batch * 100 + i,
                );
            }
            let r = kernel.service_snap_doorbell();
            total_ignored += r.releases_ignored;
            assert!(!r.p2g_ring_error);
            let _ = drain_g2p_records(kernel.frame());
        }
        assert_eq!(total_ignored, 140);
        assert_eq!(
            kernel
                .frame()
                .dma_region()
                .load_u32_acquire(SNAP_CTRL_P2G_TAIL_OFF)
                .unwrap(),
            p2g_start.wrapping_add(140)
        );

        // Emit > 32 G2P slots (40 total) across service_snap_doorbell, draining each time.
        let mut ack_count = 0usize;
        for _ in 0..40 {
            let r = kernel.service_snap_doorbell();
            assert!(!r.g2p_ring_blocked);
            let drained = drain_g2p_records(kernel.frame());
            ack_count += drained.len();
        }
        assert_eq!(ack_count, 40);
        assert_eq!(
            kernel
                .frame()
                .dma_region()
                .load_u32_acquire(SNAP_CTRL_G2P_HEAD_OFF)
                .unwrap(),
            g2p_start.wrapping_add(45)
        );
    }

    #[test]
    fn snap_doorbell_emits_snap_revoke_on_reserve_exceeded_and_handles_g2p_full() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        // Very tight hold reserve so overwriting 3 blocks revokes hold 1 on the next commit.
        frame.boot_info.hold_reserve_blocks = 1;
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x2222_3333),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A06),
        )
        .unwrap();

        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"big.bin", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        let buf1 = vec![0xAAu8; BLOCK_SIZE * 3];
        kernel.fs_mut().write(fh, 0, &buf1, 100).unwrap();
        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
        let h1 = match drain_g2p_records(kernel.frame())[0] {
            snapfs_core::G2pRecord::Ack(ack) => ack.hold_id,
            other => panic!("expected Ack, got {other:?}"),
        };

        // Overwrite all 3 blocks (exceeding hold_reserve_blocks = 1) and commit via doorbell.
        let buf2 = vec![0xBBu8; BLOCK_SIZE * 3];
        kernel.fs_mut().write(fh, 0, &buf2, 200).unwrap();
        let r2 = kernel.service_snap_doorbell();
        assert_eq!(r2.ack_status, Some(SnapAckStatus::Committed));
        assert!(r2.revokes_published >= 1);

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 2);
        match records[0] {
            snapfs_core::G2pRecord::Revoke(rev) => {
                assert_eq!(
                    rev.reason,
                    hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded
                );
                assert_eq!(rev.hold_id, h1);
            }
            other => panic!("expected SnapRevoke before new SnapAck, got {other:?}"),
        }
        let h2 = match records[1] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Committed);
                ack.hold_id
            }
            other => panic!("expected Ack after SnapRevoke, got {other:?}"),
        };

        // Fill all 32 G2P slots via consumer tail backpressure (respecting private head shadow);
        // doorbell must still drain P2G releases without committing/leaking.
        let head = kernel.g2p_head_shadow.unwrap();
        let full_tail = head.wrapping_sub(SNAP_CTRL_G2P_SLOTS as u32);
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, full_tail)
            .unwrap();
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            h2,
        );
        let r_full = kernel.service_snap_doorbell();
        assert_eq!(r_full.releases_applied, 1);
        assert!(r_full.g2p_ring_blocked);
        assert!(r_full.ack_status.is_none());
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            0
        );

        // Drain G2P ring -> next doorbell publishes cleanly.
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, head)
            .unwrap();
        let r_unblocked = kernel.service_snap_doorbell();
        assert!(!r_unblocked.g2p_ring_blocked);
        assert_eq!(r_unblocked.ack_status, Some(SnapAckStatus::Committed));
    }

    #[test]
    fn snap_doorbell_idle_step_wakeup_routes_event() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let req_va = 0x40_2000u64;
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    // Sleep long enough that run() actually enters Scheduler::idle_step.
                    0 => syscall_exit(SYS_NANOSLEEP, req_va, 0, 0, 0, 0, regs),
                    _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x7777_8888),
            max_steps: Some(2),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A07),
        )
        .unwrap();

        // Stage a 10ms timespec at req_va and dirty the filesystem.
        let mut ts = [0u8; 16];
        ts[8..16].copy_from_slice(&10_000_000u64.to_le_bytes());
        kernel
            .frame_mut()
            .user_space_mut()
            .copy_to_user(1, req_va, &ts)
            .unwrap();
        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"idle.txt", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(fh, 0, b"idle-snap", 100).unwrap();

        // Inject EV_SNAP_DOORBELL STRICTLY inside halt_until_event so only idle_step can observe it.
        kernel.frame.halt_inject = Some(EventMask::SNAP_DOORBELL);
        assert_eq!(
            kernel.run(),
            Err(AgentKernelError::StepLimitExceeded { steps: 2 })
        );
        assert_eq!(kernel.frame.halt_count, 1);
        assert_eq!(
            kernel.last_snap_report().and_then(|r| r.ack_status),
            Some(SnapAckStatus::Committed)
        );

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 1);
        match records[0] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Committed);
                assert_eq!(ack.lineage_id, test_snap_lineage());
            }
            other => panic!("expected Committed SnapAck from idle wakeup, got {other:?}"),
        }
    }

    #[test]
    fn snap_doorbell_one_free_g2p_slot_flushes_revoke_before_deferred_ack() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        frame.boot_info.hold_reserve_blocks = 1;
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x4444_5555),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A08),
        )
        .unwrap();

        // Create a 3-block file and place hold h1 (exceeded once overwritten).
        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"rev1.bin", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel
            .fs_mut()
            .write(fh, 0, &vec![0x11u8; BLOCK_SIZE * 3], 100)
            .unwrap();
        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
        let h1 = match drain_g2p_records(kernel.frame())[0] {
            snapfs_core::G2pRecord::Ack(ack) => ack.hold_id,
            other => panic!("expected Ack, got {other:?}"),
        };

        // Overwrite all 3 blocks so the next commit revokes h1.
        kernel
            .fs_mut()
            .write(fh, 0, &vec![0x22u8; BLOCK_SIZE * 3], 200)
            .unwrap();

        // Leave exactly 1 free slot in SNAP_CTRL_G2P_RING (31 occupied of 32) via consumer tail.
        let pre_head = kernel.g2p_head_shadow.unwrap();
        let tail_for_one_free = pre_head.wrapping_sub((SNAP_CTRL_G2P_SLOTS - 1) as u32);
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, tail_for_one_free)
            .unwrap();

        // Doorbell must publish SnapRevoke(h1) into the 1 free slot FIRST and defer SnapAck(h2).
        let r2 = kernel.service_snap_doorbell();
        assert_eq!(r2.revokes_published, 1);
        assert!(r2.ack_status.is_none());
        assert!(r2.g2p_ring_blocked);
        assert!(kernel.has_pending_snap_ack());
        assert_eq!(kernel.pending_snap_revokes_len(), 0);

        let slot_off = snap_ctrl_g2p_slot_offset(pre_head);
        let mut raw = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        kernel
            .frame()
            .dma_region()
            .read_bytes(slot_off, &mut raw)
            .unwrap();
        match snapfs_core::decode_g2p_slot(&raw).unwrap() {
            snapfs_core::G2pRecord::Revoke(rev) => {
                assert_eq!(
                    rev.reason,
                    hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded
                );
                assert_eq!(rev.hold_id, h1);
            }
            other => panic!("expected SnapRevoke in the single free slot, got {other:?}"),
        }

        // Partition 0 frees the ring -> next doorbell publishes the deferred SnapAck.
        let new_head = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_G2P_HEAD_OFF)
            .unwrap();
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, new_head)
            .unwrap();

        let r3 = kernel.service_snap_doorbell();
        assert_eq!(r3.ack_status, Some(SnapAckStatus::Committed));
        assert!(!r3.g2p_ring_blocked);
        assert!(!kernel.has_pending_snap_ack());
        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 1);
        match records[0] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Committed);
                assert_ne!(ack.hold_id, h1);
            }
            other => panic!("expected deferred Committed SnapAck, got {other:?}"),
        }
    }

    #[test]
    fn snap_doorbell_pending_ack_retry_waits_for_newly_queued_revokes() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x6666_7777),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A09),
        )
        .unwrap();

        // Defer a SnapAck and queue 2 new SnapRevokes with only 1 free G2P slot.
        let deferred_ack = SnapAck::skipped(test_snap_lineage());
        kernel.pending_snap_ack = Some(deferred_ack);
        let rev1 = hv_abi::snap_ctrl::SnapRevoke {
            reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
            hold_id: 101,
        };
        let rev2 = hv_abi::snap_ctrl::SnapRevoke {
            reason: hv_abi::snap_ctrl::SnapRevokeReason::ReserveExceeded,
            hold_id: 102,
        };
        kernel.pending_snap_revokes.push_back(rev1);
        kernel.pending_snap_revokes.push_back(rev2);

        let base_tail = kernel
            .frame()
            .dma_region()
            .load_u32_acquire(SNAP_CTRL_G2P_TAIL_OFF)
            .unwrap();
        let slot1_head = base_tail.wrapping_add((SNAP_CTRL_G2P_SLOTS - 1) as u32);
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_HEAD_OFF, slot1_head)
            .unwrap();

        // Step 1: only rev1 fits; rev2 remains queued so deferred_ack MUST stay deferred.
        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.revokes_published, 1);
        assert!(r1.ack_status.is_none());
        assert!(r1.g2p_ring_blocked);
        assert!(kernel.has_pending_snap_ack());
        assert_eq!(kernel.pending_snap_revokes_len(), 1);
        let mut raw = [0u8; SNAP_CTRL_G2P_SLOT_SIZE];
        kernel
            .frame()
            .dma_region()
            .read_bytes(snap_ctrl_g2p_slot_offset(slot1_head), &mut raw)
            .unwrap();
        assert_eq!(
            snapfs_core::decode_g2p_slot(&raw).unwrap(),
            snapfs_core::G2pRecord::Revoke(rev1)
        );

        // Step 2: free 1 slot; rev2 fits, ring becomes full so deferred_ack stays deferred.
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, base_tail.wrapping_add(1))
            .unwrap();
        let r2 = kernel.service_snap_doorbell();
        assert_eq!(r2.revokes_published, 1);
        assert!(r2.ack_status.is_none());
        assert!(r2.g2p_ring_blocked);
        assert!(kernel.has_pending_snap_ack());
        assert_eq!(kernel.pending_snap_revokes_len(), 0);
        kernel
            .frame()
            .dma_region()
            .read_bytes(
                snap_ctrl_g2p_slot_offset(slot1_head.wrapping_add(1)),
                &mut raw,
            )
            .unwrap();
        assert_eq!(
            snapfs_core::decode_g2p_slot(&raw).unwrap(),
            snapfs_core::G2pRecord::Revoke(rev2)
        );

        // Step 3: free 1 slot; all revokes are now flushed so deferred_ack publishes cleanly.
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, base_tail.wrapping_add(2))
            .unwrap();
        let r3 = kernel.service_snap_doorbell();
        assert_eq!(r3.revokes_published, 0);
        assert_eq!(r3.ack_status, Some(SnapAckStatus::Skipped));
        assert!(!r3.g2p_ring_blocked);
        assert!(!kernel.has_pending_snap_ack());
        kernel
            .frame()
            .dma_region()
            .read_bytes(
                snap_ctrl_g2p_slot_offset(slot1_head.wrapping_add(2)),
                &mut raw,
            )
            .unwrap();
        assert_eq!(
            snapfs_core::decode_g2p_slot(&raw).unwrap(),
            snapfs_core::G2pRecord::Ack(deferred_ack)
        );
    }

    #[test]
    fn snap_doorbell_survives_in_syscall_preempt_point_getrandom() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let arm_doorbell = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let arm_cb = Arc::clone(&arm_doorbell);
        frame.preempt_inject = Some((arm_doorbell, EventMask::SNAP_DOORBELL));
        let buf_va = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let buf_va_cb = Arc::clone(&buf_va);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    0 => syscall_exit(SYS_MMAP, 0, 0x4_0000, 3, 0x22, u64::MAX, regs),
                    1 => {
                        let va = regs.rax;
                        assert!(va > 0 && va < hv_abi::USER_VA_LIMIT);
                        buf_va_cb.store(va, Ordering::SeqCst);
                        // Arm EV_SNAP_DOORBELL injection for the in-syscall preempt point.
                        arm_cb.store(true, Ordering::SeqCst);
                        syscall_exit(SYS_GETRANDOM, va, 200_000, 0, 0, 0, regs)
                    }
                    _ => {
                        assert_eq!(regs.rax, 200_000);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x8899_AABB),
            max_steps: Some(16),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A10),
        )
        .unwrap();

        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"preempt.txt", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(fh, 0, b"after-preempt", 100).unwrap();

        assert_eq!(kernel.run().unwrap(), 0);
        let report = kernel
            .last_snap_report()
            .expect("doorbell must not be dropped");
        assert_eq!(report.ack_status, Some(SnapAckStatus::Committed));

        let records = drain_g2p_records(kernel.frame());
        assert_eq!(records.len(), 1);
        match records[0] {
            snapfs_core::G2pRecord::Ack(ack) => {
                assert_eq!(ack.status, SnapAckStatus::Committed);
                assert_eq!(ack.lineage_id, test_snap_lineage());
            }
            other => panic!("expected Committed SnapAck after preempt point, got {other:?}"),
        }
    }

    #[test]
    fn snap_doorbell_read_only_empty_p2g_skips_without_write_or_nonce_entropy() {
        struct CountingEntropy {
            inner: DeterministicEntropySource,
            bytes_drawn: usize,
        }
        impl EntropySource for CountingEntropy {
            fn fill_bytes(
                &mut self,
                dst: &mut [u8],
                mode: EntropyMode,
            ) -> Result<(), EntropyError> {
                self.bytes_drawn += dst.len();
                self.inner.fill_bytes(dst, mode)
            }
            fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
                self.inner.reseed(seed)
            }
        }

        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let before_disk = disk.borrow().clone();
        let (blk, notify) = make_blk(
            disk.clone(),
            virtio_guest::REQUIRED_BLK_FEATURES,
            true,
            false,
        );
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            read_only: true,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: None,
            ..AgentKernelConfig::default()
        };
        let rng = CountingEntropy {
            inner: DeterministicEntropySource::from_u64(0x5A11),
            bytes_drawn: 0,
        };
        let mut kernel = AgentKernel::boot(frame, blk, cfg, rng).unwrap();
        // Read-only boot draws only AT_RANDOM (16 B) + boot_id (16 B) — never a snap boot nonce.
        assert_eq!(kernel.entropy.bytes_drawn, 32);

        let notifies_before = *notify.borrow();
        let r = kernel.service_snap_doorbell();
        assert_eq!(r.releases_applied, 0);
        assert_eq!(r.releases_ignored, 0);
        assert_eq!(r.decode_errors, 0);
        assert_eq!(r.ack_status, Some(SnapAckStatus::Skipped));
        assert_eq!(*disk.borrow(), before_disk);
        assert_eq!(*notify.borrow(), notifies_before);
        assert_eq!(
            drain_g2p_records(kernel.frame()),
            vec![snapfs_core::G2pRecord::Ack(SnapAck::skipped(
                test_snap_lineage()
            ))]
        );
    }

    #[test]
    fn snap_doorbell_ack_errors_retry_cancel_and_post_advance_policy() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x3344_5566),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A12),
        )
        .unwrap();

        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"ackerr", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(fh, 0, b"data1", 100).unwrap();

        // 1. Retryable pre-advance InvalidState -> retained in pending_snap_ack, retried & cleared.
        kernel.frame.inject_ack_error = Some((FrameError::InvalidState, false));
        let r_retry = kernel.service_snap_doorbell();
        assert_eq!(r_retry.ack_error, Some(FrameError::InvalidState));
        assert!(r_retry.g2p_ring_blocked);
        assert!(kernel.has_pending_snap_ack());
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            1
        );

        let r_ok = kernel.service_snap_doorbell();
        assert_eq!(r_ok.ack_status, Some(SnapAckStatus::Committed));
        assert!(!kernel.has_pending_snap_ack());
        assert!(r_ok.ack_error.is_none());
        let _ = drain_g2p_records(kernel.frame());

        // 2. Guaranteed pre-advance non-retryable OutOfBounds -> hold canceled, not retained, logged.
        kernel.fs_mut().write(fh, 0, b"data2", 200).unwrap();
        kernel.frame.inject_ack_error = Some((FrameError::OutOfBounds, false));
        let r_pre = kernel.service_snap_doorbell();
        assert_eq!(r_pre.ack_error, Some(FrameError::OutOfBounds));
        assert!(!kernel.has_pending_snap_ack());
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            1,
            "newly placed hold must be canceled on guaranteed pre-advance publish error"
        );
        assert!(
            std::string::String::from_utf8_lossy(&read_console_output(kernel.frame()))
                .contains("ack publish error")
        );

        // 3. Post-advance Hypercall(Ebusy) -> NOT retained, hold NOT canceled, shadow stepped +1, logged.
        let shadow_before = kernel.g2p_head_shadow.unwrap();
        kernel.fs_mut().write(fh, 0, b"data3", 300).unwrap();
        kernel.frame.inject_ack_error =
            Some((FrameError::Hypercall(hv_abi::HvStatus::Ebusy), true));
        let r_post = kernel.service_snap_doorbell();
        assert_eq!(
            r_post.ack_error,
            Some(FrameError::Hypercall(hv_abi::HvStatus::Ebusy))
        );
        assert!(!kernel.has_pending_snap_ack());
        assert_eq!(
            kernel
                .fs()
                .checkpoint_step()
                .unwrap()
                .holds()
                .active_hold_count(),
            2
        );
        assert_eq!(kernel.g2p_head_shadow, Some(shadow_before.wrapping_add(1)));
        assert!(
            std::string::String::from_utf8_lossy(&read_console_output(kernel.frame()))
                .contains("ack notify error")
        );
    }

    #[test]
    fn snap_doorbell_shadow_cursor_ignores_host_head_tamper_and_corrupt_g2p_tail() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0x9988_7766),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A13),
        )
        .unwrap();

        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
        let shadow = kernel.g2p_head_shadow.unwrap();
        assert_eq!(shadow, 1);

        // Host tampers with G2P_HEAD by +7; guest shadow must remain 1.
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_HEAD_OFF, shadow.wrapping_add(7))
            .unwrap();
        assert_eq!(kernel.g2p_head_shadow, Some(1));

        // Corrupt consumer G2P_TAIL making used > SNAP_CTRL_G2P_SLOTS must block precheck (M14).
        let bad_tail = shadow.wrapping_sub(SNAP_CTRL_G2P_SLOTS as u32 + 1);
        kernel
            .frame()
            .dma_region()
            .store_u32_release(SNAP_CTRL_G2P_TAIL_OFF, bad_tail)
            .unwrap();
        let r_bad = kernel.service_snap_doorbell();
        assert!(r_bad.g2p_ring_blocked);
        assert!(r_bad.ack_status.is_none());
    }

    #[test]
    fn snap_doorbell_revoke_queue_cap_checkpoint_error_and_dirty_release_timestamp() {
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, virtio_guest::REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            lineage_id: test_snap_lineage(),
            snap_boot_nonce: Some(0xABCD_EF01),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A14),
        )
        .unwrap();

        // 1. Dirty-pool release still commits and stamps wall_clock_ns (kills M09 & M28).
        let root = kernel.fs().root();
        let fh = kernel
            .fs_mut()
            .create(root, b"ts.bin", CreateAttrs::new(0o644, 0, 0, 100))
            .unwrap();
        kernel.fs_mut().write(fh, 0, b"v1", 100).unwrap();
        let r1 = kernel.service_snap_doorbell();
        assert_eq!(r1.ack_status, Some(SnapAckStatus::Committed));
        let h1 = match drain_g2p_records(kernel.frame())[0] {
            snapfs_core::G2pRecord::Ack(ack) => ack.hold_id,
            other => panic!("expected Ack, got {other:?}"),
        };
        let ub_ts = kernel.fs().pool().last_uberblock().unwrap().timestamp_ns;
        assert_eq!(ub_ts, kernel.frame().wall_clock_ns());
        assert!(ub_ts > 0);

        kernel.fs_mut().write(fh, 0, b"v2", 200).unwrap();
        push_p2g_release(
            kernel.frame(),
            hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
            h1,
        );
        let r2 = kernel.service_snap_doorbell();
        assert_eq!(r2.releases_applied, 1);
        assert_eq!(r2.ack_status, Some(SnapAckStatus::Committed));
        let _ = drain_g2p_records(kernel.frame());

        // 2. Exact full P2G ring (128 slots) succeeds (kills M03).
        for i in 0..SNAP_CTRL_P2G_SLOTS as u64 {
            push_p2g_release(
                kernel.frame(),
                hv_abi::snap_ctrl::SnapReleaseOutcome::Staged,
                0x8000_0000 + i,
            );
        }
        let r_full_p2g = kernel.service_snap_doorbell();
        assert!(!r_full_p2g.p2g_ring_error);
        assert_eq!(r_full_p2g.releases_ignored, SNAP_CTRL_P2G_SLOTS);
        let _ = drain_g2p_records(kernel.frame());

        // 3. Revoke queue cap counts dropped revokes (kills M22).
        let mut scratch = SnapDoorbellReport::default();
        let overflow: Vec<_> = (0..(MAX_PENDING_SNAP_REVOKES + 2))
            .map(|i| hv_abi::snap_ctrl::SnapRevoke {
                reason: hv_abi::snap_ctrl::SnapRevokeReason::AllocatorPressure,
                hold_id: 500 + i as u64,
            })
            .collect();
        kernel.queue_snap_revokes(overflow, &mut scratch);
        assert_eq!(scratch.revokes_dropped, 2);
        assert_eq!(kernel.total_revokes_dropped(), 2);
        assert_eq!(kernel.pending_snap_revokes_len(), MAX_PENDING_SNAP_REVOKES);
        kernel.pending_snap_revokes.clear();

        // 4. Failed volume checkpoint error logs diagnostic and emits SnapAck::skipped (P2-4, M32).
        kernel.fs_mut().pool_mut().fail_volume();
        let r_fail = kernel.service_snap_doorbell();
        assert_eq!(
            r_fail.checkpoint_error,
            Some(CheckpointError::Txg(snapfs_core::TxgError::VolumeFailed))
        );
        assert_eq!(r_fail.ack_status, Some(SnapAckStatus::Skipped));
        assert!(
            std::string::String::from_utf8_lossy(&read_console_output(kernel.frame()))
                .contains("checkpoint error")
        );
        assert_eq!(
            drain_g2p_records(kernel.frame()),
            vec![snapfs_core::G2pRecord::Ack(SnapAck::skipped(
                test_snap_lineage()
            ))]
        );
    }

    #[test]
    fn getdents64_proc_self_fd_lists_entries_and_rejects_non_dir_pseudo_file() {
        let data = b"/proc/self/fd\0/dev/null\0";
        let proc_path_va = 0x40_2000u64;
        let dev_null_va = 0x40_2000u64 + 14;
        let elf = make_static_elf64(&[0x90; 16], data, 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let scratch = TEST_SCRATCH_VA;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let proc_fd = Arc::new(AtomicUsize::new(0));
        let proc_fd_cb = Arc::clone(&proc_fd);
        let dev_null_fd = Arc::new(AtomicUsize::new(0));
        let dev_null_fd_cb = Arc::clone(&dev_null_fd);
        let dev_null_ret = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let dev_null_ret_cb = Arc::clone(&dev_null_ret);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => {
                        assert_eq!(regs.rax, scratch);
                        syscall_exit(
                            SYS_OPENAT,
                            AT_FDCWD as u64,
                            proc_path_va,
                            0x10000, // O_DIRECTORY
                            0,
                            0,
                            regs,
                        )
                    }
                    2 => {
                        let fd = regs.rax as usize;
                        assert!(fd >= 3, "expected valid /proc/self/fd fd, got {fd}");
                        proc_fd_cb.store(fd, Ordering::SeqCst);
                        syscall_exit(SYS_GETDENTS64, fd as u64, scratch, 1024, 0, 0, regs)
                    }
                    3 => {
                        let n = regs.rax as usize;
                        assert!(
                            n > 0 && n <= 1024,
                            "unexpected getdents64 return: {}",
                            regs.rax as i64
                        );
                        syscall_exit(SYS_WRITE, STDOUT_FD as u64, scratch, n as u64, 0, 0, regs)
                    }
                    4 => syscall_exit(SYS_OPENAT, AT_FDCWD as u64, dev_null_va, 2, 0, 0, regs),
                    5 => {
                        let fd = regs.rax as usize;
                        assert!(fd >= 3);
                        dev_null_fd_cb.store(fd, Ordering::SeqCst);
                        syscall_exit(SYS_GETDENTS64, fd as u64, scratch, 256, 0, 0, regs)
                    }
                    6 => {
                        dev_null_ret_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(
                            SYS_CLOSE,
                            dev_null_fd_cb.load(Ordering::SeqCst) as u64,
                            0,
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    7 => syscall_exit(
                        SYS_CLOSE,
                        proc_fd_cb.load(Ordering::SeqCst) as u64,
                        0,
                        0,
                        0,
                        0,
                        regs,
                    ),
                    8 => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    _ => syscall_exit(SYS_EXIT_GROUP, 1, 0, 0, 0, 0, regs),
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A15),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(
            dev_null_ret.load(Ordering::SeqCst),
            Errno::ENOTDIR.to_linux_ret()
        );

        let dirent_bytes = read_console_output(kernel.frame());
        assert!(!dirent_bytes.is_empty());
        let mut names = Vec::new();
        let mut off = 0usize;
        while off < dirent_bytes.len() {
            assert!(off + 19 <= dirent_bytes.len());
            let reclen =
                u16::from_le_bytes([dirent_bytes[off + 16], dirent_bytes[off + 17]]) as usize;
            assert!(reclen >= 20 && off + reclen <= dirent_bytes.len());
            let name_slice = &dirent_bytes[off + 19..off + reclen];
            let nul = name_slice.iter().position(|&b| b == 0).unwrap();
            names.push(alloc::string::String::from(
                core::str::from_utf8(&name_slice[..nul]).unwrap(),
            ));
            off += reclen;
        }
        for expected in [".", "..", "0", "1", "2"] {
            assert!(
                names.iter().any(|nm| nm == expected),
                "/proc/self/fd missing {expected:?} in {names:?}"
            );
        }
    }

    #[test]
    fn shared_anon_fork_futex_wait_wake_requeue_and_private_isolation() {
        use crate::futex_rseq::{FUTEX_PRIVATE_FLAG, FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAKE};
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let shared_va = TEST_SCRATCH_VA;
        let futex_a = shared_va;
        let futex_b = shared_va + 4;
        let map_shared_anon =
            (MmapFlags::SHARED | MmapFlags::ANONYMOUS | MmapFlags::FIXED).bits() as u64;

        let p_step = Arc::new(AtomicUsize::new(0));
        let c_step = Arc::new(AtomicUsize::new(0));
        let p_step_cb = Arc::clone(&p_step);
        let c_step_cb = Arc::clone(&c_step);
        let priv_woken = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let priv_woken_cb = Arc::clone(&priv_woken);
        let shared_woken = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let shared_woken_cb = Arc::clone(&shared_woken);
        let requeued = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let requeued_cb = Arc::clone(&requeued);
        let woke_on_b = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let woke_on_b_cb = Arc::clone(&woke_on_b);
        let child_wait1_ret = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let child_wait1_ret_cb = Arc::clone(&child_wait1_ret);
        let child_wait2_ret = Arc::new(core::sync::atomic::AtomicU64::new(99));
        let child_wait2_ret_cb = Arc::clone(&child_wait2_ret);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid == 1 {
                    let s = p_step_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        // 0. Map shared anonymous page.
                        0 => syscall_exit(
                            SYS_MMAP,
                            shared_va,
                            PAGE_SIZE,
                            3,
                            map_shared_anon,
                            0,
                            regs,
                        ),
                        // 1. Fork child (gets asid 2 sharing the SharedAnonBacking).
                        1 => {
                            assert_eq!(regs.rax, shared_va);
                            syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                        }
                        // 2. Yield so child parks on FUTEX_WAIT (non-private) at futex_a.
                        2 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        // 3. FUTEX_WAKE | FUTEX_PRIVATE_FLAG must NOT wake child in another ASID.
                        3 => syscall_exit(
                            SYS_FUTEX,
                            futex_a,
                            u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG),
                            1,
                            0,
                            0,
                            regs,
                        ),
                        // 4. Non-private FUTEX_WAKE MUST wake child on SharedAnon.
                        4 => {
                            priv_woken_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_FUTEX, futex_a, u64::from(FUTEX_WAKE), 1, 0, 0, regs)
                        }
                        // 5. Yield so child parks on futex_a a second time for FUTEX_REQUEUE test.
                        5 => {
                            shared_woken_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                        }
                        // 6. Requeue 1 waiter from futex_a to futex_b (val=0, val2=1).
                        6 => syscall_exit(
                            SYS_FUTEX,
                            futex_a,
                            u64::from(FUTEX_REQUEUE),
                            0,
                            1,
                            futex_b,
                            regs,
                        ),
                        // 7. Wake 1 waiter on futex_b (should wake the requeued child).
                        7 => {
                            requeued_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_FUTEX, futex_b, u64::from(FUTEX_WAKE), 1, 0, 0, regs)
                        }
                        // 8. Wait for child to exit.
                        8 => {
                            woke_on_b_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_WAIT4, u64::MAX, 0, 0, 0, 0, regs)
                        }
                        9 => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                } else {
                    let s = c_step_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        // 0. Wait (non-private) on futex_a == 0.
                        0 => syscall_exit(SYS_FUTEX, futex_a, u64::from(FUTEX_WAIT), 0, 0, 0, regs),
                        // 1. Woken by parent's shared FUTEX_WAKE; wait again for FUTEX_REQUEUE.
                        1 => {
                            child_wait1_ret_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_FUTEX, futex_a, u64::from(FUTEX_WAIT), 0, 0, 0, regs)
                        }
                        // 2. Woken by parent's FUTEX_WAKE on futex_b after requeue.
                        2 => {
                            child_wait2_ret_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A16),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(priv_woken.load(Ordering::SeqCst), 0);
        assert_eq!(shared_woken.load(Ordering::SeqCst), 1);
        assert_eq!(requeued.load(Ordering::SeqCst), 1);
        assert_eq!(woke_on_b.load(Ordering::SeqCst), 1);
        assert_eq!(child_wait1_ret.load(Ordering::SeqCst), 0);
        assert_eq!(child_wait2_ret.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn multithreaded_execve_tears_down_siblings_leader_and_non_leader() {
        use crate::futex_rseq::{FUTEX_PRIVATE_FLAG, FUTEX_WAIT};
        use crate::process::{CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM};

        for non_leader_execs in [false, true] {
            let init_data = b"/bin/next\0";
            let next_path_va = 0x40_2000u64;
            let init_elf = make_static_elf64(&[0x90; 16], init_data, 0);
            let next_code = [0x91u8; 16];
            let next_elf = make_static_elf64(&next_code, &[], 0);
            let (disk, _layout) =
                build_root_snapfs_image(&[("/bin/init", &init_elf), ("/bin/next", &next_elf)]);
            let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

            let scratch = TEST_SCRATCH_VA;
            let futex_va = scratch;
            let child_stack = scratch + PAGE_SIZE;
            let thread_flags = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_FILES;
            let exec_exit_code = if non_leader_execs { 43u64 } else { 42u64 };

            let l_step = Arc::new(AtomicUsize::new(0));
            let s_step = Arc::new(AtomicUsize::new(0));
            let exec_done = Arc::new(core::sync::atomic::AtomicBool::new(false));
            let l_step_cb = Arc::clone(&l_step);
            let s_step_cb = Arc::clone(&s_step);
            let exec_done_cb = Arc::clone(&exec_done);
            let sib_tid = Arc::new(core::sync::atomic::AtomicU64::new(0));
            let sib_tid_cb = Arc::clone(&sib_tid);
            let post_step = Arc::new(AtomicUsize::new(0));
            let post_step_cb = Arc::clone(&post_step);
            let post_pid = Arc::new(core::sync::atomic::AtomicU64::new(0));
            let post_tid = Arc::new(core::sync::atomic::AtomicU64::new(0));
            let post_pid_cb = Arc::clone(&post_pid);
            let post_tid_cb = Arc::clone(&post_tid);

            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                    if exec_done_cb.load(Ordering::SeqCst) {
                        let p = post_step_cb.fetch_add(1, Ordering::SeqCst);
                        return match p {
                            0 => {
                                // Verify run-loop rebound `tid = task.tid` so new_exec_regs
                                // actually took effect instead of being dropped onto stale old_tid!
                                assert_eq!(
                                    regs.rip, 0x40_1000,
                                    "expected ELF entry RIP after execve"
                                );
                                assert_ne!(
                                    regs.rsp, child_stack,
                                    "expected new exec stack after execve"
                                );
                                assert_eq!(regs.r12, 0, "expected cleared R12 after execve");
                                syscall_exit(SYS_GETPID, 0, 0, 0, 0, 0, regs)
                            }
                            1 => {
                                post_pid_cb.store(regs.rax, Ordering::SeqCst);
                                syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs)
                            }
                            2 => {
                                post_tid_cb.store(regs.rax, Ordering::SeqCst);
                                syscall_exit(SYS_EXIT_GROUP, exec_exit_code, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 96, 0, 0, 0, 0, regs),
                        };
                    }
                    // Identify whether this invocation is the spawned sibling thread (its RSP starts
                    // at child_stack).
                    let is_sibling = regs.rsp == child_stack;
                    if is_sibling || s_step_cb.load(Ordering::SeqCst) > 0 && regs.r12 == 0xbeef {
                        let s = s_step_cb.fetch_add(1, Ordering::SeqCst);
                        regs.r12 = 0xbeef;
                        if non_leader_execs {
                            if s == 0 {
                                exec_done_cb.store(true, Ordering::SeqCst);
                                regs.rip = 0x40_1005;
                                return syscall_exit(SYS_EXECVE, next_path_va, 0, 0, 0, 0, regs);
                            }
                            return syscall_exit(SYS_EXIT_GROUP, 98, 0, 0, 0, 0, regs);
                        } else {
                            // Sibling parks in FUTEX_WAIT until leader execs and tears it down.
                            return syscall_exit(
                                SYS_FUTEX,
                                futex_va,
                                u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                                0,
                                0,
                                0,
                                regs,
                            );
                        }
                    }

                    let l = l_step_cb.fetch_add(1, Ordering::SeqCst);
                    match l {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            2 * PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_CLONE, thread_flags, child_stack, 0, 0, 0, regs),
                        2 => {
                            sib_tid_cb.store(regs.rax, Ordering::SeqCst);
                            if non_leader_execs {
                                // Leader parks in FUTEX_WAIT; non-leader will exec and reap leader.
                                syscall_exit(
                                    SYS_FUTEX,
                                    futex_va,
                                    u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            } else {
                                // Yield once so sibling parks in FUTEX_WAIT, then leader execs.
                                syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                            }
                        }
                        3 if !non_leader_execs => {
                            exec_done_cb.store(true, Ordering::SeqCst);
                            syscall_exit(SYS_EXECVE, next_path_va, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 97, 0, 0, 0, 0, regs),
                    }
                })));

            let cfg = AgentKernelConfig {
                log_blocks: TEST_LOG_BLOCKS,
                max_steps: Some(200),
                ..AgentKernelConfig::default()
            };
            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                cfg,
                DeterministicEntropySource::from_u64(0x5A17),
            )
            .unwrap();
            let code = kernel.run().unwrap();
            assert_eq!(
                code, exec_exit_code as i32,
                "non_leader_execs={non_leader_execs}"
            );
            assert_eq!(post_pid.load(Ordering::SeqCst), 1);
            assert_eq!(post_tid.load(Ordering::SeqCst), 1);
            let stid = TaskId::new(sib_tid.load(Ordering::SeqCst) as u32).unwrap();
            assert!(kernel.procs.process(stid).is_none());
            assert!(kernel.sched.task(stid).is_none());
            // Sibling TID returned to PidAllocator (baseline 1 active PID for init group).
            assert_eq!(kernel.procs.active_pid_count(), 1);
        }
    }

    #[test]
    fn timerfd_readv_split_iovecs_immediate_and_resumed() {
        let scratch = TEST_SCRATCH_VA;
        let data_base = 0x40_2000u64;
        let spec_va = data_base;
        let iov_va = data_base + 32;
        let buf_a = scratch;
        let buf_b = scratch + 256;

        // Pack [ITimerSpec (32 B), 3 x iovec (48 B)] into ELF .data.
        let mut data = [0u8; 80];
        let spec = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(10_000_000),
        }
        .to_le_bytes();
        data[0..32].copy_from_slice(&spec);
        // iov[0]: 0 B
        data[32..40].copy_from_slice(&buf_a.to_le_bytes());
        data[40..48].copy_from_slice(&0u64.to_le_bytes());
        // iov[1]: 4 B at buf_a
        data[48..56].copy_from_slice(&buf_a.to_le_bytes());
        data[56..64].copy_from_slice(&4u64.to_le_bytes());
        // iov[2]: 4 B at buf_b
        data[64..72].copy_from_slice(&buf_b.to_le_bytes());
        data[72..80].copy_from_slice(&4u64.to_le_bytes());

        let elf = make_static_elf64(&[0x90; 16], &data, 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let tfd = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let tfd_cb = Arc::clone(&tfd);
        let r1 = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let r2 = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let r1_cb = Arc::clone(&r1);
        let r2_cb = Arc::clone(&r2);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_TIMERFD_CREATE, CLOCK_MONOTONIC as u64, 0, 0, 0, 0, regs),
                    2 => {
                        tfd_cb.store(regs.rax, Ordering::SeqCst);
                        // Arm timer for 10 ms.
                        syscall_exit(SYS_TIMERFD_SETTIME, regs.rax, 0, spec_va, 0, 0, regs)
                    }
                    // Blocked split readv ([0 B, 4 B, 4 B]) -> wakes when 10 ms timer fires.
                    3 => syscall_exit(
                        SYS_READV,
                        tfd_cb.load(Ordering::SeqCst),
                        iov_va,
                        3,
                        0,
                        0,
                        regs,
                    ),
                    4 => {
                        r1_cb.store(regs.rax, Ordering::SeqCst);
                        // Re-arm for 10 ms, sleep 10 ms so next readv completes immediately.
                        syscall_exit(
                            SYS_TIMERFD_SETTIME,
                            tfd_cb.load(Ordering::SeqCst),
                            0,
                            spec_va,
                            0,
                            0,
                            regs,
                        )
                    }
                    5 => syscall_exit(SYS_NANOSLEEP, spec_va + 16, 0, 0, 0, 0, regs),
                    6 => syscall_exit(
                        SYS_READV,
                        tfd_cb.load(Ordering::SeqCst),
                        iov_va,
                        3,
                        0,
                        0,
                        regs,
                    ),
                    7 => {
                        r2_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A18),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(r1.load(Ordering::SeqCst), 8);
        assert_eq!(r2.load(Ordering::SeqCst), 8);
    }

    #[test]
    fn partial_unlock_abba_posix_f_setlkw_returns_edeadlk() {
        // Direct AgentKernel regression: P2 holds B[0..=9], P1 waits on B[0..=9];
        // P2 unlocks only byte 9 (waking P1 while B[0..=8] still conflict so P1 retries
        // through PendingSyscall::FileLock); then P2 requests A (held by P1) -> EDEADLK.
        let encode_flock = |l_type: i16, start: i64, len: i64| -> [u8; 32] {
            let mut b = [0u8; 32];
            b[0..2].copy_from_slice(&l_type.to_le_bytes());
            b[2..4].copy_from_slice(&0i16.to_le_bytes()); // SEEK_SET
            b[8..16].copy_from_slice(&start.to_le_bytes());
            b[16..24].copy_from_slice(&len.to_le_bytes());
            b
        };
        const F_WRLCK: i16 = 1;
        const F_UNLCK: i16 = 2;
        const F_SETLKW: u64 = 7;

        let data_base = 0x40_2000u64;
        let mut data = [0u8; 104];
        data[0..3].copy_from_slice(b"/a\0");
        data[3..6].copy_from_slice(b"/b\0");
        data[8..40].copy_from_slice(&encode_flock(F_WRLCK, 0, 10));
        data[40..72].copy_from_slice(&encode_flock(F_WRLCK, 0, 10));
        data[72..104].copy_from_slice(&encode_flock(F_UNLCK, 9, 1));
        let path_a = data_base;
        let path_b = data_base + 3;
        let fl_a = data_base + 8;
        let fl_b_full = data_base + 40;
        let fl_b_byte9 = data_base + 72;

        let elf = make_static_elf64(&[0x90; 16], &data, 0);
        let (disk, _layout) =
            build_root_snapfs_image(&[("/bin/init", &elf), ("/a", b"a"), ("/b", b"b")]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let p1_step = Arc::new(AtomicUsize::new(0));
        let p2_step = Arc::new(AtomicUsize::new(0));
        let p1_cb = Arc::clone(&p1_step);
        let p2_cb = Arc::clone(&p2_step);
        let fd_a = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let fd_b = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let fd_a_cb = Arc::clone(&fd_a);
        let fd_b_cb = Arc::clone(&fd_b);
        let p2_lock_a_ret = Arc::new(core::sync::atomic::AtomicU64::new(999));
        let p2_lock_a_cb = Arc::clone(&p2_lock_a_ret);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid == 1 {
                    let s = p1_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        0 => syscall_exit(SYS_OPENAT, AT_FDCWD as u64, path_a, 2, 0, 0, regs),
                        1 => {
                            fd_a_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_OPENAT, AT_FDCWD as u64, path_b, 2, 0, 0, regs)
                        }
                        2 => {
                            fd_b_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(
                                SYS_FCNTL,
                                fd_a_cb.load(Ordering::SeqCst),
                                F_SETLKW,
                                fl_a,
                                0,
                                0,
                                regs,
                            )
                        }
                        3 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                        // Yield twice so P2 locks B[0..=9] first, then P1 blocks on B[0..=9].
                        4 | 5 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        6 => syscall_exit(
                            SYS_FCNTL,
                            fd_b_cb.load(Ordering::SeqCst),
                            F_SETLKW,
                            fl_b_full,
                            0,
                            0,
                            regs,
                        ),
                        7 => syscall_exit(SYS_WAIT4, u64::MAX, 0, 0, 0, 0, regs),
                        8 => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                } else {
                    let s = p2_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        // Lock B[0..=9].
                        0 => syscall_exit(
                            SYS_FCNTL,
                            fd_b_cb.load(Ordering::SeqCst),
                            F_SETLKW,
                            fl_b_full,
                            0,
                            0,
                            regs,
                        ),
                        // Yield so P1 blocks on B[0..=9].
                        1 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        // Partial unlock of byte 9 -> wakes P1, P1 retries and re-blocks on B[0..=8].
                        2 => syscall_exit(
                            SYS_FCNTL,
                            fd_b_cb.load(Ordering::SeqCst),
                            F_SETLKW,
                            fl_b_byte9,
                            0,
                            0,
                            regs,
                        ),
                        3 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        // Now P2 requests A (held by P1 who STILL waits on B[0..=8]) -> MUST return EDEADLK!
                        4 => syscall_exit(
                            SYS_FCNTL,
                            fd_a_cb.load(Ordering::SeqCst),
                            F_SETLKW,
                            fl_a,
                            0,
                            0,
                            regs,
                        ),
                        5 => {
                            p2_lock_a_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(250),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A19),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(
            p2_lock_a_ret.load(Ordering::SeqCst),
            Errno::EDEADLK.to_linux_ret()
        );
    }

    #[test]
    fn shared_anon_clear_child_tid_wakes_cross_process_waiter() {
        use crate::futex_rseq::FUTEX_WAIT;
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let shared_va = TEST_SCRATCH_VA;
        let ctid_va = shared_va;
        let map_shared_anon =
            (MmapFlags::SHARED | MmapFlags::ANONYMOUS | MmapFlags::FIXED).bits() as u64;

        let p_step = Arc::new(AtomicUsize::new(0));
        let c_step = Arc::new(AtomicUsize::new(0));
        let p_cb = Arc::clone(&p_step);
        let c_cb = Arc::clone(&c_step);
        let wait_ret = Arc::new(core::sync::atomic::AtomicU64::new(999));
        let wait_ret_cb = Arc::clone(&wait_ret);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid == 1 {
                    let s = p_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        0 => syscall_exit(
                            SYS_MMAP,
                            shared_va,
                            PAGE_SIZE,
                            3,
                            map_shared_anon,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                        // Yield once so child registers set_tid_address(ctid_va) and stores 0.
                        2 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        // Wait (non-private) on ctid_va == 0; child exit clears & wakes SharedAnon!
                        3 => syscall_exit(SYS_FUTEX, ctid_va, u64::from(FUTEX_WAIT), 0, 0, 0, regs),
                        4 => {
                            wait_ret_cb.store(regs.rax, Ordering::SeqCst);
                            syscall_exit(SYS_WAIT4, u64::MAX, 0, 0, 0, 0, regs)
                        }
                        5 => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                } else {
                    let s = c_cb.fetch_add(1, Ordering::SeqCst);
                    match s {
                        0 => syscall_exit(SYS_SET_TID_ADDRESS, ctid_va, 0, 0, 0, 0, regs),
                        1 => syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs),
                        2 => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                        _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                    }
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A20),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(wait_ret.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn shared_anon_robust_list_wakes_cross_process_waiter() {
        use crate::futex_rseq::{FUTEX_OWNER_DIED, FUTEX_WAITERS, ROBUST_LIST_HEAD_SIZE};
        use crate::process::SIGKILL;
        use crate::signals::{SigInfo, SI_USER};
        let elf = make_static_elf64(&[0x90; 16], &[], 0);

        for mode in 0..4u8 {
            let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
            let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

            let shared_va = TEST_SCRATCH_VA;
            let head_va = shared_va;
            let node_va = shared_va + 64;
            let word_va = node_va + 8; // futex_offset = +8

            let cfg = AgentKernelConfig {
                log_blocks: TEST_LOG_BLOCKS,
                max_steps: Some(200),
                ..AgentKernelConfig::default()
            };
            let mut kernel = AgentKernel::boot(
                frame,
                blk,
                cfg,
                DeterministicEntropySource::from_u64(0x5A21 + u64::from(mode)),
            )
            .unwrap();

            let init_tid = init_pid();
            let init_as_id = kernel.procs.process(init_tid).unwrap().addr_space;
            let mapped = {
                let (_, vmas, _) = kernel.procs.addr_space_mut(init_as_id).unwrap();
                vmas.mmap(
                    kernel.frame.user_space_mut(),
                    &mut kernel.frame_alloc,
                    1,
                    shared_va,
                    PAGE_SIZE,
                    ProtFlags::READ.union(ProtFlags::WRITE),
                    MmapFlags::SHARED | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
                )
                .unwrap()
            };
            assert_eq!(mapped, shared_va);
            ensure_user_writable_any(
                &mut kernel.frame,
                &mut kernel.procs,
                &mut kernel.frame_alloc,
                &mut kernel.file_cache,
                &mut kernel.fs,
                init_as_id,
                1,
                shared_va,
                PAGE_SIZE as usize,
            )
            .unwrap();

            let child_tid_val = {
                let mut hook = KernelOfdHook {
                    pseudo_fs: &mut kernel.pseudo_fs,
                    pipes: &mut kernel.pipes,
                    events: &mut kernel.events,
                    epolls: &mut kernel.epolls,
                    sockets: kernel.sockets.as_mut(),
                    sched: &mut kernel.sched,
                    file_locks: &mut kernel.file_locks,
                };
                kernel
                    .procs
                    .clone3_with_hooks(
                        kernel.frame.user_space_mut(),
                        &mut kernel.frame_alloc,
                        init_tid,
                        &CloneArgs::fork(),
                        &mut hook,
                    )
                    .unwrap()
            };
            let mut child_task = kernel.procs.process(child_tid_val).unwrap().task.clone();
            let child_asid = child_task.asid();
            let child_as_id = kernel.procs.process(child_tid_val).unwrap().addr_space;
            kernel.sched.spawn(child_task.clone()).unwrap();

            // Populate robust_list_head { next: node_va, futex_offset: 8, pending: 0 } and node
            // { next: head_va, word: child_tid | FUTEX_WAITERS }.
            let mut head_bytes = [0u8; ROBUST_LIST_HEAD_SIZE];
            head_bytes[0..8].copy_from_slice(&node_va.to_le_bytes());
            head_bytes[8..16].copy_from_slice(&8i64.to_le_bytes());
            let mut node_bytes = [0u8; 16];
            node_bytes[0..8].copy_from_slice(&head_va.to_le_bytes());
            let lock_val = (child_tid_val.get() & 0x3FFF_FFFF) | FUTEX_WAITERS;
            node_bytes[8..12].copy_from_slice(&lock_val.to_le_bytes());
            ensure_user_writable_any(
                &mut kernel.frame,
                &mut kernel.procs,
                &mut kernel.frame_alloc,
                &mut kernel.file_cache,
                &mut kernel.fs,
                child_as_id,
                child_asid,
                shared_va,
                PAGE_SIZE as usize,
            )
            .unwrap();
            kernel
                .frame
                .user_space_mut()
                .copy_to_user(child_asid, head_va, &head_bytes)
                .unwrap();
            kernel
                .frame
                .user_space_mut()
                .copy_to_user(child_asid, node_va, &node_bytes)
                .unwrap();
            kernel
                .procs
                .process_mut(child_tid_val)
                .unwrap()
                .task
                .robust_list_head = head_va;

            // Park parent (asid=1) on non-private FUTEX_WAIT(word_va, lock_val) using SharedAnon key.
            let parent_key = {
                let (_, vmas, _) = kernel.procs.addr_space(init_as_id).unwrap();
                let (b, o) = vmas.shared_anon_futex_key(word_va).unwrap();
                FutexKey::shared_anon(b, o)
            };
            assert_eq!(kernel.sched.pick_next(&mut kernel.frame), Some(init_tid));
            kernel
                .futexes
                .wait(
                    &mut kernel.frame,
                    &mut kernel.sched,
                    init_tid,
                    1,
                    word_va,
                    parent_key,
                    lock_val,
                    crate::futex_rseq::FUTEX_BITSET_MATCH_ANY,
                    None,
                    false,
                    false,
                )
                .unwrap();
            assert_eq!(
                kernel.sched.task(init_tid).unwrap().state,
                TaskState::Blocked
            );

            match mode {
                0 => {
                    // (a) Normal exit_group path.
                    kernel.handle_task_exit(child_tid_val, 0, true);
                }
                1 => {
                    // (b) Direct terminate_task_by_signal(SIGSEGV).
                    kernel.terminate_task_by_signal(child_tid_val, SIGSEGV);
                }
                2 => {
                    // (c) Queued SIGKILL delivered via try_deliver_pending_signal + handle_exit_outcome.
                    let ctid_keys =
                        snapshot_clear_child_tid_keys(&kernel.procs, child_tid_val, true);
                    kernel
                        .signals
                        .enqueue_task(
                            child_tid_val,
                            SIGKILL,
                            SigInfo::for_fault(SIGKILL, SI_USER, 0),
                        )
                        .unwrap();
                    let delivery = kernel.try_deliver_pending_signal(child_tid_val).unwrap();
                    match delivery {
                        SignalDelivery::Terminated { exit_outcome, .. } => {
                            kernel.handle_exit_outcome(
                                exit_outcome,
                                Some(init_tid),
                                child_tid_val,
                                &ctid_keys,
                            );
                        }
                        other => panic!("mode 2 expected Terminated, got {other:?}"),
                    }
                }
                3 => {
                    // (d) Bad SYS_RT_SIGRETURN frame via step_task -> handle_exit_outcome.
                    let bad_rsp = 0xDEAD_0000u64;
                    kernel
                        .procs
                        .process_mut(child_tid_val)
                        .unwrap()
                        .task
                        .regs
                        .rsp = bad_rsp;
                    child_task.regs.rsp = bad_rsp;
                    child_task.robust_list_head = head_va;
                    kernel
                        .frame
                        .user_space_mut()
                        .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                            syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs)
                        })));
                    let (_, rt_exit) = kernel.step_task(&mut child_task).unwrap();
                    let (exit_outcome, ppid, tgid, ctid_keys) =
                        rt_exit.expect("expected fatal exit from bad SYS_RT_SIGRETURN");
                    kernel.handle_exit_outcome(exit_outcome, ppid, tgid, &ctid_keys);
                }
                _ => unreachable!(),
            }

            let mut after_word = [0u8; 4];
            kernel
                .frame
                .user_space()
                .copy_from_user(1, word_va, &mut after_word)
                .unwrap();
            let after_u32 = u32::from_le_bytes(after_word);
            assert_eq!(
                kernel.sched.task(init_tid).unwrap().state,
                TaskState::Runnable,
                "mode={mode}: parent waiter did not wake (after_word={after_u32:#x})"
            );
            assert_eq!(
                after_u32,
                FUTEX_OWNER_DIED | FUTEX_WAITERS,
                "mode={mode}: expected 0xc000_0000"
            );
        }
    }

    #[test]
    fn non_leader_execve_preserves_thread_signal_queue_and_drops_leader_queue() {
        use crate::futex_rseq::{FUTEX_PRIVATE_FLAG, FUTEX_WAIT};
        use crate::process::{CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM};
        use crate::signals::{SigInfo, SIGUSR1, SIGUSR2, SI_QUEUE};
        let path_bytes = b"/bin/next\0";
        let next_path_va = 0x40_2000u64;
        let elf = make_static_elf64(&[0x90; 16], path_bytes, 0);
        let next_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) =
            build_root_snapfs_image(&[("/bin/init", &elf), ("/bin/next", &next_elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let scratch = TEST_SCRATCH_VA;
        let child_stack = scratch + PAGE_SIZE;
        let futex_va = scratch;
        let thread_flags = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_FILES;

        let l_step = Arc::new(AtomicUsize::new(0));
        let s_step = Arc::new(AtomicUsize::new(0));
        let exec_done = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let l_cb = Arc::clone(&l_step);
        let s_cb = Arc::clone(&s_step);
        let exec_cb = Arc::clone(&exec_done);
        let worker_tid = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let worker_cb = Arc::clone(&worker_tid);
        let saw_post_exec = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let saw_cb = Arc::clone(&saw_post_exec);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                if exec_cb.load(Ordering::SeqCst) {
                    saw_cb.store(true, Ordering::SeqCst);
                    return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                }
                let is_sibling = regs.rsp == child_stack;
                if is_sibling || s_cb.load(Ordering::SeqCst) > 0 && regs.r12 == 0xbeef {
                    let s = s_cb.fetch_add(1, Ordering::SeqCst);
                    regs.r12 = 0xbeef;
                    if s == 0 {
                        // Queue SIGUSR1 (with distinct si_pid/si_value) on worker, SIGUSR2 on leader;
                        // wait until after execve to inspect signals directly on kernel.signals!
                        exec_cb.store(true, Ordering::SeqCst);
                        return syscall_exit(SYS_EXECVE, next_path_va, 0, 0, 0, 0, regs);
                    }
                    return syscall_exit(SYS_EXIT_GROUP, 98, 0, 0, 0, 0, regs);
                }
                let l = l_cb.fetch_add(1, Ordering::SeqCst);
                match l {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        2 * PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_CLONE, thread_flags, child_stack, 0, 0, 0, regs),
                    2 => {
                        worker_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(
                            SYS_FUTEX,
                            futex_va,
                            u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                            0,
                            0,
                            0,
                            regs,
                        )
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 97, 0, 0, 0, 0, regs),
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A23),
        )
        .unwrap();

        // Advance until leader has cloned worker and parked in FUTEX_WAIT (worker not yet stepped).
        let leader = init_pid();
        let mut w_task = None;
        for _ in 0..10 {
            let mut t = kernel.procs.process(leader).unwrap().task.clone();
            let _ = kernel.step_task(&mut t).unwrap();
            if let Some(rec) = kernel.procs.process_mut(leader) {
                rec.task = t.clone();
            }
            if let Some(st) = kernel.sched.task_mut(leader) {
                *st = t;
            }
            let wid = worker_tid.load(Ordering::SeqCst) as u32;
            if wid != 0 {
                let wtid = TaskId::new(wid).unwrap();
                w_task = Some(kernel.procs.process(wtid).unwrap().task.clone());
                break;
            }
        }
        let mut wt = w_task.expect("worker thread not spawned");
        let worker = wt.tid;

        // Block SIGUSR1 & SIGUSR2 on worker so execve does not immediately invoke/deliver them;
        // enqueue SIGUSR2 on leader and SIGUSR1 (with distinct si_pid/si_value) on worker.
        let block_mask = (1u64 << (SIGUSR1 - 1)) | (1u64 << (SIGUSR2 - 1));
        kernel.procs.set_sigmask(worker, block_mask).unwrap();
        wt.regs.rsp = child_stack;
        let mut u1 = SigInfo::for_fault(SIGUSR1, SI_QUEUE, 0);
        u1.si_pid = 42;
        u1.si_value = 0xCAFE_1234;
        let u2 = SigInfo::for_fault(SIGUSR2, SI_QUEUE, 0);
        assert!(kernel.signals.enqueue_task(leader, SIGUSR2, u2).unwrap());
        assert!(kernel.signals.enqueue_task(worker, SIGUSR1, u1).unwrap());

        // Execute non-leader SYS_EXECVE end-to-end through AgentKernel::step_task!
        let _ = kernel.step_task(&mut wt).unwrap();
        assert!(exec_done.load(Ordering::SeqCst));
        assert_eq!(wt.tid, leader);
        assert!(kernel.signals.pending_mask(worker, worker).is_empty());
        let popped = kernel
            .signals
            .dequeue_for_task(leader, leader, crate::signals::SigSet::EMPTY)
            .expect("SIGUSR1 must survive non-leader execve on promoted leader TID");
        assert_eq!(popped.sig, SIGUSR1);
        assert_eq!(popped.info.si_pid, 42);
        assert_eq!(popped.info.si_value, 0xCAFE_1234);
        assert!(kernel.signals.pending_mask(leader, leader).is_empty());
        let _ = saw_post_exec;
    }

    #[test]
    fn run_loop_timerfd_expiry_wakes_blocked_read() {
        let scratch = TEST_SCRATCH_VA;
        let spec_va = 0x40_2000u64;
        let spec = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(5_000_000),
        }
        .to_le_bytes();
        let elf = make_static_elf64(&[0x90; 16], &spec, 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);
        let tfd = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let tfd_cb = Arc::clone(&tfd);
        let read_ret = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let read_ret_cb = Arc::clone(&read_ret);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                match s {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(SYS_TIMERFD_CREATE, CLOCK_MONOTONIC as u64, 0, 0, 0, 0, regs),
                    2 => {
                        tfd_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(SYS_TIMERFD_SETTIME, regs.rax, 0, spec_va, 0, 0, regs)
                    }
                    3 => syscall_exit(
                        SYS_READ,
                        tfd_cb.load(Ordering::SeqCst),
                        scratch,
                        8,
                        0,
                        0,
                        regs,
                    ),
                    4 => {
                        read_ret_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                    _ => syscall_exit(SYS_EXIT_GROUP, 99, 0, 0, 0, 0, regs),
                }
            })));

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A22),
        )
        .unwrap();
        assert_eq!(kernel.run().unwrap(), 0);
        assert_eq!(read_ret.load(Ordering::SeqCst), 8);
    }

    #[test]
    fn non_leader_terminate_by_signal_kills_group_and_wakes_robust_waiter() {
        use crate::futex_rseq::{FUTEX_OWNER_DIED, FUTEX_WAITERS, ROBUST_LIST_HEAD_SIZE};
        let elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _notify) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);

        let shared_va = TEST_SCRATCH_VA;
        let head_va = shared_va;
        let node_va = shared_va + 64;
        let word_va = node_va + 8;

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A24),
        )
        .unwrap();

        let init_tid = init_pid();
        let init_as_id = kernel.procs.process(init_tid).unwrap().addr_space;
        {
            let (_, vmas, _) = kernel.procs.addr_space_mut(init_as_id).unwrap();
            vmas.mmap(
                kernel.frame.user_space_mut(),
                &mut kernel.frame_alloc,
                1,
                shared_va,
                PAGE_SIZE,
                ProtFlags::READ.union(ProtFlags::WRITE),
                MmapFlags::SHARED | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
            )
            .unwrap();
        }
        ensure_user_writable_any(
            &mut kernel.frame,
            &mut kernel.procs,
            &mut kernel.frame_alloc,
            &mut kernel.file_cache,
            &mut kernel.fs,
            init_as_id,
            1,
            shared_va,
            PAGE_SIZE as usize,
        )
        .unwrap();

        // Fork child group leader.
        let child_leader = {
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut kernel.pseudo_fs,
                pipes: &mut kernel.pipes,
                events: &mut kernel.events,
                epolls: &mut kernel.epolls,
                sockets: kernel.sockets.as_mut(),
                sched: &mut kernel.sched,
                file_locks: &mut kernel.file_locks,
            };
            kernel
                .procs
                .clone3_with_hooks(
                    kernel.frame.user_space_mut(),
                    &mut kernel.frame_alloc,
                    init_tid,
                    &CloneArgs::fork(),
                    &mut hook,
                )
                .unwrap()
        };
        let child_leader_task = kernel.procs.process(child_leader).unwrap().task.clone();
        let child_asid = child_leader_task.asid();
        let child_as_id = kernel.procs.process(child_leader).unwrap().addr_space;
        kernel.sched.spawn(child_leader_task).unwrap();

        // Spawn non-leader worker thread in the child's thread group.
        let thread_args = CloneArgs::thread(0, 0, 0);
        let child_worker = {
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut kernel.pseudo_fs,
                pipes: &mut kernel.pipes,
                events: &mut kernel.events,
                epolls: &mut kernel.epolls,
                sockets: kernel.sockets.as_mut(),
                sched: &mut kernel.sched,
                file_locks: &mut kernel.file_locks,
            };
            kernel
                .procs
                .clone3_with_hooks(
                    kernel.frame.user_space_mut(),
                    &mut kernel.frame_alloc,
                    child_leader,
                    &thread_args,
                    &mut hook,
                )
                .unwrap()
        };
        let worker_task = kernel.procs.process(child_worker).unwrap().task.clone();
        kernel.sched.spawn(worker_task).unwrap();

        // Child LEADER holds the shared-anon robust mutex.
        let mut head_bytes = [0u8; ROBUST_LIST_HEAD_SIZE];
        head_bytes[0..8].copy_from_slice(&node_va.to_le_bytes());
        head_bytes[8..16].copy_from_slice(&8i64.to_le_bytes());
        let mut node_bytes = [0u8; 16];
        node_bytes[0..8].copy_from_slice(&head_va.to_le_bytes());
        let lock_val = (child_leader.get() & 0x3FFF_FFFF) | FUTEX_WAITERS;
        node_bytes[8..12].copy_from_slice(&lock_val.to_le_bytes());
        ensure_user_writable_any(
            &mut kernel.frame,
            &mut kernel.procs,
            &mut kernel.frame_alloc,
            &mut kernel.file_cache,
            &mut kernel.fs,
            child_as_id,
            child_asid,
            shared_va,
            PAGE_SIZE as usize,
        )
        .unwrap();
        kernel
            .frame
            .user_space_mut()
            .copy_to_user(child_asid, head_va, &head_bytes)
            .unwrap();
        kernel
            .frame
            .user_space_mut()
            .copy_to_user(child_asid, node_va, &node_bytes)
            .unwrap();
        kernel
            .procs
            .process_mut(child_leader)
            .unwrap()
            .task
            .robust_list_head = head_va;

        // Park parent (asid=1) on non-private FUTEX_WAIT(word_va, lock_val).
        let parent_key = {
            let (_, vmas, _) = kernel.procs.addr_space(init_as_id).unwrap();
            let (b, o) = vmas.shared_anon_futex_key(word_va).unwrap();
            FutexKey::shared_anon(b, o)
        };
        assert_eq!(kernel.sched.pick_next(&mut kernel.frame), Some(init_tid));
        kernel
            .futexes
            .wait(
                &mut kernel.frame,
                &mut kernel.sched,
                init_tid,
                1,
                word_va,
                parent_key,
                lock_val,
                crate::futex_rseq::FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();
        assert_eq!(
            kernel.sched.task(init_tid).unwrap().state,
            TaskState::Blocked
        );

        // Fatal SIGSEGV on the NON-LEADER worker must terminate the entire child thread group!
        kernel.terminate_task_by_signal(child_worker, SIGSEGV);

        // (a) Child thread group is dead/zombie (leader and worker removed from live scheduler/tasks).
        assert!(kernel.sched.task(child_leader).is_none());
        assert!(kernel.sched.task(child_worker).is_none());
        assert!(kernel.procs.process(child_leader).is_none());
        assert!(kernel.procs.process(child_worker).is_none());

        // (b) Shared-anon robust mutex word is 0xc000_0000.
        let mut after_word = [0u8; 4];
        kernel
            .frame
            .user_space()
            .copy_from_user(1, word_va, &mut after_word)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(after_word),
            FUTEX_OWNER_DIED | FUTEX_WAITERS
        );

        // (c) Parent waiter is Runnable.
        assert_eq!(
            kernel.sched.task(init_tid).unwrap().state,
            TaskState::Runnable
        );
    }

    #[test]
    fn non_leader_rseq_abort_signal_delivery_kills_group_and_wakes_robust_waiter() {
        use crate::futex_rseq::{FUTEX_OWNER_DIED, FUTEX_WAITERS, ROBUST_LIST_HEAD_SIZE};
        let init_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let shared_va = TEST_SCRATCH_VA;
        let head_va = shared_va;
        let node_va = shared_va + 64;
        let word_va = node_va + 8;
        let rseq_va = shared_va + 256;

        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(200),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A25),
        )
        .unwrap();

        let init_tid = init_pid();
        let init_as_id = kernel.procs.process(init_tid).unwrap().addr_space;
        {
            let (_, vmas, _) = kernel.procs.addr_space_mut(init_as_id).unwrap();
            vmas.mmap(
                kernel.frame.user_space_mut(),
                &mut kernel.frame_alloc,
                1,
                shared_va,
                PAGE_SIZE,
                ProtFlags::READ.union(ProtFlags::WRITE),
                MmapFlags::SHARED | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
            )
            .unwrap();
        }
        ensure_user_writable_any(
            &mut kernel.frame,
            &mut kernel.procs,
            &mut kernel.frame_alloc,
            &mut kernel.file_cache,
            &mut kernel.fs,
            init_as_id,
            1,
            shared_va,
            PAGE_SIZE as usize,
        )
        .unwrap();

        // Fork child group leader and clone non-leader worker thread.
        let child_leader = {
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut kernel.pseudo_fs,
                pipes: &mut kernel.pipes,
                events: &mut kernel.events,
                epolls: &mut kernel.epolls,
                sockets: kernel.sockets.as_mut(),
                sched: &mut kernel.sched,
                file_locks: &mut kernel.file_locks,
            };
            kernel
                .procs
                .clone3_with_hooks(
                    kernel.frame.user_space_mut(),
                    &mut kernel.frame_alloc,
                    init_tid,
                    &CloneArgs::fork(),
                    &mut hook,
                )
                .unwrap()
        };
        let child_leader_task = kernel.procs.process(child_leader).unwrap().task.clone();
        let child_asid = child_leader_task.asid();
        let child_as_id = kernel.procs.process(child_leader).unwrap().addr_space;
        kernel.sched.spawn(child_leader_task).unwrap();

        let child_worker = {
            let mut hook = KernelOfdHook {
                pseudo_fs: &mut kernel.pseudo_fs,
                pipes: &mut kernel.pipes,
                events: &mut kernel.events,
                epolls: &mut kernel.epolls,
                sockets: kernel.sockets.as_mut(),
                sched: &mut kernel.sched,
                file_locks: &mut kernel.file_locks,
            };
            kernel
                .procs
                .clone3_with_hooks(
                    kernel.frame.user_space_mut(),
                    &mut kernel.frame_alloc,
                    child_leader,
                    &CloneArgs::thread(0, 0, 0),
                    &mut hook,
                )
                .unwrap()
        };
        let worker_task = kernel.procs.process(child_worker).unwrap().task.clone();
        kernel.sched.spawn(worker_task.clone()).unwrap();

        // Ensure shared page is writable in child AS, set up leader-held robust mutex,
        // and register a corrupt rseq_cs on the non-leader worker so check_rseq_abort fails.
        ensure_user_writable_any(
            &mut kernel.frame,
            &mut kernel.procs,
            &mut kernel.frame_alloc,
            &mut kernel.file_cache,
            &mut kernel.fs,
            child_as_id,
            child_asid,
            shared_va,
            PAGE_SIZE as usize,
        )
        .unwrap();
        let mut head_bytes = [0u8; ROBUST_LIST_HEAD_SIZE];
        head_bytes[0..8].copy_from_slice(&node_va.to_le_bytes());
        head_bytes[8..16].copy_from_slice(&8i64.to_le_bytes());
        let mut node_bytes = [0u8; 16];
        node_bytes[0..8].copy_from_slice(&head_va.to_le_bytes());
        let lock_val = (child_leader.get() & 0x3FFF_FFFF) | FUTEX_WAITERS;
        node_bytes[8..12].copy_from_slice(&lock_val.to_le_bytes());
        kernel
            .frame
            .user_space_mut()
            .copy_to_user(child_asid, head_va, &head_bytes)
            .unwrap();
        kernel
            .frame
            .user_space_mut()
            .copy_to_user(child_asid, node_va, &node_bytes)
            .unwrap();
        kernel
            .procs
            .process_mut(child_leader)
            .unwrap()
            .task
            .robust_list_head = head_va;

        crate::futex_rseq::sys_rseq(
            &mut kernel.rseqs,
            kernel.frame.user_space_mut(),
            &worker_task,
            rseq_va,
            core::mem::size_of::<crate::futex_rseq::RseqAbi>() as u32,
            0,
            0x5305_3053,
        )
        .unwrap();
        let cs_ptr_va = rseq_va + core::mem::offset_of!(crate::futex_rseq::RseqAbi, rseq_cs) as u64;
        kernel
            .frame
            .user_space_mut()
            .copy_to_user(child_asid, cs_ptr_va, &1u64.to_le_bytes())
            .unwrap();

        // Park parent (asid=1) on non-private FUTEX_WAIT(word_va, lock_val).
        let parent_key = {
            let (_, vmas, _) = kernel.procs.addr_space(init_as_id).unwrap();
            let (b, o) = vmas.shared_anon_futex_key(word_va).unwrap();
            FutexKey::shared_anon(b, o)
        };
        assert_eq!(kernel.sched.pick_next(&mut kernel.frame), Some(init_tid));
        kernel
            .futexes
            .wait(
                &mut kernel.frame,
                &mut kernel.sched,
                init_tid,
                1,
                word_va,
                parent_key,
                lock_val,
                crate::futex_rseq::FUTEX_BITSET_MATCH_ANY,
                None,
                false,
                false,
            )
            .unwrap();
        assert_eq!(
            kernel.sched.task(init_tid).unwrap().state,
            TaskState::Blocked
        );

        // Queue an unmasked signal on child_worker and run try_deliver_pending_signal:
        // corrupt rseq_cs must force SIGSEGV terminating the FULL thread group (tgid).
        let ctid_keys = snapshot_clear_child_tid_keys(&kernel.procs, child_worker, true);
        let _ = tkill_with_outcome(
            &mut kernel.procs,
            &mut kernel.signals,
            init_tid,
            child_worker.get() as i32,
            crate::signals::SIGUSR1 as i32,
        )
        .unwrap();
        let delivery = kernel.try_deliver_pending_signal(child_worker);
        let Some(SignalDelivery::Terminated {
            sig: SIGSEGV,
            core_dump: false,
            exit_outcome,
        }) = delivery
        else {
            panic!("expected rseq-abort SIGSEGV group termination, got {delivery:?}");
        };
        kernel.handle_exit_outcome(exit_outcome, Some(init_tid), child_leader, &ctid_keys);

        assert!(kernel.sched.task(child_leader).is_none());
        assert!(kernel.sched.task(child_worker).is_none());
        assert!(kernel.procs.process(child_leader).is_none());
        assert!(kernel.procs.process(child_worker).is_none());

        let mut after_word = [0u8; 4];
        kernel
            .frame
            .user_space()
            .copy_from_user(1, word_va, &mut after_word)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(after_word),
            FUTEX_OWNER_DIED | FUTEX_WAITERS
        );
        assert_eq!(
            kernel.sched.task(init_tid).unwrap().state,
            TaskState::Runnable
        );

        let reaped = kernel
            .procs
            .wait4(init_tid, child_leader.get() as i32, 0)
            .unwrap();
        let crate::process::WaitResult::Reaped { status, .. } = reaped else {
            panic!("expected reaped child group, got {reaped:?}");
        };
        assert_eq!(
            status,
            crate::process::ExitStatus::Signaled {
                sig: SIGSEGV,
                core_dump: false,
            }
        );
    }

    #[test]
    fn sys_tkill_delivers_caught_and_fatal_signals_to_target_thread() {
        use core::sync::atomic::AtomicU64;
        let init_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;
        let init_step = Arc::new(AtomicUsize::new(0));
        let init_step_cb = Arc::clone(&init_step);
        let handler_ran = Arc::new(AtomicUsize::new(0));
        let handler_ran_cb = Arc::clone(&handler_ran);
        let child_tid_seen = Arc::new(AtomicU64::new(0));
        let child_tid_seen_cb = Arc::clone(&child_tid_seen);
        let worker_tid_seen = Arc::new(AtomicU64::new(0));
        let worker_tid_seen_cb = Arc::clone(&worker_tid_seen);
        let wait4_done = Arc::new(AtomicUsize::new(0));
        let wait4_done_cb = Arc::clone(&wait4_done);
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_FILES;

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                // Child process (asid != 1): leader clones a worker, records its TID from rax,
                // and both sleep until killed by parent's tkill(worker_tid, SIGABRT).
                if asid != 1 {
                    if regs.r13 == 0x7777 {
                        if regs.rax > 0 {
                            worker_tid_seen_cb.store(regs.rax, Ordering::SeqCst);
                        }
                        return syscall_exit(SYS_NANOSLEEP, scratch + 256, 0, 0, 0, 0, regs);
                    }
                    regs.r13 = 0x7777;
                    return syscall_exit(SYS_CLONE, clone_flags, 0, 0, 0, 0, regs);
                }

                // Init signal handler invocation for self-directed tkill(1, SIGUSR1).
                if regs.rip == handler_va {
                    handler_ran_cb.store(1, Ordering::SeqCst);
                    regs.rsp = regs.rsp.wrapping_add(8);
                    return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                }

                match init_step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => syscall_exit(
                        SYS_RT_SIGACTION,
                        crate::signals::SIGUSR1 as u64,
                        scratch,
                        0,
                        8,
                        0,
                        regs,
                    ),
                    2 => {
                        assert_eq!(regs.rax, 0);
                        // Invalid tid == 0 must return -EINVAL.
                        syscall_exit(SYS_TKILL, 0, crate::signals::SIGUSR1 as u64, 0, 0, 0, regs)
                    }
                    3 => {
                        assert_eq!(regs.rax, Errno::EINVAL.to_linux_ret());
                        // musl raise() pattern: tkill(gettid, SIGUSR1).
                        syscall_exit(SYS_TKILL, 1, crate::signals::SIGUSR1 as u64, 0, 0, 0, regs)
                    }
                    4 => {
                        assert_eq!(regs.rax, 0);
                        assert_eq!(handler_ran_cb.load(Ordering::SeqCst), 1);
                        // Fork child group to test fatal tkill(worker_tid, SIGABRT).
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    5 => {
                        assert!(regs.rax > 1);
                        child_tid_seen_cb.store(regs.rax, Ordering::SeqCst);
                        syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                    }
                    step => {
                        let wtid = worker_tid_seen_cb.load(Ordering::SeqCst);
                        if wtid == 0 && step < 40 {
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        if regs.r14 == 0 {
                            regs.r14 = 1;
                            assert!(wtid > 1);
                            // musl abort() pattern targeting non-leader worker thread.
                            return syscall_exit(
                                SYS_TKILL,
                                wtid,
                                crate::signals::SIGABRT as u64,
                                0,
                                0,
                                0,
                                regs,
                            );
                        }
                        if regs.r14 == 1 {
                            regs.r14 = 2;
                            assert_eq!(regs.rax, 0);
                            let cpid = child_tid_seen_cb.load(Ordering::SeqCst);
                            return syscall_exit(SYS_WAIT4, cpid, scratch + 128, 0, 0, 0, regs);
                        }
                        if regs.r14 == 2 {
                            regs.r14 = 3;
                            assert_eq!(regs.rax, child_tid_seen_cb.load(Ordering::SeqCst));
                            wait4_done_cb.store(1, Ordering::SeqCst);
                            return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                        }
                        syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs)
                    }
                }
            })));

        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(1),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A26),
        )
        .unwrap();

        let mut wrote_scratch = false;
        let mut captured_wstatus = None;
        for _ in 0..400 {
            if !wrote_scratch && init_step.load(Ordering::SeqCst) == 1 {
                let mut sa_bytes = [0u8; 32];
                sa_bytes[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa_bytes[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
                sa_bytes[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                let ts = TimeSpec {
                    tv_sec: 100,
                    tv_nsec: 0,
                };
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch, &sa_bytes).unwrap();
                vm.copy_to_user(1, scratch + 256, &ts.to_le_bytes())
                    .unwrap();
                wrote_scratch = true;
            }
            if captured_wstatus.is_none() && wait4_done.load(Ordering::SeqCst) == 1 {
                let mut wstatus_bytes = [0u8; 4];
                kernel
                    .frame
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut wstatus_bytes)
                    .unwrap();
                captured_wstatus = Some(i32::from_le_bytes(wstatus_bytes));
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(handler_ran.load(Ordering::SeqCst), 1);

        let wstatus = captured_wstatus.expect("wait4 must complete before exit_group");
        assert_eq!(wstatus & 0x7f, crate::signals::SIGABRT as i32);
    }

    #[test]
    fn sys_tkill_sigcont_resumes_stopped_child_masked_and_unmasked() {
        use core::sync::atomic::AtomicU64;
        let init_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;
        let clone_flags = crate::process::CLONE_VM
            | crate::process::CLONE_THREAD
            | crate::process::CLONE_SIGHAND
            | crate::process::CLONE_FILES;

        let init_step = Arc::new(AtomicUsize::new(0));
        let init_step_cb = Arc::clone(&init_step);
        let child1_tid = Arc::new(AtomicU64::new(0));
        let child1_tid_cb = Arc::clone(&child1_tid);
        let child1_sib_tid = Arc::new(AtomicU64::new(0));
        let child1_sib_tid_cb = Arc::clone(&child1_sib_tid);
        let child1_sib_sleeping = Arc::new(AtomicUsize::new(0));
        let child1_sib_sleeping_cb = Arc::clone(&child1_sib_sleeping);
        let child1_stop_sent = Arc::new(AtomicUsize::new(0));
        let child1_stop_sent_cb = Arc::clone(&child1_stop_sent);
        let child1_resumed = Arc::new(AtomicUsize::new(0));
        let child1_resumed_cb = Arc::clone(&child1_resumed);
        let child1_handler_ran = Arc::new(AtomicUsize::new(0));
        let child1_handler_ran_cb = Arc::clone(&child1_handler_ran);
        let child1_cont_ready = Arc::new(AtomicUsize::new(0));
        let child1_cont_ready_cb = Arc::clone(&child1_cont_ready);
        let child1_wstatus_done = Arc::new(AtomicUsize::new(0));
        let child1_wstatus_done_cb = Arc::clone(&child1_wstatus_done);

        let child2_tid = Arc::new(AtomicU64::new(0));
        let child2_tid_cb = Arc::clone(&child2_tid);
        let child2_stop_sent = Arc::new(AtomicUsize::new(0));
        let child2_stop_sent_cb = Arc::clone(&child2_stop_sent);
        let child2_resumed = Arc::new(AtomicUsize::new(0));
        let child2_resumed_cb = Arc::clone(&child2_resumed);
        let child2_cont_ready = Arc::new(AtomicUsize::new(0));
        let child2_cont_ready_cb = Arc::clone(&child2_cont_ready);
        let child2_wstatus_done = Arc::new(AtomicUsize::new(0));
        let child2_wstatus_done_cb = Arc::clone(&child2_wstatus_done);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    if regs.r15 == 1 {
                        // Child 1 SIGCONT handler invocation (only after unblocking SIGCONT).
                        if regs.rip == handler_va {
                            child1_handler_ran_cb.store(1, Ordering::SeqCst);
                            regs.rsp = regs.rsp.wrapping_add(8);
                            return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                        }
                        match regs.r13 {
                            0 => {
                                regs.r13 = 1;
                                return syscall_exit(
                                    SYS_RT_SIGACTION,
                                    crate::signals::SIGCONT as u64,
                                    scratch,
                                    0,
                                    8,
                                    0,
                                    regs,
                                );
                            }
                            1 => {
                                assert_eq!(regs.rax, 0);
                                regs.r13 = 2;
                                // SIG_BLOCK = 0: mask SIGCONT.
                                return syscall_exit(
                                    SYS_RT_SIGPROCMASK,
                                    0,
                                    scratch + 64,
                                    0,
                                    8,
                                    0,
                                    regs,
                                );
                            }
                            2 => {
                                assert_eq!(regs.rax, 0);
                                regs.r13 = 3;
                                // Spawn an unrelated sleeping sibling thread.
                                return syscall_exit(SYS_CLONE, clone_flags, 0, 0, 0, 0, regs);
                            }
                            3 => {
                                if regs.rax == 0 {
                                    // Sibling thread: park in SYS_NANOSLEEP.
                                    regs.r13 = 99;
                                    child1_sib_sleeping_cb.store(1, Ordering::SeqCst);
                                    return syscall_exit(
                                        SYS_NANOSLEEP,
                                        scratch + 256,
                                        0,
                                        0,
                                        0,
                                        0,
                                        regs,
                                    );
                                }
                                child1_sib_tid_cb.store(regs.rax, Ordering::SeqCst);
                                regs.r13 = 4;
                                regs.r14 = 0;
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                            }
                            4 => {
                                // Yield briefly so sibling parks in SYS_NANOSLEEP before SIGSTOP.
                                regs.r14 += 1;
                                if regs.r14 < 5 {
                                    return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                                }
                                regs.r13 = 5;
                                return syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs);
                            }
                            5 => {
                                let my_tid = regs.rax;
                                assert_eq!(my_tid, child1_tid_cb.load(Ordering::SeqCst));
                                regs.r13 = 6;
                                child1_stop_sent_cb.store(1, Ordering::SeqCst);
                                return syscall_exit(
                                    SYS_TKILL,
                                    my_tid,
                                    crate::signals::SIGSTOP as u64,
                                    0,
                                    0,
                                    0,
                                    regs,
                                );
                            }
                            6 => {
                                // Resumed past SIGSTOP while SIGCONT is still masked!
                                // Must NOT receive -EINTR and handler must NOT have run yet.
                                assert_eq!(regs.rax, 0);
                                assert_eq!(child1_handler_ran_cb.load(Ordering::SeqCst), 0);
                                child1_resumed_cb.store(1, Ordering::SeqCst);
                                regs.r13 = 7;
                                // SIG_UNBLOCK = 1: now allow deferred SIGCONT handler to run.
                                return syscall_exit(
                                    SYS_RT_SIGPROCMASK,
                                    1,
                                    scratch + 64,
                                    0,
                                    8,
                                    0,
                                    regs,
                                );
                            }
                            7 => {
                                assert_eq!(regs.rax, 0);
                                assert_eq!(child1_handler_ran_cb.load(Ordering::SeqCst), 1);
                                return syscall_exit(SYS_EXIT_GROUP, 7, 0, 0, 0, 0, regs);
                            }
                            other => panic!("unexpected child1 state {other}"),
                        }
                    } else {
                        // Child 2: unmasked SIGCONT (SIG_DFL).
                        match regs.r13 {
                            0 => {
                                regs.r13 = 1;
                                return syscall_exit(SYS_GETTID, 0, 0, 0, 0, 0, regs);
                            }
                            1 => {
                                let my_tid = regs.rax;
                                assert_eq!(my_tid, child2_tid_cb.load(Ordering::SeqCst));
                                regs.r13 = 2;
                                child2_stop_sent_cb.store(1, Ordering::SeqCst);
                                return syscall_exit(
                                    SYS_TKILL,
                                    my_tid,
                                    crate::signals::SIGSTOP as u64,
                                    0,
                                    0,
                                    0,
                                    regs,
                                );
                            }
                            2 => {
                                assert_eq!(regs.rax, 0);
                                child2_resumed_cb.store(1, Ordering::SeqCst);
                                return syscall_exit(SYS_EXIT_GROUP, 7, 0, 0, 0, 0, regs);
                            }
                            other => panic!("unexpected child2 state {other}"),
                        }
                    }
                }

                // Parent (init, asid == 1).
                match init_step_cb.fetch_add(1, Ordering::SeqCst) {
                    0 => syscall_exit(
                        SYS_MMAP,
                        scratch,
                        PAGE_SIZE,
                        3,
                        MAP_PRIVATE_ANON_FIXED,
                        0,
                        regs,
                    ),
                    1 => {
                        regs.r15 = 1;
                        syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                    }
                    2 => {
                        assert!(regs.rax > 1);
                        child1_tid_cb.store(regs.rax, Ordering::SeqCst);
                        regs.r15 = 0;
                        regs.r14 = 0;
                        syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                    }
                    _ => match regs.r14 {
                        // Phase 0: wait for child1 to stop.
                        0 => {
                            if child1_cont_ready_cb.load(Ordering::SeqCst) == 0 {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                            }
                            assert_eq!(child1_resumed_cb.load(Ordering::SeqCst), 0);
                            regs.r14 = 1;
                            syscall_exit(
                                SYS_WAIT4,
                                child1_tid_cb.load(Ordering::SeqCst),
                                scratch + 128,
                                crate::process::WNOHANG as u64,
                                0,
                                0,
                                regs,
                            )
                        }
                        1 => {
                            assert_eq!(regs.rax, 0);
                            assert_eq!(child1_resumed_cb.load(Ordering::SeqCst), 0);
                            regs.r14 = 2;
                            syscall_exit(
                                SYS_TKILL,
                                child1_tid_cb.load(Ordering::SeqCst),
                                crate::signals::SIGCONT as u64,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        2 => {
                            assert_eq!(regs.rax, 0);
                            regs.r14 = 3;
                            syscall_exit(
                                SYS_WAIT4,
                                child1_tid_cb.load(Ordering::SeqCst),
                                scratch + 128,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        3 => {
                            assert_eq!(regs.rax, child1_tid_cb.load(Ordering::SeqCst));
                            child1_wstatus_done_cb.store(1, Ordering::SeqCst);
                            regs.r14 = 4;
                            regs.r15 = 2;
                            syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs)
                        }
                        4 => {
                            assert!(regs.rax > 1);
                            child2_tid_cb.store(regs.rax, Ordering::SeqCst);
                            regs.r15 = 0;
                            regs.r14 = 5;
                            syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                        }
                        5 => {
                            if child2_cont_ready_cb.load(Ordering::SeqCst) == 0 {
                                return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                            }
                            assert_eq!(child2_resumed_cb.load(Ordering::SeqCst), 0);
                            regs.r14 = 6;
                            syscall_exit(
                                SYS_WAIT4,
                                child2_tid_cb.load(Ordering::SeqCst),
                                scratch + 136,
                                crate::process::WNOHANG as u64,
                                0,
                                0,
                                regs,
                            )
                        }
                        6 => {
                            assert_eq!(regs.rax, 0);
                            assert_eq!(child2_resumed_cb.load(Ordering::SeqCst), 0);
                            regs.r14 = 7;
                            syscall_exit(
                                SYS_TKILL,
                                child2_tid_cb.load(Ordering::SeqCst),
                                crate::signals::SIGCONT as u64,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        7 => {
                            assert_eq!(regs.rax, 0);
                            regs.r14 = 8;
                            syscall_exit(
                                SYS_WAIT4,
                                child2_tid_cb.load(Ordering::SeqCst),
                                scratch + 136,
                                0,
                                0,
                                0,
                                regs,
                            )
                        }
                        8 => {
                            assert_eq!(regs.rax, child2_tid_cb.load(Ordering::SeqCst));
                            child2_wstatus_done_cb.store(1, Ordering::SeqCst);
                            regs.r14 = 9;
                            syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                        }
                        _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                    },
                }
            })));

        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(1),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A27),
        )
        .unwrap();

        let mut wrote_scratch = false;
        let mut checked_sib_still_blocked = false;
        let mut wstatus1 = None;
        let mut wstatus2 = None;
        for _ in 0..800 {
            if !wrote_scratch && init_step.load(Ordering::SeqCst) == 1 {
                let mut sa_bytes = [0u8; 32];
                sa_bytes[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa_bytes[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
                sa_bytes[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                let mask = crate::signals::SigSet::from_signal(crate::signals::SIGCONT).bits();
                let ts = TimeSpec {
                    tv_sec: 100,
                    tv_nsec: 0,
                };
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch, &sa_bytes).unwrap();
                vm.copy_to_user(1, scratch + 64, &mask.to_le_bytes())
                    .unwrap();
                vm.copy_to_user(1, scratch + 256, &ts.to_le_bytes())
                    .unwrap();
                wrote_scratch = true;
            }
            if child1_stop_sent.load(Ordering::SeqCst) == 1
                && child1_cont_ready.load(Ordering::SeqCst) == 0
            {
                let c1 = TaskId::new(child1_tid.load(Ordering::SeqCst) as u32).unwrap();
                if kernel.signals.is_group_stopped(c1) {
                    assert_eq!(child1_sib_sleeping.load(Ordering::SeqCst), 1);
                    let sib = TaskId::new(child1_sib_tid.load(Ordering::SeqCst) as u32).unwrap();
                    assert_eq!(kernel.sched.task(sib).unwrap().state, TaskState::Blocked);
                    child1_cont_ready.store(1, Ordering::SeqCst);
                }
            }
            if !checked_sib_still_blocked
                && child1_resumed.load(Ordering::SeqCst) == 1
                && child1_wstatus_done.load(Ordering::SeqCst) == 0
            {
                let sib_raw = child1_sib_tid.load(Ordering::SeqCst) as u32;
                if let Some(sib) = TaskId::new(sib_raw) {
                    if let Some(st) = kernel.sched.task(sib) {
                        assert_eq!(st.state, TaskState::Blocked);
                        checked_sib_still_blocked = true;
                    }
                }
            }
            if wstatus1.is_none() && child1_wstatus_done.load(Ordering::SeqCst) == 1 {
                let mut buf = [0u8; 4];
                kernel
                    .frame
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut buf)
                    .unwrap();
                wstatus1 = Some(i32::from_le_bytes(buf));
            }
            if child2_stop_sent.load(Ordering::SeqCst) == 1
                && child2_cont_ready.load(Ordering::SeqCst) == 0
            {
                let c2 = TaskId::new(child2_tid.load(Ordering::SeqCst) as u32).unwrap();
                if kernel.signals.is_group_stopped(c2) {
                    child2_cont_ready.store(1, Ordering::SeqCst);
                }
            }
            if wstatus2.is_none() && child2_wstatus_done.load(Ordering::SeqCst) == 1 {
                let mut buf = [0u8; 4];
                kernel
                    .frame
                    .user_space()
                    .copy_from_user(1, scratch + 136, &mut buf)
                    .unwrap();
                wstatus2 = Some(i32::from_le_bytes(buf));
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }

        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(child1_resumed.load(Ordering::SeqCst), 1);
        assert_eq!(child1_handler_ran.load(Ordering::SeqCst), 1);
        assert!(checked_sib_still_blocked);
        assert_eq!(wstatus1, Some(7 << 8));
        assert_eq!(child2_resumed.load(Ordering::SeqCst), 1);
        assert_eq!(wstatus2, Some(7 << 8));
    }

    #[test]
    fn sys_tkill_wakes_blocked_waiter_with_eintr() {
        use core::sync::atomic::AtomicU64;
        let init_elf = make_static_elf64(&[0x90; 16], &[], 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &init_elf)]);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let scratch = TEST_SCRATCH_VA;
        let handler_va = 0x0040_5000u64;
        let restorer_va = 0x0040_6000u64;

        let init_step = Arc::new(AtomicUsize::new(0));
        let init_step_cb = Arc::clone(&init_step);
        let child_tid = Arc::new(AtomicU64::new(0));
        let child_tid_cb = Arc::clone(&child_tid);
        let child_sleep_ready = Arc::new(AtomicUsize::new(0));
        let child_sleep_ready_cb = Arc::clone(&child_sleep_ready);
        let child_handler_ran = Arc::new(AtomicUsize::new(0));
        let child_handler_ran_cb = Arc::clone(&child_handler_ran);
        let child_saw_eintr = Arc::new(AtomicUsize::new(0));
        let child_saw_eintr_cb = Arc::clone(&child_saw_eintr);
        let wait4_done = Arc::new(AtomicUsize::new(0));
        let wait4_done_cb = Arc::clone(&wait4_done);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |asid, regs| {
                if asid != 1 {
                    if regs.rip == handler_va {
                        child_handler_ran_cb.store(1, Ordering::SeqCst);
                        regs.rsp = regs.rsp.wrapping_add(8);
                        return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                    }
                    match regs.r13 {
                        0 => {
                            regs.r13 = 1;
                            syscall_exit(
                                SYS_RT_SIGACTION,
                                crate::signals::SIGUSR1 as u64,
                                scratch,
                                0,
                                8,
                                0,
                                regs,
                            )
                        }
                        1 => {
                            assert_eq!(regs.rax, 0);
                            regs.r13 = 2;
                            syscall_exit(SYS_NANOSLEEP, scratch + 256, 0, 0, 0, 0, regs)
                        }
                        2 => {
                            assert_eq!(child_handler_ran_cb.load(Ordering::SeqCst), 1);
                            assert_eq!(regs.rax, Errno::EINTR.to_linux_ret());
                            child_saw_eintr_cb.store(1, Ordering::SeqCst);
                            syscall_exit(SYS_EXIT_GROUP, 42, 0, 0, 0, 0, regs)
                        }
                        other => panic!("unexpected child state {other}"),
                    }
                } else {
                    match init_step_cb.fetch_add(1, Ordering::SeqCst) {
                        0 => syscall_exit(
                            SYS_MMAP,
                            scratch,
                            PAGE_SIZE,
                            3,
                            MAP_PRIVATE_ANON_FIXED,
                            0,
                            regs,
                        ),
                        1 => syscall_exit(SYS_FORK, 0, 0, 0, 0, 0, regs),
                        2 => {
                            assert!(regs.rax > 1);
                            child_tid_cb.store(regs.rax, Ordering::SeqCst);
                            regs.r14 = 0;
                            syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                        }
                        _ => match regs.r14 {
                            0 => {
                                if child_sleep_ready_cb.load(Ordering::SeqCst) == 0 {
                                    return syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs);
                                }
                                regs.r14 = 1;
                                syscall_exit(
                                    SYS_TKILL,
                                    child_tid_cb.load(Ordering::SeqCst),
                                    crate::signals::SIGUSR1 as u64,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            1 => {
                                assert_eq!(regs.rax, 0);
                                regs.r14 = 2;
                                syscall_exit(
                                    SYS_WAIT4,
                                    child_tid_cb.load(Ordering::SeqCst),
                                    scratch + 128,
                                    0,
                                    0,
                                    0,
                                    regs,
                                )
                            }
                            2 => {
                                assert_eq!(regs.rax, child_tid_cb.load(Ordering::SeqCst));
                                wait4_done_cb.store(1, Ordering::SeqCst);
                                regs.r14 = 3;
                                syscall_exit(SYS_SCHED_YIELD, 0, 0, 0, 0, 0, regs)
                            }
                            _ => syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs),
                        },
                    }
                }
            })));

        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let cfg = AgentKernelConfig {
            log_blocks: TEST_LOG_BLOCKS,
            max_steps: Some(1),
            ..AgentKernelConfig::default()
        };
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            cfg,
            DeterministicEntropySource::from_u64(0x5A28),
        )
        .unwrap();

        let mut wrote_scratch = false;
        let mut captured_wstatus = None;
        for _ in 0..400 {
            if !wrote_scratch && init_step.load(Ordering::SeqCst) == 1 {
                let mut sa_bytes = [0u8; 32];
                sa_bytes[0..8].copy_from_slice(&handler_va.to_le_bytes());
                sa_bytes[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
                sa_bytes[16..24].copy_from_slice(&restorer_va.to_le_bytes());
                let ts = TimeSpec {
                    tv_sec: 100,
                    tv_nsec: 0,
                };
                let vm = kernel.frame_mut().user_space_mut();
                vm.copy_to_user(1, scratch, &sa_bytes).unwrap();
                vm.copy_to_user(1, scratch + 256, &ts.to_le_bytes())
                    .unwrap();
                wrote_scratch = true;
            }
            if child_sleep_ready.load(Ordering::SeqCst) == 0 {
                let cid_raw = child_tid.load(Ordering::SeqCst) as u32;
                if let Some(cid) = TaskId::new(cid_raw) {
                    if kernel
                        .sched
                        .task(cid)
                        .is_some_and(|st| st.state == TaskState::Blocked)
                    {
                        child_sleep_ready.store(1, Ordering::SeqCst);
                    }
                }
            }
            if captured_wstatus.is_none() && wait4_done.load(Ordering::SeqCst) == 1 {
                let mut buf = [0u8; 4];
                kernel
                    .frame
                    .user_space()
                    .copy_from_user(1, scratch + 128, &mut buf)
                    .unwrap();
                captured_wstatus = Some(i32::from_le_bytes(buf));
            }
            if kernel.init_exit_code().is_some() {
                break;
            }
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }

        assert_eq!(kernel.init_exit_code(), Some(0));
        assert_eq!(child_handler_ran.load(Ordering::SeqCst), 1);
        assert_eq!(child_saw_eintr.load(Ordering::SeqCst), 1);
        assert_eq!(captured_wstatus, Some(42 << 8));
    }

    /// Start of the writable data segment of the program that [`run_script`] runs.
    const SCRIPT_DATA_VA: u64 = 0x40_2000;
    /// Address of its signal handler, which returns at once.
    const SCRIPT_HANDLER_VA: u64 = 0x40_5000;

    /// Builds a `struct sigaction` for the handler at [`SCRIPT_HANDLER_VA`].
    fn script_sigaction() -> [u8; 32] {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&SCRIPT_HANDLER_VA.to_le_bytes());
        raw[8..16].copy_from_slice(&crate::signals::SA_RESTORER.to_le_bytes());
        raw[16..24].copy_from_slice(&0x40_6000u64.to_le_bytes());
        raw
    }

    /// What [`run_script`] leaves.
    struct ScriptEnd {
        /// The data segment after the last call.
        memory: Vec<u8>,
        /// The signals that the handler got.
        handled: Vec<u64>,
        /// The numbers of the calls that ran again after a handler.
        restarted: Vec<u64>,
        /// The time on the monotonic clock.
        now_ns: u64,
    }

    impl ScriptEnd {
        fn read(&self, va: u64, len: usize) -> &[u8] {
            &self.memory[(va - SCRIPT_DATA_VA) as usize..][..len]
        }
    }

    /// In place of the number of a call: compute until the handler got as many signals as the
    /// first argument says.
    const COMPUTE: u64 = u64::MAX;

    /// Runs an init whose data segment starts with `data`. It makes `calls` one after the other,
    /// each a number, its arguments and the result that it must have.
    fn run_script(data: &[u8], calls: Vec<(u64, [u64; 4], Result<u64, Errno>)>) -> ScriptEnd {
        let elf = make_static_elf64(&[0x90; 16], data, 0);
        let (disk, _layout) = build_root_snapfs_image(&[("/bin/init", &elf)]);
        let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
        let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
        let handled = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handled_cb = Arc::clone(&handled);
        let restarted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let restarted_cb = Arc::clone(&restarted);
        let computing = Arc::clone(&frame.computing);
        let mut step = 0usize;
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                if regs.rip == SCRIPT_HANDLER_VA {
                    handled_cb.lock().unwrap().push(regs.rdi);
                    regs.rsp += 8;
                    return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                }
                // Calls leave `rip` where it is, so a restarted one is 2 bytes before the entry.
                if regs.rip == 0x40_1000 - 2 {
                    let (nr, [a0, a1, a2, a3], _) = calls[step - 1];
                    assert_eq!(regs.rax, nr);
                    assert_eq!([regs.rdi, regs.rsi, regs.rdx, regs.r10], [a0, a1, a2, a3]);
                    restarted_cb.lock().unwrap().push(nr);
                    regs.rip += 2;
                    return syscall_exit(nr, a0, a1, a2, a3, 0, regs);
                }
                if let Some(&(nr, _, expected)) = step.checked_sub(1).and_then(|i| calls.get(i)) {
                    let expected = expected.unwrap_or_else(Errno::to_linux_ret);
                    assert_eq!(regs.rax, expected, "call {step}, number {nr}");
                }
                if let Some(&(COMPUTE, [signals, ..], result)) = calls.get(step) {
                    if (handled_cb.lock().unwrap().len() as u64) < signals {
                        computing.store(true, Ordering::SeqCst);
                        return UserExitInfo {
                            reason: UserExitReason::PendingEvent as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        };
                    }
                    regs.rax = result.unwrap();
                    step += 1;
                }
                let Some(&(nr, [a0, a1, a2, a3], _)) = calls.get(step) else {
                    return syscall_exit(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, regs);
                };
                step += 1;
                syscall_exit(nr, a0, a1, a2, a3, 0, regs)
            })));
        let mut kernel = AgentKernel::boot(
            frame,
            blk,
            test_config(TEST_LOG_BLOCKS, false),
            DeterministicEntropySource::from_u64(4),
        )
        .unwrap();
        let mut memory = data.to_vec();
        while kernel.init_exit_code().is_none() {
            let space = kernel.frame().user_space();
            let _ = space.copy_from_user(1, SCRIPT_DATA_VA, &mut memory);
            kernel.max_steps = Some(1);
            let _ = kernel.run();
        }
        assert_eq!(kernel.init_exit_code(), Some(0));
        let handled = handled.lock().unwrap().clone();
        let restarted = restarted.lock().unwrap().clone();
        ScriptEnd {
            memory,
            handled,
            restarted,
            now_ns: kernel.frame().monotonic_ns(),
        }
    }

    /// Puts `parts` one after the other, and returns the address of each in the data segment of
    /// [`run_script`].
    fn script_data<const N: usize>(parts: [&[u8]; N]) -> (Vec<u8>, [u64; N]) {
        let mut data = Vec::new();
        let vas = parts.map(|part| {
            let va = SCRIPT_DATA_VA + data.len() as u64;
            data.extend_from_slice(part);
            va
        });
        (data, vas)
    }

    #[test]
    fn alarm_and_setitimer_send_sigalrm() {
        let period = ITimerSpec {
            it_interval: TimeSpec::new(0, 7_000),
            it_value: TimeSpec::new(0, 5_000),
        };
        let bad = ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::new(0, 1_000_000),
        };
        let (data, [act, period, bad, old]) = script_data([
            &script_sigaction(),
            &period.to_le_bytes(),
            &bad.to_le_bytes(),
            &[0xAA; 96],
        ]);
        let end = run_script(
            &data,
            vec![
                (SYS_RT_SIGACTION, [14, act, 0, 8], Ok(0)),
                (SYS_ALARM, [10, 0, 0, 0], Ok(0)),
                (SYS_ALARM, [0, 0, 0, 0], Ok(10)),
                (SYS_SETITIMER, [0, period, old, 0], Ok(0)),
                (SYS_PAUSE, [0; 4], Err(Errno::EINTR)),
                (SYS_PAUSE, [0; 4], Err(Errno::EINTR)),
                (SYS_GETITIMER, [0, old + 32, 0, 0], Ok(0)),
                (SYS_SETITIMER, [0, 0, old + 64, 0], Ok(0)),
                (SYS_ALARM, [0, 0, 0, 0], Ok(0)),
                (SYS_SETITIMER, [0, bad, 0, 0], Err(Errno::EINVAL)),
                (SYS_SETITIMER, [0, 8, 0, 0], Err(Errno::EFAULT)),
                (SYS_SETITIMER, [1, period, 0, 0], Err(Errno::EINVAL)),
                (SYS_GETITIMER, [2, old, 0, 0], Err(Errno::EINVAL)),
                (SYS_GETITIMER, [0, 8, 0, 0], Err(Errno::EFAULT)),
            ],
        );
        assert_eq!(end.handled, [14, 14]);
        let raw = end.read(old, 96);
        // The timer has fired for the second time just now, so all of the interval is left.
        let mut left = [0u8; 32];
        left[8..16].copy_from_slice(&7_000u64.to_le_bytes());
        left[24..].copy_from_slice(&7_000u64.to_le_bytes());
        assert_eq!(raw[..32], [0; 32]);
        assert_eq!(raw[32..64], left);
        assert_eq!(raw[64..], left);
        // The two signals came after 5 ms and 7 ms.
        assert_eq!(end.now_ns, 12_000_000);
    }

    /// The result of a call that fails with `errno`.
    fn err<T>(errno: Errno) -> Result<T, i64> {
        Err(errno as i64)
    }

    /// What a program in a [`Crowd`] does.
    #[derive(Default)]
    struct Program {
        /// The call to make next.
        next: Option<(u64, [u64; 4])>,
        /// The fifth argument of every call.
        fifth_arg: u64,
        /// Set while a call runs that the test wants the result of.
        is_calling: bool,
        /// The result of the last call.
        result: Option<u64>,
        /// The signals that the handler got.
        handled: Vec<u64>,
    }

    type Programs = Arc<std::sync::Mutex<BTreeMap<u16, Program>>>;

    /// Processes that take turns, and make the calls that a test gives them. The first one is
    /// init.
    struct Crowd {
        kernel: TestKernel,
        programs: Programs,
    }

    impl Crowd {
        fn boot() -> Self {
            let elf = make_static_elf64(&[0x90; 16], &[], 0);
            let (disk, _) = build_root_snapfs_image(&[("/bin/init", &elf)]);
            let (blk, _) = make_blk(disk, REQUIRED_BLK_FEATURES, false, false);
            let mut frame = TestFrame::new(b"/bin/init", TEST_TOTAL_BLOCKS);
            let programs = Programs::default();
            let all = Arc::clone(&programs);
            frame
                .user_space_mut()
                .set_run_user_callback(Some(Box::new(move |asid, regs| {
                    let mut all = all.lock().unwrap();
                    let program = all.entry(asid).or_default();
                    if regs.rip == SCRIPT_HANDLER_VA {
                        program.handled.push(regs.rdi);
                        regs.rsp += 8;
                        return syscall_exit(SYS_RT_SIGRETURN, 0, 0, 0, 0, 0, regs);
                    }
                    let mut call = (SYS_SCHED_YIELD, [0; 4]);
                    if regs.rip == 0x40_1000 - 2 {
                        // The call starts over.
                        regs.rip += 2;
                        call = (regs.rax, [regs.rdi, regs.rsi, regs.rdx, regs.r10]);
                    } else {
                        if core::mem::take(&mut program.is_calling) {
                            program.result = Some(regs.rax);
                        }
                        if let Some(next) = program.next.take() {
                            program.is_calling = true;
                            call = next;
                        }
                    }
                    let (nr, [a0, a1, a2, a3]) = call;
                    syscall_exit(nr, a0, a1, a2, a3, program.fifth_arg, regs)
                })));
            let config = test_config(TEST_LOG_BLOCKS, false);
            let rng = DeterministicEntropySource::from_u64(5);
            let kernel = AgentKernel::boot(frame, blk, config, rng).unwrap();
            let mut this = Self { kernel, programs };
            this.map_scratch(1);
            this
        }

        /// Gives the process `pid` a page of its own at [`TEST_SCRATCH_VA`].
        fn map_scratch(&mut self, pid: u32) {
            let map = [TEST_SCRATCH_VA, PAGE_SIZE, 3, MAP_PRIVATE_ANON_FIXED];
            assert_eq!(self.call(pid, SYS_MMAP, map), Ok(TEST_SCRATCH_VA));
            let fill = [TEST_SCRATCH_VA, 1, 0, 0];
            assert_eq!(self.call(pid, SYS_GETRANDOM, fill), Ok(1));
        }

        fn asid(&self, pid: u32) -> u16 {
            let tid = TaskId::new(pid).unwrap();
            self.kernel.procs.process(tid).unwrap().task.asid()
        }

        /// Makes `pid` start a call.
        fn start(&mut self, pid: u32, nr: u64, args: [u64; 4]) {
            let asid = self.asid(pid);
            let mut programs = self.programs.lock().unwrap();
            let program = programs.entry(asid).or_default();
            assert!(program.next.is_none() && !program.is_calling);
            program.next = Some((nr, args));
        }

        /// Returns the result of the call that `pid` has started, or `None` if that waits.
        fn finish(&mut self, pid: u32) -> Option<Result<u64, i64>> {
            let asid = self.asid(pid);
            for _ in 0..60 {
                self.kernel.max_steps = Some(1);
                let _ = self.kernel.run();
                let mut programs = self.programs.lock().unwrap();
                match programs.get_mut(&asid).unwrap().result.take() {
                    Some(err) if err as i64 >= -4095 && (err as i64) < 0 => {
                        return Some(Err(-(err as i64)))
                    }
                    Some(ret) => return Some(Ok(ret)),
                    None => {}
                }
            }
            None
        }

        /// Makes a call that doesn't wait.
        fn call(&mut self, pid: u32, nr: u64, args: [u64; 4]) -> Result<u64, i64> {
            self.start(pid, nr, args);
            self.finish(pid).unwrap()
        }

        fn fork(&mut self, pid: u32) -> u32 {
            let child = self.call(pid, SYS_FORK, [0; 4]).unwrap() as u32;
            self.map_scratch(child);
            child
        }

        /// Stores `bytes` in the memory of `pid`, and returns the address.
        fn store(&mut self, pid: u32, bytes: &[u8]) -> u64 {
            let asid = self.asid(pid);
            let space = self.kernel.frame_mut().user_space_mut();
            if space.copy_to_user(asid, TEST_SCRATCH_VA, bytes).is_err() {
                // The process shares the page with a child until it writes to it.
                let fill = [TEST_SCRATCH_VA, 1, 0, 0];
                assert_eq!(self.call(pid, SYS_GETRANDOM, fill), Ok(1));
                let space = self.kernel.frame_mut().user_space_mut();
                space.copy_to_user(asid, TEST_SCRATCH_VA, bytes).unwrap();
            }
            TEST_SCRATCH_VA
        }

        fn load<const N: usize>(&mut self, pid: u32) -> [u8; N] {
            let asid = self.asid(pid);
            let mut bytes = [0; N];
            let space = self.kernel.frame().user_space();
            space
                .copy_from_user(asid, TEST_SCRATCH_VA, &mut bytes)
                .unwrap();
            bytes
        }

        /// Opens `path` for reading and writing, with more `flags`.
        fn open(&mut self, pid: u32, path: &str, flags: u32) -> Result<u64, i64> {
            let path = self.store(pid, &[path.as_bytes(), b"\0"].concat());
            self.call(pid, SYS_OPEN, [path, u64::from(O_RDWR | flags), 0, 0])
        }

        fn write(&mut self, pid: u32, fd: u64, data: &[u8]) -> Result<u64, i64> {
            let va = self.store(pid, data);
            self.call(pid, SYS_WRITE, [fd, va, data.len() as u64, 0])
        }

        /// Starts to read up to `N` bytes.
        fn start_read(&mut self, pid: u32, fd: u64, max: u64) {
            self.start(pid, SYS_READ, [fd, TEST_SCRATCH_VA, max, 0]);
        }

        /// Returns what the read of `pid` got.
        fn finish_read(&mut self, pid: u32) -> Option<Result<Vec<u8>, i64>> {
            let len = match self.finish(pid)? {
                Ok(len) => len as usize,
                Err(err) => return Some(Err(err)),
            };
            Some(Ok(self.load::<256>(pid)[..len].to_vec()))
        }

        fn read(&mut self, pid: u32, fd: u64) -> Option<Result<Vec<u8>, i64>> {
            self.start_read(pid, fd, 256);
            self.finish_read(pid)
        }

        fn close(&mut self, pid: u32, fd: u64) {
            assert_eq!(self.call(pid, SYS_CLOSE, [fd, 0, 0, 0]), Ok(0));
        }

        fn set_option(&mut self, pid: u32, fd: u64, option: i32, value: &[u8]) {
            let va = self.store(pid, value);
            let asid = self.asid(pid);
            let set_fifth = |this: &Self, arg| {
                this.programs
                    .lock()
                    .unwrap()
                    .get_mut(&asid)
                    .unwrap()
                    .fifth_arg = arg;
            };
            set_fifth(self, value.len() as u64);
            let args = [fd, 1, option as u64, va];
            assert_eq!(self.call(pid, SYS_SETSOCKOPT, args), Ok(0));
            set_fifth(self, 0);
        }

        /// Returns the value of an option with `len` bytes.
        fn option(&mut self, pid: u32, fd: u64, option: i32, len: u32) -> Vec<u8> {
            let va = self.store(pid, &len.to_le_bytes());
            let asid = self.asid(pid);
            let set_fifth = |this: &Self, arg| {
                this.programs
                    .lock()
                    .unwrap()
                    .get_mut(&asid)
                    .unwrap()
                    .fifth_arg = arg;
            };
            set_fifth(self, va);
            let args = [fd, 1, option as u64, va + 8];
            assert_eq!(self.call(pid, SYS_GETSOCKOPT, args), Ok(0));
            set_fifth(self, 0);
            self.load::<64>(pid)[8..8 + len as usize].to_vec()
        }

        /// Returns two connected Unix sockets.
        fn socket_pair(&mut self, pid: u32, kind: i32) -> [u64; 2] {
            let args = [1, kind as u64, 0, TEST_SCRATCH_VA];
            assert_eq!(self.call(pid, SYS_SOCKETPAIR, args), Ok(0));
            let ends = self.load::<8>(pid);
            [ends[0], ends[4]].map(u64::from)
        }

        /// Returns two UDP sockets. The first one is connected to the second one.
        fn udp_pair(&mut self, pid: u32) -> [u64; 2] {
            let args = [2, SOCK_DGRAM as u64, 0, 0];
            let ends = [0; 2].map(|_| self.call(pid, SYS_SOCKET, args).unwrap());
            // An address of 127.0.0.1 after the length of it.
            let raw = [
                &16u64.to_le_bytes()[..],
                &[2, 0, 0, 0, 127, 0, 0, 1],
                &[0; 8],
            ]
            .concat();
            let len = self.store(pid, &raw);
            assert_eq!(self.call(pid, SYS_BIND, [ends[1], len + 8, 16, 0]), Ok(0));
            let args = [ends[1], len + 8, len, 0];
            assert_eq!(self.call(pid, SYS_GETSOCKNAME, args), Ok(0));
            assert_eq!(
                self.call(pid, SYS_CONNECT, [ends[0], len + 8, 16, 0]),
                Ok(0)
            );
            ends
        }

        /// Stores four `struct mmsghdr`, each with a buffer of up to 128 bytes. The first ones have
        /// the lengths and the contents of `messages`.
        fn store_batch(&mut self, pid: u32, messages: &[&[u8]]) -> u64 {
            let mut raw = std::vec![0; 1024];
            let word = |raw: &mut Vec<u8>, at: usize, value: u64| {
                raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
            };
            for (i, data) in messages.iter().enumerate() {
                word(&mut raw, i * 64 + 16, TEST_SCRATCH_VA + 256 + i as u64 * 16);
                word(&mut raw, i * 64 + 24, 1);
                word(
                    &mut raw,
                    256 + i * 16,
                    TEST_SCRATCH_VA + 512 + i as u64 * 128,
                );
                word(&mut raw, 256 + i * 16 + 8, data.len() as u64);
                raw[512 + i * 128..][..data.len()].copy_from_slice(data);
            }
            for i in 0..4 {
                raw[i * 64 + 56] = 77;
            }
            self.store(pid, &raw)
        }

        /// Gives a message that `store_batch` has stored a buffer that is not there.
        fn break_message(&mut self, pid: u32, index: usize) {
            let mut raw: [u8; 1024] = self.load(pid);
            raw[256 + index * 16..][..8].copy_from_slice(&16u64.to_le_bytes());
            self.store(pid, &raw);
        }

        /// Returns the lengths that a call has noted in the messages.
        fn batch_lens(&mut self, pid: u32) -> [u8; 4] {
            let raw: [u8; 256] = self.load(pid);
            [56, 120, 184, 248].map(|at| raw[at])
        }

        /// Returns a pipe: the end for reading and the one for writing.
        fn pipe(&mut self, pid: u32) -> [u64; 2] {
            assert_eq!(self.call(pid, SYS_PIPE, [TEST_SCRATCH_VA, 0, 0, 0]), Ok(0));
            let ends = self.load::<8>(pid);
            [ends[0], ends[4]].map(u64::from)
        }

        /// Makes a call that takes the name of a Unix socket, such as `bind`.
        fn call_with_name(&mut self, pid: u32, nr: u64, fd: u64, name: &[u8]) -> Result<u64, i64> {
            let address = [&[1, 0], name].concat();
            let va = self.store(pid, &address);
            self.call(pid, nr, [fd, va, address.len() as u64, 0])
        }

        /// Returns the name that `getsockname` or `getpeername` reports.
        fn name(&mut self, pid: u32, nr: u64, fd: u64) -> Result<Vec<u8>, i64> {
            let va = self.store(pid, &110u32.to_le_bytes());
            self.call(pid, nr, [fd, va + 8, va, 0])?;
            let raw: [u8; 118] = self.load(pid);
            assert_eq!(raw[8..10], [1, 0]);
            Ok(raw[10..8 + usize::from(raw[0])].to_vec())
        }

        /// Stores a `struct msghdr` for `data`, with room for 128 bytes of it and for `control`.
        fn store_message(&mut self, pid: u32, data: &[u8], len: u64, control: &[u8]) -> u64 {
            let at = |offset: u64| TEST_SCRATCH_VA + offset;
            let control_len = control.len() as u64;
            let words = [0, 0, at(56), 1, at(200), control_len, 0, at(72), len];
            let mut raw = words.map(u64::to_le_bytes).concat();
            raw.extend(data);
            raw.resize(200, 0);
            raw.extend(control);
            self.store(pid, &raw)
        }

        /// Sends `data` with open files.
        fn send_files(
            &mut self,
            pid: u32,
            fd: u64,
            data: &[u8],
            files: &[u64],
        ) -> Result<u64, i64> {
            let mut control = (16 + 4 * files.len() as u64).to_le_bytes().to_vec();
            control.extend([1i32, 1].map(i32::to_le_bytes).concat());
            for &file in files {
                control.extend((file as i32).to_le_bytes());
            }
            control.resize(control.len().next_multiple_of(8), 0);
            let va = self.store_message(pid, data, data.len() as u64, &control);
            self.call(pid, SYS_SENDMSG, [fd, va, 0, 0])
        }

        /// Starts to receive up to 128 bytes, with room for `control` bytes of control messages.
        fn start_receive(&mut self, pid: u32, fd: u64, control: usize) {
            let va = self.store_message(pid, &[], 128, &std::vec![0; control]);
            self.start(pid, SYS_RECVMSG, [fd, va, 0, 0]);
        }

        /// Returns the data, the control messages, and the flags that `pid` has received.
        #[allow(clippy::type_complexity)]
        fn finish_receive(&mut self, pid: u32) -> Option<Result<(Vec<u8>, Vec<u8>, u32), i64>> {
            let len = match self.finish(pid)? {
                Ok(len) => len as usize,
                Err(err) => return Some(Err(err)),
            };
            let raw: [u8; 456] = self.load(pid);
            let control = 200..200 + usize::from(raw[40]);
            let flags = u32::from_le_bytes(raw[48..52].try_into().unwrap());
            Some(Ok((
                raw[72..72 + len].to_vec(),
                raw[control].to_vec(),
                flags,
            )))
        }

        /// Receives a message and returns its open files.
        fn receive_files(&mut self, pid: u32, fd: u64) -> Vec<u64> {
            self.start_receive(pid, fd, 64);
            let (_, control, _) = self.finish_receive(pid).unwrap().unwrap();
            let len = control.first().map_or(16, |&len| usize::from(len));
            let files = control.get(16..len).unwrap_or_default();
            files.iter().step_by(4).map(|&fd| fd.into()).collect()
        }

        /// Runs an ioctl that takes a pointer to a number, and returns that.
        fn ioctl(&mut self, pid: u32, fd: u64, cmd: u32, arg: u32) -> Result<u32, i64> {
            let va = self.store(pid, &arg.to_le_bytes());
            self.call(pid, SYS_IOCTL, [fd, u64::from(cmd), va, 0])?;
            Ok(u32::from_le_bytes(self.load(pid)))
        }

        /// Makes the handler get `signals`.
        fn handle(&mut self, pid: u32, signals: &[u32]) {
            let va = self.store(pid, &script_sigaction());
            for &sig in signals {
                let args = [u64::from(sig), va, 0, 8];
                assert_eq!(self.call(pid, SYS_RT_SIGACTION, args), Ok(0));
            }
        }

        fn ignore(&mut self, pid: u32, sig: u32) {
            let mut action = [0; 32];
            action[0] = 1;
            let va = self.store(pid, &action);
            let args = [u64::from(sig), va, 0, 8];
            assert_eq!(self.call(pid, SYS_RT_SIGACTION, args), Ok(0));
        }

        /// Takes the signals that the handler of `pid` got.
        fn handled(&mut self, pid: u32) -> Vec<u64> {
            let asid = self.asid(pid);
            let mut programs = self.programs.lock().unwrap();
            core::mem::take(&mut programs.get_mut(&asid).unwrap().handled)
        }

        /// Returns what `wait4` reports for the children of `pid`, if there is something.
        fn wait(&mut self, pid: u32) -> Option<(u32, u32)> {
            let options = crate::process::WNOHANG | crate::process::WUNTRACED;
            let args = [u64::MAX, TEST_SCRATCH_VA, u64::from(options), 0];
            match self.call(pid, SYS_WAIT4, args).unwrap() as u32 {
                0 => None,
                child => Some((child, u32::from_le_bytes(self.load(pid)))),
            }
        }

        /// Opens a pseudo-terminal in init. Returns its master, and a shell that has the other
        /// end as controlling terminal, and descriptor 4 for it.
        fn open_shell(&mut self) -> (u64, u32) {
            let master = self.open(1, "/dev/ptmx", O_NOCTTY).unwrap();
            assert_eq!(self.ioctl(1, master, TIOCSPTLCK, 0), Ok(0));
            let index = self.ioctl(1, master, TIOCGPTN, 9).unwrap();
            let shell = self.fork(1);
            assert_eq!(self.call(shell, SYS_CLOSE, [master, 0, 0, 0]), Ok(0));
            assert_eq!(self.call(shell, SYS_SETSID, [0; 4]), Ok(shell.into()));
            let path = std::format!("/dev/pts/{index}");
            let slave = self.open(shell, &path, 0).unwrap();
            assert_eq!(self.call(shell, SYS_DUP2, [slave, 4, 0, 0]), Ok(4));
            if slave != 4 {
                assert_eq!(self.call(shell, SYS_CLOSE, [slave, 0, 0, 0]), Ok(0));
            }
            (master, shell)
        }

        /// Forks `shell`, and puts the child in a process group of its own.
        fn fork_job(&mut self, shell: u32) -> u32 {
            let job = self.fork(shell);
            assert_eq!(self.call(job, SYS_SETPGID, [0; 4]), Ok(0));
            job
        }
    }

    #[test]
    fn writing_to_a_closed_pipe_sends_a_signal() {
        let mut c = Crowd::boot();
        let pair = |c: &mut Crowd, pid, nr, args| {
            assert_eq!(c.call(pid, nr, args), Ok(0));
            let ends = c.load::<8>(pid);
            [ends[0], ends[4]].map(u64::from)
        };
        let pipe = (SYS_PIPE, [TEST_SCRATCH_VA, 0, 0, 0]);
        let sockets = |kind| (SYS_SOCKETPAIR, [1, kind as u64, 0, TEST_SCRATCH_VA]);
        let sigpipe = u64::from(SIGPIPE);
        let epipe = Err(Errno::EPIPE as i64);
        let pid = c.fork(1);
        c.handle(pid, &[SIGPIPE]);
        for (nr, args) in [pipe, sockets(SOCK_STREAM)] {
            let [reader, writer] = pair(&mut c, pid, nr, args);
            assert_eq!(c.write(pid, writer, b"x"), Ok(1));
            assert_eq!(c.call(pid, SYS_CLOSE, [reader, 0, 0, 0]), Ok(0));
            assert!(c.handled(pid).is_empty());
            assert_eq!(c.write(pid, writer, b"x"), epipe);
            assert_eq!(c.handled(pid), [sigpipe]);
            // Its message has a base and a length of 1.
            let iov = [TEST_SCRATCH_VA, 1].map(u64::to_le_bytes).concat();
            let iov = c.store(pid, &iov);
            assert_eq!(c.call(pid, SYS_WRITEV, [writer, iov, 1, 0]), epipe);
            assert_eq!(c.handled(pid), [sigpipe]);
            if nr == SYS_SOCKETPAIR {
                let mut args = [writer, TEST_SCRATCH_VA, 1, 0];
                assert_eq!(c.call(pid, SYS_SENDTO, args), epipe);
                assert_eq!(c.handled(pid), [sigpipe]);
                args[3] = MSG_NOSIGNAL.into();
                assert_eq!(c.call(pid, SYS_SENDTO, args), epipe);
                let mut message = [0; MSGHDR_SIZE];
                message[16..24].copy_from_slice(&TEST_SCRATCH_VA.to_le_bytes());
                let message = c.store(pid, &message);
                let args = [writer, message, MSG_NOSIGNAL.into(), 0];
                assert_eq!(c.call(pid, SYS_SENDMSG, args), epipe);
                assert!(c.handled(pid).is_empty());
                let args = [writer, message, 0, 0];
                assert_eq!(c.call(pid, SYS_SENDMSG, args), epipe);
                assert_eq!(c.handled(pid), [sigpipe]);
            }
            assert_eq!(c.call(pid, SYS_CLOSE, [writer, 0, 0, 0]), Ok(0));
        }

        // Datagrams don't have it.
        let (nr, args) = sockets(net_core::SOCK_DGRAM);
        let [_, writer] = pair(&mut c, pid, nr, args);
        assert_eq!(c.call(pid, SYS_SHUTDOWN, [writer, 1, 0, 0]), Ok(0));
        assert_eq!(c.write(pid, writer, b"x"), epipe);
        assert!(c.handled(pid).is_empty());

        // The reader can also go while the writer waits for room.
        let [reader, writer] = pair(&mut c, pid, pipe.0, pipe.1);
        let child = c.fork(pid);
        assert_eq!(c.call(child, SYS_CLOSE, [reader, 0, 0, 0]), Ok(0));
        let args = [writer, TEST_SCRATCH_VA, 4096, 0];
        let is_full = (0..64).any(|_| {
            c.start(child, SYS_WRITE, args);
            c.finish(child).is_none()
        });
        assert!(is_full);
        assert_eq!(c.call(pid, SYS_CLOSE, [reader, 0, 0, 0]), Ok(0));
        assert_eq!(c.finish(child), Some(epipe));
        assert_eq!(c.handled(child), [sigpipe]);

        // It ends a program that isn't prepared for it, but not init.
        let pid = c.fork(1);
        for (pid, result) in [(1, Some(epipe)), (pid, None)] {
            let [reader, writer] = pair(&mut c, pid, pipe.0, pipe.1);
            assert_eq!(c.call(pid, SYS_CLOSE, [reader, 0, 0, 0]), Ok(0));
            c.start(pid, SYS_WRITE, [writer, TEST_SCRATCH_VA, 1, 0]);
            assert_eq!(c.finish(pid), result);
        }
        assert_eq!(c.wait(1), Some((pid, SIGPIPE)));
    }

    #[test]
    fn a_shell_and_its_jobs_share_a_terminal() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        assert_eq!(c.ioctl(shell, 4, TIOCGPGRP, 0), Ok(shell));
        assert_eq!(c.ioctl(shell, 4, TIOCGSID, 0), Ok(shell));
        c.ignore(shell, SIGTTOU);
        let job = c.fork_job(shell);

        // A job in the background can't read.
        c.start_read(job, 4, 100);
        assert_eq!(c.finish_read(job), None);
        assert_eq!(c.wait(shell), Some((job, SIGTTIN << 8 | 0x7f)));
        assert_eq!(c.write(1, master, b"hi\n"), Ok(3));
        assert_eq!(c.read(1, master), Some(Ok(b"hi\r\n".to_vec())));

        // In the foreground, its read starts over.
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, job), Ok(job));
        let kill = [u64::from(job).wrapping_neg(), u64::from(SIGCONT), 0, 0];
        assert_eq!(c.call(shell, SYS_KILL, kill), Ok(0));
        assert_eq!(c.finish_read(job), Some(Ok(b"hi\n".to_vec())));
        c.start_read(job, 4, 100);
        assert_eq!(c.finish_read(job), None);
        assert_eq!(c.wait(shell), None);

        // The background can write.
        assert_eq!(c.write(shell, 4, b"hello\n"), Ok(6));
        assert_eq!(c.read(1, master), Some(Ok(b"hello\r\n".to_vec())));

        // Ctrl-C ends it.
        assert_eq!(c.write(1, master, b"\x03"), Ok(1));
        assert_eq!(c.finish(job), None);
        assert_eq!(c.wait(shell), Some((job, SIGINT)));
        assert_eq!(c.read(1, master), Some(Ok(b"^C".to_vec())));
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, shell), Ok(shell));

        // A read that waits goes on when there is input.
        c.start_read(shell, 4, 100);
        assert_eq!(c.finish_read(shell), None);
        assert_eq!(c.write(1, master, b"ls"), Ok(2));
        assert_eq!(c.finish_read(shell), None);
        assert_eq!(c.write(1, master, b"\n\x04"), Ok(2));
        assert_eq!(c.finish_read(shell), Some(Ok(b"ls\n".to_vec())));
        assert_eq!(c.read(shell, 4), Some(Ok(Vec::new())));
    }

    #[test]
    fn jobs_in_the_background_stop_if_they_change_the_terminal() {
        let mut c = Crowd::boot();
        let (_, shell) = c.open_shell();
        let (tcgets, tcsets) = (u64::from(TCGETS), u64::from(TCSETS));
        let job = c.fork_job(shell);
        let args = [4, tcgets, TEST_SCRATCH_VA, 0];
        assert_eq!(c.call(job, SYS_IOCTL, args), Ok(0));
        c.start(job, SYS_IOCTL, [4, tcsets, TEST_SCRATCH_VA, 0]);
        assert_eq!(c.finish(job), None);
        assert_eq!(c.wait(shell), Some((job, SIGTTOU << 8 | 0x7f)));
        // It still has no right to do so after SIGCONT.
        let cont = [job.into(), SIGCONT.into(), 0, 0];
        assert_eq!(c.call(shell, SYS_KILL, cont), Ok(0));
        assert_eq!(c.finish(job), None);
        assert_eq!(c.wait(shell), Some((job, SIGTTOU << 8 | 0x7f)));
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, job), Ok(job));
        assert_eq!(c.call(shell, SYS_KILL, cont), Ok(0));
        assert_eq!(c.finish(job), Some(Ok(0)));

        // A handler interrupts the call.
        c.ignore(shell, SIGTTOU);
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, shell), Ok(shell));
        c.handle(job, &[SIGTTOU, SIGTTIN]);
        assert_eq!(c.read(job, 4), Some(Err(Errno::EINTR as i64)));
        assert_eq!(c.handled(job), [u64::from(SIGTTIN)]);
        assert_eq!(c.ioctl(job, 4, TIOCSPGRP, job), Err(Errno::EINTR as i64));
        assert_eq!(c.handled(job), [u64::from(SIGTTOU)]);
        // Writing counts as a change only with this setting.
        assert_eq!(c.write(job, 4, b"x"), Ok(1));
        let mut settings = crate::line_discipline::Termios::default();
        settings.lflag |= crate::line_discipline::TOSTOP;
        let va = c.store(shell, &settings.to_bytes());
        assert_eq!(c.call(shell, SYS_IOCTL, [4, tcsets, va, 0]), Ok(0));
        assert_eq!(c.write(job, 4, b"x"), Err(Errno::EINTR as i64));
        assert_eq!(c.handled(job), [u64::from(SIGTTOU)]);
        // If the signal has no effect, a read fails, and a change happens.
        c.ignore(job, SIGTTIN);
        c.ignore(job, SIGTTOU);
        assert_eq!(c.read(job, 4), Some(Err(Errno::EIO as i64)));
        assert_eq!(c.ioctl(job, 4, TIOCSPGRP, job), Ok(job));
        // The shell has no parent in its session, so nobody could continue it.
        assert_eq!(c.read(shell, 4), Some(Err(Errno::EIO as i64)));
        assert_eq!(c.wait(shell), None);
    }

    #[test]
    fn closing_the_master_hangs_up() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        c.handle(shell, &[SIGHUP, SIGCONT, SIGTTOU]);
        let job = c.fork_job(shell);
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, job), Ok(job));
        c.start_read(job, 4, 100);
        assert_eq!(c.finish(job), None);
        assert_eq!(c.open(1, "/dev/pts/0", O_NOCTTY).map(|_| ()), Ok(()));
        assert_eq!(c.call(1, SYS_CLOSE, [master, 0, 0, 0]), Ok(0));

        // Only the leader of the session gets signals.
        assert_eq!(c.finish_read(job), Some(Ok(Vec::new())));
        assert!(c.handled(job).is_empty());
        let (hup, cont) = (u64::from(SIGHUP), u64::from(SIGCONT));
        assert_eq!(c.handled(shell), [hup, cont]);
        let eio = Err(Errno::EIO as i64);
        for pid in [shell, job] {
            assert_eq!(c.read(pid, 4), Some(Ok(Vec::new())));
            assert_eq!(c.write(pid, 4, b"x"), eio);
            assert_eq!(c.write(pid, 4, b""), eio);
            assert_eq!(c.ioctl(pid, 4, TIOCGPGRP, 0), Err(Errno::EIO as i64));
            let gone = Err(Errno::ENXIO as i64);
            assert_eq!(c.open(pid, "/dev/tty", 0), gone);
        }
        let gone = Err(Errno::ENOENT as i64);
        assert_eq!(c.open(shell, "/dev/pts/0", 0), gone);

        // The number is in use as long as there are open files.
        let other = c.open(1, "/dev/ptmx", 0).unwrap();
        assert_eq!(c.ioctl(1, other, TIOCGPTN, 0), Ok(1));
        // The end of the leader tells the group that was in the foreground.
        c.start(shell, SYS_EXIT_GROUP, [0; 4]);
        c.finish(1);
        assert_eq!(c.wait(1), Some((shell, 0)));
        assert_eq!(c.handled(job), [hup, cont]);
        c.start(job, SYS_EXIT_GROUP, [0; 4]);
        c.finish(1);
        assert_eq!(c.wait(1), Some((job, 0)));
        assert!(!c.kernel.events.ptys.is_empty());
    }

    #[test]
    fn the_end_of_a_session_frees_its_terminal() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        c.ignore(shell, SIGTTOU);
        let job = c.fork_job(shell);
        c.handle(job, &[SIGHUP]);
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, job), Ok(job));
        let other = c.fork(1);
        assert_eq!(c.call(other, SYS_CLOSE, [master, 0, 0, 0]), Ok(0));
        assert_eq!(c.call(other, SYS_SETSID, [0; 4]), Ok(other.into()));

        // The terminal of one session is not available to another one, except by force.
        let slave = c.open(other, "/dev/pts/0", 0).unwrap();
        let enotty = Err(Errno::ENOTTY as i64);
        assert_eq!(c.ioctl(other, slave, TIOCGPGRP, 0), enotty);
        let set = |arg| [slave, u64::from(TIOCSCTTY), arg, 0];
        let eperm = Err(Errno::EPERM as i64);
        assert_eq!(c.call(other, SYS_IOCTL, set(0)), eperm);

        c.start(shell, SYS_EXIT_GROUP, [0; 4]);
        c.finish(1);
        assert_eq!(c.wait(1), Some((shell, 0)));
        assert_eq!(c.handled(job), [u64::from(SIGHUP)]);
        assert_eq!(c.ioctl(job, 4, TIOCGPGRP, 0), enotty);
        assert_eq!(c.ioctl(1, master, TIOCGPGRP, 9), Ok(0));
        assert_eq!(c.call(other, SYS_IOCTL, set(0)), Ok(0));
        assert_eq!(c.ioctl(other, slave, TIOCGPGRP, 0), Ok(other));
        // Files stay open, but others can't use the terminal any more after TIOCNOTTY.
        let give_up = [slave, u64::from(TIOCNOTTY), 0, 0];
        c.handle(other, &[SIGHUP, SIGCONT]);
        assert_eq!(c.call(other, SYS_IOCTL, give_up), Ok(0));
        assert_eq!(c.handled(other), [SIGHUP, SIGCONT].map(u64::from));
        assert_eq!(c.ioctl(other, slave, TIOCGPGRP, 0), enotty);
        assert_eq!(c.write(other, slave, b"x"), Ok(1));
    }

    #[test]
    fn terminals_wake_those_who_wait() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        c.handle(shell, &[SIGINT]);
        let pollfd = |fd: u64, events: u8| {
            let mut raw = [0; 8];
            raw[0] = fd as u8;
            raw[4] = events;
            raw
        };
        let poll = [TEST_SCRATCH_VA, 1, u64::MAX, 0];

        // The shell waits for input, and init for output.
        c.store(shell, &pollfd(4, 1));
        c.start(shell, SYS_POLL, poll);
        assert_eq!(c.finish(shell), None);
        assert_eq!(c.write(1, master, b"a"), Ok(1));
        assert_eq!(c.finish(shell), None);
        assert_eq!(c.write(1, master, b"\n"), Ok(1));
        assert_eq!(c.finish(shell), Some(Ok(1)));
        assert_eq!(c.load::<8>(shell)[6..], [1, 0]);
        assert_eq!(c.read(1, master), Some(Ok(b"a\r\n".to_vec())));
        c.start_read(1, master, 100);
        assert_eq!(c.finish_read(1), None);
        assert_eq!(c.write(shell, 4, b"b"), Ok(1));
        assert_eq!(c.finish_read(1), Some(Ok(b"b".to_vec())));

        // A write waits for room, and says how much it has written when a signal comes.
        assert_eq!(c.read(shell, 4), Some(Ok(b"a\n".to_vec())));
        let big = 3 * PAGE_SIZE;
        let map = [0, 2 * big, 3, 0x22];
        let va = c.call(shell, SYS_MMAP, map).unwrap();
        assert_eq!(c.call(shell, SYS_WRITE, [4, va, 4096, 0]), Ok(4096));
        c.start(shell, SYS_WRITE, [4, va, big, 0]);
        assert_eq!(c.finish(shell), None);
        let mut total = 0;
        while c.finish(shell).is_none() {
            total += c.read(1, master).unwrap().unwrap().len();
        }
        assert!(total > 200);
        c.start(shell, SYS_WRITE, [4, va, big, 0]);
        assert_eq!(c.finish(shell), None);
        assert_eq!(c.write(1, master, b"\x03"), Ok(1));
        let written = c.finish(shell).unwrap().unwrap();
        assert!(written > 0 && written < big, "{written}");
        assert_eq!(c.handled(shell), [u64::from(SIGINT)]);

        // The last slave closes while init waits.
        loop {
            c.start_read(1, master, 256);
            match c.finish_read(1) {
                Some(read) => drop(read.unwrap()),
                None => break,
            }
        }
        c.call(shell, SYS_CLOSE, [4, 0, 0, 0]).unwrap();
        assert_eq!(c.finish_read(1), Some(Err(Errno::EIO as i64)));
        c.store(1, &pollfd(master, 1));
        assert_eq!(c.call(1, SYS_POLL, poll), Ok(1));
        assert_eq!(c.load::<8>(1)[6..], [0x10, 0]);
        let slave = c.open(shell, "/dev/pts/0", 0).unwrap();
        c.store(1, &pollfd(master, 1));
        c.start(1, SYS_POLL, poll);
        assert_eq!(c.finish(1), None);
        assert_eq!(c.write(shell, slave, b"x"), Ok(1));
        assert_eq!(c.finish(1), Some(Ok(1)));
    }

    #[test]
    fn terminals_are_files_in_dev() {
        let mut p = Stepped::boot(&[]);
        let open = |p: &mut Stepped, path: &str, flags: u32| {
            let path = p.path(0, path);
            p.call(SYS_OPEN, &[path, u64::from(flags), 0])
        };
        let ioctl = |p: &mut Stepped, fd: u64, cmd: u32, arg: u32| {
            p.store(TEST_SCRATCH_VA + 512, &arg.to_le_bytes()).unwrap();
            p.call(SYS_IOCTL, &[fd, cmd.into(), TEST_SCRATCH_VA + 512])?;
            let word = p.load(TEST_SCRATCH_VA + 512, 4).unwrap();
            Ok::<u32, i64>(u32::from_le_bytes(word.try_into().unwrap()))
        };
        assert_eq!(open(&mut p, "/dev/tty", O_RDWR), err(Errno::ENXIO));
        assert_eq!(open(&mut p, "/dev/pts/0", O_RDWR), err(Errno::ENOENT));
        for (flags, errno) in [
            (3, Errno::EINVAL),
            (O_CREAT | O_EXCL, Errno::EEXIST),
            (O_DIRECTORY, Errno::ENOTDIR),
        ] {
            assert_eq!(open(&mut p, "/dev/ptmx", flags), err(errno));
        }
        let master = open(&mut p, "/dev/ptmx", O_RDWR | O_NOCTTY).unwrap();
        assert_eq!(ioctl(&mut p, master, TIOCGPTN, 9), Ok(0));

        // Nobody can open the slave until the master allows that.
        assert_eq!(ioctl(&mut p, master, TIOCGPTLCK, 9), Ok(1));
        assert_eq!(open(&mut p, "/dev/pts/0", O_RDWR), err(Errno::EIO));
        let peer = [master, TIOCGPTPEER.into(), O_RDWR.into()];
        assert_eq!(p.call(SYS_IOCTL, &peer), err(Errno::EIO));
        assert_eq!(ioctl(&mut p, master, TIOCSPTLCK, 0), Ok(0));
        let flags = O_RDWR | O_NOCTTY | O_CLOEXEC;
        let slave = open(&mut p, "/dev/pts/0", flags).unwrap();
        assert_eq!(p.call(SYS_FCNTL, &[slave, 1]), Ok(1));
        assert_eq!(p.call(SYS_IOCTL, &peer), Ok(slave + 1));
        assert_eq!(p.call(SYS_CLOSE, &[slave + 1]), Ok(0));

        // `ttyname` compares the files that it finds with the open one.
        let stat = TEST_SCRATCH_VA + 1024;
        let stats = |p: &mut Stepped, nr: u64, file: u64| {
            assert_eq!(p.call(nr, &[file, stat]), Ok(0));
            p.load(stat, STAT_SIZE_BYTES).unwrap()
        };
        let link = p.path(0, "/proc/self/fd/4");
        assert_eq!(slave, 4);
        let target = TEST_SCRATCH_VA + 512;
        assert_eq!(p.call(SYS_READLINK, &[link, target, 64]), Ok(10));
        assert_eq!(p.load(target, 10).unwrap(), b"/dev/pts/0");
        let of_file = stats(&mut p, SYS_FSTAT, slave);
        let path = p.path(0, "/dev/pts/0");
        assert_eq!(stats(&mut p, SYS_STAT, path), of_file);
        let word =
            |stat: &[u8], at: usize| u32::from_le_bytes(stat[at..at + 4].try_into().unwrap());
        assert_eq!(word(&of_file, 24), 0o020_620);
        assert_eq!(word(&of_file, 40), 136 << 8);
        let of_master = stats(&mut p, SYS_FSTAT, master);
        assert_eq!(word(&of_master, 40), 5 << 8 | 2);
        assert_eq!(p.call(SYS_LSEEK, &[slave, 0, 0]), err(Errno::ESPIPE));

        // `grantpt`, `mesg` and `sudo` change who can use it.
        assert_eq!(p.call(SYS_CHMOD, &[path, 0o600]), Ok(0));
        assert_eq!(p.call(SYS_CHOWN, &[path, 7, 8]), Ok(0));
        let changed = stats(&mut p, SYS_FSTAT, slave);
        assert_eq!([24, 28, 32].map(|at| word(&changed, at)), [0o020_600, 7, 8]);
        assert_eq!(p.call(SYS_FCHMOD, &[slave, 0o622]), Ok(0));
        let same = u64::from(u32::MAX);
        assert_eq!(p.call(SYS_FCHOWN, &[slave, 9, same]), Ok(0));
        let empty = p.path(1, "");
        let args = [slave, empty, same, 5, AT_EMPTY_PATH.into()];
        assert_eq!(p.call(SYS_FCHOWNAT, &args), Ok(0));
        let statx = [
            slave,
            empty,
            AT_EMPTY_PATH.into(),
            STATX_BASIC_STATS.into(),
            stat,
        ];
        assert_eq!(p.call(SYS_STATX, &statx), Ok(0));
        let changed = p.load(stat, STATX_SIZE_BYTES).unwrap();
        let (uid, gid, mode) = (word(&changed, 20), word(&changed, 24), word(&changed, 28));
        assert_eq!((uid, gid, mode & 0xffff), (9, 5, 0o020_622));
        // The mode of the other files stays.
        let ptmx = p.path(0, "/dev/ptmx");
        assert!(p.call(SYS_CHMOD, &[ptmx, 0]).is_err());

        // The list shows the terminals that there are.
        let list = |p: &mut Stepped| {
            let dir = open(p, "/dev/pts", O_DIRECTORY).unwrap();
            let len = p.call(SYS_GETDENTS64, &[dir, stat, 1024]).unwrap() as usize;
            assert_eq!(p.call(SYS_CLOSE, &[dir]), Ok(0));
            let entries = p.load(stat, len).unwrap();
            let mut names = Vec::new();
            let mut rest = &entries[..];
            while !rest.is_empty() {
                let len = usize::from(rest[16]);
                let name = rest[19..len].split(|&b| b == 0).next().unwrap();
                names.push(std::string::String::from_utf8(name.into()).unwrap());
                rest = &rest[len..];
            }
            names
        };
        assert_eq!(list(&mut p), [".", "..", "ptmx", "0"]);

        // There are at most as many as `MAX_PTYS`, and a failed open leaves nothing behind.
        let mut last = slave;
        for _ in 1..MAX_PTYS {
            last = open(&mut p, "/dev/ptmx", O_RDWR).unwrap();
        }
        assert_eq!(open(&mut p, "/dev/ptmx", O_RDWR), err(Errno::ENOSPC));
        assert_eq!(p.call(SYS_CLOSE, &[last]), Ok(0));
        while p.call(SYS_DUP, &[0]).is_ok() {}
        assert_eq!(open(&mut p, "/dev/ptmx", O_RDWR), err(Errno::EMFILE));
        assert_eq!(open(&mut p, "/dev/pts/0", O_RDWR), err(Errno::EMFILE));
        for fd in slave..last {
            assert_eq!(p.call(SYS_CLOSE, &[fd]), Ok(0));
        }
        assert_eq!(list(&mut p), [".", "..", "ptmx", "0"]);
        assert_eq!(p.call(SYS_CLOSE, &[master]), Ok(0));
        assert_eq!(list(&mut p), [".", "..", "ptmx"]);
        assert!(p.kernel.events.ptys.is_empty());
    }

    #[test]
    fn processes_can_find_out_their_terminal() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        let stat = |c: &mut Crowd, pid: u32| {
            let path = c.store(pid, b"/proc/self/stat\0");
            let fd = c.call(pid, SYS_OPEN, [path, 0, 0, 0]).unwrap();
            let text = c.read(pid, fd).unwrap().unwrap();
            c.call(pid, SYS_CLOSE, [fd, 0, 0, 0]).unwrap();
            let text = std::string::String::from_utf8(text).unwrap();
            let fields = text.rsplit(") ").next().unwrap().split(' ');
            let numbers = fields.skip(4).take(2).map(|n| n.parse::<i32>().unwrap());
            numbers.collect::<Vec<_>>()
        };
        assert_eq!(stat(&mut c, 1), [0, -1]);
        assert_eq!(stat(&mut c, shell), [136 << 8, shell as i32]);
        let job = c.fork_job(shell);
        assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, job), Ok(job));
        assert_eq!(stat(&mut c, job), [136 << 8, job as i32]);

        let tty = c.open(job, "/dev/tty", 0).unwrap();
        assert_eq!(c.write(job, tty, b"x"), Ok(1));
        assert_eq!(c.read(1, master), Some(Ok(b"x".to_vec())));
        // A new session has none.
        let other = c.fork(job);
        assert_eq!(c.call(other, SYS_SETSID, [0; 4]), Ok(other.into()));
        assert_eq!(c.open(other, "/dev/tty", 0), Err(Errno::ENXIO as i64));
        assert_eq!(stat(&mut c, other), [0, -1]);
        assert_eq!(c.ioctl(other, 4, TIOCGPGRP, 0), Err(Errno::ENOTTY as i64));
        // The open files still work.
        assert_eq!(c.write(other, tty, b"y"), Ok(1));
        assert_eq!(c.read(1, master), Some(Ok(b"y".to_vec())));
    }

    #[test]
    fn a_read_ends_after_the_time_between_bytes() {
        let mut settings = crate::line_discipline::Termios {
            lflag: 0,
            ..Default::default()
        };
        // VTIME and VMIN
        settings.cc[5] = 2;
        settings.cc[6] = 0;
        let timed = settings.to_bytes();
        settings.cc[6] = 3;
        let between = settings.to_bytes();
        let (data, [ptmx, pts, unlock, timed, between, buf]) = script_data([
            b"/dev/ptmx\0",
            b"/dev/pts/0\0",
            &[0; 4],
            &timed,
            &between,
            b"abcd",
        ]);
        let set = u64::from(TCSETS);
        let end = run_script(
            &data,
            vec![
                (SYS_OPEN, [ptmx, 2, 0, 0], Ok(3)),
                (SYS_IOCTL, [3, TIOCSPTLCK.into(), unlock, 0], Ok(0)),
                (SYS_OPEN, [pts, 2, 0, 0], Ok(4)),
                // The time runs from the start of the read.
                (SYS_IOCTL, [4, set, timed, 0], Ok(0)),
                (SYS_READ, [4, buf, 4, 0], Ok(0)),
                (SYS_WRITE, [3, buf, 2, 0], Ok(2)),
                (SYS_READ, [4, buf, 4, 0], Ok(2)),
                // With a minimum, it runs from each byte. This read asks for less than that.
                (SYS_IOCTL, [4, set, between, 0], Ok(0)),
                (SYS_WRITE, [3, buf, 2, 0], Ok(2)),
                (SYS_READ, [4, buf, 4, 0], Ok(2)),
                (SYS_WRITE, [3, buf, 4, 0], Ok(4)),
                (SYS_READ, [4, buf, 4, 0], Ok(4)),
                (SYS_WRITE, [3, buf, 2, 0], Ok(2)),
                (SYS_READ, [4, buf, 1, 0], Ok(1)),
            ],
        );
        assert_eq!(end.now_ns, 400_000_000);
    }

    #[test]
    fn calls_on_terminals_check_their_arguments() {
        let mut c = Crowd::boot();
        let (master, shell) = c.open_shell();
        let call = |c: &mut Crowd, pid: u32, fd: u64, cmd: u32, arg: u64| {
            c.call(pid, SYS_IOCTL, [fd, cmd.into(), arg, 0])
        };
        // The numbers of groups and of the terminal.
        for (group, errno) in [
            (u32::MAX, Errno::EINVAL),
            (0, Errno::ESRCH),
            (999, Errno::ESRCH),
            (1, Errno::EPERM),
        ] {
            assert_eq!(c.ioctl(shell, 4, TIOCSPGRP, group), err(errno));
        }
        assert_eq!(c.ioctl(1, master, TIOCSPGRP, 1), err(Errno::ENOTTY));
        assert_eq!(c.ioctl(1, master, TIOCGPGRP, 0), Ok(shell));
        assert_eq!(c.ioctl(1, master, TIOCGDEV, 0), Ok(136 << 8));
        for cmd in [TIOCGPTN, TIOCSPTLCK, TIOCGPTLCK, TIOCPKT, TIOCGPKT] {
            assert_eq!(c.ioctl(shell, 4, cmd, 0), err(Errno::ENOTTY));
        }
        assert_eq!(c.ioctl(shell, 4, 0x5499, 0), err(Errno::ENOTTY));
        assert_eq!(call(&mut c, shell, 4, TCGETS, 8), err(Errno::EFAULT));
        assert_eq!(call(&mut c, shell, 4, TCFLSH, 3), err(Errno::EINVAL));
        assert_eq!(call(&mut c, shell, 4, TCXONC, 4), err(Errno::EINVAL));
        assert_eq!(c.ioctl(shell, 4, TIOCSETD, 1), err(Errno::EINVAL));
        assert_eq!(c.ioctl(shell, 4, TIOCGETD, 1), Ok(0));

        // A change of the window size reaches the foreground group.
        c.handle(shell, &[SIGWINCH, SIGINT]);
        let size = [24u16, 80, 0, 0].map(u16::to_le_bytes).concat();
        let va = c.store(1, &size);
        for _ in 0..2 {
            assert_eq!(call(&mut c, 1, master, TIOCSWINSZ, va), Ok(0));
        }
        c.finish(1);
        assert_eq!(c.handled(shell), [u64::from(SIGWINCH)]);
        assert_eq!(call(&mut c, shell, 4, TIOCGWINSZ, va), Ok(0));
        assert_eq!(c.load::<8>(shell)[..], size);
        assert_eq!(call(&mut c, 1, master, TIOCSIG, 9), err(Errno::EINVAL));
        assert_eq!(call(&mut c, 1, master, TIOCSIG, SIGINT.into()), Ok(0));
        c.finish(1);
        assert_eq!(c.handled(shell), [u64::from(SIGINT)]);

        // Input and output.
        assert_eq!(c.write(1, master, b"ab\ncd"), Ok(5));
        assert_eq!(c.ioctl(shell, 4, TIOCINQ, 0), Ok(3));
        assert_eq!(c.ioctl(1, master, TIOCINQ, 0), Ok(6));
        assert_eq!(call(&mut c, shell, 4, TCFLSH, 2), Ok(0));
        assert_eq!(c.ioctl(shell, 4, TIOCINQ, 0), Ok(0));
        assert_eq!(call(&mut c, 1, master, TCFLSH, 0), Ok(0));
        assert_eq!(c.ioctl(1, master, TIOCINQ, 0), Ok(0));
        assert_eq!(c.ioctl(shell, 4, TIOCSTI, b'\n'.into()), Ok(b'\n'.into()));
        assert_eq!(c.read(shell, 4), Some(Ok(b"\n".to_vec())));
        assert_eq!(c.read(1, master), Some(Ok(b"\r\n".to_vec())));

        // While the output is stopped, a write waits.
        assert_eq!(call(&mut c, shell, 4, TCXONC, 0), Ok(0));
        c.store(shell, b"x");
        c.start(shell, SYS_WRITE, [4, TEST_SCRATCH_VA, 1, 0]);
        assert_eq!(c.finish(shell), None);
        assert_eq!(c.write(1, master, b"\x03"), Ok(1));
        assert_eq!(c.finish(shell), Some(err(Errno::EINTR)));
        assert_eq!(c.handled(shell), [u64::from(SIGINT)]);
        assert_eq!(call(&mut c, shell, 4, TCXONC, 1), Ok(0));
        // The echo of the key goes out with the next output.
        assert_eq!(c.write(shell, 4, b"x"), Ok(1));
        assert_eq!(c.read(1, master), Some(Ok(b"^Cx".to_vec())));
        // The master can stop its own output too.
        assert_eq!(call(&mut c, 1, master, TCXONC, 0), Ok(0));
        c.store(1, b"y\n");
        c.start(1, SYS_WRITE, [master, TEST_SCRATCH_VA, 2, 0]);
        assert_eq!(c.finish(1), None);
        let child = c.fork(shell);
        assert_eq!(c.open(child, "/dev/ptmx", 0), Ok(3));
        // Two programs with the same end: only one gets the status of `TIOCPKT`.
        assert_eq!(c.ioctl(child, 3, TIOCPKT, 1), Ok(1));
        assert_eq!(c.ioctl(child, 3, TIOCGPKT, 0), Ok(1));

        // Only privileged processes can open an exclusive terminal again.
        assert_eq!(call(&mut c, shell, 4, TIOCEXCL, 0), Ok(0));
        assert_eq!(c.ioctl(shell, 4, TIOCGEXCL, 0), Ok(1));
        assert!(c.open(shell, "/dev/pts/0", 0).is_ok());
        let ids = [1000; 4];
        assert_eq!(c.call(child, SYS_SETRESUID, ids), Ok(0));
        assert_eq!(c.open(child, "/dev/pts/0", 0), err(Errno::EBUSY));
        assert_eq!(call(&mut c, shell, 4, TIOCNXCL, 0), Ok(0));
        assert!(c.open(child, "/dev/pts/0", 0).is_ok());
        assert_eq!(c.ioctl(child, 4, TIOCSTI, 0), err(Errno::EIO));
    }

    #[test]
    fn a_handler_with_sa_restart_restarts_most_calls() {
        const RESTART: u64 = 14;
        const NO_RESTART: u64 = 34;
        let mut restart = script_sigaction();
        let flags = crate::signals::SA_RESTORER | crate::signals::SA_RESTART;
        restart[8..16].copy_from_slice(&flags.to_le_bytes());
        let mut event = [0u8; SIGEVENT_SIZE];
        event[8..12].copy_from_slice(&(NO_RESTART as i32).to_le_bytes());
        let after = |ns| ITimerSpec {
            it_interval: TimeSpec::ZERO,
            it_value: TimeSpec::from_ns(ns),
        };
        let mut first = after(5_000_000);
        first.it_value.tv_nsec /= 1_000;
        let (data, [restart, act, event, first, second, nap, zero, out, fds]) = script_data([
            &restart,
            &script_sigaction(),
            &event,
            &first.to_le_bytes(),
            &after(9_000_000).to_le_bytes(),
            &TimeSpec::from_ns(20_000_000).to_le_bytes(),
            &[0; 8],
            &[0; 8],
            &[0; 8],
        ]);
        let mut calls = vec![
            (SYS_RT_SIGACTION, [RESTART, restart, 0, 8], Ok(0)),
            (SYS_RT_SIGACTION, [NO_RESTART, act, 0, 8], Ok(0)),
            (SYS_TIMER_CREATE, [1, event, out, 0], Ok(0)),
            (SYS_PIPE2, [fds, 0, 0, 0], Ok(0)),
        ];
        // `RESTART` comes after 5 ms, and `NO_RESTART` after 9 ms.
        let restarts = [
            (SYS_READ, [3, out, 1, 0]),
            (SYS_FUTEX, [zero, u64::from(FUTEX_WAIT), 0, 0]),
        ];
        let ends = [
            (SYS_FUTEX, [zero, u64::from(FUTEX_WAIT), 0, nap]),
            (SYS_NANOSLEEP, [nap, 0, 0, 0]),
            (SYS_POLL, [0, 0, 1_000, 0]),
            (SYS_PAUSE, [0; 4]),
        ];
        for (nr, args) in restarts.into_iter().chain(ends) {
            calls.push((SYS_SETITIMER, [0, first, 0, 0], Ok(0)));
            calls.push((SYS_TIMER_SETTIME, [0, 0, second, 0], Ok(0)));
            calls.push((nr, args, Err(Errno::EINTR)));
            calls.push((COMPUTE, [2, 0, 0, 0], Ok(0)));
        }
        let mut signals = 0;
        for call in calls.iter_mut().filter(|call| call.0 == COMPUTE) {
            signals += 2;
            call.1[0] = signals;
        }
        let end = run_script(&data, calls);
        assert_eq!(end.handled, [RESTART, NO_RESTART].repeat(6));
        assert_eq!(end.restarted, restarts.map(|(nr, _)| nr));
    }

    #[test]
    fn a_timer_interrupts_a_program_that_makes_no_system_calls() {
        let period = ITimerSpec {
            it_interval: TimeSpec::new(0, 30_000),
            it_value: TimeSpec::new(0, 5_000),
        };
        let (data, [act, period]) = script_data([&script_sigaction(), &period.to_le_bytes()]);
        let end = run_script(
            &data,
            vec![
                (SYS_RT_SIGACTION, [14, act, 0, 8], Ok(0)),
                (SYS_SETITIMER, [0, period, 0, 0], Ok(0)),
                (COMPUTE, [3, 0, 0, 0], Ok(0)),
            ],
        );
        assert_eq!(end.handled, [14; 3]);
        let late_ns = end.now_ns - 65_000_000;
        assert!(late_ns <= DEFAULT_QUANTUM_NS, "{late_ns} ns late");
    }

    #[test]
    fn posix_timers_queue_signals_with_their_value_and_overruns() {
        let mut event = [0u8; SIGEVENT_SIZE];
        event[..8].copy_from_slice(&0x1234_5678_9ABCu64.to_le_bytes());
        event[8..12].copy_from_slice(&34i32.to_le_bytes());
        let mut bad_event = event;
        bad_event[12] = 9;
        let every_ms = ITimerSpec {
            it_interval: TimeSpec::from_ns(1_000_000),
            it_value: TimeSpec::from_ns(1_000_000),
        };
        let set = SigSet::from_signal(34).union(SigSet::from_signal(14));
        let (data, [event, bad_event, spec, set, nap, ids, info, left]) = script_data([
            &event,
            &bad_event,
            &every_ms.to_le_bytes(),
            &set.to_le_bytes(),
            &TimeSpec::from_ns(3_500_000).to_le_bytes(),
            &[0xAA; 8],
            &[0; 256],
            &[0; 64],
        ]);
        let end = run_script(
            &data,
            vec![
                (SYS_RT_SIGPROCMASK, [0, set, 0, 8], Ok(0)),
                (SYS_TIMER_CREATE, [1, event, ids, 0], Ok(0)),
                (SYS_TIMER_CREATE, [0, 0, ids + 4, 0], Ok(0)),
                (SYS_TIMER_CREATE, [1, bad_event, ids, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_CREATE, [2, event, ids, 0], Err(Errno::EOPNOTSUPP)),
                (SYS_TIMER_CREATE, [77, event, ids, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_CREATE, [1, event, 8, 0], Err(Errno::EFAULT)),
                (SYS_TIMER_SETTIME, [0, 0, spec, left], Ok(0)),
                (SYS_TIMER_GETTIME, [0, left + 32, 0, 0], Ok(0)),
                // It fires at 1, 2 and 3 ms, and one signal stands for all three.
                (SYS_NANOSLEEP, [nap, 0, 0, 0], Ok(0)),
                (SYS_RT_SIGTIMEDWAIT, [set, info, 0, 8], Ok(34)),
                (SYS_TIMER_GETOVERRUN, [0, 0, 0, 0], Ok(2)),
                // The next one, at 4 ms, ends a wait.
                (SYS_RT_SIGTIMEDWAIT, [set, info + 128, 0, 8], Ok(34)),
                (SYS_TIMER_GETOVERRUN, [0, 0, 0, 0], Ok(0)),
                (SYS_TIMER_DELETE, [0, 0, 0, 0], Ok(0)),
                (SYS_TIMER_DELETE, [0, 0, 0, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_GETTIME, [0, left, 0, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_SETTIME, [0, 0, spec, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_SETTIME, [1, 0, 0, 0], Err(Errno::EINVAL)),
                (SYS_TIMER_GETOVERRUN, [5, 0, 0, 0], Err(Errno::EINVAL)),
                (SYS_RT_SIGTIMEDWAIT, [set, 0, nap, 8], Err(Errno::EAGAIN)),
            ],
        );
        assert!(end.handled.is_empty());
        assert_eq!(end.now_ns, 7_500_000);
        assert_eq!(end.read(ids, 8), [0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(end.read(left, 32), [0; 32]);
        assert_eq!(end.read(left + 32, 32), every_ms.to_le_bytes());
        for (va, overrun) in [(info, 2), (info + 128, 0)] {
            let raw: [u8; 128] = end.read(va, 128).try_into().unwrap();
            let expected = SigInfo::for_timer(34, 0, overrun, 0x1234_5678_9ABC);
            assert_eq!(raw, expected.to_le_bytes());
        }
    }

    #[test]
    fn rt_sigsuspend_ends_only_for_a_signal_that_does_something() {
        let blocked = SigSet::from_signal(14).union(SigSet::from_signal(17));
        let (data, [act, blocked, empty, soon, out]) = script_data([
            &script_sigaction(),
            &blocked.to_le_bytes(),
            &[0; 8],
            &[[0; 24].as_slice(), &5_000u64.to_le_bytes()].concat(),
            &[0xAA; 32],
        ]);
        let end = run_script(
            &data,
            vec![
                (SYS_RT_SIGACTION, [14, act, 0, 8], Ok(0)),
                (SYS_RT_SIGPROCMASK, [0, blocked, 0, 8], Ok(0)),
                // SIGCHLD is ignored by default, but it stays pending while it is blocked.
                (SYS_TKILL, [1, 17, 0, 0], Ok(0)),
                (SYS_RT_SIGPENDING, [out, 8, 0, 0], Ok(0)),
                (SYS_SETITIMER, [0, soon, 0, 0], Ok(0)),
                (SYS_RT_SIGSUSPEND, [empty, 8, 0, 0], Err(Errno::EINTR)),
                (SYS_RT_SIGPENDING, [out + 8, 8, 0, 0], Ok(0)),
                (SYS_RT_SIGPROCMASK, [0, 0, out + 16, 8], Ok(0)),
                // Now SIGALRM is pending before the wait starts.
                (SYS_TKILL, [1, 14, 0, 0], Ok(0)),
                (SYS_RT_SIGSUSPEND, [empty, 8, 0, 0], Err(Errno::EINTR)),
                (SYS_RT_SIGPROCMASK, [0, 0, out + 24, 8], Ok(0)),
                (SYS_RT_SIGSUSPEND, [empty, 4, 0, 0], Err(Errno::EINVAL)),
                (SYS_RT_SIGSUSPEND, [8, 8, 0, 0], Err(Errno::EFAULT)),
                (SYS_RT_SIGPENDING, [out, 9, 0, 0], Err(Errno::EINVAL)),
                (SYS_RT_SIGTIMEDWAIT, [empty, 0, 0, 4], Err(Errno::EINVAL)),
            ],
        );
        assert_eq!(end.handled, [14, 14]);
        assert_eq!(end.now_ns, 5_000_000);
        let masks = end.read(out, 32).as_chunks::<8>().0;
        let expected = [
            SigSet::from_signal(17),
            SigSet::EMPTY,
            SigSet::from_raw((1 << 13) | (1 << 16)),
            SigSet::from_raw((1 << 13) | (1 << 16)),
        ];
        for (mask, expected) in masks.iter().zip(expected) {
            assert_eq!(SigSet::from_le_bytes(*mask), expected);
        }
    }

    #[test]
    fn unix_socket_calls_wait_for_each_other() {
        let mut c = Crowd::boot();
        let pair = [1, SOCK_STREAM as u64, 0, TEST_SCRATCH_VA];
        assert_eq!(c.call(1, SYS_SOCKETPAIR, pair), Ok(0));
        let ends = c.load::<8>(1);
        let [reader, writer] = [ends[0], ends[4]].map(u64::from);
        let child = c.fork(1);
        let mut action = script_sigaction();
        action[8..16].copy_from_slice(&(SA_RESTORER | SA_RESTART).to_le_bytes());
        let action = c.store(child, &action);
        let args = [SIGUSR1.into(), action, 0, 8];
        assert_eq!(c.call(child, SYS_RT_SIGACTION, args), Ok(0));
        c.start_read(child, reader, 256);
        assert_eq!(c.finish(child), None);
        let kill = [child.into(), SIGUSR1.into(), 0, 0];
        assert_eq!(c.call(1, SYS_KILL, kill), Ok(0));
        assert_eq!(c.finish(child), None);
        assert_eq!(c.handled(child), [u64::from(SIGUSR1)]);
        assert_eq!(c.write(1, writer, b"hello"), Ok(5));
        assert_eq!(c.finish_read(child), Some(Ok(b"hello".to_vec())));

        // The first part of a long message wakes the reader, and the reader the writer.
        const LEN: u64 = 0x5_0000;
        let map = [TEST_SCRATCH_VA + 0x10_0000, LEN, 3, MAP_PRIVATE_ANON_FIXED];
        for pid in [1, child] {
            assert_eq!(c.call(pid, SYS_MMAP, map), Ok(map[0]));
        }
        c.start(child, SYS_READ, [reader, map[0], LEN, 0]);
        assert_eq!(c.finish(child), None);
        c.start(1, SYS_WRITE, [writer, map[0], LEN, 0]);
        let first = c.finish(child).unwrap().unwrap();
        assert!(first < LEN);
        let rest = [reader, map[0], LEN - first, 0x100];
        assert_eq!(c.call(child, SYS_RECVFROM, rest), Ok(LEN - first));
        assert_eq!(c.finish(1), Some(Ok(LEN)));
    }

    #[test]
    fn several_messages_go_in_one_call() {
        let mut c = Crowd::boot();
        let again = Err(Errno::EAGAIN as i64);
        let dont_wait = u64::from(crate::socket_syscalls::MSG_DONTWAIT);
        for (family, kind) in [(1, SOCK_DGRAM), (1, SOCK_SEQPACKET), (2, SOCK_DGRAM)] {
            let [a, b] = if family == 1 {
                c.socket_pair(1, kind)
            } else {
                c.udp_pair(1)
            };
            let va = c.store_batch(1, &[b"one", b"", b"three"]);
            assert_eq!(c.call(1, SYS_SENDMMSG, [a, va, 3, 0]), Ok(3));
            assert_eq!(c.batch_lens(1), [3, 0, 5, 77]);
            assert_eq!(c.call(1, SYS_SENDMMSG, [a, va, 0, 0]), Ok(0));
            let va = c.store_batch(1, &[&[0; 4][..]; 4]);
            assert_eq!(c.call(1, SYS_RECVMMSG, [b, va, 4, dont_wait]), Ok(3));
            assert_eq!(c.batch_lens(1), [3, 0, 4, 77]);
            assert_eq!(c.call(1, SYS_RECVMMSG, [b, va, 4, dont_wait]), again);

            // A call that has to wait returns with the first message.
            let child = c.fork(1);
            let va = c.store_batch(child, &[&[0; 4][..]; 4]);
            c.start(child, SYS_RECVMMSG, [b, va, 4, 0]);
            assert_eq!(c.finish(child), None);
            assert_eq!(c.write(1, a, b"xy"), Ok(2));
            assert_eq!(c.finish(child), Some(Ok(1)));
            assert_eq!(c.batch_lens(child), [2, 77, 77, 77]);
            // It starts over after a handler.
            c.handle(child, &[SIGUSR1]);
            c.store_batch(child, &[&[0; 4][..]; 4]);
            c.start(child, SYS_RECVMMSG, [b, va, 4, 0]);
            let sent = c.call(1, SYS_KILL, [child.into(), SIGUSR1.into(), 0, 0]);
            assert_eq!((sent, c.finish(child)), (Ok(0), None));
            assert_eq!(c.handled(child), [u64::from(SIGUSR1)]);
            assert_eq!(c.write(1, a, b"z"), Ok(1));
            assert_eq!(c.finish(child), Some(Ok(1)));
            assert_eq!(c.batch_lens(child)[0], 1);

            // Only an error of the first message is one of the call.
            let va = c.store_batch(1, &[b"ok", b"bad", b"never"]);
            c.break_message(1, 1);
            assert_eq!(c.call(1, SYS_SENDMMSG, [a, va, 3, 0]), Ok(1));
            let fault = Err(Errno::EFAULT as i64);
            let second = va + crate::socket_syscalls::MMSGHDR_SIZE as u64;
            assert_eq!(c.call(1, SYS_SENDMMSG, [a, second, 2, 0]), fault);
        }

        // It stops at a message that doesn't fit.
        let [a, b] = c.socket_pair(1, SOCK_STREAM);
        c.set_option(1, a, 7, &4608u32.to_le_bytes());
        let va = c.store_batch(1, &[&[1; 100][..]; 4]);
        let mut calls = (0..1_000).map(|_| c.call(1, SYS_SENDMMSG, [a, va, 4, dont_wait]));
        let last = calls.find(|&sent| sent != Ok(4)).unwrap();
        drop(calls);
        let lens = c.batch_lens(1);
        let sent = last.map_or(0, |sent| sent as usize);
        assert!(sent < 4 && lens[..sent].iter().rev().skip(1).all(|&len| len == 100));

        // The flags of the call reach the messages.
        c.handle(1, &[SIGPIPE]);
        c.close(1, b);
        c.store_batch(1, &[b"x"]);
        let epipe = Err(Errno::EPIPE as i64);
        let quiet = u64::from(MSG_NOSIGNAL);
        assert_eq!(c.call(1, SYS_SENDMMSG, [a, va, 1, quiet]), epipe);
        assert!(c.handled(1).is_empty());
        assert_eq!(c.call(1, SYS_SENDMMSG, [a, va, 1, 0]), epipe);
        assert_eq!(c.handled(1), [u64::from(SIGPIPE)]);

        let [reader, _] = c.pipe(1);
        for (fd, err) in [(99, Errno::EBADF), (reader, Errno::ENOTSOCK)] {
            for nr in [SYS_SENDMMSG, SYS_RECVMMSG] {
                assert_eq!(c.call(1, nr, [fd, va, 0, 0]), Err(err as i64));
            }
        }
    }

    #[test]
    fn clocks_measure_processes_and_threads() {
        let mut c = Crowd::boot();
        let child = c.fork(1);
        for (pid, ns) in [(1, 7_000_000_003), (child, 5)] {
            let tid = TaskId::new(pid).unwrap();
            c.kernel.task_runtime.get_mut(&tid).unwrap().user_cpu_ns = ns;
        }
        let mut read = |nr, pid: u32, clock: i32| {
            let args = [clock as u64, TEST_SCRATCH_VA, 0, 0];
            let result = c.call(pid, nr, args);
            result.map(|_| TimeSpec::from_le_bytes(c.load(pid)).to_ns().unwrap())
        };
        // As `clock_getcpuclockid` and `pthread_getcpuclockid` make them.
        let of_process = |pid: u32| (!(pid as i32) << 3) | 2;
        let of_thread = |tid: u32| of_process(tid) | 4;
        let invalid = Err(Errno::EINVAL as i64);
        for (pid, clock, ns) in [
            (1, CLOCK_PROCESS_CPUTIME_ID, Ok(7_000_000_003)),
            (1, CLOCK_THREAD_CPUTIME_ID, Ok(7_000_000_003)),
            (1, of_process(0), Ok(7_000_000_003)),
            (1, of_thread(1), Ok(7_000_000_003)),
            (1, of_process(child), Ok(5)),
            (1, of_thread(child), invalid),
            (child, of_thread(child), Ok(5)),
            (1, of_process(99), invalid),
            (1, 3 - 8, invalid),
            (1, 99, invalid),
        ] {
            assert_eq!(read(SYS_CLOCK_GETTIME, pid, clock), ns, "clock {clock}");
            assert_eq!(read(SYS_CLOCK_GETRES, pid, clock), ns.map(|_| 1));
        }
        for clock in [CLOCK_REALTIME, CLOCK_MONOTONIC] {
            assert_eq!(read(SYS_CLOCK_GETRES, 1, clock), Ok(1));
        }
        let args = [CLOCK_MONOTONIC as u64, 0, 0, 0];
        assert_eq!(c.call(1, SYS_CLOCK_GETRES, args), Ok(0));

        let args = [CLOCK_REALTIME as u64, TEST_SCRATCH_VA, 0, 0];
        assert_eq!(c.call(1, SYS_CLOCK_GETTIME, args), Ok(0));
        let now = TimeSpec::from_le_bytes(c.load(1)).tv_sec as u64;
        assert_eq!(c.call(1, SYS_TIME, [0; 4]), Ok(now));
        assert_eq!(c.call(1, SYS_TIME, [TEST_SCRATCH_VA + 8, 0, 0, 0]), Ok(now));
        assert_eq!(c.load::<16>(1), *[now.to_le_bytes(); 2].as_flattened());
        let bad = [TEST_SCRATCH_VA + (1 << 30), 0, 0, 0];
        assert_eq!(c.call(1, SYS_TIME, bad), Err(Errno::EFAULT as i64));
    }

    #[test]
    fn unix_sockets_have_names() {
        let mut c = Crowd::boot();
        let socket = |c: &mut Crowd, pid, kind| c.call(pid, SYS_SOCKET, [1, kind, 0, 0]).unwrap();
        let [stream, datagram] = [SOCK_STREAM, SOCK_DGRAM].map(|kind| kind as u64);
        let refused = Err(Errno::ECONNREFUSED as i64);
        let server = socket(&mut c, 1, stream);
        assert_eq!(c.name(1, SYS_GETSOCKNAME, server), Ok(std::vec![]));
        assert_eq!(c.call_with_name(1, SYS_BIND, server, b"/s\0"), Ok(0));
        assert_eq!(c.name(1, SYS_GETSOCKNAME, server), Ok(b"/s\0".to_vec()));
        let client = socket(&mut c, 1, stream);
        let in_use = Err(Errno::EADDRINUSE as i64);
        assert_eq!(c.call_with_name(1, SYS_BIND, client, b"/s\0"), in_use);
        assert_eq!(c.open(1, "/s", 0), Err(Errno::ENXIO as i64));
        assert_eq!(c.call_with_name(1, SYS_CONNECT, client, b"/s\0"), refused);
        assert_eq!(c.call(1, SYS_LISTEN, [server, 1, 0, 0]), Ok(0));
        let other = socket(&mut c, 1, datagram);
        let wrong = Err(Errno::EPROTOTYPE as i64);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, other, b"/s\0"), wrong);

        // Listings tell it from a file.
        let root = c.store(1, b"/\0");
        let dir = c.call(1, SYS_OPEN, [root, 0, 0, 0]).unwrap();
        let args = [dir, TEST_SCRATCH_VA, 1024, 0];
        let len = c.call(1, SYS_GETDENTS64, args).unwrap() as usize;
        let entries: [u8; 1024] = c.load(1);
        let at = entries[..len]
            .windows(4)
            .position(|name| name == b"\x0cs\0\0");
        assert!(at.is_some(), "DT_SOCK");

        // It keeps its name when that changes, and the file outlives the socket.
        let paths = c.store(1, b"/s\0/new\0");
        assert_eq!(c.call(1, SYS_RENAME, [paths, paths + 3, 0, 0]), Ok(0));
        let missing = Err(Errno::ENOENT as i64);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, client, b"/s"), missing);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, client, b"/new"), Ok(0));
        assert_eq!(c.name(1, SYS_GETPEERNAME, client), Ok(b"/s\0".to_vec()));
        let accepted = c.call(1, SYS_ACCEPT, [server, 0, 0, 0]).unwrap();
        assert_eq!(c.name(1, SYS_GETSOCKNAME, accepted), Ok(b"/s\0".to_vec()));
        assert_eq!(c.write(1, client, b"to you"), Ok(6));
        assert_eq!(c.read(1, accepted), Some(Ok(b"to you".to_vec())));
        assert_eq!(c.write(1, accepted, b"never read"), Ok(10));
        c.close(1, server);
        c.close(1, client);
        let reset = Err(Errno::ECONNRESET as i64);
        assert_eq!(c.read(1, accepted), Some(reset));
        assert_eq!(c.read(1, accepted), Some(Ok(std::vec![])));
        let client = socket(&mut c, 1, stream);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, client, b"/new"), refused);

        // An abstract name ends with its socket.
        let server = socket(&mut c, 1, datagram);
        assert_eq!(c.call_with_name(1, SYS_BIND, server, b"\0a\0b"), Ok(0));
        assert_eq!(c.call_with_name(1, SYS_BIND, other, b"\0a\0b"), in_use);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, other, b"\0a"), refused);
        assert_eq!(c.call_with_name(1, SYS_CONNECT, other, b"\0a\0b"), Ok(0));
        c.close(1, server);
        assert_eq!(c.call_with_name(1, SYS_BIND, other, b"\0a\0b"), Ok(0));
        assert_eq!(c.write(1, other, b"x"), refused);
    }

    impl Crowd {
        /// Makes a call whose argument number `at` is `path`.
        fn call_at_path(&mut self, nr: u64, at: usize, path: &str, mut args: [u64; 4]) -> i64 {
            args[at] = self.store(1, &[path.as_bytes(), b"\0"].concat());
            match self.call(1, nr, args) {
                Ok(ret) => ret as i64,
                Err(errno) => -errno,
            }
        }

        fn symlink(&mut self, target: &str, path: &str) {
            let names = self.store(
                1,
                &[target.as_bytes(), b"\0", path.as_bytes(), b"\0"].concat(),
            );
            let path = names + target.len() as u64 + 1;
            assert_eq!(self.call(1, SYS_SYMLINK, [names, path, 0, 0]), Ok(0));
        }

        /// Returns the mode that `stat` or `lstat` reports for `path`.
        fn mode(&mut self, nr: u64, path: &str) -> Result<u32, i64> {
            let out = TEST_SCRATCH_VA + 1024;
            match self.call_at_path(nr, 0, path, [0, out, 0, 0]) {
                0 => {
                    let stat = self.load::<{ 1024 + 28 }>(1);
                    Ok(u32::from_le_bytes(stat[1024 + 24..].try_into().unwrap()))
                }
                err => Err(-err),
            }
        }

        fn read_link(&mut self, path: &str) -> Result<Vec<u8>, i64> {
            let out = TEST_SCRATCH_VA + 1024;
            match self.call_at_path(SYS_READLINK, 0, path, [0, out, 64, 0]) {
                len if len >= 0 => {
                    Ok(self.load::<{ 1024 + 64 }>(1)[1024..][..len as usize].to_vec())
                }
                err => Err(-err),
            }
        }
    }

    impl Stepped {
        /// Runs `path` in the current process, with `argv`.
        fn exec(&mut self, path: &str, argv: &[&str]) -> Result<u64, i64> {
            let mut pointers = Vec::new();
            let mut strings = Vec::new();
            for arg in argv {
                pointers.extend((TEST_SCRATCH_VA + 512 + strings.len() as u64).to_le_bytes());
                strings.extend([arg.as_bytes(), b"\0"].concat());
            }
            pointers.extend([0; 8]);
            self.store(TEST_SCRATCH_VA + 512, &strings).unwrap();
            self.store(TEST_SCRATCH_VA + 1024, &pointers).unwrap();
            let path = self.path(0, path);
            self.call(SYS_EXECVE, &[path, TEST_SCRATCH_VA + 1024, 0])
        }

        /// Returns the arguments that a program finds on its stack when it starts.
        fn argv(&mut self) -> Vec<String> {
            let mut va = self.task.regs.rsp;
            let mut next = |this: &mut Self| {
                let word = this.load(va, 8).unwrap();
                va += 8;
                u64::from_le_bytes(word.try_into().unwrap())
            };
            let argc = next(self);
            let args: Vec<u64> = (0..argc).map(|_| next(self)).collect();
            assert_eq!(next(self), 0);
            args.into_iter()
                .map(|arg| {
                    let bytes = (arg..).map(|va| self.load(va, 1).unwrap()[0]);
                    let bytes: Vec<u8> = bytes.take_while(|&byte| byte != 0).collect();
                    String::from_utf8(bytes).unwrap()
                })
                .collect()
        }

        fn map_scratch(&mut self) {
            let map = [TEST_SCRATCH_VA, PAGE_SIZE, 3, MAP_PRIVATE_ANON_FIXED, 0];
            assert_eq!(self.call(SYS_MMAP, &map), Ok(TEST_SCRATCH_VA));
        }
    }

    #[test]
    fn execve_runs_the_interpreter_of_a_script() {
        let mut k = Stepped::boot(&[
            ("/bin/tool", b"#!/bin/init -c x\n"),
            ("/bin/outer", b"#! /bin/tool\n"),
            ("/bin/loop", b"#!/bin/loop\n"),
            ("/bin/lost", b"#!/bin/none\n"),
            ("/bin/text", b"echo hello\n"),
        ]);
        for (path, argv, want) in [
            ("/bin/init", &["a", "b"][..], &["a", "b"][..]),
            (
                "/bin/tool",
                &["a", "b"],
                &["/bin/init", "-c x", "/bin/tool", "b"],
            ),
            ("/bin/tool", &[], &["/bin/init", "-c x", "/bin/tool"]),
            (
                "bin/outer",
                &["a"],
                &["/bin/init", "-c x", "/bin/tool", "bin/outer"],
            ),
        ] {
            assert_eq!(k.exec(path, argv), Ok(0));
            assert_eq!(k.argv(), want);
            k.map_scratch();
            // The process has the name of the script, and runs the interpreter.
            let name = [path.rsplit('/').next().unwrap().as_bytes(), b"\0"].concat();
            assert_eq!(k.call(SYS_PRCTL, &[PR_GET_NAME, TEST_SCRATCH_VA]), Ok(0));
            assert_eq!(k.load(TEST_SCRATCH_VA, name.len()).unwrap(), name);
            let exe = k.path(0, "/proc/self/exe");
            let link = k.call(SYS_READLINK, &[exe, TEST_SCRATCH_VA, 64]);
            assert_eq!(link, Ok(9));
            assert_eq!(k.load(TEST_SCRATCH_VA, 9).unwrap(), b"/bin/init");
        }

        // A file by its descriptor. The interpreter gets that path.
        let fd = k.open("/bin/tool", 0);
        let by_fd = format!("/proc/self/fd/{fd}");
        assert_eq!(k.exec(&by_fd, &["a"]), Ok(0));
        assert_eq!(k.argv(), ["/bin/init", "-c x", &by_fd]);
        k.map_scratch();

        let mode = |k: &mut Stepped, mode| {
            let path = k.path(0, "/bin/init");
            assert_eq!(k.call(SYS_CHMOD, &[path, mode]), Ok(0));
        };
        for (path, errno) in [
            ("/bin/loop", Errno::ELOOP),
            ("/bin/lost", Errno::ENOENT),
            ("/bin/text", Errno::ENOEXEC),
            ("/bin", Errno::EACCES),
            ("/dev/null", Errno::EACCES),
        ] {
            assert_eq!(k.exec(path, &["a"]), Err(errno as i64), "{path}");
        }
        mode(&mut k, 0o644);
        assert_eq!(k.exec("/bin/init", &["a"]), Err(Errno::EACCES as i64));
        assert_eq!(k.exec("/bin/tool", &["a"]), Err(Errno::EACCES as i64));
        mode(&mut k, 0o100);
        assert_eq!(k.exec("/bin/tool", &["a"]), Ok(0));
    }

    #[test]
    fn init_can_be_a_script_or_a_link() {
        let elf = make_static_elf64(b"\x0f\x05\xc3", b"x", 0);
        let files: [(&str, &[u8]); 2] = [("/bin/sh", &elf), ("/bin/start", b"#!/bin/sh -e\n")];
        let (disk, _) = build_root_snapfs_image(&files);
        let mut k = Stepped::boot_with(Rc::clone(&disk), b"/bin/start\0now\0");
        assert_eq!(k.first_argv, ["/bin/sh", "-e", "/bin/start", "now"]);
        let [target, path] = [k.path(0, "bin/start"), k.path(1, "/init")];
        assert_eq!(k.call(SYS_SYMLINK, &[target, path]), Ok(0));
        k.kernel.fs.sync(2000).unwrap();
        let k = Stepped::boot_with(disk, b"/init\0");
        assert_eq!(k.first_argv, ["/bin/sh", "-e", "/init"]);
    }

    /// Checks where `/proc/self/exe` leads: to `file`, which has the contents `want`, and by the
    /// path `path`.
    fn check_program(k: &mut Stepped, path: &str, file: ObjHandle, want: &[u8]) {
        let exe = k.path(0, "/proc/self/exe");
        let out = TEST_SCRATCH_VA + 1024;
        let len = k.call(SYS_READLINK, &[exe, out, 256]).unwrap();
        assert_eq!(k.load(out, len as usize).unwrap(), path.as_bytes());
        assert_eq!(k.call(SYS_STAT, &[exe, out]), Ok(0));
        assert_eq!(k.load(out + 8, 8).unwrap(), file.id.0.to_le_bytes());
        let fd = k.call(SYS_OPEN, &[exe, 0]).unwrap();
        let mut got = Vec::new();
        while let len @ 1.. = k.call(SYS_READ, &[fd, out, 1024]).unwrap() {
            got.extend(k.load(out, len as usize).unwrap());
        }
        assert!(got == want, "{path}");
        assert_eq!(k.call(SYS_CLOSE, &[fd]), Ok(0));
    }

    #[test]
    fn proc_self_exe_stays_the_file_that_was_started() {
        let elf = |text| make_static_elf64(b"\x0f\x05\xc3", text, 0);
        let (init, old, new) = (elf(b"x"), elf(b"old"), elf(b"new"));
        let mut k = Stepped::boot(&[("/bin/app", &old), ("/bin/next", &new)]);
        let find = |k: &mut Stepped, path: &str| {
            let found = k.kernel.fs.lookup_path(path.as_bytes());
            found.unwrap().handle
        };
        let rename = |k: &mut Stepped, from: &str, to: &str| {
            let args = [k.path(0, from), k.path(1, to)];
            assert_eq!(k.call(SYS_RENAME, &args), Ok(0));
        };
        let exec = |k: &mut Stepped, path: &str| {
            let path = k.path(0, path);
            assert_eq!(k.call(SYS_EXECVE, &[path, 0, 0]), Ok(0));
            let map = [TEST_SCRATCH_VA, PAGE_SIZE, 3, MAP_PRIVATE_ANON_FIXED, 0];
            assert_eq!(k.call(SYS_MMAP, &map), Ok(TEST_SCRATCH_VA));
        };

        let init_file = find(&mut k, "/bin/init");
        check_program(&mut k, "/bin/init", init_file, &init);
        rename(&mut k, "/bin/init", "/bin/first");
        check_program(&mut k, "/bin/first", init_file, &init);

        // Another program gets the name.
        exec(&mut k, "/bin/app");
        let old_file = find(&mut k, "/bin/app");
        rename(&mut k, "/bin/app", "/bin/app.old");
        rename(&mut k, "/bin/next", "/bin/app");
        check_program(&mut k, "/bin/app.old", old_file, &old);
        let missing = k.path(0, "/bin/next");
        let failed = k.call(SYS_EXECVE, &[missing, 0, 0]);
        assert_eq!(failed, Err(Errno::ENOENT as i64));
        check_program(&mut k, "/bin/app.old", old_file, &old);

        // A child runs the same program. It stays when it has no name and isn't mapped any more.
        let mut child = k.fork();
        let path = k.path(0, "/bin/app.old");
        assert_eq!(k.call(SYS_UNLINK, &[path]), Ok(0));
        let gone = "/bin/app.old (deleted)";
        check_program(&mut k, gone, old_file, &old);
        k.switch(&mut child);
        let space = k.kernel.procs.process(k.task.tid).unwrap().addr_space;
        let (_, vmas, _) = k.kernel.procs.addr_space(space).unwrap();
        let of_file = vmas.iter().filter(|vma| vma.file_backing.is_some());
        let ranges: Vec<_> = of_file.map(|vma| (vma.start, vma.end)).collect();
        for (start, end) in ranges {
            assert_eq!(k.call(SYS_MUNMAP, &[start, end - start]), Ok(0));
        }
        k.switch(&mut child);

        // The program can start itself again, until no process runs it.
        exec(&mut k, "/proc/self/exe");
        check_program(&mut k, gone, old_file, &old);
        exec(&mut k, "/bin/app");
        let new_file = find(&mut k, "/bin/app");
        check_program(&mut k, "/bin/app", new_file, &new);
        k.switch(&mut child);
        check_program(&mut k, gone, old_file, &old);
        assert!(k.kernel.fs.has_unlinked());
        exec(&mut k, "/bin/first");
        check_program(&mut k, "/bin/first", init_file, &init);
        assert!(!k.kernel.fs.has_unlinked());
    }

    #[test]
    fn a_descriptor_can_be_opened_again_by_its_path() {
        let mut c = Crowd::boot();
        let file = c.open(1, "/f", O_CREAT).unwrap();
        assert_eq!(c.write(1, file, b"0123456789"), Ok(10));

        // It has an offset of its own.
        let again = c.open(1, &format!("/proc/self/fd/{file}"), 0).unwrap();
        assert_eq!(c.read(1, again), Some(Ok(b"0123456789".to_vec())));
        c.close(1, again);
        let link = format!("/dev/fd/{file}");
        for (flags, want) in [
            (O_NOFOLLOW, Errno::ELOOP),
            (O_DIRECTORY, Errno::ENOTDIR),
            (O_CREAT | O_EXCL, Errno::EEXIST),
        ] {
            assert_eq!(c.open(1, &link, flags), Err(want as i64), "{flags:#o}");
        }
        assert_eq!(c.mode(SYS_LSTAT, &link).unwrap() & S_IFMT, S_IFLNK);
        assert_eq!(c.read_link(&link), Ok(b"/f".to_vec()));

        // Without its name, too.
        assert_eq!(c.call_at_path(SYS_UNLINK, 0, "/f", [0; 4]), 0);
        assert_eq!(c.read_link(&link), Ok(b"/f (deleted)".to_vec()));
        assert_eq!(c.call_at_path(SYS_TRUNCATE, 0, &link, [0, 4, 0, 0]), 0);
        assert_eq!(c.call_at_path(SYS_CHMOD, 0, &link, [0, 0o604, 0, 0]), 0);
        assert_eq!(c.mode(SYS_STAT, &link), Ok(S_IFREG | 0o604));
        let again = c.open(1, &link, 0).unwrap();
        c.close(1, file);
        assert_eq!(c.read(1, again), Some(Ok(b"0123".to_vec())));
        let emptied = c.open(1, &format!("/dev/fd/{again}"), O_TRUNC).unwrap();
        assert_eq!(c.read(1, emptied), Some(Ok(vec![])));
        c.close(1, again);
        c.close(1, emptied);
        assert_eq!(c.open(1, &link, 0), Err(Errno::ENOENT as i64));
        assert_eq!(c.mode(SYS_LSTAT, &link), Err(Errno::ENOENT as i64));

        // A path can go on behind a directory.
        assert_eq!(c.call_at_path(SYS_MKDIR, 0, "/d", [0, 0o755, 0, 0]), 0);
        let dir = c.call_at_path(SYS_OPEN, 0, "/d", [0; 4]);
        let inside = c
            .open(1, &format!("/proc/self/fd/{dir}/x"), O_CREAT)
            .unwrap();
        assert_eq!(
            c.read_link(&format!("/dev/fd/{inside}")),
            Ok(b"/d/x".to_vec())
        );
        assert_eq!(c.mode(SYS_STAT, "/d/x").unwrap() & S_IFMT, S_IFREG);
        let under_file = format!("/dev/fd/{inside}/y");
        assert_eq!(c.mode(SYS_STAT, &under_file), Err(Errno::ENOTDIR as i64));
        assert_eq!(
            c.call_at_path(SYS_CHDIR, 0, &format!("/dev/fd/{dir}"), [0; 4]),
            0
        );
        assert_eq!(c.mode(SYS_STAT, "x").unwrap() & S_IFMT, S_IFREG);
    }

    #[test]
    fn a_reopened_pipe_keeps_the_pipe_open() {
        let mut c = Crowd::boot();
        let [reader, writer] = c.pipe(1);
        let open = |c: &mut Crowd, fd: u64, mode: u32| {
            c.call_at_path(
                SYS_OPEN,
                0,
                &format!("/dev/fd/{fd}"),
                [0, mode.into(), 0, 0],
            ) as u64
        };
        let reader2 = open(&mut c, reader, O_RDONLY);
        // Through the end for reading, as `/dev/stdin` is one for a program behind a pipe.
        let writer2 = open(&mut c, reader, O_WRONLY);
        c.close(1, reader);
        c.close(1, writer);
        assert_eq!(c.write(1, writer2, b"still here"), Ok(10));
        assert_eq!(c.read(1, reader2), Some(Ok(b"still here".to_vec())));
        assert_eq!(c.write(1, reader2, b"x"), Err(Errno::EBADF as i64));
        c.close(1, writer2);
        assert_eq!(c.read(1, reader2), Some(Ok(vec![])));

        // What has no name to be opened by.
        let [socket, _] = c.socket_pair(1, SOCK_STREAM);
        let event = c.call(1, SYS_EVENTFD2, [0; 4]).unwrap();
        for fd in [socket, event] {
            let path = format!("/dev/fd/{fd}");
            assert_eq!(c.open(1, &path, 0), Err(Errno::ENXIO as i64));
            assert!(c.mode(SYS_STAT, &path).is_ok());
        }
    }

    #[test]
    fn links_in_snapfs_lead_into_dev_and_proc() {
        let mut c = Crowd::boot();
        for (target, path) in [
            ("/dev/null", "/null"),
            ("null", "/twice"),
            ("/dev", "/devices"),
            ("/proc", "/processes"),
            ("/dev/shm", "/shm"),
            ("/dev/shm/new", "/new"),
            ("/dev/none", "/none"),
            ("/again", "/loop"),
            ("/loop", "/again"),
        ] {
            c.symlink(target, path);
        }
        let null = c.open(1, "/null", O_CREAT | O_TRUNC).unwrap();
        assert_eq!(c.write(1, null, b"gone"), Ok(4));
        assert_eq!(c.read(1, null), Some(Ok(vec![])));
        for path in ["/null", "/twice", "/devices/null", "/processes/../dev/null"] {
            assert_eq!(c.mode(SYS_STAT, path).unwrap() & S_IFMT, S_IFCHR, "{path}");
        }
        assert_eq!(c.mode(SYS_LSTAT, "/null").unwrap() & S_IFMT, S_IFLNK);
        assert_eq!(c.read_link("/devices/fd"), Ok(b"/proc/self/fd".to_vec()));
        for (path, errno) in [
            ("/none", Errno::ENOENT),
            ("/loop", Errno::ELOOP),
            ("/null/", Errno::ENOTDIR),
            ("/null/x", Errno::ENOTDIR),
            ("/processes/none", Errno::ENOENT),
        ] {
            assert_eq!(c.mode(SYS_STAT, path), Err(errno as i64), "{path}");
        }
        assert_eq!(
            c.open(1, "/null", O_CREAT | O_EXCL),
            Err(Errno::EEXIST as i64)
        );
        assert_eq!(c.open(1, "/null", O_NOFOLLOW), Err(Errno::ELOOP as i64));

        // `/dev/shm` is in SnapFS again.
        let file = c.open(1, "/new", O_CREAT).unwrap();
        assert_eq!(
            c.read_link(&format!("/dev/fd/{file}")),
            Ok(b"/dev/shm/new".to_vec())
        );
        assert_eq!(c.mode(SYS_STAT, "/shm/new").unwrap() & S_IFMT, S_IFREG);
        assert_eq!(
            c.call_at_path(SYS_MKDIR, 0, "/shm/dir", [0, 0o755, 0, 0]),
            0
        );
        assert_eq!(c.mode(SYS_STAT, "/dev/shm/dir").unwrap() & S_IFMT, S_IFDIR);
        assert_eq!(c.call_at_path(SYS_UNLINK, 0, "/shm/new", [0; 4]), 0);
        assert_eq!(c.mode(SYS_STAT, "/new"), Err(Errno::ENOENT as i64));

        // A call at a path that leaves SnapFS leaves the files there alone.
        let err = c.call_at_path(SYS_UNLINK, 0, "/devices/null", [0; 4]);
        assert_eq!(err, -(Errno::EROFS as i64));
        assert_eq!(c.call_at_path(SYS_UNLINK, 0, "/null", [0; 4]), 0);
        assert_eq!(c.mode(SYS_STAT, "/dev/null").unwrap() & S_IFMT, S_IFCHR);

        assert_eq!(c.call_at_path(SYS_CHDIR, 0, "/devices", [0; 4]), 0);
        assert_eq!(c.mode(SYS_STAT, "null").unwrap() & S_IFMT, S_IFCHR);
        assert!(c.kernel.fs.reports_exits());
    }

    #[test]
    fn a_path_goes_up_from_where_a_link_leads() {
        let mut c = Crowd::boot();
        for dir in ["/d", "/d/sub", "/dev/shm/dir"] {
            assert_eq!(c.call_at_path(SYS_MKDIR, 0, dir, [0, 0o755, 0, 0]), 0);
        }
        for (target, path) in [
            ("/dev", "/devices"),
            ("/proc", "/processes"),
            ("/dev/shm", "/shm"),
            ("/d/sub", "/deep"),
            ("/dev/null", "/null"),
        ] {
            c.symlink(target, path);
        }
        let file = c.open(1, "/f", O_CREAT).unwrap();
        let dir = c.call_at_path(SYS_OPEN, 0, "/d", [0; 4]);
        let process = c.call_at_path(SYS_OPEN, 0, "/proc/self", [0; 4]);
        for (path, want) in [
            ("/devices/../dev/null", Ok(S_IFCHR)),
            ("/devices/../proc/version", Ok(S_IFREG)),
            ("/processes/self/../version", Ok(S_IFREG)),
            ("/shm/../null", Ok(S_IFCHR)),
            ("/shm/dir/../../null", Ok(S_IFCHR)),
            ("/deep/../sub", Ok(S_IFDIR)),
            ("/deep/../../f", Ok(S_IFREG)),
            ("/deep/../dev/null", Err(Errno::ENOENT)),
            ("/null/../dev/null", Err(Errno::ENOTDIR)),
            ("/dev/fd/DIR/../f", Ok(S_IFREG)),
            ("/dev/fd/DIR/sub/../../f", Ok(S_IFREG)),
            ("/dev/fd/DIR/none/../../f", Err(Errno::ENOENT)),
            ("/proc/self/fd/DIR/..", Ok(S_IFDIR)),
            ("/dev/fd/FILE/../f", Err(Errno::ENOTDIR)),
            ("/dev/fd/PROCESS/../version", Ok(S_IFREG)),
            ("/dev/fd/99/../f", Err(Errno::ENOENT)),
            ("/dev/fd/../stat", Ok(S_IFREG)),
            ("/dev/fd/../../version", Ok(S_IFREG)),
            ("/proc/self/../self/stat", Ok(S_IFREG)),
            ("/proc/self/../../dev/null", Ok(S_IFCHR)),
            ("/proc/self/../../f", Ok(S_IFREG)),
            ("/proc/none/../version", Err(Errno::ENOENT)),
            ("/proc/self/stat/../stat", Err(Errno::ENOTDIR)),
            ("/proc/self/stat/x/../stat", Err(Errno::ENOTDIR)),
            ("/dev/pts/../null", Ok(S_IFCHR)),
            ("/dev/none/../null", Err(Errno::ENOENT)),
            ("/dev/stdin/../null", Err(Errno::ENOTDIR)),
        ] {
            let path = path.replace("DIR", &format!("{dir}"));
            let path = path.replace("FILE", &format!("{file}"));
            let path = path.replace("PROCESS", &format!("{process}"));
            let mode = c.mode(SYS_STAT, &path).map(|mode| mode & S_IFMT);
            assert_eq!(mode, want.map_err(|errno| errno as i64), "{path}");
        }
    }

    #[test]
    fn truncate_of_a_file_without_blocks_has_the_errors_of_linux() {
        let mut c = Crowd::boot();
        for (path, errno) in [
            ("/dev/null", Errno::EINVAL),
            ("/dev", Errno::EISDIR),
            ("/dev/fd", Errno::EISDIR),
            ("/bin", Errno::EISDIR),
            ("/proc/none", Errno::ENOENT),
            // As root, Linux ignores it.
            ("/proc/self/stat", Errno::EROFS),
        ] {
            let err = c.call_at_path(SYS_TRUNCATE, 0, path, [0; 4]);
            assert_eq!(err, -(errno as i64), "{path}");
        }
    }

    #[test]
    fn unix_messages_keep_their_files_open() {
        let mut c = Crowd::boot();
        let [here, there] = c.socket_pair(1, SOCK_STREAM);
        let child = c.fork(1);
        c.close(child, here);
        c.close(1, there);
        let unlink = |c: &mut Crowd, pid| {
            let path = c.store(pid, b"/f\0");
            assert_eq!(c.call(pid, SYS_UNLINK, [path, 0, 0, 0]), Ok(0));
        };

        // The child is gone, and the file has no name.
        let file = c.open(child, "/f", O_CREAT).unwrap();
        assert_eq!(c.write(child, file, b"content"), Ok(7));
        assert_eq!(c.send_files(child, there, b"!", &[file, file]), Ok(1));
        unlink(&mut c, child);
        c.start(child, SYS_EXIT_GROUP, [0; 4]);
        assert_eq!(c.finish(1), None);
        let files = c.receive_files(1, here);
        assert_eq!(files.len(), 2);
        assert_eq!(c.call(1, SYS_LSEEK, [files[0], 0, 0, 0]), Ok(0));
        assert_eq!(c.read(1, files[1]), Some(Ok(b"content".to_vec())));
        c.close(1, files[0]);
        assert!(c.kernel.fs.has_unlinked());
        c.close(1, files[1]);
        assert!(!c.kernel.fs.has_unlinked());

        // Nobody receives this one.
        let [a, b] = c.socket_pair(1, SOCK_DGRAM);
        let file = c.open(1, "/f", O_CREAT).unwrap();
        assert_eq!(c.send_files(1, a, b"", &[file]), Ok(0));
        unlink(&mut c, 1);
        c.close(1, file);
        assert!(c.kernel.fs.has_unlinked());
        c.close(1, b);
        assert!(!c.kernel.fs.has_unlinked());

        // There is no room for the second file.
        let [reader, writer] = c.pipe(1);
        let [a, b] = c.socket_pair(1, SOCK_STREAM);
        assert_eq!(c.send_files(1, a, b"two", &[reader, writer]), Ok(3));
        c.close(1, writer);
        c.start_receive(1, b, 20);
        let (data, control, flags) = c.finish_receive(1).unwrap().unwrap();
        assert_eq!(
            (data.as_slice(), control.len(), flags),
            (&b"two"[..], 20, 8)
        );
        assert_eq!(c.read(1, control[16].into()), Some(Ok(std::vec![])));
    }

    #[test]
    fn unix_sockets_that_only_hold_each_other_are_closed() {
        let mut c = Crowd::boot();
        let [reader, writer] = c.pipe(1);
        let [a, b] = c.socket_pair(1, SOCK_STREAM);
        let [d, e] = c.socket_pair(1, SOCK_SEQPACKET);
        let [f, g] = c.socket_pair(1, SOCK_STREAM);
        assert_eq!(c.send_files(1, a, b"1", &[writer, d, f]), Ok(1));
        assert_eq!(c.send_files(1, e, b"2", &[b, a]), Ok(1));
        for fd in [e, g] {
            assert_eq!(c.write(1, fd, b"never read"), Ok(10));
        }
        for fd in [writer, a, b, f] {
            c.close(1, fd);
        }
        // A program could still receive `b` from `d`, and the pipe from `b`.
        let readable = [reader as u32, 1].map(u32::to_le_bytes).concat();
        let poll = [c.store(1, &readable), 1, 0, 0];
        assert_eq!(c.call(1, SYS_POLL, poll), Ok(0));
        c.close(1, d);
        assert_eq!(c.read(1, reader), Some(Ok(std::vec![])));
        // As on Linux, only `g` hears of the lost data, because nothing held `b` and `d` but they.
        assert_eq!(c.read(1, e), Some(Ok(std::vec![])));
        assert_eq!(c.read(1, g), Some(Err(Errno::ECONNRESET as i64)));
    }

    #[test]
    fn unix_sockets_tell_who_sent_a_message() {
        let mut c = Crowd::boot();
        let [here, there] = c.socket_pair(1, SOCK_DGRAM);
        c.set_option(1, here, SO_PASSCRED, &1u32.to_le_bytes());
        let child = c.fork(1);
        assert_eq!(c.write(child, there, b"hello"), Ok(5));
        c.start_receive(1, here, 64);
        let (data, control, flags) = c.finish_receive(1).unwrap().unwrap();
        assert_eq!((data.as_slice(), flags), (&b"hello"[..], 0));
        let words = [28, 0, 1, 2, child, 0, 0, 0];
        assert_eq!(control, words.map(u32::to_le_bytes).concat());
        // With that option, a socket that sends gets a name.
        assert_eq!(c.name(1, SYS_GETSOCKNAME, here), Ok(std::vec![]));
        assert_eq!(c.write(1, here, b"x"), Ok(1));
        let name = c.name(1, SYS_GETSOCKNAME, here).unwrap();
        assert_eq!((name[0], name.len()), (0, 6));

        // The caller of `connect` finds who called `listen`, and the other way round.
        let new = [1, SOCK_STREAM as u64, 0, 0];
        let server = c.call(1, SYS_SOCKET, new).unwrap();
        assert_eq!(c.call_with_name(1, SYS_BIND, server, b"\0s"), Ok(0));
        let child = c.fork(1);
        assert_eq!(c.call(child, SYS_LISTEN, [server, 1, 0, 0]), Ok(0));
        let client = c.call(1, SYS_SOCKET, new).unwrap();
        assert_eq!(c.call_with_name(1, SYS_CONNECT, client, b"\0s"), Ok(0));
        let accepted = c.call(child, SYS_ACCEPT, [server, 0, 0, 0]).unwrap();
        for (pid, fd, peer) in [(1, client, child), (child, accepted, 1)] {
            let cred = c.option(pid, fd, SO_PEERCRED, 12);
            assert_eq!(cred[..4], peer.to_le_bytes());
        }
    }

    #[test]
    fn unix_socket_waits_end() {
        let mut c = Crowd::boot();
        let new = [1, SOCK_DGRAM as u64, 0, 0];
        let [here, there, other] = [(); 3].map(|()| c.call(1, SYS_SOCKET, new).unwrap());
        assert_eq!(c.call_with_name(1, SYS_BIND, here, b"\0here"), Ok(0));
        for fd in [there, other] {
            assert_eq!(c.call_with_name(1, SYS_CONNECT, fd, b"\0here"), Ok(0));
        }
        let child = c.fork(1);
        c.close(1, here);
        let mut action = script_sigaction();
        action[8..16].copy_from_slice(&(SA_RESTORER | SA_RESTART).to_le_bytes());
        let action = c.store(child, &action);
        let args = [SIGUSR1.into(), action, 0, 8];
        assert_eq!(c.call(child, SYS_RT_SIGACTION, args), Ok(0));

        // A call with a time limit doesn't start over after a signal.
        let limit = [0u64, 5_000].map(u64::to_le_bytes).concat();
        c.set_option(child, here, SO_RCVTIMEO, &limit);
        c.start_read(child, here, 1);
        assert_eq!(c.finish(child), None);
        let kill = [child.into(), SIGUSR1.into(), 0, 0];
        assert_eq!(c.call(1, SYS_KILL, kill), Ok(0));
        assert_eq!(c.finish(child), Some(Err(Errno::EINTR as i64)));
        c.start_read(child, here, 1);
        assert_eq!(c.finish(child), None);
        c.kernel.frame_mut().inner.advance_ns(5_000_000);
        assert_eq!(c.finish(child), Some(Err(Errno::EAGAIN as i64)));

        // A queue takes eleven datagrams.
        for n in 0..11 {
            assert_eq!(c.write(1, there, &[n]), Ok(1));
        }
        c.start(1, SYS_WRITE, [there, TEST_SCRATCH_VA, 1, 0]);
        assert_eq!(c.finish(1), None);
        assert_eq!(c.read(child, here), Some(Ok(std::vec![0])));
        assert_eq!(c.finish(1), Some(Ok(1)));
        // There is room again for another socket too.
        let writable = [other as u32, 4].map(u32::to_le_bytes).concat();
        let poll = [c.store(1, &writable), 1, u64::MAX, 0];
        c.start(1, SYS_POLL, poll);
        assert_eq!(c.finish(1), None);
        assert_eq!(c.read(child, here), Some(Ok(std::vec![1])));
        assert_eq!(c.finish(1), Some(Ok(1)));
        assert_eq!(c.write(1, other, b"x"), Ok(1));
        c.start(1, SYS_WRITE, [there, TEST_SCRATCH_VA, 1, 0]);
        assert_eq!(c.finish(1), None);
        c.start(child, SYS_EXIT_GROUP, [0; 4]);
        assert_eq!(c.finish(1), Some(Err(Errno::ECONNREFUSED as i64)));
    }

    #[test]
    fn a_handled_signal_interrupts_rt_sigtimedwait() {
        let soon = [[0; 24].as_slice(), &5_000u64.to_le_bytes()].concat();
        let (data, [act, set, soon, long]) = script_data([
            &script_sigaction(),
            &SigSet::from_signal(10).to_le_bytes(),
            &soon,
            &TimeSpec::new(60, 0).to_le_bytes(),
        ]);
        let end = run_script(
            &data,
            vec![
                (SYS_RT_SIGACTION, [14, act, 0, 8], Ok(0)),
                (SYS_SETITIMER, [0, soon, 0, 0], Ok(0)),
                (SYS_RT_SIGTIMEDWAIT, [set, 0, long, 8], Err(Errno::EINTR)),
                // One that comes while waiting for it does not go to the handler.
                (SYS_RT_SIGACTION, [10, act, 0, 8], Ok(0)),
                (SYS_SETITIMER, [0, soon, 0, 0], Ok(0)),
                (SYS_RT_SIGPROCMASK, [0, set, 0, 8], Ok(0)),
                (SYS_TKILL, [1, 10, 0, 0], Ok(0)),
                (SYS_RT_SIGTIMEDWAIT, [set, 0, long, 8], Ok(10)),
                (SYS_ALARM, [0, 0, 0, 0], Ok(1)),
            ],
        );
        assert_eq!(end.handled, [14]);
        assert_eq!(end.now_ns, 5_000_000);
    }

    impl Stepped {
        /// Reads a small text file whole.
        fn text(&mut self, path: &str) -> Result<String, i64> {
            let va = self.path(0, path);
            let fd = self.call(SYS_OPEN, &[va, 0, 0])?;
            let text = self.read_text(fd);
            assert_eq!(self.call(SYS_CLOSE, &[fd]), Ok(0));
            text
        }

        fn read_text(&mut self, fd: u64) -> Result<String, i64> {
            let buf = TEST_SCRATCH_VA + 1024;
            let len = self.call(SYS_READ, &[fd, buf, 3072])?;
            let bytes = self.load(buf, len as usize).unwrap();
            Ok(String::from_utf8(bytes).unwrap())
        }

        /// Returns the fields of a `stat` file from the state on.
        fn stat_fields(&mut self, path: &str) -> Vec<String> {
            let stat = self.text(path).unwrap();
            let (_, fields) = stat.trim_end().rsplit_once(") ").unwrap();
            fields.split(' ').map(String::from).collect()
        }

        fn link(&mut self, path: &str) -> Result<String, i64> {
            let (va, buf) = (self.path(0, path), TEST_SCRATCH_VA + 1024);
            let len = self.call(SYS_READLINK, &[va, buf, 256])?;
            let bytes = self.load(buf, len as usize).unwrap();
            Ok(String::from_utf8(bytes).unwrap())
        }

        /// Returns the numbers that are names in the directory `path`, or in the open directory
        /// `fd`.
        fn numbers(&mut self, path: &str) -> Result<Vec<u32>, i64> {
            let va = self.path(0, path);
            let flags = u64::from(O_DIRECTORY);
            let fd = self.call(SYS_OPEN, &[va, flags, 0])?;
            let numbers = self.numbers_at(fd);
            assert_eq!(self.call(SYS_CLOSE, &[fd]), Ok(0));
            numbers
        }

        fn numbers_at(&mut self, fd: u64) -> Result<Vec<u32>, i64> {
            let buf = TEST_SCRATCH_VA + 1024;
            let mut numbers = Vec::new();
            loop {
                let len = self.call(SYS_GETDENTS64, &[fd, buf, 256])?;
                let entries = self.load(buf, len as usize).unwrap();
                let mut entries = entries.as_slice();
                if entries.is_empty() {
                    return Ok(numbers);
                }
                while !entries.is_empty() {
                    let len = u16::from_le_bytes([entries[16], entries[17]]);
                    let (entry, rest) = entries.split_at(usize::from(len));
                    let name = entry[19..].split(|&byte| byte == 0).next().unwrap();
                    numbers.extend(std::str::from_utf8(name).unwrap().parse::<u32>());
                    entries = rest;
                }
            }
        }

        /// Ends the current thread, or its whole process if `is_group`.
        fn exit(&mut self, is_group: bool) {
            self.kernel.handle_task_exit(self.task.tid, 0, is_group);
        }

        /// Starts a thread of the current process and returns it.
        fn thread(&mut self) -> Task {
            let flags = CLONE_VM
                | CLONE_FS
                | crate::process::CLONE_FILES
                | crate::process::CLONE_SIGHAND
                | crate::process::CLONE_THREAD;
            let tid = self.call(SYS_CLONE, &[flags, TEST_SCRATCH_VA + 4096]);
            let tid = TaskId::new(tid.unwrap() as u32).unwrap();
            self.kernel.procs.process(tid).unwrap().task.clone()
        }
    }

    #[test]
    fn processes_see_each_other_in_proc() {
        let mut p = Stepped::boot(&[]);
        p.make_dir("/dir", "f");
        p.kernel.frame.inner.advance_ns(2_500_000_000);
        let mut child = p.fork();
        assert_eq!(child.tid.get(), 2);
        assert_eq!(p.numbers("/proc"), Ok(vec![1, 2]));

        // What one process changes, the other one sees.
        p.switch(&mut child);
        let pid_link = ["/proc/self", "/proc/thread-self"].map(|path| p.link(path));
        assert_eq!(pid_link, [Ok("2".into()), Ok("2/task/2".into())]);
        let dir = p.path(0, "/dir");
        assert_eq!(p.call(SYS_CHDIR, &[dir]), Ok(0));
        let file = p.open("f", 0);
        let comm = p.open("/proc/self/comm", 0);
        let name = p.path(1, "a (long) name to cut");
        assert_eq!(p.call(SYS_WRITE, &[comm, name, 20]), Ok(20));
        let own_status = p.text("/proc/self/status").unwrap();
        p.switch(&mut child);

        assert_eq!(p.text("/proc/2/comm"), Ok("a (long) name t\n".into()));
        assert_eq!(p.text("/proc/2/status"), Ok(own_status.clone()));
        assert!(own_status.contains("\nPid:\t2\nPPid:\t1\n"), "{own_status}");
        let fields = p.stat_fields("/proc/2/stat");
        assert_eq!(fields[..4], ["R", "1", "1", "1"]);
        // It started when 2.5 seconds had passed.
        assert_eq!(fields[22 - 3], "250");
        assert_eq!(p.stat_fields("/proc/1/stat")[..2], ["R", "0"]);
        assert_eq!(p.link("/proc/2/cwd"), Ok("/dir".into()));
        assert_eq!(p.link("/proc/2/root"), Ok("/".into()));
        assert_eq!(p.link("/proc/2/exe"), Ok("/bin/init".into()));
        let by_fd = format!("/proc/2/fd/{file}");
        assert_eq!(p.link(&by_fd), Ok("/dir/f".into()));
        assert_eq!(p.link("/proc/2/fd/0"), Ok("/dev/stdin".into()));
        assert_eq!(p.link("/proc/2/fd/90"), err(Errno::ENOENT));
        assert_eq!(p.link("/proc/2/stat"), err(Errno::EINVAL));
        assert_eq!(p.text(&by_fd), Ok("/di".into()));
        assert_eq!(p.text("/proc/2/cwd/f"), Ok("/di".into()));
        assert_eq!(p.text("/proc/2/root/dir/f"), Ok("/di".into()));
        let fds = vec![0, 1, 2, file as u32, comm as u32];
        assert_eq!(p.numbers("/proc/2/fd"), Ok(fds));
        assert_eq!(p.numbers("/proc/2/task"), Ok(vec![2]));
        // The permissions of a link say what the file is open for.
        for (fd, access) in [(0, 0o500), (1, 0o300), (file, 0o700)] {
            let link = p.path(0, &format!("/proc/2/fd/{fd}"));
            let stat = TEST_SCRATCH_VA + 1024;
            assert_eq!(p.call(SYS_LSTAT, &[link, stat]), Ok(0));
            let mode = p.load(stat + 24, 4).unwrap();
            assert_eq!(mode, (S_IFLNK | access).to_le_bytes(), "{fd}");
        }

        let mounts = p.text("/proc/mounts").unwrap();
        assert!(mounts.starts_with("snapfs / snapfs rw,"), "{mounts}");
        assert_eq!(p.link("/proc/mounts"), Ok("self/mounts".into()));
        assert_eq!(p.text("/proc/2/mounts"), Ok(mounts));

        // Only a process itself can change its name.
        let comm = p.open("/proc/2/comm", 0);
        assert_eq!(p.call(SYS_WRITE, &[comm, dir, 1]), err(Errno::EINVAL));
        for missing in [
            "/proc/3",
            "/proc/3/stat",
            "/proc/2/task/1/stat",
            "/proc/2/x",
        ] {
            assert_eq!(p.text(missing), err(Errno::ENOENT), "{missing}");
        }
        for path in ["/proc/2/stat", "/proc/2/status"] {
            let path = p.path(0, path);
            let flags = u64::from(O_WRONLY);
            assert_eq!(p.call(SYS_OPEN, &[path, flags]), err(Errno::EROFS));
        }
    }

    #[test]
    fn an_ended_process_is_in_proc_until_its_parent_waits() {
        let mut p = Stepped::boot(&[]);
        let mut child = p.fork();
        let [stat, status, task, fds] = ["stat", "status", "task", "fd"].map(|name| {
            let path = p.path(0, &format!("/proc/2/{name}"));
            p.call(SYS_OPEN, &[path, 0, 0]).unwrap()
        });
        p.switch(&mut child);
        p.kernel.frame.inner.advance_ns(1);
        let ids = [SYS_SETRESGID, SYS_SETRESUID].map(|nr| p.call(nr, &[5, 5, 5]));
        assert_eq!(ids, [Ok(0), Ok(0)]);
        p.exit(true);
        p.switch(&mut child);

        assert_eq!(p.numbers("/proc"), Ok(vec![1, 2]));
        assert_eq!(p.stat_fields("/proc/2/stat")[..2], ["Z", "1"]);
        assert_eq!(p.text("/proc/2/comm"), Ok("init\n".into()));
        let text = p.text("/proc/2/status").unwrap();
        assert!(text.contains("State:\tZ (zombie)\n"), "{text}");
        assert!(text.contains("\nUid:\t5\t5\t5\t5\nGid:\t5\t5\t5\t5\n"));
        for empty in ["cmdline", "environ", "maps"] {
            let path = format!("/proc/2/{empty}");
            assert_eq!(p.text(&path), Ok(String::new()), "{empty}");
        }
        assert_eq!(p.numbers("/proc/2/fd"), Ok(vec![]));
        assert_eq!(p.numbers("/proc/2/task"), Ok(vec![2]));
        for link in ["cwd", "exe", "root", "fd/0"] {
            let path = format!("/proc/2/{link}");
            assert_eq!(p.link(&path), err(Errno::ENOENT), "{link}");
        }

        // Then it is gone, also for those who have opened its files.
        assert_eq!(p.call(SYS_WAIT4, &[u64::MAX, 0, 0, 0]), Ok(2));
        assert_eq!(p.numbers("/proc"), Ok(vec![1]));
        assert_eq!(p.text("/proc/2/stat"), err(Errno::ENOENT));
        for fd in [stat, status] {
            assert_eq!(p.read_text(fd), err(Errno::ESRCH));
        }
        for fd in [task, fds] {
            assert_eq!(p.numbers_at(fd), err(Errno::ENOENT));
        }
        assert!(p.kernel.tg_rusage.keys().all(|tgid| tgid.get() == 1));
    }

    #[test]
    fn threads_are_in_the_directory_of_their_process() {
        let mut p = Stepped::boot(&[]);
        p.kernel.frame.inner.advance_ns(1_000_000_000);
        let mut worker = p.thread();
        let mut other = p.fork();
        assert_eq!((worker.tid.get(), other.tid.get()), (2, 3));
        assert_eq!(p.numbers("/proc"), Ok(vec![1, 3]));
        assert_eq!(p.numbers("/proc/1/task"), Ok(vec![1, 2]));
        assert_eq!(p.stat_fields("/proc/1/stat")[20 - 3], "2");

        // The main thread can give the other one a name.
        let comm = p.open("/proc/self/task/2/comm", 0);
        let name = p.path(1, "worker");
        assert_eq!(p.call(SYS_WRITE, &[comm, name, 6]), Ok(6));
        assert_eq!(p.text("/proc/1/task/2/comm"), Ok("worker\n".into()));
        assert_eq!(p.text("/proc/1/comm"), Ok("init\n".into()));
        let status = p.text("/proc/1/task/2/status").unwrap();
        assert!(status.contains("\nTgid:\t1\nPid:\t2\nPPid:\t0\n"));

        p.switch(&mut worker);
        let links = ["/proc/self", "/proc/thread-self"].map(|path| p.link(path));
        assert_eq!(links, [Ok("1".into()), Ok("1/task/2".into())]);
        assert_eq!(p.text("/proc/thread-self/comm"), Ok("worker\n".into()));
        let fields = p.stat_fields("/proc/thread-self/stat");
        assert_eq!((&fields[22 - 3][..], &fields[38 - 3][..]), ("100", "-1"));
        p.switch(&mut worker);

        // A process whose first thread has ended is still there.
        p.exit(false);
        p.switch(&mut worker);
        for path in ["/proc/1/stat", "/proc/1/task/1/stat"] {
            let fields = p.stat_fields(path);
            assert_eq!((&fields[0][..], &fields[20 - 3][..]), ("Z", "1"));
        }
        assert_eq!(p.stat_fields("/proc/thread-self/stat")[0], "R");
        assert_eq!(p.text("/proc/1/comm"), Ok("init\n".into()));
        assert_eq!(p.numbers("/proc/self/task"), Ok(vec![1, 2]));
        assert_eq!(p.link("/proc/self/exe"), err(Errno::ENOENT));
        assert_eq!(p.link("/proc/thread-self/exe"), Ok("/bin/init".into()));
        p.switch(&mut other);
        assert_eq!(p.numbers("/proc/1/task"), Ok(vec![1, 2]));
    }

    #[test]
    fn some_files_of_a_process_are_private() {
        let mut p = Stepped::boot(&[]);
        let mut child = p.fork();
        let mut sibling = p.fork();
        let set_user = |p: &mut Stepped, task: &mut Task, id: u64| {
            p.switch(task);
            for nr in [SYS_SETRESGID, SYS_SETRESUID] {
                assert_eq!(p.call(nr, &[id, id, id]), Ok(0));
            }
            p.switch(task);
        };
        set_user(&mut p, &mut child, 5);
        set_user(&mut p, &mut sibling, 5);
        let root_shown = p.stat_fields("/proc/2/stat")[28 - 3].clone();
        assert_ne!(root_shown, "0");

        p.switch(&mut child);
        for private in ["cwd", "exe", "root", "fd/0"] {
            let path = format!("/proc/1/{private}");
            assert_eq!(p.link(&path), err(Errno::EACCES), "{private}");
        }
        for private in ["environ", "maps", "fd/0"] {
            let path = format!("/proc/1/{private}");
            assert_eq!(p.text(&path), err(Errno::EACCES), "{private}");
        }
        assert_eq!(p.numbers("/proc/1/fd"), err(Errno::EACCES));
        // The rest is for everyone, but for where things are.
        for public in ["cmdline", "comm", "statm", "status"] {
            assert!(p.text(&format!("/proc/1/{public}")).is_ok(), "{public}");
        }
        assert_eq!(p.stat_fields("/proc/1/stat")[28 - 3], "0");
        // The same user, and the process itself.
        assert_eq!(p.link("/proc/3/exe"), Ok("/bin/init".into()));
        assert_eq!(p.link("/proc/self/exe"), Ok("/bin/init".into()));
        assert_eq!(p.stat_fields("/proc/3/stat")[28 - 3], root_shown);
        let set_dumpable = [
            u64::from(crate::runtime_syscalls::PR_SET_DUMPABLE as u32),
            0,
        ];
        p.switch(&mut sibling);
        assert_eq!(p.call(SYS_PRCTL, &set_dumpable), Ok(0));
        p.switch(&mut sibling);
        assert_eq!(p.link("/proc/3/exe"), err(Errno::EACCES));

        // `stat` shows whose process it is.
        let (path, out) = (p.path(0, "/proc/3/stat"), TEST_SCRATCH_VA + 1024);
        assert_eq!(p.call(SYS_STAT, &[path, out]), Ok(0));
        let owner = p.load(out + 28, 8).unwrap();
        assert_eq!(owner, [5, 0, 0, 0, 5, 0, 0, 0]);
    }

    #[test]
    fn cmdline_and_environ_come_from_the_memory_of_the_process() {
        let mut p = Stepped::boot(&[("/bin/tool", b"#!/bin/init -x\n")]);
        let mut child = p.fork();
        p.switch(&mut child);
        p.exec("/bin/tool", &["ignored", "one", "", "two"]).unwrap();
        p.map_scratch();
        p.switch(&mut child);
        let cmdline = "/bin/init\0-x\0/bin/tool\0one\0\0two\0";
        assert_eq!(p.text("/proc/2/cmdline"), Ok(cmdline.into()));
        assert_eq!(p.text("/proc/2/comm"), Ok("tool\n".into()));
        assert_eq!(p.link("/proc/2/exe"), Ok("/bin/init".into()));
        assert_eq!(p.stat_fields("/proc/2/stat")[1], "1");

        let (_, memory, _) = {
            let record = p.kernel.procs.process(child.tid).unwrap();
            p.kernel.procs.addr_space(record.addr_space).unwrap()
        };
        let stack = memory.initial_stack();
        let (args, env) = (stack.args_start, stack.env_start);
        assert_eq!(env - args, cmdline.len() as u64);

        // A program can write another title over its arguments.
        p.switch(&mut child);
        let mut title = vec![0; cmdline.len()];
        title[..5].copy_from_slice(b"short");
        p.store(args, &title).unwrap();
        p.switch(&mut child);
        let mut expected = String::from("short");
        expected.extend(core::iter::repeat_n('\0', cmdline.len() - 5));
        assert_eq!(p.text("/proc/2/cmdline"), Ok(expected));
        // If that goes on where the environment was, it ends at its first NUL byte.
        p.switch(&mut child);
        p.store(args, &vec![b'x'; cmdline.len()]).unwrap();
        p.switch(&mut child);
        let title = "x".repeat(cmdline.len());
        assert!(p.text("/proc/2/cmdline").unwrap().starts_with(&title));

        // Reads go on where the last one ended, and `pread64` leaves the position alone.
        let (path, buf) = (p.path(0, "/proc/self/cmdline"), TEST_SCRATCH_VA + 1024);
        let fd = p.call(SYS_OPEN, &[path, 0, 0]).unwrap();
        for (nr, offset, expected) in [
            (SYS_READ, 0, &b"/bi"[..]),
            (SYS_PREAD64, 5, b"ini"),
            (SYS_READ, 0, b"n/i"),
            (SYS_PREAD64, 50, b""),
        ] {
            let len = p.call(nr, &[fd, buf, 3, offset]).unwrap();
            assert_eq!(p.load(buf, len as usize).unwrap(), expected);
        }
        let bad = [fd, 0x10, 3, 0];
        assert_eq!(p.call(SYS_READ, &bad), err(Errno::EFAULT));
        assert_eq!(p.call(SYS_LSEEK, &[fd, 0, 1]), Ok(6));
    }

    #[test]
    fn maps_names_the_files() {
        // Only whole pages of a program are shared with its file.
        let program = make_static_elf64(&[0x90; PAGE_SIZE as usize], &[], 0);
        let mut p = Stepped::boot(&[("/data", &[7; 5000]), ("/bin/program", &program)]);
        p.exec("/bin/program", &["program"]).unwrap();
        p.map_scratch();
        let fd = p.open("/data", 0);
        let map = [0, 2 * PAGE_SIZE, 1, 2, fd];
        let data = p.call(SYS_MMAP, &map).unwrap();
        let end = data + 2 * PAGE_SIZE;
        let line = |maps: &str| {
            let start = format!("{data:08x}-{end:08x} r--p 00000000 ");
            let mut lines = maps.lines();
            let line = lines.find(|line| line.starts_with(&start)).expect(maps);
            assert_eq!(&line[72..73], " ");
            String::from(&line[73..])
        };
        let maps = p.text("/proc/self/maps").unwrap();
        assert_eq!(line(&maps), "/data");
        for name in ["/bin/program", "[stack]"] {
            assert!(maps.lines().any(|line| line.ends_with(name)), "{maps}");
        }
        // The inode is the one that `stat` reports.
        let out = TEST_SCRATCH_VA + 1024;
        assert_eq!(p.call(SYS_FSTAT, &[fd, out]), Ok(0));
        let inode = u64::from_le_bytes(p.load(out + 8, 8).unwrap().try_into().unwrap());
        let device = u64::from_le_bytes(p.load(out, 8).unwrap().try_into().unwrap());
        let (major, minor) = (device >> 8 & 0xfff, device & 0xff);
        let shown = format!(" {major:02x}:{minor:02x} {inode} ");
        assert!(maps.contains(&shown), "{shown} is not in {maps}");

        // Other processes see the same, and what happened to the name.
        let mut child = p.fork();
        let [from, to] = [(0, "/data"), (1, "/new")].map(|(n, path)| p.path(n, path));
        assert_eq!(p.call(SYS_RENAME, &[from, to]), Ok(0));
        p.switch(&mut child);
        let maps = p.text("/proc/1/maps").unwrap();
        assert_eq!(line(&maps), "/data (deleted)");
    }

    #[test]
    fn files_about_the_system_count_time_and_threads() {
        let mut p = Stepped::boot(&[]);
        p.kernel.frame.inner.advance_ns(100_000_000_000);
        p.kernel.busy_ns = 40_000_000_000;
        let _child = p.fork();
        let _thread = p.thread();
        assert_eq!(p.text("/proc/uptime"), Ok("100.00 60.00\n".into()));
        assert_eq!(p.text("/proc/loadavg"), Ok("0.00 0.00 0.00 3/3 3\n".into()));
        let stat = p.text("/proc/stat").unwrap();
        assert!(stat.starts_with("cpu  4000 0 0 6000 "), "{stat}");
        assert!(stat.contains("\nprocs_running 3\n"), "{stat}");
    }
}
