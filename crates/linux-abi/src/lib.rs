//! Pruned Linux syscall ABI, task/FD tables, VMA management, and ELF loading.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod agent_kernel;
pub mod console;
pub mod epoll;
pub mod errno;
mod event_objects;
pub mod eventfd;
pub mod execve;
pub mod fd_table;
pub mod file_locks;
pub mod file_mmap;
mod file_pages;
pub mod file_syscalls;
pub mod frame_alloc;
pub mod futex_rseq;
pub mod heap;
pub mod inotify;
pub mod line_discipline;
pub mod local_socket;
pub mod misc_syscalls;
pub mod page_fault;
pub mod pipe;
pub mod proc_files;
pub mod process;
pub mod process_timers;
pub mod pty;
pub mod run_loop;
pub mod runtime_syscalls;
pub mod scheduler;
pub mod script;
pub mod shared_files;
pub mod signals;
pub mod socket_syscalls;
pub mod syscall;
pub mod task;
pub mod timerfd;
pub mod unix_socket;
pub mod user_copy;
pub mod vm_mappings;
pub mod wait_queue;

pub use agent_kernel::{
    parse_init_cmdline, run_agent_kernel, run_agent_kernel_with, run_agent_kernel_with_net,
    run_cpu, AgentKernel, AgentKernelConfig, AgentKernelError, CmdlineError, ParsedCmdline,
    UnseededEntropy, VirtioBlkBlockIo, DEFAULT_SNAPFS_CACHE_CAPACITY,
};
pub use console::{
    init_stdio_fds, mask_exit_status, sys_exit, sys_exit_group, sys_exit_group_init, sys_exit_init,
    sys_read_stdin, sys_write_stdio, sys_write_stdio_with_preempt, sys_writev_stdio,
    sys_writev_stdio_with_preempt, ConsoleRingWriter, IoVec, IOVEC_SIZE, STDERR_FD, STDIN_FD,
    STDOUT_FD, UIO_MAXIOV,
};
pub use epoll::{
    validate_epoll_create_flags, EpollEntry, EpollEvent, EpollInstance, EpollSource, EpollTable,
    EpollWaitOutcome, NoopEpollSource, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT,
    EPOLLOUT, EPOLLPRI, EPOLLRDBAND, EPOLLRDHUP, EPOLLRDNORM, EPOLLWRBAND, EPOLLWRNORM,
    EPOLL_ALWAYS_REPORTED, EPOLL_CLOEXEC, EPOLL_CONTROL_FLAGS, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, EPOLL_EVENT_SIZE, EPOLL_INTEREST_MASK, EPOLL_VALID_FLAGS, MAX_EPOLL_EVENTS,
    MAX_EPOLL_NESTING_DEPTH,
};
pub use errno::Errno;
pub use eventfd::{
    validate_eventfd_flags, EventFd, EventFdFlags, EventFdTable, EFD_CLOEXEC, EFD_NONBLOCK,
    EFD_SEMAPHORE, EVENTFD_MAX_VALUE, EVENTFD_VALID_FLAGS, EVENTFD_VALUE_SIZE,
};
pub use execve::{
    copy_exec_string_array, execve_elf, load_elf_image, parse_elf64, parse_elf64_from_fs,
    reset_regs_for_exec, Elf64Header, Elf64Phdr, ExecveError, ExecveParams, ExecveResult,
    LoadSegment, LoadedImageInfo, ParsedElf, TlsSegment, AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY,
    AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM,
    AT_RANDOM, AT_SECURE, AT_UID, DEFAULT_CLKTCK, DEFAULT_INTERP_LOAD_BIAS,
    DEFAULT_MAX_PREPOP_PAGES, DEFAULT_PIE_LOAD_BIAS, DEFAULT_RFLAGS, DEFAULT_STACK_SIZE,
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN,
    ET_EXEC, EV_CURRENT, MAX_ARGS, MAX_ARG_STR_LEN, MAX_ELF_TOTAL_MEMSZ, MAX_ENVS, MAX_INTERP_LEN,
    MAX_PHNUM, MAX_STACK_BYTES, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_RELRO, PT_GNU_STACK,
    PT_INTERP, PT_LOAD, PT_NULL, PT_PHDR, PT_TLS, USER_STACK_TOP,
};
pub use fd_table::{
    FDTable, FdFlags, ObjectId, OfdId, OfdKind, OffsetGuard, OpenFileDesc, OpenFlags,
    DEFAULT_MAX_FDS, FD_CLOEXEC, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY,
};
pub use file_mmap::{
    compute_fault_around_window, mmap_file, resolve_file_page_fault, FileCacheKey,
    FileFaultOutcome, FileMmapBacking, FilePageCache, FilePageCacheStats, MmapArgs,
    DEFAULT_FILE_PAGE_CACHE_CAPACITY, FAULT_AROUND_PAGES, SIGBUS,
};
pub use file_syscalls::{
    compose_posix_mode, dir_entry_kind_to_dt, dirent64_reclen, encode_dirent64, sys_fdatasync,
    sys_fsync, sys_ftruncate, sys_getdents64, sys_linkat, sys_lseek, sys_mkdirat, sys_openat,
    sys_pread64, sys_pread64_with_preempt, sys_pwrite64, sys_pwrite64_with_preempt, sys_read_file,
    sys_read_file_with_preempt, sys_readv_file, sys_readv_file_with_preempt, sys_renameat,
    sys_renameat2, sys_symlinkat, sys_unlinkat, sys_write_file, sys_write_file_with_preempt,
    sys_writev_file, sys_writev_file_with_preempt, FsContext, LinuxStat, Statx, StatxTimestamp,
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW,
    DIRENT64_HEADER_LEN, DT_DIR, DT_LNK, DT_REG, DT_UNKNOWN, MAX_APPEND_STAGE_BYTES, MAX_IO_CHUNK,
    RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT, SEEK_CUR, SEEK_END, SEEK_SET, STATX_ATIME,
    STATX_BASIC_STATS, STATX_BLOCKS, STATX_BTIME, STATX_CTIME, STATX_GID, STATX_INO, STATX_MODE,
    STATX_MTIME, STATX_NLINK, STATX_SIZE, STATX_SIZE_BYTES, STATX_TYPE, STATX_UID, STAT_SIZE_BYTES,
    S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};
pub use frame_alloc::{FrameAllocator, PageFrame};
pub use futex_rseq::{
    read_user_timespec, read_user_u32, read_user_u64, release_clear_child_tid,
    release_clear_child_tid_with_cow, rseq_preempt_abort_if_in_cs,
    rseq_preempt_abort_if_in_cs_with_cow, sys_arch_prctl, sys_arch_prctl_with_cow, sys_futex,
    sys_futex_with_key_resolver, sys_futex_with_resolver, sys_get_robust_list,
    sys_get_robust_list_from_table, sys_get_robust_list_with_cow, sys_rseq, sys_rseq_with_cow,
    sys_set_robust_list, sys_set_tid_address, validate_futex_addr, wake_cleared_child_tids,
    wake_cleared_child_tids_with_key_resolver, wake_cleared_child_tids_with_resolver,
    walk_robust_list_on_exit, walk_robust_list_on_exit_with_cow,
    walk_robust_list_on_exit_with_cow_key_resolver, walk_robust_list_on_exit_with_resolver,
    write_user_u32, write_user_u64, FutexKey, FutexTable, FutexWaitOutcome, FutexWaiter,
    RobustList, RobustListHead, RobustWalkReport, RseqAbi, RseqCs, RseqRegistration, RseqTable,
    ARCH_GET_FS, ARCH_GET_GS, ARCH_SET_FS, ARCH_SET_GS, FUTEX_BITSET_MATCH_ANY,
    FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_OWNER_DIED, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_TID_MASK, FUTEX_WAIT, FUTEX_WAITERS, FUTEX_WAIT_BITSET, FUTEX_WAKE,
    FUTEX_WAKE_BITSET, ROBUST_LIST_HEAD_SIZE, ROBUST_LIST_LIMIT, RSEQ_ABI_ALIGN, RSEQ_ABI_SIZE,
    RSEQ_CS_FLAG_NO_RESTART_ON_MIGRATE, RSEQ_CS_FLAG_NO_RESTART_ON_PREEMPT,
    RSEQ_CS_FLAG_NO_RESTART_ON_SIGNAL, RSEQ_FLAG_UNREGISTER, SYS_GET_ROBUST_LIST,
    SYS_SET_ROBUST_LIST,
};
pub use heap::HeapRoom;
pub use inotify::{
    FileEvent, InotifyTable, INOTIFY_EVENT_SIZE, IN_ACCESS, IN_ALL_EVENTS, IN_ATTRIB, IN_CLOEXEC,
    IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW,
    IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY, IN_MOVED_FROM,
    IN_MOVED_TO, IN_MOVE_SELF, IN_NONBLOCK, IN_ONESHOT, IN_ONLYDIR, IN_OPEN, IN_Q_OVERFLOW,
    MAX_INOTIFY_EVENTS, MAX_INOTIFY_INSTANCES, MAX_INOTIFY_WATCHES,
};
pub use misc_syscalls::{
    copy_uts_field, generate_boot_id, getrandom_entropy_mode, makedev, render_proc_node,
    resolve_pseudo_path, statx_for_pseudo_node, sys_getcpu, sys_getcpu_with_id, sys_getegid,
    sys_geteuid, sys_getgid, sys_getpgid, sys_getpgrp, sys_getpid, sys_getppid, sys_getrandom,
    sys_getrandom_with_preempt, sys_getresgid, sys_getresuid, sys_getrlimit, sys_getsid,
    sys_gettid, sys_getuid, sys_prlimit64, sys_setpgid, sys_setrlimit, sys_setsid, sys_sysinfo,
    sys_umask, sys_uname, validate_getrandom_flags, EntropyError, EntropyIoOutcome, EntropyMode,
    EntropySource, KernelParameter, MiscProcessState, PseudoFs, PseudoNode, PseudoPathMatch,
    RLimit, ResourceLimits, SysInfo, SystemView, UtsName, DEFAULT_RLIMIT_MEMLOCK,
    DEFAULT_RLIMIT_MSGQUEUE, DEFAULT_RLIMIT_NOFILE_MAX, DEFAULT_RLIMIT_NPROC,
    DEFAULT_RLIMIT_STACK_CUR, DEVFS_DEV_MINOR, DEV_NULL_RDEV, DEV_RANDOM_RDEV, DEV_URANDOM_RDEV,
    DEV_ZERO_RDEV, DT_CHR, DT_CHR_TYPE, GETRANDOM_CHUNK_SIZE, GETRANDOM_MAX_LEN, GRND_INSECURE,
    GRND_NONBLOCK, GRND_RANDOM, GRND_VALID_FLAGS, O_NOFOLLOW, PROCFS_DEV_MINOR, PSEUDO_DEV_MAJOR,
    PSEUDO_MAX_COMPONENTS, PSEUDO_MAX_PATH_LEN, PSEUDO_MAX_RENDER_BYTES, PSEUDO_OBJECT_ID_BASE,
    RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE, RLIMIT_LOCKS, RLIMIT_MEMLOCK,
    RLIMIT_MSGQUEUE, RLIMIT_NICE, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_RSS, RLIMIT_RTPRIO,
    RLIMIT_RTTIME, RLIMIT_SIGPENDING, RLIMIT_SIZE, RLIMIT_STACK, RLIM_INFINITY, RLIM_NLIMITS,
    SYSINFO_SIZE, S_IFCHR, UTSNAME_FIELD_LEN, UTSNAME_SIZE,
};
pub use page_fault::{
    resolve_page_fault, resolve_page_fault_with_rip, PageFaultErrorCode, PageFaultOutcome,
    SingleSpaceFaultHandler, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT, PF_ERR_RESERVED, PF_ERR_USER,
    PF_ERR_WRITE,
};
pub use pipe::{
    validate_pipe_flags, Pipe, PipeTable, PipeWriteError, DEFAULT_PIPE_CAPACITY,
    MAX_TOTAL_PIPE_BYTES, PIPE_BUF, PIPE_VALID_FLAGS,
};
pub use proc_files::{
    FdPlace, LinkTarget, ProcTask, ProcessFile, ProcessState, ProcessView, Processes, SignalSets,
    TextWindow,
};
pub use process::{
    copy_clone_args_from_user, init_pid, w_exitcode, w_termsig, wcoredump, wexitstatus, wifexited,
    wifsignaled, wtermsig, AddrSpaceId, AsidAllocator, CloneArgs, Credentials, EndedLeader,
    ExitOutcome, ExitStatus, FdTableId, NoopOfdRefHook, OfdRefHook, ProcessRecord, ProcessTable,
    SighandId, TeardownStepOutcome, ThreadGroup, WaitResult, CLONE_ARGS_SIZE_VER0,
    CLONE_ARGS_SIZE_VER1, CLONE_ARGS_SIZE_VER2, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID,
    CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SUPPORTED_FLAGS,
    CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, INIT_PID_RAW, MAX_SIGNAL, PID_MAX, RUSAGE_SIZE, SIGCHLD,
    SIGKILL, SIGSEGV, SIGTERM, WAIT4_VALID_OPTIONS, WCONTINUED, WNOHANG, WUNTRACED,
};
pub use run_loop::{
    DefaultPageFaultHandler, EventDisposition, EventHandler, KernelLoop, NoopEventHandler,
    PageFaultHandler, RunStopReason, StepOutcome,
};
pub use runtime_syscalls::{
    check_mode_access, classify_at_path, classify_madvise, decode_sigstack, disabled_sigstack,
    encode_sigstack, normalize_posix_path, on_alt_stack, sys_capget, sys_getrusage, sys_ioctl,
    sys_sched_getaffinity, validate_new_sigstack, FsInfo, FsInfoId, FsInfoTable, PathContext,
    PollFd, ResolvedPathKind, TaskRuntimeState, ThreadGroupRusage, _LINUX_CAPABILITY_VERSION_1,
    _LINUX_CAPABILITY_VERSION_2, _LINUX_CAPABILITY_VERSION_3, AT_EACCESS, CAP_DATA_SIZE,
    CAP_HEADER_SIZE, FIOCLEX, FIONBIO, FIONCLEX, F_OK, MADV_DONTNEED, MADV_FREE, MADV_NORMAL,
    MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED, MAX_POLL_FDS, MAX_RUNTIME_PATH_LEN, MINSIGSTKSZ,
    POLLFD_SIZE, PR_GET_DUMPABLE, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_SET_DUMPABLE, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_VMA, PR_SET_VMA_ANON_NAME, RUSAGE_CHILDREN, RUSAGE_SELF,
    RUSAGE_THREAD, R_OK, SIGSTACK_SIZE, SS_ONSTACK, TASK_COMM_LEN, TCGETS, TIOCGWINSZ, W_OK, X_OK,
};
pub use scheduler::{
    clock_gettime, clock_gettime_with_offset, IdleResult, Scheduler, SleepOutcome, TimeSpec,
    TimerPreemptHandler, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME, DEFAULT_QUANTUM_NS,
    NSEC_PER_SEC,
};
pub use signals::{
    decode_fpstate_64, default_action, deliver_pending_signal, deliver_pending_signal_with_options,
    deliver_pending_signal_with_xsave, deliver_pending_signal_with_xsave_and_hook,
    encode_fpstate_64, force_signal, is_rt_signal, is_uncatchable_signal, is_valid_signal, kill,
    kill_with_outcome, rt_sigaction, rt_sigprocmask, sanitize_user_rflags, send_signal_group,
    send_signal_task, should_auto_reap_child, sys_rt_sigaction, sys_rt_sigprocmask,
    sys_rt_sigreturn, sys_rt_sigreturn_or_kill, sys_rt_sigreturn_or_kill_with_xsave,
    sys_rt_sigreturn_with_xsave, tgkill, tgkill_with_outcome, tkill, tkill_with_outcome,
    validate_fpstate_mxcsr, DefaultAction, PendingSignals, QueuedSignal, RtSigFrame, SigAction,
    SigContext, SigFlags, SigInfo, SigSet, SigStack, SignalDelivery, SignalDispositions,
    SignalFaultReason, SignalSendOutcome, SignalTable, SigreturnError, UContext, CLD_CONTINUED,
    CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, DEFAULT_FCW, DEFAULT_MXCSR,
    FALLBACK_MXCSR_MASK, FPSTATE_ALIGN, FPSTATE_FXSAVE_SIZE, FPSTATE_MAX_SIZE, FPSTATE_MIN_SIZE,
    FPSTATE_SW_RESERVED_OFFSET, FPSTATE_XSAVE_HEADER_OFFSET, FPSTATE_XSAVE_HEADER_SIZE,
    FP_XSTATE_MAGIC1, FP_XSTATE_MAGIC2, FXSAVE_MXCSR_MASK_OFFSET, FXSAVE_MXCSR_OFFSET,
    MAX_RT_SIGNALS_PER_TASK, RED_ZONE_SIZE, RT_SIGFRAME_MAGIC, RT_SIGFRAME_SIGINFO_OFFSET,
    RT_SIGFRAME_SIZE, RT_SIGFRAME_UCONTEXT_OFFSET, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER,
    SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_RESTORER, SA_SIGINFO, SIGABRT, SIGACTION_SIZE,
    SIGALRM, SIGCONT, SIGCONTEXT_SIZE, SIGFPE, SIGHUP, SIGILL, SIGINFO_SIZE, SIGINT, SIGIO, SIGIOT,
    SIGPIPE, SIGPOLL, SIGPROF, SIGPWR, SIGQUIT, SIGRTMAX, SIGRTMIN, SIGSET_SIZE, SIGSTKFLT,
    SIGSTOP, SIGSYS, SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1, SIGUSR2, SIGVTALRM,
    SIGWINCH, SIGXCPU, SIGXFSZ, SIG_BLOCK, SIG_DFL, SIG_ERR, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK,
    SI_KERNEL, SI_QUEUE, SI_TKILL, SI_USER, SS_DISABLE, UCONTEXT_SIZE, USER_CS,
};
pub use socket_syscalls::{
    agent_socket_table_config, decode_sockopt_value, encode_sockopt_value, parse_accept4_flags,
    parse_socket_type_flags, BoxedSocketStack, MsgHdr, SockAddrIn, SocketOpOutcome, SocketPollOps,
    SocketRecvResult, SocketTable, ACCEPT4_VALID_FLAGS, AF_INET, AF_INET6, AF_UNSPEC,
    AGENT_MAX_EXTRA_LISTENER_SLOTS, AGENT_MAX_LISTEN_BACKLOG, AGENT_MAX_SOCKETS,
    AGENT_SOCKET_RING_BUDGET_BYTES, AGENT_TCP_BUF_BYTES, AGENT_UDP_BUF_BYTES, IPPROTO_IP,
    IPPROTO_TCP, IPPROTO_UDP, IP_TTL, LINGER_SIZE, MAX_LISTEN_BACKLOG_ARG, MAX_MSG_IOV,
    MAX_SOCKET_IO_BYTES, MSGHDR_SIZE, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC,
    MSG_VALID_RECV_MASK, MSG_VALID_SEND_MASK, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCKADDR_IN_SIZE,
    SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM, SOCK_TYPE_MASK,
    SOL_SOCKET, SO_BROADCAST, SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_RCVBUF, SO_REUSEADDR,
    SO_REUSEPORT, SO_SNDBUF, SO_TYPE, TCP_KEEPIDLE, TCP_MAXSEG, TCP_NODELAY,
};
pub use syscall::*;
pub use task::{is_valid_user_asid, Task, TaskId, TaskState};
pub use timerfd::{
    validate_timerfd_clock, ITimerSpec, TimerFd, TimerFdFlags, TimerFdTable, CLOCK_BOOTTIME,
    ITIMERSPEC_SIZE, MAX_TIMERFDS, TFD_CLOEXEC, TFD_CREATE_VALID_FLAGS, TFD_NONBLOCK,
    TFD_SETTIME_VALID_FLAGS, TFD_TIMER_ABSTIME, TIMERFD_VALUE_SIZE,
};
pub use user_copy::{
    copy_cstr_from_user, copy_from_user_chunked, copy_to_user_chunked, validate_user_range,
    PREEMPT_COPY_CHUNK,
};
pub use vm_mappings::{
    MmapFlags, PageSlot, Program, RwxPageMode, VmMapSet, VmMapping, DEFAULT_MMAP_BASE,
    MAX_VMAS_PER_AS, USER_MMAP_MIN,
};
pub use wait_queue::{
    IoResult, IpcIdAlloc, NoopReadinessHook, ObjectIdAlloc, PollEvents, ReadinessHook,
    ReadyNotification, ReadyWatcher, WaitQueue, WaitQueueId, WaitQueueIdAlloc, WaitQueueKind,
    Waiter, WakeSummary, WatcherId, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI,
    POLLRDBAND, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};

#[cfg(test)]
mod tests {
    extern crate std;
    use std::boxed::Box;
    use std::cell::Cell;
    use std::string::ToString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::vec;
    use std::vec::Vec;

    use frame_api::{EventMask, FrameError, UntypedSliceOps, VerifiedFrame, VmSpaceOps};
    use frame_mock::MockFrame;
    use hv_abi::{
        BootInfo, HvStatus, MmuOp, MmuProgress, ProtFlags, SnapAck, UserExitInfo, UserExitReason,
        UserRegs, MAX_USER_ASIDS, PAGE_SIZE, USER_VA_LIMIT,
    };

    use super::*;

    fn test_task(asid: u16) -> Task {
        let tid = TaskId::new(1).unwrap();
        Task::new(tid, tid, asid, UserRegs::default()).unwrap()
    }

    fn map_rw(frame: &mut MockFrame, asid: u16, va: u64, gpa: u64) {
        let prot = ProtFlags::READ.union(ProtFlags::WRITE);
        let p = frame
            .user_space_mut()
            .map_untyped(asid, va, gpa, prot)
            .unwrap();
        assert_eq!(p.status_code(), Ok(HvStatus::Ok));
    }

    struct ErrRunUserSpace {
        err: FrameError,
    }

    impl VmSpaceOps for ErrRunUserSpace {
        fn untyped_ram_range(&self) -> (u64, u64) {
            (0, 0)
        }

        fn map_untyped(
            &mut self,
            _asid: u16,
            _vaddr: u64,
            _gpa: u64,
            _prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            Err(self.err)
        }

        fn map_batch(&mut self, _asid: u16, _ops: &[MmuOp]) -> Result<MmuProgress, FrameError> {
            Err(self.err)
        }

        fn unmap(&mut self, _asid: u16, _vaddr: u64, _len: u64) -> Result<MmuProgress, FrameError> {
            Err(self.err)
        }

        fn protect(
            &mut self,
            _asid: u16,
            _vaddr: u64,
            _gpa: u64,
            _prot: ProtFlags,
        ) -> Result<MmuProgress, FrameError> {
            Err(self.err)
        }

        fn run_user(
            &mut self,
            _asid: u16,
            _regs: &mut UserRegs,
        ) -> Result<UserExitInfo, FrameError> {
            Err(self.err)
        }

        fn copy_from_user(
            &self,
            _asid: u16,
            _user_vaddr: u64,
            _dst: &mut [u8],
        ) -> Result<(), FrameError> {
            Err(self.err)
        }

        fn copy_to_user(
            &mut self,
            _asid: u16,
            _user_vaddr: u64,
            _src: &[u8],
        ) -> Result<(), FrameError> {
            Err(self.err)
        }

        fn read_untyped(&self, _gpa: u64, _dst: &mut [u8]) -> Result<(), FrameError> {
            Err(self.err)
        }

        fn write_untyped(&mut self, _gpa: u64, _src: &[u8]) -> Result<(), FrameError> {
            Err(self.err)
        }

        fn zero_untyped_page(&mut self, _gpa: u64) -> Result<(), FrameError> {
            Err(self.err)
        }

        fn copy_untyped_page(&mut self, _src_gpa: u64, _dst_gpa: u64) -> Result<(), FrameError> {
            Err(self.err)
        }
    }

    struct DummyDma;

    impl UntypedSliceOps for DummyDma {
        fn len(&self) -> usize {
            0
        }

        fn read_bytes(&self, _off: usize, _dst: &mut [u8]) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn write_bytes(&self, _off: usize, _src: &[u8]) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn load_u16_acquire(&self, _off: usize) -> Result<u16, FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn store_u16_release(&self, _off: usize, _val: u16) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn load_u32_acquire(&self, _off: usize) -> Result<u32, FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn store_u32_release(&self, _off: usize, _val: u32) -> Result<(), FrameError> {
            Err(FrameError::OutOfBounds)
        }

        fn fence_seq_cst(&self) {}
    }

    struct ErrRunFrame {
        boot: BootInfo,
        vm: ErrRunUserSpace,
        dma: DummyDma,
        masked: bool,
    }

    impl ErrRunFrame {
        fn new(err: FrameError) -> Self {
            Self {
                boot: BootInfo::zeroed(),
                vm: ErrRunUserSpace { err },
                dma: DummyDma,
                masked: true,
            }
        }
    }

    impl VerifiedFrame for ErrRunFrame {
        type UserSpace = ErrRunUserSpace;
        type DmaRegion = DummyDma;

        fn boot_info(&self) -> &BootInfo {
            &self.boot
        }

        fn user_space(&self) -> &Self::UserSpace {
            &self.vm
        }

        fn user_space_mut(&mut self) -> &mut Self::UserSpace {
            &mut self.vm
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

        fn set_events_masked(&mut self, masked: bool) {
            self.masked = masked;
        }

        fn dma_notify(&mut self, _dev_queue_mask: u32) {}

        fn arm_timer(&mut self, _deadline_ns: u64) {}

        fn monotonic_ns(&self) -> u64 {
            0
        }

        fn wall_clock_ns(&self) -> u64 {
            0
        }

        fn halt_until_event(&mut self) {}

        fn ack_snapshot_commit(&mut self, _ack: &SnapAck) -> Result<(), FrameError> {
            Err(FrameError::InvalidState)
        }
    }

    #[test]
    fn errno_linux_ret_display_and_conversions() {
        assert_eq!(Errno::EPERM.to_linux_ret(), (-1i64) as u64);
        assert_eq!(Errno::ENOENT.to_linux_ret(), (-2i64) as u64);
        assert_eq!(Errno::EAGAIN.to_linux_ret(), (-11i64) as u64);
        assert_eq!(Errno::ENOMEM.to_linux_ret(), (-12i64) as u64);
        assert_eq!(Errno::EFAULT.to_linux_ret(), (-14i64) as u64);
        assert_eq!(Errno::EINVAL.to_linux_ret(), (-22i64) as u64);
        assert_eq!(Errno::ENAMETOOLONG.to_linux_ret(), (-36i64) as u64);
        assert_eq!(Errno::ENOSYS.to_linux_ret(), (-38i64) as u64);
        assert_eq!(Errno::EINPROGRESS.to_linux_ret(), (-115i64) as u64);
        assert_eq!(Errno::EFAULT.to_string(), "EFAULT (14)");

        assert_eq!(Errno::from(HvStatus::Ok), Errno::EINVAL);
        assert_eq!(Errno::from(HvStatus::Eperm), Errno::EPERM);
        assert_eq!(Errno::from(HvStatus::Eio), Errno::EIO);
        assert_eq!(Errno::from(HvStatus::Enomem), Errno::ENOMEM);
        assert_eq!(Errno::from(HvStatus::Efault), Errno::EFAULT);
        assert_eq!(Errno::from(HvStatus::Ebusy), Errno::EBUSY);
        assert_eq!(Errno::from(HvStatus::Einval), Errno::EINVAL);
        assert_eq!(Errno::from(HvStatus::Enosys), Errno::ENOSYS);

        assert_eq!(
            Errno::from(FrameError::Hypercall(HvStatus::Eio)),
            Errno::EIO
        );
        assert_eq!(Errno::from(FrameError::OutOfBounds), Errno::EFAULT);
        assert_eq!(Errno::from(FrameError::Fault), Errno::EFAULT);
        assert_eq!(Errno::from(FrameError::Unaligned), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidAsid), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidRange), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::InvalidRecord), Errno::EINVAL);
        assert_eq!(Errno::from(FrameError::NoMemory), Errno::ENOMEM);
        assert_eq!(Errno::from(FrameError::InvalidState), Errno::EAGAIN);
    }

    #[test]
    fn syscall_args_uses_r10_and_default_handler_returns_enosys() {
        let regs = UserRegs {
            rax: SYS_MMAP,
            rdi: 1,
            rsi: 2,
            rdx: 3,
            rcx: 0xDEAD_BEEF, // clobbered by SYSCALL; must NOT be used as arg3
            r10: 4,
            r8: 5,
            r9: 6,
            ..UserRegs::default()
        };
        let args = SyscallArgs::from_user_regs(&regs);
        assert_eq!(args.nr, SYS_MMAP);
        assert_eq!(args.args, [1, 2, 3, 4, 5, 6]);
        assert_eq!(args.arg(3), Some(4));
        assert_eq!(args.arg(6), None);

        let mut frame = MockFrame::default();
        let mut task = test_task(1);
        let mut handler = DefaultSyscallHandler;
        assert_eq!(
            handler.handle_syscall(&mut frame, &mut task, &args),
            Err(Errno::ENOSYS)
        );
    }

    #[test]
    fn task_validates_tid_and_asid() {
        assert_eq!(TaskId::new(0), None);
        let tid = TaskId::new(42).unwrap();
        assert_eq!(tid.get(), 42);
        assert_eq!(tid.to_string(), "42");

        assert_eq!(
            Task::new(tid, tid, 0, UserRegs::default()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            Task::new(tid, tid, MAX_USER_ASIDS + 1, UserRegs::default()),
            Err(Errno::EINVAL)
        );

        let mut task = Task::new(tid, tid, MAX_USER_ASIDS, UserRegs::default()).unwrap();
        assert_eq!(task.asid(), MAX_USER_ASIDS);
        assert!(task.is_runnable());
        assert!(!task.is_terminal());
        assert_eq!(task.set_asid(0), Err(Errno::EINVAL));
        assert_eq!(task.asid(), MAX_USER_ASIDS);
        task.set_asid(1).unwrap();
        assert_eq!(task.asid(), 1);
    }

    #[test]
    fn chunked_user_copy_drains_events_invokes_preempt_and_checks_bounds() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 1;
        let base_va = 0x4000_0000u64;
        let total = 2 * PREEMPT_COPY_CHUNK + 17;
        let page_count = (total as u64).div_ceil(PAGE_SIZE);
        for i in 0..page_count {
            map_rw(
                &mut frame,
                asid,
                base_va + i * PAGE_SIZE,
                ram_base + i * PAGE_SIZE,
            );
        }

        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let write_preempts = Cell::new(0usize);
        copy_to_user_chunked(&mut frame, asid, base_va, &payload, |f, events| {
            assert!(!f.events_masked());
            assert_eq!(events, EventMask::EMPTY);
            write_preempts.set(write_preempts.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(write_preempts.get(), 2);
        assert!(frame.events_masked());

        // Inject an event before copy_from_user_chunked; chunk boundary unmasks, drains, and re-masks.
        frame.inject_events(EventMask::TIMER);
        let mut out = vec![0u8; total];
        let mut seen_events = Vec::new();
        copy_from_user_chunked(&mut frame, asid, base_va, &mut out, |f, events| {
            assert!(!f.events_masked());
            seen_events.push(events);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen_events, vec![EventMask::TIMER, EventMask::EMPTY]);
        assert!(frame.events_masked());
        assert!(frame.take_pending_events().is_empty());
        assert_eq!(out, payload);

        // Preemption callback returning EINTR stops the copy immediately and still re-masks events.
        frame.inject_events(EventMask::VIRTIO_BLK);
        let mut interrupted = vec![0u8; total];
        let calls = Cell::new(0usize);
        let mut drained_on_err = EventMask::EMPTY;
        assert_eq!(
            copy_from_user_chunked(&mut frame, asid, base_va, &mut interrupted, |f, events| {
                assert!(!f.events_masked());
                drained_on_err = events;
                calls.set(calls.get() + 1);
                Err(Errno::EINTR)
            }),
            Err(Errno::EINTR)
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(drained_on_err, EventMask::VIRTIO_BLK);
        assert!(frame.events_masked());

        // Bounds checks: unmapped page, USER_VA_LIMIT ceiling, and u64 overflow.
        let mut small = [0u8; 8];
        assert_eq!(
            copy_from_user_chunked(&mut frame, asid, 0x5000_0000, &mut small, |_, _| Ok(())),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_from_user_chunked(&mut frame, asid, USER_VA_LIMIT - 4, &mut small, |_, _| Ok(
                ()
            )),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_to_user_chunked(&mut frame, asid, u64::MAX - 2, &small, |_, _| Ok(())),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_from_user_chunked(&mut frame, asid, USER_VA_LIMIT, &mut small, |_, _| Ok(())),
            Err(Errno::EFAULT)
        );

        // Zero-length copy within range is a no-op with zero preemption callbacks.
        let zero_calls = Cell::new(0usize);
        copy_from_user_chunked(&mut frame, asid, base_va, &mut [], |_, _| {
            zero_calls.set(zero_calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(zero_calls.get(), 0);
    }

    #[test]
    fn copy_cstr_from_user_handles_cross_page_limit_and_faults() {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 2;
        let va0 = 0x2000_0000u64;
        let va1 = va0 + PAGE_SIZE;
        map_rw(&mut frame, asid, va0, ram_base);
        map_rw(&mut frame, asid, va1, ram_base + PAGE_SIZE);

        // Cross-page NUL-terminated string spanning page 0 -> page 1 (page 2 stays unmapped).
        frame
            .user_space_mut()
            .copy_to_user(asid, va0 + PAGE_SIZE - 5, b"hello, world\0")
            .unwrap();
        let s = copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 64).unwrap();
        assert_eq!(s, b"hello, world");

        // Exact max_len succeeds; max_len - 1 returns ENAMETOOLONG.
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 12).unwrap(),
            b"hello, world"
        );
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0 + PAGE_SIZE - 5, 11),
            Err(Errno::ENAMETOOLONG)
        );

        // Missing NUL within max_len returns ENAMETOOLONG.
        frame
            .user_space_mut()
            .copy_to_user(asid, va0, b"abcdef")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, va0, 4),
            Err(Errno::ENAMETOOLONG)
        );

        // Unmapped address returns EFAULT.
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, 0x3000_0000, 16),
            Err(Errno::EFAULT)
        );

        // String right below USER_VA_LIMIT succeeds without reading past the limit.
        let top_page = USER_VA_LIMIT - PAGE_SIZE;
        map_rw(&mut frame, asid, top_page, ram_base + 2 * PAGE_SIZE);
        frame
            .user_space_mut()
            .copy_to_user(asid, USER_VA_LIMIT - 4, b"ok!\0")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT - 4, 128).unwrap(),
            b"ok!"
        );

        // Unterminated string hitting USER_VA_LIMIT returns EFAULT.
        frame
            .user_space_mut()
            .copy_to_user(asid, USER_VA_LIMIT - 4, b"nope")
            .unwrap();
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT - 4, 128),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            copy_cstr_from_user(frame.user_space(), asid, USER_VA_LIMIT, 128),
            Err(Errno::EFAULT)
        );
    }

    struct TestSyscalls {
        last_args: Option<SyscallArgs>,
        seen_masked: bool,
    }

    impl SyscallHandler<MockFrame> for TestSyscalls {
        fn handle_syscall(
            &mut self,
            frame: &mut MockFrame,
            task: &mut Task,
            args: &SyscallArgs,
        ) -> Result<SyscallOutcome, Errno> {
            self.last_args = Some(*args);
            self.seen_masked = frame.events_masked();
            match args.nr {
                SYS_GETTID => Ok(SyscallOutcome::Return(u64::from(task.tid.get()))),
                SYS_EXIT_GROUP => Ok(SyscallOutcome::ExitGroup(args.args[0] as i32)),
                SYS_EXIT => Ok(SyscallOutcome::Exit(args.args[0] as i32)),
                SYS_NANOSLEEP => Ok(SyscallOutcome::Yield(0x1234)),
                _ => Err(Errno::ENOSYS),
            }
        }
    }

    struct TestFaults {
        resolve: bool,
        last_fault: Option<(u64, u64)>,
    }

    impl PageFaultHandler<MockFrame> for TestFaults {
        fn handle_page_fault(
            &mut self,
            _frame: &mut MockFrame,
            _task: &mut Task,
            fault_addr: u64,
            error_code: u64,
        ) -> Result<(), Errno> {
            self.last_fault = Some((fault_addr, error_code));
            if self.resolve {
                Ok(())
            } else {
                Err(Errno::EFAULT)
            }
        }
    }

    struct TestEvents {
        seen: Vec<EventMask>,
        disposition: EventDisposition,
    }

    impl EventHandler<MockFrame> for TestEvents {
        fn handle_events(
            &mut self,
            _frame: &mut MockFrame,
            _task: &mut Task,
            events: EventMask,
        ) -> EventDisposition {
            self.seen.push(events);
            self.disposition
        }
    }

    #[test]
    fn kernel_loop_handles_syscall_yield_exit_group_and_event_masking() {
        let mut frame = MockFrame::default();
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                let n = step_cb.fetch_add(1, Ordering::Relaxed);
                match n {
                    0 => {
                        regs.rax = SYS_GETTID;
                        regs.rip = 0x1002;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    1 => {
                        assert_eq!(regs.rax, 1);
                        regs.rax = 999; // unknown syscall -> -ENOSYS
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    2 => {
                        assert_eq!(regs.rax, Errno::ENOSYS.to_linux_ret());
                        regs.rax = SYS_NANOSLEEP;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    3 => {
                        assert_eq!(regs.rax, 0x1234);
                        regs.rax = SYS_EXIT_GROUP;
                        regs.rdi = 7;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                    _ => {
                        regs.rax = SYS_EXIT;
                        regs.rdi = 3;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                }
            })));

        let mut task = test_task(1);
        let mut kloop = KernelLoop::new(
            TestSyscalls {
                last_args: None,
                seen_masked: false,
            },
            TestFaults {
                resolve: true,
                last_fault: None,
            },
            TestEvents {
                seen: Vec::new(),
                disposition: EventDisposition::Continue,
            },
        );

        let yielded = kloop.run_until_stop(&mut frame, &mut task, 10).unwrap();
        assert_eq!(yielded, RunStopReason::Yielded { steps: 3 });
        assert_eq!(task.regs.rax, 0x1234);
        assert!(task.is_runnable());

        let stop = kloop.run_until_stop(&mut frame, &mut task, 10).unwrap();
        assert_eq!(stop, RunStopReason::ExitGroup { code: 7, steps: 1 });
        assert_eq!(task.state, TaskState::Exited(7));
        assert_eq!(task.regs.rip, 0x1002);
        assert!(kloop.syscalls.seen_masked);
        assert!(frame.events_masked());

        // Subsequent step_once on an exited task returns Stopped without entering run_user.
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::Stopped(TaskState::Exited(7))
        );
        assert_eq!(step.load(Ordering::Relaxed), 4);

        // SYS_EXIT marks the calling thread Exited and stops the loop.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.run_until_stop(&mut frame, &mut task, 10).unwrap(),
            RunStopReason::TaskStopped {
                state: TaskState::Exited(3),
                steps: 1,
            }
        );
    }

    #[test]
    fn kernel_loop_unmasks_events_drains_and_preempts_when_requested() {
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        frame.inject_events(EventMask::TIMER | EventMask::VIRTIO_BLK);

        let mut task = test_task(1);
        task.pending_events = EventMask::VIRTIO_NET;
        let mut kloop = KernelLoop::new(
            DefaultSyscallHandler,
            DefaultPageFaultHandler,
            TestEvents {
                seen: Vec::new(),
                disposition: EventDisposition::Preempt,
            },
        );

        let expected = EventMask::TIMER | EventMask::VIRTIO_BLK | EventMask::VIRTIO_NET;
        let stop = kloop.run_until_stop(&mut frame, &mut task, 5).unwrap();
        assert_eq!(
            stop,
            RunStopReason::Preempted {
                events: expected,
                steps: 1,
            }
        );
        assert_eq!(kloop.events.seen, vec![expected]);
        assert!(frame.events_masked());
        assert!(frame.take_pending_events().is_empty());
        assert!(task.pending_events.is_empty());
        assert!(task.is_runnable());
    }

    #[test]
    fn kernel_loop_handles_run_user_einval_and_other_frame_errors() {
        let mut kloop = KernelLoop::new(
            DefaultSyscallHandler,
            DefaultPageFaultHandler,
            NoopEventHandler,
        );
        let bad_rip = 0xFFFF_8000_0000_0000;
        let expected_fault = TaskState::Faulted {
            fault_addr: bad_rip,
            error_code: HvStatus::Einval.as_u64(),
        };

        for err in [
            FrameError::from(HvStatus::Einval),
            FrameError::Hypercall(HvStatus::Einval),
        ] {
            let mut task = test_task(1);
            task.regs.rip = bad_rip;
            let mut frame = ErrRunFrame::new(err);

            let outcome = kloop.step_once(&mut frame, &mut task).unwrap();
            assert_eq!(outcome, StepOutcome::Stopped(expected_fault));
            assert_eq!(task.state, expected_fault);
            assert!(frame.masked);
        }

        // Non-Einval frame errors propagate with events re-masked.
        let mut task = test_task(1);
        task.regs.rip = bad_rip;
        let mut err_frame = ErrRunFrame::new(FrameError::Hypercall(HvStatus::Eio));
        assert_eq!(
            kloop.step_once(&mut err_frame, &mut task),
            Err(FrameError::Hypercall(HvStatus::Eio))
        );
        assert!(err_frame.masked);
    }

    #[test]
    fn kernel_loop_handles_page_faults_exceptions_unknown_exit_and_step_limit() {
        let mut frame = MockFrame::default();
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_cb = Arc::clone(&seq);
        frame
            .user_space_mut()
            .set_run_user_callback(Some(Box::new(move |_asid, regs| {
                match seq_cb.fetch_add(1, Ordering::Relaxed) {
                    0 => UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        vector: 14,
                        fault_addr: 0x1234_5000,
                        error_code: 0x6,
                    },
                    1 => UserExitInfo {
                        reason: UserExitReason::PageFault as u32,
                        vector: 14,
                        fault_addr: 0xDEAD_0000,
                        error_code: 0x4,
                    },
                    2 => UserExitInfo {
                        reason: UserExitReason::Exception as u32,
                        vector: 6, // #UD
                        fault_addr: 0,
                        error_code: 0,
                    },
                    3 => UserExitInfo {
                        reason: 99, // unknown exit reason
                        vector: 0,
                        fault_addr: 0,
                        error_code: 0,
                    },
                    _ => {
                        regs.rax = SYS_GETTID;
                        UserExitInfo {
                            reason: UserExitReason::Syscall as u32,
                            vector: 0,
                            fault_addr: 0,
                            error_code: 0,
                        }
                    }
                }
            })));

        let mut task = test_task(1);
        let mut kloop = KernelLoop::new(
            TestSyscalls {
                last_args: None,
                seen_masked: false,
            },
            TestFaults {
                resolve: true,
                last_fault: None,
            },
            NoopEventHandler,
        );

        // Handled page fault leaves task runnable.
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultHandled {
                fault_addr: 0x1234_5000,
                error_code: 0x6,
            }
        );
        assert!(task.is_runnable());
        assert_eq!(kloop.page_faults.last_fault, Some((0x1234_5000, 0x6)));

        // Fatal page fault marks task Faulted.
        kloop.page_faults.resolve = false;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::PageFaultFatal {
                fault_addr: 0xDEAD_0000,
                error_code: 0x4,
                errno: Errno::EFAULT,
            }
        );
        assert_eq!(
            task.state,
            TaskState::Faulted {
                fault_addr: 0xDEAD_0000,
                error_code: 0x4,
            }
        );

        // Architectural exception faults task safely.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task).unwrap(),
            StepOutcome::Exception {
                vector: 6,
                fault_addr: 0,
                error_code: 0,
            }
        );
        assert!(task.is_terminal());

        // Unknown exit reason returns Err(FrameError::InvalidState) with events re-masked.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.step_once(&mut frame, &mut task),
            Err(FrameError::InvalidState)
        );
        assert!(frame.events_masked());

        // Step limit terminates bounded loop cleanly.
        task.state = TaskState::Runnable;
        assert_eq!(
            kloop.run_until_stop(&mut frame, &mut task, 3).unwrap(),
            RunStopReason::StepLimitReached { steps: 3 }
        );
    }
}
