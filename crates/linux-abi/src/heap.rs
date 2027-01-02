//! How much of the kernel heap is free, and how much of it stays in reserve.
//!
//! A failed allocation stops the whole kernel, as most of its code can't handle one. So whatever
//! can make the kernel hold more memory asks first if there is room for it, and fails cleanly if
//! there isn't:
//!
//! - A system call that may keep memory needs [`HEAP_RESERVE`], and what it is known to need
//!   besides that.
//! - Page faults and page lists may go on to half of that, so the programs that are running
//!   don't suffer from calls that others make.
//! - The rest is for what always has to work, such as calls that close a file, unmap memory or
//!   end a process.

use alloc::vec::Vec;

pub use snapfs_core::HeapCheck;

use crate::errno::Errno;
use crate::futex_rseq::{SYS_GET_ROBUST_LIST, SYS_SET_ROBUST_LIST};
use crate::syscall::{
    SYS_ACCESS, SYS_ALARM, SYS_ARCH_PRCTL, SYS_BRK, SYS_CAPGET, SYS_CLOCK_GETRES,
    SYS_CLOCK_GETTIME, SYS_CLOCK_NANOSLEEP, SYS_CLOSE, SYS_EPOLL_PWAIT, SYS_EPOLL_WAIT, SYS_EXIT,
    SYS_EXIT_GROUP, SYS_FACCESSAT, SYS_FACCESSAT2, SYS_FDATASYNC, SYS_FGETXATTR, SYS_FLISTXATTR,
    SYS_FSTAT, SYS_FSYNC, SYS_FUTEX, SYS_GETCPU, SYS_GETCWD, SYS_GETDENTS64, SYS_GETEGID,
    SYS_GETEUID, SYS_GETGID, SYS_GETGROUPS, SYS_GETITIMER, SYS_GETPEERNAME, SYS_GETPGID,
    SYS_GETPGRP, SYS_GETPID, SYS_GETPPID, SYS_GETRANDOM, SYS_GETRESGID, SYS_GETRESUID,
    SYS_GETRLIMIT, SYS_GETRUSAGE, SYS_GETSID, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_GETTID,
    SYS_GETTIMEOFDAY, SYS_GETUID, SYS_GETXATTR, SYS_INOTIFY_RM_WATCH, SYS_IOCTL, SYS_LGETXATTR,
    SYS_LISTXATTR, SYS_LLISTXATTR, SYS_LSEEK, SYS_LSTAT, SYS_MADVISE, SYS_MSYNC, SYS_MUNMAP,
    SYS_NANOSLEEP, SYS_NEWFSTATAT, SYS_PAUSE, SYS_POLL, SYS_PPOLL, SYS_PRCTL, SYS_PREAD64,
    SYS_PRLIMIT64, SYS_PSELECT6, SYS_READ, SYS_READLINK, SYS_READLINKAT, SYS_RECVFROM,
    SYS_RECVMMSG, SYS_RECVMSG, SYS_RSEQ, SYS_RT_SIGACTION, SYS_RT_SIGPENDING, SYS_RT_SIGPROCMASK,
    SYS_RT_SIGRETURN, SYS_RT_SIGSUSPEND, SYS_RT_SIGTIMEDWAIT, SYS_SCHED_GETAFFINITY,
    SYS_SCHED_SETAFFINITY, SYS_SCHED_YIELD, SYS_SELECT, SYS_SETGID, SYS_SETITIMER, SYS_SETPGID,
    SYS_SETREGID, SYS_SETRESGID, SYS_SETRESUID, SYS_SETREUID, SYS_SETRLIMIT, SYS_SETSID,
    SYS_SETSOCKOPT, SYS_SETUID, SYS_SET_TID_ADDRESS, SYS_SHUTDOWN, SYS_SIGALTSTACK, SYS_STAT,
    SYS_STATX, SYS_SYSINFO, SYS_TIME, SYS_TIMERFD_GETTIME, SYS_TIMERFD_SETTIME, SYS_TIMER_DELETE,
    SYS_TIMER_GETOVERRUN, SYS_TIMER_GETTIME, SYS_TIMER_SETTIME, SYS_UMASK, SYS_UNAME, SYS_WAIT4,
};

/// Free heap in bytes that a system call needs in order to start, if it may keep memory.
pub const HEAP_RESERVE: usize = 512 * 1024;

/// Free heap in bytes that has to remain when a page fault or a page list takes some.
pub const PAGING_RESERVE: usize = HEAP_RESERVE / 2;

/// Free blocks of the heap that are smaller than this (64 KiB) don't count as room.
pub const MIN_HEAP_BLOCK: usize = 64 * 1024;

/// Tells how much of the kernel heap is free. By default, there is always room.
#[derive(Clone, Copy, Debug)]
pub struct HeapRoom(HeapCheck);

impl Default for HeapRoom {
    fn default() -> Self {
        Self::UNLIMITED
    }
}

impl HeapRoom {
    /// There is always room.
    pub const UNLIMITED: Self = Self::new(|_, _| true);

    /// `check` gets the size of a block and a total size, and returns `true` if the free blocks
    /// of at least that size have that total size together.
    pub const fn new(check: HeapCheck) -> Self {
        Self(check)
    }

    /// Returns what [`Self::new`] got.
    pub const fn as_check(self) -> HeapCheck {
        self.0
    }

    /// Returns `true` if the heap has room for `total` bytes, in blocks of up to `block` bytes.
    pub fn has(self, block: usize, total: usize) -> bool {
        (self.0)(block.max(MIN_HEAP_BLOCK), total)
    }

    /// Returns [`Errno::ENOMEM`] unless the heap has room for `total` bytes for the pages of a
    /// process, in blocks of up to `block` bytes.
    pub fn check_for_paging(self, block: usize, total: usize) -> Result<(), Errno> {
        if self.has(block, total.saturating_add(PAGING_RESERVE)) {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }
}

/// Returns `true` for the system calls that work without [`HEAP_RESERVE`].
///
/// They free something, wait, or read or set a value. If they keep memory at all, there is a low
/// limit for it, such as one entry for each task. Some other calls work too, depending on their
/// arguments: see `KernelSyscallDispatch::error_without_heap`.
///
/// `brk` is one of them because it has no errors. It fails if there is no room for the new pages.
pub(crate) const fn works_on_low_heap(nr: u64) -> bool {
    matches!(
        nr,
        // Files.
        SYS_ACCESS
            | SYS_CLOSE
            | SYS_FACCESSAT
            | SYS_FACCESSAT2
            | SYS_FDATASYNC
            | SYS_FGETXATTR
            | SYS_FLISTXATTR
            | SYS_FSTAT
            | SYS_FSYNC
            | SYS_GETCWD
            | SYS_GETDENTS64
            | SYS_GETXATTR
            | SYS_INOTIFY_RM_WATCH
            | SYS_IOCTL
            | SYS_LGETXATTR
            | SYS_LISTXATTR
            | SYS_LLISTXATTR
            | SYS_LSEEK
            | SYS_LSTAT
            | SYS_MSYNC
            | SYS_NEWFSTATAT
            | SYS_PREAD64
            | SYS_READ
            | SYS_READLINK
            | SYS_READLINKAT
            | SYS_STAT
            | SYS_STATX
            | SYS_UMASK
            // Memory.
            | SYS_BRK
            | SYS_MADVISE
            | SYS_MUNMAP
            // Processes and threads.
            | SYS_ARCH_PRCTL
            | SYS_CAPGET
            | SYS_EXIT
            | SYS_EXIT_GROUP
            | SYS_FUTEX
            | SYS_GETCPU
            | SYS_GETEGID
            | SYS_GETEUID
            | SYS_GETGID
            | SYS_GETGROUPS
            | SYS_GETPGID
            | SYS_GETPGRP
            | SYS_GETPID
            | SYS_GETPPID
            | SYS_GETRESGID
            | SYS_GETRESUID
            | SYS_GETRLIMIT
            | SYS_GETRUSAGE
            | SYS_GETSID
            | SYS_GETTID
            | SYS_GETUID
            | SYS_GET_ROBUST_LIST
            | SYS_PRCTL
            | SYS_PRLIMIT64
            | SYS_RSEQ
            | SYS_SCHED_GETAFFINITY
            | SYS_SCHED_SETAFFINITY
            | SYS_SCHED_YIELD
            | SYS_SETGID
            | SYS_SETPGID
            | SYS_SETREGID
            | SYS_SETRESGID
            | SYS_SETRESUID
            | SYS_SETREUID
            | SYS_SETRLIMIT
            | SYS_SETSID
            | SYS_SETUID
            | SYS_SET_ROBUST_LIST
            | SYS_SET_TID_ADDRESS
            | SYS_WAIT4
            // Signals and time.
            | SYS_ALARM
            | SYS_CLOCK_GETRES
            | SYS_CLOCK_GETTIME
            | SYS_CLOCK_NANOSLEEP
            | SYS_GETITIMER
            | SYS_GETTIMEOFDAY
            | SYS_NANOSLEEP
            | SYS_PAUSE
            | SYS_RT_SIGACTION
            | SYS_RT_SIGPENDING
            | SYS_RT_SIGPROCMASK
            | SYS_RT_SIGRETURN
            | SYS_RT_SIGSUSPEND
            | SYS_RT_SIGTIMEDWAIT
            | SYS_SETITIMER
            | SYS_SIGALTSTACK
            | SYS_TIME
            | SYS_TIMERFD_GETTIME
            | SYS_TIMERFD_SETTIME
            | SYS_TIMER_DELETE
            | SYS_TIMER_GETOVERRUN
            | SYS_TIMER_GETTIME
            | SYS_TIMER_SETTIME
            // Sockets, and waiting for several files.
            | SYS_EPOLL_PWAIT
            | SYS_EPOLL_WAIT
            | SYS_GETPEERNAME
            | SYS_GETSOCKNAME
            | SYS_GETSOCKOPT
            | SYS_POLL
            | SYS_PPOLL
            | SYS_PSELECT6
            | SYS_RECVFROM
            | SYS_RECVMMSG
            | SYS_RECVMSG
            | SYS_SELECT
            | SYS_SETSOCKOPT
            | SYS_SHUTDOWN
            // The system.
            | SYS_GETRANDOM
            | SYS_SYSINFO
            | SYS_UNAME
    )
}

/// Returns a buffer of `len` zero bytes, or [`Errno::ENOMEM`] if the heap has no such block.
pub(crate) fn zeroed_buffer(len: usize) -> Result<Vec<u8>, Errno> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    buffer.resize(len, 0);
    Ok(buffer)
}
