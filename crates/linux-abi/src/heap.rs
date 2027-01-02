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
use crate::syscall::{
    SYS_ACCEPT, SYS_ACCEPT4, SYS_BIND, SYS_CHDIR, SYS_CHMOD, SYS_CHOWN, SYS_CLONE, SYS_CLONE3,
    SYS_CONNECT, SYS_CREAT, SYS_DUP, SYS_DUP2, SYS_DUP3, SYS_EPOLL_CREATE, SYS_EPOLL_CREATE1,
    SYS_EVENTFD2, SYS_EXECVE, SYS_FALLOCATE, SYS_FCHDIR, SYS_FCHMOD, SYS_FCHMODAT, SYS_FCHOWN,
    SYS_FCHOWNAT, SYS_FORK, SYS_FREMOVEXATTR, SYS_FSETXATTR, SYS_FTRUNCATE, SYS_INOTIFY_ADD_WATCH,
    SYS_INOTIFY_INIT, SYS_INOTIFY_INIT1, SYS_LCHOWN, SYS_LINK, SYS_LINKAT, SYS_LISTEN,
    SYS_LREMOVEXATTR, SYS_LSETXATTR, SYS_MKDIR, SYS_MKDIRAT, SYS_MMAP, SYS_MPROTECT, SYS_OPEN,
    SYS_OPENAT, SYS_PIPE, SYS_PIPE2, SYS_PWRITE64, SYS_REMOVEXATTR, SYS_RENAME, SYS_RENAMEAT,
    SYS_RENAMEAT2, SYS_RMDIR, SYS_SETGROUPS, SYS_SETXATTR, SYS_SOCKET, SYS_SOCKETPAIR, SYS_SYMLINK,
    SYS_SYMLINKAT, SYS_TIMERFD_CREATE, SYS_TIMER_CREATE, SYS_TRUNCATE, SYS_UNLINK, SYS_UNLINKAT,
    SYS_UTIMENSAT, SYS_VFORK,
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

/// Returns `true` for the system calls that fail without [`HEAP_RESERVE`], because they may keep
/// memory.
///
/// For some other calls, that depends on their arguments: see
/// `KernelSyscallDispatch::error_without_heap`. The rest free something, wait, or read or set a
/// value. If they keep memory at all, there is a low limit for it, such as one entry for each task.
/// `brk` is one of them because it has no errors. It fails if there is no room for the new pages.
///
/// An unknown call is not one of these, because it fails with [`Errno::ENOSYS`] in any case.
pub(crate) const fn needs_reserve(nr: u64) -> bool {
    matches!(
        nr,
        // Names, attributes and contents of files.
        SYS_CHDIR
            | SYS_CHMOD
            | SYS_CHOWN
            | SYS_CREAT
            | SYS_FALLOCATE
            | SYS_FCHDIR
            | SYS_FCHMOD
            | SYS_FCHMODAT
            | SYS_FCHOWN
            | SYS_FCHOWNAT
            | SYS_FREMOVEXATTR
            | SYS_FSETXATTR
            | SYS_FTRUNCATE
            | SYS_LCHOWN
            | SYS_LINK
            | SYS_LINKAT
            | SYS_LREMOVEXATTR
            | SYS_LSETXATTR
            | SYS_MKDIR
            | SYS_MKDIRAT
            | SYS_OPEN
            | SYS_OPENAT
            | SYS_PWRITE64
            | SYS_REMOVEXATTR
            | SYS_RENAME
            | SYS_RENAMEAT
            | SYS_RENAMEAT2
            | SYS_RMDIR
            | SYS_SETXATTR
            | SYS_SYMLINK
            | SYS_SYMLINKAT
            | SYS_TRUNCATE
            | SYS_UNLINK
            | SYS_UNLINKAT
            | SYS_UTIMENSAT
            // Descriptors and what they refer to.
            | SYS_ACCEPT
            | SYS_ACCEPT4
            | SYS_BIND
            | SYS_CONNECT
            | SYS_DUP
            | SYS_DUP2
            | SYS_DUP3
            | SYS_EPOLL_CREATE
            | SYS_EPOLL_CREATE1
            | SYS_EVENTFD2
            | SYS_INOTIFY_ADD_WATCH
            | SYS_INOTIFY_INIT
            | SYS_INOTIFY_INIT1
            | SYS_LISTEN
            | SYS_PIPE
            | SYS_PIPE2
            | SYS_SOCKET
            | SYS_SOCKETPAIR
            | SYS_TIMERFD_CREATE
            | SYS_TIMER_CREATE
            // Processes and their memory.
            | SYS_CLONE
            | SYS_CLONE3
            | SYS_EXECVE
            | SYS_FORK
            | SYS_MMAP
            | SYS_MPROTECT
            | SYS_SETGROUPS
            | SYS_VFORK
    )
}

/// Returns a buffer of `len` zero bytes, or [`Errno::ENOMEM`] if the heap has no such block.
pub(crate) fn zeroed_buffer(len: usize) -> Result<Vec<u8>, Errno> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    /// Calls that work on a low heap, see [`needs_reserve`].
    const WORK: &str = "
        ACCESS ALARM ARCH_PRCTL BRK CAPGET CLOCK_GETRES CLOCK_GETTIME CLOCK_NANOSLEEP CLOSE
        EPOLL_PWAIT EPOLL_WAIT EXIT EXIT_GROUP FACCESSAT FACCESSAT2 FDATASYNC FGETXATTR
        FLISTXATTR FSTAT FSYNC FUTEX GETCPU GETCWD GETDENTS64 GETEGID GETEUID GETGID
        GETGROUPS GETITIMER GETPEERNAME GETPGID GETPGRP GETPID GETPPID GETRANDOM GETRESGID
        GETRESUID GETRLIMIT GETRUSAGE GETSID GETSOCKNAME GETSOCKOPT GETTID GETTIMEOFDAY
        GETUID GETXATTR GET_ROBUST_LIST INOTIFY_RM_WATCH LGETXATTR LISTXATTR LLISTXATTR
        LSEEK LSTAT MADVISE MSYNC MUNMAP NANOSLEEP NEWFSTATAT PAUSE POLL PPOLL PRCTL PREAD64
        PRLIMIT64 PSELECT6 READ READLINK READLINKAT RECVFROM RECVMMSG RECVMSG RSEQ
        RT_SIGACTION RT_SIGPENDING RT_SIGPROCMASK RT_SIGRETURN RT_SIGSUSPEND RT_SIGTIMEDWAIT
        SCHED_GETAFFINITY SCHED_SETAFFINITY SCHED_YIELD SELECT SETGID SETITIMER SETPGID
        SETREGID SETRESGID SETRESUID SETREUID SETRLIMIT SETSID SETSOCKOPT SETUID
        SET_ROBUST_LIST SET_TID_ADDRESS SHUTDOWN SIGALTSTACK STAT STATX SYSINFO TIME
        TIMERFD_GETTIME TIMERFD_SETTIME TIMER_DELETE TIMER_GETOVERRUN TIMER_GETTIME
        TIMER_SETTIME UMASK UNAME WAIT4
    ";

    /// Calls with a case of their own in `KernelSyscallDispatch::error_without_heap`.
    const DEPEND_ON_ARGUMENTS: &str = "
        EPOLL_CTL FCNTL FLOCK IOCTL KILL READV SENDMMSG SENDMSG SENDTO TGKILL TKILL WRITE
        WRITEV
    ";

    /// Returns all calls that the kernel implements, as in `tests/linux_calls_doc.rs`.
    fn implemented() -> BTreeMap<&'static str, u64> {
        let sources = [include_str!("syscall.rs"), include_str!("futex_rseq.rs")];
        let lines = sources.iter().flat_map(|source| source.lines());
        let rest = lines.filter_map(|line| line.strip_prefix("pub const SYS_"));
        let parts = rest.map(|rest| rest.split_once(": u64 = ").unwrap());
        let calls = parts.map(|(name, nr)| (name, nr.trim_end_matches(';').parse().unwrap()));
        calls.collect()
    }

    /// For a new call, someone has to decide if it can work on a low heap.
    #[test]
    fn every_call_is_in_one_of_the_lists() {
        let is_in = |list: &str, name| list.split_whitespace().any(|call| call == name);
        let calls = implemented();
        assert!(calls.len() > 180);
        for (&name, &nr) in &calls {
            let found = [
                needs_reserve(nr),
                is_in(WORK, name),
                is_in(DEPEND_ON_ARGUMENTS, name),
            ];
            let count = found.iter().filter(|&&is_found| is_found).count();
            assert_eq!(count, 1, "{name}: {found:?}");
        }
        let named = [WORK, DEPEND_ON_ARGUMENTS].map(|list| list.split_whitespace());
        for name in named.into_iter().flatten() {
            assert!(calls.contains_key(name), "{name}");
        }
        let unknown = (0..1000).filter(|nr| !calls.values().any(|known| known == nr));
        assert_eq!(unknown.filter(|&nr| needs_reserve(nr)).count(), 0);
    }
}
