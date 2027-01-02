# Linux calls in the agent kernel

What programs inside an agent can use, and what they can't. The agent kernel implements 186 of the
system calls of x86-64 Linux. All others fail with `ENOSYS`.

`crates/linux-abi/tests/linux_calls_doc.rs` checks that the tables below name exactly the calls that
the kernel implements. The numbers are in `crates/linux-abi/src/syscall.rs`, and the dispatcher is
in `crates/linux-abi/src/agent_kernel.rs`. The LX30 guest test covers the common ones, see its
[catalog](../tests/lx30-ltp/CATALOG.md).

## Supported calls

The last column says where a call does less than on Linux.

### Files and directories

| Calls | Differences |
|---|---|
| `open`, `openat`, `creat`, `close` | Permissions of files aren't checked. `O_CREAT` on a directory opens it instead of failing with `EISDIR` |
| `read`, `write`, `readv`, `writev`, `pread64`, `pwrite64`, `lseek` | A blocking `write` to a pipe can write only a part |
| `stat`, `lstat`, `fstat`, `newfstatat`, `statx`, `access`, `faccessat`, `faccessat2` | `newfstatat` and `statx` don't take a null pointer as the path, also not with `AT_EMPTY_PATH`. An empty path works |
| `truncate`, `ftruncate`, `fallocate` | `fallocate` only makes files longer. It doesn't reserve blocks or punch holes |
| `fsync`, `fdatasync`, `msync` | |
| `mkdir`, `mkdirat`, `rmdir`, `unlink`, `unlinkat`, `rename`, `renameat`, `renameat2`, `getdents64` | `renameat2` knows only `RENAME_NOREPLACE`. A removed directory is gone at once, even while it is open |
| `link`, `linkat`, `symlink`, `symlinkat`, `readlink`, `readlinkat` | |
| `chmod`, `fchmod`, `fchmodat`, `chown`, `fchown`, `lchown`, `fchownat`, `utimensat`, `umask` | |
| `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr`, `flistxattr`, `setxattr`, `lsetxattr`, `fsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr` | SnapFS has no extended attributes, so lists are empty, and setting one fails with `EOPNOTSUPP` |
| `getcwd`, `chdir`, `fchdir` | In a removed directory, `chdir` to `.` or `..` fails with `ENOENT` |
| `fcntl`, `flock` | No leases, seals, pipe sizes or `F_SETOWN` |
| `dup`, `dup2`, `dup3`, `ioctl` | See [`ioctl`](#ioctl) |
| `inotify_init`, `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` | `/proc` and `/dev` can't be watched. `execve` gives no events |

### Memory

| Calls | Differences |
|---|---|
| `mmap`, `munmap`, `mprotect`, `brk` | No huge pages |
| `madvise` | Only `MADV_DONTNEED` does something |

### Processes and threads

| Calls | Differences |
|---|---|
| `clone`, `clone3`, `fork`, `vfork` | No namespaces, `CLONE_PIDFD` or `CLONE_INTO_CGROUP` |
| `execve` | Runs ELF programs and `#!` scripts. Ignores the set-user-ID bit, and also runs a program that is open for writing |
| `exit`, `exit_group`, `wait4` | `wait4` reports a core dump for signals like `SIGSEGV`, but there is no core file |
| `getpid`, `gettid`, `getppid`, `getpgid`, `getpgrp`, `setpgid`, `getsid`, `setsid` | |
| `getuid`, `geteuid`, `getgid`, `getegid`, `getresuid`, `getresgid`, `getgroups`, `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setgroups`, `capget` | |
| `getrlimit`, `setrlimit`, `prlimit64`, `getrusage` | Limits are stored but have no effect. All CPU time counts as user time |
| `prctl`, `arch_prctl` | `prctl` knows names, `PR_SET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS` and the names of memory areas |
| `futex`, `set_robust_list`, `get_robust_list`, `set_tid_address`, `rseq` | No priority inheritance |
| `sched_yield`, `sched_getaffinity`, `sched_setaffinity`, `getcpu` | There is one CPU by default and there are at most 4 |

### Signals and timers

| Calls | Differences |
|---|---|
| `kill`, `tkill`, `tgkill` | |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`, `rt_sigtimedwait`, `rt_sigreturn`, `sigaltstack`, `pause` | |
| `alarm`, `setitimer`, `getitimer`, `timer_create`, `timer_settime`, `timer_gettime`, `timer_getoverrun`, `timer_delete` | Timers can't measure CPU time, so `setitimer` knows only `ITIMER_REAL` |
| `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `eventfd2` | |
| `nanosleep`, `clock_nanosleep`, `clock_gettime`, `clock_getres`, `gettimeofday`, `time` | The clock can't be set |

### Waiting for several files

| Calls | Differences |
|---|---|
| `poll`, `ppoll`, `select`, `pselect6` | |
| `epoll_create`, `epoll_create1`, `epoll_ctl`, `epoll_wait`, `epoll_pwait` | One call returns at most 1,024 events. The next one starts with the others |

### Pipes and sockets

| Calls | Differences |
|---|---|
| `pipe`, `pipe2` | |
| `socket`, `socketpair`, `bind`, `listen`, `accept`, `accept4`, `connect`, `shutdown` | `AF_UNIX`, and TCP and UDP over IPv4 |
| `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg` | `MSG_OOB` fails. So do `MSG_WAITALL` and `MSG_MORE` on TCP and UDP |
| `getsockname`, `getpeername`, `getsockopt`, `setsockopt` | See [Sockets](#sockets) |

### The system

| Calls | Differences |
|---|---|
| `uname`, `sysinfo`, `getrandom` | |

## Unsupported calls

These fail with `ENOSYS`. Many programs use something else then, as the last column says.

| Calls | Who uses them |
|---|---|
| `statfs`, `fstatfs`, `ustat` | `df` fails |
| `mremap` | `realloc` in glibc copies the memory instead |
| `sendfile`, `copy_file_range`, `splice`, `tee`, `vmsplice` | `cp` and Python's `shutil` copy with `read` and `write` instead |
| `waitid`, `pidfd_open`, `pidfd_getfd`, `pidfd_send_signal` | |
| `close_range`, `execveat`, `openat2`, `fchmodat2`, `epoll_pwait2` | Most callers fall back to the older calls |
| `signalfd`, `signalfd4` | Postgres needs it |
| `eventfd` | glibc uses `eventfd2` |
| `mknod`, `mknodat` | `mkfifo` fails. Named Unix sockets work |
| `memfd_create`, `memfd_secret` | |
| `sync`, `syncfs`, `sync_file_range`, `readahead`, `fadvise64` | `sync` does nothing. `fsync` works |
| `preadv`, `pwritev`, `preadv2`, `pwritev2` | |
| `utime`, `utimes`, `futimesat`, `getdents` | glibc uses the newer calls |
| `mlock`, `munlock`, `mlockall`, `munlockall`, `mlock2`, `mincore` | |
| `getpriority`, `setpriority`, `ioprio_get`, `ioprio_set` | `nice` fails |
| `sched_setparam`, `sched_getparam`, `sched_setscheduler`, `sched_getscheduler`, `sched_get_priority_max`, `sched_get_priority_min`, `sched_rr_get_interval`, `sched_setattr`, `sched_getattr`, `membarrier` | |
| `times`, `capset`, `setfsuid`, `setfsgid`, `personality`, `vhangup`, `restart_syscall` | |
| `rt_sigqueueinfo`, `rt_tgsigqueueinfo` | `sigqueue` fails |
| `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`, `seccomp`, `perf_event_open`, `bpf` | `gdb` and `strace` |
| `shmget`, `shmat`, `shmctl`, `shmdt`, `semget`, `semop`, `semctl`, `semtimedop`, `msgget`, `msgsnd`, `msgrcv`, `msgctl` | Postgres needs System V shared memory. `shm_open` works, because it uses files in `/dev/shm` |
| `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr` | |
| `io_setup`, `io_destroy`, `io_submit`, `io_cancel`, `io_getevents`, `io_pgetevents`, `io_uring_setup`, `io_uring_enter`, `io_uring_register` | libuv uses threads instead |
| `futex_waitv`, `futex_wait`, `futex_wake`, `futex_requeue`, `userfaultfd` | |
| `fanotify_init`, `fanotify_mark`, `name_to_handle_at`, `open_by_handle_at` | |
| `unshare`, `setns`, `chroot`, `pivot_root`, `mount`, `umount2` and the newer calls for mounts | Containers inside an agent |
| `clock_settime`, `settimeofday`, `adjtimex`, `clock_adjtime`, `sethostname`, `setdomainname`, `reboot`, and calls for swap, kernel modules, quotas, keys and NUMA | They change the whole system |

## `ioctl`

- **Terminals:** pseudo-terminals from `/dev/ptmx` have the requests that shells, `tmux`, `ssh` and
  pexpect use. `TIOCVHANGUP`, `TIOCCONS`, the `TCGETA` family and requests for modems fail with
  `ENOTTY`.
- **All descriptors:** `FIONBIO`, `FIOCLEX` and `FIONCLEX`.
- **`FIONREAD`:** terminals, `inotify` and Unix sockets. Not pipes, files, TCP or UDP.

## Sockets

- **Families:** `AF_UNIX` with stream, datagram and sequenced-packet sockets, named, abstract or in
  pairs. Messages can carry descriptors and credentials. `AF_INET` with TCP and UDP. No IPv6,
  `AF_NETLINK`, raw sockets or packet sockets.
- **Options:** the common ones of `SOL_SOCKET`, `IP_TTL`, `TCP_NODELAY`, `TCP_MAXSEG` and the
  keep-alive times. `IP_TOS` and `IP_MTU_DISCOVER` are stored but have no effect.
- **Errors:** a datagram to a loopback port that nobody has open makes the next call of the sender
  fail with `ECONNREFUSED`. If its socket isn't connected, that needs `IP_RECVERR`, as on Linux.
  There are no ICMP errors for sockets that talk to other hosts, and there is no error queue, so
  `MSG_ERRQUEUE` finds nothing.
- `sendmmsg` and `recvmmsg` wait only for the first message. `recvmmsg` ignores its timeout, which
  on Linux has no effect on that wait either. To limit it, call `poll` first.

## `/proc`, `/dev` and `/sys`

- **`/proc`:** `cpuinfo`, `loadavg`, `meminfo`, `mounts`, `stat`, `uptime`, `version`, `vmstat`, a few
  files in `sys`, and a directory for each process with `cmdline`, `comm`, `cwd`, `environ`, `exe`,
  `fd`, `maps`, `mounts`, `root`, `stat`, `statm`, `status` and `task`. Missing are `io`, `limits`,
  `cgroup`, `mountinfo`, `smaps`, `fdinfo`, `oom_score_adj` and `net`, for example.
- **`/dev`:** `null`, `zero`, `random`, `urandom`, `tty`, `ptmx`, `pts`, `fd`, `stdin`, `stdout` and
  `stderr`. Programs can make files in `/dev/shm`, which is empty at each
  start.
- There is no **`/sys`**.

## Kernel memory

The kernel has a heap of 4 MiB for what it knows about the processes, files and sockets of an agent.
Builds for large programs have 8 or 64 MiB. The limits below still allow more than fits, for example
with many processes that each have many mappings. When less than 512 KiB would be left after the next
commit of the file system:

- **Calls that can take more memory fail**, mostly with `ENOMEM`: for example `open`, `mmap`, `fork`,
  `execve`, `pipe`, `socket`, `mkdir`, `unlink`, and a `write` to a file. New file locks fail with
  `ENOLCK`, queued real-time signals with `EAGAIN`, and what is sent over Unix sockets or to
  127.0.0.1 can fail with `ENOBUFS`. A `recvmsg` with `MSG_PEEK` gets a message without its files,
  and `MSG_CTRUNC`.
- **Calls that release something, wait, or read still work**, such as `close`, `munmap`, `exit`,
  `kill` with other signals, `wait4`, `read`, `poll` and `fsync`. So does a `write` to a pipe or to a
  connection with another machine. Only a `poll` or `select` that waits for many files, and a
  `readv` with many buffers, fail with `ENOMEM`. 4,096 divided by the number of threads in the agent
  are still possible.
- **Programs can use new pages** of the memory they have until 256 KiB are left. After that, such an
  access ends the program with `SIGSEGV`.
- `inotify` reports lost events with `IN_Q_OVERFLOW`, and a listening TCP socket can refuse
  connections until there is memory again.
- **The space of a deleted file** comes back once the last process has closed the file and there is
  memory again.

## Limits

| What | Limit |
|---|---|
| Processes and threads | 63 processes in an agent, with 256 threads in all |
| Open files | 1,024 in a process |
| Arguments and variables for `execve` | 128 KiB each, as on Linux, and 1 MiB in all. Each counts 64 bytes more than its length. Those from `#!` lines count too. More gives `E2BIG`, though Linux usually allows 2 MiB. Less can give `ENOMEM`, see [kernel memory](#kernel-memory) |
| Paths | 4,096 bytes, as on Linux. Through symbolic links, a path can lead at most 2,048 directories below its start |
| TCP and UDP sockets | 32 that talk to other hosts, with 8 KiB for each direction. All others share 1 MiB |
| Unix sockets | 1,024, with 1 MiB of unread messages in all. These can carry 1,024 descriptors in all |
| Pipes | 64 KiB each, 1 MiB of unread data in all |
| Pseudo-terminals | 32 |
| `inotify` | 128 objects, 8,192 watches, and 512 KiB for unread events in all |
| `epoll` | 1,024 objects, and 4 levels of them in each other |
| Shared file maps | They can be larger than the memory for them. When more than 24 MiB of their pages are in memory, the kernel saves and unloads them. One call can use 32 MiB |
