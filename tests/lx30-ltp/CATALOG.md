# LX30 LTP-Derived Syscall Conformance Suite Catalog

`tests/lx30-ltp/` is a **freestanding static x86-64 C LTP-derived syscall conformance suite** running end-to-end inside `cvm-hv --features it02-first-boot` + `p0-kernel` + `agent-kernel` + encrypted `FS28` SnapFS under QEMU.

> **Honest scope note:** These tests are **not** compiled from upstream `linux-test-project/ltp`'s `lib/tst_test.c`. Upstream `lib/tst_test.c` unconditionally requires syscalls and semantics that SkyuOS's pruned Linux ABI (§5) intentionally omits:
> - SysV IPC (`shmget` / `shmat`)
> - `statfs`
>
> Instead, each `LX30_CASE` models the core conformance contract of the corresponding upstream LTP `runtest/syscalls` test ID(s) directly over raw Linux x86-64 `SYSCALL` instructions, emitting LTP-style `TPASS` / `TFAIL` markers (`LX30_CASE <name>: TPASS` / `TFAIL (<detail>)`) and `LX30_LTP_SUMMARY: <passed>/<total> TPASS`.
>
> On 100% pass, `/init` prints `LX30_SUITE_OK` alongside `IT02_FIRST_BOOT_MARKER` (retained solely so `cvm-hv`'s existing `It02SerialConsoleSink` detects completion without changing `it02_runner.rs`) and exits via `exit_group(42)`. Any failure exits `1`.

## Included Cases (43 Cases, 5 Categories)

### 1. Filesystem & SnapFS (14)

| Case name | Upstream LTP `runtest/syscalls` ID(s) | Coverage |
|---|---|---|
| `fs_open_rw_lseek` | `openat01`, `read01`, `write01`, `lseek01` | `openat` (`O_CREAT\|O_EXCL\|O_RDWR\|O_CLOEXEC`), duplicate `-EEXIST`, `write`, `lseek(SEEK_SET)`, `read`, `close`, cleanup |
| `fs_trunc_append_pread_pwrite` | `truncate01`, `ftruncate01`, `pread01`, `pwrite01`, `lseek01` | `O_TRUNC`, `pwrite64`/`pread64` preserving fd offset, `ftruncate`, `truncate`, `O_APPEND` |
| `fs_readv_writev` | `readv01`, `writev01` | 3-iovec scatter/gather `writev` + `readv` across split buffers |
| `fs_fstat_statx_getdents64` | `fstat02`, `statx01`, `getdents02` | `fstat` and `statx` size/mode checks, `getdents64("/")` finding `init`, `bin`, and its own scratch file |
| `fs_dir_rename_unlink_rmdir` | `mkdirat01`, `renameat201`, `unlinkat01`, `rmdir01` | `mkdirat`, file creation (`write == 2`), `renameat2`, old-path `-ENOENT`, `unlinkat`, `rmdir` |
| `fs_parent_dir_paths` | `openat01`, `chdir01`, `truncate01`, `renameat201`, `unlinkat01`, `statx01`, `execve01` | `..` that goes above the working directory or a directory fd, in each call that takes a path; past `/`; from a directory fd into `/dev` and `/proc`; after the working directory moved |
| `fs_fchdir` | `fchdir01`, `fchdir02`, `getcwd01`, `creat01`, `epoll_create01` | `fchdir` down to a directory and back up, as `find` and `tar` do; `getcwd` after the directory above was renamed; `creat`; `epoll_create` |
| `fs_links_and_xattr` | `symlink01`, `symlinkat01`, `readlinkat01`, `link02`, `linkat01`, `listxattr02`, `llistxattr02`, `flistxattr02`, `getxattr01`, `getcwd01` | Symbolic and hard links: made, followed, counted and removed; `O_CREAT` through a broken link; `getcwd` after `chdir` through a link; empty lists of extended attributes, and `-EOPNOTSUPP` for the rest |
| `fs_dev_links` | `open01`, `symlink02`, `readlink01`, `pipe01`, `execve01` | Symbolic links into `/dev`, as in `> link-to-dev-null`. `/dev/fd/N` and `/proc/self/fd/N` of a deleted file, a pipe (`diff <(a) <(b)`) and a program |
| `fs_open_deleted_file` | `unlink05`, `unlinkat01`, `renameat201`, `fstat02`, `mmap02` | A file that `unlinkat` or `renameat2` takes the last name from stays usable through descriptors, a child's descriptor and a mapping, until the last of them is gone |
| `fs_inotify` | `inotify_init1_01`, `inotify01`, `inotify02` | A process that blocks in `read` gets the events of a directory while another process writes a new file and renames it over an old one, as editors do. `epoll_wait` reports the descriptor when there is an unread event. `inotify_rm_watch` ends with `IN_IGNORED` |
| `fs_fsync_fdatasync` | `fsync01`, `fdatasync01` | `fsync` and `fdatasync` on regular SnapFS file |
| `fs_truncate_unlink_large` | `ftruncate01`, `unlinkat01` | `ftruncate` to half its size and `unlinkat` of a file that has more blocks (128 MiB) than the kernel heap can list at once. Debug builds use 256 KiB |
| `fs_negative_errnos` | `openat01`, `read01` | Negative errno contract: `ENOENT`, `EEXIST`, `EISDIR`, `ENOTDIR`, `EBADF`, `EFAULT` |

### 2. Memory (6)

| Case name | Upstream LTP `runtest/syscalls` ID(s) | Coverage |
|---|---|---|
| `mm_mmap_anon_demand` | `mmap01`, `munmap01` | 4-page `MAP_PRIVATE\|MAP_ANONYMOUS` demand-zero fault-in, read/write, `munmap` |
| `mm_mmap_file_private` | `mmap02`, `munmap01` | File-backed `MAP_PRIVATE` CoW read/write (volatile store check) without mutating disk backing |
| `mm_shared_file_map` | `mmap01`, `mmap12`, `msync01`, `fallocate01`, `futex_wake04`, `linkat01` | Two processes with their own `MAP_SHARED` mappings of a file in `/dev/shm` take turns with a futex in it, and see each other's changes in memory, `pread64` and `pwrite64`. `msync` and `munmap` keep them in the file; access behind the end is `SIGBUS`; a read-only descriptor gives `-EACCES`. `fallocate` sets the size. The file is made as `sem_open` does it, with `linkat` |
| `mm_mprotect_munmap` | `mprotect01`, `munmap01` | `RW -> R -> RW` transitions verifying `PROT_READ` rejects writes (`SIGSEGV` in forked child) and `munmap` rejects reads (`SIGSEGV` in forked child) |
| `mm_brk` | `brk01` | `brk(0)` query, grow 2 pages, verify demand-zero bytes before writing, shrink back |
| `mm_full_kernel_heap` | `mmap18`, `open04`, `fork14` | Children take all pipes and terminals, then map and open a file until the kernel has no memory for more, and get `ENOMEM`. `open` then fails in other processes too, while `close`, `stat`, `brk` and `munmap` work. After the children are gone, a program can start again |

### 3. Descriptors, Pipes, Terminals, Sockets & Event Loop (7)

| Case name | Upstream LTP `runtest/syscalls` ID(s) | Coverage |
|---|---|---|
| `ipc_dup_and_fcntl` | `dup01`, `dup201`, `dup3_01`, `fcntl01` | `dup`, `dup2`, `dup3(O_CLOEXEC)` + same-fd `-EINVAL`, `F_GETFD`/`F_SETFD`/`F_GETFL`/`F_SETFL`/`F_DUPFD_CLOEXEC` |
| `ipc_pipe2` | `pipe2_01`, `write05` | `O_NONBLOCK` empty `-EAGAIN`, write/read payload, EOF (`0`) after closing write end, `SIGPIPE` for a writer without a reader |
| `ipc_eventfd2` | `eventfd2_01` | `EFD_NONBLOCK` empty `-EAGAIN`, counter write/drain, `EFD_SEMAPHORE` step-by-step decrement |
| `ipc_epoll` | `epoll_create1_01`, `epoll_ctl01`, `epoll_wait01`, `epoll_pwait01` | Pipe + eventfd registration (`ADD`/`DEL`), `EPOLLOUT`, `EPOLLIN` via `epoll_pwait`, `EPOLLHUP` on closed pipe write end |
| `ipc_pty` | `ptem01`, `ptem02`, `hangup01` | A program types into a shell on a pseudo-terminal. Backspace corrects the line. A job in the background stops when it reads, reads the line after the shell has put it in the foreground, and ends with Ctrl-C. In raw mode the shell gets Ctrl-C and Enter as bytes. After the shell has ended, `read` on the master gives `EIO`. Then it opens as many pseudo-terminals as there can be, and fills all of their buffers |
| `ipc_unix_socket` | `bind01`, `bind04`, `bind05`, `connect01`, `getsockopt02`, `sendmsg01`, `recvmsg01` | A client sends its output pipe to a server with a socket file, as `tmux attach` does, and gets the output of the server from it. `SO_PEERCRED` names the client. `bind` to a name in use gives `EADDRINUSE`, `open` of the file `ENXIO`, and `connect` without a server `ECONNREFUSED`. Datagrams keep their ends and the name of their sender. When 60 processes wait to send 253 files each, all but four get `ETOOMANYREFS` |
| `ipc_udp_batch` | `sendmmsg01`, `recvmmsg01`, `setsockopt01` | Asks a server for two records at once with `IP_RECVERR`, `sendmmsg` and `poll`, as `getaddrinfo` of glibc does; the server uses `recvmmsg` with `MSG_WAITFORONE` and `sendmmsg`. A datagram to a port where nobody listens is sent, and the next call of a connected socket fails with `ECONNREFUSED` |

### 4. Processes, Threads, Futex & Signals (11)

| Case name | Upstream LTP `runtest/syscalls` ID(s) | Coverage |
|---|---|---|
| `proc_fork_cow_wait4` | `fork01`, `wait401` | `wait4(WNOHANG)` returns `-ECHILD`, `fork` CoW isolation, exit status `55` |
| `proc_clone3_futex` | `clone301`, `futex_wait01` | `FUTEX_WAIT` mismatch `-EAGAIN`, `clone3` (`CLONE_VM\|CLONE_THREAD\|CLONE_FILES\|CLONE_SIGHAND\|CLONE_SETTLS\|CLONE_CHILD_SETTID\|CLONE_CHILD_CLEARTID`), `FUTEX_WAKE`, assert `CLONE_CHILD_SETTID` populated and `CLONE_CHILD_CLEARTID` cleared to `0` |
| `proc_execve_helper` | `execve01` | `fork` + `execve("/bin/echo_exit", ["/bin/echo_exit", "skyuos", NULL], ["LX30_ENV=ok", NULL])` verifying `ECHO_EXIT_OK` and exit status `73` (child exits `99` if `execve` returns) |
| `proc_execve_script` | `execve01`, `execve02`, `execve03` | `#!` scripts, also as the interpreter of another one. `ELOOP`, a missing interpreter, a text file without `#!`, and a file without execute permission |
| `proc_execve_long_args` | `execve05`, `execveat02` | Arguments with 128 KiB, the longest that Linux takes. One byte more gives `E2BIG`, and so do 8 MiB in all, for arguments and for the environment. With 28 and 56 other processes, `execve` takes less, and fails with `ENOMEM` beyond that |
| `proc_fork_shared_offset` | `fork10` | Three children in turn `dup2` one open file to stdout and `execve("/bin/echo_exit")`, like a shell loop with redirected output, and no output is lost. A child's `read` and `F_SETFL` are then visible to the parent through its own descriptor, also after the child closes its copy |
| `proc_job_control` | `pipe01`, `setsid01`, `setpgid01`, `setpgid02`, `getpgid01`, `kill03`, `waitpid03`, `waitpid07`, `waitpid13` | A shell in its own session puts three children in one process group, from both sides and after the first has ended, then waits for the group and kills it. In between it stops and continues the group, and `wait4` with `WUNTRACED` and `WCONTINUED` reports each process once. A job that is stopped when its shell exits gets `SIGHUP` |
| `proc_ids_and_umask` | `setresuid01`, `setresgid01`, `setgroups01`, `getresuid01`, `creat01`, `umask01` | A child gives up root and can't have it back; its new file has its effective IDs and its umask; the parent keeps both |
| `proc_signals` | `rt_sigaction01`, `rt_sigprocmask01`, `kill01`, `tgkill01` | `SA_RESTORER\|SA_SIGINFO` with pure-asm `sig_restorer`, block/defer/unblock delivery via `rt_sigreturn`, `kill`, `tgkill` |
| `proc_timers` | `alarm02`, `setitimer01`, `getitimer01`, `pause01`, `timer_create01`, `timer_settime01`, `timer_gettime01`, `timer_getoverrun01`, `timer_delete01`, `rt_sigtimedwait01`, `rt_sigsuspend01`, `sigpending02` | `setitimer` interrupts a program between two system calls; a timer signals one thread, which waits for it as the helper thread of libc does, with value and overruns; a parent limits the run time of a child as `timeout` does |
| `proc_restart` | `sigaction01`, `kill02`, `nanosleep02`, `waitpid01` | A handler with `SA_RESTART` lets `read` and `wait4` go on, and one without it ends them; `nanosleep` always ends with the time left. A child that is stopped and continued goes on with `nanosleep`, `read`, `FUTEX_WAIT_BITSET` and `rt_sigsuspend` |

### 5. Misc & Pseudo-FS (5)

| Case name | Upstream LTP `runtest/syscalls` ID(s) | Coverage |
|---|---|---|
| `misc_ids_session_umask` | `getpid01`, `getuid01`, `setsid01`, `umask01` | `getpid`/`getppid`/`gettid`/`getuid`/`geteuid`/`getgid`/`getegid` (noting SkyuOS `LX16` PID 1 `getppid() == 1`), `umask` round-trip, forked child `getppid() == 1` and `setsid()` |
| `misc_uname_prlimit_sysinfo` | `uname01`, `prlimit01`, `sysinfo01` | `uname`, `prlimit64(RLIMIT_NOFILE)`, `sysinfo` |
| `misc_clock_getrandom` | `clock_gettime01`, `clock_getres01`, `getrandom01` | `CLOCK_MONOTONIC` non-decreasing with valid `tv_nsec`, `CLOCK_REALTIME` with `0 <= tv_nsec < 1_000_000_000`, `clock_getres`, `CLOCK_PROCESS_CPUTIME_ID` grows in a loop, `getrandom` non-all-zero |
| `misc_pseudofs` | `openat01`, `read01`, `write01`, `getdents02` | `/dev/null`, `/dev/zero`, `/dev/urandom`, `/proc/self/stat`, `/proc/self/fd` `getdents64` |
| `misc_proc_processes` | `proc01`, `prctl05` | What `ps`, `pgrep` and `top` read. A parent finds its sleeping child in `/proc` and reads its new name, state, `cwd`, `exe`, `cmdline` and `environ`. After its end the child is a zombie there until `wait4` |

## Excluded LTP Syscall Categories

| Category | Status / Owner | Reason |
|---|---|---|
| Networking / sockets (`socket`, `bind`, `listen`, `accept`, `connect`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`, etc.) | Deferred to `LX15` / `IT04` | Socket syscall wiring into `AgentKernel` over `net-core` (`NET01`–`NET03`) lands in `LX15` / `IT04` |
| SysV IPC (`shmget`/`shmat`/`msgget`/`semget`), mounts/pivot_root/namespaces, `ptrace`, `statfs` | Intentionally pruned (§5) | Excluded from SkyuOS's minimal confidential-agent Linux ABI by design (`docs/skyuos-design.md` §5) |
| Unmodified `glibc` / `musl` dynamically & statically linked binaries (and upstream `lib/tst_test.c` harness binaries) | Deferred to `LX31` | Full runtime compatibility (`FP/XSAVE` signal state, dynamic loader/libc bring-up) is tracked in `LX31` |
