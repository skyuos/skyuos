# LX31a Runtime ABI Prerequisites Catalog (`LX31a-runtime-prereqs`)

> **Honest scope statement (split per §1.1, owner-approved (2026-12-25)):** Unmodified `glibc` and
> `musl` Python 3.12 and Node.js 22 binaries are **not** executed inside QEMU yet (tracked as
> `LX31b-runtime-python-node`). This PR delivers the `linux-abi` runtime syscalls, lazy zero-frame
> `PROT_NONE` reservations, per-process `cwd` (`CLONE_FS`), `SA_ONSTACK`/`sigaltstack`, `ppoll`
> signal mask preservation, `rseq` lifecycle wiring, host 5-domain integration suite
> (`crates/linux-abi/tests/lx31_runtime_smoke.rs`), and this bare-metal QEMU smoke suite
> (`tests/lx31-runtime/runtime_smoke.c` via `scripts/run-qemu-lx31.sh`).

## QEMU Bare-Metal Cases (9 cases)

| Case | Syscalls / Mechanism Exercised | Runtime Domain |
| :--- | :--- | :--- |
| `vm_prot_none_512m_and_madvise` | `mmap(512 MiB, PROT_NONE \| MAP_NORESERVE)`, `mprotect(RW)`, demand-zero fault, `madvise(MADV_DONTNEED)` zero-refill, `MADV_NORMAL`/`MADV_FREE`/invalid `EINVAL`, `munmap`, `MAP_STACK \| MAP_POPULATE` | Virtual Memory |
| `fs_cwd_chdir_newfstatat_access` | `getcwd`, `mkdirat`, `chdir`, `..` normalization, `ENOTDIR` rejection, `openat`, `newfstatat` (relative + `/dev/null`), `access`, `faccessat`, `faccessat2(AT_EACCESS)`, `unlinkat`, `rmdir` | Files |
| `fs_readlink_pseudo_and_reg` | `readlink("/proc/self/exe")`, `readlinkat("/proc/self/fd/1")`, `EINVAL` on regular file and `buf_len == 0` | Files / PseudoFS |
| `startup_ioctl_capget_prctl_aff` | `ioctl` (`TCGETS`/`TIOCGWINSZ` → `ENOTTY`, `FIOCLEX`, `FIONCLEX`, `FIONBIO`), `capget` v3 + bad-version v3 writeback, `prctl` (`PR_SET_NAME`, `PR_GET_NAME`, `PR_GET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS`, `PR_GET_NO_NEW_PRIVS`, `PR_SET_VMA`), `sched_getaffinity` (one bit per vCPU), `sched_yield`, `getrusage` | Startup / Misc |
| `proc_threads_futex_rseq` | `rseq` register (`cpu_id` of a vCPU that exists), `fork` + `rseq` inherit + child unregister, `wait4`, `clone3` thread + `CLONE_CHILD_SETTID`/`CLONE_CHILD_CLEARTID` + `FUTEX_WAIT` | Processes / Threads |
| `sig_altstack_and_timers` | `sigaltstack` (query, `ENOMEM` tiny stack, install, disable), `clock_gettime(CLOCK_MONOTONIC)`, `nanosleep(2 ms)` | Signals / Timers |
| `ipc_poll_and_ppoll` | `poll` (`POLLNVAL`, negative fd skip, ready pipe + `eventfd2`), `ppoll` timeout `0`, blocking `poll` woken by forked child after `nanosleep` | IPC / Timers |
| `user_flags` | `popf` with `AC` or `NT`, then a loop that the timer interrupts, a page fault and a system call | Processes / Threads |
| `console_output_larger_than_its_ring` | `write` of 128 KiB to the console, which waits for room in the 32 KiB ring | Files |

## Host Integration Suite (`crates/linux-abi/tests/lx31_runtime_smoke.rs`)

Exercises `AgentKernel` across all **5 domains** (**files, processes, threads + futex + rseq, timers + poll/ppoll/epoll, and TCP/UDP sockets** via `LX15` `SocketStack`), plus:
- Python 3.12 & Node.js 22 startup syscall sequence (`newfstatat`, `getcwd`, `chdir`, `access`/`faccessat`/`faccessat2`, `readlink`/`readlinkat`, `ioctl`, `madvise`, `capget`, `prctl`, `sched_getaffinity`, `sched_yield`, `getrusage`, `sigaltstack`).
- 512 MiB `PROT_NONE | MAP_NORESERVE` reservation allocating **0 physical frames**, promoting a subrange via `mprotect`, faulting on demand, reclaiming via `MADV_DONTNEED`, and tearing down cleanly.
- `rseq` preemption abort (delivering `SIGSEGV` on malformed/bad-sig CS), `rseq` inherit on `fork`, and `rseq` removal on `CLONE_VM`.
- `PT_INTERP` dynamic `ET_DYN` ELF loading (`AT_BASE`, `AT_ENTRY`, `AT_PHDR`, `AT_RANDOM`).

## Remaining Prerequisites for Unmodified `glibc` / `musl` Python 3.12 & Node.js 22 in QEMU

1. **No `musl` toolchain or `musl` Python/Node binaries** on the VM or stock `ubuntu-latest` CI runners (only dynamically linked `glibc` builds exist: `/usr/bin/python3.12` 7.7 MiB + 25 MiB stdlib; `/opt/nvm/.../node` v22.23.5 120 MiB).
2. **Guest RAM & rootfs budgets:** `crates/cvm-hv/src/it02_runner.rs` provisions `IT02_AGENT_USER_UNTYPED_LEN = 16 MiB` and `crates/snapfs-tools/src/fixture.rs` defaults to `16 MiB` total disk (8 MiB log ring), whereas `node` v22 peak RSS is `23.3 MiB` for `console.log('ok')` and stdlib/binaries span `25–120 MiB`.
3. **Live `virtio-net-pci` & loopback:** `cvm-hv/src/it02_runner.rs` and `run-qemu-it02.sh` / `run-qemu-lx30.sh` / `run-qemu-lx31.sh` only attach `virtio-blk-pci` (`socket()` returns `-ENODEV` in QEMU), and `net-core` explicitly omits `127.0.0.1` loopback (`bind(127.0.0.1)` → `EADDRNOTAVAIL`).
4. **Per-task FP/XSAVE & signal `fpstate`:** `crates/linux-abi/src/signals.rs` keeps `SigContext.fpstate = 0` (`LX11` hard prerequisite) and `cvm-hv/src/it02_runner.rs` holds a single shared `IT02_USER_XSAVE` buffer across user ASIDs.
5. **Additional ABI items as needed by real interpreters:** `MAP_SHARED` (currently `ENOSYS` in `agent_kernel.rs` and `EINVAL` in `file_mmap.rs`; used by `ld.so` for `/etc/ld.so.cache`), `AF_UNIX` / `socketpair`, `timerfd_*`, `select`/`pselect6`, and SnapFS symlink payload reading (`ObjectType::Symlink` currently returns `ENOSYS` from `readlink`).
