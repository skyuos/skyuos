# SkyuOS Milestone M4 Notes

Shared implementation notes for Milestone M4 (*Agent workloads*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV19

_Pending._

## IO11

- Branch: `gemini/IO11-upstream-net`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/partition0-io/src/upstream_net.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Feature negotiation (`negotiate_upstream_net_features`):** Negotiates `VIRTIO_NET_F_CSUM`, `VIRTIO_NET_F_GUEST_CSUM`, `VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_HOST_TSO6`, `VIRTIO_NET_F_GUEST_TSO4`, and `VIRTIO_NET_F_GUEST_TSO6`, enforcing Virtio 1.2 §5.1.3.1 dependencies (`HOST_TSO*` require `VIRTIO_NET_F_CSUM`; `GUEST_TSO*` require `VIRTIO_NET_F_GUEST_CSUM`).
    - **Ethernet framing & header offset adjustment:** `EthernetHdr` (`ETH_HDR_LEN = 14`, `ETH_TYPE_IPV4`, `ETH_TYPE_IPV6`), `raise_tx_hdr_offsets` (checked `+14` on active/non-zero `hdr_len` and `csum_start`, preserving zero unused fields symmetrically with Rx, rejecting `u16` overflow and zeroing `num_buffers`), `lower_rx_hdr_offsets` (checked `-14` on non-zero/required offsets, rejecting underflow), `MIN_UPSTREAM_NET_FRAME_LEN = 26`, `MAX_UPSTREAM_NET_FRAME_LEN = 65_562`.
    - **Validation & offload paths (`prepare_tx_frames`, `TxPath`):** Reuses `IO10`'s `validate_and_clamp_packet` for IPv4 and adds symmetric `validate_and_clamp_ipv6_packet` (fixed 40-byte header + TCP/UDP checks + bidirectional SYN/SYN-ACK MSS clamping). Passes through `GSO_TCPV4`/`GSO_TCPV6` when matching `HOST_TSO*` + `CSUM` are negotiated; otherwise falls back to `segment_tcp_ipv4` / `segment_tcp_ipv6` (splitting at `gso_size`, wrapping IPv4 ID increment, updating IPv4 `total_len` / IPv6 `payload_len`, advancing TCP `seq`, clearing `FIN`/`PSH` on non-final segments and `CWR` on subsequent segments, rejecting `SYN`/`RST` and empty GSO payloads) and `complete_needs_csum_in_place` (RFC 1071 IPv4 header and TCP/UDP pseudo-header checksums with `0x0000 -> 0xFFFF` for UDP; clears `NEEDS_CSUM`).
    - **Rx decode (`decode_rx_frame`, `decode_rx_frame_into`):** Strips/validates 14-byte Ethernet header (`0x0800`/`0x86DD` only), lowers offsets by `14`, and runs Hop 1 Rx validation + MSS clamping.
    - **Bounce I/O driver (`UpstreamNetDriver`):** Mirrors `upstream_blk` over `P0Frame::submit_bounce_io` / `poll_bounce_io` (`BounceIoOp::NetTx` / `NetRx`, `lba = 0`, device-ID encoded monotonic correlation IDs via `net_desc_id_device`, O(1) `estimate_tx_plan` preflight ahead of allocation, staging bounds & strict overlap rejection across all pending/in-flight `NetTx`/`NetRx` intervals, FIFO retry via `drain_pending`, `handle_completion`, `poll_completions`, `read_rx_completion_into`, `reset` preserving ID monotonicity, and `UpstreamNetStats`).
- Pointers for `IO12` / `IO13` / `IO14`:
  - Attach via `UpstreamNetDriver::attach(UpstreamNetConfig::new(device_id, offered_features, ext_mss, src_mac, dst_mac))`.
  - Use `submit_tx_frame` / `submit_tx_frame_with_macs` (or pure `prepare_tx_frames` / `decode_rx_frame_into` when managing custom staging pools), `submit_rx`, `poll_completions`, and `read_rx_completion_into`.
  - `net_backend.rs` was left untouched (zero conflict risk with `IO40`).

## IO12

_Pending._

## IO13

_Pending._

## NET01

_Pending._

## NET02

_Pending._

## NET03

_Pending._

## LX09

- Branch: `gemini/LX09-fork-exit-wait`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/linux-abi/src/fd_table.rs`: Added `FDTable::unique_ofds()` (iterates once per unique `OpenFileDesc` regardless of intra-table `dup`) and `FDTable::close_all()` (closes every descriptor and returns unique OFDs for exit-time external backing release).
  - `crates/linux-abi/src/vm_mappings.rs`: Added `VmMapSet::teardown_step(space, alloc, asid) -> Result<bool, Errno>` issuing at most one `VmSpaceOps::unmap` call spanning at most `MMU_WORK_BUDGET` (64) pages and scrubbing at most 64 backing frames per step.
  - `crates/linux-abi/src/process.rs` (re-exported from `crates/linux-abi/src/lib.rs`):
    - **63-ASID allocator (`AsidAllocator`):** Zero-heap `u64` bitmap enforcing `1..=hv_abi::MAX_USER_ASIDS` (63); bit `0` (`KERNEL_ASID`) is permanently reserved; returns `Errno::EAGAIN` when all 63 ASIDs are live and rejects double-free/`0`/`> 63` with `Errno::EINVAL`.
    - **`clone3` (`CloneArgs`, `copy_clone_args_from_user`, `ProcessTable::clone3` / `clone3_with_hooks` / `fork_process`):**
      - Validates `VER0` (64 B)–`PAGE_SIZE` sizes (requiring trailing bytes beyond `VER2` 88 B to be zero), flag coupling (`CLONE_THREAD` → `CLONE_SIGHAND` → `CLONE_VM`, `exit_signal == 0` with `CLONE_THREAD`), `exit_signal <= 64`, paired `stack`/`stack_size` `< USER_VA_LIMIT`, and rejects unsupported flags (`CSIGNAL`, namespaces, `pidfd`, `vfork`, `ptrace`, `cgroup`) with `Errno::EINVAL`.
      - Process fork (`!CLONE_VM`) allocates a new ASID (`<= 63`), calls `VmMapSet::share_cow_into` (one resumable `MmuBatch` per ASID; neither `VmMapping` nor `VmMapSet` implements `Clone`), clones `FDTable` (invoking `OfdRefHook::retain_ofd` once per unique OFD when `!CLONE_FILES`), and inherits `Credentials`/`sigmask`/`exit_signal`.
      - Thread clone (`CLONE_VM | CLONE_THREAD | CLONE_FILES | CLONE_SIGHAND`) shares refcounted `AddrSpaceId`/`FdTableId`/`SighandId` slabs (no `Rc`/`RefCell`, sequential `&self`/`&mut self`), assigns a unique TID within the same TGID, and honors `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, and `CLONE_CHILD_CLEARTID` (breaking CoW/demand-zero safely on TID writes).
      - Full rollback of ASIDs, PIDs, refcounts, external OFD retains, and `CLONE_PARENT_SETTID` (pre-resolves both TID pages after `Task::new`, saving/restoring parent bytes if the child store fails) on error.
    - **Multi-task `exit` / `exit_group` with bounded tear-down:** `OfdRefHook` / `NoopOfdRefHook`, `exit`, `exit_with_hooks`, `exit_deferred`, `exit_group`, `exit_group_with_hooks`, `exit_group_deferred`, `exit_group_with_init_publish`, `terminate_by_signal`, `step_teardown`, `drain_teardowns`. Clears `clear_child_tid` while address spaces remain mapped (recording only successful writes in `cleared_child_tids`), frees ASIDs and tears down `VmMapSet` only when the last referencing task exits (quarantining ASIDs in `pending_teardowns` if a teardown/scrub step fails so dirty PTEs/frames cannot be reused), reparents surviving/zombie children to `init` (PID 1), and preserves `LX19`'s once-only `init` exit status publish via `ConsoleRingWriter`.
    - **`wait4` (`wait4`, `sys_wait4`, `WaitResult`, `ExitStatus`, `w_exitcode`, `w_termsig`, `wifexited`, `wexitstatus`, `wifsignaled`, `wtermsig`, `wcoredump`):** Supports `pid > 0`, `pid == -1`, `pid == 0`, `pid < -1`, `WNOHANG`, `ECHILD`, separates zombie selection (`peek_wait4`) from commit (`commit_reap`) so `sys_wait4` completes all fallible `wstatus`/`rusage` fault-resolution and user writes (restoring `wstatus` on `rusage` error) strictly before removing the zombie and freeing its PID.
- Exported APIs for `LX11` (`signals`) and `LX12` (`futex`/`rseq`):
  - `LX11`: `SighandId`, `ProcessTable::sighand_refcount`, `sigmask`, `set_sigmask`, `add_pending_signal`, `pending_signals`, `take_pending_signals`, `terminate_by_signal`, and `ExitOutcome::parent_notify_signal` (`Option<(TaskId, u32)>`).
  - `LX12`: `ProcessTable::set_tid_address`, `ExitOutcome::cleared_child_tids` (`Vec<(u16, u64)>` for `FUTEX_WAKE` on thread/group exit), and `ProcessTable::resolve_page_fault`.
- Gotchas:
  - `MockUserSpace::copy_to_user` checks `ProtFlags::WRITE`, so `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, and `sys_wait4` output writes resolve demand-zero/CoW faults via `write_user_bytes_with_cow` before calling `copy_to_user`.
  - Non-leader thread TIDs are freed immediately on `exit`, whereas TGIDs stay reserved in `PidAllocator` until reaped by `wait4`.
  - `AsidAllocator` asserts `hv_abi::MAX_USER_ASIDS == 63` at compile time and maps valid ASIDs `1..=63` directly to bits `1..=63` of a `u64` (never bit `0`).

## LX11

_Pending._

## LX12

- Branch: `gemini/LX12-futex-rseq`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/linux-abi/src/process.rs`: widened `ensure_user_writable_with_cow`, `write_user_bytes_with_cow`, and `write_user_u32_with_cow` to `pub(crate)`.
  - `crates/linux-abi/src/scheduler.rs`: added `block_task` (returns a generation token in `sleep_meta` with `timeout_errno: None`), `sleep_gen`, `sleep_timeout` (recording a monotonic generation token and optional timeout errno written atomically into `task.regs.rax` on expiry), `cancel_sleep` (`pub`), and `cancel_sleep` cleanup in `block_current`.
  - `crates/linux-abi/src/futex_rseq.rs` (explicitly re-exported from `crates/linux-abi/src/lib.rs`; `errno.rs`, `task.rs`, and `syscall.rs` untouched):
    - **Syscall numbers:** Exports `SYS_SET_ROBUST_LIST` (`273`) and `SYS_GET_ROBUST_LIST` (`274`) alongside existing `SYS_ARCH_PRCTL` (`158`), `SYS_FUTEX` (`202`), `SYS_SET_TID_ADDRESS` (`218`), and `SYS_RSEQ` (`334`).
    - **`futex` (`202`):** `FutexKey::from_user` keys anonymous/private mappings as `Private { asid, uaddr }` **regardless** of `FUTEX_PRIVATE_FLAG` (preventing `pthread_join`/musl hangs and cross-ASID collisions); `Shared { backing_id, offset }` is used only when a resolver explicitly supplies a shared backing ID. `FutexTable` has no artificial global waiter cap (bounded by live tasks plus any unreaped stale entries), keeps an O(1) `tid_to_key` index, and provides `cancel_waiter`, `cancel_waiter_with_sched`, and `interrupt_waiter(tid, &mut sched) -> bool` (sets `task.regs.rax = -EINTR` on live waiters only). `task.regs.rax` is the **single authoritative result channel** (`0` on wake, `-ETIMEDOUT` on timeout, `-EINTR` on interrupt; no secondary `wait_results` map).
      - Operations: `FUTEX_WAIT` (relative timeout), `FUTEX_WAIT_BITSET` (absolute timeout, non-zero `bitset`), `FUTEX_WAKE`, `FUTEX_WAKE_BITSET` (non-zero `bitset`), `FUTEX_REQUEUE`, and `FUTEX_CMP_REQUEUE` (both return `woken + requeued`; negative `nr_requeue` returns `EINVAL`, negative `nr_wake` wakes `1`).
      - Single source of truth for wait/timeout state: `wait` calls `Scheduler::sleep_timeout(..., Errno::ETIMEDOUT)` (returning `ETIMEDOUT` immediately on `SleepOutcome::Immediate`) when timed and `Scheduler::block_task` when untimed; **every** `FutexWaiter` carries a generation token (`sleep_gen`) so `wake`, `requeue`, `interrupt_waiter`, and `expire_timeouts` discard any timed-out or externally-enqueued stale entry without overwriting `task.regs.rax`, losing wakes, or enqueuing unrelated tasks.
    - **`set_tid_address` (`218`):** `sys_set_tid_address`, `release_clear_child_tid` / `release_clear_child_tid_with_cow`, and `wake_cleared_child_tids` / `wake_cleared_child_tids_with_resolver` (all routing wakes through `FutexKey::from_user`). **Single owner:** when using `ProcessTable`, `ProcessTable::set_tid_address` / `exit*` is the sole owner of `clear_child_tid` (do not mirror it on a separate `Task` copy).
    - **Robust futex lists:** `RobustList`, `RobustListHead` (`ROBUST_LIST_HEAD_SIZE = 24`, LE codec), `ROBUST_LIST_LIMIT` (`2048`), `RobustWalkReport`, `sys_set_robust_list` (`273`, validates `len == 24`), `sys_get_robust_list` / `sys_get_robust_list_with_cow` / `sys_get_robust_list_from_table` (`274`, same thread group only else `EPERM`, `ESRCH`/`EFAULT` checks, validates both ranges and writes `len` before `head`), `walk_robust_list_on_exit` / `walk_robust_list_on_exit_with_resolver` / `walk_robust_list_on_exit_with_cow` (bounded walk, `BTreeSet` cycle detection, `pending` race handling waking 1 waiter when `list_op_pending` word is `0`, transitions held words to `(cur & FUTEX_WAITERS) | FUTEX_OWNER_DIED`, wakes 1 waiter when prior `FUTEX_WAITERS` bit was set, aborts cleanly on corrupt user pointers).
    - **`rseq` (`334`):** `RseqAbi` (`32` B, 32-byte aligned), `RseqCs` (`32` B, LE codec), `RseqRegistration`, `RseqTable` (with `inherit(parent, child)` for `fork` without `CLONE_VM`; call `remove_task` on `CLONE_VM`, `execve`, and exit), `sys_rseq` / `sys_rseq_with_cow` (register / `RSEQ_FLAG_UNREGISTER`, Linux `EBUSY`/`EPERM`/`EINVAL` rules, writes `cpu_id_start = cpu_id = 0`), and `rseq_preempt_abort_if_in_cs` / `rseq_preempt_abort_if_in_cs_with_cow` (validates alignment, `version == 0`, `flags == 0`, `< USER_VA_LIMIT`, `abort_ip` outside CS; lazily clears `rseq_cs = 0` when `rip` is outside CS; aborts `RIP` to `abort_ip` and clears `rseq_cs = 0` when inside CS with matching signature).
    - **`arch_prctl` (`158`):** `ARCH_SET_FS`, `ARCH_GET_FS`, `ARCH_SET_GS`, `ARCH_GET_GS`, `sys_arch_prctl` / `sys_arch_prctl_with_cow` (rejects `addr >= USER_VA_LIMIT` with `Errno::EPERM`, CoW-safe user copy).
- Pointers for `LX31` (agent runtime wiring) and `LX40` (Verus model):
  - `LX31`: use the `*_with_cow` variants whenever `FrameAllocator` + `VmMapSet` are available so demand-zero and post-`fork` CoW pages resolve cleanly. Use `ProcessTable::set_tid_address` + `wake_cleared_child_tids_with_resolver` as the single owner of `clear_child_tid`. Call `rseq_preempt_abort_if_in_cs_with_cow` on **both** preemption and signal delivery (`LX11`), delivering `SIGSEGV` if it returns `Err(_)`; call `rseqs.inherit(parent, child)` on `fork` without `CLONE_VM` and `rseqs.remove_task(tid)` on `CLONE_VM`, `execve`, and exit. Call `futexes.interrupt_waiter(tid, &mut sched)` on interrupting signal delivery, `futexes.expire_timeouts(frame.monotonic_ns(), &mut sched)` to reap expired entries promptly, and `futexes.cancel_waiter_with_sched(tid, &mut sched)` on task exit.
  - `LX40`: live waiters in `FutexTable` are bounded by live task count via `tid_to_key` (each task holds at most one slot; `total_waiters()`/`waiter_count()` also include unreaped stale entries until swept by `wake`, `requeue`, `interrupt_waiter`, or `expire_timeouts`); `Scheduler::sleep_meta` generation tokens guarantee no lost wakeups or stale `rax` on timeout or external enqueue; `walk_robust_list_on_exit*` terminates in at most `ROBUST_LIST_LIMIT` steps plus one `list_op_pending` check; `arch_prctl` enforces `fs_base`/`gs_base < USER_VA_LIMIT`.

## LX13

- Branch: `gemini/LX13-pipes-eventfd`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/fd_table.rs`: Added `O_DIRECT` (`0o40000`), `OpenFlags::DIRECT` (included in `STATUS_FLAGS`, `OFD_FLAGS`, and `ALL_VALID`), and typed `OfdKind::Pipe(ObjectId)` / `OfdKind::EventFd(ObjectId)` variants preventing cross-subsystem FD collisions even when tables start at `ObjectId(1)`.
  - `crates/linux-abi/src/wait_queue.rs`: Shared wait queue and readiness primitives for `LX13`/`LX14`/`LX15` (sequential `&self`/`&mut self`, no `Rc`/`RefCell`):
    - Linux `poll`/`epoll` constants (`POLLIN`, `POLLPRI`, `POLLOUT`, `POLLERR`, `POLLHUP`, `POLLNVAL`, `POLLRDNORM`, `POLLRDBAND`, `POLLWRNORM`, `POLLWRBAND`, `POLLRDHUP`) and `PollEvents` bitmask (`READABLE`, `WRITABLE`, `ALWAYS_REPORTED`, `matches` where `ERR`/`HUP` always match and empty interest matches any non-empty readiness).
    - `WaitQueueKind` (`Pipe`, `EventFd`, `Socket`, `Epoll`, `Custom`), typed `WaitQueueId` (`(kind, raw)` so default `PipeTable::new()` and `EventFdTable::new()` never collide on queue IDs), `WatcherId`, `ObjectIdAlloc`, `WaitQueueIdAlloc`, `IpcIdAlloc` (shared bundle issuing globally unique `ObjectId` + `WaitQueueId` across multiple tables), `IoResult` (`Completed(usize)` / `Blocked`), `Waiter`, `ReadyWatcher`, `ReadyNotification`, `WakeSummary`, `ReadinessHook` / `NoopReadinessHook`.
    - `WaitQueue`: `add_waiter`, `remove_waiter`, `wait_current`, `attach_watcher`, `detach_watcher`, `take_matching_waiters`, `matching_watchers`, `wake_matching`, `wake_all`, `notify`, `notify_with_hook`.
  - `crates/linux-abi/src/pipe.rs`:
    - `DEFAULT_PIPE_CAPACITY` (`65_536`), `PIPE_BUF` (`4_096`), `PIPE_VALID_FLAGS` (`O_CLOEXEC | O_NONBLOCK | O_DIRECT`), `validate_pipe_flags`.
    - `PipeWriteError { errno, sigpipe }` (`broken_pipe()`, `again()`, `From<PipeWriteError> for Errno`, `Display`/`Error`).
    - `Pipe`: fixed-capacity ring buffer with wrap-around slice copies, `O_DIRECT` packet mode (`VecDeque<usize>` packet boundaries, truncating short reads), atomic writes up to `PIPE_BUF.min(capacity)` and partial writes above, EOF (`Ok(0)`) only when `write_refs == 0 && len == 0`, `EPIPE` + `sigpipe: true` only when `read_refs == 0` (zero-length write still returns `Ok(0)`), separate `read_queue` / `write_queue`, `read_readiness()` (`READABLE` when non-empty, `HUP` when `write_refs == 0`), `write_readiness()` (`WRITABLE` when space available, `ERR` when `read_refs == 0`), `retain_*`/`close_*` refcounting, and `*_and_wake` / `*_for_task` / `*_with_hook` methods.
    - `PipeTable`: exclusively stores/matches `OfdKind::Pipe(id)` and `WaitQueueKind::Pipe`; provides `pipe2`, `pipe2_with_alloc(&mut fds, &mut IpcIdAlloc, flags)`, `pipe2_with_id`, `pipe2_with_capacity` (rolls back on `EMFILE`), `retain_ofd` (for `fork`), `release_ofd` / `release_ofd_with_hook`, `close_fd` / `close_fd_with_hook` (validates ownership before closing `fd`), `read_fd*`, `write_fd*`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`.
  - `crates/linux-abi/src/eventfd.rs`:
    - `EFD_SEMAPHORE` (`1`), `EFD_NONBLOCK` (`O_NONBLOCK`), `EFD_CLOEXEC` (`O_CLOEXEC`), `EVENTFD_VALID_FLAGS`, `EVENTFD_MAX_VALUE` (`u64::MAX - 1`), `EVENTFD_VALUE_SIZE` (`8`), `EventFdFlags`, `validate_eventfd_flags`.
    - `EventFd`: 8-byte LE read/write (buffers `< 8` return `EINVAL`, `>= 8` return `8`), `u64::MAX` write returns `EINVAL`, overflow (`val > EVENTFD_MAX_VALUE - counter`) returns `EAGAIN` (or blocks), `0` write succeeds without spurious wake, `EFD_SEMAPHORE` decrements by `1` vs standard drain-to-`0`, single shared `wait_queue`, `readiness()` (`READABLE` if `> 0`, `WRITABLE` if `< EVENTFD_MAX_VALUE`), `retain`/`release`, and `*_and_wake` / `*_for_task` / `*_with_hook` methods.
    - `EventFdTable`: exclusively stores/matches `OfdKind::EventFd(id)` and `WaitQueueKind::EventFd`; mirrors `PipeTable` (`eventfd2`, `eventfd2_with_alloc(&mut fds, &mut IpcIdAlloc, initval, flags)`, `eventfd2_with_id`, `retain_ofd`, `release_ofd`, `close_fd` validating ownership before closing, `read_fd*`, `write_fd*`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`).
  - `crates/linux-abi/src/lib.rs`: Exports `wait_queue`, `pipe`, `eventfd` and re-exports all public items plus `O_DIRECT`.
- Exported hooks for `LX14` (`epoll`):
  - Register an `epoll` instance using `WatcherId` on any pipe or eventfd via `attach_watcher(fds, fd, watcher_id, interest)` / `detach_watcher(fds, fd, watcher_id)` (or directly on `WaitQueue`).
  - Query level-triggered readiness via `readiness_for_fd(fds, fd)`.
  - Consume returned `WakeSummary.notifications` (`ReadyNotification { queue_id, watcher_id, events }`) or supply a `ReadinessHook` to `*_with_hook` variants to push ready entries directly into `epoll`'s ready list.
  - Default `PipeTable::new()` and `EventFdTable::new()` never collide on `OfdKind` or `WaitQueueId`; use a shared `IpcIdAlloc` with `pipe2_with_alloc` / `eventfd2_with_alloc` when combining multiple instances of the same subsystem or sharing raw counter values across subsystems.
- Gotchas:
  - `EFD_SEMAPHORE` (`1`) equals `O_WRONLY` numerically; always decode `eventfd2` flags with `EventFdFlags::from_raw` (never `OpenFlags::from_bits_truncate`).
  - Intra-process `dup`/`dup2`/`dup3` share the same `OpenFileDesc` inside `FDTable`, so only call `release_ofd` when `FDTable::close`/`dup*_replacing`/`close_on_exec` returns `Some(ofd)`. Use `retain_ofd` only when duplicating an `FDTable` across processes (`fork`).

## LX14

- Branch: `gemini/LX14-epoll`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/fd_table.rs`: Added typed `OfdKind::Epoll(ObjectId)` matching `LX13`'s `Pipe`/`EventFd` pattern plus read-only `FDTable::{ofd_by_id, find_fd_for_ofd}` helpers for OFD liveness tracking across `dup`/`close`.
  - `crates/linux-abi/src/pipe.rs` & `crates/linux-abi/src/eventfd.rs`: Added `detach_watcher_by_queue(queue_id, watcher_id)` on `PipeTable` and `EventFdTable` for safe close-time watcher detachment even after an FD slot is closed or reused in `FDTable`.
  - `crates/linux-abi/src/epoll.rs`:
    - Constants & ABI layout: `EPOLL_CLOEXEC`, `EPOLL_VALID_FLAGS`, `EPOLL_CTL_ADD`, `EPOLL_CTL_MOD`, `EPOLL_CTL_DEL`, `EPOLLIN`, `EPOLLPRI`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLRDNORM`, `EPOLLRDBAND`, `EPOLLWRNORM`, `EPOLLWRBAND`, `EPOLLRDHUP`, `EPOLLET`, `EPOLLONESHOT`, `EPOLL_INTEREST_MASK`, `EPOLL_CONTROL_FLAGS`, `EPOLL_ALWAYS_REPORTED`, `EPOLL_EVENT_SIZE` (`12`), `MAX_EPOLL_EVENTS`, `MAX_EPOLL_NESTING_DEPTH` (`4`), `validate_epoll_create_flags`, `EpollEvent { events, data }` with `to_le_bytes`/`from_le_bytes` for the packed 12-byte x86-64 ABI layout.
    - `EpollSource` trait (+ `NoopEpollSource`, `impl EpollSource for PipeTable`, `EventFdTable`, and composable pairs `(&mut A, &mut B)`).
    - `EpollEntry`, `EpollInstance` (own `WaitQueue` with `WaitQueueKind::Epoll`, `WatcherId(id.get())`, interest map / reverse index / FIFO `ready_list` keyed by `(fd, ofd_id)` matching Linux `epoll` so closing/reusing the registered numeric `fd` keeps delivering events while any `dup` referencing `ofd_id` remains alive; `entry_for_ofd` for exact lookup).
    - `EpollTable` (implements `ReadinessHook` directly): `epoll_create1` / `_with_alloc` / `_with_id`, `retain_ofd`, `release_ofd`, `close_fd`, `detach_closed_fd`, `detach_closed_ofd`, `epoll_ctl`, `epoll_pwait`, `epoll_pwait_with_signals`, `notify_ready`, `apply_notifications`, `flush_wakeups`, `readiness_for_fd`, `wait_queue_for_fd`, `wait_queue_mut_for_fd`, `attach_watcher`, `detach_watcher`, `detach_watcher_by_queue`.
    - `EpollWaitOutcome` (`Ready(usize)`, `Blocked`, `BlockedUntil { deadline_ns }`).
    - Nested `epoll`: supported up to `MAX_EPOLL_NESTING_DEPTH = 4` with cycle detection (`EINVAL`), bounded non-destructive live-readiness checks (`has_live_ready_event`), and worklist propagation with a `visited` guard.
  - `crates/linux-abi/src/lib.rs`: Exports `epoll` and re-exports all public items.
- Exported APIs for `LX15` (sockets) and `LX40` (Verus FD/task model):
  - `LX15`: implement `EpollSource` for the socket table (using `WaitQueueKind::Socket`, `readiness_for_fd`, `attach_watcher`, `detach_watcher`, `detach_watcher_by_queue`) and compose sources as `(&mut pipes, &mut (&mut eventfds, &mut sockets))`. Report `EPOLLRDHUP` via `PollEvents::RDHUP`.
  - `LX40`: epoll interest entries are keyed by `(fd, ofd_id)` (checking `ofd.kind` equality on lookup) so FD reuse never aliases stale interests and a live `dup` preserves the registration until last close; nesting forms a strict DAG bounded by `MAX_EPOLL_NESTING_DEPTH = 4` (no self-monitoring including `dup` aliases, no cycles, guaranteed termination in `mark_queue_ready` / `has_live_ready_event`).
- Gotchas:
  - Pass `&mut epolls` as the `ReadinessHook` to `LX13`'s `*_with_hook` methods and call `epolls.flush_wakeups(&mut sched)` immediately after (avoids double-borrowing `&mut sched`). Alternatively call `epolls.apply_notifications(&summary.notifications, &mut sched)`.
  - `EPOLLERR | EPOLLHUP` are always monitored even when `event.events == 0`; `EpollEntry::effective_interest()` avoids `PollEvents::matches`'s empty-mask wildcard semantics.
  - Call `detach_closed_ofd(ofd_id, &mut source)` when the last descriptor for a watched `OpenFileDesc` closes; `epoll_pwait` also auto-detaches stale entries whose `(fd, ofd_id)` no longer matches `FDTable`.
  - `epoll_pwait_with_signals` accepts caller-supplied `pending_signals: u64` alongside `sigmask: Option<u64>` until `LX11` attaches signal state to `Task`.

## LX15

_Pending._

## LX16

_Pending._

## LX30

_Pending._

## LX31

_Pending._

## LX32

_Pending._

## IT03

_Pending._

## IT04

_Pending._

## IT05

_Pending._
