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

- Branch: `gemini/IO13-gro-receive`
- Status: Standalone module; datapath wiring into the Partition 0 Rx worker is deferred to `IT04`.
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `crates/partition0-io/src/gro_receive.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Bounded flow table (`GroTable`, `GroConfig`, `GroError`, `GroStats`, `GroFlowKey`, `GroPacket`):** Fixed global `max_flows` (default `64`), per-agent quota `max_flows_per_agent` (default `16`, effective `min(max_flows_per_agent, max_flows)` so one agent cannot starve others via cross-agent LRU eviction), `max_segments` (default `64`), `max_coalesced_bytes` (default/max `MAX_GRO_PACKET_BYTES = ARENA_NET_SLOT_SIZE - VIRTIO_NET_HDR_LEN = 65_524` so every Hop 1 frame fits IPv4 `u16` length, `IO10`, and `VG04`'s `NET_TOKEN_BUF_SIZE`), `idle_timeout_ns` (default `1_000_000`), and `max_age_ns` (default `5_000_000`, tracked from `first_ts_ns` so trickled traffic cannot hold buffered data past max age). Keyed by `(agent_id: u16, src_ip, dst_ip, src_port, dst_port)`.
    - **Checksum verification:** Always verifies the incoming IPv4 header checksum (`ipv4_header_checksum`) before accepting a segment into a flow, and verifies the incoming TCP checksum (`tcp_checksum_ipv4`) whenever `virtio_net_hdr.flags == 0` (neither `DATA_VALID` nor `NEEDS_CSUM`), accepting RFC 1071 `0x0000`/`0xFFFF` equivalence. Failing segments flush any matching buffered flow first and pass through completely untouched (never laundered into `GSO_TCPV4`).
    - **Strict coalescing preconditions:** Only unfragmented IPv4/TCP packets without IPv4 options carrying `ACK` or `ACK|PSH`, valid `GSO_NONE` `virtio_net_hdr` (`num_buffers <= 1`, no conflicting flags), non-zero TCP payload `<= ext_mss`, zero reserved TCP bits, matching `virtio_net_hdr.flags`, IPv4 `tos` (DSCP + ECN), `ttl`, `DF`, TCP `ack`, `window`, `urg_ptr`, exact TCP options bytes (flushes when `TSval`/`TSecr` or SACK bytes change), wrap-around-safe `u32` sequence contiguity (`next_seq == seg_seq`), and uniform segment size (`gso_size`).
    - **Ordering & flush triggers:** `PSH` (ORed into emitted tail header), `SYN`/`FIN`/`RST`/`URG`/`ECE`/`CWR` or missing `ACK` (flushes pending flow then passes through), short trailing segment (flushes uniform super-segment then emits short segment after), out-of-order/gap/duplicate seq, header/option/ECN/TTL mismatch, zero-payload/oversized packets, ineligible `virtio_net_hdr` / IPv4-option / bad-checksum same-flow packets, size/segment cap, idle timeout and max-age timeout (`flush_expired(now_ns)` + lazy per-key check on `ingest`), deterministic per-agent / heaviest-agent oldest-first eviction, and explicit `flush_flow` / `flush_agent` / `flush_all`.
    - **Emission & pass-through:** Single-segment flows emit untouched without GSO wrapping. Coalesced super-segments (`segment_count >= 2`) update IPv4 `total_len` and header checksum, preserve `PSH`, and always emit `VIRTIO_NET_HDR_GSO_TCPV4` with `VIRTIO_NET_HDR_F_NEEDS_CSUM`, `hdr_len = ip + tcp`, `gso_size`, `csum_start = ip_hdr_len`, `csum_offset = 16`, `num_buffers = 1`, and the uncomplemented IPv4 pseudo-header sum in the TCP checksum field (Virtio 1.2 §5.1.6.2 / §5.1.6.4.1). Passes `IO10::validate_and_clamp_frame`, `VG04::VirtioNetHdr::validate_rx`, and `IO11::segment_tcp_ipv4` round-trip.
    - **Hop 2 helper:** `ingest_upstream_eth_frame` reuses `IO11::decode_rx_frame` (strips 14-byte Ethernet header, calls `lower_rx_hdr_offsets`, validates and clamps MSS) before feeding into `ingest`.
- Documented limitations & `IT04` notes:
  - **Lenient key / Ethernet padding / fragments:** `parse_ipv4_tcp_key` requires `total_len == payload.len()` and unfragmented IPv4, so Ethernet-padded frames (`total_len != payload.len()`) or fragmented IPv4 packets passed directly to `ingest`/`ingest_hop1_frame` pass through without flushing a buffered same-4-tuple flow (`IO10` drops length-mismatched frames downstream).
  - **IPv4 ID:** IPv4 identification is not compared on coalesce; if `DF = 0` flows require Linux-style `ID + 1` continuity, callers should require `DF = 1` or extend matching.
  - **Short `PSH` tail:** A short trailing segment with `PSH` flushes the preceding uniform super-segment and emits the short tail as its own single packet (prioritizing uniform `gso_size` over merging the final sub-MSS segment).
  - **Buffer pooling:** Each buffered flow currently copies via `payload.to_vec()` and grows by doubling; `IT04` should consider pre-sized or pooled 64 KiB buffers when wiring GRO into the Partition 0 Rx path.
- Pointers for `IT04`:
  - Construct via `GroTable::new(GroConfig::new(ext_mss))`.
  - Feed decoded Hop 1 frames via `ingest` / `ingest_hop1_frame` (or raw Hop 2 Ethernet frames via `ingest_upstream_eth_frame`), and call `flush_expired(now_ns)` on worker timer ticks (and `flush_agent` on agent teardown).
  - Emit each returned `GroPacket` into `VirtioNetBackend::deliver_rx(arena, injector, pkt.hdr, &pkt.payload)`.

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

- Branch: `gemini/LX11-signals`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/process.rs`: Added minimal read-only `ProcessTable::thread_groups(&self)` iterator and exposed `ensure_user_writable_with_cow` / `write_user_bytes_with_cow` as `pub(crate)`.
  - `crates/linux-abi/src/signals.rs` (explicitly re-exported from `crates/linux-abi/src/lib.rs` without conflicting with `process`'s `MAX_SIGNAL`/`SIGCHLD`/`SIGKILL`/`SIGSEGV`/`SIGTERM` re-exports):
    - **Signal numbers, masks, and dispositions:** Full Linux x86-64 signals `1..=64` (`SIGHUP`..=`SIGSYS`, `SIGRTMIN = 32`, `SIGRTMAX = 64`), `SIG_DFL`/`SIG_IGN`/`SIG_ERR`, `SIG_BLOCK`/`SIG_UNBLOCK`/`SIG_SETMASK`, `SIGSET_SIZE = 8`, `SS_DISABLE = 2`, `USER_CS = 0x33`, `default_action`, `SigSet` (enforcing `SIGKILL`/`SIGSTOP` unblockable via `with_blockable`/`block`/`unblock`), `SigFlags` (`SA_NOCLDSTOP`, `SA_NOCLDWAIT`, `SA_SIGINFO`, `SA_RESTORER`, `SA_ONSTACK`, `SA_RESTART`, `SA_NODEFER`, `SA_RESETHAND`), `SigAction` (`#[repr(C)]`, 32 B, explicit LE codec; sanitizes `sa_mask` and truncates unknown `sa_flags` on store), `SigInfo` (128 B x86-64 `siginfo_t` codec, `SI_USER`/`SI_KERNEL`/`SI_QUEUE`/`SI_TKILL`/`CLD_*`), `SigStack`, `SigContext` (256 B, `cs = 0x33`), `UContext` (304 B, `uc_stack.ss_flags = SS_DISABLE`), and `RtSigFrame` (448 B matching Linux x86-64 `struct rt_sigframe`: `pretcode @ 0`, `ucontext @ 8`, `siginfo @ 312`, `magic @ 440`).
    - **Pending signal queues & shared table:** `PendingSignals` (standard signal `1..=31` coalescing + real-time `32..=64` FIFO queue capped at `MAX_RT_SIGNALS_PER_TASK = 64`, returning `Errno::EAGAIN` when full), `SignalDispositions` (fixed 64-entry boxed table shared by `SighandId` / `CLONE_SIGHAND`), and `SignalTable` (per-`SighandId` dispositions, per-task `pending_by_task`, per-group `pending_by_group`, per-group job-control stop map `stopped_groups: BTreeMap<TaskId, BTreeSet<TaskId>>` tracking exact stopped TIDs, `fork_sighand`, `reset_on_exec`, `release_sighand`/`release_task`/`release_group`, `is_group_stopped`, `is_task_stopped`, `should_auto_reap_child`, `discard_ignored_for_sighand` returning all affected TGIDs).
    - **Syscalls & kernel senders:**
      - `rt_sigaction` / `sys_rt_sigaction` (13): takes `alloc: &mut FrameAllocator`, validates `sigsetsize == 8` and `1..=64`, rejects modifying `SIGKILL`/`SIGSTOP` with `EINVAL` (allows querying with `act_ptr == 0`), writes `oldact` via `write_user_bytes_with_cow` before committing, sanitizes `sa_mask`/`sa_flags`, and discards/resyncs pending ignored signals across all TGIDs sharing `sighand`.
      - `rt_sigprocmask` / `sys_rt_sigprocmask` (14): takes `alloc: &mut FrameAllocator`, validates `sigsetsize == 8` and `how` when `set_ptr != 0`, silently strips `SIGKILL`/`SIGSTOP`, writes `oldset` via `write_user_bytes_with_cow` before committing mask.
      - `sys_rt_sigreturn` / `sys_rt_sigreturn_or_kill` (15): validates alignment (`frame_va % 16 == 8`), canonical bounds, `RT_SIGFRAME_MAGIC`, and restored `RIP`/`RSP` before mutating task state; sanitizes `RFLAGS` (`USER_RFLAGS_MASK = 0x0020_0CD5 | 0x0202`, clearing `AC`/`TF`/`NT`/`IOPL`/`RF`/`VM` per design §3.3), strips `SIGKILL`/`SIGSTOP` from restored mask, preserves `fs_base`/`gs_base`.
      - `kill` / `kill_with_outcome` (62): supports `pid > 0` (returns `Ok(0)` for unreaped zombies), `pid == 0` (caller pgid), `pid == -1` (broadcast excluding `init` PID 1 and caller), `pid < -1` (explicit pgid, overflow-safe on `i32::MIN`), `sig == 0` liveness check, `init` PID 1 protection from uncaught default-action signals, real-UID permission check, `SIGCONT` immediate resume + `CLD_CONTINUED` notification (honoring `SA_NOCLDSTOP`), and `SignalSendOutcome { delivered, wake_tids, parent_notifications }`.
      - `tgkill` / `tgkill_with_outcome` (234): validates `tgid > 0`, `tid > 0`, `0 <= sig <= 64`, verifies `tid` belongs to `tgid` (`ESRCH` on mismatch), protects PID 1 from uncaught default-action signals, returns `SignalSendOutcome`.
      - Kernel senders: `send_signal_group`, `send_signal_task`, and `force_signal` (unblocks synchronous fault signal, resets ignored/blocked disposition to `SIG_DFL`, enqueues, and delivers immediately).
    - **Delivery helper (`deliver_pending_signal`):** Selects `SIGKILL` first, `SIGSTOP` second, then lowest unmasked standard signal, then lowest oldest-FIFO RT signal; resyncs cached pending masks across the entire thread group after dequeue; emits parent `SIGCHLD` (`CLD_KILLED`/`CLD_DUMPED`/`CLD_STOPPED`/`CLD_CONTINUED`); pushes aligned `RtSigFrame` via `write_user_bytes_with_cow` (resolving demand-zero and post-`fork` CoW stack pages, preserving the 128 B red zone, `RSP % 16 == 8` on handler entry), requires `SA_RESTORER`, sets `RDI = sig`, `RSI = siginfo_ptr` (always, matching Linux x86-64), `RDX = ucontext_ptr`, clears `DF`, updates mask (`sa_mask` + `sig` unless `SA_NODEFER`), resets `sa_handler = SIG_DFL` if `SA_RESETHAND`, and propagates `terminate_by_signal` errors (`?`) instead of swallowing them on fault termination (`SignalDelivery::Faulted { exit_outcome: ExitOutcome }`).
- Pointers & prerequisites for `LX18` / `LX30`:
  - **Hard prerequisite (`FP/XSAVE`):** `linux-abi` is `#![forbid(unsafe_code)]`, so `SigContext.fpstate` is currently `0`. `LX18`/`LX30` must save/restore XMM/x87/MXCSR (`XSAVE`/`XRSTOR`) around signal handler invocation and `rt_sigreturn` before running Python/Node workloads.
  - **Scheduler wakeup & `EINTR`/`SA_RESTART` contract:** `kill_with_outcome`, `tgkill_with_outcome`, `send_signal_group`, and `send_signal_task` return `SignalSendOutcome::wake_tids` (and `deliver_pending_signal` returns `stopped_tids` / `woken_tids`) so `LX30` updates `Scheduler` run/sleep queues in lockstep with `ProcessTable` (e.g., waking a stopped task on `SIGCONT`/`SIGKILL`). `SA_ONSTACK` (`sigaltstack`) and `SA_RESTART` (automatic syscall restart vs `EINTR`) are accepted in `sa_flags` but must be enforced by `LX30`'s syscall wrapper.
  - **Exec & credentials gaps:** `execve` should call `SignalTable::reset_on_exec(sighand)` to reset caught handlers to `SIG_DFL` while preserving `SIG_IGN`. `Credentials` does not yet store saved set-user-ID (`suid`), so `can_signal` checks caller `uid`/`euid` strictly against target real `uid`.
  - **Stopped groups, PID 1 & `SIGCHLD` notes:** While a group is job-control-stopped, ordinary signals never wake threads or get delivered (`deliver_pending_signal` dequeues only `SIGKILL` and re-stops waking siblings until `SIGCONT`). Kernel senders (`send_signal_group`/`send_signal_task`) and default-action delivery drop uncaught non-uncatchable signals targeting PID 1 (`force_signal` remains lethal). `notify_parent_sigchld` populates `SigInfo::si_status` and drops `SIGCHLD` when `SIG_IGN`, `SIG_DFL`, or `SA_NOCLDSTOP` applies (even if blocked), and discards enqueue errors; `exit_outcome.parent_notify_signal` may therefore be `Some(...)` even when `SIGCHLD` was dropped.
  - **Syscall integration:** Pass `&mut FrameAllocator` to `sys_rt_sigaction` and `sys_rt_sigprocmask`. Do **not** overwrite `task.regs.rax` after `sys_rt_sigreturn` returns `Ok(_)`. Use `force_signal` for synchronous CPU/page faults (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`), `send_signal_task`/`send_signal_group` for kernel-originated `SIGPIPE`/`SIGALRM`/`SIGCHLD`, and `signals.pending_mask(tid, tgid).bits()` for `LX14`'s `epoll_pwait_with_signals`.


## LX12

_Pending._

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
