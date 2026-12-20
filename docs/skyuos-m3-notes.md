# SkyuOS Milestone M3 Notes

Shared implementation notes for Milestone M3 (*First user process*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV18

_Pending._

## IO03

- Branch: `gemini/IO03-worker-poll-sleep`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero heap allocation on the hot path, `Cargo.toml` / `Cargo.lock` untouched):
  - `crates/partition0-io/src/poll_sleep.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - `HOT_WINDOW_NS = 50_000` (50 µs adaptive hot-polling window, design §7.1), `hot_window_expired(last_work_ns, now_ns, hot_window_ns)` using saturating subtraction, `should_wake_worker(poll_active)`, and atomic `notify_worker_if_sleeping(pending_events, event_bit, poll_active)` matching `DmaNotify` (`fetch_or(Release)` -> `fence(SeqCst)` -> `load(Acquire)` -> IPI iff `poll_active == 0`).
    - `WorkerPollState` (`Polling`, `SleepArmed`, `Sleeping`), `PollStepOutcome` (`WorkProcessed`, `HotSpin`, `EventsPending`, `SleepAborted`, `SleptAndWoke`), `PollSleepError` (`UnassignedPartition`, `MissingArena`, `Arena`), `validate_assigned_rings`, `PollSleepOps` trait, and `FramePollBackend<'a, F: P0Frame>` (resolves agent arenas per call so arena borrows never conflict with `&mut F` hypercalls).
    - `WorkerPoller` implementing the adaptive 50 µs hot window (re-anchoring `last_work_ns = now_ns` safely on clock wrap/regression so it never panics or livelocks) and the exact design §7.1 five-step poll-to-sleep transition:
      1. Atomically take `pending_events` once (aborting immediately with `EventsPending` if nonzero and never clearing `pending_events` after step 1).
      2. Arm `used.avail_event = last_avail_idx` (`Release`) on every attached `DeviceSplitRing`, then clear `poll_active = false`.
      3. Issue a full `SeqCst` store-load barrier (`MFENCE`).
      4. Re-check `avail.idx != last_avail_idx` on every attached ring (plus optional non-destructive `wake_pending`). On any new work or arena error, immediately restore `poll_active = true`, return to `Polling`, and do not sleep.
      5. Only when every ring remains empty, enter `Sleeping` and call `PollOrHalt`; on wakeup, restore `poll_active = true` and refresh `last_work_ns = wake_ns`.
    - Host unit tests (11 tests) verifying the 50 µs hot-window boundary (`49_999` vs `50_000 ns`), exact 5-step ordering log, lost-wakeup race injection strictly between `ClearPollActive` and `RecheckAvail`, 3-ring re-check abort on ring 2, hot-window reset on activity, guest kick suppression vs wakeup delivery, `u16` `65535 -> 0` wraparound, non-monotonic / wrapping clock safety, step-1 `pending_events` abort & non-destructive step-4 `wake_pending`, step-2a/step-4 arena error fail-safe restoring `poll_active = true`, and `FramePollBackend` integration with `MockP0Frame` (including `UnassignedPartition` and `MissingArena`).
- Gotchas:
  - `pending_events` is cleared strictly in step 1 and **never** again during steps 2–5 so a doorbell arriving between step 4 and `PollOrHalt` remains pending for `CLI; test pending_events; STI; HLT`.
  - `step_with_frame` validates `ctx.is_assigned(ring.partition_id())` on every attached ring before polling or arming, enforcing §7.1 per-worker static routing so `poll_active` elision cannot drop an IPI across cores.

## IO05

- Branch: `gemini/IO05-upstream-blk`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml` / `Cargo.lock` untouched):
  - `crates/partition0-io/src/upstream_blk.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - Constants: `VIRTIO_BLK_F_CONFIG_WCE` (bit 11, explicitly not negotiated; writeback mode per design §5), `REQUIRED_UPSTREAM_BLK_FEATURES` (`VIRTIO_BLK_F_FLUSH`), `DEFAULT_MAX_SG_SEGMENTS` (`16`), `DEFAULT_MAX_BATCH_DESCS` (`64`), `DEFAULT_MAX_IN_FLIGHT_DESCS` (`256`), and `desc_id_device(desc_id)` (extracts the upper-16-bit `device_id` tag encoded into `BounceIoDesc::req_id`).
    - Config & attachment: `UpstreamBlkConfig::new(device_id, offered_features, capacity_sectors)` + `UpstreamBlkDriver::attach(config)`. Refuses any device missing `VIRTIO_BLK_F_FLUSH` (`MissingFlushFeature`), non-512 B `sector_size` (`UnsupportedSectorSize`), zero `capacity_sectors` (`InvalidCapacity`), or zero queue/batch/segment limits (`InvalidConfig`). Negotiates only `VIRTIO_BLK_F_FLUSH`.
    - Request & batch APIs (for `IO06` / `IO09`): `UpstreamReqId(u64)`, `SgSegment::new(buf_offset, len)`, `UpstreamBlkReq::{Read, Write, Flush}`, `SubmitError`, `submit_read`, `submit_write`, `submit_flush`, `submit_batch` (all-or-nothing validation before queuing: checks segment limits, nonzero 512 B-aligned segment lengths, bounce-staging bounds & overflow against live `frame.bounce_staging_range()`/`bounce_staging_view()`, cross-request and pending/in-flight `BounceBufferOverlap` rejecting `Read`/`Read`, `Read`/`Write`, and `Write`/`Read` overlaps while permitting `Write`/`Write` source sharing, checked sector range `<= capacity_sectors`, queue capacity, and `BounceStagingRange::validate_desc`), and `drain_pending(frame)` (strict FIFO retry queue across partial `submit_bounce_io` acceptance so a `FLUSH` never bypasses unsubmitted write segments, chunked by `max_batch_descs`).
    - Completion & multi-device routing: `UpstreamBlkCompletion`, `CompletionMatch::{PendingSegments, Completed, Unmatched}`, `PollCompletions`, `UpstreamBlkStats`, `handle_completion(comp)` (for shared multi-device dispatchers without dropping other devices' completions), and `poll_completions(frame, max_comps)`. Aggregates multi-segment completions strictly after all segments finish with precedence `IoError > Unsupported > Ok`; maps `HvStatus::Enosys` -> `UpstreamResult::Unsupported`, other errors / short transfers / nonzero `Flush` `bytes_done` / unknown raw status -> `UpstreamResult::IoError`; records unmatched/stale/duplicate completions cleanly.
    - Failure, partial-submit & reset: `DeviceState::{Ready, Failed(DeviceFailureReason)}`, `mark_failed(reason)`, `reset() -> Vec<UpstreamBlkCompletion>` (aborts all queued and in-flight requests with synthetic `IoError` completions, releases all bounce-staging reservations, and preserves strictly monotonic request/descriptor ID counters so late pre-reset completions cannot collide with post-reset requests). On `drain_pending` error during `submit_batch`, per-batch acceptance tracking rolls back the entire new batch when `new_accepted == 0` (even if older queued descriptors were accepted first), and otherwise returns `UpstreamBlkError::PartialSubmit { admitted_req_ids, accepted_descs, pending_descs, cause }` while rolling back every unsubmitted request. Also exposes `active_request_count`, `pending_submit_count`, `in_flight_desc_count`, `in_flight_{read,write,flush}_count`, `state`, and `stats`.
    - Host unit tests covering missing `VIRTIO_BLK_F_FLUSH` rejection & `CONFIG_WCE` omission, sector/capacity/limit checks, single- & multi-segment scatter-gather R/W batches with out-of-order segment completion, `FLUSH` ordering across partial ring acceptance, bounce-buffer bounds/overlap/alignment/out-of-range/queue-full validation, cross-request & pending/in-flight `Read`/`Read` and `Read`/`Write` overlap rejection until completion/reset, `IOERR`/`UNSUPP` propagation and short/invalid completion checks, stale/duplicate/cross-device routing, failure/reset abort with monotonic ID preservation, unexpected `submit_bounce_io` count fail-safe, atomic rollback (including after older pending descriptor accepted), `PartialSubmit` reporting admitted IDs & dropping unsubmitted requests, and `max_batch_descs` chunking.
- Gotchas:
  - When multiple `UpstreamBlkDriver`s (or NIC drivers) share one `P0Frame`, callers should poll `frame.poll_bounce_io` once and dispatch each `BounceIoComp` via `handle_completion` (using `desc_id_device(comp.req_id)` when appropriate) instead of letting one driver consume and classify another device's completions as stale.
  - `IO06` owns waiting for covered in-flight writes before issuing the upstream `FLUSH`; `IO05` preserves strict FIFO submission order across `pending_descs` and `submit_bounce_io`.

## IO06

_Pending._

## IO07

_Pending._

## IO09

_Pending._

## IO15

_Pending._

## LX01

- Branch: `gemini/LX01-kernel-loop`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`):
  - `crates/linux-abi/Cargo.toml`: Added `hv-abi` and `frame-api` dependencies, plus `frame-mock` under `[dev-dependencies]`.
  - `crates/linux-abi/src/errno.rs`: Linux x86-64 `Errno` (`EPERM`, `ENOENT`, `ESRCH`, `EINTR`, `EIO`, `EBADF`, `ECHILD`, `EAGAIN`, `ENOMEM`, `EACCES`, `EFAULT`, `EBUSY`, `EEXIST`, `ENOTDIR`, `EISDIR`, `EINVAL`, `EMFILE`, `ENOSPC`, `ESPIPE`, `EPIPE`, `ERANGE`, `ENAMETOOLONG`, `ENOSYS`, `ENOTEMPTY`, `EOVERFLOW`, `ENOTSOCK`, `EAFNOSUPPORT`, `EADDRINUSE`, `ECONNRESET`, `EISCONN`, `ENOTCONN`, `ETIMEDOUT`, `ECONNREFUSED`, `EINPROGRESS`), `as_i32`, `to_linux_ret` (`-(code as i64) as u64`), `Display`, `core::error::Error`, `From<HvStatus>`, and `From<FrameError>`.
  - `crates/linux-abi/src/syscall.rs`: 63 Linux x86-64 `SYS_*` constants verified against `<asm/unistd_64.h>`, `SyscallArgs::from_user_regs` (`nr = rax`, `args = [rdi, rsi, rdx, r10, r8, r9]`), `SyscallOutcome` (`Return(u64)`, `Yield(u64)`, `Exit(i32)`, `ExitGroup(i32)`), `SyscallHandler<F: VerifiedFrame>` (defaulting to `Err(Errno::ENOSYS)`), and `DefaultSyscallHandler`.
  - `crates/linux-abi/src/user_copy.rs`: `PREEMPT_COPY_CHUNK = 64 * 1024`, `validate_user_range` (checked `user_va + len <= USER_VA_LIMIT`), `copy_from_user_chunked`, `copy_to_user_chunked` (taking `frame: &mut F`, unmasking, draining `take_pending_events()`, calling `on_preempt_point(frame, events)`, and unconditionally re-masking between consecutive 64 KiB chunks), and `copy_cstr_from_user` (page-boundary-split scanning clamped to `USER_VA_LIMIT`, returning `ENAMETOOLONG` when more than `max_len` non-NUL bytes precede the terminator and `EFAULT` on unmapped pages or reaching `USER_VA_LIMIT`).
  - `crates/linux-abi/src/task.rs`: `is_valid_user_asid` (`1..=hv_abi::MAX_USER_ASIDS`), `TaskId` (`u32`, `>= 1`), `TaskState` (`Runnable`, `Blocked`, `Exited(i32)`, `Faulted { fault_addr, error_code }`), and `Task` (`tid`, `tgid`, validated `asid` getter/setter, `regs: UserRegs`, `state`, `clear_child_tid`, `robust_list_head`, `pending_events: EventMask`).
  - `crates/linux-abi/src/run_loop.rs`: `PageFaultHandler<F>`, `EventDisposition` (`Continue` | `Preempt`), `EventHandler<F>`, `DefaultPageFaultHandler`, `NoopEventHandler`, `StepOutcome`, `RunStopReason` (including `Preempted { events, steps }`), and `KernelLoop` (`step_once` and bounded `run_until_stop(max_steps)`). Unmasks guest events immediately before `run_user` and re-masks on return per design §4.2; maps `run_user` `FrameError::InvalidRange` (from `From<HvStatus>` for `HvStatus::Einval`) and `FrameError::Hypercall(HvStatus::Einval)` to `TaskState::Faulted` (preserving event mask restore); returns `Err(FrameError::InvalidState)` on unrecognized exit reasons; writes `rax` on `SyscallOutcome::Yield(ret)`; merges `frame.take_pending_events()` with `task.pending_events` on `PendingEvent`.
  - `crates/linux-abi/src/lib.rs`: Exports/re-exports all five modules and adds unit tests over `frame_mock::MockFrame`.
- Gotchas:
  - `SyscallArgs::from_user_regs` reads argument 3 from `r10` (not `rcx`, which x86-64 `SYSCALL` hardware overwrites with the return `RIP`), and `KernelLoop::step_once` leaves `task.regs.rip` unchanged on `UserExitReason::Syscall` because hardware already saves the post-`syscall` `RIP`.
  - `SyscallHandler<F>`, `PageFaultHandler<F>`, and `EventHandler<F>` are parameterized on `F: VerifiedFrame` (rather than generic methods) so dispatchers can access `frame` directly while keeping the traits object-safe.
  - `copy_cstr_from_user` treats `max_len` as the maximum non-NUL content length (scanning up to `max_len + 1` bytes) and reads at most to the end of each 4 KiB page / `USER_VA_LIMIT` so adjacent unmapped pages are never touched.

## LX02

- Branch: `gemini/LX02-frame-allocator`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero panics):
  - `crates/linux-abi/src/frame_alloc.rs`: `PageFrame` (page-aligned `u64` GPA newtype with `new`, `gpa`, `From<PageFrame> for u64`, `Display`) and `FrameAllocator` over `[base_gpa, base_gpa + len)` (`[USER_AND_CACHE_UNTYPED]`, design §4.2).
    - `FrameAllocator::new(base_gpa, len)` validates `PAGE_SIZE` alignment (`FrameError::Unaligned`), non-empty and non-overflowing range with page count fitting in `usize` (`FrameError::InvalidRange`), and uses `Vec::try_reserve_exact` (`FrameError::NoMemory`). `FrameAllocator::from_vm_space(space)` initializes from `VmSpaceOps::untyped_ram_range()`.
    - `O(1)` LIFO free list (seeded in reverse so initial allocations ascend in GPA order) plus per-page `u32` reference counts with checked increment (`FrameError::InvalidState` on overflow or free page) and double-free rejection.
    - Operations: `alloc()`, `alloc_zeroed(space)` (uses `VmSpaceOps::zero_untyped_page`; rolls frame back to free list on failure), `inc_ref(gpa) -> Result<u32, FrameError>`, `dec_ref(gpa) -> Result<bool, FrameError>`, `dec_ref_and_scrub(gpa, space)` (scrubs only on final ref drop; keeps refcount `1` if zeroing fails so unzeroed data is never reissued), `scrub_page(gpa, space)`, `ref_count(gpa)`, `is_allocated(gpa)`, `contains(gpa)`, `base_gpa()`, `end_gpa()`, `len_bytes()`, `total_pages()`, `free_pages()`, `used_pages()`.
    - Unit tests cover alignment/range/overflow/empty init validation, `alloc` to `NoMemory` and reuse, refcount lifecycle / double-free / `inc_ref`-on-free / `u32::MAX` overflow, out-of-range and unaligned GPA checks, `alloc_zeroed` rollback and `dec_ref_and_scrub` fail-closed behavior, and `frame-mock` integration with stale-byte clearing.
  - `crates/linux-abi/src/lib.rs`: Adds `pub mod frame_alloc;` and re-exports `FrameAllocator` and `PageFrame`.
- Gotchas:
  - `dec_ref_and_scrub` intentionally calls `zero_untyped_page` *before* releasing the final reference; if the frame returns an error during scrubbing, the page stays allocated at refcount `1` (fail-closed) rather than re-entering the free list dirty.

## LX03

- Branch: `gemini/LX03-vm-mappings`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero panics):
  - `crates/linux-abi/src/vm_mappings.rs`: `USER_MMAP_MIN` (`0x1_0000`), `DEFAULT_MMAP_BASE` (`0x4000_0000`), `MmapFlags` (`SHARED`, `PRIVATE`, `FIXED`, `ANONYMOUS`, `FIXED_NOREPLACE`), `VmMapping` (page-aligned non-overlapping user ranges with per-page `PageFrame` backing vectors and `ProtFlags`), and `VmMapSet` (sorted `BTreeMap<u64, VmMapping>` plus `brk_base`/`brk_cur`).
    - `mmap(space, alloc, asid, hint, len, prot, flags)`: validates ASID, non-zero page-rounded length (checked arithmetic rejecting overflow / `>= USER_VA_LIMIT`), `MAP_PRIVATE | MAP_ANONYMOUS` flags, and `ProtFlags`; supports `MAP_FIXED`, `MAP_FIXED_NOREPLACE` (`EEXIST` on overlap), hinted placement, and unhinted upward search with wrap-around fallback. Allocates zeroed frames via `FrameAllocator::alloc_zeroed`, stages `MmuOp::map` in `<= 64`-op chunks via `VmSpaceOps::map_batch` with `MmuProgress::done` resume loops, and rolls back cleanly (`dec_ref` for new frames, in-place restore of displaced present PTEs + unmap of newly created PTEs, displaced VMA metadata preserved) returning `Errno::ENOMEM` on frame or PT quota exhaustion.
    - `munmap(space, alloc, asid, addr, len)`: handles full removal, head/tail trim, middle split, multi-VMA spanning ranges, and unmapped holes; unmaps mapped sub-ranges via `VmSpaceOps::unmap` with `MmuProgress::resume_vaddr` resume loops and calls `FrameAllocator::dec_ref_and_scrub` on freed frames.
    - `mprotect(space, asid, addr, len, prot)`: enforces full VMA coverage (unmapped page -> `Errno::ENOMEM` per Linux spec), splits/coalesces adjacent VMAs with matching `prot`/`flags`, stages updates through `VmSpaceOps::map_batch` (`<= 64` ops, `MmuProgress::done` resume loop) using `MmuOp::map` (`PROT_NONE -> non-NONE`), `MmuOp::unmap` (`non-NONE -> PROT_NONE`), and `MmuOp::protect` (`non-NONE -> non-NONE`), and rolls back already-applied ops on error.
    - `brk(space, alloc, asid, new_brk)`: `brk(0)` queries current break; values `< brk_base`, `>= USER_VA_LIMIT`, or growth colliding with an existing VMA return current `brk` unchanged (Linux `brk(2)`); growth allocates zeroed pages + maps via resumable `MmuBatch` (rolling back with `Errno::ENOMEM` on OOM/quota exhaustion, leaving `brk` unchanged); shrinking unmaps and scrubs tail pages via `munmap`.
    - Unit tests over `frame-mock` (`MockFrame`) plus a `SpyVmSpace` wrapper verify `mmap` (RW/RO/RX, `MAP_FIXED`, `MAP_FIXED_NOREPLACE`, overlap splitting, `PROT_NONE`, alignment/overflow/flag validation, hint wrap), `munmap` (full, head, tail, middle split, multi-VMA, shared refcount preservation), `mprotect` (split/coalesce, `PROT_NONE` round-trip, unmapped -> `ENOMEM`), `brk` (query, grow, shrink, collision refusal), `> 64`-page multi-batch `MmuProgress` resume (`done` and `resume_vaddr`), and `ENOMEM` quota-exhaustion rollback across `mmap`, `MAP_FIXED`, `mprotect`, and `brk`.
  - `crates/linux-abi/src/lib.rs`: Adds `pub mod vm_mappings;` and re-exports `DEFAULT_MMAP_BASE`, `MmapFlags`, `USER_MMAP_MIN`, `VmMapSet`, and `VmMapping`.
- Gotchas:
  - Consistent with `frame-api`'s `VmSpaceOps` contract, `PROT_NONE` VMAs retain their zeroed backing `PageFrame`s in VMA metadata while keeping PTEs unmapped (so `mprotect` can transition `PROT_NONE <-> non-NONE` without allocating frames).
  - For `MAP_FIXED` replacement, `mmap` installs the new PTEs *before* mutating VMA metadata so that if a later page hits PT quota `Enomem`, previously mapped displaced PTEs can be restored in place with zero extra PT frame allocations and VMA metadata remains untouched.
  - `run_map_batch_resumable` and `run_unmap_resumable` guard against non-progressing (`done == 0` or `resume_vaddr <= cur` with `HvStatus::Ok`) hypercall responses by returning `FrameError::InvalidState`.
  - Neither `VmMapping` nor `VmMapSet` derives `Clone` because they hold owning `PageFrame` handles counted by `FrameAllocator` (covered by `compile_fail` doctests).

## LX04

_Pending._

## LX05

- Branch: `gemini/LX05-fd-table`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/fd_table.rs`:
    - Linux x86-64 flag/command constants (`O_ACCMODE`, `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`, `O_NONBLOCK`, `O_CLOEXEC`, `FD_CLOEXEC`, `F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`, `F_DUPFD_CLOEXEC`, `DEFAULT_MAX_FDS`).
    - `OpenFlags` and `FdFlags` bitmask newtypes matching the `EventMask`/`ProtFlags` convention (`from_bits`, `from_bits_truncate`, `bits`, `contains`, `union`, `intersection`, `insert`, `remove`, bitwise operators, plus `OpenFlags::access_mode`, `is_valid_access_mode`, `is_readable`, `is_writable`, `status_flags`, `for_ofd`, `with_status_flags`).
    - `ObjectId`, `OfdId`, `OfdKind` (`Stdin`, `Stdout`, `Stderr`, `Custom(ObjectId)`), and `OpenFileDesc<H = OfdKind>` (`kind`, `flags`, `offset`). `OpenFileDesc::new` / `with_offset` strip `O_CLOEXEC` and creation flags via `OpenFlags::for_ofd()` so `F_GETFL` never leaks per-fd or creation flags.
    - `FDTable<H = OfdKind>`: slab-backed refcounted open file descriptions (no `Rc`/`RefCell`, sequential `&self`/`&mut self` per design §4.2) with `new`, `max_fds`, `len`, `is_empty`, `is_open`, `alloc`, `get`, `get_mut`, `ofd_id`, `ofd_refcount`, `get_fd_flags`, `set_fd_flags`, `dup`, `dup2` / `dup2_replacing`, `dup3` / `dup3_replacing`, `fcntl`, `close`, and `close_on_exec`.
    - Unit tests covering ABI constant values, flag helpers, lowest-free-fd allocation + gap reuse + `EMFILE`, `EBADF` on negative/closed/out-of-range fds, `dup` shared OFD offset/status flags with cleared `FD_CLOEXEC`, `dup2` self-dup no-op vs atomic replacement (including same-OFD target), `dup3` validation + `O_CLOEXEC`, `fcntl` (`F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`/`F_SETFD`, `F_GETFL`/`F_SETFL` preserving access mode), `close` refcount drop, `close_on_exec` selective cleanup + OFD slot reuse, and custom generic handle type `H`.
  - `crates/linux-abi/src/lib.rs`: Added `pub mod fd_table;` and re-exports.
- Gotchas:
  - `FDTable::fcntl` checks `EBADF` before decoding `cmd`/`arg`; `F_DUPFD*` rejects `min_fd < 0`, `i32`-overflowing `min_fd`, and `min_fd >= max_fds` with `Errno::EINVAL` (Linux spec), reserving `Errno::EMFILE` strictly for an in-range search with no free descriptor `< max_fds`.
  - `F_SETFL` mutates only `OpenFlags::STATUS_FLAGS` (`O_APPEND | O_NONBLOCK`), preserving access mode and non-status bits; `F_SETFD` truncates to `FD_CLOEXEC`.
  - `dup2(oldfd, newfd)` is a strict no-op preserving `FD_CLOEXEC` when `oldfd == newfd` and open; `dup3` checks `oldfd == newfd` and unknown flags (`!O_CLOEXEC`) first with `EINVAL`.
  - Callers needing to flush/release backing resources when `dup2`/`dup3` replaces an open `newfd` whose refcount hits `0` should use `dup2_replacing` / `dup3_replacing`.

## LX06

_Pending._

## LX07

_Pending._

## LX08

_Pending._

## LX10

- Branch: `gemini/LX10-scheduler-timers`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`):
  - `crates/linux-abi/src/scheduler.rs`:
    - `NSEC_PER_SEC`, `CLOCK_REALTIME (0)`, `CLOCK_MONOTONIC (1)`, `CLOCK_MONOTONIC_RAW (4)`, and `DEFAULT_QUANTUM_NS (2_000_000)` (2 ms, matching design §4.2 `HOST_QUANTUM`).
    - `TimeSpec` (`#[repr(C)]`, `tv_sec: i64`, `tv_nsec: i64`) with `ZERO`, `new`, `validate` (`tv_sec >= 0`, `0 <= tv_nsec < 1_000_000_000`, else `Errno::EINVAL`), `is_valid`, `is_zero`, `to_ns_u128` (infallible for valid `TimeSpec`), `to_ns` (`Errno::EOVERFLOW` above `u64::MAX`), `from_ns` (compile-time asserted safe against `i64::MAX`), `from_ns_u128` (`Errno::EOVERFLOW` above `i64::MAX` seconds), and little-endian byte encode/decode helpers.
    - `clock_gettime(frame, clock_id)` using `VerifiedFrame::wall_clock_ns()` / `VerifiedFrame::monotonic_ns()` and `clock_gettime_with_offset(frame, clock_id, realtime_offset_ns)` saturating negative realtime sums to `TimeSpec::ZERO` (matching `VerifiedFrame::wall_clock_ns`) and keeping sums above `u64::MAX` exact via `i128` -> `u128`; unknown clock IDs return `Errno::EINVAL`.
    - `Scheduler`: single-vCPU FIFO round-robin run queue (`BTreeMap<TaskId, Task>`, duplicate-free `VecDeque<TaskId>` + `BTreeSet<TaskId>`) and min-deadline sleeper index (`BTreeSet<(u64, TaskId)>` + `BTreeMap<TaskId, u64>`). Implements `new`, `quantum_ns`, `task_count`, `runnable_count`, `sleeper_count`, `earliest_sleep_deadline`, `timer_armed_ns`, `current`, `current_id`, `current_mut`, `task`, `task_mut`, `spawn` (`Errno::EEXIST` on duplicate `TaskId`), `enqueue` (idempotent, cancels sleep, `ESRCH`/`EINVAL` on missing/terminal task), `preempt_current`, `yield_current`, `block_current`, `exit_current`, `remove_task`, `wake_expired`, `pick_next` (arms `min(quantum_deadline, earliest_sleep_deadline)`), `nanosleep` (`SleepOutcome::Immediate` for zero duration or saturated `u64::MAX` clock, `SleepOutcome::Sleeping { deadline_ns }` otherwise, reprograms timer to earliest deadline), `reprogram_timer`, and `run_current`.
    - `EV_TIMER` preemption: `Scheduler` implements `EventHandler<F>` (waking expired sleepers, reprogramming the timer, and returning `EventDisposition::Preempt` when `EventMask::TIMER` is set), and stateless `TimerPreemptHandler` supports `Scheduler::run_current` when the scheduler owns the running task.
    - Race-free idle halt (`idle_step`, `idle_halt_until_runnable`): wakes expired sleepers first, checks `deadline > now` before arming `frame.arm_timer(deadline)` so past deadlines never sleep forever, unmasks and re-checks `frame.take_pending_events()` prior to `frame.halt_until_event()`, re-masks immediately on return, drains events, and wakes expired sleepers.
  - `crates/linux-abi/src/lib.rs`: Exports `pub mod scheduler;` and re-exports scheduler constants, types, and clock helpers.
- Gotchas:
  - `VerifiedFrame` exposes `monotonic_ns()` and `wall_clock_ns()` (not `now_ns()`), and has no `disarm_timer()`; `reprogram_timer` clears `timer_armed_ns` logically when no task or sleeper remains.
  - `wake_expired` always runs before `reprogram_timer` in `pick_next` and `Scheduler::handle_events` so remaining sleepers strictly satisfy `deadline > now_ns` and cannot spin-retrigger `EV_TIMER`.

## LX18

_Pending._

## LX19

_Pending._

## IT02

_Pending._
