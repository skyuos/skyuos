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

_Pending._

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

_Pending._

## LX04

_Pending._

## LX05

_Pending._

## LX06

_Pending._

## LX07

_Pending._

## LX08

_Pending._

## LX10

_Pending._

## LX18

_Pending._

## LX19

_Pending._

## IT02

_Pending._
