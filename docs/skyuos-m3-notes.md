# SkyuOS Milestone M3 Notes

Shared implementation notes for Milestone M3 (*First user process*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV18

_Pending._

## IO03

_Pending._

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
  - `crates/linux-abi/src/syscall.rs`: 62 Linux x86-64 `SYS_*` constants verified against `<asm/unistd_64.h>`, `SyscallArgs::from_user_regs` (`nr = rax`, `args = [rdi, rsi, rdx, r10, r8, r9]`), `SyscallOutcome` (`Return`, `Yield`, `Exit`, `ExitGroup`), `SyscallHandler<F: VerifiedFrame>` (defaulting to `Err(Errno::ENOSYS)`), and `DefaultSyscallHandler`.
  - `crates/linux-abi/src/user_copy.rs`: `PREEMPT_COPY_CHUNK = 64 * 1024`, `validate_user_range` (checked `user_va + len <= USER_VA_LIMIT`), `copy_from_user_chunked`, `copy_to_user_chunked` (invoking cooperative preemption callback between consecutive 64 KiB chunks), and `copy_cstr_from_user` (page-boundary-split scanning clamped to `USER_VA_LIMIT`, returning `ENAMETOOLONG` when more than `max_len` non-NUL bytes precede the terminator and `EFAULT` on unmapped pages or reaching `USER_VA_LIMIT`).
  - `crates/linux-abi/src/task.rs`: `is_valid_user_asid` (`1..=hv_abi::MAX_USER_ASIDS`), `TaskId` (`u32`, `>= 1`), `TaskState` (`Runnable`, `Blocked`, `Exited(i32)`, `Faulted { fault_addr, error_code }`), and `Task` (`tid`, `tgid`, validated `asid` getter/setter, `regs: UserRegs`, `state`, `clear_child_tid`, `robust_list_head`, `pending_events: EventMask`).
  - `crates/linux-abi/src/run_loop.rs`: `PageFaultHandler<F>`, `EventHandler<F>`, `DefaultPageFaultHandler`, `NoopEventHandler`, `StepOutcome`, `RunStopReason`, and `KernelLoop` (`step_once` and bounded `run_until_stop(max_steps)`). Unmasks guest events immediately before `run_user` and re-masks on return per design §4.2; drains `frame.take_pending_events()` into `task.pending_events` on `PendingEvent`; faults the task safely on fatal page faults, architectural exceptions, and unrecognized exit reasons.
  - `crates/linux-abi/src/lib.rs`: Exports/re-exports all five modules and adds unit tests over `frame_mock::MockFrame`.
- Gotchas:
  - `SyscallArgs::from_user_regs` reads argument 3 from `r10` (not `rcx`, which x86-64 `SYSCALL` hardware overwrites with the return `RIP`), and `KernelLoop::step_once` leaves `task.regs.rip` unchanged on `UserExitReason::Syscall` because hardware already saves the post-`syscall` `RIP`.
  - `SyscallHandler<F>`, `PageFaultHandler<F>`, and `EventHandler<F>` are parameterized on `F: VerifiedFrame` (rather than generic methods) so dispatchers can access `frame` directly while keeping the traits object-safe.
  - `copy_cstr_from_user` treats `max_len` as the maximum non-NUL content length (scanning up to `max_len + 1` bytes) and reads at most to the end of each 4 KiB page / `USER_VA_LIMIT` so adjacent unmapped pages are never touched.

## LX02

_Pending._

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
