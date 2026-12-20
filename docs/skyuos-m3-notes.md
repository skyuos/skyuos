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
