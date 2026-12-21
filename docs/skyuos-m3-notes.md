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

- Branch: `gemini/IO06-flush-group-commit`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml` / `Cargo.lock` untouched):
  - `crates/partition0-io/src/flush_group.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - Pure helper `merge_upstream_result(current, incoming)` preserving severity precedence `IoError > Unsupported > Ok` (associative, commutative, idempotent).
    - Types: `FlushWaiter { agent_id, guest_handle }`, `FlushCompletion { device_id, epoch, waiter, result }`, `FlushEpochPhase::{Idle, Collecting, WaitingForWrites, Flushing(UpstreamReqId)}`, `FlushGroupStats`, `FlushIssueOutcome::{NotReady, Issued { epoch, req_id, waiter_count }, DeviceFailed { reason, completions }}`, `FlushGroupError`.
    - `DeviceFlushGroup` (per-device state machine mirroring `UpstreamBlkDriver` 1:1):
      - Pure state-machine API (for `IO42` Verus modeling and `IO09`): `new(device_id)`, `track_write(req_id)`, `enqueue_flush(waiter)`, `mark_flush_issued(req_id)`, `on_upstream_completion(&comp) -> Vec<FlushCompletion>`, `fail_all(error) -> Vec<FlushCompletion>`, `reset() -> Vec<FlushCompletion>`, plus read-only accessors (`device_id`, `active_epoch`, `active_phase`, `next_epoch`, `in_flight_write_count`, `{active,next}_covered_write_count`, `{active,next,total}_waiter_count`, `has_pending_flush`, `is_ready_to_flush`, `is_epoch_exhausted`, `stats`).
      - Driver adapter: `try_issue_flush(&mut driver, &mut frame) -> Result<FlushIssueOutcome, FlushGroupError>` verifies `driver.device_id() == self.device_id`, checks `DeviceState::Failed` both before and after submission (draining **both** active and queued-next epochs so zero waiters are dropped), issues at most one `driver.submit_flush(frame)` when `Collecting`, and preserves `Collecting` on transient errors (e.g., `QueueFull` / `HvStatus::Ebusy`) for retry.
      - Epoch invariants: `active` coalesces all guest flushes arriving while `Idle` / `Collecting` / `WaitingForWrites` (snapshotting currently in-flight writes into `covered_writes`); late arrivals while `Flushing(req_id)` enter `next` and never piggyback onto the in-flight barrier; covered-write failures wait for remaining covered writes in that epoch to settle (preserving `IoError > Unsupported`) and then fail every waiter in the epoch without issuing a spurious upstream flush; single-epoch upstream flush failures fan out to every waiter in that epoch while leaving an unrelated `next` epoch clean; `fail_all` normalizes `UpstreamResult::Ok` to `IoError`; monotonic epoch IDs use fallible `checked_add` (`next_epoch_id: Option<u64>`), never reset across `reset()`, never alias at `u64::MAX`, and latch `EpochExhausted` cleanly while allowing already-enqueued epochs to drain.
    - Host unit tests (14 tests) covering multi-waiter coalescing after covered writes, no premature upstream flush, late flush waiting for a second upstream flush, covered-write failure fan-out without spurious flush (both `IoError` overriding `Unsupported` and standalone `Unsupported`), late-epoch write failure isolated from active flush, upstream flush failure fan-out keeping next epoch clean, multi-device independence (with `DeviceMismatch` check), `reset()` / `DeviceState::Failed` failing waiters across both epochs (both in `Collecting` and `WaitingForWrites`) and ignoring stale pre-reset completions, validation & transient submit error retry, `merge_upstream_result` precedence table, and `u64::MAX` epoch exhaustion on both `reset()` and sequential promotions.
- Gotchas:
  - For `IO09`: call `track_write(req_id)` for every admitted write from `UpstreamBlkDriver::submit_write` / `submit_batch` (including `PartialSubmit::admitted_req_ids`), route completions per `comp.device_id` into `on_upstream_completion`, and on fatal driver failure call `reset()` (or let `try_issue_flush` return `FlushIssueOutcome::DeviceFailed`) so every waiting guest flush receives `VIRTIO_BLK_S_IOERR`.
  - When `try_issue_flush` returns `FlushIssueOutcome::Issued`, do not call `mark_flush_issued` separately; `mark_flush_issued` is exposed directly for pure state-machine verification (`IO42`) and custom submission harnesses.

## IO07

- Branch: `gemini/IO07-xts-volume-crypto`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, minimal `Cargo.lock` addition):
  - `crates/partition0-io/Cargo.toml`: Added default-off feature `dual-check-crypto = []` (plain VMs leave it off per design §2.2; confidential VMs enable `--features dual-check-crypto`) and `aes = { version = "0.9", default-features = false, features = ["zeroize"] }` (locking only `aes 0.9.4`, `cipher 0.5.2`, `cpubits 0.1.1`, `inout 0.2.6`, sharing `crypto-common 0.2` / `hybrid-array 0.4` / `cpufeatures 0.3` / `zeroize 1.9` with existing `sha2 0.11`).
  - `crates/partition0-io/src/volume_crypto.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`):
    - **Data unit & tweak (§7.1):** `XTS_SECTOR_SIZE` (`512`), `XTS_DATA_UNIT_SIZE` (`4096` = 8 sectors, matching `SnapFS` blocks and `VolumeExtent` alignment), `XTS_BLOCK_LEN` (`16`), `XTS_KEY_LEN` (`64`), `XTS_AES_KEY_LEN` (`32`), `XTS_DEK_LEN` (`32`), `XTS_HKDF_SALT`, `XTS_HKDF_INFO_DOMAIN`, `dual_check_enabled()`.
    - **HKDF-SHA256 keying:** `derive_volume_xts_key(tenant_dek, volume_id) -> Result<VolumeXtsKey, VolumeCryptoError>` reuses existing `sha2::Sha256` (RFC 5869, zero heap allocation, rejects all-zero DEK and `K1 == K2`). `VolumeDek` (`from_plaintext_dek` bridge from `mock_kms::PlaintextDek`) and `VolumeXtsKey` are `Zeroize` + `ZeroizeOnDrop` with redacted `Debug`.
    - **Key-table trait & test fixture:** `VolumeKeyTable` (`get_volume_dek(volume_id)`, `halt_and_zeroize()`, `is_halted()`) and `FixedKeyTestProvider` (`new(dek)`, `empty()`, `insert_volume(volume_id, dek)`, `has_live_keys()`) for tests and `IT02` fixtures until `KM03` lands.
    - **Cipher & engine:** `XtsAes256` (`new`, `from_volume_key`, `encrypt_data_unit`/`decrypt_data_unit` for any 16 B-aligned unit `>= 16 B`, `encrypt_blocks`/`decrypt_blocks` for 4 KiB block LBAs, `encrypt_sectors`/`decrypt_sectors` enforcing 8-sector alignment and translating `sector / 8` to block LBA tweak, `halt_and_zeroize`, `is_halted`, `has_key_material`), `VolumeCrypto<K: VolumeKeyTable>` (`new`, `open_volume`, `encrypt_blocks`/`decrypt_blocks`, `encrypt_sectors`/`decrypt_sectors`, `halt_and_zeroize`, `is_halted`), and borrowing `VolumeGuard<'a, K>` returned by `open_volume` (automatically propagating any `DualCheckMismatch` to `VolumeCrypto::halt_and_zeroize()` + `VolumeKeyTable::halt_and_zeroize()`).
    - **DFA dual-check (`--features dual-check-crypto`):** Instantiates independent verification `Aes256Dec` and `Aes256Enc` tweak schedules so a fault in forward `K1`/`K2` or the tweak register cannot mask itself. Recomputes the verification tweak independently from the original LBA tweak, compares both tweak and scalar-decrypted plaintext in constant time across the entire data unit. On any mismatch, zeroizes the entire caller buffer, zeroizes and drops all AES key schedules, calls `VolumeKeyTable::halt_and_zeroize()`, latches halted across all volumes (returning `VolumeCryptoError::CryptoHalted` on subsequent ops), and returns `VolumeCryptoError::DualCheckMismatch`. Feature-gated `*_with_fault_hook` and `*_with_tweak_fault_hook` helpers inject ciphertext and tweak faults for tests.
- Notes for downstream tasks:
  - `IO09`: Use `VolumeCrypto<K>` (or `open_volume(volume_id)` returning a borrowing `VolumeGuard` per sweep; mismatches automatically halt the engine and zeroize the key table) with `encrypt_sectors`/`decrypt_sectors` or `encrypt_blocks`/`decrypt_blocks`.
  - `KM03`: Implement `VolumeKeyTable` on the production tenant DEK table (`get_volume_dek` returns `CryptoHalted` after `halt_and_zeroize`). `VolumeCrypto` derives per-volume keys on demand so key rotations take effect without stale cached keys.
  - `IT02`: Use `FixedKeyTestProvider::new(fixture_dek)` + `VolumeCrypto` to encrypt the `FS28` image under the fixed test DEK and volume ID; the guest reads back through the same codec.
- Gotchas:
  - Design §7.1 specifies 4 KiB blocks (`XTS_DATA_UNIT_SIZE = 4096`) with the 4 KiB block LBA (`sector / 8`) as the tweak; `encrypt_sectors`/`decrypt_sectors` reject non-8-sector-aligned starts or non-4 KiB lengths. Use `encrypt_data_unit`/`decrypt_data_unit` for 512-byte or sub-block IEEE P1619 vectors.
  - `XtsAes256::new` intentionally accepts arbitrary 64-byte keys (including IEEE P1619 Vector 10's all-zero key), whereas `derive_volume_xts_key` and `FixedKeyTestProvider` reject all-zero DEKs (`VolumeCryptoError::DegenerateKey`).

## IO09

_Pending._

## IO15

- Branch: `gemini/IO15-console-drain`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/partition0-io/src/console_drain.rs`:
    - Reuses `hv_abi::arena` constants (`CONSOLE_RING`, `CONSOLE_RING_DATA`, `CONSOLE_RING_DATA_LEN`, `CONSOLE_RING_HEADER_LEN`, `ConsoleRingHeader` via `offset_of!`), defining `CONSOLE_RING_HEAD_OFFSET`, `CONSOLE_RING_TAIL_OFFSET`, `CONSOLE_RING_MASK`, `DEFAULT_CONSOLE_DRAIN_BUDGET` (`4096`), and `#[cfg(feature = "test-console")] CONSOLE_DRAIN_BUF_SIZE` (`4096`).
    - `ConsoleDrainer` (`new`, `with_budget`, `per_agent_budget`, `drain_frame_agent`, `drain_agents`, `drain_all`; plus `#[cfg(feature = "test-console")]` `ConsoleSink`, `P0FrameConsoleSink`, `drain_agent_to_sink`, `drain_agents_to_sink`, `drain_all_to_sink`; and `#[cfg(not(feature = "test-console"))]` `drain_agent`).
    - Validates `partition_id != 0` and `arena.len() >= CONSOLE_RING.end()`. Reads `head`/`tail` with `Acquire` ordering, checks wrapping delta `head.wrapping_sub(tail)` against `CONSOLE_RING_DATA_LEN` **before** clamping to `per_agent_budget`, and resets `tail = head` (`Release`) while returning `ConsoleDrainError::CorruptCursor` on hostile deltas (`> 32 KiB`).
    - **Security invariant (§8):** Under `#[cfg(feature = "test-console")]`, copies at most 2 wrapped chunks per iteration into the fixed internal 4 KiB buffer (zero heap allocation), forwards tagged with `partition_id` via `ConsoleSink` / `P0Frame::console_write`, and advances `tail` (`Release`) only after the sink succeeds. Under `#[cfg(not(feature = "test-console"))]`, unconditionally discards bytes and advances `tail` (`Release`) without compiling any sink trait, staging buffer, or host-forwarding path, and without reading `CONSOLE_RING_DATA` into Partition 0 memory.
    - Multi-agent sweeps (`drain_all`, `drain_agents`) return `ConsoleDrainSummary` and isolate per-agent corrupt cursor resets/errors so one hostile agent cannot starve siblings.
  - `crates/partition0-io/src/lib.rs`: Adds `pub mod console_drain;` and explicit re-exports (`ConsoleSink`, `P0FrameConsoleSink`, and `CONSOLE_DRAIN_BUF_SIZE` gated behind `#[cfg(feature = "test-console")]`).
- Gotchas:
  - `drain_frame_agent` and `drain_all` re-borrow `frame` per step (reading chunk into `self.buf`, forwarding via `&mut frame.console_write`, then storing `tail`) so `P0Frame` callers need zero heap allocation and hit no borrow conflict between `agent_ids()`/`agent_arena()` and `console_write()`.
  - `ConsoleDrainError::Sink` is also gated behind `#[cfg(feature = "test-console")]` so non-`test-console` builds expose no host-console error path.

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

- Branch: `gemini/LX04-page-faults-cow`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.lock` untouched):
  - `crates/linux-abi/src/vm_mappings.rs`:
    - Added `PageSlot` (`DemandZero` | `Present { frame: PageFrame, cow: bool }` with `frame`, `is_present`, `is_demand_zero`, `is_cow`) and evolved `VmMapping::pages` from `Vec<PageFrame>` to `Vec<PageSlot>` (keeping `VmMapping::page_frame` unchanged, adding `VmMapping::page_slot`, `VmMapping::allocated_page_count`, `VmMapSet::allocated_pages`, and `VmMapSet::page_slot`). Neither `VmMapping` nor `VmMapSet` implements `Clone`.
    - Added `effective_pte_prot(vma_prot, cow)` (`pub(crate)`) so `cow` pages stay write-protected across `mprotect` transitions (`READ <-> READ|WRITE`, `PROT_NONE -> RW`) and `PROT_WRITE`-only CoW pages stay mapped `READ` to trap writes.
    - Added `VmMapSet::mmap_demand_zero` (reserves `DemandZero` slots with zero frame/PT allocations; handles `MAP_FIXED` displacement + rollback), `VmMapSet::handle_page_fault` (delegates to `resolve_page_fault`), `VmMapSet::mark_cow_range` (strips `WRITE` via resumable `MmuBatch` with rollback), `VmMapSet::share_cow_into` (two-batch-per-ASID CoW sharing for `LX09` `fork`: pre-checks refcount headroom including duplicate GPAs, marks all `Present` slots `cow = true` including RO/`PROT_NONE`, leaves `DemandZero` unallocated, rolls back parent `protect` and unmaps child prefix in a zero-alloc stack buffer on error), and `VmMapSet::teardown` (unmaps + scrubs all VMAs and resets `brk`).
    - Updated `mprotect` (`SavedPageState` tracks per-page `old_eff_prot` and `new_eff_prot` for mixed CoW/non-CoW rollbacks; skips `DemandZero` slots and unchanged effective protections) and `munmap` (skips `space.unmap` on pure-`DemandZero` subranges and scrubs only `Present` frames).
  - `crates/linux-abi/src/page_fault.rs`:
    - Exported `#PF` error-code bits (`PF_ERR_PRESENT`, `PF_ERR_WRITE`, `PF_ERR_USER`, `PF_ERR_RESERVED`, `PF_ERR_INSTR_FETCH`), `PageFaultErrorCode`, `PageFaultOutcome` (`DemandZero`, `CowUpgraded`, `CowCopied`), `resolve_page_fault(space, alloc, vmas, asid, fault_addr, error_code)`, and `SingleSpaceFaultHandler` (`PageFaultHandler` adapter for `KernelLoop`; `LX09` calls `resolve_page_fault` directly per task ASID).
    - Demand-zero: rejects `PF_ERR_PRESENT` desync (`EFAULT`), allocates via `FrameAllocator::alloc_zeroed`, maps with `effective_pte_prot(vma_prot, false)`, and rolls back `dec_ref` on `map_untyped` / PT quota error (`ENOMEM`).
    - CoW: requires `PF_ERR_PRESENT` (`EFAULT` otherwise) and `PF_ERR_WRITE` (`EACCES` otherwise) with writable `vma_prot`. Sole-owner (`ref_count == 1`) upgrades in place via `VmSpaceOps::protect` without copying or allocating; multi-owner (`ref_count > 1`) allocates a frame, copies 4 KiB via `copy_untyped_page`, remaps in place via `map_untyped` (scrubbing via `dec_ref_and_scrub` on remap failure), updates slot, and decrements old refcount.
    - Error mapping: invalid ASID -> `EINVAL`; reserved bit, `>= USER_VA_LIMIT`, unmapped, or PTE-vs-slot presence desync -> `EFAULT`; `PROT_NONE`, write to non-writable/non-CoW, exec on NX, read on non-readable, or unexpected fault on present slot -> `EACCES`; frame/PT quota exhaustion -> `ENOMEM`.
    - Unit tests over `frame-mock` cover demand-zero read/write/exec, sole-owner CoW upgrade with empty allocator, multi-owner CoW copy preserving original bytes, CoW + `mprotect` (`RW -> READ -> RW`, `PROT_NONE -> RW`, shared RO, shared `WRITE`-only), protection violations, out-of-range/invalid ASID/desync faults, frame & PT quota exhaustion rollback, `copy_untyped_page`/`map_untyped` fault injection + scrub verification, multi-batch (> 64 pages) `share_cow_into`, `SingleSpaceFaultHandler` + `KernelLoop` integration, and zero-leak teardown checks.
  - `crates/linux-abi/src/lib.rs`: Exports `pub mod page_fault;` and re-exports `PageSlot` and all `page_fault` public items.
- Gotchas:
  - `LX07` can create lazy mappings with `mmap_demand_zero` (or add file-backed variants alongside `PageSlot`) and should handle file-backed slots before delegating anonymous/CoW faults to `resolve_page_fault`.
  - `LX09` should call `VmMapSet::share_cow_into` (one resumable batch per ASID, never cloning `VmMapSet`) and `VmMapSet::teardown` on exit; multi-owner `share_cow_into` sets `cow = true` even on currently read-only and `PROT_NONE` slots so a later `mprotect(RW)` cannot expose shared frames.
  - `resolve_page_fault` intentionally accepts `PF_ERR_USER == 0` when `fault_addr < USER_VA_LIMIT` so checked kernel user-copy helpers can share the same path.
  - On `CowCopied`, if `map_untyped` fails after `copy_untyped_page`, the unused frame is released via `dec_ref_and_scrub` (fail-closed) so copied private user bytes cannot leak to another process.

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

- Branch: `gemini/LX06-file-syscalls`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`):
  - `crates/linux-abi/Cargo.toml` (and `Cargo.lock`): Added workspace-internal dependency `snapfs-core = { path = "../snapfs-core" }` (zero new external crates).
  - `crates/linux-abi/src/errno.rs`: Added `From<snapfs_core::FsError> for Errno` (`NotFound`/`StaleHandle` → `ENOENT`, `AlreadyExists` → `EEXIST`, `NotDirectory` → `ENOTDIR`, `IsDirectory` → `EISDIR`, `DirectoryNotEmpty` → `ENOTEMPTY`, `InvalidArgument` → `EINVAL`, `NameTooLong` → `ENAMETOOLONG`, `NoSpace` → `ENOSPC`, `VolumeFailed`/`Io`/wrapped errors → `EIO`).
  - `crates/linux-abi/src/fd_table.rs`: Added `O_DIRECTORY` (`0o200000`), `OpenFlags::DIRECTORY` (included in `ALL_VALID`, stripped by `for_ofd()`), and typed `OfdKind::File(snapfs_core::ObjHandle)` / `OfdKind::Dir(snapfs_core::ObjHandle)`.
  - `crates/linux-abi/src/syscall.rs`: Added `SYS_FSTAT (5)`, `SYS_LSEEK (8)`, `SYS_TRUNCATE (76)`, `SYS_FTRUNCATE (77)`, `SYS_RMDIR (84)`, `SYS_MKDIRAT (258)`, `SYS_UNLINKAT (263)`, `SYS_RENAMEAT (264)`, `SYS_RENAMEAT2 (316)`.
  - `crates/linux-abi/src/file_syscalls.rs` (explicitly re-exported in `crates/linux-abi/src/lib.rs`):
    - ABI constants: `AT_FDCWD`, `AT_SYMLINK_NOFOLLOW`, `AT_REMOVEDIR`, `AT_EMPTY_PATH`, `SEEK_SET`/`SEEK_CUR`/`SEEK_END`, `DT_UNKNOWN`/`DT_DIR`/`DT_REG`/`DT_LNK`, `RENAME_NOREPLACE`/`RENAME_EXCHANGE`/`RENAME_WHITEOUT`, `S_IFMT`/`S_IFREG`/`S_IFDIR`/`S_IFLNK`, `STATX_*` (`STATX_BASIC_STATS = 0x7ff`), `STATX_SIZE_BYTES (256)`, `STAT_SIZE_BYTES (144)`, `DIRENT64_HEADER_LEN (19)`, `MAX_IO_CHUNK (64 KiB)`, `MAX_APPEND_STAGE_BYTES (16 MiB)`.
    - Wire structs & encoders: `StatxTimestamp`, `Statx` (`from_file_attr`, `to_le_bytes`), `LinuxStat` (`from_file_attr`, `to_le_bytes`), `dirent64_reclen`, `encode_dirent64` (19 B header + NUL-terminated name + 8 B alignment), `dir_entry_kind_to_dt`, `compose_posix_mode`.
    - Mount/process context: `FsContext` (`new`, `from_fs`, `root`, `cwd`/`set_cwd`, `uid`/`gid`/`set_credentials`, `umask`/`set_umask`, `record_dir_parent`, `dir_parent_id`, `on_ofd_closed`, `tracked_dir_count`).
    - Syscalls over generic `F: VerifiedFrame, S: FsOps`: `sys_openat` (handles `O_RDONLY`/`O_WRONLY`/`O_RDWR`/`O_CREAT`/`O_EXCL`/`O_TRUNC`/`O_APPEND`/`O_DIRECTORY`/`O_NONBLOCK`/`O_CLOEXEC`, umask, `EMFILE` unlink rollback), `sys_read_file` / `_with_preempt`, `sys_write_file` / `_with_preempt` (`O_APPEND` stages up to `MAX_APPEND_STAGE_BYTES` across preemption points then executes EOF lookup + `FsOps::write` atomically without yielding), `sys_pread64` / `_with_preempt` & `sys_pwrite64` / `_with_preempt` (cursor untouched; POSIX offset semantics even with `O_APPEND`), `sys_readv_file` / `_with_preempt` & `sys_writev_file` / `_with_preempt` (atomic `O_APPEND` staging; reusing `console::IoVec`/`UIO_MAXIOV`), `sys_lseek` (`ESPIPE` on non-file/dir), `sys_fstat`, `sys_statx` (`AT_EMPTY_PATH`), `sys_getdents64` (emits synthetic `.`/`..` then sorted `FsOps::readdir` pages; `EINVAL` when buffer too small; cursor unchanged on `EFAULT`), `sys_fsync` / `sys_fdatasync`, `sys_mkdirat`, `sys_unlinkat` (`AT_REMOVEDIR`), `sys_renameat` / `sys_renameat2` (`RENAME_NOREPLACE`), `sys_ftruncate`, `sys_truncate`, `sys_close_file` (cleans up `FsContext::dir_parents` on last ref drop).
  - Unit tests (9 tests in `file_syscalls::tests`) over real mounted `SnapFs<MemBlockIo>` + `MockFrame`: `openat` CRUD/flags/`O_CLOEXEC`/`EMFILE` rollback, `pread64`/`pwrite64`/`O_APPEND`/64 KiB chunk preemption, `readv`/`writev` partial & invalid `iovec`, `statx`/`fstat` wire layouts + `AT_EMPTY_PATH`, `getdents64` pagination/alignment/`EINVAL`/`EFAULT`/rewind/`dir_parents` cleanup, `mkdirat`/`unlinkat`/`renameat`/`renameat2`/`truncate`/`fsync` durability across reopen, `EIO` propagation + sticky volume failure, `FsError` → `Errno` mapping, and `O_APPEND` interleaving atomicity across preemption points (`write` and `writev`).
- Gotchas for `LX07`, `LX08`, `LX16`, `LX18`:
  - `OfdKind::File(h)` and `OfdKind::Dir(h)` carry `snapfs_core::ObjHandle` (generation-checked); `LX07` can inspect `OfdKind::File(handle)` directly to load file pages via `FsOps::read`.
  - `sys_pwrite64` follows POSIX (writes strictly at `offset` even if `O_APPEND` is set, never advancing `ofd.offset`).
  - `sys_close_file` must be called on last-close of a directory OFD so `FsContext::dir_parents` does not retain stale `OfdId` entries across slab reuse; `LX16` (`chdir`/`fchdir`/`getcwd`) can reuse `FsContext::cwd`/`set_cwd` and `FsContext::dir_parent_id`.
  - `LX18` (`init` end-to-end dispatch) should route `SYS_READ`/`SYS_WRITE`/`SYS_WRITEV`/`SYS_CLOSE` by inspecting `OfdKind` (console stdio vs pipe vs eventfd vs SnapFS `File`/`Dir`).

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

- Branch: `gemini/LX19-console-exit-status`
- Scope (`#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, no `Cargo.toml`/`Cargo.lock` changes):
  - `crates/linux-abi/src/console.rs`:
    - Reuses `hv_abi::arena` (`CONSOLE_RING`, `CONSOLE_RING_DATA`, `CONSOLE_RING_DATA_LEN`, `ConsoleRingHeader` field offsets via `core::mem::offset_of!`) with compile-time power-of-two, alignment, and bounds assertions.
    - `ConsoleRingWriter`: stateless SPSC producer reading `head`/`tail` via `Acquire` and publishing payload bytes (with ring-capacity and `u32::MAX` cursor wrap-around) before `Release`-storing the new `head`. Partial-writes without overwriting unread bytes when the ring is full, rejects corrupt cursors (`head.wrapping_sub(tail) > CONSOLE_RING_DATA_LEN`) with `FrameError::InvalidState`, supports an optional `notify_mask: Option<u32>` for `VerifiedFrame::dma_notify` (only when bytes are written or exit status is published), and provides once-only `publish_exit_status` / `publish_exit_status_to_frame` (`Release`-storing `exit_status` before `exit_status_valid = 1`).
    - `init_stdio_fds(fd_table)`: pre-populates `fd 0` (`OfdKind::Stdin`, `OpenFlags::RDONLY`), `fd 1` (`OfdKind::Stdout`, `OpenFlags::WRONLY`), and `fd 2` (`OfdKind::Stderr`, `OpenFlags::WRONLY`) in an empty `FDTable` (`EINVAL` if non-empty, `EMFILE` if `max_fds < 3`).
    - `sys_read_stdin`: returns `0` EOF on readable `OfdKind::Stdin`, `EBADF` on closed/wrong-mode/non-stdin descriptors, and `EFAULT` on invalid user ranges.
    - `sys_write_stdio` / `sys_write_stdio_with_preempt` and `sys_writev_stdio` / `sys_writev_stdio_with_preempt` (with `IoVec`, `IOVEC_SIZE = 16`, `UIO_MAXIOV = 1024`): validate writable `OfdKind::Stdout | OfdKind::Stderr`, copy user buffers via `copy_from_user_chunked` (design §4.2 preemption) using bounded heap scratch buffers (`try_reserve_exact`), reserve `Ok(0)` strictly for `len == 0` / empty `iovec` lists, return `Err(Errno::EAGAIN)` on full ring when `O_NONBLOCK` is set, cooperatively notify/unmask/wait/retry (via `on_preempt_point` + `VerifiedFrame::halt_until_event`, propagating `EINTR` with events re-masked) on blocking fds until `tail` advances, map corrupt ring cursors (`FrameError::InvalidState`) to `Errno::EIO`, and match POSIX/Linux short-write behavior on partial fills and post-write faults.
    - `mask_exit_status`, `sys_exit`, `sys_exit_group` (masking `status & 0xFF`, setting `task.state = TaskState::Exited(code)`, returning `SyscallOutcome::Exit(code)` / `SyscallOutcome::ExitGroup(code)`), plus `sys_exit_init` / `sys_exit_group_init` publishing `init`'s (`tgid == 1`) exit status to `ConsoleRingHeader` exactly once.
    - Host unit tests over `frame_mock::MockFrame` covering stdio init, stdout/stderr round-trip + notify gating, capacity & `u32::MAX` wrap-around, full-ring backpressure / `O_NONBLOCK` / corrupt `tail` / truncated DMA, `dup`/`close`/stdin EOF/`EBADF`, multi-iovec `writev` with partial fill & faults, exit status masking & once-only `init` publication, and `KernelLoop` end-to-end execution.
  - `crates/linux-abi/src/lib.rs`: Adds `pub mod console;` and explicit re-exports.
- Gotchas:
  - `hv-abi` does not define an `EV_CONSOLE` bit (`EV_ALL_VALID` is `EV_TIMER | EV_VIRTIO_BLK | EV_VIRTIO_NET | EV_SNAP_DOORBELL`), so `ConsoleRingWriter` takes an optional `notify_mask: Option<u32>` rather than duplicating or inventing a hypercall constant.
  - `ConsoleRingHeader` in DMA memory is the single source of truth for ring cursors and `exit_status_valid` / `exit_status` (no divergent shadow state).
  - Scratch buffers for `write`/`writev` are heap-allocated via `try_reserve_exact` (bounded by `CONSOLE_RING_DATA_LEN = 32 KiB` and `UIO_MAXIOV * IOVEC_SIZE = 16 KiB`) rather than placed on the guest kernel stack.

## IT02

_Pending._
