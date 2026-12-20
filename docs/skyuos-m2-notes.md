# SkyuOS Milestone M2 Notes

Shared implementation notes for Milestone M2 (*Hypervisor conformance*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## Environment and Toolchain

- Pinned toolchain (`rust-toolchain.toml`): `rustc 1.100.1`, target `x86_64-unknown-none`.
- Emulator: `qemu-system-x86_64` 8.2.2 (TCG mode via `-accel tcg`; no `/dev/kvm` on dev VM).

## FR03

- Branch: `gemini/FR03-ostd-hv-boot-hypercalls`
- Scope:
  - `crates/ostd-hv/Cargo.toml`: Added `hv-abi` and `frame-api` path dependencies.
  - `crates/ostd-hv/src/layout.rs` (`#![forbid(unsafe_code)]`): `FrameBootError` (`BootInfo(BootInfoError)` | `InvalidLayout`, implementing `From<BootInfoError>`, `Display`, `core::error::Error`, `From<FrameBootError> for frame_api::FrameError`) and `GpaSplit` (parses and validates `BootInfo`, enforces non-empty/4 KiB-aligned/disjoint `kernel_typed`, `dma_arena` [16 MiB, 2 MiB-aligned], `user_untyped`, and 64-byte aligned non-overlapping `vcpu_shared_state_gpa`; provides overflow-safe `gpa_in_user_untyped`, `gpa_in_dma_arena`, `gpa_in_kernel_typed`, and `dma_off_to_gpa`).
  - `crates/ostd-hv/src/hypercalls.rs`: Typed wrappers for all 8 agent hypercalls (`hv_mmu_map`, `hv_mmu_unmap`, `hv_mmu_batch`, `unsafe hv_run_user_asid`, `hv_dma_notify`, `hv_set_timer`, `hv_poll_or_halt`, `hv_snap_commit_ack`) delegating to testable `*_with` helpers and `raw_hypercall(regs: [u64; 5]) -> [u64; 4]`. Bare-metal `x86_64-unknown-none` `raw_hypercall` unconditionally executes `asm!("syscall", ...)` with `RAX/RDI/RSI/RDX/R10` inputs, `inlateout("r10") _`, `lateout("rcx"/"r8"/"r9"/"r11") _`, no `preserves_flags`, returning `cvm-hv`'s actual `[rax, rdx, rsi, rdi]` (so `HV30` can verify `cvm-hv` rejects unknown and Partition 0 call numbers `0x0100..=0x0106`). Host stub returns `[HvStatus::Enosys, 0, 0, 0]`. `RunUserAsid` checks `RAX == HvStatus::Ok` before decoding `UserExitInfo` from `[RDI, RSI, RDX]`.
  - `crates/ostd-hv/src/boot.rs`: `OstdFrame` (holding `BootInfo` and `GpaSplit`), host-testable `init_from_boot_info(&BootInfo) -> Result<OstdFrame, FrameBootError>` and `boot_from_ref(&BootInfo, fn(&mut OstdFrame) -> Result<(), FrameBootError>)`, `GuestEntryFn`, and bare-metal `pub unsafe fn boot_with_entry(boot_info_ptr: *const BootInfo, entry: GuestEntryFn) -> !` (zero global mutable state, zero `transmute`; downstream binaries define `#[no_mangle] _start` and `#[panic_handler]` and pass their entry callback directly).
  - `crates/ostd-hv/src/lib.rs`: Exports `boot`, `hypercalls`, and `layout` and re-exports their primary items.
  - Unit tests cover `GpaSplit` validation/disjointness/bounds/overflow, `init_from_boot_info`, `boot_from_ref` callback invocation/suppression, and encoding/decoding round-trips for all 8 hypercall wrappers (including `RunUserAsid` ignoring `rdx/rsi/rdi` on error returns).
- Gotchas:
  - Keep `inlateout("r10") r10 => _` and omit `preserves_flags` in the `SYSCALL` inline asm because `cvm-hv` clobbers caller-saved `R10` and does not promise to preserve condition codes across the hypercall boundary.
  - `raw_hypercall` performs no local `RAX` filtering or semantic checks (`asid == 0`, `count > 64`, out-of-range GPAs, `0x0100..=0x0106`) so `HV30` conformance tests can exercise `cvm-hv`'s actual rejection paths directly; the 8 typed wrappers emit only `HvCallNumber` (`0..=7`) via `HvCall::to_raw_regs()`.

## FR04

- Branch: `gemini/FR04-ostd-hv-dma-events-time`
- Scope:
  - `crates/ostd-hv/Cargo.toml`: Added `test-util = []` feature flag to gate the host-only `VcpuStateBacking` test harness out of production bare-metal builds.
  - `crates/ostd-hv/src/dma.rs`:
    - Enforces little-endian target via `compile_error!`.
    - `OstdDmaRegion` (non-`Copy`, non-`Clone` handle holding raw `base: *mut u8` and `len: usize`) implementing `frame_api::UntypedSliceOps` exclusively via `AtomicU8`/`AtomicU16`/`AtomicU32::from_ptr` (never creating `&[u8]` or `&mut [u8]` references to shared DMA memory). Constructors: `unsafe from_raw_parts` (validates non-null, 4-byte alignment, non-wrapping, `len <= STATIC_DMA_ARENA_SIZE` and `<= isize::MAX`; documents the same-width atomic requirement), `unsafe from_gpa_split` (enforces `len == STATIC_DMA_ARENA_SIZE`), and safe scoped `with_atomic_slice(&mut [AtomicU8], ...)` (exclusive borrow rules out mixed-width concurrent byte aliases; verified by a `compile_fail` doctest). Multi-byte atomics use little-endian conversion (`from_le`/`to_le`) and check alignment before bounds; `fence_seq_cst` emits `Ordering::SeqCst`.
    - `write_snap_ack<D: UntypedSliceOps + ?Sized>(dma, ack) -> Result<u32, FrameError>` (single-producer contract) using `SnapCtrlRingHeader` offsets (`G2P_HEAD_OFF`, `G2P_TAIL_OFF`) as the single source of truth: encodes/validates `SnapAck`, `Acquire`-loads `tail` then `head`, rejects full or invalid occupancy (`head.wrapping_sub(tail) >= SNAP_CTRL_G2P_SLOTS as u32`, including hostile `tail > head`) with `FrameError::InvalidState` without mutating the ring, writes at `snap_ctrl_g2p_slot_offset(head)`, and `Release`-stores `head.wrapping_add(1)`.
  - `crates/ostd-hv/src/events_time.rs`:
    - Enforces 64-bit atomics and little-endian target via `compile_error!`.
    - `TimeSnapshot`, lifetime-bound `VcpuStateView<'a>` (`PhantomData<&'a VcpuSharedState>`; `unsafe from_ptr`/`unsafe from_gpa_split` return `VcpuStateView<'static>`, `unsafe fn field_ptr`), and `#[cfg(any(test, feature = "test-util"))] VcpuStateBacking` (safe 64-byte-aligned `UnsafeCell<VcpuSharedState>` + `Sync`; `view(&self) -> VcpuStateView<'_>` cannot outlive its backing, verified by a `compile_fail` doctest; mirrors the `cvm-hv` single-writer seqlock protocol in `write_time_snapshot` and `raise_events`).
    - `read_time_and_tsc_with` samples `rdtsc()` **inside** the seqlock retry loop between `seq1` and `seq2` (keeping `monotonic_ns_at`/`wall_clock_ns_at` for deterministic tests), enforces the roach-motel rule with `fence(Ordering::Acquire)` immediately before the `Relaxed` `seq2` load, retries on odd `seq1` or `seq1 != seq2`, and uses `AtomicU64::from_ptr` directly; module docs specify the matching `cvm-hv` writer ordering contract (`odd Relaxed` -> `fence(Release)` -> payload `Relaxed` -> `even Release`).
    - `scale_tsc_to_ns` delegates directly to `hv_abi::VcpuSharedState::monotonic_ns_from_tsc` with a single documented fallback policy (`tsc < epoch_raw` -> `epoch_ns`; `shift >= 64` or `mult == 0` -> `epoch_ns`; `u64` overflow -> `u64::MAX`), `apply_wall_offset` (`i128` saturating to `[0, u64::MAX]`), bare-metal `rdtsc()` (`lfence; rdtsc; lfence` without `nomem` so neither LLVM nor x86-64 TSO can reorder `RDTSC` relative to the seqlock payload loads or `seq2`; host stub returns `0`, so host `monotonic_ns()` returns `monotonic_epoch_ns`).
    - `VcpuStateBacking::write_time_snapshot` serializes concurrent callers via an internal `AtomicBool` `writer_lock` (RAII `WriterGuard`).
    - `halt_until_event` clears `evt_masked` across `hv_poll_or_halt` if set and restores the previous mask state on return (including on error).
    - `AckCommitError` (`Publish(FrameError)` | `Hypercall { status, ack_dma_off }`), `ack_snapshot_commit` (`write_snap_ack` followed by `hv_snap_commit_ack`, returning `ack_dma_off` on both success and post-publish hypercall error while leaving `head` advanced), and `renotify_snapshot_commit(ack_dma_off)` to retry notification without double-publishing.
    - Redundant free-function aliases (`monotonic_ns`, `wall_clock_ns`, `dma_notify`, `arm_timer`) were removed in favor of `VcpuStateView` methods and `hv_dma_notify`/`hv_set_timer`.
  - `crates/ostd-hv/src/lib.rs`: Exports `dma` and `events_time` and re-exports their primary items (`VcpuStateBacking` gated on `test`/`test-util`).
  - Unit & doc tests cover `OstdDmaRegion` validation/`from_gpa_split`/bytes/LE atomics/bounds/alignment/`fence_seq_cst`, `with_atomic_slice` `compile_fail` aliasing check, `write_snap_ack` fill/full-rejection/impossible-occupancy/hostile `tail > head`/invalid-`Skipped`/wraparound across `u32::MAX`, `VcpuStateView::from_gpa_split`, `VcpuStateBacking::view` `compile_fail` lifetime check, `take_pending_events` atomic swap + truncation, concurrent `raise_events` vs `take_pending_events`, `evt_masked` + `halt_until_event` transitions, multi-threaded `read_time_snapshot` tearing check across two distinct parameter pairs, `read_time_and_tsc_with` retry re-sampling, `scale_tsc_to_ns` edge cases, `wall_clock_ns` saturation, and `ack_snapshot_commit` / `renotify_snapshot_commit` error retention.
- Gotchas / Handoff:
  - **Same-width atomics:** `OstdDmaRegion` and `VcpuStateView` require concurrent peers (Partition 0 / `cvm-hv`) to use matching atomic widths per field (no mixed-width concurrent accesses overlapping a write).
  - **`halt_until_event` mask post-condition:** Clears `evt_masked` across `hv_poll_or_halt` and restores the entry value upon return (including on error). Keep `frame-api`, `frame-mock`, and the contract suite aligned on this transition when `FR05` wires `VerifiedFrame`.
  - **`FR05` wiring (`VerifiedFrame`):** `FR05` owns `OstdDmaRegion` + `VcpuStateView<'static>` inside `OstdFrame` (removing `Clone`/`PartialEq` if needed) and implements `VerifiedFrame`, deciding the error policy for infallible trait methods (`dma_notify`, `arm_timer`, `halt_until_event`) against `hv_dma_notify`, `hv_set_timer`, and `halt_until_event`.
  - **`SnapAck` retry caveat:** Never re-call `ack_snapshot_commit` after `Err(AckCommitError::Hypercall { status, ack_dma_off })` because `head` is already advanced; retry notification with `renotify_snapshot_commit(ack_dma_off)`.
  - **`hypercalls.rs` timer name:** The hypercall wrapper is `hv_set_timer` (matching `HvCall::SetTimer`).
  - Keep `nomem` off `lfence; rdtsc; lfence` (and keep both `LFENCE`s) so neither LLVM nor x86-64 TSO can reorder `RDTSC` relative to seqlock payload loads or `seq2`.
  - `OstdDmaRegion` intentionally omits `Copy`/`Clone` so `with_atomic_slice` cannot leak a handle past its backing slice lifetime.

## FR05

- Branch: `gemini/FR05-ostd-hv-userspace`
- Scope:
  - `crates/ostd-hv/src/userspace.rs`: Non-`Copy`/non-`Clone` `OstdUserSpace<'a>` implementing `frame_api::VmSpaceOps` over validated `[USER_AND_CACHE_UNTYPED]` bounds (`GpaSplit::user_untyped()`), `MMU_BATCH_STAGING` in `[STATIC_DMA_ARENA]` (up to `MMU_BATCH_STAGING_CAPACITY = 64` `MmuOp` entries staged via `AtomicU32` LE stores + `fence(Ordering::Release)` without materializing `&mut [u8]`/`&mut [MmuOp]`), and a lifetime-bound `VcpuStateView<'a>`:
    - `map_untyped`: validates `asid` (`1..=MAX_USER_ASIDS`), 4 KiB-aligned `vaddr < USER_VA_LIMIT`, `prot != ProtFlags::NONE`, and 4 KiB-aligned `gpa` within `user_untyped`; invokes `hv_mmu_map` and preserves `Ok(MmuProgress)` (including `Enomem`/`Einval`).
    - `map_batch` / `map_batch_all`: `VmSpaceOps::map_batch` matches `frame-api` / `frame-mock/src/contract.rs` verbatim (caps each call at `<= 64` entries, validates the prefix stopping before the first invalid op so `done = idx, status = Einval` leaves suffix untouched, stages into `MMU_BATCH_STAGING`, rejects `done > valid_prefix` as `InvalidState`). Inherent `OstdUserSpace::map_batch_all` chunks arbitrarily large slices into `<= 64`-op calls and resumes from `MmuProgress::done` until completion or error (guarding `done == 0` on `Ok` with `InvalidState`).
    - `unmap` / `unmap_all`: `VmSpaceOps::unmap` validates `asid`, page alignment, and `USER_VA_LIMIT` bounds and issues one bounded `hv_mmu_unmap` per `frame-api` / `contract.rs`. Inherent `OstdUserSpace::unmap_all` resumes from `MmuProgress::resume_vaddr` until `vaddr + len` or error (guarding non-advancing / out-of-range cursors with `InvalidState`).
    - `protect`: validates `asid`, `vaddr`, `prot != ProtFlags::NONE`, and `gpa` within `user_untyped`, stages a single `MmuOp::protect` into `MMU_BATCH_STAGING`, and invokes `hv_mmu_batch(..., 1)`.
    - `run_user`: validates `asid`, stages `UserRegs` in a local `UnsafeCell<UserRegs>` copy, clears `evt_masked` across `hv_run_user_asid` and unconditionally restores it via an RAII `EvtMaskGuard` (including error paths), and copies `UserRegs` back only on `Ok(UserExitInfo)`.
    - `copy_from_user` / `copy_to_user`: backed by a bounded `#![no_std]` zero-heap permission-aware `ShadowMap` (`USER_SHADOW_MAP_CAPACITY = 256` entries, 24 B each) inside `OstdUserSpace` updated **strictly for committed `MmuProgress` prefixes** on `map_untyped`, `map_batch`/`map_batch_all`, `protect`, and `unmap`/`unmap_all`. Validates `asid`, `[user_vaddr, user_vaddr + len) <= USER_VA_LIMIT`, required permission (`ProtFlags::READ` / `ProtFlags::WRITE`), and `user_untyped` bounds **before** writing any byte, then copies page-by-page via `read_untyped`/`write_untyped` (cross-page faults leave `dst` and earlier pages untouched). On shadow capacity overflow (`> 256` active pages), new entries are dropped conservatively (existing entries remain updatable in place and `unmap` always removes matching entries) so untracked pages return `Err(FrameError::Fault)` without failing `map_*`.
    - `read_untyped` / `write_untyped` / `zero_untyped_page` / `copy_untyped_page`: strictly bounds- and alignment-checked against `user_untyped` using `AtomicU8::from_ptr` (self-copy is a no-op; no `&[u8]`/`&mut [u8]` aliases).
    - Host-testable `*_with` seam exercises `> 64`-op batching, partial `MmuProgress` resume, mid-batch `Einval`/`Enomem`, `unmap` partial resume, bogus-progress rejection, `MMU_BATCH_STAGING` LE encoding readback, `user_untyped` rejections, mapped `copy_from_user`/`copy_to_user` round-trips, RO protect, unmap fault, cross-page atomic fault, exec-only read fault, ASID isolation, committed-prefix shadow updates, shadow overflow, and `evt_masked` unmask/restore + `UserRegs` copy-on-success across `run_user` (including error paths).
  - `crates/ostd-hv/src/boot.rs`: `OstdFrame` (non-`Copy`/non-`Clone`) joins `BootInfo`, `GpaSplit`, `OstdUserSpace<'static>`, `OstdDmaRegion`, and `VcpuStateView<'static>`, and implements `frame_api::VerifiedFrame`. Documented infallible method error policy: `dma_notify` / `arm_timer` / `halt_until_event` ignore hypercall errors after any mask restoration (callers needing `HvStatus` use the raw wrappers); `ack_snapshot_commit` delegates to `events_time::ack_snapshot_commit` and maps errors to `FrameError` while leaving `head` advanced on post-publish hypercall error (callers needing `ack_dma_off` for `renotify_snapshot_commit` call `events_time::ack_snapshot_commit` directly). Added pure-safe `validate_boot_info(&BootInfo)` and `unsafe OstdFrame::from_parts`; marked `init_from_boot_info` and `boot_from_ref` `unsafe` because they bind `'static` raw pointers to identity-mapped GPAs in `boot_info` (preventing safe callers from forging arbitrary GPA pointers). Added a host-backed live `VerifiedFrame` test.
  - `crates/ostd-hv/src/hypercalls.rs`: Marked `hv_mmu_map`, `hv_mmu_unmap`, and `hv_mmu_batch` as `pub unsafe fn` with `# Safety` contracts so safe `#![forbid(unsafe_code)]` crates cannot bypass `OstdUserSpace` / `VerifiedFrame`; kept `pub unsafe fn raw_hypercall` unchanged for `HV30`.
  - `crates/ostd-hv/src/lib.rs`: Exported `userspace`, `OstdUserSpace`, `USER_SHADOW_MAP_CAPACITY`, and `validate_boot_info`.
  - `.github/workflows/ci.yml`: Added `cargo test -p ostd-hv --features test-util` so `VcpuStateBacking::view`'s `compile_fail` doctest runs in CI.
- Gotchas / Handoff:
  - **Shadow translation capacity:** `OstdUserSpace` tracks up to `USER_SHADOW_MAP_CAPACITY` (`256`) concurrent 4 KiB mappings inline (6 KiB, zero heap, no `alloc` dependency). That covers `frame_mock::contract`'s map/copy/protect/unmap, `map_batch` (80 pages), and partial `unmap` (100 pages) checks; workloads needing `> 256` simultaneously copyable pages should grow the table or route copies via `linux-abi`'s VMA mapping table over `read_untyped`/`write_untyped`.
  - **`run_user` `Einval` mapping:** `run_user_with` maps `Err(HvStatus::Einval)` through `FrameError::from`, producing `FrameError::InvalidRange` (matching `linux-abi`'s PR #35 handling).
  - **Bounded `VmSpaceOps` vs. `*_all` helpers:** `VmSpaceOps::map_batch` and `VmSpaceOps::unmap` perform at most one `<= 64`-unit call (matching `contract.rs`); use `OstdUserSpace::map_batch_all` / `unmap_all` for automatic chunk-and-resume loops.
  - **`init_from_boot_info` / `boot_from_ref` are now `unsafe`:** use `validate_boot_info` for pure safe `BootInfo` validation on the host.

## VG01

- Branch: `gemini/VG01-split-ring-core`
- Scope:
  - `crates/hv-abi/src/arena.rs`: Added shared intra-slot 12 KiB Virtio 1.2 split-ring ABI constants (`VRING_QUEUE_SIZE = 256`, `VRING_RING_MASK = 0xFF`, `VRING_DESC_OFFSET = 0x0000`, `VRING_AVAIL_OFFSET = 0x1000`, `VRING_USED_OFFSET = 0x2000`, event offsets, sizes, and alignment) with compile-time assertions against `VIRTIO_BLK_RING`, `VIRTIO_NET_RX_RING`, `VIRTIO_NET_TX_RING`, and `VIRTIO_QUEUE_META` so `virtio-guest` and `IO02` share one layout ABI.
  - `crates/virtio-guest/Cargo.toml`: Added `frame-api` and `hv-abi` dependencies, plus `frame-mock` under `[dev-dependencies]`. Crate remains `#![no_std]` and `#![forbid(unsafe_code)]`.
  - `crates/virtio-guest/src/split_ring.rs` (explicitly re-exported from `crates/virtio-guest/src/lib.rs`, no glob):
    - Re-exports `hv_abi::VRING_*` offsets and defines ergonomic aliases (`QUEUE_SIZE = 256`, `RING_MASK = 0xFF`, etc.).
    - Virtio 1.2 feature bits (`VIRTIO_F_VERSION_1`, `VIRTIO_RING_F_EVENT_IDX`, `VIRTIO_BLK_F_FLUSH`, `VIRTIO_NET_F_CSUM`, `VIRTIO_NET_F_GUEST_CSUM`, `VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_GUEST_TSO4`) and strict `const fn` negotiators `negotiate_blk_features` / `negotiate_net_features` returning `REQUIRED_BLK_FEATURES` / `REQUIRED_NET_FEATURES` with extra bits ignored and zero fallback if any required bit is missing.
    - Non-`Clone` `SplitRing` with intrusive `[u16; 256]` free list, private shadow `chain_next: [u16; 256]`, `in_use: [bool; 256]`, `in_flight: [bool; 256]`, `published: [bool; 256]`, `num_in_flight: u16`, `free_head`, and `free_count`:
      - `init_in_dma` / `init_from_region` and quiesced `reset(&mut self, dma)` validate `base_offset + 0x3000 <= dma.len()` before zeroing the 12 KiB DMA slot, then reset cursors, bitmaps, shadow links, and the free list together.
      - `alloc_desc`, `free_desc`, atomic `alloc_chain` (links private `chain_next`), and bounded two-pass `free_chain(&mut self, head)` walking only private `chain_next` (immune to DMA splicing/mutation).
      - `write_desc(&mut self, dma, idx, desc)` checks `idx < 256`, `in_use[idx]`, `!in_flight[idx]`, and `next < 256` when `VRING_DESC_F_NEXT` is set, updating shadow `chain_next` only after the DMA write succeeds.
      - `push_avail` walks the private `chain_next` chain (bounded `<= 256`, rejecting cycles / `!in_use` / `in_flight`), writes `avail.ring`, calls `fence_seq_cst()`, release-stores wrapping `avail.idx`, marks every chain member `in_flight`, marks `head` `published`, and increments `num_in_flight`.
      - `pop_used` rejects `used_idx.wrapping_sub(last_used_idx) > num_in_flight` (forward jumps and backwards movement), validates `id < 256 && published[id]`, clears `in_flight` along the chain, updates `published` / `num_in_flight` / `last_used_idx`, and returns `Result<Option<UsedElem>, VirtioError>` with `UsedElem.id: u16`.
      - Helper accessors `is_in_flight`, `read_avail_event`, `write_used_event`, `read_avail_idx`, `read_used_idx`, and `read_avail_ring_entry` for `VG02`.
    - `VirtioError` implementing `From<FrameError>`, `Display`, and `core::error::Error`.
    - Unit tests over `frame_mock::MockDmaRegion` covering layout non-overlap for all 3 queues, strict feature negotiation, full 256-slot exhaustion / LIFO reuse / shadow `free_chain` immunity to DMA mutation / cycle & double-free rejection, `write_desc` validation, `push_avail` / `pop_used` hostile cases (jump, backwards, `id >= 256`, unpublished, duplicate), whole-chain `in_flight` tracking across 3 descriptors, short-DMA `zero_queue_slot` sentinel preservation, `reset` cursor sync, `u16` `65535 -> 0` wraparound with allocated heads, `EVENT_IDX` accessor offsets, and `VirtioError` formatting.
- Gotchas:
  - Placing `avail` at `+0x1000` and `used` at `+0x2000` aligns every subring to a 4 KiB page inside the 12 KiB `hv-abi` slot, eliminating false sharing between guest-written `avail` and Partition-0-written `used`.
  - `pop_used` returns `Result<Option<UsedElem>, VirtioError>` so `UntypedSliceOps` bounds/alignment failures and hostile device ring states propagate explicitly rather than looking like an empty ring.

## VG02

- Branch: `gemini/VG02-event-idx`
- Scope:
  - `crates/virtio-guest/src/event_idx.rs` (re-exported from `crates/virtio-guest/src/lib.rs`, `#![no_std]`, `#![forbid(unsafe_code)]`, no glob re-exports):
    - `need_event(event_idx: u16, new_idx: u16, old_idx: u16) -> bool`: `const fn` implementing Virtio 1.2 §2.7.7 / §2.7.10 wrapping arithmetic (`new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)`).
    - `HaltCheck` (`SafeToHalt` | `WorkPending { observed_used_idx: u16 }`) with `should_halt()` / `is_work_pending()` helpers so callers cannot invert the halt decision polarity.
  - `crates/virtio-guest/src/split_ring.rs`:
    - Added `last_avail_notified: u16` and `unchecked_avail_pushes: u32` (capped at `FULL_IDX_WRAP = 65_536`) cursors (initialized in `new` / `init_in_dma` / `init_from_region`, cleared in `reset` only after `zero_queue_slot` succeeds; `last_avail_notified` exposed via `last_avail_notified()`).
    - `publish_avail_and_should_notify(&mut self, dma) -> Result<bool, VirtioError>`: short-circuits with `Ok(false)` and zero DMA ops only when `unchecked_avail_pushes == 0`; otherwise writes `avail.idx` with `Release` (`VRING_AVAIL_IDX_OFFSET`), issues `dma.fence_seq_cst()`, reads `used.avail_event` with `Acquire` (`VRING_USED_AVAIL_EVENT_OFFSET`), clears `unchecked_avail_pushes` and advances `last_avail_notified` only after both DMA ops succeed, and returns `saturated || need_event(avail_event, new_idx, old_idx)` so a full `65_536`-entry wrap back to `last_avail_notified` never drops a kick.
    - `push_avail_and_should_notify(&mut self, dma, head) -> Result<bool, VirtioError>`: chains `push_avail` with the `SeqCst` barrier + `used.avail_event` check (including full-wrap saturation) without a redundant `avail.idx` store.
    - `arm_used_event(&self, dma) -> Result<(), VirtioError>`: writes `avail.used_event = self.last_used_idx` with `Release` (`VRING_AVAIL_USED_EVENT_OFFSET`).
    - `recheck_used_event_before_halt(&self, dma) -> Result<HaltCheck, VirtioError>`: §7.1 agent-side mirror (`arm_used_event` → `dma.fence_seq_cst()` → `Acquire`-load `used.idx` at `VRING_USED_IDX_OFFSET`), rejecting hostile jumps beyond `num_in_flight` or backwards movement with `VirtioError::InvalidUsedIndex`.
  - Unit tests in `event_idx::tests` using a `SpyDma` wrapper over `frame_mock::MockDmaRegion` that asserts exact DMA operation ordering and injects simulated device writes strictly inside `fence_seq_cst()`: `need_event` truth table & wrap-around, `publish_avail_and_should_notify` / `push_avail_and_should_notify` suppression & firing & barrier order, single-descriptor publish vs device sleep race across `0xFFFF -> 0x0000`, DMA error preservation of `last_avail_notified` and saturated wrap counter, full `65_536`-descriptor wrap-around regression test for both `publish_avail_and_should_notify` and `push_avail_and_should_notify`, `recheck_used_event_before_halt` quiet ring / mid-barrier completion race / wrap-around / invalid `used.idx`, and `reset` clearing `last_avail_notified` and `unchecked_avail_pushes`.
- Gotchas:
  - Always call `publish_avail_and_should_notify` (or `push_avail_and_should_notify`) instead of calling `read_avail_event` directly after `push_avail` so the `SeqCst` store-load barrier stays strictly between writing `avail.idx` and reading `used.avail_event`.
  - If `push_avail_and_should_notify` fails while loading `used.avail_event` after `push_avail` already committed `avail.idx`, `last_avail_notified` and `unchecked_avail_pushes` remain intact; retry with `publish_avail_and_should_notify` to avoid dropping a kick.

## VG03

- Branch: `gemini/VG03-blk-driver`
- Scope:
  - `crates/virtio-guest/Cargo.toml`: Added `snapfs-core` path dependency (crate stays `#![no_std]` and `#![forbid(unsafe_code)]`; `Cargo.lock` updated accordingly).
  - `crates/virtio-guest/src/blk.rs` (explicitly re-exported from `crates/virtio-guest/src/lib.rs`, no glob):
    - Standard Virtio 1.2 §5.2 constants (`VIRTIO_BLK_T_IN`, `VIRTIO_BLK_T_OUT`, `VIRTIO_BLK_T_FLUSH`, `VIRTIO_BLK_S_OK`, `VIRTIO_BLK_S_IOERR`, `VIRTIO_BLK_S_UNSUPP`, `VIRTIO_BLK_F_FLUSH`, `VIRTIO_BLK_SECTOR_SIZE = 512`, `VIRTIO_BLK_SECTORS_PER_BLOCK = 8`, `VIRTIO_BLK_REQ_HDR_SIZE = 16`, `VIRTIO_BLK_STATUS_SIZE = 1`, `VIRTIO_BLK_NOTIFY_MASK = EV_VIRTIO_BLK`) and 16-byte LE `VirtioBlkReqHdr` codec.
    - `VirtioBlkError` (`Virtio(VirtioError)` | `InvalidCapacity` | `InvalidDataRegion` | `InvalidSlotDataLen`) and `BlkTransport` trait seam (`notify(&mut self, dev_queue_mask: u32)`, `wait(&mut self)`).
    - `VirtioBlk<D, T>` (non-`Clone`) enforcing mandatory `negotiate_blk_features` (refusing any device without `VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX | VIRTIO_BLK_F_FLUSH`), nonzero 4 KiB-aligned `capacity_sectors`, block-aligned `slot_data_len`, and non-overlapping DMA data region (`VIRTIO_BLK_META_AREA_SIZE = 4096` header+status area followed by up to `VIRTIO_BLK_MAX_SLOTS = 64` data slots; default `64 KiB` slot payload yields `61` concurrent slots inside `VIRTIO_BLK_DATA`).
    - Implements `snapfs_core::BlockIo` (`num_blocks`, `read_blocks`, `write_blocks`, `flush`, `read_batch`, `write_batch`) using 3-descriptor chains `[header (R), data (R/W), status (W)]` for reads/writes and 2-descriptor chains `[header (R), status (W)]` for `FLUSH`, pipelining multi-request batches and multi-chunk transfers with one `publish_avail_and_should_notify` doorbell check per window and lost-wakeup-free waiting via `recheck_used_event_before_halt`.
    - Pre-poisons each slot's status byte with `0xFF` before submission, validates `used.len` strictly via `map_blk_status` (requiring `1 <= used.len <= expected_writable`, and exact `expected_writable` on `VIRTIO_BLK_S_OK`), maps `IOERR` / unknown status / truncated or oversized `used.len` to `BlockIoError::IoError` and `UNSUPP` to `BlockIoError::NotSupported`, drains remaining in-flight batch requests on normal device error statuses, and never frees or reuses an in-flight slot until `pop_used` retires it.
  - Host unit tests in `blk::tests` over `MockDmaRegion` (plus `RaceSpyDma`) covering missing `VIRTIO_BLK_F_FLUSH` / `EVENT_IDX` / `VERSION_1` refusal, capacity/slot/region validation, `VirtioBlkReqHdr` LE round-trip, `read_blocks`/`write_blocks`/`flush` durability barrier and `dyn BlockIo` object safety, batched multi-request read/write/flush with slot throttling and out-of-order completions, large multi-slot transfer doorbell coalescing and stale-`avail_event` suppression, `IOERR` (1-byte and full `used.len`), `UNSUPP`, unknown status, truncated/oversized `used.len`, skipped status write sentinel detection, batch error drain without slot leaks, hostile `used.idx` jump preserving unretired slot, zero-length/unaligned/out-of-range/overflow rejection with zero ring traffic, and `EVENT_IDX` + `recheck_used_event_before_halt` mid-barrier completion race.
- Gotchas:
  - Per §7.1, `VirtioBlk` does not implement sticky `VolumeFailed` state internally; `SnapFS` owns volume failure policy after a write/flush returns `BlockIoError::IoError`.
  - If `pop_used` fails with a fatal ring protocol error (e.g., hostile `used.idx` jump), unretired slots remain marked in flight and subsequent operations refuse to reuse them until the ring/driver is re-initialized.

## VG04

- Branch: `gemini/VG04-net-driver`
- Scope:
  - `crates/virtio-guest/src/net.rs` (explicitly re-exported from `crates/virtio-guest/src/lib.rs`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, no `Cargo.toml`/`Cargo.lock` or `split_ring.rs`/`event_idx.rs` changes):
    - Re-exports `negotiate_net_features`, `REQUIRED_COMMON_FEATURES`, `REQUIRED_NET_FEATURES`, `VIRTIO_F_VERSION_1`, `VIRTIO_RING_F_EVENT_IDX`, and the four offload bits pinned by design §5 (`VIRTIO_NET_F_CSUM`, `VIRTIO_NET_F_GUEST_CSUM`, `VIRTIO_NET_F_HOST_TSO4`, `VIRTIO_NET_F_GUEST_TSO4`); adds `REQUIRED_NET_OFFLOAD_FEATURES`.
    - Virtio 1.2 §5.1.6 constants: `VIRTIO_NET_HDR_LEN = 12`, `VIRTIO_NET_HDR_F_{NEEDS_CSUM,DATA_VALID,RSC_INFO}`, `VIRTIO_NET_HDR_GSO_{NONE,TCPV4,UDP,TCPV6,UDP_L4,ECN}`, `NET_TOKEN_BUF_SIZE = 65_536`, `NET_MAX_PAYLOAD_LEN = 65_524`, `NET_RX_SLOTS = 96`, `NET_TX_SLOTS = 96`, and `MIN_IPV4_TCP_HDR_LEN = 40`.
    - `VirtioNetHdr`: pure-safe LE `encode`/`encode_into`/`decode_array`/`decode` plus `validate_tx` and `validate_rx` enforcing pinned-profile flags (no `RSC_INFO`, no unknown bits, no `NEEDS_CSUM | DATA_VALID`, no `DATA_VALID` on Tx), `gso_type` strictly in `{NONE, TCPV4}` (rejecting `UDP`/`TCPV6`/`UDP_L4`/`ECN`), `num_buffers` (`0` on Tx, `<= 1` on Rx without `MRG_RXBUF`), `hdr_len` (`40..=payload_len` for `GSO_TCPV4`, `<= payload_len` for `GSO_NONE`), `gso_size`, and overflow-safe `csum_start`/`csum_offset` bounds.
    - Non-`Clone` `NetTokenPool` (`SlotState::{Free, Allocated, InFlight}`, `slot_gen: [u64; 256]`, `desc_to_slot` map, `alloc`/`mark_in_flight`/`complete_desc`/`slot_generation`/`release`/`reset`) guaranteeing zero reuse of in-flight 64 KiB DMA slots until `pop_used` completes them and invalidating tokens across reallocations and `reset()`.
    - Linear `RxToken` (neither `Clone` nor `Copy`, private fields with read-only `slot()`/`generation()`/`dma_offset()`/`header()`/`payload_len()` accessors, `compile_fail` reuse-after-release doctest); `TxSubmission` is informational metadata only.
    - Non-`Clone` `VirtioNetDevice` (`init_default` over `VIRTIO_NET_{RX,TX}_{RING,DATA}`, generic `init` checking strict feature negotiation + pairwise non-overlap + DMA bounds, `reset` checking DMA bounds upfront):
      - `fill_rx` pre-posts all free 64 KiB writable descriptors and checks `EVENT_IDX` once.
      - `poll_rx_token` / `read_rx_payload` / `release_rx_token` / `repost_rx_token` and copy-out `poll_rx`: validate `used.len` (`12..=65_536`) and `VirtioNetHdr::validate_rx`, immediately freeing descriptor + slot on malformed `used.len`, bad header, or undersized caller buffer (zero leak). `verify_rx_token` checks `SlotState::Allocated`, per-slot generation, and `dma_offset` before read/release/repost; `post_rx_slot_no_notify` also verifies `SlotState::Allocated` before allocating or publishing a descriptor.
      - `submit_tx` validates header + `<= 64 KiB` total frame length, writes header + payload into a free Tx slot, publishes a single device-readable descriptor, marks the slot `InFlight` immediately after `push_avail` commits `avail.idx`, and executes `publish_avail_and_should_notify` (with `flush_rx_notify`/`flush_tx_notify` retry helpers).
      - `reclaim_tx_one` / `reclaim_tx` free completed Tx descriptors and release their slots.
      - `recheck_rx_before_halt` / `recheck_tx_before_halt` delegate to `VG02`'s `recheck_used_event_before_halt` (`arm_used_event` → `SeqCst` → `Acquire` load `used.idx`).
    - `NetError` (including `StaleToken`) implementing `From<VirtioError>`, `From<FrameError>`, `Display`, and `core::error::Error`.
  - Unit tests in `net::tests` (8 tests + 1 `compile_fail` doctest) over `frame_mock::MockDmaRegion` and a `SpyDma` fence-injection wrapper covering feature negotiation of all four offload bits + region overlap rejection, `VirtioNetHdr` round-trip and validation rejections, 64 KiB Rx pre-post/receive/repost, malformed short/oversized `used.len` + invalid header + undersized destination zero-leak handling, 64 KiB Tx submit + `EVENT_IDX` barrier order + notification suppression + oversized rejection + in-flight slot protection + `flush_tx_notify` retry on `avail_event` load error, `recheck_rx_before_halt` mid-barrier completion race, `reset` / error formatting, and `RxToken` state/generation guards across `Free`, `InFlight`, reallocation, and `reset()`.
- Gotchas:
  - `Option::and_then` is not stable in `const fn` on `rustc 1.100.1`; `validate_gso_and_csum` uses nested `match` on `checked_add`.
  - `submit_tx` transitions the slot to `InFlight` immediately after `push_avail` and before `publish_avail_and_should_notify` so an `avail_event` load error leaves ownership accurate; callers retry the notify check with `flush_tx_notify`.

## HV01

- Branch: `gemini/HV01-boot-qemu-harness`
- Scope:
  - `crates/cvm-hv/src/lib.rs`: `#![no_std]` constants (`COM1_PORT = 0x3F8`, `DEBUG_EXIT_PORT = 0xF4`, `EXIT_SUCCESS = 0x10`, `EXIT_FAILURE = 0x11`, `BOOT_BANNER`), host-testable `qemu_exit_code_for_status()`, bare-metal `outb`/`inb`/`outl`, `exit_qemu()`, and `halt_loop()`.
  - `crates/cvm-hv/src/serial.rs`: Polled 16550 UART driver on COM1 (`0x3F8`, 115,200 8N1) implementing `core::fmt::Write`, lock-free `init_com1()`/`write_str()`/`write_fmt()` safe from early boot and panic handlers, plus host-testable `lsr_tx_empty()` helper.
  - `crates/cvm-hv/src/bin/cvm-hv.rs`: Bare-metal PVH bootable ELF binary with `XEN_ELFNOTE_PHYS32_ENTRY` (`18`) in `.note.Xen`, 32-bit protected-mode to 64-bit long-mode trampoline (zeroes `.bss`, identity-maps first 1 GiB with 512 × 2 MiB huge pages, enables PAE / `IA32_EFER.LME` / `CR0.PG`, loads 64-bit GDT, far-returns to `long_mode_start`), `kmain64` (prints `cvm-hv: PVH boot ok (64-bit long mode)\n`, exits with `EXIT_SUCCESS` → status `33`), and `#[panic_handler]` (prints panic info to COM1, exits with `EXIT_FAILURE` → status `35`). Host stub `fn main() {}` keeps workspace host builds/clippy clean.
  - `crates/cvm-hv/linker.ld`: Loads at `0x200000` (2 MiB), puts `.note.Xen` in a `PT_NOTE` segment (as well as read-only `PT_LOAD`), aligns `.text`, `.rodata`, `.data`, `.bss`, boot page tables, and 64 KiB boot stack.
  - `scripts/run-qemu-hv.sh`: Builds `cvm-hv` with `-C relocation-model=static -C link-arg=-Tcrates/cvm-hv/linker.ld -C link-arg=-no-pie`, validates the ELF64 `PT_NOTE` Xen PVH note via Python, boots under `qemu-system-x86_64 -machine q35 -cpu max -accel tcg -m 128M -nographic -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04`, and asserts exit code `33` and serial banner.
  - `.github/workflows/qemu.yml`: Separate CI workflow installing `qemu-system-x86` and running `./scripts/run-qemu-hv.sh`.
- Gotchas:
  - Keep `build.rs` absent for now; linker args are passed via `cargo rustc` in `scripts/run-qemu-hv.sh` so host builds and tests are unaffected.
  - In `.note.Xen`, `n_namesz = 4` (`"Xen\0"`), `n_descsz = 4` (32-bit `_start` address), `n_type = 18`. Placing `.note.Xen` inside a `PT_NOTE` segment in `PHDRS` is required for QEMU's PVH loader.
  - `cvm-hv` uses `#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std, no_main)]` and `test = false` / `bench = false` on the `[[bin]]` target so `cargo test --workspace` and `cargo clippy --workspace --all-targets` stay green on the host.

## HV02

- Branch: `gemini/HV02-static-partition-map`
- Scope:
  - `crates/cvm-hv/Cargo.toml`: Added `hv-abi = { path = "../hv-abi" }` dependency to reuse `LARGE_PAGE_SIZE`, `PAGE_SIZE`, `STATIC_DMA_ARENA_SIZE`, and `USER_VA_LIMIT`.
  - `crates/cvm-hv/src/partition_map.rs` (exported from `crates/cvm-hv/src/lib.rs`): Pure safe `#![no_std]` zero-heap module defining:
    - Reference constants: `MAX_AGENTS = 64`, `MAX_P0_WORKERS = 8`, `MAX_CORES = 64`, `MAX_PARTITIONS = 65`, `AGENT_PT_QUOTA_FRAMES = 2048`, `P0_PT_QUOTA_FRAMES = 2048`, `HV_CODE_DATA_SIZE = 8 MiB`, `SWIOTLB_DEFAULT_SIZE = 64 MiB`, `P0_DEFAULT_RAM_SIZE = 512 MiB`, `AGENT_FIXED_KERNEL_MEM = 16 MiB`, `AGENT_DMA_ARENA_SIZE = STATIC_DMA_ARENA_SIZE`.
    - `HpaRange` (`end`, `is_empty`, `is_aligned_to`, `overlaps`, `contains_range`), `PartitionKind`, `PartitionSlice`, `PtFramePool` (`total_frames`), `PartitionMapError`, and `StaticPartitionMap`.
    - `const fn StaticPartitionMap::reference_64_agent_layout(base_hpa)`: 16 cores (0–1 dedicated P0 workers, 2–15 round-robin across 64 agents), 8 MiB `hv_reserved`, 64 MiB `L0_SWIOTLB`, 520 MiB `pt_pool` (64 × 2048 + 2048 frames), 512 MiB Partition 0, and 64 × 1006 MiB agent slices (16 MiB kernel typed + 16 MiB DMA arena + 974 MiB user/cache untyped; 65,488 MiB total, fitting within 64 GiB with 48 MiB spare).
    - `StaticPartitionMap::validate()` enforcing 2 MiB alignment / non-empty / non-overflowing ranges, full pairwise spatial HPA disjointness across `{hv_reserved, swiotlb, pt_pool, partitions[..]}`, Partition 0 at slot 0 with zero sub-slice fields, strictly increasing agent IDs in `1..=64` with no trailing populated slots, `hpa.len <= USER_VA_LIMIT`, agent sub-slice sizing and disjointness (`dma_offset` 2 MiB-aligned, non-overlapping `[0, kernel_typed_len)`, >= 2 MiB remaining for `user_untyped`), valid/unique P0 worker cores, agents barred from P0 dedicated cores, valid `p0_worker_id` routing, nonzero quotas, and `sum(pt_quota_frames) <= pt_pool.total_frames()`.
    - Lookup helpers: `p0_slice`, `partition`, `agent_dma_hpa`, `worker_for_agent`, `worker_core`, `gpa_to_hpa`.
  - Unit tests cover the §7.3 layout (including `hv_abi::BootInfo` cross-validation) and every rejection rule.
- Gotchas:
  - Rounding `(64 GiB - 1104 MiB) / 64` down to a 2 MiB multiple gives `1006 MiB`/agent (`974 MiB` usable payload after fixed 32 MiB kernel+DMA), matching §7.3 to the exact MiB.
  - `validate()` uses a fixed stack array (`3 + MAX_PARTITIONS = 68` entries) for pairwise overlap checks so it stays `#![no_std]` with zero heap allocation.

## HV03

- Branch: `gemini/HV03-page-table-core`
- Scope:
  - `crates/cvm-hv/Cargo.toml`: adds `hv-abi = { path = "../hv-abi" }`.
  - `crates/cvm-hv/src/page_table.rs` (re-exported via `pub mod page_table; pub use page_table::*;` in `crates/cvm-hv/src/lib.rs`, `#![no_std]`, `#![forbid(unsafe_code)]`):
    - `PageTableMemory` trait (`alloc_zeroed_frame`, `free_frame`, `read_entry`, `write_entry`, `live_count`, `set_live_count`) and `FrameId = u64` alias so host tests run with zero `unsafe`, bare-metal `HV04`–`HV13` plug in direct-mapped physical frames, and reclamation runs in O(1) without 512-entry scans (keeping PTEs purely architectural).
    - x86-64 PTE bit constants (`PTE_PRESENT`, `PTE_WRITABLE`, `PTE_USER`, `PTE_WRITE_THROUGH`, `PTE_CACHE_DISABLE`, `PTE_ACCESSED`, `PTE_DIRTY`, `PTE_HUGE`, `PTE_GLOBAL`, `PTE_NX`, `PTE_ADDR_MASK`), VA index helpers (`pml4_index`, `pdpt_index`, `pd_index`, `pt_index`), `PageTableEntry` wrapper, and encoders (`encode_user_leaf_4k`, `encode_static_leaf_2m`, `encode_intermediate`).
    - `PtQuota` (`used_frames`, `limit_frames`, `remaining_frames`, `charge`, saturating `credit`) and `QuotaTrackedMem` adapter wrapping any `PageTableMemory` with rollback on backend `Enomem`.
    - `PageTableRoot` operations: `map_4k` (bottom-up commit, rollback on error/`Enomem`, rejects `HUGE` and supervisor entries, updates `live_count` strictly on absent-to-present transitions), `protect_4k` (updates only `WRITABLE`/`NX`, preserves GPA and accessed/dirty bits, returns `Ok(false)` on no-op), `unmap_4k` (O(1) reclamation of empty `PT`/`PD`/`PDPT` bottom-up via `live_count`, unlinking parent before freeing frame), `unmap_range_bounded` (capped at `MMU_WORK_BUDGET = 64`, 1 unit per absent `PML4E`/`PDPTE`/`PDE` skipped or leaf slot examined with O(1) reclamation, pre-scan `Einval` returns `done = 0, resume_vaddr = 0`), `map_static_2m` (kernel & user 2 MiB leaves, rejects overwriting a non-huge `PT` pointer or any `PTE_USER != user` mismatch at `PML4E`/`PDPTE`/2 MiB leaf), `translate` (4 KiB and 2 MiB leaves), and O(1) `is_table_empty`.
    - Protection note: `ProtFlags::NONE` is rejected with `HvStatus::Einval` on `map_4k`, `protect_4k`, and `map_static_2m` (since present x86-64 leaves are implicitly readable; `linux-abi`'s `VmMapping` layer implements `mprotect(PROT_NONE)` via `MmuUnmap` while retaining the backing GPA in guest VMA metadata so a later `mprotect(PROT_READ | ...)` remaps it).
  - Host unit tests (`MockPtMem`) covering index/encoding helpers, full round-trip + reclamation, validation & huge/supervisor collisions, quota exhaustion rollback, dense 100-page bounded unmap with budget clamping, sparse multi-GiB/TiB skipping, pre-scan `Einval` edge cases, kernel/user 2 MiB static mappings, `QuotaTrackedMem`, O(1) `read_entry` counting (1 read per level on `unmap_range_bounded(..., 4096, 1)` and `unmap_4k`) + non-double-counting on leaf replacement, and `map_static_2m` privilege-level mismatches.
- Gotchas:
  - `map_4k` and `map_static_2m` validate all levels and allocate needed frames before mutating any parent entry, then link bottom-up so failure never leaves dangling or partially initialized tables.
  - `unmap_range_bounded` reclaims emptied tables in O(1) via `live_count` on loop exit including when stopping early on mid-scan `Einval`, and uses `next_boundary(vaddr, span).min(end_vaddr)` to avoid overflow near `USER_VA_LIMIT`.

## HV04

- Branch: `gemini/HV04-entry-area-core-roots`
- Scope:
  - `crates/cvm-hv/src/entry_area.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`):
    - Fixed `ENTRY_AREA_VA = 0xFFFF_FFFF_C000_0000` (top 2 GiB, sign-extended 32-bit absolute addressing, 2 MiB-aligned, `PML4[511]` / `PDPT[511]` / `PD[0]`), total span `0x23000` (140 KiB, fits in a single `PT` frame).
    - Page layout: `+0x0000` trampoline (`R-X`), `+0x1000` GDT+TSS (`R--`, `NX`), `+0x2000` 256-entry IDT (`R--`, `NX`), `+0x3000` `TrampolineMeta` (`RW-`, `NX`), unmapped 4 KiB guard pages preceding every stack plus a trailing guard, and six 16 KiB `RW-`/`NX` stacks (`SYSCALL`, `IST_NMI = 1`, `IST_DB = 2`, `IST_DF = 3`, `IST_MC = 4`, `IST_VC_VE = 5`). All remaining `PT` slots (`35..512`) are unmapped.
    - Pure safe byte-exact descriptor encoders: `Gdt` (56 B, `SYSRET` selector offsets `USER_DATA = 0x1B` at `STAR[63:48] + 8` and `USER_CODE64 = 0x23` at `STAR[63:48] + 16`, `A = 1` pre-set on code/data descriptors, 16-byte TSS descriptor at `0x28..0x38`), `Tss64` (104 B, no `#[repr(packed)]`, `rsp0` + 5 IST tops 16-byte aligned, `iomap_base = 104`), `IdtEntry` (16 B) & `Idt` (`[IdtEntry; 256]` = 4096 B, mapping `#DB -> IST_DB`, `#NMI -> IST_NMI`, `#DF -> IST_DF`, `#MC -> IST_MC`, `#VE/#VC -> IST_VC_VE`), `TrampolineMeta` (`#[repr(C, align(64))]`, 64 B), and `DescriptorTablePointer` (10 B).
    - `EntryAreaFrames` validation (4 KiB-aligned, 52-bit-bounded, pairwise disjoint), `encode_supervisor_leaf_4k` (rejects `W+X`), `build_entry_area_pdpt` (rollback on error/`Enomem` and table-frame aliasing checks), `link_entry_area` (for `HV08` to share core `c`'s `PDPT` at `PML4[511]` across every root pinned to core `c`), `build_entry_area_tables`, and `verify_entry_area_invariants` (checks `U/S = 0`, zero `W+X`, exact `R-X`/`R--`/`RW-` permissions, and all guards/padding absent).
  - `crates/cvm-hv/src/gdt_idt.rs` (bare-metal `x86_64-unknown-none` only): minimal `unsafe` helpers for `enable_nxe` (`IA32_EFER.NXE`), `read_cr3`/`write_cr3`, `lgdt`, `lidt`, `ltr`, `reload_segments`, and `load_core_tables`.
  - `crates/cvm-hv/src/bin/cvm-hv.rs`: builds core 0's `EntryArea`, links the boot 1 GiB identity `PDPT` (`U/S = 0`) into `hv_cr3[0]`, verifies `verify_entry_area_invariants` on `hv_cr3[0]`, enables `IA32_EFER.NXE`, loads `hv_cr3[0]`, executes `load_core_tables` (switching `GDTR` and `IDTR` onto `ENTRY_AREA_VA`), reads back `TrampolineMeta` via `ENTRY_AREA_META_VA`, prints both `BOOT_BANNER` and `cvm-hv: entry area core 0 ok`, and exits QEMU with code `33`.
  - `scripts/run-qemu-hv.sh`: verifies both `BOOT_BANNER` and `cvm-hv: entry area core 0 ok` on QEMU exit code `33`.
- Gotchas:
  - A full 256-entry 64-bit IDT is exactly `256 * 16 = 4096` bytes, so GDT+TSS (`+0x1000`) and IDT (`+0x2000`) occupy two separate supervisor-only `R--` pages rather than one.
  - `IA32_EFER.NXE` (bit 11) must be enabled before loading any `CR3` containing `PTE_NX` entries to avoid `#PF(RSVD)`.
  - `ltr` writes the TSS descriptor Busy bit (`0x9 -> 0xB`), so `load_core_tables` executes `ltr` against the writable direct-map GDT alias and then switches `GDTR` to the read-only `ENTRY_AREA_GDT_VA` mapping (with `A = 1` pre-set on code/data descriptors).

## HV05

- Branch: `gemini/HV05-smp-bringup`
- Scope:
  - `crates/cvm-hv/src/lapic.rs` (re-exported from `crates/cvm-hv/src/lib.rs`):
    - Pure `#![no_std]` zero-heap xAPIC MMIO / x2APIC MSR constants and validators: `LAPIC_DEFAULT_BASE = 0xFEE0_0000`, `IA32_APIC_BASE_*`, `IA32_X2APIC_MSR_BASE = 0x800`, register offsets (`ID`, `VERSION`, `TPR`, `EOI`, `SVR`, `ESR`, `ICR_LOW`, `ICR_HIGH`, `LVT_TIMER`, `INITIAL_COUNT`, `CURRENT_COUNT`, `DCR`), `x2apic_msr_for_offset`, `SVR = 0x1FF` / `encode_svr`, `TimerMode` (`OneShot`, `Periodic`) / `encode_lvt_timer`, `DCR_DIV_BY_16 = 0x3` / `is_valid_dcr`, `XAPIC_BROADCAST_ID = 0xFF` rejected in `encode_icr_high` / `encode_init_icr` / `encode_sipi_icr` / `encode_sipi_icr_for_addr`, `startup_page_from_phys` (`< 1 MiB`, 4 KiB-aligned), `encode_x2apic_icr`, and overflow-safe `u128` `ns_to_lapic_ticks`.
    - `IcrAccess` register seam + host-testable `wait_icr_idle_with` / `send_init_sipi_sipi_with` (checking ICR idle before initial INIT and propagating `LapicError::IcrDeliveryTimeout`), plus bare-metal `Lapic` MMIO handle and `read_apic_base_msr`.
  - `crates/cvm-hv/src/smp.rs` (re-exported from `crates/cvm-hv/src/lib.rs`):
    - SDM-compliant `nosmt` CPUID enforcement (`verify_nosmt_topology_with`, `verify_nosmt_with`, `check_intel_topology_level`, `check_amd_threads_per_core`, `NosmtTopology`): uses Intel `EAX[4:0]` SMT shift on leaf `0x1F` (preferred) / `0xB` (not diagnostic `EBX[15:0]`), requires `CPUID(0x8000_0001).ECX[22]` (`TOPOEXT`) for AMD leaf `0x8000_001E`, fails closed on `max_basic < 1` or malformed/ambiguous nonzero leaf data (`SmpError::AmbiguousTopology`), and exposes `validate_apic_id_nosmt`, `verify_distinct_core_id`, and `check_unique_core_ids`.
    - `#[repr(C, align(64))]` share-nothing `PerCoreState` (64 B, zero cross-core locks) with atomic CAS `CoreState` (`Offline -> Starting -> Online | Failed`) in `state: AtomicU8` and `reported_apic_id: AtomicU32`, in `[PerCoreState; MAX_CORES]` (reusing `partition_map::MAX_CORES = 64` alongside `REF_CORES = 16`). Non-atomic fields are written strictly before `Offline -> Starting` CAS + `Release` fence + SIPI; thereafter both BSP and AP hold only `&PerCoreState`.
    - Host-testable `start_ap_with` (rejecting `core_id == 0`, `0xFF` broadcast, BSP self-SIPI, APIC ID mismatch, bad trampoline addr, and non-`Offline` CAS; marking `Failed` on ICR error; returning early on `CoreFailed`) plus bare-metal `cpuid_count`, `verify_nosmt_topology`, `verify_nosmt`, and `start_ap`.
  - `crates/cvm-hv/src/lib.rs`: Exports/re-exports `lapic` and `smp`, adds `SMP_BANNER = "cvm-hv: smp core 0 ok"` and `AP1_ONLINE_BANNER = "cvm-hv: smp ap 1 online"`.
  - `crates/cvm-hv/src/bin/cvm-hv.rs`:
    - Real 16→32→64 real-mode AP trampoline (`ap_trampoline_start..ap_trampoline_end`) copied to physical `0x8000` (SIPI vector `0x08`) reading `ApMailbox` at `0x9000` (`hv_cr3`, `stack_top`, `entry_rip`, `core_id`), enabling `IA32_EFER.LME | IA32_EFER.NXE` before `CR0.PG`.
    - Dedicated `CORE1_HV_PML4` (`hv_cr3[1]` with private `PDPT` copying `PDPT[0]` and `PDPT[3]` uncacheable LAPIC MMIO), `CORE1_PT_POOL`, `CORE1_ENTRY_BACKING` (`build_entry_area_tables` + `verify_entry_area_invariants`), and 64 KiB `CORE1_STACK`.
    - `ap_entry64(core_id)`: loads core 1's GDT/TSS/IDT (`load_core_tables`), re-checks `nosmt`, enables AP 1 LAPIC SVR (`0x1FF`), verifies distinct hardware APIC ID, publishes `reported_apic_id`, and CAS-transitions `Starting -> Online` (or `Failed`).
    - When `topo.logical_cpus >= 2`, BSP brings up AP 1, verifies `CoreState::Online` and distinct `reported_apic_id != bsp_apic_id`, prints `cvm-hv: smp ap 1 online (apic_id=1, bsp_apic_id=0)` and `cvm-hv: smp core 0 ok`, and exits `33`. When `logical_cpus == 1` (`scripts/run-qemu-hv.sh`), skips AP 1 and exits `33`.
- Gotchas:
  - `partition_map::MAX_CORES` from `HV02` is `64` (`REF_TOTAL_CORES = 16`), so `smp.rs` reuses `partition_map::MAX_CORES` directly.
  - `0xFEE0_0000` sits outside the 1 GiB boot identity map, so both `hv_cr3[0]` and `hv_cr3[1]` map that 4 KiB page explicitly with `PCD | PWT | NX | RW | P` (`U/S = 0`).
  - Under QEMU 8.2.2 TCG:
    - `./scripts/run-qemu-hv.sh` (`-cpu max`, 1 vCPU): `HTT == 0`, exits `33` (`BOOT_BANNER`, `ENTRY_AREA_BANNER`, `SMP_BANNER`).
    - `-cpu Skylake-Client -smp 2,cores=2,threads=1`: exits `33` with `cvm-hv: smp ap 1 online (apic_id=1, bsp_apic_id=0)` and `cvm-hv: smp core 0 ok`.
    - `-cpu Skylake-Client -smp 2,cores=1,threads=2`: exits `35` with `HV05 nosmt enforcement failed: SmtEnabled { threads_per_core: 2 }`.
    - `-cpu max -smp 2,cores=2,threads=1`: TCG identifies as `AuthenticAMD` without `topoext`, so `verify_nosmt_topology` fails closed with `AmbiguousTopology` (exit `35`).
  - `spin_delay(100_000)` in `Lapic::send_init_sipi_sipi` is uncalibrated (~0.3–1.3 ms on fast x86-64 cores) and should be replaced with a calibrated timer delay (10 ms INIT-to-SIPI / 200 µs SIPI-to-SIPI per Intel SDM Vol. 3A §8.4.4.1 / §9.4.4.1) once calibrated timers are wired.
  - Keep `scripts/run-qemu-hv.sh` untouched (owned by `HV06` / PR #30).

## HV06

- Branch: `gemini/HV06-syscall-trampoline`
- Scope:
  - `crates/cvm-hv/src/entry_area.rs`: updated `SYSRET_STAR_USER_BASE` from `0x10` to `0x13` (`0x10 | 3`) and updated its const assertions and unit test so 64-bit `SYSRETQ` loads `SS = 0x13 + 8 = 0x1B` and `CS = 0x13 + 16 = 0x23` with RPL `3` on both Intel and AMD SEV-SNP.
  - `crates/cvm-hv/src/syscall.rs` (exported as `pub mod syscall;` in `crates/cvm-hv/src/lib.rs`):
    - MSR constants (`IA32_EFER_MSR = 0xC000_0080`, `IA32_STAR_MSR = 0xC000_0081`, `IA32_LSTAR_MSR = 0xC000_0082`, `IA32_FMASK_MSR = 0xC000_0084`), `EFER_SCE` (`1 << 0`), `EFER_NXE` (`1 << 11`), `RFLAGS_*` bits, `SYSCALL_FMASK` (`TF | IF | DF | NT | AC = 0x0004_4700`), `RFLAGS_SYSRET_FORBIDDEN_MASK` (`TF | IOPL | NT | RF | AC = 0x0005_7100`), `RFLAGS_SANITIZE_FORCE_MASK` (`IF | ALWAYS_1 = 0x202`), and `DEFAULT_IA32_STAR` (`0x0013_0008_0000_0000`).
    - Pure helpers: `star_value(hv_code_sel, user_data_sel)` and `validate_star_for_hv04(star)` enforcing `HV04`'s exact GDT selectors including RPL `3` in `STAR[63:48]`, `enable_efer_sce`, `apply_fmask`, `validate_lstar`, `validate_sysret_frame(rip, rflags)`, `sanitize_sysret_rflags(rflags)`, `classify_sysret_return(rip, rflags)` (`SysretFast` | `IretqSanitized` | `FaultPartition`), and `validate_iretq_frame(frame)`.
    - `TrampolineMeta` and trampoline stack reload offsets derived via `core::mem::offset_of!` (`META_OFF_*`, `STACK_OFF_REGS_RCX`, `STACK_OFF_REGS_R11`, `STACK_OFF_GUEST_CR3`, `STACK_OFF_GUEST_RSP`) and passed as `const` operands into `global_asm!`.
    - ABI dispatch types matching `hv-abi` §3.2: `HypercallRegs` (72 B: `rax, rdi, rsi, rdx, r10, r8, r9, rcx, r11`), `HypercallResult` (32 B: `rax, rdx, rsi, rdi`), `HypercallHandler`, `BadRipFaultHandler`, `IretqFrame` (40 B), `default_syscall_handler` (`HvStatus::Enosys`), `default_bad_rip_fault_handler` (non-panicking), `register_hypercall_handler` / `clear_hypercall_handler`, `register_bad_rip_fault_handler` / `clear_bad_rip_fault_handler`, `handle_bad_rip_fault`, `dispatch_hypercall_with`, `dispatch_hypercall`, and C-ABI `cvm_hv_syscall_dispatch`.
    - Bare-metal `x86_64-unknown-none` module `arch`:
      - No-`SWAPGS` `SYSCALL`/`SYSRETQ` trampoline (fits inside the 4 KiB `R-X` page at `ENTRY_AREA_TRAMPOLINE_VA`, unused bytes padded with `0xCC` `INT3`): saves guest `RSP` into `TrampolineMeta.saved_guest_rsp`, switches to `SYSCALL_STACK_TOP_VA`, saves guest `RAX`/`CR3`, switches `CR3` to `hv_cr3[c]`, transfers state onto `hv_stack_top`, scrubs entry-stack and metadata scratch slots immediately, invokes `cvm_hv_syscall_dispatch`, and checks §3.3 safe-return rules before switching `CR3` or restoring guest `RSP`:
        - Valid user `RIP < USER_VA_LIMIT` + valid `RFLAGS` -> fast `SYSRETQ` (zeroing `R8`/`R9`/`R10`).
        - Valid user `RIP < USER_VA_LIMIT` + disallowed `RFLAGS` -> sanitizes `RFLAGS` (`(rflags & !0x57100) | 0x202`), stages a 5-qword `IRETQ` frame on `SYSCALL_STACK_TOP_VA` (mapped across the `CR3` switch), restores `HypercallResult` and `guest_cr3`, zeroes `R8`/`R9`/`R10`, and executes `IRETQ` without panicking `cvm-hv`.
        - Non-canonical or `>= USER_VA_LIMIT` `RIP` -> invokes non-panicking `bad_rip_fault_entry(rip, rflags)` (calls `handle_bad_rip_fault` and halts cleanly; `HV10`/`HV11` will wire partition termination and rescheduling).
      - `rdmsr`, `wrmsr`, `trampoline_bytes`, `install_trampoline` (pads with `0xCC`, patches indirect dispatch and bad-`RIP` slots), `configure_syscall_msrs`, and `iretq_resume` (initial-entry / non-GPR-preserving validated CPL3 primitive enforcing `CS=0x23`/`SS=0x1B`/canonical `RIP < USER_VA_LIMIT`/`IF=1`/`IOPL=0`/`NT=0` and allowing hardware-pushed `RF`/`TF`/`AC`; returns `HvStatus::Einval` instead of panicking; for full-context resume, `HV10` stages the 5-qword frame and restores GPRs + `iretq` in one asm tail).
  - `crates/cvm-hv/src/gdt_idt.rs`: reuses `IA32_EFER_MSR` and `EFER_NXE` from `crate::syscall`.
  - `crates/cvm-hv/src/lib.rs`: exports `syscall` and defines `SYSCALL_BANNER` (`"cvm-hv: syscall trampoline ok"`).
  - `crates/cvm-hv/src/bin/cvm-hv.rs`: installs core 0's trampoline into `frames.trampoline_hpa`, configures and reads back all 4 MSRs, sanity-checks `dispatch_hypercall` (`Enosys`) and `validate_sysret_frame`, prints `cvm-hv: syscall trampoline ok`, and notes that `hv_stack_top = __boot_stack_top` is boot-smoke only (replaced before CPL3 entry in `HV09`).
  - `docs/skyuos-design.md` §3.3: updated `IA32_FMASK` sentence to include `NT`.
  - `scripts/run-qemu-hv.sh`: supports optional `--release` flag (rejecting unknown arguments), asserts `SYSCALL_BANNER` alongside `BOOT_BANNER` and `ENTRY_AREA_BANNER` on QEMU exit code `33`.
  - Host unit tests (10 tests in `syscall::tests`): MSR constants, AMD/Intel `STAR` selector arithmetic (`0x0013_0008_0000_0000`), `SFMASK` (`TF|IF|DF|NT|AC`)/`EFER.SCE`, `validate_sysret_frame` boundaries, `classify_sysret_return` slow-path sanitization & bad-`RIP` fault classification, non-panicking `bad_rip_fault_handler` lifecycle, `validate_iretq_frame`, `validate_lstar`, `TrampolineMeta`/stack offsets & abs32 addressing, struct layouts, and hypercall dispatch plumbing / default `Enosys`.
- Gotchas:
  - Keep `cvm_hv_syscall_dispatch_slot` and `cvm_hv_syscall_bad_rip_slot` inside the copied 4 KiB trampoline page so `call qword ptr [rip + ...]` stays valid regardless of the distance between `ENTRY_AREA_TRAMPOLINE_VA` (`0xFFFF_FFFF_C000_0000`) and `cvm-hv` `.text` (`0x200000`).
  - `SYSRET_STAR_USER_BASE` must carry RPL `3` (`0x13`, not `0x10`) because AMD 64-bit `SYSRET` adds `8` without OR-ing RPL `3` while QEMU TCG ORs `3` in (masking the bug in CI).
  - Live CPL3 `SYSCALL`/`SYSRETQ` and `IRETQ` slow-path round-trip execution, dedicated per-core `hv_stack_top`, `hv`-stack register scrub, PCID no-flush, and Spectre entry mitigations wait for `HV08`/`HV09`/`HV10`.

## HV07

- Branch: `gemini/HV07-exception-ist-handlers`
- Scope:
  - `crates/cvm-hv/src/exceptions.rs` (exported as `pub mod exceptions;` from `crates/cvm-hv/src/lib.rs`):
    - Typed exception model covering all architectural vectors `0..=31`: `ExceptionVector` (round-trip `from_u8`, mnemonics, architectural error-code bitmap `0x6022_7D00` matching `#DF`/`#TS`/`#NP`/`#SS`/`#GP`/`#PF`/`#AC`/`#CP`/`#VC`/`#SX`, `class()`, `ist_index()`, `is_fatal_abort()`, `captures_cr2()`), `ExceptionClass` (`Fault`/`Trap`/`Abort`/`Interrupt`/`Reserved`), `ExceptionOrigin` (`User`/`Supervisor`), `HardwareExceptionFrame` (48 B), `ExceptionFrame` (80 B, 16-byte multiple), and `ExceptionAction` (`DeliverToPartition`, `AdvanceRip`, `FatalHvPanic`, `Halt`).
    - Pure host-testable policy router (`route_exception_with_origin` / `route_exception`): routes user-mode architectural faults/traps (`#DE`, `#DB`, `#BP`, `#OF`, `#BR`, `#UD`, `#NM`, `#CSO`, `#TS`, `#NP`, `#SS`, `#GP`, `#PF` with `CR2` capture, `#MF`, `#AC`, `#XM`, `#CP`, `#SX`) to `DeliverToPartition`, fails closed on `cs` vs `from_user` mismatch, routes `#DF`/`#MC`/reserved/`#NMI`/`#VE`/`#VC`/`#HV` and all supervisor-origin unexpected faults to `FatalHvPanic` (never leaking supervisor state to a guest), and validates `AdvanceRip` targets per §3.3 safe return (`validate_advance_rip`).
    - `ExceptionIdtHandlers` (exposed for `HV05` AP cores and `HV11`), `build_core_idt`, `verify_exception_idt`, and `verify_entry_area_exception_idt`: enforces `P=1`, `DPL=0` (so `INT n` from CPL3 triggers `#GP`), `S=0`, `Type=0xE` (64-bit interrupt gate clearing `IF`), `selector = HV_CODE64_SELECTOR`, zero reserved field, exact `HV04` IST indices (`#NMI = IST1`, `#DB = IST2`, `#DF = IST3`, `#MC = IST4`, `#VE/#VC = IST5`), and handler placement inside `[ENTRY_AREA_TRAMPOLINE_VA, ENTRY_AREA_TRAMPOLINE_VA + PAGE_SIZE)`.
    - Optional runtime `ExceptionHook` (`register_exception_hook` / `clear_exception_hook` / `resolve_exception`) and C-ABI `cvm_hv_exception_dispatch(vector, error_code, copied_frame_ptr, saved_cr3, from_user) -> u64`. Returns `STUB_ACTION_RESUME` (`1`) only for a validated `AdvanceRip`; fatal/unhandled exceptions log diagnostics and exit/halt without restoring caller `CR3`.
    - Bare-metal position-independent `global_asm!` stub blob (contiguous so `install_exception_stubs` copies it into `ENTRY_AREA_TRAMPOLINE_VA + 0x800` leaving `HV06`'s `SYSCALL` trampoline at `[0..0x800)` untouched, using fixed 16-byte stride for vectors `0..=31`, no edits to `entry_area.rs` or `syscall.rs`). Implements the strict §3.3 entry sequence: normalizes error codes (synthetic `0` for no-error vectors), saves all 15 GPRs, unconditionally saves caller `CR3` and loads `hv_cr3[c]` via `ENTRY_AREA_META_VA` abs32 addressing (never branching on `CS & 3` so `#NMI` / deferred `#DB` in the `SYSCALL` prologue still switches `CR3`, zero `SWAPGS`/`CPUID`/MSR/MMIO), captures `CR2` only for `#PF`, selects private stack safely (`select_private_frame_slot`: always `hv_stack_top` on guest `CR3` or `#DF`/`#MC`, nests below interrupted `RSP` within 48 KiB on live `hv_cr3`), copies the full 80-byte `ExceptionFrame` onto the private stack strictly before calling Rust, and restores caller `CR3` + updates `RIP` (for `AdvanceRip`) only on `STUB_ACTION_RESUME`.
  - `crates/cvm-hv/src/gdt_idt.rs`: added bare-metal `unsafe fn read_cr2() -> u64`.
  - `crates/cvm-hv/src/bin/cvm-hv.rs`: installs `HV07` exception stubs right after `syscall::install_trampoline`, builds core 0's IDT via `build_core_idt(&exc_handlers, stub_va)`, and verifies it with `verify_entry_area_exception_idt`.
  - Host unit tests (10 tests in `exceptions::tests`, 61 total in `cvm-hv`): vector round-trip & classification (`0..=31`), error-code bitmap (`0x6022_7D00`), `HV04` IST slot assignments, IDT builder & `DPL=0`/type/IST/selector/entry-area validation, user fault routing + `#PF` `CR2` capture, supervisor/`#DF`/`#MC`/`#NMI`/mismatch fail-closed panic policy, exact frame layout/alignment/`#DF` error-code offsets, `CR3` save/restore & private-stack nesting contract, `AdvanceRip` validation + hook dispatch, and entry-area stub table layout.
- Gotchas:
  - Exception stubs are emitted as a single contiguous `global_asm!` section (mirroring `HV06`'s `syscall.rs`) rather than separate Rust `naked_asm` functions so `install_exception_stubs` can pack all 32 stubs + common handler + indirect dispatch slot into `[0x800..0x1000)` of the single 4 KiB `ENTRY_AREA_TRAMPOLINE_VA` page (`U/S = 0`, `R-X`) without modifying `entry_area.rs` or `syscall.rs`.
  - Never branch on `CS & 3` before saving/switching `CR3` in the IST prologue; only the Rust policy router inspects `ExceptionOrigin` after `CR3` is switched to `hv_cr3[c]` and the frame is copied.
  - Because `HV07`'s stubs run from `ENTRY_AREA_TRAMPOLINE_VA` and use `hv_cr3[c]`'s private stack, `HV05` AP cores and `HV11` can install identical IDTs by calling `install_exception_stubs` after `syscall::install_trampoline` and passing the returned `ExceptionIdtHandlers` to `build_core_idt`.

## HV08

- Branch: `gemini/HV08-partition-address-spaces`
- Scope:
  - `crates/cvm-hv/src/address_space.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap; explicit re-exports in `crates/cvm-hv/src/lib.rs`, no glob):
    - Reuses `HV02` (`StaticPartitionMap`, `PartitionSlice`, `PartitionKind`, `HpaRange`, `AGENT_DMA_ARENA_SIZE`, `MAX_AGENTS`, `MAX_P0_WORKERS`, `MAX_PARTITIONS`), `HV03` (`PageTableMemory`, `PageTableRoot`, `PtQuota`, `QuotaTrackedMem`, PTE helpers), and `HV04` (`link_entry_area`, `verify_entry_area_invariants`, `EntryAreaError`, `ENTRY_AREA_PML4_INDEX`) directly (no redundant `FrameAllocator` trait needed since `PageTableMemory` + `QuotaTrackedMem` already provide frame allocation/reclamation and quota accounting).
    - `PartitionAddressSpace` (non-`Clone`, `752 B`; `AddressSpaceSet` non-`Clone`, `48,880 B` with niche optimization, `const fn new()` for `.bss` placement):
      - `new_agent`: builds agent kernel-ASID root (`asid = 0`, `pcid = 0`) mapping `[KERNEL_TYPED_MEM]` with 4 KiB user leaves (`U/S = 1`, W^X enforced, code/data split via `prot_for_gpa` callback, `split_code_data_prot`, or `KernelTypedProtLayout` for `.text`/`.rodata`/`.data`), `[STATIC_DMA_ARENA]` and `[USER_AND_CACHE_UNTYPED]` (including any pre-DMA gap when `dma_offset > kernel_typed_len`) with 2 MiB user leaves (`U/S = 1`, `RW`, `NX`), and linking core `c`'s entry-area `PDPT` at `PML4[511]`.
      - `new_partition0`: builds one `asid = 0` root per configured Partition 0 worker (`0..map.p0_worker_count`), each linked to its worker core's entry-area `PDPT` at `PML4[511]` and all charged to Partition 0's single `PtQuota` (§3.3). Maps `R_0` with `P0ProtLayout` (optional 4 KiB W^X `R-X`/`R--`/`RW-` ELF prefix for `HV09` `CPL3` entry, plus 2 MiB `RW-`/`NX` remainder; `P0ProtLayout::data_only()` default), maps every configured agent `k`'s `D_k` at `p0_dma_window_va(R_0.len, k)` with 2 MiB `U/S = 1`, `RW`, `NX` leaves, and tracks mapped agent IDs in `p0_mapped_agents_mask: u64` so `p0_agent_dma_va(agent_id)` returns `None` for unconfigured gaps.
      - `kernel_root(worker_idx)` / `agent_kernel_root()` / `entry_area_pdpt_hpa(worker_idx)` / `pub(crate) quota_mut()`.
      - `create_user_asid` / `destroy_user_asid`: manages user ASIDs `1..=MAX_USER_ASIDS` (`1..=63`) with partition-local `pcid = asid` (rejecting `0`, `> 63`, duplicates, and Partition 0), empty lower half, `PML4[511]` linked to core `c`'s entry area, and full reclamation via `PageTableRoot::unmap_range_bounded` (O(1) per-table reclamation via `live_count`, early exit once `live_count(root) == 1`).
      - `destroy_all(self, mem)` consumes `self` by value; `AddressSpaceSet::destroy_partition` removes the slot before calling `destroy_all`; duplicate init returns `AddressSpaceError::PartitionAlreadyInitialized`. Partial-build failures roll back all allocated frames (including earlier Partition 0 worker roots) without freeing shared entry-area `PDPT`s.
    - `verify_partition_isolation` / `verify_static_root_isolation` / `verify_root_isolation`: checks `verify_entry_area_invariants`, forbids any `PML4` entry at `>= USER_PML4_ENTRIES` outside `ENTRY_AREA_PML4_INDEX`, enforces `U/S = 1` across the lower half, rejects W+X leaves on all roots, rejects `hv_reserved`/`swiotlb`/`pt_pool` aliasing, verifies agent `k` leaves stay strictly inside `R_k` and Partition 0 leaves stay strictly inside `R_0 ∪ ⋃D_k`, and for static roots enforces exact `hpa == expected(vaddr)`, leaf granularity (`4 KiB` only inside typed prefix, `2 MiB` elsewhere), and `NX` on all 2 MiB DMA/untyped leaves.
  - Status: host-tested library module only — no bare-metal `cvm-hv` binary wiring or QEMU boot coverage yet (scheduled in `HV09`+).
  - Unit tests cover 16 MiB `[KERNEL_TYPED_MEM]` (8 leaf PTs + `.text`/`.rodata`/`.data` split + 2 MiB DMA/untyped), sparse IDs `[1, 3]` (`p0_agent_dma_va(2) == None` + `p0_dma_window_va` negative lookup + pre-DMA gap), two-worker Partition 0 with distinct `PDPT`s, shared quota, W^X `R_0` prefix, and worker-1 rollback, strict isolation negative tests (P0 `D_1 -> D_3`, private agent frame in P0, W+X 2 MiB leaf, RW alias of kernel text, executable 2 MiB data leaf, cross-agent frame, wrong leaf size, upper-half PML4 entry), `destroy_partition` slot removal + reinit, user-ASID `1..=63` lifecycle + populated teardown + `0`/`64`/duplicate/P0 rejection, quota/mid-range invalid-prot rollback, and the full 64-agent §7.3 reference layout.
- Gotchas:
  - **PCID flush obligations**: PCIDs are partition-local (`0` for kernel/P0 roots, `1..=63` for user ASIDs); `HV10`/`HV11` must flush the TLB on partition switches (no `CR3` bit-63 no-flush across partitions), and `HV14` must execute `INVPCID` before reusing or freeing a destroyed user ASID.
  - **Teardown cost**: `destroy_user_asid` and `destroy_all` can walk up to ~2,047 tables and must not run synchronously on a bounded hypercall path without preemption (`HV13`/`HV14`).
  - Partition 0's `D_k` windows are keyed by `partition_id` (`R_0.len + (k - 1) * AGENT_DMA_ARENA_SIZE`) rather than array slot so sparse agent IDs keep deterministic virtual addresses; `p0_agent_dma_va` checks `p0_mapped_agents_mask` so callers never receive an unmapped gap VA.
  - Because `PageTableRoot::unmap_range_bounded` rejects 2 MiB huge leaves, `destroy_user_asid` reuses `unmap_range_bounded` for 4 KiB user ASIDs while `asid = 0` / Partition 0 rollback uses `reclaim_static_lower_half` (delegating recursion to `reclaim_table_subtree`).

## HV09

- Branch: `gemini/HV09-elf-loader`
- Scope:
  - `crates/cvm-hv/src/address_space.rs` (`HV08` carry-over):
    - `AddressSpaceSet::verify_all_isolation` now checks `usize::from(space.partition_id()) == slot_idx` before invoking `verify_partition_isolation`.
    - `verify_leaf_allowed` replaces `vaddr - dma_window_base` with `checked_sub`, returning `IsolationError::UnauthorizedPhysicalFrame` on underflow (e.g., if a caller passes a forged `dma_window_base > R_0.len`).
    - Added unit tests `verify_all_isolation_rejects_slot_index_mismatch` and `verify_static_root_isolation_rejects_dma_window_base_underflow`.
  - `crates/cvm-hv/src/elf_loader.rs` (explicitly re-exported from `crates/cvm-hv/src/lib.rs`, no glob; `#![no_std]`, zero heap):
    - Pure safe ELF64 parser & validator (`validate_elf64` returning borrowed `ValidatedElf<'a>` with zero panics on untrusted bytes): checks magic `\x7fELF`, `ELFCLASS64`, `ELFDATA2LSB`, `EV_CURRENT` (both `e_ident` and `e_version`), `ET_EXEC`, `EM_X86_64`, `e_ehsize >= 64`, `e_phentsize >= 56`, `e_phnum > 0`, checked `e_phoff + e_phnum * e_phentsize <= len`, and canonical user `e_entry < USER_VA_LIMIT`.
    - `PT_LOAD` validation (up to `MAX_LOAD_SEGMENTS = 16`, non-`PT_LOAD` skipped): rejects `W+X` (`PF_W | PF_X`), empty permission mask, `p_filesz > p_memsz`, `p_memsz == 0`, checked `p_offset + p_filesz <= len`, checked canonical `p_vaddr + p_memsz <= USER_VA_LIMIT` (and page-rounded `page_end <= USER_VA_LIMIT`), non-power-of-two `p_align`, `(p_vaddr ^ p_offset) & (p_align - 1) != 0`, 4 KiB page-range overlaps across segments, zero `PT_LOAD` segments, and `e_entry` outside an executable `PT_LOAD` segment.
    - Host-testable `PartitionRam` trait, pure safe little-endian `encode_boot_info_page` / `decode_boot_info_page` (with compile-time `offset_of!(BootInfo, ...)` checks and `BootInfo::validate()`), `ValidatedElf::prot_for_kernel_page` for direct composition with `HV08`'s `PartitionAddressSpace::new_agent`, `stage_elf_into_ram`, and `load_elf_image` (validates `PT_LOAD` and `BootInfo` confinement inside `[KERNEL_TYPED_MEM]` with non-overlap against `VcpuSharedState` and segments, maps `PT_LOAD` pages with exact W^X `U/S = 1` flags and `BootInfo` strictly `R--`/`NX` via `HV03`'s `PageTableRoot::map_4k` with full rollback on error before mutating RAM, zero-fills each full mapped page range covering BSS and sub-page padding, copies `p_filesz`, and writes the encoded `BootInfo` page).
    - `build_cpl3_entry_frame` constructs the initial `CPL3` `IretqFrame` (`CS = 0x23`, `SS = 0x1B`, `RFLAGS = 0x202`, 16-byte-aligned nonzero canonical `RSP < USER_VA_LIMIT`) and validates it through `HV06`'s `validate_iretq_frame`.
    - Bare-metal `enter_cpl3(entry_frame)` delegates to `HV06`'s `iretq_resume` on the currently active `CR3` without attempting an unsafe `mov cr3; call` across unmapped `cvm-hv` `.text`.
  - Host unit tests cover valid multi-segment ELF64 (`R-X` `.text`, `R--` `.rodata`, `RW-` `.data` + BSS spanning 2 pages with sub-page offset and `0xAA` poison verification), `PT_NOTE` skipping, exact W^X & read-only `BootInfo` PTE flags, `prot_for_kernel_page`, malformed headers, `p_filesz > p_memsz`, integer overflows in `p_offset + p_filesz` and `p_vaddr + p_memsz`, `W+X`, alignment, page overlaps, non-exec `e_entry`, `TooManySegments`, `EmptySegment`, `EmptySegmentPermissions`, kernel-range `p_vaddr`, `BootInfo` round-trip/overlaps/bounds, mapping quota rollback leaving RAM untouched, `stage_elf_into_ram`, and `build_cpl3_entry_frame`.
- Gotchas:
  - `cvm-hv` `.text` lives in the boot identity map (`hv_cr3[c]`), not in guest roots; therefore `enter_cpl3` delegates to `HV06`'s `iretq_resume` on the active `CR3` and does **not** switch `CR3` itself. Full `CR3` switch + `RDI = boot_info_va` + GPR scrubbing + `IRETQ` must execute from `ENTRY_AREA_TRAMPOLINE_VA` (wired with `HV10`'s context switch).
  - `cvm-hv`'s QEMU boot smoke binary is unchanged so `scripts/run-qemu-hv.sh` continues to print `BOOT_BANNER`, `ENTRY_AREA_BANNER`, and `SYSCALL_BANNER` and exit `33`.

## HV10

- Branch: `gemini/HV10-context-switch`
- Scope:
  - `crates/cvm-hv/src/context_switch.rs` (explicitly re-exported in `crates/cvm-hv/src/lib.rs`; `cvm-hv.rs`, `lapic.rs`, `smp.rs`, `address_space.rs`, and `gdt_idt.rs` untouched):
    - `ContextSwitchError` (implementing `Display`, `core::error::Error`, `From<ContextSwitchError> for HvStatus` -> `HvStatus::Einval`).
    - `SavedGprs` (`#[repr(C)]`, 144 B: `rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..=r15, rsp, rip, rflags`, `GPR_OFF_*` offsets via `offset_of!`), `from_user_regs`/`to_user_regs`/`From<UserRegs>` conversion against `hv_abi::UserRegs`, `validate_iretq_return`/`validate_sysret_return` delegating to `HV06`, and `GprBackend` trait seam.
    - `SegmentBases` (`fs_base`, `gs_base`, `kernel_gs_base`) with architectural MSR constants (`IA32_FS_BASE_MSR = 0xC000_0100`, `IA32_GS_BASE_MSR = 0xC000_0101`, `IA32_KERNEL_GS_BASE_MSR = 0xC000_0102`), `validate_canonical` (rejects non-canonical hole `0x0000_8000_0000_0000..=0xFFFF_7FFF_FFFF_FFFF`), `validate_user` (additionally rejects supervisor addresses `>= USER_VA_LIMIT` since agent partitions and Partition 0 run in CPL3 below `2^47`), `MsrBackend` trait seam, and `save`/`restore`/`restore_user` (no partial MSR writes on validation failure).
    - `XsaveConfig` + 64-byte aligned `XsaveArea` (`XSAVE_MAX_AREA_SIZE = 4096`, standard uncompacted format `xcomp_bv == 0`), validating `XCR0` (`X87|SSE` mandatory, strict subset of `XCR0_SUPPORTED_MASK` rejecting MPX/PKRU/AMX/reserved bits, all-or-none AVX-512 with AVX), 64-byte alignment, area size (`>= 576`/`832`/`2688` B, `<= 4096` B, 64-byte multiple), `MXCSR_MASK` (normalizing `0` to `0x0000_FFBF`), `xstate_bv` subset of `xcr0_mask`, `xcomp_bv == 0`, 48 zero reserved header bytes, and `MXCSR` reserved bits. `XsaveArea::new_clean`/`new_init` initialize `FCW = 0x037F`, `MXCSR = 0x1F80`, and `xstate_bv = X87 | SSE` with all extended state zeroed so fresh partitions never leak prior tenant FP/SIMD/AVX state.
    - Mandatory §3.3 stack scrubbing: `CoreEntryStacks` (entry + `IST1..=IST4` `#NMI`/`#DB`/`#DF`/`#MC` + optional `IST5` `#VC`/`#VE`), `scrub_slice_volatile` (aligned `u64` bulk volatile writes with byte head/tail + `compiler_fence(Ordering::SeqCst)`), `unsafe scrub_raw_region`, and `scrub_entry_and_ist_stacks`. Reuses `HV04` `STACK_SIZE` and `OFF_*_STACK` offsets (`ENTRY_AREA_CORE_STACK_OFFSETS`).
    - `PartitionContext` (`new_clean`, `new_user_entry` validating `rip`/`rflags` via `validate_iretq_return()` and `rsp` via `is_canonical_user_va`) + `ContextSwitchBackends` + `switch_partition_context`: (1) saves outgoing GPRs, segment bases, and `XSAVE`; (2) unconditionally scrubs entry and IST stacks (even on save/validation errors); (3) validates incoming `segment_bases` and `xsave` completely before touching CPU state; (4) restores incoming `XSAVE`, segment bases, and GPRs.
    - Bare-metal `x86_64-unknown-none` `arch` module: `HardwareMsrBackend` (allowlisted to the 3 segment-base MSRs + canonical check before `wrmsr`), REX.W `xsave64`/`xsaveopt64`/`xrstor64` wrappers (preserving full 64-bit x87 `FIP`/`FDP` pointers), `HardwareXsaveBackend`, and `iretq_restore_gprs` (validates CPL3 `IretqFrame`, stages 5-qword frame, restores all 15 non-`RSP` GPRs, and executes `iretq` in one asm tail).
  - Unit tests cover `SavedGprs` layout/`UserRegs` round-trip/validation, `SegmentBases` save/restore and non-canonical/upper-half rejection with no partial writes, `XsaveArea` 64-byte alignment/init `MXCSR = 0x1F80`/`XsaveConfig` validation (including MPX/PKRU/AMX rejection), malformed `xstate_bv`/`xcomp_bv`/reserved-header/`MXCSR` rejection, `new_user_entry` invalid `rip`/`rsp`/`rflags` rejection, `scrub_entry_and_ist_stacks` full-byte zeroing + unaligned edges + `scrub_raw_region` checks, exact `switch_partition_context` ordering, full A -> B -> A round-trip isolation (including AVX bytes), error-path scrubbing with unclobbered CPU state, and `ContextSwitchError` formatting/`HvStatus::Einval` mapping.
- Gotchas:
  - Never use `XSAVEOPT` on a freshly zeroed or foreign buffer: hardware may elide writing unmodified components. Only use it on a partition's own previously restored `XsaveArea`.
  - `switch_partition_context` intentionally runs in Ring-0 Rust over backend traits; `HV11`/`HV14` perform the cross-partition `CR3` switch (no PCID no-flush) and call `iretq_restore_gprs` (or trampoline asm tail) inside `ENTRY_AREA_TRAMPOLINE_VA`, and must never scrub the stack they are currently executing on.
  - Note: on bare metal, `iretq_restore_gprs` expects the target partition's `CR3` to be active (or execution inside `ENTRY_AREA_TRAMPOLINE_VA` after switching `CR3`).

## HV11

_Pending._

## HV12

- Branch: `gemini/HV12-mmu-map`
- Scope:
  - `crates/cvm-hv/src/address_space.rs`: Added `pub(crate)` accessors `hpa_range`, `ram_len`, and `user_untyped_gpa_to_hpa` on `PartitionAddressSpace` (confines 4 KiB-aligned `gpa` strictly inside `[USER_AND_CACHE_UNTYPED]`: `gpa + PAGE_SIZE <= hpa.len`, disjoint from `[0, kernel_typed_len)` and `[dma_offset, dma_offset + AGENT_DMA_ARENA_SIZE)`, returning `hpa.base + gpa`).
  - `crates/cvm-hv/src/mmu_map.rs` (explicitly re-exported in `crates/cvm-hv/src/lib.rs`, no glob; `#![no_std]`, zero heap):
    - `InvpcidKind`, 16-byte aligned `InvpcidDescriptor` (`for_page`, `for_context`, `validate`), host-testable `TlbInvalidator` trait seam, and bare-metal `#[cfg(all(target_arch = "x86_64", target_os = "none"))] HardwareInvpcid` (only `unsafe` item in the module; `unsafe fn new()` requires CPL0 + `CPUID.(07H,0):EBX[10]` + `CR4.PCIDE == 1` for nonzero PCIDs, `execute()` omits `nomem` so `invpcid` stays ordered relative to PTE stores and stack materialization).
    - `validate_user_prot_bits`: rejects unknown bits, `ProtFlags::NONE`, and `W+X` (`WRITE | EXEC`) with `HvStatus::Einval`.
    - `mmu_map` and `mmu_map_progress`: rejects Partition 0 (`caller_partition_id == 0` / `PartitionKind::Partition0`) with `HvStatus::Eperm`; rejects uninitialized caller, `asid == 0` (§3.2 immutable kernel ASID), `asid > MAX_USER_ASIDS`, misaligned `vaddr` or `vaddr >= USER_VA_LIMIT`, misaligned/out-of-range/non-untyped `gpa`, and invalid `prot_bits` with `HvStatus::Einval`; lazily creates the user-ASID `PML4` root (with `HV04` supervisor-only entry area linked at `PML4[511]`) and rolls it back via `destroy_user_asid` if `PageTableRoot::map_4k` fails (e.g., `HvStatus::Enomem`), ensuring zero leaked frames; enforces `U/S = 1` on the leaf and all created intermediate entries; issues **exactly one** `INVPCID` (`InvpcidKind::IndividualAddress`, `InvpcidDescriptor::for_page(asid, vaddr)`) per successful call (including remap/overwrite) and zero on error; returns `MmuProgress { done: 1, status: Ok, resume_vaddr: 0 }` on success (`done = 0` on error in `mmu_map_progress`).
  - Host unit tests cover `InvpcidDescriptor` layout/validation, valid `R`/`RW`/`RX`/`X`/`W` maps + boundaries + `U/S = 1` on all 4 levels + untouched supervisor entry area, pre-DMA gap acceptance vs kernel/DMA rejection, all error rejections with zero `INVPCID`, quota exhaustion (`Enomem`) across `extra = 0..4` fresh-ASID rollbacks and existing-ASID partial rollback, exact-fit quota fill, remap/overwrite with single `INVPCID` and zero extra frames, multi-ASID isolation (`1` and `63`), `mmu_map_progress`, and supervisor/huge entry collision safety.
- Gotchas:
  - **User `W+X` policy:** `docs/skyuos-design.md` §3.2 is silent on user-ASID `W+X`, and `HV03` (`page_table.rs`) accepts it, but `HV08` (`address_space.rs` `verify_root_isolation`) already enforces W^X (`WritableExecutableLeaf`) on **all** roots including user ASIDs. `HV12` rejects `WRITE | EXEC` with `HvStatus::Einval` so `verify_partition_isolation` / `verify_all_isolation` stay green after mapping; relax both `HV08` and `HV12` together if user JIT `W+X` is ever wanted.
  - **No binary wiring yet:** `bin/cvm-hv.rs`, `exceptions.rs`, and `context_switch.rs` were intentionally left untouched to avoid conflicts with parallel PRs `HV07`/`HV10`; `HV13`/`HV14` wire `mmu_map` into the `SYSCALL` dispatcher alongside `MmuUnmap`/`MmuBatch`/`RunUserAsid`.

## HV13

_Pending._

## HV14

_Pending._

## HV15

_Pending._

## HV16

_Pending._

## HV17

_Pending._

## HV30

_Pending._

## HV40

- Branch: `gemini/HV40-verus-model-disjointness`
- Scope:
  - `verify/verus/hv_disjointness.rs`: pure Verus ghost model + executable-mirror proofs (zero `assume` / `admit`, `72 verified, 0 errors` on Verus `0.2026.12.13.c2ee748`):
    - `HpaRange` (`wf`, `wf_4k`, `overlaps`, `disjoint`, `contains_range`, `contains_addr`, `contains_frame`, `contains_huge_2m`) mirroring `crates/cvm-hv/src/partition_map.rs`, with range algebra lemmas (symmetry, irreflexivity, reflexivity/transitivity of containment, monotonicity, byte/frame disjointness, and converse `lemma_no_shared_frame_implies_disjoint` for 2 MiB-aligned ranges).
    - `PartitionKind`, `PartitionSlice` (with `kernel_typed_range`, `dma_arena_range`, `dma_arena_contains_huge_2m`, complement-based `user_untyped_contains_frame`, and `gpa_to_hpa`), `PtFramePool`, `sum_quotas`, and `StaticPartitionMap` (with `MAX_HPA_END = 1 << 52`, `USER_VA_LIMIT = 1 << 47`, `ENTRY_AREA_VA_MIN = 0xFFFF_FFFF_8000_0000`, `AGENT_FIXED_KERNEL_MEM = 16 MiB`, `AGENT_DMA_ARENA_SIZE = 16 MiB`, `MAX_PARTITIONS = 65`).
    - Core proofs: `lemma_disjoint_slices_have_disjoint_frames`, `lemma_agent_sub_slices_disjoint_and_confined`, `lemma_pt_pool_quota_bounds`, `lemma_refinement_gpa_to_hpa`, and `lemma_pt_state_confinement` (foundation for `HV41` over `PtEntry` with `covers_frame` and `PtState` with `allowed_guest_huge_2m`, tracking full 2 MiB extents and alignment for `KERNEL_ASID` huge leaves, 4 KiB-aligned user leaves, supervisor entry-area leaves, and owned intermediate table frames in `pt_pool`).
    - Verified executable mirrors: `is_valid_large_range`, `check_disjoint_ranges`, and `check_partition_map_disjoint`.
    - Non-vacuity and boundary witnesses: `lemma_two_agent_witness` (P0 + 2 agents + 4 KiB `PtState` witnesses), `lemma_huge_2m_boundary_witness` (final aligned 2 MiB slot of Agent 1 and of Agent 1's DMA arena), and `lemma_huge_2m_rejects_crossing_and_unaligned_va` (rejects misaligned crossing `0x09FF_F000` and unaligned huge VA `0x0020_1000`).
  - `scripts/run-verus.sh`: registered `verify/verus/hv_disjointness.rs` in `VERUS_FILES`.
  - `docs/verification.md`: listed `verify/verus/hv_disjointness.rs` alongside `verify/verus/smoke.rs`.
- Gotchas:
  - Z3 hits `rlimit` on direct `nonlinear_arith` for `((qa + qb) * m) % m == 0`; using `vstd::arithmetic::div_mod::lemma_mod_multiples_basic` keeps verification fast and deterministic.
  - Shifted `u64` constants (`1u64 << 52`, `1u64 << 47`) need a `by (bit_vector)` equality fact when instantiated inside concrete witness lemmas.
  - `Set::finite()` is deprecated in Verus `0.2026.12.13.c2ee748` because all `Set` values are finite.

## IO01

- Branch: `gemini/IO01-p0-runtime`
- Scope:
  - `crates/p0-frame`: `#![cfg_attr(not(feature = "std"), no_std)]` crate with features `default = []`, `std = []`, `mock = ["std"]`, and `test-console = ["hv-abi/test-console"]`.
    - `src/lib.rs`: Defines the safe `P0Frame` trait (including `type StagingView: UntypedSliceOps`, `agent_ids`, `bounce_staging_range`, and `bounce_staging_view`), sparse `AgentArenaSlot` + shared `validate_agent_arena_slots`/`find_agent_arena_index`/`find_agent_arena` lookup (supporting non-dense strictly increasing IDs like `[1, 3]`), `BounceStagingRange`, and shared `read_time_snapshot` (uses `fence(Ordering::Acquire)` before the final `seq2` load + documents the writer ordering contract).
    - `src/arena.rs`: `RawArenaView` (`<= STATIC_DMA_ARENA_SIZE`) and `RawBounceStagingView` (unbounded up to `isize::MAX`) sharing `RawSharedRegion`, implementing `UntypedSliceOps` with strict bounds, natural alignment checks, and `AtomicU8`/`AtomicU16`/`AtomicU32::from_ptr` accesses (avoiding UB from concurrent writes).
    - `src/bare_metal.rs` (`#[cfg(all(target_arch = "x86_64", target_os = "none"))]`): `unsafe` `p0_syscall` / `invoke_p0_call` `SYSCALL` shim for `P0Call::to_raw_regs()` (`0x0100..=0x0106`) plus `HvCallNumber::SetTimer` (`5`) and `HvCallNumber::PollOrHalt` (`6`), and `BareMetalP0Frame` taking `&[AgentArenaSlot<RawArenaView>]`, matching `&[u16]`, a dedicated untyped `BounceStagingRange`, and its `RawBounceStagingView`. Emits `fence(Ordering::SeqCst)` in `set_poll_active` (§7.1).
    - `src/mock.rs` (`#[cfg(feature = "mock")]`): Zero-`unsafe` `MockArenaView` (`Arc<Vec<AtomicU32>>`, cloneable for shared guest/P0 and staging tests) and `MockP0Frame` (adds `with_partition_ids`, mandatory default bounce-staging backing view + range, `set_bounce_staging`, `clone_staging_view`, `agent_ids`, and `SeqCst` fence in `set_poll_active`).
  - `crates/partition0-io` (remains `#![no_std]`, `extern crate alloc;`, `#![forbid(unsafe_code)]`; `object_store.rs` untouched):
    - `Cargo.toml`: Added `p0-frame`, `hv-abi`, `frame-api`, feature `test-console = ["p0-frame/test-console"]`, and `[dev-dependencies] p0-frame = { path = "../p0-frame", features = ["mock"] }`.
    - `src/runtime.rs` (re-exported from `src/lib.rs`): `RuntimeError`, `WorkerContext` (rejects `0` and duplicate agent IDs, stores sorted IDs, tracks `poll_active`, `sweeps`, `doorbells_handled`), `CopyValidateError`, `copy_then_validate`, `read_snap_ack` (128-byte aligned inside `SNAP_CTRL_G2P_DATA`), `read_snap_revoke` (128-byte aligned inside `SNAP_CTRL_G2P_DATA`, validates zero padding past `SNAP_REVOKE_LEN`), zero-alloc stack-chunked `read_u16_array_copy(arena, off, dst)`, and `copy_bytes_bounded`.
  - `docs/skyuos-design.md` §4.3 (`†` amendment): Clarified that `partition0-io` stays `#![forbid(unsafe_code)]` while Partition 0's `unsafe` surface is isolated in `p0-frame` and `p0-vaes`.
- Gotchas:
  - `p0-frame`'s `std` feature is implied by `mock`, keeping bare-metal and default `partition0-io` builds strictly `#![no_std]` with zero heap allocation.
  - `RawArenaView` and `RawBounceStagingView` use `AtomicU8::from_ptr` instead of constructing `&[u8]`/`&mut [u8]` references over memory concurrently mutated by another core or `cvm-hv`.
  - `read_time_snapshot` places `fence(Ordering::Acquire)` strictly before loading `seq2` (`Relaxed`) so LLVM/CPU cannot sink relaxed payload loads past `seq2`, and uses `AtomicU64::from_ptr` when 64-bit atomics are available.

## IO02

- Branch: `gemini/IO02-device-ring`
- Scope:
  - `crates/partition0-io/src/device_ring.rs` (explicitly re-exported from `crates/partition0-io/src/lib.rs`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation on the hot path):
    - Reuses `hv_abi::VRING_*` layout constants (`desc` `+0x0000`, `avail` `+0x1000`, `used` `+0x2000`, 12 KiB `VIRTIO_QUEUE_META_SIZE`, `VRING_QUEUE_SIZE = 256`, `VRING_RING_MASK = 0xFF`) directly so `virtio-guest` and `partition0-io` share one ABI definition.
    - Descriptor validation & copy-then-validate: `RawDesc` (`decode`, `validate`), `ValidatedDesc` (`is_writable`, `is_readable`), `DescriptorChain` (`new`, `clear`, `head`, `len`, `is_empty`, `as_slice`, `get`, `total_bytes`), `ChainError`, and `DeviceRingError`. Every descriptor is copied once into a private stack `[u8; 16]` via `runtime::copy_then_validate` before decoding/checking flags (`VRING_DESC_F_NEXT | VRING_DESC_F_WRITE` only; `VRING_DESC_F_INDIRECT` rejected), non-zero length, checked `(addr, len)` arithmetic against `data_region`, `arena.len()`, and `STATIC_DMA_ARENA_SIZE`, bounded chain length (`<= 256`), cycle detection, and in-flight aliasing using compact 256-bit `DescBitmap`s.
    - Non-`Clone` `DeviceSplitRing` (`new`, `from_regions`, `reset`, `pop_avail_into`, `pop_avail`, `complete_used_deferred`, `should_notify_used`, `should_notify_pending_used`, `flush_used_notifications`, `flush_used_notifications_with_frame`, `notify_used_if_due`, `complete_used`, `complete_used_and_notify`, `complete_used_with_frame`, plus `EVENT_IDX` helpers `read_avail_idx`, `read_used_event`, `write_avail_event`, `arm_avail_event`, `has_pending_avail` for `IO03`). Rejects `partition_id == 0`, empty/unknown `event_mask` bits, unaligned/OOB ring metadata, and `data_region` empty/overflowing/OOB/overlapping the ring metadata slot. Maintains private shadow `chain_next` links and `in_flight_desc`/`in_flight_head` bitmaps so completion never re-reads guest-mutable DMA.
    - Completion publishing & notification: `need_event(new_idx, old_idx, event_idx)` (`new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)`), `EventInjector` trait, and `P0FrameEventInjector` adapter over `P0Frame::inject_agent_event`. Writes `used.ring[slot]`, emits `fence(Ordering::Release)`, publishes wrapping `used.idx` with `Release`, emits `arena.fence_seq_cst()`, reads `avail.used_event`, and injects the event bit when due. Tracks `last_used_notified` and `unchecked_used_publications` (saturating at `FULL_IDX_WRAP = 65_536`) mirroring `VG02`: short-circuits with zero DMA/fences when `0`, forces notification (while preserving `fence_seq_cst` -> `read_used_event`) when saturated across a full `u16` wrap, and clears only after `read_used_event` and any required `inject_event` succeed.
    - Unit tests (8 tests in `device_ring::tests`): `hv_abi` layout & constructor rejection matrix, mock guest <-> `DeviceSplitRing` <-> `MockP0Frame` round-trip, `TearingCountingArena` single-fetch TOCTOU & `used_idx -> fence_seq_cst -> used_event` ordering check, malformed/cyclic/indirect/unknown-flag/zero-len/overflow/OOB/too-long/aliasing/truncated-arena rejection + output zeroing + no in-flight leak, invalid `avail.idx` forward jump / backwards rejection, `need_event` & ring wrap-around across `u16::MAX -> 0` (single + batched deferred completion), post-publish `EventInjector` error retention (verifying `unchecked_used_publications` preserved), and full 65,536-wrap saturation regression (testing `flush_used_notifications`, `complete_used_and_notify`, `notify_used_if_due(0, 0)`, DMA/injector error retry retention, zero-op follow-up, and `reset`).
- Gotchas:
  - On `DeviceRingError::MalformedChain`, `pop_avail_into` zeroes `out`, leaves no descriptor from the rejected chain in flight, increments `dropped_chains`, and advances `last_avail_idx` past the poisoned `avail.ring` slot so workers cannot livelock.
  - On `complete_used*` / `flush_used_notifications`, if reading `avail.used_event` or `EventInjector::inject_event` fails **after** `used.idx` has been published, `used_idx` remains advanced and the chain remains released while `unchecked_used_publications` stays preserved (including at `65_536`) so retries never drop a wakeup.
  - `Cargo.toml` / `Cargo.lock` were intentionally left untouched (tests use a `MockGuestRing` directly over `hv_abi::VRING_*` constants to avoid parallel `Cargo.lock` conflicts).

## IO04

_Pending._

## IO10

_Pending._

## IT01

_Pending._
