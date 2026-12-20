# SkyuOS Milestone M2 Notes

Shared implementation notes for Milestone M2 (*Hypervisor conformance*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## Environment and Toolchain

- Pinned toolchain (`rust-toolchain.toml`): `rustc 1.100.1`, target `x86_64-unknown-none`.
- Emulator: `qemu-system-x86_64` 8.2.2 (TCG mode via `-accel tcg`; no `/dev/kvm` on dev VM).

## FR03

_Pending._

## FR04

_Pending._

## FR05

_Pending._

## VG01

_Pending._

## VG02

_Pending._

## VG03

_Pending._

## VG04

_Pending._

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

_Pending._

## HV05

_Pending._

## HV06

_Pending._

## HV07

_Pending._

## HV08

_Pending._

## HV09

_Pending._

## HV10

_Pending._

## HV11

_Pending._

## HV12

_Pending._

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

_Pending._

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

_Pending._

## IO04

_Pending._

## IO10

_Pending._

## IT01

_Pending._
