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

_Pending._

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

_Pending._

## IO02

_Pending._

## IO04

_Pending._

## IO10

_Pending._

## IT01

_Pending._
