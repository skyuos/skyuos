# SkyuOS Milestone M6 Notes

Shared implementation notes for Milestone M6 (*Confidential VMs*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV20

_Pending._

## HV21

_Pending._

## HV22

- Branch: `gemini/HV22-tdx-boot-ve`
- Scope (`#![no_std]`, zero heap allocation, `Cargo.toml` / `Cargo.lock` / `exceptions.rs` untouched):
  - `crates/cvm-hv/src/tdx.rs` (exported via `pub mod tdx;` and re-exports in `crates/cvm-hv/src/lib.rs`):
    - **Detection & `TDCALL` ABI (Intel TDX Module v1.5 / GHCI v1.5):**
      - `is_tdx_guest_with` checks `CPUID(0, 0).eax >= 0x21` before reading `CPUID(0x21, 0)` signature `"IntelTDX    "` (safe no-op returning `false` on plain QEMU TCG).
      - Host-testable `TdcallBackend` trait + `TdcallArgs` register bag over `TDG.VP.INFO` (`td_vp_info`, validating `gpaw` = `48` or `52` with reserved upper `RCX` bits zero -> exact `shared_gpa_bit = 1 << (gpaw - 1)`), `TDG.VP.VEINFO.GET` (`td_ve_info_get`, read once into private stack state), `TDG.MEM.PAGE.ACCEPT` (`accept_private_range`, preferring 2 MiB with automatic `TDX_PAGE_SIZE_MISMATCH` fallback to `512 × 4 KiB`, treating `TDX_PAGE_ALREADY_ACCEPTED` as safe no-op, bounded `TDX_OPERAND_BUSY` retries, rejecting shared GPAs), and `TDG.VP.VMCALL` (`td_vmcall`, `tdvmcall_get_info`, `MapGPA`, `CPUID`, allowlisted `MSR`, validated `MMIO`, `test-console`-gated `IO`).
      - Strict register sanitization (`sanitize_vmcall_args`) restricting `RCX` to `TDVMCALL_ALLOWED_EXPOSE_MASK` (excludes `RAX`, `RCX`, `RSP`, `RBP`, and all `XMM0..15` bits) and explicitly zeroing every non-exposed GPR before `TDCALL`.
    - **Strict `L0_SWIOTLB` shared-GPA bit confinement (§3.3 Invariant 4 / `HV45`):**
      - `validate_map_gpa_request`, `map_gpa_range`, `map_swiotlb_to_shared`, and `reclaim_swiotlb_to_private` require `StaticPartitionMap` validity + SWIOTLB disjointness from `hv_reserved`, `pt_pool`, and all partition slices `R_0..=R_N`; reject non-SWIOTLB, partial-overlap, unaligned, empty, overflowing, and wrong-polarity GPAs; bound `TDVMCALL_STATUS_RETRY` by `MAX_MAP_GPA_RETRIES = 64` while rejecting polarity flips, misalignment, regression, or out-of-range retry offsets.
      - Page-table confinement validators `validate_private_pte`, `validate_pte_shared_bit_policy` (4 KiB and 2 MiB `PTE_HUGE` leaves only; never intermediate entries), and bounded recursive `validate_private_page_table_tree`.
    - **Non-nested `#VE` (vector `20`) handler on `IST_VC_VE` (`IST5`) with zero `GSBASE` reliance:**
      - `VeNestingTracker` / `VeNestingGuard` (`[AtomicBool; MAX_CORES]`) fails closed on nested `#VE` without calling `TDG.VP.VEINFO.GET`.
      - `handle_ve_with_backend` validates vector `20`, reads `TDG.VP.VEINFO.GET` once, checks `FAILED_VMENTRY == 0`, enforces `instr_len` in `1..=15` and canonical `next_rip` (`validate_advance_rip`), allowlists `CPUID` leaves, `RDMSR`/`WRMSR` (LAPIC/x2APIC/`TSC_DEADLINE`, `Supervisor` origin only), bounded shared-GPA upstream `MMIO` (via `MmioAccessDecoder`, default `DenyAllMmioDecoder`, disjoint from all private regions and `L0_SWIOTLB`), and `IO` (COM1 1-byte / debug-exit 4-byte OUT strictly under `#[cfg(feature = "test-console")]`, inverting VMX IO qual dir bit `0=OUT/1=IN` to GHCI `R13` `0=READ/1=WRITE`). All disallowed/hostile exits fail closed without advancing `RIP`.
      - Bare-metal `arch::cvm_hv_tdcall_raw` (`#[cfg(all(target_arch = "x86_64", target_os = "none"))]`) executes `tdcall` (`0x66 0x0F 0x01 0xCC`), zeroes `RBP`, saves/restores all callee-saved GPRs, and reads core ID directly from `ENTRY_AREA_META_VA`. Zero `unsafe` in unit tests.
- Follow-ups (`HV43` / `IT08`):
  - `HV07`'s `exceptions::ExceptionGprsHook` currently takes `&SavedExceptionGprs` (immutable) and its assembly tail writes back only `frame.rip` on `STUB_ACTION_RESUME`. `ve_outcome_to_exception_action` and `ve_exception_gprs_hook` therefore resume only exits needing no GPR writeback (`WRMSR`, `OUT`, `MMIO` write) and fail closed (`FatalHvPanic`) on exits requiring GPR writeback (`CPUID`, `RDMSR`, `IN`, `MMIO` read). Live TDX bring-up (`IT08` / `HV43`) should add mutable GPR writeback to `HV07`'s `exceptions.rs` stub tail and register a verified `VePolicy` pointing at the boot `StaticPartitionMap` + validated upstream MMIO BAR windows.
  - Because `Cargo.toml` is kept untouched to avoid conflicts with `HV20`, `tdx` compiles unconditionally (runtime-gated by `CPUID(0x21)` signature `"IntelTDX    "`). Once `HV20` lands `default = ["tee"]`, `HV23`/`IT08` may gate `tdx` behind `#[cfg(feature = "tee")]` if desired.

## HV23

_Pending._

## HV24

- Branch: `gemini/HV24-measured-p0-image`
- Scope (`#![no_std]`, zero heap allocation, `Cargo.toml` / `Cargo.lock` untouched; `events_timer.rs` / `run_user.rs` untouched):
  - `crates/cvm-hv/linker.ld`:
    - Wraps `.rodata` (`PT_LOAD FLAGS(4)`, `PF_R`) with `__measured_rodata_start` / `__measured_rodata_end`.
    - Reserves a page-aligned `KEEP(*(.rodata.p0_image))` region bounded by `__measured_p0_image_start` / `__measured_p0_image_end` at the start of `.rodata` (zero wasted padding when empty, strictly `PF_R` and separate from `*(.rodata .rodata.*)`).
    - Exposes `__data_start` / `__data_end` around writable `.data` for runtime disjointness verification alongside `__bss_start` / `__bss_end`.
  - `crates/cvm-hv/src/elf_loader.rs`:
    - Adds `ElfError::Partition0RequiresMeasuredImage`.
    - Gates public `stage_elf_into_ram` and `load_elf_image` to reject `boot_info.partition_id == 0`, preventing unmeasured callers from bypassing `measured_p0`.
    - Exposes `pub(crate)` `stage_elf_into_ram_inner` and `load_elf_image_inner` exclusively for post-verification delegation from `measured_p0`.
  - `crates/cvm-hv/src/measured_p0.rs` (explicitly re-exported in `crates/cvm-hv/src/lib.rs`):
    - Zero-dependency pure safe FIPS 180-4 SHA-256 (`P0_IMAGE_DIGEST_LEN = 32`, `P0ImageDigest`, `sha256_digest`, constant-time `ct_eq_digest`).
    - `MEASURED_P0_SECTION` (`".rodata.p0_image"`), `MeasuredRegion` (`new`, `from_slice`, `start`, `end`, `len`, `is_empty`, `is_page_aligned`, `contains_region`, `overlaps`, `classify_slice`), and opaque/unforgeable `MeasuredP0Descriptor` (private `new`, `#[cfg(test)]`-only `from_static_slice`, `rodata_region`, `p0_region`, `expected_digest`, `verify_disjoint_from_ram`, `verify_p0_bytes`). Outside `#[cfg(test)]`, it can only be constructed from bare-metal linker-authenticated symbols.
    - `MeasuredP0Error` (`InvalidMeasuredRegion`, `RegionNotContained`, `EmptyImage`, `UnmeasuredSource`, `OutOfMeasuredBounds`, `DigestMismatch`, `WrongPartitionId`, `PartitionMap`, `OverlapsPartitionRam`, `Elf`) with `Display`, `core::error::Error`, `From<ElfError>`, `From<PartitionMapError>`, and `From<MeasuredP0Error> for HvStatus`.
    - Exclusive Partition 0 loaders reusing `HV09` and requiring `map: &StaticPartitionMap`: `stage_partition0_image`, `load_partition0_image` (also verifies destination `[slice_base_hpa, slice_base_hpa + boot_info.ram_len)` lies inside `map.p0_slice().hpa` and is disjoint from the measured source), and unified dispatcher `load_partition_image_checked` (enforces measured provenance + mandatory map disjointness + pinned SHA-256 digest for `partition_id == 0`, delegates `partition_id != 0` directly to `HV09::load_elf_image`).
    - Bare-metal (`x86_64-unknown-none`) linker helpers: `measured_p0_descriptor_from_linker(map, expected_digest)` and `embedded_p0_bytes_from_linker(map, expected_digest)` checking page alignment, `.rodata` containment, `.data`/`.bss` disjointness, and `StaticPartitionMap` `hv_reserved`/RAM isolation.
  - Host unit tests and `compile_fail` doctests cover NIST FIPS 180-4 SHA-256 vectors + constant-time comparison, `MeasuredRegion`/`MeasuredP0Descriptor` validation, unforgeability (`compile_fail` doctests rejecting `new`, `from_static_slice`, and struct literal construction), valid measured P0 load/map (W^X PTEs + read-only `BootInfo`) and stage, external byte-for-byte copy rejection (`UnmeasuredSource`), partial-overlap / out-of-bounds / empty slice rejection (`OutOfMeasuredBounds` / `EmptyImage`), tampered digest and malformed ELF rejection, `partition_id` gating (blocking direct `HV09` bypass and rejecting non-zero IDs in P0 loaders while delegating agents in `load_partition_image_checked`), mandatory `StaticPartitionMap` / destination-RAM overlap rejection (leaving RAM and page tables untouched), and `Display`/`HvStatus` mapping.
- Gotchas:
  - In `linker.ld`, `KEEP(*(.rodata.p0_image))` must appear **before** `*(.rodata .rodata.*)` because linker input-section matching is first-match-wins.
  - Because `load_elf_image` and `stage_elf_into_ram` now reject `boot_info.partition_id == 0`, callers constructing Partition 0 must obtain a `MeasuredP0Descriptor` from the embedded launch image (via `measured_p0_descriptor_from_linker` / `embedded_p0_bytes_from_linker` on bare metal) and call `load_partition0_image` / `stage_partition0_image` / `load_partition_image_checked`.
  - Wait for a real Partition 0 ELF blob to be linked into `.rodata.p0_image` (with its pinned build-time SHA-256 digest) in `IT07`/`IT08`; in the boot-smoke `cvm-hv` binary the section is intentionally empty (`__measured_p0_image_start == __measured_p0_image_end`).

## KM04

_Pending._

## IT07

_Pending._

## IT08

_Pending._
