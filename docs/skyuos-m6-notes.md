# SkyuOS Milestone M6 Notes

Shared implementation notes for Milestone M6 (*Confidential VMs*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV20

- Branch: `gemini/HV20-snp-boot-vc`
- Scope (`#![no_std]`, zero heap allocation, zero new dependencies, empty `Cargo.lock` diff):
  - `crates/cvm-hv/Cargo.toml`:
    - Added `default = ["tee"]` and `tee = []` (no new dependencies).
  - `crates/cvm-hv/src/exceptions.rs`:
    - Added `VcExceptionHook`, `VC_EXCEPTION_HOOK`, and `swap_vc_exception_hook` scoped exclusively to `#VC` (vector `29`) with mutable access to private-stack `ExceptionFrame` and `SavedExceptionGprs`.
    - Updated `cvm_hv_exception_dispatch_with_gprs` to take `saved_gprs_ptr: *mut SavedExceptionGprs` and dispatch `VC_EXCEPTION_HOOK` before `resolve_exception_with_gprs`.
    - Updated the bare-metal `global_asm!` resume tail to copy all 15 `SavedExceptionGprs` back to the IST stack strictly on `#VC` (vector `29`) and `STUB_ACTION_RESUME`, so `#VC` exits (`CPUID`, `IOIO IN`, `RDMSR`) return updated registers without altering `CS`/`RFLAGS`/`RSP`/`SS` or touching non-`#VC` resume paths.
  - `crates/cvm-hv/src/snp.rs` (`#[cfg(feature = "tee")]`, exported in `crates/cvm-hv/src/lib.rs`):
    - Safe `SnpHardwareOps` trait seam with bare-metal `BareMetalSnpOps` (`pvalidate`, `vmgexit`, `rdmsr`/`wrmsr`, volatile GHCB accesses) strictly under `#[cfg(all(target_arch = "x86_64", target_os = "none"))]`. `BareMetalSnpOps::uninitialized()` refuses `pvalidate`/`zeroize_range`/GHCB-page ops until initialized via `new(...)`. Zero `unsafe` in host builds and unit tests.
    - Runtime SEV-SNP detection (`detect_sev_snp`): checks `AuthenticAMD` and `CPUID 0x8000_001F` before reading `MSR_AMD64_SEV` (`0xC001_0131`), cleanly returning `SnpDetection::Inactive` on plain QEMU TCG / Intel hosts and rejecting inconsistent status or invalid C-bit positions (`!(32..52)`). Note: plain QEMU TCG verifies only the `Inactive` path and does **not** execute SNP hardware instructions (`PVALIDATE`/`VMGEXIT`/`#VC`).
    - Bounded 4 KiB / 2 MiB `PVALIDATE` walker (`pvalidate_private_range`, `validate_boot_private_ram`, `validate_boot_private_ram_if_snp`): shares a single global `max_ops` budget across `hv_reserved`, `pt_pool`, and all static partition slices while strictly skipping `L0_SWIOTLB` and any optional `pre_validated_launch_range` (avoiding `CF = 1` on firmware-measured launch pages), splits `2 MiB -> 512 × 4 KiB` on `PVALIDATE_FAIL_SIZEMISMATCH` (`6`), and fails closed on `PVALIDATE_FAIL_INPUT` (`1`), `CF = 1` (double-validate), unknown codes, or budget exhaustion.
    - GHCB v2 MSR protocol (`SEV_INFO_REQ`/`RESP` v2 negotiation + C-bit agreement, `CPUID_REQ`/`RESP` `0x004`/`0x005`, `SNP_GPA_REGISTER_REQ`/`RESP`, single-page `PAGE_STATE_CHANGE_REQ`/`RESP`, `TERMINATE_REQ`, saving/restoring `MSR_AMD64_SEV_ES_GHCB` around `vmgexit_msr`) and 4 KiB-aligned `GhcbPage` layout with compile-time `offset_of!`/`size_of!`/`align_of!` checks and `PSC` batch table (`MAX_PSC_ENTRIES = 253`, failing closed on partial progress).
    - Strict `L0_SWIOTLB` confinement (§3.3 Invariant 4): `verify_shared_range_in_swiotlb`, `register_ghcb_gpa`, `msr_page_state_change`, `submit_psc_batch` (also enforcing 2 MiB alignment, `cur_page == 0`, and zero reserved bits `63:57`), `transition_range_to_shared` (takes explicit `max_ops`), and `transition_range_to_private` reject any range outside `map.swiotlb` or overlapping `hv_reserved`, `pt_pool`, or partition slices. Share transitions zeroize -> `PVALIDATE(false)` -> `PSC(Shared)`; revocations run `PSC(Private)` -> `PVALIDATE(true)` -> zeroize (only after L0 loses access and memory is validated private, failing closed if zeroization fails).
    - `#VC` (vector `29`) handler on `IST_VC_VE` (`5`) with `install_vc_exception_hook`, `VcCoreState` atomic non-nested guard (never using `GSBASE`; terminates via `GHCB_MSR_TERMINATE_REQ` / diverging `BareMetalSnpOps::terminate_halt` on nested or uninitialized `#VC`), strict `frame.cs`/`frame.from_user` origin parity check (`OriginMismatch`), pre-`VMGEXIT` `validate_advance_rip`, strict exit-code allowlist (`CPUID` excluding leaf `0xD` which requires valid `XCR0`, `IOIO` limited to supervisor `DEBUG_EXIT_PORT` and `test-console`-gated COM1, `MSR` limited to supervisor `IA32_APIC_BASE` read and x2APIC `0x800..=0x83F`), validated `handle_mmio_vmgexit` against disjoint `MmioAllowlist` (`MmioAllowlistFull`/`InvalidMmioWindow`), single-read `GhcbResponseSnapshot` validation, `CPUID 0x8000_001F` anti-tamper checks (production `IT07` must serve `CPUID` and derive `c_bit_pos` from the PSP-validated SNP CPUID page), and GHCB zeroization after every `VMGEXIT`.
  - `crates/cvm-hv/src/bin/cvm-hv.rs`: runs non-invasive `detect_sev_snp` check under `#[cfg(feature = "tee")]` in `kmain64`, handling both `Inactive` (QEMU TCG) and `Active` (logs notice; full SNP bring-up completes in `IT07`).
- Follow-ups: `HV21` (SNP attestation reports via VMPCK over `SVM_VMGEXIT_GUEST_REQUEST`), `IT07` (PSP-validated SNP CPUID page + full launch-mode boot wiring), `HV43`/`HV45` (Verus proofs & Kani harnesses over `snp.rs`).

## HV21

_Pending._

## HV22

_Pending._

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
