# SkyuOS Milestone M6 Notes

Shared implementation notes for Milestone M6 (*Confidential VMs*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## HV20

_Pending._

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
