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

- Branch: `gemini/HV22-tdx-boot-ve`
- Scope (`#![no_std]`, zero heap allocation, `Cargo.toml` / `Cargo.lock` / `exceptions.rs` untouched for clean parallel merge with `#122`):
  - `crates/cvm-hv/src/tdx.rs` (exported via `pub mod tdx;` and re-exports in `crates/cvm-hv/src/lib.rs`) + safe no-op `is_tdx_guest()` probe in `crates/cvm-hv/src/bin/cvm-hv.rs`:
    - **Detection, Boot Policy & `TDCALL` ABI (Intel TDX Module v1.5 / GHCI v1.5):**
      - `is_tdx_guest_with` checks `CPUID(0, 0).eax >= 0x21` before reading `CPUID(0x21, 0)` signature `"IntelTDX    "` (safe no-op returning `false` on plain QEMU TCG).
      - `tdx_boot_init` enforces `ATTRIBUTES.SEPT_VE_DISABLE == 1` (`MissingSeptVeDisable`) and `ATTRIBUTES.DEBUG == 0` (`DebugTdRejected`), validates `gpaw` in `{48, 52}` and `StaticPartitionMap` SWIOTLB disjointness, and accepts `hv_reserved`, `pt_pool`, and all active partition slices via `accept_private_range_strict` (failing closed on `TDX_PAGE_ALREADY_ACCEPTED`).
      - Host-testable `TdcallBackend` trait + `TdcallArgs` over `TDG.VP.INFO`, `TDG.VP.VEINFO.GET` (read once into private stack state), `TDG.MEM.PAGE.ACCEPT` (2 MiB -> `512 × 4 KiB` fallback on `TDX_PAGE_SIZE_MISMATCH`, bounded `TDX_OPERAND_BUSY` retries, `accept_private_range_strict` for boot/reclaim), and `TDG.VP.VMCALL` (`GetTdVmCallInfo`, `MapGPA`, `CPUID`, allowlisted `MSR`, validated `MMIO`, `test-console`-gated `IO`).
      - `HardwareTdcallBackend` is opaque (`pub(crate) const fn new()`) and enforces a strict leaf allowlist + `sanitize_vmcall_args` before invoking `cvm_hv_tdcall_raw` (zeroes `RBP`, saves/restores all callee-saved GPRs).
      - `sanitize_vmcall_args` restricts `RCX` to `TDVMCALL_ALLOWED_EXPOSE_MASK` (excludes `RAX`, `RCX`, `RSP`, `RBP`, and all `XMM0..15` bits) and explicitly zeroes every non-exposed GPR before `TDCALL`.
    - **Strict `L0_SWIOTLB` shared-GPA bit confinement (§3.3 Invariant 4 / `HV45`):**
      - `validate_map_gpa_request`, `map_gpa_range`, `map_swiotlb_to_shared`, and `reclaim_swiotlb_to_private` (strict re-accept) require `StaticPartitionMap` validity + SWIOTLB disjointness from `hv_reserved`, `pt_pool`, and all partition slices `R_0..=R_N`; reject non-SWIOTLB, partial-overlap, unaligned, empty, overflowing, and wrong-polarity GPAs; track consecutive **no-progress** `TDVMCALL_STATUS_RETRY` responses against `MAX_MAP_GPA_RETRIES = 64` while allowing legitimate chunked forward progress.
      - Level-aware page-table confinement validators `validate_private_pte`, `validate_pte_shared_bit_policy(pte, shared_bit, swiotlb, level)` (4 KiB and 2 MiB leaves only, rejecting `PTE_HUGE` at levels `3`/`4`, checking reserved bits `20:13`, masking `PAT` bit `12`, rejecting bits `>= shared_bit`), and bounded recursive `validate_private_page_table_tree` (validating `root_hpa` and non-zero/in-range intermediate child addresses).
    - **Non-nested `#VE` handler logic (vector `20`, `IST_VC_VE` / `IST5`, zero `GSBASE` reliance — not yet installed on live mutable hook):**
      - `VeNestingTracker` / `VeNestingGuard` (`[AtomicBool; MAX_CORES]`) fails closed on nested `#VE` without calling `TDG.VP.VEINFO.GET`.
      - `handle_ve_with_backend` validates vector `20`, `FAILED_VMENTRY == 0`, strict `from_user`/`CS` origin agreement (`OriginMismatch`), and per-exit `instr_len` (`1..=15`) + canonical `next_rip` strictly before `TDG.VP.VMCALL`. `MMIO` takes `access.instr_len` from `MmioAccessDecoder` (because TDX leaves `VEINFO` instruction length undefined on EPT-violation `#VE`).
      - `CPUID` pass-through is restricted to hypervisor leaves `0x4000_0000..=0x4FFF_FFFF`. `RDMSR`/`WRMSR` values returned from L0 are explicitly documented as **untrusted/unvalidated**. `IO` is denied without `test-console`; under `test-console`, `DEBUG_EXIT_PORT` requires exact `port == 0xF4 && size == 4`.
- Follow-ups (after `#122` merges):
  - Reuse `#122`'s mutable `VcExceptionHook` mechanism for vector `20` (`#VE`) so `handle_ve_with_backend` can write back emulated GPRs (`CPUID`, `RDMSR`, `IN`, `MMIO` read) on live hardware with a registered `VePolicy`. Currently `ve_exception_gprs_hook` fails closed (`FatalHvPanic`) on vector `20`.
  - Gate `tdx` behind `#122`'s `default = ["tee"]` feature flag if desired (kept un-gated here so `Cargo.toml` stays untouched).
  - Add unit test coverage / check for zeroizing reclaimed `L0_SWIOTLB` pages through private mapping after strict re-accept during live bounce-I/O integration (`IT08`).

## HV23

- Branch: `gemini/HV23-tdx-report-quote`
- Scope (`#![no_std]`, zero heap allocation, zero `unsafe`, `Cargo.toml` / `Cargo.lock` / `exceptions.rs` / `bin/cvm-hv.rs` untouched):
  - `crates/cvm-hv/src/tdx.rs`:
    - Added `TDG_MR_REPORT` (`4`) and `TDVMCALL_GET_QUOTE` (`0x10002`) constants.
    - Allowlisted `TDG_MR_REPORT` in bare-metal `HardwareTdcallBackend::tdcall`.
  - `crates/cvm-hv/src/tdx_report.rs` (exported via `pub mod tdx_report;` and re-exports in `crates/cvm-hv/src/lib.rs`):
    - **Strict Partition 0 only (§3.2, §8.1):** `check_partition0_only` rejects any `caller_partition_id != PARTITION0_ID` (`0`) or missing `PartitionKind::Partition0` entry with `TdxReportError::NotPartition0` (`HvStatus::Eperm`) before decoding request bytes, issuing any `TDCALL`, or touching `L0_SWIOTLB`.
    - **Domain-tagged `REPORT_DATA` (§8.1):** Zero-dependency pure-safe FIPS 180-4 `sha512_digest` + `compute_report_data` / `report_data_for_req` matching `crates/partition0-io/src/identity.rs` byte-for-byte (`SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)`).
    - **`TDG.MR.REPORT` (leaf `4`):** `tdg_mr_report` validates alignment (`TDREPORT_STRUCT` `1024`-B aligned, `REPORTDATA` `64`-B aligned), non-shared private GPA confinement inside `StaticPartitionMap::hv_reserved` (never `L0_SWIOTLB` or agent slices), non-overlap, bounded `TDX_OPERAND_BUSY` retries (`MAX_MR_REPORT_BUSY_RETRIES = 16`), constant-time verification of echoed `REPORTMACSTRUCT.REPORTDATA` (`[128..192]`), and mandatory scrub of both private staging GPAs and transient buffers on every exit path.
    - **`GetQuote` relay (`TDG.VP.VMCALL` `0x10002`, GHCI v1.5 §3.3):** `tdx_get_quote_with_sink` (shared streaming helper wrapped by `tdx_get_quote`) validates 4 KiB alignment, bounded size (`4 KiB..=64 KiB`), and strict confinement inside `StaticPartitionMap::swiotlb` (addressed with `shared_gpa_bit` set); re-zeros and re-stages canonical `req_hdr` + 1024-byte `TDREPORT_STRUCT` on every `TDVMCALL_STATUS_RETRY` attempt; performs single-pass stack header validation (`version == 1`, allowlisted `GET_QUOTE_*` status codes, non-zero bounded `out_len`); enforces bounded `TDVMCALL_STATUS_RETRY` (`8`) and `GET_QUOTE_IN_FLIGHT` (`64`) loops; quarantines the slot in `QuoteBounceState::InFlight` (skipping `zero_swiotlb`, rejecting subsequent calls with `QuoteSlotInFlight`/`Ebusy` until a later probe observes `hdr.status != GET_QUOTE_IN_FLIGHT` and scrubs cleanly); and scrubs the `L0_SWIOTLB` bounce buffer **before** returning `Ok` (failing closed on scrub errors while keeping the slot quarantined).
    - **`P0ExtensionHandler` wiring:** `handle_tdx_get_attestation_report` validates `L0_SWIOTLB` confinement and checks/reclaims `QuoteBounceState` **before** issuing `TDG.MR.REPORT`, streams quote bytes via `tdx_get_quote_with_sink`, and commits `AttestationRespHeader` to `p0_mem` only after `L0_SWIOTLB` scrubbing succeeds. `TdxReportExtHandler` wraps `inner: &'a mut E` (`E: P0ExtensionHandler + ?Sized`, defaulting to `NoP0Extension`) and delegates all non-`GetAttestationReport` calls so handlers compose cleanly in `p0_gate::dispatch_p0_call`.
  - Host unit tests cover NIST FIPS 180-4 SHA-512 vectors, domain-tagged `REPORT_DATA` separation (`P0KmsV1` vs `P0CoordV1`), agent rejection before `TDCALL`/`L0_SWIOTLB`, misaligned/shared/SWIOTLB/overlapping `TDG.MR.REPORT` buffers, `TDX_OPERAND_BUSY` retry, echoed `REPORTDATA` mismatch scrub, `GetQuote` confinement, `GET_QUOTE_IN_FLIGHT` polling, timeout-quarantine -> `Ebusy` -> late completion -> scrub & reclaim, hostile L0 tampering across `TDVMCALL_STATUS_RETRY`, invalid SWIOTLB short-circuit before `TDG.MR.REPORT`, `BounceScrubFailed` leaving no valid header in `p0_mem`, hostile L0 version/status/error/empty/oversized/timeout/scrub-failure cases, and `TdxReportExtHandler` dispatch + delegation.
- Follow-ups (`IT08`):
  - Wire `TdxReportExtHandler` with live bare-metal `PrivateTdcallMem`, `BounceMem`, and `HardwareTdcallBackend` inside `cvm-hv` once `IT08` runs on TDX hardware with a Quoting Enclave.
  - `test-console` stays disabled in confidential builds; `TDX` feature gating follows `#122` (`tee`).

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
