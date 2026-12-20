# SkyuOS Milestone M7 Notes

Shared implementation notes for Milestone M7 (*Verified and measured*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## FR40

- Branch: `gemini/FR40-ostd-hv-proofs`
- Scope:
  - `verify/verus/ostd_hv_frame.rs`: Standalone Verus model (**89 verified, 0 errors**, zero `assume`/`admit`, zero trigger warnings), wired into `scripts/run-verus.sh` alongside `smoke.rs`, `hv_disjointness.rs`, and `snapfs_pool_model.rs`:
    1. Pairwise disjointness of `TypedMem`, `DmaArena`, and `UserSpace` GPA and identity-mapped VA (`VA == GPA <= USER_VA_LIMIT`) regions under `GpaSplitModel::from_segments`, `vcpu_shared_state` separation, mutual exclusivity of `gpa_in_*` membership checks, `dma_off_to_gpa` overflow/disjointness, `MMU_BATCH_STAGING` confinement (`1536 <= 4096`), and `ShadowMapModel` confinement invariant preserved across `apply_op`, `apply_prefix`, and `remove_range`.
    2. `MmuBatch` staging bounds (`batch_chunk_count <= 64 == MMU_WORK_BUDGET`), `staged_slot_byte_range` and `lemma_staged_word_bounds_and_alignment` (4-byte `AtomicU32` alignment, `<= 1536 <= 4096`, pairwise disjoint 24-byte slots), `mmu_batch_step` / `mmu_unmap_step` monotonicity and termination measure, and `lemma_full_budget_batch_rounds` (`ceil(n / 64)`).
    3. Bounds-checked `copy_user`: overflow-free `check_user_range_exec` (`<= USER_VA_LIMIT`), `lemma_page_floor_props`, `user_copy_chunk_exec` page-bounded chunks, `lemma_user_copy_chunk_confined_and_disjoint` (strictly inside `user_untyped`, disjoint from `kernel_typed`/`dma_arena`/`vcpu_shared_state`, permission-sound), `untyped_offset_exec` equivalence, and `validate_copy_user_walk` loop termination.
  - `crates/ostd-hv/Cargo.toml`: Added `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` (no `Cargo.lock` change).
  - `crates/ostd-hv/src/layout.rs`: Extracted `pub(crate) fn from_validated_segments` (with defense-in-depth `ram_len` check) and exposed `checked_segment_end`, `ranges_overlap`, and `range_within` as `pub(crate)` so Kani verifies the real layout validation logic without unwinding `BootInfo`'s 3,448-byte `reserved1` scan.
  - `crates/ostd-hv/src/userspace.rs`:
    - Wired `#[cfg(kani)] #[path = "kani_harnesses.rs"] mod kani_proofs;`.
    - Bounded `USER_SHADOW_MAP_CAPACITY` to `4` strictly under `#[cfg(kani)]` (remains `256` on all host/bare-metal builds; `MMU_BATCH_STAGING_CAPACITY` remains `64` everywhere) so CBMC verifies the real `ShadowMap` and `copy_*_user` paths without 256× unroll blowup.
    - Unrolled the fixed 6-word store loop in `stage_ops` and replaced `iter().take_while().count()` with an equivalent `while valid_prefix < count` loop in `map_batch_with` (zero behavior change; eliminates CBMC `TakeWhile::try_fold` adapter overhead).
  - `crates/ostd-hv/src/kani_harnesses.rs`: 11 bounded Kani proof harnesses (wired into `scripts/run-kani.sh`):
    - `proof_gpa_split_from_boot_info_disjoint_and_aligned`: 0 / 99 failed, **2.44s**
    - `proof_range_helpers_and_dma_off_to_gpa_overflow_safe`: 0 / 168 failed, **2.26s**
    - `proof_mmu_batch_caps_65_ops_at_64`: 0 / 961 failed (21 unreachable), **7.02s**
    - `proof_mmu_batch_validates_reported_done`: 0 / 839 failed (2 unreachable), **35.57s**
    - `proof_map_batch_all_progress_monotonic`: 0 / 936 failed (6 unreachable), **50.86s**
    - `proof_unmap_all_progress_monotonic`: 0 / 545 failed (2 unreachable), **10.08s**
    - `proof_user_range_and_untyped_offset_overflow_free`: 0 / 279 failed (1 unreachable), **4.74s**
    - `proof_validate_user_copy_range_permissions_and_disjointness`: 0 / 353 failed (1 unreachable), **13.28s**
    - `proof_copy_to_user_bounds_and_permissions`: 0 / 502 failed (1 unreachable), **64.42s**
    - `proof_copy_from_user_bounds_and_permissions`: 0 / 497 failed (1 unreachable), **70.75s**
    - `proof_ostd_dma_region_bounds_and_alignment`: 0 / 376 failed (1 unreachable), **2.31s**
  - `scripts/run-verus.sh`, `scripts/run-kani.sh`, `docs/verification.md`: Registered `ostd_hv_frame.rs` and `ostd-hv` (preserving `FS40`'s `snapfs_pool_model.rs` after merging `origin/main`).
- Finding noted (no behavioral change in `FR40`):
  - `proof_unmap_all_progress_monotonic` surfaced that if the hypervisor returns an unaligned intermediate `resume_vaddr` inside `(cur, end)` with `HvStatus::Ok`, `unmap_all_with` accepts step 1 and fails step 2 with `Err(FrameError::Unaligned)` rather than `Err(FrameError::InvalidState)`. Harness asserts `Err(FrameError::Unaligned)` for that exact case; left production `unmap_all_with` error mapping unchanged.
- Verification (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`: OK (11 safe crates checked, 4 allowlisted, 83 `.rs` files scanned)
  - `cargo fmt --all -- --check`: OK
  - `cargo clippy --workspace --all-targets -- -D warnings`: OK
  - `cargo test -p ostd-hv`: **39 unit + 1 doc-test passed, 0 failed**
  - `cargo check -p ostd-hv --target x86_64-unknown-none`: OK
  - `./scripts/run-verus.sh`: `smoke.rs` OK, `hv_disjointness.rs` (**72 verified, 0 errors**), `snapfs_pool_model.rs` (**68 verified, 0 errors**), `ostd_hv_frame.rs` (**89 verified, 0 errors**)
  - `cargo kani -p ostd-hv --output-format terse` (`Kani 0.68.0`, `CBMC 6.11.0`): **11 / 11 harnesses `VERIFICATION:- SUCCESSFUL`, 0 failures** (~263.7s sum of CBMC times)

## FS41

_Pending._

## FS42

_Pending._

## FS43

_Pending._

## VG40

- Branch: `gemini/VG40-kani-ring-harnesses`
- Scope:
  - `crates/virtio-guest/Cargo.toml`: Added `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` matching `hv-abi` and `docs/verification.md`. Crate stays `#![no_std]` and `#![forbid(unsafe_code)]`.
  - `crates/virtio-guest/src/split_ring.rs`: Wired `#[cfg(kani)] #[path = "kani_harnesses.rs"] mod kani_proofs;` (2 lines; host and bare-metal builds completely unaffected).
  - `crates/virtio-guest/src/kani_harnesses.rs`: 10 bounded Kani proof harnesses (with zero-`unsafe` `#![no_std]` `KaniDma` asserting strict intra-slot bounds and alignment on every DMA access, plus symbolic hostile `used.idx` / `used_elem.id` / `used_elem.len`):
    - `proof_new_initializes_valid_free_list`: 0 / 148 failed (1 unreachable), **7.23s** — `SplitRing::new` rejects unaligned/overflowing bases and initializes exact acyclic `0 -> 1 -> ... -> 255 -> CHAIN_END` free list and clean bitmaps/counters.
    - `proof_ring_slot_mask_and_desc_offset_bounds`: 0 / 186 failed (4 unreachable), **2.19s** — `idx & 0xFF < 256` matches `idx % 256`; `desc_offset` accepts strictly `idx < 256` inside `[DESC_TABLE_OFFSET, DESC_TABLE_OFFSET + DESC_TABLE_SIZE)`; `read_avail_ring_entry` stays in bounds and 2-byte aligned; `is_in_use`/`is_in_flight`/`is_published` reject out-of-range indices without panicking.
    - `proof_free_desc_rejects_invalid_double_free_and_in_flight`: 0 / 576 failed, **5.11s** — inductive step for `free_desc(idx: u16)` rejects `>= 256`, already-free (`DoubleFree`), and `in_flight` (`DescriptorInFlight`) without mutating state; immediate second free returns `DoubleFree`.
    - `proof_alloc_desc_inductive_safety`: 0 / 242 failed (1 unreachable), **2.75s** — inductive step for `alloc_desc()` returns `QueueFull` iff exhausted; otherwise returns `< 256`, unlinks from free list, sets `in_use`, and prevents duplicates.
    - `proof_alloc_free_sequence_conservation_and_no_duplicates`: 0 / 418 failed (1 unreachable), **15.77s** — 4 arbitrary symbolic `alloc_desc`/`free_desc(sym_idx)` steps maintain `free_count + allocated == 256`, reject invalid/duplicate frees cleanly, and draining 4 entries from the free list yields strictly distinct indices `< 256`.
    - `proof_write_desc_index_and_state_validation`: 0 / 605 failed (1 unreachable), **3.70s** — arbitrary `idx: u16` and symbolic `Desc` reject out-of-range `idx`, unallocated, in-flight, and out-of-range `next` when `VRING_DESC_F_NEXT` is set; shadow `chain_next` stays `CHAIN_END` or `< 256`.
    - `proof_push_avail_and_pop_used_hostile_dma`: 0 / 1387 failed (3 unreachable), **19.24s** — `push_avail` writes strictly to `avail.ring[avail_idx & 0xFF]`, rejects double-push and freeing in-flight head; `pop_used` against arbitrary symbolic `used.idx`/`id`/`len` rejects forward/backward `used.idx` jumps, `id >= 256`, and unpublished `id`, and allows freeing a completed head strictly once.
    - `proof_push_avail_rejects_invalid_and_free_heads`: 0 / 706 failed (18 unreachable), **3.32s** — `push_avail` rejects any out-of-range or unallocated head without mutating ring state.
    - `proof_alloc_chain_and_free_chain_safety`: 0 / 1046 failed (2 unreachable), **31.04s** — rejects `0`/`QUEUE_SIZE + 1` chain lengths and out-of-range `free_chain` heads; symbolic valid chain lengths `1..=2` return distinct indices `< 256`, free cleanly once, and return `DoubleFree` on second `free_chain`.
    - `proof_free_chain_rejects_cycle_and_in_flight`: 0 / 1236 failed (6 unreachable), **31.63s** — rejects shadow cycles (`DescriptorCycle`), links into free slots (`DoubleFree`), and in-flight chains/heads/non-heads (`DescriptorInFlight`) without mutating `free_count` or ownership.
  - `scripts/run-kani.sh`: Added `"virtio-guest"` to `KANI_PACKAGES` (`.github/workflows/verify.yml` already invokes `./scripts/run-kani.sh`, so no workflow YAML edit was needed).
  - `docs/verification.md`: Listed `virtio-guest` under the Kani checks summary.
- Verification runtime (`Kani Rust Verifier 0.68.0`, `CBMC 6.11.0`, `CARGO_BUILD_JOBS=2`):
  - `cargo kani -p virtio-guest --output-format terse`: **10 / 10 harnesses `VERIFICATION:- SUCCESSFUL`, 0 failures** (~122.0s sum of CBMC verification times; 2m32.5s wall clock including compilation).
- Gotchas:
  - Post-init harnesses use a `const INITIAL_FREE_LIST` helper (`fresh_ring`) matching `SplitRing::new` (verified by `proof_new_initializes_valid_free_list`) so CBMC does not re-unwind the 255-iteration init loop inside every harness, keeping runtime tight for CI.

## VG41

_Pending._

## HV41

_Pending._

## HV42

_Pending._

## HV43

_Pending._

## HV44

_Pending._

## HV45

_Pending._

## HV46

_Pending._

## IO08

_Pending._

## IO40

_Pending._

## IO41

_Pending._

## IO42

_Pending._

## NET40

_Pending._

## LX40

_Pending._

## IT09

_Pending._
