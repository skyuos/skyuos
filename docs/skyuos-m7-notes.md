# SkyuOS Milestone M7 Notes

Shared implementation notes for Milestone M7 (*Verified and measured*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## FR40

- Branch: `gemini/FR40-ostd-hv-proofs`
- Scope:
  - `verify/verus/ostd_hv_frame.rs`: Model-level Verus ghost specification (**88 verified, 0 errors**, zero `assume`/`admit`/`external_body`, zero trigger warnings), wired into `scripts/run-verus.sh` alongside `smoke.rs`, `hv_disjointness.rs`, and `snapfs_pool_model.rs`:
    - Abstraction relation: `ShadowMapModel` is an unbounded logical map related to the bounded 256-slot runtime `ShadowMap` by subset refinement (`real_shadow ⊆ model`; when full, the runtime map drops inserts conservatively so `copy_*_user` faults). Mirrored constants are pinned against `hv-abi` by compile-time `const` assertions in `crates/ostd-hv/src/userspace.rs` (unused `USER_SHADOW_MAP_CAPACITY` removed from the Verus file).
    - Mapping confinement in Verus (`lemma_user_mapping_confined_to_untyped`, `ShadowMapModel::wf` preservation) is **model-level and conditional on `valid_for_split`**; enforcement on the real Rust code is discharged by the Kani harnesses over `validate_mmu_op`, `map_batch_with`, `map_untyped_with`, `protect_with`, and `unmap_with`.
    - `validate_copy_user_walk` models single-page chunking and cursor bounds only; `lemma_full_budget_batch_rounds` assumes full `min(remaining, 64)` chunks; `lemma_gpa_split_wf_satisfiable` (renamed from `theorem_fr40_end_to_end_example`) witnesses `GpaSplitModel::wf` satisfiability.
    1. Pairwise disjointness of `TypedMem`, `DmaArena`, and `UserSpace` GPA and identity-mapped VA (`VA == GPA <= USER_VA_LIMIT`) regions under `GpaSplitModel::from_segments`, `vcpu_shared_state` separation, mutual exclusivity of `gpa_in_*`, `dma_off_to_gpa` overflow/disjointness, and `MMU_BATCH_STAGING` confinement (`1536 <= 4096`).
    2. `MmuBatch` staging bounds (`batch_chunk_count <= 64 == MMU_WORK_BUDGET`), `staged_slot_byte_range` and `lemma_staged_word_bounds_and_alignment` (4-byte `AtomicU32` alignment, `<= 1536 <= 4096`, pairwise disjoint 24-byte slots), `mmu_batch_step` / `mmu_unmap_step` monotonicity and termination measure, and `lemma_full_budget_batch_rounds` (`ceil(n / 64)`).
    3. Bounds-checked `copy_user`: overflow-free `check_user_range_exec` (`<= USER_VA_LIMIT`), `lemma_page_floor_props`, `user_copy_chunk_exec` page-bounded chunks, `lemma_user_copy_chunk_confined_and_disjoint`, `untyped_offset_exec` equivalence, and `validate_copy_user_walk` loop termination.
  - `crates/ostd-hv/Cargo.toml`: Added `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` (no `Cargo.lock` change).
  - `crates/ostd-hv/src/layout.rs`: Extracted `pub(crate) fn from_validated_segments` (with defense-in-depth `ram_len` check) and exposed `checked_segment_end`, `ranges_overlap`, and `range_within` as `pub(crate)` so Kani verifies the real layout validation logic without unwinding `BootInfo`'s 3,448-byte `reserved1` scan.
  - `crates/ostd-hv/src/userspace.rs`:
    - Wired `#[cfg(kani)] #[path = "kani_harnesses.rs"] mod kani_proofs;`.
    - Kept public re-exported `USER_SHADOW_MAP_CAPACITY` unconditionally `256`; introduced crate-private `SHADOW_MAP_STORAGE_CAP` (`256` on host/bare-metal, `4` strictly under `#[cfg(kani)]`; `MMU_BATCH_STAGING_CAPACITY` remains `64` everywhere).
    - Added compile-time `const` drift guards pinning all mirrored `hv-abi` / `ostd-hv` constants referenced by `verify/verus/ostd_hv_frame.rs`.
    - Unrolled the fixed 6-word store loop in `stage_ops` and replaced `iter().take_while().count()` with an equivalent `while valid_prefix < count` loop in `map_batch_with` (zero behavior change).
    - Validated `Ok` `resume_vaddr` bounds and `PAGE_SIZE` alignment in `unmap_with` **before** `shadow.remove_range` (and mirrored the alignment check in `unmap_all_with`), returning `Err(FrameError::InvalidState)` without mutating the shadow map on unaligned/out-of-range hypervisor responses.
  - `crates/ostd-hv/src/kani_harnesses.rs`: 16 bounded Kani proof harnesses (wired into `scripts/run-kani.sh`):
    - `proof_gpa_split_from_validated_segments_disjoint_and_aligned`: **2.55s** (renamed from `from_boot_info`)
    - `proof_range_helpers_and_dma_off_to_gpa_overflow_safe`: **2.26s**
    - `proof_userspace_and_dma_from_raw_parts_bounds`: **2.42s** (symbolic `staging_cap`/`staging_dma_off`/`untyped_len`/`untyped_gpa` + `OstdDmaRegion::from_raw_parts` `dma_len`)
    - `proof_validate_mmu_op_and_batch_confinement`: **40.91s** (symbolic `MmuOp` through `validate_mmu_op` + `map_batch_with`, committed-prefix `ops[..done]` shadow equality)
    - `proof_map_untyped_and_protect_confinement`: **17.34s** (symbolic `asid`/`vaddr`/`gpa`/`prot`/`done` through `map_untyped_with` and `protect_with`)
    - `proof_unmap_with_removes_shadow_and_faults_copy`: **17.48s** (invalid unaligned `Ok` leaves shadow intact; partial/full `unmap_with` removes committed range and faults `copy_*_user`)
    - `proof_mmu_batch_caps_65_ops_at_64`: **7.02s**
    - `proof_mmu_batch_real_cap_64_on_65_ops`: **227.88s** (real `staging_cap = 64` + 65 valid ops asserting `cnt == 64`; exact 384-word staging buffer)
    - `proof_mmu_batch_validates_reported_done`: **35.57s**
    - `proof_map_batch_all_progress_monotonic`: **50.86s**
    - `proof_unmap_all_progress_monotonic`: **11.67s** (asserts `Err(FrameError::InvalidState)` and unchanged shadow on unaligned/out-of-range `Ok` `resume_vaddr`)
    - `proof_user_range_and_untyped_offset_overflow_free`: **4.74s**
    - `proof_validate_user_copy_range_permissions_and_disjointness`: **14.74s** (symbolic `entry_gpa`, `entry_asid`, `query_asid`, unmapped page 1)
    - `proof_copy_to_user_bounds_and_permissions`: **173.80s** (exact byte placement via `read_untyped`)
    - `proof_copy_from_user_bounds_and_permissions`: **119.97s** (exact seeded boundary round-trip)
    - `proof_ostd_dma_region_bounds_and_alignment`: **2.31s**
  - `scripts/run-verus.sh`, `scripts/run-kani.sh`, `docs/verification.md`: Registered `ostd_hv_frame.rs` and `ostd-hv` (preserving `FS40`'s `snapfs_pool_model.rs`).
- Verification (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`: OK (11 safe crates checked, 4 allowlisted, 83 `.rs` files scanned)
  - `cargo fmt --all -- --check`: OK
  - `cargo clippy --workspace --all-targets -- -D warnings`: OK
  - `cargo test --locked -p ostd-hv`: **39 unit + 1 doc-test passed, 0 failed**
  - `cargo check -p ostd-hv --target x86_64-unknown-none`: OK
  - `./scripts/run-verus.sh`: `smoke.rs` OK, `hv_disjointness.rs` (**72 verified, 0 errors**), `snapfs_pool_model.rs` (**68 verified, 0 errors**), `ostd_hv_frame.rs` (**88 verified, 0 errors**)
  - `cargo kani -p ostd-hv` (`Kani 0.68.0`, `CBMC 6.11.0`): **16 / 16 harnesses `VERIFICATION:- SUCCESSFUL`, 0 failures** (timings above measured individually under `load average ~2.1`; CI `verify` job runs the full `scripts/run-kani.sh` on dedicated runners)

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
