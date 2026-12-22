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
    - Validated `Ok` `resume_vaddr` bounds and `PAGE_SIZE` alignment in `unmap_with` **before** `shadow.remove_range` (and mirrored the alignment check in `unmap_all_with`), returning `Err(FrameError::InvalidState)` without mutating the shadow map on unaligned/out-of-range hypervisor responses; documented the conservative non-`Ok` `remove_range` path and added a unit test for `Ok` with `resume_vaddr == vaddr`.
  - `crates/ostd-hv/src/kani_harnesses.rs`: 16 bounded Kani proof harnesses (wired into `scripts/run-kani.sh`):
    - `proof_gpa_split_from_validated_segments_disjoint_and_aligned` (renamed from `from_boot_info`)
    - `proof_range_helpers_and_dma_off_to_gpa_overflow_safe`
    - `proof_userspace_and_dma_from_raw_parts_bounds` (384-word staging buffer matching cap-64 `SAFETY` contract; symbolic `staging_cap`/`staging_dma_off`/`untyped_len`/`untyped_gpa` + `OstdDmaRegion::from_raw_parts` `dma_len`)
    - `proof_validate_mmu_op_and_batch_confinement` (symbolic `MmuOp`, symbolic batch kind `Map`/`Protect`/`Unmap` and return status `Ok`/`Enomem`, decodes staged bytes via raw `u32` pointer inside closure asserting equality with `ops[i]` and confinement, verifies committed-prefix `ops[..done]` shadow state)
    - `proof_map_untyped_and_protect_confinement` (symbolic `asid`/`vaddr`/`gpa`/`prot`/`done` through `map_untyped_with` and `protect_with`, decodes staged op `0` in `protect_with` asserting `MmuOp::protect(vaddr, gpa, prot)`)
    - `proof_unmap_with_removes_shadow_and_faults_copy` (invalid unaligned `Ok` leaves shadow intact; partial/full `unmap_with` removes committed range and faults `copy_*_user`)
    - `proof_mmu_batch_caps_65_ops_at_64`
    - `proof_mmu_batch_real_cap_64_on_65_ops` (real `staging_cap = 64` + 65 valid ops asserting `cnt == 64`; exact 384-word staging buffer)
    - `proof_mmu_batch_validates_reported_done`
    - `proof_map_batch_all_progress_monotonic`
    - `proof_unmap_all_progress_monotonic` (asserts `Err(FrameError::InvalidState)` and unchanged shadow on unaligned/out-of-range `Ok` `resume_vaddr`)
    - `proof_user_range_and_untyped_offset_overflow_free`
    - `proof_validate_user_copy_range_permissions_and_disjointness` (symbolic `entry_gpa`, `entry_asid`, `query_asid`, unmapped page 1)
    - `proof_copy_to_user_bounds_and_permissions` (bounded domain `delta <= 1, len <= 2`; checks every written byte via `read_untyped`)
    - `proof_copy_from_user_bounds_and_permissions` (bounded domain `delta <= 1, len <= 2`; seeds 3 sentinel bytes `[0x11, 0x22, 0x33]` and checks every read byte including `delta == 0, len == 2`)
    - `proof_ostd_dma_region_bounds_and_alignment`
  - `scripts/run-verus.sh`, `scripts/run-kani.sh`, `docs/verification.md`: Registered `ostd_hv_frame.rs` and `ostd-hv` (preserving `FS40`'s `snapfs_pool_model.rs` and `VG41`'s `virtio_ring_progress.rs`).
- Verification (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`: OK
  - `cargo fmt --all -- --check`: OK
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`: OK
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`: OK
  - `cargo test --locked -p ostd-hv --features test-util`: **39 unit + 2 doc-tests passed, 0 failed**
  - `cargo check --locked -p ostd-hv --target x86_64-unknown-none`: OK
  - `./scripts/run-verus.sh`: `smoke.rs` OK, `hv_disjointness.rs` (**72 verified, 0 errors**), `snapfs_pool_model.rs` (**68 verified, 0 errors**), `virtio_ring_progress.rs` (**100 verified, 0 errors**), `ostd_hv_frame.rs` (**88 verified, 0 errors**)
  - `cargo kani -p ostd-hv` (`Kani 0.68.0`, `CBMC 6.11.0`): **16 / 16 harnesses `VERIFICATION:- SUCCESSFUL`, 0 failures** (CI `verify` job runs the full `scripts/run-kani.sh` suite on dedicated runners; `proof_mmu_batch_real_cap_64_on_65_ops` and `copy_*_user` dominate runtime)

## FS41

- Branch: `gemini/FS41-proof-block-conservation`
- Scope: standalone Verus proof [`verify/verus/snapfs_block_conservation.rs`](../verify/verus/snapfs_block_conservation.rs) (**duplicates and specializes** `FS40`'s `verify/verus/snapfs_pool_model.rs` rather than importing it directly), wired into `scripts/run-verus.sh` and `docs/verification.md`. Zero `Cargo.toml` / `Cargo.lock` changes; zero production edits in `crates/snapfs-core`. Zero `assume`, `admit`, `external_body`, or `axiom` items.
- Mirrored `snapfs-core` commit: `e6121f33f082b338f420cd4bf2fe8f90378232d6`.
  - Mirrored constants: `UBERBLOCK_RING_SLOTS = 32` (`uberblock.rs:11`), `DEFAULT_LOG_BLOCKS = 2048` (`uberblock.rs:14`), `MIN_LOG_BLOCKS = 4` (`uberblock.rs:17`), `MIN_DATA_BLOCKS = 64` (`uberblock.rs:20`), `MAX_SNAPSHOTS = 16` (`uberblock.rs:29`), `MAX_SEND_HOLDS = 2` (`holds.rs:37`).
- Addressed Fable review `7930626994`:
  1. **P1 (durable snapshot/deadlist protection & general restart):** Added `snapshots: Seq<SnapshotInfo>` to `OnDiskPartition` and shared `snapshots_wf_for` / `durable_snapshots_wf()`. Strengthened `PoolState::wf()` (`roots_safe_wf()`) with `recovery_root_blocks =~= durable_on_disk.live_reachable`, `(durable_on_disk.live_reachable ∪ durable_on_disk.deadlist_union()).disjoint(allocatable)`, and durable-TXG exclusion from `deferred_free[k]` (`k <= durable_txg`) and `held_for_send` (`held_freeing_txg[b] <= durable_txg`). Updated `step_restart` to restore `s.durable_on_disk.snapshots` (not working `s.snapshots`) and proved `theorem_restart_reclaims_all_free_zero_leaks` for **any** `s.wf()` state (dropping `at_commit_boundary`). Extended `theorem_no_premature_reuse` to cover `durable_on_disk.live_reachable`, `durable_on_disk.deadlist_union()`, and `durable_on_disk.snapshots[j].root_blocks`. Added `witness_delete_snapshot_crash_before_commit_recovers_snapshot`.
  2. **P2-1 (`Step`/`next`/`reachable`):** Added `enum Step` (13 variants including `Step::RollbackAll`), `step_enabled`, `step_apply`, `next`, `reachable_in`, `reachable`, `lemma_step_preserves_wf`, `lemma_next_preserves_wf`, `lemma_reachable_wf`, `theorem_reachable_exact_conservation`, `theorem_reachable_no_premature_reuse`, and `iterate_commit` / `lemma_iterate_commit_reachable` (removing `step_set_txg`). Restated all 7 witnesses over `reachable(layout, s)`.
  3. **P2-2/P2-3/P2-4 (honest correspondence, drift guard, scope limits):** Updated file header to say "duplicates and specializes", recorded exact commit SHA and constants, added `Step::RollbackAll` identity stutter, dropped the false "tree-node sets" claim (model checks deadlist entry sets only), and documented all divergences/omissions below.
  4. **P2-5 (order-sensitive hold properties):** Added `theorem_demotion_strictly_older_hold` (when releasing the newest covering hold, any demoted block moves strictly to an older covering hold within `[birth_txg, held_freeing_txg)`) and `witness_revoke_oldest_alone_frees_zero` (revoking empty oldest `H_90` alone frees 0 blocks; revoking `H_95` next drains `bp_80`).
  5. **Nits:** Hoisted `if`-bodied `Map::new` closures into `insert_by_key_bucket`, `held_ft_value`, and `map_bucket_or_empty`, and documented `release.rs:729`'s conservative tracker `durable_txg`. Note: Z3 still prints 18 `WARNING: 'if' cannot be used in patterns.` lines from Verus-generated SMT2 (0 Verus trigger notes).
- **Explicit scope limits:**
  - Model-level correspondence is by inspection (matching `HV40`/`FS40`/`VG41`); no automated refinement binds ghost specs to Rust MIR.
  - Cross-snapshot deadlist disjointness covers **entry sets only** (`map_sets_pairwise_disjoint(deadlists)`). Deadlist tree-node blocks freed by Rule 2 are not modeled separately.
  - `step_create_snapshot` updates `durable_on_disk.deadlists` and `durable_on_disk.snapshots` directly from `at_commit_boundary()`, whereas `Pool::create_snapshot` (`txg.rs:643`) only stages the slot until the next commit and permits a dirty open TXG.
  - Real `Pool` batches frees in `pending_freed` and routes them after barrier #2 (`txg.rs:1931-1980`); this model routes each free eagerly.
  - Old `alloc_tree` blocks go straight to `DeferredFree` with no hold hook (`txg.rs:1931`); `Step::ReleaseLiveBlock { snap_gated: false }` consults the hold hook.
  - The public `Pool::commit_txg` path (`txg.rs:1140`) does not consult holds; this model models the hold-aware release/commit path.
  - Hold release uses the pool's `durable_txg`; `ReleaseTracker` uses its own possibly stale `durable_txg` (`release.rs:729`), which is strictly more conservative.
  - Reserve/pressure stop conditions (`enforce_hold_reserve`, `reclaim_for_allocation`, `prepare_write`) are not modeled — only oldest-to-newest revocation order and full draining are modeled.
  - Not modeled: `PoolAllocator::persist` `NoSpace` and `FS10`/`FS11` headroom contract, `VolumeState::Failed`, deadlist tree-node blocks freed by Rule 2, `FS05` rewind guard, byte-level codecs (`SKYUEX01`/`SKYUDL01`), four-phase commit crash atomicity (`FS42`), and logical-digest `send`/`recv` equivalence (`FS43`).
  - `theorem_exact_five_way_partition`, `theorem_exact_block_conservation`, and `theorem_no_premature_reuse` unpack `PoolState::wf()`; their safety weight comes from `lemma_reachable_wf` inductive preservation across all `Step` transitions.
- Verification (`Verus 0.2026.12.13.c2ee748`):
  - `python3 scripts/check-unsafe.py` -> OK (11 safe crates checked, 4 allowlisted, 87 `.rs` files scanned)
  - `cargo fmt --all -- --check` -> OK
  - `./scripts/run-verus.sh` -> all 5 files passed: `smoke.rs` (`1 verified, 0 errors`), `hv_disjointness.rs` (`72 verified, 0 errors`), `snapfs_pool_model.rs` (`68 verified, 0 errors`), `snapfs_block_conservation.rs` (`79 verified, 0 errors`, 0 Verus trigger notes, 18 Z3 `'if' cannot be used in patterns.` warnings from Verus-generated SMT2, 0 `assume`/`admit`/`external_body`/`axiom`), `virtio_ring_progress.rs` (`100 verified, 0 errors`).

## FS42

- Branch: `gemini/FS42-proof-crash-atomicity`
- Scope:
  - `verify/verus/snapfs_crash_atomicity.rs`: Standalone model-level Verus proof (**105 verified, 0 errors**, zero warnings, zero trigger notes, zero `assume` / `admit` / `external_body` / `axiom`; mirrors `55c38901c39153cb8c0556f6cd7b7a546a39dda5`, duplicates `PoolLayout` helpers rather than extending `snapfs_pool_model.rs`).
    - **Section 1 (Constants, `PoolLayout`, modular ring arithmetic):** 32-slot uberblock ring layout, `ring_add`, `lemma_next_txg_slot_ne`, `lemma_ring_add_eval`, `lemma_ring_add_assoc` (via `vstd::arithmetic::div_mod`), `lemma_ring_add_inj`. Dead `PoolLayout` helpers removed (`is_data_block` kept and enforced in `BeginTxgWriteData`).
    - **Section 2 (Uberblock rings & rewind guard):** Opaque `spec_scan_one_ring`, `spec_open_newest_uberblock`, `spec_open_newest_uberblock_min_txg`, `lemma_scan_one_ring_sound`, `lemma_open_newest_uberblock_sound`, O(1) `lemma_open_newest_uberblock_eq`, and `lemma_open_newest_uberblock_rejects_rewind` (wired into `Step::StartRecovery { min_txg }`).
    - **Section 3 (Intent-log replay spec, `append_group`, locality):** Odd-`log_blocks` half-ring parity (`2 * len_blocks <= log_blocks + 1`), `spec_tail_blocked_at` (key/header/tail predicate independent of `used_blocks` and `min_txg`), `spec_decode_one_record` (incl. `expected_seq < u64::MAX`), `spec_replay_from`, `lemma_replay_from_sound`, `lemma_replay_from_blocks_eq_sum`, `lemma_replay_ignores_after_first_invalid` (invoked in witness (d)), opaque `sum_len_blocks` + `ops_txg_mono`/`ops_txg_mono_range`, `group_wf`, `lemma_group_slot_unique`, `lemma_group_slots_disjoint_from_active`, and `lemma_replay_exact_prefix`.
    - **Section 4 (Unified state machine):** Single `enum Step` with `!s.failed` guarding all mutating steps: four-phase TXG commit (`BeginTxgWriteData` with `is_data_block` & `dur_data_blocks` disjointness and **no** `!key_committed` deadlock guard; `FlushBarrier1`, `WriteUbPrimary`, `WriteUbMirror`, `FlushBarrier2`), coalesced `BeginLogAppendGroup` / `FlushLogAppend`, `BeginZeroFreeRing` / `FlushZeroFreeRing`, unrestricted `HostileFreeSlotWrite` (no `key_committed` guard), `IoFailLatch`, `PowerLossCrash` (per-block `Set<nat>` persisted/torn masks for log groups and ring zeroing, `Set<BlockId>` partial subset for data blocks, independent keep/drop/tear per uberblock slot), and stepwise recovery (`StartRecovery { min_txg }` / `ReplayStep` / `ReplayFinish` / `FinishRecoveryRemount`).
    - **Section 5 (Inductive invariant):** `state_wf` + `replay_phase_wf`, `lemma_ring_zeroed_implies_empty`, `lemma_tail_blocked_after_non_forging_write`, `lemma_init_wf`, `lemma_crashed_replay_matches_target`, modular per-step helpers (`lemma_step_flush_barrier2_wf`, `lemma_step_flush_log_append_wf`, `lemma_step_power_loss_crash_wf`, `lemma_step_finish_remount_wf`), composed `lemma_next_step_preserves_wf`, and `lemma_next_preserves_wf`.
    - **Section 6 (Four theorems & witnesses `(a)`–`(i)`):** `theorem_trace_safety`, `theorem_atomic_uberblock_recovery`, `theorem_exactly_once_replay` (accurate prefix semantics for coalesced `append_group`), `theorem_monotone_commit`, `theorem_failed_latch_freezes_state`, plus `lemma_odd_log_blocks_half_ring_parity` and witnesses covering mid-TXG rollback (a), pre- and post-Barrier-2 UB-flushed recovery (b)/(c), hostile wrong-key tail + `lemma_replay_ignores_after_first_invalid` + mid-replay recrash (d), out-of-order wrapped `append_group` + partial-group prefix (e), full post-recovery checkpoint under `!key_committed` -> zero ring -> key rotation `new_key: Some` -> append (f), full-ring checkpoint + wrap `3 -> 0` (g), `IoFailLatch` freeze (h), and standalone `StaleTxg` defense-in-depth witness (i).
  - `scripts/run-verus.sh`: Added `"verify/verus/snapfs_crash_atomicity.rs"` to `VERUS_FILES`.
  - `docs/verification.md`: Listed `verify/verus/snapfs_crash_atomicity.rs` under Verus proofs.
- **Explicit scope limits:**
  - Abstracted cryptography (`checksum_valid` booleans and unforgeable `key: u64` tags) and opaque `Set<BlockId>` / `LogicalOp` footprints (`Create` handle replay in `objset.rs` outside scope).
  - CoW non-reuse composition depends on `FS41` (`snapfs_block_conservation.rs`).
  - Mirror-redundancy scope limit: single-ring media loss after commit is not modeled (`state_wf` requires `primary || mirror` after a partial-ring crash remount).
  - Data-block tearing: `PowerLossCrash` models per-block `Set<BlockId>` subsets, not byte-level partial writes within a 4 KiB data block.
  - `StaleTxg` is defense-in-depth at the replay-scanner layer (demonstrated standalone by witness (i)).
  - Model-level correspondence by inspection; no automated refinement or drift guard to `crates/snapfs-core`.
  - Non-overflowing counters (`committed_txg < u64::MAX - 1`, group seq bounds); safety only (no liveness).
  - 11 explicit `#[verifier::rlimit(...)]` attributes (`20`–`50`, max `50`); zero CLI flags required.
- Crate invariants: zero `Cargo.toml` / `Cargo.lock` or `crates/snapfs-core` changes.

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

- Branch: `gemini/VG41-verus-ring-progress`
- Scope:
  - `verify/verus/virtio_ring_progress.rs`: Standalone model-level Verus proof (**100 verified, 0 errors**, zero trigger warnings, zero `assume` / `admit` / `external_body` / `axiom`), mirroring `crates/virtio-guest/src/{split_ring.rs,event_idx.rs}`, `crates/partition0-io/src/poll_sleep.rs`, and `docs/skyuos-design.md` §4.3 & §7.1 (correspondence to Rust source is by inspection, matching `HV40`/`FS40`):
    - **Part 1 — Wrapping `u16` arithmetic, slot masking, and `EVENT_IDX` soundness:** `lemma_ring_mask_eq_mod` (`(idx & 0xFF) == (idx % 256) < 256`), `lemma_need_event_same_idx`, `lemma_need_event_single_step`, `lemma_need_event_iff_interval_contains`, `lemma_saturated_check_never_drops_event` (`VG02`'s `unchecked_avail_pushes` saturation at `FULL_IDX_WRAP = 65_536`), `lemma_wraparound_examples`, and `lemma_batched_prefix_still_notifies` (if a device consumes a prefix `L <= dev_seen < total_pushes`, `saturated || need_event(dev_seen, total_pushes, L)` still returns `true`).
    - **Part 2 — Split-ring free-list invariants, chain ownership, and progress (`RingState`):** Full structural invariant `wf` (with `wf_chains`, opaque `seq_no_dups_u16`, and opaque `free_seq_linked` to keep SMT fast and loop-free) covering `free_count + count_true(in_use) == 256`, `published ⊆ in_flight ⊆ in_use`, acyclic duplicate-free LIFO free list and pairwise-disjoint multi-descriptor active chains (`1..=256`). Proves `lemma_conservation_bounds`, `lemma_new_wf`, `lemma_reset_wf` (`spec_reset`), `lemma_alloc_desc_preserves_wf`, `lemma_free_desc_preserves_wf`, `lemma_write_desc_preserves_wf` (`spec_write_desc`), `lemma_valid_private_chain_unique`, `lemma_push_avail_preserves_wf`, `lemma_pop_used_preserves_wf` (rejecting hostile `used.idx` / `raw_id`), `lemma_free_chain_preserves_wf` (`spec_free_chain`, reverse LIFO order), `lemma_ring_progress_guarantee`, `lemma_full_single_desc_cycle_progress`, `lemma_full_two_desc_chain_cycle_progress`, and `lemma_publish_notify_sound`.
    - **Part 3 — No-lost-wakeup safety protocol (per-variable store-buffered model, §7.1):** `lemma_publish_bridges_to_guest_should_notify` links Part 2 directly to `guest_should_notify`. Discrete interleaving state machine (`WakeupState`, 17 `WakeupAction` transitions) covering guest publish (`avail.ring` -> `MFENCE` -> `avail.idx` -> `MFENCE` -> `used.avail_event` -> `DmaNotify`: atomic `pending_events`, `MFENCE`, read `poll_active`, send IPI if `0`), nondeterministic store-buffer flushes, and the device's 5-step poll-to-sleep transition. Proves `lemma_wakeup_init_inv`, `lemma_wakeup_step_preserves_inv`, `lemma_no_lost_wakeup_terminal`, and `lemma_single_desc_poll_to_sleep_no_lost_wakeup` (plus `avail.ring` visibility before `avail.idx` observation).
    - **Part 4 — Multi-queue worker refinement:** Full per-queue Step 2a arming loop (`armed_q[q]`) and Step 4 re-check loop (`rechecked_q[q]`) over `num_queues >= 1` queues (`MultiQueueWorkerState`, `MultiQueueAction`, `multi_queue_step`, `project_target`), proving `lemma_multi_queue_init_inv`, `lemma_multi_queue_step_preserves_inv` (by simulation onto `wakeup_step` with stuttering on non-target queues), and `lemma_multi_queue_no_lost_wakeup`.
    - **Part 5 — Symmetric completion / `used_event` mirror (§7.1):** Store-buffered `CompletionWakeupState` proving `lemma_completion_init_inv`, `lemma_completion_step_preserves_inv`, and `lemma_completion_no_lost_wakeup`.
    - **Part 6 — Reachability closure, positive witness, and real unfenced counterexample trace:** `reachable_wakeup_in` / `lemma_reachable_wakeup_inv` (inductive closure from init + steps), `lemma_valid_halt_with_ipi_witness` (13-step fenced trace reaching `DHalted` with `ipi_sent == true`), and `unfenced_wakeup_step` / `reachable_unfenced_in` / `lemma_unfenced_counterexample_loses_wakeup` (9-step concrete trace from `0xFFFF`, stale `avail_event = 4`, reaching `GDone { notified: false }` AND `DHalted` with `!ipi_sent` and `avail_idx_local == 0`).
  - `scripts/run-verus.sh`: Added `"verify/verus/virtio_ring_progress.rs"` to `VERUS_FILES` (merged cleanly with `FS40`).
  - `docs/verification.md`: Listed `verify/verus/virtio_ring_progress.rs` under Verus proofs (clarifying model-level scope).
- **Explicit scope limits:**
  - Model-level correspondence (by inspection, matching `HV40`/`FS40`); `spec_push_avail` validates `valid_private_chain` directly (collapsing chain errors to `DescriptorCycle`) and `spec_pop_used` uses `active_chains[id]` rather than iterative loop bodies.
  - One-shot transitions (Parts 3–5 model a single publish and a single poll-to-sleep attempt, no loop back from `DAwakeHandling`).
  - `WakeupState.base_avail` assumes `dev_seen == last_avail_notified` and one `avail.idx` store, matching the real driver strictly for `batch_len == 1` (§4.3 plan requirement); `batch_len >= 65_536` models `VG02`'s saturation counter over recycled descriptors, not 65,536 simultaneously in-flight slots. Same alignment caveat applies to Part 5's `base_used` vs. batched `unchecked_used_publications` in `device_ring.rs`.
  - Part 4 models one active notifier on `target_q` (other queues idle; concurrent guests sharing `pending_events`/`poll_active` are outside this invariant).
  - Safety only (`DHalted ==> ipi_sent` / `agent_event_injected`), not liveness ("consumed with no further traffic"); Part 5 assumes event injection unconditionally wakes a halted agent and omits `used.ring` payload visibility (`device_ring.rs` uses `fence(Release)` before `used.idx`).
  - Per-variable `_local`/`_mem` store buffers are PSO-like (sound over-approximation of x86-TSO; `avail.ring`-to-`avail.idx` `MFENCE` is required by the model even though TSO preserves store-store order).
- Crate invariants: `crates/virtio-guest` untouched (`#![no_std]`, `#![forbid(unsafe_code)]`); `Cargo.toml` / `Cargo.lock` untouched.
- Verification (`Verus 0.2026.12.13.c2ee748`, `CARGO_BUILD_JOBS=2`):
  - `./scripts/run-verus.sh`: `smoke.rs` passed, `hv_disjointness.rs` (`72 verified, 0 errors`), `snapfs_pool_model.rs` (`68 verified, 0 errors`), `virtio_ring_progress.rs` (`100 verified, 0 errors`, zero trigger warnings).
  - `python3 scripts/check-unsafe.py` and `cargo fmt --all -- --check`: passed.
- Gotchas:
  - Wrapping `Seq::no_duplicates()` (`seq_no_dups_u16`) and the free-list link quantifier (`free_seq_linked`) in `#[verifier::opaque]`, scoping reveals inside `assert(...) by { ... }` blocks, and adding `#[verifier::spinoff_prover]` on `lemma_pop_used_preserves_wf` and `lemma_full_two_desc_chain_cycle_progress` keeps Z3 instantiation linear and eliminates rlimit spikes.

## HV41

- Branch: `gemini/HV41-proof-pte-confinement`
- Scope (zero `Cargo.toml` / `Cargo.lock` edits; zero production code edits in `crates/cvm-hv`):
  - `verify/verus/hv_pte_confinement.rs`: Standalone `cvm-hv` 4-level x86-64 page-table Verus proof (`172 verified, 0 errors`, zero `assume`/`admit`/`external_body`/`axiom`, zero trigger warnings; `lemma_non_vacuity_witness` uses `#[verifier::rlimit(40)]`, all other proofs verify at Verus default rlimit) mirroring commit `d696299` (unchanged in mirrored files since `12b157f`): `hv-abi/src/hypercall.rs` (`MMU_OP_KIND_MASK = 0x3 << 8`) and `crates/cvm-hv/src/{page_table.rs,entry_area.rs,address_space.rs,mmu_map.rs,mmu_batch.rs}`:
    - **Scope & modeling notes:** Standalone model (`cvm-hv` only; compile-time drift guards in `crates/cvm-hv` are deferred to a follow-up PR because `HV41` makes zero edits to `crates/cvm-hv`). `partitions[0]` is Partition 0 and `partitions[1..]` are configured agents (`caller_idx` vs sparse `partition_id`). `AllocSupply` is a fixed sequence of unallocated `pt_pool` frames at batch start (`!mem.frames.contains_key(...)`; freed frames are not recycled within the same modeled batch). `exec_unmap_pages` abstracts `page_table.rs:702 unmap_range_bounded` (charging 1 unit per 4 KiB page and reclaiming per page; faithful upper-level-entry skip accounting is deferred to `HV42`). Empty-table reclamation on `PtFrame::is_empty()` assumes `cvm-hv`'s `inc_live`/`dec_live` counters are exact. `HvCoreRootState` tracks `hv_cr3[c]` ownership, supervisor-only `PML4[511]` link, and frame immutability under guest MMU calls.
    - **User-ASID lifecycle (`step_create_user_asid`, `lemma_create_user_asid_preserves_wf`, `step_destroy_user_asid`, `lemma_destroy_user_asid_preserves_wf`, `lemma_destroy_after_create_empty_roundtrip`):** Proves creation, teardown (reclaiming `pdpts`/`pds`/`pts`/`root_hpa`, unlinking `PML4[511]`, exact quota return via `lemma_set_disjoint_lens`), and exact rollback `destroy(create(s)) == s` (modulo `alloc` cursor).
    - **4-level leaf confinement for `MmuMap` (`theorem_mmu_map_confinement`, `lemma_map_4k_on_root_preserves_wf_and_maps_leaf`, `lemma_map_4k_u2_wf`):** Any valid `MmuMap(asid, vaddr, gpa, prot)` installs exclusively a 4 KiB user leaf (`U/S = 1` on all 4 levels, `!PS`, W^X) resolving to `R_owner.base + gpa` inside `[USER_AND_CACHE_UNTYPED]`, disjoint from `hv_reserved`, `swiotlb`, `pt_pool`, `[KERNEL_TYPED_MEM]`, `[STATIC_DMA_ARENA]`, and all other partitions. Level-stratified ownership (`pdpts`, `pds`, `pts`) with single-parent tree injectivity guarantees acyclicity and keeps every intermediate entry in the caller's pool slice within `pt_quota_frames`.
    - **Inductive safety for `MmuBatch` and bounded `MmuUnmap` (`theorem_mmu_batch_inductive_confinement`, `theorem_mmu_batch_partial_resume`, `theorem_mmu_unmap_confinement`, `lemma_exec_unmap_pages_inductive`):** Induction over `0..=64` (`MMU_WORK_BUDGET`) mixed `Map`/`Unmap`/`Protect` ops (including partial `MmuProgress` resume, empty-table reclamation, and rejected ops) preserves 4-level leaf confinement, cross-partition HPA disjointness, W^X, tree injectivity, and `pt_quota_frames` bounds across all user-ASID roots.
    - **Kernel-ASID immutability (`theorem_kernel_asid_immutable`, `kernel_and_isolation_preserved`):** `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch` strictly reject `asid == 0` with `s' == s`. Pairwise-disjoint frame ownership ensures no user-ASID operation (`1..=63`) modifies any kernel-ASID frame (Partition 0 worker roots, agent `asid = 0` roots, static 2 MiB leaves, or `[KERNEL_TYPED_MEM]` 4 KiB leaves), any other user ASID, any other partition, or any `hv_cr3[c]` frame.
    - **Supervisor-only entry area in every root (`theorem_entry_area_supervisor_only_every_root`, `lemma_entry_area_walk_supervisor_only`, `lemma_wf_implies_all_roots_supervisor_entry_area`):** Every `hv_cr3[c]`, Partition 0 worker root, agent kernel-ASID root, and active user-ASID root links its core's `ENTRY_AREA_VA` subtree at `PML4[511]` strictly supervisor-only (`U/S = 0`, W^X, guards/padding unmapped, backing frames in `hv_reserved`), preserved across `create_user_asid`, `destroy_user_asid`, `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch` since `vaddr < USER_VA_LIMIT ==> pml4_index(vaddr) < 256 != 511`.
    - **Hostile / negative rejections (`theorem_hostile_rejections`):** Explicit proofs that Partition 0 callers (`Eperm`), `asid = 0` / `asid > 63`, `vaddr >= USER_VA_LIMIT` (including `ENTRY_AREA_VA`), unaligned `vaddr`/`gpa`, out-of-slice / kernel-typed / DMA-arena `gpa`, invalid `prot_bits` (`NONE`, `W+X`, unknown bits), `MmuBatch` staging violations (`count > 64`, misaligned/overflowing offset), exhausted `pt_quota` (including rollback of lazily created user-ASID `PML4`), and mismatched `MmuProtect` target HPA (`leaf.phys_frame != expected_hpa`) leave `s' == s` and `s'.wf()` intact.
    - **Non-vacuity witness (`lemma_non_vacuity_witness`, `lemma_batch_3_step`):** Concrete P0 + 2-agent + `hv_cr3[0..2]` + entry-area witness satisfying `HvSystemState::wf()` whose `ensures` ties `(s2, prog)` directly to `step_mmu_batch(s, 1, 1, 0, 3, ops, alloc)` returning `Ok { done: 3 }`.
  - `scripts/run-verus.sh`: Added `"verify/verus/hv_pte_confinement.rs"` to `VERUS_FILES`.
  - `docs/verification.md`: Listed `verify/verus/hv_pte_confinement.rs` under the Verus proofs summary with model-level scope and abstraction notes.
- Verification (`Verus 0.2026.12.13.c2ee748`, merged with `origin/main` `d696299`):
  - `./scripts/run-verus.sh` (`1m47.2s` wall clock): `smoke.rs` (**1 verified, 0 errors**), `hv_disjointness.rs` (**72 verified, 0 errors**), `hv_pte_confinement.rs` (**172 verified, 0 errors**, 0 trigger warnings), `snapfs_pool_model.rs` (**68 verified, 0 errors**), `virtio_ring_progress.rs` (**100 verified, 0 errors**), `ostd_hv_frame.rs` (**88 verified, 0 errors**).
  - `python3 scripts/check-unsafe.py`: OK (11 safe crates checked, 4 allowlisted, 95 `.rs` files scanned).
  - `cargo fmt --all -- --check`: OK.

## HV42

_Pending._

## HV43

_Pending._

## HV44

- Branch: `gemini/HV44-proof-context-quantum`
- Mirrored source commit SHA: `68c9f8d` (`main`, unchanged from `abfe33b` in `crates/cvm-hv` and `crates/hv-abi`)
- Scope:
  - `verify/verus/hv_context_quantum.rs`: Standalone model-level Verus proof (**180 verified, 0 errors**, 0 Z3 warnings, 0 trigger notes, 0 `rlimit` overrides, 0 `assume`/`admit`/`external_body`/`axiom`), mirroring `crates/cvm-hv/src/{context_switch.rs,scheduler.rs,exceptions.rs,run_user.rs,partition_map.rs,smp.rs,syscall.rs}`, `crates/hv-abi/src/shared.rs`, and `docs/skyuos-design.md` §3.3 & §4.2.
    - **True nanosecond scheduler (addressing Fable `7932985828` P1):** Replaced the earlier tick-counter model with `host_preempt = now_ns >= s.host_quantum_deadline_ns` and `armed_lapic_deadline_ns` set via `effective_lapic_deadline_ns` on init, register/wake/halt promotion, `GuestSetTimer`, and `TimerTick` (`TimerTick` enabled only when `now_ns >= s.now_ns && now_ns >= s.armed_lapic_deadline_ns`). Idle `TimerTick` resets `host_quantum_deadline_ns` only when `now_ns >= s.host_quantum_deadline_ns`.
    - **Unified state machine:** Single `enum Step` (11 variants: `RegisterPartition`, `MarkRunnable`, `MarkHalted`, `GuestCompute`, `GuestSetEvtMasked`, `GuestSetTimer`, `EnterHv`, `EnterIst`, `ExitHvToCurrent`, `RunUserAsid`, `TimerTick`), `step_rel`, `next`, `reachable_in`, `reachable`. Hypothetical `Step::Yield` and unused `trace_never_yields` removed.
    - **Composed inductive invariant:** `wf(s) = wf_base(s) && all_contexts_valid(s)` where `wf_base(s) = wf_cr3_distinctness(s) && wf_time(s) && wf_scheduler_base(s) && wf_cpu(s)` (opaque `seq_no_dups_u16`, `is_xrstor_normalized` in `wf_cpu` and `GuestCompute`), proved via `lemma_init_wf`, `lemma_step_preserves_wf`, `lemma_next_preserves_wf`, and `lemma_reachable_wf`.
    - **Non-interference, `XRSTOR` init-reset, mode, & failure-path theorems:** `lemma_xrstor_resets_unmarked_components` (clear `xstate_bv & xcr0_mask` bits reset to init/zero), `lemma_active_cr3_disjoint_from_other_partitions`, `lemma_hv_mode_preserves_regs_unless_switch_or_run_user`, `lemma_cross_partition_switch_non_interference`, `lemma_running_partition_cannot_corrupt_others`, `lemma_round_trip_exact_restore` (unconditional exact `gprs`, `segment_bases`, `xsave`, `mode`, and `cr3_base` restore), and `lemma_timer_tick_switch_failed_saves_scrubs_and_rearms` (faithful `context_switch.rs:1082-1091` + `scheduler.rs:938-951` failure path on invalid `contexts[next]`).
    - **§4.2 nanosecond preemption & liveness theorems:** `lemma_effective_deadline_properties`, `lemma_guest_timer_cannot_postpone_or_disarm_quantum`, `lemma_earlier_guest_timer_honored_without_moving_quantum`, `lemma_step_monotonic_time`, `lemma_timer_tick_preempts_at_host_deadline` (independent of `guest_evt_masked`/`SetTimer`/mode, no spurious `EV_TIMER`), `lemma_early_guest_timer_tick_does_not_preempt`, `lemma_step_ns_bound_decreases_by_elapsed`, `lemma_waiting_partition_scheduled_within_ns`, and `lemma_starvation_free_round_robin_ns` (`< N * HOST_QUANTUM_NS` under timely LAPIC tick delivery and non-saturated `sf.now_ns < u64::MAX`).
    - **Concrete `reachable(s)` witnesses:** `lemma_witness_two_partition_switch_and_restore` (`EnterIst(Nmi)` dirties IST stack, `A -> B` at `HOST_QUANTUM_NS` resets stale upper banks of B's partial `xstate_bv = X87 | SSE` and scrubs all 6 stacks, `B -> A` at `2 * HOST_QUANTUM_NS` restores A's exact GPRs/segments/AVX-512 `XSAVE`/mode/`CR3`) and `lemma_witness_nanosecond_quantum_preemption_with_early_timer` (early 500 µs guest timer latches `EV_TIMER` without preempting or moving `host_quantum_deadline_ns`, then `evt_masked = true` + `SetTimer(u64::MAX)` + user-ASID spin preempts `A -> B` at exact `HOST_QUANTUM_NS = 2_000_000` ns).
  - `scripts/run-verus.sh`: Added `verify/verus/hv_context_quantum.rs` to `VERUS_FILES` and an inline Python AST constant drift checker verifying all 31 mirrored constants against `crates/cvm-hv` and `crates/hv-abi`.
  - `docs/verification.md`: Listed `verify/verus/hv_context_quantum.rs` with drift-check, design-obligation, and scope-limit notes.
- **Design obligations (not yet mirrored in production Rust):**
  - `PartitionContext::saved_in_user`, `cpu_context_snapshot`'s mode capture, and `load_partition_cpu`'s `CR3`/mode selection are design obligations for `HV11`/`HV14` (`context_switch.rs::PartitionContext` does not yet carry `saved_in_user` or switch `CR3`, and `scheduler.rs::handle_timer_tick_and_switch` has no bare-metal caller yet).
- **Explicit scope limits:**
  - Model-level correspondence (only the 31 mirrored constants are automatically drift-checked by `scripts/run-verus.sh`; no proof-to-Rust or `global_asm!` refinement link).
  - Single-core share-nothing model; cross-core isolation and spatial HPA disjointness belong to `HV40` (`verify/verus/hv_disjointness.rs`).
  - `XsaveArea` abstracts the 4 KiB FXSAVE/XSAVE byte layout into structured component banks; `xrstor_apply` models `XRSTOR64` init-state reset directly. Hardware `#GP` faults, `XSAVEOPT` elision assumptions, the `XSAVE` save-failure path, and microarchitectural side channels are out of scope.
  - Entry/IST stack scrubbing is modeled as per-stack cleanliness booleans rather than byte-level volatile writes / `compiler_fence(SeqCst)`.
  - `CR3` confinement tracks PML4 physical base non-aliasing (`cr3 & CR3_ADDR_MASK`); 4-level page-table `U/S = 1` confinement and entry-area mappings live in `HV41`/`HV43`.
  - `SavedGprs::valid_user_return` mirrors the stricter `SYSRETQ` mask (`validate_sysret_frame`); `validate_iretq_frame` permits `TF`, `RF`, and `AC`. Full `SYSCALL`/`SYSRETQ`/IST assembly prologue safety lives in `HV43`.
  - Nanosecond starvation-free round-robin bound (`< N * HOST_QUANTUM_NS`) assumes timely LAPIC ticks (`now_ns == armed_lapic_deadline_ns`, non-saturated `sf.now_ns < u64::MAX`); L0 hypervisor DoS is out of scope per §9.
  - Failed incoming-context switch liveness caveat: a persistently invalid `contexts[next]` causes `TimerTick` to roll back and prevents preemption of `current`.
  - Omitted `scheduler.rs` / `run_user.rs` details: `unregister`, `take_pending_events`, `PollOrHalt`, scheduler `capacity`, `run_quanta` `u64` saturation (`nat`), `on_lapic_timer_tick` argument-overwrite of `guest_evt_masked`/`guest_timer_deadline_ns`, and `RunUserAsid` arena `regs_gpa` byte decoding.
- Crate invariants: Zero `Cargo.toml`/`Cargo.lock` changes; zero edits in `crates/cvm-hv`.
- Verification (`Verus 0.2026.12.13.c2ee748`):
  - `./scripts/run-verus.sh`: `smoke.rs` (1/0), `hv_disjointness.rs` (72/0), `hv_pte_confinement.rs` (172/0), **`hv_context_quantum.rs` (180 verified, 0 errors, 0 Z3 warnings, 0 trigger notes, 0 `rlimit` overrides, 0 `assume`/`admit`/`external_body`/`axiom`)**, `snapfs_pool_model.rs` (68/0), `snapfs_block_conservation.rs` (79/0; 18 pre-existing Verus-generated SMT2 `if` warnings from `main`), `virtio_ring_progress.rs` (100/0), `ostd_hv_frame.rs` (88/0), `io_dual_check_flush.rs` (60/0); `HV44 constants drift check OK (31 constants matched)`.
  - `python3 scripts/check-unsafe.py`: OK (11 safe crates checked, 4 allowlisted, 96 `.rs` files scanned); `cargo fmt --all -- --check`: OK.

## HV45

_Pending._

## HV46

_Pending._

## IO08

- Branch: `gemini/IO08-vaes-dual-check`
- Scope:
  - `crates/p0-vaes`: `#![no_std]`, zero external dependencies, zero heap allocation, zero `Cargo.toml`/`Cargo.lock` changes.
    - `src/aes.rs`: Self-contained pure-Rust AES-256 key expansion (forward + Equivalent Inverse Cipher matching `VAESDEC`/`VAESDECLAST`) with constant-time table-free algebraic `GF(2^8)` Fermat-inversion S-box/inverse S-box (`x^254`), running `xtime` round constant, branchless `xtime`/`gmul` (zero secret-dependent array indexing or branches), IEEE P1619 GF(2^128) tweak multiplication (`0x87` reduction polynomial, matching `IO07`), constant-time block diff, and volatile zeroization (`core::ptr::write_volatile` + `compiler_fence(Ordering::SeqCst)`). Exhaustive 256-entry FIPS-197 S-box/InvS-box reference tables live strictly under `#[cfg(test)]`.
    - `src/vaes.rs`: Private `x86_64` `#![no_std]` `CPUID`/`XGETBV(0)` probe (`OSXSAVE`, `XCR0 & 0xE6 == 0xE6`, `CPUID.07H.0:EBX.AVX512F`, `CPUID.07H.0:ECX.VAES`, cached atomically) and `#[target_feature(enable = "avx512f,vaes")]` single-block tweak encryption (`encrypt_block_vaes`), zero-copy in-place 8-block interleaved `VAES` encrypt-then-decrypt (`encrypt_8_checked_in_place`) and tail/test-hook (`encrypt_8_checked`) kernels with in-register compare (`vpxorq` + `vptestmq` across two ZMM registers), plus `decrypt_8` / `decrypt_8_in_place`. All 64-byte `__m512i` pointers derive from full 128-byte arrays/slices (`.as_flattened()` / `.as_mut_ptr()` + `.add(1)`) for Stacked Borrows provenance soundness. Gated on `all(target_arch = "x86_64", target_feature = "sse")` to avoid Rust's `#[deny(x86_softfloat_sse)]` on soft-float `x86_64-unknown-none`.
    - `src/lib.rs`: Safe public API with no `unsafe` exposed to callers. Reuses stack scratch buffers across batches (single volatile wipe on exit/mismatch) and takes the zero-copy in-place VAES path for full 128-byte chunks.
  - `docs/skyuos-design.md` §4.3 (`†` amendment) & §7.1: Documented `p0-vaes`'s exact three-part private `unsafe` surface, soft-float `IT09` build requirement, no-CTS multiples-of-16 contract, and corrected `vpcmpeqq` → `vpxorq`/`vptestmq` in §7.1.
- Exported APIs (`p0_vaes`):
  - Constants: `XTS_KEY_LEN` (64), `XTS_AES_KEY_LEN` (32), `XTS_BLOCK_LEN` (16), `XTS_SECTOR_SIZE` (512), `XTS_DATA_UNIT_SIZE` (4096), `INTERLEAVE_BLOCKS` (8), `INTERLEAVE_BYTES` (128).
  - Feature selection: `enum Backend { Avx512Vaes, ScalarFallback }`, `fn has_avx512_vaes() -> bool`, `fn backend() -> Backend`.
  - Results & errors: `struct DualCheckResult { pub blocks_verified: usize, pub backend: Backend }`, `enum DualCheckError { EmptyBuffer, UnalignedLength { len, alignment }, LbaOverflow, Mismatch { block_offset }, Halted }`.
  - Engine: `struct XtsDualCheck` (`new`, `new_scalar`, `backend`, `is_halted`, `halt_and_zeroize`, `encrypt_data_unit`, `decrypt_data_unit`, `encrypt_blocks`, `decrypt_blocks`; `Drop` calls `halt_and_zeroize`; `Debug` redacts key material). Accepts arbitrary 64-byte raw keys (matching `IO07::XtsAes256::new` for test vectors); production callers should derive keys via `IO07::derive_volume_xts_key` (rejects all-zero DEKs and `K1 == K2`). Lengths must be nonzero multiples of 16 bytes (no ciphertext stealing).
- Pointers for `IO42` and `IT09`:
  - **`IT09` blocker/note:** The stock `x86_64-unknown-none` target is soft-float (`sse` disabled), so `vaes.rs` is compiled out on default `cargo check --target x86_64-unknown-none` and `backend()` returns `ScalarFallback`. Bare-metal Partition 0 builds and `IT09` benchmarks **must** use an SSE-enabled P0 target spec or `-C target-feature=+sse` (with `XCR0 & 0xE6 == 0xE6` enabled by `cvm-hv`/boot).
  - **Shared-input / verification assumptions for `IO42`:** `XtsDualCheck::build` expands four independent round-key schedules (`enc_data_rk`, `dec_data_rk`, `enc_tweak_rk`, `ver_tweak_rk`), but both pairs derive from the same `k1`/`k2` stack copies via the same expansion routine (so a key-copy fault or systematic bug in key expansion is duplicated, not detected); `expand_*_keys`/`build` return schedules by value (possible transient stack copies); ZMM register scrubbing via zero-assign + `black_box` is best-effort (not an ISA-level scrub); and on the tail/hook path, copying verified `ct_batch` into `data` happens after the batch compare and is unchecked.
  - Faults in padding lanes (`bad_lane >= active`) still fail closed and report `byte_start` instead of misattributing to the last real block.
  - `SKYUOS_REQUIRE_VAES=1 cargo test -p p0-vaes` fails loudly if run on a host without AVX-512F + VAES (use on Zen 4/5 or Emerald Rapids CI/review runners to guarantee live VAES execution of parity, 8-lane tweak-fault, ciphertext-fault, and IEEE P1619 Vector 10 tests).
  - Because `p0-vaes` has zero external dependencies and is strictly `#![no_std]`, Verus/model code in `IO42` can mirror the `halted` latch + zeroize-on-mismatch state transition directly against `DualCheckError::{Mismatch, Halted}`.

## IO40

- Branch: `gemini/IO40-kani-fuzz-parsers`
- Scope:
  - `crates/partition0-io/Cargo.toml`: Added `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` matching `hv-abi`, `virtio-guest` (`VG40`), and `docs/verification.md` (zero dependency or `Cargo.lock` changes; crate stays `#![no_std]` and `#![forbid(unsafe_code)]`).
  - `crates/partition0-io/src/device_ring.rs` & `crates/partition0-io/src/net_backend.rs`: Wired `#[cfg(kani)] #[path = "..."] mod kani_proofs;` (3 lines each; production code untouched — no bugs found in `partition0-io`).
  - `crates/partition0-io/src/device_ring_kani.rs` (9 bounded Kani harnesses with zero-`unsafe` `#![no_std]` `KaniArena` asserting strict metadata bounds and alignment on every DMA access):
    - `proof_need_event_wrapping_arithmetic`: 0 / 47 failed — `need_event` panic-free wrapping arithmetic equals modular half-open interval `event_idx - old_idx < new_idx - old_idx`; slot masking matches `% 256`.
    - `proof_ranges_overlap_symmetry_and_exactness`: 0 / 19 failed — `ranges_overlap` symmetry and point-containment exactness.
    - `proof_raw_desc_decode_and_validate_safety`: 0 / 386 failed — 16-byte LE round-trip and strict rejection of indirect/unknown flags, zero length, address overflow, OOB spans, and out-of-range `next`.
    - `proof_device_split_ring_new_layout_validation`: 0 / 171 failed — `DeviceSplitRing::{new, from_regions}` reject `partition_id == 0`, bad event masks, unaligned/overflowing ring slots, and empty/overlapping/OOB data regions.
    - `proof_desc_bitmap_operations`: 0 / 46 failed — safe out-of-range `contains` and isolated `insert`/`remove`.
    - `proof_pop_avail_hostile_indices_and_single_desc`: 0 / 1127 failed (7 unreachable) — arbitrary wrapping `avail.idx`/`last_avail_idx`/`head`, symbolic `num_in_flight` (`0..=256`), and descriptor bytes; no panics/OOB/invalid acceptance, exact `max_pending` / `InvalidAvailIndex` / `MalformedChain` semantics.
    - `proof_pop_avail_chain_cycle_and_alias_rejection`: 0 / 1166 failed (4 unreachable) — symbolic 3-descriptor arena rejecting self/multi-node cycles and in-flight descriptor aliasing with zero partial mutation, asserting `is_desc_in_flight` for every accepted descriptor before completion and cleared for every descriptor after `complete_used_deferred`.
    - `proof_complete_used_wrap_and_saturation`: 0 / 857 failed (3 unreachable) — rejects non-in-flight heads, wraps `used.idx`, saturates `unchecked_used_publications` at `65_536`, and forces `should_notify_used == true` once saturated.
    - `proof_virtio_blk_hdr_and_volume_extent`: 0 / 306 failed — `VirtioBlkReqHdr` 16-byte round-trip and `VolumeExtent::{new, translate}` alignment/overflow/bounds safety.
  - `crates/partition0-io/src/net_backend_kani.rs` (6 bounded Kani harnesses):
    - `proof_virtio_net_hdr_encode_decode_roundtrip`: 0 / 220 failed — 12-byte LE encode/decode bijection.
    - `proof_rfc1624_update_u16_soundness`: 0 / 15 failed — panic-free, satisfies `~HC' + m ≡ ~HC + m' (mod 0xFFFF)`, round-trips and identity modulo `{0x0000, 0xFFFF}`.
    - `proof_validate_and_clamp_gso_tcpv4_invariants`: 0 / 675 failed — symbolic `VirtioNetHdr`, IPv4/TCP headers, and options using independent RFC spec literals (`0x3FFF`, `6`, `17`, `16`, `6`); every accepted `GSO_TCPV4` satisfies all 4 design §7.1 checks (`hdr_len == IHL*4 + data_offset*4`, `0 < gso_size <= ext_mss`, unfragmented IPv4 TCP matching `payload.len()`, `csum_start == IHL*4 && csum_offset == 16` + `NEEDS_CSUM` on TX).
    - `proof_validate_and_clamp_frame_short_and_arbitrary`: 0 / 654 failed (35 unreachable) — rejects `< 12` bytes with `FrameTooShort`, panic-free on arbitrary short frames.
    - `proof_tcp_mss_option_clamping_safety`: 0 / 294 failed — up to 12 bytes of symbolic TCP options (`EOL`, `NOP`, `opt_len == 0/1`, truncated/malformed/multiple MSS, odd/even alignment); panic-free/bounded loop, rejects malformed options on SYN/SYN-ACK, leaves checksum untouched when `NEEDS_CSUM` is set, and leaves every valid MSS `<= ext_mss`.
    - `proof_parse_tcp_hdr_len_and_validate_csum_field`: 0 / 78 failed — overflow-free across extreme `usize`/`u16` inputs.
  - `crates/partition0-io/tests/parser_fuzz.rs`: Zero-dependency seeded PRNG fuzz/property suite (**6 tests, `< 1s` debug runtime**) covering `VirtioNetHdr` round-trips (5,000 iters), `rfc1624_update_u16` vs full checksum (10,000 iters), arbitrary and mutated `validate_and_clamp_frame`/`packet` (20,000 iters incl. `hdr_len`, `gso_size`, checksum offsets, fragmented IPv4, TCP `data_offset`/SYN/MSS options incl. `opt_len == 0`, odd/even alignments, multiple MSS options, full TCP/IPv4 checksum verification), targeted boundary sweeps (incl. TX GSO `flags = 0` and exact `csum_start + csum_offset + 2 == len + 1`), malformed `DeviceSplitRing` chains over `VIRTIO_NET_RX_DATA` + explicit `need_event` boundary triples + exact `ChainError` checks + up to 4 concurrent live 1-/2-/3-descriptor chains exercising real aliasing (5,000 iters), and `VirtioNetBackend` TX/RX zero-descriptor-leak fuzzing with planted valid TX and RX frames (1,000 iters).
  - `scripts/run-kani.sh` & `docs/verification.md`: Added `"partition0-io"` to `KANI_PACKAGES` and documented `IO40` harnesses.
- Verification (`Kani Rust Verifier 0.68.0`, `CBMC 6.11.0`, `CARGO_BUILD_JOBS=2`):
  - `cargo kani -p partition0-io --output-format terse`: **15 / 15 harnesses `VERIFICATION:- SUCCESSFUL`, 0 failures** (~7 min total CBMC time; heaviest harnesses are `proof_tcp_mss_option_clamping_safety`, `proof_pop_avail_chain_cycle_and_alias_rejection`, and `proof_validate_and_clamp_gso_tcpv4_invariants`).
  - `git diff origin/main -- Cargo.lock`: empty.
  - **Note for CI/reviewers:** `device_ring_kani.rs` verifies `pop_avail_into` up to 3-descriptor chains (covering self/2-/3-cycles and aliasing) and `net_backend_kani.rs` verifies symbolic packets up to 48 bytes (and `clamp_tcp_mss_in_place` up to 32 bytes / 12 option bytes) to keep CBMC runtime bounded; larger lengths/chains are exercised by `parser_fuzz.rs`.

## IO41

- Branch: `gemini/IO41-model-check-sleep`
- Scope:
  - `crates/partition0-io/tests/sleep_model_check.rs`: Standalone `#![forbid(unsafe_code)]`, zero-external-dependency verification suite (zero `Cargo.toml` / `Cargo.lock` / production-code edits) organized in three layers (design §7.1, §9):
    1. **Direct production-code bounded injection-point enumeration** (store-buffered `UntypedSliceOps` / `PollSleepOps` wrappers with adversary injection at each callback/DMA boundary + exact op-order conformance checks):
       - `WorkerPoller::transition_to_sleep_with_ops` (`default wake_pending() == false` matching `FramePollBackend`, buffering `avail_event` and `poll_active` until `fence_seq_cst()`, with `EnumWorkerOps::arm_avail_event` wrapping `DeviceSplitRing::write_avail_event`) across all 100 `(inj_a0, inj_a1)` callback schedules over two real `DeviceSplitRing`s + real `SplitRing::push_avail_and_should_notify` + `notify_worker_if_sleeping`, plus direct Step 1 `EventsPending` check: 0 lost doorbells, `take_pending_events` called strictly once, exact 9-op clean-sleep log conformance.
       - `SplitRing::recheck_used_event_before_halt` (buffering `avail.used_event` until `fence_seq_cst()`) against real `DeviceSplitRing::complete_used_and_notify` (running over the raw backing arena; `should_notify_used`'s fence is covered by `partition0-io` lib unit tests) at every DMA op boundary: 0 lost completions, exact 3-op conformance (`StoreU16Release` -> `FenceSeqCst` -> `LoadU16Acquire`).
       - `SplitRing::push_avail_and_should_notify` (buffering `avail.idx` until `fence_seq_cst()`) against worker `arm_avail_event` + fence + `has_pending_avail` at every DMA op boundary: 0 lost doorbells (asserted before op-order check), confirmed `avail.idx` store -> `FenceSeqCst` -> `avail_event` load order.
       - **Full `u16` `need_event` equivalence:** sweeps all `65,536` `event_idx` values across 9 representative `(old, new)` pairs (including wrap `0xFFFF -> 0x0000`) confirming `partition0_io::need_event` and `virtio_guest::need_event` match identically (with reversed argument order).
    2. **Exhaustive explicit-state BFS models** (canonical deduplication + cycle handling + negative mutants asserting exact expected violation prefixes `LOST DOORBELL:` / `LOST COMPLETION:` / `LOST PURE DOORBELL:` / `BIDIR LOST DOORBELL` / `BIDIR LOST COMPLETION`; exact state counts pinned by assertions):
       - `2W × 4A` sleep protocol (`W0`: `A0, A1`; `W1`: `A2, A3`, per-worker `pending_events`, explicit shared `routing_table: [u8; 4]`, SC, wrap `0xFFFF -> 0x0000`, stale `avail_event = 0x0004`, re-looping): **48,816 states**, **157,086 transitions**, 2 terminals — 0 lost doorbells, 0 deadlocks.
       - `1W × 2A` store-buffered sleep (`PSO`-sound over-approximation of x86-TSO; worker `Fence` flushes only worker buffers, never the notifier's `pending_events_buf`): `[1, 1]` both active **9,492 states / 32,674 transitions**; `[2, 0]` two-cycle wrap **1,771 / 4,827** — 0 lost doorbells, 0 deadlocks.
       - Per-queue `2Q` `used_event` mirror matching production `SplitRing::recheck_used_event_before_halt` (`arm_used_event(q)` -> `fence_seq_cst` -> `load used.idx(q)` per queue, no `take_pending` inside the helper; caller checks `pending_events` atomically in `PollOrHalt`): **1,386 states / 3,679 transitions** — 0 lost completions, 0 deadlocks.
       - Pure `DmaNotify` ↔ `PollOrHalt` store-buffered model (non-ring events such as `EV_SNAP_DOORBELL` / `wake_pending()`): **0 lost doorbells**; catches `MissingDmaNotifyFence`, `MissingWorkerFence`, and `LatePendingClear`.
       - Coupled bidirectional handshake: `1W` store-buffered **1,076 states / 2,441 transitions**; `2W` SC (worker-permutation symmetry reduced) **93,096 states / 319,248 transitions**; vacuity mutants catch `SkipArmAvailEvent` (`BIDIR LOST DOORBELL`) and `SkipArmUsedEvent` (`BIDIR LOST COMPLETION`).
       - Sleep/completion mutants caught with exact prefixes: `SharedPollActive`, `MisroutedDoorbell`, `MissingWorkerFence`, `MissingGuestPublishFence`, `SkipArmAvailEvent`, `SkipRecheckRing1`, `SkipEntireStep4Recheck`, `FenceBeforeClearPollActive`, `DropIpi`, `MissingAgentUsedFence`, `MissingWorkerUsedFence`, `SkipArmUsedEvent`, `SkipRecheckSecondQueue`, `LateAgentPendingClear`. (`ClearPollActiveBeforeArming` is verified conservatively safe; single-fault `MissingDmaNotifyFence` and `LatePendingEventsClear` are masked by Step 4's `avail.idx` recheck on the ring path and caught on the pure `pending_events` path.)
    3. **Non-vacuous live production-type stress & `65,536`-wrap saturation:**
       - 4,000-step deterministic stress across 2 `WorkerContext`/`WorkerPoller` workers and 4 `SplitRing`/`DeviceSplitRing` rings: workers and agents step **strictly when `!halted`** (default `wake_pending() == false`, `poll_active` kept `0` while halted), per-step wrapping halted invariants asserted before every step, protocol-driven drain (no unconditional drain masking lost doorbells/completions; halted workers with already-popped `in_flight_heads` wake during drain as on an upstream completion IRQ), cross-worker `UnassignedPartition` rejection, and deterministic injection counters (requests injected inside `set_poll_active(false)` before the fence, completions injected inside `fence_seq_cst`) asserted `> 0`: **820 requests**, `mid_req_inj=14`, `mid_cmp_inj=16`, `drain_iters=1`.
       - Full `65,536`-wrap saturation confirms both `VG02` and `IO02` force a wakeup check across wrap-to-`0` and suppress on follow-up idle checks.
  - `docs/verification.md`: Added a 1-item model-checking entry under included checks.
- **Explicit scope limits (tracked follow-up):**
  - `notify_worker_if_sleeping`'s internal `SeqCst` fence and `poll_active`-before-`fetch_or` ordering cannot be intercepted/mutated from outside `partition0-io` (though on x86 `fetch_or` is a `LOCK`'d RMW, already a full barrier).
  - `DeviceSplitRing::complete_used_and_notify` runs over the raw backing arena in Layer 1; `should_notify_used`'s fence is covered by `partition0-io` lib unit tests.
  - The abstract BFS models correspond to `IO03`/`IO02`/`VG02` by inspection; `2W × 4A` sleep (`[1,0,1,0]`) and `2W` bidir run under SC (store-buffered `2W × 4A` `[1,1,1,1]` is out of scope for default debug CI).
  - `ipi_pending` latches across cycles in the abstract model until `PollOrHalt` consumes it (real x86 consumes an IPI immediately when `IF=1`).
  - `MissingDmaNotifyFence` models a plain-store notifier; production uses `AtomicU32::fetch_or`.
  - Bounded request budgets (1–2 publishes per agent) verify safety and deadlock freedom, not unbounded starvation freedom.
- Verification (`CARGO_BUILD_JOBS=2`):
  - `cargo test --locked -p partition0-io --test sleep_model_check`: **13 passed, 0 failed**.

## IO42

- Branch: `gemini/IO42-verus-dfa-flush`
- Scope (zero `Cargo.toml`/`Cargo.lock` changes; zero production edits in `crates/p0-vaes` or `crates/partition0-io`):
  - `verify/verus/io_dual_check_flush.rs`: Standalone model-level Verus proof (**60 verified, 0 errors**, zero trigger warnings, zero `assume` / `admit` / `external_body` / `axiom`), mirroring `crates/p0-vaes/src/{lib.rs,vaes.rs,aes.rs}` (`IO08`, commit `2ee2ce7`) and `crates/partition0-io/src/flush_group.rs` (`IO06`, commit `b0ef45d`) by inspection (base branch `e6121f3`; merged with `origin/main` incl. `FR40` #99; matching `HV40`/`FS40`/`VG41`):
    - **Part 1 — Multi-phase dual-check zeroize-and-halt model (`IO08` `p0-vaes::XtsDualCheck` only):** Models `Ready` vs `Halted` across an explicit per-unit multi-batch pipeline bounded by `MAX_UNIT_BATCHES = 32` (`lemma_max_unit_batches_matches_data_unit`: `32 * 8 * 16 == XTS_DATA_UNIT_SIZE == 4096`), restricting `spec_halt_and_zeroize` to `UnitPhase::Idle` (matching Rust `&mut self` non-interleaving). `spec_compare_batch` sets `batch_verified[batch_idx] = true` strictly when `all_lanes_ok(pending)` holds (with `unit_prefix_compare_passed` holding `caller_buf[batch_idx] is None` until `spec_write_back_batch`, which only updates `caller_buf`). Proves `lemma_caller_buf_write_requires_compare_passed` (any `None -> Some` transition of `caller_buf[k]` requires `Ready`, `WriteBackBatch`, `ComparePassed { batch_idx == k, all_lanes_ok(pending) }`), `lemma_reachable_dual_check_safety`, `lemma_lane_mismatch_halts_wipes_caller_buf`, and absorbing `Halted` (single-step + inductive multi-step closure). Non-vacuous witnesses: valid 2-batch unit trace, 2-batch later-batch ciphertext mismatch trace (verifying batch 0 is wiped back to `None` + post-halt encrypt/decrypt rejected), tweak mismatch, and padding-lane fault.
    - **Part 2 — Flush group-commit state machine (`IO06` `DeviceFlushGroup`):** Proves `merge_upstream_result` semilattice laws (`IoError > Unsupported > Ok`). Models `active` and `next` epochs (`self.next.phase` stays `Idle` until promoted), ABA-free monotonic ghost write tokens (`next_write_tok`), explicit ghost `cleared_toks` for writes dropped by `fail_all`/`reset`, ghost ordering clock (`step_seq`, proving `waiter_arrival_step[w] < flush_issue_step[epoch]`), `flush_completed_ok_epochs.disjoint(failed_epochs.dom())`, duplicate-free FIFO waiters, late-arriving flushes, §7.1 pipeline-4 upstream `FLUSH` ordering, write/flush error fan-out, `fail_all`/`reset`, and monotonic non-wrapping `u64` epoch guards (including sentinel `next.epoch == 0` under `next_exhausted == true` at `flush_group.rs:676`). Composed trace-level safety theorem (`lemma_flush_group_trace_safety` over `reachable_flush_in`) plus standalone late-flush isolation, write-error fan-out, `fail_all`/`reset`, and `EpochExhausted` theorems. Non-vacuous witnesses: multi-write + late-flush trace, write-failure fan-out (`1 -> (3, 4)`), flush-failure fan-out, and an inv-satisfying `u64::MAX` exhaustion scenario (starts from hand-built `s_max`).
  - `scripts/run-verus.sh`: Added `"verify/verus/io_dual_check_flush.rs"` to `VERUS_FILES`.
  - `docs/verification.md`: Listed `verify/verus/io_dual_check_flush.rs` under Verus proofs (explicitly excluding `IO07`).
- **Explicit scope limits & unmodelled assumptions:**
  - **Does NOT cover `IO07` (`crates/partition0-io/src/volume_crypto.rs`).** `IO07` writes ciphertext block by block in place *before* comparing, accumulates a per-unit `diff`, wipes only at unit end, sits behind off-by-default `#[cfg(feature = "dual-check-crypto")]` (no compare/halt/wipe when disabled), has no 8-lane batch / `first_bad_lane` / `block_offset`, and propagates halts via `VolumeKeyTable::halt_and_zeroize` and `schedule == None -> CryptoHalted`. `partition0-io` does not depend on `p0-vaes`.
  - **Unmodelled `IO08` boundaries (prose only):** shared `k1`/`k2` stack copies, identical `expand_*_keys` routine (key-copy faults or systematic bugs duplicated), return-by-value transient stack copies, unchecked post-compare copy of `ct_batch` to `data` on the tail/hook path, best-effort ZMM scrub (`zero` + `black_box`), abstract oracle `ct_eq`/`tweak_eq` (AES-256 / `GF(2^128)` tested differentially in `p0-vaes`), and pre-loop length checks (`EmptyBuffer`, `UnalignedLength`, `LbaOverflow`).
  - **Unmodelled `IO06` environment assumptions:** durability is relative to the tracker, assuming (a) every upstream write is `track_write`'d before submit, and (b) after `fail_all`/`reset` (moving `in_flight_tok` into ghost `cleared_toks`; production calls only on `DeviceState::Failed`), no un-revoked upstream write completes later. Single backing device pure state transitions; safety only, not L0 hardware liveness.
  - **Model-level correspondence:** By inspection against commits `2ee2ce7` (`p0-vaes`) and `b0ef45d` (`flush_group.rs`); a `#[cfg(test)]` differential harness in `flush_group.rs` is a follow-up outside this PR.
- Verification (`Verus 0.2026.12.13.c2ee748`):
  - `python3 scripts/check-unsafe.py`: passed.
  - `cargo fmt --all -- --check`: passed.
  - `./scripts/run-verus.sh`: `smoke.rs` passed, `hv_disjointness.rs` (`72 verified, 0 errors`), `snapfs_pool_model.rs` (`68 verified, 0 errors`), `virtio_ring_progress.rs` (`100 verified, 0 errors`), `ostd_hv_frame.rs` passed, `io_dual_check_flush.rs` (`60 verified, 0 errors`, zero trigger warnings).

## NET40

_Pending._

## LX40

_Pending._

## IT09

_Pending._
