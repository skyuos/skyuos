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

_Pending._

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

_Pending._

## NET40

_Pending._

## LX40

_Pending._

## IT09

_Pending._
