# SkyuOS Milestone M7 Notes

Shared implementation notes for Milestone M7 (*Verified and measured*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## FR40

_Pending._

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

_Pending._

## IO42

_Pending._

## NET40

_Pending._

## LX40

_Pending._

## IT09

_Pending._
