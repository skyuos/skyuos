# SkyuOS Milestone M7 Notes

Shared implementation notes for Milestone M7 (*Verified and measured*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## FR40

_Pending._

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

- Branch: `gemini/HV41-proof-pte-confinement`
- Scope (zero `Cargo.toml` / `Cargo.lock` edits; zero production code edits in `crates/cvm-hv`):
  - `verify/verus/hv_pte_confinement.rs`: Standalone 4-level x86-64 page-table Verus proof (`170 verified, 0 errors`, zero `assume`/`admit`/`external_body`/`axiom`, zero trigger warnings, zero `#[verifier::rlimit]` overrides) mirroring `crates/cvm-hv/src/{page_table.rs,entry_area.rs,address_space.rs,mmu_map.rs,mmu_batch.rs}`:
    - **Model-level scope note:** Because Verus runs standalone on `verify/verus/*.rs` outside the workspace `Cargo.toml`, constants and state transitions faithfully mirror `hv-abi` and `cvm-hv` rather than linking `crates/cvm-hv` directly.
    - **4-level leaf confinement for `MmuMap` (`theorem_mmu_map_confinement`, `lemma_map_4k_on_root_preserves_wf_and_maps_leaf`, `lemma_map_4k_u2_wf`):** Any valid `MmuMap(asid, vaddr, gpa, prot)` installs exclusively a 4 KiB user leaf (`U/S = 1` on all 4 levels, `!PS`, W^X) resolving to `R_owner.base + gpa` inside `[USER_AND_CACHE_UNTYPED]`, disjoint from `hv_reserved` (including `cvm-hv` text/stacks and entry-area backing frames), `swiotlb`, `pt_pool` (including `hv_cr3[c]`, entry-area tables, and page-table frames), `[KERNEL_TYPED_MEM]`, `[STATIC_DMA_ARENA]`, and all other partitions. Level-stratified ownership (`pdpts`, `pds`, `pts`) with single-parent tree injectivity guarantees acyclicity and keeps every intermediate entry in the caller's pool slice within `pt_quota_frames`.
    - **Inductive safety for `MmuBatch` and bounded `MmuUnmap` (`theorem_mmu_batch_inductive_confinement`, `theorem_mmu_batch_partial_resume`, `theorem_mmu_unmap_confinement`, `lemma_exec_unmap_pages_inductive`):** Induction over `0..=64` (`MMU_WORK_BUDGET`) mixed `Map`/`Unmap`/`Protect` ops (including partial `MmuProgress` resume, empty-table reclamation, and rejected ops) preserves 4-level leaf confinement, cross-partition HPA disjointness, W^X, tree injectivity, and `pt_quota_frames` bounds across all user-ASID roots.
    - **Kernel-ASID immutability (`theorem_kernel_asid_immutable`, `kernel_and_isolation_preserved`):** `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch` strictly reject `asid == 0` with `s' == s`. Pairwise-disjoint frame ownership ensures no user-ASID operation (`1..=63`) modifies any kernel-ASID frame (Partition 0 worker roots, agent `asid = 0` roots, static 2 MiB leaves, or `[KERNEL_TYPED_MEM]` 4 KiB leaves), any other user ASID, any other partition, or any `hv_cr3[c]` frame.
    - **Supervisor-only entry area in every root (`theorem_entry_area_supervisor_only_every_root`, `lemma_entry_area_walk_supervisor_only`, `lemma_wf_implies_all_roots_supervisor_entry_area`):** Every `hv_cr3[c]`, Partition 0 worker root, agent kernel-ASID root, and active user-ASID root links its core's `ENTRY_AREA_VA` subtree at `PML4[511]` strictly supervisor-only (`U/S = 0`, W^X, guards/padding unmapped, backing frames in `hv_reserved`), preserved across `create_user_asid`, `MmuMap`, `MmuUnmap`, `MmuProtect`, and `MmuBatch` since `vaddr < USER_VA_LIMIT ==> pml4_index(vaddr) < 256 != 511`.
    - **Hostile / negative rejections (`theorem_hostile_rejections`):** Explicit proofs that Partition 0 callers (`Eperm`), `asid = 0` / `asid > 63`, `vaddr >= USER_VA_LIMIT` (including `ENTRY_AREA_VA`), unaligned `vaddr`/`gpa`, out-of-slice / kernel-typed / DMA-arena `gpa`, invalid `prot_bits` (`NONE`, `W+X`, unknown bits), `MmuBatch` staging violations (`count > 64`, misaligned/overflowing offset), and exhausted `pt_quota` (including rollback of lazily created user-ASID `PML4`) leave `s' == s` and `s'.wf()` intact.
    - **Non-vacuity witness (`lemma_non_vacuity_witness`, `lemma_batch_3_step`):** Concrete P0 + 2-agent + `hv_cr3[0..2]` + entry-area witness satisfying `HvSystemState::wf()` and executing a mixed `MmuBatch([Map, Protect, Unmap])` returning `Ok { done: 3 }`.
  - `scripts/run-verus.sh`: Added `"verify/verus/hv_pte_confinement.rs"` to `VERUS_FILES`.
  - `docs/verification.md`: Listed `verify/verus/hv_pte_confinement.rs` under the Verus proofs summary with model-level scope note.
- Verification (`Verus 0.2026.12.13.c2ee748`):
  - `./scripts/run-verus.sh` (`1m38.4s` wall clock): `smoke.rs` (**1 verified, 0 errors**), `hv_disjointness.rs` (**72 verified, 0 errors**), `hv_pte_confinement.rs` (**170 verified, 0 errors**, 0 trigger warnings), `snapfs_pool_model.rs` (**68 verified, 0 errors**).
  - `python3 scripts/check-unsafe.py`: OK (11 safe crates checked, 4 allowlisted, 85 `.rs` files scanned).
  - `cargo fmt --all -- --check`: OK.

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
