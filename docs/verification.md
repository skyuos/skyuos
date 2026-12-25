# Verification Toolchain (Verus & Kani)

This document describes the pinned formal verification toolchain used by CI (`.github/workflows/verify.yml`) and local development. See [docs/skyuos-design.md](skyuos-design.md) §4.3 for the full-stack verification matrix.

## Pinned Versions

Exact tool versions and checksums are defined in [`scripts/verify-versions.env`](../scripts/verify-versions.env):

| Tool | Version | Source / Verification |
| :--- | :--- | :--- |
| Verus | `0.2026.12.13.c2ee748` | Release tag `release/0.2026.12.13.c2ee748`, archive `verus-0.2026.12.13.c2ee748-x86-linux.zip` (SHA-256 `89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865`) |
| Kani | `0.68.0` | `cargo install --locked kani-verifier --version 0.68.0` + `cargo kani setup` |

To upgrade either tool, update `scripts/verify-versions.env` and verify both runners pass locally and in CI.

## Local Installation

Both install scripts are idempotent and skip downloading/installing when the matching pinned version is already present:

```bash
./scripts/install-verus.sh
./scripts/install-kani.sh
```

Environment variable overrides:

- `VERUS_HOME`: install directory for Verus (default: `$HOME/.local/verus-${VERUS_VERSION}`). The installer manages only `${VERUS_HOME}/verus-x86-linux` (staging on the same filesystem, refusing unrecognized paths, preserving unrelated files in `VERUS_HOME`, and swapping atomically with rollback).
- `VERUS_BIN`: explicit path to a `verus` binary for `scripts/run-verus.sh` (precedence: `VERUS_BIN` → `${VERUS_HOME}/verus-x86-linux/verus` → `PATH`).
- `KANI_HOME`: install directory for Kani's bundle (default: `$HOME/.kani`). `install-kani.sh` checks `${KANI_HOME}/kani-${KANI_VERSION}/bin/{kani-driver,kani-compiler,cbmc}` and `${KANI_HOME}/kani-${KANI_VERSION}/toolchain/bin/cargo`; on CI cache hits where the bundle exists without its rustup nightly toolchain, it reads `rust-toolchain-version` and restores that toolchain (clearing any dangling `toolchain` symlink before falling back to `cargo kani setup`).

## Running Verification Locally

```bash
./scripts/run-verus.sh
./scripts/run-kani.sh
```

Both runners verify that the resolved tool matches the pinned version in `scripts/verify-versions.env` and exit with an explicit expected-vs-actual error on mismatch.

Currently included checks and proofs:

- **Verus:**
  - [`verify/verus/smoke.rs`](../verify/verus/smoke.rs) (`smoke_page_align`)
  - [`verify/verus/hv_disjointness.rs`](../verify/verus/hv_disjointness.rs) (`HV40` partition/page-table ghost model and spatial HPA disjointness proofs)
  - [`verify/verus/hv_pte_confinement.rs`](../verify/verus/hv_pte_confinement.rs) (`HV41` standalone `cvm-hv` 4-level page-table model mirroring commit `d696299`: leaf confinement for `MmuMap`, inductive safety for `MmuBatch` / bounded `MmuUnmap`, `create_user_asid` / `destroy_user_asid` + roundtrip rollback, kernel-ASID immutability, supervisor-only entry area in every root, and hostile-case rejections incl. mismatched `MmuProtect`. Note: `exec_unmap_pages` abstracts `page_table.rs:702 unmap_range_bounded` at 1 unit / 4 KiB page with faithful upper-level-entry skip accounting deferred to `HV42`; empty-table reclamation assumes exact `inc_live`/`dec_live` counters; `AllocSupply` is fixed at batch start; compile-time drift guards in `crates/cvm-hv` are deferred to a follow-up PR; `lemma_non_vacuity_witness` uses `#[verifier::rlimit(40)]`)
  - [`verify/verus/hv_mmu_bounds.rs`](../verify/verus/hv_mmu_bounds.rs) (`HV42` standalone `cvm-hv` sparse 4-level radix-tree model mirroring commit `68c9f8d`: exact `unmap_range_bounded` hole-skip accounting & `<= MMU_WORK_BUDGET` (64) work bound, partial progress & `MmuProgress` resumption/termination, `mid_error` contract & `MmuBatch` rollback, single-ASID `INVPCID` invalidation (skipping iff `!cleared_any`), and copy-before-validate TOCTOU immunity against arbitrary `HostileDmaMutate` interleavings + 4 witnesses. Note: no separate `MAX_MMU_BATCH_LEN` constant exists in `hv-abi`/`cvm-hv` (`mmu_batch.rs:134` uses `MMU_WORK_BUDGET`); compile-time drift guards in `crates/cvm-hv` deferred to a follow-up PR; `lemma_unmap_loop_lookup` uses `#[verifier::rlimit(25)]` and `witness_batch_toctou_immune_reachable` uses `#[verifier::rlimit(30)]`; Z3 emits 5 `'if' cannot be used in patterns.` warnings from Verus-generated SMT2)
  - [`verify/verus/hv_context_quantum.rs`](../verify/verus/hv_context_quantum.rs) (`HV44` model-level GPR/segment-base/`XSAVE` non-interference, `XRSTOR64` init-reset, entry/IST stack scrubbing, `CR3` isolation, failed-switch rollback, and §4.2 nanosecond host-quantum preemption / starvation-free round-robin bound `< N * HOST_QUANTUM_NS` under timely LAPIC tick delivery; mirrors commit `68c9f8d` with 31 constants drift-checked by `scripts/run-verus.sh`; `saved_in_user`/CR3 selection are `HV11`/`HV14` design obligations; single-core, abstract `XSAVE`/stack, and L0-timer-liveness scope limits)
  - [`verify/verus/hv_entry_return.rs`](../verify/verus/hv_entry_return.rs) (`HV43` model-level `SYSCALL`/IST entry to `hv_cr3[c]` from kernel ASID `0` and user ASIDs `1..=63` without `GSBASE`/`SWAPGS` or nested `#VC`/`#VE`, pairwise-disjoint guard-flanked entry/IST stacks, CVE-2018-8897 mid-`SYSCALL`-prologue `#NMI`/`#DB` unconditional `CR3` switch, exact interrupted `CR3` restore on `IRETQ`, `#VC`-only 15-GPR resume copy-back matching `exceptions.rs:1382`, fatal `#DF`/`#MC` & nested `#VC`/`#VE` fail-closed halt, and `SYSRETQ` canonical-`RIP` / sanitized-`RFLAGS` checks incl. explicit `RFLAGS_ALWAYS_1`; mirrors commit `00b48aa` with 96 constants AST drift-checked by `scripts/run-verus.sh`; assumes x86-64 hardware and `global_asm!` prologue faithfulness, notes `IST_VC_VE` sharing & `tdx.rs` fail-closed `#VE` hook, single-core scope)
  - [`verify/verus/hv_swiotlb_confinement.rs`](../verify/verus/hv_swiotlb_confinement.rs) (`HV45` model-level §3.3 Invariant 4 proof that only `L0_SWIOTLB` frames ever hold the SEV-SNP shared RMP attribute or TDX shared-GPA bit: boot validation marks `hv_reserved`, `pt_pool`, and active `R_0..R_N` private while excluding `L0_SWIOTLB`, SNP `register_ghcb_gpa` / `PSC` batch (`TeeAction::ValidatePscBatch`) and TDX `MapGPA` strictly reject private-region overlap/overflow/unaligned/wrong-polarity/`end > shared_bit` requests, strict reclaim rejects hostile L0 already-accepted claims, quarantine blocks sharing and requires zeroization before release, and `check_pte_shared_bit_policy` confines shared PTEs to `L0_SWIOTLB` leaves; mirrors `8ff109e` + PR #133 pure-helper extractions; 32 constants AST drift-checked by `scripts/run-verus.sh`, guard-logic correspondence by inspection; abstract RMP/S-EPT/zeroization/DMA-quiesce, single-PTE policy, and clean-boot-accept scope limits)
  - [`verify/verus/hv_p0_gate_lifecycle.rs`](../verify/verus/hv_p0_gate_lifecycle.rs) (`HV46` model-level Partition 0 call-gate isolation across `0x0100..=0x0106` incl. `test-console` non-probeability, `ENOSYS` for disabled `0x0106` & unknown `>= 0x0107`, and P0 rejection on agent-only calls `0..=4, 7`, plus static slot scrub/reload/restart lifecycle with single-source `step_exec -> (status, state)` coupling: production-faithful lifecycle-unaware `CoreScheduler` FIFO rotation & start-on-idle selection, non-empty W^X supervisor-only kernel mappings (`R--`/`R-X`/`RW-`) on `LoadElf` confined to `slice.hpa`, hardware-faithful PCID-tagged TLB shootdown (`invpcid_single_context_on_core` safe superset over same-core siblings sharing PCID), dynamic bounce-slot transitions (`BounceStart`/`BounceComplete`/`BounceQuarantine`), `ClearHaltedGuard`-faithful `Quiescing`, tightened `ReadyToLoad => !scrub_required`, `HV19` kernel-ASID `is_partition_on_core` guard, `Stop -> Start` wakeup preservation, failed-scrub `Scrubbing` fail-closed, `LoadElf` rollback aligned with `partition_lifecycle.rs:1537-1570`, two-state scrub-before-reuse & `Running`-origin theorems, monotonic `reload_count`, boot `init_state` + `theorem_trace_preserves_wf`, and 6 witness groups; mirrors commit `a415925` rebased on `8ff109e` with 37 constants & `HvStatus`/`P0CallNumber` enum discriminants AST drift-checked by `scripts/run-verus.sh`; explicit scope limits: free `caller_id` input, sole-runnable-partition Stop liveness limit for `HV19`/`IT03`, unmodelled `validate_scheduler_core`/`ctx.validate`/`scheduler.register` errors & shootdown error forwarding, `nat` vs `u64::saturating_add` `reload_count`, `bin/cvm-hv.rs` / volatile zeroing / remote-core IPIs deferred to `IT03`)
  - [`verify/verus/snapfs_pool_model.rs`](../verify/verus/snapfs_pool_model.rs) (`FS40` SnapFS pool state, on-disk set partition, in-memory `FreeAllocTree` split, transition preservation, and tree-to-block refinement skeleton)
  - [`verify/verus/snapfs_block_conservation.rs`](../verify/verus/snapfs_block_conservation.rs) (`FS41` standalone model-level pool duplicating/specializing `FS40` at commit `e6121f33f082b338f420cd4bf2fe8f90378232d6`: `Step`/`next`/`reachable` closure, 5-way block conservation, durable live/snapshot/deadlist + send-hold non-reuse, general mid-TXG `step_restart`, strictly-older hold demotion, oldest-to-newest hold revocation, and 7 reachable witnesses; explicit scope limits documented in file header and `docs/skyuos-m7-notes.md`)
  - [`verify/verus/snapfs_crash_atomicity.rs`](../verify/verus/snapfs_crash_atomicity.rs) (`FS42` standalone model-level proof mirroring `55c3890`: atomic 32-slot uberblock-ring recovery with `min_txg` rewind guard, four-phase TXG commit barriers with CoW data-block disjointness, coalesced `append_group` with per-block crash subsets/tears and chunked zeroing, post-recovery checkpoint under `!key_committed`, fail-volume latch freeze, monotone commit, odd `log_blocks` half-ring parity, standalone `StaleTxg` defense-in-depth witness, and witnesses `(a)`–`(i)`. Explicit scope limits: abstracted crypto/payloads, `FS41` allocator non-reuse dependency, single-ring media loss not modeled, no byte-level data tearing, duplicated `PoolLayout` helpers, correspondence by inspection, `#[verifier::rlimit(20..=50)]` on 11 helpers/witnesses)
  - [`verify/verus/snapfs_send_recv.rs`](../verify/verus/snapfs_send_recv.rs) (`FS43` standalone model-level SnapFS `send`/`recv` proof duplicating shared constants from `snapfs_pool_model.rs` and mirroring `snapfs-core` at commit `d696299`: `Step`/`next`/`reachable` closure, canonical CoW tree height `nlevels`, `L(recv(empty, send_full(B))) == L(B)`, `L(recv(R, send_incremental(A, B))) == L(B)` under `L(R) == L(A)` and verified ancestry `A ⪯ B` (incl. §6.3 height-collapse rule without `FREE`), atomic hostile-stream rejections, and 6 constructive `reachable(s)` witnesses; symbolic digests/MACs and framing envelope documented in explicit scope limits)
  - [`verify/verus/virtio_ring_progress.rs`](../verify/verus/virtio_ring_progress.rs) (`VG41` model-level split-ring free-list invariants, progress, `VG02` wrap saturation, and store-buffered no-lost-wakeup `EVENT_IDX` safety proofs + unfenced counterexample trace)
  - [`verify/verus/ostd_hv_frame.rs`](../verify/verus/ostd_hv_frame.rs) (`FR40` model-level `ostd-hv` three-way GPA/VA disjointness, `MmuBatch` staging bounds/progress monotonicity, bounds-checked `copy_user` chunking, and conditional `ShadowMapModel` confinement with `real_shadow ⊆ model`; constants pinned by `const` asserts in `crates/ostd-hv/src/userspace.rs`)
  - [`verify/verus/io_dual_check_flush.rs`](../verify/verus/io_dual_check_flush.rs) (`IO42` model-level `IO08` `p0-vaes::XtsDualCheck` multi-phase `caller_buf` dual-check zeroize-and-halt model and `IO06` `DeviceFlushGroup` §7.1 pipeline-4 durability, late-flush isolation, failure fan-out, monotonic epoch, and composed trace-level safety proofs + witnesses; explicitly does **not** cover `IO07` `volume_crypto.rs`)
  - [`verify/verus/linux_abi_fd_task.rs`](../verify/verus/linux_abi_fd_task.rs) (`LX40` standalone model-level Linux ABI proofs mirroring commit `359f2ea`: per-process FD capability isolation, `O_CLOEXEC`/`FD_CLOEXEC` closure on committed `execve`, lowest-free-slot allocation and exact OFD refcount conservation; acyclic depth-`<= 4` `epoll` DAG rejecting self/cycle/over-depth `ADD` with `EINVAL` matching `epoll.rs:825-886` + bounded readiness walk; `futex` atomic compare-before-park, FIFO `wake`/`requeue` conservation, single-queue-per-task & `<= max_tasks` bounds; and `execve` `MMU_WORK_BUDGET` (64) batch chunking, `DEFAULT_MAX_PREPOP_PAGES` (64) segment cap, `MAX_ELF_TOTAL_MEMSZ` (512 MiB), combined `cvm-hv/src/mmu_map.rs:159` W^X boundary, disjoint stack/`PROT_NONE` guard VMA, and recoverable rollback. Explicit scope limits documented in file header and `docs/skyuos-m7-notes.md`)
- **Kani:**
  - `hv-abi` (`smoke_kani_placeholder` in [`crates/hv-abi/src/lib.rs`](../crates/hv-abi/src/lib.rs))
  - `cvm-hv` (`HV45` real-function harnesses in [`crates/cvm-hv/src/tee_kani.rs`](../crates/cvm-hv/src/tee_kani.rs) with `kani::cover!` reachability checks and `Err`-branch completeness: SEV-SNP `decode_ghcb_msr_cpuid_resp`/`decode_ghcb_msr_sev_info_resp`/`verify_shared_range_against_validated_map` (incl. symbolic partition-overlap rejection)/`SnpPageStateEntry::new`/15-byte `decode_ioio_insn` & `decode_msr_insn`/exact `is_allowed_cpuid_leaf`, handlers `handle_vc_cpuid`/`handle_vc_ioio`/`handle_vc_msr`/`handle_vc_exception` pre-map guards/`check_register_ghcb_response`/`check_psc_msr_response`/`check_psc_batch_response` over symbolic `SnpHardwareOps` snapshots, shared `validate_advance_rip`, TDX `is_allowed_tdx_cpuid`/`sanitize_vmcall_args`/`validate_map_gpa_against_validated_map` (both polarities)/`validate_pte_shared_bit_policy` (level 1 & 2 leaves)/`validate_private_page_table_tree` bad-root early return & budget-0 present-entry rejection, `decode_mmu_op_words`/`validate_batch_staging` (`MMU_WORK_BUDGET <= 64`, alignment, overflow, arena end), `is_hpa_range_in_swiotlb`/`swiotlb_contains_pfn`/`validate_p0_bounce_buffer`, `kani_partition_map_is_valid` (`#[test]` non-vacuity check), and `BounceArena` **arithmetic helpers only** (`bounce_extent_frames_needed`/`bounce_extent_byte_bounds` — no `BounceArena` struct, bitmap, `alloc_extent`, copy-path, or TOCTOU unwinding))
  - `virtio-guest` (`VG40` split-ring descriptor index safety and no-double-free harnesses in [`crates/virtio-guest/src/kani_harnesses.rs`](../crates/virtio-guest/src/kani_harnesses.rs))
  - `ostd-hv` (`FR40` GPA split disjointness, `from_raw_parts` bounds, validator/batch/map/protect/unmap confinement & committed-prefix shadow checks, real cap-64 `MmuBatch`, progress monotonicity/alignment, `copy_user` bounds/permissions/round-trip, and `OstdDmaRegion` harnesses in [`crates/ostd-hv/src/kani_harnesses.rs`](../crates/ostd-hv/src/kani_harnesses.rs))
  - `partition0-io` (`IO40` device-side split-ring, `need_event`, `VirtioBlkReqHdr`/`VolumeExtent`, `VirtioNetHdr`, GSO/IPv4/TCP/MSS clamping, and RFC 1624 harnesses in [`crates/partition0-io/src/device_ring_kani.rs`](../crates/partition0-io/src/device_ring_kani.rs) and [`crates/partition0-io/src/net_backend_kani.rs`](../crates/partition0-io/src/net_backend_kani.rs))
- **Model checking (zero-dep explicit-state BFS & bounded production injection-point enumeration, `cargo test`):**
  - `partition0-io` (`IO41` bounded injection-point enumeration for `WorkerPoller::transition_to_sleep_with_ops`, `SplitRing::{recheck_used_event_before_halt, push_avail_and_should_notify}` + abstract two-worker sleep / per-queue `used_event` mirror / pure `DmaNotify` ↔ `PollOrHalt` / bidirectional BFS models + negative mutants + non-vacuous live harness in [`crates/partition0-io/tests/sleep_model_check.rs`](../crates/partition0-io/tests/sleep_model_check.rs))

## Adding New Proofs and Harnesses

- **Verus:** Add the proof file path to the `VERUS_FILES` array in [`scripts/run-verus.sh`](../scripts/run-verus.sh).
- **Kani:** Add the crate name to the `KANI_PACKAGES` array in [`scripts/run-kani.sh`](../scripts/run-kani.sh). In that crate's `Cargo.toml`, add:
  ```toml
  [lints.rust]
  unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }
  ```
  and gate proof harnesses under `#[cfg(kani)]`.

## CI Workflow

[`.github/workflows/verify.yml`](../.github/workflows/verify.yml) runs on every `pull_request` and push to `main`:

1. Checks out the repository and installs the pinned Rust toolchain from `rust-toolchain.toml` via `rustup toolchain install --no-self-update`.
2. Loads `VERUS_VERSION`, `VERUS_SHA256`, and `KANI_VERSION` from `scripts/verify-versions.env`.
3. Restores caches for `~/.local/verus-${VERUS_VERSION}`, `~/.kani/kani-${KANI_VERSION}`, and Kani's cargo binaries (`~/.cargo/bin/cargo-kani`, `~/.cargo/bin/kani`).
4. Runs `scripts/install-verus.sh`, `scripts/install-kani.sh`, `scripts/run-verus.sh`, and `scripts/run-kani.sh`.
