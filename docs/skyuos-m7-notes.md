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
    - `src/vaes.rs`: Private `x86_64` `#![no_std]` `CPUID`/`XGETBV(0)` probe (`OSXSAVE`, `XCR0 & 0xE6 == 0xE6`, `CPUID.07H.0:EBX.AVX512F`, `CPUID.07H.0:ECX.VAES`, cached atomically) and `#[target_feature(enable = "avx512f,vaes")]` 8-block interleaved `VAES` encrypt-then-decrypt with in-register compare (`vpxorq` + `vptestmq` across two ZMM registers) and decrypt kernels. Gated on `all(target_arch = "x86_64", target_feature = "sse")` to avoid Rust's `#[deny(x86_softfloat_sse)]` on soft-float `x86_64-unknown-none`.
    - `src/lib.rs`: Safe public API with no `unsafe` exposed to callers.
  - `docs/skyuos-design.md` §4.3 (`†` amendment): Documented `p0-vaes`'s exact three-part `unsafe` surface.
- Exported APIs (`p0_vaes`):
  - Constants: `XTS_KEY_LEN` (64), `XTS_AES_KEY_LEN` (32), `XTS_BLOCK_LEN` (16), `XTS_SECTOR_SIZE` (512), `XTS_DATA_UNIT_SIZE` (4096), `INTERLEAVE_BLOCKS` (8), `INTERLEAVE_BYTES` (128).
  - Feature selection: `enum Backend { Avx512Vaes, ScalarFallback }`, `fn has_avx512_vaes() -> bool`, `fn backend() -> Backend`.
  - Results & errors: `struct DualCheckResult { pub blocks_verified: usize, pub backend: Backend }`, `enum DualCheckError { EmptyBuffer, UnalignedLength { len, alignment }, LbaOverflow, Mismatch { block_offset }, Halted }`.
  - Engine: `struct XtsDualCheck` (`new`, `new_scalar`, `backend`, `is_halted`, `halt_and_zeroize`, `encrypt_data_unit`, `decrypt_data_unit`, `encrypt_blocks`, `decrypt_blocks`; `Drop` calls `halt_and_zeroize`; `Debug` redacts key material).
- Pointers for `IO42`:
  - `XtsDualCheck` holds four independently expanded round-key schedules (`enc_data_rk`, `dec_data_rk`, `enc_tweak_rk`, `ver_tweak_rk`) so a single-bit fault in either `K1`/`K2` expansion, tweak state, or ciphertext register triggers `DualCheckError::Mismatch { block_offset }`.
  - Ciphertext is held in ZMM registers (AVX-512 path) or stack scratch buffers (scalar path) and written to the caller slice only after the entire 8-block batch passes verification; on mismatch in `encrypt_blocks`, the entire multi-block caller buffer and all four key schedules are volatile-zeroized and `halted = true` is latched permanently.
  - For bare-metal Partition 0 targets enabling SSE/XSAVE in their target spec, `vaes` activates automatically via `target_feature = "sse"`; the default soft-float `x86_64-unknown-none` target compiles cleanly on `ScalarFallback`.
  - Because `p0-vaes` has zero external dependencies and is strictly `#![no_std]`, Verus/model code in `IO42` can mirror the `halted` latch + zeroize-on-mismatch state transition directly against `DualCheckError::{Mismatch, Halted}`.
  - Note: Devbox CPU lacks `avx512f`/`vaes`, so `avx512_vaes_symbol_compiles_and_matches_scalar_when_available` asserts symbol compilation/linkage and auto-skips runtime AVX-512 execution; run `cargo test -p p0-vaes` on Zen 4/5 or Emerald Rapids hardware (`IT09`) to exercise the live AVX-512F/VAES parity test.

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
