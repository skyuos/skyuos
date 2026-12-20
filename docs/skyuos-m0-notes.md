# SkyuOS Milestone M0 Notes

**Status: M0: Foundations — COMPLETE (8/8)**

Shared implementation notes for Milestone M0 (*Foundations*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## Environment and Toolchain

- Pinned toolchain (`rust-toolchain.toml`): `rustc 1.100.1` (`20ddd0171 2026-11-25`), `cargo 1.100.1`.
- Components: `rustfmt`, `clippy`, `rust-src`, `llvm-tools`.
- Cross target: `x86_64-unknown-none` (host: `x86_64-unknown-linux-gnu`).
- Dev VM: 4 vCPU, 15 GiB RAM, no `/dev/kvm`.

## WS01

- Branch: `gemini/WS01-cargo-workspace` (PR #3)
- Scope: Root Cargo workspace (`resolver = "2"`, `[workspace.package]` version `0.1.0`, edition `2021`, license `Apache-2.0 OR MIT`), `rust-toolchain.toml`, `.gitignore` (keeping `Cargo.lock` tracked), and all 15 empty member crates under `crates/`.
- Safe crates (`#![forbid(unsafe_code)]`, 11):
  - `#![no_std]`: `hv-abi`, `frame-api`, `ckpt-types`, `snapfs-core`, `virtio-guest`, `net-core`, `linux-abi`, `partition0-io`
  - `std` by default with `no_std` support (`--no-default-features`): `frame-mock` (`default = ["std"]`, `std = []`)
  - `std`: `snapfs-sim`, `snapfs-tools`
- `unsafe`-allowed crates (`#![no_std]`, no `#![forbid(unsafe_code)]`, design §4.3, 4):
  - `ostd-hv`, `cvm-hv`, `p0-frame`, `p0-vaes`
- Verification commands:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo build --workspace`
  - `cargo test --workspace`
  - `cargo check -p hv-abi -p frame-api -p ckpt-types -p snapfs-core -p virtio-guest -p net-core -p linux-abi -p ostd-hv -p cvm-hv -p p0-frame -p p0-vaes -p partition0-io --target x86_64-unknown-none`
  - `cargo check -p frame-mock --no-default-features --target x86_64-unknown-none`
- Gotchas:
  - Do not define `#[panic_handler]` in library crates checked with `cargo check --target x86_64-unknown-none`; only `check` is run on libs (unit tests run on the host target where `std` provides the test harness and panic handler).
  - `frame-mock` enables `std` by default so workspace host builds/tests work without extra feature flags; `no_std` compatibility is checked with `--no-default-features`.
  - Keep `Cargo.lock` tracked in git for reproducible builds across CI and local machines.

## WS02

- Branch: `gemini/WS02-ci-lint-test`
- Scope:
  - `.github/workflows/ci.yml`: triggers on `pull_request` and `push` to `main`; installs the pinned toolchain directly from `rust-toolchain.toml` (`rustup toolchain install --no-self-update`); caches Cargo state via `Swatinem/rust-cache@v2`; runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `python3 scripts/check-unsafe.py --self-test && python3 scripts/check-unsafe.py`, and `x86_64-unknown-none` `cargo check` for the 12 `#![no_std]` crates plus `frame-mock --no-default-features`.
  - `scripts/check-unsafe.py`: dynamically discovers all workspace members via `cargo metadata --no-deps --format-version 1`; exempts only the exact design §4.3 allowlist (`cvm-hv`, `ostd-hv`, `p0-frame`, `p0-vaes`); verifies every `lib`/`bin` target root (`target["src_path"]`) contains a leading crate inner attribute `#![forbid(unsafe_code)]` (outside comments/strings and `cfg_attr(...)`, stopping at the first non-inner-attribute token); scans all `.rs` files in each safe crate (`src/`, `tests/`, `benches/`, `examples/`, `build.rs`, skipping only the resolved Cargo `target_directory`, `.git/`, and other crate roots) with a Rust lexer handling `//`, nested `/* ... */`, strings, byte/C strings, raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`), and char/byte-char literals vs lifetimes; rejects `unsafe` keyword tokens and `allow`/`warn`/`expect(unsafe_code)` attributes (including inside `cfg_attr`). Includes `--self-test` using `tempfile.TemporaryDirectory()`.
- Verification commands:
  - `python3 scripts/check-unsafe.py --self-test && python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test --workspace`
- Gotchas:
  - `dtolnay/rust-toolchain` ignores `rust-toolchain.toml`, so `ci.yml` invokes `rustup toolchain install --no-self-update` directly to keep `rust-toolchain.toml` as the single source of truth.
  - `scripts/check-unsafe.py` checks `unsafe` only as a full identifier token (so `unsafe_code` and `unsafe_helper` are not false positives), requires `#![forbid(unsafe_code)]` in the leading `#![...]` attribute sequence outside `cfg_attr(...)`, and skips only the resolved Cargo `target_directory` (so modules like `src/target/mod.rs` are still scanned).

## WS03

- Branch: `gemini/WS03-ci-verus-kani`
- Scope: Pinned Verus (`0.2026.12.13.c2ee748`) and Kani (`0.68.0`) versions in `scripts/verify-versions.env`, installer and runner scripts (`scripts/install-verus.sh`, `scripts/install-kani.sh`, `scripts/run-verus.sh`, `scripts/run-kani.sh`), `.github/workflows/verify.yml`, `verify/verus/smoke.rs`, zero-`unsafe` Kani smoke harness in `crates/hv-abi` (`unexpected_cfgs` configured for `cfg(kani)`), and `docs/verification.md`.
- Verification commands:
  - `bash -n scripts/*.sh`
  - `./scripts/install-verus.sh`
  - `./scripts/install-kani.sh`
  - `./scripts/run-verus.sh`
  - `./scripts/run-kani.sh`
- Gotchas:
  - `hv-abi` declares `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` in `crates/hv-abi/Cargo.toml` so `clippy -D warnings` stays clean without editing root `Cargo.toml`.
  - The Kani placeholder module sits at the bottom of `crates/hv-abi/src/lib.rs` (after `mod tests`) to avoid merge conflicts with `WS04`.
  - `.github/workflows/verify.yml` sources `scripts/verify-versions.env` and writes unquoted values into `$GITHUB_ENV` (GitHub Actions does not strip shell quotes from `$GITHUB_ENV`).

## WS04

- Branch: `gemini/WS04-hv-abi-hypercalls`
- Scope: Added `crates/hv-abi/src/hypercall.rs` (re-exported from `src/lib.rs`) defining the agent hypercall ABI (`HvCallNumber` `0..=7`, `0x0100..` reserved for Partition 0 in `WS06`), `HvStatus`, `ProtFlags`, `MmuOpKind`, `MmuOp`, `MmuProgress`, `HvCall` with `SYSCALL` register encode/decode, `UserRegs` (160 B), `UserExitReason`, and `UserExitInfo` (24 B), plus layout tests (`size_of`, `align_of`, `offset_of!`). Amended `docs/skyuos-design.md` §3.2 (`†`).
- Constants: `PAGE_SIZE = 4096`, `LARGE_PAGE_SIZE = 2 MiB`, `MMU_WORK_BUDGET = 64`, `USER_VA_LIMIT = 1 << 47`, `KERNEL_ASID = 0`, `MAX_USER_ASIDS = 63`, `MMU_OP_PROT_MASK = 0x7`, `MMU_OP_KIND_SHIFT = 8`, `MMU_OP_KIND_MASK = 0x300`.
- Key ABI note: `HvCall::from_raw_regs` enforces framing only (call number, zero-extended narrow args, unused arg regs `== 0`, valid `ProtFlags`); semantic checks (`asid == 0`, `asid > MAX_USER_ASIDS`, `count > 64`, `gpa >= ram_len`) belong in the hypervisor dispatcher.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p hv-abi`
  - `CARGO_BUILD_JOBS=2 cargo check -p hv-abi --target x86_64-unknown-none`

## WS05

- Branch: `gemini/WS05-hv-abi-shared-pages`
- Scope: Added `crates/hv-abi/src/shared.rs`, `crates/hv-abi/src/arena.rs`, and `crates/hv-abi/src/snap_ctrl.rs` (re-exported from `src/lib.rs`). Amended `docs/skyuos-design.md` §3.1, §4.2, §5, and §6.3 (`†`; §3.2 untouched).
  - `shared.rs`: Event bits (`EV_TIMER`, `EV_VIRTIO_BLK`, `EV_VIRTIO_NET`, `EV_SNAP_DOORBELL`, `EV_ALL_VALID = 0x0F`), `VcpuSharedState` (`#[repr(C, align(64))]`, 64 B) with overflow-safe `monotonic_ns_from_tsc` (`tsc_shift < 64`, `saturating_sub` below epoch), and `BootInfo` (`#[repr(C, align(4096))]`, 4096 B, magic `"SKYUBOOT"`, version `1`) with `validate()` (including `tsc_mult != 0`, `ram_len <= USER_VA_LIMIT`, 2 MiB-aligned `dma_arena_base`, and `vcpu_shared_state_gpa + 64 <= ram_len`) and NUL-separated `init_args()` iterator (preserving empty args uniformly via `slice::Split`).
  - `arena.rs`: Exact non-overlapping page-aligned 16 MiB `[STATIC_DMA_ARENA]` map (`MMU_BATCH_STAGING`, `SNAP_CTRL_QUEUE` with `G2P` 32 × 128 B slots and `P2G` 128 × 32 B slots in 4 KiB power-of-two data regions plus 64 B `SnapCtrlRingHeader` slot cursors, `CONSOLE_RING` with 64 B `ConsoleRingHeader` byte cursors and 32 KiB power-of-two data region, `VIRTIO_QUEUE_META` with config page + 3 × 12 KiB split rings + 4 KiB reserved, `VIRTIO_BLK_DATA`, `VIRTIO_NET_RX_DATA`, `VIRTIO_NET_TX_DATA`).
  - `snap_ctrl.rs`: Byte-by-byte LE codecs (`#![forbid(unsafe_code)]`) for `SnapAck` (128 B, tag `0x01`, opaque 64 B `root_blkptr`, rejects payload on `Skipped` for both encode and decode), `SnapRelease` (32 B, tag `0x02`), and `SnapRevoke` (32 B, tag `0x03`). All decoders strictly reject wrong lengths/tags, unknown enum bytes, and nonzero reserved bytes.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p hv-abi`
  - `CARGO_BUILD_JOBS=2 cargo check -p hv-abi --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p hv-abi --no-deps --locked`

## WS06

- Branch: `gemini/WS06-hv-abi-p0-interface`
- Scope: Added default-off Cargo feature `test-console` in `crates/hv-abi/Cargo.toml` and implemented `crates/hv-abi/src/p0.rs` (re-exported from `src/lib.rs`) defining the privileged Partition 0 interface (`P0_CALL_BASE = 0x0100`, disjoint from agent `0..=7`): `P0CallNumber` (`0x0100..=0x0106`), `P0_EV_*` event bits (`0x0F`), `AttestationProtocolTag`, `AttestationReq` (216 B), `TeeKind`, `AttestationRespHeader` (80 B), `BounceIoOp`, `BounceIoDesc` (40 B, `buf_gpa` in P0 GPA space, `lba` in 512-byte sectors), `BounceIoComp` (16 B), `SnapCommitAckNotice` (8 B), `PartitionOp`, `PartitionState`, `PartitionLoadSpec` (32 B), and `P0Call` register encode/decode using the `WS04` `SYSCALL` convention. Amended `docs/skyuos-design.md` §3.2, §8, and §8.1 (`†`).
- Feature gating: `ConsoleWrite` (`0x0106`) is compiled only under `--features test-console` (off by default). Without `test-console`, `P0CallNumber::try_from(0x0106)` returns `Err(0x0106)` and `P0Call::from_raw_regs` returns `Err(HvStatus::Enosys)`. Confidential launch profiles must keep `test-console` disabled because the host is untrusted.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo clippy -p hv-abi --features test-console --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p hv-abi`
  - `CARGO_BUILD_JOBS=2 cargo test -p hv-abi --features test-console`
  - `CARGO_BUILD_JOBS=2 cargo check -p hv-abi --target x86_64-unknown-none`
  - `CARGO_BUILD_JOBS=2 cargo check -p hv-abi --features test-console --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p hv-abi --no-deps --locked`

## FR01

- Branch: `gemini/FR01-frame-api-traits`
- Scope: Added `hv-abi` path dependency to `crates/frame-api/Cargo.toml` and implemented `#![no_std]` + `#![forbid(unsafe_code)]` trait contracts in `crates/frame-api/src/lib.rs`:
  - `EventMask` (`#[repr(transparent)]`, matching `hv_abi::EV_*` and `EV_ALL_VALID`): `from_bits`, `from_bits_truncate`, `bits`, `is_empty`, `contains`, `union`, `intersection`, `insert`, `remove`, plus `BitOr`/`BitOrAssign`/`BitAnd`/`BitAndAssign`.
  - `FrameError` (`Display` + `core::error::Error`): `Hypercall(HvStatus)`, `OutOfBounds`, `Unaligned`, `InvalidAsid`, `InvalidRange`, `Fault`, `NoMemory`, `InvalidState`, `InvalidRecord`, with `From<HvStatus>` (`Enomem -> NoMemory`, `Efault -> Fault`, `Einval -> InvalidRange`, others -> `Hypercall`) and `From<SnapCtrlError>` (`-> InvalidRecord`).
  - `UntypedSliceOps`: `&self` bounds-checked `read_bytes`/`write_bytes`, aligned little-endian atomic `load_u16_acquire`/`store_u16_release`/`load_u32_acquire`/`store_u32_release`, and `fence_seq_cst` so shared DMA arenas (`Arc<Vec<AtomicU32>>` in `frame-mock` and volatile/atomic regions in `ostd-hv`/`p0-frame`) stay usable under `#![forbid(unsafe_code)]`.
  - `VmSpaceOps`: `untyped_ram_range`, `map_untyped`, `map_batch` (up to `MMU_WORK_BUDGET` = 64 ops), `unmap`, `protect`, `run_user` (`regs` updated only on `Ok`), `copy_from_user`, `copy_to_user`, plus bounds/alignment-checked untyped RAM accessors (`read_untyped`, `write_untyped`, `zero_untyped_page`, `copy_untyped_page`) so safe `linux-abi` can zero, copy CoW pages, and pre-populate RO/RX pages before `map_batch`. All four MMU calls return `Ok(MmuProgress)` whenever a valid `MmuProgress` was produced (including stopping errors like `Enomem`), reserving `Err(FrameError)` for pre-call/framing/transport failures. `map_untyped`/`map_batch`/`protect` require 4 KiB-aligned GPAs inside `untyped_ram_range()` and reject `ProtFlags::NONE` (`mprotect(PROT_NONE)` uses `unmap` while retaining the GPA in VMA metadata). `protect` requires an already-present mapping matching `gpa`.
  - `VerifiedFrame`: `UserSpace`, `DmaRegion`, `boot_info`, `user_space`/`user_space_mut`, `dma_region`/`dma_region_mut`, `take_pending_events`, `set_events_masked`, `dma_notify`, `arm_timer`, `monotonic_ns`, `wall_clock_ns(&self) -> u64` (design §4.1), `halt_until_event`, and `ack_snapshot_commit(&mut self, ack: &SnapAck) -> Result<(), FrameError>` using `SnapCtrlRingHeader` (`head` @ `+0`, `tail` @ `+4`) in `SNAP_CTRL_G2P_RING` as the single source of truth (Acquire-load `tail`/`head`, check capacity, write slot, Release-store `head + 1` immediately before `HvCall::SnapCommitAck`).
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p frame-api`
  - `CARGO_BUILD_JOBS=2 cargo check -p frame-api --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p frame-api --no-deps --locked`

## FR02

- Branch: `gemini/FR02-frame-mock`
- Scope: Added `frame-api` and `hv-abi` dependencies to `crates/frame-mock/Cargo.toml` (keeping `default = ["std"]`, `std = []`) and implemented `#![forbid(unsafe_code)]` generic contract suite + host mock in `crates/frame-mock`:
  - `src/contract.rs` (strictly `#![no_std]`, zero heap, zero `unsafe` for `HV30` bare-metal reuse): `ContractConfig`, `ContractFailure` (`Display` + `core::error::Error`), `run_all<F: VerifiedFrame>`, and individual public check functions covering: (1) `asid = 0` rejection across all MMU/exec/copy ops (leaving `UserRegs` unchanged), (2) `vaddr >= USER_VA_LIMIT` / unaligned `vaddr`/`gpa` / GPA outside `untyped_ram_range()` / `ProtFlags::NONE` rejection, (3) `*_untyped*` accessors (including self-copy no-op and OOB/unaligned rejections), (4) `map_untyped` -> `copy_to_user`/`copy_from_user` -> `protect` -> `unmap` (RO write fault, unmapped/mismatched `protect`, post-unmap fault), (5) `map_batch` (empty batch, mid-batch invalid `vaddr`/`gpa` stop leaving prefix mapped and suffix untouched, `> 64`-op resume), (6) partial `unmap` over 100 contiguous pages, (7) sparse 2 MiB-spaced page-table quota exhaustion (`Enomem` strictly before `expected_pt_quota_frames`) and reclamation on `unmap`, (8) `DmaRegion` byte R/W + aligned atomic `u16`/`u32` acquire/release + `fence_seq_cst` + OOB/unaligned rejection, and (9) `take_pending_events` clearing, non-decreasing `monotonic_ns`, and `ack_snapshot_commit` encoding + `SnapCtrlRingHeader.head` advancement in `SNAP_CTRL_G2P_RING`.
  - `src/mock.rs` (`#[cfg(feature = "std")]`): `MockDmaRegion` (`Clone`, `Arc<Vec<AtomicU32>>` with CAS byte/`u16` lane updates so sibling lanes never tear, true `Acquire`/`Release` + `SeqCst` fence, `pop_snap_ack` / `capture_snap_acks`), `MockUserSpace` (`MAX_USER_ASIDS = 63`, `USER_VA_LIMIT`, `[USER_AND_CACHE_UNTYPED]` disjointness, transactional 4-level page-table frame counting and reclamation against configurable `pt_quota_frames`, `MMU_WORK_BUDGET = 64` copy-before-validate `map_batch` and absent-table-skipping `unmap`, atomic cross-page validation on `copy_from_user`/`copy_to_user`, `run_user` immediate `PendingEvent` preemption when unmasked + pluggable `RunUserCallback`), and `MockFrame` (validated `BootInfo`, controllable clock/timer via `advance_ns`/`arm_timer`/`check_timer`, `inject_events`, `recorded_dma_notifies`, single-source-of-truth `SnapCtrlRingHeader` `ack_snapshot_commit` matching `FR01` ordering).
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p frame-mock`
  - `CARGO_BUILD_JOBS=2 cargo check -p frame-mock --no-default-features --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p frame-mock --no-deps --locked`
