# SkyuOS Milestone M0 Notes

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

_Pending._

## WS03

_Pending._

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

_Pending._

## WS06

_Pending._

## FR01

_Pending._

## FR02

_Pending._
