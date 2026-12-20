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

_Pending._

## WS05

_Pending._

## WS06

_Pending._

## FR01

_Pending._

## FR02

_Pending._
