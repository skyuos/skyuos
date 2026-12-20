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

_Pending._

## FR01

_Pending._

## FR02

_Pending._
