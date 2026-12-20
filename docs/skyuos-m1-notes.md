# SkyuOS Milestone M1 Notes

Shared implementation notes for Milestone M1 (*SnapFS on host*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## Milestone Overview

- Goal: All `SnapFS` implementation crates (`snapfs-core`, `snapfs-sim`, `snapfs-tools`), Phase 1 test suites, the checkpoint manifest/store foundations (`CK01`, `CK02`), and the Verus pool model (`FS40`) pass in userspace on the host.
- Gate tasks: `FS28`, `FS31`, `FS32`, `FS34`, `FS40` (36 tasks total: `CK01`, `CK02`, `FS01`–`FS28`, `FS30`–`FS34`, `FS40`).
- `snapfs-core` stays `#![no_std]` and `#![forbid(unsafe_code)]`, with zero external dependencies until cryptographic/compression crates are introduced (`FS04`).

## CK01

- Branch: `gemini/CK01-manifest-types`
- Scope (`crates/ckpt-types`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`):
  - `Cargo.toml`: added `blake3 = { version = "1", default-features = false }` (verified zero-`std` compilation for `x86_64-unknown-none`; normal dep closure: `blake3`, `arrayvec`, `cfg-if`, `constant_time_eq`, `cpufeatures`).
  - `src/manifest.rs`: constants (`MANIFEST_MAGIC = *b"SKYUMAN1"`, `MANIFEST_VERSION = 1`, `LINEAGE_ID_LEN = 16`, `DIGEST_128_LEN = 16`, `DIGEST_256_LEN = 32`, `MAX_OBJECT_KEY_LEN = 1024`, `MAX_PACKS = 4096`), `ManifestId` (`as_bytes`, `from_bytes`, `From<[u8; 32]>`), `ObjectRef` (`validate` rejects empty keys, keys over `MAX_OBJECT_KEY_LEN`, and NUL bytes), `CheckpointManifest` matching `docs/skyuos-design.md` §6.5, and `ManifestError` (`Display` + `core::error::Error`).
  - Canonical deterministic little-endian codec: `encode`, `encode_with_id`, strict `decode` (checks magic, version, truncation, trailing bytes, `base` tag in `{0, 1}`, UTF-8, key validity, `seq >= 1` when `base.is_some()` allowing mid-lineage full sends with `base = None` and `seq >= 1`, `packs.len() <= MAX_PACKS`, overflow), and `manifest_id` (`BLAKE3-256` of canonical encoding, delegating to `encode_with_id`).
  - `src/lib.rs`: re-exports manifest types/constants and adds 14 unit tests covering full/incremental round-trips (empty & multi-pack), wire layout, `manifest_id` determinism and field mutation sensitivity, and every `ManifestError` case (including truncation at every byte boundary and `pack_count = u32::MAX`).
  - `crates/snapfs-core` untouched (`FS23` wires `ckpt-types` into stream headers later).
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p ckpt-types`
  - `CARGO_BUILD_JOBS=2 cargo check -p ckpt-types --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p ckpt-types --no-deps --locked`

## CK02

_Pending._

## FS01

- Branch: `gemini/FS01-blockio-core-types`
- Scope (`crates/snapfs-core`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps):
  - `src/types.rs`: `BLOCK_SIZE = 4096`, `SECTOR_SIZE = 512`, `SECTORS_PER_BLOCK = 8`; strong newtypes `BlockId` (`HOLE = BlockId(0)`, `is_hole`, `to_sector_offset`, `to_byte_offset`, checked add/sub), `Txg` (`ZERO`, `next`), `ObjectId` (`META_DNODE = ObjectId(0)`, `is_meta_dnode`, `next`); `BlockIoError` (`IoError`, `OutOfBounds`, `UnalignedLength`, `InvalidBlockCount`, `VolumeFailed`, `NotSupported`) with `core::fmt::Display`.
  - `src/block_io.rs`: object-safe `BlockIo` trait (`num_blocks`, `read_blocks`, `write_blocks`, `flush`, plus default `read_batch`/`write_batch` over `ReadRequest<'a>`/`WriteRequest<'a>`), `&mut T` forwarding impl, and shared `validate_block_range` helper.
  - `src/machine.rs`: stack-allocated `Effects<T, const N: usize>` (no `alloc`, no `unsafe`, `push`, `as_slice`, `iter`, `len`, `is_empty`, `capacity`, `is_full`, `clear`), `EffectBatch` (`MAX_EFFECTS = 8`), `FsEvent`, `FsEffect`, `MachineState`, and `SnapFsMachine::step` with sticky `MachineState::Failed(err)` semantics.
  - Unit tests cover constants, newtype semantics/overflow checks, `BlockIo` bounds/alignment/batching/object-safety, and `SnapFsMachine` lifecycle and sticky-failure behavior.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
- Design note: `Effects<T, const N: usize>` stores `[T; N]` for `T: Copy` so `as_slice(&self) -> &[T]` works without `unsafe` or `alloc`; `PartialEq` and `Debug` inspect only `&self.items[..self.len]`.

## FS02

_Pending._

## FS03

_Pending._

## FS04

_Pending._

## FS05

_Pending._

## FS06

_Pending._

## FS07

_Pending._

## FS08

_Pending._

## FS09

_Pending._

## FS10

_Pending._

## FS11

_Pending._

## FS12

_Pending._

## FS13

_Pending._

## FS14

_Pending._

## FS15

_Pending._

## FS16

_Pending._

## FS17

_Pending._

## FS18

_Pending._

## FS19

_Pending._

## FS20

_Pending._

## FS21

_Pending._

## FS22

_Pending._

## FS23

_Pending._

## FS24

_Pending._

## FS25

_Pending._

## FS26

_Pending._

## FS27

_Pending._

## FS28

_Pending._

## FS30

_Pending._

## FS31

_Pending._

## FS32

_Pending._

## FS33

_Pending._

## FS34

_Pending._

## FS40

_Pending._
