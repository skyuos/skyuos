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

- Branch: `gemini/CK02-mock-object-store`
- Scope (`crates/partition0-io`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`):
  - `Cargo.toml`: added `blake3 = { version = "1", default-features = false }` and `ckpt-types = { path = "../ckpt-types" }`.
  - `src/object_store.rs`:
    - `ObjectStoreError` (`NotFound`, `InvalidKey`, `PartialUpload`, `ChecksumMismatch`, `IoError`) implementing `core::fmt::Display` and `core::error::Error`.
    - Object-safe `ObjectStore` trait (`put_object`, `get_object`, `head_object`, `delete_object`, all taking `&mut self` matching `snapfs_core::BlockIo` and mutable `CK10` network sessions) returning `ckpt_types::ObjectRef` with `len` and `BLAKE3-256` digest of stored bytes.
    - `MockObjectStore` (`Send + Sync`) backed by `BTreeMap<String, Vec<u8>>` with strict read-after-write consistency, `ckpt-types` key validation (non-empty, `<= MAX_OBJECT_KEY_LEN`, no NUL bytes), inspection helpers (`keys`, `len`, `is_empty`, `contains_key`), and deterministic one-shot fault injection (`fail_next_put`, `inject_partial_upload`, `inject_corrupt_reported_checksum`, `inject_get_error` in a plain `BTreeMap`, `clear_faults`).
    - Fault precedence: key validation runs first (never consumes faults); `fail_next_put` runs before `partial_upload`; `partial_upload` returns `PartialUpload` without committing or overwriting any existing object and without consuming `corrupt_reported_checksum`; `corrupt_reported_checksum` commits the true bytes while flipping byte 0 of the returned `ObjectRef::blake3_256` so publishers detect mismatch on confirmation.
  - `src/lib.rs`: added `extern crate alloc;`, `pub mod object_store;`, and re-exports (`MockObjectStore`, `ObjectStore`, `ObjectStoreError`).
  - Unit tests (10 tests in `object_store::tests`): round-trip/read-after-write/BLAKE3-256 accuracy, invalid key rejection matching `ObjectRef::validate`, one-shot `fail_next_put`, `inject_partial_upload` leaving absent keys uncommitted and existing keys untouched, `inject_corrupt_reported_checksum`, fault ordering, one-shot `inject_get_error`, `clear_faults`, `Display` + `core::error::Error`, and `dyn ObjectStore` object safety.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p partition0-io`
  - `CARGO_BUILD_JOBS=2 cargo check -p partition0-io --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p partition0-io --no-deps --locked`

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

- Branch: `gemini/FS02-blkptr-codec`
- Scope (`crates/snapfs-core`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps):
  - `src/blkptr.rs`: `BLKPTR_LEN = 64`, `BLKPTRS_PER_INDIRECT = BLOCK_SIZE / BLKPTR_LEN` (`64`), `MAX_PHYS_LEN_SECTORS = 8`, `MAX_LEVEL = 7`, `flags` bit-layout constants (`FLAG_COMPRESSION_MASK`, `FLAG_LEVEL_SHIFT`, `FLAG_LEVEL_MASK`, `FLAG_RESERVED_MASK`, `FLAG_OBJ_TYPE_SHIFT`).
  - `Compression` (`None = 0`, `Lz4 = 1`) with `from_bits`/`to_bits`, rejecting `2` and `3`.
  - `BlkPtr` with typed fields (`offset_blocks: BlockId`, `birth_txg: Txg`, `phys_len_sectors: u16`, `compression: Compression`, `level: u8`, `obj_type: u8`, `phys_blake3: [u8; 16]`, `logical_blake3: [u8; 16]`), `hole()`, `is_hole()`, `encode_flags`/`decode_flags`, byte-by-byte LE `encode`/`to_bytes`/`decode`, and `encode_into_slice`/`decode_from_slice`.
  - `BlkPtrError` (`InvalidReservedBytes`, `InvalidCompression`, `InvalidFlags`, `InvalidLevel`, `InvalidPhysLen`, `InvalidSliceLen`) with `core::fmt::Display`.
  - Unit tests verify the exact §6.1 byte-for-byte test vector (encode + dirty-buffer zeroing + decode), hole round-trip, nonzero reserved bytes across all offsets in `20..24` and `56..64`, undefined flag bits `5..=7`, invalid compression values `2..=3`, invalid level `> 7`, invalid `phys_len_sectors` (`> 8`, `0` on non-hole, and `1..=8` on hole), boundary values, slice helpers, and `BLKPTRS_PER_INDIRECT == 64`.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`

## FS03

- Branch: `gemini/FS03-sim-blockdev`
- Scope (`crates/snapfs-sim`, `std`, `#![forbid(unsafe_code)]`, depends only on `snapfs-core`):
  - `src/prng.rs`: deterministic `SeededRng` (`SplitMix64`) with `next_u64`, `next_bool`, bias-free rejection-sampled `gen_range_usize`, and Fisher-Yates `shuffle`.
  - `src/blockdev.rs`: `OpKind`, `FaultTarget`, `FaultRule`, `FaultPlan` (per-kind 0-based `fail_{read,write,flush}_at`, custom `rules`, and configurable `partial_on_write_error`, defaulting to `false`), `PendingWrite`, `SubsetPolicy` (`DropAll`, `KeepAll`, `RandomSubset { seed }`), `CrashPoint`, `CrashRecorder`, and `SimBlockDev` implementing `snapfs_core::BlockIo`.
  - `SimBlockDev` separates `durable` from volatile per-block `pending_writes`, overlays pending writes on reads, validates ranges via `validate_block_range`, keeps `durable` untouched on failed flushes (§7.1), supports `crash_power_loss`, non-destructive seeded `crash_with_subset`, `enumerate_write_boundary_images` (`KeepAll`), `enumerate_boundary_images`, and `image_at_crash_point`.
  - `CrashRecorder` deduplicates durable images per flush/power-loss epoch so recording long sequences between flushes avoids copying the full disk on every write; toggling recording back on syncs a fresh baseline epoch.
  - Unit tests cover read/write/flush and writeback visibility, bounds/alignment validation and `open_from_image`, `crash_power_loss`, deterministic/divergent `crash_with_subset`, crash replay at every write and flush boundary, injected read/write/flush faults, partial torn writes, and same-block reordering.
- Verification commands:
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-sim`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-sim --no-deps --locked`

## FS04

_Pending._

## FS05

_Pending._

## FS06

- Branch: `gemini/FS06-block-cache`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero external deps):
  - `src/cache.rs`: fixed-capacity `BlockCache` backed by flat boxed slices (`SlotMeta`, 4 KiB block buffers, free-slot stack, and power-of-two open-addressed hash table with load factor `<= 0.5` and backward-shift deletion) allocated once at `BlockCache::new(capacity)` for zero post-init heap allocation.
  - Public types: `CacheError` (`ZeroCapacity`, `CacheFullAllPinned`, `NotFound`, `AlreadyPinned`, `NotPinned`, `EntryPinned`, `NeedsWriteback`) with `core::fmt::Display`, `EvictedEntry { key, dirty }`, `CacheStats { hits, misses, evictions }`, and `DirtyKeys<'a>`.
  - API: `new`, `capacity`, `len`, `is_empty`, `contains`, `get`, `get_mut_dirty`, `pin` (multiple concurrent pins with `checked_add`), `unpin`, `mark_clean`, `is_dirty`, `pin_count`, `insert` (with caller-supplied `evicted_dirty_out: Option<&mut [u8; BLOCK_SIZE]>` copied only on dirty eviction; returns `CacheError::NeedsWriteback` without mutating cache state if the selected victim is dirty and no buffer was supplied), `dirty_keys`, `invalidate`, `clear_unpinned`, `stats`, and `reset_stats`.
  - Unit tests cover zero-capacity rejection, insert/hit/miss/update/invalidate, wrap-around hash collisions and backward-shift deletion, deterministic second-chance Clock eviction order, multi-pin protection/`CacheFullAllPinned`/`clear_unpinned`, dirty tracking, output-buffer preservation, `NeedsWriteback` atomic refusal/retry, `Display` formatting, and a 500-key churn test against a reference `BTreeMap`.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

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
