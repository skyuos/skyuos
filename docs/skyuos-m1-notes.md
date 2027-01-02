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

- Branch: `gemini/FS04-digests-compression`
- Scope (`crates/snapfs-core`, `#![no_std]`, `#![forbid(unsafe_code)]`):
  - `Cargo.toml`: added `blake3 = { version = "1", default-features = false }` and `lz4_flex = { version = "0.11", default-features = false, features = ["safe-encode", "safe-decode"] }`.
  - `src/codec.rs` (re-exported from `src/lib.rs`):
    - Domain separation constants: `DOMAIN_LEAF`, `DOMAIN_PTR_BLOCK`, `DOMAIN_DNODE_BLOCK`, `DOMAIN_OBJSET_ROOT`.
    - `phys_blake3_128(stored_bytes)` (plain truncated BLAKE3-128 over exact sector-aligned stored bytes including trailing zero padding).
    - `logical_blake3_with_domain(domain, payload)`, `logical_blake3_leaf(plain)`, and `logical_blake3_ptr_entries(domain, entries)` (projecting holes to 18 zero bytes and non-holes to `[level, obj_type, logical_blake3[0..16]]`, independent of placement/TXG/compression/physical length/physical digest).
    - `is_all_zero_block`, `EncodedBlock` (`Hole`, `Stored { compression, phys_len_sectors, phys_bytes, phys_blake3, logical_blake3 }`, `stored_bytes()` for the hashed sector prefix, `io_block()` for the zero-padded 4 KiB `BlockIo` buffer), `CodecError`.
    - `encode_data_block`, `encode_indirect_block`, `decode_block`, and `decode_from_io_block`: all-zero leaves and all-hole indirects encode as `EncodedBlock::Hole`; LZ4 uses a scratch buffer sized by `const lz4_flex::block::get_maximum_output_size(BLOCK_SIZE)` and is stored only when `ceil((2 + comp_len) / 512) < 8`, with a 2-byte LE `comp_len` header and zero-padded trailing bytes. `decode_block` verifies `phys_len_sectors` (`1..=8`), exact stored slice length, and `phys_blake3` **before** copying or decompressing, rejects nonzero trailing padding even with a recomputed `phys_blake3`, rejects invalid/zero `comp_len`, and enforces decoded length `== BLOCK_SIZE`. `decode_from_io_block` adapts full 4 KiB `BlockIo` buffers by checking `phys_len_sectors` (`1..=8`) and zero tail bytes past `phys_len_sectors * SECTOR_SIZE` before delegating the prefix to `decode_block`.
  - Unit tests cover empty BLAKE3-128 prefix vector, all-zero hole encoding, LZ4 compression + round-trip, compressed `BlockIo` 4 KiB round-trip (`io_block` / `decode_from_io_block`, rejecting sub-4 KiB writes, full-block `decode_block`, and dirty 4 KiB tails), incompressible fallback, `try_lz4 = false`, bit flips at every stored offset (including trailing padding), nonzero padding with valid digest, invalid LZ4 headers, bad lengths, 4-way domain separation, placement-independent indirect logical digests, all-hole indirect encoding, invalid `BlkPtr` rejection, hole vs non-hole projection and level sensitivity, and `Display` formatting.
- Design notes:
  - `blake3` with `default-features = false` compiles its x86-64 Unix SIMD assembly files when checked for `x86_64-unknown-none`. Follow-up tasks that link `snapfs-core` into a bare-metal soft-float kernel or verify with Kani/Verus may consider enabling `blake3`'s `pure` feature.
  - The pinned `lz4_flex` 0.11.7 `compress_into` allocates a zeroed boxed 4,096-entry `u16` hash table (`HashTable4KU16`, 8 KiB via `alloc`) per call even for incompressible blocks; benchmark before enabling compression by default and consider reusable per-worker compressor state if it dominates.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

## FS05

- Branch: `gemini/FS05-layout-uberblock`
- Scope (`crates/snapfs-core`, `#![no_std]`, `#![forbid(unsafe_code)]`, adds `blake3 = { version = "1", default-features = false }`):
  - `src/uberblock.rs`:
    - `ObjectType` shared tags (`None = 0`, `MetaDnode = 1`, `FileData = 2`, `Directory = 3`, `Symlink = 4`, `AllocTree = 5`, `Deadlist = 6`, `ObjSetRoot = 7`).
    - `PoolLayout` (`UBERBLOCK_RING_SLOTS = 32`, `DEFAULT_LOG_BLOCKS = 2048`, `MIN_LOG_BLOCKS = 4`, `MIN_DATA_BLOCKS = 64`) with configurable `log_blocks` for tiny-ring fixtures, checked construction, and region/slot helpers (`primary_ub_block`, `mirror_ub_block`, `log_start`, `log_end`, `data_start`, `data_end`, `data_blocks`, `is_data_block`).
    - `SnapshotSlot` exact 192-byte LE codec (`snap_id`, `txg`, `name_len`, zero reserved `[18..24]`, 40-byte zero-padded UTF-8 `name`, `root_bp`, `deadlist_bp`) and `SnapshotError`.
    - `Uberblock` exact 4096-byte LE codec (`magic = *b"SKYUUB01"`, `version = 1`, `txg >= 1`, `timestamp_ns`, `total_blocks`, `log_start_block == 32`, `log_num_blocks >= 4`, `log_replay_from`, `log_head_block < log_num_blocks`, `log_key: [u8; 32]`, `root_bp`, `alloc_tree_bp`, `snapshot_count <= 16`, 16 `SnapshotSlot`s strictly ascending by `txg` with `snap.txg <= ub.txg`, unique `snap_id`, zeroed unused slots, zeroed reserved bytes `[12..16]`, `[236..240]`, `[3312..4064]`, and trailing `BLAKE3-256` checksum at `[4064..4096]`).
    - Ring operations over `&mut impl BlockIo`: `write_uberblock_slot` (requires `io.num_blocks() == layout.total_blocks()` before any I/O; writes slot `txg % 32` to primary and mirror rings without flushing; `FS11` owns flush ordering) and `open_newest_uberblock` (requires `io.num_blocks() == layout.total_blocks()` before any I/O; scans all 64 slots, skips corrupt/mismatched/misplaced slots, picks highest valid `txg`, and returns `RewindRejected` if `< min_txg`, including `found: Txg::ZERO` when no valid slot exists under `min_txg > 0`).
    - Validation also enforces `layout.is_data_block(bp.offset_blocks)` and `birth_txg` bounds (`<= ub.txg` for `root_bp`, `alloc_tree_bp`, `slot.deadlist_bp`; `<= slot.txg` for `slot.root_bp`) for every non-hole embedded `BlkPtr`.
  - `docs/skyuos-design.md` (`†`): added `PoolLayout`, `ObjectType`, `SnapshotSlot` (192 B), and `Uberblock` (4096 B) byte layouts to §6.1 and cross-referenced from §6.4.
  - Unit tests cover layout validation/regions, 0- and multi-snapshot round-trips, bad magic/version/checksum, nonzero reserved bytes, `log_head_block >= log_num_blocks`, non-canonical `log_start_block`, unsorted snapshots, `snap.txg > ub.txg`, duplicate `snap_id`, nonzero unused slots, `SnapshotSlot` validation, embedded `BlkPtr` data-region and `birth_txg` bounds (encode and checksummed decode), device-capacity mismatch with zero I/O, ring wrap past 32 TXGs on an 8-block log, primary corruption fallback to mirror, rewind rejection (including total ring corruption), and layout mismatch handling.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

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

- Branch: `gemini/FS07-object-tree-read`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`):
  - `src/dnode.rs`:
    - Constants: `DNODE_LEN = 256`, `DNODES_PER_BLOCK = 16`, `MAX_NLEVELS = 5` (span `64^(nlevels - 1)` blocks, up to 64 GiB), `LOGICAL_DNODE_PROJECTION_LEN = 72`.
    - `Dnode` exact 256-byte byte-by-byte LE codec reusing `uberblock::ObjectType` (`None = 0` for free slots), `DnodeError` (`Display` + `core::error::Error`), `encode`/`decode`/`to_bytes`/`encode_into_slice`/`decode_from_slice`, `encode_dnode_block`/`decode_dnode_block` (validates all entries before mutating `out`), and `max_blocks_for_nlevels`.
    - Validation rejects unknown `obj_type`, nonzero reserved bytes (`[2..4]`, `[136..256]`), non-canonical free dnodes (any nonzero metadata, `nlevels != 0`, or non-hole `root_bp`), non-free `nlevels` outside `1..=5`, invalid `root_bp`, and non-hole `root_bp.level != nlevels - 1` or `root_bp.obj_type != obj_type`.
    - `logical_blake3_dnode_block` computes BLAKE3-128 under `DOMAIN_DNODE_BLOCK` over each dnode's 72-byte logical projection (72 zero bytes for free slots), omitting `generation`, `used_blocks`, and physical `BlkPtr` fields (`offset_blocks`, `birth_txg`, `phys_len_sectors`, `compression`, `phys_blake3`).
  - `src/cache.rs`: added `BlockProvenance { phys_blake3, phys_len_sectors, compression }` (`from_blkptr`), optional `SlotMeta::verified`, `BlockCache::get_verified`, and `BlockCache::insert_verified` (refuses to overwrite dirty entries with `NeedsWriteback`), clearing provenance on `insert`, `get_mut_dirty`, `invalidate`, and `clear_unpinned` without altering existing `FS06` method signatures.
  - `src/tree.rs`:
    - `TreeError` (`Io`, `Codec`, `BlkPtr`, `Dnode`, `Cache`, `UnexpectedLevel`, `UnexpectedObjectType`, `OutOfDataRegion`, `FreeDnode`, `InvalidBlockIndex`) with `Display`, `From`, and `core::error::Error`.
    - `read_verified_block`: short-circuits holes to zeros; validates `BlkPtr` and `layout.is_data_block(bp.offset_blocks)` before cache lookup or I/O; checks `cache.get_verified(bp.offset_blocks, BlockProvenance::from_blkptr(bp))` so mismatched or missing provenance misses and re-verifies from disk (zero I/O on matching warm hits); on miss reads into `scratch`, verifies `phys_blake3` and decodes via `decode_from_io_block`, and performs best-effort `cache.insert_verified` (ignoring `NeedsWriteback` and `CacheFullAllPinned` so dirty entries are never overwritten or lost).
    - `read_object_block`: rejects free/invalid dnodes; returns zeros for hole `root_bp`, `block_idx >= max_blocks_for_nlevels(nlevels)`, or any hole pointer along the path; walks fan-out-64 tree from `nlevels - 1` down to `0` using child slot `(block_idx >> (6 * (level - 1))) & 0x3F` for indirect levels (`level >= 1`), verifying `bp.level`, `bp.obj_type`, data-region bounds, and `phys_blake3` at every level.
  - `src/lib.rs`: exports and re-exports `dnode`, `tree`, and `BlockProvenance`.
  - `docs/skyuos-design.md` (`†`): added the 256-byte `Dnode` layout table and `DOMAIN_DNODE_BLOCK` exclusion note to §6.1.
  - Unit tests cover exact 256-byte round-trips, reserved bytes, invalid `obj_type`/`nlevels`/`root_bp` mismatches, canonical free dnodes, `max_blocks_for_nlevels`, logical digest invariance/sensitivity, `nlevels = 1, 2, 3` traversal (LZ4-compressed & uncompressed leaves/indirects, leaf & indirect holes, out-of-span zeros, cache hits skipping `BlockIo`), tamper (`DigestMismatch`) on leaf and indirect blocks, warm-cache provenance mismatches (`phys_blake3`, `phys_len_sectors`, `compression`), unverified clean entry miss, dirty entry preservation at same offset, wrong level/type, out-of-data-region rejection before I/O, and dirty cache preservation on read miss.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

## FS08

- Branch: `gemini/FS08-cow-write-canonical-height`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`):
  - `src/cow.rs`:
    - Decoupled `BlockAllocator` trait (`alloc_block(&mut self) -> Result<BlockId, BlockIoError>`) so `FS08` compiles and tests independently of `FS10` (`PoolAllocator` will implement it in `FS11`).
    - `CowCtx<'a, D, A>` carrying `layout`, `curr_txg`, `try_lz4`, `io`, `cache`, and `alloc`.
    - `CowCommit { dnode, freed, allocated }` returning the updated `Dnode`, replaced/collapsed old non-hole `BlkPtr`s for `FS12::release`, and newly allocated non-hole `BlkPtr`s for caller tracking/rollback.
    - `CowError` (`Io`, `Codec`, `BlkPtr`, `Dnode`, `Cache`, `Tree`, `InvalidAllocation`, `FreeDnode`, `BlockIndexOutOfRange`, `SizeOutOfRange`, `BirthTxgRegression`) with `Display`, `From`, and `core::error::Error`.
    - `canonical_nlevels(highest_non_hole_block: Option<u64>) -> u8`: `None -> 1`, else smallest `n` in `1..=MAX_NLEVELS` such that `highest < 64^(n - 1)`.
    - Operations: `cow_write_block`, `cow_write_blocks` (single CoW pass, last-write-wins dedup for duplicate indices, out-of-span all-zero writes skipped), `cow_punch_hole`, and `cow_truncate` (single-pass partial-tail zeroing + tail-range clearing, turning an all-zero tail block into a sparse hole).
    - Invariants: bottom-up dual `phys_blake3` + `logical_blake3` computation without reading untouched siblings; `birth_txg = curr_txg` on rewritten blocks (rejecting `curr_txg < root_bp.birth_txg`); all-zero leaves and all-hole indirect blocks collapse to `BlkPtr::hole()`; top-down `can_collapse` along `slot == 0` avoids allocating throwaway indirect blocks during multi-level collapse; best-effort verified cache updates via `BlockCache::insert_verified`; `dnode.used_blocks` updated with saturating add/sub.
  - `src/tree.rs` (PR #26 `FS07` review cleanup): added `TreeError::ChildBirthTxgAfterParent` and enforced `child.birth_txg <= parent.birth_txg` on non-hole descent in `read_object_block`; replaced private intra-doc link to `BlockCache::insert_verified` in `read_verified_block` doc comment.
  - `src/cache.rs` (PR #26 `FS07` review cleanup): restricted `BlockCache::insert_verified` to `pub(crate)` (keeping `BlockProvenance` public because `get_verified` is public).
  - `src/lib.rs`: exported `cow` and re-exported `canonical_nlevels`, `cow_punch_hole`, `cow_truncate`, `cow_write_block`, `cow_write_blocks`, `BlockAllocator`, `CowCommit`, `CowCtx`, `CowError`.
  - Unit tests cover `canonical_nlevels` boundaries, height growth `1 -> 2 -> 3 -> 4` across fan-out-64 boundaries (`0`, `63`, `64`, `4095`, `4096`), zero reads of untouched siblings on overwrite (counting `BlockIo`), the §6.3 counterexample (256 KiB object, block `0 = "a"`, block `10 = "b"`, all-zero overwrite of block `10` with unchanged `size` collapses `2 -> 1` with `allocated = []` and old indirect + block `10` in `freed`), truncate partial-tail zeroing / all-zero tail hole collapse / truncate-to-0, multi-subtree hole punch freeing every leaf & indirect block, placement- and TXG-independent `logical_blake3` with distinct `phys_blake3`, duplicate batch writes & error validation (`BlockIndexOutOfRange`, `FreeDnode`, `BirthTxgRegression`, `InvalidAllocation`), and `child.birth_txg > parent.birth_txg` rejection in `tree.rs`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

## FS09

- Branch: `gemini/FS09-object-set-meta-dnode`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`):
  - `src/codec.rs`: exposed existing `encode_with_logical` as `pub(crate)` so `MetaDnode` and `ObjSetRoot` blocks reuse LZ4/sector-aligned encoding with domain-separated logical digests.
  - `src/cow.rs`: encoded `ObjectType::MetaDnode` leaf blocks with `decode_dnode_block` + `logical_blake3_dnode_block` (`DOMAIN_DNODE_BLOCK`) instead of `DOMAIN_LEAF`, keeping all-free blocks as sparse holes and excluding `generation`, `used_blocks`, and physical `BlkPtr` fields per §§6.1 and 6.3.
  - `src/objset.rs` (exported and re-exported from `src/lib.rs`):
    - `ObjSetRoot` exact 4 KiB little-endian codec (`OBJSET_ROOT_MAGIC = *b"SKYUOS01"`, `OBJSET_ROOT_VERSION = 1`, `flags == 0`, `root_dir_id: ObjectId`, `next_object_id >= 1`, `next_generation >= 1`, `object_count`, `unlinked_count` at `[48..56]`, zeroed reserved bytes `[56..64]` and `[320..4064]`, 256-byte `meta_dnode` with `ObjectType::MetaDnode` and canonical empty height `nlevels == 1`, trailing `BLAKE3-256` checksum at `[4064..4096]`), plus `logical_blake3` under `DOMAIN_OBJSET_ROOT` excluding pool-local counters (`next_object_id`, `next_generation`, `object_count`, `unlinked_count`) and `meta_dnode` physical/`generation`/`used_blocks` fields.
    - `ObjHandle { id: ObjectId, generation: u64 }`: strictly monotonic `next_generation` counter in `ObjSetRoot` rejects stale handles across free-and-reuse cycles (within the same TXG or after reopen) while keeping canonical all-zero `Dnode::free()` on disk; rejects `generation == u64::MAX` overflow with `GenerationOverflow`.
    - `ObjSet`: reserves `ObjectId::META_DNODE` (`0`) strictly (block `0`, slot `0` always canonical `Dnode::free()`; meta-dnode descriptor lives in `ObjSetRoot::meta_dnode`), whitelists user object types (`FileData | Directory | Symlink`), lazily scans committed meta-dnode blocks to reuse free slots across reopen cycles, extends with checked arithmetic up to `MAX_OBJECT_COUNT` (`268,435,456`), stages dirty slots in memory without mutating the committed root, collects exact freed subtree `BlkPtr`s (leaves + indirects) on `free_object` via `cow_punch_hole`, and exposes `flush` (single-pass CoW meta-dnode update, rightmost-path shrink + `cow_truncate`, and `ObjSetRoot` write without calling `BlockIo::flush`) returning `ObjSetCommit { root_bp, root, freed, allocated }` or `ObjSetFailure { error, allocated }` for rollback.
    - `ObjSet::open` validates `BlkPtr` bounds, `level == 0`, `obj_type == ObjSetRoot`, `phys_blake3`, `ObjSetRoot::decode`, `logical_blake3`, and `meta_dnode.root_bp` data-region/`birth_txg` monotonicity (hole `root_bp` yields `ObjSet::empty()`).
  - Unit tests (9 new tests in `objset::tests`): `ObjSetRoot` round-trip/validation/logical digest, `ObjectId(0)` reservation & type whitelist, allocate/update/free/reopen lifecycle with generation bump & stale-handle/overflow rejections, `free_object` returning exact 3-level subtree `BlkPtr`s, multi-block meta-dnode growth (`nlevels = 2`) & collapse + placement/generation-independent digest, `nlevels = 3` (`ObjectId = 1024`) growth/hole read/collapse & `ObjectIdOverflow`, `flush` failure forwarding partial `allocated` blocks & preserving committed root (plus `open` error checks), `MetaDnode` `DOMAIN_DNODE_BLOCK` invariance across child generations, and `Display` smoke test.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core` (126 passed, 0 failed)
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS10

- Branch: `gemini/FS10-alloc-tree`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`):
  - `src/alloc_tree.rs` (re-exported from `src/lib.rs`):
    - `Extent { start_block: BlockId, len_blocks: u64 }` with `new`, `checked_end`, `end_block`, `contains_block`, `validate_in_bounds`, and `AllocError` implementing `Display` + `core::error::Error`.
    - `SKYUEX01` 4 KiB leaf codec (`ALLOC_LEAF_MAGIC`, `ALLOC_LEAF_VERSION = 1`, `ALLOC_LEAF_HEADER_LEN = 32`, `EXTENT_ENTRY_LEN = 16`, `MAX_EXTENTS_PER_LEAF = 254`, `MAX_ALLOC_TREE_LEVEL = 4`): `encode_alloc_leaf` / `decode_alloc_leaf` strictly reject bad magic, unsupported version, nonzero reserved header bytes `[16..32]`, `entry_count > 254`, zero-length or overflowing extents, unsorted/overlapping/adjacent extents (`prev_end >= next_start`), and nonzero trailing slots.
    - Multi-block fan-out-64 tree (`ObjectType::AllocTree`, `level = 0..=4`) reusing `codec::{encode_data_block, encode_indirect_block, decode_from_io_block}` with full `phys_blake3` verification on load. Empty free list is represented by `BlkPtr::hole()`; non-full leaves (`1 <= entry_count <= 254`) are permitted in multi-leaf trees. `persist` encodes uncompressed (`Compression::None`, `phys_len_sectors = 8`) since SnapFS allocates whole 4 KiB blocks and avoids per-call LZ4 scratch allocation in `no_std`; `load_from_disk` accepts both `None` and `Lz4`.
    - `PoolAllocator` enforcing `allocatable ⊆ on_disk_free ⊆ [data_start, data_end)`: `new_empty_pool`, `load_from_disk` (validates device capacity, canonical holes, `obj_type`, `level`, non-empty leaves, no duplicate tree-node blocks, no tree-node block marked free in the loaded extents, data-region bounds, and cross-leaf strict sorting/non-adjacency; sets `allocatable = on_disk_free`), `allocate` / `allocate_one` (deterministic lowest-LBA first-fit removing from both sets), `mark_on_disk_free` (adds to `on_disk_free` only, rejects double-free / out-of-range), `make_allocatable` (moves already-`on_disk_free` blocks into `allocatable`, rejects not-free or already-allocatable), `free_immediate` (adds to both sets atomically), and `persist` (batched O(N) lowest-LBA reservation with single-pass compaction, balanced non-full leaves across threshold cliffs such as 256 / 16,258 / 16,322 isolated extents, reused rollback snapshot via `clone_from`, full rollback on `NoSpace`/encoding/I/O error; residual shape gaps `r = 2, 66, 67` remain when deferred/held blocks prevent both coalescing and stepping across the gap; writes without flushing so `FS11` owns flush ordering and block-reservation headroom policy; guarantees none of `allocated_bps` remain free).
  - `docs/skyuos-design.md` §6.2 only (`†`): documented `SKYUEX01` leaf format (`entry_count` `1..=254` in non-hole trees), non-full leaf rule, residual shape gaps (`r = 2, 66, 67`), load-time validation, `alloc_tree` encoding, and `FS11` flush/reservation contract (§6.1 untouched).
  - Unit tests cover leaf round-trips (empty & full 254), all leaf header/extent/trailing rejections, two-set invariants (`mark_on_disk_free` / `make_allocatable` / `free_immediate` / split-on-allocate), multi-level persist + `load_from_disk` round-trip on 400 fragmented checkerboard extents, 255-extent boundary convergence (mixed and all-size-2), 256 isolated 1-block extents cliff convergence, `254 deferred + 3 singles`, `254 * 64 + 2 = 16,258` fan-out boundary balancing & level-2 round-trip, `16,322` isolated singles (68-block level-2 cliff), `50,000` isolated singles scaling + exact rollback check, empty free-list hole root, rollback on `NoSpace` (including unsolvable boundary) and write error, LZ4 load path, cross-leaf adjacency/corrupt/out-of-range/wrong-type/wrong-child-level/non-canonical-hole-child/all-hole-indirect/`LayoutMismatch`/too-deep/empty-leaf/self-overlap/duplicate-node rejection, and `Display` formatting.
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

## FS11

- Branch: `gemini/FS11-txg-commit`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero new deps, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/alloc_tree.rs`:
    - `FS10` carry-over: removed eager gap-stepping in `converge_lowest_lba_batched` so overshoot past `min_blocks` compacts once and delegates immediately to `finish_overshoot_loop`, preserving exact-shrink priority.
    - Added `pub(crate) PoolAllocator::load_from_disk_with_nodes` returning loaded tree node `BlkPtr`s so `Pool::open` tracks prior `alloc_tree` blocks for CoW freeing without re-reading the tree.
    - Added regression test `persist_overshoot_prefers_exact_shrink_over_gap_step` exercising `allocatable ⊂ on_disk_free` overshoot shrinking cleanly to 1 leaf block instead of stepping to a 3-block level-1 tree.
  - `src/txg.rs` (exported and re-exported from `src/lib.rs`):
    - Implemented `cow::BlockAllocator` for `PoolAllocator` via `allocate_one`.
    - Public types: `VolumeState::{Clean, Failed}`, `TxgError` (`VolumeFailed`, `TxgOverflow`, `TxgRegression`, `LayoutMismatch`, `InvalidLogHeadBlock`, `InvalidSnapshotCount`, `OutOfDataRegion`, plus wrapped `Alloc`/`ObjSet`/`Uberblock`/`Io`/`Cache`/`Tree`/`Cow`, `is_io_error` including nested `ObjSetError::Cow(CowError::Tree(TreeError::Io(_)))`, `Display`, `core::error::Error`), `TxgCommitResult` (`committed_txg`, `uberblock`, `allocated`, `freed`, `snapshot_deadlist_candidates`, `used_blocks`, `wrote_uberblock`), and `Pool` (manual `fmt::Debug`).
    - `Pool` manages `committed_txg`, `curr_txg`, `ObjSet`, `PoolAllocator`, `BlockCache`, `alloc_tree_bps`, `pending_allocated`, `pending_freed`, intent-log metadata (`log_key`, `log_replay_from`, `log_head_block`), snapshot table, and sticky `VolumeState`.
    - Strict four-phase durability barrier in `Pool::commit_txg`:
      1. Write dirty tree blocks via CoW (`ObjSet::flush` -> meta-dnode + `ObjSetRoot`, partition freed blocks so same-TXG ephemeral frees return immediately to `allocatable` and are filtered out of `TxgCommitResult::allocated`, snapshot-protected dataset frees with `birth_txg <= latest_snap_txg` stay out of `FreeAllocTree` in `snapshot_deadlist_candidates` for `FS15`, and remaining prior-TXG dataset frees plus pool-global `alloc_tree_bps` enter `on_disk_free` **only**, then `PoolAllocator::persist`).
      2. `io.flush()` (barrier #1: all tree blocks durable before uberblock references them).
      3. `write_uberblock_slot` (alternating slot `curr_txg % 32` in both primary and mirror rings).
      4. `io.flush()` (barrier #2: uberblock durable before advancing `committed_txg` or draining deferred frees).
    - Fail-volume-on-error: any write or flush error in Phases 1–4 (or during open-TXG CoW writes/frees) permanently transitions the pool to `VolumeState::Failed`, refuses all subsequent mutations/commits/drains with `TxgError::VolumeFailed`, never advances `committed_txg`, and never reuses blocks. Non-I/O errors (e.g., `NoSpace`) restore in-memory snapshots cleanly.
    - Enforces strict `curr_txg > committed_txg`, rejects `TxgOverflow` at `u64::MAX`, skips writes/flushes on clean no-op commits (`force = false`, `wrote_uberblock = false`), and exposes `drain_deferred_free(s)` for `FS12` integration (returning only unprotected prior-TXG blocks in `TxgCommitResult::freed`).
  - Unit tests (9 new tests in `txg::tests` + 1 in `alloc_tree::tests`): exact `[Write(tree...), Flush, Write(primary_ub), Write(mirror_ub), Flush]` order assertion, fault injection at every tree write / barrier #1 flush / primary uberblock write / mirror uberblock write / barrier #2 flush verifying permanent `VolumeState::Failed` + unchanged `committed_txg` + intact power-loss reopen, nested `ObjSet::Cow(Tree(Io))` latching `VolumeState::Failed`, snapshot protection keeping `birth_txg <= latest_snap_txg` dataset blocks out of `FreeAllocTree` while freeing pool-global `alloc_tree_bps` and newer `birth_txg > latest_snap_txg` blocks, clean no-op & forced commits, multi-TXG lifecycle (create, double-overwrite same-TXG reclaim, unique live `allocated`, free, reopen, exact `on_disk_free` & block conservation), TXG regression/overflow & 32-slot ring wrap, layout/log-head/double-free rejections, and `Display` + `core::error::Error`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core` (138 passed, 0 failed)
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS12

- Branch: `gemini/FS12-release-path`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero new deps, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/release.rs` (exported and re-exported from `src/lib.rs`):
    - `ReleaseError` (`HoleBlkPtr`, `OutOfDataRegion`, `BirthAfterFreeing`, `FreeingAfterCurrent`, `DurableTxgRegression`, `DoubleRelease`, `Alloc(AllocError)`) implementing `Display`, `core::error::Error`, and `From<AllocError>`.
    - `SnapshotGate` (`none`, `new`, `at`, `latest_snap_txg`, `protects`) keeping dataset blocks with `birth_txg <= latest_snap_txg` out of `DeferredFree` and `FreeAllocTree` for `FS15` deadlists (`SnapshotGate::none()` for pool-global `alloc_tree` blocks).
    - `HoldDecision`, `HoldHook`, and `NoHoldHook` providing the `FS20-send-holds` extension point for `bp.birth_txg <= hold.txg < freeing_txg` interception (pre-validating allocator state before invoking the hook so errors cannot leave dangling holds, and bypassing the hook for same-TXG, snapshot-protected, and duplicate-release paths).
    - `ReleaseOutcome` (`ImmediateReuse`, `SnapshotProtected`, `HeldForSend { hold_id }`, `Deferred { freeing_txg }`, `DrainedImmediately { freeing_txg }`).
    - `ReleaseTracker` storing `DeferredFree[freeing_txg]` in an ordered `BTreeMap<u64, Vec<BlkPtr>>` with a `BTreeMap<BlockId, Txg>` reverse index rejecting double-releases across all buckets and tracking `durable_txg`:
      - `release` / `release_with_hook`: validates non-hole, data-region `bp`, `bp.birth_txg <= freeing_txg <= curr_txg`, and duplicate-free state; returns `birth_txg == curr_txg` straight to `allocatable`; protects `birth_txg <= latest_snap_txg`; consults `HoldHook` (recording held blocks in `on_disk_free \ allocatable` per §6.2 `FreeAllocTree = Allocatable ⊎ DeferredFree ⊎ HeldForSend` and §6.3 step 5 so volatile holds drop cleanly on restart without leaking); immediately drains when `freeing_txg <= durable_txg`; otherwise enqueues into `DeferredFree[freeing_txg]` (`on_disk_free \ allocatable`).
      - `release_already_marked_with_hook`: re-enters the release path for blocks already in `on_disk_free \ allocatable` (e.g., `FS20` hold release/revocation) without a `snapshot_gate` parameter (always `SnapshotGate::none()` internally, since blocks in `FreeAllocTree` are already disjoint from `Deadlist[S_k]` and must not be stranded as `SnapshotProtected`).
      - `enqueue_commit_result(&TxgCommitResult, &PoolLayout)`: atomically pre-validates and queues `FS11`'s `TxgCommitResult::freed` into `DeferredFree[committed_txg]` without touching `PoolAllocator` or admitting `snapshot_deadlist_candidates`.
      - `drain_durable(durable_txg, &mut PoolAllocator)`: rejects `durable_txg < self.durable_txg`, pre-validates every eligible entry (`is_on_disk_free && !is_allocatable`) before mutating `allocator` or removing buckets, drains all `txg <= durable_txg` in ascending TXG order, and advances `durable_txg`.
  - `src/txg.rs` (minimal hook only): added `TxgError::Release(ReleaseError)` (with `is_io_error`, `Display`, `From`) and `Pool::drain_deferred_tracker(&mut self, tracker: &mut ReleaseTracker)` enforcing `ensure_clean()` and draining strictly up to `self.committed_txg` (which advances only after barrier #2 `FLUSH`).
  - Unit tests (12 new tests in `release::tests`): exact §6.2 deferred-reuse crash sequence across TXGs 100, 101, and 102 on real `Pool` with fault injection at every commit barrier (every tree write, barrier #1 flush, primary UB write, mirror UB write, barrier #2 flush) confirming `C != B`, `VolumeFailed` refusing drain, intact reopen of `B` at TXG 100, and safe drain/reuse after durable TXG 101; standalone allocator TXG 100/101/102 test confirming `D == B` reuse in TXG 102; design-doc snapshot-100 / durable-101 / overwrite-102 variant; same-TXG immediate reuse; multi-TXG delayed drain & regression rejection; `VolumeState::Failed` drain refusal; invalid-input/double-release/atomicity checks; snapshot-protected blocks excluded from `DeferredFree`/`FreeAllocTree` (standalone + `Pool` integration); `HoldHook` upper-bound rule (`H_95` holds, `H_106` skipped) + post-durability immediate drain on hold release; volatile hold persistence in `on_disk_free` and clean drop/recovery on `load_from_disk` restart (§6.3 step 5); `release_already_marked_with_hook` draining cleanly to `DeferredFree` and `allocatable` without snapshot stranding; and `Display` + `core::error::Error`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS13

- Branch: `gemini/FS13-directories`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero `Cargo.toml`/`Cargo.lock` edits):
  - `docs/skyuos-design.md` §6.1 (`†`): specified the canonical on-disk `Directory` object format (`SKYUDR01`), empty-directory representation (`size == 0`, `nlevels == 1`, `root_bp == BlkPtr::hole()`), 32-byte header, 24-byte + `name_len` zero-padded variable entries, strict raw-byte sorting, zero trailing block padding, and `DOMAIN_LEAF` determinism.
  - `src/dir.rs` (exported and re-exported from `src/lib.rs`):
    - Constants: `DIR_MAGIC = *b"SKYUDR01"`, `DIR_VERSION = 1`, `DIR_HEADER_LEN = 32`, `DIR_ENTRY_HEADER_LEN = 24`, `MAX_DIR_NAME_LEN = 255`.
    - Types: `DirEntryKind` (`FileData = 2`, `Directory = 3`, `Symlink = 4`), `DirEntry { name, handle: ObjHandle, kind }`, `ReaddirPage { entries, next_cursor }`, `DirCommit`, `UnlinkCommit`, `RenameCommit`, `DirError` (`Copy`, `Display`, `core::error::Error`), and `DirFailure { error, allocated }` (`Deref`, `Display`, `core::error::Error`).
    - Validation & codecs: `validate_entry_name` (non-empty, `<= 255` bytes, no `'/'`, no `'\0'`, rejects `"."` and `".."`), `encode_dir_entries` (strictly ascending unique names, zero reserved bytes), and `decode_dir_entries` (rejects bad magic/version, `entry_count == 0` headers, nonzero reserved bytes, `ObjectId(0)`, `generation == 0`, invalid `entry_type`, invalid names, truncated data, trailing bytes, and unsorted/duplicate entries). `read_dir_bytes` also enforces strictly zero tail padding in `[size % 4096 .. 4096]` and canonical empty `(size == 0, hole root_bp)`.
    - Operations: `is_empty`, `lookup` (binary search), `create` (checks parent dir, target generation/type, duplicates), `unlink` (non-directories; rejects directories with `IsDirectory`), `rmdir` (checks `is_empty`, rejects non-empty with `DirectoryNotEmpty` and non-dirs with `NotDirectory`), `SnapFs::is_inside` in `fs.rs` (walks up from a directory to find out if a rename would make a loop), `rename` (same-dir & cross-dir, POSIX replace rules, self-rename no-op, direct self-parenting + descendant cycle check, restores previous `dst` dnode on second staging failure), and `readdir` (key-based byte-slice cursor pagination).
    - Block persistence diffs changed 4 KiB blocks and collapses tree height before rewriting when shrinking across an indirect-level boundary; all partial allocations from `cow_write_blocks`/`cow_truncate` or cross-dir rename are forwarded in `DirFailure::allocated` for `FS11`/`FS12` rollback.
    - Caller/cross-pool notes: `dir.rs` owns directory entries only (`FS14` owns `nlink`, timestamps, and freeing orphaned objects via `ObjSet::free_object`). Because `entry.generation` resides inside the `Directory` leaf bytes hashed by `DOMAIN_LEAF` (unlike `Dnode::generation`, excluded from `DOMAIN_DNODE_BLOCK`), `send`/`recv` `WRITE` records replay it verbatim (§6.3); `FS26` should account for this when opening received objects whose pool-local `Dnode::generation` may differ.
  - Unit tests (8 new tests in `dir::tests`): POSIX name rules, encode/decode round-trip & strict rejections, `lookup`/`create`/`unlink`/`rmdir` lifecycle (including empty collapse to hole, stale handle, target mismatch, duplicate, non-empty dir), same-dir & cross-dir `rename` (overwrite file->file, empty dir->empty dir, file<->dir mismatch, non-empty target, self-rename no-op, direct & descendant cycles, cross-dir failure forwarding both allocated blocks and preserving both dirs), multi-block (> 4 KiB, `nlevels >= 2`) growth/shrink + `readdir` pagination (including `max_entries == 0`), **order-independence verifying bit-for-bit identical 4 KiB blocks and `logical_blake3` digest** (fwd, rev, shuffled across TXGs), nonzero trailing padding rejection & I/O failure rollback forwarding, and `Display`/`Error` smoke test.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core` (136 passed, 0 failed)
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS14

- Branch: `gemini/FS14-fsops-api`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero new deps, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/txg.rs`: exposed minimal `pub(crate)` `Pool` helpers (`ensure_clean`, `ensure_txg_writable`, `read_dnode_unchecked`, `update_dnode`, `split_dir_read`, `split_cow_mut`, `record_cow_deltas`, `PoolTxnSnapshot`, `txn_snapshot`, `restore_txn_snapshot`) so `fs.rs` reuses `Pool`'s invariants and TXG tracking without duplicating state or widening `Pool`'s public API.
  - `src/fs.rs` (exported and re-exported from `src/lib.rs`):
    - Constants: `MAX_PATH_LEN = 4096`, `MAX_FILE_SIZE = 64 GiB`, `DEFAULT_ROOT_MODE = 0o040_755`.
    - Types: `CreateAttrs { mode, uid, gid, now_ns }`, `FileAttr { handle, obj_type, mode, size, uid, gid, nlink, flags, atime_ns, mtime_ns, ctime_ns, used_blocks }`, `SetAttr { mode, uid, gid, flags, atime_ns, mtime_ns, ctime_ns }`, `FsError` (`Copy`, `Display`, `core::error::Error`, `is_io_error`, clean POSIX `errno` mapping: `NotFound`/`StaleHandle` → `ENOENT`, `AlreadyExists` → `EEXIST`, `NotDirectory` → `ENOTDIR`, `IsDirectory` → `EISDIR`, `DirectoryNotEmpty` → `ENOTEMPTY`, `InvalidArgument` → `EINVAL`, `NameTooLong` → `ENAMETOOLONG`, `NoSpace` → `ENOSPC`, `VolumeFailed`/`Io` → `EIO`).
    - Trait `FsOps` (value-passing, no `BlockIo` exposed to `linux-abi` / `LX06`):
      - Required: `root`, `lookup_at`, `parent_dir`, `getattr`, `setattr`, `read`, `write`, `truncate`, `create`, `mkdir`, `symlink`, `link`, `unlink`, `rmdir`, `rename`, `readdir` (delegates to `dir::readdir`, no synthetic `.`/`..`), `fsync` (commits a TXG via `FS11` until `FS19`), `sync`.
      - Provided path helpers: `lookup_path`, `lookup_path_at`, `lookup_real_path` (also returns the path without links or dots, for `getcwd`), `stat_path`, `create_path`, `mkdir_path`, `unlink_path`, `rmdir_path`, `rename_path`. Enforces left-to-right resolution (no lexical `..` collapsing), `.`/`..` clamping at `/`, `..` above a non-root `base` through `parent_dir` (directories have no on-disk parent pointers, so `SnapFs` remembers the parents of up to 1,024 recently used directories in memory and, for any other, looks through the directories of the volume one at a time), trailing `/` meaning "must be directory", NUL rejection, and `MAX_PATH_LEN`/`MAX_DIR_NAME_LEN`.
    - Adapter `SnapFs<D: BlockIo>`: `format`, `open`, `volume_state`, `auto_drain_deferred_frees`, `set_auto_drain_deferred_frees`, `try_lz4`, `set_try_lz4`, `pool`/`pool_mut`, `io`/`io_mut`, `into_parts`.
    - Semantics: single-pass CoW `write` with zero-copy borrowed aligned middle 4 KiB blocks and read-modify-write partial edges (zeroing gaps past old EOF); `truncate` delegates to `cow_truncate` (partial-tail zeroing & height collapse); directory `nlink` initialized to `2` on format/`mkdir`, maintained on `mkdir`/`rmdir`/`rename`, and orphaned objects freed via `Pool::free_object`; `EEXIST` checked before `alloc_object` so duplicate creates never waste object IDs or bump `generation`.
    - Failure & `FS12`/`FS19` notes: all mutating ops run inside `run_atomic` against a `PoolTxnSnapshot` (`objset`, `allocator`, `pending_allocated`, `pending_freed`, `metadata_dirty`). Any non-I/O error rolls back the entire operation atomically (zero partial namespace/timestamp/`nlink`/allocator leakage into a later `fsync`); any I/O error during mutating ops, `fsync`, or `sync` permanently latches `VolumeState::Failed`. `auto_drain_deferred_frees` defaults to `true` so unprotected prior-TXG `TxgCommitResult::freed` blocks are drained after durable `fsync`/`sync` commits (snapshot-protected blocks stay excluded by `FS11`). `FS12`/`FS19` should disable it when send holds are active and move `FsOps::fsync` onto the intent log.
  - Unit tests (12 tests in `fs::tests`): `format_open_and_root_attributes`, `path_traversal_dots_slashes_and_errors`, `dir_ops_nlink_rename_cycle_and_readdir` (including cross-dir & same-dir empty-dir replacement, file replacement, cycle rejection, `nlink` accounting, `readdir` pagination), `read_write_truncate_multiblock_and_sparse_holes` (unaligned edges, sparse hole reads, `nlevels = 3` growth past block 64 & collapse to `2` / `1`, partial-tail truncate/extend zeroing, `EISDIR`, overflow), `setattr_updates_metadata_and_rejects_stale_handles`, `fsync_commits_durable_state_surviving_power_loss_and_reopen` (clean no-op, power-loss rollback of unsynced writes, 20× overwrite+fsync space reuse), `io_error_poisons_volume_permanently_and_preserves_last_commit` (write and flush faults), `fs_error_display_and_io_classification`, `dir_mutation_post_dir_fault_rolls_back_atomically` (every post-directory step of `create`, `mkdir`, `unlink`, `rmdir`, `rename`), `real_nospace_during_dir_and_file_ops_rolls_back_cleanly`, `io_error_in_run_atomic_poisons_volume_instead_of_rolling_back`, and `fsync_meta_dnode_read_io_error_poisons_volume`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS15

- Branch: `gemini/FS15-snapshots-deadlists`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `docs/skyuos-design.md` §6.2 (`†`): specified canonical on-disk deadlist format (`SKYUDL01`, fan-out-64 CoW Merkle tree with `ObjectType::Deadlist`, `level = 0..=4`, 64-byte header, up to 63 encoded 64-byte `BlkPtr` entries per 4 KiB leaf strictly sorted ascending by `offset_blocks`, `1 <= entry.birth_txg <= S_k.txg`, `1 <= node.birth_txg <= ub.txg`, `child.birth_txg <= parent.birth_txg`, maximal left-to-right packing, `Compression::None` writes / `None | Lz4` reads, strict decoder rejections, and CoW node-block freeing rules).
  - `src/snapshot.rs` (exported and re-exported from `src/lib.rs`):
    - Constants: `DEADLIST_LEAF_MAGIC = *b"SKYUDL01"`, `DEADLIST_LEAF_VERSION = 1`, `DEADLIST_LEAF_HEADER_LEN = 64`, `DEADLIST_ENTRY_LEN = 64`, `MAX_DEADLIST_ENTRIES_PER_LEAF = 63`, `MAX_DEADLIST_TREE_LEVEL = 4`, `MAX_DEADLIST_LEAVES`, `MAX_DEADLIST_ENTRIES`.
    - Error & result types: `DeadlistError` (`is_io_error`, `Display`, `core::error::Error`, `From` impls), `LoadedDeadlist { entries, node_bps }`, `PersistDeadlistResult { root_bp, node_bps }`, `AppendDeadlistResult { root_bp, new_node_bps, old_node_bps, entry_count }`.
    - Leaf & tree APIs (reusable by `FS16`): `encode_deadlist_leaf`, `decode_deadlist_leaf`, `load_deadlist`, `load_deadlist_with_nodes`, `persist_deadlist`, `append_to_deadlist` (validates full `phys_blake3`, data-region bounds, `birth_txg`, strict ordering/dedup, no duplicate/self-referential tree nodes, non-empty leaves/indirects, canonical holes; rolls back `PoolAllocator` on non-I/O error).
    - Snapshot lookup helpers: `latest_snapshot_index`, `find_snapshot_by_id`, `find_snapshot_by_name`.
  - `src/txg.rs`:
    - Added `TxgError::Deadlist(DeadlistError)` (wired into `is_io_error`, `Display`, `From`).
    - Added `Pool` APIs: `snapshots`, `latest_snapshot`, `find_snapshot`, `find_snapshot_by_id`, `snapshot_root`, `open_snapshot_objset`, `create_snapshot` (enforces committed state, `MAX_SNAPSHOTS = 16`, unique name, strictly ascending TXG, monotonic `snap_id`), `read_snapshot_deadlist`, `read_snapshot_deadlist_by_id`.
    - Wired Overwrite Rule 1 as Phase 1b' in `Pool::commit_txg`: drops ephemeral same-TXG frees from `tx_allocated` before Phase 1b' so a reused deadlist node stays in `allocated`, consumes `deadlist_freed` (`snapshot_deadlist_candidates`), calls `append_to_deadlist` on `S_latest` before `FS26`'s `validate_prior_freed`, `alloc_tree::persist`, and Barrier #1, adds `new_node_bps` to `allocated`, frees `old_node_bps` as pool-global `on_disk_free` -> `DeferredFree[curr_txg]` (never added to any deadlist), rolls back `objset`, `allocator`, `snapshots`, and `snapshot_count` on non-I/O error (incl. `NoSpace` / corrupt deadlist / tracker rejection), and latches `VolumeState::Failed` on any I/O error.
  - Unit tests (13 new tests in `snapshot::tests`): raw `SKYUDL01` leaf round-trip & layout, all leaf rejections (magic/version/count/reserved[16..64]/trailing/hole/zero-birth/unsorted/dup/overflow), multi-level tree (`0`, `63`, `64`, `4033` entries = levels `0..=2`) + LZ4 load, strict tree rejections (incl. empty leaf/indirect, non-canonical hole root & child, `child.birth_txg > parent.birth_txg`, duplicate node, self-referential node, cross-leaf unsorted, leaf & indirect `DigestMismatch`), canonical tree-shape rejections (`ChildAfterHole`, `UnderfilledNonFinalNode` at leaf and indirect levels, `NonMinimalTreeHeight` over-tall root), `append_to_deadlist` + `NoSpace` rollback, `Pool` snapshot table limits & read-only `open_snapshot_objset`, Overwrite Rule 1 persistence/reopen/multi-snapshot chain (`S_latest` only) & old deadlist node freeing + set-partition disjointness, corrupt deadlist rollback + read I/O poisoning, write I/O poisoning, real end-to-end `NoSpace` rollback in Phase 1b', reused ephemeral block staying in `TxgCommitResult::allocated`, and `Display` + `core::error::Error`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core` (235 passed, 0 failed)
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS16

- Branch: `gemini/FS16-snapshot-delete`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/release.rs`: added `pub(crate) ReleaseTracker::validate_unmarked` so test-only `snapshot::delete_snapshot` pre-validates all Rule 2 released blocks atomically before invoking `HoldHook` or mutating state.
  - `src/snapshot.rs` (`DeleteSnapshotResult` re-exported from `src/lib.rs`; standalone `delete_snapshot` is `#[cfg(test)] pub(crate)`):
    - Added `DeadlistError::SnapshotsNotStrictlySorted` and `DeadlistError::Release(ReleaseError)` (wired into `is_io_error`, `Display`, and `From<ReleaseError>`).
    - Added `DeleteSnapshotResult` (`deleted_slot`, `predecessor_slot`, `released_entries`, `merged_entries`, `freed_node_bps`, `new_pred_node_bps`, `deleting_txg`, `held_count`, `deferred_count`, `drained_immediately_count`, `immediate_reuse_count`).
    - Factored `pub(crate) append_to_loaded_deadlist` out of `append_to_deadlist` so Rule 2 merges reuse the already-loaded predecessor deadlist without a second read.
    - Added `pub(crate) PreparedSnapshotDelete` / `prepare_snapshot_delete`: enforces `deleted_slot.txg < deleting_txg` and `max_txg < deleting_txg` (never allowing `ImmediateReuse` on live blocks), strictly verifies ascending snapshot table, `Deadlist[S_k]`, and every surviving snapshot's deadlist canonical shape + `phys_blake3` via `load_deadlist_with_nodes`, enforces cross-snapshot physical node/entry disjointness even when `merge_entries` is empty, saves `pred_loaded`, and partitions entries by `bp.birth_txg <= S_{k-1}.txg` without mutating state.
    - Standalone `#[cfg(test)] pub(crate) delete_snapshot(...)`: mirrors `Pool::commit_txg_internal` by rejecting `bp.birth_txg >= deleting_txg` for every entry and node block, reuses `pred_loaded` via `append_to_loaded_deadlist`, rolls back `allocator` cleanly on any error (including mid-loop release error), and leaves production callers strictly on `Pool::delete_snapshot*`.
  - `src/txg.rs`:
    - Added `TxgError::Hold(HoldError)` (with `is_io_error`, `Display`, `From<HoldError>`) and extended `TxgError::is_io_error` for `DeadlistError::Release`.
    - Added `Pool::delete_snapshot(name, io, timestamp_ns, tracker, hold_hook)`, `Pool::delete_snapshot_by_id(snap_id, io, timestamp_ns, tracker, hold_hook)`, and `Pool::release_hold(holds, hold_id, tracker)` (reusable by `FS30`, `FS32`, and `FS41`).
    - Refactored `Pool::commit_txg_checked` over `commit_txg_internal` so `CommitCheckOutcome` and `recv.rs` stay untouched while `delete_snapshot*` executes atomically across Phases 0b–4: removes `S_k` before Phase 1b (coalescing Rule 2 merges with any uncommitted Rule 1 frees when deleting `S_latest`), reuses `prep.pred_loaded` via `append_to_loaded_deadlist`, marks all Rule 2 released entries and deadlist node blocks `on_disk_free` only before `alloc_tree::persist`, pre-validates `tracker` before Barrier #1, routes every released block (and any uncommitted prior-TXG dataset free when `hold_hook` is present) uniformly through `ReleaseTracker::release_already_marked_with_hook` strictly after Barrier #2 (with `debug_assert!` + counted fallback to `DeferredFree`, zero post-commit panics) so `tracker` and `hold_hook` stay untouched on any error, rolls back on non-I/O errors, and latches `VolumeState::Failed` on any I/O error.
  - Unit tests (10 new tests in `snapshot::tests` + extended `deadlist_error_display_and_error_trait`):
    - `delete_oldest_snapshot_releases_all_entries_and_nodes_after_durability`
    - `delete_middle_snapshot_partitions_by_predecessor_txg_and_reopens` (verifying `a1 <= s1.txg` merge, `b1 > s1.txg` release, untouched `s3`, set-partition disjointness, and reopen)
    - `delete_newest_snapshot_merges_into_predecessor_and_redirects_overwrites` (subsequent `<= s1.txg` overwrites target `s1`, `> s1.txg` go to `DeferredFree`)
    - `draft_v4_counterexample_hold_protects_deleted_snapshot_deadlist_block` (exact §6.2 line 621 TXG `90 -> 95 -> 100 -> 105 -> 106` sequence confirming `bp_90` enters `HeldForSend[H_95]`, stays readable from `R_95`, survives `drain_deferred_tracker`, and drains cleanly after `pool.release_hold`)
    - `delete_snapshot_missing_corrupt_nospace_rollback_and_io_poisoning` (missing name/ID, corrupt deadlist rollback, real `NoSpace` rollback, read/write/flush I/O poisoning + power-loss reopen)
    - `standalone_delete_snapshot_api_and_unsorted_rejection`
    - `delete_newest_snapshot_coalesces_uncommitted_rule1_frees_and_holds`
    - `delete_snapshot_rejects_cross_snapshot_deadlist_aliases` (forged checksum-valid uberblock aliasing predecessor/newer deadlist root and standalone shared entry block)
    - `prepare_and_standalone_delete_reject_non_past_txgs` (`deleted_slot.txg == deleting_txg`, `max_txg == deleting_txg`, and `node.birth_txg == deleting_txg`)
    - `delete_multileaf_deadlist_and_middle_snapshot_under_hold_and_reopen` (level-1 indirect deadlist >63 entries, middle snapshot deleted under an active send hold, crash/reopen recovering held blocks cleanly with zero leaks)
- **Complexity bounds, `FS21` reconciliation, and notes for `FS30`, `FS32`, and `FS41`:**
  - **Actual complexity bound:** cross-snapshot alias verification in `prepare_snapshot_delete` scans every active snapshot's deadlist (`O(sum |Deadlist|)` in I/O and heap across up to `MAX_SNAPSHOTS = 16`, up to 32-slot uberblock ring) so a checksum-valid uberblock cannot leave a surviving deadlist aliasing freed target blocks. Merging into `Deadlist[S_{k-1}]` rewrites the predecessor deadlist (`O(|Deadlist[S_k]| + |Deadlist[S_{k-1}]|)` writes) via `append_to_loaded_deadlist`, reusing the already-loaded predecessor copy without double-loading.
  - **`FS21` hold-reserve APIs on `main`:** `SendHoldTable` now provides `enforce_hold_reserve`, `reclaim_for_allocation`, `prepare_write`, `drop_all_with_revokes`, `default_hold_reserve_blocks`, and `RevokeReport` (complementing `Pool::release_hold` for single-hold release). Because `Pool::delete_snapshot` is generic over `H: HoldHook`, post-delete `enforce_hold_reserve` enforcement is **deferred to `FS32` / caller policy**.
  - **`hold_hook` asymmetry (`FS20`/`FS21`):** `Pool::delete_snapshot` routes uncommitted prior-TXG dataset frees through `hold_hook` alongside Rule 2 frees, whereas ordinary `Pool::commit_txg` returns uncommitted prior-TXG dataset frees in `TxgCommitResult::freed` for the caller to route through `ReleaseTracker` / `SendHoldTable`.
  - `Pool::delete_snapshot` commits immediately at `deleting_txg = pool.curr_txg()`; callers drain `DeferredFree[deleting_txg]` afterward via `Pool::drain_deferred_tracker`.
  - `FS41` can mirror `prepare_snapshot_delete` / `Pool::delete_snapshot`: Rule 2 moves `to_merge` from `Deadlist[S_k]` into `Deadlist[S_{k-1}]`, moves `to_release` and deleted/superseded deadlist nodes into `FreeAllocTree \ Allocatable` (`HeldForSend` or `DeferredFree[deleting_txg]`), and preserves the exact §6.2 set-partition invariant.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --locked -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS17

- Branch: `gemini/FS17-intent-log-append`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/intent_log.rs` (exported from `src/lib.rs`, with codec re-exports aliased as `encode_log_record`, `encode_log_record_into`, `decode_log_record`, `decode_log_record_header`, `decode_log_record_prefix` to avoid colliding with `stream::{encode_record, decode_record}`):
    - Fixed 64-byte LE record header (`LOG_RECORD_MAGIC = *b"SKYUIL01"`, `LOG_RECORD_VERSION = 1`, `kind: LogRecordKind`, `flags == 0`, `payload_len: u32`, `seq: u64`, `txg: Txg >= 1`, `start_block: u64`, `len_blocks: u32`, zeroed reserved `[44..48]`, and 16-byte keyed BLAKE3-128 MAC at `[48..64]`).
    - Keyed BLAKE3-128 MAC (`compute_record_mac`) via `blake3::Hasher::new_keyed(&log_key)` over `DOMAIN_INTENT_LOG || header[0..48] || payload[..payload_len]` (binding `seq`, `start_block`, header, and payload per §6.4); constant-time MAC check (`ct_eq_16`); rejects all-zero `log_key` on encode/MAC/decode.
    - Strict codec (`encoded_record_len`, `record_len_blocks`, `encode_record`, `encode_record_into`, `decode_record_header`, `decode_record_prefix`, `decode_record`) rejecting bad magic, unsupported version, unknown kind, nonzero flags/reserved, `txg == 0`, mismatched `len_blocks`, `start_block` mismatch, truncated buffers, trailing bytes, nonzero final-block padding, MAC mismatch, and zero key.
    - `IntentLogWriter`: starts with `key_committed = false`, refuses appends with `LogKeyNotCommitted` until `rotate_and_commit_log_key` durably commits a non-zero `log_key` into the uberblock via `Pool::commit_txg` (`tree -> FLUSH -> primary/mirror UB -> FLUSH`, refusing rotation while uncheckpointed records remain and resetting `key_committed = false` before committing); requires `txg == pool.curr_txg()` before any I/O (`TxgMismatch`, binding every authenticated record to the open transaction that owns it); enforces large-write bypass (`AppendOutcome::BypassRequired` when `64 + payload_len > ring_bytes / 2`, leaving ring head/seq untouched); packs contiguous group appends with wrap-around across `log_end()` and single covering `io.flush()`; strictly refuses overwriting at/past the durable watermark (`LogRingFull`); tracks uncheckpointed records in a `VecDeque` for exact full/partial `confirm_checkpoint` reclamation; latches `VolumeState::Failed` on both `Pool` and writer on any write (initial or wrap) or flush failure.
  - Unit tests (10 tests in `intent_log::tests`): round-trip + standalone `blake3::keyed_hash` cross-check, tamper/header/truncation/padding/zero-key rejection across every byte offset, refusing append before durable key commit + committing via uberblock + `FLUSH`, group append packing + wrap-around + `LogRingFull` refusing watermark overwrite + partial checkpoint reclaim, exact bypass boundary (`ring_bytes / 2` accepted vs `+ 1` bypassed, including mixed group), write/wrap-write/flush failure latching `VolumeState::Failed`, failed key rotation leaving key uncommitted + empty group no-op, key rotation refusing uncheckpointed records & invalidating old session records, rejecting zero/stale/future TXGs without mutating state, and `Display` + `core::error::Error` smoke test.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS18

- Branch: `gemini/FS18-intent-log-replay`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/intent_log_replay.rs` (exported from `src/lib.rs`, re-exporting `replay_intent_log`, `replay_intent_log_from_txg`, `ReplayResult`, `ReplayStopReason`):
    - Pre-I/O validation of `ub.txg >= 1`, `replay_from_txg >= 1`, `ub.layout() == layout`, `io.num_blocks() == layout.total_blocks()`, non-zero `ub.log_key`, and `ub.log_head_block < layout.log_blocks()`.
    - Walks from `(ub.log_replay_from, ub.log_head_block)` modulo `layout.log_blocks()` (wrapping multi-block records across `log_end()` back to `log_start()` via at most two `read_blocks` calls) and caps scan at `layout.log_blocks()` to prevent infinite loops.
    - Distinguishes benign unwritten tail (`EndOfLog`) and full-ring exhaustion (`RingExhausted`) via `ReplayStopReason::is_clean()` from anomalies: `MacMismatch` (constant-time keyed BLAKE3-128 verification via `decode_record_prefix` checked *before* sequence/TXG/slot checks so forged or old-session records never leak), `SeqGap`, `StaleTxg` (below `replay_from_txg` or regressing below the previous replayed record's TXG), and `CorruptRecord` (non-zero garbage block, bad header, `len_blocks > remaining_blocks` or `encoded_len > ring_bytes / 2`, `StartBlockMismatch`, `NonZeroPadding`, `SeqOverflow`).
    - Propagates `BlockIoError` immediately as `Err(IntentLogError::Io(err))` rather than masking I/O errors as `EndOfLog`.
    - `ReplayResult` carries `records`, `watermark_seq`, `watermark_head_block`, `next_seq`, `head_block`, `replayed_blocks`, and `stop_reason`, plus `is_clean`, `is_empty`, `len`, `record_metas`, and `into_writer(layout)` (seeding an `IntentLogWriter` with uncheckpointed replayed records so slots remain protected and `key_committed = false` until checkpoint + key rotation).
  - `src/intent_log.rs`: added `IntentLogWriter::from_replayed_records`, `is_slot_reusable`, and `check_range_reusable` (O(1) overflow-free modular interval check); wired `check_range_reusable` directly into `append_group` so slots at/above the durable watermark are never reused until `confirm_checkpoint` advances the watermark. Updated `rotate_and_commit_log_key` to check device capacity, chunk-zero the entire free ring, and flush before committing the new session key (poisoning volume on any I/O error) so stale old-session records can never cause a false `MacMismatch` after wrapping.
  - Note for `FS19`: call `replay_intent_log` (default `replay_from_txg = 1`, handling partial checkpoints where an uncheckpointed record predates `ub.txg`) or `replay_intent_log_from_txg` when a stricter floor is known; on `IntentLogError::LogRingFull`, force a TXG commit advancing the watermark and retry.
  - Unit tests (8 tests in `intent_log_replay::tests`): empty/single/multi-record group replay, tiny-ring wrap-around (including full-ring `RingExhausted`, partial checkpoint with `record.txg < ub.txg`, and single wrapped multi-block record), forged MAC stopping before forged & subsequent records (including wrong-key spoof), gapped sequence number, stale old-session record / stale TXG / regressing TXG / misplaced `start_block` / garbage tail / oversized `len_blocks` / zero key, slot-reuse refusal at/above durable watermark vs reuse allowed after advance (including `into_writer` recovery), I/O + precondition error propagation, and key-rotation clearing stale records for clean wrapping replay (`is_clean() == true`, `EndOfLog`).
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS19

- Branch: `gemini/FS19-fsync-group-commit`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/fsync.rs` (exported and re-exported from `src/lib.rs`):
    - Constants: `COALESCE_MIN_EXTENT_BYTES = 64 KiB`, `COALESCE_MAX_EXTENT_BYTES = 256 KiB`, `WRITE_OP_HEADER_LEN = 37`.
    - `IntentOp` (`Write`, `Truncate`, `Create` with `expected_handle`, `Unlink` with `is_rmdir`, `Rename`, `SetAttr`, `Symlink` with `expected_handle`, `Link`) and strict LE codecs `encode_intent_op` / `decode_intent_op` (`IntentOpCodecError`, `Display` + `core::error::Error`) rejecting tag/kind mismatches, nonzero reserved bytes, invalid bools, invalid names, invalid `SetAttr` masks, nonzero unset fields, truncation, and trailing bytes.
    - `effective_coalesce_max_bytes` (clamps coalescing cap to `ring_bytes / 2 - 101` on tiny rings while preserving the 256 KiB default on the 8 MiB ring) and `coalesce_intent_ops` (merges adjacent/overlapping same-handle writes up to `max_extent_bytes` in exact chronological overwrite order without reordering across handles/metadata barriers or splitting single oversized writes so `FS17` bypass still triggers).
  - `src/intent_log.rs`: extracted `IntentLogWriter::zero_free_ring(&mut self, pool, io)` (strictly requires `!has_uncheckpointed_records()`, zeroes/flushes ring chunks, latches `VolumeState::Failed` on any I/O error) reused by both `rotate_and_commit_log_key` and forced full-ring checkpoints.
  - `src/fs.rs`:
    - Added `FsError::IntentLog(IntentLogError)` and `FsError::IntentOpCodec(IntentOpCodecError)` (updating `is_io_error`, `Display`, `From`), and mapped `TxgError::Uberblock(UberblockError::Io(io))` directly to `FsError::Io(io)` (`EIO`).
    - `SnapFs::format` commits TXG 1 via `IntentLogWriter::rotate_and_commit_log_key` (zeroed ring + committed non-zero `log_key`).
    - `SnapFs::open` replays the valid contiguous intent-log prefix via `FS18::replay_intent_log`, applies every replayed `IntentOp` through shared `*_inner` helpers (verifying `Create::expected_handle`), seeds `IntentLogWriter` with `replay.into_writer(layout)` (`key_committed = false`), and records `last_replay_stop_reason()`.
    - Added `SnapFs::open_with_session_key` and `SnapFs::rotate_log_key` (checkpointing any pending/uncheckpointed records before zeroing the ring and committing the new session key per §6.4), plus accessors `log_writer()`, `coalesce_max_bytes()`, `set_coalesce_max_bytes()`, `pending_log_ops_len()`, and `last_fsync_summary()`.
    - `run_atomic` snapshots/restores `pending_log_ops` and `log_covers_dirty` on non-I/O rollback.
    - `FsOps::fsync` coalesces pending dirty ops and appends one contiguous sequence-numbered `IntentLogWriter::append_group` with one covering `FLUSH` (`wrote_uberblock == false`); clean repeated `fsync` is a zero-I/O no-op; `BypassRequired` (> half ring) and uncommitted session keys force a four-phase TXG commit (`checkpoint_and_sync(now_ns, false)`); `LogRingFull` forces a TXG commit advancing the watermark and zeroes/flushes the now-free ring (`checkpoint_and_sync(now_ns, true)`) with zero sequence gaps; any log/ring-zero/key-rotation/flush failure returns `FsError::Io` (`EIO`) and permanently latches `VolumeState::Failed`.
    - `FsOps::sync` performs an explicit full TXG commit advancing the intent-log watermark.
  - Notes for `FS30`/`FS31`/`FS42`/`IT05`:
    - `FS30`/`FS31`: use `SnapFs::format` / `SnapFs::open_with_session_key` for multi-session crash fuzzing with intent-log `fsync`, and `SnapFs::open` to verify exact recovery of acknowledged prefixes (`last_replay_stop_reason()`, `log_writer().next_seq()`) without advancing the uberblock on read-only inspection.
    - `FS42`: `zero_free_ring` enforces `!has_uncheckpointed_records()`, and `LogRingFull` checkpoints `tree -> FLUSH -> UB(new watermark) -> FLUSH` strictly before zeroing ring blocks.
    - `IT05`: `fsync` returns `FsError::Io` (`EIO`) and permanently latches `VolumeState::Failed` on any intent-log write, ring-zero, key-rotation, or flush fault.
  - Unit tests: 2 new tests in `fsync::tests` (all-variant round-trip & malformed payload rejections, 64–256 KiB coalescing/overlaps/barriers/tiny-ring cap) + updated `fsync_commits_durable_state_surviving_power_loss_and_reopen` + 5 new integration tests in `fs::tests` (64–256 KiB group commit with single flush & zero seq gaps, tiny-ring forced TXG commit + ring clear + clean `EndOfLog`, large-write bypass commit, crash/reopen replay of all 6 metadata & data ops + key rotation, and injectable write/flush/key-rotation/ring-zero faults returning `EIO` & latching `VolumeState::Failed`).

## FS20

- Branch: `gemini/FS20-send-holds`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero new deps, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/holds.rs` (exported and re-exported from `src/lib.rs`):
    - `MAX_SEND_HOLDS = 2`, `HoldError` (`TooManyHolds`, `UnknownHold`, `InvalidHoldTxg`, `NonCanonicalHole`, `IdOverflow`, `DuplicateHeldBlock`, `Release(ReleaseError)` with `Display`, `core::error::Error`, `From<ReleaseError>`).
    - `SendHold` storing `(hold_id, hold_txg, root_bp, held_blocks: Vec<(BlkPtr, Txg)>)` with original `freeing_txg` per retained block; getters `hold_id`, `hold_txg`, `root_bp`, `held_blocks`, `retained_blocks`, `is_empty`.
    - `HoldReleaseSummary` (`hold_id`, `hold_txg`, `released_blocks`, `demoted_to_hold`, `deferred`, `drained_immediately`, `immediate_reuse`).
    - `SendHoldTable` (`new` / `Default` starting `next_hold_id = 1` so `0` stays reserved for `SnapAck::Skipped`, keeping active holds sorted ascending by `(hold_txg, hold_id)` for oldest-to-newest `FS21` revocation and newest-first matching):
      - `create_hold(hold_txg, root_bp)` (strictly caps at `MAX_SEND_HOLDS = 2`, rejects `hold_txg == 0`, `root_bp.birth_txg > hold_txg`, non-canonical holes, and `u64::MAX` overflow).
      - `HoldHook::check_and_hold(bp, freeing_txg)` matching `bp.birth_txg <= hold.txg < freeing_txg` and assigning to the newest covering hold (never jumping forward into `hold.txg >= freeing_txg`; deduplicates if called directly on an already-held block).
      - `release_hold(hold_id, curr_txg, tracker, allocator)` pre-validates all entries (including intra-hold duplicates) before removing the hold, then re-enters `ReleaseTracker::release_already_marked_with_hook` with each block's original `freeing_txg` and the released hold excluded (`SnapshotGate::none()` internally) so blocks demote only to older covering holds or drain via `DeferredFree[freeing_txg]` / `allocatable`.
      - Inspection/accounting for `FS21` & `FS22`: `active_hold_count`, `is_empty`, `is_full`, `holds` (oldest-to-newest), `oldest_hold_id`, `get_hold`, `retained_blocks`, `hold_retained_blocks`, `is_held`, `held_in`.
      - `drop_all()` drops all volatile holds on restart (returning dropped IDs oldest-to-newest while keeping `next_hold_id` monotonic); held blocks remain in `on_disk_free \ allocatable` on disk and recover as `allocatable` on `PoolAllocator::load_from_disk` (§6.3 step 5).
  - `src/release.rs` (minimal helper only): added `pub(crate) ReleaseTracker::validate_already_marked` so `SendHoldTable::release_hold` pre-validates atomically without duplicating bounds/allocator checks.
  - Unit tests (10 tests in `holds::tests`): monotonic IDs & max-2 cap & validation & `IdOverflow`, all 6 `bp.birth_txg <= hold.txg < freeing_txg` boundary cases, Draft v5 §6.2 counterexample (`H_95` -> overwrite 105 -> `H_106` -> release `H_95` skips `H_106`, both durable-immediate and deferred variants), overlapping `H_90` + `H_95` release demotion (including out-of-TXG-order insertion), §6.3 step 4 oldest-first revocation freeing 0 until newer hold revoked, Draft v4 snapshot-deletion protection + no snapshot stranding on release, full `PoolAllocator::persist` + `drop_all()` + `load_from_disk` restart recovery, atomic `release_hold` on validation errors / `DuplicateHeldBlock`, direct duplicate `check_and_hold` dedup, and `Display` + `core::error::Error`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS21

- Branch: `gemini/FS21-hold-revocation`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/holds.rs` (re-exported from `src/lib.rs`):
    - Reserve cap defaults & wire-compatible revocation types (mirroring `hv_abi::snap_ctrl::{SnapRevoke, SnapRevokeReason}` byte-for-byte per §6.3 because `snapfs-core` does not depend on `hv-abi`):
      - `DEFAULT_HOLD_RESERVE_DIVISOR = 10`, `default_hold_reserve_blocks(data_blocks) -> u64` (`data_blocks / 10`, 10% rounded down).
      - `SNAP_REVOKE_TAG = 0x03`, `SNAP_REVOKE_LEN = 32`, `SnapRevokeReason::{ReserveExceeded = 0, AllocatorPressure = 1, Restart = 2}` (`as_u8`, `from_u8`), `SnapRevoke { reason, hold_id }` (`new`, `const fn encode() -> [u8; 32]`).
      - `AllocRequirement::{Blocks(u64), Contiguous(u64)}` (`is_satisfied(&PoolAllocator)`) and `RevokeReport { revocations, summaries, satisfied }` (`is_empty`, `revoked_count`, `released_blocks`, `demoted_to_hold`, `deferred`, `drained_immediately`, `immediate_reuse`).
    - `SendHoldTable` additions (`new` defaults `hold_reserve_blocks` to `None`, resolved dynamically as `default_hold_reserve_blocks(data_blocks)` against `allocator`):
      - Config: `with_hold_reserve_blocks(cap)`, `for_layout(&PoolLayout)`, `configured_hold_reserve_blocks()`, `effective_hold_reserve_blocks(&PoolAllocator)`, `set_hold_reserve_blocks(cap)`, `reset_hold_reserve_to_default()`, `would_exceed_reserve(additional_held_blocks, &PoolAllocator)`.
      - Oldest-to-newest revocation via `release_hold` -> `ReleaseTracker::release_already_marked_with_hook` (atomic pre-validation of the needed hold prefix before mutating state so no `SnapRevoke` is lost on `HoldError`; loops past older holds releasing `0` blocks or non-durable blocks):
        - `enforce_hold_reserve(additional_held_blocks, curr_txg, tracker, allocator)` (`ReserveExceeded`).
        - `reclaim_for_allocation(requirement, curr_txg, tracker, allocator)` (`AllocatorPressure`, runs even when under `hold_reserve_blocks`).
        - `prepare_write(additional_held_blocks, requirement, curr_txg, tracker, allocator)` (emits `ReserveExceeded` while over cap, then `AllocatorPressure` while allocation remains unsatisfied).
      - `drop_all_with_revokes() -> Vec<SnapRevoke>` drops all volatile holds on restart in oldest-to-newest order with `SnapRevokeReason::Restart` (keeping `next_hold_id` monotonic and leaving existing `drop_all()` unchanged).
  - Notes for `FS22`, `FS32`, and `FS41`:
    - `FS22`: configure `SendHoldTable::with_hold_reserve_blocks(boot_info.hold_reserve_blocks)` (or `for_layout`), forward `report.revocations` / `drop_all_with_revokes()` directly into `SNAP_CTRL_G2P_RING` via `SnapRevoke::encode()` (zero-padded to 128 B) or `hv_abi::snap_ctrl::SnapRevoke`.
    - `FS32`: drive two-hold and overlapping-hold revocation sequences via `enforce_hold_reserve`, `reclaim_for_allocation`, and `prepare_write`, asserting `report.revocations` order/reasons and `Allocatable`/`DeferredFree`/`HeldForSend` block conservation.
    - `FS41`: `SendHoldTable` never drops a hold without re-entering `ReleaseTracker::release_already_marked_with_hook`, never double-revokes (removes from `self.holds` before release), and keeps non-durable freed blocks in `DeferredFree` (`on_disk_free \ allocatable`) so `AllocatorPressure` cannot induce premature reuse.
  - Unit tests (10 new tests in `holds::tests`): default/override reserve config & `would_exceed_reserve` saturation, `SnapRevoke` 32-byte wire encoding & `from_u8`, `ReserveExceeded` oldest-first stopping when under cap + `additional_held_blocks` + deferred non-durable blocks + no double-revoke, oldest-empty hold looping to newer hold (§6.3 step 4), `AllocatorPressure` under reserve cap (single-block, contiguous extent, empty older hold, non-durable deferred returning `satisfied = false`), `prepare_write` switching `ReserveExceeded -> AllocatorPressure`, `drop_all_with_revokes` oldest-to-newest `Restart` + monotonic IDs + `load_from_disk` recovery, pre-validation atomicity (both full rollback when `H_95` is invalid and untouched `H_95` when `H_90` alone suffices), same-TXG hold demotion continuing cleanly to revoke `H_95`, and demotion-aware pre-validation atomicity across both `ReserveExceeded` and `AllocatorPressure`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS22

- Branch: `gemini/FS22-checkpoint-step`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, adds only workspace-local `hv-abi = { path = "../hv-abi" }` so `Cargo.lock` diff is `+1` line with zero external crates):
  - `src/checkpoint.rs` (exported and re-exported from `src/lib.rs`):
    - **`FS21` <-> `hv-abi` `SnapRevoke` reconciliation:** compile-time checks verifying `SNAP_REVOKE_TAG`, `SNAP_REVOKE_LEN`, `BLKPTR_LEN == SNAP_BLKPTR_LEN`, `SNAP_CTRL_G2P_SLOT_SIZE == SNAP_ACK_LEN`, and `SNAP_CTRL_P2G_SLOT_SIZE == SNAP_RELEASE_LEN`, plus bidirectional `From` conversions between `holds::{SnapRevoke, SnapRevokeReason}` and `hv_abi::snap_ctrl::{SnapRevoke, SnapRevokeReason}`.
    - **`CheckpointStep` (intentionally non-`Clone`, immutable `holds()`/`tracker()` accessors only):**
      - Constructors: `new`, `for_pool` (10% default reserve + `boot_hold_id_seed(pool.committed_txg())`), `for_pool_with_nonce` (10% default reserve + `boot_hold_id_seed_with_nonce(boot_nonce)`), `with_hold_reserve`, and `with_hold_id_seed` (for explicit non-zero boot epoch / CSPRNG nonce). `boot_hold_id_seed(txg) = ((txg & 0xFFFF_FFFF) << 32) | 1` prevents stale pre-restart `SnapRelease` messages across TXGs; for same-TXG restarts after a clean-pool hold, callers MUST pass a boot nonce (`for_pool_with_nonce` / `with_hold_id_seed`), construct the step only after `rotate_log_key` commits a new TXG, or drain stale P2G entries before the first hold.
      - Pre-validated commit + hold ordering: checks `MAX_SEND_HOLDS`, clean-pool already-held double-doorbell skip, `can_create_hold`, and `Pool::commit_txg_for_checkpoint` (`validate_prior_freed` + `held_check` before Barrier #1). On `NoSpace`, loops revoking holds oldest-to-newest (`AllocatorPressure`, bounded by `MAX_SEND_HOLDS`), retrying until commit succeeds or all holds are exhausted, and returns accumulated `SnapRevoke` notices on `CheckpointAck::Committed` (or buffers them in `take_pending_revokes()` if commit still fails). After Barrier #2, creates the hold and encodes `SnapAck` first, then calls `route_commit` (routing `commit.freed` through `HoldHook`, draining durable unheld frees up to `committed_txg`, and calling `holds.enforce_hold_reserve(0, ...)` returning `ReserveExceeded` `SnapRevoke` notices).
      - `handle_doorbell`: drains `SNAP_CTRL_P2G_DATA` releases first (advancing past malformed slots), then checkpoints only when `checkpoint_tick == true`.
      - `apply_snap_release` / `apply_snap_release_bytes` / `cancel_hold`: validates wire `SnapRelease` via `hv-abi`; ignores valid unknown/stale/duplicate/revoked hold IDs idempotently (`SnapReleaseApplied::IgnoredUnknownHold`).
      - `drop_all_on_restart(&mut self, pool)` releases held blocks in-process with zero leak; `drop_all_before_pool_drop(&mut self)` is documented strictly for immediate `Pool` drop on true guest restart.
    - **Control-ring slot helpers (require a private copy of shared DMA bytes per §3.2):** `G2pRecord::{Ack, Revoke}`, `RingRead::{Record, CorruptSlot}`, `encode_g2p_{ack,revoke,}_slot`, `decode_g2p_slot`, `g2p_ring_is_full`, `p2g_ring_is_full`, `g2p_free_slots`, `write_g2p_slot`/`write_p2g_slot` (returning `(arena_dma_off: u32, next_head: u32)`, rejecting `used > SLOTS` with `RingCorrupt`), and `read_g2p_slot`/`read_p2g_slot` (rejecting `used > SLOTS` with `RingCorrupt` and advancing cursor on `RingRead::CorruptSlot`).
    - `CheckpointError` (`Txg`, `IntentLog`, `Hold`, `Release`, `Codec`, `BlkPtr`, `NoCommittedUberblock`, `StepNotAttached`, `StepAlreadyAttached`, `RingFull`, `RingEmpty`, `RingCorrupt`, `RingBufferTooSmall`; `is_io_error` covers `Txg`, `IntentLog`, `Release`, and `Hold` I/O errors).
  - `src/holds.rs`: added `SendHoldTable::seed_next_hold_id` and `can_create_hold`.
  - `src/txg.rs`: added `TxgError::is_no_space`, `pub(crate) fn commit_txg_for_checkpoint` (with `held_check` + `validate_prior_freed` before Barrier #1, skipping direct `DeferredFree` enqueue), and `pub(crate) fn with_allocator_mut` enforcing `ensure_clean()`.
  - `src/fs.rs`: added `attach_checkpoint_step`, `detach_checkpoint_step` (documented caution against stranding held blocks), `checkpoint_step`, `take_pending_revokes`, `checkpoint_for_send`, `checkpoint_for_send_with_step` (documented auto-drain caveat when unattached, `StepAlreadyAttached` when another step is attached), and `handle_snap_doorbell` (returning `StepNotAttached` when unattached) wrapping `IntentLogWriter::prepare_checkpoint` / `confirm_checkpoint` and clearing `pending_log_ops`/`log_covers_dirty`. Non-doorbell `SnapFs` commits (`fsync`, `sync`, and the `checkpoint_and_sync` preceding `rotate_log_key`; note `IntentLogWriter::rotate_and_commit_log_key` commits directly via `pool.commit_txg`) automatically route freed blocks through the attached `CheckpointStep` and buffer `SnapRevoke` notices. Mutating `FsOps` calls (`run_atomic`) reclaim holds oldest-to-newest on `NoSpace` via shared `CheckpointStep::reclaim_for_no_space`, buffering `AllocatorPressure` notices in `pending_revokes`, and retry in a bounded loop.
  - Notes for `FS34`, `CK05`, and `LX17`:
    - `FS34`: attach `CheckpointStep` on `SnapFs` and drive `checkpoint_for_send` / `handle_snap_doorbell` / `fsync` / `sync`, verifying `SnapAck::decode`, two-hold `Skipped`, reserve & `NoSpace` revocation (write and commit paths), crash-after-doorbell reopen, and stale-release rejection.
    - `CK05`: decode `G2pRecord` from a private copy of `SNAP_CTRL_G2P_DATA` via `read_g2p_slot` (handling `RingRead::CorruptSlot` and `RingCorrupt`), pass `ack.root_blkptr` to `BlkPtr::decode` and `snapfs_core::send`, and push `SnapRelease` via `write_p2g_slot`.
    - `LX17`: attach `CheckpointStep::with_hold_reserve` / `with_hold_id_seed` / `for_pool_with_nonce` on `SnapFs`, call `handle_snap_doorbell` on `EV_SNAP_DOORBELL` (passing a private copy of `SNAP_CTRL_P2G_DATA` and the real tick flag), publish emitted `SnapAck`/`SnapRevoke` (plus `take_pending_revokes()`) via `write_g2p_slot`, and pass the returned `u32` `arena_dma_off` to `HvCall::SnapCommitAck`.
  - Unit tests (14 tests in `checkpoint::tests`): `FS21` <-> `hv_abi` `SnapRevoke` wire parity, normal doorbells (2 holds + clean-pool double-doorbell skip + 3rd `Skipped` zero-I/O), `SnapRelease` drain + unblock, reserve overflow revoking oldest hold with `SnapRevoke(ReserveExceeded)`, duplicate/unknown/malformed `SnapRelease`, commit write + Barrier #1/#2 flush failures poisoning volume, in-process restart release + boot-seed stale-release rejection + `cancel_hold`, `SnapFs::checkpoint_for_send` crash-after-doorbell reopen with live intent log + non-doorbell `sync` routing, `NoSpace` commit reclaim emitting `SnapRevoke(AllocatorPressure)`, multi-hold `NoSpace` reclaim loop on non-doorbell `SnapFs::sync` (H1 insufficient, revokes H2 and commits), write-path `NoSpace` reclaim via `SnapFs::run_atomic` + `StepNotAttached`, same-TXG reboot with boot nonce rejecting stale clean-hold release, `handle_doorbell` draining P2G before tick + skipping corrupt slot, and `G2P`/`P2G` ring round-trip/over-occupancy/corrupt-slot cursor advance/bounds checks.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `git diff origin/main -- Cargo.lock` (`+ "hv-abi",` only)
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
  - `cargo test --locked -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS23

- Branch: `gemini/FS23-stream-format`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero `unsafe`):
  - `Cargo.toml`: added `ckpt-types = { path = "../ckpt-types" }` for `ManifestId`.
  - `src/stream.rs` (exported and re-exported from `src/lib.rs`):
    - `StreamHeader` (`STREAM_MAGIC = *b"SKYUST01"`, `STREAM_VERSION = 1`, `lineage_id`, `target_root_phys`, `target_root_logical`, `base: Option<StreamBase>` with `0u8` = full and `1u8` + 32-byte `ckpt_types::ManifestId` + 16-byte `root_logical` = incremental; `STREAM_FULL_HEADER_LEN = 61`, `STREAM_INC_HEADER_LEN = 109`).
    - `StreamRecord` exact little-endian codec matching `FS07` `Dnode` fields verbatim (`ObjectType` from `crate::uberblock`, `STREAM_MAX_NLEVELS = crate::dnode::MAX_NLEVELS`, omitting `generation`/`used_blocks` on wire per §6.3):
      - `1 = Object` (64 B): whitelists dataset object types (`MetaDnode | FileData | Directory | Symlink`; rejects `None`, `AllocTree`, `Deadlist`, `ObjSetRoot`), validates `1 <= nlevels <= STREAM_MAX_NLEVELS`, `replace` byte in `0..=1`.
      - `2 = FreeObjects` (17 B): validates `count >= 1` and `first.0.checked_add(count).is_some()`.
      - `3 = Write` (4113 B, `data: Box<[u8; BLOCK_SIZE]>`): rejects `block_idx >= max_blocks_for_nlevels(STREAM_MAX_NLEVELS)` (`16,777,216`) and all-zero payload via `crate::codec::is_all_zero_block` on both encode and decode (sparse holes must use `Free`).
      - `4 = Free` (25 B): validates `count >= 1` and `first_block.checked_add(count).is_some()`.
      - `5 = End` (9 B): explicit stream terminator carrying `record_count: u64`.
    - `StreamError` (`Copy`, `Display`, `core::error::Error`) and helpers: `encode_header`/`decode_header`, `encode_record`/`decode_record`, `decode_prefix` methods on `StreamHeader` and `StreamRecord`, `encode_stream` (rejects `End` in payload slice and appends `End`), and `decode_stream` (rejects missing `End`, mismatched `End.record_count`, truncated headers/records, and trailing bytes after `End`).
    - Documented scope boundary: stream ordering/dedup checks live in `FS24`/`FS26`, and integrity/authenticity rely on `recv`'s `logical_blake3` check + packfile AEAD sealing (§§6.3, 6.5, 7.1).
  - Unit tests cover hard-coded hex golden vectors (full & incremental headers and all 5 record types), `Dnode` field alignment, dataset object-type whitelist & non-dataset rejections, `Write.block_idx` bounds, full/empty/incremental streams, and every rejection case (`InvalidMagic`, `UnsupportedVersion`, `InvalidBaseTag`, `InvalidRecordTag`, `InvalidBool`, `UnknownObjectType`, `InvalidObjectType`, `InvalidNlevels`, `BlockIndexOutOfRange`, `ZeroCount`, `IntegerOverflow`, `AllZeroWrite`, `MissingEndRecord`, `UnexpectedEndRecord`, `RecordCountMismatch`, `TrailingBytes`, truncation at every byte boundary, and `Display` + `core::error::Error`).
- Verification commands:
  - `python3 scripts/check-unsafe.py`
  - `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`
  - `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings`
  - `CARGO_BUILD_JOBS=2 cargo test -p snapfs-core`
  - `CARGO_BUILD_JOBS=2 cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" CARGO_BUILD_JOBS=2 cargo doc -p snapfs-core --no-deps --locked`

## FS24

- Branch: `gemini/FS24-send-full`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/send.rs` (exported and re-exported from `src/lib.rs`):
    - `StreamSink` trait (`type Error`, `on_header`, `on_record`), `EncodedStreamSink<F>` (single reusable `RECORD_LEN_WRITE`-byte buffer forwarding canonical wire bytes to `F: FnMut(&[u8]) -> Result<(), E>` without buffering the entire stream in RAM), `EncodeSinkError<E>`, `SendSummary { header, sender_txg, root_dir_id, record_count, object_count, write_count }`, and `SendError<E>` (`Display` + `core::error::Error`, `From` conversions for `BlkPtrError`, `DnodeError`, `ObjSetError`, `TreeError`, `StreamError`).
    - `send_full(io, cache, layout, root_bp, lineage_id, sink)` starting strictly from an `ObjSetRoot` `BlkPtr`:
      - Note on `FS23` header fields: `StreamHeader` carries `(lineage_id, target_root_phys, target_root_logical, base)` without `sender_txg`; `send_full` takes `lineage_id: [u8; 16]`, emits `base: None`, and returns `sender_txg: root_bp.birth_txg` in `SendSummary` for `CheckpointManifest::sender_txg` (§6.5).
      - Rejects non-canonical hole `root_bp`, out-of-data-region pointers (`layout.is_data_block` checked before any cache lookup or I/O so primary/mirror uberblock rings and intent log are never read), `level != 0`, `obj_type != ObjSetRoot`, `phys_blake3` mismatches via `read_verified_block`, `ObjSetRoot::decode` checksum/layout failures, and `ObjSetRoot::logical_blake3` mismatches.
      - Emits `StreamHeader` (`base: None`), meta-dnode `OBJECT` (`ObjectId::META_DNODE`, `replace: false`), every live user object (`FileData | Directory | Symlink`) in strictly ascending `ObjectId` order (`replace: true`), each object's non-hole `WRITE` blocks in strictly ascending `block_idx` order (skipping sparse holes), and `StreamRecord::End { record_count }`.
      - Iterative fan-out-64 `TreeWalker` keeps per-level indirect buffers on the heap (`<= MAX_NLEVELS - 1 = 4` per active tree) and reuses a single `Box<[u8; BLOCK_SIZE]>` payload buffer via `core::mem::swap` for zero per-block heap allocations and `< 1 KiB` stack usage.
      - Enforces `phys_blake3`, `BlkPtr` encoding/data-region/`level`/`obj_type`, `child.birth_txg <= parent.birth_txg` (including `meta_dnode.root_bp <= root_bp.birth_txg` and `user.root_bp <= meta_leaf.birth_txg`), canonical holes, non-all-hole indirects, canonical root height (`nlevels >= 2` must have a non-hole slot in `1..64`), non-zero leaves, `block_idx < ceil(dnode.size / BLOCK_SIZE)`, canonical free slot `0` in `meta_dnode` block `0`, and user object-type whitelist.
  - Unit tests (6 tests in `send::tests`): empty objset full send (hole root and flushed on-disk root), multi-object full send (directory with verified LZ4 compression, 3-level sparse file with holes, 3-level 70-block mixed LZ4/incompressible file, symlink, empty file, and freed slot excluded) round-tripped through `EncodedStreamSink` + `decode_stream`, placement/TXG/compression/generation independence (byte-identical records + `End` + `logical_blake3`), single-bit corruption detection (`ObjSetRoot`, meta-dnode indirect, meta-dnode leaf, user indirect, user leaf, plus recomputed-`phys_blake3` checksum mismatch and `LogicalDigestMismatch`), `RingGuardIo` asserting zero reads to primary/mirror uberblock rings or intent log (both valid send and pre-I/O rejection of ring/log/OOB `root_bp`), and invalid pointer / non-canonical tree / sink error propagation / `Display` checks.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS25

- Branch: `gemini/FS25-send-incremental`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc;`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/send.rs`: minimal changes adding `SendError::BirthTxgRegression { earlier, later }` (with `Display`) and marking `IndirectCursor`, `TreeWalker`, `validate_child_bp`, `decode_slot`, `is_user_object_type`, `dnode_to_object_record`, and `alloc_block_box` `pub(crate)` for reuse without duplication.
  - `src/send_inc.rs` (exported and re-exported from `src/lib.rs` as `send_incremental`):
    - `send_incremental(io, cache, layout, base_root_bp, base_manifest_id, base_txg, target_root_bp, lineage_id, sink) -> Result<SendSummary, SendError<S::Error>>`.
    - Validates `base_root_bp` and `target_root_bp` (`data_region`, `level == 0`, `obj_type == ObjSetRoot`, canonical hole) and TXG monotonicity (`base_root_bp.birth_txg <= base_txg <= target_root_bp.birth_txg`, rejecting regressions with `BirthTxgRegression`) **before** any cache lookup or I/O; never reads either uberblock ring or the intent log; verifies `phys_blake3` on every block read via `read_verified_block` (reusing `base_root` when `target_root_bp == base_root_bp`).
    - Emits `FS23` `StreamHeader` with `base: Some(StreamBase { manifest_id: base_manifest_id, root_logical: base_logical })`, always emits the meta-dnode `OBJECT` record (`ObjectId::META_DNODE`, `replace: false`) so `recv` (`FS26`) updates `meta_dnode` height/size and drops objects beyond the new `nlevels` span, and terminates with `StreamRecord::End { record_count }`.
    - **Birth-TXG pruning:** skips every non-hole subtree (meta-dnode or user-object indirect block or leaf) whose `bp.birth_txg <= base_txg` with zero reads of either tree (checking holes *before* `birth_txg` so punched `BlkPtr::hole()` pointers with `birth_txg == 0` are never pruned).
    - **Replace-by-generation:** uses monotonic `dnode.generation` (not `base_txg`, safe for large TXGs) and `obj_type`: live-in-base / free-in-target slots emit coalesced ascending `FREEOBJECTS` (including hole meta-dnode blocks/subtrees, clamping away `ObjectId::META_DNODE = 0`); free-in-base / live-in-target or changed `(generation, obj_type)` emit `OBJECT { replace: true }` + all target non-hole `WRITE` blocks via `send::TreeWalker` without reading the replaced base object.
    - **In-place incremental diff & height alignment:** skips unchanged siblings in rewritten meta-dnode leaf blocks; aligns base and target trees across arbitrary height growth or collapse (`BaseNode::{None, Subtree, Indirect}` with slot-`0` spine descent) using pooled heap buffers (`<= 2 * (MAX_NLEVELS - 1)` per active tree) and a single `DiffEvent` closure; emits `WRITE` for modified/new non-hole leaves, coalesced `FREE` (even across indirect boundaries and for hole indirect subtrees) for holes introduced in rewritten pointer blocks, and `FREE { id, first_block: 0, count: 1 }` when a dnode's root pointer becomes a hole.
  - Unit tests (8 tests in `send_inc::tests`): identical base & target (hole->hole and populated root->same root with 1 root read and 0 data reads), single-block overwrite in a 70-block `nlevels = 3` file + unchanged sibling pruning (verified 0 reads on all 69 untouched leaves and sibling), replace-by-generation + new object (`replace: true`, 0 reads of old object), `FREEOBJECTS` coalescing (single, contiguous range, full meta-dnode collapse skipping `ObjectId(0)`, and intermediate meta-dnode block hole `16..32`), `FREE` for rewritten pointer holes / root pointer hole collapse / §6.3 height-collapse counterexample (0 reads of unchanged leaf `0`) / height growth with unchanged and punched leaf `0`, `FREE` coalescing across indirect boundary + whole hole subtree (`63..192`), and large `sender_txg` (`10_000_000`) + `BirthTxgRegression` + ring/log/OOB rejection with 0 I/O + corrupt target leaf and base root `DigestMismatch`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p snapfs-core --no-deps --locked`

## FS26

- Branch: `gemini/FS26-recv`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched; plus `crates/snapfs-sim/tests/recv_crash.rs`):
  - `src/recv.rs` (exported and re-exported from `src/lib.rs`):
    - Public API for `FS27`: `recv_bytes`, `recv_bytes_with_tracker`, `recv_stream`, `recv_stream_with_tracker`, `RecvOptions` (`full`, `incremental`, `current_base`, `root_dir_id`, `try_lz4`, `timestamp_ns`), `RecvSummary` (`local_commit_txg` — always the receiver's local TXG, never `sender_txg`; `root_logical_blake3`, `root_dir_id`, counts, `commit: TxgCommitResult`, `enqueued_frees`), and `RecvError` (`is_io_error`, `Display`, `core::error::Error`, `From`).
    - Header & base checks before mutating pool state (and before decoding the payload body in `recv_bytes`): incremental streams require both `opts.current_base == Some(base.manifest_id)` (`BaseManifestMismatch`) and `pool.objset().root().logical_blake3() == base.root_logical` (`BaseDigestMismatch`). Full streams use full-replace semantics (freeing existing user objects and clearing meta-dnode attrs inside the same atomic TXG). Rejects `DirtyPool` and `VolumeState::Failed`.
    - Applies `OBJECT`, `FREEOBJECTS`, `WRITE`, and `FREE` records through the normal CoW write path in **one single local TXG** (batching up to 64 consecutive `WRITE`s per object via `write_object_blocks`):
      - `OBJECT` with `replace = true` frees any existing object in that slot first, then creates the new object with a fresh monotonic generation.
      - `OBJECT` with `replace = false` frees every block past `ceil(size / 4096)` via `truncate_object` **and** every block at or beyond `64^(nlevels - 1)` via `punch_hole` (closing the §6.3 height-collapse counterexample even when `size` is unchanged), then updates metadata attrs while preserving local generation.
      - `OBJECT` for `ObjectId::META_DNODE` frees every object at or beyond `min(64^(nlevels - 1), ceil(size / 4096)) * DNODES_PER_BLOCK` (or all user objects when `replace = true`) and updates meta-dnode attrs.
      - `FREEOBJECTS` skips reserved `META_DNODE` and walks only live on-disk/staged IDs in range so huge counts finish immediately; `FREE` on `META_DNODE` frees live user objects in `[first_block * 16, (first_block + count) * 16)`.
    - Note for `FS27`: `FS23` `StreamHeader` omits `root_dir_id` while `ObjSetRoot::logical_blake3` hashes it; pass `Some(send_summary.root_dir_id)` in `RecvOptions::root_dir_id` when receiving a dataset with a nonzero `root_dir_id`.
  - Minimal `pub(crate)` hooks:
    - `src/objset.rs`: `DnodeAttrs`, `pending_meta_attrs` (tracked in `has_dirty`/`discard_dirty`/`flush`), `set_meta_dnode_attrs`, `set_root_dir_id_checked`, `create_object_at`, and iterative range-pruned `live_object_ids_in_range`.
    - `src/txg.rs`: `CommitCheckOutcome`, `PoolTxSnapshot`, `has_uncommitted_dataset_changes`, `objset_mut`, `objset_and_cache_mut`, `check_txg_ready`, `snapshot_tx`/`restore_tx` (with cache invalidation of rolled-back allocations), `update_dnode_checked`, and `commit_txg_checked` verifying `objset_commit.root.logical_blake3()` against `header.target_root_logical` and pre-validating `ReleaseTracker::validate_prior_freed` **before** persisting `alloc_tree`, issuing Barrier #1 `FLUSH`, or writing any uberblock (then calling `enqueue_validated_freed` infallibly after Barrier #2).
    - `src/release.rs`: factored `enqueue_commit_result` into `pub(crate)` `validate_prior_freed` + infallible `enqueue_validated_freed`.
  - Tests: 10 unit tests in `recv::tests` (full `send_full -> recv` round-trip with local TXG != `sender_txg` + full-replace empty stream, incremental base `ManifestId` & digest mismatch rejection, §6.3 height-collapse counterexample freeing indirect + block 10 via `ReleaseTracker`, in-place `size` shrink + partial-tail zeroing, meta-dnode truncation + `FREEOBJECTS` incl. slot 0 & huge count, replace-then-digest-mismatch rollback leaving old root/allocator/tracker intact with zero flushes, crash/I/O fault at every write & flush boundary poisoning volume and recovering old root, validation errors + `Display`, `FREE` on `META_DNODE`/hole-root + mid-stream rollback, and conflicting/stale `ReleaseTracker` rejecting before uberblock publish with zero flushes) plus `crates/snapfs-sim/tests/recv_crash.rs` (`SimBlockDev` `DropAll`/`KeepAll` boundary enumeration, flush failures before Barrier #2, and replace-then-digest-mismatch rollback).
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo test -p snapfs-sim`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS27

- Branch: `gemini/FS27-base-record`
- Scope (`crates/snapfs-core`, `#![no_std]` + `extern crate alloc`, `#![forbid(unsafe_code)]`, zero `unsafe`, `Cargo.toml`/`Cargo.lock` untouched):
  - `src/base_record.rs` (exported and re-exported from `src/lib.rs`):
    - `LineageId` (`[u8; LINEAGE_ID_LEN]`, 16 bytes — matches `ckpt_types::LINEAGE_ID_LEN` and `partition0_io::LineageId`).
    - `BaseRecord { manifest_id: ManifestId, base_logical_digest: [u8; DIGEST_128_LEN], local_txg: Txg, lineage_id: LineageId }` (`base_logical_digest` is 16 bytes matching `ObjSetRoot::logical_blake3`, `BlkPtr::logical_blake3`, `StreamBase::root_logical`, `StreamHeader::target_root_logical`, `RecvSummary::root_logical_blake3`, and `CheckpointManifest::root_logical_blake3`).
    - Strict separation from `sender_txg`: `BaseRecord::from_recv` / `AgentBaseState::set_from_recv` take `&RecvSummary` (whose only TXG is `local_commit_txg`; `SendSummary::sender_txg` is never accepted or stored), and `BaseRecord::from_pin` / `AgentBaseState::set_from_pin` take an explicit pool-local `local_txg: Txg`.
    - `AgentBaseState` (`new`, `with_lineage`, `current`, `active_lineage`, `manifest_id`, `set_from_pin`, `set_from_recv`, `clear_on_rollback`, `clear_on_branch_switch`, `check_for_incremental`, `check_recv_header`) and `BaseRecordTable` (multi-agent `BTreeMap<u64, AgentBaseState>`).
    - `set_from_pin` rejects cross-lineage updates without `clear_on_branch_switch` (`LineageMismatch`) and local TXG regressions on the same lineage without `clear_on_rollback` (`LocalTxgRegression`). `clear_on_rollback` clears `base` while keeping `active_lineage`; `clear_on_branch_switch(new_lineage)` clears `base` (even if `new_lineage` equals the old lineage) and updates `active_lineage`.
    - Send/recv helpers for `FS33`, `FS43`, and `CK05`:
      - `send_incremental_with_base` validates `NoBase`, `LineageMismatch`, canonical hole, `BaseDigestMismatch`, `BaseTxgRegression`, and `TargetTxgRegression` with zero I/O before calling `send_incremental` with `record.manifest_id` and `record.local_txg`; errors expose `should_fallback_to_full()`.
      - `recv_stream_with_base`, `recv_stream_with_base_and_tracker`, `recv_bytes_with_base`, and `recv_bytes_with_base_and_tracker` validate incremental header `lineage_id`, `manifest_id`, `root_logical`, and `pool.committed_txg() >= existing.local_txg` (`LocalTxgRegression`) against `base_state` before mutating pool state or doing I/O (at header prefix before body decode in `recv_bytes_*`), derive `RecvOptions::current_base` from `base_state.manifest_id()`, and update `base_state` from `RecvSummary::local_commit_txg` **only** after `recv` succeeds.
      - Reminder from `FS26`: pass `Some(send_summary.root_dir_id)` as `root_dir_id` when receiving a dataset with a nonzero `root_dir_id`.
    - Error types (`Display`, `core::error::Error`, `From`): `BaseRecordError`, `BaseSendError<E>`, `BaseRecvError` (`is_io_error()`).
  - Unit tests (8 tests in `base_record::tests`): pin-to-incremental fast path, large `sender_txg = 500` restored at `local_commit_txg = 1` (proving `local_txg == 1`, TXG-2 local write is NOT pruned, and passing `sender_txg = 500` to `send_incremental` triggers `BirthTxgRegression`), rollback and branch-switch clearing (zero I/O fallback + cross-lineage pin rejection + same-lineage switch clear), failed/rolled-back `recv` leaving `BaseRecord` and pool untouched (incremental digest mismatch, full cross-lineage digest mismatch, and prefix manifest mismatch before body decode), sibling/cross-lineage rejection & TXG/digest/hole regression guards, end-to-end `send_incremental_with_base -> recv_*_with_base_and_tracker` from empty hole base through overwrite, `BaseRecordTable` isolation + `Display`/`Error` coverage, and stale `base_state.local_txg > pool.committed_txg()` rejecting incremental `recv_{stream,bytes}_with_base` before any pool or I/O mutation.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`

## FS28

- Branch: `gemini/FS28-snapfs-tools`
- Scope (`crates/snapfs-tools`, `#![forbid(unsafe_code)]` in both `src/lib.rs` and `src/main.rs`, depends **only** on `snapfs-core = { path = "../snapfs-core" }` — zero external crates, `Cargo.lock` adds only the workspace-local `snapfs-core` edge under `snapfs-tools`):
  - `src/error.rs`: `ToolsError` (`Display` + `std::error::Error`) wrapping `snapfs-core` and `std::io::Error` plus domain errors (`ImageAlreadyExists`, `NotARegularFile`, `MisalignedImageSize`, `ImageTooSmall`, `ShortIo`, `ReadOnly`, `NotADirectory`, `SpecialFile`, `InvalidEntryName`, `FileTooLarge`, `InvalidSizeSpec`, `Cli`, `NoValidUberblock`, `UberblockLayoutMismatch`, `InvalidObject`, `DoubleAllocatedBlock`, `BlockOverlapWithFree`, `BlockConservationMismatch`, `NonCanonicalHeight`, `UsedBlocksMismatch`, `AllHoleIndirect`, `NonZeroTailPadding`, `LinkCountMismatch`, `ObjectCountMismatch`, `UnreachableObjects`, `CompareMismatch`).
  - `src/file_dev.rs`: `FileBlockDev` implementing `snapfs_core::BlockIo` in read-write and strictly read-only modes (never modifies read-only images, `flush()` calls `File::sync_all()` on writable devices and is a no-op read-only, uses safe `FileExt::{read_at,write_at}` on Unix with `Seek` fallback, rejects non-regular files / empty / non-4 KiB-aligned sizes / short I/O / out-of-range blocks); `parse_size_bytes` (`B`, `K`/`KiB`, `M`/`MiB`, `G`/`GiB`, `T`/`TiB`, `KB`/`MB`/`GB`/`TB`, non-zero 4 KiB-aligned); `OutputImageGuard` (`create_new(true)` when `!force`, sibling temp file + atomic `rename` when `force`, cleanup on drop/error).
  - `src/digest.rs`: streaming `ContentDigest`, `digest_bytes`, `TreeDigest`, and `format_digest_hex` using `snapfs_core::logical_blake3_with_domain` (zero external deps, O(1) memory per file regardless of size).
  - `src/mkfs.rs`: `mkfs_image` + `MkfsOptions` / `MkfsSummary` formatting via `SnapFs::format` with deterministic non-zero `DEFAULT_LOG_KEY` (guests rotate to a CSPRNG key on mount), refusing overwrite without `--force`, and preserving any pre-existing image on error.
  - `src/build_image.rs`: `build_image_from_dir` + `BuildImageOptions` / `BuildImageSummary` building directly over `ObjSet` + `PoolAllocator` + `BlockCache` + `CowCtx` + `dir::encode_dir_entries` + `write_uberblock_slot` (zero changes to `snapfs-core`) in deterministic raw-byte lexicographical DFS order using `symlink_metadata` (never following symlinks). Supports regular files (chunked 256 KiB streaming CoW, same-TXG indirect reclamation, mode preservation, sparse all-zero hole collapse), subdirectories (exact `nlink = 2 + child_dir_count`), and symbolic links (`ObjectType::Symlink` with verbatim raw target bytes). Rejects special files (FIFOs, sockets, devices), invalid entry names, and `ENOSPC` cleanly with no partial image left behind. Defaults to `timestamp_ns = 0` and `uid = gid = 0` (`preserve_owner: false`) for byte-for-byte reproducible images.
  - `src/verify.rs`: strictly read-only `verify_image` and `compare_image_to_dir` (`VerifyOptions` / `VerifyReport`). Scans both primary and mirror uberblock rings (auto-discovering `log_blocks` or enforcing `--log-blocks`), cross-checks `open_newest_uberblock`, reports `primary_ub_valid`/`mirror_ub_valid`, walks `ObjSetRoot`, `meta_dnode`, every reachable directory/file/symlink (exercising `read_verified_block` `BLAKE3` checksums, canonical tree heights via `canonical_nlevels`, `dnode.used_blocks`, absence of all-hole indirects, zero tail padding, `SKYUDR01` sorted dir encoding, `nlink` consistency, zero duplicate references, `ObjectId(0)` free, zero unreachable orphans, exact `object_count`), walks active snapshots & deadlists (allowing CoW sharing), walks `alloc_tree`, checks strict block conservation (`live + on_disk_free == data_blocks` with zero overlap/leaks/double-allocations), and computes deterministic `logical_digest` + `objset_logical_digest`. `compare_image_to_dir` verifies exact path set, type, POSIX mode bits, byte-for-byte file content, and raw symlink targets without following host symlinks.
  - `src/main.rs`: zero-dependency CLI using `std::env::args_os` supporting `mkfs`, `build-image`, `verify [--compare <dir>] [--log-blocks <N>]`, `--`, and `--help` (exit `0` ok, `1` runtime/verification/stdout-write failure, `2` usage/duplicate-flag error).
  - `tests/tools_integration.rs` + `tests/verify_hardening.rs` (using `std::env::temp_dir` + RAII cleanup guard): size parsing, `FileBlockDev` rw/read-only/bounds/alignment, `mkfs` + reopen/mutate/verify + overwrite refusal + failed `--force` preservation + dangling symlink refusal, `build-image` + `verify` + `--compare` (nested/empty dirs, 2,050-level deep tree, empty/compressible/70-block height-2/sparse-zero files, custom modes `0o750`/`0o600`/`0o444`/`0o755`, relative/dangling/absolute/dir symlinks, byte-for-byte determinism across reversed creation order, read-only non-mutation, `SnapFs::open` mount & parity check, compare mismatch cases incl. same-size content & dir mode), corruption detection (data block, `alloc_tree` block, single primary UB fallback to mirror, both UB rings corrupt, misplaced higher-`txg` UB slot, same-`txg` split-brain UB, misaligned/aligned truncation, extended misaligned file), crafted-image mutant kills (`NonCanonicalHeight`, `UsedBlocksMismatch`, `AllHoleIndirect`, `NonZeroTailPadding`, `LinkCountMismatch`, `ObjectCountMismatch`, `UnreachableObjects`, `BlockConservationMismatch`, `BlockOverlapWithFree`, `DoubleAllocatedBlock`, leaf past EOF, `size = 1 << 60` hole root, sparse 64 GiB dir/symlink, mode mismatch, empty symlink target, deadlist duplicate/aliasing/free-entry), `ENOSPC` + non-dir + Unix FIFO + self-ingestion rejection with partial-file cleanup, snapshot + deadlist + diamond-shared CoW memoization verification, `pending_log_records` reporting on `fsync`-only images, and CLI subcommands/duplicate-flags/`--`/broken-stdout exit codes.
- Design & scope notes:
  - `build-image` drives `ObjSet` + `PoolAllocator` + `BlockCache` + `CowCtx` + `dir::encode_dir_entries` + `write_uberblock_slot` directly (rather than `FsOps`) so it can create `ObjectType::Symlink` objects, set exact directory `nlink` counts, and keep zero changes in `snapfs-core`.
  - `DEFAULT_LOG_KEY` is public and deterministic for reproducible offline images; guests **must** rotate to a fresh CSPRNG session key (`SnapFs::open_with_session_key` / `rotate_log_key`) before appending intent-log records on a writable mount.
  - `verify` inspects the **committed uberblock snapshot** and reports un-synced intent-log records via `pending_log_records` / `intent_log_clean` without replaying them. Active snapshots are block/checksum/deadlist-verified (memoized against DAG blow-up) rather than full-namespace walked.
  - Host-side `build-image` and `compare` use `std::fs::symlink_metadata` strictly (zero external crates / no `libc::O_NOFOLLOW`), so standard POSIX TOCTOU races apply if an untrusted process mutates `<src-dir>` concurrently.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `git diff origin/main -- Cargo.lock` (only `snapfs-core` edge under `snapfs-tools`)
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
  - `cargo test --locked -p snapfs-tools`

## FS30

- Branch: `gemini/FS30-posix-oracle-fuzz`
- Scope: integration test suite ([`crates/snapfs-sim/tests/posix_oracle_fuzz.rs`](../crates/snapfs-sim/tests/posix_oracle_fuzz.rs), `#![forbid(unsafe_code)]`, using existing `snapfs_sim::SeededRng`) plus the targeted `snapfs-core` intent-log `Create` replay fix uncovered during `FS30` review (`objset.rs`, `txg.rs`, `fs.rs`). **Zero `Cargo.toml`/`Cargo.lock` changes**.
- **`snapfs-core` bug found & fixed (Fable review `7930852809`):**
  - Previously, `SnapFs::apply_replayed_op` replayed `IntentOp::Create` via `alloc_object()`, which pops the lowest in-memory `free_ids` slot and only lazy-scans disk when `free_ids` is empty. After `create a,b,c -> unlink a -> sync -> unlink c -> create d -> fsync(d) -> crash`, live allocation reused slot `2` while post-crash replay allocated slot `4`, tripping `created != expected_handle` and leaving the volume unmountable (`Err(FsError::InvalidArgument)`).
  - Fix: added `ObjSet::alloc_object_at` (`crates/snapfs-core/src/objset.rs`) and `Pool::alloc_object_at` (`crates/snapfs-core/src/txg.rs`) validating `!is_meta_dnode()`, `< MAX_OBJECT_COUNT`, user `obj_type`, exact `pending_next_generation`, `<= pending_next_object_id`, and unoccupied target slot (removing `expected.id` from `free_ids`), and passed `expected_handle: Option<ObjHandle>` into `SnapFs::create_entry_inner` (`None` on live creates, `Some(expected_handle)` on replay). Added unit tests `objset::tests::alloc_object_at_validates_and_reuses_exact_slot` and `fs::tests::fs30_intent_log_create_replay_honors_expected_handle`.
- Tests (8 integration tests covering 40 fixed configurations: `16` soak + `10` crash-fuzz + `8` tiny-pool `NoSpace` + `2` wrap + `1` snapshot create/delete + `1` 7-op replay + `1` rename-precedence + `1` fixed §9):
  1. `differential_fuzz_multi_seed_soak_16_seeds`: 16 deterministic seeds (`450–600` ops each; overridable via `SNAPFS_FUZZ_SEEDS` / `SNAPFS_FUZZ_OPS`, rejecting `0`) spanning `384–640`-data-block pools, small/tiny intent-log rings (`6–16` blocks forcing wrap-around & `LogRingFull`/`BypassRequired` checkpoints), and `try_lz4 = true/false`. Models live vs durable state plus frozen immutable snapshots (`PosixOracle` / `CanonicalTree`), fuzzes `create`, `mkdir`, `write` (aligned, unaligned partial-page, multi-block, sparse append, all-zero hole-collapse overwrite, zero-length no-op), `truncate` (up/down/zero), `setattr`, `unlink`, `rmdir`, `rename` (same-dir, cross-dir, self no-op, overwrite file/empty dir, descendant cycle with `EINVAL` preceding replace-type checks), `read`, `getattr`, paginated `readdir`, stale handles after `unlink`/`rmdir`/replace, invalid names (`""`, `.`, `..`, `a/b`), `NameTooLong`, `MAX_FILE_SIZE` bounds, `fsync`, `sync`, `create_snapshot`, and `delete_snapshot` (oldest, middle, newest). Deep-verifies full live tree and surviving snapshots after **every barrier** (plus every 30 steps and final reopen), verifies reopened `logical_blake3`, and checks post-cleanup block conservation (explicitly asserting the `FS19` delta before reopen and exact empty-pool match after reopen).
  2. `differential_fuzz_crash_at_every_boundary`: 10 randomized seeds × `150` ops (including Fable's `0x9003` 6-block-log LZ4 seed) running `SimBlockDev` with recording enabled, cutting contiguous `BarrierSpan`s at every `fsync`, `sync`, `create_snapshot`, and **in-stream** `delete_snapshot` (with `is_txg_commit` derived from `res.wrote_uberblock` and exact `pre_snapshots`/`post_snapshots` sets), replaying **every write and flush boundary** via `verify_crash_spans` (`DropAll`, `KeepAll`, `RandomSubset` probing every write for spans `<= 64` ops, snapshot-set durability, allocator conservation checks, and sampled post-recovery mutate-and-reopen probes), and asserting minimum per-op-kind `OpCoverage` counts (including `rmdirs`, `create_snaps`, `delete_snaps`, `fsyncs`, `syncs`, `renames`).
  3. `differential_fuzz_tiny_pool_nospace_rollback_8_seeds`: 8 seeds on tiny `64/72/80`-data-block pools (`log_blocks = 8`, `try_lz4 = false`) triggering real `FsError::NoSpace` during file/dir/write/truncate/unlink/fsync/sync operations, verifying `VolumeState::Clean`, exact atomic rollback against the oracle, and durable recovery on power-loss reopen.
  4. `crash_at_every_write_and_flush_boundary_intent_log_wrap_and_ops`: 2 seeds on a tiny 8-block intent-log ring recording every single write and flush across multi-op `fsync` groups, overwrites, truncate, cross-dir rename, unlink, ring-wrap checkpoints, and final `sync` (`is_txg_commit` from `res.wrote_uberblock`). Replays and reopens at **every write index and every flush index** (`DropAll`, `KeepAll`, `RandomSubset`) with snapshot-set checks, allocator conservation checks, and sampled mutate-and-reopen probes.
  5. `crash_at_every_write_and_flush_boundary_snapshot_create_and_delete`: records and crashes at **every single write and flush boundary** (`DropAll`, `KeepAll`, `RandomSubset`) across **snapshot creation (`s1`, `s2`, `s3`)**, intervening overwrites/truncates, and deletion of **oldest**, **middle**, and **newest** snapshots, verifying clean mount, intact live tree, snapshot-set durability (`pre_snapshots`/`post_snapshots`), allocator conservation, mutate-and-reopen probes, and verbatim deep readback of every surviving snapshot.
  6. `fixed_seq_7op_intent_log_create_replay`: directed regression for the 7-op `create a,b,c -> unlink a -> sync -> unlink c -> create d -> fsync(d) -> crash -> open` repro checking contents of `b`/`d`, allocator consistency, and a post-recovery `create`/`write`/`sync`/`reopen`.
  7. `rename_cycle_precedence_and_error_bounds`: directed regression verifying `rename(/a -> /a/b/c)` returns `InvalidArgument` before `NotDirectory`/`DirectoryNotEmpty` (matching Linux and `snapfs-core::dir::rename`), invalid names & `NameTooLong`, `MAX_FILE_SIZE` write/truncate bounds, and stale handles after `unlink` and after slot reuse (`StaleHandle`).
  8. `fixed_seq_deferred_reuse_and_flush_ordering_faults`: fixed §9 regressions verifying deferred reuse (injecting faults at every single write and flush of the overwrite TXG following a durable post-snapshot root) and `SnapFs::fsync` flush ordering (injecting a flush fault after intent-log write, confirming `EIO` + `VolumeState::Failed`, and recovering prior acknowledged `fsync` state on reopen).
- Tracked deviations & notes for `LX30`, `FS19`, `FS31`, and `FS34`:
  - **Moved inode `ctime` (`LX30` follow-up):** Unlike Linux, `snapfs-core::fs::SnapFs::rename_inner` leaves the moved inode's `ctime_ns` unchanged and updates only `src_dir`/`dst_dir`. `PosixOracle::rename` documents and matches this current behavior pending `LX30`.
  - **`rotate_and_commit_log_key` accounting (`FS19` follow-up):** `IntentLogWriter::rotate_and_commit_log_key` commits a forced TXG without draining the caller's old `alloc_tree` block (`res.freed`, 1 block), leaving in-memory `allocatable_blocks == on_disk_free_blocks - 1` whenever `rotate_log_key` or `open_with_session_key` ran in that session until reopen. `run_differential_fuzz_seed` asserts this exact 1-block delta **before** reopen and `allocatable_blocks == on_disk_free_blocks` **after** reopen rather than masking it (`on_disk_free_blocks` matches the empty pool baseline with zero leaks across all 16 seeds).
  - `SnapFs::fsync` can trigger an internal TXG commit (`wrote_uberblock == true`) on `BypassRequired` or `LogRingFull`; callers tracking `last_synced_logical`, `is_txg_commit`, or snapshot TXGs should inspect `res.wrote_uberblock`.
  - Reuse `PosixOracle` / `CanonicalTree` / `verify_crash_spans` / `delete_snapshot_and_reopen` patterns when building `FS31` (forged/gapped log replay crash suite) and `FS34` (checkpoint pause + 32-slot ring wrap acceptance tests).
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
  - `cargo check --locked -p snapfs-core --target x86_64-unknown-none`
  - `cargo test --locked -p snapfs-core`
  - `cargo test --locked -p snapfs-sim`

## FS31

- Branch: `gemini/FS31-crash-sequences`
- Scope: integration test suite only ([`crates/snapfs-sim/tests/crash_sequences.rs`](../crates/snapfs-sim/tests/crash_sequences.rs), `#![forbid(unsafe_code)]`). **Zero production code edits in `crates/snapfs-core`**, **zero `Cargo.toml`/`Cargo.lock` changes**.
- **Simulation bounds:** `SimBlockDev` records one crash point per `write_blocks` / `flush` call (multi-block writes are atomic at the recorded boundary; no torn-sector write crash images are emitted — torn-block tests use hand-edited raw images). `verify_barrier_spans` tests `DropAll`, `KeepAll`, and one seeded `RandomSubset` per index; the 2-write wrapping group in `seq1_partial_checkpoint_wrap_without_zeroing_and_uberblock_ring_wrap` exhaustively covers all 4 subsets and both orderings via deterministic seeds.
- **Tests (11 deterministic integration tests covering `docs/skyuos-design.md` §§6.4 & 9 fixed crash sequences using `snapfs-sim`'s `SimBlockDev`, `FaultPlan`, `FaultTarget`, `OpKind`, `SubsetPolicy`, and `SeededRng`):**
  1. `seq1_tiny_ring_min_size_multi_wrap_and_epoch_boundaries`: formats `SnapFs` with the smallest valid ring (`MIN_LOG_BLOCKS = 4`, verifying `MIN_LOG_BLOCKS - 1` is rejected), drives oracle-tracked `mkdir`/`create`/`write`/`truncate`/`setattr`/`rename`/`unlink` with explicit `assert!(!res.wrote_uberblock)` confirming `Truncate`, `SetAttr`, `Rename`, and `Unlink` all log into the intent log (plus pre-wrap `Create`, exact wrap slot `head == 0`, `LogRingFull` forced TXG commit, and session `log_key` epoch rollover); crashes and reopens at every recorded write and flush boundary verifying exact oracle tree equality (including `ObjHandle` id + generation), strict block conservation (`used + on_disk_free == data_blocks`, `allocatable == on_disk_free` on reopen), and post-recovery write+`fsync`+`sync` health (allowing the tracked `FS19` `rotate_and_commit_log_key` 1-block pre-reopen delta noted in `## FS30`).
  2. `seq1_partial_checkpoint_wrap_without_zeroing_and_uberblock_ring_wrap`: exercises ring-slot wrap across `slot 3 -> 0` on `MIN_LOG_BLOCKS = 4` without `zero_free_ring` (leaving stale pre-wrap `seq=1` in slot `1`), crashing at tail write, head write, and covering flush across all 4 subsets and both orderings, confirming replay recovers only `[2, 3, 4]` and halts before stale `seq=1` with `SeqGap`; also wraps the 32-slot uberblock ring (`> 32` TXGs) across an epoch rotation, fills all 4 slots to verify `RingExhausted`, and checks exact block conservation on reopen.
  3. `seq1_crash_after_ring_full_ub_commit_before_zero_free_ring`: crashes at every boundary across a `LogRingFull` forced checkpoint + `zero_free_ring` sequence, including immediately after the new uberblock's barrier #2 flush before `zero_free_ring` zeroes old records; asserts zero stale pre-wrap replay (`SeqGap` at slot `0` with `0` stale records applied), exact tree equality, and post-recovery write+`fsync`+`sync` health.
  4. `seq1_create_after_free_in_intent_log_preserves_handles_across_crashes`: regression for `#105` (`create a, b, c -> unlink a -> sync -> unlink c -> create d -> write d -> fsync(d)`), asserting `d.id == a.id`, `d.generation != a.generation`, `!res.wrote_uberblock`, and exact oracle tree + `ObjHandle` match across every recorded write and flush boundary.
  5. `seq1_key_rotation_zeroes_ring_avoiding_false_mac_mismatch`: verifies `rotate_log_key` zeroes and flushes non-empty prior-session ring blocks so clean reopen reports `EndOfLog` (no false `MacMismatch`).
  6. `seq2_flush_ordering_monotonic_durability_and_barrier_order`: drives `fsync`, oversized large-write bypass (> half ring), and explicit `sync` across `SimBlockDev` barrier spans, asserting exact 4-phase barrier order (`data writes -> FLUSH -> primary UB -> mirror UB -> FLUSH`), cross-span monotonicity, and `post_tree` strictly from barrier #2 onward on TXG spans.
  7. `seq2_pre_barrier_faults_and_torn_uberblock_fallback`: injects `BlockIoError::IoError` at every write and flush index of a TXG commit verifying sticky `VolumeState::Failed`, refusal of subsequent mutations, and intact prior-TXG recovery; tests torn primary + bad mirror fallback to prior TXG, torn primary + intact mirror recovery of newest TXG, dual-ring corruption (checksum, magic, nonzero reserved, `root_bp`), wrong-slot uberblock rejection (asserting exact fallback `ub2.txg`), `min_txg` `RewindRejected`, and simulated uberblock-without-children (`DigestMismatch`).
  8. `seq3_forged_payload_header_and_user_data_spoof_rejected`: writes a crafted valid-format record header signed with an attacker key via `fsync` aligned at byte 0 of intent-log ring slot 1 (asserting exact ring bytes), points `log_head_block` at slot 1 without zeroing, and confirms `MacMismatch` with nothing applied; also covers payload bit-flips, MAC bit-flips, attacker-key forged ring records, corrupted magic, and in-place header-field mutations (`kind`, `seq`, `txg`, `start_block`) without re-MACing (all returning `MacMismatch`).
  9. `seq3_stale_epoch_stale_txg_and_relocated_record_rejected`: injects old-session `log_key` records (`MacMismatch`), stale `txg < replay_from_txg` (`StaleTxg`), regressing `txg` mid-sequence (`StaleTxg`), relocated `start_block != cursor_block` (`CorruptRecord(StartBlockMismatch)`), and replayed valid-MAC old-seq records across wrap (`SeqGap`), verifying exact post-recovery state and writable remount health.
  10. `seq3_gapped_seq_and_zeroed_torn_mid_sequence_records`: injects gapped `seq` (`k` then `k+2`, contiguous and wrapping `slot 3 -> 0`), zeroed mid-sequence block (`EndOfLog`), torn 2-block mid-sequence record (`MacMismatch`), nonzero trailing block padding (`CorruptRecord(NonZeroPadding)`), and real stale records at `log_head_block` (§9 crash before rewrite, both same-key `SeqGap` and old-key `MacMismatch`), with exact POSIX overwrite state verification and post-recovery health checks.
  11. `seq3_injected_log_write_and_flush_failures_prevent_seq_gaps`: injects `BlockIoError::IoError` on the tail write, wrapped head write, and covering flush of a wrapping `IntentLogWriter::append_group`, asserting `VolumeState::Failed`, refusal of subsequent appends, and intact contiguous recovery of the prior acknowledged prefix.
- **No bugs found in `snapfs-core`.**
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
  - `cargo test --locked -p snapfs-sim --test crash_sequences`
  - `cargo test --locked -p snapfs-sim`

## FS32

- Branch: `gemini/FS32-hold-sequences`
- Scope: integration test suite only ([`crates/snapfs-sim/tests/hold_sequences.rs`](../crates/snapfs-sim/tests/hold_sequences.rs), `#![forbid(unsafe_code)]`). **Zero production code edits in `crates/snapfs-core`**, **zero `Cargo.toml`/`Cargo.lock` changes**.
- **Pool-level vs. harness-routed paths:**
  - **Pool-level end-to-end:** Rule 2 `Pool::delete_snapshot`, `Pool::release_hold`, `send_full`, `recv_bytes`, `Pool::drain_deferred_tracker`, and `Pool::open`.
  - **Harness-routed via cloned shadow `PoolAllocator` + `drain_deferred_frees`:** ordinary `Pool::commit_txg` under active holds (`Pool::commit_txg` passes `NoHoldHook` at `txg.rs:1235`) and `SendHoldTable::{enforce_hold_reserve, reclaim_for_allocation, prepare_write}` (replayed against `pool` with `assert_eq!(pool.allocator(), &shadow)` after every call).
- Tests (7 deterministic integration tests against `snapfs-core` + `SimBlockDev`, asserting exact block conservation `used + on_disk_free == data_blocks` and `allocatable <= on_disk_free`, exact held/demoted/drained counts, `RingGuardIo` preventing reads outside `[data_start, data_end)` during `send_full`, fresh empty `BlockCache` verification on every `send_full`, and exact 32-byte §6.3 `SnapRevoke` wire encoding):
  1. `older_hold_against_snapshot_deletion_and_full_send_verifies`: exact §6.2/§9 TXG `90 -> 95 -> 100 -> 105 -> 106` sequence with a 4-block file (indirect + 4 leaves), a 1-block file, and a **TXG-97 lower-bound witness** (`97 > 95`, verified NOT to enter `H_95` and to drain via `DeferredFree[106]`); asserts exact `del.held_count`, verifies Rule 2 keeps all TXG-90 blocks in `HeldForSend[H_95]` (`on_disk_free \ allocatable`), survives a full 32-slot uberblock ring wrap (`TXG 107..=142`) with overwrites and drains without ever reusing a held block, runs `send_full` from `H_95`'s held `root_bp` verifying every `phys_blake3` and exact pre-overwrite bytes, round-trips through `recv_bytes` into a fresh destination pool, releases `H_95` draining all blocks to `allocatable` with zero leaks, and confirms exact conservation on reopen.
  2. `older_hold_against_middle_snapshot_deletion_merges_and_sends`: multi-snapshot predecessor merge (`s85`, `H_95`, `s100`, `s110`, overwrite `A` born `80` and `B` born `90` at `105`, delete middle `s100` at `111`); verifies `A` merges into `Deadlist[s85]`, `B` enters `HeldForSend[H_95]`, `s110` is untouched, `send_full` from `H_95` verifies both `A` and `B`, and releasing `H_95` drains `B` cleanly while `A` stays pinned in `Deadlist[s85]`.
  3. `two_hold_revocation_reserve_and_allocator_pressure`: covers (a) `ReserveExceeded` oldest-to-newest revoking `H1` while leaving `H2` pinned and readable via `send_full` (plus exact counts via `expected_held_in_commit` and no double-revoke), (b) empty older hold loop (`§6.3 step 4`) under `AllocatorPressure` with non-durable `DeferredFree[7]` keeping `satisfied = false` without premature reuse, and (c) `prepare_write` switching reason from `ReserveExceeded` (`H5`) to `AllocatorPressure` (`H6`).
  4. `overlapping_hold_release_both_orders_and_full_send`: runs both release orders (`H1` first with the §6.2 Draft v5 `H3` at `TXG 6 >= freeing_txg 5` skip-forward check, and `H2` first asserting exact `demoted_to_hold`/`drained_immediately` counts for shared-block demotion into `H1` retaining `freeing_txg = 5` while `H2`-only block drains immediately), verifies `send_full` on whichever hold remains, and drains cleanly with zero leaked blocks.
  5. `drain_under_chain_of_overlapping_holds_and_crash_restart`: runs a 10-generation chain of overlapping holds verifying exact per-commit hold counts and immediate drain of each prior generation (no starvation / permanent pinning) with `send_full` verification on each surviving hold; then stages an uncommitted/unflushed TXG write and simulates `SimBlockDev::crash_power_loss()` across two active holds retaining Rule 2 freed blocks (asserting exact `del.held_count` and `held_in(..) == Some((hb, del.deleting_txg))`), verifying `drop_all_with_revokes()` emits `SnapRevokeReason::Restart` oldest-to-newest with table-local monotonic `hold_id`s and `Pool::open` discards the uncommitted write and recovers 100% of `on_disk_free` blocks into `allocatable` with intact live data.
  6. `drain_under_lag_one_overlapping_two_hold_chain`: realistic lagging-streamer steady-state chain keeping both `H_k` and `H_{k+1}` simultaneously active (`MAX_SEND_HOLDS == 2`) at every overwrite across generations `2..=9`, asserting `retained_blocks() <= 10` (constant bound), verifying `send_full` on both active holds each generation, confirming releasing `H_k` drains only `H_k`'s blocks while leaving `H_{k+1}` intact, and draining both final holds to `0`.
  7. `post_delete_hold_reserve_check_catches_rule2_overflow`: reconciles the `FS16` handoff note — verifies `Pool::delete_snapshot` itself does not revoke holds, and calling `SendHoldTable::enforce_hold_reserve` immediately after Rule 2 deletion catches overflow caused by newly held Rule 2 blocks (both single-hold revocation and two-hold oldest-first revocation keeping `H_b` intact and `send_full`-verified).
- **No bugs found in `snapfs-core`.** Follow-ups & notes for `FS22`, `FS34`, and `FS41`:
  - **Tracked follow-up for `FS22` (#104):** expose `Pool::commit_txg_with_holds` and reserve/reclaim wrappers (`enforce_hold_reserve`, `reclaim_for_allocation`, `prepare_write`) on `Pool`, then switch `hold_sequences.rs` to those production entry points and delete the shadow-allocator glue (`sync_shadow_alloc` / `route_commit_freed_through_holds`).
  - `FS34` can reuse `RingGuardIo` / `verify_send_full_matches` / `route_commit_freed_through_holds` patterns for its checkpoint acceptance tests.
  - `FS41` can mirror these exact sequences (Draft v4 `90 -> 95 -> 100 -> 105 -> 106`, Draft v5 `H3.txg >= freeing_txg` skip-forward, overlapping release demotion, lag-one two-hold steady-state chain, and oldest-to-newest revocation under non-durable `DeferredFree`) in `verify/verus/snapfs_block_conservation.rs`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
  - `cargo test --locked -p snapfs-sim`
  - `cargo check --locked -p snapfs-core --target x86_64-unknown-none`

## FS33

- Branch: `gemini/FS33-send-recv-tests`
- Scope: integration test suite only ([`crates/snapfs-sim/tests/send_recv_suite.rs`](../crates/snapfs-sim/tests/send_recv_suite.rs), `#![forbid(unsafe_code)]`). **Zero production code changes**, **zero `Cargo.toml`/`Cargo.lock` changes** (constructs opaque `ckpt_types::ManifestId` values via synthetic `decode_header` without adding a direct dependency on `ckpt-types`).
- Tests (7 integration tests covering all Milestone M1 gate scenarios, `ENOSPC` rollback, and incremental `recv` crash recovery):
  1. `lifecycle_incrementals_cover_all_mutations_and_collapses`: multi-TXG full -> incremental chain covering nonzero `root_dir_id` preservation (`RecvOptions::root_dir_id = Some(send_summary.root_dir_id)`), empty incremental (`write_count == 0`, only `META_DNODE`), directory/symlink/file creation, append, overwrite, truncate-up (sparse hole), truncate-down (partial-tail zeroing), hole punch, canonical height growth & collapse (`1 -> 3 -> 4 -> 3 -> 1`), §6.3 height-collapse counterexample (`nlevels = 2 -> 1` with unchanged `size = 64 * 4096`), dnode root-pointer hole (`FREE { id, first_block: 0, count: 1 }`), rewritten pointer-block `FREE`, delete file/dir (`FREEOBJECTS`), object-slot reuse (Step 8 free->reuse, Step 8b live->live changing both `obj_type` `FileData -> Symlink` and generation, and Step 8c pure same-type `FileData -> FileData` live->live replace-by-generation asserting `OBJECT { replace: true }`, receiver generation bump, and stale block `3` reading back zero), meta-dnode growth (`1 -> 2`), collapse (`2 -> 1`), and full collapse to empty hole, `ReleaseTracker` drain conservation, and full byte-for-byte + metadata + `logical_blake3` equality at every step.
  2. `large_sender_txg_never_adopted_by_receiver`: tests both `sender_txg = 1_000_000_000` and `u64::MAX - 16` (promoted via `write_uberblock_slot` + `Pool::open`), full + chained incrementals into a fresh destination pool committing at local TXGs `1..=4`, verifying `BaseRecord::local_txg` never adopts `sender_txg`, verifying destination's own local TXG-5 write is NOT pruned on incremental send, and verifying mistakenly passing `sender_txg` returns `SendError::BirthTxgRegression`.
  3. `placement_independence_incremental_across_distinct_layouts`: builds identical logical trees on distinct pool layouts (`256` data blocks / LZ4 off vs `512` data blocks / LZ4 on / interleaved scratch alloc-free-drain fragmentation / reverse write order / different generations), asserts identical `logical_blake3` with distinct `phys_blake3`, `offset_blocks`, and `generation`, and applies two chained incrementals built against Pool A onto Pool B with full byte-for-byte + `logical_blake3` equality and clean `ReleaseTracker` draining.
  4. `base_mismatch_and_corruption_reject_with_zero_mutation`: rejects wrong `lineage_id`, wrong `manifest_id`, wrong header `base_logical_digest`, forged `base_state` vs live pool root (`RecvError::BaseDigestMismatch`), missing base (`NoBase`), stale `base_state.local_txg > pool.committed_txg()` (`LocalTxgRegression` on both stream and bytes paths), corrupted `StreamHeader` (bad magic, bad version, bad base tag, truncated), corrupted record payloads (bad tag, missing `End` using `RECORD_LEN_END`, truncated mid-record, `record_count` mismatch, trailing bytes, all-zero `Write`), final `target_root_logical` mismatch, payload bit-flip inside `Write`, dropped `Write`, reordered `Write`-before-`Object` (`ObjectNotFound`), and pins duplicated identical `Write` idempotent deduplication; verifies zero destination mutation (allowing unflushed writes on pre-durability rollbacks), intact power-loss reopen, and a positive control applying unmodified `valid_inc_wire` with `assert_datasets_equal`.
  5. `enospc_mid_recv_rolls_back_cleanly`: streams a 62-incompressible-block incremental onto a 64-data-block destination pool, asserting `Recv(Txg(Cow(NoSpace)))`, `VolumeState::Clean`, unchanged state/counters/`BaseRecord` (allowing unflushed writes), and intact power-loss reopen at TXG 1.
  6. `sibling_fallback_rollback_and_branch_switch`: forks diverged siblings `S1` (lineage `L1`, writing `f3` block `0`) and `S2` (lineage `L2`, leaving `f3` untouched) from common base `B`, proves `B -> S2` onto `S1` (and forged-lineage `B -> S2`) are rejected with zero mutation, proves full-header-forged `B -> S2` (lineage, `manifest_id`, and `root_logical` all matching `S1`) is caught by `TargetDigestMismatch` (last line of defense), sender cross-lineage `send_incremental_with_base` rejects with zero I/O and `should_fallback_to_full() == true`, exercises `clear_on_rollback` (keeps lineage, permits earlier local TXG pin), `clear_on_branch_switch` (both cross-lineage and same-lineage), full-send fallback `S2 -> S3`, and common-ancestor fallback `B -> S2 -> S3`.
  7. `crash_during_incremental_recv_preserves_old_root_and_base_record`: Part B records a succeeding incremental recv and deep-reads every `DropAll`, `KeepAll`, and fixed-seed `RandomSubset` boundary image against full `LogicalDataset` snapshots; Part A injects `SimBlockDev` faults on **every** flush (Barrier #1/#2) and **every** write index during `recv_bytes_with_base_and_tracker` verifying `VolumeState::Failed`, strictly unchanged `BaseRecord`, and full intact TXG-1 dataset recovery.
- Notes for `FS34`:
  - All seven tests pass against `snapfs-core` without production changes (`RecvError::DirtyPool` remains covered by `snapfs-core` unit tests rather than `send_recv_suite.rs`).
  - Reuse `manifest_id!` / `snapshot_logical_dataset` / `PoolSnapshot` patterns when building `FS34` checkpoint acceptance tests (`send` pause + 32-slot uberblock ring wrap + mock object store restore).
  - Remember `FS26` note: always pass `Some(send_summary.root_dir_id)` in `RecvOptions::root_dir_id` when receiving datasets with nonzero `root_dir_id`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --locked -p snapfs-sim`

## FS34

- Branch: `gemini/FS34-checkpoint-acceptance`
- Scope: integration test suite only ([`crates/partition0-io/tests/fs34_checkpoint_acceptance.rs`](../crates/partition0-io/tests/fs34_checkpoint_acceptance.rs), `#![forbid(unsafe_code)]`). **Zero production code changes**, **zero `Cargo.toml`/`Cargo.lock`/`lib.rs` changes**.
- Local self-contained helpers inside `fs34_checkpoint_acceptance.rs`: `CrashBlockDev` (`durable` + volatile `pending`, `CrashRecorder`, `DropAll` / `KeepAll` / `RandomSubset`, `FaultPlan` exercising `fail_read_at`, `fail_write_at`, `fail_flush_at`, and `partial_on_write_error`, plus `read_primary_ub_txg`), kept local to avoid adding a `snapfs-sim` dev-dependency to `Cargo.toml`/`Cargo.lock` while `LX18` owns the serialized `Cargo.lock` slot; `SplitMix64` (serving both `EntropySource` and subset policies); `SharedDev` (`Rc<RefCell<CrashBlockDev>>`); `RingGuardReader` (strictly panicking if `send` ever reads outside `[data_start, data_end)`); `DurableOracle` (literal path-to-bytes ground-truth oracle verified via `readdir`/`lookup_path`/`getattr`/`read`); `LogicalDataset` + `assert_literal_objects`; `route_commit_freed_through_holds` (replaying recorded real `res.freed` `BlkPtr`s because raw `Pool::commit_txg` passes `NoHoldHook` internally; `SnapFs` tests use `CheckpointStep` directly); `drain_p2g_up_to`; `restore_stream_from_store`; and `wrap_uberblock_ring_snapfs` (asserting slot `0` wrap and overwrite of the checkpoint's primary uberblock slot on disk).
- Tests (11 focused integration tests passing end-to-end across `snapfs-core` + `partition0-io` + `MockObjectStore`):
  1. `full_and_incremental_send_paused_across_32_slot_ring_wrap_and_restore`: pauses full (`C1`) and chained incremental (`C2`, `C3`) sends mid-stream across `UBERBLOCK_RING_SLOTS + {8, 6, 4}` TXGs under lag-one two-hold (`MAX_SEND_HOLDS == 2`) protection, publishes to `MockObjectStore`, selectively drains `P2G` releases, and restores both sequentially (`C1 -> C2 -> C3`) and standalone (`C1`) onto distinct layouts (`640 -> 896` data blocks), passing `Some(send_summary.root_dir_id)` per `FS26` and asserting `local_commit_txg != sender_txg`, `logical_blake3`, `LogicalDataset`, and **literal written byte arrays**.
  2. `send_pause_parameterized_early_middle_and_last_record`: parameterizes pause position across early (poll 2), middle (poll 7), and last record before `End` (poll 14 of 15) while wrapping `UBERBLOCK_RING_SLOTS + 4` TXGs, verifying exact restore against literal bytes.
  3. `rule2_snapshot_delete_while_send_paused_and_hold_demotion`: §6.2 Rule 2 `Pool::delete_snapshot` under active overlapping holds `H1`/`H2` (`MAX_SEND_HOLDS == 2`; newest-first `SendHoldTable` places overlapping v1 blocks in `H2`), wraps `UBERBLOCK_RING_SLOTS + 6` TXGs while `H1` send is paused, streams `H2` incrementally, releases `H2` first asserting **`rel_h2.demoted_to_hold > 0` and exact `H2 -> H1` demotion**, re-verifies `H1` via fresh `send_full`, drains `H1`, and restores both from `MockObjectStore` against literal bytes.
  4. `crash_at_every_boundary_with_durable_oracle_and_interleaved_fsyncs`: records **334/334** write & flush boundaries across pre-hold `fsync` (with exact valid prefix states for the un-acked multi-op group), hold creation, **interleaved `fsync`s + `UBERBLOCK_RING_SLOTS + 2` TXG wrap inside a real paused `stream_committed_ack`**, pre-release uncommitted write, and **post-release** write+`sync`; checks **100% of recorded indices (zero stride sampling)** across `DropAll`, `KeepAll`, and 3 `RandomSubset` seeds against `DurableOracle`, asserting post-flush `DropAll` equals `post` verbatim, monotonic durable TXG, and zero block leaks.
  5. `crash_intent_log_fsync_append_mac_and_ring_zero_boundaries`: verifies `fsync` replay recovers exact literal bytes (`EndOfLog`), flipped payload byte yields `ReplayStopReason::MacMismatch` with zero tampered ops applied, and `LogRingFull` forced TXG commit zeroes the ring cleanly (`EndOfLog` + oracle match).
  6. `uberblock_ring_mirror_checksum_slot_and_torn_ub_checks`: covers primary-only corruption (mirror fallback), mirror-only corruption (primary fallback), payload bit-flip in both rings (checksum fallback to `ub2`), valid-checksum UB moved to wrong slot (slot-index fallback to `ub2`), and torn half-block UB (fallback to `ub2`).
  7. `crash_device_torn_writes_and_read_faults`: directly exercises `CrashBlockDev`'s `partial_on_write_error` (asserting `is_io_error()`, `VolumeState::Failed`, and clean recovery across `DropAll`/`KeepAll`/`RandomSubset`) and `fail_read_at` (`Err(BlockIoError::IoError)`).
  8. `rule2_delete_crash_boundaries_and_fault_subsets`: checks every write & flush boundary of Rule 2 `Pool::delete_snapshot` across `DropAll`, `KeepAll`, and 3 `RandomSubset` seeds against `LogicalDataset` + literal bytes; injects write/flush faults at every index asserting `is_io_error()` / `TxgError::Io(IoError)`, `VolumeState::Failed`, and consistent `DropAll`/`KeepAll`/`RandomSubset` recovery.
  9. `mid_stream_revoke_restart_and_partial_store_uploads_keep_old_head_intact`: aborts `SnapRevoke(ReserveExceeded)` and `CancelSignal::Restart` **after 3 streamed polls** (not at `on_header`), asserts zero store leaks, tests stale pre-reboot release against a **live post-reboot hold with a distinct boot-nonce `hold_id`**, asserts exact `PublisherError` variants (`ObjectStore { PartialUpload }`, `ConfirmationMismatch { ChecksumMismatch }`), retries `C3` idempotently, verifies `clear_base_on_rollback` full-send fallback `C4`, and checks literal bytes for `C1` and `C3`.
  10. `mid_recv_crash_boundaries_and_fault_subsets`: enumerates every write & flush boundary of incremental `recv` from `MockObjectStore` across `DropAll`, `KeepAll`, and 3 `RandomSubset` seeds (matching literal `C1` or `C2`), and injects `IoError` at every write & flush asserting `is_io_error()`, `VolumeState::Failed`, unchanged `BaseRecord`, and `DropAll`/`KeepAll`/`RandomSubset` recovery.
  11. `checkpoint_step_doorbell_reserve_nospace_drain_txg_and_stale_release`: covers `FS22` (`SnapAck::decode`, `handle_snap_doorbell`, `ReserveExceeded`, two-hold `Skipped`, write-path `NoSpace` `AllocatorPressure` checking `fs.write` results and asserting exact oldest hold `ha` revoked first), `ReleaseTracker::drain_durable` TXG gating, and post-reboot stale release against a live hold.
- **Observations (no bugs found in `snapfs-core` or `partition0-io`):**
  - During incremental sends (`C1 -> C2`) paused across aggressive live overwrites and 32-slot ring wraps, `C1`'s hold **must** remain active until `C2` completes (lag-one two-hold `MAX_SEND_HOLDS == 2`); releasing `C1` early allows its `base_root_bp` subtree to be legally freed and overwritten, which `send_incremental_with_base` properly catches and rejects (`DigestMismatch` -> `StreamerError::SendFailed`).
  - `CheckpointManifest` omits `root_dir_id`, so restore callers must supply `Some(send_summary.root_dir_id)` (per `FS26`) when restoring datasets with a nonzero `root_dir_id`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked -p partition0-io --all-targets -- -D warnings`
  - `cargo test --locked -p partition0-io --test fs34_checkpoint_acceptance` (11 passed, 0 failed, 3.92s)
  - `RUSTDOCFLAGS="-D warnings" cargo doc --locked -p partition0-io --no-deps`

## FS40

- Branch: `gemini/FS40-verus-pool-model`
- Scope: standalone Verus proof file [`verify/verus/snapfs_pool_model.rs`](../verify/verus/snapfs_pool_model.rs) (matching `HV40`'s `verify/verus/hv_disjointness.rs` layout), wired into `scripts/run-verus.sh` and `docs/verification.md`. `crates/snapfs-core` stays `#![no_std]`, `#![forbid(unsafe_code)]`, and untouched (`Cargo.toml`/`Cargo.lock` untouched). Zero `assume` / `admit`.
- Exported specs & lemmas for `FS41`, `FS42`, and `FS43`:
  - **Layout & finite range helpers:** `PoolLayout` (`UBERBLOCK_RING_SLOTS = 32`, `DEFAULT_LOG_BLOCKS = 2048`, `MIN_LOG_BLOCKS = 4`, `MIN_DATA_BLOCKS = 64`, `DEFAULT_DATA_START = 2080`), `block_range_set`, `lemma_layout_data_region_disjoint_from_meta`, `lemma_default_layout_bounds`, `lemma_block_range_contains_iff`, `lemma_block_range_len`, `lemma_data_region_contains_iff`, `lemma_data_region_len`.
  - **Map-of-sets helpers (Verus `0.2026.12.13` finite `Set<T>`):** `map_set_union_on`, `map_set_union`, `map_set_union_le`, `map_set_union_gt`, `map_sets_pairwise_disjoint`, `map_set_insert`, `map_set_remove`, `map_set_drain_le`, `lemma_map_set_union_contains_iff`, `lemma_map_set_union_le_contains_iff`, `lemma_map_set_union_gt_contains_iff`.
  - **On-disk set partition invariant (§6.2 line 622):** `OnDiskPartition` (`wf`, `deadlist_union`, `in_any_set`, `in_exactly_one_set`), `lemma_on_disk_partition_exactly_one`, `lemma_on_disk_partition_conservation`.
  - **In-memory split & root safety:** `HoldInfo`, `PoolState` (`durable_on_disk` vs staged working partition, `free_split_wf`, `roots_safe_wf`, `wf`, `at_commit_boundary`, `has_covering_hold`, `is_covering_hold`, `snapshot_protects`), `lemma_allocatable_subset_free_alloc_tree`, `lemma_free_split_conservation`.
  - **Transition specs & preservation lemmas:** `step_init_empty` / `lemma_init_empty_wf`, `step_alloc` / `lemma_step_alloc_preserves`, `step_same_txg_free` / `lemma_step_same_txg_free_preserves`, `step_overwrite_to_deadlist` / `lemma_step_overwrite_to_deadlist_preserves`, `step_release_to_deferred` / `lemma_step_release_to_deferred_preserves`, `step_release_to_hold` / `lemma_step_release_to_hold_preserves`, `step_release_from_hold_to_deferred` / `lemma_step_release_from_hold_to_deferred_preserves`, `step_release_from_hold_to_hold` / `lemma_step_release_from_hold_to_hold_preserves`, `step_drop_send_hold` / `lemma_step_drop_send_hold_preserves`, `step_commit_txg` / `lemma_step_commit_txg_preserves`, `step_drain_durable` / `lemma_step_drain_durable_preserves`, `step_create_snapshot` / `lemma_step_create_snapshot_preserves`, `step_create_send_hold` / `lemma_step_create_send_hold_preserves`.
  - **Tree-to-block refinement skeleton:** `GhostBlkPtr` (`wf_hole`, `wf_non_hole`), `TreeNode`, `LogicalNode`, `tree_root_bp`, `tree_level`, `tree_logical_proj`, `has_non_hole_child`, `wf_tree`, `tree_blocks_prefix`, `tree_blocks`, `tree_block_count_prefix`, `tree_block_count`, `children_no_aliasing`, `tree_no_aliasing`, `is_digest128`, `tree_digest_wf` (constrains outputs to 16 bytes), `no_collision_for_pair` (explicit pair-specific cryptographic assumption rather than universal injectivity), `lemma_hole_tree_empty_blocks`, `lemma_non_hole_tree_contains_root`, `lemma_tree_blocks_in_data_region`, `lemma_tree_no_aliasing_block_count`, `lemma_tree_root_eq_implies_same_logical_proj`, `lemma_same_logical_proj_implies_equal_digest` (unconditional forward direction), `lemma_equal_logical_root_digest_implies_same_proj` (conditional on `no_collision_for_pair`), `lemma_leaf_logical_proj_ignores_placement`, `lemma_wf_tree_birth_txg_bounded_by_root`.
  - **Non-vacuity witness:** `lemma_pool_state_witness_and_transitions` (pure transition sequence exercising `init -> alloc -> same_txg_free -> commit -> snapshot -> overwrite_to_deadlist -> alloc -> commit -> hold -> release_to_hold -> alloc -> commit -> release_to_deferred -> commit -> drain_durable`).
- **Verus `0.2026.12.13` notes for `FS41`/`FS42`/`FS43`:** `Set<T>` is always finite (`Set::finite()` is deprecated); build range sets via `block_range_set` and map unions via `map_set_union_on`; `Map::new` takes a `Set<K>` domain (`m.dom().filter(...)`); guard prefix recursive functions with `n <= 0 || n > children.len()` and `Seq::new` closures with `0 <= i < children.len()`.
- Verification commands (`CARGO_BUILD_JOBS=2`):
  - `python3 scripts/check-unsafe.py`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test -p snapfs-core`
  - `cargo check -p snapfs-core --target x86_64-unknown-none`
  - `./scripts/run-verus.sh`
