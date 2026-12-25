# SkyuOS Milestone M5 Notes

Shared implementation notes for Milestone M5 (*Checkpoint, restore, fork*). Each task owns its own section below so parallel PRs edit disjoint hunks.

## IO14

_Pending._

## CK03

- Branch: `gemini/CK03-mock-coordinator`
- Scope:
  - `crates/partition0-io/src/coordinator.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero new Cargo deps, zero `RefCell`, zero `unsafe`, `Send + Sync`):
    - `LineageId = [u8; ckpt_types::LINEAGE_ID_LEN]` (16 bytes).
    - `MAX_INSTANCE_KEY_LEN = 65` (local constant matching `hv_abi::p0::ATTESTATION_MAX_PUBKEY_LEN` without adding a dependency on `hv-abi`).
    - `InstanceKey`: fixed-size `Copy` validated public key (`1..=65` bytes), rejecting empty and `> 65`-byte keys; unused trailing bytes are zeroed and `PartialEq`/`Eq`/`Ord`/`Hash`/`Debug` operate on active bytes.
    - `CoordinatorSession`: carries the authenticated `InstanceKey` proven when the session was opened (`CK12` will construct sessions after verifying `"skyuos/p0-coord/v1"` evidence + proof of possession).
    - `PinRootEntry` and `#[must_use]` `PinRootOutcome` (`Pinned`, `IdempotentRetry`, `AlreadyPinned`, `HeadMismatch`, `FencedEpoch`, `UnauthorizedKey`, `UnknownLineage`).
    - Object-safe `Coordinator` trait taking `&mut self` (matching `ObjectStore` in `object_store.rs`): `pin_roots`, `acquire_writer`, `fork`, `get_lineage`.
    - `MockCoordinator` (`Send + Sync`) with deterministic one-shot `CoordinatorFault` injection (`DropReplyAfterCommit { lineage_id }`, `DropNextPinReply`, `DropNextAcquireWriterReply`, `DropNextForkReply`, `FailNextPin`, `FailNextAcquireWriter`, `FailNextFork`), `inject_fault`, `clear_faults`, and `seed_lineage`.
    - Unit tests covering multi-agent batch independence, `AlreadyPinned` (rollback `M2 -> M1`, delayed duplicate `M1 -> M2`, self-pin `M2 -> M2`), `HeadMismatch`, `FencedEpoch`, `UnauthorizedKey` (right epoch, wrong key), `DropReplyAfterCommit` / `DropNextPinReply` followed by exact `IdempotentRetry` without duplicating history, non-idempotent retries with mismatched `expected_head` / `writer_epoch` / key, `AcquireWriter` fencing / `DropNextAcquireWriterReply` / epoch overflow, `Fork` epoch-1 binding to forker's key / `DropNextForkReply` / idempotent retry / divergent duplicate rejection, fault priority (`FailNextPin` before `DropNextPinReply`), `InstanceKey` validation, `CoordinatorError` Display/Error impls, and `Send + Sync` + object safety.
  - `crates/partition0-io/src/lib.rs`: Exports `coordinator` and re-exports its primary types alongside `object_store`.
- Design choices & gotchas:
  - **Initial lineage creation:** `acquire_writer(session, lineage_id, None)` creates a brand-new lineage at `head = None`, `writer_epoch = 1`, bound to `session.instance_key()`. Calling `acquire_writer` on an unknown lineage with `expected_head = Some(_)` returns `CoordinatorError::UnknownLineage`.
  - **Check order in `pin_roots`:** `UnknownLineage` → `FencedEpoch` → `UnauthorizedKey` → `IdempotentRetry` → `AlreadyPinned` → `HeadMismatch` → `Pinned`. Checking `writer_epoch` before `bound_key` ensures a fenced previous writer sees `FencedEpoch { current_epoch }`, while a caller presenting the current epoch with a different key sees `UnauthorizedKey`. Checking `AlreadyPinned` after `IdempotentRetry` rejects rollbacks, delayed duplicates, and self-pins, so `pinned_history.push(new_head)` is unconditional.
  - **Idempotent retry keying:** `pin_roots` tracks `LastPinRecord { expected_head, writer_epoch, new_head }` per lineage (cleared on `acquire_writer` and `fork`); returning `IdempotentRetry` requires matching `head == Some(new_head)`, `last_pin == Some(record)`, current `writer_epoch`, and current `bound_key`. `fork` tracks `fork_origin: Option<(LineageId, ManifestId)>` (set only by `fork`, `None` for `acquire_writer`/`seed_lineage`) and returns `Ok(1)` idempotently only when `existing.fork_origin == Some((parent_lineage, forked_manifest))`, `head == Some(forked_manifest)`, `writer_epoch == 1`, `bound_key == *session.instance_key()`, and `pinned_history == [forked_manifest]`.
  - **Fault priority & dropped reply semantics:** Pre-commit `FailNext*` faults always fire before post-commit `Drop*` faults regardless of enqueue order. `DropReplyAfterCommit { lineage_id }` applies all valid entries in the batch independently and returns `Err(CoordinatorError::ReplyDropped)` only if `lineage_id` committed (`PinRootOutcome::Pinned`) in that batch; otherwise the fault remains armed. `DropNextAcquireWriterReply` and `DropNextForkReply` are consumed only after a valid call succeeds.
  - `hv-abi` names the 65-byte public-key bound `ATTESTATION_MAX_PUBKEY_LEN`.

## CK04

- Branch: `gemini/CK04-packfile-format`
- Scope:
  - `crates/partition0-io/Cargo.toml`: Added only `lz4_flex = { version = "0.11", default-features = false, features = ["safe-encode", "safe-decode"] }` (already in `Cargo.lock` via `snapfs-core`; `Cargo.lock` gains strictly 1 dependency edge under `partition0-io`). Reused existing `aes 0.9`, `sha2 0.11`, `blake3 1`, `zeroize 1`, and `ckpt-types` — zero duplicate crypto crates.
  - `crates/partition0-io/src/packfile.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `Send + Sync`, zero `unsafe`):
    - **HKDF-SHA256 (RFC 5869):** Crate-private `hkdf_extract` / `hkdf_expand` and crate-private domain-separated derivations `derive_pack_key` (`skyuos/pack/v1`), `derive_extent_mac_key` (`skyuos/extent-mac/v1`), and `derive_index_key` (`skyuos/index/v1`), all binding `id` and length-prefixed `tenant_id`. Intermediate PRK/OKM/HMAC/heap buffers are zeroized (`Zeroizing` + local `ZeroizingBuf`). Verified against RFC 5869 Test Cases 1, 2, and 3.
    - **AES-256-GCM (NIST SP 800-38D / RFC 5116):** Crate-private `Aes256Gcm` (not re-exported from `lib.rs`) over `aes::Aes256Enc` (`aes 0.9`) with branchless bitwise `GF(2^128)` `GHASH` (`R = 0xe100...0000`, zero secret-dependent tables/branches), 96-bit nonces (`[0u8; 8] || chunk_index_le`; reserved `0xff^12` for trailing metadata frame; `[0u8; 12]` per unique `IndexId`), constant-time 128-bit tag verification before decryption, and buffer zeroization on failure. Verified against NIST SP 800-38D Cases 13–16 plus AAD-only vector.
    - **Performance note (`GHASH` follow-up):** We stayed on `aes 0.9` + safe `#![no_std]` bit-serial `GHASH` rather than adding `aes-gcm 0.10` (which pulls a duplicate `aes 0.8` crate into `Cargo.lock`). Bit-serial `GHASH` achieves ~22 MiB/s; CLMUL/`ghash` or `aws-lc-rs` acceleration is tracked as a follow-up before `IT09` benchmarks.
    - **Packfile wire format (`PackfileWriter` / `PackfileReader`):**
      - Capped at `PACKFILE_MAX_BYTES = 16 * 1024 * 1024` (16 MiB wire size); single-buffer `PackfileWriter` reserves header bytes in place so `finish()` avoids a second 16 MiB allocation/copy.
      - Plaintext chunk size `PACKFILE_CHUNK_SIZE = 65_536` (64 KiB); streaming writer stages at most 1 chunk of plaintext and poisons itself (`PackfileError::WriterPoisoned`) on partial chunk-seal failure or `extent_count` overflow.
      - Header: `SKYUPK01` (8 B) | `version: u32` (1) | `tenant_id_len: u32` | `tenant_id` (1..=255 UTF-8, no NUL) | `pack_id: [u8; 16]` (nonzero, private inner bytes) | `chunk_size: u32` (65_536) | `chunk_count: u32` | `stream_len: u64`.
      - Chunk frame `i`: `chunk_index: u32` (`== i`) | `plain_len: u32` | `ciphertext` | `tag: [u8; 16]` with AAD `b"skyuos/pack-chunk-aad/v1" || u32_le(tenant_id.len()) || tenant_id || pack_id || u32_le(chunk_index) || u32_le(plain_len)`.
      - Trailing authenticated metadata frame (28 B): AES-256-GCM encryption of `chunk_count: u32 || stream_len: u64` under nonce `0xff^12` and AAD `b"skyuos/pack-meta-aad/v1" || u32_le(tenant_id.len()) || tenant_id || pack_id || u32_le(chunk_count) || u64_le(stream_len) || BLAKE3(tag_0 || ... || tag_{n-1})`. Authenticates empty packs and blocks truncate-and-refooter and whole-chunk swap attacks.
      - Footer (40 B): `SKYUPKE1` (8 B) | `blake3_256: [u8; 32]` over all preceding bytes.
      - Extent record inside decrypted stream: `compression: u8` (`0` raw / `1` LZ4) | `raw_len: u32` | `stored_len: u32` | `payload`. Incompressible extents that cannot fit even an empty 16 MiB packfile return `ExtentTooLarge` (preventing infinite `PackfileFull` retry loops). Decompression pre-allocates exactly `raw_len` (bounded at `PACKFILE_MAX_EXTENT_BYTES`).
      - `PackfileReader::open_verified` checks `ObjectRef::len` (`ObjectLengthMismatch`) and `ObjectRef::blake3_256` (`ChecksumMismatch`) before parsing; `open_unverified` is clearly named for non-manifest callers. `verify_against_index_pack` cross-checks `pack_id`, `stream_len`, and `chunk_count`.
    - **Sealed index object (`PackIndex`):** Entire canonical body is encrypted and authenticated with AES-256-GCM (`SKYUIX01` header + ciphertext + tag + `SKYUIXE1` footer, bounded by `MAX_PACK_INDEX_BYTES = 64 MiB` before hashing; `MAX_INDEX_ENTRIES = 800_000` so worst-case minimum-size entries stay within 64 MiB) under `derive_index_key` (`skyuos/index/v1` + fresh `IndexId`). Per-extent digests use keyed `BLAKE3-256` (`derive_extent_mac_key`, `skyuos/extent-mac/v1`) so neither extent keys nor raw plaintext hashes leak on object storage. `encode_sealed_with_ref` computes `ObjectRef` strictly over stored ciphertext; `decode_verified` checks `ObjectRef` before decrypting.
    - **Single-use CSPRNG IDs (`PackId`, `IndexId`):** Inner `[u8; 16]` bytes are private and `generate` is `pub(crate)`. `PackfileWriter::new` and `PackIndex::encode_sealed*` take `rng: &mut E` (`E: EntropySource + ?Sized`, supporting `&mut dyn EntropySource`) and draw fresh nonzero 128-bit IDs internally (retrying once on an all-zero draw and wrapping `IdentityError` inside `PackfileError::EntropyFailed(IdentityError)`). Callers can never pass a copied or reused ID back into encryption, and no unbounded `BTreeSet` ID registry is needed.
  - `crates/partition0-io/src/lib.rs`: Exports `packfile` and re-exports high-level types only (no raw `Aes256Gcm`, `hkdf_*`, `derive_*_key`, `chunk_nonce`, `PackKey::as_bytes`, or registries).
  - `docs/skyuos-design.md` §7.1: Updated to document the exact canonical HKDF derivations, chunk/metadata AAD, sealed `PackIndex`, and keyed per-extent `BLAKE3-256` MACs.
- `CK05` / `CK06` handoff notes:
  - **Trust boundary:** `EntropySource` is caller-implementable and **must** be a CSPRNG in production (`CK05` wires the real CSPRNG; all current impls are test doubles).
  - **CRITICAL crash/retry contract:** **Never re-encrypt a retried or journaled `PackId` or `IndexId` after a crash** — a retry either re-uploads the exact already-sealed ciphertext bytes or calls `PackfileWriter::new` / `PackIndex::encode_sealed*` to draw a fresh 128-bit CSPRNG ID!
  - When `PackfileWriter::append_extent` returns `Err(PackfileError::PackfileFull)`, writer state is untouched: call `finish()` to seal the packfile, register `sealed.index_pack(key)?` in `PackIndex`, and open a new writer with `PackfileWriter::new(tenant, &dek, rng)`. Handle `ExtentTooLarge` as a fatal/non-retryable error (do not loop).
  - Upload packfiles first, then `let (idx_bytes, _index_id, idx_ref) = index.encode_sealed_with_ref(&dek, rng, idx_key)?;`, then the `CheckpointManifest` referencing the same ciphertext `ObjectRef`s (`CK06`).
  - On restore (`CK09`), open via `PackIndex::decode_verified(bytes, &dek, &tenant_id, &manifest.index)` and `PackfileReader::open_verified(pack_bytes, &tenant_id, &dek, &pack.object_ref)` followed by `reader.verify_against_index_pack(pack)?`.

## CK05

- Branch: `gemini/CK05-streamer`
- Scope:
  - `crates/partition0-io/Cargo.toml`: Promoted existing `snapfs-core = { path = "../snapfs-core" }` from `[dev-dependencies]` to `[dependencies]`. `Cargo.lock` is completely untouched (`git diff origin/main -- Cargo.lock` is empty).
  - `crates/partition0-io/src/streamer.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero new Cargo deps):
    - **Copy-then-validate ingestion:** `consume_snap_ack_notice` validates `SnapCommitAckNotice` (`partition_id != 0`, `reserved == 0`, exact agent match) and delegates to `runtime::read_snap_ack` (single-pass copy into private memory before decoding/validation), then checks `lineage_id`, `txg >= 1` / `hold_id >= 1` on `Committed`, `BlkPtr::decode`, canonical hole / data-region bounds / `birth_txg <= ack.txg`, monotonic non-stale `txg`, and non-duplicate/non-revoked `hold_id`. Returns an opaque `ValidatedSnapAck` (private inner enum, read-only getters) so callers cannot forge fields passed to `stream_committed_ack`. `consume_snap_revoke` delegates to `runtime::read_snap_revoke` (single-pass copy + zero padding enforcement) and tracks the most recent `64` revoked `hold_id`s per epoch so delayed `SnapAck`s for revoked holds never start. `poll_g2p_ring` drains mixed `SnapAck`/`SnapRevoke` slots with a single 128 B copy per slot via `copy_then_validate` + `snapfs_core::decode_g2p_slot` and advances `tail` past corrupt/rejected slots so the ring cannot wedge.
    - **Base-record send selection:** Reuses `snapfs_core::{AgentBaseState, BaseRecord, send_full, send_incremental_with_base}`. `choose_send_mode` selects `SendMode::Incremental` only when an in-memory pinned `BaseRecord` and sender-local `base_root_bp` satisfy `check_for_incremental` for `(target_lineage, base_root_bp, target_root_bp)`; otherwise it falls back cleanly to `SendMode::Full` with a typed `FallbackReason`. Fast-path base records are kept in memory (callers persist/rebuild from the coordinator across Partition 0 restarts) and updated strictly via `confirm_pin` / `confirm_staged_pin` (checking both `epoch` and `base_gen`, bumped on rollback/branch switch/base-invalidating restart) or `set_base_from_recv` (`RecvSummary::local_commit_txg`, never remote `sender_txg`).
    - **Read-only volume path & `CK04` packfile staging:** `VolumeBlockReader` + `ReadOnlyBlockIo<R>` adapt agent volume reads to `snapfs_core::BlockIo` (validating ranges with `validate_block_range` and unconditionally rejecting `write_blocks`/`flush`). `PackfileStreamSink` implements `snapfs_core::StreamSink`, batching canonical stream records into `extent_target_bytes` (default 64 KiB; flushed before encoding when the next record would exceed `PACKFILE_MAX_EXTENT_BYTES` and zeroized on flush and `Drop`), deriving object-store keys from fresh random 128-bit `PackId` / `IndexId` hex (`{volume_prefix}/pack-{hex}`, `{volume_prefix}/index-{hex}` — zero collision across P0 restarts; duplicate `volume_prefix` rejected in `register_agent`), enforcing `max_staged_bytes` (default 32 MiB; fails closed with `StagingLimitExceeded` + `SnapRelease(Error)`), handling `PackfileFull` rollover, and drawing fresh single-use 128-bit IDs internally via `<E: EntropySource + ?Sized>`.
    - **Guaranteed `SnapRelease` & ring-full retry:** `stream_committed_ack` validates `config` (`cache_blocks > 0`, `extent_target_bytes` in `1..=PACKFILE_MAX_EXTENT_BYTES`, `max_staged_bytes > 0`), checks `pending_releases` capacity, and allocates `BlockCache` before marking `in_flight`. Every send exit path clears `in_flight` and enqueues `SnapRelease` (`Staged` on completion, `Cancelled` on `SnapRevoke`, `Error` on send/integrity/packfile/staging/entropy failure) into a bounded FIFO (`MAX_PENDING_RELEASES_PER_AGENT = 128`). `flush_pending_releases` peeks entries and only advances `p2g_head` and pops dequeued entries after `store_u32_release(HEAD, new_head)` succeeds; ring-full defers unsent releases safely, and `inject_event` failure latches `doorbell_pending` so retry re-injects only the doorbell without duplicating any release.
    - **`SnapRevoke` & guest restart:** Cooperative cancellation checks both caller-supplied `cancel_poll` and a non-destructive peek over up to `32` `SNAP_CTRL_G2P_RING` slots per emitted stream record (reading guest-writable `tail`; a dishonest guest can hide a revoke only until a reused block fails `phys_blake3` per §6.3 step 4). Aborting drops open `PackfileWriter`s (zeroizing keys/buffers) and returns no `StagedCheckpoint`. `apply_snap_revoke` reserves 1 release slot for any active `in_flight` send, rejects full queues without silently dropping or inflating metrics, and is idempotent on already-revoked `hold_id`s. `handle_guest_restart(agent_id, invalidate_base)` bumps `epoch` (and `base_gen` when `invalidate_base = true`), cancels any in-flight send, resets ring cursors/hold tracking, discards stale pre-restart pending releases without writing to P2G, and preserves or clears the in-memory pinned `BaseRecord`.
  - `crates/partition0-io/src/lib.rs`: Exports `streamer` and re-exports its public types, traits, constants, and helpers.
  - `crates/partition0-io/tests/streamer_integration.rs`: End-to-end integration tests covering multi-tenant DEK/`TenantId` isolation, multi-extent packfile streaming, full -> incremental -> rollback fallback round-trips replayed via `recv_bytes_with_base`, `SnapRelease` draining through `CheckpointStep::handle_doorbell`, `SnapRevoke` mid-stream cancellation, and guest restart recovery with a fresh `CheckpointStep` nonce.
- `CK06` handoff notes:
  - Upload `staged.packs` (exact `pack.bytes` matching `pack.object_ref`) first, then `staged.index_bytes` (`staged.index_ref`), then the `CheckpointManifest` (`sender_txg = staged.local_txg.get()`, `base = staged.base`, `root_phys_blake3`, `root_logical_blake3`).
  - Only call `streamer.confirm_staged_pin(&staged, manifest_id)` **after** `Coordinator::pin_roots` commits `manifest_id`.
  - Pass a real CSPRNG implementing `EntropySource` in production (`SeqRng`/`TestRng` in tests are non-cryptographic doubles).
  - Note: `snapfs-core`'s block device trait is named `BlockIo` (`VolumeBlockReader` + `ReadOnlyBlockIo` bridge Partition 0 reads onto it with writes/flushes denied).

## CK06

- Branch: `gemini/CK06-publisher`
- Scope:
  - `crates/partition0-io/src/publisher.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `Send + Sync`, zero `unsafe`, zero `Cargo.toml`/`Cargo.lock` changes):
    - **Strict 3-phase publication ordering (§6.5):** `CheckpointPublisher::publish_staged` and `flush_tenant_tick` upload and confirm **all packfiles** first (`PublishPhase::Packfile`), then the sealed `PackIndex` (`PublishPhase::Index`), and only then the canonical `CheckpointManifest` (`PublishPhase::Manifest`). Any `ObjectStoreError`, partial upload, local digest/length mismatch, or confirmation mismatch aborts promotion strictly before uploading any downstream object.
    - **Read-after-write checksum confirmation:** Every upload verifies the `ObjectRef` returned by `put_object` (key, byte length, and constant-time `BLAKE3-256` over uploaded ciphertext). With `PublisherConfig::verify_read_after_write` enabled (default `true`), a subsequent `head_object` check confirms read-after-write visibility and digest agreement. Local staging bytes are verified against `ObjectRef` before any `put_object` call so tampered buffers never hit the store.
    - **Per-tenant 16 MiB / end-of-tick packfile closure & batching (§7.1):** `register_tenant`, `append_tenant_extent`, `queue_agent_checkpoint`, `close_open_packfiles`, `flush_tenant_tick`, and `flush_tick` accumulate extents across multiple agents sharing one `TenantId` (never mixing tenants in a packfile; DEKs wrapped in `Zeroizing` and redacted from `Debug`). Packfiles close immediately on reaching `max_packfile_bytes` (default `PACKFILE_MAX_BYTES` = 16 MiB) or at end-of-tick (`flush_tenant_tick` / `flush_tick`), whichever comes first. `flush_tick` isolates per-tenant failures so one tenant's store error does not block another tenant.
    - **Single-use key & safe retry discipline:** `seen_objects` records `(key -> (len, blake3_256))` before calling `put_object`. Retries after partial upload or transient `IoError` re-upload the **exact identical ciphertext bytes** under the same key (prepared indices/manifests stay buffered until all 3 phases confirm — never re-encrypted under a reused `PackId`/`IndexId`). Any attempt to submit different ciphertext under an already-seen key fails closed with `PublisherError::DuplicateKeyMismatch`.
    - **`CK07` / `CK09` integration helpers:** Canonical key helpers `pack_object_key`, `index_object_key`, and `manifest_object_key` (`{prefix}/manifest-{hex32(manifest_id)}`). `PublishedCheckpoint` preserves `epoch`, `base_gen`, `hold_id`, `release_posted`, `local_txg`, `root_bp`, `root_phys_blake3`, `root_logical_blake3`, `base`, `manifest_id`, `manifest_ref`, `manifest`, `index_ref`, and `pack_refs`, and exposes `PublishedCheckpoint::pin_root_entry()`.
  - `crates/partition0-io/src/lib.rs`: Exports `publisher` and re-exports its public types, config, metrics, error types, and key helpers.
- `CK07` / `CK09` handoff notes:
  - Pass `published.pin_root_entry()` straight into `Coordinator::pin_roots`.
  - `PublishedCheckpoint` carries `epoch`, `base_gen`, `local_txg`, `root_bp`, `root_logical_blake3`, and `lineage_id` so `CK07` can confirm pins without retaining 16–32 MiB of staged ciphertext bytes in memory.
  - On restore (`CK09`), fetch `manifest_ref`, decode `CheckpointManifest`, verify `index` via `PackIndex::decode_verified`, and open each pack via `PackfileReader::open_verified`.


## CK07

- Branch: `gemini/CK07-pin-batcher`
- Status: **Library-only / currently unwired** (no non-test caller or monotonic clock source in the workspace yet; `CK11` wires `PinBatcher` into Partition 0 and consumes `PinTickReport::failed` / `PinTickReport::retried`).
- Scope (crate-level `#![no_std]` and `#![forbid(unsafe_code)]` in `crates/partition0-io/src/lib.rs`; `Send + Sync`, non-`Clone`, zero `Cargo.toml`/`Cargo.lock` changes):
  - `crates/partition0-io/src/streamer.rs` (minimal additive change): added `CheckpointStreamer::agent_base_gen`, `CheckpointStreamer::base_root_bp`, and `CheckpointStreamer::confirm_pin_checked` (enforcing both `epoch` and `base_gen` before calling `confirm_pin`; `confirm_staged_pin` now delegates to `confirm_pin_checked`).
  - `crates/partition0-io/src/pin_batcher.rs`:
    - **10–50 ms tick batcher:** `PinBatcherConfig` strictly validates `tick_interval_ms` within `MIN_PIN_TICK_MS..=MAX_PIN_TICK_MS` (`10..=50 ms`, default `25 ms`), nonzero bounded `max_pending_pins` (default `1024`), `max_pending_per_agent` (default `16`), `max_batch_entries` (default `64`), `max_retries` (default `5`), and exponential retry backoff bounds (`initial_retry_backoff_ms <= max_retry_backoff_ms`).
    - **Monotonic clock contract:** Uses half-range serial-number arithmetic (`now_ms.wrapping_sub(target_ms) < (1u64 << 63)`) over a monotonic millisecond clock; `u64` wraparound advances cleanly, while a backward jump stalls ticks until the clock catches up to `last_tick_ms + tick_interval_ms`. The very first tick after creation fires immediately with whatever is queued (§7.1 depth-1 pass-through).
    - **§6.5 chain precondition, CAS head derivation & lowest-`seq` ordering:** `enqueue` derives the coordinator CAS precondition (`expected_head`) and expected `seq` from the lineage's last pending entry or confirmed/seeded head (independently of the invalidated local streamer base). `published.base` is validated against `expected_head` only for incremental sends (`Some`); a mid-lineage full send (`base = None`, e.g., after local rollback) still pins against `expected_head = Some(prev_head)` and advances the base (`seed_lineage_head` supports post-restart/post-fork resume). `select_due_batch` sends only the lowest-`seq` entry per lineage per tick so `seq = N + 1` never overtakes an unconfirmed `seq = N`.
    - **Per-agent independent outcomes & non-dropping ambiguous retries:**
      - `PinRootOutcome::Pinned` and `PinRootOutcome::IdempotentRetry` confirm and update the internal `snapfs_core::BaseRecordTable` **only** when returned `(head, writer_epoch)` matches submitted `(new_head, writer_epoch)` **and** `(entry.epoch, entry.base_gen)` match the agent's live guard (`BaseRecordUpdate`).
      - `PinRootOutcome::AlreadyPinned` is treated as a **terminal conflict** matching `CK03`'s exact `coordinator.rs` contract (rejects rollbacks, delayed duplicates, and non-idempotent self-pins — never updates base record).
      - Terminal head failures (`AlreadyPinned`, `HeadMismatch`, `FencedEpoch`, `UnauthorizedKey`, `UnknownLineage`) remove the head entry and cascade queued successors on the **same** lineage locally to `PinTerminalReason::PredecessorFailed` in the same `PinTickReport` without poisoning unrelated agents or burning extra RPCs.
      - All current retryable failures (`ReplyDropped`, `TransportError`, `MissingResponse`, `RpcError`, and `ResponseMismatch`) are classified as ambiguous and are **never** dropped by `max_retries`: they keep retrying by `ManifestIdentity` at capped exponential backoff (`max_retry_backoff_ms`) while queue bounds apply backpressure. Extra trailing outcomes are ignored and counted in `extra_outcomes_ignored`.
    - **Duplicate & already-confirmed dedupe:** Identical pending manifests return `Ok(EnqueueOutcome::AlreadyQueued)` even at queue capacity; conflicting metadata for a pending `(agent_id, manifest_id)` fails closed with `ConflictingDuplicate`. A bounded per-agent ring (`MAX_RECENT_CONFIRMED_PER_AGENT = 16`) returns `Ok(EnqueueOutcome::AlreadyConfirmed)` when an already-confirmed manifest is re-enqueued after head advances.
    - **Lifecycle & validation guards:** Removed raw `base_records_mut()` in favor of `cancel_agent`, `cancel_stale`, `clear_base_on_rollback`, `clear_base_on_branch_switch`, and `handle_guest_restart`, keeping `(epoch, base_gen)`, pending queue, and `BaseRecordTable` consistent. `validate_published` recomputes `manifest_id` via `manifest.encode_with_id()`, checks `manifest_ref.{key, len, blake3_256}`, `index_ref`, `pack_refs`, summary fields, and `release_posted == true` (`ReleaseNotPosted`). `PinBatcher::apply_confirmed_to_streamer` checks `agent_epoch`, `agent_base_gen`, and `ConfirmedPin::base_record_updated` before delegating to `CheckpointStreamer::confirm_pin_checked`.
  - `crates/partition0-io/src/lib.rs`: Exports `pin_batcher` and re-exports its public types and constants (using `DEFAULT_MAX_PENDING_PINS_PER_AGENT` to avoid colliding with `l3_forwarder::DEFAULT_MAX_PENDING_PER_AGENT`).
- Design choices & remaining boundaries:
  - In `CK03` (`coordinator.rs`), `PinRootOutcome::IdempotentRetry` is the idempotent-success confirmation variant, while `PinRootOutcome::AlreadyPinned` signals a conflict (rollback / delayed duplicate / self-pin).
  - Because `PublishedCheckpoint` fields are `pub` and `TenantId` does not carry an object-store prefix, tenant-prefix authorization and unforgeable publication tokens remain the responsibility of `CK06`/`CK11`.
  - `PinBatcher::enqueue` currently requires `release_posted == true`; `CK11` should drain `flush_pending_releases` before enqueueing if the P2G ring was temporarily full.
  - `CK08` can reuse `ConfirmedPin` (`writer_epoch`, `expected_head`, `identity.manifest_id`), `seed_lineage_head`, and `PinTerminalReason::FencedEpoch` / `HeadMismatch` directly for writer-epoch re-acquisition and lineage fork workflows.

## CK08

_Pending._

## CK09

- Branch: `gemini/CK09-restore`
- Scope:
  - `crates/partition0-io/src/restore.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `Send + Sync`, zero `unsafe`, zero `Cargo.toml`/`Cargo.lock`/`snapfs-core` changes):
    - **Bounded, cycle-free chain walk (`fetch_and_verify_chain`):** Fetches the target manifest (by `ManifestId` + `manifest_prefix` via `publisher::manifest_object_key`, or by `ObjectRef` verifying exact `key`, `len`, and constant-time `BLAKE3-256`) and walks `base` pointers back to a full (`base == None`) manifest. Enforces `BTreeSet<ManifestId>` cycle detection (defense-in-depth alongside content-addressed `BLAKE3-256`), `RestoreConfig::max_chain_len` (default `64`), `MAX_MANIFEST_BYTES` (`4_375_717` B), nonzero `writer_epoch` (`InvalidWriterEpoch`), exact `expected_lineage_id` on the **target** manifest, strictly monotonic `seq` (`parent.seq + 1 == child.seq`), non-decreasing `writer_epoch` within each lineage, and distinct artifact keys (`manifest`/`index`/`packs`).
    - **§6.5 Fork lineage chains:** Across a fork edge (`parent.lineage_id != child.lineage_id`), `writer_epoch` may reset (must remain `>= 1`), and `completed_lineages` rejects lineage ping-pong (`L_a -> L_b -> L_a` -> `LineageMismatch`). Replay uses `snapfs_core::recv_bytes` (`RecvOptions::full` on step 0, `RecvOptions::incremental(prev_id, ...)` on subsequent steps) so §6.5 fork lineage transitions work with zero `snapfs-core` changes. After the final step commits and passes the durable uberblock logical digest check, `AgentBaseState` is populated via `set_from_pin(target_id, final_logical, local_commit_txg, target.lineage_id)` — **handoff for `CK08` (`Fork`):** after opening a forked checkpoint, `CK08` must rebind `AgentBaseState` (`clear_on_branch_switch(new_lineage)` + `set_from_pin(...)`) before sending subsequent incrementals on the new lineage.
    - **Fresh target volume check (`verify_target_volume_empty`):** Verifies `target_io.num_blocks() >= layout.total_blocks()` and scans the primary and mirror uberblock rings (`2 * UBERBLOCK_RING_SLOTS` blocks) for all zeros before Phase 1 downloads or Phase 2 writes. (It does not inspect the intent-log or data regions.)
    - **Two-phase atomic restore with uberblock scrub:**
      - **Phase 1 (pre-verify):** Fetches and verifies every step's `PackIndex` (`<= MAX_PACK_INDEX_BYTES`), exact `manifest.packs` agreement (`PackListMismatch` / `DuplicatePackRef`), lazy one-at-a-time packfiles (`open_verified` + `verify_against_index_pack`), unreferenced pack chunks (`verify_all_chunks`), extent AEAD/MAC tags, `EmptyStream`, `max_stream_bytes`, and `StreamHeader` (`lineage_id`, `target_root_phys`, `target_root_logical`, and `base`) **before** writing any block to `target_io`. Verified streams stay buffered only while aggregate chain stream bytes remain `<= config.max_stream_bytes`; otherwise they are dropped after Phase 1 and reloaded per step in Phase 2.
      - **Phase 2 (apply + scrub):** Replays chronologically via `recv_bytes`. Sets `target_touched = true` immediately before calling `recv_bytes` (including step 0, where a primary uberblock write can succeed before its mirror fails); on **any** Phase 2 or post-apply base-record invariant error while `target_touched == true`, `scrub_uberblock_rings` zeroes both primary and mirror uberblock rings and calls `target_io.flush()` so `Pool::open` returns `Ok(None)` and retry succeeds. If the scrub itself fails, `RestoreError::RollbackCleanupFailed { steps_applied, cleanup_error }` is returned and the target must not be opened.
    - **Local TXG base record:** `BaseRecord::local_txg` is pinned strictly to `RecvSummary::local_commit_txg` (never `sender_txg`), verified after commit with `RestoreError::BaseRecordMismatch` (internal invariants use `RestoreError::InternalInvariant`).
    - **Zeroization scope:** `RestoreConfig::log_key` and transient `dek` use `Zeroizing<[u8; 32]>` (`Debug` redacts `log_key`); reassembled stream and extent scratch buffers use local `ZeroizingBuf` (wiped on drop). `*config.log_key` is copied by value into `Pool::new_empty`, `snapfs-core`'s decoded `StreamRecord` payloads during `recv_bytes` are not scrubbed by this module, and cached packfile bytes are encrypted ciphertext.
  - `crates/partition0-io/src/lib.rs`: Exports `restore` and re-exports its public functions, types, and constants.
  - `crates/partition0-io/tests/restore_integration.rs`: Focused standalone end-to-end tests using real `SnapFs`, `CheckpointStreamer` (`CK05`), `CheckpointPublisher` (`CK06`), and `MockObjectStore` (`CK02`), covering full restore (`local_commit_txg == 1 != sender_txg`), `restore_checkpoint_from_ref` positives/negatives, 4-hop incremental chain (`local_commit_txg == 4 != sender_txg`), Phase 1 failure on step 2 (zero target writes, retry succeeds), Phase 2 reload failure (uberblock rings scrubbed + flushed, retry succeeds), step-0 mirror uberblock and final barrier flush one-shot failures (scrubbed + flushed, retry succeeds), Phase 2 scrub failure (`RollbackCleanupFailed`), §6.5 multi-step fork-lineage chain (`L_parent` ep 5 -> `L_child` ep 1 -> ep 2), lineage ping-pong rejection, LZ4 compressible round-trip & `StreamTooLarge`, shared-packfile cache hit, interleaved multi-pack extent runs (`pack_readers_opened == 3`), referenced-pack `verify_against_index_pack` mismatch, `MAX_MANIFEST_BYTES`, `MAX_PACK_INDEX_BYTES`, `EmptyStream`, exact `TenantMismatch` / `AuthFailed` / `ManifestDigestMismatch` / `TargetDigestMismatch` assertions, and non-empty/undersized target checks.
- Operational contracts & follow-ups (`CK08` / `CK10` / `CK11`):
  - **Power-loss contract (`CK11`):** Because each Phase 2 step commits its own durable TXG, power loss mid-Phase-2 can leave an older checkpoint openable on `target_io`. Callers (`CK11`) must never open a target volume without a completed `RestoreResult`, and must zero both uberblock rings before retrying after power loss.
  - **Fork chain `manifest_prefix` (`CK08`):** Walking ancestor manifests currently assumes a single shared `manifest_prefix` across the chain; cross-prefix forks fail closed with `ObjectStoreError::NotFound`.
  - **Freshness / rollback protection (`CK11`):** This module accepts any authentic manifest ID passing structural/crypto checks; `CK11` must obtain the authoritative pinned head (`expected_head`, min `seq`/`writer_epoch`) from the coordinator.
  - **Bounded `ObjectStore::get_object` (`CK10` hard requirement):** `ObjectStore::get_object` returns an unbounded `Vec<u8>`, so `MAX_MANIFEST_BYTES`, `MAX_PACK_INDEX_BYTES`, and `PACKFILE_MAX_BYTES` are checked after fetch here. `CK10` **must** enforce bounded / size-capped reads inside `get_object`.
  - **Live memory bound & alternating-pack cost:** Lazy pack loading holds at most `1` sealed index (`<= 64 MiB`), `PackfileCache` (`<= max_pack_cache_bytes`, default `32 MiB`), `1` verified `PackfileReader` (`<= 16 MiB`) per contiguous run of extents sharing a `pack_id`, buffered streams (`<= max_stream_bytes`, default `128 MiB`, or 1 step while reloading), plus `snapfs-core`'s decoded records during `recv_bytes`. Alternating extents across multiple packs re-open and re-hash each run (tracked by `RestoreMetrics::pack_readers_opened`).
  - **Stream size unit mismatch:** `CK05` caps staged *compressed* ciphertext at `32 MiB` (with LZ4), while `CK09` caps *uncompressed* raw streams at `128 MiB` (`DEFAULT_MAX_STREAM_BYTES`); `CK11` should align/cap raw stream bytes at publish time.
  - **`ExtentKey` ordering contract:** Restore reassembles extents in lexicographical `ExtentKey` order (`BTreeMap`), relying on `CK05`'s zero-padded `{volume_prefix}/ext-{:08}` keys. Unpadded keys (e.g., `ext-{i}`) sort incorrectly and fail closed during stream decoding/verification.
  - `CheckpointManifest` and `StreamHeader` omit `root_dir_id`; `RestoreConfig::root_dir_id` passes it through to `RecvOptions::root_dir_id` (default `Some(ObjectId::new(1))` matching `SnapFs::format`).



## CK10

_Pending._

## CK11

_Pending._

## CK12

_Pending._

## CK13

_Pending._

## CK30

_Pending._

## KM01

- Branch: `gemini/KM01-boot-identity-report-data`
- Scope:
  - `crates/partition0-io/Cargo.toml`: Added pure-Rust `no_std` crypto deps (`default-features = false`): `sha2 = "0.11"`, `x25519-dalek = "3"` (`static_secrets`, `zeroize`), `ed25519-dalek = "3"` (`zeroize`), and `zeroize = "1"` (`derive`). All build cleanly for `x86_64-unknown-none` with no `getrandom` OS backend and a single shared `curve25519-dalek 5.1` / `sha2 0.11` / `zeroize 1.9` graph.
  - `crates/partition0-io/src/identity.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `Send + Sync`):
    - Reuses `hv_abi::p0::{AttestationProtocolTag, AttestationReq, AttestationRespHeader, ATTESTATION_MAX_PUBKEY_LEN}` directly (`hv-abi` names the protocol tag `AttestationProtocolTag` and request `AttestationReq`, and declares `report_data: [u8; 64]`, `nonce: [u8; 32]`, and `tls_exporter: [u8; 32]` without named length constants; `REPORT_DATA_LEN`, `NONCE_LEN`, and `TLS_EXPORTER_LEN` are compile-time type-checked against those `hv-abi` fields).
    - `EntropySource` trait for injected entropy (no OS RNG dependency).
    - `BootIdentity`: draws a 32-byte master seed, rejects failures and all-zero seeds, derives distinct 32-byte X25519 and Ed25519 seeds via domain-separated SHA-512 (`b"skyuos/p0-boot-identity/v1"`), zeroizes intermediate seeds (`Zeroizing`), and exposes opaque `&HpkeRecipientHandle` and `&SigningKeyHandle` with redacted `Debug` output and no secret getters.
    - `HpkeRecipientHandle`: exposes `public_key()` and `diffie_hellman()` returning zeroizing, `Debug`-redacted `SharedSecretBytes`; rejects RFC 7748 non-contributory low-order peer keys with `IdentityError::DegenerateKey`.
    - `SigningKeyHandle`: exposes `public_key()`, `verify()`, and `sign()` performing **verify-after-sign** (§8.1 DFA mitigation) via `VerifyingKey::verify_strict` before returning any signature (`IdentityError::SigningVerificationFailed` on mismatch).
    - `compute_report_data`, `build_attestation_req`, and `report_data_for_req`: implement exact §8.1 `SHA-512(domain_tag || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk || nonce || tls_exporter)` with `AttestationReq::validate()` enforcement.
    - `AttestationEvidence` (48-byte SHA-384 `LaunchDigest`, `tcb_version`, `smt_enabled`, `debug_enabled`, `report_data`, Ed25519 `signature` over fixed-size domain-separated canonical `signing_payload`), `EvidencePolicy`, `TestEvidenceSigner`, and `TestEvidenceVerifier` enforcing signature authenticity first (via `verify_strict`), then domain tag match (rejecting cross-protocol replay), exact launch digest, `tcb_version >= min_tcb_version`, `!smt_enabled` (`POLICY[SMT] == 0`), `!debug_enabled`, and constant-time `report_data` match.
  - `crates/partition0-io/src/lib.rs`: Exports `identity` and re-exports its public items.
- Design choices & gotchas:
  - `TestEvidenceVerifier::verify` checks the Ed25519 signature before policy fields so tampering with any single field returns `InvalidEvidenceSignature`, while validly signed evidence minted for the other protocol tag (`P0CoordV1` vs `P0KmsV1`) returns `DomainTagMismatch`.
  - Both `x25519_dalek::StaticSecret` and `ed25519_dalek::SigningKey` implement `Drop` + `ZeroizeOnDrop` under the `zeroize` feature, and `SharedSecretBytes` derives `Zeroize` + `ZeroizeOnDrop`.


## KM02

- Branch: `gemini/KM02-mock-kms`
- Scope:
  - `crates/partition0-io/src/mock_kms.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero new Cargo deps, `Send + Sync`):
    - `MockKms` enforcing all §8.1 step 4 checks in strict order:
      1. Evidence verification via `TestEvidenceVerifier` (signature authenticity, exact `AttestationProtocolTag::P0KmsV1` rejecting `"skyuos/p0-coord/v1"` replay, launch digest, `tcb_version >= min_tcb_version`, `POLICY[SMT] == 0`, `!debug_enabled`). `MockKms::new` rejects verifiers configured for any tag other than `P0KmsV1`.
      2. Nonce freshness via `issue_nonce`: rejects unknown nonces, consumed (replayed) nonces, and expired nonces (`now_ns >= expires_at_ns`); matching unexpired nonces are marked consumed immediately upon passing step 2 so replays across attempts fail while bad evidence (step 1) cannot burn a valid nonce.
      3. `REPORT_DATA` recomputation with the KMS server's separately supplied `session_tls_exporter` (never taken from `ReleaseDeksRequest`), verified in constant time against `evidence.report_data`.
      4. Proof of possession: strict Ed25519 verification from the attested `signing_pubkey` over the canonical length-prefixed, domain-separated transcript from `build_pop_transcript` (`b"skyuos/p0-kms-pop/v1"`).
      5. Coordinator-signed `PlacementGrant` (`CoordinatorGrantSigner` with verify-after-sign): checks Ed25519 signature before inspecting fields, validity window (`issued_at_ns <= now_ns < expires_at_ns`), constant-time match of `(target_hpke_pubkey, target_signing_pubkey)`, non-empty/duplicate-free tenant request, and authorization of every requested tenant.
    - All requested tenant DEKs are validated present before sealing any envelope (§8.1 step 5).
    - `seal_dek_for_recipient` and `unwrap_dek_with_handle` implement a mock DHKEM(X25519) + HKDF-SHA512 + Encrypt-then-MAC HMAC-SHA512 envelope (`ReleasedDekEnvelope { enc, tenant_id, key_id, ciphertext, tag }`) compatible with `KM01::HpkeRecipientHandle::diffie_hellman`, using a distinct mock suite ID (`b"skyuos/mock-kms-dhkem-x25519-sha512/v1"`) and returning zeroizing, `Debug`-redacted `PlaintextDek`.
    - Stored DEK material (`StoredDek`), intermediate HMAC/HKDF buffers, and ephemeral sender secrets are zeroized on drop and redacted from `Debug`.
  - `crates/partition0-io/src/lib.rs`: Exports `mock_kms` and re-exports its public items.
- Design choices & gotchas:
  - Kept `Cargo.toml` and `Cargo.lock` untouched by reusing `sha2`, `x25519-dalek`, `ed25519-dalek`, and `zeroize` from `KM01`; `KM03` owns production `aws-lc-rs` HPKE/AEAD unwrapping.
  - Non-empty RFC 4231 HMAC-SHA512 vectors (both standard key and `> 128`-byte key) are verified in unit tests alongside happy-path round-trip and negative tests for every §8.1 step 4 check and envelope field tamper.
  - Each DEK envelope in a multi-tenant release draws its own fresh ephemeral X25519 key pair.

## KM03

_Pending._

## LX17

- Branch: `gemini/LX17-checkpoint-doorbell`
- Scope (`#![no_std]`, `#![forbid(unsafe_code)]`, zero `unsafe`, zero `Cargo.toml`/`Cargo.lock` changes; `crates/ostd-hv/src/bin/agent-kernel.rs` unchanged because it calls `linux_abi::agent_kernel::run_agent_kernel_with`):
  - `crates/linux-abi/src/agent_kernel.rs`:
    - Added `lineage_id: [u8; SNAP_LINEAGE_ID_LEN]` and `snap_boot_nonce: Option<u32>` to `AgentKernelConfig` (defaulting to `[0; 16]` and `None` -> fresh per-boot `u32` nonce drawn from `EntropySource` during `AgentKernel::boot` in read-write mode only; skipped in read-only mode).
    - In read-write mode, `AgentKernel::boot` attaches a `snapfs_core::CheckpointStep` seeded via `boot_hold_id_seed_with_nonce(snap_boot_nonce)` (honoring `BootInfo::hold_reserve_blocks` when nonzero, or default 10%-of-data-region cap when zero) so non-doorbell commits (`fsync`/`sync`) and write-path `NoSpace` reclaim also route through active send holds.
    - Added `EventLatchingFrame<'a, F>` wrapping `&mut self.frame` across `step_task` and `resume_pending_syscall` chunked copies so every in-syscall preempt-point `take_pending_events()` call latches drained bits into `AgentKernel::deferred_events` instead of dropping edge-triggered `EV_SNAP_DOORBELL`. Both `step_task` (on every outcome) and `Scheduler::idle_step` (`IdleResult::Woken`) service latched `EventMask::SNAP_DOORBELL` and flush non-doorbell `SnapRevoke` notices.
    - Added `SnapDoorbellReport`, `AgentKernel::service_snap_doorbell`, `pending_snap_revokes_len`, `has_pending_snap_ack`, `total_revokes_dropped`, and `last_snap_report`:
      - Tracks guest-owned ring cursors (`G2P.head`, `P2G.tail`) in private shadows (`g2p_head_shadow`, `p2g_tail_shadow`) initialized lazily on first access; ignores hostile host mutations to `G2P.head`.
      - Drains `SNAP_CTRL_P2G_RING` from a private 4 KiB stack copy of `SNAP_CTRL_P2G_DATA` (§3.2), checking wrapping occupancy (`head.wrapping_sub(tail) <= 128`, failing closed without mutating `tail` or holds on corrupt cursors or undersized DMA), advancing `tail` past malformed records without corrupting holds, and ignoring unknown/stale-nonce/duplicate `hold_id`s idempotently. Any drain error sets `p2g_ring_error = true`, logs a diagnostic to `CONSOLE_RING`, and emits `SnapAck::skipped` instead of committing over a possibly lost release.
      - On `checkpoint_for_send` `Err`, logs a diagnostic to `CONSOLE_RING`, collects stranded `fs` revokes, and emits `SnapAck::skipped` so Partition 0 does not hang waiting for an ack.
      - When `SNAP_CTRL_P2G_RING` drained one or more `SnapRelease` entries on a clean pool (`!pool.is_dirty()`), emits `SnapAck::skipped(lineage_id)` instead of re-holding the same clean uberblock.
      - In read-only mode (`read_only == true`), no `CheckpointStep` is attached and the block device is never written; `SNAP_CTRL_P2G_RING` is still drained cleanly (ignoring valid releases, counting malformed slots fail-closed) and `SnapAck::skipped(lineage_id)` is published via `VerifiedFrame::ack_snapshot_commit`.
      - Buffers `SnapRevoke` notices in a unified bounded FIFO (`MAX_PENDING_SNAP_REVOKES = 128`, counting overflow in `revokes_dropped` / `total_revokes_dropped`) and always flushes queued revocations into `SNAP_CTRL_G2P_RING` as 128 B zero-padded slots (`encode_g2p_revoke_slot`) **before** any `SnapAck` (`reserve = 0`). Both fresh-ack and `pending_snap_ack` retry paths defer `SnapAck` whenever `!pending_snap_revokes.is_empty()` or `frame.ack_snapshot_commit` returns `FrameError::InvalidState`.
      - On guaranteed pre-advance publish errors (`InvalidRecord`, `OutOfBounds`, `Unaligned`), cancels any newly created hold via `CheckpointStep::cancel_hold` and logs to `CONSOLE_RING` without re-queuing. On potentially post-advance hypercall errors (`Hypercall(_)`, `NoMemory`, `Fault`, `InvalidRange`, `InvalidAsid`), logs to `CONSOLE_RING` without canceling the hold or re-queuing the ack (advancing `g2p_head_shadow` only if shared `head` stepped by exactly `+1`).
    - Added 14 unit tests covering rw commit/hold/ack, 2-hold `MAX_SEND_HOLDS` skip cap, read-only with release + malformed slot, read-only with empty P2G + zero nonce entropy, `SnapRelease` apply/duplicate/stale-nonce/malformed/corrupt-cursor + exact 128-slot full ring, `P2G` (> 128) & `G2P` (> 32) wrap-around across `u32::MAX`, `SnapRevoke` (`ReserveExceeded`) ordering + `G2P` tail backpressure, genuine `idle_step` wakeup (injected inside `halt_until_event`), 1-free-slot revoke-before-deferred-ack ordering, `pending_snap_ack` retry deferral behind newly queued revokes, in-syscall `getrandom(200_000)` preempt-point retention, `ack_snapshot_commit` retry/cancel/post-advance policy, private shadow cursor tamper resistance + corrupt `G2P` tail, and revoke queue overflow counting + `VolumeFailed` `Skipped`/diagnostic + dirty-pool release & `wall_clock_ns` timestamp.
- Limitations & follow-ups:
  - **Shipped ELF lineage (`IT02`/`IT06`):** `crates/ostd-hv/src/bin/agent-kernel.rs` still passes `AgentKernelConfig::default()` (`lineage_id = [0; 16]`), which `partition0-io/src/streamer.rs` rejects with `LineageMismatch`. The shipped binary is therefore **not** yet functional end-to-end against `streamer.rs` until `BootInfo` plumbs the real lineage ID.
  - **Single `EV_SNAP_DOORBELL` bit (§6.3):** Because there is no separate P2G "checkpoint tick" record or event bit, only the clean-pool release ping-pong loop is prevented. Dirty-pool release doorbells still trigger a TXG commit/hold/`Committed` ack, and a checkpoint tick coalesced with a release on a clean pool emits `Skipped`.
  - **`frame_api::VerifiedFrame` gaps:** `VerifiedFrame` exposes neither a revoke-only notify hypercall (`HvCall::SnapCommitAck` is reserved for `SnapAck`) nor `renotify_snapshot_commit` for post-advance hypercall errors; Partition 0 observes non-doorbell `SnapRevoke` slots when polling `SNAP_CTRL_G2P_RING` or on the next `SnapAck`.



## IT06

_Pending._
