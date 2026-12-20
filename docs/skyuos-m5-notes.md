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

_Pending._

## CK05

_Pending._

## CK06

_Pending._

## CK07

_Pending._

## CK08

_Pending._

## CK09

_Pending._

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

_Pending._

## KM03

_Pending._

## LX17

_Pending._

## IT06

_Pending._
