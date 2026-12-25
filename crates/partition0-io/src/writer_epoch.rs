//! Writer-epoch acquisition, read-only non-head inspection, and lineage fork
//! workflows (`CK08`).
//!
//! **Wiring status:** Library-only / currently unwired. No non-test caller
//! exists in the workspace yet; `CK11` wires these helpers into the Partition 0
//! runtime loop, and `CK12`/`CK13` provide attested coordinator transport
//! bound to `"skyuos/p0-coord/v1"`.
//!
//! Implements the client-side contract of `docs/skyuos-design.md` §6.5 & §6.6:
//! - **Signed coordinator requests:** Every `AcquireWriter` and `Fork` call
//!   builds a canonical, length-prefixed, domain-separated request envelope
//!   ([`COORD_REQ_DOMAIN`] = `b"skyuos/p0-coord-req/v1"`), signs it via
//!   `KM01`'s [`SigningKeyHandle::sign`] (verify-after-sign), and strictly
//!   verifies it via `ed25519_dalek::VerifyingKey::verify_strict`
//!   ([`verify_signed_request`]) before issuing the RPC.
//! - **Resume-at-head (`AcquireWriter`):** [`acquire_writer_on_resume`] takes
//!   `Option<&CheckpointManifest>`, validates it and derives `(manifest_id, seq)`
//!   via [`CheckpointManifest::encode_with_id`] before signing or calling the
//!   coordinator, fences any previous writer, and returns a non-`Clone`
//!   [`WriterLease`]. Attempting to resume at a non-head manifest returns
//!   [`CoordinatorError::HeadMismatch`] without fencing the active writer.
//!   Dropped replies ([`CoordinatorError::ReplyDropped`]) are recovered via
//!   [`Coordinator::get_lineage`] only if our `InstanceKey` owns the advanced
//!   epoch at `expected_head` (failing closed if a foreign writer won or the
//!   epoch did not advance).
//! - **Read-only non-head open (§6.6):** [`open_readonly`] validates manifest
//!   membership via [`Coordinator::get_lineage`] without calling
//!   `acquire_writer` or `fork`, leaving the active writer untouched. The
//!   returned [`ReadOnlyCheckpoint`] structurally cannot produce a
//!   [`WriterLease`] or enqueue into [`PinBatcher`].
//! - **Lineage `Fork`:** [`fork_from_checkpoint`] takes `&CheckpointManifest`,
//!   validates it and derives `(manifest_id, seq)` via
//!   [`CheckpointManifest::encode_with_id`] before signing or calling the
//!   coordinator, creates a new lineage at `writer_epoch = 1` with
//!   `head = Some(forked_manifest_id)`, leaves the parent lineage untouched,
//!   and recovers dropped replies via `get_lineage` only if our key owns the
//!   exact `(epoch = 1, head = Some(forked_manifest_id))` state.
//!   [`rebind_base_state_for_fork`], [`rebind_pin_batcher_for_fork`], and
//!   [`rebind_streamer_for_fork`] rebind local state so the first forked
//!   checkpoint pins with `expected_head = Some(forked_manifest_id)`,
//!   `base = Some(forked_manifest_id)`, `seq = forked_seq + 1`, and
//!   `writer_epoch = 1` (aligned with §6.5, `CK07`, and `CK09`).
//!
//! **Local-vs-wire signing honesty:** Because the current [`Coordinator`]
//! trait accepts `&CoordinatorSession` rather than a raw wire envelope,
//! [`acquire_writer_on_resume`] and [`fork_from_checkpoint`] verify the signed
//! envelope locally before invoking the trait; `CK12`/`CK13` will carry the
//! signed request over the attested `"skyuos/p0-coord/v1"` transport.

use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{CheckpointManifest, ManifestError, ManifestId, DIGEST_128_LEN};
use ed25519_dalek::{Signature, VerifyingKey};
use snapfs_core::{AgentBaseState, BaseRecordError, BlkPtr, Txg};

use crate::coordinator::{
    Coordinator, CoordinatorError, CoordinatorSession, InstanceKey, LineageId,
};
use crate::identity::{
    BootIdentity, IdentityError, SigningKeyHandle, ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN,
};
use crate::l3_forwarder::AgentId;
use crate::pin_batcher::PinBatcher;
use crate::streamer::{CheckpointStreamer, StreamerError};

/// Domain-separation prefix for canonical signed coordinator request envelopes.
pub const COORD_REQ_DOMAIN: &[u8] = b"skyuos/p0-coord-req/v1";

/// Byte length of [`COORD_REQ_DOMAIN`].
pub const COORD_REQ_DOMAIN_LEN: usize = COORD_REQ_DOMAIN.len();

/// Canonical operation tag for [`CoordinatorRequest::AcquireWriter`].
pub const COORD_OP_ACQUIRE_WRITER: u8 = 1;

/// Canonical operation tag for [`CoordinatorRequest::Fork`].
pub const COORD_OP_FORK: u8 = 2;

/// Mutating coordinator request payload covered by [`SignedCoordinatorRequest`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorRequest {
    /// Request to acquire the fencing writer epoch for `lineage_id` at `expected_head`.
    AcquireWriter {
        /// Target single-writer lineage identifier.
        lineage_id: LineageId,
        /// Expected current lineage head (`None` only when creating a new lineage).
        expected_head: Option<ManifestId>,
    },
    /// Request to fork `new_lineage_id` from `forked_manifest` in `parent_lineage`.
    Fork {
        /// Existing parent lineage whose pinned history contains `forked_manifest`.
        parent_lineage: LineageId,
        /// Manifest in `parent_lineage`'s history that seeds the child lineage head.
        forked_manifest: ManifestId,
        /// Fresh identifier for the forked child lineage.
        new_lineage_id: LineageId,
    },
}

impl CoordinatorRequest {
    /// Returns the canonical wire operation tag for this request variant.
    #[inline]
    #[must_use]
    pub const fn op_tag(&self) -> u8 {
        match self {
            Self::AcquireWriter { .. } => COORD_OP_ACQUIRE_WRITER,
            Self::Fork { .. } => COORD_OP_FORK,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::AcquireWriter {
                lineage_id,
                expected_head,
            } => {
                out.extend_from_slice(lineage_id);
                match expected_head {
                    None => out.push(0),
                    Some(manifest_id) => {
                        out.push(1);
                        out.extend_from_slice(manifest_id.as_bytes());
                    }
                }
            }
            Self::Fork {
                parent_lineage,
                forked_manifest,
                new_lineage_id,
            } => {
                out.extend_from_slice(parent_lineage);
                out.extend_from_slice(forked_manifest.as_bytes());
                out.extend_from_slice(new_lineage_id);
            }
        }
    }
}

/// Signed, domain-separated coordinator request envelope.
///
/// The canonical signed byte string is:
/// `u32_le(domain.len()) || domain || op_tag || u32_le(signer_key.len()) || signer_key || request_body`.
///
/// Fields are public so callers and verifiers can inspect or tamper-test every
/// envelope field directly; private signing keys are never stored here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCoordinatorRequest {
    /// Protocol domain tag (must equal [`COORD_REQ_DOMAIN`]).
    pub domain: [u8; COORD_REQ_DOMAIN_LEN],
    /// Canonical operation tag (must equal `request.op_tag()`).
    pub op_tag: u8,
    /// Structured request payload.
    pub request: CoordinatorRequest,
    /// Signer's 32-byte Ed25519 public key as an [`InstanceKey`].
    pub signer_key: InstanceKey,
    /// Ed25519 signature over [`Self::canonical_payload`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl SignedCoordinatorRequest {
    /// Returns the exact canonical byte string covered by [`Self::signature`].
    #[must_use]
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + COORD_REQ_DOMAIN_LEN + 1 + 4 + self.signer_key.len() + 16 + 32 + 16,
        );
        let domain_len = self.domain.len() as u32;
        out.extend_from_slice(&domain_len.to_le_bytes());
        out.extend_from_slice(&self.domain);
        out.push(self.op_tag);
        let key_len = self.signer_key.len() as u32;
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(self.signer_key.as_bytes());
        self.request.encode_into(&mut out);
        out
    }
}

/// Specific reason a [`CoordinatorError::ReplyDropped`] recovery check failed closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryFailureReason {
    /// `get_lineage` returned `None` after a dropped reply.
    LineageMissing,
    /// `get_lineage` returned a snapshot for a different lineage identifier.
    LineageIdMismatch,
    /// Another instance key owns the lineage epoch after the dropped reply.
    ForeignWriterWon {
        /// Epoch currently observed on the coordinator.
        current_epoch: u64,
    },
    /// The lineage head observed after the dropped reply did not match the requested head.
    HeadChanged {
        /// Expected head from the request.
        expected: Option<ManifestId>,
        /// Actual head observed via `get_lineage`.
        actual: Option<ManifestId>,
    },
    /// `AcquireWriter` did not advance `writer_epoch` strictly above the pre-RPC epoch.
    EpochDidNotAdvance {
        /// Epoch observed prior to the RPC (or `0` if newly created).
        prior_epoch: u64,
        /// Epoch observed after the RPC.
        observed_epoch: u64,
    },
    /// `Fork` lineage was not observed at the required initial epoch (`1`).
    UnexpectedForkEpoch {
        /// Expected epoch (`1`).
        expected: u64,
        /// Actual epoch observed on the coordinator.
        actual: u64,
    },
}

impl fmt::Display for RecoveryFailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineageMissing => f.write_str("lineage missing after dropped reply"),
            Self::LineageIdMismatch => f.write_str("snapshot lineage id mismatch"),
            Self::ForeignWriterWon { current_epoch } => {
                write!(
                    f,
                    "foreign writer owns epoch {current_epoch} after dropped reply"
                )
            }
            Self::HeadChanged { .. } => f.write_str("lineage head changed after dropped reply"),
            Self::EpochDidNotAdvance {
                prior_epoch,
                observed_epoch,
            } => write!(
                f,
                "writer epoch did not advance (prior {prior_epoch}, observed {observed_epoch})"
            ),
            Self::UnexpectedForkEpoch { expected, actual } => write!(
                f,
                "unexpected fork writer epoch (expected {expected}, got {actual})"
            ),
        }
    }
}

/// Errors returned by `CK08` request signing, verification, writer acquisition,
/// read-only opening, forking, and rebinding helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WriterEpochError {
    /// Signer key could not be converted to a valid 32-byte Ed25519 [`InstanceKey`].
    InvalidSignerKey,
    /// `SignedCoordinatorRequest::signer_key` did not match the expected instance key.
    SignerKeyMismatch,
    /// `SignedCoordinatorRequest::domain` did not equal [`COORD_REQ_DOMAIN`].
    DomainMismatch,
    /// `SignedCoordinatorRequest::op_tag` did not match `request.op_tag()`.
    OpTagMismatch,
    /// Strict Ed25519 signature verification failed.
    InvalidSignature,
    /// Underlying `KM01` signing or verification error.
    Identity(IdentityError),
    /// Underlying [`Coordinator`] RPC error.
    Coordinator(CoordinatorError),
    /// Canonical [`CheckpointManifest`] validation or encoding failed.
    Manifest(ManifestError),
    /// Supplied [`CheckpointManifest`] belonged to a different lineage than requested.
    ManifestLineageMismatch {
        /// Lineage ID passed to `acquire_writer_on_resume` or `fork_from_checkpoint`.
        expected: LineageId,
        /// Lineage ID recorded inside the manifest.
        actual: LineageId,
    },
    /// `Fork` targeted the same lineage ID as its parent.
    InvalidForkTarget,
    /// `Coordinator::fork` returned an epoch other than `1`.
    UnexpectedForkEpoch {
        /// Expected initial fork epoch (`1`).
        expected: u64,
        /// Actual epoch returned by the coordinator.
        actual: u64,
    },
    /// `ReplyDropped` recovery check failed closed.
    RecoveryFailed {
        /// Specific verification failure encountered during recovery.
        reason: RecoveryFailureReason,
    },
    /// Attempted a fork rebind helper with a [`WriterLease`] lacking a head manifest/seq.
    MissingForkHead,
    /// `snapfs_core::AgentBaseState::set_from_pin` rejected the rebind.
    BaseRecord(BaseRecordError),
    /// `CheckpointStreamer` rejected the fork rebind.
    Streamer(StreamerError),
}

impl fmt::Display for WriterEpochError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignerKey => f.write_str("invalid 32-byte Ed25519 signer key"),
            Self::SignerKeyMismatch => f.write_str("signed request signer key mismatch"),
            Self::DomainMismatch => f.write_str("signed request domain mismatch"),
            Self::OpTagMismatch => f.write_str("signed request operation tag mismatch"),
            Self::InvalidSignature => f.write_str("invalid signed request Ed25519 signature"),
            Self::Identity(err) => write!(f, "identity error: {err}"),
            Self::Coordinator(err) => write!(f, "coordinator error: {err}"),
            Self::Manifest(err) => write!(f, "manifest error: {err}"),
            Self::ManifestLineageMismatch { .. } => {
                f.write_str("manifest lineage_id does not match requested lineage")
            }
            Self::InvalidForkTarget => f.write_str("fork new_lineage_id must differ from parent"),
            Self::UnexpectedForkEpoch { expected, actual } => write!(
                f,
                "fork returned unexpected writer epoch (expected {expected}, got {actual})"
            ),
            Self::RecoveryFailed { reason } => {
                write!(f, "dropped-reply recovery failed closed: {reason}")
            }
            Self::MissingForkHead => {
                f.write_str("writer lease does not carry a forked head manifest and sequence")
            }
            Self::BaseRecord(err) => write!(f, "base record error: {err}"),
            Self::Streamer(err) => write!(f, "streamer error: {err}"),
        }
    }
}

impl core::error::Error for WriterEpochError {}

impl From<IdentityError> for WriterEpochError {
    #[inline]
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl From<CoordinatorError> for WriterEpochError {
    #[inline]
    fn from(err: CoordinatorError) -> Self {
        Self::Coordinator(err)
    }
}

impl From<ManifestError> for WriterEpochError {
    #[inline]
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<BaseRecordError> for WriterEpochError {
    #[inline]
    fn from(err: BaseRecordError) -> Self {
        Self::BaseRecord(err)
    }
}

impl From<StreamerError> for WriterEpochError {
    #[inline]
    fn from(err: StreamerError) -> Self {
        Self::Streamer(err)
    }
}

/// Non-`Clone` capability representing a fencing writer epoch granted by
/// [`Coordinator::acquire_writer`] or [`Coordinator::fork`] (§6.5, §6.6).
///
/// Intentionally does not implement `Clone` or `Copy` so a lease cannot be
/// duplicated accidentally within Partition 0. Holds only public lineage and
/// instance-key metadata (no private signing material).
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct WriterLease {
    lineage_id: LineageId,
    writer_epoch: u64,
    head: Option<ManifestId>,
    head_seq: Option<u64>,
    instance_key: InstanceKey,
}

impl WriterLease {
    /// Returns the lineage identifier covered by this lease.
    #[inline]
    #[must_use]
    pub const fn lineage_id(&self) -> LineageId {
        self.lineage_id
    }

    /// Returns the fencing writer epoch (`>= 1`; `1` for a newly created or forked lineage).
    #[inline]
    #[must_use]
    pub const fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    /// Returns the lineage head confirmed when this lease was acquired, or `None`
    /// for a brand-new empty lineage.
    #[inline]
    #[must_use]
    pub const fn head(&self) -> Option<ManifestId> {
        self.head
    }

    /// Returns the manifest sequence number corresponding to [`Self::head`], if any.
    #[inline]
    #[must_use]
    pub const fn head_seq(&self) -> Option<u64> {
        self.head_seq
    }

    /// Returns the [`InstanceKey`] bound to [`Self::writer_epoch`].
    #[inline]
    #[must_use]
    pub const fn instance_key(&self) -> &InstanceKey {
        &self.instance_key
    }

    /// Seeds `batcher`'s lineage head tracker with this lease's `(head, head_seq)`
    /// when resuming or forking a non-empty lineage.
    ///
    /// Returns `true` if a head was seeded, or `false` if this lease represents
    /// a brand-new empty lineage (`head == None`).
    pub fn seed_pin_batcher(&self, batcher: &mut PinBatcher) -> bool {
        if let (Some(head), Some(seq)) = (self.head, self.head_seq) {
            batcher.seed_lineage_head(self.lineage_id, head, seq);
            true
        } else {
            false
        }
    }
}

/// Read-only inspection handle for a pinned checkpoint (§6.6).
///
/// Returned by [`open_readonly`]. Structurally **cannot** be converted into a
/// [`WriterLease`], cannot produce a `PinRootEntry`, and cannot enqueue into
/// [`PinBatcher`]. `observed_head` and `observed_epoch` are point-in-time
/// observations and carry zero write authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOnlyCheckpoint {
    lineage_id: LineageId,
    manifest_id: ManifestId,
    observed_head: Option<ManifestId>,
    observed_epoch: u64,
    is_head: bool,
}

impl ReadOnlyCheckpoint {
    /// Returns the lineage whose pinned history contains [`Self::manifest_id`].
    #[inline]
    #[must_use]
    pub const fn lineage_id(&self) -> LineageId {
        self.lineage_id
    }

    /// Returns the opened checkpoint's [`ManifestId`].
    #[inline]
    #[must_use]
    pub const fn manifest_id(&self) -> ManifestId {
        self.manifest_id
    }

    /// Returns the lineage head observed at read-only open time.
    #[inline]
    #[must_use]
    pub const fn observed_head(&self) -> Option<ManifestId> {
        self.observed_head
    }

    /// Returns the writer epoch observed at read-only open time (informational only).
    #[inline]
    #[must_use]
    pub const fn observed_epoch(&self) -> u64 {
        self.observed_epoch
    }

    /// Returns `true` if [`Self::manifest_id`] was the lineage head at open time.
    #[inline]
    #[must_use]
    pub const fn is_head(&self) -> bool {
        self.is_head
    }
}

/// Derives a [`CoordinatorSession`] bound to `signing_key`'s 32-byte Ed25519 public key.
pub fn session_from_signing_key(
    signing_key: &SigningKeyHandle,
) -> Result<CoordinatorSession, WriterEpochError> {
    let instance_key = InstanceKey::new(signing_key.public_key())?;
    Ok(CoordinatorSession::new(instance_key))
}

/// Derives a [`CoordinatorSession`] from a Partition 0 [`BootIdentity`]'s signing key.
pub fn session_from_identity(
    identity: &BootIdentity,
) -> Result<CoordinatorSession, WriterEpochError> {
    session_from_signing_key(identity.signing_key())
}

/// Signs a [`CoordinatorRequest`] using `signing_key` (with `KM01` verify-after-sign)
/// under [`COORD_REQ_DOMAIN`].
pub fn sign_coordinator_request(
    signing_key: &SigningKeyHandle,
    request: CoordinatorRequest,
) -> Result<SignedCoordinatorRequest, WriterEpochError> {
    let signer_key = InstanceKey::new(signing_key.public_key())?;
    let mut domain = [0u8; COORD_REQ_DOMAIN_LEN];
    domain.copy_from_slice(COORD_REQ_DOMAIN);

    let mut signed = SignedCoordinatorRequest {
        domain,
        op_tag: request.op_tag(),
        request,
        signer_key,
        signature: [0u8; ED25519_SIGNATURE_LEN],
    };
    let payload = signed.canonical_payload();
    signed.signature = signing_key.sign(&payload)?;
    Ok(signed)
}

/// Strictly verifies a [`SignedCoordinatorRequest`] against `expected_signer`.
///
/// Verification runs `ed25519_dalek::VerifyingKey::verify_strict` over the
/// canonical domain-separated payload before inspecting domain, operation tag,
/// or signer identity, so any single-field tamper reports
/// [`WriterEpochError::InvalidSignature`], while validly signed cross-domain,
/// cross-op, or wrong-key requests report their specific mismatch errors.
pub fn verify_signed_request(
    signed: &SignedCoordinatorRequest,
    expected_signer: &InstanceKey,
) -> Result<(), WriterEpochError> {
    let raw_key: [u8; ED25519_PUBKEY_LEN] = signed
        .signer_key
        .as_bytes()
        .try_into()
        .map_err(|_| WriterEpochError::InvalidSignerKey)?;
    let vk = VerifyingKey::from_bytes(&raw_key).map_err(|_| WriterEpochError::InvalidSignerKey)?;
    let payload = signed.canonical_payload();
    let sig = Signature::from_bytes(&signed.signature);
    vk.verify_strict(&payload, &sig)
        .map_err(|_| WriterEpochError::InvalidSignature)?;

    if !ct_eq(&signed.domain, COORD_REQ_DOMAIN) {
        return Err(WriterEpochError::DomainMismatch);
    }
    if signed.op_tag != signed.request.op_tag() {
        return Err(WriterEpochError::OpTagMismatch);
    }
    if !ct_eq(signed.signer_key.as_bytes(), expected_signer.as_bytes()) {
        return Err(WriterEpochError::SignerKeyMismatch);
    }
    Ok(())
}

fn validate_manifest_and_id(
    manifest: &CheckpointManifest,
) -> Result<(ManifestId, u64), WriterEpochError> {
    if manifest.writer_epoch == 0 {
        return Err(WriterEpochError::Coordinator(
            CoordinatorError::InvalidEpoch,
        ));
    }
    let (_, manifest_id) = manifest.encode_with_id()?;
    Ok((manifest_id, manifest.seq))
}

fn verify_checkpoint_manifest(
    manifest: &CheckpointManifest,
    expected_lineage: LineageId,
) -> Result<(ManifestId, u64), WriterEpochError> {
    if manifest.lineage_id != expected_lineage {
        return Err(WriterEpochError::ManifestLineageMismatch {
            expected: expected_lineage,
            actual: manifest.lineage_id,
        });
    }
    validate_manifest_and_id(manifest)
}

/// Acquires a fencing writer epoch for `lineage_id` at `expected_head` on resume (§6.5).
///
/// - When `expected_head` is `Some(manifest)`, validates `manifest` strictly
///   (nonzero `writer_epoch` and canonical [`CheckpointManifest::encode_with_id`])
///   and derives both `ManifestId` and `seq` from it **before** signing or
///   calling [`Coordinator::acquire_writer`]. Callers cannot supply a
///   mismatched `(ManifestId, seq)` pair.
/// - Enforces `manifest.lineage_id == lineage_id`, **except** for the exact
///   un-advanced fork-root state where the child lineage's coordinator snapshot
///   has `head == Some(manifest_id)` and `pinned_history == [manifest_id]`
///   (allowing crash-after-fork recovery before the first child manifest is
///   pinned). Every other cross-lineage manifest fails closed with
///   [`WriterEpochError::ManifestLineageMismatch`] before any RPC.
/// - Signs and strictly verifies a canonical `AcquireWriter` envelope before
///   calling [`Coordinator::acquire_writer`].
/// - Rejects non-head `expected_head` with
///   [`WriterEpochError::Coordinator`]`(`[`CoordinatorError::HeadMismatch`]`)`
///   without fencing the active writer.
/// - Recovers from [`CoordinatorError::ReplyDropped`] by reading
///   [`Coordinator::get_lineage`] and verifying our `instance_key` owns an
///   epoch strictly greater than the pre-RPC epoch (or `1` on initial creation)
///   at `expected_head`; fails closed otherwise.
pub fn acquire_writer_on_resume(
    coordinator: &mut dyn Coordinator,
    signing_key: &SigningKeyHandle,
    lineage_id: LineageId,
    expected_head: Option<&CheckpointManifest>,
) -> Result<WriterLease, WriterEpochError> {
    // Read-only observation prior to the RPC serves both fork-root validation
    // and dropped-reply recovery (confirming the epoch strictly advanced).
    let prior_snapshot = coordinator.get_lineage(lineage_id);

    let (expected_head_id, expected_head_seq) = match expected_head {
        None => (None, None),
        Some(manifest) => {
            let (id, seq) = validate_manifest_and_id(manifest)?;
            let is_unadvanced_fork_root = manifest.lineage_id != lineage_id
                && prior_snapshot.as_ref().is_some_and(|snap| {
                    snap.lineage_id == lineage_id
                        && snap.head == Some(id)
                        && snap.pinned_history.as_slice() == [id]
                });
            if manifest.lineage_id != lineage_id && !is_unadvanced_fork_root {
                return Err(WriterEpochError::ManifestLineageMismatch {
                    expected: lineage_id,
                    actual: manifest.lineage_id,
                });
            }
            (Some(id), Some(seq))
        }
    };

    let session = session_from_signing_key(signing_key)?;
    let instance_key = *session.instance_key();

    let signed = sign_coordinator_request(
        signing_key,
        CoordinatorRequest::AcquireWriter {
            lineage_id,
            expected_head: expected_head_id,
        },
    )?;
    verify_signed_request(&signed, &instance_key)?;

    let prior_epoch = prior_snapshot.map(|snap| snap.writer_epoch);

    let writer_epoch = match coordinator.acquire_writer(&session, lineage_id, expected_head_id) {
        Ok(epoch) => {
            if epoch == 0 {
                return Err(WriterEpochError::Coordinator(
                    CoordinatorError::InvalidEpoch,
                ));
            }
            if let Some(prior) = prior_epoch {
                if epoch <= prior {
                    return Err(WriterEpochError::RecoveryFailed {
                        reason: RecoveryFailureReason::EpochDidNotAdvance {
                            prior_epoch: prior,
                            observed_epoch: epoch,
                        },
                    });
                }
            }
            epoch
        }
        Err(CoordinatorError::ReplyDropped) => recover_acquire_writer_after_dropped_reply(
            coordinator,
            lineage_id,
            expected_head_id,
            &instance_key,
            prior_epoch,
        )?,
        Err(err) => return Err(WriterEpochError::Coordinator(err)),
    };

    Ok(WriterLease {
        lineage_id,
        writer_epoch,
        head: expected_head_id,
        head_seq: expected_head_seq,
        instance_key,
    })
}

/// Opens a pinned checkpoint (head or non-head) for read-only inspection (§6.6).
///
/// Queries only [`Coordinator::get_lineage`]; never calls `acquire_writer` or
/// `fork`, never bumps `writer_epoch`, and never fences the active writer.
pub fn open_readonly(
    coordinator: &dyn Coordinator,
    lineage_id: LineageId,
    manifest_id: ManifestId,
) -> Result<ReadOnlyCheckpoint, WriterEpochError> {
    let snapshot = coordinator
        .get_lineage(lineage_id)
        .ok_or(WriterEpochError::Coordinator(
            CoordinatorError::UnknownLineage,
        ))?;
    if !snapshot.pinned_history.contains(&manifest_id) {
        return Err(WriterEpochError::Coordinator(
            CoordinatorError::ManifestNotInHistory,
        ));
    }
    Ok(ReadOnlyCheckpoint {
        lineage_id,
        manifest_id,
        observed_head: snapshot.head,
        observed_epoch: snapshot.writer_epoch,
        is_head: snapshot.head == Some(manifest_id),
    })
}

/// Forks `new_lineage_id` from `forked_manifest` in `parent_lineage`'s history (§6.5).
///
/// - Validates `forked_manifest` strictly (`lineage_id == parent_lineage`,
///   nonzero `writer_epoch`, and canonical [`CheckpointManifest::encode_with_id`])
///   and derives both `ManifestId` and `seq` from it **before** signing or
///   calling [`Coordinator::fork`]. Callers cannot supply a mismatched
///   `(ManifestId, seq)` pair.
/// - Signs and strictly verifies a canonical `Fork` envelope before calling
///   [`Coordinator::fork`].
/// - Leaves `parent_lineage` untouched and returns a non-`Clone` [`WriterLease`]
///   at `writer_epoch = 1` with `head = Some(forked_manifest_id)` and
///   `head_seq = Some(forked_manifest.seq)`.
/// - Recovers from [`CoordinatorError::ReplyDropped`] by reading
///   [`Coordinator::get_lineage`] and verifying `epoch == 1`,
///   `head == Some(forked_manifest_id)`, `pinned_history == [forked_manifest_id]`,
///   and `bound_key == instance_key`; fails closed if a foreign key owns
///   `new_lineage_id`.
pub fn fork_from_checkpoint(
    coordinator: &mut dyn Coordinator,
    signing_key: &SigningKeyHandle,
    parent_lineage: LineageId,
    forked_manifest: &CheckpointManifest,
    new_lineage_id: LineageId,
) -> Result<WriterLease, WriterEpochError> {
    if new_lineage_id == parent_lineage {
        return Err(WriterEpochError::InvalidForkTarget);
    }

    let (forked_manifest_id, forked_seq) =
        verify_checkpoint_manifest(forked_manifest, parent_lineage)?;

    let session = session_from_signing_key(signing_key)?;
    let instance_key = *session.instance_key();

    let signed = sign_coordinator_request(
        signing_key,
        CoordinatorRequest::Fork {
            parent_lineage,
            forked_manifest: forked_manifest_id,
            new_lineage_id,
        },
    )?;
    verify_signed_request(&signed, &instance_key)?;

    let writer_epoch =
        match coordinator.fork(&session, parent_lineage, forked_manifest_id, new_lineage_id) {
            Ok(epoch) => {
                if epoch != 1 {
                    return Err(WriterEpochError::UnexpectedForkEpoch {
                        expected: 1,
                        actual: epoch,
                    });
                }
                epoch
            }
            Err(CoordinatorError::ReplyDropped) => recover_fork_after_dropped_reply(
                coordinator,
                new_lineage_id,
                forked_manifest_id,
                &instance_key,
            )?,
            Err(err) => return Err(WriterEpochError::Coordinator(err)),
        };

    Ok(WriterLease {
        lineage_id: new_lineage_id,
        writer_epoch,
        head: Some(forked_manifest_id),
        head_seq: Some(forked_seq),
        instance_key,
    })
}

/// Rebinds an `AgentBaseState` to a forked [`WriterLease`] (§6.5, `CK09`).
///
/// Clears the prior base on branch switch and sets the forked base using the
/// receiving pool's explicit **local** TXG (`local_txg`, never `sender_txg`).
pub fn rebind_base_state_for_fork(
    lease: &WriterLease,
    base_state: &mut AgentBaseState,
    forked_logical_digest: [u8; DIGEST_128_LEN],
    local_txg: Txg,
) -> Result<(), WriterEpochError> {
    let Some(forked_manifest) = lease.head else {
        return Err(WriterEpochError::MissingForkHead);
    };
    if lease.head_seq.is_none() {
        return Err(WriterEpochError::MissingForkHead);
    }
    base_state.clear_on_branch_switch(lease.lineage_id);
    base_state.set_from_pin(
        forked_manifest,
        forked_logical_digest,
        local_txg,
        lease.lineage_id,
    )?;
    Ok(())
}

/// Rebinds a [`PinBatcher`] to a forked [`WriterLease`] (§6.5, `CK07`).
///
/// Clears the agent's old base (bumping `base_gen` and purging stale pending
/// pins) and seeds `(new_lineage_id, forked_manifest, forked_seq)` so the first
/// forked checkpoint pins with `expected_head = Some(forked_manifest)`,
/// `base = Some(forked_manifest)`, `seq = forked_seq + 1`, and
/// `writer_epoch = lease.writer_epoch()` (`1`).
///
/// Returns the number of stale pending pins purged from the batcher.
pub fn rebind_pin_batcher_for_fork(
    lease: &WriterLease,
    batcher: &mut PinBatcher,
    agent_id: AgentId,
) -> Result<usize, WriterEpochError> {
    let (Some(forked_manifest), Some(forked_seq)) = (lease.head, lease.head_seq) else {
        return Err(WriterEpochError::MissingForkHead);
    };
    let cancelled = batcher.clear_base_on_branch_switch(agent_id, lease.lineage_id);
    batcher.seed_lineage_head(lease.lineage_id, forked_manifest, forked_seq);
    Ok(cancelled)
}

/// Rebinds a [`CheckpointStreamer`] to a forked [`WriterLease`] (§6.5, `CK05`, `CK07`).
///
/// Calls [`CheckpointStreamer::clear_base_on_branch_switch`] (keeping
/// `base_gen` in lockstep with [`rebind_pin_batcher_for_fork`]) followed by
/// [`CheckpointStreamer::confirm_pin`] using the receiving pool's explicit
/// **local** TXG (`local_txg`, never `sender_txg`).
pub fn rebind_streamer_for_fork(
    lease: &WriterLease,
    streamer: &mut CheckpointStreamer,
    agent_id: AgentId,
    forked_logical_digest: [u8; DIGEST_128_LEN],
    local_txg: Txg,
    root_bp: BlkPtr,
) -> Result<(), WriterEpochError> {
    let Some(forked_manifest) = lease.head else {
        return Err(WriterEpochError::MissingForkHead);
    };
    if lease.head_seq.is_none() {
        return Err(WriterEpochError::MissingForkHead);
    }
    streamer.clear_base_on_branch_switch(agent_id, lease.lineage_id)?;
    streamer.confirm_pin(
        agent_id,
        forked_manifest,
        forked_logical_digest,
        local_txg,
        root_bp,
        lease.lineage_id,
    )?;
    Ok(())
}

fn recover_acquire_writer_after_dropped_reply(
    coordinator: &dyn Coordinator,
    lineage_id: LineageId,
    expected_head: Option<ManifestId>,
    instance_key: &InstanceKey,
    prior_epoch: Option<u64>,
) -> Result<u64, WriterEpochError> {
    let Some(snapshot) = coordinator.get_lineage(lineage_id) else {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::LineageMissing,
        });
    };
    if snapshot.lineage_id != lineage_id {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::LineageIdMismatch,
        });
    }
    if snapshot.head != expected_head {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::HeadChanged {
                expected: expected_head,
                actual: snapshot.head,
            },
        });
    }
    if !ct_eq(snapshot.bound_key.as_bytes(), instance_key.as_bytes()) {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::ForeignWriterWon {
                current_epoch: snapshot.writer_epoch,
            },
        });
    }
    let advanced = match prior_epoch {
        None => snapshot.writer_epoch == 1,
        Some(prior) => snapshot.writer_epoch > prior,
    };
    if !advanced {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::EpochDidNotAdvance {
                prior_epoch: prior_epoch.unwrap_or(0),
                observed_epoch: snapshot.writer_epoch,
            },
        });
    }
    Ok(snapshot.writer_epoch)
}

fn recover_fork_after_dropped_reply(
    coordinator: &dyn Coordinator,
    new_lineage_id: LineageId,
    forked_manifest: ManifestId,
    instance_key: &InstanceKey,
) -> Result<u64, WriterEpochError> {
    let Some(snapshot) = coordinator.get_lineage(new_lineage_id) else {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::LineageMissing,
        });
    };
    if snapshot.lineage_id != new_lineage_id {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::LineageIdMismatch,
        });
    }
    if snapshot.writer_epoch != 1 {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::UnexpectedForkEpoch {
                expected: 1,
                actual: snapshot.writer_epoch,
            },
        });
    }
    if !ct_eq(snapshot.bound_key.as_bytes(), instance_key.as_bytes()) {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::ForeignWriterWon {
                current_epoch: snapshot.writer_epoch,
            },
        });
    }
    if snapshot.head != Some(forked_manifest)
        || snapshot.pinned_history.as_slice() != [forked_manifest]
    {
        return Err(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::HeadChanged {
                expected: Some(forked_manifest),
                actual: snapshot.head,
            },
        });
    }
    Ok(1)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use ckpt_types::{CheckpointManifest, ObjectRef, DIGEST_256_LEN, LINEAGE_ID_LEN};
    use snapfs_core::{PoolLayout, DEFAULT_LOG_BLOCKS};

    use super::*;
    use crate::coordinator::{
        CoordinatorFault, LineageSnapshot, MockCoordinator, PinRootEntry, PinRootOutcome,
    };
    use crate::identity::{BootIdentity, EntropySource};
    use crate::packfile::TenantId;
    use crate::pin_batcher::{EnqueueOutcome, PinTerminalReason};
    use crate::publisher::PublishedCheckpoint;
    use crate::streamer::AgentStreamConfig;

    struct SeedRng(u8);

    impl EntropySource for SeedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0.wrapping_add((i as u8).wrapping_mul(17));
            }
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    fn identity(seed: u8) -> BootIdentity {
        let mut rng = SeedRng(seed);
        BootIdentity::generate(&mut rng).expect("boot identity")
    }

    fn lid(byte: u8) -> LineageId {
        [byte; LINEAGE_ID_LEN]
    }

    fn mid(byte: u8) -> ManifestId {
        ManifestId::from_bytes([byte; DIGEST_256_LEN])
    }

    fn sample_bp(txg: u64, fill: u8) -> BlkPtr {
        let mut bp = BlkPtr::hole();
        bp.birth_txg = Txg::new(txg);
        bp.logical_blake3 = [fill; DIGEST_128_LEN];
        bp
    }

    #[allow(clippy::too_many_arguments)]
    fn make_published(
        agent: u16,
        lineage: LineageId,
        seq: u64,
        writer_epoch: u64,
        local_txg: u64,
        base: Option<ManifestId>,
        digest_fill: u8,
        base_gen: u64,
    ) -> PublishedCheckpoint {
        let index_ref = ObjectRef {
            key: format!("tenant-a/index-{digest_fill:02x}"),
            len: 128,
            blake3_256: [digest_fill; DIGEST_256_LEN],
        };
        let pack_ref = ObjectRef {
            key: format!("tenant-a/pack-{digest_fill:02x}"),
            len: 256,
            blake3_256: [digest_fill.wrapping_add(1); DIGEST_256_LEN],
        };
        let manifest = CheckpointManifest {
            lineage_id: lineage,
            seq,
            writer_epoch,
            sender_txg: local_txg,
            root_phys_blake3: [digest_fill.wrapping_add(2); DIGEST_128_LEN],
            root_logical_blake3: [digest_fill.wrapping_add(3); DIGEST_128_LEN],
            base,
            index: index_ref.clone(),
            packs: vec![pack_ref.clone()],
        };
        let (encoded, manifest_id) = manifest.encode_with_id().expect("encode manifest");
        let manifest_ref = ObjectRef {
            key: format!("tenant-a/manifest-{digest_fill:02x}"),
            len: encoded.len() as u64,
            blake3_256: *manifest_id.as_bytes(),
        };
        PublishedCheckpoint {
            agent_id: AgentId(agent),
            tenant_id: TenantId::new("tenant-a").expect("tenant"),
            lineage_id: lineage,
            seq,
            writer_epoch,
            local_txg: Txg::new(local_txg),
            root_bp: sample_bp(local_txg, digest_fill.wrapping_add(3)),
            root_phys_blake3: [digest_fill.wrapping_add(2); DIGEST_128_LEN],
            root_logical_blake3: [digest_fill.wrapping_add(3); DIGEST_128_LEN],
            base,
            manifest_id,
            manifest_ref,
            manifest,
            index_ref,
            pack_refs: vec![pack_ref],
            epoch: 0,
            base_gen,
            hold_id: seq.saturating_add(1),
            release_posted: true,
        }
    }

    /// Test wrapper around `MockCoordinator` that can inject a foreign winner
    /// right before returning `ReplyDropped` to simulate a concurrent race.
    struct RaceCoordinator {
        inner: MockCoordinator,
        race_acquire: Option<(LineageId, InstanceKey)>,
        race_fork: Option<(LineageId, ManifestId, InstanceKey)>,
    }

    impl RaceCoordinator {
        fn new(inner: MockCoordinator) -> Self {
            Self {
                inner,
                race_acquire: None,
                race_fork: None,
            }
        }
    }

    impl Coordinator for RaceCoordinator {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            self.inner.pin_roots(session, entries)
        }

        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            if let Some((target_lineage, foreign_key)) = self.race_acquire.take() {
                if target_lineage == lineage_id {
                    let foreign_session = CoordinatorSession::new(foreign_key);
                    let _ = self
                        .inner
                        .acquire_writer(&foreign_session, lineage_id, expected_head);
                    return Err(CoordinatorError::ReplyDropped);
                }
            }
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }

        fn fork(
            &mut self,
            session: &CoordinatorSession,
            parent_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            if let Some((target_new, target_manifest, foreign_key)) = self.race_fork.take() {
                if target_new == new_lineage_id && target_manifest == forked_manifest {
                    let foreign_session = CoordinatorSession::new(foreign_key);
                    let _ = self.inner.fork(
                        &foreign_session,
                        parent_lineage,
                        forked_manifest,
                        new_lineage_id,
                    );
                    return Err(CoordinatorError::ReplyDropped);
                }
            }
            self.inner
                .fork(session, parent_lineage, forked_manifest, new_lineage_id)
        }

        fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
            self.inner.get_lineage(lineage_id)
        }
    }

    /// Test wrapper that drops the request without committing (simulating a
    /// stale pre-RPC state on `ReplyDropped`).
    struct NoCommitDropAcquireCoordinator {
        inner: MockCoordinator,
        drop_once: bool,
    }

    impl Coordinator for NoCommitDropAcquireCoordinator {
        fn pin_roots(
            &mut self,
            session: &CoordinatorSession,
            entries: &[PinRootEntry],
        ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
            self.inner.pin_roots(session, entries)
        }

        fn acquire_writer(
            &mut self,
            session: &CoordinatorSession,
            lineage_id: LineageId,
            expected_head: Option<ManifestId>,
        ) -> Result<u64, CoordinatorError> {
            if self.drop_once {
                self.drop_once = false;
                return Err(CoordinatorError::ReplyDropped);
            }
            self.inner
                .acquire_writer(session, lineage_id, expected_head)
        }

        fn fork(
            &mut self,
            session: &CoordinatorSession,
            parent_lineage: LineageId,
            forked_manifest: ManifestId,
            new_lineage_id: LineageId,
        ) -> Result<u64, CoordinatorError> {
            self.inner
                .fork(session, parent_lineage, forked_manifest, new_lineage_id)
        }

        fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
            self.inner.get_lineage(lineage_id)
        }
    }

    #[test]
    fn signed_request_round_trip_and_tamper_rejection() {
        let id_a = identity(11);
        let id_b = identity(22);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");
        assert_eq!(
            session_a.instance_key().as_bytes(),
            id_a.signing_key().public_key()
        );

        let acquire = sign_coordinator_request(
            id_a.signing_key(),
            CoordinatorRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: Some(mid(0xaa)),
            },
        )
        .expect("sign acquire");
        verify_signed_request(&acquire, session_a.instance_key()).expect("verify acquire");

        // Wrong expected key on validly signed envelope.
        assert_eq!(
            verify_signed_request(&acquire, session_b.instance_key()),
            Err(WriterEpochError::SignerKeyMismatch)
        );

        // Tampered request field (lineage_id).
        let mut bad_lineage = acquire.clone();
        bad_lineage.request = CoordinatorRequest::AcquireWriter {
            lineage_id: lid(2),
            expected_head: Some(mid(0xaa)),
        };
        assert_eq!(
            verify_signed_request(&bad_lineage, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );

        // Tampered expected_head (Some -> None).
        let mut bad_head = acquire.clone();
        bad_head.request = CoordinatorRequest::AcquireWriter {
            lineage_id: lid(1),
            expected_head: None,
        };
        assert_eq!(
            verify_signed_request(&bad_head, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );

        // Tampered domain byte.
        let mut bad_domain = acquire.clone();
        bad_domain.domain[0] ^= 0x01;
        assert_eq!(
            verify_signed_request(&bad_domain, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );

        // Validly signed envelope with wrong domain tag.
        let mut wrong_domain = acquire.clone();
        wrong_domain.domain[0] ^= 0x01;
        let wrong_domain_payload = wrong_domain.canonical_payload();
        wrong_domain.signature = id_a
            .signing_key()
            .sign(&wrong_domain_payload)
            .expect("sign wrong domain");
        assert_eq!(
            verify_signed_request(&wrong_domain, session_a.instance_key()),
            Err(WriterEpochError::DomainMismatch)
        );

        // Validly signed envelope with wrong op tag.
        let mut wrong_op = acquire.clone();
        wrong_op.op_tag = COORD_OP_FORK;
        let wrong_op_payload = wrong_op.canonical_payload();
        wrong_op.signature = id_a
            .signing_key()
            .sign(&wrong_op_payload)
            .expect("sign wrong op");
        assert_eq!(
            verify_signed_request(&wrong_op, session_a.instance_key()),
            Err(WriterEpochError::OpTagMismatch)
        );

        // Tampered signature byte.
        let mut bad_sig = acquire.clone();
        bad_sig.signature[0] ^= 0x80;
        assert_eq!(
            verify_signed_request(&bad_sig, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );

        // Swapped signer key on original signature.
        let mut swapped_key = acquire.clone();
        swapped_key.signer_key = *session_b.instance_key();
        assert_eq!(
            verify_signed_request(&swapped_key, session_b.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );

        // Non-32-byte signer key rejected.
        let mut short_key = acquire.clone();
        short_key.signer_key = InstanceKey::new(&[1, 2, 3]).expect("3-byte key");
        assert_eq!(
            verify_signed_request(&short_key, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignerKey)
        );

        // Fork envelope round-trip + tamper rejection.
        let fork_req = sign_coordinator_request(
            id_a.signing_key(),
            CoordinatorRequest::Fork {
                parent_lineage: lid(1),
                forked_manifest: mid(0x11),
                new_lineage_id: lid(9),
            },
        )
        .expect("sign fork");
        verify_signed_request(&fork_req, session_a.instance_key()).expect("verify fork");
        let mut bad_fork = fork_req;
        bad_fork.request = CoordinatorRequest::Fork {
            parent_lineage: lid(1),
            forked_manifest: mid(0x11),
            new_lineage_id: lid(10),
        };
        assert_eq!(
            verify_signed_request(&bad_fork, session_a.instance_key()),
            Err(WriterEpochError::InvalidSignature)
        );
    }

    #[test]
    fn resume_at_head_fences_previous_writer_and_non_head_does_not() {
        let id_a = identity(1);
        let id_b = identity(2);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();

        // Instance A creates lineage at epoch 1 and pins M0, M1.
        let lease_a = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(1), None)
            .expect("create lineage");
        assert_eq!(lease_a.lineage_id(), lid(1));
        assert_eq!(lease_a.writer_epoch(), 1);
        assert_eq!(lease_a.head(), None);
        assert_eq!(lease_a.head_seq(), None);
        assert_eq!(lease_a.instance_key(), session_a.instance_key());
        assert!(!lease_a.seed_pin_batcher(&mut batcher));

        let m0 = make_published(1, lid(1), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        let r0 = batcher.tick(&mut coord, &session_a, 100);
        assert_eq!(r0.confirmed.len(), 1);

        let m1 = make_published(1, lid(1), 1, 1, 2, Some(m0.manifest_id), 0x20, 0);
        batcher.enqueue(&m1).expect("enqueue m1");
        let r1 = batcher.tick(&mut coord, &session_a, 150);
        assert_eq!(r1.confirmed.len(), 1);

        // Instance B attempts resume at non-head M0 -> HeadMismatch, A stays unfenced at epoch 1.
        let err =
            acquire_writer_on_resume(&mut coord, id_b.signing_key(), lid(1), Some(&m0.manifest))
                .expect_err("non-head resume must fail");
        assert_eq!(
            err,
            WriterEpochError::Coordinator(CoordinatorError::HeadMismatch {
                current_head: Some(m1.manifest_id),
            })
        );
        let snap = coord.get_lineage(lid(1)).expect("lineage exists");
        assert_eq!(snap.writer_epoch, 1);
        assert_eq!(snap.bound_key, *session_a.instance_key());

        // Instance A can still pin M2 under epoch 1.
        let m2 = make_published(1, lid(1), 2, 1, 3, Some(m1.manifest_id), 0x30, 0);
        batcher.enqueue(&m2).expect("enqueue m2");
        let r2 = batcher.tick(&mut coord, &session_a, 200);
        assert_eq!(r2.confirmed.len(), 1);

        // Instance B resumes at actual head M2 -> acquires epoch 2, fences A.
        let lease_b =
            acquire_writer_on_resume(&mut coord, id_b.signing_key(), lid(1), Some(&m2.manifest))
                .expect("resume at head");
        assert_eq!(lease_b.writer_epoch(), 2);
        assert_eq!(lease_b.head(), Some(m2.manifest_id));
        assert_eq!(lease_b.head_seq(), Some(2));
        assert_eq!(lease_b.instance_key(), session_b.instance_key());

        // A's stale epoch-1 pin fails with FencedEpoch.
        let m3_stale = make_published(1, lid(1), 3, 1, 4, Some(m2.manifest_id), 0x40, 0);
        batcher.enqueue(&m3_stale).expect("enqueue stale m3");
        let r3 = batcher.tick(&mut coord, &session_a, 250);
        assert_eq!(r3.confirmed.len(), 0);
        assert_eq!(r3.failed.len(), 1);
        assert_eq!(
            r3.failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );

        // B seeds a fresh PinBatcher from lease_b and pins M3 under epoch 2.
        let mut batcher_b = PinBatcher::new();
        assert!(lease_b.seed_pin_batcher(&mut batcher_b));
        let m3_b = make_published(1, lid(1), 3, 2, 4, Some(m2.manifest_id), 0x41, 0);
        batcher_b.enqueue(&m3_b).expect("enqueue m3_b");
        let r3_b = batcher_b.tick(&mut coord, &session_b, 300);
        assert_eq!(r3_b.confirmed.len(), 1);
        assert_eq!(r3_b.confirmed[0].writer_epoch, 2);
        assert_eq!(r3_b.confirmed[0].expected_head, Some(m2.manifest_id));
    }

    #[test]
    fn manifest_verification_rejects_tampered_seq_wrong_lineage_and_invalid_before_mutation() {
        let id_a = identity(71);
        let id_b = identity(72);
        let session_a = session_from_identity(&id_a).expect("session a");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();

        let _lease = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(7), None)
            .expect("create lineage");
        let m0 = make_published(1, lid(7), 0, 1, 1, None, 0x10, 0);
        let m1 = make_published(1, lid(7), 1, 1, 2, Some(m0.manifest_id), 0x20, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        batcher.enqueue(&m1).expect("enqueue m1");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);
        assert_eq!(batcher.tick(&mut coord, &session_a, 150).confirmed.len(), 1);

        // 1. Tampered seq on resume manifest changes ManifestId -> HeadMismatch; epoch stays 1.
        let mut bad_seq_m1 = m1.manifest.clone();
        bad_seq_m1.seq = 99;
        let err =
            acquire_writer_on_resume(&mut coord, id_b.signing_key(), lid(7), Some(&bad_seq_m1))
                .expect_err("tampered seq resume must fail");
        assert_eq!(
            err,
            WriterEpochError::Coordinator(CoordinatorError::HeadMismatch {
                current_head: Some(m1.manifest_id),
            })
        );

        // 2. Wrong lineage manifest on resume -> ManifestLineageMismatch before RPC.
        let foreign_m = make_published(1, lid(8), 0, 1, 1, None, 0x30, 0);
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_b.signing_key(),
                lid(7),
                Some(&foreign_m.manifest)
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(7),
                actual: lid(8),
            })
        );

        // 3. Invalid writer_epoch == 0 on resume -> InvalidEpoch before RPC.
        let mut zero_epoch = m1.manifest.clone();
        zero_epoch.writer_epoch = 0;
        assert_eq!(
            acquire_writer_on_resume(&mut coord, id_b.signing_key(), lid(7), Some(&zero_epoch)),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::InvalidEpoch
            ))
        );

        // 4. Invalid seq (base = Some, seq = 0) on resume -> Manifest(InvalidSeq) before RPC.
        let mut invalid_seq = m1.manifest.clone();
        invalid_seq.seq = 0;
        assert_eq!(
            acquire_writer_on_resume(&mut coord, id_b.signing_key(), lid(7), Some(&invalid_seq)),
            Err(WriterEpochError::Manifest(ManifestError::InvalidSeq))
        );

        // Parent epoch and bound key remain completely untouched after all 4 failures.
        let parent_snap = coord.get_lineage(lid(7)).expect("parent exists");
        assert_eq!(parent_snap.writer_epoch, 1);
        assert_eq!(parent_snap.bound_key, *session_a.instance_key());
        assert_eq!(parent_snap.head, Some(m1.manifest_id));

        // 5. Tampered seq on fork manifest -> ManifestNotInHistory; child lineage is never created.
        let mut bad_seq_m0 = m0.manifest.clone();
        bad_seq_m0.seq = 42;
        assert_eq!(
            fork_from_checkpoint(&mut coord, id_b.signing_key(), lid(7), &bad_seq_m0, lid(70)),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::ManifestNotInHistory
            ))
        );
        assert_eq!(coord.get_lineage(lid(70)), None);

        // 6. Wrong lineage manifest on fork -> ManifestLineageMismatch; child lineage is never created.
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_b.signing_key(),
                lid(7),
                &foreign_m.manifest,
                lid(71),
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(7),
                actual: lid(8),
            })
        );
        assert_eq!(coord.get_lineage(lid(71)), None);

        // 7. Invalid writer_epoch == 0 / invalid seq on fork -> rejected before RPC; no child created.
        let mut bad_epoch_m0 = m0.manifest.clone();
        bad_epoch_m0.writer_epoch = 0;
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_b.signing_key(),
                lid(7),
                &bad_epoch_m0,
                lid(72)
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::InvalidEpoch
            ))
        );
        assert_eq!(coord.get_lineage(lid(72)), None);

        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_b.signing_key(),
                lid(7),
                &invalid_seq,
                lid(73)
            ),
            Err(WriterEpochError::Manifest(ManifestError::InvalidSeq))
        );
        assert_eq!(coord.get_lineage(lid(73)), None);

        // Parent still completely unchanged at epoch 1.
        let parent_after = coord.get_lineage(lid(7)).expect("parent exists");
        assert_eq!(parent_after, parent_snap);
    }

    #[test]
    fn crash_after_fork_resumes_with_parent_manifest_fences_old_writer_and_pins_first_child() {
        let id_parent = identity(81);
        let id_child_old = identity(82);
        let id_child_new = identity(83);
        let session_parent = session_from_identity(&id_parent).expect("parent session");
        let session_child_old = session_from_identity(&id_child_old).expect("old child session");
        let session_child_new = session_from_identity(&id_child_new).expect("new child session");
        let mut coord = MockCoordinator::new();
        let mut parent_batcher = PinBatcher::new();

        // Parent pins M0 (seq=0) and M1 (seq=1).
        let _parent_lease =
            acquire_writer_on_resume(&mut coord, id_parent.signing_key(), lid(80), None)
                .expect("create parent");
        let m0 = make_published(1, lid(80), 0, 1, 1, None, 0x10, 0);
        let m1 = make_published(1, lid(80), 1, 1, 2, Some(m0.manifest_id), 0x20, 0);
        parent_batcher.enqueue(&m0).expect("enqueue m0");
        parent_batcher.enqueue(&m1).expect("enqueue m1");
        assert_eq!(
            parent_batcher
                .tick(&mut coord, &session_parent, 100)
                .confirmed
                .len(),
            1
        );
        assert_eq!(
            parent_batcher
                .tick(&mut coord, &session_parent, 150)
                .confirmed
                .len(),
            1
        );

        // Child forks from M0 (seq=0) at epoch 1, then crashes BEFORE pinning its first child manifest.
        let _old_fork_lease = fork_from_checkpoint(
            &mut coord,
            id_child_old.signing_key(),
            lid(80),
            &m0.manifest,
            lid(81),
        )
        .expect("fork child");

        // Non-root parent manifest M1 is rejected for child lineage 81 without mutating epoch.
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(81),
                Some(&m1.manifest),
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)).expect("child").writer_epoch, 1);

        // Tampered seq on parent fork-root M0 is rejected without mutating epoch.
        let mut tampered_m0 = m0.manifest.clone();
        tampered_m0.seq = 7;
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(81),
                Some(&tampered_m0),
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)).expect("child").writer_epoch, 1);

        // Resuming the un-advanced child lineage with the authentic parent fork-root manifest M0
        // succeeds, advances epoch 1 -> 2, and fences the old child writer.
        let resumed_lease = acquire_writer_on_resume(
            &mut coord,
            id_child_new.signing_key(),
            lid(81),
            Some(&m0.manifest),
        )
        .expect("recover un-advanced fork root");
        assert_eq!(resumed_lease.lineage_id(), lid(81));
        assert_eq!(resumed_lease.writer_epoch(), 2);
        assert_eq!(resumed_lease.head(), Some(m0.manifest_id));
        assert_eq!(resumed_lease.head_seq(), Some(0));
        assert_eq!(
            resumed_lease.instance_key(),
            session_child_new.instance_key()
        );

        // Old child writer's epoch-1 pin fails with FencedEpoch.
        let mut old_batcher = PinBatcher::new();
        assert!(old_batcher.lineage_head(lid(81)).is_none());
        old_batcher.seed_lineage_head(lid(81), m0.manifest_id, 0);
        let stale_child_m1 = make_published(1, lid(81), 1, 1, 3, Some(m0.manifest_id), 0x30, 0);
        old_batcher
            .enqueue(&stale_child_m1)
            .expect("enqueue stale child m1");
        let old_report = old_batcher.tick(&mut coord, &session_child_old, 200);
        assert_eq!(old_report.failed.len(), 1);
        assert_eq!(
            old_report.failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );

        // Resumed child writer pins its first child manifest (seq=1, base=Some(m0), epoch=2).
        let mut new_batcher = PinBatcher::new();
        assert!(resumed_lease.seed_pin_batcher(&mut new_batcher));
        let child_m1 = make_published(1, lid(81), 1, 2, 3, Some(m0.manifest_id), 0x31, 0);
        new_batcher.enqueue(&child_m1).expect("enqueue child m1");
        let report = new_batcher.tick(&mut coord, &session_child_new, 250);
        assert_eq!(report.confirmed.len(), 1);
        assert_eq!(report.confirmed[0].writer_epoch, 2);
        assert_eq!(report.confirmed[0].expected_head, Some(m0.manifest_id));
        assert_eq!(report.confirmed[0].identity.seq, 1);

        // Once child_m1 is pinned, parent manifest M0 is no longer accepted for child lineage 81.
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_old.signing_key(),
                lid(81),
                Some(&m0.manifest),
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)).expect("child").writer_epoch, 2);
    }

    #[test]
    fn readonly_open_of_non_head_leaves_active_writer_unfenced() {
        let id_a = identity(3);
        let session_a = session_from_identity(&id_a).expect("session a");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();

        let _lease = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(2), None)
            .expect("create lineage");
        let m0 = make_published(1, lid(2), 0, 1, 1, None, 0x11, 0);
        let m1 = make_published(1, lid(2), 1, 1, 2, Some(m0.manifest_id), 0x22, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        batcher.enqueue(&m1).expect("enqueue m1");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);
        assert_eq!(batcher.tick(&mut coord, &session_a, 150).confirmed.len(), 1);

        // Open non-head M0 read-only.
        let ro = open_readonly(&coord, lid(2), m0.manifest_id).expect("open readonly m0");
        assert_eq!(ro.lineage_id(), lid(2));
        assert_eq!(ro.manifest_id(), m0.manifest_id);
        assert_eq!(ro.observed_head(), Some(m1.manifest_id));
        assert_eq!(ro.observed_epoch(), 1);
        assert!(!ro.is_head());

        // Open head M1 read-only.
        let ro_head = open_readonly(&coord, lid(2), m1.manifest_id).expect("open readonly m1");
        assert!(ro_head.is_head());
        assert_eq!(ro_head.observed_epoch(), 1);

        // Unknown lineage / unknown manifest fail closed.
        assert_eq!(
            open_readonly(&coord, lid(99), m0.manifest_id),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::UnknownLineage
            ))
        );
        assert_eq!(
            open_readonly(&coord, lid(2), mid(0xff)),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::ManifestNotInHistory
            ))
        );

        // Active writer A is still completely unfenced at epoch 1 and can pin M2.
        let snap = coord.get_lineage(lid(2)).expect("lineage exists");
        assert_eq!(snap.writer_epoch, 1);
        assert_eq!(snap.bound_key, *session_a.instance_key());
        let m2 = make_published(1, lid(2), 2, 1, 3, Some(m1.manifest_id), 0x33, 0);
        batcher.enqueue(&m2).expect("enqueue m2");
        assert_eq!(batcher.tick(&mut coord, &session_a, 200).confirmed.len(), 1);
    }

    #[test]
    fn fork_from_non_head_rebinds_base_batcher_streamer_and_leaves_parent_untouched() {
        let id_parent = identity(5);
        let id_child = identity(6);
        let session_parent = session_from_identity(&id_parent).expect("parent session");
        let session_child = session_from_identity(&id_child).expect("child session");
        let mut coord = MockCoordinator::new();
        let mut batcher_parent = PinBatcher::new();

        // Parent lineage pins M0 (seq=0) and M1 (seq=1).
        let _parent_lease =
            acquire_writer_on_resume(&mut coord, id_parent.signing_key(), lid(10), None)
                .expect("create parent");
        let m0 = make_published(1, lid(10), 0, 1, 10, None, 0x10, 0);
        let m1 = make_published(1, lid(10), 1, 1, 11, Some(m0.manifest_id), 0x20, 0);
        batcher_parent.enqueue(&m0).expect("enqueue m0");
        batcher_parent.enqueue(&m1).expect("enqueue m1");
        assert_eq!(
            batcher_parent
                .tick(&mut coord, &session_parent, 100)
                .confirmed
                .len(),
            1
        );
        assert_eq!(
            batcher_parent
                .tick(&mut coord, &session_parent, 150)
                .confirmed
                .len(),
            1
        );

        // Queue a stale parent checkpoint to prove rebind purges it.
        let stale_m2 = make_published(1, lid(10), 2, 1, 12, Some(m1.manifest_id), 0x25, 0);
        batcher_parent.enqueue(&stale_m2).expect("enqueue stale m2");

        // Reject forking onto parent's own lineage ID.
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_child.signing_key(),
                lid(10),
                &m0.manifest,
                lid(10),
            ),
            Err(WriterEpochError::InvalidForkTarget)
        );

        // Child forks from non-head M0 (seq = 0) onto lineage 20.
        let fork_lease = fork_from_checkpoint(
            &mut coord,
            id_child.signing_key(),
            lid(10),
            &m0.manifest,
            lid(20),
        )
        .expect("fork from non-head");
        assert_eq!(fork_lease.lineage_id(), lid(20));
        assert_eq!(fork_lease.writer_epoch(), 1);
        assert_eq!(fork_lease.head(), Some(m0.manifest_id));
        assert_eq!(fork_lease.head_seq(), Some(0));
        assert_eq!(fork_lease.instance_key(), session_child.instance_key());

        // Parent lineage is completely untouched.
        let parent_snap = coord.get_lineage(lid(10)).expect("parent exists");
        assert_eq!(parent_snap.head, Some(m1.manifest_id));
        assert_eq!(parent_snap.writer_epoch, 1);
        assert_eq!(parent_snap.bound_key, *session_parent.instance_key());
        assert_eq!(
            parent_snap.pinned_history,
            vec![m0.manifest_id, m1.manifest_id]
        );

        // Rebind AgentBaseState, PinBatcher, and CheckpointStreamer to the fork.
        let mut base_state = AgentBaseState::with_lineage(lid(10));
        let local_txg = Txg::new(1); // local receiving pool TXG != sender_txg (10)
        rebind_base_state_for_fork(
            &fork_lease,
            &mut base_state,
            m0.root_logical_blake3,
            local_txg,
        )
        .expect("rebind base state");
        assert_eq!(base_state.active_lineage(), Some(lid(20)));
        assert_eq!(base_state.manifest_id(), Some(m0.manifest_id));
        assert_eq!(base_state.current().expect("base").local_txg, local_txg);

        let cancelled = rebind_pin_batcher_for_fork(&fork_lease, &mut batcher_parent, AgentId(1))
            .expect("rebind pin batcher");
        assert_eq!(cancelled, 1);
        assert_eq!(batcher_parent.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(
            batcher_parent.lineage_head(lid(20)),
            Some((m0.manifest_id, 0))
        );

        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("layout");
        let mut streamer = CheckpointStreamer::new();
        streamer
            .register_agent(
                AgentStreamConfig::new(
                    AgentId(1),
                    TenantId::new("tenant-a").expect("tenant"),
                    lid(10),
                    layout,
                    "tenant-a",
                )
                .expect("stream config"),
            )
            .expect("register agent");
        let forked_bp = sample_bp(1, 0x13);
        rebind_streamer_for_fork(
            &fork_lease,
            &mut streamer,
            AgentId(1),
            m0.root_logical_blake3,
            local_txg,
            forked_bp,
        )
        .expect("rebind streamer");
        assert_eq!(streamer.agent_base_gen(AgentId(1)).expect("base_gen"), 1);
        assert_eq!(
            streamer
                .base_state(AgentId(1))
                .expect("base state")
                .active_lineage(),
            Some(lid(20))
        );
        assert_eq!(
            streamer
                .base_state(AgentId(1))
                .expect("base state")
                .manifest_id(),
            Some(m0.manifest_id)
        );
        assert_eq!(
            streamer.base_root_bp(AgentId(1)).expect("base bp"),
            Some(forked_bp)
        );

        // First child checkpoint pins with expected_head = Some(m0), base = Some(m0),
        // seq = forked_seq + 1 (1), writer_epoch = 1.
        let child_m1 = make_published(1, lid(20), 1, 1, 2, Some(m0.manifest_id), 0x50, 1);
        assert_eq!(
            batcher_parent.enqueue(&child_m1),
            Ok(EnqueueOutcome::Queued)
        );
        let report = batcher_parent.tick(&mut coord, &session_child, 300);
        assert_eq!(report.confirmed.len(), 1);
        assert_eq!(report.confirmed[0].expected_head, Some(m0.manifest_id));
        assert_eq!(report.confirmed[0].writer_epoch, 1);
        assert_eq!(report.confirmed[0].identity.seq, 1);
        assert!(report.confirmed[0].base_record_updated);
        PinBatcher::apply_confirmed_to_streamer(&mut streamer, &report.confirmed[0])
            .expect("apply confirmed to streamer");

        // Wrong seq (e.g., seq = 0) on child lineage is rejected by PinBatcher.
        let bad_child = make_published(1, lid(20), 0, 1, 3, None, 0x55, 1);
        assert!(batcher_parent.enqueue(&bad_child).is_err());

        // Verify coordinator child history is [M0, child_m1].
        let child_snap = coord.get_lineage(lid(20)).expect("child exists");
        assert_eq!(
            child_snap.pinned_history,
            vec![m0.manifest_id, child_m1.manifest_id]
        );
        assert_eq!(child_snap.writer_epoch, 1);
    }

    #[test]
    fn acquire_writer_reply_dropped_recovers_own_win_and_rejects_foreign_or_stale() {
        let id_a = identity(41);
        let id_b = identity(42);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");

        // 1. Own-key win on initial creation (None -> epoch 1).
        let mut coord = MockCoordinator::new();
        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        let lease_create = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(30), None)
            .expect("recover own create");
        assert_eq!(lease_create.writer_epoch(), 1);
        assert_eq!(lease_create.head(), None);

        // 2. Own-key win on resume (epoch 1 -> epoch 2).
        let mut batcher = PinBatcher::new();
        let m0 = make_published(1, lid(30), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);

        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        let lease_resume =
            acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(30), Some(&m0.manifest))
                .expect("recover own resume");
        assert_eq!(lease_resume.writer_epoch(), 2);

        // 3. Foreign-key win race fails closed.
        let mut race_coord = RaceCoordinator::new(coord);
        race_coord.race_acquire = Some((lid(30), *session_b.instance_key()));
        let err = acquire_writer_on_resume(
            &mut race_coord,
            id_a.signing_key(),
            lid(30),
            Some(&m0.manifest),
        )
        .expect_err("foreign race must fail closed");
        assert_eq!(
            err,
            WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 3 },
            }
        );

        // 4. Dropped reply with no server-side commit (own key already bound to prior epoch) fails closed.
        let m31 = make_published(1, lid(31), 0, 1, 1, None, 0x10, 0);
        let mut stale_inner = MockCoordinator::new();
        stale_inner
            .seed_lineage(lid(31), Some(m31.manifest_id), 1, *session_a.instance_key())
            .expect("seed lineage");
        let mut stale_coord = NoCommitDropAcquireCoordinator {
            inner: stale_inner,
            drop_once: true,
        };
        let err = acquire_writer_on_resume(
            &mut stale_coord,
            id_a.signing_key(),
            lid(31),
            Some(&m31.manifest),
        )
        .expect_err("stale epoch must fail closed");
        assert_eq!(
            err,
            WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::EpochDidNotAdvance {
                    prior_epoch: 1,
                    observed_epoch: 1,
                },
            }
        );
    }

    #[test]
    fn fork_reply_dropped_recovers_own_win_and_rejects_foreign_owner() {
        let id_parent = identity(51);
        let id_a = identity(52);
        let id_b = identity(53);
        let session_parent = session_from_identity(&id_parent).expect("parent session");
        let session_b = session_from_identity(&id_b).expect("session b");
        let mut coord = MockCoordinator::new();

        let _parent = acquire_writer_on_resume(&mut coord, id_parent.signing_key(), lid(40), None)
            .expect("create parent");
        let mut batcher = PinBatcher::new();
        let m0 = make_published(1, lid(40), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        assert_eq!(
            batcher
                .tick(&mut coord, &session_parent, 100)
                .confirmed
                .len(),
            1
        );

        // 1. Own-key fork commit with dropped reply recovers cleanly at epoch 1.
        coord.inject_fault(CoordinatorFault::DropNextForkReply);
        let lease_ok = fork_from_checkpoint(
            &mut coord,
            id_a.signing_key(),
            lid(40),
            &m0.manifest,
            lid(41),
        )
        .expect("recover own fork");
        assert_eq!(lease_ok.lineage_id(), lid(41));
        assert_eq!(lease_ok.writer_epoch(), 1);
        assert_eq!(lease_ok.head(), Some(m0.manifest_id));
        assert_eq!(lease_ok.head_seq(), Some(0));

        // 2. Foreign key winning new_lineage_id fails closed.
        let mut race_coord = RaceCoordinator::new(coord);
        race_coord.race_fork = Some((lid(42), m0.manifest_id, *session_b.instance_key()));
        let err = fork_from_checkpoint(
            &mut race_coord,
            id_a.signing_key(),
            lid(40),
            &m0.manifest,
            lid(42),
        )
        .expect_err("foreign fork owner must fail closed");
        assert_eq!(
            err,
            WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 1 },
            }
        );
    }

    #[test]
    fn error_display_and_missing_fork_head_guards() {
        let id = identity(61);
        let mut coord = MockCoordinator::new();
        let empty_lease = acquire_writer_on_resume(&mut coord, id.signing_key(), lid(60), None)
            .expect("create empty lineage");
        let mut base_state = AgentBaseState::new();
        let mut batcher = PinBatcher::new();
        assert_eq!(
            rebind_base_state_for_fork(
                &empty_lease,
                &mut base_state,
                [0u8; DIGEST_128_LEN],
                Txg::new(1)
            ),
            Err(WriterEpochError::MissingForkHead)
        );
        assert_eq!(
            rebind_pin_batcher_for_fork(&empty_lease, &mut batcher, AgentId(1)),
            Err(WriterEpochError::MissingForkHead)
        );
        assert!(!WriterEpochError::DomainMismatch.to_string().is_empty());
        assert!(!WriterEpochError::ManifestLineageMismatch {
            expected: lid(1),
            actual: lid(2)
        }
        .to_string()
        .is_empty());
        assert!(!WriterEpochError::Manifest(ManifestError::InvalidSeq)
            .to_string()
            .is_empty());
        assert!(!RecoveryFailureReason::LineageMissing.to_string().is_empty());
        assert!(!WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 2 }
        }
        .to_string()
        .is_empty());
    }
}
