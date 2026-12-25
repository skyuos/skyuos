//! Writer-epoch acquisition, read-only history inspection, and lineage fork
//! workflows (`CK08`).
//!
//! **Wiring status:** Library-only / currently unwired. No non-test caller
//! exists in the workspace yet; `CK11` wires these helpers into the Partition 0
//! runtime loop (and supplies publisher metadata and guest `CheckpointStep`
//! lineage relabeling after fork), while `CK12`/`CK13` provide attested
//! coordinator transport bound to `"skyuos/p0-coord/v1"`.
//!
//! Implements the client-side building blocks for `docs/skyuos-design.md`
//! §6.5 & §6.6:
//! - **Signed coordinator requests:** Every `AcquireWriter` and `Fork` call
//!   builds a canonical, length-prefixed, domain-separated request envelope
//!   ([`COORD_REQ_DOMAIN`] = `b"skyuos/p0-coord-req/v1"`) carrying a 32-byte
//!   freshness nonce (`challenge_nonce`, e.g., coordinator challenge or session
//!   transcript hash), signs it via `KM01`'s [`SigningKeyHandle::sign`]
//!   (verify-after-sign), and returns both the non-`Clone` [`WriterLease`] and
//!   its [`SignedCoordinatorRequest`] in [`AcquiredLease`] so `CK12`/`CK13` can
//!   transmit it. [`SignedCoordinatorRequest::encode`] / [`SignedCoordinatorRequest::decode`]
//!   define the wire framing, and [`verify_signed_request`] enforces strict
//!   Ed25519 verification (`ed25519_dalek::VerifyingKey::verify_strict`) before
//!   checking domain, operation tag, nonce, and constant-time signer key match.
//! - **Resume-at-head (`AcquireWriter`):** [`acquire_writer_on_resume`] takes
//!   `Option<&CheckpointManifest>`, validates nonzero `writer_epoch` and
//!   canonical [`CheckpointManifest::encode_with_id`] to derive `(ManifestId, seq)`
//!   before signing or calling [`Coordinator::acquire_writer`]. It enforces
//!   `manifest.lineage_id == lineage_id`, except for the exact un-advanced
//!   fork-root state where the child lineage snapshot has
//!   `head == Some(manifest_id)` and `pinned_history == [manifest_id]`.
//!   Non-head `expected_head` fails with [`CoordinatorError::HeadMismatch`]
//!   without fencing the active writer. Dropped replies
//!   ([`CoordinatorError::ReplyDropped`]) are recovered via
//!   [`Coordinator::get_lineage`] only if our `InstanceKey` owns a strictly
//!   advanced epoch (or `1` on initial creation) at `expected_head`.
//!   - **Linearizability & multi-acquire notes:** The pre-RPC `prior_epoch`
//!     check assumes linearizable `get_lineage`. Calling
//!     `acquire_writer_on_resume` repeatedly with the same key advances the
//!     epoch each time, leaving earlier non-`Clone` [`WriterLease`] values live
//!     in Rust but stale/fenced on the coordinator.
//! - **Read-only history query (`open_readonly`):** Queries
//!   [`Coordinator::get_lineage`] without calling `acquire_writer` or `fork`
//!   and returns [`ReadOnlyCheckpoint`], which exposes no write/lease API.
//!   Note honestly that `get_lineage` is unauthenticated in the current trait,
//!   `open_readonly` returns [`CoordinatorError::ManifestNotInHistory`] for
//!   ancestors before a fork point, and [`PinBatcher`] does not yet require a
//!   [`WriterLease`] (enforced once `CK11` wires them together).
//! - **Lineage `Fork` & atomic rebind:** [`fork_from_checkpoint`] takes
//!   `&CheckpointManifest`, validates `lineage_id == parent_lineage`, nonzero
//!   `writer_epoch`, and canonical [`CheckpointManifest::encode_with_id`]
//!   before signing or calling [`Coordinator::fork`], leaves the parent lineage
//!   untouched, and returns [`AcquiredLease`] tagged [`LeaseOrigin::Fork`] at
//!   `writer_epoch = 1`. [`rebind_for_fork`] validates origin, fork head,
//!   recorded `AgentBaseState` manifest/digest/local TXG, `root_bp`
//!   non-hole/digest/TXG consistency, and agent registration **before** mutating
//!   any state, and is idempotent per lease (avoiding out-of-step `base_gen`
//!   bumps). `CK11` supplies matching publisher metadata (`base`, `seq`,
//!   `writer_epoch`) and must relabel the guest's `CheckpointStep` lineage
//!   after fork rebind because `CheckpointStreamer` rejects `SnapAck`s still
//!   carrying the parent lineage.

use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{CheckpointManifest, ManifestError, ManifestId, DIGEST_256_LEN, LINEAGE_ID_LEN};
use ed25519_dalek::{Signature, VerifyingKey};
use snapfs_core::{AgentBaseState, BaseRecordError, BlkPtr};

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

/// Byte length of the single-use per-request freshness nonce (coordinator
/// challenge or session transcript hash; replay protection is transport-enforced).
pub const COORD_REQ_NONCE_LEN: usize = 32;

/// Canonical operation tag for [`CoordinatorRequest::AcquireWriter`].
pub const COORD_OP_ACQUIRE_WRITER: u8 = 1;

/// Canonical operation tag for [`CoordinatorRequest::Fork`].
pub const COORD_OP_FORK: u8 = 2;

const EXPECTED_HEAD_NONE: u8 = 0;
const EXPECTED_HEAD_SOME: u8 = 1;

/// Indicates whether a [`WriterLease`] was acquired by resuming an existing
/// lineage (`AcquireWriter`), resuming an un-advanced fork root before its
/// first child manifest is pinned, or creating a forked child lineage (`Fork`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LeaseOrigin {
    /// Granted by [`acquire_writer_on_resume`] (`Coordinator::acquire_writer`)
    /// on a lineage whose head already belongs to that lineage (or is empty).
    Resume,
    /// Granted by [`acquire_writer_on_resume`] on an un-advanced forked child
    /// lineage whose sole pinned manifest still carries the parent's `lineage_id`.
    ForkRootResume,
    /// Granted by [`fork_from_checkpoint`] (`Coordinator::fork`).
    Fork,
}

/// Mutating coordinator request payload covered by [`SignedCoordinatorRequest`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorRequest {
    /// Request to acquire the fencing writer epoch for `lineage_id` at
    /// `(expected_head, expected_head_seq)`.
    AcquireWriter {
        /// Target single-writer lineage identifier.
        lineage_id: LineageId,
        /// Expected current lineage head (`None` only when creating a new lineage).
        expected_head: Option<ManifestId>,
        /// Manifest sequence number bound to `expected_head` (must have matching `Some`/`None` parity).
        expected_head_seq: Option<u64>,
    },
    /// Request to fork `new_lineage_id` from `(forked_manifest, forked_seq)` in `parent_lineage`.
    Fork {
        /// Existing parent lineage whose pinned history contains `forked_manifest`.
        parent_lineage: LineageId,
        /// Manifest in `parent_lineage`'s history that seeds the child lineage head.
        forked_manifest: ManifestId,
        /// Manifest sequence number bound to `forked_manifest`.
        forked_seq: u64,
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

    fn has_valid_parity(&self) -> bool {
        match self {
            Self::AcquireWriter {
                expected_head,
                expected_head_seq,
                ..
            } => expected_head.is_some() == expected_head_seq.is_some(),
            Self::Fork { .. } => true,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::AcquireWriter {
                lineage_id,
                expected_head,
                expected_head_seq,
            } => {
                out.extend_from_slice(lineage_id);
                match (expected_head, expected_head_seq) {
                    (None, None) => out.push(EXPECTED_HEAD_NONE),
                    (Some(manifest_id), Some(seq)) => {
                        out.push(EXPECTED_HEAD_SOME);
                        out.extend_from_slice(manifest_id.as_bytes());
                        out.extend_from_slice(&seq.to_le_bytes());
                    }
                    // Callers (`sign_coordinator_request`, `verify_signed_request`)
                    // reject mismatched parity before signing/verifying; encode
                    // distinctly here so a mismatched payload cannot alias a valid one.
                    (Some(manifest_id), None) => {
                        out.push(2);
                        out.extend_from_slice(manifest_id.as_bytes());
                    }
                    (None, Some(seq)) => {
                        out.push(3);
                        out.extend_from_slice(&seq.to_le_bytes());
                    }
                }
            }
            Self::Fork {
                parent_lineage,
                forked_manifest,
                forked_seq,
                new_lineage_id,
            } => {
                out.extend_from_slice(parent_lineage);
                out.extend_from_slice(forked_manifest.as_bytes());
                out.extend_from_slice(&forked_seq.to_le_bytes());
                out.extend_from_slice(new_lineage_id);
            }
        }
    }
}

/// Signed, domain-separated, nonce-bound coordinator request envelope.
///
/// The canonical signed byte string ([`Self::canonical_payload`]) is:
/// `u32_le(domain.len()) || domain || op_tag || challenge_nonce (32 B) || u32_le(signer_key.len()) || signer_key || request_body`.
///
/// `request_body` is:
/// - `AcquireWriter`: `lineage_id (16 B) || 0u8` (create) or `lineage_id (16 B) || 1u8 || expected_head (32 B) || u64_le(expected_head_seq)` (resume).
/// - `Fork`: `parent_lineage (16 B) || forked_manifest (32 B) || u64_le(forked_seq) || new_lineage_id (16 B)`.
///
/// The wire encoding ([`Self::encode`]) appends the 64-byte Ed25519 signature
/// immediately after [`Self::canonical_payload`].
///
/// Fields are public so callers and verifiers can inspect or tamper-test every
/// envelope field directly; private signing keys are never stored here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCoordinatorRequest {
    /// Protocol domain tag (must equal [`COORD_REQ_DOMAIN`]).
    pub domain: [u8; COORD_REQ_DOMAIN_LEN],
    /// Canonical operation tag (must equal `request.op_tag()`).
    pub op_tag: u8,
    /// Per-request freshness nonce (coordinator challenge or session transcript hash).
    pub challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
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
            4 + COORD_REQ_DOMAIN_LEN
                + 1
                + COORD_REQ_NONCE_LEN
                + 4
                + self.signer_key.len()
                + 16
                + 32
                + 8
                + 16,
        );
        let domain_len = self.domain.len() as u32;
        out.extend_from_slice(&domain_len.to_le_bytes());
        out.extend_from_slice(&self.domain);
        out.push(self.op_tag);
        out.extend_from_slice(&self.challenge_nonce);
        let key_len = self.signer_key.len() as u32;
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(self.signer_key.as_bytes());
        self.request.encode_into(&mut out);
        out
    }

    /// Encodes the signed envelope into canonical wire bytes
    /// (`canonical_payload || signature`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.canonical_payload();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes a canonical wire-encoded [`SignedCoordinatorRequest`].
    ///
    /// Rejects truncated buffers, trailing bytes, unexpected domain lengths,
    /// unknown operation tags, invalid `Option` tags (so `AcquireWriter` can
    /// never decode mismatched `expected_head`/`expected_head_seq` parity), and
    /// invalid instance keys with [`WriterEpochError::InvalidEncoding`].
    /// Cryptographic verification is performed separately by [`verify_signed_request`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WriterEpochError> {
        let mut cursor = ByteCursor::new(bytes);

        let domain_len = usize::try_from(cursor.read_u32_le()?)
            .map_err(|_| WriterEpochError::InvalidEncoding)?;
        if domain_len != COORD_REQ_DOMAIN_LEN {
            return Err(WriterEpochError::InvalidEncoding);
        }
        let domain: [u8; COORD_REQ_DOMAIN_LEN] = cursor
            .take(COORD_REQ_DOMAIN_LEN)?
            .try_into()
            .map_err(|_| WriterEpochError::InvalidEncoding)?;

        let op_tag = cursor.read_u8()?;
        let challenge_nonce: [u8; COORD_REQ_NONCE_LEN] = cursor
            .take(COORD_REQ_NONCE_LEN)?
            .try_into()
            .map_err(|_| WriterEpochError::InvalidEncoding)?;

        let key_len = usize::try_from(cursor.read_u32_le()?)
            .map_err(|_| WriterEpochError::InvalidEncoding)?;
        if key_len != ED25519_PUBKEY_LEN {
            return Err(WriterEpochError::InvalidEncoding);
        }
        let key_bytes = cursor.take(key_len)?;
        let signer_key =
            InstanceKey::new(key_bytes).map_err(|_| WriterEpochError::InvalidEncoding)?;

        let request = match op_tag {
            COORD_OP_ACQUIRE_WRITER => {
                let lineage_id: LineageId = cursor
                    .take(LINEAGE_ID_LEN)?
                    .try_into()
                    .map_err(|_| WriterEpochError::InvalidEncoding)?;
                let head_tag = cursor.read_u8()?;
                let (expected_head, expected_head_seq) = match head_tag {
                    EXPECTED_HEAD_NONE => (None, None),
                    EXPECTED_HEAD_SOME => {
                        let raw: [u8; DIGEST_256_LEN] = cursor
                            .take(DIGEST_256_LEN)?
                            .try_into()
                            .map_err(|_| WriterEpochError::InvalidEncoding)?;
                        let seq = cursor.read_u64_le()?;
                        (Some(ManifestId::from_bytes(raw)), Some(seq))
                    }
                    _ => return Err(WriterEpochError::InvalidEncoding),
                };
                CoordinatorRequest::AcquireWriter {
                    lineage_id,
                    expected_head,
                    expected_head_seq,
                }
            }
            COORD_OP_FORK => {
                let parent_lineage: LineageId = cursor
                    .take(LINEAGE_ID_LEN)?
                    .try_into()
                    .map_err(|_| WriterEpochError::InvalidEncoding)?;
                let raw_manifest: [u8; DIGEST_256_LEN] = cursor
                    .take(DIGEST_256_LEN)?
                    .try_into()
                    .map_err(|_| WriterEpochError::InvalidEncoding)?;
                let forked_seq = cursor.read_u64_le()?;
                let new_lineage_id: LineageId = cursor
                    .take(LINEAGE_ID_LEN)?
                    .try_into()
                    .map_err(|_| WriterEpochError::InvalidEncoding)?;
                CoordinatorRequest::Fork {
                    parent_lineage,
                    forked_manifest: ManifestId::from_bytes(raw_manifest),
                    forked_seq,
                    new_lineage_id,
                }
            }
            _ => return Err(WriterEpochError::InvalidEncoding),
        };

        let signature: [u8; ED25519_SIGNATURE_LEN] = cursor
            .take(ED25519_SIGNATURE_LEN)?
            .try_into()
            .map_err(|_| WriterEpochError::InvalidEncoding)?;

        if !cursor.is_empty() {
            return Err(WriterEpochError::InvalidEncoding);
        }

        Ok(Self {
            domain,
            op_tag,
            challenge_nonce,
            request,
            signer_key,
            signature,
        })
    }
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WriterEpochError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(WriterEpochError::InvalidEncoding)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(WriterEpochError::InvalidEncoding)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, WriterEpochError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, WriterEpochError> {
        let raw: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| WriterEpochError::InvalidEncoding)?;
        Ok(u32::from_le_bytes(raw))
    }

    fn read_u64_le(&mut self) -> Result<u64, WriterEpochError> {
        let raw: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| WriterEpochError::InvalidEncoding)?;
        Ok(u64::from_le_bytes(raw))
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
    /// After a dropped reply, `writer_epoch` did not match the expected post-RPC transition.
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
    /// `fetch_lineage` failed with a transport/protocol error after a dropped reply,
    /// so commit status remains ambiguous.
    StateUnreadable,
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
            Self::HeadChanged { expected, actual } => write!(
                f,
                "lineage head changed after dropped reply (expected {expected:?}, actual {actual:?})"
            ),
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
            Self::StateUnreadable => {
                f.write_str("coordinator state unreadable after dropped reply")
            }
        }
    }
}

/// Errors returned by `CK08` request signing, decoding, verification, writer
/// acquisition, read-only history queries, forking, and atomic fork rebinding.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WriterEpochError {
    /// Wire-encoded [`SignedCoordinatorRequest`] was malformed.
    InvalidEncoding,
    /// Signer key could not be converted to a valid 32-byte Ed25519 [`InstanceKey`].
    InvalidSignerKey,
    /// `SignedCoordinatorRequest::signer_key` did not match the expected instance key.
    SignerKeyMismatch,
    /// `SignedCoordinatorRequest::domain` did not equal [`COORD_REQ_DOMAIN`].
    DomainMismatch,
    /// `SignedCoordinatorRequest::op_tag` did not match `request.op_tag()`.
    OpTagMismatch,
    /// `SignedCoordinatorRequest::challenge_nonce` did not match the expected nonce.
    NonceMismatch,
    /// Caller-supplied sequence did not match the sequence bound inside the
    /// verified [`SignedCoordinatorRequest`].
    SequenceMismatch {
        /// Sequence signed inside the request envelope.
        expected: Option<u64>,
        /// Caller-supplied sequence passed to `execute_signed_*`.
        actual: Option<u64>,
    },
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
    /// `Coordinator::acquire_writer` returned `Ok(observed_epoch)` where
    /// `observed_epoch <= prior_epoch`. The coordinator may already have bumped
    /// state; callers must re-acquire cleanly rather than assuming failure rolled back.
    EpochDidNotAdvance {
        /// Epoch observed via linearizable `get_lineage` prior to the RPC.
        prior_epoch: u64,
        /// Epoch returned by `Coordinator::acquire_writer`.
        observed_epoch: u64,
    },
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
    /// [`rebind_for_fork`] was called with a [`WriterLease`] whose origin is neither
    /// [`LeaseOrigin::Fork`] nor [`LeaseOrigin::ForkRootResume`].
    NotAForkLease,
    /// Attempted a fork rebind helper with a [`WriterLease`] lacking a head manifest/seq.
    MissingForkHead,
    /// `base_state` did not hold a recorded base matching `lease.head()`.
    ForkBaseMismatch,
    /// Supplied `root_bp` was a hole, disagreed with the base logical digest, or
    /// had `birth_txg > local_txg`.
    ForkRootBpMismatch,
    /// [`rebind_for_fork`] refused to rewind a lineage whose batcher, streamer,
    /// or base state had already advanced past `(lease.head(), lease.head_seq())`.
    LineageAlreadyAdvanced,
    /// [`rebind_for_fork`] detected partially bound state (only a subset of
    /// `base_state`, `batcher`, and `streamer` already bound to the fork lease).
    RebindStateConflict,
    /// `snapfs_core::AgentBaseState::set_from_pin` rejected the rebind.
    BaseRecord(BaseRecordError),
    /// `CheckpointStreamer` rejected the fork rebind.
    Streamer(StreamerError),
}

impl fmt::Display for WriterEpochError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding => f.write_str("invalid signed coordinator request encoding"),
            Self::InvalidSignerKey => f.write_str("invalid 32-byte Ed25519 signer key"),
            Self::SignerKeyMismatch => f.write_str("signed request signer key mismatch"),
            Self::DomainMismatch => f.write_str("signed request domain mismatch"),
            Self::OpTagMismatch => f.write_str("signed request operation tag mismatch"),
            Self::NonceMismatch => f.write_str("signed request challenge nonce mismatch"),
            Self::SequenceMismatch { expected, actual } => write!(
                f,
                "signed request sequence mismatch (signed {expected:?}, supplied {actual:?})"
            ),
            Self::InvalidSignature => f.write_str("invalid signed request Ed25519 signature"),
            Self::Identity(err) => write!(f, "identity error: {err}"),
            Self::Coordinator(err) => write!(f, "coordinator error: {err}"),
            Self::Manifest(err) => write!(f, "manifest error: {err}"),
            Self::ManifestLineageMismatch { .. } => {
                f.write_str("manifest lineage_id does not match requested lineage")
            }
            Self::InvalidForkTarget => f.write_str("fork new_lineage_id must differ from parent"),
            Self::EpochDidNotAdvance {
                prior_epoch,
                observed_epoch,
            } => write!(
                f,
                "acquire_writer returned non-advancing epoch (prior {prior_epoch}, observed {observed_epoch}); re-acquire required"
            ),
            Self::UnexpectedForkEpoch { expected, actual } => write!(
                f,
                "fork returned unexpected writer epoch (expected {expected}, got {actual})"
            ),
            Self::RecoveryFailed { reason } => {
                write!(f, "dropped-reply recovery failed closed: {reason}")
            }
            Self::NotAForkLease => f.write_str(
                "rebind_for_fork requires a LeaseOrigin::Fork or LeaseOrigin::ForkRootResume lease",
            ),
            Self::MissingForkHead => {
                f.write_str("writer lease does not carry a forked head manifest and sequence")
            }
            Self::ForkBaseMismatch => {
                f.write_str("agent base state does not match the forked lease head manifest")
            }
            Self::ForkRootBpMismatch => f.write_str(
                "fork root_bp must be non-hole with matching logical digest and birth_txg <= local_txg",
            ),
            Self::LineageAlreadyAdvanced => f.write_str(
                "lineage already advanced past forked head; refusing to rewind rebind",
            ),
            Self::RebindStateConflict => f.write_str(
                "partial fork rebind state detected across base_state, batcher, and streamer",
            ),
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
/// instance-key metadata (no private signing material). Note that calling
/// [`acquire_writer_on_resume`] again under the same key mints a higher epoch,
/// leaving any earlier `WriterLease` live in Rust but fenced on the coordinator.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct WriterLease {
    lineage_id: LineageId,
    writer_epoch: u64,
    head: Option<ManifestId>,
    head_seq: Option<u64>,
    instance_key: InstanceKey,
    origin: LeaseOrigin,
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

    /// Returns whether this lease originated from [`acquire_writer_on_resume`]
    /// or [`fork_from_checkpoint`].
    #[inline]
    #[must_use]
    pub const fn origin(&self) -> LeaseOrigin {
        self.origin
    }

    /// Seeds `batcher`'s lineage head tracker with this lease's `(head, head_seq)`
    /// when resuming or forking a non-empty lineage.
    ///
    /// Delegates directly to [`PinBatcher::seed_lineage_head`] (which
    /// overwrites unconditionally), so callers should invoke this only on a
    /// fresh batcher before pinning on `self.lineage_id`.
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

/// Pair returned by [`acquire_writer_on_resume`] and [`fork_from_checkpoint`],
/// exposing the signed request envelope alongside the non-`Clone` [`WriterLease`]
/// so `CK12`/`CK13` transport layers can transmit and audit it.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct AcquiredLease {
    /// Non-`Clone` fencing writer lease granted by the coordinator.
    pub lease: WriterLease,
    /// Canonical signed request envelope bound to `challenge_nonce`.
    pub signed_request: SignedCoordinatorRequest,
}

/// Validated, signed `AcquireWriter` request prepared without mutating the coordinator.
///
/// Returned by [`prepare_acquire_writer`]. `CK12`/`CK13` transports transmit
/// [`Self::signed_request`] (encoded via [`SignedCoordinatorRequest::encode`]),
/// and the server-side boundary verifies it via [`execute_signed_acquire_writer`]
/// **before** invoking [`Coordinator::acquire_writer`].
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAcquireWriter {
    /// Canonical signed `AcquireWriter` envelope ready for wire transmission.
    pub signed_request: SignedCoordinatorRequest,
    head_seq: Option<u64>,
    origin: LeaseOrigin,
}

impl PreparedAcquireWriter {
    /// Returns the verified manifest sequence number derived from `expected_head`,
    /// or `None` for initial lineage creation.
    #[inline]
    #[must_use]
    pub const fn head_seq(&self) -> Option<u64> {
        self.head_seq
    }

    /// Returns whether this prepared acquire is a normal [`LeaseOrigin::Resume`]
    /// or an un-advanced [`LeaseOrigin::ForkRootResume`].
    #[inline]
    #[must_use]
    pub const fn origin(&self) -> LeaseOrigin {
        self.origin
    }
}

/// Validated, signed `Fork` request prepared without mutating the coordinator.
///
/// Returned by [`prepare_fork`]. `CK12`/`CK13` transports transmit
/// [`Self::signed_request`] (encoded via [`SignedCoordinatorRequest::encode`]),
/// and the server-side boundary verifies it via [`execute_signed_fork`]
/// **before** invoking [`Coordinator::fork`].
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedFork {
    /// Canonical signed `Fork` envelope ready for wire transmission.
    pub signed_request: SignedCoordinatorRequest,
    forked_seq: u64,
}

impl PreparedFork {
    /// Returns the verified manifest sequence number derived from `forked_manifest`.
    #[inline]
    #[must_use]
    pub const fn forked_seq(&self) -> u64 {
        self.forked_seq
    }
}

/// Read-only inspection handle returned by [`open_readonly`] after checking
/// pinned-history membership on `Coordinator::get_lineage`.
///
/// Exposes no write, fork, or lease-conversion API. `observed_head` and
/// `observed_epoch` are unauthenticated point-in-time observations carrying no
/// write authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOnlyCheckpoint {
    lineage_id: LineageId,
    manifest_id: ManifestId,
    observed_head: Option<ManifestId>,
    observed_epoch: u64,
    is_head: bool,
}

impl ReadOnlyCheckpoint {
    /// Returns the lineage whose pinned history contained [`Self::manifest_id`].
    #[inline]
    #[must_use]
    pub const fn lineage_id(&self) -> LineageId {
        self.lineage_id
    }

    /// Returns the queried checkpoint's [`ManifestId`].
    #[inline]
    #[must_use]
    pub const fn manifest_id(&self) -> ManifestId {
        self.manifest_id
    }

    /// Returns the lineage head observed at query time.
    #[inline]
    #[must_use]
    pub const fn observed_head(&self) -> Option<ManifestId> {
        self.observed_head
    }

    /// Returns the writer epoch observed at query time (informational only).
    #[inline]
    #[must_use]
    pub const fn observed_epoch(&self) -> u64 {
        self.observed_epoch
    }

    /// Returns `true` if [`Self::manifest_id`] was the lineage head at query time.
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
/// under [`COORD_REQ_DOMAIN`], binding `challenge_nonce`.
pub fn sign_coordinator_request(
    signing_key: &SigningKeyHandle,
    request: CoordinatorRequest,
    challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
) -> Result<SignedCoordinatorRequest, WriterEpochError> {
    if !request.has_valid_parity() {
        return Err(WriterEpochError::InvalidEncoding);
    }
    let signer_key = InstanceKey::new(signing_key.public_key())?;
    let mut domain = [0u8; COORD_REQ_DOMAIN_LEN];
    domain.copy_from_slice(COORD_REQ_DOMAIN);

    let mut signed = SignedCoordinatorRequest {
        domain,
        op_tag: request.op_tag(),
        challenge_nonce,
        request,
        signer_key,
        signature: [0u8; ED25519_SIGNATURE_LEN],
    };
    let payload = signed.canonical_payload();
    signed.signature = signing_key.sign(&payload)?;
    Ok(signed)
}

/// Strictly verifies a [`SignedCoordinatorRequest`] against `expected_signer`
/// and `expected_nonce`.
///
/// Verification runs `ed25519_dalek::VerifyingKey::verify_strict` over the
/// canonical domain-separated payload before inspecting domain, operation tag,
/// nonce, or signer identity, so any single-field tamper reports
/// [`WriterEpochError::InvalidSignature`], while validly signed cross-domain,
/// cross-op, stale-nonce, or wrong-key requests report their specific mismatch
/// errors.
pub fn verify_signed_request(
    signed: &SignedCoordinatorRequest,
    expected_signer: &InstanceKey,
    expected_nonce: &[u8; COORD_REQ_NONCE_LEN],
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

    if !signed.request.has_valid_parity() {
        return Err(WriterEpochError::InvalidEncoding);
    }
    if !ct_eq(&signed.domain, COORD_REQ_DOMAIN) {
        return Err(WriterEpochError::DomainMismatch);
    }
    if signed.op_tag != signed.request.op_tag() {
        return Err(WriterEpochError::OpTagMismatch);
    }
    if !ct_eq(&signed.challenge_nonce, expected_nonce) {
        return Err(WriterEpochError::NonceMismatch);
    }
    if !ct_eq(signed.signer_key.as_bytes(), expected_signer.as_bytes()) {
        return Err(WriterEpochError::SignerKeyMismatch);
    }
    Ok(())
}

fn validate_manifest_and_id(
    manifest: &CheckpointManifest,
) -> Result<(ManifestId, u64), WriterEpochError> {
    // Local pre-check reuses `CoordinatorError::InvalidEpoch` before any mutating RPC.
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

/// Validates and signs an `AcquireWriter` request without mutating `coordinator`.
///
/// - When `expected_head` is `Some(manifest)`, validates `manifest` strictly
///   (nonzero `writer_epoch` and canonical [`CheckpointManifest::encode_with_id`])
///   and derives both `ManifestId` and `seq` from it **before** signing.
/// - Enforces `manifest.lineage_id == lineage_id`, **except** for the exact
///   un-advanced fork-root state where the child lineage's coordinator snapshot
///   has `head == Some(manifest_id)` and `pinned_history == [manifest_id]`, in
///   which case [`PreparedAcquireWriter::origin`] is set to
///   [`LeaseOrigin::ForkRootResume`] (accepted by [`rebind_for_fork`]).
///   Every other cross-lineage manifest fails closed with
///   [`WriterEpochError::ManifestLineageMismatch`].
/// - Signs a canonical `AcquireWriter` envelope bound to the single-use
///   `challenge_nonce` (replay protection is transport-enforced;
///   `SigningKeyHandle::sign` already performs verify-after-sign per §8.1).
///
/// Transmit [`PreparedAcquireWriter::signed_request`] to the coordinator
/// transport, which may verify and execute it via [`execute_signed_acquire_writer`]
/// (note: `CK13` wire v1 defers per-request signed envelopes, pending owner
/// sign-off, because it runs over an attested TLS 1.3 channel).
pub fn prepare_acquire_writer(
    coordinator: &mut dyn Coordinator,
    signing_key: &SigningKeyHandle,
    lineage_id: LineageId,
    expected_head: Option<&CheckpointManifest>,
    challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
) -> Result<PreparedAcquireWriter, WriterEpochError> {
    let prior_snapshot = coordinator.fetch_lineage(lineage_id)?;

    let (expected_head_id, head_seq, origin) = match expected_head {
        None => (None, None, LeaseOrigin::Resume),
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
            let origin = if is_unadvanced_fork_root {
                LeaseOrigin::ForkRootResume
            } else {
                LeaseOrigin::Resume
            };
            (Some(id), Some(seq), origin)
        }
    };

    let signed_request = sign_coordinator_request(
        signing_key,
        CoordinatorRequest::AcquireWriter {
            lineage_id,
            expected_head: expected_head_id,
            expected_head_seq: head_seq,
        },
        challenge_nonce,
    )?;

    Ok(PreparedAcquireWriter {
        signed_request,
        head_seq,
        origin,
    })
}

/// Verifies a signed `AcquireWriter` envelope **before** invoking
/// [`Coordinator::acquire_writer`], returning a non-`Clone` [`WriterLease`].
///
/// **Server-side / transport boundary:** [`Coordinator`] itself in
/// `coordinator.rs` remains unauthenticated. Full per-request envelope
/// verification is provided here for signed-envelope transports; `CK13` wire v1
/// defers per-request signed envelopes (pending owner sign-off) because it runs
/// over an attested TLS 1.3 channel.
///
/// Note: because `Coordinator::fetch_lineage` does not expose `fork_origin`,
/// callers pass `origin` (typically [`PreparedAcquireWriter::origin`]).
/// [`LeaseOrigin::ForkRootResume`] reflects the pre-RPC
/// `fetch_lineage` shape and widens only what [`rebind_for_fork`] accepts; it
/// mints no epoch. Passing [`LeaseOrigin::Fork`] (or `ForkRootResume` when
/// `expected_head` is `None`) is rejected with [`WriterEpochError::InvalidEncoding`]
/// before any mutating RPC.
///
/// - Rejects invalid signatures, wrong domain, mismatched operation tag (e.g., a
///   `Fork` envelope), stale/mismatched `challenge_nonce`, wrong signer key, or
///   mismatched `head_seq` (`WriterEpochError::SequenceMismatch` — the sequence
///   is bound inside the signed envelope and cannot be substituted by a
///   transport) **without** calling `coordinator.acquire_writer`.
/// - Pre-RPC `prior_epoch` inspection assumes linearizable `fetch_lineage`. If
///   the coordinator returns `Ok(epoch)` with `epoch <= prior_epoch`, returns
///   [`WriterEpochError::EpochDidNotAdvance`].
/// - Recovers from [`CoordinatorError::ReplyDropped`] by reading
///   [`Coordinator::fetch_lineage`] and verifying `expected_signer` owns an epoch
///   strictly greater than the pre-RPC epoch (or `1` on initial creation) at
///   `expected_head`; fails closed otherwise.
pub fn execute_signed_acquire_writer(
    coordinator: &mut dyn Coordinator,
    signed_request: &SignedCoordinatorRequest,
    expected_signer: &InstanceKey,
    expected_nonce: &[u8; COORD_REQ_NONCE_LEN],
    head_seq: Option<u64>,
    origin: LeaseOrigin,
) -> Result<WriterLease, WriterEpochError> {
    verify_signed_request(signed_request, expected_signer, expected_nonce)?;

    let CoordinatorRequest::AcquireWriter {
        lineage_id,
        expected_head,
        expected_head_seq,
    } = signed_request.request
    else {
        return Err(WriterEpochError::OpTagMismatch);
    };
    if expected_head_seq != head_seq {
        return Err(WriterEpochError::SequenceMismatch {
            expected: expected_head_seq,
            actual: head_seq,
        });
    }
    if origin == LeaseOrigin::Fork
        || (origin == LeaseOrigin::ForkRootResume && expected_head.is_none())
    {
        return Err(WriterEpochError::InvalidEncoding);
    }

    let prior_epoch = coordinator
        .fetch_lineage(lineage_id)?
        .map(|snap| snap.writer_epoch);
    let session = CoordinatorSession::new(*expected_signer);

    let writer_epoch = match coordinator.acquire_writer(&session, lineage_id, expected_head) {
        Ok(epoch) => {
            if epoch == 0 {
                return Err(WriterEpochError::Coordinator(
                    CoordinatorError::InvalidEpoch,
                ));
            }
            if let Some(prior) = prior_epoch {
                if epoch <= prior {
                    return Err(WriterEpochError::EpochDidNotAdvance {
                        prior_epoch: prior,
                        observed_epoch: epoch,
                    });
                }
            }
            epoch
        }
        Err(CoordinatorError::ReplyDropped) => recover_acquire_writer_after_dropped_reply(
            coordinator,
            lineage_id,
            expected_head,
            expected_signer,
            prior_epoch,
        )?,
        Err(err) => return Err(WriterEpochError::Coordinator(err)),
    };

    Ok(WriterLease {
        lineage_id,
        writer_epoch,
        head: expected_head,
        head_seq: expected_head_seq,
        instance_key: *expected_signer,
        origin,
    })
}

/// Convenience helper composing [`prepare_acquire_writer`] and
/// [`execute_signed_acquire_writer`] (§6.5).
///
/// The in-process verification check inside this composed helper only exercises
/// the API contract; meaningful authentication and replay protection require
/// `CK12`/`CK13` transports to split `prepare_*` and `execute_signed_*` across
/// the wire and enforce [`execute_signed_acquire_writer`] server-side before
/// any mutating RPC.
pub fn acquire_writer_on_resume(
    coordinator: &mut dyn Coordinator,
    signing_key: &SigningKeyHandle,
    lineage_id: LineageId,
    expected_head: Option<&CheckpointManifest>,
    challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
) -> Result<AcquiredLease, WriterEpochError> {
    let prepared = prepare_acquire_writer(
        coordinator,
        signing_key,
        lineage_id,
        expected_head,
        challenge_nonce,
    )?;
    let expected_signer = prepared.signed_request.signer_key;
    let lease = execute_signed_acquire_writer(
        coordinator,
        &prepared.signed_request,
        &expected_signer,
        &challenge_nonce,
        prepared.head_seq,
        prepared.origin,
    )?;
    Ok(AcquiredLease {
        lease,
        signed_request: prepared.signed_request,
    })
}

/// Checks whether `manifest_id` is in `lineage_id`'s pinned history via
/// [`Coordinator::query_manifest_membership`] (§6.6).
///
/// Never calls `acquire_writer` or `fork`, never bumps `writer_epoch`, and
/// never fences the active writer. On a forked child lineage this returns
/// [`CoordinatorError::ManifestNotInHistory`] for ancestors before the fork
/// point.
pub fn open_readonly(
    coordinator: &mut dyn Coordinator,
    lineage_id: LineageId,
    manifest_id: ManifestId,
) -> Result<ReadOnlyCheckpoint, WriterEpochError> {
    let (snapshot, is_member) = coordinator
        .query_manifest_membership(lineage_id, manifest_id)?
        .ok_or(WriterEpochError::Coordinator(
            CoordinatorError::UnknownLineage,
        ))?;
    if !is_member {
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

/// Validates and signs a `Fork` request without touching any coordinator.
///
/// - Rejects `new_lineage_id == parent_lineage` ([`WriterEpochError::InvalidForkTarget`]).
/// - Validates `forked_manifest` strictly (`lineage_id == parent_lineage`,
///   nonzero `writer_epoch`, and canonical [`CheckpointManifest::encode_with_id`])
///   and derives both `ManifestId` and `seq` from it **before** signing.
/// - Signs a canonical `Fork` envelope bound to `challenge_nonce`
///   (`SigningKeyHandle::sign` already performs verify-after-sign per §8.1).
///
/// Transmit [`PreparedFork::signed_request`] to the coordinator transport, which
/// must verify and execute it via [`execute_signed_fork`].
pub fn prepare_fork(
    signing_key: &SigningKeyHandle,
    parent_lineage: LineageId,
    forked_manifest: &CheckpointManifest,
    new_lineage_id: LineageId,
    challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
) -> Result<PreparedFork, WriterEpochError> {
    if new_lineage_id == parent_lineage {
        return Err(WriterEpochError::InvalidForkTarget);
    }

    let (forked_manifest_id, forked_seq) =
        verify_checkpoint_manifest(forked_manifest, parent_lineage)?;

    let signed_request = sign_coordinator_request(
        signing_key,
        CoordinatorRequest::Fork {
            parent_lineage,
            forked_manifest: forked_manifest_id,
            forked_seq,
            new_lineage_id,
        },
        challenge_nonce,
    )?;

    Ok(PreparedFork {
        signed_request,
        forked_seq,
    })
}

/// Verifies a signed `Fork` envelope **before** invoking [`Coordinator::fork`],
/// returning a non-`Clone` [`WriterLease`] tagged [`LeaseOrigin::Fork`] at
/// `writer_epoch = 1`.
///
/// **Server-side / transport boundary:** [`Coordinator`] itself in
/// `coordinator.rs` remains unauthenticated. Full per-request envelope
/// verification is provided here for signed-envelope transports; `CK13` wire v1
/// defers per-request signed envelopes (pending owner sign-off) because it runs
/// over an attested TLS 1.3 channel.
///
/// - Rejects invalid signatures, wrong domain, mismatched operation tag (e.g., an
///   `AcquireWriter` envelope), stale/mismatched `challenge_nonce`, wrong signer
///   key, mismatched `forked_seq` (`WriterEpochError::SequenceMismatch` — the
///   sequence is bound inside the signed envelope and cannot be substituted by
///   a transport), or `new_lineage_id == parent_lineage` **without** calling
///   `coordinator.fork`.
/// - Leaves `parent_lineage` untouched and recovers from
///   [`CoordinatorError::ReplyDropped`] by reading [`Coordinator::fetch_lineage`]
///   and verifying `epoch == 1`, `head == Some(forked_manifest)`,
///   `pinned_history == [forked_manifest]`, and `bound_key == expected_signer`.
pub fn execute_signed_fork(
    coordinator: &mut dyn Coordinator,
    signed_request: &SignedCoordinatorRequest,
    expected_signer: &InstanceKey,
    expected_nonce: &[u8; COORD_REQ_NONCE_LEN],
    forked_seq: u64,
) -> Result<WriterLease, WriterEpochError> {
    verify_signed_request(signed_request, expected_signer, expected_nonce)?;

    let CoordinatorRequest::Fork {
        parent_lineage,
        forked_manifest,
        forked_seq: signed_forked_seq,
        new_lineage_id,
    } = signed_request.request
    else {
        return Err(WriterEpochError::OpTagMismatch);
    };
    if signed_forked_seq != forked_seq {
        return Err(WriterEpochError::SequenceMismatch {
            expected: Some(signed_forked_seq),
            actual: Some(forked_seq),
        });
    }
    if new_lineage_id == parent_lineage {
        return Err(WriterEpochError::InvalidForkTarget);
    }

    let session = CoordinatorSession::new(*expected_signer);
    let writer_epoch =
        match coordinator.fork(&session, parent_lineage, forked_manifest, new_lineage_id) {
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
                forked_manifest,
                expected_signer,
            )?,
            Err(err) => return Err(WriterEpochError::Coordinator(err)),
        };

    Ok(WriterLease {
        lineage_id: new_lineage_id,
        writer_epoch,
        head: Some(forked_manifest),
        head_seq: Some(signed_forked_seq),
        instance_key: *expected_signer,
        origin: LeaseOrigin::Fork,
    })
}

/// Convenience helper composing [`prepare_fork`] and [`execute_signed_fork`] (§6.5).
///
/// The in-process verification check inside this composed helper only exercises
/// the API contract; meaningful authentication and replay protection require
/// `CK12`/`CK13` transports to split `prepare_*` and `execute_signed_*` across
/// the wire and enforce [`execute_signed_fork`] server-side before any mutating
/// RPC.
pub fn fork_from_checkpoint(
    coordinator: &mut dyn Coordinator,
    signing_key: &SigningKeyHandle,
    parent_lineage: LineageId,
    forked_manifest: &CheckpointManifest,
    new_lineage_id: LineageId,
    challenge_nonce: [u8; COORD_REQ_NONCE_LEN],
) -> Result<AcquiredLease, WriterEpochError> {
    let prepared = prepare_fork(
        signing_key,
        parent_lineage,
        forked_manifest,
        new_lineage_id,
        challenge_nonce,
    )?;
    let expected_signer = prepared.signed_request.signer_key;
    let lease = execute_signed_fork(
        coordinator,
        &prepared.signed_request,
        &expected_signer,
        &challenge_nonce,
        prepared.forked_seq,
    )?;
    Ok(AcquiredLease {
        lease,
        signed_request: prepared.signed_request,
    })
}

/// Atomically validates and rebinds `base_state`, `batcher`, and `streamer` to
/// a forked [`WriterLease`] (§6.5, `CK05`, `CK07`, `CK09`).
///
/// Validates **all** preconditions before mutating any argument:
/// 1. `lease.origin()` is [`LeaseOrigin::Fork`] or [`LeaseOrigin::ForkRootResume`]
///    ([`WriterEpochError::NotAForkLease`]).
/// 2. `lease.head()` and `lease.head_seq()` are both `Some`
///    ([`WriterEpochError::MissingForkHead`]), and `lease.writer_epoch() >= 1`
///    ([`CoordinatorError::InvalidEpoch`]).
/// 3. `base_state.current()` exists; if `base_state.active_lineage()` is already
///    `Some(lease.lineage_id())` with a different manifest, returns
///    [`WriterEpochError::LineageAlreadyAdvanced`]; otherwise requires
///    `manifest_id == forked_manifest` ([`WriterEpochError::ForkBaseMismatch`]).
///    Its recorded `base_logical_digest` and receiving-pool `local_txg` are
///    reused directly so callers cannot supply inconsistent values.
/// 4. `root_bp` is non-hole, has `root_bp.logical_blake3 == recorded_digest`,
///    and satisfies `root_bp.birth_txg <= local_txg`
///    ([`WriterEpochError::ForkRootBpMismatch`]).
/// 5. `agent_id` is registered in `streamer` (read-only check).
/// 6. Neither `batcher.lineage_head(lease.lineage_id())` nor `streamer`'s base
///    has already moved past `(forked_manifest, forked_seq)`
///    ([`WriterEpochError::LineageAlreadyAdvanced`]).
/// 7. Idempotency / partial-state guard:
///    - If **all three** (`base_state`, `batcher`, `streamer`) are already bound
///      to `(lease.lineage_id(), forked_manifest, forked_seq, root_bp)`, returns
///      `Ok(0)` without bumping `base_gen` in either `batcher` or `streamer`.
///    - If **only a subset** are already bound (partial state), returns
///      [`WriterEpochError::RebindStateConflict`] without mutating any state.
///
/// Note: `PinBatcher` and `CheckpointStreamer` do not store coordinator
/// `writer_epoch` per lineage head, so idempotency is keyed on
/// `(lineage_id, manifest_id, seq, root_bp)`.
///
/// Returns the number of stale pending pins purged from `batcher`.
///
/// **Caller hand-off (`CK11`):** After `rebind_for_fork`, `CK11` must relabel
/// the guest's `CheckpointStep` lineage to `lease.lineage_id()` (because
/// `CheckpointStreamer` rejects `SnapAck`s still carrying the parent lineage)
/// and supply matching publisher metadata (`seq = forked_seq + 1`,
/// `writer_epoch = lease.writer_epoch()`).
pub fn rebind_for_fork(
    lease: &WriterLease,
    agent_id: AgentId,
    base_state: &mut AgentBaseState,
    batcher: &mut PinBatcher,
    streamer: &mut CheckpointStreamer,
    root_bp: BlkPtr,
) -> Result<usize, WriterEpochError> {
    if !matches!(
        lease.origin,
        LeaseOrigin::Fork | LeaseOrigin::ForkRootResume
    ) {
        return Err(WriterEpochError::NotAForkLease);
    }
    if lease.writer_epoch == 0 {
        return Err(WriterEpochError::Coordinator(
            CoordinatorError::InvalidEpoch,
        ));
    }
    let (Some(forked_manifest), Some(forked_seq)) = (lease.head, lease.head_seq) else {
        return Err(WriterEpochError::MissingForkHead);
    };
    let Some(existing_base) = base_state.current() else {
        return Err(WriterEpochError::ForkBaseMismatch);
    };
    if base_state.active_lineage() == Some(lease.lineage_id)
        && existing_base.manifest_id != forked_manifest
    {
        return Err(WriterEpochError::LineageAlreadyAdvanced);
    }
    if existing_base.manifest_id != forked_manifest {
        return Err(WriterEpochError::ForkBaseMismatch);
    }
    let recorded_digest = existing_base.base_logical_digest;
    let recorded_local_txg = existing_base.local_txg;

    if root_bp.is_hole()
        || root_bp.logical_blake3 != recorded_digest
        || root_bp.birth_txg > recorded_local_txg
    {
        return Err(WriterEpochError::ForkRootBpMismatch);
    }

    // Read-only registration and state inspection before mutating anything.
    let streamer_base_state = streamer.base_state(agent_id)?;
    let streamer_root_bp = streamer.base_root_bp(agent_id)?;
    let batcher_head = batcher.lineage_head(lease.lineage_id);

    if let Some((head, seq)) = batcher_head {
        if head != forked_manifest || seq != forked_seq {
            return Err(WriterEpochError::LineageAlreadyAdvanced);
        }
    }
    if streamer_base_state.active_lineage() == Some(lease.lineage_id)
        && streamer_base_state
            .manifest_id()
            .is_some_and(|mid| mid != forked_manifest)
    {
        return Err(WriterEpochError::LineageAlreadyAdvanced);
    }

    let base_bound = base_state.active_lineage() == Some(lease.lineage_id)
        && base_state.manifest_id() == Some(forked_manifest);
    let batcher_bound = batcher_head == Some((forked_manifest, forked_seq));
    let streamer_bound = streamer_base_state.active_lineage() == Some(lease.lineage_id)
        && streamer_base_state.manifest_id() == Some(forked_manifest)
        && streamer_root_bp == Some(root_bp);

    if base_bound && batcher_bound && streamer_bound {
        return Ok(0);
    }
    // Note: a batcher pre-seeded via `WriterLease::seed_pin_batcher` has
    // `batcher_bound == true` while `base_bound == false && streamer_bound == false`;
    // allow that exact case to complete rebinding all three in lockstep, while
    // rejecting any partial `base_state` or `streamer` binding as a conflict.
    if base_bound || streamer_bound {
        return Err(WriterEpochError::RebindStateConflict);
    }

    base_state.clear_on_branch_switch(lease.lineage_id);
    base_state.set_from_pin(
        forked_manifest,
        recorded_digest,
        recorded_local_txg,
        lease.lineage_id,
    )?;

    let cancelled = batcher.clear_base_on_branch_switch(agent_id, lease.lineage_id);
    batcher.seed_lineage_head(lease.lineage_id, forked_manifest, forked_seq);

    streamer.clear_base_on_branch_switch(agent_id, lease.lineage_id)?;
    streamer.confirm_pin(
        agent_id,
        forked_manifest,
        recorded_digest,
        recorded_local_txg,
        root_bp,
        lease.lineage_id,
    )?;

    Ok(cancelled)
}

fn recover_acquire_writer_after_dropped_reply(
    coordinator: &mut dyn Coordinator,
    lineage_id: LineageId,
    expected_head: Option<ManifestId>,
    instance_key: &InstanceKey,
    prior_epoch: Option<u64>,
) -> Result<u64, WriterEpochError> {
    let snapshot = match coordinator.fetch_lineage(lineage_id) {
        Ok(Some(snap)) => snap,
        Ok(None) => {
            return Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::LineageMissing,
            });
        }
        Err(_) => {
            return Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::StateUnreadable,
            });
        }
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
    coordinator: &mut dyn Coordinator,
    new_lineage_id: LineageId,
    forked_manifest: ManifestId,
    instance_key: &InstanceKey,
) -> Result<u64, WriterEpochError> {
    let snapshot = match coordinator.fetch_lineage(new_lineage_id) {
        Ok(Some(snap)) => snap,
        Ok(None) => {
            return Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::LineageMissing,
            });
        }
        Err(_) => {
            return Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::StateUnreadable,
            });
        }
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

// Mirrors the crate's module-local constant-time comparison helper
// (`identity.rs`, `restore.rs`, `publisher.rs`, `mock_kms.rs`).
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

    use ckpt_types::{ObjectRef, DIGEST_128_LEN};
    use frame_api::P0Frame;
    use frame_api::UntypedSliceOps;
    use frame_mock::p0_mock::{MockArenaView, MockP0Frame};
    use hv_abi::{
        snap_ctrl_g2p_slot_offset, SnapAck, SnapCommitAckNotice, SNAP_CTRL_P2G_DATA,
        SNAP_CTRL_P2G_RING,
    };
    use snapfs_core::{
        validate_block_range, BlockId, BlockIo, BlockIoError, CheckpointAck, CheckpointStep,
        CreateAttrs, FsOps, PoolLayout, SnapFs, Txg, BLOCK_SIZE, DEFAULT_LOG_BLOCKS,
    };

    use super::*;
    use crate::coordinator::{
        CoordinatorFault, LineageSnapshot, MockCoordinator, PinRootEntry, PinRootOutcome,
    };
    use crate::device_ring::P0FrameEventInjector;
    use crate::identity::{BootIdentity, EntropySource};
    use crate::object_store::MockObjectStore;
    use crate::packfile::{TenantId, PACKFILE_DEK_LEN};
    use crate::pin_batcher::{PinBatcherError, PinTerminalReason};
    use crate::publisher::{
        CheckpointPublisher, PublishMetadata, PublishedCheckpoint, PublisherConfig,
    };
    use crate::restore::{restore_checkpoint, RestoreConfig};
    use crate::streamer::{AgentStreamConfig, BlockIoReader, SendMode};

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

    struct SplitMixRng(u64);

    impl EntropySource for SplitMixRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IdentityError> {
            for chunk in out.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[derive(Clone)]
    struct MemIo {
        blocks: Vec<[u8; BLOCK_SIZE]>,
    }

    impl MemIo {
        fn new(num_blocks: u64) -> Self {
            Self {
                blocks: vec![[0u8; BLOCK_SIZE]; num_blocks as usize],
            }
        }
    }

    impl BlockIo for MemIo {
        fn num_blocks(&self) -> u64 {
            self.blocks.len() as u64
        }

        fn read_blocks(&mut self, start: BlockId, buf: &mut [u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]
                    .copy_from_slice(&self.blocks[start.get() as usize + i]);
            }
            Ok(())
        }

        fn write_blocks(&mut self, start: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let count = validate_block_range(self.num_blocks(), start, buf.len())? as usize;
            for i in 0..count {
                self.blocks[start.get() as usize + i]
                    .copy_from_slice(&buf[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    fn identity(seed: u8) -> BootIdentity {
        let mut rng = SeedRng(seed);
        BootIdentity::generate(&mut rng).expect("boot identity")
    }

    fn nonce(byte: u8) -> [u8; COORD_REQ_NONCE_LEN] {
        [byte; COORD_REQ_NONCE_LEN]
    }

    fn lid(byte: u8) -> LineageId {
        [byte; LINEAGE_ID_LEN]
    }

    fn mid(byte: u8) -> ManifestId {
        ManifestId::from_bytes([byte; DIGEST_256_LEN])
    }

    /// Real non-hole `BlkPtr` (`offset_blocks != HOLE`) for fork rebind validation tests.
    fn real_bp(txg: u64, fill: u8) -> BlkPtr {
        let mut bp = BlkPtr::hole();
        bp.offset_blocks = BlockId::new(100);
        bp.birth_txg = Txg::new(txg);
        bp.phys_len_sectors = 8;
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
            root_bp: real_bp(local_txg, digest_fill.wrapping_add(3)),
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

    fn write_g2p_ack(arena: &MockArenaView, slot_idx: u32, ack: &SnapAck) -> u32 {
        let off = snap_ctrl_g2p_slot_offset(slot_idx);
        arena
            .write_bytes(off, &ack.encode().expect("encode SnapAck"))
            .expect("write g2p slot");
        off as u32
    }

    fn write_file(fs: &mut SnapFs<MemIo>, name: &str, data: &[u8], now_ns: u64) {
        let root = fs.root();
        let entry = fs
            .create(
                root,
                name.as_bytes(),
                CreateAttrs {
                    mode: 0o100_644,
                    uid: 1,
                    gid: 1,
                    now_ns,
                },
            )
            .expect("create file");
        fs.write(entry, 0, data, now_ns).expect("write file");
    }

    fn read_file(fs: &mut SnapFs<MemIo>, name: &str) -> Option<Vec<u8>> {
        let root = fs.root();
        let entry = fs.lookup_at(root, name.as_bytes()).ok()?;
        let st = fs.getattr(entry.handle).expect("getattr");
        let mut buf = vec![0u8; st.size as usize];
        if !buf.is_empty() {
            let n = fs.read(entry.handle, 0, &mut buf).expect("read");
            buf.truncate(n);
        }
        Some(buf)
    }

    /// Test wrapper injecting concurrent foreign wins or hostile replies.
    struct HostileCoordinator {
        inner: MockCoordinator,
        acquire_override: Option<Result<u64, CoordinatorError>>,
        fork_override: Option<Result<u64, CoordinatorError>>,
        snapshot_override: Option<Option<LineageSnapshot>>,
        race_acquire: Option<(LineageId, InstanceKey)>,
        race_fork: Option<(LineageId, ManifestId, InstanceKey)>,
        drop_acquire_no_commit: bool,
    }

    impl HostileCoordinator {
        fn new(inner: MockCoordinator) -> Self {
            Self {
                inner,
                acquire_override: None,
                fork_override: None,
                snapshot_override: None,
                race_acquire: None,
                race_fork: None,
                drop_acquire_no_commit: false,
            }
        }
    }

    impl Coordinator for HostileCoordinator {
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
            if let Some(res) = self.acquire_override.take() {
                return res;
            }
            if self.drop_acquire_no_commit {
                self.drop_acquire_no_commit = false;
                return Err(CoordinatorError::ReplyDropped);
            }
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
            if let Some(res) = self.fork_override.take() {
                return res;
            }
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
            // When `acquire_override` is armed (`Some`), `get_lineage` is the
            // pre-RPC check so return `inner` state; once `acquire_writer` or
            // `fork` has consumed the override, recovery sees `snapshot_override`.
            if self.acquire_override.is_none() && self.fork_override.is_none() {
                if let Some(ref ov) = self.snapshot_override {
                    return ov.clone();
                }
            }
            self.inner.get_lineage(lineage_id)
        }
    }

    #[test]
    fn signed_request_golden_vector_decode_and_per_field_tamper() {
        let id_a = identity(11);
        let id_b = identity(22);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");
        let n = nonce(0x42);

        // AcquireWriter golden canonical payload check (binding expected_head_seq).
        let acquire = sign_coordinator_request(
            id_a.signing_key(),
            CoordinatorRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: Some(mid(0xaa)),
                expected_head_seq: Some(7),
            },
            n,
        )
        .expect("sign acquire");
        let mut expected_payload = Vec::new();
        expected_payload.extend_from_slice(&(COORD_REQ_DOMAIN_LEN as u32).to_le_bytes());
        expected_payload.extend_from_slice(b"skyuos/p0-coord-req/v1");
        expected_payload.push(1);
        expected_payload.extend_from_slice(&n);
        expected_payload.extend_from_slice(&32u32.to_le_bytes());
        expected_payload.extend_from_slice(id_a.signing_key().public_key());
        expected_payload.extend_from_slice(&lid(1));
        expected_payload.push(1);
        expected_payload.extend_from_slice(&[0xaa; 32]);
        expected_payload.extend_from_slice(&7u64.to_le_bytes());
        assert_eq!(acquire.canonical_payload(), expected_payload);

        // Mismatched head/seq parity rejected by sign_coordinator_request.
        assert_eq!(
            sign_coordinator_request(
                id_a.signing_key(),
                CoordinatorRequest::AcquireWriter {
                    lineage_id: lid(1),
                    expected_head: Some(mid(0xaa)),
                    expected_head_seq: None,
                },
                n,
            ),
            Err(WriterEpochError::InvalidEncoding)
        );
        assert_eq!(
            sign_coordinator_request(
                id_a.signing_key(),
                CoordinatorRequest::AcquireWriter {
                    lineage_id: lid(1),
                    expected_head: None,
                    expected_head_seq: Some(0),
                },
                n,
            ),
            Err(WriterEpochError::InvalidEncoding)
        );

        // Wire encode/decode round-trip.
        let wire = acquire.encode();
        assert_eq!(wire.len(), expected_payload.len() + ED25519_SIGNATURE_LEN);
        let decoded = SignedCoordinatorRequest::decode(&wire).expect("decode acquire");
        assert_eq!(decoded, acquire);
        verify_signed_request(&decoded, session_a.instance_key(), &n).expect("verify acquire");

        // Framing errors rejected by decode.
        assert_eq!(
            SignedCoordinatorRequest::decode(&wire[..wire.len() - 1]),
            Err(WriterEpochError::InvalidEncoding)
        );
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(
            SignedCoordinatorRequest::decode(&trailing),
            Err(WriterEpochError::InvalidEncoding)
        );
        let mut bad_domain_len = wire.clone();
        bad_domain_len[0] = 5;
        assert_eq!(
            SignedCoordinatorRequest::decode(&bad_domain_len),
            Err(WriterEpochError::InvalidEncoding)
        );
        // Properly framed wire buffer with a 16-byte key (valid length for InstanceKey,
        // invalid for Ed25519) must be rejected strictly by decode's key_len == 32 check.
        let mut bad_key_wire = Vec::new();
        bad_key_wire.extend_from_slice(&(COORD_REQ_DOMAIN_LEN as u32).to_le_bytes());
        bad_key_wire.extend_from_slice(COORD_REQ_DOMAIN);
        bad_key_wire.push(COORD_OP_ACQUIRE_WRITER);
        bad_key_wire.extend_from_slice(&n);
        bad_key_wire.extend_from_slice(&16u32.to_le_bytes());
        bad_key_wire.extend_from_slice(&[0x55; 16]);
        bad_key_wire.extend_from_slice(&lid(1));
        bad_key_wire.push(EXPECTED_HEAD_NONE);
        bad_key_wire.extend_from_slice(&[0u8; ED25519_SIGNATURE_LEN]);
        assert_eq!(
            SignedCoordinatorRequest::decode(&bad_key_wire),
            Err(WriterEpochError::InvalidEncoding)
        );
        assert!(!ct_eq(b"skyuos-prefix-key", b"skyuos-prefix"));
        assert!(!ct_eq(b"skyuos-prefix", b"skyuos-prefix-key"));
        let mut bad_op_byte = wire.clone();
        bad_op_byte[4 + COORD_REQ_DOMAIN_LEN] = 99;
        assert_eq!(
            SignedCoordinatorRequest::decode(&bad_op_byte),
            Err(WriterEpochError::InvalidEncoding)
        );
        let mut bad_head_tag = wire.clone();
        bad_head_tag[4 + COORD_REQ_DOMAIN_LEN + 1 + COORD_REQ_NONCE_LEN + 4 + 32 + 16] = 2;
        assert_eq!(
            SignedCoordinatorRequest::decode(&bad_head_tag),
            Err(WriterEpochError::InvalidEncoding)
        );

        // Flip every byte offset in the canonical payload (including expected_head_seq) + signature.
        for i in 0..expected_payload.len() {
            let mut tampered = acquire.clone();
            let mut raw = tampered.encode();
            raw[i] ^= 0x01;
            if let Ok(dec) = SignedCoordinatorRequest::decode(&raw) {
                let err = verify_signed_request(&dec, session_a.instance_key(), &n)
                    .expect_err("tampered payload byte must fail verification");
                let key_start = 4 + COORD_REQ_DOMAIN_LEN + 1 + COORD_REQ_NONCE_LEN + 4;
                let key_end = key_start + ED25519_PUBKEY_LEN;
                if (key_start..key_end).contains(&i) {
                    assert!(
                        matches!(
                            err,
                            WriterEpochError::InvalidSignature | WriterEpochError::InvalidSignerKey
                        ),
                        "unexpected error {err:?} at key byte offset {i}"
                    );
                } else {
                    assert_eq!(err, WriterEpochError::InvalidSignature, "byte offset {i}");
                }
            }
            tampered.signature[0] ^= 0x80;
            assert_eq!(
                verify_signed_request(&tampered, session_a.instance_key(), &n),
                Err(WriterEpochError::InvalidSignature)
            );
        }

        // Validly signed mismatch checks: domain, op tag swap, nonce, signer key, parity.
        let mut wrong_domain = acquire.clone();
        wrong_domain.domain[0] ^= 0x01;
        wrong_domain.signature = id_a
            .signing_key()
            .sign(&wrong_domain.canonical_payload())
            .expect("sign");
        assert_eq!(
            verify_signed_request(&wrong_domain, session_a.instance_key(), &n),
            Err(WriterEpochError::DomainMismatch)
        );

        let mut wrong_op = acquire.clone();
        wrong_op.op_tag = COORD_OP_FORK;
        wrong_op.signature = id_a
            .signing_key()
            .sign(&wrong_op.canonical_payload())
            .expect("sign");
        assert_eq!(
            verify_signed_request(&wrong_op, session_a.instance_key(), &n),
            Err(WriterEpochError::OpTagMismatch)
        );

        let mut bad_parity = acquire.clone();
        bad_parity.request = CoordinatorRequest::AcquireWriter {
            lineage_id: lid(1),
            expected_head: Some(mid(0xaa)),
            expected_head_seq: None,
        };
        bad_parity.signature = id_a
            .signing_key()
            .sign(&bad_parity.canonical_payload())
            .expect("sign");
        assert_eq!(
            verify_signed_request(&bad_parity, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidEncoding)
        );

        let other_nonce = nonce(0x99);
        assert_eq!(
            verify_signed_request(&acquire, session_a.instance_key(), &other_nonce),
            Err(WriterEpochError::NonceMismatch)
        );
        assert_eq!(
            verify_signed_request(&acquire, session_b.instance_key(), &n),
            Err(WriterEpochError::SignerKeyMismatch)
        );

        // Non-32-byte key rejected (also exercises ct_eq length inequality).
        let mut short_key = acquire.clone();
        short_key.signer_key = InstanceKey::new(&[1, 2, 3]).expect("short key");
        assert_eq!(
            verify_signed_request(&short_key, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidSignerKey)
        );

        // Fork golden canonical payload (binding forked_seq), decode round-trip, and per-field tamper.
        let fork_req = sign_coordinator_request(
            id_a.signing_key(),
            CoordinatorRequest::Fork {
                parent_lineage: lid(1),
                forked_manifest: mid(0x11),
                forked_seq: 5,
                new_lineage_id: lid(9),
            },
            n,
        )
        .expect("sign fork");
        let mut expected_fork = Vec::new();
        expected_fork.extend_from_slice(&(COORD_REQ_DOMAIN_LEN as u32).to_le_bytes());
        expected_fork.extend_from_slice(b"skyuos/p0-coord-req/v1");
        expected_fork.push(2);
        expected_fork.extend_from_slice(&n);
        expected_fork.extend_from_slice(&32u32.to_le_bytes());
        expected_fork.extend_from_slice(id_a.signing_key().public_key());
        expected_fork.extend_from_slice(&lid(1));
        expected_fork.extend_from_slice(&[0x11; 32]);
        expected_fork.extend_from_slice(&5u64.to_le_bytes());
        expected_fork.extend_from_slice(&lid(9));
        assert_eq!(fork_req.canonical_payload(), expected_fork);

        let fork_wire = fork_req.encode();
        let fork_decoded = SignedCoordinatorRequest::decode(&fork_wire).expect("decode fork");
        assert_eq!(fork_decoded, fork_req);
        verify_signed_request(&fork_decoded, session_a.instance_key(), &n).expect("verify fork");

        let mut bad_parent = fork_req.clone();
        bad_parent.request = CoordinatorRequest::Fork {
            parent_lineage: lid(2),
            forked_manifest: mid(0x11),
            forked_seq: 5,
            new_lineage_id: lid(9),
        };
        assert_eq!(
            verify_signed_request(&bad_parent, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidSignature)
        );

        let mut bad_manifest = fork_req.clone();
        bad_manifest.request = CoordinatorRequest::Fork {
            parent_lineage: lid(1),
            forked_manifest: mid(0x12),
            forked_seq: 5,
            new_lineage_id: lid(9),
        };
        assert_eq!(
            verify_signed_request(&bad_manifest, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidSignature)
        );

        let mut bad_fork_seq = fork_req.clone();
        bad_fork_seq.request = CoordinatorRequest::Fork {
            parent_lineage: lid(1),
            forked_manifest: mid(0x11),
            forked_seq: 6,
            new_lineage_id: lid(9),
        };
        assert_eq!(
            verify_signed_request(&bad_fork_seq, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidSignature)
        );

        let mut bad_new_lineage = fork_req.clone();
        bad_new_lineage.request = CoordinatorRequest::Fork {
            parent_lineage: lid(1),
            forked_manifest: mid(0x11),
            forked_seq: 5,
            new_lineage_id: lid(10),
        };
        assert_eq!(
            verify_signed_request(&bad_new_lineage, session_a.instance_key(), &n),
            Err(WriterEpochError::InvalidSignature)
        );

        // AcquireWriter(None, None) round-trip.
        let create_req = sign_coordinator_request(
            id_a.signing_key(),
            CoordinatorRequest::AcquireWriter {
                lineage_id: lid(5),
                expected_head: None,
                expected_head_seq: None,
            },
            n,
        )
        .expect("sign create");
        let create_dec =
            SignedCoordinatorRequest::decode(&create_req.encode()).expect("decode create");
        assert_eq!(create_dec, create_req);
        verify_signed_request(&create_dec, session_a.instance_key(), &n).expect("verify create");
    }

    #[test]
    fn resume_at_head_fences_previous_writer_and_returns_verified_signed_request() {
        let id_a = identity(1);
        let id_b = identity(2);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();
        let n1 = nonce(0x11);
        let n2 = nonce(0x22);

        let acq_a = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(1), None, n1)
            .expect("create lineage");
        verify_signed_request(&acq_a.signed_request, session_a.instance_key(), &n1)
            .expect("signed acquire a valid");
        assert_eq!(
            acq_a.signed_request.request,
            CoordinatorRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: None,
                expected_head_seq: None,
            }
        );
        assert_eq!(acq_a.lease.origin(), LeaseOrigin::Resume);
        assert_eq!(acq_a.lease.writer_epoch(), 1);
        assert!(!acq_a.lease.seed_pin_batcher(&mut batcher));

        let m0 = make_published(1, lid(1), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);
        let m1 = make_published(1, lid(1), 1, 1, 2, Some(m0.manifest_id), 0x20, 0);
        batcher.enqueue(&m1).expect("enqueue m1");
        assert_eq!(batcher.tick(&mut coord, &session_a, 150).confirmed.len(), 1);

        // Non-head resume fails without fencing A.
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_b.signing_key(),
                lid(1),
                Some(&m0.manifest),
                n2,
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::HeadMismatch {
                    current_head: Some(m1.manifest_id),
                }
            ))
        );
        assert_eq!(coord.get_lineage(lid(1)).expect("lineage").writer_epoch, 1);

        // Resume at head M1 fences A.
        let acq_b = acquire_writer_on_resume(
            &mut coord,
            id_b.signing_key(),
            lid(1),
            Some(&m1.manifest),
            n2,
        )
        .expect("resume at head");
        verify_signed_request(&acq_b.signed_request, session_b.instance_key(), &n2)
            .expect("signed acquire b valid");
        assert_eq!(
            acq_b.signed_request.request,
            CoordinatorRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: Some(m1.manifest_id),
                expected_head_seq: Some(1),
            }
        );
        assert_eq!(acq_b.lease.writer_epoch(), 2);
        assert_eq!(acq_b.lease.head(), Some(m1.manifest_id));
        assert_eq!(acq_b.lease.head_seq(), Some(1));

        // A's stale epoch-1 pin fails with FencedEpoch.
        let m2_stale = make_published(1, lid(1), 2, 1, 3, Some(m1.manifest_id), 0x30, 0);
        batcher.enqueue(&m2_stale).expect("enqueue stale");
        let r = batcher.tick(&mut coord, &session_a, 200);
        assert_eq!(
            r.failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );

        // B seeds fresh PinBatcher and pins M2 under epoch 2.
        let mut batcher_b = PinBatcher::new();
        assert!(acq_b.lease.seed_pin_batcher(&mut batcher_b));
        let m2_b = make_published(1, lid(1), 2, 2, 3, Some(m1.manifest_id), 0x31, 0);
        batcher_b.enqueue(&m2_b).expect("enqueue m2_b");
        let r_b = batcher_b.tick(&mut coord, &session_b, 250);
        assert_eq!(r_b.confirmed.len(), 1);
        assert_eq!(r_b.confirmed[0].writer_epoch, 2);
    }

    #[test]
    fn manifest_verification_and_crash_after_fork_root_resume() {
        let id_parent = identity(81);
        let id_child_old = identity(82);
        let id_child_new = identity(83);
        let session_parent = session_from_identity(&id_parent).expect("parent session");
        let session_child_old = session_from_identity(&id_child_old).expect("old child session");
        let session_child_new = session_from_identity(&id_child_new).expect("new child session");
        let mut coord = MockCoordinator::new();
        let mut parent_batcher = PinBatcher::new();
        let n = nonce(0x55);

        let _p = acquire_writer_on_resume(&mut coord, id_parent.signing_key(), lid(80), None, n)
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

        // Tampered seq / wrong lineage / invalid epoch / invalid seq rejected before mutation.
        let mut bad_seq = m1.manifest.clone();
        bad_seq.seq = 99;
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(80),
                Some(&bad_seq),
                n,
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::HeadMismatch {
                    current_head: Some(m1.manifest_id),
                }
            ))
        );
        let foreign_m = make_published(1, lid(99), 0, 1, 1, None, 0x77, 0);
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(80),
                Some(&foreign_m.manifest),
                n,
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(80),
                actual: lid(99),
            })
        );
        let mut zero_epoch = m1.manifest.clone();
        zero_epoch.writer_epoch = 0;
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(80),
                Some(&zero_epoch),
                n,
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::InvalidEpoch
            ))
        );
        let mut invalid_seq = m1.manifest.clone();
        invalid_seq.seq = 0;
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(80),
                Some(&invalid_seq),
                n,
            ),
            Err(WriterEpochError::Manifest(ManifestError::InvalidSeq))
        );
        assert_eq!(coord.get_lineage(lid(80)).expect("parent").writer_epoch, 1);

        // Fork rejects same lineage, tampered seq, wrong lineage, invalid epoch/seq without creating child.
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_child_old.signing_key(),
                lid(80),
                &m0.manifest,
                lid(80),
                n,
            ),
            Err(WriterEpochError::InvalidForkTarget)
        );
        let mut bad_fork_seq = m0.manifest.clone();
        bad_fork_seq.seq = 42;
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_child_old.signing_key(),
                lid(80),
                &bad_fork_seq,
                lid(81),
                n,
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::ManifestNotInHistory
            ))
        );
        assert_eq!(coord.get_lineage(lid(81)), None);
        assert_eq!(
            fork_from_checkpoint(
                &mut coord,
                id_child_old.signing_key(),
                lid(80),
                &foreign_m.manifest,
                lid(81),
                n,
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(80),
                actual: lid(99),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)), None);

        // Child forks from M0 at epoch 1 and verifies signed request.
        let fork_acq = fork_from_checkpoint(
            &mut coord,
            id_child_old.signing_key(),
            lid(80),
            &m0.manifest,
            lid(81),
            n,
        )
        .expect("fork child");
        verify_signed_request(
            &fork_acq.signed_request,
            session_child_old.instance_key(),
            &n,
        )
        .expect("verify fork signed req");
        assert_eq!(
            fork_acq.signed_request.request,
            CoordinatorRequest::Fork {
                parent_lineage: lid(80),
                forked_manifest: m0.manifest_id,
                forked_seq: 0,
                new_lineage_id: lid(81),
            }
        );
        assert_eq!(fork_acq.lease.origin(), LeaseOrigin::Fork);

        // Non-root M1 and tampered M0 rejected on un-advanced fork root without bumping epoch.
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(81),
                Some(&m1.manifest),
                n,
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        let mut tampered_m0 = m0.manifest.clone();
        tampered_m0.seq = 7;
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_new.signing_key(),
                lid(81),
                Some(&tampered_m0),
                n,
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)).expect("child").writer_epoch, 1);

        // Authentic parent fork-root M0 recovers the crashed child lineage (epoch 1 -> 2).
        let resumed = acquire_writer_on_resume(
            &mut coord,
            id_child_new.signing_key(),
            lid(81),
            Some(&m0.manifest),
            n,
        )
        .expect("recover un-advanced fork root");
        assert_eq!(resumed.lease.writer_epoch(), 2);
        assert_eq!(resumed.lease.origin(), LeaseOrigin::ForkRootResume);
        assert_eq!(resumed.lease.head(), Some(m0.manifest_id));
        assert_eq!(resumed.lease.head_seq(), Some(0));

        // Old writer fenced; new writer pins child_m1 (seq = 1, base = Some(m0), epoch = 2).
        let mut old_batcher = PinBatcher::new();
        old_batcher.seed_lineage_head(lid(81), m0.manifest_id, 0);
        let stale_m1 = make_published(1, lid(81), 1, 1, 3, Some(m0.manifest_id), 0x30, 0);
        old_batcher.enqueue(&stale_m1).expect("enqueue stale");
        assert_eq!(
            old_batcher.tick(&mut coord, &session_child_old, 200).failed[0].reason,
            PinTerminalReason::FencedEpoch { current_epoch: 2 }
        );

        let mut new_batcher = PinBatcher::new();
        assert!(resumed.lease.seed_pin_batcher(&mut new_batcher));
        let child_m1 = make_published(1, lid(81), 1, 2, 3, Some(m0.manifest_id), 0x31, 0);
        new_batcher.enqueue(&child_m1).expect("enqueue child_m1");
        assert_eq!(
            new_batcher
                .tick(&mut coord, &session_child_new, 250)
                .confirmed
                .len(),
            1
        );

        // Wrong seq on child lineage returns exact ChainMismatch.
        let bad_child = make_published(1, lid(81), 0, 2, 4, None, 0x32, 0);
        assert_eq!(
            new_batcher.enqueue(&bad_child),
            Err(PinBatcherError::ChainMismatch {
                lineage_id: lid(81),
                expected_base: Some(child_m1.manifest_id),
                actual_base: None,
                expected_seq: Some(2),
                actual_seq: 0,
            })
        );

        // Once child_m1 is pinned, parent M0 is rejected again before RPC.
        assert_eq!(
            acquire_writer_on_resume(
                &mut coord,
                id_child_old.signing_key(),
                lid(81),
                Some(&m0.manifest),
                n,
            ),
            Err(WriterEpochError::ManifestLineageMismatch {
                expected: lid(81),
                actual: lid(80),
            })
        );
        assert_eq!(coord.get_lineage(lid(81)).expect("child").writer_epoch, 2);
    }

    #[test]
    fn rebind_for_fork_validates_atomically_and_is_idempotent() {
        let id_p = identity(15);
        let id_c = identity(16);
        let session_p = session_from_identity(&id_p).expect("session p");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();
        let n = nonce(0x15);

        let resume_acq = acquire_writer_on_resume(&mut coord, id_p.signing_key(), lid(10), None, n)
            .expect("create parent");
        let m0 = make_published(1, lid(10), 0, 1, 10, None, 0x10, 0);
        let m1 = make_published(1, lid(10), 1, 1, 11, Some(m0.manifest_id), 0x20, 0);
        batcher.enqueue(&m0).expect("m0");
        batcher.enqueue(&m1).expect("m1");
        assert_eq!(batcher.tick(&mut coord, &session_p, 100).confirmed.len(), 1);
        assert_eq!(batcher.tick(&mut coord, &session_p, 150).confirmed.len(), 1);

        let fork_acq = fork_from_checkpoint(
            &mut coord,
            id_c.signing_key(),
            lid(10),
            &m0.manifest,
            lid(20),
            n,
        )
        .expect("fork");

        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("layout");
        let mut streamer = CheckpointStreamer::new();
        let mut base_state = AgentBaseState::with_lineage(lid(10));
        let local_txg = Txg::new(5);
        let good_bp = real_bp(5, m0.root_logical_blake3[0]);

        // 1. Non-fork lease rejected.
        assert_eq!(
            rebind_for_fork(
                &resume_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                good_bp,
            ),
            Err(WriterEpochError::NotAForkLease)
        );

        // 2. Empty base_state rejected.
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                good_bp,
            ),
            Err(WriterEpochError::ForkBaseMismatch)
        );

        // 3. Base state pointing at M1 instead of M0 rejected.
        base_state
            .set_from_pin(m1.manifest_id, m1.root_logical_blake3, local_txg, lid(10))
            .expect("set m1 base");
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                good_bp,
            ),
            Err(WriterEpochError::ForkBaseMismatch)
        );

        // Set matching M0 base state.
        base_state.clear_on_rollback();
        base_state
            .set_from_pin(m0.manifest_id, m0.root_logical_blake3, local_txg, lid(10))
            .expect("set m0 base");

        // 4. Hole root_bp, wrong digest, and birth_txg > local_txg rejected without mutating batcher.
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                BlkPtr::hole(),
            ),
            Err(WriterEpochError::ForkRootBpMismatch)
        );
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                real_bp(5, 0xff),
            ),
            Err(WriterEpochError::ForkRootBpMismatch)
        );
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                real_bp(6, m0.root_logical_blake3[0]),
            ),
            Err(WriterEpochError::ForkRootBpMismatch)
        );

        // 5. Unknown agent in streamer rejected before mutating base_state or batcher.
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                good_bp,
            ),
            Err(WriterEpochError::Streamer(StreamerError::UnknownAgent(
                AgentId(1)
            )))
        );
        assert_eq!(base_state.active_lineage(), Some(lid(10)));
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 0));
        assert_eq!(batcher.lineage_head(lid(20)), None);

        // Register agent and queue a stale parent pin to prove commit purges it.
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
        let stale_m2 = make_published(1, lid(10), 2, 1, 12, Some(m1.manifest_id), 0x25, 0);
        batcher.enqueue(&stale_m2).expect("stale m2");

        // 6. Atomic commit succeeds and keeps base_gen in lockstep (1 == 1).
        let cancelled = rebind_for_fork(
            &fork_acq.lease,
            AgentId(1),
            &mut base_state,
            &mut batcher,
            &mut streamer,
            good_bp,
        )
        .expect("rebind succeeds");
        assert_eq!(cancelled, 1);
        assert_eq!(base_state.active_lineage(), Some(lid(20)));
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(streamer.agent_base_gen(AgentId(1)).expect("base_gen"), 1);
        assert_eq!(batcher.lineage_head(lid(20)), Some((m0.manifest_id, 0)));

        // 7. Repeating rebind_for_fork is idempotent: base_gen stays at 1.
        let cancelled_again = rebind_for_fork(
            &fork_acq.lease,
            AgentId(1),
            &mut base_state,
            &mut batcher,
            &mut streamer,
            good_bp,
        )
        .expect("idempotent rebind");
        assert_eq!(cancelled_again, 0);
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(streamer.agent_base_gen(AgentId(1)).expect("base_gen"), 1);

        // 8. Rewind-after-advance: once batcher pins child_m1, rebinding the same
        //    lease fails closed with LineageAlreadyAdvanced and zero base_gen bump.
        let session_c = session_from_identity(&id_c).expect("session c");
        let child_m1 = make_published(1, lid(20), 1, 1, 6, Some(m0.manifest_id), 0x40, 1);
        batcher.enqueue(&child_m1).expect("enqueue child_m1");
        assert_eq!(batcher.tick(&mut coord, &session_c, 200).confirmed.len(), 1);
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut batcher,
                &mut streamer,
                good_bp,
            ),
            Err(WriterEpochError::LineageAlreadyAdvanced)
        );
        assert_eq!(batcher.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(streamer.agent_base_gen(AgentId(1)).expect("base_gen"), 1);

        // Also reject when only streamer has advanced to child_m1.
        let mut adv_batcher = PinBatcher::new();
        adv_batcher.seed_lineage_head(lid(20), m0.manifest_id, 0);
        let mut adv_streamer = CheckpointStreamer::new();
        adv_streamer
            .register_agent(
                AgentStreamConfig::new(
                    AgentId(1),
                    TenantId::new("tenant-a").expect("tenant"),
                    lid(20),
                    layout,
                    "tenant-a",
                )
                .expect("cfg"),
            )
            .expect("reg");
        adv_streamer
            .confirm_pin(
                AgentId(1),
                child_m1.manifest_id,
                child_m1.root_logical_blake3,
                Txg::new(6),
                real_bp(6, child_m1.root_logical_blake3[0]),
                lid(20),
            )
            .expect("confirm child_m1");
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_state,
                &mut adv_batcher,
                &mut adv_streamer,
                good_bp,
            ),
            Err(WriterEpochError::LineageAlreadyAdvanced)
        );
        assert_eq!(adv_batcher.agent_guard(AgentId(1)), (0, 0));
        assert_eq!(
            adv_streamer.agent_base_gen(AgentId(1)).expect("base_gen"),
            0
        );

        // 9. Partial-state rebind checks (kill all idempotency-term mutants).
        let make_fresh_streamer = |lineage: LineageId| {
            let mut s = CheckpointStreamer::new();
            s.register_agent(
                AgentStreamConfig::new(
                    AgentId(1),
                    TenantId::new("tenant-a").expect("tenant"),
                    lineage,
                    layout,
                    "tenant-a",
                )
                .expect("cfg"),
            )
            .expect("reg");
            s
        };
        let mut parent_base = AgentBaseState::with_lineage(lid(10));
        parent_base
            .set_from_pin(m0.manifest_id, m0.root_logical_blake3, local_txg, lid(10))
            .expect("parent base");
        let mut child_base = AgentBaseState::with_lineage(lid(20));
        child_base
            .set_from_pin(m0.manifest_id, m0.root_logical_blake3, local_txg, lid(20))
            .expect("child base");

        // (a) Only base_state bound to child.
        let mut b_only_base = PinBatcher::new();
        let mut s_only_base = make_fresh_streamer(lid(10));
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut child_base,
                &mut b_only_base,
                &mut s_only_base,
                good_bp,
            ),
            Err(WriterEpochError::RebindStateConflict)
        );
        assert_eq!(b_only_base.agent_guard(AgentId(1)), (0, 0));
        assert_eq!(s_only_base.agent_base_gen(AgentId(1)).expect("base_gen"), 0);

        // (b) Pre-seeded batcher via `lease.seed_pin_batcher` completes rebind cleanly in lockstep.
        let mut b_seeded = PinBatcher::new();
        assert!(fork_acq.lease.seed_pin_batcher(&mut b_seeded));
        let mut s_fresh_child = make_fresh_streamer(lid(20)); // manifest_id == None (fresh on child)
        let mut base_for_seed = parent_base;
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_for_seed,
                &mut b_seeded,
                &mut s_fresh_child,
                good_bp,
            ),
            Ok(0)
        );
        assert_eq!(base_for_seed.active_lineage(), Some(lid(20)));
        assert_eq!(b_seeded.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(
            s_fresh_child.agent_base_gen(AgentId(1)).expect("base_gen"),
            1
        );

        // (c) Only streamer bound to child -> RebindStateConflict.
        let mut b_only_streamer = PinBatcher::new();
        let mut s_only_streamer = make_fresh_streamer(lid(20));
        s_only_streamer
            .confirm_pin(
                AgentId(1),
                m0.manifest_id,
                m0.root_logical_blake3,
                local_txg,
                good_bp,
                lid(20),
            )
            .expect("confirm m0");
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut parent_base,
                &mut b_only_streamer,
                &mut s_only_streamer,
                good_bp,
            ),
            Err(WriterEpochError::RebindStateConflict)
        );
        assert_eq!(b_only_streamer.agent_guard(AgentId(1)), (0, 0));
        assert_eq!(
            s_only_streamer
                .agent_base_gen(AgentId(1))
                .expect("base_gen"),
            0
        );

        // (d) Matching head manifest with mismatched seq in batcher -> LineageAlreadyAdvanced.
        let mut b_bad_seq = PinBatcher::new();
        b_bad_seq.seed_lineage_head(lid(20), m0.manifest_id, 99);
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut child_base,
                &mut b_bad_seq,
                &mut s_only_streamer,
                good_bp,
            ),
            Err(WriterEpochError::LineageAlreadyAdvanced)
        );
        assert_eq!(b_bad_seq.agent_guard(AgentId(1)), (0, 0));

        // (d2) Matching seq (0) with mismatched head manifest (m1 != m0) in batcher -> LineageAlreadyAdvanced.
        let mut b_bad_head = PinBatcher::new();
        b_bad_head.seed_lineage_head(lid(20), m1.manifest_id, 0);
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut child_base,
                &mut b_bad_head,
                &mut s_only_streamer,
                good_bp,
            ),
            Err(WriterEpochError::LineageAlreadyAdvanced)
        );
        assert_eq!(b_bad_head.agent_guard(AgentId(1)), (0, 0));

        // (e) All three bound with mismatched streamer root_bp -> RebindStateConflict.
        let mut b_ok = PinBatcher::new();
        b_ok.seed_lineage_head(lid(20), m0.manifest_id, 0);
        let mut s_bad_bp = make_fresh_streamer(lid(20));
        let mut alt_bp = good_bp;
        alt_bp.offset_blocks = BlockId::new(200);
        s_bad_bp
            .confirm_pin(
                AgentId(1),
                m0.manifest_id,
                m0.root_logical_blake3,
                local_txg,
                alt_bp,
                lid(20),
            )
            .expect("confirm alt bp");
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut child_base,
                &mut b_ok,
                &mut s_bad_bp,
                good_bp,
            ),
            Err(WriterEpochError::RebindStateConflict)
        );
        assert_eq!(b_ok.agent_guard(AgentId(1)), (0, 0));
        assert_eq!(s_bad_bp.agent_base_gen(AgentId(1)).expect("base_gen"), 0);

        // (f) Parent-lineage streamer already at m0 with the exact same root_bp is NOT
        //     already bound to child; rebind_for_fork moves it to child and bumps base_gen to 1.
        let mut b_parent_s = PinBatcher::new();
        let mut s_parent_at_m0 = make_fresh_streamer(lid(10));
        s_parent_at_m0
            .confirm_pin(
                AgentId(1),
                m0.manifest_id,
                m0.root_logical_blake3,
                local_txg,
                good_bp,
                lid(10),
            )
            .expect("confirm m0 on parent");
        let mut base_parent_s = parent_base;
        assert_eq!(
            rebind_for_fork(
                &fork_acq.lease,
                AgentId(1),
                &mut base_parent_s,
                &mut b_parent_s,
                &mut s_parent_at_m0,
                good_bp,
            ),
            Ok(0)
        );
        assert_eq!(
            s_parent_at_m0
                .base_state(AgentId(1))
                .expect("base")
                .active_lineage(),
            Some(lid(20))
        );
        assert_eq!(b_parent_s.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(
            s_parent_at_m0.agent_base_gen(AgentId(1)).expect("base_gen"),
            1
        );
    }

    #[test]
    fn readonly_open_of_non_head_and_fork_ancestor_behavior() {
        let id_a = identity(3);
        let id_c = identity(4);
        let session_a = session_from_identity(&id_a).expect("session a");
        let mut coord = MockCoordinator::new();
        let mut batcher = PinBatcher::new();
        let n = nonce(0x03);

        let _l = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(2), None, n)
            .expect("create");
        let m0 = make_published(1, lid(2), 0, 1, 1, None, 0x11, 0);
        let m1 = make_published(1, lid(2), 1, 1, 2, Some(m0.manifest_id), 0x22, 0);
        let m2 = make_published(1, lid(2), 2, 1, 3, Some(m1.manifest_id), 0x33, 0);
        batcher.enqueue(&m0).expect("m0");
        batcher.enqueue(&m1).expect("m1");
        batcher.enqueue(&m2).expect("m2");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);
        assert_eq!(batcher.tick(&mut coord, &session_a, 150).confirmed.len(), 1);
        assert_eq!(batcher.tick(&mut coord, &session_a, 200).confirmed.len(), 1);

        let ro = open_readonly(&mut coord, lid(2), m0.manifest_id).expect("readonly m0");
        assert!(!ro.is_head());
        assert_eq!(ro.observed_head(), Some(m2.manifest_id));
        assert_eq!(ro.observed_epoch(), 1);
        assert!(open_readonly(&mut coord, lid(2), m2.manifest_id)
            .expect("readonly head")
            .is_head());
        assert_eq!(
            open_readonly(&mut coord, lid(99), m0.manifest_id),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::UnknownLineage
            ))
        );
        assert_eq!(
            open_readonly(&mut coord, lid(2), mid(0xff)),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::ManifestNotInHistory
            ))
        );

        // Fork from M1: ancestor M0 is not in child's pinned_history.
        let _f = fork_from_checkpoint(
            &mut coord,
            id_c.signing_key(),
            lid(2),
            &m1.manifest,
            lid(3),
            n,
        )
        .expect("fork");
        assert_eq!(
            open_readonly(&mut coord, lid(3), m0.manifest_id),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::ManifestNotInHistory
            ))
        );
        assert!(open_readonly(&mut coord, lid(3), m1.manifest_id)
            .expect("child root")
            .is_head());
    }

    #[test]
    fn hostile_coordinator_and_reply_dropped_recovery_exhaustiveness() {
        let id_a = identity(41);
        let id_b = identity(42);
        let session_a = session_from_identity(&id_a).expect("session a");
        let session_b = session_from_identity(&id_b).expect("session b");
        let n = nonce(0x41);

        // Own-key win on initial creation and resume with DropNextAcquireWriterReply.
        let mut coord = MockCoordinator::new();
        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        let created = acquire_writer_on_resume(&mut coord, id_a.signing_key(), lid(30), None, n)
            .expect("recover create");
        assert_eq!(created.lease.writer_epoch(), 1);

        let mut batcher = PinBatcher::new();
        let m0 = make_published(1, lid(30), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("m0");
        assert_eq!(batcher.tick(&mut coord, &session_a, 100).confirmed.len(), 1);
        let m1 = make_published(1, lid(30), 1, 1, 2, Some(m0.manifest_id), 0x20, 0);
        batcher.enqueue(&m1).expect("m1");
        assert_eq!(batcher.tick(&mut coord, &session_a, 150).confirmed.len(), 1);

        coord.inject_fault(CoordinatorFault::DropNextAcquireWriterReply);
        let resumed = acquire_writer_on_resume(
            &mut coord,
            id_a.signing_key(),
            lid(30),
            Some(&m1.manifest),
            n,
        )
        .expect("recover resume");
        assert_eq!(resumed.lease.writer_epoch(), 2);

        // Hostile Ok(0) epoch on acquire.
        let mut h = HostileCoordinator::new(coord);
        h.acquire_override = Some(Ok(0));
        assert_eq!(
            acquire_writer_on_resume(&mut h, id_a.signing_key(), lid(30), Some(&m1.manifest), n),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::InvalidEpoch
            ))
        );

        // Hostile Ok(epoch <= prior) returns distinct EpochDidNotAdvance variant.
        h.acquire_override = Some(Ok(2));
        assert_eq!(
            acquire_writer_on_resume(&mut h, id_a.signing_key(), lid(30), Some(&m1.manifest), n),
            Err(WriterEpochError::EpochDidNotAdvance {
                prior_epoch: 2,
                observed_epoch: 2,
            })
        );

        // EpochOverflow passes through cleanly.
        h.acquire_override = Some(Err(CoordinatorError::EpochOverflow));
        assert_eq!(
            acquire_writer_on_resume(&mut h, id_a.signing_key(), lid(30), Some(&m1.manifest), n),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::EpochOverflow
            ))
        );

        // Foreign writer race on acquire.
        h.race_acquire = Some((lid(30), *session_b.instance_key()));
        assert_eq!(
            acquire_writer_on_resume(&mut h, id_a.signing_key(), lid(30), Some(&m1.manifest), n),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 3 },
            })
        );

        // Dropped reply with no commit (stale own-key epoch).
        h.drop_acquire_no_commit = true;
        let mut stale_inner = MockCoordinator::new();
        stale_inner
            .seed_lineage(lid(31), Some(m1.manifest_id), 1, *session_a.instance_key())
            .expect("seed");
        let mut stale = HostileCoordinator::new(stale_inner);
        stale.drop_acquire_no_commit = true;
        assert_eq!(
            acquire_writer_on_resume(
                &mut stale,
                id_a.signing_key(),
                lid(31),
                Some(&m1.manifest),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::EpochDidNotAdvance {
                    prior_epoch: 1,
                    observed_epoch: 1,
                },
            })
        );

        // Dropped create reply where snapshot already sits at epoch 2 (> 1) fails closed.
        let mut bad_create = HostileCoordinator::new(MockCoordinator::new());
        bad_create.acquire_override = Some(Err(CoordinatorError::ReplyDropped));
        bad_create.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(32),
            head: None,
            writer_epoch: 2,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![],
        }));
        assert_eq!(
            acquire_writer_on_resume(&mut bad_create, id_a.signing_key(), lid(32), None, n),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::EpochDidNotAdvance {
                    prior_epoch: 0,
                    observed_epoch: 2,
                },
            })
        );

        // Dropped acquire reply with missing snapshot / wrong lineage / wrong head.
        bad_create.acquire_override = Some(Err(CoordinatorError::ReplyDropped));
        bad_create.snapshot_override = Some(None);
        assert_eq!(
            acquire_writer_on_resume(&mut bad_create, id_a.signing_key(), lid(32), None, n),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::LineageMissing,
            })
        );
        bad_create.acquire_override = Some(Err(CoordinatorError::ReplyDropped));
        bad_create.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(99),
            head: None,
            writer_epoch: 1,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![],
        }));
        assert_eq!(
            acquire_writer_on_resume(&mut bad_create, id_a.signing_key(), lid(32), None, n),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::LineageIdMismatch,
            })
        );
        bad_create.acquire_override = Some(Err(CoordinatorError::ReplyDropped));
        bad_create.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(32),
            head: Some(m0.manifest_id),
            writer_epoch: 1,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![m0.manifest_id],
        }));
        assert_eq!(
            acquire_writer_on_resume(&mut bad_create, id_a.signing_key(), lid(32), None, n),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::HeadChanged {
                    expected: None,
                    actual: Some(m0.manifest_id),
                },
            })
        );

        // Hostile fork replies & dropped-reply snapshot mismatches.
        let mut fc = MockCoordinator::new();
        let _p = acquire_writer_on_resume(&mut fc, id_a.signing_key(), lid(40), None, n)
            .expect("create parent");
        let mut pb = PinBatcher::new();
        let pm0 = make_published(1, lid(40), 0, 1, 1, None, 0x10, 0);
        pb.enqueue(&pm0).expect("pm0");
        assert_eq!(pb.tick(&mut fc, &session_a, 100).confirmed.len(), 1);

        fc.inject_fault(CoordinatorFault::DropNextForkReply);
        let fork_ok = fork_from_checkpoint(
            &mut fc,
            id_a.signing_key(),
            lid(40),
            &pm0.manifest,
            lid(41),
            n,
        )
        .expect("recover own fork");
        assert_eq!(fork_ok.lease.writer_epoch(), 1);

        let mut hf = HostileCoordinator::new(fc);
        hf.fork_override = Some(Ok(2));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(42),
                n,
            ),
            Err(WriterEpochError::UnexpectedForkEpoch {
                expected: 1,
                actual: 2,
            })
        );
        hf.race_fork = Some((lid(43), pm0.manifest_id, *session_b.instance_key()));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(43),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 1 },
            })
        );

        hf.fork_override = Some(Err(CoordinatorError::ReplyDropped));
        hf.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(99),
            head: Some(pm0.manifest_id),
            writer_epoch: 1,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![pm0.manifest_id],
        }));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(44),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::LineageIdMismatch,
            })
        );
        hf.fork_override = Some(Err(CoordinatorError::ReplyDropped));
        hf.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(44),
            head: Some(pm0.manifest_id),
            writer_epoch: 2,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![pm0.manifest_id],
        }));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(44),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::UnexpectedForkEpoch {
                    expected: 1,
                    actual: 2,
                },
            })
        );
        hf.fork_override = Some(Err(CoordinatorError::ReplyDropped));
        hf.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(44),
            head: Some(pm0.manifest_id),
            writer_epoch: 1,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![pm0.manifest_id, m1.manifest_id],
        }));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(44),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::HeadChanged {
                    expected: Some(pm0.manifest_id),
                    actual: Some(pm0.manifest_id),
                },
            })
        );

        // Fork recovery where pinned_history == [pm0] but head != Some(pm0).
        hf.fork_override = Some(Err(CoordinatorError::ReplyDropped));
        hf.snapshot_override = Some(Some(LineageSnapshot {
            lineage_id: lid(44),
            head: Some(m1.manifest_id),
            writer_epoch: 1,
            bound_key: *session_a.instance_key(),
            pinned_history: vec![pm0.manifest_id],
        }));
        assert_eq!(
            fork_from_checkpoint(
                &mut hf,
                id_a.signing_key(),
                lid(40),
                &pm0.manifest,
                lid(44),
                n,
            ),
            Err(WriterEpochError::RecoveryFailed {
                reason: RecoveryFailureReason::HeadChanged {
                    expected: Some(pm0.manifest_id),
                    actual: Some(m1.manifest_id),
                },
            })
        );

        // Real MockCoordinator EpochOverflow via seed_lineage at u64::MAX.
        let mut overflow_coord = MockCoordinator::new();
        let m_ov = make_published(1, lid(49), 0, 1, 1, None, 0x19, 0);
        overflow_coord
            .seed_lineage(
                lid(49),
                Some(m_ov.manifest_id),
                u64::MAX,
                *session_a.instance_key(),
            )
            .expect("seed u64::MAX");
        assert_eq!(
            acquire_writer_on_resume(
                &mut overflow_coord,
                id_b.signing_key(),
                lid(49),
                Some(&m_ov.manifest),
                n,
            ),
            Err(WriterEpochError::Coordinator(
                CoordinatorError::EpochOverflow
            ))
        );
    }

    #[test]
    fn end_to_end_fork_edge_emits_incremental_and_restores_via_ck09() {
        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("layout");
        let log_key = [0x42; 32];
        let parent_lineage = lid(0xa1);
        let child_lineage = lid(0xb2);
        let tenant = TenantId::new("tenant-fork").expect("tenant");
        let dek = [0x99; PACKFILE_DEK_LEN];
        let prefix = "tenant-fork/agent-1";
        let mut rng = SplitMixRng(0x1234_5678);

        let id_parent = identity(61);
        let id_child = identity(62);
        let session_parent = session_from_identity(&id_parent).expect("parent session");
        let session_child = session_from_identity(&id_child).expect("child session");
        let n = nonce(0x77);

        let mut store = MockObjectStore::new();
        let mut coord = MockCoordinator::new();
        let mut publisher =
            CheckpointPublisher::with_config(PublisherConfig::default()).expect("publisher");
        let mut batcher = PinBatcher::new();
        let mut frame = MockP0Frame::with_arena_size(0, 2, 0x6000).expect("mock frame");

        let _p_acq =
            acquire_writer_on_resume(&mut coord, id_parent.signing_key(), parent_lineage, None, n)
                .expect("create parent");

        let mut parent_fs = SnapFs::format(
            MemIo::new(layout.total_blocks()),
            layout,
            log_key,
            64,
            1,
            false,
        )
        .expect("format");
        write_file(&mut parent_fs, "parent.txt", b"base-from-m0", 1);
        let mut parent_step = CheckpointStep::for_pool(parent_lineage, parent_fs.pool(), false);

        let mut parent_streamer = CheckpointStreamer::new();
        parent_streamer
            .register_agent(
                AgentStreamConfig::new(AgentId(1), tenant.clone(), parent_lineage, layout, prefix)
                    .expect("cfg"),
            )
            .expect("register");

        let stream_publish_pin = |fs: &mut SnapFs<MemIo>,
                                  step: &mut CheckpointStep,
                                  frame: &mut MockP0Frame,
                                  slot_idx: u32,
                                  streamer: &mut CheckpointStreamer,
                                  publisher: &mut CheckpointPublisher,
                                  batcher: &mut PinBatcher,
                                  coord: &mut MockCoordinator,
                                  session: &CoordinatorSession,
                                  store: &mut MockObjectStore,
                                  rng: &mut SplitMixRng,
                                  seq: u64,
                                  writer_epoch: u64,
                                  now_ns: u64,
                                  tick_ms: u64|
         -> (SendMode, PublishedCheckpoint) {
            let CheckpointAck::Committed { ack, .. } = fs
                .checkpoint_for_send_with_step(step, now_ns, true)
                .expect("checkpoint commit")
            else {
                panic!("expected committed ack");
            };
            let off = write_g2p_ack(frame.agent_arena(1).expect("arena"), slot_idx, &ack);
            let arena = frame.agent_arena(1).expect("arena").clone();
            let mut inj = P0FrameEventInjector(frame);
            let staged = streamer
                .stream_checkpoint_from_notice(
                    AgentId(1),
                    &SnapCommitAckNotice {
                        partition_id: 1,
                        reserved: 0,
                        ack_dma_off: off,
                    },
                    &arena,
                    BlockIoReader(fs.io_mut()),
                    &dek,
                    rng,
                    &mut inj,
                )
                .expect("stream")
                .expect("staged");
            let mode = staged.mode;
            let meta = PublishMetadata::new(seq, writer_epoch, prefix).expect("meta");
            let published = publisher
                .publish_staged(store, &staged, &meta)
                .expect("publish");
            batcher.enqueue(&published).expect("enqueue");
            let report = batcher.tick(coord, session, tick_ms);
            assert_eq!(report.confirmed.len(), 1, "expected confirmed pin");
            PinBatcher::apply_confirmed_to_streamer(streamer, &report.confirmed[0])
                .expect("apply confirmed");

            // Drain SnapRelease so the 2-hold cap never triggers.
            let mut p2g_copy = vec![0u8; SNAP_CTRL_P2G_DATA.len];
            frame
                .agent_arena(1)
                .expect("arena")
                .read_bytes(SNAP_CTRL_P2G_DATA.offset, &mut p2g_copy)
                .expect("read p2g");
            let p2g_head = frame
                .agent_arena(1)
                .expect("arena")
                .load_u32_acquire(SNAP_CTRL_P2G_RING.offset)
                .expect("load p2g head");
            let mut p2g_tail = slot_idx;
            let mut unused_io = MemIo::new(layout.total_blocks());
            let _ = step
                .handle_doorbell(
                    fs.pool_mut(),
                    &mut unused_io,
                    &p2g_copy,
                    p2g_head,
                    &mut p2g_tail,
                    false,
                    now_ns + 1,
                    false,
                )
                .expect("drain release");
            (mode, published)
        };

        // M0 (Full) and M1 (Incremental) on parent lineage.
        let (m0_mode, m0) = stream_publish_pin(
            &mut parent_fs,
            &mut parent_step,
            &mut frame,
            0,
            &mut parent_streamer,
            &mut publisher,
            &mut batcher,
            &mut coord,
            &session_parent,
            &mut store,
            &mut rng,
            0,
            1,
            10,
            100,
        );
        assert!(matches!(m0_mode, SendMode::Full));

        write_file(&mut parent_fs, "parent_after.txt", b"only-on-parent", 15);
        let (m1_mode, _m1) = stream_publish_pin(
            &mut parent_fs,
            &mut parent_step,
            &mut frame,
            1,
            &mut parent_streamer,
            &mut publisher,
            &mut batcher,
            &mut coord,
            &session_parent,
            &mut store,
            &mut rng,
            1,
            1,
            20,
            150,
        );
        assert!(matches!(
            m1_mode,
            SendMode::Incremental {
                base_manifest_id,
                ..
            } if base_manifest_id == m0.manifest_id
        ));

        // Restore non-head M0 into a fresh volume via CK09 restore_checkpoint.
        let mut child_io = MemIo::new(layout.total_blocks());
        let restore_cfg = RestoreConfig::new(tenant.clone(), parent_lineage, layout, log_key);
        let mut restored_m0 = restore_checkpoint(
            &mut store,
            prefix,
            m0.manifest_id,
            &dek,
            &restore_cfg,
            &mut child_io,
        )
        .expect("restore M0");
        let mut child_fs = SnapFs::open(child_io, layout, None, 64, false)
            .expect("open result")
            .expect("open restored M0");
        let real_m0_bp = child_fs.pool().last_uberblock().expect("uberblock").root_bp;
        assert!(!real_m0_bp.is_hole());

        // Fork child lineage from M0 (epoch 1), then simulate a crash before the
        // first child checkpoint by resuming via acquire_writer_on_resume (epoch 2,
        // LeaseOrigin::ForkRootResume) before calling rebind_for_fork.
        let fork_acq = fork_from_checkpoint(
            &mut coord,
            id_child.signing_key(),
            parent_lineage,
            &m0.manifest,
            child_lineage,
            n,
        )
        .expect("fork from M0");
        assert_eq!(fork_acq.lease.origin(), LeaseOrigin::Fork);
        assert_eq!(fork_acq.lease.writer_epoch(), 1);

        let id_child_recovered = identity(63);
        let session_child_recovered =
            session_from_identity(&id_child_recovered).expect("recovered session");
        let resumed_fork_acq = acquire_writer_on_resume(
            &mut coord,
            id_child_recovered.signing_key(),
            child_lineage,
            Some(&m0.manifest),
            nonce(0x78),
        )
        .expect("fork-root resume after crash");
        assert_eq!(resumed_fork_acq.lease.origin(), LeaseOrigin::ForkRootResume);
        assert_eq!(resumed_fork_acq.lease.writer_epoch(), 2);

        let mut child_batcher = PinBatcher::new();
        let mut child_streamer = CheckpointStreamer::new();
        child_streamer
            .register_agent(
                AgentStreamConfig::new(AgentId(1), tenant.clone(), parent_lineage, layout, prefix)
                    .expect("child cfg"),
            )
            .expect("register child");
        rebind_for_fork(
            &resumed_fork_acq.lease,
            AgentId(1),
            &mut restored_m0.base_state,
            &mut child_batcher,
            &mut child_streamer,
            real_m0_bp,
        )
        .expect("rebind child for fork-root resume");

        // Relabel child CheckpointStep to child_lineage (CK11 contract), write child.txt,
        // and confirm the production sender emits Incremental { base = M0 } at epoch 2.
        let mut child_frame = MockP0Frame::with_arena_size(0, 2, 0x6000).expect("child frame");
        let mut child_step = CheckpointStep::for_pool(child_lineage, child_fs.pool(), false);
        write_file(&mut child_fs, "child.txt", b"diverged-on-child", 25);
        let (child_mode, child_m1) = stream_publish_pin(
            &mut child_fs,
            &mut child_step,
            &mut child_frame,
            0,
            &mut child_streamer,
            &mut publisher,
            &mut child_batcher,
            &mut coord,
            &session_child_recovered,
            &mut store,
            &mut rng,
            1,
            2,
            30,
            200,
        );
        assert_eq!(
            child_mode,
            SendMode::Incremental {
                base_manifest_id: m0.manifest_id,
                base_txg: restored_m0.local_commit_txg,
            }
        );
        assert_eq!(child_m1.base, Some(m0.manifest_id));
        assert_eq!(child_m1.seq, 1);
        assert_eq!(child_m1.writer_epoch, 2);

        // Restore the forked child checkpoint through CK09 and verify contents.
        let mut verify_io = MemIo::new(layout.total_blocks());
        let child_restore_cfg = RestoreConfig::new(tenant, child_lineage, layout, log_key);
        let child_restored = restore_checkpoint(
            &mut store,
            prefix,
            child_m1.manifest_id,
            &dek,
            &child_restore_cfg,
            &mut verify_io,
        )
        .expect("restore child_m1");
        assert_eq!(
            child_restored.chain_ids,
            vec![m0.manifest_id, child_m1.manifest_id]
        );
        let mut verify_fs = SnapFs::open(verify_io, layout, None, 64, false)
            .expect("open result")
            .expect("open verify");
        assert_eq!(
            read_file(&mut verify_fs, "parent.txt").as_deref(),
            Some(b"base-from-m0".as_slice())
        );
        assert_eq!(
            read_file(&mut verify_fs, "child.txt").as_deref(),
            Some(b"diverged-on-child".as_slice())
        );
        assert_eq!(read_file(&mut verify_fs, "parent_after.txt"), None);
        let _ = session_child;
    }

    #[test]
    fn error_display_messages_are_specific() {
        assert!(WriterEpochError::InvalidEncoding
            .to_string()
            .contains("encoding"));
        assert!(WriterEpochError::NonceMismatch
            .to_string()
            .contains("nonce"));
        assert!(WriterEpochError::NotAForkLease
            .to_string()
            .contains("ForkRootResume"));
        assert!(WriterEpochError::SequenceMismatch {
            expected: Some(0),
            actual: Some(1),
        }
        .to_string()
        .contains("sequence mismatch"));
        assert!(WriterEpochError::LineageAlreadyAdvanced
            .to_string()
            .contains("already advanced"));
        assert!(WriterEpochError::RebindStateConflict
            .to_string()
            .contains("partial fork rebind"));
        assert!(WriterEpochError::ForkBaseMismatch
            .to_string()
            .contains("base state"));
        assert!(WriterEpochError::ForkRootBpMismatch
            .to_string()
            .contains("root_bp"));
        assert!(WriterEpochError::EpochDidNotAdvance {
            prior_epoch: 2,
            observed_epoch: 2,
        }
        .to_string()
        .contains("re-acquire"));
        assert!(WriterEpochError::RecoveryFailed {
            reason: RecoveryFailureReason::ForeignWriterWon { current_epoch: 4 },
        }
        .to_string()
        .contains("foreign writer owns epoch 4"));
        assert!(RecoveryFailureReason::HeadChanged {
            expected: None,
            actual: Some(mid(1)),
        }
        .to_string()
        .contains("head changed"));
        assert!(RecoveryFailureReason::EpochDidNotAdvance {
            prior_epoch: 1,
            observed_epoch: 1,
        }
        .to_string()
        .contains("prior 1, observed 1"));
    }

    struct CountingCoordinator {
        inner: MockCoordinator,
        acquire_calls: usize,
        fork_calls: usize,
    }

    impl CountingCoordinator {
        fn new(inner: MockCoordinator) -> Self {
            Self {
                inner,
                acquire_calls: 0,
                fork_calls: 0,
            }
        }
    }

    impl Coordinator for CountingCoordinator {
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
            self.acquire_calls += 1;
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
            self.fork_calls += 1;
            self.inner
                .fork(session, parent_lineage, forked_manifest, new_lineage_id)
        }

        fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
            self.inner.get_lineage(lineage_id)
        }
    }

    #[test]
    fn transport_boundary_rejects_stale_wrong_key_op_and_tampered_wire_before_mutation() {
        let id_owner = identity(91);
        let id_other = identity(92);
        let session_owner = session_from_identity(&id_owner).expect("owner session");
        let session_other = session_from_identity(&id_other).expect("other session");
        let init_nonce = nonce(0xa1);
        let acq_nonce = nonce(0xa5);
        let fork_nonce = nonce(0xb7);
        let bad_fork_nonce = nonce(0xc9);
        let stale_nonce = nonce(0x5a);

        // Seed parent lineage with M0 via normal flow.
        let mut inner = MockCoordinator::new();
        let mut batcher = PinBatcher::new();
        let _init = acquire_writer_on_resume(
            &mut inner,
            id_owner.signing_key(),
            lid(90),
            None,
            init_nonce,
        )
        .expect("create lineage");
        let m0 = make_published(1, lid(90), 0, 1, 1, None, 0x10, 0);
        batcher.enqueue(&m0).expect("enqueue m0");
        assert_eq!(
            batcher
                .tick(&mut inner, &session_owner, 100)
                .confirmed
                .len(),
            1
        );
        let snapshot_before = inner.get_lineage(lid(90)).expect("parent snapshot");

        let mut coord = CountingCoordinator::new(inner);

        // Prepare both requests with distinct single-use nonces without mutating coordinator.
        let prep_acquire = prepare_acquire_writer(
            &mut coord,
            id_other.signing_key(),
            lid(90),
            Some(&m0.manifest),
            acq_nonce,
        )
        .expect("prepare acquire");
        assert_eq!(
            prepare_fork(
                id_other.signing_key(),
                lid(90),
                &m0.manifest,
                lid(90),
                fork_nonce,
            ),
            Err(WriterEpochError::InvalidForkTarget)
        );
        let prep_fork = prepare_fork(
            id_other.signing_key(),
            lid(90),
            &m0.manifest,
            lid(91),
            fork_nonce,
        )
        .expect("prepare fork");
        assert_eq!(coord.acquire_calls, 0);
        assert_eq!(coord.fork_calls, 0);
        assert_eq!(prep_acquire.head_seq(), Some(0));
        assert_eq!(prep_acquire.origin(), LeaseOrigin::Resume);
        assert_eq!(prep_fork.forked_seq(), 0);

        // --- AcquireWriter transport boundary rejections ---
        // 1. Stale nonce
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_acquire.signed_request,
                session_other.instance_key(),
                &stale_nonce,
                prep_acquire.head_seq(),
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::NonceMismatch)
        );
        // 2. Wrong authenticated signer key
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_acquire.signed_request,
                session_owner.instance_key(),
                &acq_nonce,
                prep_acquire.head_seq(),
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::SignerKeyMismatch)
        );
        // 3. Wrong operation (Fork envelope sent to AcquireWriter endpoint)
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_fork.signed_request,
                session_other.instance_key(),
                &fork_nonce,
                prep_acquire.head_seq(),
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::OpTagMismatch)
        );
        // 4. Single-byte-tampered wire envelope (flip last byte in signature)
        let mut tampered_acq_wire = prep_acquire.signed_request.encode();
        let last = tampered_acq_wire.len() - 1;
        tampered_acq_wire[last] ^= 0x01;
        let tampered_acq =
            SignedCoordinatorRequest::decode(&tampered_acq_wire).expect("decode tampered acquire");
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &tampered_acq,
                session_other.instance_key(),
                &acq_nonce,
                prep_acquire.head_seq(),
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::InvalidSignature)
        );
        // 5. Mismatched head_seq (None vs signed Some(0), and Some(1) vs signed Some(0))
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_acquire.signed_request,
                session_other.instance_key(),
                &acq_nonce,
                None,
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::SequenceMismatch {
                expected: Some(0),
                actual: None,
            })
        );
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_acquire.signed_request,
                session_other.instance_key(),
                &acq_nonce,
                Some(1),
                prep_acquire.origin(),
            ),
            Err(WriterEpochError::SequenceMismatch {
                expected: Some(0),
                actual: Some(1),
            })
        );
        // 6. LeaseOrigin::Fork is forbidden on execute_signed_acquire_writer.
        assert_eq!(
            execute_signed_acquire_writer(
                &mut coord,
                &prep_acquire.signed_request,
                session_other.instance_key(),
                &acq_nonce,
                prep_acquire.head_seq(),
                LeaseOrigin::Fork,
            ),
            Err(WriterEpochError::InvalidEncoding)
        );

        // --- Fork transport boundary rejections ---
        // 1. Stale nonce
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &prep_fork.signed_request,
                session_other.instance_key(),
                &stale_nonce,
                prep_fork.forked_seq(),
            ),
            Err(WriterEpochError::NonceMismatch)
        );
        // 2. Wrong authenticated signer key
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &prep_fork.signed_request,
                session_owner.instance_key(),
                &fork_nonce,
                prep_fork.forked_seq(),
            ),
            Err(WriterEpochError::SignerKeyMismatch)
        );
        // 3. Wrong operation (AcquireWriter envelope sent to Fork endpoint)
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &prep_acquire.signed_request,
                session_other.instance_key(),
                &acq_nonce,
                prep_fork.forked_seq(),
            ),
            Err(WriterEpochError::OpTagMismatch)
        );
        // 4. Single-byte-tampered wire envelope (flip last byte in signature)
        let mut tampered_fork_wire = prep_fork.signed_request.encode();
        let last_f = tampered_fork_wire.len() - 1;
        tampered_fork_wire[last_f] ^= 0x01;
        let tampered_fork =
            SignedCoordinatorRequest::decode(&tampered_fork_wire).expect("decode tampered fork");
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &tampered_fork,
                session_other.instance_key(),
                &fork_nonce,
                prep_fork.forked_seq(),
            ),
            Err(WriterEpochError::InvalidSignature)
        );
        // 5. Mismatched forked_seq (1 vs signed 0)
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &prep_fork.signed_request,
                session_other.instance_key(),
                &fork_nonce,
                prep_fork.forked_seq() + 1,
            ),
            Err(WriterEpochError::SequenceMismatch {
                expected: Some(0),
                actual: Some(1),
            })
        );
        // 6. Hand-signed same-lineage Fork rejected by execute_signed_fork before RPC.
        let same_lineage_fork = sign_coordinator_request(
            id_other.signing_key(),
            CoordinatorRequest::Fork {
                parent_lineage: lid(90),
                forked_manifest: m0.manifest_id,
                forked_seq: 0,
                new_lineage_id: lid(90),
            },
            bad_fork_nonce,
        )
        .expect("hand-sign same-lineage fork");
        assert_eq!(
            execute_signed_fork(
                &mut coord,
                &same_lineage_fork,
                session_other.instance_key(),
                &bad_fork_nonce,
                0,
            ),
            Err(WriterEpochError::InvalidForkTarget)
        );

        // Zero mutation RPCs ran and coordinator state is untouched.
        assert_eq!(coord.acquire_calls, 0);
        assert_eq!(coord.fork_calls, 0);
        assert_eq!(coord.get_lineage(lid(90)), Some(snapshot_before));
        assert_eq!(coord.get_lineage(lid(91)), None);

        // Valid wire-decoded envelopes pass verification and execute exactly once each.
        let decoded_acq =
            SignedCoordinatorRequest::decode(&prep_acquire.signed_request.encode()).expect("dec");
        let lease_acq = execute_signed_acquire_writer(
            &mut coord,
            &decoded_acq,
            session_other.instance_key(),
            &acq_nonce,
            prep_acquire.head_seq(),
            prep_acquire.origin(),
        )
        .expect("valid acquire executes");
        assert_eq!(lease_acq.writer_epoch(), 2);
        assert_eq!(coord.acquire_calls, 1);

        let decoded_fork =
            SignedCoordinatorRequest::decode(&prep_fork.signed_request.encode()).expect("dec");
        let lease_fork = execute_signed_fork(
            &mut coord,
            &decoded_fork,
            session_other.instance_key(),
            &fork_nonce,
            prep_fork.forked_seq(),
        )
        .expect("valid fork executes");
        assert_eq!(lease_fork.writer_epoch(), 1);
        assert_eq!(lease_fork.origin(), LeaseOrigin::Fork);
        assert_eq!(coord.fork_calls, 1);

        // Split-path ForkRootResume: prepare_acquire_writer -> wire decode ->
        // execute_signed_acquire_writer -> rebind_for_fork succeeds.
        let split_nonce = nonce(0xd2);
        let prep_fork_root = prepare_acquire_writer(
            &mut coord,
            id_owner.signing_key(),
            lid(91),
            Some(&m0.manifest),
            split_nonce,
        )
        .expect("prepare fork-root resume");
        assert_eq!(prep_fork_root.origin(), LeaseOrigin::ForkRootResume);
        let decoded_fork_root =
            SignedCoordinatorRequest::decode(&prep_fork_root.signed_request.encode())
                .expect("decode fork-root resume");
        let split_resume_lease = execute_signed_acquire_writer(
            &mut coord,
            &decoded_fork_root,
            session_owner.instance_key(),
            &split_nonce,
            prep_fork_root.head_seq(),
            prep_fork_root.origin(),
        )
        .expect("execute split fork-root resume");
        assert_eq!(split_resume_lease.origin(), LeaseOrigin::ForkRootResume);
        assert_eq!(split_resume_lease.writer_epoch(), 2);
        assert_eq!(coord.acquire_calls, 2);

        let mut split_base = AgentBaseState::with_lineage(lid(90));
        split_base
            .set_from_pin(m0.manifest_id, m0.root_logical_blake3, Txg::new(1), lid(90))
            .expect("seed base");
        let mut split_batcher = PinBatcher::new();
        let mut split_streamer = CheckpointStreamer::new();
        let layout = PoolLayout::new(4096, DEFAULT_LOG_BLOCKS).expect("layout");
        split_streamer
            .register_agent(
                AgentStreamConfig::new(
                    AgentId(1),
                    TenantId::new("tenant-a").expect("tenant"),
                    lid(90),
                    layout,
                    "tenant-a",
                )
                .expect("cfg"),
            )
            .expect("reg");
        assert_eq!(
            rebind_for_fork(
                &split_resume_lease,
                AgentId(1),
                &mut split_base,
                &mut split_batcher,
                &mut split_streamer,
                real_bp(1, m0.root_logical_blake3[0]),
            ),
            Ok(0)
        );
        assert_eq!(split_base.active_lineage(), Some(lid(91)));
        assert_eq!(split_batcher.agent_guard(AgentId(1)), (0, 1));
        assert_eq!(split_streamer.agent_base_gen(AgentId(1)).expect("gen"), 1);
    }
}
