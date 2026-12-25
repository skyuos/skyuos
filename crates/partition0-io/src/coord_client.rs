//! Networked attested coordinator client, binary wire codec, and server dispatcher (`CK13`).
//!
//! Implements [`Coordinator`] over `IO14`'s [`P0NetEndpoint`] TLS 1.3 client and
//! `CK12`'s attested session handshake (`coord_attest`, domain tag
//! [`AttestationProtocolTag::P0CoordV1`] / `"skyuos/p0-coord/v1"`, RFC 8446 §7.5
//! `export_keying_material` channel binding).
//!
//! See `docs/skyuos-design.md` §6.5 for the canonical wire protocol:
//! - TLS 1.3 handshake completes with strict `WebPkiServerVerifier` validation.
//! - Both endpoints independently export a 32-byte channel binding value using
//!   [`COORD_TLS_EXPORTER_LABEL`] and [`COORD_TLS_EXPORTER_CONTEXT`]. The
//!   exporter is **never** transmitted on the wire.
//! - Client sends `GetChallenge`; server issues a fresh bounded-TTL nonce
//!   (rate-limited per connection).
//! - Client sends `AttestSession` carrying `P0CoordV1` evidence, ephemeral boot
//!   public keys, echoed nonce, and coordinator PoP signature.
//! - Server verifies via [`MockCoordAttestationVerifier::verify_and_open_session`]
//!   using its own TLS exporter, binds the connection to the attested
//!   [`InstanceKey`], and replies with `Attested { session_key }`.
//! - Client verifies `session_key` equals its boot signing key; any mismatch
//!   fails closed and tears down the TLS session immediately.
//! - Subsequent RPCs (`AcquireWriter`, `Fork`, `PinRoots`, `QueryHead`) carry
//!   strictly monotonic non-zero `request_id`s inside bounded 20-byte-header
//!   binary frames. Any framing, opcode, `request_id`, timeout, attestation, or
//!   transport failure tears down the session immediately (fail-closed).
//!
//! # Security boundaries & wiring status
//!
//! - Uses `CK12`'s [`MockCoordAttestationVerifier`] (test Ed25519 evidence
//!   signatures only — no hardware SEV-SNP/TDX quote chain verification).
//! - [`Coordinator::get_lineage(&self)`](Coordinator::get_lineage) cannot drive
//!   network I/O without interior mutability, so it returns the snapshot cached
//!   by the most recent [`CoordinatorClient::query_head`] RPC (invalidated on
//!   any mutating RPC or teardown). Use [`CoordinatorClient::query_head`] for
//!   live remote reads.
//! - Callers performing security-sensitive TLS **must** configure a trusted
//!   build/image or persisted/attested timestamp floor via
//!   [`crate::P0NetConfig::with_min_unix_secs`] (see `IO14` security notes).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ckpt_types::{ManifestId, DIGEST_256_LEN, LINEAGE_ID_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::coord_attest::{
    build_coord_attest_request, prepare_coord_attestation_req, CoordAttestError,
    CoordAttestRequest, CoordIssuedNonce, MockCoordAttestationVerifier,
};
use crate::coordinator::{
    Coordinator, CoordinatorError, CoordinatorSession, InstanceKey, LineageId, LineageSnapshot,
    MockCoordinator, PinRootEntry, PinRootOutcome, MAX_INSTANCE_KEY_LEN,
};
use crate::identity::{
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity, EntropySource,
    VerificationError, ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN, LAUNCH_DIGEST_LEN, NONCE_LEN,
    REPORT_DATA_LEN, TLS_EXPORTER_LEN, X25519_KEY_LEN,
};
use crate::p0_net_tls::{P0NetEndpoint, P0NetError, P0NetTransport, P0SessionId, P0TlsConfig};

// ============================================================================
// Wire protocol constants (§6.5)
// ============================================================================

/// 4-byte ASCII frame magic identifying SkyuOS Partition 0 coordinator frames.
pub const COORD_WIRE_MAGIC: [u8; 4] = *b"P0CD";

/// Current canonical wire protocol version.
pub const COORD_WIRE_VERSION: u8 = 1;

/// Fixed byte length of the frame header:
/// `magic(4) || version(1) || opcode(1) || flags(2) || request_id(8) || payload_len(4)`.
pub const COORD_FRAME_HEADER_LEN: usize = 20;

/// Hard maximum payload length accepted on the wire (64 KiB).
pub const MAX_COORD_FRAME_PAYLOAD_LEN: usize = 65_536;

/// Hard maximum total encoded frame length (header + payload).
pub const MAX_COORD_FRAME_LEN: usize = COORD_FRAME_HEADER_LEN + MAX_COORD_FRAME_PAYLOAD_LEN;

/// Maximum number of [`PinRootEntry`] / [`PinRootOutcome`] items in one `PinRoots` RPC.
pub const MAX_PIN_BATCH_ENTRIES: usize = 256;

/// Maximum number of [`ManifestId`] entries serialized in a `QueryHead` snapshot.
pub const MAX_LINEAGE_HISTORY_LEN: usize = 512;

/// RFC 8446 §7.5 exporter label for coordinator session channel binding.
pub const COORD_TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-skyuos-p0-coord-v1";

/// RFC 8446 §7.5 exporter context for coordinator session channel binding.
///
/// Matches [`AttestationProtocolTag::P0CoordV1::domain_tag`] so channel binding
/// stays domain-separated from KMS sessions.
pub const COORD_TLS_EXPORTER_CONTEXT: &[u8] = b"skyuos/p0-coord/v1";

/// Default maximum `GetChallenge` requests accepted per TLS connection.
pub const DEFAULT_MAX_CHALLENGES_PER_CONN: u32 = 4;

/// Default RPC deadline in nanoseconds (10 seconds).
pub const DEFAULT_COORD_RPC_TIMEOUT_NS: u64 = 10_000_000_000;

/// Default challenge nonce TTL issued by [`CoordServerDispatcher`] (60 seconds).
pub const DEFAULT_COORD_NONCE_TTL_NS: u64 = 60_000_000_000;

/// Default maximum poll iterations per synchronous RPC call.
pub const DEFAULT_COORD_MAX_POLL_STEPS: usize = 16_384;

/// Default synthetic clock advance per poll step when no external wait occurs (1 ms).
pub const DEFAULT_COORD_POLL_STEP_NS: u64 = 1_000_000;

// Request opcodes (0x01..=0x06).
const OP_REQ_GET_CHALLENGE: u8 = 0x01;
const OP_REQ_ATTEST_SESSION: u8 = 0x02;
const OP_REQ_ACQUIRE_WRITER: u8 = 0x03;
const OP_REQ_FORK: u8 = 0x04;
const OP_REQ_PIN_ROOTS: u8 = 0x05;
const OP_REQ_QUERY_HEAD: u8 = 0x06;

// Response opcodes (0x81..=0x87).
const OP_RESP_CHALLENGE: u8 = 0x81;
const OP_RESP_ATTESTED: u8 = 0x82;
const OP_RESP_ACQUIRE_WRITER: u8 = 0x83;
const OP_RESP_FORK: u8 = 0x84;
const OP_RESP_PIN_ROOTS: u8 = 0x85;
const OP_RESP_QUERY_HEAD: u8 = 0x86;
const OP_RESP_ERROR: u8 = 0x87;

// `PinRootOutcome` wire discriminants.
const PIN_OUTCOME_PINNED: u8 = 0;
const PIN_OUTCOME_IDEMPOTENT_RETRY: u8 = 1;
const PIN_OUTCOME_ALREADY_PINNED: u8 = 2;
const PIN_OUTCOME_HEAD_MISMATCH: u8 = 3;
const PIN_OUTCOME_FENCED_EPOCH: u8 = 4;
const PIN_OUTCOME_UNAUTHORIZED_KEY: u8 = 5;
const PIN_OUTCOME_UNKNOWN_LINEAGE: u8 = 6;

// Encoded `AttestationEvidence` length:
// domain_tag(4) + launch_digest(48) + tcb_version(8) + smt(1) + debug(1) + report_data(64) + sig(64).
const ENCODED_EVIDENCE_LEN: usize =
    4 + LAUNCH_DIGEST_LEN + 8 + 1 + 1 + REPORT_DATA_LEN + ED25519_SIGNATURE_LEN;
const ENCODED_ATTEST_REQ_LEN: usize =
    ENCODED_EVIDENCE_LEN + X25519_KEY_LEN + ED25519_PUBKEY_LEN + NONCE_LEN + ED25519_SIGNATURE_LEN;

// ============================================================================
// Errors
// ============================================================================

/// Wire framing or canonical decoding errors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordWireError {
    /// Input ended before the header or declared payload completed.
    TruncatedFrame,
    /// Input contained extra bytes after the declared frame payload.
    TrailingBytes {
        /// Number of unexpected trailing bytes.
        extra: usize,
    },
    /// Frame magic bytes did not match [`COORD_WIRE_MAGIC`].
    BadMagic([u8; 4]),
    /// Frame version did not match [`COORD_WIRE_VERSION`].
    UnsupportedVersion(u8),
    /// Reserved header flags field was non-zero.
    NonZeroFlags(u16),
    /// Opcode byte was unknown or invalid for this direction.
    UnknownOpcode(u8),
    /// `request_id` was `0` (reserved).
    InvalidRequestId,
    /// Declared payload length exceeded [`MAX_COORD_FRAME_PAYLOAD_LEN`].
    PayloadTooLarge {
        /// Declared or encoded payload length in bytes.
        len: usize,
        /// Configured hard maximum payload length in bytes.
        max: usize,
    },
    /// Decoded `Option` discriminant was neither `0` nor `1`.
    InvalidOptionTag(u8),
    /// Decoded boolean byte was neither `0` nor `1`.
    InvalidBool(u8),
    /// Decoded enum discriminant was unknown.
    InvalidTag {
        /// Field name for diagnostics.
        field: &'static str,
        /// Invalid wire discriminant byte.
        tag: u8,
    },
    /// Decoded `AttestationProtocolTag` value was unknown.
    InvalidProtocolTag(u32),
    /// Decoded [`InstanceKey`] length was `0` or exceeded [`MAX_INSTANCE_KEY_LEN`].
    InvalidInstanceKey,
    /// `PinRoots` entry/outcome count exceeded [`MAX_PIN_BATCH_ENTRIES`].
    BatchTooLarge {
        /// Entry count.
        count: usize,
        /// Hard maximum allowed count.
        max: usize,
    },
    /// `QueryHead` pinned history length exceeded [`MAX_LINEAGE_HISTORY_LEN`].
    HistoryTooLarge {
        /// History entry count.
        count: usize,
        /// Hard maximum allowed count.
        max: usize,
    },
}

impl fmt::Display for CoordWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedFrame => f.write_str("truncated coordinator frame"),
            Self::TrailingBytes { extra } => {
                write!(f, "unexpected {extra} trailing bytes in coordinator frame")
            }
            Self::BadMagic(magic) => write!(f, "bad coordinator frame magic: {magic:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported coordinator wire version: {v}")
            }
            Self::NonZeroFlags(flags) => {
                write!(f, "non-zero reserved coordinator frame flags: {flags:#x}")
            }
            Self::UnknownOpcode(op) => write!(f, "unknown coordinator opcode: {op:#x}"),
            Self::InvalidRequestId => f.write_str("coordinator request_id must be non-zero"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "coordinator frame payload too large ({len} > {max})")
            }
            Self::InvalidOptionTag(t) => write!(f, "invalid Option tag: {t}"),
            Self::InvalidBool(b) => write!(f, "invalid bool byte: {b}"),
            Self::InvalidTag { field, tag } => {
                write!(f, "invalid discriminant {tag} for {field}")
            }
            Self::InvalidProtocolTag(t) => {
                write!(f, "invalid attestation protocol tag: {t}")
            }
            Self::InvalidInstanceKey => f.write_str("invalid instance key in coordinator frame"),
            Self::BatchTooLarge { count, max } => {
                write!(f, "pin_roots batch too large ({count} > {max})")
            }
            Self::HistoryTooLarge { count, max } => {
                write!(f, "lineage history too large ({count} > {max})")
            }
        }
    }
}

impl core::error::Error for CoordWireError {}

/// Canonical server error code carried inside [`CoordRpcResponse::Error`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordServerErrorCode {
    /// Mutating or query RPC sent before completing `AttestSession`.
    Unattested = 1,
    /// `AttestSession` sent on an already-attested connection.
    AlreadyAttested = 2,
    /// Per-connection `GetChallenge` rate limit exceeded.
    RateLimited = 3,
    /// Wire framing or payload decoding error.
    WireError = 4,
    /// Verifier nonce table full.
    NonceTableFull = 5,
    /// Attestation evidence rejected (wrong domain tag, launch digest, TCB, SMT, debug, or signature).
    EvidenceRejected = 6,
    /// Wrong protocol domain tag in attestation evidence (e.g. `P0KmsV1` replayed to coordinator).
    WrongDomainTag = 7,
    /// Challenge nonce unknown.
    UnknownNonce = 8,
    /// Challenge nonce already consumed (replay attempt).
    ReplayedNonce = 9,
    /// Challenge nonce expired.
    ExpiredNonce = 10,
    /// Recomputed `REPORT_DATA` did not match evidence (e.g. EKM mismatch / cross-session replay).
    ReportDataMismatch = 11,
    /// Proof-of-possession signature verification failed.
    ProofOfPossessionFailed = 12,
    /// Other attestation error.
    AttestationFailed = 13,
    /// Coordinator: invalid instance key.
    InvalidInstanceKey = 20,
    /// Coordinator: unknown lineage.
    UnknownLineage = 21,
    /// Coordinator: `expected_head` mismatch (optional `current_head` carried alongside).
    HeadMismatch = 22,
    /// Coordinator: writer epoch overflow.
    EpochOverflow = 23,
    /// Coordinator: invalid (zero) writer epoch.
    InvalidEpoch = 24,
    /// Coordinator: manifest not in parent lineage history.
    ManifestNotInHistory = 25,
    /// Coordinator: duplicate lineage.
    DuplicateLineage = 26,
    /// Coordinator: reply dropped after commit.
    ReplyDropped = 27,
    /// Coordinator: transport error.
    TransportError = 28,
    /// Response exceeded frame size limit or internal error.
    InternalError = 255,
}

impl TryFrom<u8> for CoordServerErrorCode {
    type Error = CoordWireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Unattested),
            2 => Ok(Self::AlreadyAttested),
            3 => Ok(Self::RateLimited),
            4 => Ok(Self::WireError),
            5 => Ok(Self::NonceTableFull),
            6 => Ok(Self::EvidenceRejected),
            7 => Ok(Self::WrongDomainTag),
            8 => Ok(Self::UnknownNonce),
            9 => Ok(Self::ReplayedNonce),
            10 => Ok(Self::ExpiredNonce),
            11 => Ok(Self::ReportDataMismatch),
            12 => Ok(Self::ProofOfPossessionFailed),
            13 => Ok(Self::AttestationFailed),
            20 => Ok(Self::InvalidInstanceKey),
            21 => Ok(Self::UnknownLineage),
            22 => Ok(Self::HeadMismatch),
            23 => Ok(Self::EpochOverflow),
            24 => Ok(Self::InvalidEpoch),
            25 => Ok(Self::ManifestNotInHistory),
            26 => Ok(Self::DuplicateLineage),
            27 => Ok(Self::ReplyDropped),
            28 => Ok(Self::TransportError),
            255 => Ok(Self::InternalError),
            tag => Err(CoordWireError::InvalidTag {
                field: "CoordServerErrorCode",
                tag,
            }),
        }
    }
}

impl CoordServerErrorCode {
    fn from_attest_error(err: &CoordAttestError) -> Self {
        match err {
            CoordAttestError::NonceTableFull { .. } => Self::NonceTableFull,
            CoordAttestError::EvidenceRejected(VerificationError::DomainTagMismatch { .. }) => {
                Self::WrongDomainTag
            }
            CoordAttestError::EvidenceRejected(_) => Self::EvidenceRejected,
            CoordAttestError::UnknownNonce => Self::UnknownNonce,
            CoordAttestError::ReplayedNonce => Self::ReplayedNonce,
            CoordAttestError::ExpiredNonce { .. } => Self::ExpiredNonce,
            CoordAttestError::ReportDataMismatch => Self::ReportDataMismatch,
            CoordAttestError::ProofOfPossessionFailed => Self::ProofOfPossessionFailed,
            CoordAttestError::InvalidEvidencePolicy
            | CoordAttestError::InvalidNonceCapacity
            | CoordAttestError::InvalidNonceTtl
            | CoordAttestError::TimestampOverflow
            | CoordAttestError::DuplicateNonceGenerated
            | CoordAttestError::Identity(_)
            | CoordAttestError::Coordinator(_) => Self::AttestationFailed,
        }
    }

    fn from_coordinator_error(err: &CoordinatorError) -> (Self, Option<ManifestId>) {
        match err {
            CoordinatorError::InvalidInstanceKey => (Self::InvalidInstanceKey, None),
            CoordinatorError::UnknownLineage => (Self::UnknownLineage, None),
            CoordinatorError::HeadMismatch { current_head } => (Self::HeadMismatch, *current_head),
            CoordinatorError::EpochOverflow => (Self::EpochOverflow, None),
            CoordinatorError::InvalidEpoch => (Self::InvalidEpoch, None),
            CoordinatorError::ManifestNotInHistory => (Self::ManifestNotInHistory, None),
            CoordinatorError::DuplicateLineage => (Self::DuplicateLineage, None),
            CoordinatorError::ReplyDropped => (Self::ReplyDropped, None),
            CoordinatorError::TransportError => (Self::TransportError, None),
        }
    }

    fn to_coordinator_error(self, current_head: Option<ManifestId>) -> Option<CoordinatorError> {
        match self {
            Self::InvalidInstanceKey => Some(CoordinatorError::InvalidInstanceKey),
            Self::UnknownLineage => Some(CoordinatorError::UnknownLineage),
            Self::HeadMismatch => Some(CoordinatorError::HeadMismatch { current_head }),
            Self::EpochOverflow => Some(CoordinatorError::EpochOverflow),
            Self::InvalidEpoch => Some(CoordinatorError::InvalidEpoch),
            Self::ManifestNotInHistory => Some(CoordinatorError::ManifestNotInHistory),
            Self::DuplicateLineage => Some(CoordinatorError::DuplicateLineage),
            Self::ReplyDropped => Some(CoordinatorError::ReplyDropped),
            Self::TransportError => Some(CoordinatorError::TransportError),
            _ => None,
        }
    }
}

/// Errors returned by [`CoordinatorClient`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordClientError {
    /// Client configuration failed validation.
    InvalidConfig(&'static str),
    /// RPC attempted before completing `connect_and_attest`.
    UnattestedSession,
    /// Caller supplied a [`CoordinatorSession`] whose [`InstanceKey`] does not
    /// match the key attested on this TLS session.
    SessionKeyMismatch,
    /// Server echoed an `Attested` key that differed from the client's boot signing key.
    ServerAttestedKeyMismatch,
    /// Local attestation request building or evidence provider failed.
    Attestation(CoordAttestError),
    /// Wire framing or canonical decoding failed.
    Wire(CoordWireError),
    /// Underlying `P0NetEndpoint` TCP/TLS error.
    Net(P0NetError),
    /// Coordinator semantic error returned by the server.
    Coordinator(CoordinatorError),
    /// Server returned a structured protocol/attestation error frame.
    ServerError {
        /// Canonical server error code.
        code: CoordServerErrorCode,
        /// Optional current head (populated for `HeadMismatch`).
        current_head: Option<ManifestId>,
    },
    /// Response `request_id` did not match the single in-flight request.
    ResponseIdMismatch {
        /// Expected monotonic request ID.
        expected: u64,
        /// Actual request ID received on the wire.
        actual: u64,
    },
    /// `QueryHead` response snapshot carried a different `lineage_id` than requested.
    ResponseLineageMismatch {
        /// Requested lineage ID.
        expected: LineageId,
        /// Lineage ID returned in the server snapshot.
        actual: LineageId,
    },
    /// Response opcode did not match the expected reply variant.
    UnexpectedResponseKind {
        /// Human-readable expected response variant name.
        expected: &'static str,
        /// Actual wire opcode received.
        actual: u8,
    },
    /// Server returned a `PinRoots` outcome vector whose length did not match the request.
    BatchLengthMismatch {
        /// Number of entries submitted.
        expected: usize,
        /// Number of outcomes returned.
        actual: usize,
    },
    /// TLS connection closed before a valid response frame arrived.
    ConnectionClosed,
    /// RPC deadline elapsed before completion.
    RpcTimeout,
    /// Poll iteration cap reached before completion.
    PollLimitExceeded,
    /// Monotonic `request_id` counter exhausted on this connection.
    RequestIdExhausted,
}

impl fmt::Display for CoordClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid CoordClientConfig: {msg}"),
            Self::UnattestedSession => f.write_str("coordinator session is not attested"),
            Self::SessionKeyMismatch => {
                f.write_str("CoordinatorSession key does not match attested session key")
            }
            Self::ServerAttestedKeyMismatch => {
                f.write_str("server returned mismatched attested instance key")
            }
            Self::Attestation(err) => write!(f, "attestation error: {err}"),
            Self::Wire(err) => write!(f, "wire error: {err}"),
            Self::Net(err) => write!(f, "net/TLS error: {err}"),
            Self::Coordinator(err) => write!(f, "coordinator error: {err}"),
            Self::ServerError { code, .. } => write!(f, "server error: {code:?}"),
            Self::ResponseIdMismatch { expected, actual } => write!(
                f,
                "coordinator response request_id mismatch (expected {expected}, got {actual})"
            ),
            Self::ResponseLineageMismatch { expected, actual } => write!(
                f,
                "query_head response lineage_id mismatch (expected {expected:?}, got {actual:?})"
            ),
            Self::UnexpectedResponseKind { expected, actual } => write!(
                f,
                "unexpected coordinator response opcode {actual:#x} (expected {expected})"
            ),
            Self::BatchLengthMismatch { expected, actual } => write!(
                f,
                "pin_roots outcome count mismatch (expected {expected}, got {actual})"
            ),
            Self::ConnectionClosed => f.write_str("coordinator connection closed"),
            Self::RpcTimeout => f.write_str("coordinator RPC timed out"),
            Self::PollLimitExceeded => f.write_str("coordinator poll step limit exceeded"),
            Self::RequestIdExhausted => f.write_str("coordinator request_id exhausted"),
        }
    }
}

impl core::error::Error for CoordClientError {}

impl From<CoordAttestError> for CoordClientError {
    fn from(err: CoordAttestError) -> Self {
        Self::Attestation(err)
    }
}

impl From<CoordWireError> for CoordClientError {
    fn from(err: CoordWireError) -> Self {
        Self::Wire(err)
    }
}

impl From<P0NetError> for CoordClientError {
    fn from(err: P0NetError) -> Self {
        Self::Net(err)
    }
}

impl From<CoordinatorError> for CoordClientError {
    fn from(err: CoordinatorError) -> Self {
        Self::Coordinator(err)
    }
}

impl CoordClientError {
    fn into_coordinator_error(self) -> CoordinatorError {
        match self {
            Self::Coordinator(err) => err,
            Self::ServerError { code, current_head } => code
                .to_coordinator_error(current_head)
                .unwrap_or(CoordinatorError::TransportError),
            _ => CoordinatorError::TransportError,
        }
    }
}

// ============================================================================
// Wire message types
// ============================================================================

/// Decoded coordinator client RPC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordRpcRequest {
    /// Request a fresh challenge nonce bound to this TLS session.
    GetChallenge,
    /// Submit `P0CoordV1` attestation evidence and PoP signature to open a session.
    AttestSession(Box<CoordAttestRequest>),
    /// Acquire or advance the fencing writer epoch for `lineage_id`.
    AcquireWriter {
        /// Target lineage identifier.
        lineage_id: LineageId,
        /// Expected current head (`None` for initial creation).
        expected_head: Option<ManifestId>,
    },
    /// Fork a new lineage from a pinned manifest in `parent_lineage`.
    Fork {
        /// Existing parent lineage identifier.
        parent_lineage: LineageId,
        /// Pinned manifest in `parent_lineage` history.
        forked_manifest: ManifestId,
        /// New child lineage identifier.
        new_lineage_id: LineageId,
    },
    /// Batch of independent per-agent compare-and-set pin operations.
    PinRoots {
        /// Pin entries (`<= MAX_PIN_BATCH_ENTRIES`).
        entries: Vec<PinRootEntry>,
    },
    /// Query the current snapshot for `lineage_id`.
    QueryHead {
        /// Lineage identifier to query.
        lineage_id: LineageId,
    },
}

/// Decoded coordinator server RPC response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordRpcResponse {
    /// Fresh challenge nonce issued for `AttestSession`.
    Challenge(CoordIssuedNonce),
    /// Session attestation succeeded; server bound the connection to `session_key`.
    Attested {
        /// Authenticated [`InstanceKey`] bound to the connection.
        session_key: InstanceKey,
    },
    /// `AcquireWriter` succeeded with `writer_epoch`.
    AcquireWriter {
        /// Newly acquired fencing writer epoch (`>= 1`).
        writer_epoch: u64,
    },
    /// `Fork` succeeded with `writer_epoch` (always `1`).
    Fork {
        /// Child lineage writer epoch.
        writer_epoch: u64,
    },
    /// Per-entry outcomes for `PinRoots` (same order and length as request).
    PinRoots {
        /// Independent per-agent outcomes.
        outcomes: Vec<PinRootOutcome>,
    },
    /// Result of `QueryHead`.
    QueryHead {
        /// Snapshot of the lineage if it exists.
        snapshot: Option<LineageSnapshot>,
    },
    /// Structured server-side error response.
    Error {
        /// Canonical error code.
        code: CoordServerErrorCode,
        /// Optional observed head (populated for `HeadMismatch`).
        current_head: Option<ManifestId>,
    },
}

impl CoordRpcResponse {
    fn opcode(&self) -> u8 {
        match self {
            Self::Challenge(_) => OP_RESP_CHALLENGE,
            Self::Attested { .. } => OP_RESP_ATTESTED,
            Self::AcquireWriter { .. } => OP_RESP_ACQUIRE_WRITER,
            Self::Fork { .. } => OP_RESP_FORK,
            Self::PinRoots { .. } => OP_RESP_PIN_ROOTS,
            Self::QueryHead { .. } => OP_RESP_QUERY_HEAD,
            Self::Error { .. } => OP_RESP_ERROR,
        }
    }
}

// ============================================================================
// Canonical binary codec helpers
// ============================================================================

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], CoordWireError> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or(CoordWireError::TruncatedFrame)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(CoordWireError::TruncatedFrame)?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CoordWireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CoordWireError::TruncatedFrame)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(CoordWireError::TruncatedFrame)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CoordWireError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, CoordWireError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(CoordWireError::InvalidBool(b)),
        }
    }

    fn read_u16_le(&mut self) -> Result<u16, CoordWireError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u32_le(&mut self) -> Result<u32, CoordWireError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, CoordWireError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_manifest_id(&mut self) -> Result<ManifestId, CoordWireError> {
        Ok(ManifestId::from_bytes(self.read_exact::<DIGEST_256_LEN>()?))
    }

    fn read_opt_manifest_id(&mut self) -> Result<Option<ManifestId>, CoordWireError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_manifest_id()?)),
            tag => Err(CoordWireError::InvalidOptionTag(tag)),
        }
    }

    fn read_instance_key(&mut self) -> Result<InstanceKey, CoordWireError> {
        let len = usize::from(self.read_u8()?);
        if len == 0 || len > MAX_INSTANCE_KEY_LEN {
            return Err(CoordWireError::InvalidInstanceKey);
        }
        let raw = self.read_slice(len)?;
        InstanceKey::new(raw).map_err(|_| CoordWireError::InvalidInstanceKey)
    }

    fn finish(self) -> Result<(), CoordWireError> {
        if self.pos != self.bytes.len() {
            return Err(CoordWireError::TrailingBytes {
                extra: self.bytes.len() - self.pos,
            });
        }
        Ok(())
    }
}

fn push_opt_manifest_id(buf: &mut Vec<u8>, opt: Option<ManifestId>) {
    match opt {
        None => buf.push(0),
        Some(id) => {
            buf.push(1);
            buf.extend_from_slice(id.as_bytes());
        }
    }
}

fn push_instance_key(buf: &mut Vec<u8>, key: &InstanceKey) {
    buf.push(key.len() as u8);
    buf.extend_from_slice(key.as_bytes());
}

fn finalize_frame(opcode: u8, request_id: u64, payload: &[u8]) -> Result<Vec<u8>, CoordWireError> {
    if request_id == 0 {
        return Err(CoordWireError::InvalidRequestId);
    }
    if payload.len() > MAX_COORD_FRAME_PAYLOAD_LEN {
        return Err(CoordWireError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_COORD_FRAME_PAYLOAD_LEN,
        });
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| CoordWireError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_COORD_FRAME_PAYLOAD_LEN,
        })?;

    let mut frame = Vec::with_capacity(COORD_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&COORD_WIRE_MAGIC);
    frame.push(COORD_WIRE_VERSION);
    frame.push(opcode);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&request_id.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn parse_header(header: &[u8]) -> Result<(u8, u64, usize), CoordWireError> {
    if header.len() < COORD_FRAME_HEADER_LEN {
        return Err(CoordWireError::TruncatedFrame);
    }
    let mut cur = ByteCursor::new(&header[..COORD_FRAME_HEADER_LEN]);
    let magic = cur.read_exact::<4>()?;
    if magic != COORD_WIRE_MAGIC {
        return Err(CoordWireError::BadMagic(magic));
    }
    let version = cur.read_u8()?;
    if version != COORD_WIRE_VERSION {
        return Err(CoordWireError::UnsupportedVersion(version));
    }
    let opcode = cur.read_u8()?;
    let flags = cur.read_u16_le()?;
    if flags != 0 {
        return Err(CoordWireError::NonZeroFlags(flags));
    }
    let request_id = cur.read_u64_le()?;
    if request_id == 0 {
        return Err(CoordWireError::InvalidRequestId);
    }
    let payload_len = cur.read_u32_le()? as usize;
    if payload_len > MAX_COORD_FRAME_PAYLOAD_LEN {
        return Err(CoordWireError::PayloadTooLarge {
            len: payload_len,
            max: MAX_COORD_FRAME_PAYLOAD_LEN,
        });
    }
    Ok((opcode, request_id, payload_len))
}

fn split_complete_frame(bytes: &[u8]) -> Result<(u8, u64, &[u8]), CoordWireError> {
    let (opcode, request_id, payload_len) = parse_header(bytes)?;
    let expected_total =
        COORD_FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(CoordWireError::PayloadTooLarge {
                len: payload_len,
                max: MAX_COORD_FRAME_PAYLOAD_LEN,
            })?;
    if bytes.len() < expected_total {
        return Err(CoordWireError::TruncatedFrame);
    }
    if bytes.len() > expected_total {
        return Err(CoordWireError::TrailingBytes {
            extra: bytes.len() - expected_total,
        });
    }
    Ok((opcode, request_id, &bytes[COORD_FRAME_HEADER_LEN..]))
}

/// Encodes a [`CoordRpcRequest`] into a canonical length-prefixed binary frame.
pub fn encode_request_frame(
    request_id: u64,
    req: &CoordRpcRequest,
) -> Result<Vec<u8>, CoordWireError> {
    let mut payload = Vec::new();
    let opcode = match req {
        CoordRpcRequest::GetChallenge => OP_REQ_GET_CHALLENGE,
        CoordRpcRequest::AttestSession(attest) => {
            payload.reserve(ENCODED_ATTEST_REQ_LEN);
            payload.extend_from_slice(&attest.evidence.domain_tag.as_u32().to_le_bytes());
            payload.extend_from_slice(&attest.evidence.launch_digest);
            payload.extend_from_slice(&attest.evidence.tcb_version.to_le_bytes());
            payload.push(u8::from(attest.evidence.smt_enabled));
            payload.push(u8::from(attest.evidence.debug_enabled));
            payload.extend_from_slice(&attest.evidence.report_data);
            payload.extend_from_slice(&attest.evidence.signature);
            payload.extend_from_slice(&attest.hpke_pubkey);
            payload.extend_from_slice(&attest.signing_pubkey);
            payload.extend_from_slice(&attest.nonce);
            payload.extend_from_slice(&attest.pop_signature);
            OP_REQ_ATTEST_SESSION
        }
        CoordRpcRequest::AcquireWriter {
            lineage_id,
            expected_head,
        } => {
            payload.reserve(LINEAGE_ID_LEN + 1 + DIGEST_256_LEN);
            payload.extend_from_slice(lineage_id);
            push_opt_manifest_id(&mut payload, *expected_head);
            OP_REQ_ACQUIRE_WRITER
        }
        CoordRpcRequest::Fork {
            parent_lineage,
            forked_manifest,
            new_lineage_id,
        } => {
            payload.reserve(LINEAGE_ID_LEN * 2 + DIGEST_256_LEN);
            payload.extend_from_slice(parent_lineage);
            payload.extend_from_slice(forked_manifest.as_bytes());
            payload.extend_from_slice(new_lineage_id);
            OP_REQ_FORK
        }
        CoordRpcRequest::PinRoots { entries } => {
            if entries.len() > MAX_PIN_BATCH_ENTRIES {
                return Err(CoordWireError::BatchTooLarge {
                    count: entries.len(),
                    max: MAX_PIN_BATCH_ENTRIES,
                });
            }
            payload.reserve(4 + entries.len() * (LINEAGE_ID_LEN + 8 + 1 + DIGEST_256_LEN * 2));
            payload.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for entry in entries {
                payload.extend_from_slice(&entry.lineage_id);
                payload.extend_from_slice(&entry.writer_epoch.to_le_bytes());
                push_opt_manifest_id(&mut payload, entry.expected_head);
                payload.extend_from_slice(entry.new_head.as_bytes());
            }
            OP_REQ_PIN_ROOTS
        }
        CoordRpcRequest::QueryHead { lineage_id } => {
            payload.extend_from_slice(lineage_id);
            OP_REQ_QUERY_HEAD
        }
    };
    finalize_frame(opcode, request_id, &payload)
}

/// Decodes a canonical length-prefixed binary [`CoordRpcRequest`] frame.
///
/// Rejects bad magic, unsupported version, non-zero flags, zero `request_id`,
/// oversized payload, truncation, trailing bytes, unknown opcodes/tags, and
/// invalid booleans or counts.
pub fn decode_request_frame(bytes: &[u8]) -> Result<(u64, CoordRpcRequest), CoordWireError> {
    let (opcode, request_id, payload) = split_complete_frame(bytes)?;
    let mut cur = ByteCursor::new(payload);
    let req = match opcode {
        OP_REQ_GET_CHALLENGE => CoordRpcRequest::GetChallenge,
        OP_REQ_ATTEST_SESSION => {
            let raw_tag = cur.read_u32_le()?;
            let domain_tag = AttestationProtocolTag::try_from(raw_tag)
                .map_err(CoordWireError::InvalidProtocolTag)?;
            let launch_digest = cur.read_exact::<LAUNCH_DIGEST_LEN>()?;
            let tcb_version = cur.read_u64_le()?;
            let smt_enabled = cur.read_bool()?;
            let debug_enabled = cur.read_bool()?;
            let report_data = cur.read_exact::<REPORT_DATA_LEN>()?;
            let signature = cur.read_exact::<ED25519_SIGNATURE_LEN>()?;
            let hpke_pubkey = cur.read_exact::<X25519_KEY_LEN>()?;
            let signing_pubkey = cur.read_exact::<ED25519_PUBKEY_LEN>()?;
            let nonce = cur.read_exact::<NONCE_LEN>()?;
            let pop_signature = cur.read_exact::<ED25519_SIGNATURE_LEN>()?;
            CoordRpcRequest::AttestSession(Box::new(CoordAttestRequest {
                evidence: AttestationEvidence {
                    domain_tag,
                    launch_digest,
                    tcb_version,
                    smt_enabled,
                    debug_enabled,
                    report_data,
                    signature,
                },
                hpke_pubkey,
                signing_pubkey,
                nonce,
                pop_signature,
            }))
        }
        OP_REQ_ACQUIRE_WRITER => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let expected_head = cur.read_opt_manifest_id()?;
            CoordRpcRequest::AcquireWriter {
                lineage_id,
                expected_head,
            }
        }
        OP_REQ_FORK => {
            let parent_lineage = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let forked_manifest = cur.read_manifest_id()?;
            let new_lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            CoordRpcRequest::Fork {
                parent_lineage,
                forked_manifest,
                new_lineage_id,
            }
        }
        OP_REQ_PIN_ROOTS => {
            let count = cur.read_u32_le()? as usize;
            if count > MAX_PIN_BATCH_ENTRIES {
                return Err(CoordWireError::BatchTooLarge {
                    count,
                    max: MAX_PIN_BATCH_ENTRIES,
                });
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
                let writer_epoch = cur.read_u64_le()?;
                let expected_head = cur.read_opt_manifest_id()?;
                let new_head = cur.read_manifest_id()?;
                entries.push(PinRootEntry {
                    lineage_id,
                    writer_epoch,
                    expected_head,
                    new_head,
                });
            }
            CoordRpcRequest::PinRoots { entries }
        }
        OP_REQ_QUERY_HEAD => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            CoordRpcRequest::QueryHead { lineage_id }
        }
        other => return Err(CoordWireError::UnknownOpcode(other)),
    };
    cur.finish()?;
    Ok((request_id, req))
}

/// Encodes a [`CoordRpcResponse`] into a canonical length-prefixed binary frame.
pub fn encode_response_frame(
    request_id: u64,
    resp: &CoordRpcResponse,
) -> Result<Vec<u8>, CoordWireError> {
    let mut payload = Vec::new();
    match resp {
        CoordRpcResponse::Challenge(issued) => {
            payload.reserve(NONCE_LEN + 8);
            payload.extend_from_slice(&issued.nonce);
            payload.extend_from_slice(&issued.expires_at_ns.to_le_bytes());
        }
        CoordRpcResponse::Attested { session_key } => {
            payload.reserve(1 + session_key.len());
            push_instance_key(&mut payload, session_key);
        }
        CoordRpcResponse::AcquireWriter { writer_epoch }
        | CoordRpcResponse::Fork { writer_epoch } => {
            payload.extend_from_slice(&writer_epoch.to_le_bytes());
        }
        CoordRpcResponse::PinRoots { outcomes } => {
            if outcomes.len() > MAX_PIN_BATCH_ENTRIES {
                return Err(CoordWireError::BatchTooLarge {
                    count: outcomes.len(),
                    max: MAX_PIN_BATCH_ENTRIES,
                });
            }
            payload.reserve(4 + outcomes.len() * (1 + DIGEST_256_LEN + 8));
            payload.extend_from_slice(&(outcomes.len() as u32).to_le_bytes());
            for outcome in outcomes {
                match outcome {
                    PinRootOutcome::Pinned { head, writer_epoch } => {
                        payload.push(PIN_OUTCOME_PINNED);
                        payload.extend_from_slice(head.as_bytes());
                        payload.extend_from_slice(&writer_epoch.to_le_bytes());
                    }
                    PinRootOutcome::IdempotentRetry { head, writer_epoch } => {
                        payload.push(PIN_OUTCOME_IDEMPOTENT_RETRY);
                        payload.extend_from_slice(head.as_bytes());
                        payload.extend_from_slice(&writer_epoch.to_le_bytes());
                    }
                    PinRootOutcome::AlreadyPinned { current_head } => {
                        payload.push(PIN_OUTCOME_ALREADY_PINNED);
                        payload.extend_from_slice(current_head.as_bytes());
                    }
                    PinRootOutcome::HeadMismatch { current_head } => {
                        payload.push(PIN_OUTCOME_HEAD_MISMATCH);
                        push_opt_manifest_id(&mut payload, *current_head);
                    }
                    PinRootOutcome::FencedEpoch { current_epoch } => {
                        payload.push(PIN_OUTCOME_FENCED_EPOCH);
                        payload.extend_from_slice(&current_epoch.to_le_bytes());
                    }
                    PinRootOutcome::UnauthorizedKey => payload.push(PIN_OUTCOME_UNAUTHORIZED_KEY),
                    PinRootOutcome::UnknownLineage => payload.push(PIN_OUTCOME_UNKNOWN_LINEAGE),
                }
            }
        }
        CoordRpcResponse::QueryHead { snapshot } => match snapshot {
            None => payload.push(0),
            Some(snap) => {
                if snap.pinned_history.len() > MAX_LINEAGE_HISTORY_LEN {
                    return Err(CoordWireError::HistoryTooLarge {
                        count: snap.pinned_history.len(),
                        max: MAX_LINEAGE_HISTORY_LEN,
                    });
                }
                payload.push(1);
                payload.extend_from_slice(&snap.lineage_id);
                push_opt_manifest_id(&mut payload, snap.head);
                payload.extend_from_slice(&snap.writer_epoch.to_le_bytes());
                push_instance_key(&mut payload, &snap.bound_key);
                payload.extend_from_slice(&(snap.pinned_history.len() as u32).to_le_bytes());
                for id in &snap.pinned_history {
                    payload.extend_from_slice(id.as_bytes());
                }
            }
        },
        CoordRpcResponse::Error { code, current_head } => {
            payload.push(*code as u8);
            push_opt_manifest_id(&mut payload, *current_head);
        }
    }
    finalize_frame(resp.opcode(), request_id, &payload)
}

/// Decodes a canonical length-prefixed binary [`CoordRpcResponse`] frame.
pub fn decode_response_frame(bytes: &[u8]) -> Result<(u64, CoordRpcResponse), CoordWireError> {
    let (opcode, request_id, payload) = split_complete_frame(bytes)?;
    let mut cur = ByteCursor::new(payload);
    let resp = match opcode {
        OP_RESP_CHALLENGE => {
            let nonce = cur.read_exact::<NONCE_LEN>()?;
            let expires_at_ns = cur.read_u64_le()?;
            CoordRpcResponse::Challenge(CoordIssuedNonce {
                nonce,
                expires_at_ns,
            })
        }
        OP_RESP_ATTESTED => {
            let session_key = cur.read_instance_key()?;
            CoordRpcResponse::Attested { session_key }
        }
        OP_RESP_ACQUIRE_WRITER => CoordRpcResponse::AcquireWriter {
            writer_epoch: cur.read_u64_le()?,
        },
        OP_RESP_FORK => CoordRpcResponse::Fork {
            writer_epoch: cur.read_u64_le()?,
        },
        OP_RESP_PIN_ROOTS => {
            let count = cur.read_u32_le()? as usize;
            if count > MAX_PIN_BATCH_ENTRIES {
                return Err(CoordWireError::BatchTooLarge {
                    count,
                    max: MAX_PIN_BATCH_ENTRIES,
                });
            }
            let mut outcomes = Vec::with_capacity(count);
            for _ in 0..count {
                let tag = cur.read_u8()?;
                let outcome = match tag {
                    PIN_OUTCOME_PINNED => PinRootOutcome::Pinned {
                        head: cur.read_manifest_id()?,
                        writer_epoch: cur.read_u64_le()?,
                    },
                    PIN_OUTCOME_IDEMPOTENT_RETRY => PinRootOutcome::IdempotentRetry {
                        head: cur.read_manifest_id()?,
                        writer_epoch: cur.read_u64_le()?,
                    },
                    PIN_OUTCOME_ALREADY_PINNED => PinRootOutcome::AlreadyPinned {
                        current_head: cur.read_manifest_id()?,
                    },
                    PIN_OUTCOME_HEAD_MISMATCH => PinRootOutcome::HeadMismatch {
                        current_head: cur.read_opt_manifest_id()?,
                    },
                    PIN_OUTCOME_FENCED_EPOCH => PinRootOutcome::FencedEpoch {
                        current_epoch: cur.read_u64_le()?,
                    },
                    PIN_OUTCOME_UNAUTHORIZED_KEY => PinRootOutcome::UnauthorizedKey,
                    PIN_OUTCOME_UNKNOWN_LINEAGE => PinRootOutcome::UnknownLineage,
                    other => {
                        return Err(CoordWireError::InvalidTag {
                            field: "PinRootOutcome",
                            tag: other,
                        });
                    }
                };
                outcomes.push(outcome);
            }
            CoordRpcResponse::PinRoots { outcomes }
        }
        OP_RESP_QUERY_HEAD => match cur.read_u8()? {
            0 => CoordRpcResponse::QueryHead { snapshot: None },
            1 => {
                let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
                let head = cur.read_opt_manifest_id()?;
                let writer_epoch = cur.read_u64_le()?;
                let bound_key = cur.read_instance_key()?;
                let hist_len = cur.read_u32_le()? as usize;
                if hist_len > MAX_LINEAGE_HISTORY_LEN {
                    return Err(CoordWireError::HistoryTooLarge {
                        count: hist_len,
                        max: MAX_LINEAGE_HISTORY_LEN,
                    });
                }
                let mut pinned_history = Vec::with_capacity(hist_len);
                for _ in 0..hist_len {
                    pinned_history.push(cur.read_manifest_id()?);
                }
                CoordRpcResponse::QueryHead {
                    snapshot: Some(LineageSnapshot {
                        lineage_id,
                        head,
                        writer_epoch,
                        bound_key,
                        pinned_history,
                    }),
                }
            }
            tag => return Err(CoordWireError::InvalidOptionTag(tag)),
        },
        OP_RESP_ERROR => {
            let code = CoordServerErrorCode::try_from(cur.read_u8()?)?;
            let current_head = cur.read_opt_manifest_id()?;
            CoordRpcResponse::Error { code, current_head }
        }
        other => return Err(CoordWireError::UnknownOpcode(other)),
    };
    cur.finish()?;
    Ok((request_id, resp))
}

// ============================================================================
// Streaming bounded frame decoder
// ============================================================================

/// Streaming bounded reassembler for length-prefixed coordinator frames.
///
/// Validates the 20-byte header as soon as it arrives so an oversized
/// `payload_len` fails closed immediately without buffering or allocating.
#[derive(Debug, Default)]
pub struct CoordFrameDecoder {
    buf: Vec<u8>,
}

impl CoordFrameDecoder {
    /// Creates an empty frame decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Returns the number of currently buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Zeroizes and clears any buffered plaintext bytes.
    pub fn clear(&mut self) {
        self.buf.zeroize();
        self.buf.clear();
    }

    /// Appends raw decrypted stream bytes, rejecting oversized frames before buffering.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), CoordWireError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let new_len =
            self.buf
                .len()
                .checked_add(bytes.len())
                .ok_or(CoordWireError::PayloadTooLarge {
                    len: usize::MAX,
                    max: MAX_COORD_FRAME_PAYLOAD_LEN,
                })?;
        if new_len > MAX_COORD_FRAME_LEN {
            // Check whether the already-available header explains an exact violation.
            if self.buf.len() >= COORD_FRAME_HEADER_LEN {
                let (_, _, _) = parse_header(&self.buf)?;
            }
            self.clear();
            return Err(CoordWireError::PayloadTooLarge {
                len: new_len.saturating_sub(COORD_FRAME_HEADER_LEN),
                max: MAX_COORD_FRAME_PAYLOAD_LEN,
            });
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= COORD_FRAME_HEADER_LEN {
            if let Err(err) = parse_header(&self.buf) {
                self.clear();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Pops the next complete raw frame if all declared bytes have arrived.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, CoordWireError> {
        if self.buf.len() < COORD_FRAME_HEADER_LEN {
            return Ok(None);
        }
        let (_, _, payload_len) = match parse_header(&self.buf) {
            Ok(h) => h,
            Err(err) => {
                self.clear();
                return Err(err);
            }
        };
        let total_len = COORD_FRAME_HEADER_LEN + payload_len;
        if self.buf.len() < total_len {
            return Ok(None);
        }
        let frame = self.buf[..total_len].to_vec();
        self.buf[..total_len].zeroize();
        self.buf.drain(..total_len);
        Ok(Some(frame))
    }
}

impl Drop for CoordFrameDecoder {
    fn drop(&mut self) {
        self.clear();
    }
}

// ============================================================================
// Server-side adapter (`CoordConnState` + `CoordServerDispatcher`)
// ============================================================================

/// Per-TLS-connection attestation and rate-limit state tracked by [`CoordServerDispatcher`].
#[derive(Clone, Debug)]
pub struct CoordConnState {
    session: Option<CoordinatorSession>,
    challenges_issued: u32,
    max_challenges: u32,
    last_request_id: u64,
    failed_closed: bool,
}

impl CoordConnState {
    /// Creates a new unattested connection state with the given challenge cap.
    #[must_use]
    pub const fn new(max_challenges: u32) -> Self {
        Self {
            session: None,
            challenges_issued: 0,
            max_challenges,
            last_request_id: 0,
            failed_closed: false,
        }
    }

    /// Returns `true` if this connection has passed `P0CoordV1` attestation and is still open.
    #[must_use]
    pub const fn is_attested(&self) -> bool {
        self.session.is_some() && !self.failed_closed
    }

    /// Returns `true` if a fail-closed violation occurred and the connection must close.
    #[must_use]
    pub const fn is_failed_closed(&self) -> bool {
        self.failed_closed
    }

    /// Returns the attested [`CoordinatorSession`], if established and not failed closed.
    #[must_use]
    pub fn session(&self) -> Option<&CoordinatorSession> {
        if self.failed_closed {
            None
        } else {
            self.session.as_ref()
        }
    }

    /// Returns the number of challenge nonces issued on this connection.
    #[must_use]
    pub const fn challenges_issued(&self) -> u32 {
        self.challenges_issued
    }

    /// Returns the highest strictly-increasing `request_id` accepted on this connection.
    #[must_use]
    pub const fn last_request_id(&self) -> u64 {
        self.last_request_id
    }
}

/// Action returned by [`CoordServerDispatcher::handle_frame`] to its TLS server loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordDispatchOutcome {
    /// Send the encoded response frame back to the client and keep the connection open.
    Reply(Vec<u8>),
    /// Send the encoded error frame and then tear down the TLS connection (fail-closed).
    CloseWithReply(Vec<u8>),
    /// Server committed (if valid) and deliberately dropped the reply; close the connection.
    ///
    /// Triggered by [`CoordinatorError::ReplyDropped`] on [`MockCoordinator`].
    DropReplyAndClose,
    /// Fatal framing violation; close the connection immediately without replying.
    CloseImmediately(CoordWireError),
}

/// Server-side adapter bridging raw binary frames to `CK12`'s
/// [`MockCoordAttestationVerifier`] and [`MockCoordinator`].
///
/// Enforces fail-closed attestation: `AcquireWriter`, `Fork`, `PinRoots`, and
/// `QueryHead` are rejected with [`CoordServerErrorCode::Unattested`] and
/// connection teardown unless `AttestSession` has succeeded on the same
/// [`CoordConnState`].
pub struct CoordServerDispatcher {
    verifier: MockCoordAttestationVerifier,
    coordinator: MockCoordinator,
    nonce_ttl_ns: u64,
    max_challenges_per_conn: u32,
}

impl CoordServerDispatcher {
    /// Creates a new dispatcher wrapping `verifier` and `coordinator`.
    #[must_use]
    pub fn new(verifier: MockCoordAttestationVerifier, coordinator: MockCoordinator) -> Self {
        Self {
            verifier,
            coordinator,
            nonce_ttl_ns: DEFAULT_COORD_NONCE_TTL_NS,
            max_challenges_per_conn: DEFAULT_MAX_CHALLENGES_PER_CONN,
        }
    }

    /// Configures the challenge nonce TTL issued for `GetChallenge` requests.
    #[must_use]
    pub const fn with_nonce_ttl_ns(mut self, ttl_ns: u64) -> Self {
        self.nonce_ttl_ns = ttl_ns;
        self
    }

    /// Configures the maximum `GetChallenge` requests permitted per connection.
    #[must_use]
    pub const fn with_max_challenges_per_conn(mut self, max_challenges: u32) -> Self {
        self.max_challenges_per_conn = max_challenges;
        self
    }

    /// Creates a fresh unattested [`CoordConnState`] honoring this dispatcher's rate limit.
    #[must_use]
    pub const fn new_conn_state(&self) -> CoordConnState {
        CoordConnState::new(self.max_challenges_per_conn)
    }

    /// Borrows the underlying [`MockCoordinator`].
    #[must_use]
    pub const fn coordinator(&self) -> &MockCoordinator {
        &self.coordinator
    }

    /// Mutably borrows the underlying [`MockCoordinator`] (e.g. for fault injection).
    pub fn coordinator_mut(&mut self) -> &mut MockCoordinator {
        &mut self.coordinator
    }

    /// Borrows the underlying [`MockCoordAttestationVerifier`].
    #[must_use]
    pub const fn verifier(&self) -> &MockCoordAttestationVerifier {
        &self.verifier
    }

    /// Mutably borrows the underlying [`MockCoordAttestationVerifier`].
    pub fn verifier_mut(&mut self) -> &mut MockCoordAttestationVerifier {
        &mut self.verifier
    }

    fn fail_close(
        conn: &mut CoordConnState,
        request_id: u64,
        code: CoordServerErrorCode,
    ) -> CoordDispatchOutcome {
        conn.failed_closed = true;
        conn.session = None;
        let resp = CoordRpcResponse::Error {
            code,
            current_head: None,
        };
        match encode_response_frame(request_id, &resp) {
            Ok(bytes) => CoordDispatchOutcome::CloseWithReply(bytes),
            Err(err) => CoordDispatchOutcome::CloseImmediately(err),
        }
    }

    fn error_reply(
        request_id: u64,
        code: CoordServerErrorCode,
        current_head: Option<ManifestId>,
    ) -> CoordDispatchOutcome {
        let resp = CoordRpcResponse::Error { code, current_head };
        match encode_response_frame(request_id, &resp) {
            Ok(bytes) => CoordDispatchOutcome::Reply(bytes),
            Err(err) => CoordDispatchOutcome::CloseImmediately(err),
        }
    }

    fn ok_reply(request_id: u64, resp: &CoordRpcResponse) -> CoordDispatchOutcome {
        match encode_response_frame(request_id, resp) {
            Ok(bytes) => CoordDispatchOutcome::Reply(bytes),
            Err(_) => Self::error_reply(request_id, CoordServerErrorCode::InternalError, None),
        }
    }

    /// Processes one complete decoded request frame against `conn`.
    ///
    /// `server_tls_exporter` **must** come from the server side of the live TLS
    /// 1.3 connection (RFC 8446 §7.5), never from client-supplied fields.
    pub fn handle_frame<E: EntropySource + ?Sized>(
        &mut self,
        conn: &mut CoordConnState,
        frame_bytes: &[u8],
        server_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        entropy: &mut E,
        now_ns: u64,
    ) -> CoordDispatchOutcome {
        if conn.failed_closed {
            return CoordDispatchOutcome::CloseImmediately(CoordWireError::InvalidRequestId);
        }

        let (request_id, req) = match decode_request_frame(frame_bytes) {
            Ok(pair) => pair,
            Err(err) => {
                conn.failed_closed = true;
                conn.session = None;
                return CoordDispatchOutcome::CloseImmediately(err);
            }
        };
        if request_id <= conn.last_request_id {
            conn.failed_closed = true;
            conn.session = None;
            return CoordDispatchOutcome::CloseImmediately(CoordWireError::InvalidRequestId);
        }
        conn.last_request_id = request_id;

        match req {
            CoordRpcRequest::GetChallenge => {
                if conn.session.is_some() {
                    return Self::fail_close(
                        conn,
                        request_id,
                        CoordServerErrorCode::AlreadyAttested,
                    );
                }
                if conn.challenges_issued >= conn.max_challenges {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::RateLimited);
                }
                conn.challenges_issued = conn.challenges_issued.saturating_add(1);
                match self
                    .verifier
                    .issue_nonce(entropy, now_ns, self.nonce_ttl_ns)
                {
                    Ok(issued) => Self::ok_reply(request_id, &CoordRpcResponse::Challenge(issued)),
                    Err(err) => Self::fail_close(
                        conn,
                        request_id,
                        CoordServerErrorCode::from_attest_error(&err),
                    ),
                }
            }
            CoordRpcRequest::AttestSession(attest_req) => {
                if conn.session.is_some() {
                    return Self::fail_close(
                        conn,
                        request_id,
                        CoordServerErrorCode::AlreadyAttested,
                    );
                }
                match self.verifier.verify_and_open_session(
                    &attest_req,
                    server_tls_exporter,
                    now_ns,
                ) {
                    Ok(session) => {
                        let session_key = *session.instance_key();
                        conn.session = Some(session);
                        Self::ok_reply(request_id, &CoordRpcResponse::Attested { session_key })
                    }
                    Err(err) => Self::fail_close(
                        conn,
                        request_id,
                        CoordServerErrorCode::from_attest_error(&err),
                    ),
                }
            }
            CoordRpcRequest::AcquireWriter {
                lineage_id,
                expected_head,
            } => {
                let Some(session) = conn.session.as_ref() else {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                };
                match self
                    .coordinator
                    .acquire_writer(session, lineage_id, expected_head)
                {
                    Ok(writer_epoch) => Self::ok_reply(
                        request_id,
                        &CoordRpcResponse::AcquireWriter { writer_epoch },
                    ),
                    Err(CoordinatorError::ReplyDropped) => {
                        conn.failed_closed = true;
                        conn.session = None;
                        CoordDispatchOutcome::DropReplyAndClose
                    }
                    Err(err) => {
                        let (code, head) = CoordServerErrorCode::from_coordinator_error(&err);
                        Self::error_reply(request_id, code, head)
                    }
                }
            }
            CoordRpcRequest::Fork {
                parent_lineage,
                forked_manifest,
                new_lineage_id,
            } => {
                let Some(session) = conn.session.as_ref() else {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                };
                match self.coordinator.fork(
                    session,
                    parent_lineage,
                    forked_manifest,
                    new_lineage_id,
                ) {
                    Ok(writer_epoch) => {
                        Self::ok_reply(request_id, &CoordRpcResponse::Fork { writer_epoch })
                    }
                    Err(CoordinatorError::ReplyDropped) => {
                        conn.failed_closed = true;
                        conn.session = None;
                        CoordDispatchOutcome::DropReplyAndClose
                    }
                    Err(err) => {
                        let (code, head) = CoordServerErrorCode::from_coordinator_error(&err);
                        Self::error_reply(request_id, code, head)
                    }
                }
            }
            CoordRpcRequest::PinRoots { entries } => {
                let Some(session) = conn.session.as_ref() else {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                };
                match self.coordinator.pin_roots(session, &entries) {
                    Ok(outcomes) => {
                        Self::ok_reply(request_id, &CoordRpcResponse::PinRoots { outcomes })
                    }
                    Err(CoordinatorError::ReplyDropped) => {
                        conn.failed_closed = true;
                        conn.session = None;
                        CoordDispatchOutcome::DropReplyAndClose
                    }
                    Err(err) => {
                        let (code, head) = CoordServerErrorCode::from_coordinator_error(&err);
                        Self::error_reply(request_id, code, head)
                    }
                }
            }
            CoordRpcRequest::QueryHead { lineage_id } => {
                if conn.session.is_none() {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                }
                let snapshot = self.coordinator.get_lineage(lineage_id);
                Self::ok_reply(request_id, &CoordRpcResponse::QueryHead { snapshot })
            }
        }
    }
}

// ============================================================================
// Client configuration & injected provider traits
// ============================================================================

/// Monotonic + wall-clock source consumed by [`CoordinatorClient`].
pub trait CoordClock {
    /// Current monotonic time in nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// Current Unix wall-clock time in seconds (for X.509 validity checks).
    fn now_unix_secs(&mut self) -> u64;
}

/// Hardware (or test-fixture) evidence provider producing `P0CoordV1` evidence
/// for a validated [`AttestationReq`].
pub trait CoordEvidenceProvider {
    /// Requests attestation evidence covering `req`'s `REPORT_DATA`.
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, CoordAttestError>;
}

/// Validated configuration for [`CoordinatorClient`].
#[derive(Clone, Debug)]
pub struct CoordClientConfig {
    /// DNS name or IP literal validated against the coordinator TLS certificate SAN.
    pub server_name: String,
    /// Coordinator IPv4 address.
    pub remote_ipv4: [u8; 4],
    /// Coordinator TCP port.
    pub remote_port: u16,
    /// Maximum wall-time per handshake or RPC operation, in nanoseconds.
    pub rpc_timeout_ns: u64,
    /// Hard cap on `P0NetEndpoint::poll` iterations per synchronous step.
    pub max_poll_steps: usize,
    /// Minimum monotonic clock increment per poll step, in nanoseconds.
    pub poll_step_ns: u64,
}

impl CoordClientConfig {
    /// Builds a configuration with safe defaults.
    pub fn new(
        server_name: String,
        remote_ipv4: [u8; 4],
        remote_port: u16,
    ) -> Result<Self, CoordClientError> {
        let cfg = Self {
            server_name,
            remote_ipv4,
            remote_port,
            rpc_timeout_ns: DEFAULT_COORD_RPC_TIMEOUT_NS,
            max_poll_steps: DEFAULT_COORD_MAX_POLL_STEPS,
            poll_step_ns: DEFAULT_COORD_POLL_STEP_NS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overrides the per-RPC timeout in nanoseconds.
    pub fn with_rpc_timeout_ns(mut self, timeout_ns: u64) -> Result<Self, CoordClientError> {
        self.rpc_timeout_ns = timeout_ns;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the maximum poll iterations per synchronous RPC.
    pub fn with_max_poll_steps(mut self, max_steps: usize) -> Result<Self, CoordClientError> {
        self.max_poll_steps = max_steps;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the minimum monotonic step per poll iteration in nanoseconds.
    pub fn with_poll_step_ns(mut self, step_ns: u64) -> Result<Self, CoordClientError> {
        self.poll_step_ns = step_ns;
        self.validate()?;
        Ok(self)
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), CoordClientError> {
        if self.server_name.is_empty() {
            return Err(CoordClientError::InvalidConfig(
                "server_name must not be empty",
            ));
        }
        if self.remote_port == 0 {
            return Err(CoordClientError::InvalidConfig(
                "remote_port must be non-zero",
            ));
        }
        if self.rpc_timeout_ns == 0 {
            return Err(CoordClientError::InvalidConfig(
                "rpc_timeout_ns must be non-zero",
            ));
        }
        if self.max_poll_steps == 0 {
            return Err(CoordClientError::InvalidConfig(
                "max_poll_steps must be non-zero",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// CoordinatorClient (`impl Coordinator`)
// ============================================================================

struct ActiveCoordSession {
    net_session_id: P0SessionId,
    attested_key: InstanceKey,
    next_request_id: u64,
}

/// Networked [`Coordinator`] client over `IO14`'s [`P0NetEndpoint`] TLS 1.3
/// stack and `CK12`'s `"skyuos/p0-coord/v1"` attested session protocol.
///
/// Every RPC failure that indicates transport corruption, unexpected framing,
/// `request_id` mismatch, attestation failure, or connection loss tears down
/// the underlying TLS session immediately (fail-closed) and clears cached
/// lineage snapshots. Call [`Self::reconnect_and_attest`] to establish a fresh
/// TLS 1.3 connection with a new RFC 8446 §7.5 exporter and retry idempotently.
pub struct CoordinatorClient<T: P0NetTransport, C: CoordClock> {
    config: CoordClientConfig,
    endpoint: P0NetEndpoint<T>,
    tls_config: P0TlsConfig,
    clock: C,
    active: Option<ActiveCoordSession>,
    decoder: CoordFrameDecoder,
    cached_lineages: BTreeMap<LineageId, Option<LineageSnapshot>>,
    last_polled_ns: u64,
}

impl<T: P0NetTransport, C: CoordClock> CoordinatorClient<T, C> {
    /// Creates a new unattested [`CoordinatorClient`].
    pub fn new(
        config: CoordClientConfig,
        endpoint: P0NetEndpoint<T>,
        tls_config: P0TlsConfig,
        clock: C,
    ) -> Result<Self, CoordClientError> {
        config.validate()?;
        Ok(Self {
            config,
            endpoint,
            tls_config,
            clock,
            active: None,
            decoder: CoordFrameDecoder::new(),
            cached_lineages: BTreeMap::new(),
            last_polled_ns: 0,
        })
    }

    /// Borrows the underlying [`P0NetEndpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &P0NetEndpoint<T> {
        &self.endpoint
    }

    /// Mutably borrows the underlying [`P0NetEndpoint`].
    pub fn endpoint_mut(&mut self) -> &mut P0NetEndpoint<T> {
        &mut self.endpoint
    }

    /// Borrows the clock source.
    #[must_use]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    /// Mutably borrows the clock source.
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Returns `true` when an attested coordinator TLS session is active.
    #[must_use]
    pub const fn is_attested(&self) -> bool {
        self.active.is_some()
    }

    /// Returns the [`InstanceKey`] attested on the currently active session, if any.
    #[must_use]
    pub fn attested_key(&self) -> Option<&InstanceKey> {
        self.active.as_ref().map(|s| &s.attested_key)
    }

    /// Immediately aborts any active TLS session, zeroizes buffered plaintext,
    /// and clears cached lineage snapshots.
    pub fn close(&mut self) {
        if let Some(active) = self.active.take() {
            let _ = self.endpoint.remove_session(active.net_session_id);
        }
        self.decoder.clear();
        self.cached_lineages.clear();
    }

    fn poll_once(&mut self) -> Result<u64, CoordClientError> {
        let wall_ns = self.clock.now_ns();
        let now_ns = wall_ns.max(self.last_polled_ns.saturating_add(self.config.poll_step_ns));
        self.last_polled_ns = now_ns;
        let unix_secs = self.clock.now_unix_secs();
        self.endpoint.poll(now_ns, unix_secs)?;
        Ok(now_ns)
    }

    fn check_active_session_key(
        &self,
        session: &CoordinatorSession,
    ) -> Result<(), CoordClientError> {
        let active = self
            .active
            .as_ref()
            .ok_or(CoordClientError::UnattestedSession)?;
        if session.instance_key() != &active.attested_key {
            return Err(CoordClientError::SessionKeyMismatch);
        }
        Ok(())
    }

    fn close_session(&mut self, net_session_id: P0SessionId) {
        self.active = None;
        let _ = self.endpoint.remove_session(net_session_id);
        self.decoder.clear();
        self.cached_lineages.clear();
    }

    fn send_all_and_recv_frame(
        &mut self,
        net_session_id: P0SessionId,
        request_id: u64,
        frame: &[u8],
        start_ns: u64,
    ) -> Result<(u64, CoordRpcResponse), CoordClientError> {
        let mut written = 0usize;
        let mut steps = 0usize;
        let mut read_buf = Zeroizing::new(vec![0u8; 4096]);

        loop {
            if steps >= self.config.max_poll_steps {
                self.close_session(net_session_id);
                return Err(CoordClientError::PollLimitExceeded);
            }
            steps += 1;

            // Queue remaining outbound request plaintext.
            while written < frame.len() {
                match self
                    .endpoint
                    .write_plaintext(net_session_id, &frame[written..])
                {
                    Ok(n) => {
                        written += n;
                    }
                    Err(P0NetError::WouldBlock) => break,
                    Err(err) => {
                        self.close_session(net_session_id);
                        return Err(CoordClientError::Net(err));
                    }
                }
            }

            let now_ns = match self.poll_once() {
                Ok(t) => t,
                Err(err) => {
                    self.close_session(net_session_id);
                    return Err(err);
                }
            };

            if now_ns.saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
                self.close_session(net_session_id);
                return Err(CoordClientError::RpcTimeout);
            }

            // Drain any decrypted response plaintext into the bounded frame decoder.
            loop {
                match self.endpoint.read_plaintext(net_session_id, &mut read_buf) {
                    Ok(0) => {
                        self.close_session(net_session_id);
                        return Err(CoordClientError::ConnectionClosed);
                    }
                    Ok(n) => {
                        if let Err(err) = self.decoder.push(&read_buf[..n]) {
                            read_buf[..n].zeroize();
                            self.close_session(net_session_id);
                            return Err(CoordClientError::Wire(err));
                        }
                        read_buf[..n].zeroize();
                        match self.decoder.next_frame() {
                            Ok(Some(resp_bytes)) => {
                                let (resp_id, resp) = match decode_response_frame(&resp_bytes) {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        self.close_session(net_session_id);
                                        return Err(CoordClientError::Wire(err));
                                    }
                                };
                                if resp_id != request_id {
                                    self.close_session(net_session_id);
                                    return Err(CoordClientError::ResponseIdMismatch {
                                        expected: request_id,
                                        actual: resp_id,
                                    });
                                }
                                return Ok((resp_id, resp));
                            }
                            Ok(None) => {}
                            Err(err) => {
                                self.close_session(net_session_id);
                                return Err(CoordClientError::Wire(err));
                            }
                        }
                    }
                    Err(P0NetError::WouldBlock) => break,
                    Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                        self.close_session(net_session_id);
                        return Err(CoordClientError::ConnectionClosed);
                    }
                    Err(err) => {
                        self.close_session(net_session_id);
                        return Err(CoordClientError::Net(err));
                    }
                }
            }
        }
    }

    /// Opens a fresh TLS 1.3 connection, derives the RFC 8446 §7.5 exporter,
    /// executes `GetChallenge` + `AttestSession` under `"skyuos/p0-coord/v1"`,
    /// and returns the attested [`CoordinatorSession`].
    ///
    /// Any existing session is torn down first. If any step fails, the new
    /// connection is immediately aborted and zeroized (fail-closed).
    pub fn connect_and_attest<P: CoordEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
    ) -> Result<CoordinatorSession, CoordClientError> {
        self.close();

        let start_ns = self.clock.now_ns().max(self.last_polled_ns);
        self.last_polled_ns = start_ns;
        let unix_secs = self.clock.now_unix_secs();

        let net_session_id = self.endpoint.connect_tls(
            &self.config.server_name,
            self.config.remote_ipv4,
            self.config.remote_port,
            &self.tls_config,
            unix_secs,
        )?;

        // 1. Drive TCP + TLS 1.3 handshake to completion.
        let mut steps = 0usize;
        loop {
            if steps >= self.config.max_poll_steps {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::PollLimitExceeded);
            }
            steps += 1;

            let now_ns = match self.poll_once() {
                Ok(t) => t,
                Err(err) => {
                    let _ = self.endpoint.remove_session(net_session_id);
                    return Err(err);
                }
            };
            if now_ns.saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::RpcTimeout);
            }
            match self.endpoint.is_handshake_complete(net_session_id) {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) => {
                    let _ = self.endpoint.remove_session(net_session_id);
                    return Err(CoordClientError::Net(err));
                }
            }
        }

        // 2. Export RFC 8446 §7.5 TLS 1.3 channel binding value (never sent on wire).
        let mut tls_exporter = Zeroizing::new([0u8; TLS_EXPORTER_LEN]);
        if let Err(err) = self.endpoint.export_keying_material(
            net_session_id,
            COORD_TLS_EXPORTER_LABEL,
            Some(COORD_TLS_EXPORTER_CONTEXT),
            &mut *tls_exporter,
        ) {
            let _ = self.endpoint.remove_session(net_session_id);
            return Err(CoordClientError::Net(err));
        }

        // 3. Request fresh challenge nonce from server.
        let challenge_req_id = 1u64;
        let challenge_frame =
            encode_request_frame(challenge_req_id, &CoordRpcRequest::GetChallenge).inspect_err(
                |_| {
                    let _ = self.endpoint.remove_session(net_session_id);
                },
            )?;
        let (_, challenge_resp) = self.send_all_and_recv_frame(
            net_session_id,
            challenge_req_id,
            &challenge_frame,
            start_ns,
        )?;
        let issued = match challenge_resp {
            CoordRpcResponse::Challenge(nonce) => nonce,
            CoordRpcResponse::Error { code, current_head } => {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::ServerError { code, current_head });
            }
            other => {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::UnexpectedResponseKind {
                    expected: "Challenge",
                    actual: other.opcode(),
                });
            }
        };

        // 4. Obtain P0CoordV1 attestation evidence and sign PoP transcript.
        let attest_req_abi = prepare_coord_attestation_req(identity, issued.nonce, *tls_exporter)
            .inspect_err(|_| {
            let _ = self.endpoint.remove_session(net_session_id);
        })?;
        let evidence = evidence_provider.attest(&attest_req_abi).inspect_err(|_| {
            let _ = self.endpoint.remove_session(net_session_id);
        })?;
        let coord_attest_req =
            build_coord_attest_request(identity, issued.nonce, &tls_exporter, evidence)
                .inspect_err(|_| {
                    let _ = self.endpoint.remove_session(net_session_id);
                })?;

        // Exporter is no longer needed once the PoP signature is computed.
        tls_exporter.zeroize();

        // 5. Submit AttestSession and verify server echoes our exact boot signing key.
        let attest_req_id = 2u64;
        let attest_frame = encode_request_frame(
            attest_req_id,
            &CoordRpcRequest::AttestSession(Box::new(coord_attest_req)),
        )
        .inspect_err(|_| {
            let _ = self.endpoint.remove_session(net_session_id);
        })?;
        let (_, attest_resp) =
            self.send_all_and_recv_frame(net_session_id, attest_req_id, &attest_frame, start_ns)?;

        let server_key = match attest_resp {
            CoordRpcResponse::Attested { session_key } => session_key,
            CoordRpcResponse::Error { code, current_head } => {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::ServerError { code, current_head });
            }
            other => {
                let _ = self.endpoint.remove_session(net_session_id);
                return Err(CoordClientError::UnexpectedResponseKind {
                    expected: "Attested",
                    actual: other.opcode(),
                });
            }
        };

        let expected_key =
            InstanceKey::new(identity.signing_key().public_key()).inspect_err(|_| {
                let _ = self.endpoint.remove_session(net_session_id);
            })?;
        if server_key != expected_key {
            let _ = self.endpoint.remove_session(net_session_id);
            return Err(CoordClientError::ServerAttestedKeyMismatch);
        }

        self.active = Some(ActiveCoordSession {
            net_session_id,
            attested_key: expected_key,
            next_request_id: 3,
        });
        Ok(CoordinatorSession::new(expected_key))
    }

    /// Alias for [`Self::connect_and_attest`] expressing intent to reconnect
    /// with a fresh TLS 1.3 session and exporter binding.
    pub fn reconnect_and_attest<P: CoordEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
    ) -> Result<CoordinatorSession, CoordClientError> {
        self.connect_and_attest(identity, evidence_provider)
    }

    fn execute_rpc(&mut self, req: &CoordRpcRequest) -> Result<CoordRpcResponse, CoordClientError> {
        let (net_session_id, req_id) = {
            let active = self
                .active
                .as_mut()
                .ok_or(CoordClientError::UnattestedSession)?;
            let id = active.next_request_id;
            active.next_request_id = id
                .checked_add(1)
                .ok_or(CoordClientError::RequestIdExhausted)?;
            (active.net_session_id, id)
        };
        let frame = encode_request_frame(req_id, req)?;
        let start_ns = self.clock.now_ns().max(self.last_polled_ns);
        self.last_polled_ns = start_ns;
        let (_, resp) = self.send_all_and_recv_frame(net_session_id, req_id, &frame, start_ns)?;
        Ok(resp)
    }

    /// Executes an attested `PinRoots` RPC with typed error reporting.
    pub fn pin_roots_rpc(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
    ) -> Result<Vec<PinRootOutcome>, CoordClientError> {
        self.check_active_session_key(session)?;
        if entries.len() > MAX_PIN_BATCH_ENTRIES {
            return Err(CoordClientError::Wire(CoordWireError::BatchTooLarge {
                count: entries.len(),
                max: MAX_PIN_BATCH_ENTRIES,
            }));
        }
        for entry in entries {
            self.cached_lineages.remove(&entry.lineage_id);
        }
        let resp = self.execute_rpc(&CoordRpcRequest::PinRoots {
            entries: entries.to_vec(),
        })?;
        match resp {
            CoordRpcResponse::PinRoots { outcomes } => {
                if outcomes.len() != entries.len() {
                    self.close();
                    return Err(CoordClientError::BatchLengthMismatch {
                        expected: entries.len(),
                        actual: outcomes.len(),
                    });
                }
                Ok(outcomes)
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(CoordClientError::ServerError { code, current_head })
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "PinRoots",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Executes an attested `AcquireWriter` RPC with typed error reporting.
    pub fn acquire_writer_rpc(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordClientError> {
        self.check_active_session_key(session)?;
        self.cached_lineages.remove(&lineage_id);
        let resp = self.execute_rpc(&CoordRpcRequest::AcquireWriter {
            lineage_id,
            expected_head,
        })?;
        match resp {
            CoordRpcResponse::AcquireWriter { writer_epoch } => Ok(writer_epoch),
            CoordRpcResponse::Error { code, current_head } => {
                Err(CoordClientError::ServerError { code, current_head })
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "AcquireWriter",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Executes an attested `Fork` RPC with typed error reporting.
    pub fn fork_rpc(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordClientError> {
        self.check_active_session_key(session)?;
        self.cached_lineages.remove(&new_lineage_id);
        let resp = self.execute_rpc(&CoordRpcRequest::Fork {
            parent_lineage,
            forked_manifest,
            new_lineage_id,
        })?;
        match resp {
            CoordRpcResponse::Fork { writer_epoch } => Ok(writer_epoch),
            CoordRpcResponse::Error { code, current_head } => {
                Err(CoordClientError::ServerError { code, current_head })
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "Fork",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Executes a live attested `QueryHead` RPC and updates the local cache
    /// returned by [`Coordinator::get_lineage`].
    pub fn query_head(
        &mut self,
        lineage_id: LineageId,
    ) -> Result<Option<LineageSnapshot>, CoordClientError> {
        let resp = self.execute_rpc(&CoordRpcRequest::QueryHead { lineage_id })?;
        match resp {
            CoordRpcResponse::QueryHead { snapshot } => {
                if let Some(ref snap) = snapshot {
                    if snap.lineage_id != lineage_id {
                        self.close();
                        return Err(CoordClientError::ResponseLineageMismatch {
                            expected: lineage_id,
                            actual: snap.lineage_id,
                        });
                    }
                }
                self.cached_lineages.insert(lineage_id, snapshot.clone());
                Ok(snapshot)
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(CoordClientError::ServerError { code, current_head })
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "QueryHead",
                    actual: other.opcode(),
                })
            }
        }
    }
}

impl<T: P0NetTransport, C: CoordClock> Coordinator for CoordinatorClient<T, C> {
    fn pin_roots(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
    ) -> Result<Vec<PinRootOutcome>, CoordinatorError> {
        self.pin_roots_rpc(session, entries)
            .map_err(CoordClientError::into_coordinator_error)
    }

    fn acquire_writer(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordinatorError> {
        self.acquire_writer_rpc(session, lineage_id, expected_head)
            .map_err(CoordClientError::into_coordinator_error)
    }

    fn fork(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordinatorError> {
        self.fork_rpc(session, parent_lineage, forked_manifest, new_lineage_id)
            .map_err(CoordClientError::into_coordinator_error)
    }

    fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
        self.cached_lineages.get(&lineage_id).cloned().flatten()
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;
    use crate::identity::{
        compute_report_data, EvidencePolicy, LaunchDigest, TestEvidenceSigner,
        TestEvidenceVerifier, LAUNCH_DIGEST_LEN,
    };

    struct SeqRng(u8);

    impl EntropySource for SeqRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), crate::IdentityError> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1).max(1);
            }
            Ok(())
        }
    }

    const LAUNCH: LaunchDigest = [0x5a; LAUNCH_DIGEST_LEN];
    const MIN_TCB: u64 = 5;
    const EXPORTER_A: [u8; TLS_EXPORTER_LEN] = [0x11; TLS_EXPORTER_LEN];
    const EXPORTER_B: [u8; TLS_EXPORTER_LEN] = [0x22; TLS_EXPORTER_LEN];
    const NOW_NS: u64 = 10_000;

    fn lid(b: u8) -> LineageId {
        [b; LINEAGE_ID_LEN]
    }

    fn mid(b: u8) -> ManifestId {
        ManifestId::from_bytes([b; DIGEST_256_LEN])
    }

    fn key(raw: &[u8]) -> InstanceKey {
        InstanceKey::new(raw).expect("valid key")
    }

    fn make_dispatcher(rng: &mut SeqRng) -> (TestEvidenceSigner, CoordServerDispatcher) {
        let signer = TestEvidenceSigner::generate(rng).expect("signer");
        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: LAUNCH,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*signer.public_key(), policy).expect("ev");
        let verifier = MockCoordAttestationVerifier::new(ev).expect("verifier");
        (
            signer,
            CoordServerDispatcher::new(verifier, MockCoordinator::new()),
        )
    }

    fn make_attest_req(
        signer: &TestEvidenceSigner,
        identity: &BootIdentity,
        tag: AttestationProtocolTag,
        nonce: [u8; NONCE_LEN],
        exporter: &[u8; TLS_EXPORTER_LEN],
    ) -> CoordAttestRequest {
        let rd = compute_report_data(
            tag,
            identity.hpke_recipient().public_key(),
            identity.signing_key().public_key(),
            &nonce,
            exporter,
        )
        .expect("rd");
        let evidence = signer
            .sign_evidence(tag, LAUNCH, MIN_TCB, false, false, rd)
            .expect("sign");
        build_coord_attest_request(identity, nonce, exporter, evidence).expect("attest req")
    }

    #[test]
    fn types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CoordFrameDecoder>();
        assert_send_sync::<CoordConnState>();
        assert_send_sync::<CoordServerDispatcher>();
        assert_send_sync::<CoordRpcRequest>();
        assert_send_sync::<CoordRpcResponse>();
    }

    #[test]
    fn wire_request_and_response_round_trips() {
        let mut rng = SeqRng(1);
        let signer = TestEvidenceSigner::generate(&mut rng).expect("signer");
        let identity = BootIdentity::generate(&mut rng).expect("id");
        let attest = make_attest_req(
            &signer,
            &identity,
            AttestationProtocolTag::P0CoordV1,
            [0x33; NONCE_LEN],
            &EXPORTER_A,
        );

        let requests = [
            CoordRpcRequest::GetChallenge,
            CoordRpcRequest::AttestSession(Box::new(attest)),
            CoordRpcRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: None,
            },
            CoordRpcRequest::AcquireWriter {
                lineage_id: lid(2),
                expected_head: Some(mid(9)),
            },
            CoordRpcRequest::Fork {
                parent_lineage: lid(1),
                forked_manifest: mid(5),
                new_lineage_id: lid(3),
            },
            CoordRpcRequest::PinRoots {
                entries: vec![PinRootEntry {
                    lineage_id: lid(1),
                    writer_epoch: 7,
                    expected_head: Some(mid(1)),
                    new_head: mid(2),
                }],
            },
            CoordRpcRequest::QueryHead { lineage_id: lid(4) },
        ];
        for (i, req) in requests.iter().enumerate() {
            let rid = (i as u64) + 1;
            let encoded = encode_request_frame(rid, req).expect("encode req");
            let (got_id, got_req) = decode_request_frame(&encoded).expect("decode req");
            assert_eq!(got_id, rid);
            assert_eq!(&got_req, req);
        }

        let k = key(identity.signing_key().public_key());
        let responses = [
            CoordRpcResponse::Challenge(CoordIssuedNonce {
                nonce: [0x44; NONCE_LEN],
                expires_at_ns: 99_999,
            }),
            CoordRpcResponse::Attested { session_key: k },
            CoordRpcResponse::AcquireWriter { writer_epoch: 3 },
            CoordRpcResponse::Fork { writer_epoch: 1 },
            CoordRpcResponse::PinRoots {
                outcomes: vec![
                    PinRootOutcome::Pinned {
                        head: mid(1),
                        writer_epoch: 1,
                    },
                    PinRootOutcome::IdempotentRetry {
                        head: mid(1),
                        writer_epoch: 1,
                    },
                    PinRootOutcome::AlreadyPinned {
                        current_head: mid(2),
                    },
                    PinRootOutcome::HeadMismatch {
                        current_head: Some(mid(3)),
                    },
                    PinRootOutcome::HeadMismatch { current_head: None },
                    PinRootOutcome::FencedEpoch { current_epoch: 5 },
                    PinRootOutcome::UnauthorizedKey,
                    PinRootOutcome::UnknownLineage,
                ],
            },
            CoordRpcResponse::QueryHead { snapshot: None },
            CoordRpcResponse::QueryHead {
                snapshot: Some(LineageSnapshot {
                    lineage_id: lid(7),
                    head: Some(mid(8)),
                    writer_epoch: 2,
                    bound_key: k,
                    pinned_history: vec![mid(6), mid(8)],
                }),
            },
            CoordRpcResponse::Error {
                code: CoordServerErrorCode::HeadMismatch,
                current_head: Some(mid(4)),
            },
        ];
        for (i, resp) in responses.iter().enumerate() {
            let rid = (i as u64) + 10;
            let encoded = encode_response_frame(rid, resp).expect("encode resp");
            let (got_id, got_resp) = decode_response_frame(&encoded).expect("decode resp");
            assert_eq!(got_id, rid);
            assert_eq!(&got_resp, resp);
        }
    }

    #[test]
    fn wire_rejects_malformed_truncated_trailing_and_oversized() {
        let valid = encode_request_frame(1, &CoordRpcRequest::GetChallenge).expect("encode");

        // Truncated header & payload.
        assert_eq!(
            decode_request_frame(&valid[..COORD_FRAME_HEADER_LEN - 1]),
            Err(CoordWireError::TruncatedFrame)
        );
        let q = encode_request_frame(1, &CoordRpcRequest::QueryHead { lineage_id: lid(1) })
            .expect("encode query");
        assert_eq!(
            decode_request_frame(&q[..q.len() - 1]),
            Err(CoordWireError::TruncatedFrame)
        );

        // Trailing byte.
        let mut trailing = valid.clone();
        trailing.push(0xaa);
        assert_eq!(
            decode_request_frame(&trailing),
            Err(CoordWireError::TrailingBytes { extra: 1 })
        );

        // Bad magic, version, flags, request_id == 0, unknown opcode.
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            decode_request_frame(&bad_magic),
            Err(CoordWireError::BadMagic(*b"X0CD"))
        );
        let mut bad_ver = valid.clone();
        bad_ver[4] = 2;
        assert_eq!(
            decode_request_frame(&bad_ver),
            Err(CoordWireError::UnsupportedVersion(2))
        );
        let mut bad_flags = valid.clone();
        bad_flags[6] = 1;
        assert_eq!(
            decode_request_frame(&bad_flags),
            Err(CoordWireError::NonZeroFlags(1))
        );
        let mut zero_id = valid.clone();
        zero_id[8..16].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            decode_request_frame(&zero_id),
            Err(CoordWireError::InvalidRequestId)
        );
        let mut bad_op = valid.clone();
        bad_op[5] = 0x7f;
        assert_eq!(
            decode_request_frame(&bad_op),
            Err(CoordWireError::UnknownOpcode(0x7f))
        );

        // Streaming decoder rejects oversized header immediately without buffering payload.
        let mut hdr = [0u8; COORD_FRAME_HEADER_LEN];
        hdr[..4].copy_from_slice(&COORD_WIRE_MAGIC);
        hdr[4] = COORD_WIRE_VERSION;
        hdr[5] = OP_RESP_PIN_ROOTS;
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        hdr[16..20].copy_from_slice(&((MAX_COORD_FRAME_PAYLOAD_LEN + 1) as u32).to_le_bytes());
        let mut dec = CoordFrameDecoder::new();
        assert_eq!(
            dec.push(&hdr),
            Err(CoordWireError::PayloadTooLarge {
                len: MAX_COORD_FRAME_PAYLOAD_LEN + 1,
                max: MAX_COORD_FRAME_PAYLOAD_LEN,
            })
        );
        assert_eq!(dec.buffered_len(), 0);

        // Zero request_id rejected on encode too.
        assert_eq!(
            encode_request_frame(0, &CoordRpcRequest::GetChallenge),
            Err(CoordWireError::InvalidRequestId)
        );
        assert_eq!(
            encode_response_frame(0, &CoordRpcResponse::AcquireWriter { writer_epoch: 1 }),
            Err(CoordWireError::InvalidRequestId)
        );

        // Invalid client config rejected.
        assert!(CoordClientConfig::new("".to_string(), [192, 0, 2, 1], 443).is_err());
        assert!(CoordClientConfig::new("coord.test".to_string(), [192, 0, 2, 1], 0).is_err());
    }

    #[test]
    fn dispatcher_enforces_attestation_domain_ekm_rate_limit_and_drop() {
        let mut rng = SeqRng(10);
        let (signer, disp) = make_dispatcher(&mut rng);
        let mut disp = disp.with_max_challenges_per_conn(2);
        let id = BootIdentity::generate(&mut rng).expect("id");

        // 1. Unattested RPC fails closed with Unattested.
        let mut conn = disp.new_conn_state();
        let unatt = encode_request_frame(
            1,
            &CoordRpcRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: None,
            },
        )
        .expect("enc");
        match disp.handle_frame(&mut conn, &unatt, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).expect("dec");
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::Unattested,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(Unattested), got {other:?}"),
        }
        assert!(conn.is_failed_closed());

        // 2. Wrong-domain KMS evidence rejected and closes connection.
        let mut conn = disp.new_conn_state();
        let chall_req = encode_request_frame(1, &CoordRpcRequest::GetChallenge).expect("enc");
        let nonce = match disp.handle_frame(&mut conn, &chall_req, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::Reply(bytes) => match decode_response_frame(&bytes).expect("dec")
            {
                (1, CoordRpcResponse::Challenge(c)) => c.nonce,
                other => panic!("unexpected challenge: {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };
        let kms_req = make_attest_req(
            &signer,
            &id,
            AttestationProtocolTag::P0KmsV1,
            nonce,
            &EXPORTER_A,
        );
        let att_frame = encode_request_frame(2, &CoordRpcRequest::AttestSession(Box::new(kms_req)))
            .expect("enc attest");
        match disp.handle_frame(&mut conn, &att_frame, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).expect("dec");
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::WrongDomainTag,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(WrongDomainTag), got {other:?}"),
        }

        // 3. EKM mismatch rejected and closes connection.
        let mut conn = disp.new_conn_state();
        let nonce = match disp.handle_frame(&mut conn, &chall_req, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::Reply(bytes) => match decode_response_frame(&bytes).expect("dec")
            {
                (1, CoordRpcResponse::Challenge(c)) => c.nonce,
                other => panic!("unexpected challenge: {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };
        let wrong_ekm_req = make_attest_req(
            &signer,
            &id,
            AttestationProtocolTag::P0CoordV1,
            nonce,
            &EXPORTER_B,
        );
        let att_frame =
            encode_request_frame(2, &CoordRpcRequest::AttestSession(Box::new(wrong_ekm_req)))
                .expect("enc");
        match disp.handle_frame(&mut conn, &att_frame, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).expect("dec");
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::ReportDataMismatch,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(ReportDataMismatch), got {other:?}"),
        }

        // 4. Challenge rate limiting enforced per connection.
        let mut conn = disp.new_conn_state();
        let chall_req_2 = encode_request_frame(2, &CoordRpcRequest::GetChallenge).expect("enc");
        let chall_req_3 = encode_request_frame(3, &CoordRpcRequest::GetChallenge).expect("enc");
        assert!(matches!(
            disp.handle_frame(&mut conn, &chall_req, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::Reply(_)
        ));
        assert!(matches!(
            disp.handle_frame(&mut conn, &chall_req_2, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::Reply(_)
        ));
        match disp.handle_frame(&mut conn, &chall_req_3, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).expect("dec");
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::RateLimited,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(RateLimited), got {other:?}"),
        }

        // 5. Valid attest -> AcquireWriter -> ReplyDropped PinRoots closes after commit.
        let mut conn = disp.new_conn_state();
        let nonce = match disp.handle_frame(&mut conn, &chall_req, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::Reply(bytes) => match decode_response_frame(&bytes).expect("dec")
            {
                (1, CoordRpcResponse::Challenge(c)) => c.nonce,
                other => panic!("unexpected challenge: {other:?}"),
            },
            other => panic!("expected Reply, got {other:?}"),
        };
        let good_req = make_attest_req(
            &signer,
            &id,
            AttestationProtocolTag::P0CoordV1,
            nonce,
            &EXPORTER_A,
        );
        let att_frame =
            encode_request_frame(2, &CoordRpcRequest::AttestSession(Box::new(good_req)))
                .expect("enc");
        assert!(matches!(
            disp.handle_frame(&mut conn, &att_frame, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::Reply(_)
        ));
        assert!(conn.is_attested());

        // Double attest with strictly increasing request_id rejected as AlreadyAttested.
        let mut dup_conn = conn.clone();
        let dup_attest_frame = encode_request_frame(
            3,
            &CoordRpcRequest::AttestSession(Box::new(make_attest_req(
                &signer,
                &id,
                AttestationProtocolTag::P0CoordV1,
                nonce,
                &EXPORTER_A,
            ))),
        )
        .expect("enc dup attest");
        match disp.handle_frame(
            &mut dup_conn,
            &dup_attest_frame,
            &EXPORTER_A,
            &mut rng,
            NOW_NS,
        ) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).expect("dec");
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::AlreadyAttested,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(AlreadyAttested), got {other:?}"),
        }

        // Duplicate (request_id == 2) and decreasing (request_id == 1) IDs fail closed
        // without executing the requested mutation.
        let mut replay_conn = conn.clone();
        let dup_id_acq = encode_request_frame(
            2,
            &CoordRpcRequest::AcquireWriter {
                lineage_id: lid(9),
                expected_head: None,
            },
        )
        .expect("enc dup id");
        assert_eq!(
            disp.handle_frame(&mut replay_conn, &dup_id_acq, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::CloseImmediately(CoordWireError::InvalidRequestId)
        );
        assert!(replay_conn.is_failed_closed());
        assert_eq!(disp.coordinator().get_lineage(lid(9)), None);

        let mut dec_conn = conn.clone();
        let dec_id_acq = encode_request_frame(
            1,
            &CoordRpcRequest::AcquireWriter {
                lineage_id: lid(10),
                expected_head: None,
            },
        )
        .expect("enc dec id");
        assert_eq!(
            disp.handle_frame(&mut dec_conn, &dec_id_acq, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::CloseImmediately(CoordWireError::InvalidRequestId)
        );
        assert!(dec_conn.is_failed_closed());
        assert_eq!(disp.coordinator().get_lineage(lid(10)), None);

        let acq = encode_request_frame(
            3,
            &CoordRpcRequest::AcquireWriter {
                lineage_id: lid(1),
                expected_head: None,
            },
        )
        .expect("enc");
        assert!(matches!(
            disp.handle_frame(&mut conn, &acq, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::Reply(_)
        ));

        disp.coordinator_mut()
            .inject_fault(crate::CoordinatorFault::DropNextPinReply);
        let pin = encode_request_frame(
            4,
            &CoordRpcRequest::PinRoots {
                entries: vec![PinRootEntry {
                    lineage_id: lid(1),
                    writer_epoch: 1,
                    expected_head: None,
                    new_head: mid(1),
                }],
            },
        )
        .expect("enc");
        assert_eq!(
            disp.handle_frame(&mut conn, &pin, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::DropReplyAndClose
        );
        assert!(conn.is_failed_closed());
        // Verify commit landed despite dropped reply.
        assert_eq!(
            disp.coordinator().get_lineage(lid(1)).expect("lin").head,
            Some(mid(1))
        );
    }
}
