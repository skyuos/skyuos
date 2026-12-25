//! Networked attested coordinator client, binary wire codec, and mock server dispatcher (`CK13`).
//!
//! Implements [`Coordinator`] over `IO14`'s [`P0NetEndpoint`] TLS 1.3 client and
//! `CK12`'s attested session handshake (`coord_attest`, domain tag
//! [`AttestationProtocolTag::P0CoordV1`] / `"skyuos/p0-coord/v1"`, RFC 8446 §7.5
//! `export_keying_material` channel binding).
//!
//! See `docs/skyuos-design.md` §6.5 for the canonical wire protocol:
//! - TLS 1.3 handshake completes with strict `WebPkiServerVerifier` validation
//!   (no session resumption). Coordinator server identity is authenticated by
//!   WebPKI only in `CK13`.
//! - Both endpoints independently export a 32-byte channel binding value using
//!   [`COORD_TLS_EXPORTER_LABEL`] and [`COORD_TLS_EXPORTER_CONTEXT`]. The
//!   exporter is **never** transmitted on the wire.
//! - Client sends `GetChallenge`; server issues a fresh bounded-TTL nonce
//!   stored in the connection's [`CoordConnState`] (rate-limited per connection)
//!   so another connection cannot consume it.
//! - Client sends `AttestSession` carrying `P0CoordV1` evidence, ephemeral boot
//!   public keys, echoed nonce, and coordinator PoP signature.
//! - Server verifies the nonce matches this connection's `pending_challenge`,
//!   then verifies via [`MockCoordAttestationVerifier::verify_and_open_session`]
//!   using its own TLS exporter, binds the connection to the attested
//!   [`InstanceKey`], and replies with `Attested { session_key }`.
//! - Client verifies `session_key` equals its boot signing key and zeroizes the
//!   exporter immediately.
//! - Subsequent RPCs (`AcquireWriter`, `Fork`, `PinRoots`, `QueryHead`,
//!   `QueryHistoryPage`) carry strictly monotonic non-zero `request_id`s inside
//!   bounded 20-byte-header binary frames.
//! - Fail-closed teardown: any framing violation, leftover trailing bytes,
//!   premature reply before request transmit completes, `SessionKeyMismatch`,
//!   protocol/attestation error, response validation mismatch, `request_id`
//!   mismatch, timeout, or EOF immediately aborts the TLS session and zeroizes
//!   buffered plaintext and encoded frames.
//!
//! # Security boundaries & wiring status
//!
//! - **Library-only until `CK11`:** no runtime loop in Partition 0 calls
//!   [`CoordinatorClient`] yet.
//! - **Mock server helper:** [`CoordServerDispatcher`] wraps `CK12`'s
//!   [`MockCoordAttestationVerifier`] (test Ed25519 evidence signatures only)
//!   and [`MockCoordinator`] for tests and harnesses; it is **not** a
//!   production coordinator server.
//! - **WebPKI-only server auth:** the coordinator endpoint itself is
//!   authenticated via TLS 1.3 WebPKI certificates (not hardware-attested in
//!   `CK13`).
//! - **Signed request envelopes (`CK08`):** `prepare_*`/`execute_signed_*`
//!   envelopes (carrying `head_seq` and per-RPC signatures) are not yet
//!   transported on wire v1; v1 relies on session-bound `P0CoordV1` attestation.
//! - **Reconnect & retry ownership:** [`CoordinatorClient`] fails closed on
//!   ambiguous post-send errors (returning [`CoordinatorError::ReplyDropped`]
//!   through the [`Coordinator`] trait); callers (`CK11`/`PinBatcher`) own
//!   calling [`CoordinatorClient::reconnect_and_attest`], refreshing state with
//!   [`CoordinatorClient::query_head`], and retrying `pin_roots` idempotently.
//! - **`Coordinator::get_lineage(&self)`:** cannot perform network I/O without
//!   interior mutability, so it returns the snapshot cached by the most recent
//!   [`CoordinatorClient::query_head`] RPC (invalidated on mutating RPCs and
//!   teardown). Use [`CoordinatorClient::get_cached_lineage`] to distinguish
//!   "not cached" ([`CoordClientError::LineageNotCached`]) from "confirmed
//!   absent" (`Ok(None)`), and [`CoordinatorClient::query_head`] for live reads.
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

/// Maximum number of [`PinRootEntry`] / [`PinRootOutcome`] items in one `PinRoots` RPC frame.
///
/// [`CoordinatorClient::pin_roots_rpc`] chunks larger slices into sequential
/// RPCs of at most this size so callers (including `PinBatcher`) never stall on
/// oversized batches.
pub const MAX_PIN_BATCH_ENTRIES: usize = 256;

/// Maximum number of [`ManifestId`] entries serialized in a single `QueryHead`
/// or `QueryHistoryPage` response frame.
///
/// Lineages with more than `MAX_LINEAGE_HISTORY_LEN` pinned manifests remain
/// queryable: `QueryHead` always returns the authoritative metadata plus the
/// newest window, and `QueryHistoryPage` pages older entries.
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

/// Default fallback idle wait hint in nanoseconds when `next_poll_delay_ns` is `None` (1 ms).
pub const DEFAULT_COORD_POLL_STEP_NS: u64 = 1_000_000;

/// Maximum duration passed to a single [`CoordClock::wait_ns`] call (10 ms) so
/// naive non-interruptible waiters never overshoot short server latencies into
/// premature `RpcTimeout` errors.
pub const MAX_CLIENT_WAIT_SLICE_NS: u64 = 10_000_000;

/// Upper sanity bound on server-reported `history_total` values (`2^32`).
pub const MAX_REASONABLE_HISTORY_TOTAL: u64 = 1u64 << 32;

// Request opcodes (0x01..=0x08).
const OP_REQ_GET_CHALLENGE: u8 = 0x01;
const OP_REQ_ATTEST_SESSION: u8 = 0x02;
const OP_REQ_ACQUIRE_WRITER: u8 = 0x03;
const OP_REQ_FORK: u8 = 0x04;
const OP_REQ_PIN_ROOTS: u8 = 0x05;
const OP_REQ_QUERY_HEAD: u8 = 0x06;
const OP_REQ_QUERY_HISTORY_PAGE: u8 = 0x07;
const OP_REQ_CONTAINS_MANIFEST: u8 = 0x08;

// Response opcodes (0x81..=0x89).
const OP_RESP_CHALLENGE: u8 = 0x81;
const OP_RESP_ATTESTED: u8 = 0x82;
const OP_RESP_ACQUIRE_WRITER: u8 = 0x83;
const OP_RESP_FORK: u8 = 0x84;
const OP_RESP_PIN_ROOTS: u8 = 0x85;
const OP_RESP_QUERY_HEAD: u8 = 0x86;
const OP_RESP_ERROR: u8 = 0x87;
const OP_RESP_QUERY_HISTORY_PAGE: u8 = 0x88;
const OP_RESP_CONTAINS_MANIFEST: u8 = 0x89;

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
    /// `request_id` was `0` (reserved) or not strictly increasing on a connection.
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
    /// `QueryHead` or `QueryHistoryPage` manifest page exceeded [`MAX_LINEAGE_HISTORY_LEN`].
    HistoryTooLarge {
        /// Page entry count.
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
            Self::InvalidRequestId => {
                f.write_str("coordinator request_id must be non-zero and strictly increasing")
            }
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
                write!(f, "lineage history page too large ({count} > {max})")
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
    /// Attestation evidence rejected (launch digest, TCB, SMT, debug, or signature).
    EvidenceRejected = 6,
    /// Wrong protocol domain tag in attestation evidence (e.g. `P0KmsV1` replayed to coordinator).
    WrongDomainTag = 7,
    /// Challenge nonce unknown or not bound to this connection.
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
    /// Returns `true` for protocol/security error codes that require tearing down the TLS session.
    #[must_use]
    pub const fn requires_teardown(self) -> bool {
        matches!(
            self,
            Self::Unattested
                | Self::AlreadyAttested
                | Self::RateLimited
                | Self::WireError
                | Self::NonceTableFull
                | Self::EvidenceRejected
                | Self::WrongDomainTag
                | Self::UnknownNonce
                | Self::ReplayedNonce
                | Self::ExpiredNonce
                | Self::ReportDataMismatch
                | Self::ProofOfPossessionFailed
                | Self::AttestationFailed
                | Self::InternalError
        )
    }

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
    /// match the key attested on this TLS session (session torn down).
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
    /// `QueryHead` or `QueryHistoryPage` snapshot carried a different `lineage_id` than requested.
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
    /// Server returned a semantically invalid response for the issued request.
    InvalidResponse(&'static str),
    /// Server sent reply bytes before the client finished transmitting the request.
    UnexpectedEarlyReply,
    /// Server returned a `PinRoots` outcome vector whose length did not match the request.
    BatchLengthMismatch {
        /// Number of entries submitted.
        expected: usize,
        /// Number of outcomes returned.
        actual: usize,
    },
    /// Lineage was not present in the client's local cache (distinct from confirmed absent).
    LineageNotCached,
    /// Cached snapshot only holds the trailing window (`history_start > 0`).
    ///
    /// Use [`CoordinatorClient::query_manifest_membership`] / `ContainsManifest`
    /// or [`CoordinatorClient::query_history_page`] to inspect older manifests.
    HistoryTruncated {
        /// Total pinned manifests on the server.
        total: u64,
        /// Starting offset of the cached trailing window.
        start: u64,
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
                "coordinator response lineage_id mismatch (expected {expected:?}, got {actual:?})"
            ),
            Self::UnexpectedResponseKind { expected, actual } => write!(
                f,
                "unexpected coordinator response opcode {actual:#x} (expected {expected})"
            ),
            Self::InvalidResponse(msg) => write!(f, "invalid coordinator response: {msg}"),
            Self::UnexpectedEarlyReply => {
                f.write_str("server sent reply bytes before request transmission completed")
            }
            Self::BatchLengthMismatch { expected, actual } => write!(
                f,
                "pin_roots outcome count mismatch (expected {expected}, got {actual})"
            ),
            Self::LineageNotCached => f.write_str("lineage snapshot not present in local cache"),
            Self::HistoryTruncated { total, start } => write!(
                f,
                "cached lineage history is truncated (window starts at {start} of {total})"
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
    fn into_coordinator_error_for_mutation(self, may_have_sent: bool) -> CoordinatorError {
        match self {
            Self::Coordinator(err) => err,
            Self::ServerError {
                code: CoordServerErrorCode::InternalError,
                ..
            } if may_have_sent => CoordinatorError::ReplyDropped,
            Self::ServerError { code, current_head } => code
                .to_coordinator_error(current_head)
                .unwrap_or(CoordinatorError::TransportError),
            Self::ConnectionClosed | Self::RpcTimeout | Self::PollLimitExceeded | Self::Net(_)
                if may_have_sent =>
            {
                CoordinatorError::ReplyDropped
            }
            Self::Wire(_)
            | Self::ResponseIdMismatch { .. }
            | Self::UnexpectedResponseKind { .. }
            | Self::InvalidResponse(_)
            | Self::UnexpectedEarlyReply
            | Self::BatchLengthMismatch { .. }
                if may_have_sent =>
            {
                CoordinatorError::ReplyDropped
            }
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
    /// Request a fresh challenge nonce bound to this TLS connection.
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
    /// Query the current metadata and latest history window for `lineage_id`.
    QueryHead {
        /// Lineage identifier to query.
        lineage_id: LineageId,
    },
    /// Page through a lineage's pinned history starting at `offset`.
    QueryHistoryPage {
        /// Lineage identifier to query.
        lineage_id: LineageId,
        /// Zero-based starting offset into `pinned_history`.
        offset: u64,
        /// Maximum entries requested (`<= MAX_LINEAGE_HISTORY_LEN`).
        limit: u32,
    },
    /// Server-side membership check for `manifest_id` in `lineage_id`'s full
    /// pinned history (works across arbitrarily many >512 pins).
    ContainsManifest {
        /// Lineage identifier to query.
        lineage_id: LineageId,
        /// Manifest identifier to test for membership.
        manifest_id: ManifestId,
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
    /// Result of `QueryHead`, carrying the newest up-to-`MAX_LINEAGE_HISTORY_LEN` window.
    QueryHead {
        /// Snapshot metadata and trailing history window, or `None` if unknown.
        snapshot: Option<LineageSnapshot>,
        /// Total pinned history length on the server (`0` when `snapshot` is `None`).
        history_total: u64,
        /// Starting index into server history for `snapshot.pinned_history` (`0` when `None`).
        history_start: u64,
    },
    /// Result of `QueryHistoryPage`.
    QueryHistoryPage {
        /// Lineage identifier corresponding to this page.
        lineage_id: LineageId,
        /// Total pinned history length on the server.
        history_total: u64,
        /// Zero-based starting offset returned.
        offset: u64,
        /// Manifest IDs in commit order starting at `offset` (`<= MAX_LINEAGE_HISTORY_LEN`).
        manifests: Vec<ManifestId>,
    },
    /// Result of `ContainsManifest` against the server's full pinned history.
    ContainsManifest {
        /// Lineage identifier queried.
        lineage_id: LineageId,
        /// Manifest identifier queried.
        manifest_id: ManifestId,
        /// Snapshot metadata and trailing history window, or `None` if unknown.
        snapshot: Option<LineageSnapshot>,
        /// Total pinned history length on the server (`0` when `snapshot` is `None`).
        history_total: u64,
        /// Starting index into server history for `snapshot.pinned_history` (`0` when `None`).
        history_start: u64,
        /// `true` iff `manifest_id` appears anywhere in the full server history.
        is_member: bool,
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
            Self::QueryHistoryPage { .. } => OP_RESP_QUERY_HISTORY_PAGE,
            Self::ContainsManifest { .. } => OP_RESP_CONTAINS_MANIFEST,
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
    let mut payload = Zeroizing::new(Vec::new());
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
        CoordRpcRequest::QueryHistoryPage {
            lineage_id,
            offset,
            limit,
        } => {
            if (*limit as usize) > MAX_LINEAGE_HISTORY_LEN {
                return Err(CoordWireError::HistoryTooLarge {
                    count: *limit as usize,
                    max: MAX_LINEAGE_HISTORY_LEN,
                });
            }
            payload.reserve(LINEAGE_ID_LEN + 8 + 4);
            payload.extend_from_slice(lineage_id);
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(&limit.to_le_bytes());
            OP_REQ_QUERY_HISTORY_PAGE
        }
        CoordRpcRequest::ContainsManifest {
            lineage_id,
            manifest_id,
        } => {
            payload.reserve(LINEAGE_ID_LEN + DIGEST_256_LEN);
            payload.extend_from_slice(lineage_id);
            payload.extend_from_slice(manifest_id.as_bytes());
            OP_REQ_CONTAINS_MANIFEST
        }
    };
    finalize_frame(opcode, request_id, &payload)
}

/// Decodes a canonical length-prefixed binary [`CoordRpcRequest`] frame.
///
/// Rejects bad magic, unsupported version, non-zero flags, zero `request_id`,
/// oversized payload, truncation, trailing bytes (both outside and inside the
/// declared payload), unknown opcodes/tags, and invalid booleans or counts.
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
        OP_REQ_QUERY_HISTORY_PAGE => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let offset = cur.read_u64_le()?;
            let limit = cur.read_u32_le()?;
            if (limit as usize) > MAX_LINEAGE_HISTORY_LEN {
                return Err(CoordWireError::HistoryTooLarge {
                    count: limit as usize,
                    max: MAX_LINEAGE_HISTORY_LEN,
                });
            }
            CoordRpcRequest::QueryHistoryPage {
                lineage_id,
                offset,
                limit,
            }
        }
        OP_REQ_CONTAINS_MANIFEST => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let manifest_id = cur.read_manifest_id()?;
            CoordRpcRequest::ContainsManifest {
                lineage_id,
                manifest_id,
            }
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
    let mut payload = Zeroizing::new(Vec::new());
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
        CoordRpcResponse::QueryHead {
            snapshot,
            history_total,
            history_start,
        } => match snapshot {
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
                payload.extend_from_slice(&history_total.to_le_bytes());
                payload.extend_from_slice(&history_start.to_le_bytes());
                payload.extend_from_slice(&(snap.pinned_history.len() as u32).to_le_bytes());
                for id in &snap.pinned_history {
                    payload.extend_from_slice(id.as_bytes());
                }
            }
        },
        CoordRpcResponse::QueryHistoryPage {
            lineage_id,
            history_total,
            offset,
            manifests,
        } => {
            if manifests.len() > MAX_LINEAGE_HISTORY_LEN {
                return Err(CoordWireError::HistoryTooLarge {
                    count: manifests.len(),
                    max: MAX_LINEAGE_HISTORY_LEN,
                });
            }
            payload.reserve(LINEAGE_ID_LEN + 8 + 8 + 4 + manifests.len() * DIGEST_256_LEN);
            payload.extend_from_slice(lineage_id);
            payload.extend_from_slice(&history_total.to_le_bytes());
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(&(manifests.len() as u32).to_le_bytes());
            for id in manifests {
                payload.extend_from_slice(id.as_bytes());
            }
        }
        CoordRpcResponse::ContainsManifest {
            lineage_id,
            manifest_id,
            snapshot,
            history_total,
            history_start,
            is_member,
        } => {
            payload.extend_from_slice(lineage_id);
            payload.extend_from_slice(manifest_id.as_bytes());
            match snapshot {
                None => payload.push(0),
                Some(snap) => {
                    if snap.pinned_history.len() > MAX_LINEAGE_HISTORY_LEN {
                        return Err(CoordWireError::HistoryTooLarge {
                            count: snap.pinned_history.len(),
                            max: MAX_LINEAGE_HISTORY_LEN,
                        });
                    }
                    payload.push(1);
                    payload.push(u8::from(*is_member));
                    push_opt_manifest_id(&mut payload, snap.head);
                    payload.extend_from_slice(&snap.writer_epoch.to_le_bytes());
                    push_instance_key(&mut payload, &snap.bound_key);
                    payload.extend_from_slice(&history_total.to_le_bytes());
                    payload.extend_from_slice(&history_start.to_le_bytes());
                    payload.extend_from_slice(&(snap.pinned_history.len() as u32).to_le_bytes());
                    for id in &snap.pinned_history {
                        payload.extend_from_slice(id.as_bytes());
                    }
                }
            }
        }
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
            0 => CoordRpcResponse::QueryHead {
                snapshot: None,
                history_total: 0,
                history_start: 0,
            },
            1 => {
                let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
                let head = cur.read_opt_manifest_id()?;
                let writer_epoch = cur.read_u64_le()?;
                let bound_key = cur.read_instance_key()?;
                let history_total = cur.read_u64_le()?;
                let history_start = cur.read_u64_le()?;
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
                    history_total,
                    history_start,
                }
            }
            tag => return Err(CoordWireError::InvalidOptionTag(tag)),
        },
        OP_RESP_QUERY_HISTORY_PAGE => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let history_total = cur.read_u64_le()?;
            let offset = cur.read_u64_le()?;
            let count = cur.read_u32_le()? as usize;
            if count > MAX_LINEAGE_HISTORY_LEN {
                return Err(CoordWireError::HistoryTooLarge {
                    count,
                    max: MAX_LINEAGE_HISTORY_LEN,
                });
            }
            let mut manifests = Vec::with_capacity(count);
            for _ in 0..count {
                manifests.push(cur.read_manifest_id()?);
            }
            CoordRpcResponse::QueryHistoryPage {
                lineage_id,
                history_total,
                offset,
                manifests,
            }
        }
        OP_RESP_CONTAINS_MANIFEST => {
            let lineage_id = cur.read_exact::<LINEAGE_ID_LEN>()?;
            let manifest_id = cur.read_manifest_id()?;
            match cur.read_u8()? {
                0 => CoordRpcResponse::ContainsManifest {
                    lineage_id,
                    manifest_id,
                    snapshot: None,
                    history_total: 0,
                    history_start: 0,
                    is_member: false,
                },
                1 => {
                    let is_member = cur.read_bool()?;
                    let head = cur.read_opt_manifest_id()?;
                    let writer_epoch = cur.read_u64_le()?;
                    let bound_key = cur.read_instance_key()?;
                    let history_total = cur.read_u64_le()?;
                    let history_start = cur.read_u64_le()?;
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
                    CoordRpcResponse::ContainsManifest {
                        lineage_id,
                        manifest_id,
                        snapshot: Some(LineageSnapshot {
                            lineage_id,
                            head,
                            writer_epoch,
                            bound_key,
                            pinned_history,
                        }),
                        history_total,
                        history_start,
                        is_member,
                    }
                }
                tag => return Err(CoordWireError::InvalidOptionTag(tag)),
            }
        }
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
// Mock server-side adapter (`CoordConnState` + `CoordServerDispatcher`)
// ============================================================================

/// Per-TLS-connection attestation, challenge-nonce, and rate-limit state tracked
/// by [`CoordServerDispatcher`].
#[derive(Clone, Debug)]
pub struct CoordConnState {
    session: Option<CoordinatorSession>,
    pending_challenge: Option<CoordIssuedNonce>,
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
            pending_challenge: None,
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

/// **Mock/test server-side dispatcher** bridging canonical binary frames to
/// `CK12`'s [`MockCoordAttestationVerifier`] and [`MockCoordinator`].
///
/// Kept accessible outside `#[cfg(test)]` so integration tests under `tests/`
/// can exercise the full `CoordinatorClient` → TLS 1.3 → server stack without
/// adding Cargo features. **Not** a production coordinator server.
///
/// Enforces fail-closed checks:
/// - `request_id` must be strictly increasing per connection.
/// - `pending_challenge` is bound per [`CoordConnState`], preventing cross-connection
///   nonce reuse.
/// - `AcquireWriter`, `Fork`, `PinRoots`, `QueryHead`, and `QueryHistoryPage`
///   are rejected with [`CoordServerErrorCode::Unattested`] and connection
///   teardown unless `AttestSession` succeeded on the same [`CoordConnState`].
pub struct CoordServerDispatcher {
    verifier: MockCoordAttestationVerifier,
    coordinator: MockCoordinator,
    nonce_ttl_ns: u64,
    max_challenges_per_conn: u32,
}

impl CoordServerDispatcher {
    /// Creates a new mock dispatcher wrapping `verifier` and `coordinator`.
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
        conn.pending_challenge = None;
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
                conn.pending_challenge = None;
                return CoordDispatchOutcome::CloseImmediately(err);
            }
        };
        if request_id <= conn.last_request_id {
            conn.failed_closed = true;
            conn.session = None;
            conn.pending_challenge = None;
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
                    Ok(issued) => {
                        conn.pending_challenge = Some(issued);
                        Self::ok_reply(request_id, &CoordRpcResponse::Challenge(issued))
                    }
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
                // Bind challenge nonce strictly to this connection so connection B
                // cannot attest using a nonce issued to connection A.
                let Some(expected) = conn.pending_challenge.take() else {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::UnknownNonce);
                };
                if expected.nonce != attest_req.nonce {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::UnknownNonce);
                }
                if now_ns >= expected.expires_at_ns {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::ExpiredNonce);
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
                match self.coordinator.get_lineage(lineage_id) {
                    None => Self::ok_reply(
                        request_id,
                        &CoordRpcResponse::QueryHead {
                            snapshot: None,
                            history_total: 0,
                            history_start: 0,
                        },
                    ),
                    Some(mut snap) => {
                        let total = snap.pinned_history.len();
                        let start = total.saturating_sub(MAX_LINEAGE_HISTORY_LEN);
                        if start > 0 {
                            snap.pinned_history.drain(..start);
                        }
                        Self::ok_reply(
                            request_id,
                            &CoordRpcResponse::QueryHead {
                                snapshot: Some(snap),
                                history_total: total as u64,
                                history_start: start as u64,
                            },
                        )
                    }
                }
            }
            CoordRpcRequest::QueryHistoryPage {
                lineage_id,
                offset,
                limit,
            } => {
                if conn.session.is_none() {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                }
                let Some(snap) = self.coordinator.get_lineage(lineage_id) else {
                    return Self::error_reply(
                        request_id,
                        CoordServerErrorCode::UnknownLineage,
                        None,
                    );
                };
                let total = snap.pinned_history.len();
                let start = usize::try_from(offset).unwrap_or(total).min(total);
                let cap = (limit as usize).min(MAX_LINEAGE_HISTORY_LEN);
                let end = start.saturating_add(cap).min(total);
                let manifests = snap.pinned_history[start..end].to_vec();
                Self::ok_reply(
                    request_id,
                    &CoordRpcResponse::QueryHistoryPage {
                        lineage_id,
                        history_total: total as u64,
                        offset: start as u64,
                        manifests,
                    },
                )
            }
            CoordRpcRequest::ContainsManifest {
                lineage_id,
                manifest_id,
            } => {
                if conn.session.is_none() {
                    return Self::fail_close(conn, request_id, CoordServerErrorCode::Unattested);
                }
                match self.coordinator.get_lineage(lineage_id) {
                    None => Self::ok_reply(
                        request_id,
                        &CoordRpcResponse::ContainsManifest {
                            lineage_id,
                            manifest_id,
                            snapshot: None,
                            history_total: 0,
                            history_start: 0,
                            is_member: false,
                        },
                    ),
                    Some(mut snap) => {
                        let is_member = snap.pinned_history.contains(&manifest_id);
                        let total = snap.pinned_history.len();
                        let start = total.saturating_sub(MAX_LINEAGE_HISTORY_LEN);
                        if start > 0 {
                            snap.pinned_history.drain(..start);
                        }
                        Self::ok_reply(
                            request_id,
                            &CoordRpcResponse::ContainsManifest {
                                lineage_id,
                                manifest_id,
                                snapshot: Some(snap),
                                history_total: total as u64,
                                history_start: start as u64,
                                is_member,
                            },
                        )
                    }
                }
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
    /// Idle/wait hook invoked when a poll iteration moved no frames.
    ///
    /// Implementations backed by OS/hypervisor interrupts should sleep up to
    /// `delay_ns` and **wake early on inbound RX frames**. Synchronous loopback
    /// drivers should advance simulated time by a small poll slice (e.g. `<= 1 ms`).
    fn wait_ns(&mut self, _delay_ns: u64) {}
}

/// Hardware (or test-fixture) evidence provider producing `P0CoordV1` evidence
/// for a validated [`AttestationReq`].
pub trait CoordEvidenceProvider {
    /// Requests attestation evidence covering `req`'s `REPORT_DATA`.
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, CoordAttestError>;
}

/// Reconnect/re-attestation credentials provider used by [`CoordinatorClient`]
/// when [`Coordinator::fetch_lineage`] or [`Coordinator::query_manifest_membership`]
/// needs to re-establish a torn-down TLS 1.3 session on demand (for `CK08`
/// dropped-reply recovery and cold-cache reads).
pub trait CoordAttestationClient: Send + Sync {
    /// Returns the boot Ed25519 signing public key bound to this client identity.
    fn signing_pubkey(&self) -> &[u8; ED25519_PUBKEY_LEN];

    /// Obtains `P0CoordV1` evidence for `(nonce, tls_exporter)` and builds the
    /// PoP-signed [`CoordAttestRequest`].
    fn attest_session(
        &mut self,
        nonce: [u8; NONCE_LEN],
        tls_exporter: &[u8; TLS_EXPORTER_LEN],
    ) -> Result<CoordAttestRequest, CoordAttestError>;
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
    /// Maximum monotonic time per handshake or RPC operation, in nanoseconds.
    pub rpc_timeout_ns: u64,
    /// Hard cap on `P0NetEndpoint::poll` iterations per synchronous step.
    pub max_poll_steps: usize,
    /// Fallback wait hint passed to [`CoordClock::wait_ns`] when the endpoint
    /// reports no poll delay, in nanoseconds.
    pub poll_step_ns: u64,
    max_poll_steps_explicit: bool,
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
            max_poll_steps_explicit: false,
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
        self.max_poll_steps_explicit = true;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the fallback idle wait hint in nanoseconds.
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

struct CachedLineage {
    snapshot: LineageSnapshot,
    history_total: u64,
    history_start: u64,
}

impl CachedLineage {
    const fn is_truncated(&self) -> bool {
        self.history_start > 0
    }
}

/// Networked [`Coordinator`] client over `IO14`'s [`P0NetEndpoint`] TLS 1.3
/// stack and `CK12`'s `"skyuos/p0-coord/v1"` attested session protocol.
///
/// Every RPC failure that indicates transport corruption, unexpected framing,
/// trailing bytes, premature/pre-buffered reply, `SessionKeyMismatch`,
/// `request_id` or `lineage_id` mismatch, semantic response mismatch,
/// attestation failure, server `InternalError`, or connection loss tears down
/// the underlying TLS session immediately (fail-closed) and clears cached
/// lineage snapshots.
///
/// Install a reconnect handler via [`Self::set_reconnect_provider`] to allow
/// [`Coordinator::fetch_lineage`] and [`Coordinator::query_manifest_membership`]
/// to re-establish a fresh TLS 1.3 session automatically during `CK08`
/// dropped-reply recovery and cold-cache reads.
pub struct CoordinatorClient<T: P0NetTransport, C: CoordClock> {
    config: CoordClientConfig,
    endpoint: P0NetEndpoint<T>,
    tls_config: P0TlsConfig,
    clock: C,
    active: Option<ActiveCoordSession>,
    decoder: CoordFrameDecoder,
    cached_lineages: BTreeMap<LineageId, Option<CachedLineage>>,
    reconnect_provider: Option<Box<dyn CoordAttestationClient>>,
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
            reconnect_provider: None,
            last_polled_ns: 0,
        })
    }

    /// Installs an optional reconnect/re-attestation handler invoked by
    /// [`Coordinator::fetch_lineage`] and [`Coordinator::query_manifest_membership`]
    /// whenever the client is currently disconnected or unattested.
    pub fn set_reconnect_provider(&mut self, provider: Box<dyn CoordAttestationClient>) {
        self.reconnect_provider = Some(provider);
    }

    /// Removes any installed reconnect/re-attestation handler.
    pub fn clear_reconnect_provider(&mut self) {
        self.reconnect_provider = None;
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

    /// Returns the cached snapshot for `lineage_id`, distinguishing:
    /// - "not cached" ([`CoordClientError::LineageNotCached`]),
    /// - "cached trailing window only" ([`CoordClientError::HistoryTruncated`]),
    /// - "confirmed absent" (`Ok(None)`), and
    /// - "complete cached snapshot" (`Ok(Some(snapshot))`).
    pub fn get_cached_lineage(
        &self,
        lineage_id: LineageId,
    ) -> Result<Option<LineageSnapshot>, CoordClientError> {
        match self.cached_lineages.get(&lineage_id) {
            None => Err(CoordClientError::LineageNotCached),
            Some(None) => Ok(None),
            Some(Some(cached)) if cached.is_truncated() => {
                Err(CoordClientError::HistoryTruncated {
                    total: cached.history_total,
                    start: cached.history_start,
                })
            }
            Some(Some(cached)) => Ok(Some(cached.snapshot.clone())),
        }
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

    fn close_session(&mut self, net_session_id: P0SessionId) {
        self.active = None;
        let _ = self.endpoint.remove_session(net_session_id);
        self.decoder.clear();
        self.cached_lineages.clear();
    }

    fn monotonic_now_ns(&mut self) -> u64 {
        let wall_ns = self.clock.now_ns();
        let now_ns = wall_ns.max(self.last_polled_ns);
        self.last_polled_ns = now_ns;
        now_ns
    }

    fn poll_once(&mut self) -> Result<(u64, bool, Option<u64>), CoordClientError> {
        let now_ns = self.monotonic_now_ns();
        let unix_secs = self.clock.now_unix_secs();
        let outcome = self.endpoint.poll(now_ns, unix_secs)?;
        let made_progress = outcome.frames_rx > 0 || outcome.frames_tx > 0;
        Ok((now_ns, made_progress, outcome.next_poll_delay_ns))
    }

    fn effective_max_poll_steps(&self) -> usize {
        if self.config.max_poll_steps_explicit {
            return self.config.max_poll_steps;
        }
        let step_floor = self
            .config
            .poll_step_ns
            .clamp(1_000, MAX_CLIENT_WAIT_SLICE_NS);
        let scaled = (self.config.rpc_timeout_ns / step_floor)
            .saturating_mul(2)
            .saturating_add(1024);
        self.config
            .max_poll_steps
            .max(usize::try_from(scaled).unwrap_or(usize::MAX))
    }

    fn idle_before_next_poll(
        &mut self,
        start_ns: u64,
        now_ns: u64,
        made_progress: bool,
        suggested_ns: Option<u64>,
    ) {
        if made_progress {
            return;
        }
        let elapsed = now_ns.saturating_sub(start_ns);
        let rem = self.config.rpc_timeout_ns.saturating_sub(elapsed);
        if rem == 0 {
            return;
        }
        let hint = suggested_ns.unwrap_or(self.config.poll_step_ns);
        if hint > 0 {
            self.clock
                .wait_ns(hint.min(rem).min(MAX_CLIENT_WAIT_SLICE_NS));
        }
    }

    fn check_active_session_key(
        &mut self,
        session: &CoordinatorSession,
    ) -> Result<(), CoordClientError> {
        let mismatch = match self.active.as_ref() {
            None => return Err(CoordClientError::UnattestedSession),
            Some(active) => session.instance_key() != &active.attested_key,
        };
        if mismatch {
            self.close();
            return Err(CoordClientError::SessionKeyMismatch);
        }
        Ok(())
    }

    fn handle_server_error(
        &mut self,
        code: CoordServerErrorCode,
        current_head: Option<ManifestId>,
    ) -> CoordClientError {
        if code.requires_teardown() {
            self.close();
        }
        CoordClientError::ServerError { code, current_head }
    }

    fn send_all_and_recv_frame(
        &mut self,
        net_session_id: P0SessionId,
        request_id: u64,
        frame: &[u8],
        start_ns: u64,
        may_have_sent: &mut bool,
    ) -> Result<(u64, CoordRpcResponse), CoordClientError> {
        if self.decoder.buffered_len() != 0 {
            let extra = self.decoder.buffered_len();
            self.close_session(net_session_id);
            return Err(CoordClientError::Wire(CoordWireError::TrailingBytes {
                extra,
            }));
        }

        let mut written = 0usize;
        let mut steps = 0usize;
        let max_steps = self.effective_max_poll_steps();
        let mut read_buf = Zeroizing::new(vec![0u8; 4096]);

        // Reject any unsolicited plaintext already buffered in the endpoint
        // before transmitting the new request.
        match self.endpoint.read_plaintext(net_session_id, &mut read_buf) {
            Ok(0) => {
                self.close_session(net_session_id);
                return Err(CoordClientError::ConnectionClosed);
            }
            Ok(n) => {
                read_buf[..n].zeroize();
                self.close_session(net_session_id);
                return Err(CoordClientError::UnexpectedEarlyReply);
            }
            Err(P0NetError::WouldBlock) => {}
            Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                self.close_session(net_session_id);
                return Err(CoordClientError::ConnectionClosed);
            }
            Err(err) => {
                self.close_session(net_session_id);
                return Err(CoordClientError::Net(err));
            }
        }

        loop {
            if steps >= max_steps {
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
                        if n > 0 {
                            *may_have_sent = true;
                        }
                        written += n;
                    }
                    Err(P0NetError::WouldBlock) => break,
                    Err(err) => {
                        self.close_session(net_session_id);
                        return Err(CoordClientError::Net(err));
                    }
                }
            }

            let (now_ns, made_progress, suggested_delay) = match self.poll_once() {
                Ok(triple) => triple,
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
                        if written < frame.len() {
                            read_buf[..n].zeroize();
                            self.close_session(net_session_id);
                            return Err(CoordClientError::UnexpectedEarlyReply);
                        }
                        if let Err(err) = self.decoder.push(&read_buf[..n]) {
                            read_buf[..n].zeroize();
                            self.close_session(net_session_id);
                            return Err(CoordClientError::Wire(err));
                        }
                        read_buf[..n].zeroize();
                        match self.decoder.next_frame() {
                            Ok(Some(resp_bytes)) => {
                                let resp_bytes = Zeroizing::new(resp_bytes);
                                // Reject any unexpected trailing/pipelined bytes after a response.
                                if self.decoder.buffered_len() != 0 {
                                    let extra = self.decoder.buffered_len();
                                    self.close_session(net_session_id);
                                    return Err(CoordClientError::Wire(
                                        CoordWireError::TrailingBytes { extra },
                                    ));
                                }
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

            let post_ns = self.monotonic_now_ns();
            if post_ns.saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
                self.close_session(net_session_id);
                return Err(CoordClientError::RpcTimeout);
            }
            self.idle_before_next_poll(start_ns, post_ns, made_progress, suggested_delay);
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
        let mut attest_fn = |nonce: [u8; NONCE_LEN], exporter: &[u8; TLS_EXPORTER_LEN]| {
            let mut attest_req_abi = prepare_coord_attestation_req(identity, nonce, *exporter)?;
            let evidence_res = evidence_provider.attest(&attest_req_abi);
            attest_req_abi.tls_exporter.zeroize();
            let evidence = evidence_res?;
            build_coord_attest_request(identity, nonce, exporter, evidence)
        };
        let expected_pk = *identity.signing_key().public_key();
        self.connect_and_attest_inner(&expected_pk, &mut attest_fn)
    }

    fn ensure_attested(&mut self) -> Result<(), CoordClientError> {
        if self.active.is_some() {
            return Ok(());
        }
        let Some(mut provider) = self.reconnect_provider.take() else {
            return Err(CoordClientError::UnattestedSession);
        };
        let expected_pk = *provider.signing_pubkey();
        let res = self.connect_and_attest_inner(&expected_pk, &mut |nonce, exporter| {
            provider.attest_session(nonce, exporter)
        });
        self.reconnect_provider = Some(provider);
        res.map(|_| ())
    }

    fn connect_and_attest_inner<F>(
        &mut self,
        expected_signing_pubkey: &[u8; ED25519_PUBKEY_LEN],
        build_attest: &mut F,
    ) -> Result<CoordinatorSession, CoordClientError>
    where
        F: FnMut(
            [u8; NONCE_LEN],
            &[u8; TLS_EXPORTER_LEN],
        ) -> Result<CoordAttestRequest, CoordAttestError>,
    {
        self.close();

        let start_ns = self.monotonic_now_ns();
        let unix_secs = self.clock.now_unix_secs();

        let net_session_id = self.endpoint.connect_tls(
            &self.config.server_name,
            self.config.remote_ipv4,
            self.config.remote_port,
            &self.tls_config,
            unix_secs,
        )?;

        // 1. Drive TCP + TLS 1.3 handshake to completion using real clock deadlines.
        let mut steps = 0usize;
        let max_steps = self.effective_max_poll_steps();
        loop {
            if steps >= max_steps {
                self.close_session(net_session_id);
                return Err(CoordClientError::PollLimitExceeded);
            }
            steps += 1;

            let (now_ns, made_progress, suggested_delay) = match self.poll_once() {
                Ok(triple) => triple,
                Err(err) => {
                    self.close_session(net_session_id);
                    return Err(err);
                }
            };
            if now_ns.saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
                self.close_session(net_session_id);
                return Err(CoordClientError::RpcTimeout);
            }
            match self.endpoint.is_handshake_complete(net_session_id) {
                Ok(true) => break,
                Ok(false) => {
                    self.idle_before_next_poll(start_ns, now_ns, made_progress, suggested_delay)
                }
                Err(err) => {
                    self.close_session(net_session_id);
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
            self.close_session(net_session_id);
            return Err(CoordClientError::Net(err));
        }

        // 3. Request fresh challenge nonce from server.
        let challenge_req_id = 1u64;
        let challenge_frame = Zeroizing::new(
            encode_request_frame(challenge_req_id, &CoordRpcRequest::GetChallenge).inspect_err(
                |_| {
                    self.close_session(net_session_id);
                },
            )?,
        );
        let mut sent = false;
        let (_, challenge_resp) = self.send_all_and_recv_frame(
            net_session_id,
            challenge_req_id,
            &challenge_frame,
            start_ns,
            &mut sent,
        )?;
        let issued = match challenge_resp {
            CoordRpcResponse::Challenge(nonce) => {
                if nonce.expires_at_ns == 0 {
                    self.close_session(net_session_id);
                    return Err(CoordClientError::InvalidResponse(
                        "challenge expires_at_ns must be non-zero",
                    ));
                }
                nonce
            }
            CoordRpcResponse::Error { code, current_head } => {
                self.close_session(net_session_id);
                return Err(CoordClientError::ServerError { code, current_head });
            }
            other => {
                self.close_session(net_session_id);
                return Err(CoordClientError::UnexpectedResponseKind {
                    expected: "Challenge",
                    actual: other.opcode(),
                });
            }
        };

        // 4. Obtain P0CoordV1 attestation evidence and sign PoP transcript.
        let coord_attest_req = build_attest(issued.nonce, &tls_exporter).inspect_err(|_| {
            self.close_session(net_session_id);
        })?;

        // Exporter is no longer needed once the PoP signature is computed.
        tls_exporter.zeroize();

        // 5. Submit AttestSession and verify server echoes our exact boot signing key.
        let attest_req_id = 2u64;
        let attest_frame = Zeroizing::new(
            encode_request_frame(
                attest_req_id,
                &CoordRpcRequest::AttestSession(Box::new(coord_attest_req)),
            )
            .inspect_err(|_| {
                self.close_session(net_session_id);
            })?,
        );
        let mut sent = false;
        let (_, attest_resp) = self.send_all_and_recv_frame(
            net_session_id,
            attest_req_id,
            &attest_frame,
            start_ns,
            &mut sent,
        )?;

        let server_key = match attest_resp {
            CoordRpcResponse::Attested { session_key } => session_key,
            CoordRpcResponse::Error { code, current_head } => {
                self.close_session(net_session_id);
                return Err(CoordClientError::ServerError { code, current_head });
            }
            other => {
                self.close_session(net_session_id);
                return Err(CoordClientError::UnexpectedResponseKind {
                    expected: "Attested",
                    actual: other.opcode(),
                });
            }
        };

        let expected_key = InstanceKey::new(expected_signing_pubkey).inspect_err(|_| {
            self.close_session(net_session_id);
        })?;
        if server_key != expected_key {
            self.close_session(net_session_id);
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

    fn execute_rpc(
        &mut self,
        req: &CoordRpcRequest,
        may_have_sent: &mut bool,
    ) -> Result<CoordRpcResponse, CoordClientError> {
        let start_ns = self.monotonic_now_ns();
        self.execute_rpc_with_deadline(req, start_ns, may_have_sent)
    }

    fn execute_rpc_with_deadline(
        &mut self,
        req: &CoordRpcRequest,
        start_ns: u64,
        may_have_sent: &mut bool,
    ) -> Result<CoordRpcResponse, CoordClientError> {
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
        let frame = Zeroizing::new(encode_request_frame(req_id, req)?);
        let (_, resp) =
            self.send_all_and_recv_frame(net_session_id, req_id, &frame, start_ns, may_have_sent)?;
        Ok(resp)
    }

    fn validate_pin_outcome(
        entry: &PinRootEntry,
        outcome: &PinRootOutcome,
    ) -> Result<(), CoordClientError> {
        match outcome {
            PinRootOutcome::Pinned { head, writer_epoch }
            | PinRootOutcome::IdempotentRetry { head, writer_epoch } => {
                if *head != entry.new_head || *writer_epoch != entry.writer_epoch {
                    return Err(CoordClientError::InvalidResponse(
                        "pin_roots outcome head or epoch did not match request",
                    ));
                }
            }
            PinRootOutcome::FencedEpoch { current_epoch } => {
                if *current_epoch == 0 || *current_epoch == entry.writer_epoch {
                    return Err(CoordClientError::InvalidResponse(
                        "pin_roots FencedEpoch did not differ from requested epoch",
                    ));
                }
            }
            PinRootOutcome::HeadMismatch { current_head } => {
                if *current_head == entry.expected_head {
                    return Err(CoordClientError::InvalidResponse(
                        "pin_roots HeadMismatch matched expected_head",
                    ));
                }
            }
            PinRootOutcome::AlreadyPinned { .. }
            | PinRootOutcome::UnauthorizedKey
            | PinRootOutcome::UnknownLineage => {}
        }
        Ok(())
    }

    fn pin_roots_rpc_inner(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
        may_have_sent: &mut bool,
    ) -> Result<Vec<PinRootOutcome>, CoordClientError> {
        self.check_active_session_key(session)?;
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        for entry in entries {
            self.cached_lineages.remove(&entry.lineage_id);
        }

        // Share one RPC deadline across all sequential chunks of a large batch.
        let batch_start_ns = self.monotonic_now_ns();
        let mut all_outcomes = Vec::with_capacity(entries.len());
        for chunk in entries.chunks(MAX_PIN_BATCH_ENTRIES) {
            let resp = self.execute_rpc_with_deadline(
                &CoordRpcRequest::PinRoots {
                    entries: chunk.to_vec(),
                },
                batch_start_ns,
                may_have_sent,
            )?;
            match resp {
                CoordRpcResponse::PinRoots { outcomes } => {
                    if outcomes.len() != chunk.len() {
                        self.close();
                        return Err(CoordClientError::BatchLengthMismatch {
                            expected: chunk.len(),
                            actual: outcomes.len(),
                        });
                    }
                    for (entry, outcome) in chunk.iter().zip(&outcomes) {
                        if let Err(err) = Self::validate_pin_outcome(entry, outcome) {
                            self.close();
                            return Err(err);
                        }
                    }
                    all_outcomes.extend(outcomes);
                }
                CoordRpcResponse::Error { code, current_head } => {
                    return Err(self.handle_server_error(code, current_head));
                }
                other => {
                    self.close();
                    return Err(CoordClientError::UnexpectedResponseKind {
                        expected: "PinRoots",
                        actual: other.opcode(),
                    });
                }
            }
        }
        Ok(all_outcomes)
    }

    /// Executes an attested `PinRoots` RPC with typed error reporting,
    /// chunking batches larger than [`MAX_PIN_BATCH_ENTRIES`].
    pub fn pin_roots_rpc(
        &mut self,
        session: &CoordinatorSession,
        entries: &[PinRootEntry],
    ) -> Result<Vec<PinRootOutcome>, CoordClientError> {
        let mut may_have_sent = false;
        self.pin_roots_rpc_inner(session, entries, &mut may_have_sent)
    }

    fn acquire_writer_rpc_inner(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
        may_have_sent: &mut bool,
    ) -> Result<u64, CoordClientError> {
        self.check_active_session_key(session)?;
        self.cached_lineages.remove(&lineage_id);
        let resp = self.execute_rpc(
            &CoordRpcRequest::AcquireWriter {
                lineage_id,
                expected_head,
            },
            may_have_sent,
        )?;
        match resp {
            CoordRpcResponse::AcquireWriter { writer_epoch } => {
                if writer_epoch == 0 {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "acquire_writer returned epoch 0",
                    ));
                }
                Ok(writer_epoch)
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(self.handle_server_error(code, current_head))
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

    /// Executes an attested `AcquireWriter` RPC with typed error reporting.
    pub fn acquire_writer_rpc(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordClientError> {
        let mut may_have_sent = false;
        self.acquire_writer_rpc_inner(session, lineage_id, expected_head, &mut may_have_sent)
    }

    fn fork_rpc_inner(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
        may_have_sent: &mut bool,
    ) -> Result<u64, CoordClientError> {
        self.check_active_session_key(session)?;
        self.cached_lineages.remove(&new_lineage_id);
        let resp = self.execute_rpc(
            &CoordRpcRequest::Fork {
                parent_lineage,
                forked_manifest,
                new_lineage_id,
            },
            may_have_sent,
        )?;
        match resp {
            CoordRpcResponse::Fork { writer_epoch } => {
                if writer_epoch != 1 {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "fork must return writer_epoch 1",
                    ));
                }
                Ok(writer_epoch)
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(self.handle_server_error(code, current_head))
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

    /// Executes an attested `Fork` RPC with typed error reporting.
    pub fn fork_rpc(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordClientError> {
        let mut may_have_sent = false;
        self.fork_rpc_inner(
            session,
            parent_lineage,
            forked_manifest,
            new_lineage_id,
            &mut may_have_sent,
        )
    }

    fn validate_head_window(
        &mut self,
        expected_lineage: LineageId,
        snap: &LineageSnapshot,
        history_total: u64,
        history_start: u64,
    ) -> Result<(), CoordClientError> {
        if snap.lineage_id != expected_lineage {
            self.close();
            return Err(CoordClientError::ResponseLineageMismatch {
                expected: expected_lineage,
                actual: snap.lineage_id,
            });
        }
        if snap.writer_epoch == 0 {
            self.close();
            return Err(CoordClientError::InvalidResponse(
                "snapshot writer_epoch must be non-zero",
            ));
        }
        if history_total > MAX_REASONABLE_HISTORY_TOTAL {
            self.close();
            return Err(CoordClientError::InvalidResponse(
                "snapshot history_total exceeds sanity bound",
            ));
        }
        let page_len = snap.pinned_history.len() as u64;
        let expected_end = history_start.checked_add(page_len);
        if expected_end != Some(history_total) {
            self.close();
            return Err(CoordClientError::InvalidResponse(
                "snapshot history window does not end at history_total",
            ));
        }
        if history_start > 0 && snap.pinned_history.is_empty() {
            self.close();
            return Err(CoordClientError::InvalidResponse(
                "truncated snapshot returned empty history window",
            ));
        }
        match snap.head {
            None => {
                if history_total != 0 || history_start != 0 || !snap.pinned_history.is_empty() {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "snapshot with head=None carried non-empty history",
                    ));
                }
            }
            Some(head) => {
                if history_total == 0 || snap.pinned_history.last() != Some(&head) {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "snapshot head does not match trailing pinned_history entry",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Executes a live attested `QueryHead` RPC, returning the snapshot along
    /// with `(history_total, history_start)` for paginated history access.
    pub fn query_head_with_meta(
        &mut self,
        lineage_id: LineageId,
    ) -> Result<Option<(LineageSnapshot, u64, u64)>, CoordClientError> {
        let mut may_have_sent = false;
        let resp = self.execute_rpc(
            &CoordRpcRequest::QueryHead { lineage_id },
            &mut may_have_sent,
        )?;
        match resp {
            CoordRpcResponse::QueryHead {
                snapshot,
                history_total,
                history_start,
            } => {
                if let Some(ref snap) = snapshot {
                    self.validate_head_window(lineage_id, snap, history_total, history_start)?;
                }
                let cache_entry = snapshot.clone().map(|s| CachedLineage {
                    snapshot: s,
                    history_total,
                    history_start,
                });
                self.cached_lineages.insert(lineage_id, cache_entry);
                Ok(snapshot.map(|s| (s, history_total, history_start)))
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(self.handle_server_error(code, current_head))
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

    /// Executes a live attested `QueryHead` RPC and updates the local cache.
    pub fn query_head(
        &mut self,
        lineage_id: LineageId,
    ) -> Result<Option<LineageSnapshot>, CoordClientError> {
        Ok(self.query_head_with_meta(lineage_id)?.map(|(s, _, _)| s))
    }

    /// Executes a live attested `ContainsManifest` RPC against the server's
    /// full pinned history (no 512-entry truncation limit).
    pub fn contains_manifest_rpc(
        &mut self,
        lineage_id: LineageId,
        manifest_id: ManifestId,
    ) -> Result<Option<(LineageSnapshot, bool)>, CoordClientError> {
        let mut may_have_sent = false;
        let resp = self.execute_rpc(
            &CoordRpcRequest::ContainsManifest {
                lineage_id,
                manifest_id,
            },
            &mut may_have_sent,
        )?;
        match resp {
            CoordRpcResponse::ContainsManifest {
                lineage_id: resp_lineage,
                manifest_id: resp_manifest,
                snapshot,
                history_total,
                history_start,
                is_member,
            } => {
                if resp_lineage != lineage_id {
                    self.close();
                    return Err(CoordClientError::ResponseLineageMismatch {
                        expected: lineage_id,
                        actual: resp_lineage,
                    });
                }
                if resp_manifest != manifest_id {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "contains_manifest echoed mismatched manifest_id",
                    ));
                }
                if let Some(ref snap) = snapshot {
                    self.validate_head_window(lineage_id, snap, history_total, history_start)?;
                    if is_member && history_total == 0 {
                        self.close();
                        return Err(CoordClientError::InvalidResponse(
                            "contains_manifest claimed membership with empty history",
                        ));
                    }
                    let window_contains = snap.pinned_history.contains(&manifest_id);
                    if (history_start == 0 && window_contains != is_member)
                        || (window_contains && !is_member)
                    {
                        self.close();
                        return Err(CoordClientError::InvalidResponse(
                            "contains_manifest disagreed with returned history window",
                        ));
                    }
                } else if is_member {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "contains_manifest claimed membership on unknown lineage",
                    ));
                }
                let cache_entry = snapshot.clone().map(|s| CachedLineage {
                    snapshot: s,
                    history_total,
                    history_start,
                });
                self.cached_lineages.insert(lineage_id, cache_entry);
                Ok(snapshot.map(|s| (s, is_member)))
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(self.handle_server_error(code, current_head))
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "ContainsManifest",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Fetches a bounded page of `pinned_history` for `lineage_id`, allowing
    /// callers to inspect lineages with arbitrarily many (>512) pins.
    pub fn query_history_page(
        &mut self,
        lineage_id: LineageId,
        offset: u64,
        limit: u32,
    ) -> Result<(u64, u64, Vec<ManifestId>), CoordClientError> {
        if (limit as usize) > MAX_LINEAGE_HISTORY_LEN {
            return Err(CoordClientError::Wire(CoordWireError::HistoryTooLarge {
                count: limit as usize,
                max: MAX_LINEAGE_HISTORY_LEN,
            }));
        }
        let mut may_have_sent = false;
        let resp = self.execute_rpc(
            &CoordRpcRequest::QueryHistoryPage {
                lineage_id,
                offset,
                limit,
            },
            &mut may_have_sent,
        )?;
        match resp {
            CoordRpcResponse::QueryHistoryPage {
                lineage_id: resp_lineage,
                history_total,
                offset: resp_offset,
                manifests,
            } => {
                if resp_lineage != lineage_id {
                    self.close();
                    return Err(CoordClientError::ResponseLineageMismatch {
                        expected: lineage_id,
                        actual: resp_lineage,
                    });
                }
                if history_total > MAX_REASONABLE_HISTORY_TOTAL {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "query_history_page history_total exceeds sanity bound",
                    ));
                }
                let expected_offset = offset.min(history_total);
                if resp_offset != expected_offset {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "query_history_page returned unexpected offset",
                    ));
                }
                if manifests.len() > (limit as usize)
                    || resp_offset
                        .checked_add(manifests.len() as u64)
                        .is_none_or(|end| end > history_total)
                    || (manifests.is_empty() && resp_offset < history_total && limit > 0)
                {
                    self.close();
                    return Err(CoordClientError::InvalidResponse(
                        "query_history_page bounds inconsistent",
                    ));
                }
                Ok((history_total, resp_offset, manifests))
            }
            CoordRpcResponse::Error { code, current_head } => {
                Err(self.handle_server_error(code, current_head))
            }
            other => {
                self.close();
                Err(CoordClientError::UnexpectedResponseKind {
                    expected: "QueryHistoryPage",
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
        let mut may_have_sent = false;
        self.pin_roots_rpc_inner(session, entries, &mut may_have_sent)
            .map_err(|err| err.into_coordinator_error_for_mutation(may_have_sent))
    }

    fn acquire_writer(
        &mut self,
        session: &CoordinatorSession,
        lineage_id: LineageId,
        expected_head: Option<ManifestId>,
    ) -> Result<u64, CoordinatorError> {
        let mut may_have_sent = false;
        self.acquire_writer_rpc_inner(session, lineage_id, expected_head, &mut may_have_sent)
            .map_err(|err| err.into_coordinator_error_for_mutation(may_have_sent))
    }

    fn fork(
        &mut self,
        session: &CoordinatorSession,
        parent_lineage: LineageId,
        forked_manifest: ManifestId,
        new_lineage_id: LineageId,
    ) -> Result<u64, CoordinatorError> {
        let mut may_have_sent = false;
        self.fork_rpc_inner(
            session,
            parent_lineage,
            forked_manifest,
            new_lineage_id,
            &mut may_have_sent,
        )
        .map_err(|err| err.into_coordinator_error_for_mutation(may_have_sent))
    }

    /// Returns a cached snapshot **only** when it represents the complete
    /// pinned history (`history_start == 0`). Truncated windows return `None`
    /// so callers never treat partial history as authoritative; use
    /// [`Self::fetch_lineage`], [`Self::query_manifest_membership`], or
    /// [`Self::get_cached_lineage`] instead.
    fn get_lineage(&self, lineage_id: LineageId) -> Option<LineageSnapshot> {
        match self.cached_lineages.get(&lineage_id) {
            Some(Some(cached)) if !cached.is_truncated() => Some(cached.snapshot.clone()),
            _ => None,
        }
    }

    fn fetch_lineage(
        &mut self,
        lineage_id: LineageId,
    ) -> Result<Option<LineageSnapshot>, CoordinatorError> {
        self.ensure_attested()
            .map_err(|_| CoordinatorError::TransportError)?;
        match self.query_head(lineage_id) {
            Ok(res) => Ok(res),
            Err(CoordClientError::ConnectionClosed | CoordClientError::Net(_))
                if self.reconnect_provider.is_some() =>
            {
                self.ensure_attested()
                    .map_err(|_| CoordinatorError::TransportError)?;
                self.query_head(lineage_id)
                    .map_err(|_| CoordinatorError::TransportError)
            }
            Err(_) => Err(CoordinatorError::TransportError),
        }
    }

    fn query_manifest_membership(
        &mut self,
        lineage_id: LineageId,
        manifest_id: ManifestId,
    ) -> Result<Option<(LineageSnapshot, bool)>, CoordinatorError> {
        self.ensure_attested()
            .map_err(|_| CoordinatorError::TransportError)?;
        match self.contains_manifest_rpc(lineage_id, manifest_id) {
            Ok(res) => Ok(res),
            Err(CoordClientError::ConnectionClosed | CoordClientError::Net(_))
                if self.reconnect_provider.is_some() =>
            {
                self.ensure_attested()
                    .map_err(|_| CoordinatorError::TransportError)?;
                self.contains_manifest_rpc(lineage_id, manifest_id)
                    .map_err(|_| CoordinatorError::TransportError)
            }
            Err(_) => Err(CoordinatorError::TransportError),
        }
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
    fn golden_wire_frame_vectors() {
        // GetChallenge, request_id = 1, empty payload.
        let expected_get_challenge: [u8; 20] = [
            b'P', b'0', b'C', b'D', // magic
            0x01, // version
            0x01, // OP_REQ_GET_CHALLENGE
            0x00, 0x00, // flags
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // request_id = 1
            0x00, 0x00, 0x00, 0x00, // payload_len = 0
        ];
        assert_eq!(
            encode_request_frame(1, &CoordRpcRequest::GetChallenge).unwrap(),
            expected_get_challenge
        );
        assert_eq!(
            decode_request_frame(&expected_get_challenge).unwrap(),
            (1, CoordRpcRequest::GetChallenge)
        );

        // AcquireWriter, request_id = 3, lineage_id = [0xaa; 16], expected_head = None.
        let mut expected_acq = vec![
            b'P', b'0', b'C', b'D', 0x01, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x11, 0x00, 0x00, 0x00, // payload_len = 17
        ];
        expected_acq.extend_from_slice(&[0xaa; 16]);
        expected_acq.push(0x00); // None
        assert_eq!(
            encode_request_frame(
                3,
                &CoordRpcRequest::AcquireWriter {
                    lineage_id: [0xaa; 16],
                    expected_head: None,
                }
            )
            .unwrap(),
            expected_acq
        );
        assert_eq!(
            decode_request_frame(&expected_acq).unwrap(),
            (
                3,
                CoordRpcRequest::AcquireWriter {
                    lineage_id: [0xaa; 16],
                    expected_head: None,
                }
            )
        );

        // Error response, request_id = 5, code = Unattested (1), current_head = None.
        let expected_err: [u8; 22] = [
            b'P', b'0', b'C', b'D', 0x01, 0x87, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // payload_len = 2
            0x01, 0x00, // Unattested, None
        ];
        assert_eq!(
            encode_response_frame(
                5,
                &CoordRpcResponse::Error {
                    code: CoordServerErrorCode::Unattested,
                    current_head: None,
                }
            )
            .unwrap(),
            expected_err
        );
        assert_eq!(
            decode_response_frame(&expected_err).unwrap(),
            (
                5,
                CoordRpcResponse::Error {
                    code: CoordServerErrorCode::Unattested,
                    current_head: None,
                }
            )
        );

        // AcquireWriter response, request_id = 3, writer_epoch = 7.
        let expected_acq_resp: [u8; 28] = [
            b'P', b'0', b'C', b'D', 0x01, 0x83, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x00, 0x00, // payload_len = 8
            0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            encode_response_frame(3, &CoordRpcResponse::AcquireWriter { writer_epoch: 7 }).unwrap(),
            expected_acq_resp
        );
        assert_eq!(
            decode_response_frame(&expected_acq_resp).unwrap(),
            (3, CoordRpcResponse::AcquireWriter { writer_epoch: 7 })
        );

        // ContainsManifest request, request_id = 8, lineage = [0x11; 16], manifest = [0x22; 32].
        let mut expected_cm = vec![
            b'P', b'0', b'C', b'D', 0x01, 0x08, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x30, 0x00, 0x00, 0x00, // payload_len = 48
        ];
        expected_cm.extend_from_slice(&[0x11; 16]);
        expected_cm.extend_from_slice(&[0x22; 32]);
        assert_eq!(
            encode_request_frame(
                8,
                &CoordRpcRequest::ContainsManifest {
                    lineage_id: [0x11; 16],
                    manifest_id: ManifestId::from_bytes([0x22; 32]),
                }
            )
            .unwrap(),
            expected_cm
        );
        assert_eq!(
            decode_request_frame(&expected_cm).unwrap(),
            (
                8,
                CoordRpcRequest::ContainsManifest {
                    lineage_id: [0x11; 16],
                    manifest_id: ManifestId::from_bytes([0x22; 32]),
                }
            )
        );
        // ContainsManifest unknown-lineage response (0x89).
        let mut expected_cm_resp = vec![
            b'P', b'0', b'C', b'D', 0x01, 0x89, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x31, 0x00, 0x00, 0x00, // payload_len = 49
        ];
        expected_cm_resp.extend_from_slice(&[0x11; 16]);
        expected_cm_resp.extend_from_slice(&[0x22; 32]);
        expected_cm_resp.push(0x00); // None
        assert_eq!(
            encode_response_frame(
                8,
                &CoordRpcResponse::ContainsManifest {
                    lineage_id: [0x11; 16],
                    manifest_id: ManifestId::from_bytes([0x22; 32]),
                    snapshot: None,
                    history_total: 0,
                    history_start: 0,
                    is_member: false,
                }
            )
            .unwrap(),
            expected_cm_resp
        );
        assert_eq!(
            decode_response_frame(&expected_cm_resp).unwrap(),
            (
                8,
                CoordRpcResponse::ContainsManifest {
                    lineage_id: [0x11; 16],
                    manifest_id: ManifestId::from_bytes([0x22; 32]),
                    snapshot: None,
                    history_total: 0,
                    history_start: 0,
                    is_member: false,
                }
            )
        );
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
            CoordRpcRequest::QueryHistoryPage {
                lineage_id: lid(4),
                offset: 10,
                limit: 32,
            },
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
            CoordRpcResponse::QueryHead {
                snapshot: None,
                history_total: 0,
                history_start: 0,
            },
            CoordRpcResponse::QueryHead {
                snapshot: Some(LineageSnapshot {
                    lineage_id: lid(7),
                    head: Some(mid(8)),
                    writer_epoch: 2,
                    bound_key: k,
                    pinned_history: vec![mid(6), mid(8)],
                }),
                history_total: 10,
                history_start: 8,
            },
            CoordRpcResponse::QueryHistoryPage {
                lineage_id: lid(7),
                history_total: 10,
                offset: 0,
                manifests: vec![mid(1), mid(2)],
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
    fn wire_rejects_malformed_truncated_trailing_and_decode_caps() {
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

        // Trailing byte outside frame.
        let mut trailing = valid.clone();
        trailing.push(0xaa);
        assert_eq!(
            decode_request_frame(&trailing),
            Err(CoordWireError::TrailingBytes { extra: 1 })
        );

        // Trailing byte INSIDE declared payload_len (kills cur.finish() mutant!).
        let mut inner_trailing = valid.clone();
        inner_trailing[16..20].copy_from_slice(&1u32.to_le_bytes());
        inner_trailing.push(0x00);
        assert_eq!(
            decode_request_frame(&inner_trailing),
            Err(CoordWireError::TrailingBytes { extra: 1 })
        );

        // Decode caps: BatchTooLarge on PinRoots request & response.
        let mut big_batch = finalize_frame(
            OP_REQ_PIN_ROOTS,
            1,
            &((MAX_PIN_BATCH_ENTRIES + 1) as u32).to_le_bytes(),
        )
        .unwrap();
        assert_eq!(
            decode_request_frame(&big_batch),
            Err(CoordWireError::BatchTooLarge {
                count: MAX_PIN_BATCH_ENTRIES + 1,
                max: MAX_PIN_BATCH_ENTRIES,
            })
        );
        big_batch[5] = OP_RESP_PIN_ROOTS;
        assert_eq!(
            decode_response_frame(&big_batch),
            Err(CoordWireError::BatchTooLarge {
                count: MAX_PIN_BATCH_ENTRIES + 1,
                max: MAX_PIN_BATCH_ENTRIES,
            })
        );

        // Decode caps: HistoryTooLarge on QueryHistoryPage request & response.
        let mut req_page_payload = Vec::new();
        req_page_payload.extend_from_slice(&lid(1));
        req_page_payload.extend_from_slice(&0u64.to_le_bytes());
        req_page_payload.extend_from_slice(&((MAX_LINEAGE_HISTORY_LEN + 1) as u32).to_le_bytes());
        let bad_page_req = finalize_frame(OP_REQ_QUERY_HISTORY_PAGE, 1, &req_page_payload).unwrap();
        assert_eq!(
            decode_request_frame(&bad_page_req),
            Err(CoordWireError::HistoryTooLarge {
                count: MAX_LINEAGE_HISTORY_LEN + 1,
                max: MAX_LINEAGE_HISTORY_LEN,
            })
        );

        let mut resp_page_payload = Vec::new();
        resp_page_payload.extend_from_slice(&lid(1));
        resp_page_payload.extend_from_slice(&0u64.to_le_bytes());
        resp_page_payload.extend_from_slice(&0u64.to_le_bytes());
        resp_page_payload.extend_from_slice(&((MAX_LINEAGE_HISTORY_LEN + 1) as u32).to_le_bytes());
        let bad_page_resp =
            finalize_frame(OP_RESP_QUERY_HISTORY_PAGE, 1, &resp_page_payload).unwrap();
        assert_eq!(
            decode_response_frame(&bad_page_resp),
            Err(CoordWireError::HistoryTooLarge {
                count: MAX_LINEAGE_HISTORY_LEN + 1,
                max: MAX_LINEAGE_HISTORY_LEN,
            })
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
    fn dispatcher_enforces_conn_nonce_binding_failed_closed_gate_and_pagination() {
        let mut rng = SeqRng(10);
        let (signer, disp) = make_dispatcher(&mut rng);
        let mut disp = disp.with_max_challenges_per_conn(2);
        let id = BootIdentity::generate(&mut rng).expect("id");

        // 1. Unattested RPC fails closed and subsequent valid higher-ID RPC is rejected.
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
        let after_close = encode_request_frame(2, &CoordRpcRequest::GetChallenge).unwrap();
        assert_eq!(
            disp.handle_frame(&mut conn, &after_close, &EXPORTER_A, &mut rng, NOW_NS),
            CoordDispatchOutcome::CloseImmediately(CoordWireError::InvalidRequestId)
        );

        // 2. Cross-connection nonce stealing rejected (connection B cannot use A's nonce).
        let mut conn_a = disp.new_conn_state();
        let mut conn_b = disp.new_conn_state();
        let chall_req = encode_request_frame(1, &CoordRpcRequest::GetChallenge).expect("enc");
        let nonce_a =
            match disp.handle_frame(&mut conn_a, &chall_req, &EXPORTER_A, &mut rng, NOW_NS) {
                CoordDispatchOutcome::Reply(bytes) => {
                    match decode_response_frame(&bytes).expect("dec") {
                        (1, CoordRpcResponse::Challenge(c)) => c.nonce,
                        other => panic!("unexpected challenge: {other:?}"),
                    }
                }
                other => panic!("expected Reply, got {other:?}"),
            };
        let _nonce_b =
            match disp.handle_frame(&mut conn_b, &chall_req, &EXPORTER_A, &mut rng, NOW_NS) {
                CoordDispatchOutcome::Reply(bytes) => {
                    match decode_response_frame(&bytes).expect("dec") {
                        (1, CoordRpcResponse::Challenge(c)) => c.nonce,
                        other => panic!("unexpected challenge: {other:?}"),
                    }
                }
                other => panic!("expected Reply, got {other:?}"),
            };
        let steal_req = make_attest_req(
            &signer,
            &id,
            AttestationProtocolTag::P0CoordV1,
            nonce_a,
            &EXPORTER_A,
        );
        let steal_frame =
            encode_request_frame(2, &CoordRpcRequest::AttestSession(Box::new(steal_req))).unwrap();
        match disp.handle_frame(&mut conn_b, &steal_frame, &EXPORTER_A, &mut rng, NOW_NS) {
            CoordDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_response_frame(&bytes).unwrap();
                assert_eq!(
                    resp,
                    CoordRpcResponse::Error {
                        code: CoordServerErrorCode::UnknownNonce,
                        current_head: None,
                    }
                );
            }
            other => panic!("expected CloseWithReply(UnknownNonce), got {other:?}"),
        }

        // 3. Wrong-domain KMS evidence rejected and closes connection.
        let mut conn = disp.new_conn_state();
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

        // 4. EKM mismatch rejected and closes connection.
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

        // 5. Challenge rate limiting enforced per connection.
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

        // 6. Valid attest -> AcquireWriter -> QueryHead >512 pins -> ReplyDropped.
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
        assert_eq!(
            disp.coordinator().get_lineage(lid(1)).expect("lin").head,
            Some(mid(1))
        );
    }
}
