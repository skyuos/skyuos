//! Partition 0 KMS network transport over `IO14` TLS 1.3 with live exporter binding (`KM04`).
//!
//! Implements `KM04-kms-transport` per `docs/skyuos-design.md` §8.1, following
//! `CK13`'s proven `P0NetEndpoint` framing and fail-closed session lifecycle:
//!
//! - **Bounded binary wire framing (`"P0KM"`, version `1`, 20-byte LE header):**
//!   `magic(4) || version(1) || opcode(1) || flags(2) || request_id(8) || payload_len(4)`.
//!   Enforces `flags == 0`, strictly monotonic non-zero `request_id`,
//!   `payload_len <= 64 KiB`, valid discriminants/UTF-8, and zero trailing
//!   bytes both inside and outside the declared payload. Evidence is carried as
//!   `evidence_kind(1) || evidence_len(4) || payload` (`1 = TestEd25519`;
//!   `2 = SevSnp` exact `1184`-byte ABI Table 22 report supported on wire in
//!   `IT07a`; `3 = Tdx` DCAP Quote v4 bounded `700..=64512` bytes supported on
//!   wire in `IT08a`).
//! - **Streaming [`KmsFrameDecoder`]:** validates the 20-byte header as soon as
//!   it arrives so oversized payloads fail closed without buffering/allocating,
//!   and zeroizes consumed/cleared buffers and on `Drop`.
//! - **Live RFC 8446 §7.5 exporter binding:** after TLS 1.3 completes
//!   (`WebPkiServerVerifier`, session resumption disabled), both endpoints
//!   independently derive the 32-byte exporter using
//!   [`KMS_TLS_EXPORTER_LABEL`] (`"EXPORTER-skyuos-kms-v1"`) and
//!   [`KMS_TLS_EXPORTER_CONTEXT`] (`"skyuos/p0-kms/v1"`). The exporter is
//!   **never** transmitted on the wire.
//! - **[`KmsServerDispatcher`] (mock/test server dispatcher):** wraps
//!   [`MockKms`] over `UnbufferedServerConnection`, enforces per-connection
//!   challenge nonce binding, challenge rate limiting, strictly monotonic
//!   `request_id`, and forwards `ReleaseDeks` with the server's **live** TLS 1.3
//!   exporter to [`MockKms::release_deks_hpke`] (or via a pluggable
//!   [`KmsWireEvidenceVerifier`] such as [`crate::SnpEvidenceVerifier`] or
//!   [`crate::TdxEvidenceVerifier`]).
//! - **[`KmsTransportClient`]:** runs over [`P0NetEndpoint`], drives
//!   `GetNonce` -> [`KmsClient::start_session_from_endpoint`] ->
//!   `build_release_request` -> `ReleaseDeks` -> atomic
//!   [`KmsSession::unwrap_into_table`] / [`KmsSession::rotate_into_table`] into
//!   [`TenantDekTable`], with real-clock deadlines (`<= 10 ms` wait slices),
//!   pre-buffered/premature/trailing-byte rejection, and fail-closed teardown.
//!
//! # Security boundaries & honest scope
//!
//! - **Mock server & simulated evidence:** [`KmsServerDispatcher`]
//!   wraps [`MockKms`] with test Ed25519 evidence (`TestEvidenceVerifier`),
//!   pinned-VCEK SEV-SNP report verification (`SnpEvidenceVerifier` in `IT07a`),
//!   or pinned-QE TDX Quote v4 verification (`TdxEvidenceVerifier` in `IT08a`).
//!   Full AMD ARK -> ASK -> VCEK certificate-chain verification and live PSP
//!   reports arrive in `IT07b`; full Intel PCS PCK/QE certificate-chain
//!   verification and live TDX quotes arrive in `IT08b`.
//! - **WebPKI-only server auth:** the KMS endpoint itself is authenticated via
//!   TLS 1.3 WebPKI certificates (Ed25519 / ECDSA-P256-SHA256 in `IO14`).
//! - **Trusted timestamp floor:** callers performing security-sensitive TLS
//!   **must** configure a trusted build/image or persisted/attested timestamp
//!   floor via [`crate::P0NetConfig::with_min_unix_secs`].
//! - **Library-only until `IT07b`/`IT08b`:** no bare-metal Partition 0 runtime
//!   loop invokes [`KmsTransportClient`] yet.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::hpke::HPKE_TAG_LEN;
use crate::identity::{
    AttestationEvidence, AttestationProtocolTag, AttestationReq, BootIdentity, EntropySource,
    VerificationError, ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN, LAUNCH_DIGEST_LEN, NONCE_LEN,
    REPORT_DATA_LEN, TLS_EXPORTER_LEN, X25519_KEY_LEN,
};
use crate::kms_client::{
    KmsClient, KmsClientError, TenantDekTable, KMS_TLS_EXPORTER_CONTEXT, KMS_TLS_EXPORTER_LABEL,
};
use crate::mock_kms::{
    HpkeDekEnvelope, IssuedNonce, KmsError, MockKms, PlacementGrant, ReleaseDeksRequest, DEK_LEN,
    GRANT_ID_LEN,
};
use crate::p0_net_tls::{
    ExporterSecretSlot, P0NetEndpoint, P0NetError, P0NetTransport, P0SessionId, P0SessionState,
    P0TlsConfig,
};
use crate::p0_tls_crypto::{derive_tls13_exporter, Tls13HashSuite};
use crate::snp_evidence::SNP_REPORT_LEN;
use crate::tdx_evidence::{TDX_QUOTE_MAX_LEN, TDX_QUOTE_MIN_LEN};
use crate::volume_crypto::VolumeKeyTable;

// ============================================================================
// Wire protocol constants (§8.1)
// ============================================================================

/// 4-byte ASCII frame magic identifying SkyuOS Partition 0 KMS frames.
pub const KMS_WIRE_MAGIC: [u8; 4] = *b"P0KM";

/// Current canonical KMS wire protocol version.
pub const KMS_WIRE_VERSION: u8 = 1;

/// Fixed byte length of the frame header:
/// `magic(4) || version(1) || opcode(1) || flags(2) || request_id(8) || payload_len(4)`.
pub const KMS_FRAME_HEADER_LEN: usize = 20;

/// Hard maximum payload length accepted on the wire (64 KiB).
pub const MAX_KMS_FRAME_PAYLOAD_LEN: usize = 65_536;

/// Hard maximum total encoded frame length (header + payload).
pub const MAX_KMS_FRAME_LEN: usize = KMS_FRAME_HEADER_LEN + MAX_KMS_FRAME_PAYLOAD_LEN;

/// Maximum UTF-8 byte length of a `tenant_id`, `key_id`, or `agent_id` on the wire.
pub const MAX_KMS_ID_LEN: usize = 256;

/// Maximum number of elements in a tenant/agent/envelope list on the wire.
pub const MAX_KMS_LIST_LEN: usize = 256;

/// Default maximum `GetNonce` requests accepted per TLS connection.
pub const DEFAULT_MAX_KMS_NONCES_PER_CONN: u32 = 4;

/// Default RPC deadline in nanoseconds (10 seconds).
pub const DEFAULT_KMS_RPC_TIMEOUT_NS: u64 = 10_000_000_000;

/// Default challenge nonce TTL issued by [`KmsServerDispatcher`] (60 seconds).
pub const DEFAULT_KMS_NONCE_TTL_NS: u64 = 60_000_000_000;

/// Default maximum poll iterations per synchronous RPC call.
pub const DEFAULT_KMS_MAX_POLL_STEPS: usize = 16_384;

/// Default fallback idle wait hint in nanoseconds when `next_poll_delay_ns` is `None` (1 ms).
pub const DEFAULT_KMS_POLL_STEP_NS: u64 = 1_000_000;

/// Maximum duration passed to a single [`KmsClock::wait_ns`] call (10 ms) so
/// naive non-interruptible waiters never overshoot short server latencies into
/// premature `RpcTimeout` errors.
pub const MAX_KMS_WAIT_SLICE_NS: u64 = 10_000_000;

/// Maximum time spent waiting for TLS `close_notify` / TCP drain on teardown (50 ms).
pub const MAX_KMS_CLOSE_TIMEOUT_NS: u64 = 50_000_000;

/// Maximum poll iterations spent waiting for TLS `close_notify` / TCP drain on teardown.
pub const MAX_KMS_CLOSE_POLL_STEPS: usize = 64;

/// Wire v1 `evidence_kind` tag for test Ed25519 [`AttestationEvidence`].
pub const EVIDENCE_KIND_TEST_ED25519: u8 = 1;

/// Wire v1 `evidence_kind` tag for AMD SEV-SNP ABI Table 22 attestation reports (`IT07a`).
pub const EVIDENCE_KIND_SEV_SNP: u8 = 2;

/// Wire v1 `evidence_kind` tag for Intel TDX DCAP Quote v4 attestation quotes (`IT08a`).
pub const EVIDENCE_KIND_TDX: u8 = 3;

// Request opcodes.
const OP_REQ_GET_NONCE: u8 = 0x01;
const OP_REQ_RELEASE_DEKS: u8 = 0x02;

// Response opcodes.
const OP_RESP_NONCE_ISSUED: u8 = 0x81;
const OP_RESP_DEKS_RELEASED: u8 = 0x82;
const OP_RESP_ERROR: u8 = 0x83;

// Encoded `TestEd25519` `AttestationEvidence` body length (excluding 1 B kind + 4 B len prefix):
// domain_tag(4) + launch_digest(48) + tcb_version(8) + smt(1) + debug(1) + report_data(64) + sig(64).
const ENCODED_EVIDENCE_LEN: usize =
    4 + LAUNCH_DIGEST_LEN + 8 + 1 + 1 + REPORT_DATA_LEN + ED25519_SIGNATURE_LEN;

// Fixed header overhead for `evidence_kind(1) || evidence_len(4)`.
const ENCODED_EVIDENCE_ENVELOPE_LEN: usize = 1 + 4 + ENCODED_EVIDENCE_LEN;

// Fixed wire envelope length for `SevSnpReport`: `evidence_kind(1) || evidence_len(4) || report(1184)`.
const ENCODED_SNP_EVIDENCE_ENVELOPE_LEN: usize = 1 + 4 + SNP_REPORT_LEN;

// Minimum wire envelope length for `TdxQuote`: `evidence_kind(1) || evidence_len(4) || quote(>= 700)`.
const ENCODED_TDX_MIN_EVIDENCE_ENVELOPE_LEN: usize = 1 + 4 + TDX_QUOTE_MIN_LEN;

// Compile-time check that a maximum-size `TdxQuote` can actually be framed
// inside `MAX_KMS_FRAME_PAYLOAD_LEN` alongside `ReleaseDeksWire` fixed fields.
const _: () = {
    let min_fixed_overhead =
        1 + 4 + X25519_KEY_LEN + ED25519_PUBKEY_LEN + NONCE_LEN + 9 + ED25519_SIGNATURE_LEN + 1;
    assert!(TDX_QUOTE_MAX_LEN + min_fixed_overhead + 512 <= MAX_KMS_FRAME_PAYLOAD_LEN);
};

// ============================================================================
// Errors
// ============================================================================

/// Wire framing or canonical decoding errors for KMS frames.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsWireError {
    /// Input ended before the header or declared payload completed.
    TruncatedFrame,
    /// Input contained extra bytes after the declared frame payload.
    TrailingBytes {
        /// Number of unexpected trailing bytes.
        extra: usize,
    },
    /// Frame magic bytes did not match [`KMS_WIRE_MAGIC`].
    BadMagic([u8; 4]),
    /// Frame version did not match [`KMS_WIRE_VERSION`].
    UnsupportedVersion(u8),
    /// Reserved header flags field was non-zero.
    NonZeroFlags(u16),
    /// Opcode byte was unknown or invalid for this direction.
    UnknownOpcode(u8),
    /// `request_id` was `0` (reserved) or not strictly increasing on a connection.
    InvalidRequestId,
    /// Declared payload length exceeded [`MAX_KMS_FRAME_PAYLOAD_LEN`].
    PayloadTooLarge {
        /// Declared or encoded payload length in bytes.
        len: usize,
        /// Hard maximum payload length in bytes.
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
    /// Reserved hardware evidence kind (e.g. `Tdx`) is not yet implemented on this build.
    UnsupportedEvidenceKind(u8),
    /// Evidence payload length did not match the declared `evidence_kind`.
    InvalidEvidenceLength {
        /// Decoded `evidence_kind` tag.
        kind: u8,
        /// Payload length carried on the wire.
        len: usize,
        /// Expected exact length for `kind`.
        expected: usize,
    },
    /// Identifier length exceeded [`MAX_KMS_ID_LEN`].
    IdentifierTooLong {
        /// Length in bytes.
        len: usize,
        /// Hard maximum byte length.
        max: usize,
    },
    /// Identifier bytes were not valid UTF-8.
    InvalidUtf8,
    /// List or envelope count exceeded [`MAX_KMS_LIST_LEN`].
    ListTooLarge {
        /// Entry count.
        count: usize,
        /// Hard maximum allowed count.
        max: usize,
    },
    /// Server TLS `ExporterSecretSlot` did not contain a live exporter secret.
    MissingExporterSecret,
}

impl fmt::Display for KmsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedFrame => f.write_str("truncated KMS frame"),
            Self::TrailingBytes { extra } => {
                write!(f, "unexpected {extra} trailing bytes in KMS frame")
            }
            Self::BadMagic(magic) => write!(f, "bad KMS frame magic: {magic:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported KMS wire version: {v}"),
            Self::NonZeroFlags(flags) => {
                write!(f, "non-zero reserved KMS frame flags: {flags:#x}")
            }
            Self::UnknownOpcode(op) => write!(f, "unknown KMS opcode: {op:#x}"),
            Self::InvalidRequestId => {
                f.write_str("KMS request_id must be non-zero and strictly increasing")
            }
            Self::PayloadTooLarge { len, max } => {
                write!(f, "KMS frame payload too large ({len} > {max})")
            }
            Self::InvalidOptionTag(t) => write!(f, "invalid Option tag: {t}"),
            Self::InvalidBool(b) => write!(f, "invalid bool byte: {b}"),
            Self::InvalidTag { field, tag } => {
                write!(f, "invalid discriminant {tag} for {field}")
            }
            Self::InvalidProtocolTag(t) => write!(f, "invalid attestation protocol tag: {t}"),
            Self::UnsupportedEvidenceKind(kind) => {
                write!(f, "unsupported KMS evidence kind: {kind}")
            }
            Self::InvalidEvidenceLength {
                kind,
                len,
                expected,
            } => write!(
                f,
                "invalid evidence length for kind {kind} (got {len}, expected {expected})"
            ),
            Self::IdentifierTooLong { len, max } => {
                write!(f, "KMS identifier too long ({len} > {max})")
            }
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in KMS identifier"),
            Self::ListTooLarge { count, max } => {
                write!(f, "KMS list too large ({count} > {max})")
            }
            Self::MissingExporterSecret => {
                f.write_str("live TLS 1.3 exporter secret is not yet available")
            }
        }
    }
}

impl core::error::Error for KmsWireError {}

/// Canonical server error code carried inside [`KmsRpcResponse::Error`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsServerErrorCode {
    /// Per-connection `GetNonce` rate limit exceeded.
    RateLimited = 1,
    /// Wire framing or payload decoding error.
    WireError = 2,
    /// Nonce issuance failed (entropy/TTL/overflow/duplicate).
    NonceGenerationFailed = 3,
    /// Attestation evidence rejected (launch digest, TCB, SMT, debug, or signature).
    EvidenceRejected = 4,
    /// Wrong protocol domain tag in attestation evidence (e.g. `P0CoordV1` replayed to KMS).
    WrongDomainTag = 5,
    /// Challenge nonce unknown or not bound to this connection.
    UnknownNonce = 6,
    /// Challenge nonce already consumed (replay attempt).
    ReplayedNonce = 7,
    /// Challenge nonce expired.
    ExpiredNonce = 8,
    /// Recomputed `REPORT_DATA` did not match evidence (e.g. EKM mismatch / MITM).
    ReportDataMismatch = 9,
    /// Proof-of-possession signature verification failed.
    ProofOfPossessionFailed = 10,
    /// Missing coordinator placement grant.
    MissingPlacementGrant = 11,
    /// Invalid coordinator placement grant signature or validity window.
    InvalidPlacementGrant = 12,
    /// Placement grant targets a different `(hpke_pubkey, signing_pubkey)` pair.
    PlacementGrantKeyMismatch = 13,
    /// Placement grant does not authorize one or more requested tenants.
    TenantNotAuthorized = 14,
    /// No DEK seeded in the KMS for a requested tenant.
    UnknownTenantDek = 15,
    /// Empty, duplicate, or invalid tenant identifier in request.
    InvalidRequest = 16,
    /// Other KMS error (e.g. HPKE seal failure or identity helper error).
    KmsError = 17,
    /// Response exceeded frame size limit or internal error.
    InternalError = 255,
}

impl TryFrom<u8> for KmsServerErrorCode {
    type Error = KmsWireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::RateLimited),
            2 => Ok(Self::WireError),
            3 => Ok(Self::NonceGenerationFailed),
            4 => Ok(Self::EvidenceRejected),
            5 => Ok(Self::WrongDomainTag),
            6 => Ok(Self::UnknownNonce),
            7 => Ok(Self::ReplayedNonce),
            8 => Ok(Self::ExpiredNonce),
            9 => Ok(Self::ReportDataMismatch),
            10 => Ok(Self::ProofOfPossessionFailed),
            11 => Ok(Self::MissingPlacementGrant),
            12 => Ok(Self::InvalidPlacementGrant),
            13 => Ok(Self::PlacementGrantKeyMismatch),
            14 => Ok(Self::TenantNotAuthorized),
            15 => Ok(Self::UnknownTenantDek),
            16 => Ok(Self::InvalidRequest),
            17 => Ok(Self::KmsError),
            255 => Ok(Self::InternalError),
            tag => Err(KmsWireError::InvalidTag {
                field: "KmsServerErrorCode",
                tag,
            }),
        }
    }
}

impl KmsServerErrorCode {
    fn from_kms_error(err: &KmsError) -> Self {
        match err {
            KmsError::EvidenceRejected(VerificationError::DomainTagMismatch { .. }) => {
                Self::WrongDomainTag
            }
            KmsError::EvidenceRejected(_) => Self::EvidenceRejected,
            KmsError::UnknownNonce => Self::UnknownNonce,
            KmsError::ReplayedNonce => Self::ReplayedNonce,
            KmsError::ExpiredNonce { .. } => Self::ExpiredNonce,
            KmsError::ReportDataMismatch => Self::ReportDataMismatch,
            KmsError::ProofOfPossessionFailed => Self::ProofOfPossessionFailed,
            KmsError::MissingPlacementGrant => Self::MissingPlacementGrant,
            KmsError::InvalidPlacementGrantSignature
            | KmsError::InvalidPlacementGrantWindow
            | KmsError::PlacementGrantNotYetValid { .. }
            | KmsError::ExpiredPlacementGrant { .. } => Self::InvalidPlacementGrant,
            KmsError::PlacementGrantKeyMismatch => Self::PlacementGrantKeyMismatch,
            KmsError::TenantNotAuthorized => Self::TenantNotAuthorized,
            KmsError::UnknownTenantDek => Self::UnknownTenantDek,
            KmsError::EmptyTenantRequest
            | KmsError::DuplicateTenantRequest
            | KmsError::InvalidIdentifier => Self::InvalidRequest,
            KmsError::InvalidNonceTtl
            | KmsError::TimestampOverflow
            | KmsError::DuplicateNonceGenerated => Self::NonceGenerationFailed,
            KmsError::InvalidEvidencePolicy
            | KmsError::InvalidCoordinatorKey
            | KmsError::Identity(_)
            | KmsError::EnvelopeAuthenticationFailed
            | KmsError::Hpke(_) => Self::KmsError,
        }
    }
}

/// Errors returned by [`KmsTransportClient`] operations.
///
/// No variant carries raw DEK material, private keys, or TLS exporter bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsTransportError {
    /// Client configuration failed validation.
    InvalidConfig(&'static str),
    /// Wire framing or canonical decoding failed.
    Wire(KmsWireError),
    /// Underlying `P0NetEndpoint` TCP/TLS error.
    Net(P0NetError),
    /// Underlying [`KmsClient`] / [`KmsSession`] / [`TenantDekTable`] error.
    Client(KmsClientError),
    /// Server returned a structured KMS error frame.
    ServerError(KmsServerErrorCode),
    /// Response `request_id` did not match the single in-flight request.
    ResponseIdMismatch {
        /// Expected monotonic request ID.
        expected: u64,
        /// Actual request ID received on the wire.
        actual: u64,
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
    /// Server sent reply bytes before request transmission completed (or pre-buffered).
    UnexpectedEarlyReply,
    /// TLS connection closed before a valid response frame arrived.
    ConnectionClosed,
    /// RPC deadline elapsed before completion.
    RpcTimeout,
    /// Poll iteration cap reached before completion.
    PollLimitExceeded,
    /// Operation attempted without an active transport connection.
    NotConnected,
    /// Monotonic `request_id` counter exhausted on this connection.
    RequestIdExhausted,
}

impl fmt::Display for KmsTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid KmsTransportConfig: {msg}"),
            Self::Wire(err) => write!(f, "KMS wire error: {err}"),
            Self::Net(err) => write!(f, "KMS net/TLS error: {err}"),
            Self::Client(err) => write!(f, "KMS client error: {err}"),
            Self::ServerError(code) => write!(f, "KMS server error: {code:?}"),
            Self::ResponseIdMismatch { expected, actual } => write!(
                f,
                "KMS response request_id mismatch (expected {expected}, got {actual})"
            ),
            Self::UnexpectedResponseKind { expected, actual } => write!(
                f,
                "unexpected KMS response opcode {actual:#x} (expected {expected})"
            ),
            Self::InvalidResponse(msg) => write!(f, "invalid KMS response: {msg}"),
            Self::UnexpectedEarlyReply => {
                f.write_str("KMS server sent reply bytes before request transmission completed")
            }
            Self::ConnectionClosed => f.write_str("KMS connection closed"),
            Self::RpcTimeout => f.write_str("KMS RPC timed out"),
            Self::PollLimitExceeded => f.write_str("KMS poll step limit exceeded"),
            Self::NotConnected => f.write_str("KMS transport is not connected"),
            Self::RequestIdExhausted => f.write_str("KMS request_id exhausted"),
        }
    }
}

impl core::error::Error for KmsTransportError {}

impl From<KmsWireError> for KmsTransportError {
    fn from(err: KmsWireError) -> Self {
        Self::Wire(err)
    }
}

impl From<P0NetError> for KmsTransportError {
    fn from(err: P0NetError) -> Self {
        Self::Net(err)
    }
}

impl From<KmsClientError> for KmsTransportError {
    fn from(err: KmsClientError) -> Self {
        Self::Client(err)
    }
}

// ============================================================================
// Wire message types
// ============================================================================

/// Typed wire v1 attestation evidence envelope carried inside
/// `OP_REQ_RELEASE_DEKS` (`0x02`).
///
/// - `1` ([`EVIDENCE_KIND_TEST_ED25519`]): canonical 190-byte [`AttestationEvidence`]
///   (`KM04`).
/// - `2` ([`EVIDENCE_KIND_SEV_SNP`]): raw 1184-byte AMD SEV-SNP ABI Table 22
///   `ATTESTATION_REPORT` (`IT07a`).
/// - `3` ([`EVIDENCE_KIND_TDX`]): raw Intel TDX DCAP Quote v4 bounded
///   `700..=64512` bytes (`IT08a`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsWireEvidence {
    /// Test Ed25519 attestation evidence (`EVIDENCE_KIND_TEST_ED25519 = 1`).
    TestEd25519(AttestationEvidence),
    /// Raw 1184-byte AMD SEV-SNP ABI Table 22 attestation report (`EVIDENCE_KIND_SEV_SNP = 2`).
    SevSnpReport(Vec<u8>),
    /// Raw Intel TDX DCAP Quote v4 (`EVIDENCE_KIND_TDX = 3`, `700..=64512` bytes).
    TdxQuote(Vec<u8>),
}

impl KmsWireEvidence {
    /// Returns the wire `evidence_kind` discriminant tag.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Self::TestEd25519(_) => EVIDENCE_KIND_TEST_ED25519,
            Self::SevSnpReport(_) => EVIDENCE_KIND_SEV_SNP,
            Self::TdxQuote(_) => EVIDENCE_KIND_TDX,
        }
    }

    /// Returns the exact encoded envelope byte length (`kind(1) || len(4) || body`).
    pub fn wire_len(&self) -> Result<usize, KmsWireError> {
        match self {
            Self::TestEd25519(_) => Ok(ENCODED_EVIDENCE_ENVELOPE_LEN),
            Self::SevSnpReport(bytes) => {
                if bytes.len() != SNP_REPORT_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_SEV_SNP,
                        len: bytes.len(),
                        expected: SNP_REPORT_LEN,
                    });
                }
                Ok(ENCODED_SNP_EVIDENCE_ENVELOPE_LEN)
            }
            Self::TdxQuote(bytes) => {
                if bytes.len() < TDX_QUOTE_MIN_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_TDX,
                        len: bytes.len(),
                        expected: TDX_QUOTE_MIN_LEN,
                    });
                }
                if bytes.len() > TDX_QUOTE_MAX_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_TDX,
                        len: bytes.len(),
                        expected: TDX_QUOTE_MAX_LEN,
                    });
                }
                1usize
                    .checked_add(4)
                    .and_then(|n| n.checked_add(bytes.len()))
                    .ok_or(KmsWireError::PayloadTooLarge {
                        len: usize::MAX,
                        max: MAX_KMS_FRAME_PAYLOAD_LEN,
                    })
            }
        }
    }

    /// Extracts the 64-byte `REPORT_DATA` field after checking envelope length bounds.
    ///
    /// Full structural, signature, policy, TCB, and measurement verification
    /// runs on the KMS server via [`KmsWireEvidenceVerifier`].
    pub fn report_data(&self) -> Result<[u8; REPORT_DATA_LEN], KmsWireError> {
        match self {
            Self::TestEd25519(ev) => Ok(ev.report_data),
            Self::SevSnpReport(bytes) => {
                if bytes.len() != SNP_REPORT_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_SEV_SNP,
                        len: bytes.len(),
                        expected: SNP_REPORT_LEN,
                    });
                }
                let off = crate::snp_evidence::SNP_OFF_REPORT_DATA;
                let mut rd = [0u8; REPORT_DATA_LEN];
                rd.copy_from_slice(&bytes[off..off + REPORT_DATA_LEN]);
                Ok(rd)
            }
            Self::TdxQuote(bytes) => {
                if bytes.len() < TDX_QUOTE_MIN_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_TDX,
                        len: bytes.len(),
                        expected: TDX_QUOTE_MIN_LEN,
                    });
                }
                if bytes.len() > TDX_QUOTE_MAX_LEN {
                    return Err(KmsWireError::InvalidEvidenceLength {
                        kind: EVIDENCE_KIND_TDX,
                        len: bytes.len(),
                        expected: TDX_QUOTE_MAX_LEN,
                    });
                }
                let off = crate::tdx_evidence::TDX_OFF_REPORTDATA;
                let mut rd = [0u8; REPORT_DATA_LEN];
                rd.copy_from_slice(&bytes[off..off + REPORT_DATA_LEN]);
                Ok(rd)
            }
        }
    }
}

/// Wire-level `ReleaseDeks` request carrying a typed [`KmsWireEvidence`] envelope
/// (e.g. a 1184-byte AMD SEV-SNP report or Intel TDX DCAP Quote v4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireReleaseDeksRequest {
    /// Attestation evidence envelope (`TestEd25519`, `SevSnpReport`, or `TdxQuote`).
    pub evidence: KmsWireEvidence,
    /// Partition 0 boot X25519 HPKE recipient public key.
    pub hpke_pubkey: [u8; X25519_KEY_LEN],
    /// Partition 0 boot Ed25519 signing public key.
    pub signing_pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Challenge nonce previously issued by the KMS.
    pub nonce: [u8; NONCE_LEN],
    /// Tenant identifiers whose DEKs are requested.
    pub requested_tenant_ids: Vec<String>,
    /// Ed25519 signature by `signing_pubkey` over the §8.1 PoP transcript.
    pub pop_signature: [u8; ED25519_SIGNATURE_LEN],
    /// Coordinator-issued placement grant authorizing this identity for the tenants.
    pub placement_grant: Option<PlacementGrant>,
}

/// Decoded KMS client RPC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsRpcRequest {
    /// Request a fresh challenge nonce bound to this TLS connection.
    GetNonce,
    /// Submit attested `P0KmsV1` request carrying `TestEd25519` evidence (`KM04`).
    ReleaseDeks(Box<ReleaseDeksRequest>),
    /// Submit attested `P0KmsV1` request carrying a typed [`KmsWireEvidence`]
    /// envelope (e.g. `EVIDENCE_KIND_SEV_SNP = 2`, `IT07a`).
    ReleaseDeksWire(Box<WireReleaseDeksRequest>),
}

/// Decoded KMS server RPC response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsRpcResponse {
    /// Fresh challenge nonce issued for this TLS connection.
    NonceIssued(IssuedNonce),
    /// HPKE Base mode encrypted tenant DEK envelopes.
    DeksReleased {
        /// Released DEK envelopes (exact order and count of request).
        envelopes: Vec<HpkeDekEnvelope>,
    },
    /// Structured server-side error response.
    Error {
        /// Canonical server error code.
        code: KmsServerErrorCode,
    },
}

impl KmsRpcResponse {
    fn opcode(&self) -> u8 {
        match self {
            Self::NonceIssued(_) => OP_RESP_NONCE_ISSUED,
            Self::DeksReleased { .. } => OP_RESP_DEKS_RELEASED,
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

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], KmsWireError> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or(KmsWireError::TruncatedFrame)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(KmsWireError::TruncatedFrame)?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], KmsWireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(KmsWireError::TruncatedFrame)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(KmsWireError::TruncatedFrame)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, KmsWireError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, KmsWireError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(KmsWireError::InvalidBool(b)),
        }
    }

    fn read_u16_le(&mut self) -> Result<u16, KmsWireError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u32_le(&mut self) -> Result<u32, KmsWireError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64_le(&mut self) -> Result<u64, KmsWireError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_string(&mut self) -> Result<String, KmsWireError> {
        let len = self.read_u32_le()? as usize;
        if len > MAX_KMS_ID_LEN {
            return Err(KmsWireError::IdentifierTooLong {
                len,
                max: MAX_KMS_ID_LEN,
            });
        }
        let raw = self.read_slice(len)?;
        let s = core::str::from_utf8(raw).map_err(|_| KmsWireError::InvalidUtf8)?;
        Ok(String::from(s))
    }

    fn read_string_list(&mut self) -> Result<Vec<String>, KmsWireError> {
        let count = self.read_u32_le()? as usize;
        if count > MAX_KMS_LIST_LEN {
            return Err(KmsWireError::ListTooLarge {
                count,
                max: MAX_KMS_LIST_LEN,
            });
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), KmsWireError> {
        if self.pos != self.bytes.len() {
            return Err(KmsWireError::TrailingBytes {
                extra: self.bytes.len() - self.pos,
            });
        }
        Ok(())
    }
}

fn push_string(buf: &mut Vec<u8>, s: &str) -> Result<(), KmsWireError> {
    if s.len() > MAX_KMS_ID_LEN {
        return Err(KmsWireError::IdentifierTooLong {
            len: s.len(),
            max: MAX_KMS_ID_LEN,
        });
    }
    let len = u32::try_from(s.len()).map_err(|_| KmsWireError::IdentifierTooLong {
        len: s.len(),
        max: MAX_KMS_ID_LEN,
    })?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn push_string_list(buf: &mut Vec<u8>, items: &[String]) -> Result<(), KmsWireError> {
    if items.len() > MAX_KMS_LIST_LEN {
        return Err(KmsWireError::ListTooLarge {
            count: items.len(),
            max: MAX_KMS_LIST_LEN,
        });
    }
    let count = u32::try_from(items.len()).map_err(|_| KmsWireError::ListTooLarge {
        count: items.len(),
        max: MAX_KMS_LIST_LEN,
    })?;
    buf.extend_from_slice(&count.to_le_bytes());
    for item in items {
        push_string(buf, item)?;
    }
    Ok(())
}

fn encode_evidence(buf: &mut Vec<u8>, ev: &AttestationEvidence) {
    buf.push(EVIDENCE_KIND_TEST_ED25519);
    buf.extend_from_slice(&(ENCODED_EVIDENCE_LEN as u32).to_le_bytes());
    buf.extend_from_slice(&ev.domain_tag.as_u32().to_le_bytes());
    buf.extend_from_slice(&ev.launch_digest);
    buf.extend_from_slice(&ev.tcb_version.to_le_bytes());
    buf.push(u8::from(ev.smt_enabled));
    buf.push(u8::from(ev.debug_enabled));
    buf.extend_from_slice(&ev.report_data);
    buf.extend_from_slice(&ev.signature);
}

fn encode_wire_evidence(buf: &mut Vec<u8>, ev: &KmsWireEvidence) -> Result<(), KmsWireError> {
    match ev {
        KmsWireEvidence::TestEd25519(inner) => {
            encode_evidence(buf, inner);
            Ok(())
        }
        KmsWireEvidence::SevSnpReport(report) => {
            if report.len() != SNP_REPORT_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_SEV_SNP,
                    len: report.len(),
                    expected: SNP_REPORT_LEN,
                });
            }
            buf.push(EVIDENCE_KIND_SEV_SNP);
            buf.extend_from_slice(&(SNP_REPORT_LEN as u32).to_le_bytes());
            buf.extend_from_slice(report);
            Ok(())
        }
        KmsWireEvidence::TdxQuote(quote) => {
            if quote.len() < TDX_QUOTE_MIN_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_TDX,
                    len: quote.len(),
                    expected: TDX_QUOTE_MIN_LEN,
                });
            }
            if quote.len() > TDX_QUOTE_MAX_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_TDX,
                    len: quote.len(),
                    expected: TDX_QUOTE_MAX_LEN,
                });
            }
            let len_u32 =
                u32::try_from(quote.len()).map_err(|_| KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_TDX,
                    len: quote.len(),
                    expected: TDX_QUOTE_MAX_LEN,
                })?;
            buf.push(EVIDENCE_KIND_TDX);
            buf.extend_from_slice(&len_u32.to_le_bytes());
            buf.extend_from_slice(quote);
            Ok(())
        }
    }
}

fn decode_wire_evidence(cur: &mut ByteCursor<'_>) -> Result<KmsWireEvidence, KmsWireError> {
    let kind = cur.read_u8()?;
    let len = cur.read_u32_le()? as usize;
    let payload = cur.read_slice(len)?;
    match kind {
        EVIDENCE_KIND_TEST_ED25519 => {
            if len != ENCODED_EVIDENCE_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind,
                    len,
                    expected: ENCODED_EVIDENCE_LEN,
                });
            }
            let mut inner = ByteCursor::new(payload);
            let raw_tag = inner.read_u32_le()?;
            let domain_tag = AttestationProtocolTag::try_from(raw_tag)
                .map_err(|_| KmsWireError::InvalidProtocolTag(raw_tag))?;
            let launch_digest = inner.read_exact::<LAUNCH_DIGEST_LEN>()?;
            let tcb_version = inner.read_u64_le()?;
            let smt_enabled = inner.read_bool()?;
            let debug_enabled = inner.read_bool()?;
            let report_data = inner.read_exact::<REPORT_DATA_LEN>()?;
            let signature = inner.read_exact::<ED25519_SIGNATURE_LEN>()?;
            inner.finish()?;
            Ok(KmsWireEvidence::TestEd25519(AttestationEvidence {
                domain_tag,
                launch_digest,
                tcb_version,
                smt_enabled,
                debug_enabled,
                report_data,
                signature,
            }))
        }
        EVIDENCE_KIND_SEV_SNP => {
            if len != SNP_REPORT_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind,
                    len,
                    expected: SNP_REPORT_LEN,
                });
            }
            Ok(KmsWireEvidence::SevSnpReport(payload.to_vec()))
        }
        EVIDENCE_KIND_TDX => {
            if len < TDX_QUOTE_MIN_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind,
                    len,
                    expected: TDX_QUOTE_MIN_LEN,
                });
            }
            if len > TDX_QUOTE_MAX_LEN {
                return Err(KmsWireError::InvalidEvidenceLength {
                    kind,
                    len,
                    expected: TDX_QUOTE_MAX_LEN,
                });
            }
            Ok(KmsWireEvidence::TdxQuote(payload.to_vec()))
        }
        other => Err(KmsWireError::InvalidTag {
            field: "evidence_kind",
            tag: other,
        }),
    }
}

fn encode_placement_grant(buf: &mut Vec<u8>, grant: &PlacementGrant) -> Result<(), KmsWireError> {
    buf.extend_from_slice(&grant.grant_id);
    push_string_list(buf, &grant.tenant_ids)?;
    push_string_list(buf, &grant.agent_ids)?;
    buf.extend_from_slice(&grant.target_hpke_pubkey);
    buf.extend_from_slice(&grant.target_signing_pubkey);
    buf.extend_from_slice(&grant.issued_at_ns.to_le_bytes());
    buf.extend_from_slice(&grant.expires_at_ns.to_le_bytes());
    buf.extend_from_slice(&grant.signature);
    Ok(())
}

fn decode_placement_grant(cur: &mut ByteCursor<'_>) -> Result<PlacementGrant, KmsWireError> {
    let grant_id = cur.read_exact::<GRANT_ID_LEN>()?;
    let tenant_ids = cur.read_string_list()?;
    let agent_ids = cur.read_string_list()?;
    let target_hpke_pubkey = cur.read_exact::<X25519_KEY_LEN>()?;
    let target_signing_pubkey = cur.read_exact::<ED25519_PUBKEY_LEN>()?;
    let issued_at_ns = cur.read_u64_le()?;
    let expires_at_ns = cur.read_u64_le()?;
    let signature = cur.read_exact::<ED25519_SIGNATURE_LEN>()?;
    Ok(PlacementGrant {
        grant_id,
        tenant_ids,
        agent_ids,
        target_hpke_pubkey,
        target_signing_pubkey,
        issued_at_ns,
        expires_at_ns,
        signature,
    })
}

fn finalize_frame(opcode: u8, request_id: u64, payload: &[u8]) -> Result<Vec<u8>, KmsWireError> {
    if request_id == 0 {
        return Err(KmsWireError::InvalidRequestId);
    }
    if payload.len() > MAX_KMS_FRAME_PAYLOAD_LEN {
        return Err(KmsWireError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_KMS_FRAME_PAYLOAD_LEN,
        });
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| KmsWireError::PayloadTooLarge {
        len: payload.len(),
        max: MAX_KMS_FRAME_PAYLOAD_LEN,
    })?;

    let mut frame = Vec::with_capacity(KMS_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&KMS_WIRE_MAGIC);
    frame.push(KMS_WIRE_VERSION);
    frame.push(opcode);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&request_id.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn parse_header(header: &[u8]) -> Result<(u8, u64, usize), KmsWireError> {
    if header.len() < KMS_FRAME_HEADER_LEN {
        return Err(KmsWireError::TruncatedFrame);
    }
    let mut cur = ByteCursor::new(&header[..KMS_FRAME_HEADER_LEN]);
    let magic = cur.read_exact::<4>()?;
    if magic != KMS_WIRE_MAGIC {
        return Err(KmsWireError::BadMagic(magic));
    }
    let version = cur.read_u8()?;
    if version != KMS_WIRE_VERSION {
        return Err(KmsWireError::UnsupportedVersion(version));
    }
    let opcode = cur.read_u8()?;
    let flags = cur.read_u16_le()?;
    if flags != 0 {
        return Err(KmsWireError::NonZeroFlags(flags));
    }
    let request_id = cur.read_u64_le()?;
    if request_id == 0 {
        return Err(KmsWireError::InvalidRequestId);
    }
    let payload_len = cur.read_u32_le()? as usize;
    if payload_len > MAX_KMS_FRAME_PAYLOAD_LEN {
        return Err(KmsWireError::PayloadTooLarge {
            len: payload_len,
            max: MAX_KMS_FRAME_PAYLOAD_LEN,
        });
    }
    Ok((opcode, request_id, payload_len))
}

fn split_complete_frame(bytes: &[u8]) -> Result<(u8, u64, &[u8]), KmsWireError> {
    let (opcode, request_id, payload_len) = parse_header(bytes)?;
    let expected_total =
        KMS_FRAME_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(KmsWireError::PayloadTooLarge {
                len: payload_len,
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            })?;
    if bytes.len() < expected_total {
        return Err(KmsWireError::TruncatedFrame);
    }
    if bytes.len() > expected_total {
        return Err(KmsWireError::TrailingBytes {
            extra: bytes.len() - expected_total,
        });
    }
    Ok((opcode, request_id, &bytes[KMS_FRAME_HEADER_LEN..]))
}

/// Encodes a [`KmsRpcRequest`] into a canonical length-prefixed binary frame.
pub fn encode_kms_request_frame(
    request_id: u64,
    req: &KmsRpcRequest,
) -> Result<Vec<u8>, KmsWireError> {
    let mut payload = Zeroizing::new(Vec::new());
    let opcode = match req {
        KmsRpcRequest::GetNonce => OP_REQ_GET_NONCE,
        KmsRpcRequest::ReleaseDeks(inner) => {
            payload.reserve(ENCODED_EVIDENCE_LEN + X25519_KEY_LEN + ED25519_PUBKEY_LEN + NONCE_LEN);
            encode_evidence(&mut payload, &inner.evidence);
            payload.extend_from_slice(&inner.hpke_pubkey);
            payload.extend_from_slice(&inner.signing_pubkey);
            payload.extend_from_slice(&inner.nonce);
            push_string_list(&mut payload, &inner.requested_tenant_ids)?;
            payload.extend_from_slice(&inner.pop_signature);
            match &inner.placement_grant {
                None => payload.push(0),
                Some(grant) => {
                    payload.push(1);
                    encode_placement_grant(&mut payload, grant)?;
                }
            }
            OP_REQ_RELEASE_DEKS
        }
        KmsRpcRequest::ReleaseDeksWire(inner) => {
            let ev_len = inner.evidence.wire_len()?;
            payload.reserve(ev_len + X25519_KEY_LEN + ED25519_PUBKEY_LEN + NONCE_LEN);
            encode_wire_evidence(&mut payload, &inner.evidence)?;
            payload.extend_from_slice(&inner.hpke_pubkey);
            payload.extend_from_slice(&inner.signing_pubkey);
            payload.extend_from_slice(&inner.nonce);
            push_string_list(&mut payload, &inner.requested_tenant_ids)?;
            payload.extend_from_slice(&inner.pop_signature);
            match &inner.placement_grant {
                None => payload.push(0),
                Some(grant) => {
                    payload.push(1);
                    encode_placement_grant(&mut payload, grant)?;
                }
            }
            OP_REQ_RELEASE_DEKS
        }
    };
    finalize_frame(opcode, request_id, &payload)
}

/// Decodes a complete [`KmsRpcRequest`] frame, rejecting trailing bytes.
pub fn decode_kms_request_frame(bytes: &[u8]) -> Result<(u64, KmsRpcRequest), KmsWireError> {
    let (opcode, request_id, payload) = split_complete_frame(bytes)?;
    let mut cur = ByteCursor::new(payload);
    let req = match opcode {
        OP_REQ_GET_NONCE => KmsRpcRequest::GetNonce,
        OP_REQ_RELEASE_DEKS => {
            let wire_ev = decode_wire_evidence(&mut cur)?;
            let hpke_pubkey = cur.read_exact::<X25519_KEY_LEN>()?;
            let signing_pubkey = cur.read_exact::<ED25519_PUBKEY_LEN>()?;
            let nonce = cur.read_exact::<NONCE_LEN>()?;
            let requested_tenant_ids = cur.read_string_list()?;
            let pop_signature = cur.read_exact::<ED25519_SIGNATURE_LEN>()?;
            let placement_grant = match cur.read_u8()? {
                0 => None,
                1 => Some(decode_placement_grant(&mut cur)?),
                tag => return Err(KmsWireError::InvalidOptionTag(tag)),
            };
            match wire_ev {
                KmsWireEvidence::TestEd25519(evidence) => {
                    KmsRpcRequest::ReleaseDeks(Box::new(ReleaseDeksRequest {
                        evidence,
                        hpke_pubkey,
                        signing_pubkey,
                        nonce,
                        requested_tenant_ids,
                        pop_signature,
                        placement_grant,
                    }))
                }
                ev @ (KmsWireEvidence::SevSnpReport(_) | KmsWireEvidence::TdxQuote(_)) => {
                    KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                        evidence: ev,
                        hpke_pubkey,
                        signing_pubkey,
                        nonce,
                        requested_tenant_ids,
                        pop_signature,
                        placement_grant,
                    }))
                }
            }
        }
        other => return Err(KmsWireError::UnknownOpcode(other)),
    };
    cur.finish()?;
    Ok((request_id, req))
}

/// Encodes a [`KmsRpcResponse`] into a canonical length-prefixed binary frame.
pub fn encode_kms_response_frame(
    request_id: u64,
    resp: &KmsRpcResponse,
) -> Result<Vec<u8>, KmsWireError> {
    let mut payload = Zeroizing::new(Vec::new());
    let opcode = match resp {
        KmsRpcResponse::NonceIssued(issued) => {
            payload.extend_from_slice(&issued.nonce);
            payload.extend_from_slice(&issued.expires_at_ns.to_le_bytes());
            OP_RESP_NONCE_ISSUED
        }
        KmsRpcResponse::DeksReleased { envelopes } => {
            if envelopes.len() > MAX_KMS_LIST_LEN {
                return Err(KmsWireError::ListTooLarge {
                    count: envelopes.len(),
                    max: MAX_KMS_LIST_LEN,
                });
            }
            let count = u32::try_from(envelopes.len()).map_err(|_| KmsWireError::ListTooLarge {
                count: envelopes.len(),
                max: MAX_KMS_LIST_LEN,
            })?;
            payload.extend_from_slice(&count.to_le_bytes());
            for env in envelopes {
                payload.extend_from_slice(&env.enc);
                push_string(&mut payload, &env.tenant_id)?;
                push_string(&mut payload, &env.key_id)?;
                payload.extend_from_slice(&env.ciphertext);
            }
            OP_RESP_DEKS_RELEASED
        }
        KmsRpcResponse::Error { code } => {
            payload.push(*code as u8);
            OP_RESP_ERROR
        }
    };
    finalize_frame(opcode, request_id, &payload)
}

/// Decodes a complete [`KmsRpcResponse`] frame, rejecting trailing bytes.
pub fn decode_kms_response_frame(bytes: &[u8]) -> Result<(u64, KmsRpcResponse), KmsWireError> {
    let (opcode, request_id, payload) = split_complete_frame(bytes)?;
    let mut cur = ByteCursor::new(payload);
    let resp = match opcode {
        OP_RESP_NONCE_ISSUED => {
            let nonce = cur.read_exact::<NONCE_LEN>()?;
            let expires_at_ns = cur.read_u64_le()?;
            KmsRpcResponse::NonceIssued(IssuedNonce {
                nonce,
                expires_at_ns,
            })
        }
        OP_RESP_DEKS_RELEASED => {
            let count = cur.read_u32_le()? as usize;
            if count > MAX_KMS_LIST_LEN {
                return Err(KmsWireError::ListTooLarge {
                    count,
                    max: MAX_KMS_LIST_LEN,
                });
            }
            let mut envelopes = Vec::with_capacity(count);
            for _ in 0..count {
                let enc = cur.read_exact::<X25519_KEY_LEN>()?;
                let tenant_id = cur.read_string()?;
                let key_id = cur.read_string()?;
                let ciphertext = cur.read_exact::<{ DEK_LEN + HPKE_TAG_LEN }>()?;
                envelopes.push(HpkeDekEnvelope {
                    enc,
                    tenant_id,
                    key_id,
                    ciphertext,
                });
            }
            KmsRpcResponse::DeksReleased { envelopes }
        }
        OP_RESP_ERROR => {
            let code = KmsServerErrorCode::try_from(cur.read_u8()?)?;
            KmsRpcResponse::Error { code }
        }
        other => return Err(KmsWireError::UnknownOpcode(other)),
    };
    cur.finish()?;
    Ok((request_id, resp))
}

/// Derives the 32-byte RFC 8446 §7.5 KMS channel-binding exporter directly from
/// a server-side TLS 1.3 [`ExporterSecretSlot`], zeroizing the intermediate
/// master exporter secret copy.
pub fn derive_kms_server_exporter_from_slot(
    hash_suite: Tls13HashSuite,
    slot: &ExporterSecretSlot,
) -> Result<Zeroizing<[u8; TLS_EXPORTER_LEN]>, KmsWireError> {
    let (raw, len) = slot.read().ok_or(KmsWireError::MissingExporterSecret)?;
    let secret = Zeroizing::new(raw);
    let mut out = Zeroizing::new([0u8; TLS_EXPORTER_LEN]);
    derive_tls13_exporter(
        hash_suite,
        &secret[..len],
        KMS_TLS_EXPORTER_LABEL,
        Some(KMS_TLS_EXPORTER_CONTEXT),
        &mut *out,
    )
    .map_err(|_| KmsWireError::MissingExporterSecret)?;
    Ok(out)
}

// ============================================================================
// Streaming bounded frame decoder
// ============================================================================

/// Streaming bounded reassembler for length-prefixed KMS frames.
///
/// Validates the 20-byte header as soon as it arrives so an oversized
/// `payload_len` fails closed immediately without buffering or allocating.
/// Zeroizes buffered bytes on consume, clear, and `Drop`.
#[derive(Debug, Default)]
pub struct KmsFrameDecoder {
    buf: Vec<u8>,
}

impl KmsFrameDecoder {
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
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), KmsWireError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let new_len =
            self.buf
                .len()
                .checked_add(bytes.len())
                .ok_or(KmsWireError::PayloadTooLarge {
                    len: usize::MAX,
                    max: MAX_KMS_FRAME_PAYLOAD_LEN,
                })?;
        if new_len > MAX_KMS_FRAME_LEN {
            if self.buf.len() >= KMS_FRAME_HEADER_LEN {
                let (_, _, _) = parse_header(&self.buf)?;
            }
            self.clear();
            return Err(KmsWireError::PayloadTooLarge {
                len: new_len.saturating_sub(KMS_FRAME_HEADER_LEN),
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            });
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= KMS_FRAME_HEADER_LEN {
            if let Err(err) = parse_header(&self.buf) {
                self.clear();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Pops the next complete raw frame if all declared bytes have arrived.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, KmsWireError> {
        if self.buf.len() < KMS_FRAME_HEADER_LEN {
            return Ok(None);
        }
        let (_, _, payload_len) = match parse_header(&self.buf) {
            Ok(h) => h,
            Err(err) => {
                self.clear();
                return Err(err);
            }
        };
        let total_len = KMS_FRAME_HEADER_LEN + payload_len;
        if self.buf.len() < total_len {
            return Ok(None);
        }
        let frame = self.buf[..total_len].to_vec();
        self.buf[..total_len].zeroize();
        self.buf.drain(..total_len);
        Ok(Some(frame))
    }
}

impl Drop for KmsFrameDecoder {
    fn drop(&mut self) {
        self.clear();
    }
}

// ============================================================================
// Mock server-side adapter (`KmsConnState` + `KmsServerDispatcher`)
// ============================================================================

/// Per-TLS-connection nonce binding, replay, and rate-limit state tracked by
/// [`KmsServerDispatcher`].
#[derive(Clone, Debug)]
pub struct KmsConnState {
    pending_nonce: Option<IssuedNonce>,
    last_consumed_nonce: Option<[u8; NONCE_LEN]>,
    nonces_issued: u32,
    max_nonces: u32,
    last_request_id: u64,
    failed_closed: bool,
}

impl KmsConnState {
    /// Creates a new connection state with the given per-connection `GetNonce` cap.
    #[must_use]
    pub const fn new(max_nonces: u32) -> Self {
        Self {
            pending_nonce: None,
            last_consumed_nonce: None,
            nonces_issued: 0,
            max_nonces,
            last_request_id: 0,
            failed_closed: false,
        }
    }

    /// Returns `true` if a fail-closed violation occurred and the connection must close.
    #[must_use]
    pub const fn is_failed_closed(&self) -> bool {
        self.failed_closed
    }

    /// Returns the number of challenge nonces issued on this connection.
    #[must_use]
    pub const fn nonces_issued(&self) -> u32 {
        self.nonces_issued
    }

    /// Returns the highest strictly-increasing `request_id` accepted on this connection.
    #[must_use]
    pub const fn last_request_id(&self) -> u64 {
        self.last_request_id
    }
}

/// Action returned by [`KmsServerDispatcher::handle_frame`] to its TLS server loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsDispatchOutcome {
    /// Send the encoded response frame back to the client and keep the connection open.
    Reply(Vec<u8>),
    /// Send the encoded error frame and then tear down the TLS connection (fail-closed).
    CloseWithReply(Vec<u8>),
    /// Fatal framing violation; close the connection immediately without replying.
    CloseImmediately(KmsWireError),
}

/// **Mock/test server-side dispatcher** bridging canonical binary KMS frames to
/// [`MockKms`].
///
/// Kept accessible outside `#[cfg(test)]` so integration tests under `tests/`
/// can exercise the full `KmsTransportClient` -> TLS 1.3 -> server stack
/// without adding Cargo features. **Not** a production KMS server; uses
/// `TestEvidenceVerifier` (Ed25519 test evidence signatures only) until real
/// hardware attestation lands in `IT07`/`IT08`.
///
/// Enforces fail-closed checks:
/// - `request_id` must be non-zero and strictly increasing per connection.
/// - `GetNonce` issuance is rate-limited per connection.
/// - `pending_nonce` is bound per [`KmsConnState`], preventing cross-connection
///   nonce stealing/reuse.
/// - `server_tls_exporter` is supplied directly from the server side of the
///   live TLS 1.3 session (RFC 8446 §7.5), never from client-supplied fields.
/// - Any framing, nonce, evidence, exporter, PoP, grant, or release error
///   immediately fails closed.
pub struct KmsServerDispatcher {
    kms: MockKms,
    wire_verifier: Option<Box<dyn KmsWireEvidenceVerifier + Send + Sync>>,
    nonce_ttl_ns: u64,
    max_nonces_per_conn: u32,
}

impl KmsServerDispatcher {
    /// Creates a new mock dispatcher wrapping `kms` (`TestEd25519` verifier path).
    #[must_use]
    pub fn new(kms: MockKms) -> Self {
        Self {
            kms,
            wire_verifier: None,
            nonce_ttl_ns: DEFAULT_KMS_NONCE_TTL_NS,
            max_nonces_per_conn: DEFAULT_MAX_KMS_NONCES_PER_CONN,
        }
    }

    /// Creates a dispatcher that validates every `ReleaseDeks` / `ReleaseDeksWire`
    /// evidence envelope through `verifier` (e.g. [`crate::snp_evidence::SnpEvidenceVerifier`])
    /// before delegating nonce freshness, `REPORT_DATA` binding, PoP, placement
    /// grant checks, and RFC 9180 HPKE DEK sealing to `kms`.
    #[must_use]
    pub fn new_with_wire_verifier(
        kms: MockKms,
        verifier: Box<dyn KmsWireEvidenceVerifier + Send + Sync>,
    ) -> Self {
        Self {
            kms,
            wire_verifier: Some(verifier),
            nonce_ttl_ns: DEFAULT_KMS_NONCE_TTL_NS,
            max_nonces_per_conn: DEFAULT_MAX_KMS_NONCES_PER_CONN,
        }
    }

    /// Configures the challenge nonce TTL issued for `GetNonce` requests.
    #[must_use]
    pub const fn with_nonce_ttl_ns(mut self, ttl_ns: u64) -> Self {
        self.nonce_ttl_ns = ttl_ns;
        self
    }

    /// Configures the maximum `GetNonce` requests permitted per connection.
    #[must_use]
    pub const fn with_max_nonces_per_conn(mut self, max_nonces: u32) -> Self {
        self.max_nonces_per_conn = max_nonces;
        self
    }

    /// Creates a fresh [`KmsConnState`] honoring this dispatcher's rate limit.
    #[must_use]
    pub const fn new_conn_state(&self) -> KmsConnState {
        KmsConnState::new(self.max_nonces_per_conn)
    }

    /// Borrows the underlying [`MockKms`].
    #[must_use]
    pub const fn kms(&self) -> &MockKms {
        &self.kms
    }

    /// Mutably borrows the underlying [`MockKms`].
    pub fn kms_mut(&mut self) -> &mut MockKms {
        &mut self.kms
    }

    fn fail_close(
        conn: &mut KmsConnState,
        request_id: u64,
        code: KmsServerErrorCode,
    ) -> KmsDispatchOutcome {
        conn.failed_closed = true;
        conn.pending_nonce = None;
        let resp = KmsRpcResponse::Error { code };
        match encode_kms_response_frame(request_id, &resp) {
            Ok(bytes) => KmsDispatchOutcome::CloseWithReply(bytes),
            Err(err) => KmsDispatchOutcome::CloseImmediately(err),
        }
    }

    fn ok_reply(
        conn: &mut KmsConnState,
        request_id: u64,
        resp: &KmsRpcResponse,
    ) -> KmsDispatchOutcome {
        match encode_kms_response_frame(request_id, resp) {
            Ok(bytes) => KmsDispatchOutcome::Reply(bytes),
            Err(_) => Self::fail_close(conn, request_id, KmsServerErrorCode::InternalError),
        }
    }

    /// Processes one complete decoded request frame against `conn`.
    ///
    /// `server_tls_exporter` **must** come from the server side of the live TLS
    /// 1.3 connection (RFC 8446 §7.5), never from client-supplied fields.
    pub fn handle_frame<E: EntropySource + ?Sized>(
        &mut self,
        conn: &mut KmsConnState,
        frame_bytes: &[u8],
        server_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        entropy: &mut E,
        now_ns: u64,
    ) -> KmsDispatchOutcome {
        if conn.failed_closed {
            return KmsDispatchOutcome::CloseImmediately(KmsWireError::InvalidRequestId);
        }

        let (request_id, req) = match decode_kms_request_frame(frame_bytes) {
            Ok(pair) => pair,
            Err(err) => {
                conn.failed_closed = true;
                conn.pending_nonce = None;
                return KmsDispatchOutcome::CloseImmediately(err);
            }
        };
        if request_id <= conn.last_request_id {
            conn.failed_closed = true;
            conn.pending_nonce = None;
            return KmsDispatchOutcome::CloseImmediately(KmsWireError::InvalidRequestId);
        }
        conn.last_request_id = request_id;

        match req {
            KmsRpcRequest::GetNonce => {
                if conn.nonces_issued >= conn.max_nonces {
                    return Self::fail_close(conn, request_id, KmsServerErrorCode::RateLimited);
                }
                conn.nonces_issued = conn.nonces_issued.saturating_add(1);
                match self.kms.issue_nonce(entropy, now_ns, self.nonce_ttl_ns) {
                    Ok(issued) => {
                        conn.pending_nonce = Some(issued);
                        Self::ok_reply(conn, request_id, &KmsRpcResponse::NonceIssued(issued))
                    }
                    Err(err) => {
                        Self::fail_close(conn, request_id, KmsServerErrorCode::from_kms_error(&err))
                    }
                }
            }
            KmsRpcRequest::ReleaseDeks(release_req) => {
                if self.wire_verifier.is_some() {
                    let wire_req = WireReleaseDeksRequest {
                        evidence: KmsWireEvidence::TestEd25519(release_req.evidence),
                        hpke_pubkey: release_req.hpke_pubkey,
                        signing_pubkey: release_req.signing_pubkey,
                        nonce: release_req.nonce,
                        requested_tenant_ids: release_req.requested_tenant_ids,
                        pop_signature: release_req.pop_signature,
                        placement_grant: release_req.placement_grant,
                    };
                    return self.handle_wire_release(
                        conn,
                        request_id,
                        &wire_req,
                        server_tls_exporter,
                        entropy,
                        now_ns,
                    );
                }
                let Some(expected) = conn.pending_nonce.take() else {
                    let code = if conn.last_consumed_nonce == Some(release_req.nonce) {
                        KmsServerErrorCode::ReplayedNonce
                    } else {
                        KmsServerErrorCode::UnknownNonce
                    };
                    return Self::fail_close(conn, request_id, code);
                };
                if expected.nonce != release_req.nonce {
                    return Self::fail_close(conn, request_id, KmsServerErrorCode::UnknownNonce);
                }
                if now_ns >= expected.expires_at_ns {
                    return Self::fail_close(conn, request_id, KmsServerErrorCode::ExpiredNonce);
                }
                if let Err(code) =
                    validate_response_bounds(&self.kms, &release_req.requested_tenant_ids)
                {
                    return Self::fail_close(conn, request_id, code);
                }
                match self
                    .kms
                    .release_deks_hpke(&release_req, server_tls_exporter, now_ns, entropy)
                {
                    Ok(envelopes) => {
                        conn.last_consumed_nonce = Some(expected.nonce);
                        Self::ok_reply(
                            conn,
                            request_id,
                            &KmsRpcResponse::DeksReleased { envelopes },
                        )
                    }
                    Err(err) => {
                        Self::fail_close(conn, request_id, KmsServerErrorCode::from_kms_error(&err))
                    }
                }
            }
            KmsRpcRequest::ReleaseDeksWire(wire_req) => self.handle_wire_release(
                conn,
                request_id,
                &wire_req,
                server_tls_exporter,
                entropy,
                now_ns,
            ),
        }
    }

    fn handle_wire_release<E: EntropySource + ?Sized>(
        &mut self,
        conn: &mut KmsConnState,
        request_id: u64,
        wire_req: &WireReleaseDeksRequest,
        server_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        entropy: &mut E,
        now_ns: u64,
    ) -> KmsDispatchOutcome {
        let Some(verifier) = self.wire_verifier.as_ref() else {
            return Self::fail_close(conn, request_id, KmsServerErrorCode::EvidenceRejected);
        };
        let Some(expected) = conn.pending_nonce.take() else {
            let code = if conn.last_consumed_nonce == Some(wire_req.nonce) {
                KmsServerErrorCode::ReplayedNonce
            } else {
                KmsServerErrorCode::UnknownNonce
            };
            return Self::fail_close(conn, request_id, code);
        };
        if expected.nonce != wire_req.nonce {
            return Self::fail_close(conn, request_id, KmsServerErrorCode::UnknownNonce);
        }
        if now_ns >= expected.expires_at_ns {
            return Self::fail_close(conn, request_id, KmsServerErrorCode::ExpiredNonce);
        }
        if let Err(code) = validate_response_bounds(&self.kms, &wire_req.requested_tenant_ids) {
            return Self::fail_close(conn, request_id, code);
        }
        let attested_report_data = match verifier.verify_evidence(&wire_req.evidence) {
            Ok(rd) => rd,
            Err(err) => {
                let code = KmsServerErrorCode::from_kms_error(&KmsError::EvidenceRejected(err));
                return Self::fail_close(conn, request_id, code);
            }
        };
        match self.kms.release_deks_hpke_with_verified_report_data(
            &attested_report_data,
            &wire_req.hpke_pubkey,
            &wire_req.signing_pubkey,
            &wire_req.nonce,
            &wire_req.requested_tenant_ids,
            &wire_req.pop_signature,
            wire_req.placement_grant.as_ref(),
            server_tls_exporter,
            now_ns,
            entropy,
        ) {
            Ok(envelopes) => {
                conn.last_consumed_nonce = Some(expected.nonce);
                Self::ok_reply(
                    conn,
                    request_id,
                    &KmsRpcResponse::DeksReleased { envelopes },
                )
            }
            Err(err) => {
                Self::fail_close(conn, request_id, KmsServerErrorCode::from_kms_error(&err))
            }
        }
    }

    /// Convenience wrapper deriving `server_tls_exporter` directly from a live
    /// TLS 1.3 [`ExporterSecretSlot`] before dispatching `frame_bytes`.
    pub fn handle_frame_with_slot<E: EntropySource + ?Sized>(
        &mut self,
        conn: &mut KmsConnState,
        frame_bytes: &[u8],
        hash_suite: Tls13HashSuite,
        exporter_slot: &ExporterSecretSlot,
        entropy: &mut E,
        now_ns: u64,
    ) -> KmsDispatchOutcome {
        let exporter = match derive_kms_server_exporter_from_slot(hash_suite, exporter_slot) {
            Ok(exp) => exp,
            Err(err) => {
                conn.failed_closed = true;
                conn.pending_nonce = None;
                return KmsDispatchOutcome::CloseImmediately(err);
            }
        };
        self.handle_frame(conn, frame_bytes, &exporter, entropy, now_ns)
    }
}

// ============================================================================
// Client configuration & injected provider traits
// ============================================================================

/// Monotonic + wall-clock source consumed by [`KmsTransportClient`].
pub trait KmsClock {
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

/// Hardware (or test-fixture) evidence provider producing `P0KmsV1` evidence
/// for a validated [`AttestationReq`].
pub trait KmsEvidenceProvider {
    /// Requests attestation evidence covering `req`'s `REPORT_DATA`.
    fn attest(&mut self, req: &AttestationReq) -> Result<AttestationEvidence, KmsClientError>;
}

/// Wire-level evidence provider producing a typed [`KmsWireEvidence`] envelope
/// (`TestEd25519`, 1184-byte AMD SEV-SNP `ATTESTATION_REPORT`, or Intel TDX
/// DCAP Quote v4) for a validated [`AttestationReq`].
pub trait KmsWireEvidenceProvider {
    /// Requests typed wire attestation evidence covering `req`'s `REPORT_DATA`.
    fn attest_wire(&mut self, req: &AttestationReq) -> Result<KmsWireEvidence, KmsClientError>;
}

/// Pluggable wire-level evidence verifier invoked by [`KmsServerDispatcher`].
///
/// Implementations verify authenticity, launch measurement, TCB floor, and
/// policy attributes before `MockKms` checks nonce freshness, recomputes and
/// compares `REPORT_DATA`, verifies PoP and placement grant, and seals DEKs
/// under RFC 9180 HPKE.
pub trait KmsWireEvidenceVerifier {
    /// Verifies `evidence` and returns its attested 64-byte `REPORT_DATA`.
    ///
    /// Implementations must reject unexpected evidence kinds (e.g. an SEV-SNP
    /// verifier rejects `TestEd25519` and `TdxQuote`, and a TDX verifier rejects
    /// `TestEd25519` and `SevSnpReport` to prevent cross-TEE/software downgrade).
    fn verify_evidence(
        &self,
        evidence: &KmsWireEvidence,
    ) -> Result<[u8; REPORT_DATA_LEN], VerificationError>;
}

#[cfg(not(target_os = "none"))]
impl KmsWireEvidenceVerifier for crate::snp_evidence::SnpEvidenceVerifier {
    fn verify_evidence(
        &self,
        evidence: &KmsWireEvidence,
    ) -> Result<[u8; REPORT_DATA_LEN], VerificationError> {
        match evidence {
            KmsWireEvidence::SevSnpReport(report_bytes) => {
                let parsed = crate::snp_evidence::SnpAttestationReport::parse(report_bytes)
                    .map_err(|e| e.to_verification_error())?;
                self.verify(report_bytes, &parsed.report_data)
                    .map_err(|e| e.to_verification_error())?;
                Ok(parsed.report_data)
            }
            // Reject non-SNP evidence to prevent software or cross-TEE downgrade.
            KmsWireEvidence::TestEd25519(_) | KmsWireEvidence::TdxQuote(_) => {
                Err(VerificationError::InvalidEvidenceSignature)
            }
        }
    }
}

#[cfg(not(target_os = "none"))]
impl KmsWireEvidenceVerifier for crate::tdx_evidence::TdxEvidenceVerifier {
    fn verify_evidence(
        &self,
        evidence: &KmsWireEvidence,
    ) -> Result<[u8; REPORT_DATA_LEN], VerificationError> {
        match evidence {
            KmsWireEvidence::TdxQuote(quote_bytes) => {
                let parsed = crate::tdx_evidence::TdxQuoteV4::parse(quote_bytes)
                    .map_err(|e| e.to_verification_error())?;
                self.verify(quote_bytes, &parsed.report_data)
                    .map_err(|e| e.to_verification_error())?;
                Ok(parsed.report_data)
            }
            // Reject non-TDX evidence to prevent software or cross-TEE downgrade.
            KmsWireEvidence::TestEd25519(_) | KmsWireEvidence::SevSnpReport(_) => {
                Err(VerificationError::InvalidEvidenceSignature)
            }
        }
    }
}

/// Validated configuration for [`KmsTransportClient`].
#[derive(Clone, Debug)]
pub struct KmsTransportConfig {
    /// DNS name or IP literal validated against the KMS TLS certificate SAN.
    pub server_name: String,
    /// KMS IPv4 address.
    pub remote_ipv4: [u8; 4],
    /// KMS TCP port.
    pub remote_port: u16,
    /// Maximum monotonic time per handshake or RPC operation, in nanoseconds.
    pub rpc_timeout_ns: u64,
    /// Hard cap on `P0NetEndpoint::poll` iterations per synchronous step.
    pub max_poll_steps: usize,
    /// Fallback wait hint passed to [`KmsClock::wait_ns`] when the endpoint
    /// reports no poll delay, in nanoseconds.
    pub poll_step_ns: u64,
    max_poll_steps_explicit: bool,
}

impl KmsTransportConfig {
    /// Builds a configuration with safe defaults.
    pub fn new(
        server_name: String,
        remote_ipv4: [u8; 4],
        remote_port: u16,
    ) -> Result<Self, KmsTransportError> {
        let cfg = Self {
            server_name,
            remote_ipv4,
            remote_port,
            rpc_timeout_ns: DEFAULT_KMS_RPC_TIMEOUT_NS,
            max_poll_steps: DEFAULT_KMS_MAX_POLL_STEPS,
            poll_step_ns: DEFAULT_KMS_POLL_STEP_NS,
            max_poll_steps_explicit: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overrides the per-RPC timeout in nanoseconds.
    pub fn with_rpc_timeout_ns(mut self, timeout_ns: u64) -> Result<Self, KmsTransportError> {
        self.rpc_timeout_ns = timeout_ns;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the maximum poll iterations per synchronous RPC.
    pub fn with_max_poll_steps(mut self, max_steps: usize) -> Result<Self, KmsTransportError> {
        self.max_poll_steps = max_steps;
        self.max_poll_steps_explicit = true;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the fallback idle wait hint in nanoseconds.
    pub fn with_poll_step_ns(mut self, step_ns: u64) -> Result<Self, KmsTransportError> {
        self.poll_step_ns = step_ns;
        self.validate()?;
        Ok(self)
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> Result<(), KmsTransportError> {
        if self.server_name.is_empty() {
            return Err(KmsTransportError::InvalidConfig(
                "server_name must not be empty",
            ));
        }
        if self.remote_port == 0 {
            return Err(KmsTransportError::InvalidConfig(
                "remote_port must be non-zero",
            ));
        }
        if self.rpc_timeout_ns == 0 {
            return Err(KmsTransportError::InvalidConfig(
                "rpc_timeout_ns must be non-zero",
            ));
        }
        if self.max_poll_steps == 0 {
            return Err(KmsTransportError::InvalidConfig(
                "max_poll_steps must be non-zero",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// KmsTransportClient
// ============================================================================

struct ActiveKmsConn {
    net_session_id: P0SessionId,
    next_request_id: u64,
}

/// Networked KMS session client over `IO14`'s [`P0NetEndpoint`] TLS 1.3 stack
/// with live RFC 8446 §7.5 exporter binding.
///
/// Every failure that indicates transport corruption, unexpected framing,
/// trailing bytes, pre-buffered or premature reply, `request_id` mismatch,
/// unexpected opcode, server error, timeout, or EOF immediately aborts the
/// TLS session and zeroizes buffered plaintext and secrets (fail-closed).
pub struct KmsTransportClient<T: P0NetTransport, C: KmsClock> {
    config: KmsTransportConfig,
    endpoint: P0NetEndpoint<T>,
    tls_config: P0TlsConfig,
    clock: C,
    active: Option<ActiveKmsConn>,
    decoder: KmsFrameDecoder,
    last_polled_ns: u64,
}

impl<T: P0NetTransport, C: KmsClock> KmsTransportClient<T, C> {
    /// Creates a new disconnected [`KmsTransportClient`].
    pub fn new(
        config: KmsTransportConfig,
        endpoint: P0NetEndpoint<T>,
        tls_config: P0TlsConfig,
        clock: C,
    ) -> Result<Self, KmsTransportError> {
        config.validate()?;
        Ok(Self {
            config,
            endpoint,
            tls_config,
            clock,
            active: None,
            decoder: KmsFrameDecoder::new(),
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

    /// Returns `true` if a TLS 1.3 connection is currently open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.active.is_some()
    }

    /// Gracefully closes any active TLS session (sending `close_notify` and
    /// polling briefly for TCP drain before removing the slot) and zeroizes
    /// buffered plaintext.
    pub fn close(&mut self) {
        if let Some(active) = self.active.take() {
            self.close_session(active.net_session_id);
        } else {
            self.decoder.clear();
        }
    }

    fn close_session(&mut self, net_session_id: P0SessionId) {
        self.active = None;
        self.decoder.clear();
        if self.endpoint.close(net_session_id).is_ok() {
            let close_start_ns = self.monotonic_now_ns();
            let close_budget_ns = self.config.rpc_timeout_ns.min(MAX_KMS_CLOSE_TIMEOUT_NS);
            for _ in 0..MAX_KMS_CLOSE_POLL_STEPS {
                match self.endpoint.session_state(net_session_id) {
                    Ok(P0SessionState::Closed | P0SessionState::Failed(_)) | Err(_) => break,
                    Ok(_) => {}
                }
                let Ok((now_ns, made_progress, suggested_delay)) = self.poll_once() else {
                    break;
                };
                let elapsed = now_ns.saturating_sub(close_start_ns);
                if elapsed >= close_budget_ns {
                    break;
                }
                if !made_progress {
                    let rem = close_budget_ns.saturating_sub(elapsed);
                    let hint = suggested_delay.unwrap_or(self.config.poll_step_ns);
                    if hint > 0 {
                        self.clock.wait_ns(hint.min(rem).min(MAX_KMS_WAIT_SLICE_NS));
                    }
                }
            }
        }
        let _ = self.endpoint.remove_session(net_session_id);
    }

    fn monotonic_now_ns(&mut self) -> u64 {
        let wall_ns = self.clock.now_ns();
        let now_ns = wall_ns.max(self.last_polled_ns);
        self.last_polled_ns = now_ns;
        now_ns
    }

    fn poll_once(&mut self) -> Result<(u64, bool, Option<u64>), KmsTransportError> {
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
        let step_floor = self.config.poll_step_ns.clamp(1_000, MAX_KMS_WAIT_SLICE_NS);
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
            self.clock.wait_ns(hint.min(rem).min(MAX_KMS_WAIT_SLICE_NS));
        }
    }

    fn send_all_and_recv_frame(
        &mut self,
        net_session_id: P0SessionId,
        request_id: u64,
        frame: &[u8],
        start_ns: u64,
    ) -> Result<KmsRpcResponse, KmsTransportError> {
        if self.monotonic_now_ns().saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
            self.close_session(net_session_id);
            return Err(KmsTransportError::RpcTimeout);
        }

        if self.decoder.buffered_len() != 0 {
            let extra = self.decoder.buffered_len();
            self.close_session(net_session_id);
            return Err(KmsTransportError::Wire(KmsWireError::TrailingBytes {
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
                return Err(KmsTransportError::ConnectionClosed);
            }
            Ok(n) => {
                read_buf[..n].zeroize();
                self.close_session(net_session_id);
                return Err(KmsTransportError::UnexpectedEarlyReply);
            }
            Err(P0NetError::WouldBlock) => {}
            Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::ConnectionClosed);
            }
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Net(err));
            }
        }

        loop {
            if steps >= max_steps {
                self.close_session(net_session_id);
                return Err(KmsTransportError::PollLimitExceeded);
            }
            steps += 1;

            while written < frame.len() {
                match self
                    .endpoint
                    .write_plaintext(net_session_id, &frame[written..])
                {
                    Ok(n) => written += n,
                    Err(P0NetError::WouldBlock) => break,
                    Err(err) => {
                        self.close_session(net_session_id);
                        return Err(KmsTransportError::Net(err));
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
                return Err(KmsTransportError::RpcTimeout);
            }

            loop {
                match self.endpoint.read_plaintext(net_session_id, &mut read_buf) {
                    Ok(0) => {
                        self.close_session(net_session_id);
                        return Err(KmsTransportError::ConnectionClosed);
                    }
                    Ok(n) => {
                        if written < frame.len() {
                            read_buf[..n].zeroize();
                            self.close_session(net_session_id);
                            return Err(KmsTransportError::UnexpectedEarlyReply);
                        }
                        if let Err(err) = self.decoder.push(&read_buf[..n]) {
                            read_buf[..n].zeroize();
                            self.close_session(net_session_id);
                            return Err(KmsTransportError::Wire(err));
                        }
                        read_buf[..n].zeroize();
                        match self.decoder.next_frame() {
                            Ok(Some(resp_bytes)) => {
                                let resp_bytes = Zeroizing::new(resp_bytes);
                                if self.decoder.buffered_len() != 0 {
                                    let extra = self.decoder.buffered_len();
                                    self.close_session(net_session_id);
                                    return Err(KmsTransportError::Wire(
                                        KmsWireError::TrailingBytes { extra },
                                    ));
                                }
                                let (resp_id, resp) = match decode_kms_response_frame(&resp_bytes) {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        self.close_session(net_session_id);
                                        return Err(KmsTransportError::Wire(err));
                                    }
                                };
                                if resp_id != request_id {
                                    self.close_session(net_session_id);
                                    return Err(KmsTransportError::ResponseIdMismatch {
                                        expected: request_id,
                                        actual: resp_id,
                                    });
                                }
                                return Ok(resp);
                            }
                            Ok(None) => {}
                            Err(err) => {
                                self.close_session(net_session_id);
                                return Err(KmsTransportError::Wire(err));
                            }
                        }
                    }
                    Err(P0NetError::WouldBlock) => break,
                    Err(P0NetError::PeerClosedWithoutCloseNotify) => {
                        self.close_session(net_session_id);
                        return Err(KmsTransportError::ConnectionClosed);
                    }
                    Err(err) => {
                        self.close_session(net_session_id);
                        return Err(KmsTransportError::Net(err));
                    }
                }
            }

            let post_ns = self.monotonic_now_ns();
            if post_ns.saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
                self.close_session(net_session_id);
                return Err(KmsTransportError::RpcTimeout);
            }
            self.idle_before_next_poll(start_ns, post_ns, made_progress, suggested_delay);
        }
    }

    fn connect_tls_deadline(&mut self, start_ns: u64) -> Result<P0SessionId, KmsTransportError> {
        self.close();
        let unix_secs = self.clock.now_unix_secs();
        let net_session_id = self.endpoint.connect_tls(
            &self.config.server_name,
            self.config.remote_ipv4,
            self.config.remote_port,
            &self.tls_config,
            unix_secs,
        )?;

        let mut steps = 0usize;
        let max_steps = self.effective_max_poll_steps();
        loop {
            if steps >= max_steps {
                self.close_session(net_session_id);
                return Err(KmsTransportError::PollLimitExceeded);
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
                return Err(KmsTransportError::RpcTimeout);
            }
            match self.endpoint.is_handshake_complete(net_session_id) {
                Ok(true) => {
                    self.active = Some(ActiveKmsConn {
                        net_session_id,
                        next_request_id: 1,
                    });
                    return Ok(net_session_id);
                }
                Ok(false) => {
                    self.idle_before_next_poll(start_ns, now_ns, made_progress, suggested_delay)
                }
                Err(err) => {
                    self.close_session(net_session_id);
                    return Err(KmsTransportError::Net(err));
                }
            }
        }
    }

    fn take_next_request_id(&mut self) -> Result<(P0SessionId, u64), KmsTransportError> {
        let active = self
            .active
            .as_mut()
            .ok_or(KmsTransportError::NotConnected)?;
        let id = active.next_request_id;
        active.next_request_id = id
            .checked_add(1)
            .ok_or(KmsTransportError::RequestIdExhausted)?;
        Ok((active.net_session_id, id))
    }

    fn request_nonce_with_deadline(
        &mut self,
        start_ns: u64,
    ) -> Result<(P0SessionId, IssuedNonce), KmsTransportError> {
        let (net_session_id, req_id) = self.take_next_request_id()?;
        let frame = Zeroizing::new(encode_kms_request_frame(req_id, &KmsRpcRequest::GetNonce)?);
        let resp = self.send_all_and_recv_frame(net_session_id, req_id, &frame, start_ns)?;
        match resp {
            KmsRpcResponse::NonceIssued(issued) => {
                if issued.expires_at_ns == 0 {
                    self.close_session(net_session_id);
                    return Err(KmsTransportError::InvalidResponse(
                        "nonce expires_at_ns must be non-zero",
                    ));
                }
                if is_all_zero_nonce(&issued.nonce) {
                    self.close_session(net_session_id);
                    return Err(KmsTransportError::InvalidResponse(
                        "nonce must not be all-zero",
                    ));
                }
                Ok((net_session_id, issued))
            }
            KmsRpcResponse::Error { code } => {
                self.close_session(net_session_id);
                Err(KmsTransportError::ServerError(code))
            }
            other => {
                self.close_session(net_session_id);
                Err(KmsTransportError::UnexpectedResponseKind {
                    expected: "NonceIssued",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Opens a fresh TLS 1.3 connection to the KMS and requests a fresh challenge nonce.
    ///
    /// Leaves the TLS connection open so callers can drive low-level
    /// [`KmsClient::start_session_from_endpoint`] / release flows or tests.
    pub fn connect_and_get_nonce(
        &mut self,
    ) -> Result<(P0SessionId, IssuedNonce), KmsTransportError> {
        let start_ns = self.monotonic_now_ns();
        let _ = self.connect_tls_deadline(start_ns)?;
        self.request_nonce_with_deadline(start_ns)
    }

    /// Sends a built [`ReleaseDeksRequest`] over the active TLS 1.3 connection
    /// and returns the released [`HpkeDekEnvelope`]s.
    ///
    /// Fails closed (closing and zeroizing the session) on any transport,
    /// framing, protocol, or server error.
    pub fn send_release_deks(
        &mut self,
        request: ReleaseDeksRequest,
    ) -> Result<Vec<HpkeDekEnvelope>, KmsTransportError> {
        let start_ns = self.monotonic_now_ns();
        self.send_release_deks_with_deadline(request, start_ns)
    }

    fn send_release_deks_with_deadline(
        &mut self,
        request: ReleaseDeksRequest,
        start_ns: u64,
    ) -> Result<Vec<HpkeDekEnvelope>, KmsTransportError> {
        self.send_rpc_release_with_deadline(KmsRpcRequest::ReleaseDeks(Box::new(request)), start_ns)
    }

    fn send_rpc_release_with_deadline(
        &mut self,
        request: KmsRpcRequest,
        start_ns: u64,
    ) -> Result<Vec<HpkeDekEnvelope>, KmsTransportError> {
        let (net_session_id, req_id) = self.take_next_request_id()?;
        let frame = Zeroizing::new(
            encode_kms_request_frame(req_id, &request)
                .inspect_err(|_| self.close_session(net_session_id))?,
        );
        let resp = self.send_all_and_recv_frame(net_session_id, req_id, &frame, start_ns)?;
        match resp {
            KmsRpcResponse::DeksReleased { envelopes } => Ok(envelopes),
            KmsRpcResponse::Error { code } => {
                self.close_session(net_session_id);
                Err(KmsTransportError::ServerError(code))
            }
            other => {
                self.close_session(net_session_id);
                Err(KmsTransportError::UnexpectedResponseKind {
                    expected: "DeksReleased",
                    actual: other.opcode(),
                })
            }
        }
    }

    /// Runs the full attested DEK release flow over a fresh TLS 1.3 session:
    /// `connect_tls` -> `GetNonce` -> [`KmsClient::start_session_from_endpoint`]
    /// (live exporter) -> `evidence_provider.attest` (zeroizing exporter copy)
    /// -> `build_release_request` -> `ReleaseDeks` -> atomic
    /// [`crate::KmsSession::unwrap_into_table`] into `table` -> fail-closed teardown.
    pub fn fetch_and_install_deks<P: KmsEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsTransportError> {
        self.fetch_deks_inner(
            identity,
            evidence_provider,
            requested_tenant_ids,
            placement_grant,
            table,
            false,
        )
    }

    /// Same as [`Self::fetch_and_install_deks`], except it atomically rotates
    /// active tenant DEKs via [`crate::KmsSession::rotate_into_table`], retiring
    /// superseded `key_id`s in memory and zeroizing old key material.
    pub fn fetch_and_rotate_deks<P: KmsEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsTransportError> {
        self.fetch_deks_inner(
            identity,
            evidence_provider,
            requested_tenant_ids,
            placement_grant,
            table,
            true,
        )
    }

    /// Runs the full attested DEK release flow over TLS 1.3 using a wire-level
    /// [`KmsWireEvidenceProvider`] (e.g. AMD SEV-SNP 1184-byte reports).
    pub fn fetch_and_install_deks_wire<P: KmsWireEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsTransportError> {
        self.fetch_deks_wire_inner(
            identity,
            evidence_provider,
            requested_tenant_ids,
            placement_grant,
            table,
            false,
        )
    }

    /// Same as [`Self::fetch_and_install_deks_wire`], rotating active tenant DEKs.
    pub fn fetch_and_rotate_deks_wire<P: KmsWireEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
    ) -> Result<usize, KmsTransportError> {
        self.fetch_deks_wire_inner(
            identity,
            evidence_provider,
            requested_tenant_ids,
            placement_grant,
            table,
            true,
        )
    }

    fn fetch_deks_inner<P: KmsEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
        allow_rotation: bool,
    ) -> Result<usize, KmsTransportError> {
        if table.is_halted() {
            return Err(KmsTransportError::Client(KmsClientError::TableHalted));
        }
        validate_release_request_bounds_with_evidence_len(
            ENCODED_EVIDENCE_ENVELOPE_LEN,
            &requested_tenant_ids,
            placement_grant.as_ref(),
        )?;

        let start_ns = self.monotonic_now_ns();
        let net_session_id = self.connect_tls_deadline(start_ns)?;
        let (_, issued) = self.request_nonce_with_deadline(start_ns)?;

        // Extract RFC 8446 §7.5 exporter directly from the live TLS 1.3 session.
        let mut kms_session = match KmsClient::new(identity).start_session_from_endpoint(
            &self.endpoint,
            net_session_id,
            issued.nonce,
        ) {
            Ok(session) => session,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        let mut attest_req = match kms_session.build_attestation_req() {
            Ok(req) => req,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };
        let evidence_res = evidence_provider.attest(&attest_req);
        // Zeroize exporter bytes from the transient ABI request immediately.
        attest_req.tls_exporter.zeroize();
        let evidence = match evidence_res {
            Ok(ev) => ev,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        // Check deadline immediately after attest() returns before building/sending ReleaseDeks.
        if self.monotonic_now_ns().saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
            self.close_session(net_session_id);
            return Err(KmsTransportError::RpcTimeout);
        }

        let release_req = match kms_session.build_release_request(
            evidence,
            requested_tenant_ids,
            placement_grant,
        ) {
            Ok(req) => req,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        let envelopes = self.send_release_deks_with_deadline(release_req, start_ns)?;

        // Tear down TLS session and zeroize transport buffers once response arrives
        // (or on any error below); kms_session drops and zeroizes tls_exporter.
        self.close_session(net_session_id);

        let installed = if allow_rotation {
            kms_session.rotate_into_table(&envelopes, table)?
        } else {
            kms_session.unwrap_into_table(&envelopes, table)?
        };
        Ok(installed)
    }

    fn fetch_deks_wire_inner<P: KmsWireEvidenceProvider + ?Sized>(
        &mut self,
        identity: &BootIdentity,
        evidence_provider: &mut P,
        requested_tenant_ids: Vec<String>,
        placement_grant: Option<PlacementGrant>,
        table: &mut TenantDekTable,
        allow_rotation: bool,
    ) -> Result<usize, KmsTransportError> {
        if table.is_halted() {
            return Err(KmsTransportError::Client(KmsClientError::TableHalted));
        }
        validate_release_request_bounds_with_evidence_len(
            ENCODED_EVIDENCE_ENVELOPE_LEN.min(ENCODED_TDX_MIN_EVIDENCE_ENVELOPE_LEN),
            &requested_tenant_ids,
            placement_grant.as_ref(),
        )?;

        let start_ns = self.monotonic_now_ns();
        let net_session_id = self.connect_tls_deadline(start_ns)?;
        let (_, issued) = self.request_nonce_with_deadline(start_ns)?;

        let mut kms_session = match KmsClient::new(identity).start_session_from_endpoint(
            &self.endpoint,
            net_session_id,
            issued.nonce,
        ) {
            Ok(session) => session,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        let mut attest_req = match kms_session.build_attestation_req() {
            Ok(req) => req,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };
        let evidence_res = evidence_provider.attest_wire(&attest_req);
        attest_req.tls_exporter.zeroize();
        let evidence = match evidence_res {
            Ok(ev) => ev,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        if self.monotonic_now_ns().saturating_sub(start_ns) >= self.config.rpc_timeout_ns {
            self.close_session(net_session_id);
            return Err(KmsTransportError::RpcTimeout);
        }

        let evidence_wire_len = match evidence.wire_len() {
            Ok(n) => n,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Wire(err));
            }
        };
        if let Err(err) = validate_release_request_bounds_with_evidence_len(
            evidence_wire_len,
            &requested_tenant_ids,
            placement_grant.as_ref(),
        ) {
            self.close_session(net_session_id);
            return Err(err);
        }

        let report_data = match evidence.report_data() {
            Ok(rd) => rd,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Wire(err));
            }
        };

        let (hpke_pubkey, signing_pubkey, pop_signature) = match kms_session
            .sign_release_for_report_data(&report_data, requested_tenant_ids.clone())
        {
            Ok(triple) => triple,
            Err(err) => {
                self.close_session(net_session_id);
                return Err(KmsTransportError::Client(err));
            }
        };

        let rpc_req = match evidence {
            KmsWireEvidence::TestEd25519(ev) => {
                KmsRpcRequest::ReleaseDeks(Box::new(ReleaseDeksRequest {
                    evidence: ev,
                    hpke_pubkey,
                    signing_pubkey,
                    nonce: issued.nonce,
                    requested_tenant_ids,
                    pop_signature,
                    placement_grant,
                }))
            }
            ev @ (KmsWireEvidence::SevSnpReport(_) | KmsWireEvidence::TdxQuote(_)) => {
                KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                    evidence: ev,
                    hpke_pubkey,
                    signing_pubkey,
                    nonce: issued.nonce,
                    requested_tenant_ids,
                    pop_signature,
                    placement_grant,
                }))
            }
        };

        let envelopes = self.send_rpc_release_with_deadline(rpc_req, start_ns)?;
        self.close_session(net_session_id);

        let installed = if allow_rotation {
            kms_session.rotate_into_table(&envelopes, table)?
        } else {
            kms_session.unwrap_into_table(&envelopes, table)?
        };
        Ok(installed)
    }
}

impl<T: P0NetTransport, C: KmsClock> Drop for KmsTransportClient<T, C> {
    fn drop(&mut self) {
        self.close();
    }
}

fn string_list_wire_len(items: &[String]) -> Result<usize, KmsWireError> {
    if items.len() > MAX_KMS_LIST_LEN {
        return Err(KmsWireError::ListTooLarge {
            count: items.len(),
            max: MAX_KMS_LIST_LEN,
        });
    }
    let mut total = 4usize;
    for s in items {
        if s.len() > MAX_KMS_ID_LEN {
            return Err(KmsWireError::IdentifierTooLong {
                len: s.len(),
                max: MAX_KMS_ID_LEN,
            });
        }
        total = total
            .checked_add(4)
            .and_then(|n| n.checked_add(s.len()))
            .ok_or(KmsWireError::PayloadTooLarge {
                len: usize::MAX,
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            })?;
    }
    Ok(total)
}

fn validate_release_request_bounds_with_evidence_len(
    evidence_envelope_len: usize,
    tenants: &[String],
    placement_grant: Option<&PlacementGrant>,
) -> Result<(), KmsTransportError> {
    if tenants.is_empty() {
        return Err(KmsTransportError::Client(
            KmsClientError::EmptyTenantRequest,
        ));
    }
    let req_tenants_len = string_list_wire_len(tenants)?;
    let mut seen = BTreeSet::new();
    for tenant in tenants {
        if tenant.is_empty() {
            return Err(KmsTransportError::Client(KmsClientError::InvalidIdentifier));
        }
        if !seen.insert(tenant.as_str()) {
            return Err(KmsTransportError::Client(KmsClientError::DuplicateTenant));
        }
    }

    // Exact encoded payload size for KmsRpcRequest::ReleaseDeks / ReleaseDeksWire
    // so oversized requests fail closed before opening TCP/TLS or consuming a KMS nonce.
    let mut payload_len = evidence_envelope_len
        .checked_add(X25519_KEY_LEN)
        .and_then(|n| n.checked_add(ED25519_PUBKEY_LEN))
        .and_then(|n| n.checked_add(NONCE_LEN))
        .and_then(|n| n.checked_add(req_tenants_len))
        .and_then(|n| n.checked_add(ED25519_SIGNATURE_LEN))
        .and_then(|n| n.checked_add(1)) // Option tag
        .ok_or(KmsWireError::PayloadTooLarge {
            len: usize::MAX,
            max: MAX_KMS_FRAME_PAYLOAD_LEN,
        })?;

    if let Some(grant) = placement_grant {
        let g_tenants_len = string_list_wire_len(&grant.tenant_ids)?;
        let g_agents_len = string_list_wire_len(&grant.agent_ids)?;
        let grant_len = GRANT_ID_LEN
            .checked_add(g_tenants_len)
            .and_then(|n| n.checked_add(g_agents_len))
            .and_then(|n| n.checked_add(X25519_KEY_LEN))
            .and_then(|n| n.checked_add(ED25519_PUBKEY_LEN))
            .and_then(|n| n.checked_add(16)) // issued_at_ns + expires_at_ns
            .and_then(|n| n.checked_add(ED25519_SIGNATURE_LEN))
            .ok_or(KmsWireError::PayloadTooLarge {
                len: usize::MAX,
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            })?;
        payload_len = payload_len
            .checked_add(grant_len)
            .ok_or(KmsWireError::PayloadTooLarge {
                len: usize::MAX,
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            })?;
    }

    if payload_len > MAX_KMS_FRAME_PAYLOAD_LEN {
        return Err(KmsTransportError::Wire(KmsWireError::PayloadTooLarge {
            len: payload_len,
            max: MAX_KMS_FRAME_PAYLOAD_LEN,
        }));
    }
    Ok(())
}

/// Validates that the encoded `DeksReleased` response will satisfy wire bounds
/// **before** `MockKms` seals any DEK with HPKE.
fn validate_response_bounds(
    kms: &MockKms,
    requested_tenant_ids: &[String],
) -> Result<(), KmsServerErrorCode> {
    if requested_tenant_ids.len() > MAX_KMS_LIST_LEN {
        return Err(KmsServerErrorCode::InternalError);
    }
    let mut total = 4usize; // envelope count
    for tenant_id in requested_tenant_ids {
        if tenant_id.len() > MAX_KMS_ID_LEN {
            return Err(KmsServerErrorCode::InvalidRequest);
        }
        if let Some(key_id) = kms.tenant_key_id(tenant_id) {
            if key_id.len() > MAX_KMS_ID_LEN {
                return Err(KmsServerErrorCode::InternalError);
            }
            let entry_len = X25519_KEY_LEN
                .checked_add(4)
                .and_then(|n| n.checked_add(tenant_id.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(key_id.len()))
                .and_then(|n| n.checked_add(DEK_LEN + HPKE_TAG_LEN))
                .ok_or(KmsServerErrorCode::InternalError)?;
            total = total
                .checked_add(entry_len)
                .ok_or(KmsServerErrorCode::InternalError)?;
            if total > MAX_KMS_FRAME_PAYLOAD_LEN {
                return Err(KmsServerErrorCode::InternalError);
            }
        }
    }
    Ok(())
}

fn is_all_zero_nonce(nonce: &[u8; NONCE_LEN]) -> bool {
    let mut acc = 0u8;
    for &b in nonce {
        acc |= b;
    }
    acc == 0
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        EvidencePolicy, IdentityError, TestEvidenceSigner, TestEvidenceVerifier,
    };
    use crate::mock_kms::CoordinatorGrantSigner;
    use alloc::string::ToString;

    struct DummyRng(u8);
    impl EntropySource for DummyRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1).max(1);
            }
            Ok(())
        }
    }

    fn make_mock_kms(
        policy_tag: AttestationProtocolTag,
    ) -> (MockKms, TestEvidenceSigner, CoordinatorGrantSigner) {
        let mut rng = DummyRng(0x11);
        let ev_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let policy = EvidencePolicy {
            expected_domain_tag: policy_tag,
            expected_launch_digest: [0x55; LAUNCH_DIGEST_LEN],
            min_tcb_version: 5,
        };
        let verifier = TestEvidenceVerifier::new(*ev_signer.public_key(), policy).unwrap();
        let kms = MockKms::new(verifier, *grant_signer.public_key()).unwrap();
        (kms, ev_signer, grant_signer)
    }

    #[test]
    fn assert_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<KmsWireError>();
        check::<KmsServerErrorCode>();
        check::<KmsTransportError>();
        check::<KmsRpcRequest>();
        check::<KmsRpcResponse>();
        check::<KmsFrameDecoder>();
        check::<KmsConnState>();
        check::<KmsDispatchOutcome>();
        check::<KmsServerDispatcher>();
        check::<KmsTransportConfig>();
    }

    #[test]
    fn wire_golden_get_nonce_and_error_frames() {
        let req_frame = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        assert_eq!(
            req_frame,
            vec![
                b'P', b'0', b'K', b'M', // magic
                1,    // version
                0x01, // OP_REQ_GET_NONCE
                0, 0, // flags
                1, 0, 0, 0, 0, 0, 0, 0, // request_id = 1
                0, 0, 0, 0, // payload_len = 0
            ]
        );
        let (id, decoded) = decode_kms_request_frame(&req_frame).unwrap();
        assert_eq!(id, 1);
        assert_eq!(decoded, KmsRpcRequest::GetNonce);

        let err_frame = encode_kms_response_frame(
            7,
            &KmsRpcResponse::Error {
                code: KmsServerErrorCode::ReportDataMismatch,
            },
        )
        .unwrap();
        assert_eq!(
            err_frame,
            vec![
                b'P', b'0', b'K', b'M', // magic
                1,    // version
                0x83, // OP_RESP_ERROR
                0, 0, // flags
                7, 0, 0, 0, 0, 0, 0, 0, // request_id = 7
                1, 0, 0, 0, // payload_len = 1
                9, // ReportDataMismatch
            ]
        );
        let (id, resp) = decode_kms_response_frame(&err_frame).unwrap();
        assert_eq!(id, 7);
        assert_eq!(
            resp,
            KmsRpcResponse::Error {
                code: KmsServerErrorCode::ReportDataMismatch
            }
        );
    }

    #[test]
    fn wire_roundtrip_release_and_envelopes() {
        let mut rng = DummyRng(0x33);
        let ev_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let evidence = ev_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                [0xAA; LAUNCH_DIGEST_LEN],
                10,
                false,
                false,
                [0xBB; REPORT_DATA_LEN],
            )
            .unwrap();
        let grant = grant_signer
            .sign_grant(
                [0x12; GRANT_ID_LEN],
                vec!["tenant-a".to_string(), "tenant-b".to_string()],
                vec!["agent-1".to_string()],
                [0x34; X25519_KEY_LEN],
                [0x56; ED25519_PUBKEY_LEN],
                100,
                200,
            )
            .unwrap();
        let req = KmsRpcRequest::ReleaseDeks(Box::new(ReleaseDeksRequest {
            evidence,
            hpke_pubkey: [0x34; X25519_KEY_LEN],
            signing_pubkey: [0x56; ED25519_PUBKEY_LEN],
            nonce: [0x78; NONCE_LEN],
            requested_tenant_ids: vec!["tenant-a".to_string()],
            pop_signature: [0x9A; ED25519_SIGNATURE_LEN],
            placement_grant: Some(grant),
        }));
        let encoded = encode_kms_request_frame(2, &req).unwrap();
        let (id, decoded) = decode_kms_request_frame(&encoded).unwrap();
        assert_eq!(id, 2);
        assert_eq!(decoded, req);

        let resp = KmsRpcResponse::DeksReleased {
            envelopes: vec![HpkeDekEnvelope {
                enc: [0xEF; X25519_KEY_LEN],
                tenant_id: "tenant-a".to_string(),
                key_id: "dek-v1".to_string(),
                ciphertext: [0x44; DEK_LEN + HPKE_TAG_LEN],
            }],
        };
        let encoded_resp = encode_kms_response_frame(2, &resp).unwrap();
        let (id, decoded_resp) = decode_kms_response_frame(&encoded_resp).unwrap();
        assert_eq!(id, 2);
        assert_eq!(decoded_resp, resp);
    }

    #[test]
    fn wire_rejects_bad_header_trailing_and_oversized() {
        // Zero request_id
        assert_eq!(
            encode_kms_request_frame(0, &KmsRpcRequest::GetNonce),
            Err(KmsWireError::InvalidRequestId)
        );

        let mut bad = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        // Outer trailing byte
        bad.push(0x00);
        assert_eq!(
            decode_kms_request_frame(&bad),
            Err(KmsWireError::TrailingBytes { extra: 1 })
        );

        // Inner trailing byte inside declared payload_len
        let inner = vec![
            b'P', b'0', b'K', b'M', 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0xFF,
        ];
        assert_eq!(
            decode_kms_request_frame(&inner),
            Err(KmsWireError::TrailingBytes { extra: 1 })
        );

        // Bad magic
        let mut magic = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        magic[3] = b'D';
        assert_eq!(
            decode_kms_request_frame(&magic),
            Err(KmsWireError::BadMagic(*b"P0KD"))
        );

        // Bad version
        let mut ver = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        ver[4] = 2;
        assert_eq!(
            decode_kms_request_frame(&ver),
            Err(KmsWireError::UnsupportedVersion(2))
        );

        // Non-zero flags
        let mut flags = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        flags[6] = 1;
        assert_eq!(
            decode_kms_request_frame(&flags),
            Err(KmsWireError::NonZeroFlags(1))
        );

        // Oversized payload rejected by KmsFrameDecoder before buffering payload
        let mut oversized = vec![
            b'P', b'0', b'K', b'M', 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        oversized[16..20].copy_from_slice(&((MAX_KMS_FRAME_PAYLOAD_LEN + 1) as u32).to_le_bytes());
        let mut dec = KmsFrameDecoder::new();
        assert_eq!(
            dec.push(&oversized),
            Err(KmsWireError::PayloadTooLarge {
                len: MAX_KMS_FRAME_PAYLOAD_LEN + 1,
                max: MAX_KMS_FRAME_PAYLOAD_LEN,
            })
        );
        assert_eq!(dec.buffered_len(), 0);
    }

    #[test]
    fn wire_rejects_oversized_list_and_invalid_utf8() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&((MAX_KMS_LIST_LEN + 1) as u32).to_le_bytes());
        let frame = finalize_frame(OP_RESP_DEKS_RELEASED, 1, &payload).unwrap();
        assert_eq!(
            decode_kms_response_frame(&frame),
            Err(KmsWireError::ListTooLarge {
                count: MAX_KMS_LIST_LEN + 1,
                max: MAX_KMS_LIST_LEN,
            })
        );

        let mut utf8_payload = Vec::new();
        utf8_payload.extend_from_slice(&1u32.to_le_bytes()); // 1 envelope
        utf8_payload.extend_from_slice(&[0u8; X25519_KEY_LEN]);
        utf8_payload.extend_from_slice(&2u32.to_le_bytes());
        utf8_payload.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8
        utf8_payload.extend_from_slice(&1u32.to_le_bytes());
        utf8_payload.push(b'k');
        utf8_payload.extend_from_slice(&[0u8; DEK_LEN + HPKE_TAG_LEN]);
        let utf8_frame = finalize_frame(OP_RESP_DEKS_RELEASED, 1, &utf8_payload).unwrap();
        assert_eq!(
            decode_kms_response_frame(&utf8_frame),
            Err(KmsWireError::InvalidUtf8)
        );
    }

    #[test]
    fn frame_decoder_handles_fragmentation_and_multiple_frames() {
        let f1 = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        let f2 = encode_kms_response_frame(
            1,
            &KmsRpcResponse::Error {
                code: KmsServerErrorCode::RateLimited,
            },
        )
        .unwrap();
        let mut dec = KmsFrameDecoder::new();
        for b in &f1[..10] {
            dec.push(&[*b]).unwrap();
            assert_eq!(dec.next_frame().unwrap(), None);
        }
        dec.push(&f1[10..]).unwrap();
        dec.push(&f2).unwrap();
        assert_eq!(dec.next_frame().unwrap(), Some(f1));
        assert_eq!(dec.next_frame().unwrap(), Some(f2));
        assert_eq!(dec.next_frame().unwrap(), None);
        assert_eq!(dec.buffered_len(), 0);
    }

    #[test]
    fn dispatcher_rate_limits_and_rejects_monotonic_replay() {
        let (kms, _, _) = make_mock_kms(AttestationProtocolTag::P0KmsV1);
        let mut dispatcher = KmsServerDispatcher::new(kms).with_max_nonces_per_conn(2);
        let mut conn = dispatcher.new_conn_state();
        let mut rng = DummyRng(0x77);
        let exporter = [0xAA; TLS_EXPORTER_LEN];

        let r1 = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        assert!(matches!(
            dispatcher.handle_frame(&mut conn, &r1, &exporter, &mut rng, 1000),
            KmsDispatchOutcome::Reply(_)
        ));
        // Duplicate request_id rejected immediately and fails closed.
        assert_eq!(
            dispatcher.handle_frame(&mut conn, &r1, &exporter, &mut rng, 1001),
            KmsDispatchOutcome::CloseImmediately(KmsWireError::InvalidRequestId)
        );
        assert!(conn.is_failed_closed());

        // Rate limit enforced on fresh connection.
        let mut conn2 = dispatcher.new_conn_state();
        let req1 = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        let req2 = encode_kms_request_frame(2, &KmsRpcRequest::GetNonce).unwrap();
        let req3 = encode_kms_request_frame(3, &KmsRpcRequest::GetNonce).unwrap();
        assert!(matches!(
            dispatcher.handle_frame(&mut conn2, &req1, &exporter, &mut rng, 1000),
            KmsDispatchOutcome::Reply(_)
        ));
        assert!(matches!(
            dispatcher.handle_frame(&mut conn2, &req2, &exporter, &mut rng, 1001),
            KmsDispatchOutcome::Reply(_)
        ));
        match dispatcher.handle_frame(&mut conn2, &req3, &exporter, &mut rng, 1002) {
            KmsDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                assert_eq!(
                    resp,
                    KmsRpcResponse::Error {
                        code: KmsServerErrorCode::RateLimited
                    }
                );
            }
            other => panic!("expected CloseWithReply(RateLimited), got {other:?}"),
        }
        assert!(conn2.is_failed_closed());
    }

    #[test]
    fn config_validation_rejects_invalid_params() {
        assert!(KmsTransportConfig::new(String::new(), [127, 0, 0, 1], 8443).is_err());
        assert!(KmsTransportConfig::new("kms.test".to_string(), [127, 0, 0, 1], 0).is_err());
        assert!(
            KmsTransportConfig::new("kms.test".to_string(), [127, 0, 0, 1], 8443)
                .unwrap()
                .with_rpc_timeout_ns(0)
                .is_err()
        );
        assert!(
            KmsTransportConfig::new("kms.test".to_string(), [127, 0, 0, 1], 8443)
                .unwrap()
                .with_max_poll_steps(0)
                .is_err()
        );
    }

    #[test]
    fn wire_evidence_kind_reserves_hardware_tags_and_rejects_bad_len() {
        let mut rng = DummyRng(0x41);
        let ev_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
        let ev = ev_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                [0xAA; LAUNCH_DIGEST_LEN],
                10,
                false,
                false,
                [0xBB; REPORT_DATA_LEN],
            )
            .unwrap();
        let req = KmsRpcRequest::ReleaseDeks(Box::new(ReleaseDeksRequest {
            evidence: ev,
            hpke_pubkey: [0x34; X25519_KEY_LEN],
            signing_pubkey: [0x56; ED25519_PUBKEY_LEN],
            nonce: [0x78; NONCE_LEN],
            requested_tenant_ids: vec!["tenant-a".to_string()],
            pop_signature: [0x9A; ED25519_SIGNATURE_LEN],
            placement_grant: None,
        }));
        let base = encode_kms_request_frame(1, &req).unwrap();
        assert_eq!(base[KMS_FRAME_HEADER_LEN], EVIDENCE_KIND_TEST_ED25519);
        assert_eq!(
            u32::from_le_bytes(
                base[KMS_FRAME_HEADER_LEN + 1..KMS_FRAME_HEADER_LEN + 5]
                    .try_into()
                    .unwrap()
            ) as usize,
            ENCODED_EVIDENCE_LEN
        );

        // SEV-SNP evidence kind enforces exact 1184-byte length on the wire.
        let mut snp_bad_len = base.clone();
        snp_bad_len[KMS_FRAME_HEADER_LEN] = EVIDENCE_KIND_SEV_SNP;
        assert_eq!(
            decode_kms_request_frame(&snp_bad_len),
            Err(KmsWireError::InvalidEvidenceLength {
                kind: EVIDENCE_KIND_SEV_SNP,
                len: ENCODED_EVIDENCE_LEN,
                expected: SNP_REPORT_LEN,
            })
        );

        // Exact 1184-byte SEV-SNP envelope round-trips as ReleaseDeksWire.
        let snp_req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
            evidence: KmsWireEvidence::SevSnpReport(vec![0x5Au8; SNP_REPORT_LEN]),
            hpke_pubkey: [0x34; X25519_KEY_LEN],
            signing_pubkey: [0x56; ED25519_PUBKEY_LEN],
            nonce: [0x78; NONCE_LEN],
            requested_tenant_ids: vec!["tenant-a".to_string()],
            pop_signature: [0x9A; ED25519_SIGNATURE_LEN],
            placement_grant: None,
        }));
        let snp_frame = encode_kms_request_frame(5, &snp_req).unwrap();
        assert_eq!(snp_frame[KMS_FRAME_HEADER_LEN], EVIDENCE_KIND_SEV_SNP);
        assert_eq!(decode_kms_request_frame(&snp_frame).unwrap(), (5, snp_req));

        // TDX evidence kind enforces 700..=64512 byte length bounds on the wire.
        let mut tdx_short = base.clone();
        tdx_short[KMS_FRAME_HEADER_LEN] = EVIDENCE_KIND_TDX;
        assert_eq!(
            decode_kms_request_frame(&tdx_short),
            Err(KmsWireError::InvalidEvidenceLength {
                kind: EVIDENCE_KIND_TDX,
                len: ENCODED_EVIDENCE_LEN,
                expected: TDX_QUOTE_MIN_LEN,
            })
        );

        let tdx_req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
            evidence: KmsWireEvidence::TdxQuote(vec![0x7Du8; 770]),
            hpke_pubkey: [0x34; X25519_KEY_LEN],
            signing_pubkey: [0x56; ED25519_PUBKEY_LEN],
            nonce: [0x78; NONCE_LEN],
            requested_tenant_ids: vec!["tenant-a".to_string()],
            pop_signature: [0x9A; ED25519_SIGNATURE_LEN],
            placement_grant: None,
        }));
        let tdx_frame = encode_kms_request_frame(6, &tdx_req).unwrap();
        assert_eq!(tdx_frame[KMS_FRAME_HEADER_LEN], EVIDENCE_KIND_TDX);
        assert_eq!(decode_kms_request_frame(&tdx_frame).unwrap(), (6, tdx_req));

        // Oversized TDX quote rejected by wire_len and encoder.
        let tdx_too_long = KmsWireEvidence::TdxQuote(vec![0x7Du8; TDX_QUOTE_MAX_LEN + 1]);
        assert_eq!(
            tdx_too_long.wire_len(),
            Err(KmsWireError::InvalidEvidenceLength {
                kind: EVIDENCE_KIND_TDX,
                len: TDX_QUOTE_MAX_LEN + 1,
                expected: TDX_QUOTE_MAX_LEN,
            })
        );

        // Unknown evidence kind fails with InvalidTag.
        let mut unknown = base.clone();
        unknown[KMS_FRAME_HEADER_LEN] = 99;
        assert_eq!(
            decode_kms_request_frame(&unknown),
            Err(KmsWireError::InvalidTag {
                field: "evidence_kind",
                tag: 99,
            })
        );

        // Truncated TestEd25519 evidence length fails with InvalidEvidenceLength.
        let mut bad_len_payload = Vec::new();
        bad_len_payload.push(EVIDENCE_KIND_TEST_ED25519);
        bad_len_payload.extend_from_slice(&((ENCODED_EVIDENCE_LEN - 1) as u32).to_le_bytes());
        bad_len_payload.extend_from_slice(
            &base[KMS_FRAME_HEADER_LEN + 5..KMS_FRAME_HEADER_LEN + 5 + ENCODED_EVIDENCE_LEN - 1],
        );
        let bad_len_frame = finalize_frame(OP_REQ_RELEASE_DEKS, 1, &bad_len_payload).unwrap();
        assert_eq!(
            decode_kms_request_frame(&bad_len_frame),
            Err(KmsWireError::InvalidEvidenceLength {
                kind: EVIDENCE_KIND_TEST_ED25519,
                len: ENCODED_EVIDENCE_LEN - 1,
                expected: ENCODED_EVIDENCE_LEN,
            })
        );
    }

    #[test]
    fn dispatcher_handle_frame_with_slot_checks_live_exporter_not_zero() {
        let (mut kms, ev_signer, grant_signer) = make_mock_kms(AttestationProtocolTag::P0KmsV1);
        kms.seed_dek("tenant-a", "dek-v1", [0x51; DEK_LEN]).unwrap();
        let mut dispatcher = KmsServerDispatcher::new(kms);
        let mut rng = DummyRng(0x61);
        let identity = BootIdentity::generate(&mut rng).unwrap();

        // 1. Empty ExporterSecretSlot fails closed immediately.
        let empty_slot = ExporterSecretSlot::new();
        let mut conn_empty = dispatcher.new_conn_state();
        let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        assert_eq!(
            dispatcher.handle_frame_with_slot(
                &mut conn_empty,
                &get_n,
                Tls13HashSuite::Sha384,
                &empty_slot,
                &mut rng,
                100,
            ),
            KmsDispatchOutcome::CloseImmediately(KmsWireError::MissingExporterSecret)
        );
        assert!(conn_empty.is_failed_closed());

        // 2. Populated ExporterSecretSlot derives real non-zero exporter and rejects zero-exporter evidence.
        let slot = ExporterSecretSlot::new();
        slot.store_once(&[0x3Cu8; 48]);
        let live_exp = derive_kms_server_exporter_from_slot(Tls13HashSuite::Sha384, &slot).unwrap();
        assert_ne!(&*live_exp, &[0u8; TLS_EXPORTER_LEN]);

        let build_req_for_exp = |nonce: [u8; NONCE_LEN], exp: &[u8; TLS_EXPORTER_LEN]| {
            let mut session = KmsClient::new(&identity).start_session(nonce, *exp);
            let rd = session.report_data().unwrap();
            let ev = ev_signer
                .sign_evidence(
                    AttestationProtocolTag::P0KmsV1,
                    [0x55; LAUNCH_DIGEST_LEN],
                    5,
                    false,
                    false,
                    rd,
                )
                .unwrap();
            let grant = grant_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec!["agent-1".to_string()],
                    *identity.hpke_recipient().public_key(),
                    *identity.signing_key().public_key(),
                    50,
                    5000,
                )
                .unwrap();
            session
                .build_release_request(ev, vec!["tenant-a".to_string()], Some(grant))
                .unwrap()
        };

        // Zero-exporter request rejected against real slot.
        let mut conn_zero = dispatcher.new_conn_state();
        let KmsDispatchOutcome::Reply(n_bytes) = dispatcher.handle_frame_with_slot(
            &mut conn_zero,
            &get_n,
            Tls13HashSuite::Sha384,
            &slot,
            &mut rng,
            100,
        ) else {
            panic!("expected NonceIssued");
        };
        let (_, KmsRpcResponse::NonceIssued(n_zero)) = decode_kms_response_frame(&n_bytes).unwrap()
        else {
            panic!("expected NonceIssued");
        };
        let zero_req = build_req_for_exp(n_zero.nonce, &[0u8; TLS_EXPORTER_LEN]);
        let zero_frame =
            encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(zero_req))).unwrap();
        match dispatcher.handle_frame_with_slot(
            &mut conn_zero,
            &zero_frame,
            Tls13HashSuite::Sha384,
            &slot,
            &mut rng,
            101,
        ) {
            KmsDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                assert_eq!(
                    resp,
                    KmsRpcResponse::Error {
                        code: KmsServerErrorCode::ReportDataMismatch
                    }
                );
            }
            other => panic!("expected ReportDataMismatch, got {other:?}"),
        }

        // Live-exporter request succeeds against the exact same slot.
        let mut conn_ok = dispatcher.new_conn_state();
        let KmsDispatchOutcome::Reply(n_bytes) = dispatcher.handle_frame_with_slot(
            &mut conn_ok,
            &get_n,
            Tls13HashSuite::Sha384,
            &slot,
            &mut rng,
            100,
        ) else {
            panic!("expected NonceIssued");
        };
        let (_, KmsRpcResponse::NonceIssued(n_ok)) = decode_kms_response_frame(&n_bytes).unwrap()
        else {
            panic!("expected NonceIssued");
        };
        let ok_req = build_req_for_exp(n_ok.nonce, &live_exp);
        let ok_frame =
            encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(ok_req))).unwrap();
        match dispatcher.handle_frame_with_slot(
            &mut conn_ok,
            &ok_frame,
            Tls13HashSuite::Sha384,
            &slot,
            &mut rng,
            101,
        ) {
            KmsDispatchOutcome::Reply(bytes) => {
                let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                assert!(
                    matches!(resp, KmsRpcResponse::DeksReleased { envelopes } if envelopes.len() == 1)
                );
            }
            other => panic!("expected DeksReleased, got {other:?}"),
        }
    }

    #[test]
    fn dispatcher_prevalidates_response_size_before_sealing() {
        let (mut kms, ev_signer, grant_signer) = make_mock_kms(AttestationProtocolTag::P0KmsV1);
        let long_key_id = "k".repeat(MAX_KMS_ID_LEN + 1);
        kms.seed_dek("tenant-a", long_key_id, [0x51; DEK_LEN])
            .unwrap();
        let mut dispatcher = KmsServerDispatcher::new(kms);
        let mut conn = dispatcher.new_conn_state();
        let mut rng = DummyRng(0x88);
        let identity = BootIdentity::generate(&mut rng).unwrap();
        let exp = [0x22; TLS_EXPORTER_LEN];

        let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
        let KmsDispatchOutcome::Reply(n_bytes) =
            dispatcher.handle_frame(&mut conn, &get_n, &exp, &mut rng, 100)
        else {
            panic!("expected NonceIssued");
        };
        let (_, KmsRpcResponse::NonceIssued(issued)) = decode_kms_response_frame(&n_bytes).unwrap()
        else {
            panic!("expected NonceIssued");
        };
        let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
        let rd = session.report_data().unwrap();
        let ev = ev_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                [0x55; LAUNCH_DIGEST_LEN],
                5,
                false,
                false,
                rd,
            )
            .unwrap();
        let grant = grant_signer
            .sign_grant(
                [0x77; GRANT_ID_LEN],
                vec!["tenant-a".to_string()],
                vec!["agent-1".to_string()],
                *identity.hpke_recipient().public_key(),
                *identity.signing_key().public_key(),
                50,
                5000,
            )
            .unwrap();
        let req = session
            .build_release_request(ev, vec!["tenant-a".to_string()], Some(grant))
            .unwrap();
        let frame =
            encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(req))).unwrap();
        match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 101) {
            KmsDispatchOutcome::CloseWithReply(bytes) => {
                let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                assert_eq!(
                    resp,
                    KmsRpcResponse::Error {
                        code: KmsServerErrorCode::InternalError
                    }
                );
            }
            other => panic!("expected InternalError before seal, got {other:?}"),
        }
        assert!(conn.is_failed_closed());
    }

    #[cfg(not(target_os = "none"))]
    #[test]
    fn wire_verifier_rejects_downgrade_report_data_wrong_and_expired_nonce() {
        use crate::snp_evidence::{
            SnpEvidencePolicy, SnpEvidenceVerifier, SnpReportParams, SnpTcbLayout, SnpTcbParts,
            TestVcekSigner,
        };

        let measurement = [0xD1; LAUNCH_DIGEST_LEN];
        let min_tcb = SnpTcbParts::new(2, 1, 8, 50).encode(SnpTcbLayout::MilanGenoaV1);
        let vcek = TestVcekSigner::generate().unwrap();
        let verifier = SnpEvidenceVerifier::new(SnpEvidencePolicy {
            allowed_launch_digest: measurement,
            tcb_layout: SnpTcbLayout::MilanGenoaV1,
            min_tcb,
            vcek_public_key_sec1: vcek.public_key_sec1().to_vec(),
        })
        .unwrap();

        let mut rng = DummyRng(0x88);
        let ev_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let identity = BootIdentity::generate(&mut rng).unwrap();
        let exp = [0x55; TLS_EXPORTER_LEN];

        let make_dispatcher = || {
            let mut kms = MockKms::new_for_wire_verifier(*grant_signer.public_key()).unwrap();
            kms.seed_dek("tenant-a", "dek-v1", [0x44; DEK_LEN]).unwrap();
            KmsServerDispatcher::new_with_wire_verifier(kms, Box::new(verifier.clone()))
                .with_nonce_ttl_ns(1_000)
        };

        let get_issued = |dispatcher: &mut KmsServerDispatcher,
                          conn: &mut KmsConnState,
                          rng: &mut DummyRng,
                          now_ns: u64| {
            let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
            let KmsDispatchOutcome::Reply(bytes) =
                dispatcher.handle_frame(conn, &get_n, &exp, rng, now_ns)
            else {
                panic!("expected NonceIssued");
            };
            let (_, KmsRpcResponse::NonceIssued(issued)) =
                decode_kms_response_frame(&bytes).unwrap()
            else {
                panic!("expected NonceIssued");
            };
            issued
        };

        let sign_grant = |identity: &BootIdentity| {
            grant_signer
                .sign_grant(
                    [0x22; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec!["agent-1".to_string()],
                    *identity.hpke_recipient().public_key(),
                    *identity.signing_key().public_key(),
                    10,
                    10_000,
                )
                .unwrap()
        };

        // 1. TestEd25519 downgrade attempt rejected with EvidenceRejected.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let ev = ev_signer
                .sign_evidence(
                    AttestationProtocolTag::P0KmsV1,
                    measurement,
                    min_tcb,
                    false,
                    false,
                    rd,
                )
                .unwrap();
            let req = session
                .build_release_request(
                    ev,
                    vec!["tenant-a".to_string()],
                    Some(sign_grant(&identity)),
                )
                .unwrap();
            let frame =
                encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(req))).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::EvidenceRejected
                        }
                    );
                }
                other => panic!("expected EvidenceRejected for downgrade, got {other:?}"),
            }
        }

        // 2. Mismatched attested REPORT_DATA rejected with ReportDataMismatch.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let mut wrong_rd = rd;
            wrong_rd[0] ^= 0xFF;
            let report = vcek
                .sign_report(&SnpReportParams::new(measurement, min_tcb, wrong_rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::SevSnpReport(report),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: issued.nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::ReportDataMismatch
                        }
                    );
                }
                other => panic!("expected ReportDataMismatch, got {other:?}"),
            }
        }

        // 3. Nonce mismatch rejected with UnknownNonce.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut wrong_nonce = issued.nonce;
            wrong_nonce[0] ^= 0x01;
            let mut session = KmsClient::new(&identity).start_session(wrong_nonce, exp);
            let rd = session.report_data().unwrap();
            let report = vcek
                .sign_report(&SnpReportParams::new(measurement, min_tcb, rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::SevSnpReport(report),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: wrong_nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::UnknownNonce
                        }
                    );
                }
                other => panic!("expected UnknownNonce, got {other:?}"),
            }
        }

        // 4. Expired nonce rejected with ExpiredNonce.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let report = vcek
                .sign_report(&SnpReportParams::new(measurement, min_tcb, rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::SevSnpReport(report),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: issued.nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, issued.expires_at_ns) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::ExpiredNonce
                        }
                    );
                }
                other => panic!("expected ExpiredNonce, got {other:?}"),
            }
        }
    }

    #[cfg(not(target_os = "none"))]
    #[test]
    fn tdx_wire_verifier_rejects_downgrades_report_data_wrong_and_expired_nonce() {
        use crate::snp_evidence::{
            SnpEvidencePolicy, SnpEvidenceVerifier, SnpReportParams, SnpTcbLayout, SnpTcbParts,
            TestVcekSigner,
        };
        use crate::tdx_evidence::{
            TdxEvidencePolicy, TdxEvidenceVerifier, TdxQuoteParams, TestTdxQeSigner, TDX_MR_LEN,
            TDX_TCB_SVN_LEN,
        };

        let mrtd = [0xD2; LAUNCH_DIGEST_LEN];
        let mrseam = [0xE4; TDX_MR_LEN];
        let min_svn = [2u8; TDX_TCB_SVN_LEN];
        let qe = TestTdxQeSigner::generate().unwrap();
        let tdx_verifier = TdxEvidenceVerifier::new(TdxEvidencePolicy::new(
            mrtd,
            mrseam,
            min_svn,
            qe.public_key_sec1().to_vec(),
        ))
        .unwrap();

        let vcek = TestVcekSigner::generate().unwrap();
        let min_snp_tcb = SnpTcbParts::new(2, 1, 8, 50).encode(SnpTcbLayout::MilanGenoaV1);
        let snp_verifier = SnpEvidenceVerifier::new(SnpEvidencePolicy {
            allowed_launch_digest: mrtd,
            tcb_layout: SnpTcbLayout::MilanGenoaV1,
            min_tcb: min_snp_tcb,
            vcek_public_key_sec1: vcek.public_key_sec1().to_vec(),
        })
        .unwrap();

        let mut rng = DummyRng(0x99);
        let ev_signer = TestEvidenceSigner::generate(&mut rng).unwrap();
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let identity = BootIdentity::generate(&mut rng).unwrap();
        let exp = [0x66; TLS_EXPORTER_LEN];

        let make_dispatcher = || {
            let mut kms = MockKms::new_for_wire_verifier(*grant_signer.public_key()).unwrap();
            kms.seed_dek("tenant-a", "dek-tdx-v1", [0x44; DEK_LEN])
                .unwrap();
            KmsServerDispatcher::new_with_wire_verifier(kms, Box::new(tdx_verifier.clone()))
                .with_nonce_ttl_ns(1_000)
        };

        let get_issued = |dispatcher: &mut KmsServerDispatcher,
                          conn: &mut KmsConnState,
                          rng: &mut DummyRng,
                          now_ns: u64| {
            let get_n = encode_kms_request_frame(1, &KmsRpcRequest::GetNonce).unwrap();
            let KmsDispatchOutcome::Reply(bytes) =
                dispatcher.handle_frame(conn, &get_n, &exp, rng, now_ns)
            else {
                panic!("expected NonceIssued");
            };
            let (_, KmsRpcResponse::NonceIssued(issued)) =
                decode_kms_response_frame(&bytes).unwrap()
            else {
                panic!("expected NonceIssued");
            };
            issued
        };

        let sign_grant = |identity: &BootIdentity| {
            grant_signer
                .sign_grant(
                    [0x23; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec!["agent-1".to_string()],
                    *identity.hpke_recipient().public_key(),
                    *identity.signing_key().public_key(),
                    10,
                    10_000,
                )
                .unwrap()
        };

        // 0. Symmetric cross-TEE check: SnpEvidenceVerifier rejects TdxQuote directly.
        let dummy_quote = qe
            .sign_quote(&TdxQuoteParams::new(
                mrtd,
                mrseam,
                min_svn,
                [0xAA; REPORT_DATA_LEN],
            ))
            .unwrap();
        assert_eq!(
            snp_verifier.verify_evidence(&KmsWireEvidence::TdxQuote(dummy_quote)),
            Err(VerificationError::InvalidEvidenceSignature)
        );

        // 1. TestEd25519 downgrade rejected with EvidenceRejected.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let ev = ev_signer
                .sign_evidence(AttestationProtocolTag::P0KmsV1, mrtd, 2, false, false, rd)
                .unwrap();
            let req = session
                .build_release_request(
                    ev,
                    vec!["tenant-a".to_string()],
                    Some(sign_grant(&identity)),
                )
                .unwrap();
            let frame =
                encode_kms_request_frame(2, &KmsRpcRequest::ReleaseDeks(Box::new(req))).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::EvidenceRejected
                        }
                    );
                }
                other => panic!("expected EvidenceRejected for TestEd25519, got {other:?}"),
            }
        }

        // 2. SevSnpReport cross-TEE downgrade rejected with EvidenceRejected.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let report = vcek
                .sign_report(&SnpReportParams::new(mrtd, min_snp_tcb, rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::SevSnpReport(report),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: issued.nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::EvidenceRejected
                        }
                    );
                }
                other => panic!("expected EvidenceRejected for SevSnpReport, got {other:?}"),
            }
        }

        // 3. Mismatched attested REPORT_DATA rejected with ReportDataMismatch.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let mut wrong_rd = rd;
            wrong_rd[0] ^= 0xFF;
            let quote = qe
                .sign_quote(&TdxQuoteParams::new(mrtd, mrseam, min_svn, wrong_rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::TdxQuote(quote),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: issued.nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::ReportDataMismatch
                        }
                    );
                }
                other => panic!("expected ReportDataMismatch, got {other:?}"),
            }
        }

        // 4. Wrong nonce rejected with UnknownNonce.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut wrong_nonce = issued.nonce;
            wrong_nonce[0] ^= 0x01;
            let mut session = KmsClient::new(&identity).start_session(wrong_nonce, exp);
            let rd = session.report_data().unwrap();
            let quote = qe
                .sign_quote(&TdxQuoteParams::new(mrtd, mrseam, min_svn, rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::TdxQuote(quote),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: wrong_nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, 200) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::UnknownNonce
                        }
                    );
                }
                other => panic!("expected UnknownNonce, got {other:?}"),
            }
        }

        // 5. Expired nonce rejected with ExpiredNonce.
        {
            let mut dispatcher = make_dispatcher();
            let mut conn = dispatcher.new_conn_state();
            let issued = get_issued(&mut dispatcher, &mut conn, &mut rng, 100);
            let mut session = KmsClient::new(&identity).start_session(issued.nonce, exp);
            let rd = session.report_data().unwrap();
            let quote = qe
                .sign_quote(&TdxQuoteParams::new(mrtd, mrseam, min_svn, rd))
                .unwrap();
            let (hpke_pk, sign_pk, pop_sig) = session
                .sign_release_for_report_data(&rd, vec!["tenant-a".to_string()])
                .unwrap();
            let req = KmsRpcRequest::ReleaseDeksWire(Box::new(WireReleaseDeksRequest {
                evidence: KmsWireEvidence::TdxQuote(quote),
                hpke_pubkey: hpke_pk,
                signing_pubkey: sign_pk,
                nonce: issued.nonce,
                requested_tenant_ids: vec!["tenant-a".to_string()],
                pop_signature: pop_sig,
                placement_grant: Some(sign_grant(&identity)),
            }));
            let frame = encode_kms_request_frame(2, &req).unwrap();
            match dispatcher.handle_frame(&mut conn, &frame, &exp, &mut rng, issued.expires_at_ns) {
                KmsDispatchOutcome::CloseWithReply(bytes) => {
                    let (_, resp) = decode_kms_response_frame(&bytes).unwrap();
                    assert_eq!(
                        resp,
                        KmsRpcResponse::Error {
                            code: KmsServerErrorCode::ExpiredNonce
                        }
                    );
                }
                other => panic!("expected ExpiredNonce, got {other:?}"),
            }
        }
    }

    #[cfg(not(target_os = "none"))]
    #[test]
    fn fetch_deks_wire_rechecks_evidence_bounds_and_frame_payload_without_sending() {
        use crate::tdx_evidence::{
            TdxEvidencePolicy, TdxEvidenceVerifier, TdxKmsLoopback, TestTdxQeSigner, TDX_MR_LEN,
            TDX_TCB_SVN_LEN,
        };

        struct StaticWireProvider(KmsWireEvidence);
        impl KmsWireEvidenceProvider for StaticWireProvider {
            fn attest_wire(
                &mut self,
                _req: &AttestationReq,
            ) -> Result<KmsWireEvidence, KmsClientError> {
                Ok(self.0.clone())
            }
        }

        struct TestClock(u64);
        impl KmsClock for TestClock {
            fn now_ns(&mut self) -> u64 {
                self.0
            }
            fn now_unix_secs(&mut self) -> u64 {
                TdxKmsLoopback::VALID_UNIX_SECS
            }
            fn wait_ns(&mut self, delay_ns: u64) {
                self.0 = self.0.saturating_add(delay_ns.min(1_000_000));
            }
        }

        let qe = TestTdxQeSigner::generate().unwrap();
        let verifier = TdxEvidenceVerifier::new(TdxEvidencePolicy::new(
            [0xD3; LAUNCH_DIGEST_LEN],
            [0xE5; TDX_MR_LEN],
            [1u8; TDX_TCB_SVN_LEN],
            qe.public_key_sec1().to_vec(),
        ))
        .unwrap();
        let mut rng = DummyRng(0xAB);
        let grant_signer = CoordinatorGrantSigner::generate(&mut rng).unwrap();
        let identity = BootIdentity::generate(&mut rng).unwrap();
        let mut kms = MockKms::new_for_wire_verifier(*grant_signer.public_key()).unwrap();
        kms.seed_dek("tenant-a", "dek-tdx-v1", [0x44; DEK_LEN])
            .unwrap();
        let dispatcher = KmsServerDispatcher::new_with_wire_verifier(kms, Box::new(verifier));
        let server = TdxKmsLoopback::new(dispatcher, 0x5A);

        // 1. Short TdxQuote (< TDX_QUOTE_MIN_LEN) fails closed without sending ReleaseDeks.
        {
            server.reset_listener();
            let mut client = KmsTransportClient::new(
                server.transport_config(),
                server.new_client_endpoint(),
                server.client_tls_config(),
                TestClock(1_000_000),
            )
            .unwrap();
            let mut prov =
                StaticWireProvider(KmsWireEvidence::TdxQuote(vec![0u8; TDX_QUOTE_MIN_LEN - 1]));
            let mut table = TenantDekTable::new();
            let err = client
                .fetch_and_install_deks_wire(
                    &identity,
                    &mut prov,
                    vec!["tenant-a".to_string()],
                    None,
                    &mut table,
                )
                .unwrap_err();
            assert_eq!(
                err,
                KmsTransportError::Wire(KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_TDX,
                    len: TDX_QUOTE_MIN_LEN - 1,
                    expected: TDX_QUOTE_MIN_LEN,
                })
            );
            assert_eq!(server.release_deks_received(), 0);
        }

        // 2. Oversized TdxQuote (> TDX_QUOTE_MAX_LEN) fails closed without sending ReleaseDeks.
        {
            server.reset_listener();
            let mut client = KmsTransportClient::new(
                server.transport_config(),
                server.new_client_endpoint(),
                server.client_tls_config(),
                TestClock(1_000_000),
            )
            .unwrap();
            let mut prov =
                StaticWireProvider(KmsWireEvidence::TdxQuote(vec![0u8; TDX_QUOTE_MAX_LEN + 1]));
            let mut table = TenantDekTable::new();
            let err = client
                .fetch_and_install_deks_wire(
                    &identity,
                    &mut prov,
                    vec!["tenant-a".to_string()],
                    None,
                    &mut table,
                )
                .unwrap_err();
            assert_eq!(
                err,
                KmsTransportError::Wire(KmsWireError::InvalidEvidenceLength {
                    kind: EVIDENCE_KIND_TDX,
                    len: TDX_QUOTE_MAX_LEN + 1,
                    expected: TDX_QUOTE_MAX_LEN,
                })
            );
            assert_eq!(server.release_deks_received(), 0);
        }

        // 3. Valid-sized TdxQuote whose total ReleaseDeksWire payload with tenant list
        //    exceeds MAX_KMS_FRAME_PAYLOAD_LEN fails closed before signing/sending.
        {
            server.reset_listener();
            let mut client = KmsTransportClient::new(
                server.transport_config(),
                server.new_client_endpoint(),
                server.client_tls_config(),
                TestClock(1_000_000),
            )
            .unwrap();
            let mut prov =
                StaticWireProvider(KmsWireEvidence::TdxQuote(vec![0u8; TDX_QUOTE_MAX_LEN]));
            let mut table = TenantDekTable::new();
            let tenants: Vec<String> = (0..10)
                .map(|i| alloc::format!("t{i}-{}", "x".repeat(200)))
                .collect();
            let err = client
                .fetch_and_install_deks_wire(&identity, &mut prov, tenants, None, &mut table)
                .unwrap_err();
            assert!(matches!(
                err,
                KmsTransportError::Wire(KmsWireError::PayloadTooLarge { .. })
            ));
            assert_eq!(server.release_deks_received(), 0);
        }
    }
}
