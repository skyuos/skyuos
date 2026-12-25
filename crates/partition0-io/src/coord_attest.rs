//! Attested coordinator session handshake and server-side verifier (`CK12`).
//!
//! Implements the Partition 0 → coordinator attestation handshake per
//! `docs/skyuos-design.md` §6.5 and §8.1:
//! - Reuses [`identity`](crate::identity) (`BootIdentity`,
//!   `AttestationProtocolTag::P0CoordV1`, `build_attestation_req`,
//!   `compute_report_data`, `AttestationEvidence`, `TestEvidenceVerifier`,
//!   `verify_ed25519_signature`) and [`coordinator`](crate::coordinator)
//!   (`CoordinatorSession`, `InstanceKey`).
//! - [`CoordAttestationVerifier::new`] rejects any [`TestEvidenceVerifier`] not
//!   configured for [`AttestationProtocolTag::P0CoordV1`], mirroring
//!   [`MockKms::new`](crate::MockKms::new) rejecting non-`P0KmsV1` policies.
//! - [`CoordAttestationVerifier::verify_and_open_session`] enforces every §8.1
//!   step 4 check in strict order before returning a [`CoordinatorSession`]:
//!   1. Evidence verification via [`TestEvidenceVerifier`] (Ed25519 signature
//!      authenticity first, exact [`AttestationProtocolTag::P0CoordV1`]
//!      domain tag rejecting `"skyuos/p0-kms/v1"` replays, allowed launch
//!      digest, `tcb_version >= min_tcb_version`, `POLICY[SMT] == 0`, and
//!      debugging disabled).
//!   2. Nonce freshness (known, unconsumed, `now_ns < expires_at_ns`); the nonce
//!      is marked consumed **only** after passing step 2 so invalid evidence at
//!      step 1 cannot burn a valid nonce.
//!   3. `REPORT_DATA` recomputation from `(P0CoordV1, hpke_pubkey,
//!      signing_pubkey, nonce, session_tls_exporter)` using the server's
//!      separately supplied `session_tls_exporter` (never taken from the client
//!      request), compared in constant time against `evidence.report_data`.
//!   4. Strict Ed25519 proof-of-possession verification from the attested
//!      `signing_pubkey` over [`build_coord_pop_transcript`], using the
//!      distinct domain tag [`COORD_POP_TRANSCRIPT_DOMAIN`]
//!      (`b"skyuos/p0-coord-pop/v1"` — distinct from KMS's
//!      `b"skyuos/p0-kms-pop/v1"`).
//! - On success, issues a [`CoordinatorSession`] bound to
//!   `InstanceKey::new(&req.signing_pubkey)`, usable directly with
//!   [`MockCoordinator`](crate::MockCoordinator) and `CK08`'s signed
//!   `prepare_*` / `execute_signed_*` / `pin_roots` flows.
//!
//! # Wiring status
//!
//! Library-only / test-verifier backed. `CK13` wires this handshake into the
//! networked coordinator client/transport once `IO14` lands.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use crate::coordinator::{CoordinatorError, CoordinatorSession, InstanceKey};
use crate::identity::{
    build_attestation_req, compute_report_data, verify_ed25519_signature, AttestationEvidence,
    AttestationProtocolTag, AttestationReq, BootIdentity, EntropySource, EvidencePolicy,
    IdentityError, TestEvidenceVerifier, VerificationError, ED25519_PUBKEY_LEN,
    ED25519_SIGNATURE_LEN, NONCE_LEN, TLS_EXPORTER_LEN, X25519_KEY_LEN,
};

/// Canonical domain-separation prefix for coordinator §8.1 step 4.4
/// proof-of-possession transcripts.
///
/// Explicitly distinct from `mock_kms`'s `b"skyuos/p0-kms-pop/v1"` so PoP
/// signatures cannot be replayed across KMS and coordinator handshakes.
pub const COORD_POP_TRANSCRIPT_DOMAIN: &[u8] = b"skyuos/p0-coord-pop/v1";

/// Default hard upper bound on retained challenge nonces (both pending and
/// unexpired consumed records) inside [`CoordAttestationVerifier`].
pub const DEFAULT_MAX_PENDING_NONCES: usize = 1024;

/// Errors returned by [`CoordAttestationVerifier`] and coordinator attestation
/// handshake helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoordAttestError {
    /// The supplied [`TestEvidenceVerifier`] was not configured for
    /// [`AttestationProtocolTag::P0CoordV1`].
    InvalidEvidencePolicy,
    /// Configured nonce table capacity must be strictly positive.
    InvalidNonceCapacity,
    /// Nonce TTL must be strictly positive.
    InvalidNonceTtl,
    /// Computing an expiration timestamp overflowed `u64`.
    TimestampOverflow,
    /// The nonce table reached its hard capacity after purging expired entries.
    NonceTableFull {
        /// Configured hard maximum number of retained nonce entries.
        capacity: usize,
    },
    /// The entropy source produced a nonce already present in the nonce table.
    DuplicateNonceGenerated,
    /// Cryptographic key, entropy, or signing helper error from `identity`.
    Identity(IdentityError),
    /// Error constructing the bound [`InstanceKey`] from `coordinator`.
    Coordinator(CoordinatorError),
    /// §8.1 step 4.1: Attestation evidence failed verification.
    EvidenceRejected(VerificationError),
    /// §8.1 step 4.2: Presented nonce was never issued by this verifier.
    UnknownNonce,
    /// §8.1 step 4.2: Presented nonce was already consumed (replay attempt).
    ReplayedNonce,
    /// §8.1 step 4.2: Presented nonce has expired (`now_ns >= expires_at_ns`).
    ExpiredNonce {
        /// Timestamp at which the nonce expired.
        expires_at_ns: u64,
        /// Current verifier clock timestamp.
        now_ns: u64,
    },
    /// §8.1 step 4.3: Recomputed `REPORT_DATA` did not match `evidence.report_data`.
    ReportDataMismatch,
    /// §8.1 step 4.4: Proof-of-possession signature failed verification.
    ProofOfPossessionFailed,
}

impl fmt::Display for CoordAttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidencePolicy => f.write_str(
                "evidence verifier policy must require AttestationProtocolTag::P0CoordV1",
            ),
            Self::InvalidNonceCapacity => f.write_str("nonce table capacity must be nonzero"),
            Self::InvalidNonceTtl => f.write_str("nonce TTL must be nonzero"),
            Self::TimestampOverflow => f.write_str("timestamp overflow"),
            Self::NonceTableFull { capacity } => {
                write!(f, "coordinator nonce table full (capacity {capacity})")
            }
            Self::DuplicateNonceGenerated => f.write_str("duplicate nonce generated"),
            Self::Identity(err) => write!(f, "identity error: {err}"),
            Self::Coordinator(err) => write!(f, "coordinator error: {err}"),
            Self::EvidenceRejected(err) => write!(f, "attestation evidence rejected: {err}"),
            Self::UnknownNonce => f.write_str("unknown coordinator challenge nonce"),
            Self::ReplayedNonce => f.write_str("replayed coordinator challenge nonce"),
            Self::ExpiredNonce {
                expires_at_ns,
                now_ns,
            } => write!(
                f,
                "expired coordinator challenge nonce (expired at {expires_at_ns}, now {now_ns})"
            ),
            Self::ReportDataMismatch => {
                f.write_str("recomputed REPORT_DATA does not match evidence")
            }
            Self::ProofOfPossessionFailed => f.write_str("proof-of-possession signature invalid"),
        }
    }
}

impl core::error::Error for CoordAttestError {}

impl From<IdentityError> for CoordAttestError {
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl From<CoordinatorError> for CoordAttestError {
    fn from(err: CoordinatorError) -> Self {
        Self::Coordinator(err)
    }
}

/// Challenge nonce issued by [`CoordAttestationVerifier::issue_nonce`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CoordIssuedNonce {
    /// Random 32-byte challenge nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Expiration timestamp in nanoseconds (valid while `now_ns < expires_at_ns`).
    pub expires_at_ns: u64,
}

/// Client handshake request submitted to
/// [`CoordAttestationVerifier::verify_and_open_session`].
///
/// The session's TLS exporter value is deliberately **not** carried in this
/// request: the coordinator server supplies its own side's exporter separately
/// so cross-session replays cannot spoof channel binding (§8.1 step 3 & 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordAttestRequest {
    /// Attestation evidence produced under [`AttestationProtocolTag::P0CoordV1`].
    pub evidence: AttestationEvidence,
    /// Partition 0 boot X25519 HPKE recipient public key bound into `REPORT_DATA`.
    pub hpke_pubkey: [u8; X25519_KEY_LEN],
    /// Partition 0 boot Ed25519 signing public key bound into `REPORT_DATA` and
    /// used to authenticate the resulting [`CoordinatorSession`].
    pub signing_pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Challenge nonce previously issued by [`CoordAttestationVerifier::issue_nonce`].
    pub nonce: [u8; NONCE_LEN],
    /// Ed25519 proof-of-possession signature by `signing_pubkey` over
    /// [`build_coord_pop_transcript`].
    pub pop_signature: [u8; ED25519_SIGNATURE_LEN],
}

/// Builds the canonical domain-separated transcript signed for coordinator
/// §8.1 step 4.4 proof of possession:
///
/// `domain || u32_le(len(tag_bytes)) || tag_bytes || nonce || tls_exporter || u32_le(len(hpke_pk)) || hpke_pk || u32_le(len(sign_pk)) || sign_pk`
///
/// Uses [`COORD_POP_TRANSCRIPT_DOMAIN`] (`b"skyuos/p0-coord-pop/v1"`), which is
/// explicitly distinct from KMS's `b"skyuos/p0-kms-pop/v1"`.
#[must_use]
pub fn build_coord_pop_transcript(
    tag: AttestationProtocolTag,
    nonce: &[u8; NONCE_LEN],
    tls_exporter: &[u8; TLS_EXPORTER_LEN],
    hpke_pubkey: &[u8; X25519_KEY_LEN],
    signing_pubkey: &[u8; ED25519_PUBKEY_LEN],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(COORD_POP_TRANSCRIPT_DOMAIN);
    push_len_prefixed_bytes(&mut buf, tag.domain_tag());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(tls_exporter);
    push_len_prefixed_bytes(&mut buf, hpke_pubkey);
    push_len_prefixed_bytes(&mut buf, signing_pubkey);
    buf
}

/// Builds a validated `hv-abi` [`AttestationReq`] for coordinator attestation
/// under [`AttestationProtocolTag::P0CoordV1`].
pub fn prepare_coord_attestation_req(
    identity: &BootIdentity,
    nonce: [u8; NONCE_LEN],
    tls_exporter: [u8; TLS_EXPORTER_LEN],
) -> Result<AttestationReq, CoordAttestError> {
    Ok(build_attestation_req(
        AttestationProtocolTag::P0CoordV1,
        identity.hpke_recipient().public_key(),
        identity.signing_key().public_key(),
        nonce,
        tls_exporter,
    )?)
}

/// Signs the coordinator proof-of-possession transcript with `identity`'s boot
/// signing key (with `KM01` verify-after-sign) and assembles a
/// [`CoordAttestRequest`].
pub fn build_coord_attest_request(
    identity: &BootIdentity,
    nonce: [u8; NONCE_LEN],
    tls_exporter: &[u8; TLS_EXPORTER_LEN],
    evidence: AttestationEvidence,
) -> Result<CoordAttestRequest, CoordAttestError> {
    let hpke_pubkey = *identity.hpke_recipient().public_key();
    let signing_pubkey = *identity.signing_key().public_key();
    let transcript = build_coord_pop_transcript(
        AttestationProtocolTag::P0CoordV1,
        &nonce,
        tls_exporter,
        &hpke_pubkey,
        &signing_pubkey,
    );
    let pop_signature = identity.signing_key().sign(&transcript)?;
    Ok(CoordAttestRequest {
        evidence,
        hpke_pubkey,
        signing_pubkey,
        nonce,
        pop_signature,
    })
}

#[derive(Copy, Clone, Debug)]
struct NonceRecord {
    expires_at_ns: u64,
    consumed: bool,
}

/// Server-side coordinator attestation verifier enforcing every §6.5 / §8.1
/// step 4 check in strict order before opening a [`CoordinatorSession`].
///
/// Uses plain owned collections (`BTreeMap`) with no interior mutability or
/// `unsafe`, so `CoordAttestationVerifier` is `Send + Sync`.
pub struct CoordAttestationVerifier {
    evidence_verifier: TestEvidenceVerifier,
    nonces: BTreeMap<[u8; NONCE_LEN], NonceRecord>,
    max_pending_nonces: usize,
}

impl CoordAttestationVerifier {
    /// Creates a new coordinator attestation verifier trusting
    /// `evidence_verifier` with [`DEFAULT_MAX_PENDING_NONCES`].
    ///
    /// Rejects any verifier whose policy does not require
    /// [`AttestationProtocolTag::P0CoordV1`] with
    /// [`CoordAttestError::InvalidEvidencePolicy`].
    pub fn new(evidence_verifier: TestEvidenceVerifier) -> Result<Self, CoordAttestError> {
        Self::with_max_nonces(evidence_verifier, DEFAULT_MAX_PENDING_NONCES)
    }

    /// Creates a new coordinator attestation verifier trusting
    /// `evidence_verifier` with an explicit hard cap on retained challenge
    /// nonces (`max_pending_nonces`).
    ///
    /// Rejects any verifier whose policy does not require
    /// [`AttestationProtocolTag::P0CoordV1`] with
    /// [`CoordAttestError::InvalidEvidencePolicy`], and rejects
    /// `max_pending_nonces == 0` with
    /// [`CoordAttestError::InvalidNonceCapacity`].
    pub fn with_max_nonces(
        evidence_verifier: TestEvidenceVerifier,
        max_pending_nonces: usize,
    ) -> Result<Self, CoordAttestError> {
        if evidence_verifier.policy().expected_domain_tag != AttestationProtocolTag::P0CoordV1 {
            return Err(CoordAttestError::InvalidEvidencePolicy);
        }
        if max_pending_nonces == 0 {
            return Err(CoordAttestError::InvalidNonceCapacity);
        }
        Ok(Self {
            evidence_verifier,
            nonces: BTreeMap::new(),
            max_pending_nonces,
        })
    }

    /// Returns the active [`EvidencePolicy`].
    #[inline]
    #[must_use]
    pub fn policy(&self) -> &EvidencePolicy {
        self.evidence_verifier.policy()
    }

    /// Returns the configured hard upper bound on retained challenge nonces.
    #[inline]
    #[must_use]
    pub const fn max_pending_nonces(&self) -> usize {
        self.max_pending_nonces
    }

    /// Returns the number of currently retained nonce records (pending plus
    /// unexpired consumed entries).
    #[inline]
    #[must_use]
    pub fn retained_nonce_count(&self) -> usize {
        self.nonces.len()
    }

    /// Purges all expired nonce records (`now_ns >= expires_at_ns`), both
    /// pending and consumed, returning the number of removed entries.
    ///
    /// Unexpired consumed records are retained until expiry so replaying them
    /// continues to report [`CoordAttestError::ReplayedNonce`] rather than
    /// [`CoordAttestError::UnknownNonce`].
    pub fn purge_expired_nonces(&mut self, now_ns: u64) -> usize {
        let before = self.nonces.len();
        self.nonces
            .retain(|_, record| now_ns < record.expires_at_ns);
        before - self.nonces.len()
    }

    /// Issues a unique challenge nonce expiring at `now_ns + ttl_ns`.
    ///
    /// Purges expired records first; if the table remains at
    /// [`Self::max_pending_nonces`] live entries, returns
    /// [`CoordAttestError::NonceTableFull`] without evicting any unexpired
    /// nonce or drawing from `entropy`.
    pub fn issue_nonce<E: EntropySource + ?Sized>(
        &mut self,
        entropy: &mut E,
        now_ns: u64,
        ttl_ns: u64,
    ) -> Result<CoordIssuedNonce, CoordAttestError> {
        if ttl_ns == 0 {
            return Err(CoordAttestError::InvalidNonceTtl);
        }
        let expires_at_ns = now_ns
            .checked_add(ttl_ns)
            .ok_or(CoordAttestError::TimestampOverflow)?;

        self.purge_expired_nonces(now_ns);
        if self.nonces.len() >= self.max_pending_nonces {
            return Err(CoordAttestError::NonceTableFull {
                capacity: self.max_pending_nonces,
            });
        }

        let mut nonce = [0u8; NONCE_LEN];
        entropy.fill_bytes(&mut nonce)?;
        if is_all_zero(&nonce) {
            return Err(CoordAttestError::Identity(IdentityError::DegenerateKey));
        }
        if self.nonces.contains_key(&nonce) {
            return Err(CoordAttestError::DuplicateNonceGenerated);
        }

        self.nonces.insert(
            nonce,
            NonceRecord {
                expires_at_ns,
                consumed: false,
            },
        );
        Ok(CoordIssuedNonce {
            nonce,
            expires_at_ns,
        })
    }

    /// Performs all §8.1 step 4 checks in strict order and returns a
    /// [`CoordinatorSession`] bound to `InstanceKey::new(&req.signing_pubkey)`.
    ///
    /// Check order:
    /// 1. Evidence verification via [`TestEvidenceVerifier`] (Ed25519 signature
    ///    first, exact [`AttestationProtocolTag::P0CoordV1`] domain tag,
    ///    allowed launch digest, `tcb_version >= min_tcb_version`,
    ///    `POLICY[SMT] == 0`, debug disabled).
    /// 2. Nonce freshness (known, unconsumed, `now_ns < expires_at_ns`); marked
    ///    consumed **only** upon passing step 2 so bad evidence at step 1
    ///    cannot burn a valid nonce. Expired entries (including the presented
    ///    nonce if expired) are purged while unexpired consumed entries stay
    ///    until expiry to keep returning [`CoordAttestError::ReplayedNonce`].
    /// 3. `REPORT_DATA` recomputation from `(P0CoordV1, req.hpke_pubkey,
    ///    req.signing_pubkey, req.nonce, session_tls_exporter)` using the
    ///    server's separately supplied `session_tls_exporter`, verified in
    ///    constant time against `req.evidence.report_data`.
    /// 4. Strict Ed25519 proof-of-possession signature verification from
    ///    `req.signing_pubkey` over [`build_coord_pop_transcript`].
    pub fn verify_and_open_session(
        &mut self,
        req: &CoordAttestRequest,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
    ) -> Result<CoordinatorSession, CoordAttestError> {
        // 1. Evidence verification (signature first, exact P0CoordV1 domain tag,
        //    launch digest, TCB version, SMT disabled, debug disabled). Step 3
        //    independently recomputes and verifies REPORT_DATA against the
        //    server's session binding.
        self.evidence_verifier
            .verify(&req.evidence, &req.evidence.report_data)
            .map_err(CoordAttestError::EvidenceRejected)?;

        // 2. Nonce freshness: reject unknown, expired, or replayed nonces; mark
        //    valid nonces consumed only after passing freshness so bad evidence
        //    at step 1 cannot burn a valid nonce. Purge expired entries (keeping
        //    unexpired consumed entries until expiry for ReplayedNonce).
        let (consumed, expires_at_ns) = match self.nonces.get(&req.nonce) {
            Some(record) => (record.consumed, record.expires_at_ns),
            None => return Err(CoordAttestError::UnknownNonce),
        };
        if now_ns >= expires_at_ns {
            self.purge_expired_nonces(now_ns);
            return Err(CoordAttestError::ExpiredNonce {
                expires_at_ns,
                now_ns,
            });
        }
        if consumed {
            return Err(CoordAttestError::ReplayedNonce);
        }
        if let Some(record) = self.nonces.get_mut(&req.nonce) {
            record.consumed = true;
        }
        self.purge_expired_nonces(now_ns);

        // 3. REPORT_DATA recomputation binding (P0CoordV1, hpke_pubkey,
        //    signing_pubkey, nonce, server's session_tls_exporter).
        let expected_report_data = compute_report_data(
            AttestationProtocolTag::P0CoordV1,
            &req.hpke_pubkey,
            &req.signing_pubkey,
            &req.nonce,
            session_tls_exporter,
        )?;
        if !ct_eq(&req.evidence.report_data, &expected_report_data) {
            return Err(CoordAttestError::ReportDataMismatch);
        }

        // 4. Proof of possession from the attested signing_pubkey over the
        //    distinct canonical coordinator PoP transcript.
        let transcript = build_coord_pop_transcript(
            AttestationProtocolTag::P0CoordV1,
            &req.nonce,
            session_tls_exporter,
            &req.hpke_pubkey,
            &req.signing_pubkey,
        );
        verify_ed25519_signature(&req.signing_pubkey, &transcript, &req.pop_signature)
            .map_err(|_| CoordAttestError::ProofOfPossessionFailed)?;

        let instance_key = InstanceKey::new(&req.signing_pubkey)?;
        Ok(CoordinatorSession::new(instance_key))
    }
}

impl fmt::Debug for CoordAttestationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordAttestationVerifier")
            .field("evidence_policy", self.evidence_verifier.policy())
            .field("nonce_count", &self.nonces.len())
            .field("max_pending_nonces", &self.max_pending_nonces)
            .finish()
    }
}

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("length fits in u32");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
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
    use alloc::vec::Vec;

    use ckpt_types::{
        CheckpointManifest, ObjectRef, DIGEST_128_LEN, DIGEST_256_LEN, LINEAGE_ID_LEN,
    };

    use super::*;
    use crate::coordinator::{
        Coordinator, LineageId, MockCoordinator, PinRootEntry, PinRootOutcome,
    };
    use crate::identity::{
        report_data_for_req, LaunchDigest, TestEvidenceSigner, LAUNCH_DIGEST_LEN,
    };
    use crate::mock_kms::{
        build_pop_transcript, CoordinatorGrantSigner, KmsError, MockKms, ReleaseDeksRequest,
        DEK_LEN, GRANT_ID_LEN,
    };
    use crate::writer_epoch::{
        execute_signed_acquire_writer, execute_signed_fork, prepare_acquire_writer, prepare_fork,
        LeaseOrigin, COORD_REQ_NONCE_LEN,
    };

    struct SeqRng {
        next: u8,
        zero: bool,
    }

    impl SeqRng {
        const fn new(start: u8) -> Self {
            Self {
                next: start,
                zero: false,
            }
        }

        const fn all_zero() -> Self {
            Self {
                next: 0,
                zero: true,
            }
        }
    }

    impl EntropySource for SeqRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            if self.zero {
                dest.fill(0);
                return Ok(());
            }
            for byte in dest.iter_mut() {
                *byte = self.next;
                self.next = self.next.wrapping_add(1).max(1);
            }
            Ok(())
        }
    }

    struct FixedRng([u8; NONCE_LEN]);

    impl EntropySource for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for (d, s) in dest.iter_mut().zip(self.0.iter().cycle()) {
                *d = *s;
            }
            Ok(())
        }
    }

    const LAUNCH_DIGEST: LaunchDigest = [0x42; LAUNCH_DIGEST_LEN];
    const MIN_TCB: u64 = 10;
    const NOW_NS: u64 = 1_000_000;
    const NONCE_TTL_NS: u64 = 60_000;
    const TLS_EXPORTER: [u8; TLS_EXPORTER_LEN] = [0x7e; TLS_EXPORTER_LEN];
    const OTHER_TLS_EXPORTER: [u8; TLS_EXPORTER_LEN] = [0x99; TLS_EXPORTER_LEN];

    struct Fixture {
        evidence_signer: TestEvidenceSigner,
        coord_verifier: CoordAttestationVerifier,
        kms: MockKms,
        grant_signer: CoordinatorGrantSigner,
        identity: BootIdentity,
        other_identity: BootIdentity,
        rng: SeqRng,
    }

    impl Fixture {
        fn new() -> Self {
            let mut rng = SeqRng::new(1);
            let evidence_signer = TestEvidenceSigner::generate(&mut rng).expect("evidence signer");
            let grant_signer = CoordinatorGrantSigner::generate(&mut rng).expect("grant signer");
            let identity = BootIdentity::generate(&mut rng).expect("boot identity");
            let other_identity = BootIdentity::generate(&mut rng).expect("other boot identity");

            let coord_policy = EvidencePolicy {
                expected_domain_tag: AttestationProtocolTag::P0CoordV1,
                expected_launch_digest: LAUNCH_DIGEST,
                min_tcb_version: MIN_TCB,
            };
            let coord_ev = TestEvidenceVerifier::new(*evidence_signer.public_key(), coord_policy)
                .expect("coord evidence verifier");
            let coord_verifier =
                CoordAttestationVerifier::new(coord_ev).expect("coord attestation verifier");

            let kms_policy = EvidencePolicy {
                expected_domain_tag: AttestationProtocolTag::P0KmsV1,
                expected_launch_digest: LAUNCH_DIGEST,
                min_tcb_version: MIN_TCB,
            };
            let kms_ev = TestEvidenceVerifier::new(*evidence_signer.public_key(), kms_policy)
                .expect("kms evidence verifier");
            let mut kms = MockKms::new(kms_ev, *grant_signer.public_key()).expect("mock kms");
            kms.seed_dek("tenant-a", "k1", [0xaa; DEK_LEN])
                .expect("seed dek");

            Self {
                evidence_signer,
                coord_verifier,
                kms,
                grant_signer,
                identity,
                other_identity,
                rng,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn make_coord_request(
            &self,
            identity: &BootIdentity,
            nonce: [u8; NONCE_LEN],
            tls_exporter: &[u8; TLS_EXPORTER_LEN],
            tag: AttestationProtocolTag,
            launch_digest: LaunchDigest,
            tcb_version: u64,
            smt_enabled: bool,
            debug_enabled: bool,
        ) -> CoordAttestRequest {
            let report_data = compute_report_data(
                tag,
                identity.hpke_recipient().public_key(),
                identity.signing_key().public_key(),
                &nonce,
                tls_exporter,
            )
            .expect("report data");
            let evidence = self
                .evidence_signer
                .sign_evidence(
                    tag,
                    launch_digest,
                    tcb_version,
                    smt_enabled,
                    debug_enabled,
                    report_data,
                )
                .expect("sign evidence");
            build_coord_attest_request(identity, nonce, tls_exporter, evidence)
                .expect("build coord attest request")
        }

        fn make_valid_coord_request(&self, nonce: [u8; NONCE_LEN]) -> CoordAttestRequest {
            let req = prepare_coord_attestation_req(&self.identity, nonce, TLS_EXPORTER)
                .expect("prepare coord attestation req");
            let report_data = report_data_for_req(&req).expect("report data for req");
            let evidence = self
                .evidence_signer
                .sign_evidence(
                    AttestationProtocolTag::P0CoordV1,
                    LAUNCH_DIGEST,
                    MIN_TCB,
                    false,
                    false,
                    report_data,
                )
                .expect("sign evidence");
            build_coord_attest_request(&self.identity, nonce, &TLS_EXPORTER, evidence)
                .expect("build coord request")
        }

        fn make_valid_kms_request(
            &self,
            nonce: [u8; NONCE_LEN],
            tag: AttestationProtocolTag,
        ) -> ReleaseDeksRequest {
            let hpke_pubkey = *self.identity.hpke_recipient().public_key();
            let signing_pubkey = *self.identity.signing_key().public_key();
            let tenants = vec!["tenant-a".to_string()];
            let report_data =
                compute_report_data(tag, &hpke_pubkey, &signing_pubkey, &nonce, &TLS_EXPORTER)
                    .expect("report data");
            let evidence = self
                .evidence_signer
                .sign_evidence(tag, LAUNCH_DIGEST, MIN_TCB, false, false, report_data)
                .expect("sign evidence");
            let transcript = build_pop_transcript(
                tag,
                &nonce,
                &TLS_EXPORTER,
                &hpke_pubkey,
                &signing_pubkey,
                &tenants,
            );
            let pop_signature = self.identity.signing_key().sign(&transcript).expect("pop");
            let grant = self
                .grant_signer
                .sign_grant(
                    [0x11; GRANT_ID_LEN],
                    tenants.clone(),
                    Vec::new(),
                    hpke_pubkey,
                    signing_pubkey,
                    NOW_NS,
                    NOW_NS + 10_000,
                )
                .expect("grant");
            ReleaseDeksRequest {
                evidence,
                hpke_pubkey,
                signing_pubkey,
                nonce,
                requested_tenant_ids: tenants,
                pop_signature,
                placement_grant: Some(grant),
            }
        }
    }

    fn make_manifest(
        lineage_id: LineageId,
        seq: u64,
        writer_epoch: u64,
        base: Option<ckpt_types::ManifestId>,
        fill: u8,
    ) -> CheckpointManifest {
        CheckpointManifest {
            lineage_id,
            seq,
            writer_epoch,
            sender_txg: seq.saturating_add(10),
            root_phys_blake3: [fill; DIGEST_128_LEN],
            root_logical_blake3: [fill.wrapping_add(1); DIGEST_128_LEN],
            base,
            index: ObjectRef {
                key: format!("tenant-a/index-{fill:02x}"),
                len: 128,
                blake3_256: [fill.wrapping_add(2); DIGEST_256_LEN],
            },
            packs: vec![ObjectRef {
                key: format!("tenant-a/pack-{fill:02x}"),
                len: 256,
                blake3_256: [fill.wrapping_add(3); DIGEST_256_LEN],
            }],
        }
    }

    #[test]
    fn send_sync_and_debug() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CoordAttestationVerifier>();
        assert_send_sync::<CoordAttestRequest>();
        assert_send_sync::<CoordIssuedNonce>();
        assert_send_sync::<CoordAttestError>();

        let fx = Fixture::new();
        let dbg = format!("{:?}", fx.coord_verifier);
        assert!(dbg.contains("CoordAttestationVerifier"));
        assert!(dbg.contains("P0CoordV1"));
        assert!(!CoordAttestError::UnknownNonce.to_string().is_empty());
        assert!(!CoordAttestError::InvalidEvidencePolicy
            .to_string()
            .is_empty());
    }

    #[test]
    fn constructor_rejects_kms_domain_tag() {
        let mut rng = SeqRng::new(7);
        let signer = TestEvidenceSigner::generate(&mut rng).expect("signer");
        let kms_policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0KmsV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*signer.public_key(), kms_policy).expect("ev");
        assert_eq!(
            CoordAttestationVerifier::new(ev).unwrap_err(),
            CoordAttestError::InvalidEvidencePolicy
        );
    }

    #[test]
    fn issue_nonce_validation() {
        let mut fx = Fixture::new();
        assert_eq!(
            fx.coord_verifier
                .issue_nonce(&mut fx.rng, NOW_NS, 0)
                .unwrap_err(),
            CoordAttestError::InvalidNonceTtl
        );
        assert_eq!(
            fx.coord_verifier
                .issue_nonce(&mut fx.rng, u64::MAX, 1)
                .unwrap_err(),
            CoordAttestError::TimestampOverflow
        );
        let mut zero_rng = SeqRng::all_zero();
        assert_eq!(
            fx.coord_verifier
                .issue_nonce(&mut zero_rng, NOW_NS, NONCE_TTL_NS)
                .unwrap_err(),
            CoordAttestError::Identity(IdentityError::DegenerateKey)
        );
        let mut dup_rng = FixedRng([0x5a; NONCE_LEN]);
        let _ = fx
            .coord_verifier
            .issue_nonce(&mut dup_rng, NOW_NS, NONCE_TTL_NS)
            .expect("first nonce");
        assert_eq!(
            fx.coord_verifier
                .issue_nonce(&mut dup_rng, NOW_NS, NONCE_TTL_NS)
                .unwrap_err(),
            CoordAttestError::DuplicateNonceGenerated
        );
    }

    #[test]
    fn bidirectional_cross_protocol_evidence_replay_rejected() {
        let mut fx = Fixture::new();

        // 1. Valid P0KmsV1 evidence rejected by coordinator verifier.
        let coord_nonce = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("coord nonce");
        let kms_evidence_req = fx.make_coord_request(
            &fx.identity,
            coord_nonce.nonce,
            &TLS_EXPORTER,
            AttestationProtocolTag::P0KmsV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            false,
            false,
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&kms_evidence_req, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0CoordV1,
                actual: AttestationProtocolTag::P0KmsV1,
            })
        );

        // Because evidence failed at step 1, coord_nonce must remain usable.
        let valid_coord_req = fx.make_valid_coord_request(coord_nonce.nonce);
        let session = fx
            .coord_verifier
            .verify_and_open_session(&valid_coord_req, &TLS_EXPORTER, NOW_NS)
            .expect("nonce not burned by cross-protocol replay");
        assert_eq!(
            session.instance_key().as_bytes(),
            fx.identity.signing_key().public_key()
        );

        // 2. Valid P0CoordV1 evidence rejected by MockKms::release_deks.
        let kms_nonce = fx
            .kms
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("kms nonce");
        let coord_evidence_for_kms =
            fx.make_valid_kms_request(kms_nonce.nonce, AttestationProtocolTag::P0CoordV1);
        assert_eq!(
            fx.kms
                .release_deks(&coord_evidence_for_kms, &TLS_EXPORTER, NOW_NS, &mut fx.rng)
                .unwrap_err(),
            KmsError::EvidenceRejected(VerificationError::DomainTagMismatch {
                expected: AttestationProtocolTag::P0KmsV1,
                actual: AttestationProtocolTag::P0CoordV1,
            })
        );
    }

    #[test]
    fn bidirectional_cross_protocol_pop_transcript_rejected() {
        let mut fx = Fixture::new();

        // KMS PoP transcript (both with P0KmsV1 and P0CoordV1 tag bytes) rejected by coordinator.
        for kms_tag in [
            AttestationProtocolTag::P0KmsV1,
            AttestationProtocolTag::P0CoordV1,
        ] {
            let nonce = fx
                .coord_verifier
                .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
                .expect("coord nonce");
            let mut req = fx.make_valid_coord_request(nonce.nonce);
            let kms_transcript = build_pop_transcript(
                kms_tag,
                &nonce.nonce,
                &TLS_EXPORTER,
                &req.hpke_pubkey,
                &req.signing_pubkey,
                &[],
            );
            req.pop_signature = fx
                .identity
                .signing_key()
                .sign(&kms_transcript)
                .expect("sign kms pop");
            assert_eq!(
                fx.coord_verifier
                    .verify_and_open_session(&req, &TLS_EXPORTER, NOW_NS)
                    .unwrap_err(),
                CoordAttestError::ProofOfPossessionFailed
            );
        }

        // Coordinator PoP transcript (both with P0CoordV1 and P0KmsV1 tag bytes) rejected by KMS.
        for coord_tag in [
            AttestationProtocolTag::P0CoordV1,
            AttestationProtocolTag::P0KmsV1,
        ] {
            let nonce = fx
                .kms
                .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
                .expect("kms nonce");
            let mut req = fx.make_valid_kms_request(nonce.nonce, AttestationProtocolTag::P0KmsV1);
            let coord_transcript = build_coord_pop_transcript(
                coord_tag,
                &nonce.nonce,
                &TLS_EXPORTER,
                &req.hpke_pubkey,
                &req.signing_pubkey,
            );
            req.pop_signature = fx
                .identity
                .signing_key()
                .sign(&coord_transcript)
                .expect("sign coord pop");
            assert_eq!(
                fx.kms
                    .release_deks(&req, &TLS_EXPORTER, NOW_NS, &mut fx.rng)
                    .unwrap_err(),
                KmsError::ProofOfPossessionFailed
            );
        }
    }

    #[test]
    fn evidence_policy_and_tamper_checks_do_not_burn_nonce() {
        let mut fx = Fixture::new();
        let nonce = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("nonce");

        // Tampered evidence fields -> InvalidEvidenceSignature.
        let base = fx.make_valid_coord_request(nonce.nonce);
        let mut tampered_sig = base.clone();
        tampered_sig.evidence.signature[0] ^= 0x01;
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&tampered_sig, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::InvalidEvidenceSignature)
        );
        let mut tampered_tcb = base.clone();
        tampered_tcb.evidence.tcb_version += 1;
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&tampered_tcb, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::InvalidEvidenceSignature)
        );
        let mut tampered_rd = base;
        tampered_rd.evidence.report_data[0] ^= 0xff;
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&tampered_rd, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::InvalidEvidenceSignature)
        );

        // Wrong launch digest.
        let bad_digest = fx.make_coord_request(
            &fx.identity,
            nonce.nonce,
            &TLS_EXPORTER,
            AttestationProtocolTag::P0CoordV1,
            [0x99; LAUNCH_DIGEST_LEN],
            MIN_TCB,
            false,
            false,
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&bad_digest, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::LaunchDigestMismatch)
        );

        // Old TCB version.
        let old_tcb = fx.make_coord_request(
            &fx.identity,
            nonce.nonce,
            &TLS_EXPORTER,
            AttestationProtocolTag::P0CoordV1,
            LAUNCH_DIGEST,
            MIN_TCB - 1,
            false,
            false,
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&old_tcb, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::TcbVersionTooLow {
                min_required: MIN_TCB,
                actual: MIN_TCB - 1,
            })
        );

        // SMT enabled.
        let smt_on = fx.make_coord_request(
            &fx.identity,
            nonce.nonce,
            &TLS_EXPORTER,
            AttestationProtocolTag::P0CoordV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            true,
            false,
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&smt_on, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::SmtEnabled)
        );

        // Debug enabled.
        let debug_on = fx.make_coord_request(
            &fx.identity,
            nonce.nonce,
            &TLS_EXPORTER,
            AttestationProtocolTag::P0CoordV1,
            LAUNCH_DIGEST,
            MIN_TCB,
            false,
            true,
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&debug_on, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::EvidenceRejected(VerificationError::DebugEnabled)
        );

        // Valid attempt with the exact same nonce MUST still succeed.
        let valid = fx.make_valid_coord_request(nonce.nonce);
        let session = fx
            .coord_verifier
            .verify_and_open_session(&valid, &TLS_EXPORTER, NOW_NS)
            .expect("valid request succeeds after failed step-1 attempts");
        assert_eq!(
            session.instance_key().as_bytes(),
            fx.identity.signing_key().public_key()
        );
    }

    #[test]
    fn nonce_unknown_replayed_and_expired_rejected() {
        let mut fx = Fixture::new();

        // Unknown nonce.
        let unknown = fx.make_valid_coord_request([0xee; NONCE_LEN]);
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&unknown, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::UnknownNonce
        );

        // Expired nonce (at exact expiration boundary and past expiration).
        let exp = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("exp nonce");
        let exp_req = fx.make_valid_coord_request(exp.nonce);
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&exp_req, &TLS_EXPORTER, exp.expires_at_ns)
                .unwrap_err(),
            CoordAttestError::ExpiredNonce {
                expires_at_ns: exp.expires_at_ns,
                now_ns: exp.expires_at_ns,
            }
        );

        // Replayed nonce after success.
        let n = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("nonce");
        let req = fx.make_valid_coord_request(n.nonce);
        let _ = fx
            .coord_verifier
            .verify_and_open_session(&req, &TLS_EXPORTER, NOW_NS)
            .expect("first open ok");
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req, &TLS_EXPORTER, NOW_NS + 1)
                .unwrap_err(),
            CoordAttestError::ReplayedNonce
        );
    }

    #[test]
    fn report_data_and_pop_failures_consume_nonce() {
        let mut fx = Fixture::new();

        // Step 3: Mismatched server session_tls_exporter fails and consumes nonce.
        let n1 = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("n1");
        let req1 = fx.make_valid_coord_request(n1.nonce);
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req1, &OTHER_TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ReportDataMismatch
        );
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req1, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ReplayedNonce
        );

        // Step 3: Substituted hpke_pubkey fails REPORT_DATA check.
        let n2 = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("n2");
        let mut req2 = fx.make_valid_coord_request(n2.nonce);
        req2.hpke_pubkey[0] ^= 0x01;
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req2, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ReportDataMismatch
        );

        // Step 4: Tampered PoP signature fails and consumes nonce.
        let n3 = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("n3");
        let mut req3 = fx.make_valid_coord_request(n3.nonce);
        req3.pop_signature[0] ^= 0x80;
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req3, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ProofOfPossessionFailed
        );
        let valid3 = fx.make_valid_coord_request(n3.nonce);
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&valid3, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ReplayedNonce
        );

        // Step 4: PoP signed by a different BootIdentity key fails.
        let n4 = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("n4");
        let mut req4 = fx.make_valid_coord_request(n4.nonce);
        let transcript = build_coord_pop_transcript(
            AttestationProtocolTag::P0CoordV1,
            &n4.nonce,
            &TLS_EXPORTER,
            &req4.hpke_pubkey,
            &req4.signing_pubkey,
        );
        req4.pop_signature = fx
            .other_identity
            .signing_key()
            .sign(&transcript)
            .expect("other sign");
        assert_eq!(
            fx.coord_verifier
                .verify_and_open_session(&req4, &TLS_EXPORTER, NOW_NS)
                .unwrap_err(),
            CoordAttestError::ProofOfPossessionFailed
        );
    }

    #[test]
    fn happy_path_attested_session_runs_acquire_pin_and_fork() {
        let mut fx = Fixture::new();
        let mut coord = MockCoordinator::new();

        // Attest BootIdentity under P0CoordV1 and open a CoordinatorSession.
        let nonce = fx
            .coord_verifier
            .issue_nonce(&mut fx.rng, NOW_NS, NONCE_TTL_NS)
            .expect("nonce");
        let attest_req = fx.make_valid_coord_request(nonce.nonce);
        let session = fx
            .coord_verifier
            .verify_and_open_session(&attest_req, &TLS_EXPORTER, NOW_NS)
            .expect("open attested coordinator session");

        let parent_lineage = [0x01; LINEAGE_ID_LEN];
        let child_lineage = [0x02; LINEAGE_ID_LEN];

        // Signed acquire_writer (initial lineage creation) via prepare_* -> execute_signed_*.
        let acq_nonce = [0xa1; COORD_REQ_NONCE_LEN];
        let prepared_acq = prepare_acquire_writer(
            &coord,
            fx.identity.signing_key(),
            parent_lineage,
            None,
            acq_nonce,
        )
        .expect("prepare acquire writer");
        assert_eq!(prepared_acq.origin(), LeaseOrigin::Resume);
        let lease = execute_signed_acquire_writer(
            &mut coord,
            &prepared_acq.signed_request,
            session.instance_key(),
            &acq_nonce,
            prepared_acq.head_seq(),
            prepared_acq.origin(),
        )
        .expect("execute signed acquire writer");
        assert_eq!(lease.writer_epoch(), 1);
        assert_eq!(lease.lineage_id(), parent_lineage);

        // PinRoots on the attested session.
        let m1 = make_manifest(parent_lineage, 1, lease.writer_epoch(), None, 0x10);
        let (_, m1_id) = m1.encode_with_id().expect("encode m1");
        let outcomes = coord
            .pin_roots(
                &session,
                &[PinRootEntry {
                    lineage_id: parent_lineage,
                    writer_epoch: lease.writer_epoch(),
                    expected_head: None,
                    new_head: m1_id,
                }],
            )
            .expect("pin_roots");
        assert_eq!(
            outcomes,
            vec![PinRootOutcome::Pinned {
                head: m1_id,
                writer_epoch: 1,
            }]
        );

        // A different key cannot pin on parent_lineage under the active epoch.
        let rogue_session = CoordinatorSession::new(
            InstanceKey::new(fx.other_identity.signing_key().public_key()).expect("rogue key"),
        );
        let rogue_m = make_manifest(parent_lineage, 2, 1, Some(m1_id), 0x20);
        let (_, rogue_id) = rogue_m.encode_with_id().expect("encode rogue");
        let rogue_outcomes = coord
            .pin_roots(
                &rogue_session,
                &[PinRootEntry {
                    lineage_id: parent_lineage,
                    writer_epoch: 1,
                    expected_head: Some(m1_id),
                    new_head: rogue_id,
                }],
            )
            .expect("rogue pin_roots rpc");
        assert_eq!(rogue_outcomes, vec![PinRootOutcome::UnauthorizedKey]);

        // Signed fork via prepare_fork -> execute_signed_fork using the attested session key.
        let fork_nonce = [0xb2; COORD_REQ_NONCE_LEN];
        let prepared_fork = prepare_fork(
            fx.identity.signing_key(),
            parent_lineage,
            &m1,
            child_lineage,
            fork_nonce,
        )
        .expect("prepare fork");
        let fork_lease = execute_signed_fork(
            &mut coord,
            &prepared_fork.signed_request,
            session.instance_key(),
            &fork_nonce,
            prepared_fork.forked_seq(),
        )
        .expect("execute signed fork");
        assert_eq!(fork_lease.origin(), LeaseOrigin::Fork);
        assert_eq!(fork_lease.writer_epoch(), 1);
        assert_eq!(fork_lease.head(), Some(m1_id));

        // Resume the un-advanced forked child lineage (propagating ForkRootResume).
        let resume_nonce = [0xc3; COORD_REQ_NONCE_LEN];
        let prepared_resume = prepare_acquire_writer(
            &coord,
            fx.identity.signing_key(),
            child_lineage,
            Some(&m1),
            resume_nonce,
        )
        .expect("prepare fork-root resume");
        assert_eq!(prepared_resume.origin(), LeaseOrigin::ForkRootResume);
        let resumed_lease = execute_signed_acquire_writer(
            &mut coord,
            &prepared_resume.signed_request,
            session.instance_key(),
            &resume_nonce,
            prepared_resume.head_seq(),
            prepared_resume.origin(),
        )
        .expect("execute fork-root resume");
        assert_eq!(resumed_lease.origin(), LeaseOrigin::ForkRootResume);
        assert_eq!(resumed_lease.writer_epoch(), 2);

        // Pin child manifest m2 on child_lineage with the attested session.
        let m2 = make_manifest(
            child_lineage,
            2,
            resumed_lease.writer_epoch(),
            Some(m1_id),
            0x30,
        );
        let (_, m2_id) = m2.encode_with_id().expect("encode m2");
        let child_outcomes = coord
            .pin_roots(
                &session,
                &[PinRootEntry {
                    lineage_id: child_lineage,
                    writer_epoch: resumed_lease.writer_epoch(),
                    expected_head: Some(m1_id),
                    new_head: m2_id,
                }],
            )
            .expect("child pin_roots");
        assert_eq!(
            child_outcomes,
            vec![PinRootOutcome::Pinned {
                head: m2_id,
                writer_epoch: 2,
            }]
        );
    }

    #[test]
    fn constructor_rejects_zero_nonce_capacity() {
        let mut rng = SeqRng::new(9);
        let signer = TestEvidenceSigner::generate(&mut rng).expect("signer");
        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*signer.public_key(), policy).expect("ev");
        assert_eq!(
            CoordAttestationVerifier::with_max_nonces(ev, 0).unwrap_err(),
            CoordAttestError::InvalidNonceCapacity
        );
    }

    #[test]
    fn bounded_nonce_table_purges_expired_and_enforces_backpressure() {
        const CAP: usize = 4;
        let mut fx = Fixture::new();
        let coord_policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: LAUNCH_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let ev = TestEvidenceVerifier::new(*fx.evidence_signer.public_key(), coord_policy)
            .expect("coord evidence verifier");
        let mut verifier =
            CoordAttestationVerifier::with_max_nonces(ev, CAP).expect("bounded verifier");
        assert_eq!(verifier.max_pending_nonces(), CAP);
        assert_eq!(verifier.retained_nonce_count(), 0);
        assert_eq!(
            CoordAttestationVerifier::new(
                TestEvidenceVerifier::new(
                    *fx.evidence_signer.public_key(),
                    EvidencePolicy {
                        expected_domain_tag: AttestationProtocolTag::P0CoordV1,
                        expected_launch_digest: LAUNCH_DIGEST,
                        min_tcb_version: MIN_TCB,
                    },
                )
                .expect("ev"),
            )
            .expect("default verifier")
            .max_pending_nonces(),
            DEFAULT_MAX_PENDING_NONCES
        );

        let mut now = NOW_NS;
        let ttl = 1_000u64;

        // Sustained issuance across multiple waves exceeding CAP many times over.
        for wave in 0..8u64 {
            let n_ok = verifier
                .issue_nonce(&mut fx.rng, now, ttl)
                .expect("issue ok nonce");
            let n_bad_then_ok = verifier
                .issue_nonce(&mut fx.rng, now, ttl)
                .expect("issue retry nonce");
            let n_step3_fail = verifier
                .issue_nonce(&mut fx.rng, now, ttl)
                .expect("issue step3 nonce");
            let n_expire = verifier
                .issue_nonce(&mut fx.rng, now, ttl)
                .expect("issue expiring nonce");
            assert_eq!(verifier.retained_nonce_count(), CAP);

            // Hard cap enforced: issuing another live nonce fails closed without
            // evicting any unexpired entry.
            assert_eq!(
                verifier.issue_nonce(&mut fx.rng, now, ttl).unwrap_err(),
                CoordAttestError::NonceTableFull { capacity: CAP }
            );
            assert_eq!(verifier.retained_nonce_count(), CAP);

            // 1. Valid request succeeds and consumes n_ok; unexpired replay returns ReplayedNonce.
            let req_ok = fx.make_valid_coord_request(n_ok.nonce);
            let _ = verifier
                .verify_and_open_session(&req_ok, &TLS_EXPORTER, now + 10)
                .expect("valid session opens");
            assert_eq!(
                verifier
                    .verify_and_open_session(&req_ok, &TLS_EXPORTER, now + 20)
                    .unwrap_err(),
                CoordAttestError::ReplayedNonce
            );

            // 2. Bad evidence fails at step 1 without burning n_bad_then_ok, then valid retry succeeds.
            let bad_ev_req = fx.make_coord_request(
                &fx.identity,
                n_bad_then_ok.nonce,
                &TLS_EXPORTER,
                AttestationProtocolTag::P0CoordV1,
                LAUNCH_DIGEST,
                MIN_TCB - 1,
                false,
                false,
            );
            assert_eq!(
                verifier
                    .verify_and_open_session(&bad_ev_req, &TLS_EXPORTER, now + 30)
                    .unwrap_err(),
                CoordAttestError::EvidenceRejected(VerificationError::TcbVersionTooLow {
                    min_required: MIN_TCB,
                    actual: MIN_TCB - 1,
                })
            );
            let retry_req = fx.make_valid_coord_request(n_bad_then_ok.nonce);
            let _ = verifier
                .verify_and_open_session(&retry_req, &TLS_EXPORTER, now + 40)
                .expect("bad evidence did not burn nonce");

            // 3. Step-3 failure consumes n_step3_fail; still retained until expiry.
            let req_step3 = fx.make_valid_coord_request(n_step3_fail.nonce);
            assert_eq!(
                verifier
                    .verify_and_open_session(&req_step3, &OTHER_TLS_EXPORTER, now + 50)
                    .unwrap_err(),
                CoordAttestError::ReportDataMismatch
            );
            assert_eq!(
                verifier
                    .verify_and_open_session(&req_step3, &TLS_EXPORTER, now + 60)
                    .unwrap_err(),
                CoordAttestError::ReplayedNonce
            );

            // All 4 unexpired entries (3 consumed, 1 pending) stay retained within CAP.
            assert_eq!(verifier.retained_nonce_count(), CAP);
            assert_eq!(
                verifier
                    .issue_nonce(&mut fx.rng, now + 100, ttl)
                    .unwrap_err(),
                CoordAttestError::NonceTableFull { capacity: CAP }
            );

            // Advance clock to expiry boundary: even waves hit ExpiredNonce on a
            // pending nonce; odd waves hit ExpiredNonce on a consumed nonce. Both
            // purge all expired records from the table.
            now += ttl;
            if wave % 2 == 0 {
                let expired_req = fx.make_valid_coord_request(n_expire.nonce);
                assert_eq!(
                    verifier
                        .verify_and_open_session(&expired_req, &TLS_EXPORTER, now)
                        .unwrap_err(),
                    CoordAttestError::ExpiredNonce {
                        expires_at_ns: n_expire.expires_at_ns,
                        now_ns: now,
                    }
                );
                assert_eq!(verifier.retained_nonce_count(), 0);
            } else {
                // Expired consumed nonce also reports ExpiredNonce and purges table.
                assert_eq!(
                    verifier
                        .verify_and_open_session(&req_ok, &TLS_EXPORTER, now)
                        .unwrap_err(),
                    CoordAttestError::ExpiredNonce {
                        expires_at_ns: n_ok.expires_at_ns,
                        now_ns: now,
                    }
                );
                assert_eq!(verifier.retained_nonce_count(), 0);
            }
            assert!(verifier.retained_nonce_count() <= CAP);
        }

        // Verify issue_nonce itself purges expired entries without needing a verify call.
        for _ in 0..CAP {
            let _ = verifier
                .issue_nonce(&mut fx.rng, now, ttl)
                .expect("fill table");
        }
        assert_eq!(verifier.retained_nonce_count(), CAP);
        assert_eq!(
            verifier.issue_nonce(&mut fx.rng, now, ttl).unwrap_err(),
            CoordAttestError::NonceTableFull { capacity: CAP }
        );
        let reclaimed = verifier
            .issue_nonce(&mut fx.rng, now + ttl, ttl)
            .expect("expired entries purged on issue_nonce");
        assert_eq!(verifier.retained_nonce_count(), 1);
        assert_eq!(reclaimed.expires_at_ns, now + 2 * ttl);
        assert!(!CoordAttestError::InvalidNonceCapacity
            .to_string()
            .is_empty());
        assert!(!CoordAttestError::NonceTableFull { capacity: CAP }
            .to_string()
            .is_empty());
    }
}
