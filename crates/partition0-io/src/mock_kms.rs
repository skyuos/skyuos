//! Mock KMS enforcing every §8.1 step 4 check and HPKE-style DEK release.
//!
//! Implements `KM02-mock-kms` per `docs/skyuos-design.md` §8.1:
//! - [`MockKms::issue_nonce`] mints unique, expiring challenge nonces bound to a
//!   single session.
//! - [`MockKms::release_deks`] enforces every §8.1 step 4 verification check in
//!   strict order before releasing any key material:
//!   1. Hardware/test attestation evidence via [`TestEvidenceVerifier`]
//!      (signature authenticity, exact [`AttestationProtocolTag::P0KmsV1`]
//!      domain tag rejecting `"skyuos/p0-coord/v1"` replays, launch digest,
//!      minimum TCB version, `POLICY[SMT] == 0`, and debugging disabled).
//!   2. Nonce freshness (known, not previously consumed, `now_ns < expires_at_ns`);
//!      matching unexpired nonces are marked consumed immediately so replays fail.
//!   3. `REPORT_DATA` recomputation from `(P0KmsV1, hpke_pubkey, signing_pubkey,
//!      nonce, session_tls_exporter)` using the KMS's own TLS exporter value,
//!      compared in constant time against `evidence.report_data`.
//!   4. Proof of possession (Ed25519 signature from the attested `signing_pubkey`
//!      over the canonical domain-separated transcript from [`build_pop_transcript`]).
//!   5. Coordinator-signed [`PlacementGrant`] authorization (signature checked
//!      first, unexpired validity window, exact target `(hpke_pubkey,
//!      signing_pubkey)` binding, and every requested tenant authorized).
//! - On success, [`MockKms::release_deks`] looks up all requested tenant DEKs
//!   atomically and seals each under a fresh ephemeral X25519 DHKEM key pair,
//!   HKDF-SHA512, and Encrypt-then-MAC HMAC-SHA512 with `(tenant_id, key_id, enc)`
//!   as associated data ([`ReleasedDekEnvelope`]).
//!
//! # Cryptographic note
//!
//! To keep `partition0-io` `#![no_std]` with zero new Cargo dependencies, the
//! mock envelope uses real X25519 Diffie-Hellman (compatible with
//! [`HpkeRecipientHandle::diffie_hellman`]) paired with HKDF-SHA512 and an
//! Encrypt-then-MAC HMAC-SHA512 stream construction under a mock-specific suite
//! domain tag. `KM03` + `KM05` provide real RFC 9180 HPKE Base mode (`hpke.rs`):
//! the host executes the full HPKE pipeline (including
//! [`HpkeRecipientHandle::diffie_hellman`]) on `aws-lc-rs`, while
//! `x86_64-unknown-none` runs 128-bit scalar- and projective-blinded
//! dual-checked X25519 (`x25519_blinded.rs`) with pure-Rust `hkdf`/`sha2`/`aes-gcm`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hpke::{hpke_open_base_with_handle, hpke_seal_base, HpkeError, HPKE_TAG_LEN};
use crate::identity::{
    compute_report_data, verify_ed25519_signature, AttestationEvidence, AttestationProtocolTag,
    EntropySource, HpkeRecipientHandle, IdentityError, TestEvidenceVerifier, VerificationError,
    ED25519_PUBKEY_LEN, ED25519_SIGNATURE_LEN, NONCE_LEN, TLS_EXPORTER_LEN, X25519_KEY_LEN,
};

/// Byte length of a tenant data-encryption key (AES-256 DEK).
pub const DEK_LEN: usize = 32;

/// Byte length of the HMAC-SHA512 authentication tag on [`ReleasedDekEnvelope`].
pub const DEK_TAG_LEN: usize = 32;

/// Byte length of a [`PlacementGrant`] identifier.
pub const GRANT_ID_LEN: usize = 16;

/// Domain-separated `info` string for RFC 9180 HPKE DEK release (§8.1 step 5).
pub const KMS_HPKE_INFO: &[u8] = b"skyuos/p0-kms-hpke/v1";

/// Domain-separation prefix for RFC 9180 HPKE DEK associated data binding `(tenant_id, key_id)`.
pub const KMS_HPKE_AAD_DOMAIN: &[u8] = b"skyuos/p0-kms-hpke-aad/v1";

/// SHA-512 internal block size in bytes (RFC 2104 / FIPS 180-4).
const SHA512_BLOCK_LEN: usize = 128;

/// SHA-512 digest length in bytes.
const SHA512_DIGEST_LEN: usize = 64;

/// Domain-separation prefix for the §8.1 proof-of-possession session transcript.
const POP_TRANSCRIPT_DOMAIN: &[u8] = b"skyuos/p0-kms-pop/v1";

/// Domain-separation prefix for the canonical [`PlacementGrant`] signing payload.
const PLACEMENT_GRANT_DOMAIN: &[u8] = b"skyuos/placement-grant/v1";

/// Domain-separation prefix for ephemeral X25519 sender key derivation.
const HPKE_EPH_SEED_DOMAIN: &[u8] = b"skyuos/mock-kms-hpke-eph/v1";

/// Distinct suite identifier for the mock DHKEM(X25519) + HKDF-SHA512 envelope.
const MOCK_DHKEM_SUITE_ID: &[u8] = b"skyuos/mock-kms-dhkem-x25519-sha512/v1";

/// Info label for extracting the mock DHKEM shared secret.
const MOCK_DHKEM_SECRET_LABEL: &[u8] = b"shared_secret";

/// Salt for deriving per-DEK encryption and MAC keys from the DHKEM shared secret.
const MOCK_DEK_PRK_SALT: &[u8] = b"skyuos/mock-kms-dek-prk/v1";

/// Domain-separation prefix for the per-DEK associated data encoding.
const MOCK_DEK_AAD_DOMAIN: &[u8] = b"skyuos/mock-kms-dek-aad/v1";

/// Domain-separation prefix for the HMAC-SHA512 keystream pad.
const MOCK_DEK_PAD_DOMAIN: &[u8] = b"skyuos/mock-kms-dek-pad/v1";

/// Domain-separation prefix for the Encrypt-then-MAC authentication tag.
const MOCK_DEK_MAC_DOMAIN: &[u8] = b"skyuos/mock-kms-dek-mac/v1";

/// Errors returned by [`MockKms`], [`CoordinatorGrantSigner`], and DEK envelope helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsError {
    /// The supplied [`TestEvidenceVerifier`] was not configured for
    /// [`AttestationProtocolTag::P0KmsV1`].
    InvalidEvidencePolicy,
    /// The configured coordinator verifying key bytes are invalid.
    InvalidCoordinatorKey,
    /// Nonce TTL must be strictly positive.
    InvalidNonceTtl,
    /// Computing an expiration timestamp overflowed `u64`.
    TimestampOverflow,
    /// The entropy source produced a nonce already present in the KMS table.
    DuplicateNonceGenerated,
    /// Cryptographic key, entropy, or signing helper error from `identity`.
    Identity(IdentityError),
    /// §8.1 step 4.1: Attestation evidence failed verification.
    EvidenceRejected(VerificationError),
    /// §8.1 step 4.2: Presented nonce was never issued by this KMS.
    UnknownNonce,
    /// §8.1 step 4.2: Presented nonce was already consumed (replay attempt).
    ReplayedNonce,
    /// §8.1 step 4.2: Presented nonce has expired (`now_ns >= expires_at_ns`).
    ExpiredNonce {
        /// Timestamp at which the nonce expired.
        expires_at_ns: u64,
        /// Current KMS clock timestamp.
        now_ns: u64,
    },
    /// §8.1 step 4.3: Recomputed `REPORT_DATA` did not match `evidence.report_data`.
    ReportDataMismatch,
    /// §8.1 step 4.4: Proof-of-possession signature failed verification.
    ProofOfPossessionFailed,
    /// §8.1 step 4.5: Request did not include a coordinator placement grant.
    MissingPlacementGrant,
    /// §8.1 step 4.5: Placement grant coordinator signature is invalid.
    InvalidPlacementGrantSignature,
    /// §8.1 step 4.5: Placement grant has an invalid validity window (`expires_at_ns <= issued_at_ns`).
    InvalidPlacementGrantWindow,
    /// §8.1 step 4.5: Placement grant is not yet valid (`now_ns < issued_at_ns`).
    PlacementGrantNotYetValid {
        /// Grant issuance timestamp.
        issued_at_ns: u64,
        /// Current KMS clock timestamp.
        now_ns: u64,
    },
    /// §8.1 step 4.5: Placement grant has expired (`now_ns >= expires_at_ns`).
    ExpiredPlacementGrant {
        /// Grant expiration timestamp.
        expires_at_ns: u64,
        /// Current KMS clock timestamp.
        now_ns: u64,
    },
    /// §8.1 step 4.5: Placement grant targets a different `(hpke_pubkey, signing_pubkey)` pair.
    PlacementGrantKeyMismatch,
    /// Request listed no tenant IDs.
    EmptyTenantRequest,
    /// Request listed the same tenant ID more than once.
    DuplicateTenantRequest,
    /// A tenant ID or key ID string was empty.
    InvalidIdentifier,
    /// §8.1 step 4.5: Placement grant does not authorize one or more requested tenants.
    TenantNotAuthorized,
    /// No DEK is seeded in the KMS for a requested tenant.
    UnknownTenantDek,
    /// Envelope HMAC tag verification failed (tampered ciphertext, tag, or AAD).
    EnvelopeAuthenticationFailed,
    /// RFC 9180 HPKE DEK sealing or opening failed.
    Hpke(HpkeError),
}

impl fmt::Display for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidencePolicy => {
                f.write_str("evidence verifier policy must require AttestationProtocolTag::P0KmsV1")
            }
            Self::InvalidCoordinatorKey => f.write_str("invalid coordinator verifying public key"),
            Self::InvalidNonceTtl => f.write_str("nonce TTL must be nonzero"),
            Self::TimestampOverflow => f.write_str("timestamp overflow"),
            Self::DuplicateNonceGenerated => f.write_str("duplicate nonce generated"),
            Self::Identity(err) => write!(f, "identity error: {err}"),
            Self::EvidenceRejected(err) => write!(f, "attestation evidence rejected: {err}"),
            Self::UnknownNonce => f.write_str("unknown KMS challenge nonce"),
            Self::ReplayedNonce => f.write_str("replayed KMS challenge nonce"),
            Self::ExpiredNonce {
                expires_at_ns,
                now_ns,
            } => write!(
                f,
                "expired KMS challenge nonce (expired at {expires_at_ns}, now {now_ns})"
            ),
            Self::ReportDataMismatch => {
                f.write_str("recomputed REPORT_DATA does not match evidence")
            }
            Self::ProofOfPossessionFailed => f.write_str("proof-of-possession signature invalid"),
            Self::MissingPlacementGrant => f.write_str("missing coordinator placement grant"),
            Self::InvalidPlacementGrantSignature => {
                f.write_str("invalid coordinator placement grant signature")
            }
            Self::InvalidPlacementGrantWindow => {
                f.write_str("placement grant has invalid validity window")
            }
            Self::PlacementGrantNotYetValid {
                issued_at_ns,
                now_ns,
            } => write!(
                f,
                "placement grant not yet valid (issued at {issued_at_ns}, now {now_ns})"
            ),
            Self::ExpiredPlacementGrant {
                expires_at_ns,
                now_ns,
            } => write!(
                f,
                "expired placement grant (expired at {expires_at_ns}, now {now_ns})"
            ),
            Self::PlacementGrantKeyMismatch => {
                f.write_str("placement grant target keys do not match attested keys")
            }
            Self::EmptyTenantRequest => f.write_str("DEK release request contained no tenant IDs"),
            Self::DuplicateTenantRequest => {
                f.write_str("DEK release request contained duplicate tenant IDs")
            }
            Self::InvalidIdentifier => f.write_str("tenant ID and key ID must be non-empty"),
            Self::TenantNotAuthorized => {
                f.write_str("placement grant does not authorize requested tenant")
            }
            Self::UnknownTenantDek => f.write_str("no DEK seeded for requested tenant"),
            Self::EnvelopeAuthenticationFailed => {
                f.write_str("DEK envelope authentication tag verification failed")
            }
            Self::Hpke(err) => write!(f, "HPKE error: {err}"),
        }
    }
}

impl core::error::Error for KmsError {}

impl From<IdentityError> for KmsError {
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl From<HpkeError> for KmsError {
    fn from(err: HpkeError) -> Self {
        Self::Hpke(err)
    }
}

/// Challenge nonce issued by [`MockKms::issue_nonce`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IssuedNonce {
    /// Random 32-byte challenge nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Expiration timestamp in nanoseconds (valid while `now_ns < expires_at_ns`).
    pub expires_at_ns: u64,
}

/// Short-lived coordinator-signed grant assigning tenants (and optionally agents)
/// to a specific Partition 0 boot identity (§8.1 step 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementGrant {
    /// Identifier of this placement grant.
    pub grant_id: [u8; GRANT_ID_LEN],
    /// Tenant identifiers authorized by this grant.
    pub tenant_ids: Vec<String>,
    /// Optional agent identifiers assigned to this Partition 0 instance.
    pub agent_ids: Vec<String>,
    /// Attested X25519 HPKE recipient public key of the target Partition 0.
    pub target_hpke_pubkey: [u8; X25519_KEY_LEN],
    /// Attested Ed25519 signing public key of the target Partition 0.
    pub target_signing_pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Issuance timestamp in nanoseconds (valid when `now_ns >= issued_at_ns`).
    pub issued_at_ns: u64,
    /// Expiration timestamp in nanoseconds (valid when `now_ns < expires_at_ns`).
    pub expires_at_ns: u64,
    /// Coordinator Ed25519 signature over [`Self::signing_payload`].
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl PlacementGrant {
    /// Returns the canonical, length-prefixed, domain-separated bytes covered by
    /// [`Self::signature`].
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(PLACEMENT_GRANT_DOMAIN);
        buf.extend_from_slice(&self.grant_id);
        buf.extend_from_slice(&self.target_hpke_pubkey);
        buf.extend_from_slice(&self.target_signing_pubkey);
        buf.extend_from_slice(&self.issued_at_ns.to_le_bytes());
        buf.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        push_len_prefixed_str_list(&mut buf, &self.tenant_ids);
        push_len_prefixed_str_list(&mut buf, &self.agent_ids);
        buf
    }
}

/// Test/mock coordinator signer that mints Ed25519-signed [`PlacementGrant`]s.
pub struct CoordinatorGrantSigner {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl CoordinatorGrantSigner {
    /// Creates a grant signer from a 32-byte Ed25519 seed, zeroizing the local
    /// copy before returning.
    pub fn from_seed(mut seed: [u8; 32]) -> Result<Self, KmsError> {
        let res = Self::from_seed_ref(&seed);
        seed.zeroize();
        res
    }

    fn from_seed_ref(seed: &[u8; 32]) -> Result<Self, KmsError> {
        if is_all_zero(seed) {
            return Err(KmsError::Identity(IdentityError::DegenerateKey));
        }
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Generates a grant signer from an [`EntropySource`].
    pub fn generate<E: EntropySource + ?Sized>(entropy: &mut E) -> Result<Self, KmsError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        entropy.fill_bytes(&mut *seed)?;
        Self::from_seed_ref(&seed)
    }

    /// Returns the coordinator's 32-byte Ed25519 verifying public key.
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> &[u8; ED25519_PUBKEY_LEN] {
        self.verifying_key.as_bytes()
    }

    /// Constructs and signs a [`PlacementGrant`] with verify-after-sign.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_grant(
        &self,
        grant_id: [u8; GRANT_ID_LEN],
        tenant_ids: Vec<String>,
        agent_ids: Vec<String>,
        target_hpke_pubkey: [u8; X25519_KEY_LEN],
        target_signing_pubkey: [u8; ED25519_PUBKEY_LEN],
        issued_at_ns: u64,
        expires_at_ns: u64,
    ) -> Result<PlacementGrant, KmsError> {
        let mut grant = PlacementGrant {
            grant_id,
            tenant_ids,
            agent_ids,
            target_hpke_pubkey,
            target_signing_pubkey,
            issued_at_ns,
            expires_at_ns,
            signature: [0u8; ED25519_SIGNATURE_LEN],
        };
        let payload = grant.signing_payload();
        let sig = self.signing_key.sign(&payload);
        self.verifying_key
            .verify_strict(&payload, &sig)
            .map_err(|_| KmsError::Identity(IdentityError::SigningVerificationFailed))?;
        grant.signature = sig.to_bytes();
        Ok(grant)
    }
}

impl fmt::Debug for CoordinatorGrantSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorGrantSigner")
            .field("public_key", self.verifying_key.as_bytes())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Client request submitted to [`MockKms::release_deks`].
///
/// The session's TLS exporter value is deliberately NOT carried here: the KMS
/// supplies its own side's exporter value separately to [`MockKms::release_deks`]
/// so cross-session replays cannot spoof channel binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseDeksRequest {
    /// Attestation evidence produced under [`AttestationProtocolTag::P0KmsV1`].
    pub evidence: AttestationEvidence,
    /// Partition 0 boot X25519 HPKE recipient public key.
    pub hpke_pubkey: [u8; X25519_KEY_LEN],
    /// Partition 0 boot Ed25519 signing public key.
    pub signing_pubkey: [u8; ED25519_PUBKEY_LEN],
    /// Challenge nonce previously issued by [`MockKms::issue_nonce`].
    pub nonce: [u8; NONCE_LEN],
    /// Tenant identifiers whose DEKs are requested.
    pub requested_tenant_ids: Vec<String>,
    /// Ed25519 signature by `signing_pubkey` over [`build_pop_transcript`].
    pub pop_signature: [u8; ED25519_SIGNATURE_LEN],
    /// Coordinator-issued placement grant authorizing this identity for the tenants.
    pub placement_grant: Option<PlacementGrant>,
}

/// Encapsulated DEK released by [`MockKms::release_deks`] (§8.1 step 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasedDekEnvelope {
    /// Ephemeral X25519 sender public key (`enc`).
    pub enc: [u8; X25519_KEY_LEN],
    /// Tenant identifier bound into the envelope associated data.
    pub tenant_id: String,
    /// DEK version/key identifier bound into the envelope associated data.
    pub key_id: String,
    /// Encrypted 32-byte DEK payload.
    pub ciphertext: [u8; DEK_LEN],
    /// Truncated HMAC-SHA512 authentication tag over associated data and ciphertext.
    pub tag: [u8; DEK_TAG_LEN],
}

/// RFC 9180 HPKE Base mode encapsulated DEK (`DHKEM(X25519, HKDF-SHA256)`,
/// `HKDF-SHA256`, `AES-256-GCM`) released by [`MockKms::release_deks_hpke`] (§8.1 step 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeDekEnvelope {
    /// Encapsulated ephemeral X25519 sender public key (`enc`).
    pub enc: [u8; X25519_KEY_LEN],
    /// Tenant identifier bound into the HPKE associated data.
    pub tenant_id: String,
    /// DEK version/key identifier bound into the HPKE associated data.
    pub key_id: String,
    /// `AES-256-GCM` ciphertext of the 32-byte DEK concatenated with its 16-byte tag.
    pub ciphertext: [u8; DEK_LEN + HPKE_TAG_LEN],
}

/// Zeroizing, `Debug`-redacted wrapper around a 32-byte plaintext tenant DEK.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PlaintextDek([u8; DEK_LEN]);

impl PlaintextDek {
    /// Returns the raw 32-byte DEK material.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DEK_LEN] {
        &self.0
    }
}

impl fmt::Debug for PlaintextDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PlaintextDek").field(&"[REDACTED]").finish()
    }
}

/// Builds the canonical domain-separated transcript signed for §8.1 step 4.4
/// proof of possession:
///
/// `domain || tag_bytes_len_prefixed || nonce || tls_exporter || hpke_pk_len_prefixed || sign_pk_len_prefixed || tenant_ids_len_prefixed`
#[must_use]
pub fn build_pop_transcript(
    tag: AttestationProtocolTag,
    nonce: &[u8; NONCE_LEN],
    tls_exporter: &[u8; TLS_EXPORTER_LEN],
    hpke_pubkey: &[u8; X25519_KEY_LEN],
    signing_pubkey: &[u8; ED25519_PUBKEY_LEN],
    requested_tenant_ids: &[String],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(POP_TRANSCRIPT_DOMAIN);
    push_len_prefixed_bytes(&mut buf, tag.domain_tag());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(tls_exporter);
    push_len_prefixed_bytes(&mut buf, hpke_pubkey);
    push_len_prefixed_bytes(&mut buf, signing_pubkey);
    push_len_prefixed_str_list(&mut buf, requested_tenant_ids);
    buf
}

/// Seals a 32-byte DEK to `recipient_hpke_pubkey` using a fresh ephemeral
/// X25519 key pair, HKDF-SHA512, and Encrypt-then-MAC HMAC-SHA512 bound to
/// `(tenant_id, key_id, enc)`.
pub fn seal_dek_for_recipient<E: EntropySource + ?Sized>(
    entropy: &mut E,
    recipient_hpke_pubkey: &[u8; X25519_KEY_LEN],
    tenant_id: &str,
    key_id: &str,
    dek: &[u8; DEK_LEN],
) -> Result<ReleasedDekEnvelope, KmsError> {
    if tenant_id.is_empty() || key_id.is_empty() {
        return Err(KmsError::InvalidIdentifier);
    }

    let mut raw_seed = Zeroizing::new([0u8; 32]);
    entropy.fill_bytes(&mut *raw_seed)?;
    if is_all_zero(&*raw_seed) {
        return Err(KmsError::Identity(IdentityError::DegenerateKey));
    }

    let mut eph_digest = Sha512::new()
        .chain_update(HPKE_EPH_SEED_DOMAIN)
        .chain_update(raw_seed.as_slice())
        .finalize();
    let mut eph_seed = Zeroizing::new([0u8; X25519_KEY_LEN]);
    eph_seed.copy_from_slice(&eph_digest[..X25519_KEY_LEN]);
    eph_digest.zeroize();

    let eph_secret = X25519StaticSecret::from(*eph_seed);
    let eph_public = X25519PublicKey::from(&eph_secret);
    if is_all_zero(eph_public.as_bytes()) {
        return Err(KmsError::Identity(IdentityError::DegenerateKey));
    }

    let recipient_pk = X25519PublicKey::from(*recipient_hpke_pubkey);
    let shared = eph_secret.diffie_hellman(&recipient_pk);
    if !shared.was_contributory() {
        return Err(KmsError::Identity(IdentityError::DegenerateKey));
    }
    let dh_bytes = Zeroizing::new(shared.to_bytes());
    let enc = *eph_public.as_bytes();

    let aad = build_dek_aad(tenant_id, key_id, &enc);
    let (enc_key, mac_key) = derive_dek_keys(&dh_bytes, &enc, recipient_hpke_pubkey, &aad);

    let pad = derive_keystream_pad(&enc_key, &aad);
    let mut ciphertext = [0u8; DEK_LEN];
    for i in 0..DEK_LEN {
        ciphertext[i] = dek[i] ^ pad[i];
    }

    let tag = compute_envelope_tag(&mac_key, &aad, &ciphertext);

    Ok(ReleasedDekEnvelope {
        enc,
        tenant_id: tenant_id.to_string(),
        key_id: key_id.to_string(),
        ciphertext,
        tag,
    })
}

/// Unwraps a [`ReleasedDekEnvelope`] using Partition 0's opaque
/// [`HpkeRecipientHandle`], verifying the Encrypt-then-MAC tag in constant
/// time before unmasking the plaintext DEK.
pub fn unwrap_dek_with_handle(
    recipient: &HpkeRecipientHandle,
    envelope: &ReleasedDekEnvelope,
) -> Result<PlaintextDek, KmsError> {
    if envelope.tenant_id.is_empty() || envelope.key_id.is_empty() {
        return Err(KmsError::InvalidIdentifier);
    }

    let shared = recipient.diffie_hellman(&envelope.enc)?;
    let aad = build_dek_aad(&envelope.tenant_id, &envelope.key_id, &envelope.enc);
    let (enc_key, mac_key) = derive_dek_keys(
        shared.as_bytes(),
        &envelope.enc,
        recipient.public_key(),
        &aad,
    );

    let expected_tag = compute_envelope_tag(&mac_key, &aad, &envelope.ciphertext);
    if !ct_eq(&envelope.tag, &expected_tag) {
        return Err(KmsError::EnvelopeAuthenticationFailed);
    }

    let pad = derive_keystream_pad(&enc_key, &aad);
    let mut plaintext = [0u8; DEK_LEN];
    for i in 0..DEK_LEN {
        plaintext[i] = envelope.ciphertext[i] ^ pad[i];
    }
    Ok(PlaintextDek(plaintext))
}

/// Builds the canonical length-prefixed, domain-separated HPKE associated data
/// binding `(tenant_id, key_id)` (§8.1 step 5).
#[must_use]
pub fn build_hpke_dek_aad(tenant_id: &str, key_id: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(KMS_HPKE_AAD_DOMAIN.len() + 8 + tenant_id.len() + key_id.len());
    aad.extend_from_slice(KMS_HPKE_AAD_DOMAIN);
    push_len_prefixed_bytes(&mut aad, tenant_id.as_bytes());
    push_len_prefixed_bytes(&mut aad, key_id.as_bytes());
    aad
}

/// Seals a 32-byte DEK to `recipient_hpke_pubkey` using RFC 9180 HPKE Base mode
/// (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`) with
/// `(tenant_id, key_id)` bound as associated data (§8.1 step 5).
pub fn seal_dek_hpke_for_recipient<E: EntropySource + ?Sized>(
    entropy: &mut E,
    recipient_hpke_pubkey: &[u8; X25519_KEY_LEN],
    tenant_id: &str,
    key_id: &str,
    dek: &[u8; DEK_LEN],
) -> Result<HpkeDekEnvelope, KmsError> {
    if tenant_id.is_empty() || key_id.is_empty() {
        return Err(KmsError::InvalidIdentifier);
    }
    if is_all_zero(dek) {
        return Err(KmsError::Identity(IdentityError::DegenerateKey));
    }
    let aad = build_hpke_dek_aad(tenant_id, key_id);
    let sealed = hpke_seal_base(entropy, recipient_hpke_pubkey, KMS_HPKE_INFO, &aad, dek)?;
    let ciphertext: [u8; DEK_LEN + HPKE_TAG_LEN] = sealed
        .ciphertext
        .try_into()
        .map_err(|_| KmsError::Hpke(HpkeError::InvalidLength))?;
    Ok(HpkeDekEnvelope {
        enc: sealed.enc,
        tenant_id: tenant_id.to_string(),
        key_id: key_id.to_string(),
        ciphertext,
    })
}

/// Unwraps an [`HpkeDekEnvelope`] using Partition 0's opaque
/// [`HpkeRecipientHandle`] via RFC 9180 HPKE Base mode, authenticating
/// `(tenant_id, key_id)` as associated data before returning the DEK.
pub fn unwrap_dek_hpke_with_handle(
    recipient: &HpkeRecipientHandle,
    envelope: &HpkeDekEnvelope,
) -> Result<PlaintextDek, KmsError> {
    if envelope.tenant_id.is_empty() || envelope.key_id.is_empty() {
        return Err(KmsError::InvalidIdentifier);
    }
    let aad = build_hpke_dek_aad(&envelope.tenant_id, &envelope.key_id);
    let plain = hpke_open_base_with_handle(
        recipient,
        &envelope.enc,
        KMS_HPKE_INFO,
        &aad,
        &envelope.ciphertext,
    )?;
    if plain.len() != DEK_LEN {
        return Err(KmsError::Hpke(HpkeError::InvalidLength));
    }
    let mut out = PlaintextDek([0u8; DEK_LEN]);
    out.0.copy_from_slice(&plain);
    if is_all_zero(&out.0) {
        return Err(KmsError::Identity(IdentityError::DegenerateKey));
    }
    Ok(out)
}

#[derive(Copy, Clone, Debug)]
struct NonceRecord {
    expires_at_ns: u64,
    consumed: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredDek {
    #[zeroize(skip)]
    key_id: String,
    material: [u8; DEK_LEN],
}

impl fmt::Debug for StoredDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDek")
            .field("key_id", &self.key_id)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Mock KMS implementing every §8.1 step 4 check and releasing tenant DEKs under
/// an HPKE-style DHKEM(X25519) + HKDF-SHA512 + HMAC-SHA512 envelope.
pub struct MockKms {
    evidence_verifier: Option<TestEvidenceVerifier>,
    coordinator_key: VerifyingKey,
    nonces: BTreeMap<[u8; NONCE_LEN], NonceRecord>,
    tenant_deks: BTreeMap<String, StoredDek>,
}

impl MockKms {
    /// Creates a new mock KMS trusting `evidence_verifier` (which must enforce
    /// [`AttestationProtocolTag::P0KmsV1`]) and `coordinator_public_key` for
    /// [`PlacementGrant`] verification.
    pub fn new(
        evidence_verifier: TestEvidenceVerifier,
        coordinator_public_key: [u8; ED25519_PUBKEY_LEN],
    ) -> Result<Self, KmsError> {
        if evidence_verifier.policy().expected_domain_tag != AttestationProtocolTag::P0KmsV1 {
            return Err(KmsError::InvalidEvidencePolicy);
        }
        let coordinator_key = VerifyingKey::from_bytes(&coordinator_public_key)
            .map_err(|_| KmsError::InvalidCoordinatorKey)?;
        Ok(Self {
            evidence_verifier: Some(evidence_verifier),
            coordinator_key,
            nonces: BTreeMap::new(),
            tenant_deks: BTreeMap::new(),
        })
    }

    /// Creates a [`MockKms`] without any [`TestEvidenceVerifier`] trust anchor,
    /// intended to be paired exclusively with a wire-level hardware evidence
    /// verifier via `KmsServerDispatcher::new_with_wire_verifier`.
    ///
    /// Direct calls to [`Self::release_deks`] or [`Self::release_deks_hpke`]
    /// fail closed with [`KmsError::InvalidEvidencePolicy`].
    pub fn new_for_wire_verifier(
        coordinator_public_key: [u8; ED25519_PUBKEY_LEN],
    ) -> Result<Self, KmsError> {
        let coordinator_key = VerifyingKey::from_bytes(&coordinator_public_key)
            .map_err(|_| KmsError::InvalidCoordinatorKey)?;
        Ok(Self {
            evidence_verifier: None,
            coordinator_key,
            nonces: BTreeMap::new(),
            tenant_deks: BTreeMap::new(),
        })
    }

    /// Seeds or replaces the 32-byte DEK for `tenant_id` under `key_id`.
    pub fn seed_dek(
        &mut self,
        tenant_id: impl Into<String>,
        key_id: impl Into<String>,
        dek: [u8; DEK_LEN],
    ) -> Result<(), KmsError> {
        let tenant_id = tenant_id.into();
        let key_id = key_id.into();
        if tenant_id.is_empty() || key_id.is_empty() {
            return Err(KmsError::InvalidIdentifier);
        }
        self.tenant_deks.insert(
            tenant_id,
            StoredDek {
                key_id,
                material: dek,
            },
        );
        Ok(())
    }

    /// Returns the seeded `key_id` for `tenant_id` without exposing key material.
    #[must_use]
    pub fn tenant_key_id(&self, tenant_id: &str) -> Option<&str> {
        self.tenant_deks.get(tenant_id).map(|s| s.key_id.as_str())
    }

    /// Issues a unique challenge nonce expiring at `now_ns + ttl_ns`.
    pub fn issue_nonce<E: EntropySource + ?Sized>(
        &mut self,
        entropy: &mut E,
        now_ns: u64,
        ttl_ns: u64,
    ) -> Result<IssuedNonce, KmsError> {
        if ttl_ns == 0 {
            return Err(KmsError::InvalidNonceTtl);
        }
        let expires_at_ns = now_ns
            .checked_add(ttl_ns)
            .ok_or(KmsError::TimestampOverflow)?;

        let mut nonce = [0u8; NONCE_LEN];
        entropy.fill_bytes(&mut nonce)?;
        if is_all_zero(&nonce) {
            return Err(KmsError::Identity(IdentityError::DegenerateKey));
        }
        if self.nonces.contains_key(&nonce) {
            return Err(KmsError::DuplicateNonceGenerated);
        }

        self.nonces.insert(
            nonce,
            NonceRecord {
                expires_at_ns,
                consumed: false,
            },
        );
        Ok(IssuedNonce {
            nonce,
            expires_at_ns,
        })
    }

    /// Performs all §8.1 step 4 checks in strict order and returns one
    /// [`ReleasedDekEnvelope`] per requested tenant (§8.1 step 5).
    ///
    /// Check order:
    /// 1. Evidence verification via [`TestEvidenceVerifier`] (signature,
    ///    `P0KmsV1` domain tag, launch digest, TCB version, `POLICY[SMT] == 0`,
    ///    debug disabled).
    /// 2. Nonce freshness (known, unconsumed, unexpired); consumed immediately
    ///    upon passing freshness so a nonce cannot be replayed across attempts.
    /// 3. `REPORT_DATA` recomputation with the KMS's `session_tls_exporter`.
    /// 4. Proof of possession signature from `req.signing_pubkey`.
    /// 5. Coordinator-signed [`PlacementGrant`] (signature, window, target keys,
    ///    and requested tenant authorization).
    ///
    /// All requested tenant DEKs must be seeded before any envelope is sealed.
    pub fn release_deks<E: EntropySource + ?Sized>(
        &mut self,
        req: &ReleaseDeksRequest,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
        entropy: &mut E,
    ) -> Result<Vec<ReleasedDekEnvelope>, KmsError> {
        self.verify_release_request(req, session_tls_exporter, now_ns)?;

        // §8.1 step 5: Seal each requested DEK under a fresh ephemeral X25519 key pair.
        let mut envelopes = Vec::with_capacity(req.requested_tenant_ids.len());
        for tenant_id in &req.requested_tenant_ids {
            let stored = &self.tenant_deks[tenant_id];
            let envelope = seal_dek_for_recipient(
                entropy,
                &req.hpke_pubkey,
                tenant_id,
                &stored.key_id,
                &stored.material,
            )?;
            envelopes.push(envelope);
        }
        Ok(envelopes)
    }

    /// Performs all §8.1 step 4 checks in strict order and returns one real
    /// RFC 9180 HPKE Base mode [`HpkeDekEnvelope`] per requested tenant
    /// (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`), binding
    /// `(tenant_id, key_id)` as associated data (§8.1 step 5).
    pub fn release_deks_hpke<E: EntropySource + ?Sized>(
        &mut self,
        req: &ReleaseDeksRequest,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
        entropy: &mut E,
    ) -> Result<Vec<HpkeDekEnvelope>, KmsError> {
        self.verify_release_request(req, session_tls_exporter, now_ns)?;

        let mut envelopes = Vec::with_capacity(req.requested_tenant_ids.len());
        for tenant_id in &req.requested_tenant_ids {
            let stored = &self.tenant_deks[tenant_id];
            let envelope = seal_dek_hpke_for_recipient(
                entropy,
                &req.hpke_pubkey,
                tenant_id,
                &stored.key_id,
                &stored.material,
            )?;
            envelopes.push(envelope);
        }
        Ok(envelopes)
    }

    /// Performs §8.1 step 4.2–4.5 checks and RFC 9180 HPKE DEK sealing for a
    /// request whose attestation evidence has already been cryptographically
    /// verified and policy-checked by a wire-level verifier (e.g. SEV-SNP
    /// `SnpEvidenceVerifier`), yielding `attested_report_data`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn release_deks_hpke_with_verified_report_data<E: EntropySource + ?Sized>(
        &mut self,
        attested_report_data: &[u8; crate::identity::REPORT_DATA_LEN],
        hpke_pubkey: &[u8; X25519_KEY_LEN],
        signing_pubkey: &[u8; ED25519_PUBKEY_LEN],
        nonce: &[u8; NONCE_LEN],
        requested_tenant_ids: &[String],
        pop_signature: &[u8; ED25519_SIGNATURE_LEN],
        placement_grant: Option<&PlacementGrant>,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
        entropy: &mut E,
    ) -> Result<Vec<HpkeDekEnvelope>, KmsError> {
        self.verify_post_evidence_checks(
            attested_report_data,
            hpke_pubkey,
            signing_pubkey,
            nonce,
            requested_tenant_ids,
            pop_signature,
            placement_grant,
            session_tls_exporter,
            now_ns,
        )?;
        let mut envelopes = Vec::with_capacity(requested_tenant_ids.len());
        for tenant_id in requested_tenant_ids {
            let stored = &self.tenant_deks[tenant_id];
            let envelope = seal_dek_hpke_for_recipient(
                entropy,
                hpke_pubkey,
                tenant_id,
                &stored.key_id,
                &stored.material,
            )?;
            envelopes.push(envelope);
        }
        Ok(envelopes)
    }

    fn verify_release_request(
        &mut self,
        req: &ReleaseDeksRequest,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
    ) -> Result<(), KmsError> {
        // 1. Evidence verification (signature, P0KmsV1 domain tag, launch digest,
        //    TCB version, SMT disabled, debug disabled). Step 3 independently
        //    recomputes and verifies REPORT_DATA against the session binding.
        let verifier = self
            .evidence_verifier
            .as_ref()
            .ok_or(KmsError::InvalidEvidencePolicy)?;
        verifier
            .verify(&req.evidence, &req.evidence.report_data)
            .map_err(KmsError::EvidenceRejected)?;

        self.verify_post_evidence_checks(
            &req.evidence.report_data,
            &req.hpke_pubkey,
            &req.signing_pubkey,
            &req.nonce,
            &req.requested_tenant_ids,
            &req.pop_signature,
            req.placement_grant.as_ref(),
            session_tls_exporter,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_post_evidence_checks(
        &mut self,
        attested_report_data: &[u8; crate::identity::REPORT_DATA_LEN],
        hpke_pubkey: &[u8; X25519_KEY_LEN],
        signing_pubkey: &[u8; ED25519_PUBKEY_LEN],
        nonce: &[u8; NONCE_LEN],
        requested_tenant_ids: &[String],
        pop_signature: &[u8; ED25519_SIGNATURE_LEN],
        placement_grant: Option<&PlacementGrant>,
        session_tls_exporter: &[u8; TLS_EXPORTER_LEN],
        now_ns: u64,
    ) -> Result<(), KmsError> {
        // 2. Nonce freshness: reject unknown, replayed, or expired nonces; mark
        //    valid nonces consumed immediately to prevent replay/oracle reuse.
        let record = self.nonces.get_mut(nonce).ok_or(KmsError::UnknownNonce)?;
        if record.consumed {
            return Err(KmsError::ReplayedNonce);
        }
        if now_ns >= record.expires_at_ns {
            return Err(KmsError::ExpiredNonce {
                expires_at_ns: record.expires_at_ns,
                now_ns,
            });
        }
        record.consumed = true;

        // 3. REPORT_DATA recomputation binding (P0KmsV1, hpke_pubkey,
        //    signing_pubkey, nonce, session_tls_exporter).
        let expected_report_data = compute_report_data(
            AttestationProtocolTag::P0KmsV1,
            hpke_pubkey,
            signing_pubkey,
            nonce,
            session_tls_exporter,
        )?;
        if !ct_eq(attested_report_data, &expected_report_data) {
            return Err(KmsError::ReportDataMismatch);
        }

        // 4. Proof of possession from the attested signing_pubkey over the
        //    domain-separated session transcript.
        let transcript = build_pop_transcript(
            AttestationProtocolTag::P0KmsV1,
            nonce,
            session_tls_exporter,
            hpke_pubkey,
            signing_pubkey,
            requested_tenant_ids,
        );
        verify_ed25519_signature(signing_pubkey, &transcript, pop_signature)
            .map_err(|_| KmsError::ProofOfPossessionFailed)?;

        // 5. Placement grant authorization (signature checked before fields).
        let grant = placement_grant.ok_or(KmsError::MissingPlacementGrant)?;
        let grant_payload = grant.signing_payload();
        verify_ed25519_signature(
            self.coordinator_key.as_bytes(),
            &grant_payload,
            &grant.signature,
        )
        .map_err(|_| KmsError::InvalidPlacementGrantSignature)?;

        if grant.expires_at_ns <= grant.issued_at_ns {
            return Err(KmsError::InvalidPlacementGrantWindow);
        }
        if now_ns < grant.issued_at_ns {
            return Err(KmsError::PlacementGrantNotYetValid {
                issued_at_ns: grant.issued_at_ns,
                now_ns,
            });
        }
        if now_ns >= grant.expires_at_ns {
            return Err(KmsError::ExpiredPlacementGrant {
                expires_at_ns: grant.expires_at_ns,
                now_ns,
            });
        }
        if !ct_eq(&grant.target_hpke_pubkey, hpke_pubkey)
            || !ct_eq(&grant.target_signing_pubkey, signing_pubkey)
        {
            return Err(KmsError::PlacementGrantKeyMismatch);
        }

        if requested_tenant_ids.is_empty() {
            return Err(KmsError::EmptyTenantRequest);
        }
        for (idx, tenant_id) in requested_tenant_ids.iter().enumerate() {
            if tenant_id.is_empty() {
                return Err(KmsError::InvalidIdentifier);
            }
            if requested_tenant_ids[..idx]
                .iter()
                .any(|prev| prev == tenant_id)
            {
                return Err(KmsError::DuplicateTenantRequest);
            }
            if !grant.tenant_ids.iter().any(|allowed| allowed == tenant_id) {
                return Err(KmsError::TenantNotAuthorized);
            }
        }

        // Verify all requested DEKs exist before encapsulating any of them.
        for tenant_id in requested_tenant_ids {
            if !self.tenant_deks.contains_key(tenant_id) {
                return Err(KmsError::UnknownTenantDek);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for MockKms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockKms")
            .field(
                "evidence_policy",
                &self.evidence_verifier.as_ref().map(|v| v.policy()),
            )
            .field("coordinator_key", self.coordinator_key.as_bytes())
            .field("nonce_count", &self.nonces.len())
            .field("seeded_tenants", &self.tenant_deks.len())
            .finish()
    }
}

fn build_dek_aad(tenant_id: &str, key_id: &str, enc: &[u8; X25519_KEY_LEN]) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(MOCK_DEK_AAD_DOMAIN);
    push_len_prefixed_bytes(&mut aad, tenant_id.as_bytes());
    push_len_prefixed_bytes(&mut aad, key_id.as_bytes());
    aad.extend_from_slice(enc);
    aad
}

fn derive_dek_keys(
    dh_shared: &[u8; X25519_KEY_LEN],
    enc: &[u8; X25519_KEY_LEN],
    recipient_pk: &[u8; X25519_KEY_LEN],
    aad: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    // Extract-and-expand over the X25519 DH secret and KEM context (enc || pkR).
    let eae_prk = hkdf_sha512_extract(MOCK_DHKEM_SUITE_ID, dh_shared);
    let mut kem_info = Vec::with_capacity(
        MOCK_DHKEM_SECRET_LABEL.len() + MOCK_DHKEM_SUITE_ID.len() + X25519_KEY_LEN * 2,
    );
    kem_info.extend_from_slice(MOCK_DHKEM_SECRET_LABEL);
    kem_info.extend_from_slice(MOCK_DHKEM_SUITE_ID);
    kem_info.extend_from_slice(enc);
    kem_info.extend_from_slice(recipient_pk);
    let kem_secret = hkdf_sha512_expand_64(&eae_prk, &kem_info);

    // Derive independent 32-byte encryption and MAC keys bound to AAD.
    let dek_prk = hkdf_sha512_extract(MOCK_DEK_PRK_SALT, &*kem_secret);
    let key_material = hkdf_sha512_expand_64(&dek_prk, aad);

    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&key_material[..32]);
    mac_key.copy_from_slice(&key_material[32..64]);
    (enc_key, mac_key)
}

fn derive_keystream_pad(enc_key: &[u8; 32], aad: &[u8]) -> Zeroizing<[u8; SHA512_DIGEST_LEN]> {
    let mut input = Vec::with_capacity(MOCK_DEK_PAD_DOMAIN.len() + aad.len());
    input.extend_from_slice(MOCK_DEK_PAD_DOMAIN);
    input.extend_from_slice(aad);
    hmac_sha512(enc_key, &input)
}

fn compute_envelope_tag(
    mac_key: &[u8; 32],
    aad: &[u8],
    ciphertext: &[u8; DEK_LEN],
) -> [u8; DEK_TAG_LEN] {
    let mut input = Vec::with_capacity(MOCK_DEK_MAC_DOMAIN.len() + 8 + aad.len() + DEK_LEN);
    input.extend_from_slice(MOCK_DEK_MAC_DOMAIN);
    input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    input.extend_from_slice(aad);
    input.extend_from_slice(ciphertext);

    let full = hmac_sha512(mac_key, &input);
    let mut tag = [0u8; DEK_TAG_LEN];
    tag.copy_from_slice(&full[..DEK_TAG_LEN]);
    tag
}

/// RFC 2104 HMAC-SHA512 returning a zeroizing 64-byte digest.
fn hmac_sha512(key: &[u8], message: &[u8]) -> Zeroizing<[u8; SHA512_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA512_BLOCK_LEN]);
    if key.len() > SHA512_BLOCK_LEN {
        let mut hashed = Sha512::digest(key);
        key_block[..SHA512_DIGEST_LEN].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA512_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA512_BLOCK_LEN]);
    for i in 0..SHA512_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_digest = Sha512::new()
        .chain_update(ipad.as_slice())
        .chain_update(message)
        .finalize();
    let mut inner = Zeroizing::new([0u8; SHA512_DIGEST_LEN]);
    inner.copy_from_slice(&inner_digest);
    inner_digest.zeroize();

    let mut outer_digest = Sha512::new()
        .chain_update(opad.as_slice())
        .chain_update(inner.as_slice())
        .finalize();
    let mut out = Zeroizing::new([0u8; SHA512_DIGEST_LEN]);
    out.copy_from_slice(&outer_digest);
    outer_digest.zeroize();
    out
}

/// RFC 5869 HKDF-Extract using HMAC-SHA512.
fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SHA512_DIGEST_LEN]> {
    let empty_salt = [0u8; SHA512_DIGEST_LEN];
    let effective_salt = if salt.is_empty() { &empty_salt } else { salt };
    hmac_sha512(effective_salt, ikm)
}

/// RFC 5869 single-block HKDF-Expand (output length = 64 bytes) using HMAC-SHA512.
fn hkdf_sha512_expand_64(
    prk: &[u8; SHA512_DIGEST_LEN],
    info: &[u8],
) -> Zeroizing<[u8; SHA512_DIGEST_LEN]> {
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(0x01);
    hmac_sha512(prk, &msg)
}

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("length fits in u32");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_prefixed_str_list(buf: &mut Vec<u8>, items: &[String]) {
    let count = u32::try_from(items.len()).expect("item count fits in u32");
    buf.extend_from_slice(&count.to_le_bytes());
    for item in items {
        push_len_prefixed_bytes(buf, item.as_bytes());
    }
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
    use alloc::vec;

    use super::*;
    use crate::identity::{BootIdentity, EvidencePolicy, LaunchDigest, TestEvidenceSigner};

    struct CounterEntropy {
        state: u64,
    }

    impl CounterEntropy {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_byte(&mut self) -> u8 {
            // Simple deterministic SplitMix64 stream for reproducible tests.
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            (z & 0xFF) as u8
        }
    }

    impl EntropySource for CounterEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for b in dest.iter_mut() {
                *b = self.next_byte();
            }
            Ok(())
        }
    }

    struct FixedEntropy([u8; 32]);

    impl EntropySource for FixedEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), IdentityError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0[i % self.0.len()];
            }
            Ok(())
        }
    }

    const ALLOWED_DIGEST: LaunchDigest = [0xAB; 48];
    const MIN_TCB: u64 = 10;
    const NOW_NS: u64 = 1_000_000;
    const NONCE_TTL_NS: u64 = 5_000;
    const EXPORTER_A: [u8; TLS_EXPORTER_LEN] = [0xA1; TLS_EXPORTER_LEN];
    const EXPORTER_B: [u8; TLS_EXPORTER_LEN] = [0xB2; TLS_EXPORTER_LEN];
    const DEK_TENANT_A: [u8; DEK_LEN] = [0x11; DEK_LEN];
    const DEK_TENANT_B: [u8; DEK_LEN] = [0x22; DEK_LEN];

    struct Fixture {
        kms: MockKms,
        evidence_signer: TestEvidenceSigner,
        coord_signer: CoordinatorGrantSigner,
        p0: BootIdentity,
        entropy: CounterEntropy,
    }

    impl Fixture {
        fn new() -> Self {
            let mut entropy = CounterEntropy::new(0x5EED_0002);
            let evidence_signer = TestEvidenceSigner::from_seed([0x31; 32]).unwrap();
            let coord_signer = CoordinatorGrantSigner::from_seed([0x41; 32]).unwrap();
            let policy = EvidencePolicy {
                expected_domain_tag: AttestationProtocolTag::P0KmsV1,
                expected_launch_digest: ALLOWED_DIGEST,
                min_tcb_version: MIN_TCB,
            };
            let verifier =
                TestEvidenceVerifier::new(*evidence_signer.public_key(), policy).unwrap();
            let mut kms = MockKms::new(verifier, *coord_signer.public_key()).unwrap();
            kms.seed_dek("tenant-a", "dek-v1", DEK_TENANT_A).unwrap();
            kms.seed_dek("tenant-b", "dek-v3", DEK_TENANT_B).unwrap();

            let p0 = BootIdentity::generate(&mut entropy).unwrap();
            Self {
                kms,
                evidence_signer,
                coord_signer,
                p0,
                entropy,
            }
        }

        fn build_valid_request(
            &mut self,
            tenants: Vec<String>,
        ) -> (IssuedNonce, ReleaseDeksRequest) {
            let issued = self
                .kms
                .issue_nonce(&mut self.entropy, NOW_NS, NONCE_TTL_NS)
                .unwrap();
            let report_data = self
                .p0
                .report_data(AttestationProtocolTag::P0KmsV1, &issued.nonce, &EXPORTER_A)
                .unwrap();
            let evidence = self
                .evidence_signer
                .sign_evidence(
                    AttestationProtocolTag::P0KmsV1,
                    ALLOWED_DIGEST,
                    MIN_TCB,
                    false,
                    false,
                    report_data,
                )
                .unwrap();
            let transcript = build_pop_transcript(
                AttestationProtocolTag::P0KmsV1,
                &issued.nonce,
                &EXPORTER_A,
                self.p0.hpke_recipient().public_key(),
                self.p0.signing_key().public_key(),
                &tenants,
            );
            let pop_signature = self.p0.signing_key().sign(&transcript).unwrap();
            let grant = self
                .coord_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    tenants.clone(),
                    vec!["agent-1".to_string()],
                    *self.p0.hpke_recipient().public_key(),
                    *self.p0.signing_key().public_key(),
                    NOW_NS,
                    NOW_NS + 10_000,
                )
                .unwrap();

            let req = ReleaseDeksRequest {
                evidence,
                hpke_pubkey: *self.p0.hpke_recipient().public_key(),
                signing_pubkey: *self.p0.signing_key().public_key(),
                nonce: issued.nonce,
                requested_tenant_ids: tenants,
                pop_signature,
                placement_grant: Some(grant),
            };
            (issued, req)
        }
    }

    #[test]
    fn assert_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<MockKms>();
        check::<CoordinatorGrantSigner>();
        check::<PlacementGrant>();
        check::<ReleaseDeksRequest>();
        check::<ReleasedDekEnvelope>();
        check::<PlaintextDek>();
        check::<IssuedNonce>();
        check::<KmsError>();
    }

    #[test]
    fn rejects_verifier_configured_for_coord_tag() {
        let evidence_signer = TestEvidenceSigner::from_seed([0x31; 32]).unwrap();
        let coord_signer = CoordinatorGrantSigner::from_seed([0x41; 32]).unwrap();
        let policy = EvidencePolicy {
            expected_domain_tag: AttestationProtocolTag::P0CoordV1,
            expected_launch_digest: ALLOWED_DIGEST,
            min_tcb_version: MIN_TCB,
        };
        let verifier = TestEvidenceVerifier::new(*evidence_signer.public_key(), policy).unwrap();
        assert_eq!(
            MockKms::new(verifier, *coord_signer.public_key()).unwrap_err(),
            KmsError::InvalidEvidencePolicy
        );
    }

    #[test]
    fn happy_path_single_and_multi_tenant_roundtrip() {
        let mut fx = Fixture::new();
        let tenants = vec!["tenant-a".to_string(), "tenant-b".to_string()];
        let (_nonce, req) = fx.build_valid_request(tenants);

        let envelopes = fx
            .kms
            .release_deks(&req, &EXPORTER_A, NOW_NS + 100, &mut fx.entropy)
            .expect("valid request must release DEKs");
        assert_eq!(envelopes.len(), 2);
        // Distinct ephemeral X25519 keys per envelope.
        assert_ne!(envelopes[0].enc, envelopes[1].enc);

        assert_eq!(envelopes[0].tenant_id, "tenant-a");
        assert_eq!(envelopes[0].key_id, "dek-v1");
        assert_ne!(envelopes[0].ciphertext, DEK_TENANT_A);
        let dek_a = unwrap_dek_with_handle(fx.p0.hpke_recipient(), &envelopes[0]).unwrap();
        assert_eq!(dek_a.as_bytes(), &DEK_TENANT_A);

        assert_eq!(envelopes[1].tenant_id, "tenant-b");
        assert_eq!(envelopes[1].key_id, "dek-v3");
        let dek_b = unwrap_dek_with_handle(fx.p0.hpke_recipient(), &envelopes[1]).unwrap();
        assert_eq!(dek_b.as_bytes(), &DEK_TENANT_B);

        // Redacted Debug output never leaks secrets.
        assert!(format!("{dek_a:?}").contains("REDACTED"));
        assert!(format!("{:?}", fx.coord_signer).contains("REDACTED"));
        let kms_dbg = format!("{:?}", fx.kms);
        assert!(kms_dbg.contains("MockKms"));
        assert!(!kms_dbg.contains("17, 17, 17"));
    }

    #[test]
    fn rejects_bad_launch_digest_low_tcb_smt_debug_and_coord_domain_tag() {
        // Bad launch digest.
        let mut fx = Fixture::new();
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                [0xCD; 48],
                MIN_TCB,
                false,
                false,
                req.evidence.report_data,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(
                VerificationError::LaunchDigestMismatch
            ))
        );

        // Low TCB version.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                ALLOWED_DIGEST,
                MIN_TCB - 1,
                false,
                false,
                req.evidence.report_data,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(
                VerificationError::TcbVersionTooLow {
                    min_required: MIN_TCB,
                    actual: MIN_TCB - 1,
                }
            ))
        );

        // SMT enabled (POLICY[SMT] == 1).
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                ALLOWED_DIGEST,
                MIN_TCB,
                true,
                false,
                req.evidence.report_data,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(VerificationError::SmtEnabled))
        );

        // Debug enabled.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                ALLOWED_DIGEST,
                MIN_TCB,
                false,
                true,
                req.evidence.report_data,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(VerificationError::DebugEnabled))
        );

        // Coordinator evidence replay (`skyuos/p0-coord/v1` tag).
        let (issued, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        let coord_rd = fx
            .p0
            .report_data(
                AttestationProtocolTag::P0CoordV1,
                &issued.nonce,
                &EXPORTER_A,
            )
            .unwrap();
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0CoordV1,
                ALLOWED_DIGEST,
                MIN_TCB,
                false,
                false,
                coord_rd,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(
                VerificationError::DomainTagMismatch {
                    expected: AttestationProtocolTag::P0KmsV1,
                    actual: AttestationProtocolTag::P0CoordV1,
                }
            ))
        );
    }

    #[test]
    fn rejects_unknown_expired_and_replayed_nonces() {
        // Unknown nonce.
        let mut fx = Fixture::new();
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        let forged_nonce = [0xEE; NONCE_LEN];
        req.nonce = forged_nonce;
        let rd = fx
            .p0
            .report_data(AttestationProtocolTag::P0KmsV1, &forged_nonce, &EXPORTER_A)
            .unwrap();
        req.evidence = fx
            .evidence_signer
            .sign_evidence(
                AttestationProtocolTag::P0KmsV1,
                ALLOWED_DIGEST,
                MIN_TCB,
                false,
                false,
                rd,
            )
            .unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS, &mut fx.entropy),
            Err(KmsError::UnknownNonce)
        );

        // Expired nonce (exact boundary `now_ns == expires_at_ns`).
        let (issued, req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, issued.expires_at_ns, &mut fx.entropy),
            Err(KmsError::ExpiredNonce {
                expires_at_ns: issued.expires_at_ns,
                now_ns: issued.expires_at_ns,
            })
        );

        // Replayed nonce after a successful release.
        let (_issued, req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        assert!(fx
            .kms
            .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy)
            .is_ok());
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 11, &mut fx.entropy),
            Err(KmsError::ReplayedNonce)
        );

        // Invalid TTL and timestamp overflow.
        assert_eq!(
            fx.kms.issue_nonce(&mut fx.entropy, NOW_NS, 0),
            Err(KmsError::InvalidNonceTtl)
        );
        assert_eq!(
            fx.kms.issue_nonce(&mut fx.entropy, u64::MAX, 1),
            Err(KmsError::TimestampOverflow)
        );
        // Zero nonce rejected.
        let mut zero_rng = FixedEntropy([0u8; 32]);
        assert_eq!(
            fx.kms.issue_nonce(&mut zero_rng, NOW_NS, NONCE_TTL_NS),
            Err(KmsError::Identity(IdentityError::DegenerateKey))
        );
    }

    #[test]
    fn rejects_mismatched_tls_exporter_and_swapped_keys() {
        let mut fx = Fixture::new();

        // Report bound to EXPORTER_A presented on TLS session with EXPORTER_B.
        let (_n, req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_B, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ReportDataMismatch)
        );

        // Evidence for allowed image + p0 keys, but attacker substitutes own HPKE key.
        let attacker = BootIdentity::generate(&mut CounterEntropy::new(0xBAD1)).unwrap();
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.hpke_pubkey = *attacker.hpke_recipient().public_key();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ReportDataMismatch)
        );

        // Attacker substitutes own signing key while presenting p0's evidence.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.signing_pubkey = *attacker.signing_key().public_key();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ReportDataMismatch)
        );
    }

    #[test]
    fn rejects_invalid_or_wrong_transcript_pop_signature() {
        let mut fx = Fixture::new();
        let attacker = BootIdentity::generate(&mut CounterEntropy::new(0xBAD2)).unwrap();

        // Stolen evidence: attacker signs transcript with its own key.
        let (issued, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        let transcript = build_pop_transcript(
            AttestationProtocolTag::P0KmsV1,
            &issued.nonce,
            &EXPORTER_A,
            fx.p0.hpke_recipient().public_key(),
            fx.p0.signing_key().public_key(),
            &req.requested_tenant_ids,
        );
        req.pop_signature = attacker.signing_key().sign(&transcript).unwrap();
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ProofOfPossessionFailed)
        );

        // Valid signature by p0, but tenant list differs from what was signed.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.requested_tenant_ids = vec!["tenant-b".to_string()];
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ProofOfPossessionFailed)
        );

        // Missing/zeroed PoP signature.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.pop_signature = [0u8; ED25519_SIGNATURE_LEN];
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::ProofOfPossessionFailed)
        );
    }

    #[test]
    fn rejects_missing_forged_expired_wrong_tenant_and_wrong_key_grants() {
        let mut fx = Fixture::new();

        // Missing grant.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = None;
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::MissingPlacementGrant)
        );

        // Forged grant signed by rogue coordinator.
        let rogue_coord = CoordinatorGrantSigner::from_seed([0x99; 32]).unwrap();
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = Some(
            rogue_coord
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec![],
                    *fx.p0.hpke_recipient().public_key(),
                    *fx.p0.signing_key().public_key(),
                    NOW_NS,
                    NOW_NS + 10_000,
                )
                .unwrap(),
        );
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::InvalidPlacementGrantSignature)
        );

        // Expired grant (`now_ns == expires_at_ns`).
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = Some(
            fx.coord_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec![],
                    *fx.p0.hpke_recipient().public_key(),
                    *fx.p0.signing_key().public_key(),
                    NOW_NS,
                    NOW_NS + 100,
                )
                .unwrap(),
        );
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 100, &mut fx.entropy),
            Err(KmsError::ExpiredPlacementGrant {
                expires_at_ns: NOW_NS + 100,
                now_ns: NOW_NS + 100,
            })
        );

        // Grant not yet valid (`now_ns < issued_at_ns`).
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = Some(
            fx.coord_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec![],
                    *fx.p0.hpke_recipient().public_key(),
                    *fx.p0.signing_key().public_key(),
                    NOW_NS + 50,
                    NOW_NS + 10_000,
                )
                .unwrap(),
        );
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::PlacementGrantNotYetValid {
                issued_at_ns: NOW_NS + 50,
                now_ns: NOW_NS + 10,
            })
        );

        // Grant targets a different Partition 0 identity.
        let other_p0 = BootIdentity::generate(&mut CounterEntropy::new(0x074E)).unwrap();
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = Some(
            fx.coord_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-a".to_string()],
                    vec![],
                    *other_p0.hpke_recipient().public_key(),
                    *fx.p0.signing_key().public_key(),
                    NOW_NS,
                    NOW_NS + 10_000,
                )
                .unwrap(),
        );
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::PlacementGrantKeyMismatch)
        );

        // Grant authorizes tenant-b, but request asks for tenant-a.
        let (_n, mut req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        req.placement_grant = Some(
            fx.coord_signer
                .sign_grant(
                    [0x77; GRANT_ID_LEN],
                    vec!["tenant-b".to_string()],
                    vec![],
                    *fx.p0.hpke_recipient().public_key(),
                    *fx.p0.signing_key().public_key(),
                    NOW_NS,
                    NOW_NS + 10_000,
                )
                .unwrap(),
        );
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::TenantNotAuthorized)
        );

        // Authorized tenant with no seeded DEK fails atomically.
        let (_n, req) =
            fx.build_valid_request(vec!["tenant-a".to_string(), "tenant-unseeded".to_string()]);
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::UnknownTenantDek)
        );
    }

    #[test]
    fn rejects_empty_and_duplicate_tenant_requests() {
        let mut fx = Fixture::new();

        let (_n, req) = fx.build_valid_request(vec![]);
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::EmptyTenantRequest)
        );

        let (_n, req) =
            fx.build_valid_request(vec!["tenant-a".to_string(), "tenant-a".to_string()]);
        assert_eq!(
            fx.kms
                .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::DuplicateTenantRequest)
        );
    }

    #[test]
    fn tampered_envelope_fields_and_wrong_recipient_fail_unwrap() {
        let mut fx = Fixture::new();
        let (_n, req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        let env = fx
            .kms
            .release_deks(&req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy)
            .unwrap()
            .pop()
            .unwrap();

        // Tampered ciphertext.
        let mut bad = env.clone();
        bad.ciphertext[0] ^= 0x01;
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Tampered tag.
        let mut bad = env.clone();
        bad.tag[DEK_TAG_LEN - 1] ^= 0x80;
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Tampered tenant_id AAD.
        let mut bad = env.clone();
        bad.tenant_id = "tenant-b".to_string();
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Tampered key_id AAD.
        let mut bad = env.clone();
        bad.key_id = "dek-v2".to_string();
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Tampered ephemeral public key `enc`.
        let mut bad = env.clone();
        bad.enc[0] ^= 0x04;
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Wrong recipient key pair.
        let other = BootIdentity::generate(&mut CounterEntropy::new(0x1234)).unwrap();
        assert_eq!(
            unwrap_dek_with_handle(other.hpke_recipient(), &env).unwrap_err(),
            KmsError::EnvelopeAuthenticationFailed
        );

        // Non-contributory low-order `enc` (all zeros) rejected by X25519 DH.
        let mut bad = env;
        bad.enc = [0u8; X25519_KEY_LEN];
        assert_eq!(
            unwrap_dek_with_handle(fx.p0.hpke_recipient(), &bad).unwrap_err(),
            KmsError::Identity(IdentityError::DegenerateKey)
        );
    }

    #[test]
    fn hmac_sha512_matches_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 64] = [
            0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2, 0xe3, 0x95, 0xfb, 0xe7, 0x3b, 0x56,
            0xe0, 0xa3, 0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6, 0x10, 0x27, 0x0c, 0xd7,
            0xea, 0x25, 0x05, 0x54, 0x97, 0x58, 0xbf, 0x75, 0xc0, 0x5a, 0x99, 0x4a, 0x6d, 0x03,
            0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd, 0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b,
            0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37,
        ];
        assert_eq!(*mac, expected);
    }

    #[test]
    fn hmac_sha512_matches_rfc4231_test_case_6_long_key() {
        // RFC 4231 Test Case 6: 131-byte key of 0xaa (> 128-byte SHA-512 block size).
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mac = hmac_sha512(&key, data);
        let expected: [u8; 64] = [
            0x80, 0xb2, 0x42, 0x63, 0xc7, 0xc1, 0xa3, 0xeb, 0xb7, 0x14, 0x93, 0xc1, 0xdd, 0x7b,
            0xe8, 0xb4, 0x9b, 0x46, 0xd1, 0xf4, 0x1b, 0x4a, 0xee, 0xc1, 0x12, 0x1b, 0x01, 0x37,
            0x83, 0xf8, 0xf3, 0x52, 0x6b, 0x56, 0xd0, 0x37, 0xe0, 0x5f, 0x25, 0x98, 0xbd, 0x0f,
            0xd2, 0x21, 0x5d, 0x6a, 0x1e, 0x52, 0x95, 0xe6, 0x4f, 0x73, 0xf6, 0x3f, 0x0a, 0xec,
            0x8b, 0x91, 0x5a, 0x98, 0x5d, 0x78, 0x65, 0x98,
        ];
        assert_eq!(*mac, expected);
    }

    #[test]
    fn bad_evidence_does_not_consume_valid_nonce() {
        let mut fx = Fixture::new();
        let (_issued, mut bad_req) = fx.build_valid_request(vec!["tenant-a".to_string()]);
        let valid_req = bad_req.clone();

        // Corrupt evidence signature (fails step 1 before step 2 nonce consumption).
        bad_req.evidence.signature[0] ^= 0xFF;
        assert_eq!(
            fx.kms
                .release_deks(&bad_req, &EXPORTER_A, NOW_NS + 10, &mut fx.entropy),
            Err(KmsError::EvidenceRejected(
                VerificationError::InvalidEvidenceSignature
            ))
        );

        // The same nonce is still usable by the genuine request.
        assert!(fx
            .kms
            .release_deks(&valid_req, &EXPORTER_A, NOW_NS + 11, &mut fx.entropy)
            .is_ok());
    }
}
